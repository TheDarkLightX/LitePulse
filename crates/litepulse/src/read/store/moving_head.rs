//! Drive the shipped cache limits through a checked moving-head fixture.

use std::time::Instant;

use litepulse_verify::trie::{EMPTY_TRIE, Hasher};
use litepulse_wire::{messages::Snap, session::Response};

use super::*;
use crate::{
    head::{
        BlockSelector, HeaderWindow, ResolveError, WindowConfig, fixture_advance, fixture_authority,
    },
    limits::{CODE_BYTES, STATE_BYTES, STATE_ENTRIES},
    peers::{Requester, WaveCounts, loopback_pool},
    per_head::RPC_DEADLINE,
    read::{Keccak, Reader, proof::fixture_singleton_leaf},
};
use serde_json::json;

fn address(index: usize) -> Address {
    let mut address = Address::default();
    address[Address::default().len() - size_of::<usize>()..].copy_from_slice(&index.to_be_bytes());
    address
}

#[test]
fn expired_root_pressure_and_retired_pin_charges_at_shipped_limits() {
    let config = WindowConfig::default();
    let mut authority = fixture_authority();
    let mut window = HeaderWindow::with_authority(config, authority.take().unwrap()).unwrap();
    // A canonical one-account trie. Its proof also proves absence for each
    // distinct key filled below. The new head commits to an empty trie.
    let leaf = fixture_singleton_leaf([0xff; 20], &[0xc4, 0x80, 0x2a, 0x80, 0x80]);
    let old = fixture_advance(&mut window, Keccak.hash(&leaf));
    let old_root = window.resolve_state(BlockSelector::Latest).unwrap().1;
    let reader = Reader::with_byte_caps(STATE_ENTRIES, STATE_BYTES, CODE_BYTES);
    let checked = |index| {
        let token = old_root.verify_account(&address(index), &[&leaf]).unwrap();
        assert!(token.value().is_none());
        Arc::new(token)
    };
    let held = {
        let mut store = reader.cache.lock().unwrap();
        for index in 0..STATE_ENTRIES.get() {
            store.admit_account(address(index), checked(index)).unwrap();
        }
        assert_eq!(store.arena.entries, STATE_ENTRIES.get());
        assert_eq!(
            store.admit_account(address(STATE_ENTRIES.get()), checked(STATE_ENTRIES.get())),
            Err(StoreError::Capacity {
                limit: STATE_ENTRIES.get()
            }),
        );
        store.account(old.state_root(), address(0)).unwrap()
    };
    let filled = reader.cache_usage().unwrap();
    assert_eq!(filled.arena.cap, Some(STATE_BYTES));
    assert_eq!(filled.code.unwrap().cap, Some(CODE_BYTES));
    assert!(filled.arena.bytes < STATE_BYTES.get());

    let empty = Keccak.hash(EMPTY_TRIE);
    let old_selector = BlockSelector::Number(old.number());
    for _ in 0..config.state {
        fixture_advance(&mut window, empty);
    }
    assert_eq!(
        window.resolve_state(old_selector).unwrap().1.digest(),
        old.state_root()
    );
    let next = fixture_advance(&mut window, empty);
    assert!(matches!(
        window.resolve_state(old_selector),
        Err(ResolveError::OutsideWindow(_))
    ));
    let new_root = window.resolve_state(BlockSelector::Latest).unwrap().1;
    assert_eq!(reader.cache_usage().unwrap().arena, filled.arena);

    let pool = loopback_pool(&next, [1]).with_fixture_snap(move |entries, _, _| {
        let [entry] = entries else {
            panic!("expected one account request")
        };
        let Snap::GetAccountRange { id, root, .. } = entry.request else {
            panic!("expected an account range");
        };
        assert_eq!(root, empty);
        entry.response = Some(Response {
            payload: Snap::AccountRange {
                id,
                accounts: Vec::new(),
                proof: Vec::new(),
            }
            .encode(),
            empty: true,
        });
    });
    let read = || {
        let mut counts = WaveCounts::default();
        let answer = reader
            .account(
                &pool,
                Requester::Caller,
                &new_root,
                address(0),
                Instant::now() + RPC_DEADLINE,
                &mut counts,
            )
            .unwrap();
        assert_eq!(answer.root(), empty);
        assert!(answer.value().is_none());
        counts.waves
    };
    // First checked read, then the same input at the same pin. The incumbent
    // returns both values and fails best-effort admission both times.
    let incumbent = [read(), read()];
    assert_eq!(incumbent, [1, 1]);
    assert_eq!(reader.cache_usage().unwrap().arena, filled.arena);

    // Intervention for causality in this fixture, with the same configured
    // memory. Removing the expired root makes its key unreachable while the
    // old reader still holds and pays for its verified value.
    assert_eq!(reader.evict(old.state_root()).unwrap(), STATE_ENTRIES.get());
    let retired = reader.cache_usage().unwrap().arena.bytes;
    assert!(retired >= arc_backing::<Verified<Option<Account>>>());
    assert!(retired < filled.arena.bytes);
    assert_eq!(held.root(), old.state_root());
    let control = [read(), read()];
    assert_eq!(control, [1, 0]);
    let before_release = reader.cache_usage().unwrap().arena.bytes;
    drop(held);
    let after_release = reader.cache_usage().unwrap().arena.bytes;
    assert!(after_release < before_release && after_release > 0);
    println!(
        "{}",
        json!({
            "state_entry_cap": STATE_ENTRIES.get(), "state_byte_cap": STATE_BYTES.get(),
            "code_byte_cap": CODE_BYTES.get(), "state_window_blocks": config.state,
            "head_advance_blocks": next.number() - old.number(),
            "charged_when_full": filled.arena.bytes, "retired_while_pinned": retired,
            "charged_before_pin_release": before_release, "charged_after_pin_release": after_release,
            "incumbent_waves": incumbent, "eviction_control_waves": control,
        })
    );
    *authority = window.take_authority();
}
