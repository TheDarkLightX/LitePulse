//! Regression checks for direct reads and shared backing under concurrent use.

use super::group::tests::{ADDRESS, CODE, OTHER, REPLACEMENT, SLOT, account_reply, present, root};
use super::{Error, Keccak, Reader, VerifiedAccount, VerifiedStorage, proof, store::Store};
use crate::peers::{PeerPool, PoolError, WaveCounts};
use litepulse_verify::{consensus::TrustedRoot, state::Address};
use std::{num::NonZeroUsize, sync::Arc, time::Instant};

fn account(root: &TrustedRoot<Keccak>, address: Address, wire: Option<&[u8]>) -> VerifiedAccount {
    proof::account(root, &address, &account_reply(address, wire)).unwrap()
}

fn storage(root: &TrustedRoot<Keccak>, account: &VerifiedAccount) -> VerifiedStorage {
    let reply = super::group::tests::storage_reply(0, &[7]);
    proof::storage(root, account.address(), account, &SLOT, Some(&reply)).unwrap()
}

#[test]
fn concurrent_reads_bind_reused_values_to_their_own_roots() {
    let reader = Reader::with_byte_caps(
        NonZeroUsize::new(16).unwrap(),
        NonZeroUsize::new(4096).unwrap(),
        NonZeroUsize::new(1024).unwrap(),
    );
    let (original, wire) = present(ADDRESS, 1, &[7], CODE);
    let original_account = reader
        .remember_account(account(&original, ADDRESS, Some(&wire)))
        .unwrap();
    let word = Arc::new(storage(&original, &original_account));
    let code = proof::code(&original, &ADDRESS, &original_account, CODE)
        .unwrap()
        .into_owned();
    let held = {
        let mut cache = reader.cache.lock().unwrap();
        cache.admit_storage(word.clone()).unwrap();
        cache.retain_code(code)
    };
    reader.new_head(&original).unwrap();

    let (next, wire) = present(ADDRESS, 2, &[7], CODE);
    reader
        .remember_account(account(&next, ADDRESS, Some(&wire)))
        .unwrap();
    let (changed, wire) = present(ADDRESS, 3, &[9], REPLACEMENT);
    reader
        .remember_account(account(&changed, ADDRESS, Some(&wire)))
        .unwrap();
    let (other, wire) = present(OTHER, 3, &[7], CODE);
    reader
        .remember_account(account(&other, OTHER, Some(&wire)))
        .unwrap();
    let deleted = root(*super::EMPTY_STORAGE_ROOT);
    reader
        .remember_account(account(&deleted, ADDRESS, None))
        .unwrap();
    reader.new_head(&next).unwrap();

    let peer = PeerPool::offline_fixture();
    let deadline = Instant::now();
    let usage_before = reader.cache_usage().unwrap();
    let read = |at: &TrustedRoot<Keccak>| {
        let mut counts = WaveCounts::default();
        let result = reader
            .storage(&peer, at, ADDRESS, SLOT, deadline, &mut counts)
            .unwrap();
        assert_eq!(result.root(), at.digest());
        assert_eq!(result.value()[31], 7);
        assert_eq!(
            Arc::ptr_eq(&word, &result),
            at.digest() == original.digest()
        );
        reader
            .with_code(&peer, at, ADDRESS, deadline, &mut counts, |result| {
                assert_eq!(result.root(), at.digest());
                assert_eq!(result.bytes(), CODE);
                assert_eq!(result.bytes().as_ptr(), held.bytes().as_ptr());
            })
            .unwrap();
        assert_eq!(counts, WaveCounts::default());
    };
    std::thread::scope(|scope| {
        scope.spawn(|| read(&original));
        scope.spawn(|| read(&next));
    });
    assert_eq!(reader.cache_usage().unwrap(), usage_before);

    let mut counts = WaveCounts::default();
    reader
        .with_code(&peer, &other, OTHER, deadline, &mut counts, |result| {
            assert_eq!(result.root(), other.digest());
            assert_eq!(result.bytes().as_ptr(), held.bytes().as_ptr());
        })
        .unwrap();
    for (at, address) in [(&changed, ADDRESS), (&other, OTHER)] {
        assert!(matches!(
            reader.storage(&peer, at, address, SLOT, deadline, &mut counts),
            Err(Error::Peer(PoolError::NoHead))
        ));
    }
    assert!(matches!(
        reader.with_code(&peer, &changed, ADDRESS, deadline, &mut counts, |_| ()),
        Err(Error::Peer(PoolError::NoHead))
    ));
    let zero = reader
        .storage(&peer, &deleted, ADDRESS, SLOT, deadline, &mut counts)
        .unwrap();
    assert_eq!(zero.root(), deleted.digest());
    assert_eq!(zero.value(), &[0; 32]);
    reader
        .with_code(&peer, &deleted, ADDRESS, deadline, &mut counts, |result| {
            assert_eq!(result.root(), deleted.digest());
            assert!(result.bytes().is_empty());
        })
        .unwrap();

    reader.new_head(&original).unwrap();
    assert_eq!(reader.cached_head().unwrap(), Some(original.digest()));
    let historical = reader
        .storage(&peer, &next, ADDRESS, SLOT, deadline, &mut counts)
        .unwrap();
    assert_eq!(historical.root(), next.digest());
    assert_eq!(historical.value()[31], 7);
    assert_eq!(counts, WaveCounts::default());
}

#[test]
fn eviction_charges_pinned_accounts_and_retains_the_slot_under_one_cap() {
    let entries = NonZeroUsize::new(2).unwrap();
    let (original, wire) = present(ADDRESS, 1, &[7], CODE);
    let original_account = Arc::new(account(&original, ADDRESS, Some(&wire)));
    let word = Arc::new(storage(&original, &original_account));
    let (next, wire) = present(ADDRESS, 2, &[7], CODE);
    let next_account = Arc::new(account(&next, ADDRESS, Some(&wire)));
    let (changed, wire) = present(ADDRESS, 3, &[9], CODE);
    let changed_account = Arc::new(account(&changed, ADDRESS, Some(&wire)));

    let mut probe = Store::new(entries, None);
    probe.admit_account(original_account.clone()).unwrap();
    probe.admit_storage(word.clone()).unwrap();
    let cap = NonZeroUsize::new(probe.usage().arena.bytes).unwrap();
    drop(probe);

    let mut store = Store::with_caps(entries, Some(cap), None);
    store.admit_account(original_account.clone()).unwrap();
    store.admit_storage(word.clone()).unwrap();
    store.admit_storage(word.clone()).unwrap();
    assert_eq!(store.usage().arena.bytes, cap.get());
    assert!(store.admit_account(changed_account).is_err());
    assert_eq!(store.evict(original.digest()), 1);
    assert!(store.account(original.digest(), ADDRESS).is_none());
    assert_eq!(store.usage().arena.bytes, cap.get());
    assert!(store.admit_account(next_account.clone()).is_err());

    drop(original_account);
    assert!(store.usage().arena.bytes < cap.get());
    store.admit_account(next_account.clone()).unwrap();
    assert_eq!(store.usage().arena.bytes, cap.get());
    let held = store.storage_for(&next_account, SLOT).unwrap();
    assert!(Arc::ptr_eq(&word, &held));
    let reused = next
        .reuse_storage(&ADDRESS, &next_account, &SLOT, &held)
        .unwrap();
    assert_eq!(reused.root(), next.digest());
    assert_eq!(reused.value(), word.value());
}

#[test]
fn batched_read_checks_the_reply_when_the_commitment_cache_is_busy() {
    let (original, wire) = present(ADDRESS, 1, &[7], CODE);
    let original_account = account(&original, ADDRESS, Some(&wire));
    let retained = Arc::new(storage(&original, &original_account));
    let cache = std::sync::Mutex::new(Store::new(NonZeroUsize::new(4).unwrap(), None));
    cache.lock().unwrap().admit_storage(retained).unwrap();

    let (next, wire) = present(ADDRESS, 2, &[7], CODE);
    let account = account(&next, ADDRESS, Some(&wire));
    let check =
        |reply: &_| super::storage_from_reply(&next, &ADDRESS, &account, &SLOT, reply, &cache);
    let wrong = super::group::tests::storage_reply(1, &[9]);
    let correct = super::group::tests::storage_reply(1, &[7]);
    assert_eq!(check(&wrong).unwrap().value()[31], 7);

    let _busy = cache.lock().unwrap();
    assert!(check(&wrong).is_err());
    let checked = check(&correct).unwrap();
    assert_eq!(checked.root(), next.digest());
    assert_eq!(checked.value()[31], 7);
}
