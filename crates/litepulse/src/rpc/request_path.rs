mod contract;

use std::{sync::Mutex, thread};

use litepulse_verify::trie::EMPTY_TRIE;
use litepulse_wire::{
    messages::{Account as WireAccount, Snap},
    rlp::ListItem,
    session::{RANGE_TIMEOUT, Response as WireResponse},
};
use serde_json::json;

use super::*;
use crate::{
    head::{HeadClaim, WindowConfig, fixture_advance, fixture_authority},
    limits::{BODY_BYTES, CODE_BYTES, READ_SET_BYTES, RECEIPT_BYTES, STATE_BYTES, STATE_ENTRIES},
    peers::loopback_pool,
    read::fixture_singleton_root,
};

// Two distinct keys: the retained old entry and the key both queued callers read.
const RETAINED: Address = [1; 20];
const QUERIED: Address = [2; 20];
// SNAP slim account [nonce=0, balance=42, default storage root, default code hash].
const FUNDED: &[u8] = &[0xc4, 0x80, 0x2a, 0x80, 0x80];

fn rpc(state_bytes: NonZeroUsize) -> Rpc {
    Rpc::with_cache_limits(CacheLimits {
        state_entries: STATE_ENTRIES,
        state_bytes,
        code_bytes: CODE_BYTES,
        read_set_bytes: READ_SET_BYTES,
        body_bytes: BODY_BYTES,
        receipt_bytes: RECEIPT_BYTES,
    })
    .unwrap()
}

fn balance(
    rpc: &Rpc,
    window: &RwLock<HeaderWindow>,
    pool: &PeerPool,
    address: Address,
) -> Response {
    state_reply(
        rpc,
        window,
        pool,
        "eth_getBalance",
        json!([data(address), "latest"]),
    )
}

fn state_reply(
    rpc: &Rpc,
    window: &RwLock<HeaderWindow>,
    pool: &PeerPool,
    method: &str,
    params: Value,
) -> Response {
    let mut context = Context::from_window(window, Requester::Caller);
    context.peers = Some(pool);
    let request = json!({"jsonrpc": "2.0", "id": "read", "method": method, "params": params});
    rpc.respond(
        Request {
            method: "POST",
            target: "/",
            body: &serde_json::to_vec(&request).unwrap(),
            authorization: None,
            accepts_html: false,
            access: Default::default(),
        },
        Some(context),
    )
    .unwrap()
}

fn assert_balance(reply: Response, head: HeadClaim, expected: &str, waves: &str) {
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.body).unwrap()["result"],
        expected
    );
    assert!(reply.headers.contains(&(
        "x-litepulse-state-block-hash",
        format!("0x{}", hex::encode(head.hash()))
    )));
    assert!(
        reply
            .headers
            .contains(&("x-litepulse-round-trips", waves.into()))
    );
}

fn wait_for_callers(pool: &PeerPool, callers: usize) {
    // Reuse the SNAP range budget as the test's bound on local synchronization.
    let deadline = Instant::now() + RANGE_TIMEOUT;
    while pool.waiting_requests().0 != callers {
        assert!(Instant::now() < deadline, "fixture callers did not queue");
        thread::yield_now();
    }
}

fn replay(evict_before_second: bool, wrong_old_proof: bool) {
    let mut authority = fixture_authority();
    let window = RwLock::new(
        HeaderWindow::with_authority(WindowConfig::default(), authority.take().unwrap()).unwrap(),
    );
    let old_root = Keccak.hash(EMPTY_TRIE);
    let new_root = fixture_singleton_root(QUERIED, FUNDED);
    let first = fixture_advance(&mut window.write().unwrap(), old_root);
    let attempts = std::sync::Arc::new(Mutex::new(Vec::new()));
    let observed = std::sync::Arc::clone(&attempts);
    let pool = loopback_pool(&first, [1, 2]).with_fixture_snap(move |entries, head, _| {
        let [entry] = entries else {
            panic!("fixture only serves singleton SNAP requests")
        };
        let Snap::GetAccountRange {
            id, root, origin, ..
        } = entry.request
        else {
            panic!("fixture only serves account ranges");
        };
        observed.lock().unwrap().push((root, head.number));
        let funded = origin == Keccak.hash(&QUERIED) && (root == new_root || wrong_old_proof);
        let accounts = if funded {
            vec![WireAccount {
                hash: origin,
                body: ListItem::decode(FUNDED).unwrap(),
            }]
        } else {
            assert_eq!(root, old_root);
            Vec::new()
        };
        entry.response = Some(WireResponse {
            payload: Snap::AccountRange {
                id,
                accounts,
                proof: Vec::new(),
            }
            .encode(),
            empty: !funded,
        });
    });

    let measure = rpc(STATE_BYTES);
    assert_balance(
        balance(&measure, &window, &pool, RETAINED),
        first,
        "0x0",
        "1",
    );
    let one_account = measure
        .state
        .as_ref()
        .unwrap()
        .reader
        .cache_usage()
        .unwrap()
        .arena
        .bytes;
    // This cap equals the native allocation charge for the old checked account
    // and its indexes. Both the published and retired entry must fit that cap.
    let rpc = rpc(NonZeroUsize::new(one_account).unwrap());
    assert_balance(balance(&rpc, &window, &pool, RETAINED), first, "0x0", "1");
    attempts.lock().unwrap().clear();
    let reader = &rpc.state.as_ref().unwrap().reader;
    let root = window
        .read()
        .unwrap()
        .resolve_state(BlockSelector::Latest)
        .unwrap()
        .1;
    let held = reader
        .account(
            &pool,
            Requester::Caller,
            &root,
            RETAINED,
            Instant::now() + RPC_DEADLINE,
            &mut WaveCounts::default(),
        )
        .unwrap();
    assert_eq!(held.root(), old_root);
    let evict = || {
        assert_eq!(reader.evict(old_root).unwrap(), 1);
        assert_eq!(reader.cache_usage().unwrap().arena.bytes, one_account);
    };

    let next = thread::scope(|scope| {
        pool.with_slot_held(0, || {
            let (old, new, next) = pool.with_slot_held(1, || {
                let old = scope.spawn(|| balance(&rpc, &window, &pool, QUERIED));
                wait_for_callers(&pool, 1);
                let next = fixture_advance(&mut window.write().unwrap(), new_root);
                pool.set_head_claim(&next).unwrap();
                if evict_before_second {
                    evict();
                }
                let new = scope.spawn(|| balance(&rpc, &window, &pool, QUERIED));
                wait_for_callers(&pool, 2);
                if !evict_before_second {
                    evict();
                }
                assert!(attempts.lock().unwrap().is_empty());
                (old, new, next)
            });
            let old_reply = old.join().unwrap();
            if wrong_old_proof {
                let error = &serde_json::from_slice::<Value>(&old_reply.body).unwrap()["error"];
                assert_eq!(error["code"], -32000);
                assert_eq!(error["message"], "no verified peer answer after 1 attempts");
            } else {
                assert_balance(old_reply, first, "0x0", "1");
            }
            assert_balance(new.join().unwrap(), next, "0x2a", "1");
            assert_eq!(
                *attempts.lock().unwrap(),
                [(old_root, next.number()), (new_root, next.number())]
            );
            next
        })
    });

    // The old pin owns the last free charge while both callers get checked
    // results. The new read must fetch again until retirement can reap it.
    assert_eq!(held.root(), old_root);
    assert_eq!(reader.cache_usage().unwrap().arena.bytes, one_account);
    assert_balance(balance(&rpc, &window, &pool, QUERIED), next, "0x2a", "1");
    drop(held);
    assert_eq!(reader.cache_usage().unwrap().arena.bytes, 0);
    assert_balance(balance(&rpc, &window, &pool, QUERIED), next, "0x2a", "1");
    assert_eq!(reader.cache_usage().unwrap().arena.bytes, one_account);
    assert_balance(balance(&rpc, &window, &pool, QUERIED), next, "0x2a", "0");
    *authority = window.into_inner().unwrap().take_authority();
}

#[test]
fn head_advance_and_pinned_eviction_with_competing_rpc_callers() {
    for evict_before_second in [false, true] {
        for wrong_old_proof in [false, true] {
            replay(evict_before_second, wrong_old_proof);
        }
    }
}

#[test]
fn account_summary_pins_one_exchange_and_distinguishes_proved_absence() {
    const ACCOUNT: &[u8] = &[0xc4, 0x07, 0x2a, 0x80, 0x80];
    let mut authority = fixture_authority();
    let window = RwLock::new(
        HeaderWindow::with_authority(WindowConfig::default(), authority.take().unwrap()).unwrap(),
    );
    let empty = Keccak.hash(EMPTY_TRIE);
    let funded = fixture_singleton_root(QUERIED, ACCOUNT);
    let first = fixture_advance(&mut window.write().unwrap(), empty);
    let second = fixture_advance(&mut window.write().unwrap(), funded);
    let pool = loopback_pool(&second, [1]).with_fixture_snap(move |entries, _, _| {
        let [entry] = entries else {
            panic!("only one account range expected")
        };
        let Snap::GetAccountRange {
            id, root, origin, ..
        } = entry.request
        else {
            panic!("an account summary must not fetch storage or bytecode")
        };
        assert_eq!(origin, Keccak.hash(&QUERIED));
        let accounts = if root == empty {
            Vec::new()
        } else {
            vec![WireAccount {
                hash: origin,
                body: ListItem::decode(ACCOUNT).unwrap(),
            }]
        };
        entry.response = Some(WireResponse {
            payload: Snap::AccountRange {
                id,
                accounts,
                proof: Vec::new(),
            }
            .encode(),
            empty: root == empty,
        });
    });
    let rpc = rpc(STATE_BYTES);
    let read = |method, params, waves: &str| {
        let response = state_reply(&rpc, &window, &pool, method, params);
        assert!(
            response
                .headers
                .contains(&("x-litepulse-round-trips", waves.into()))
        );
        serde_json::from_slice::<Value>(&response.body).unwrap()
    };
    let address = data(QUERIED);
    let latest = json!([address, "latest"]);
    let method = "litepulse_getAccount";
    for params in [
        json!([address]),
        json!(["0x12", "latest"]),
        json!([address, "0x00"]),
        json!([address, "latest", "latest"]),
    ] {
        assert_eq!(read(method, params, "0")["error"]["code"], -32602);
    }

    let summary = read(method, latest.clone(), "1");
    assert_eq!(
        summary["result"],
        json!({
            "address": address, "exists": true, "balance": "0x2a", "nonce": "0x7",
            "codeHash": data(Keccak.hash(&[])), "storageRoot": data(empty),
            "blockNumber": "0x2", "blockHash": data(second.hash()),
        })
    );
    assert_eq!(
        read("eth_getBalance", latest.clone(), "0")["result"],
        summary["result"]["balance"]
    );
    assert_eq!(
        read("eth_getTransactionCount", latest.clone(), "0")["result"],
        summary["result"]["nonce"]
    );
    // Both a proved empty trie and the warm slot need no peer for storage.
    for _ in 0..2 {
        assert_eq!(
            read("eth_getStorageAt", json!([address, "0x0", "latest"]), "0")["result"],
            data([0; 32])
        );
    }
    let old = json!([address, {"blockHash": data(first.hash()), "requireCanonical": true}]);
    assert_eq!(
        read(method, old, "1")["result"],
        json!({
            "address": address, "exists": false, "balance": "0x0", "nonce": "0x0",
            "codeHash": null, "storageRoot": null, "blockNumber": "0x1", "blockHash": data(first.hash()),
        })
    );
    let (header, _) = window
        .read()
        .unwrap()
        .resolve_state(BlockSelector::Latest)
        .unwrap();
    let (_, prior) = window
        .read()
        .unwrap()
        .resolve_state(BlockSelector::Number(1))
        .unwrap();
    let wrong = prior.verify_account(&QUERIED, &[]).unwrap();
    assert!(
        AccountField::Summary
            .render(QUERIED, &header, &wrong)
            .is_err()
    );

    // The fixture still supplies the previous funded proof at a new, different root.
    let third = fixture_advance(&mut window.write().unwrap(), [9; 32]);
    pool.set_head_claim(&third).unwrap();
    let refused = read(method, latest, "1");
    assert_eq!(refused["error"]["code"], -32000);
    assert!(refused.get("result").is_none());
    *authority = window.into_inner().unwrap().take_authority();
}
