//! Run with `cargo run --release --example time_mainnet` on a pinned CPU.

#[path = "../tests/common/mod.rs"]
mod common;

use common::{Keccak, block_fixture, fixed, nodes, proof_fixture, slot};
use litepulse_verify::{
    hex_prefix::Nibbles,
    state::{self, Address},
    trie::{self, Digest, Hasher, NodeStore, Walk},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    hint::black_box,
    time::{Duration, Instant},
};

// The odd block count leaves four observations on either side of the median.
const BLOCKS: usize = 9;
// Amortize the timer reads over at least 50 milliseconds per calibrated block.
const MIN_SAMPLE: Duration = Duration::from_millis(50);

struct Case {
    root: Digest,
    key: Digest,
    nodes: Vec<Vec<u8>>,
}

fn account_case(root: Digest, claims: &Value, cases: &mut Vec<Case>) -> (Address, Digest) {
    let address: Address = fixed(&claims["address"]);
    let nodes = nodes(&claims["accountProof"]);
    let proof: Vec<_> = nodes.iter().map(Vec::as_slice).collect();
    let account = state::verify_account(&Keccak, root, &address, &proof).expect("recorded account");
    let storage_root = account
        .map(|account| account.storage_root)
        .unwrap_or_else(|| Keccak.hash(trie::EMPTY_TRIE));
    cases.push(Case {
        root,
        key: state::secure_account_key(&Keccak, &address),
        nodes,
    });
    (address, storage_root)
}

fn storage_case(root: Digest, record: &Value) -> Case {
    Case {
        root,
        key: state::secure_storage_key(&Keccak, &slot(&record["key"])),
        nodes: nodes(&record["proof"]),
    }
}

fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let proofs = proof_fixture();
    let root = fixed(&proofs["header"]["stateRoot"]);
    for entry in proofs["entries"].as_array().expect("account entries") {
        let claims = &entry["result"];
        let (_, storage_root) = account_case(root, claims, &mut cases);
        for record in claims["storageProof"].as_array().expect("slots") {
            cases.push(storage_case(storage_root, record));
        }
    }
    let block = block_fixture();
    let witness = &block["witness"];
    let root = fixed(&block["parent"]["stateRoot"]);
    let roots: BTreeMap<_, _> = witness["accounts"]
        .as_object()
        .expect("account witnesses")
        .values()
        .map(|record| account_case(root, record, &mut cases))
        .collect();
    for (key, record) in witness["slots"].as_object().expect("slot witnesses") {
        let address = key.split(':').nth(1).expect("witness address");
        let address: Address = fixed(&json!(address));
        cases.push(storage_case(
            *roots.get(&address).expect("account storage root"),
            record,
        ));
    }
    cases
}

fn elapsed(operation: &impl Fn(), repetitions: usize) -> Duration {
    let start = Instant::now();
    for _ in 0..repetitions {
        operation();
    }
    start.elapsed()
}

fn calibrate(operation: &impl Fn()) -> usize {
    let mut repetitions = 1_usize;
    while elapsed(operation, repetitions) < MIN_SAMPLE {
        repetitions = repetitions.checked_mul(2).expect("calibration");
    }
    repetitions
}

fn main() {
    let cases = cases();
    assert!(!cases.is_empty());
    let hash = Keccak;
    let mut store = NodeStore::new(&hash);
    let proofs: Vec<Vec<&[u8]>> = cases
        .iter()
        .map(|case| case.nodes.iter().map(Vec::as_slice).collect())
        .collect();
    for nodes in &proofs {
        for &bytes in nodes {
            store
                .admit(hash.hash(bytes), bytes)
                .expect("admit recorded bytes");
        }
    }
    for (case, proof) in cases.iter().zip(&proofs) {
        let key = Nibbles::from_bytes(&case.key).expect("secure nibble key");
        let expected = trie::verify(&hash, case.root, key, proof).expect("proof");
        let got = store.walk(case.root, key).expect("walk");
        assert_eq!(got, expected.map_or(Walk::Absent, Walk::Found));
    }
    let verify = || {
        for (case, proof) in cases.iter().zip(&proofs) {
            let key = Nibbles::from_bytes(black_box(&case.key)).expect("secure nibble key");
            let _ = black_box(trie::verify(
                &hash,
                black_box(case.root),
                key,
                black_box(proof),
            ));
        }
    };
    let walk = || {
        for case in &cases {
            let key = Nibbles::from_bytes(black_box(&case.key)).expect("secure nibble key");
            let _ = black_box(store.walk(black_box(case.root), key));
        }
    };
    let repeats = [calibrate(&verify), calibrate(&walk)];
    let per_case =
        |elapsed: Duration, repeats| elapsed.as_nanos() as f64 / (cases.len() * repeats) as f64;
    let mut proof_times = Vec::new();
    let mut walk_times = Vec::new();
    for block in 0..BLOCKS {
        let (proof, cached) = if block.is_multiple_of(2) {
            (elapsed(&verify, repeats[0]), elapsed(&walk, repeats[1]))
        } else {
            let cached = elapsed(&walk, repeats[1]);
            (elapsed(&verify, repeats[0]), cached)
        };
        proof_times.push(per_case(proof, repeats[0]));
        walk_times.push(per_case(cached, repeats[1]));
    }
    let summarize = |rows: Vec<f64>, repetitions| {
        let mut sorted = rows.clone();
        sorted.sort_by(f64::total_cmp);
        json!({"median_ns": sorted[sorted.len() / 2], "blocks_ns": rows, "corpus_repetitions_per_block": repetitions})
    };
    println!(
        "{}",
        json!({
            "cases_per_corpus": cases.len(),
            "verify": summarize(proof_times, repeats[0]),
            "warm_walk": summarize(walk_times, repeats[1])
        })
    );
}
