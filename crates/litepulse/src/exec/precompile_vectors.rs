//! The signature precompiles on Project Wycheproof's ECDSA vectors, run through
//! the engine that `eth_call` uses: one engine from `prepare`, then `reset` and
//! `replay_call` for every call.
//!
//! ecrecover (address 1) runs under the Shanghai rules that the service applies.
//! Shanghai has no P256VERIFY, so address 0x100 is an empty account there. The
//! P-256 vectors therefore also run on an engine built the same way under the
//! Osaka rules, where 0x100 is P256VERIFY (EIP-7951).

use super::{Engine, chain_id, configure, prepare, replay_call, reset};
use revm::MainBuilder;
use revm::context::result::ExecutionResult;
use revm::context::{BlockEnv, TxEnv};
use revm::database::{CacheDB, EmptyDB};
use revm::handler::MainnetContext;
use revm::primitives::hardfork::SpecId;
use revm::primitives::{Address, B256, TxKind, U256, keccak256};
use serde_json::Value;
use sha2::{Digest, Sha256};

type State = CacheDB<EmptyDB>;

/// Wycheproof's secp256k1 ECDSA vectors, with SHA-256 and IEEE P1363 (`r || s`) signatures.
const SECP256K1_VECTORS: &str =
    include_str!("../../tests/vectors/wycheproof/ecdsa_secp256k1_sha256_p1363_test.json");
/// Wycheproof's secp256r1 (P-256) ECDSA vectors, with SHA-256 and P1363 signatures.
const SECP256R1_VECTORS: &str =
    include_str!("../../tests/vectors/wycheproof/ecdsa_secp256r1_sha256_p1363_test.json");

/// The order n of the secp256k1 group (SEC 2, version 2.0, section 2.4.1).
const SECP256K1_ORDER: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

/// ecrecover's address (Yellow Paper, appendix E).
const ECRECOVER: u64 = 1;
/// P256VERIFY's address (EIP-7951).
const P256VERIFY: u64 = 0x100;

/// The gas limit of every call here. It is the intrinsic 21,000, plus at most 16 gas
/// for each byte of the longest input (160 bytes), plus 6,900 for P256VERIFY under
/// Osaka, the most expensive precompile called (ecrecover costs 3,000).
const VECTOR_CALL_GAS: u64 = 21_000 + 16 * 160 + 6_900;

struct Vector {
    id: u64,
    /// The public key's affine coordinates, `x || y`.
    key: Vec<u8>,
    hash: [u8; 32],
    signature: Vec<u8>,
    valid: bool,
}

fn vectors(json: &str) -> Vec<Vector> {
    let file: Value = serde_json::from_str(json).unwrap();
    let mut vectors = Vec::new();
    for group in file["testGroups"].as_array().unwrap() {
        assert_eq!(group["sha"], "SHA-256");
        let key = hex::decode(group["publicKey"]["uncompressed"].as_str().unwrap()).unwrap();
        // An uncompressed SEC 1 point: the tag 4, then x and y.
        assert_eq!((key.len(), key[0]), (65, 4));
        for test in group["tests"].as_array().unwrap() {
            let message = hex::decode(test["msg"].as_str().unwrap()).unwrap();
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&Sha256::digest(&message));
            vectors.push(Vector {
                id: test["tcId"].as_u64().unwrap(),
                key: key[1..].to_vec(),
                hash,
                signature: hex::decode(test["sig"].as_str().unwrap()).unwrap(),
                valid: match test["result"].as_str().unwrap() {
                    "valid" => true,
                    "invalid" => false,
                    other => panic!("unexpected Wycheproof result {other}"),
                },
            });
        }
    }
    vectors
}

fn block() -> BlockEnv {
    BlockEnv {
        prevrandao: Some(B256::ZERO),
        ..BlockEnv::default()
    }
}

fn osaka_engine() -> Engine<State> {
    MainnetContext::new(State::default(), SpecId::OSAKA)
        .with_block(block())
        .modify_cfg_chained(|cfg| configure(cfg, false))
        .build_mainnet()
}

/// Calls the precompile address `to` with `input` as `eth_call` does, and returns the output.
fn call(engine: &mut Engine<State>, to: u64, input: &[u8]) -> Vec<u8> {
    let tx = TxEnv {
        kind: TxKind::Call(Address::left_padding_from(&to.to_be_bytes())),
        data: input.to_vec().into(),
        gas_limit: VECTOR_CALL_GAS,
        chain_id: Some(chain_id()),
        ..TxEnv::default()
    };
    reset(engine, State::default(), &block(), &tx, false);
    match replay_call(engine).unwrap() {
        ExecutionResult::Success { output, .. } => output.into_data().to_vec(),
        other => panic!("the call to {to:#x} did not succeed: {other:?}"),
    }
}

/// ecrecover's input: the hash, `v` as a 32-byte word, then `r || s`.
fn ecrecover_input(hash: &[u8; 32], v: u8, signature: &[u8]) -> Vec<u8> {
    let mut input = vec![0u8; 128];
    input[..32].copy_from_slice(hash);
    input[63] = v;
    input[64..].copy_from_slice(signature);
    input
}

#[test]
fn ecrecover_recovers_the_wycheproof_secp256k1_signers() {
    let order = U256::from_str_radix(SECP256K1_ORDER, 16).unwrap();
    let mut engine = prepare(State::default(), &block(), false);
    let (mut recovered, mut refused, mut out_of_range, mut skipped) = (0, 0, 0, 0);
    let mut beyond_v = Vec::new();
    for vector in vectors(SECP256K1_VECTORS) {
        // ecrecover's input holds r and s as two 32-byte words, so a signature of
        // another length cannot be put to it.
        if vector.signature.len() != 64 {
            skipped += 1;
            continue;
        }
        let mut signer = [0u8; 32];
        signer[12..].copy_from_slice(&keccak256(&vector.key)[12..]);
        let r = U256::from_be_slice(&vector.signature[..32]);
        let s = U256::from_be_slice(&vector.signature[32..]);
        let answers = [27, 28].map(|v| {
            call(
                &mut engine,
                ECRECOVER,
                &ecrecover_input(&vector.hash, v, &vector.signature),
            )
        });
        let hits: Vec<u8> = (0..2u8)
            .filter(|&i| answers[usize::from(i)] == signer)
            .collect();
        if !vector.valid {
            assert!(hits.is_empty(), "invalid vector {} gave its key", vector.id);
            // The Yellow Paper's ECDSARECOVER fails unless 0 < r < n and 0 < s < n.
            if r.is_zero() || r >= order || s.is_zero() || s >= order {
                assert!(answers.iter().all(Vec::is_empty), "vector {}", vector.id);
                out_of_range += 1;
            }
            refused += 1;
            continue;
        }
        match hits.as_slice() {
            [i] => {
                let v = 27 + i;
                // ecrecover accepts a high s: the signature with n - s and the other v
                // recovers the same key.
                let mut mirror = vector.signature.clone();
                mirror[32..].copy_from_slice(&(order - s).to_be_bytes::<32>());
                let mirrored = ecrecover_input(&vector.hash, 55 - v, &mirror);
                assert_eq!(
                    call(&mut engine, ECRECOVER, &mirrored),
                    signer,
                    "vector {} with n - s",
                    vector.id
                );
                // A v other than 27 or 28, or a non-zero byte above it, gives no address.
                for wrong in [0, 1, 26, 29] {
                    let input = ecrecover_input(&vector.hash, wrong, &vector.signature);
                    assert!(call(&mut engine, ECRECOVER, &input).is_empty());
                }
                let mut padded = ecrecover_input(&vector.hash, v, &vector.signature);
                padded[32] = 1;
                assert!(call(&mut engine, ECRECOVER, &padded).is_empty());
                recovered += 1;
            }
            [] => beyond_v.push(vector.id),
            _ => panic!("vector {}: both values of v gave the key", vector.id),
        }
    }
    // In these two valid signatures the x-coordinate of k*G is at least n, so
    // recovering k*G needs recovery id 2 or 3, which ecrecover's v (27 or 28) cannot
    // express. Wycheproof: 115 "k*G has a large x-coordinate", 247 "r = 2, x = n + 2".
    assert_eq!(beyond_v, [115, 247]);
    assert_eq!(
        (recovered, refused, out_of_range, skipped),
        (165, 67, 50, 18)
    );
}

#[test]
fn p256verify_answers_the_wycheproof_secp256r1_vectors() {
    let mut osaka = osaka_engine();
    let mut service = prepare(State::default(), &block(), false);
    let mut verified = [0u8; 32];
    verified[31] = 1;
    let (mut accepted, mut refused, mut skipped) = (0, 0, 0);
    for vector in vectors(SECP256R1_VECTORS) {
        // P256VERIFY's input holds r and s as two 32-byte words.
        if vector.signature.len() != 64 {
            skipped += 1;
            continue;
        }
        let input = [&vector.hash[..], &vector.signature, &vector.key].concat();
        let answer = call(&mut osaka, P256VERIFY, &input);
        if vector.valid {
            assert_eq!(answer, verified, "valid vector {}", vector.id);
            accepted += 1;
        } else {
            assert!(answer.is_empty(), "invalid vector {}", vector.id);
            refused += 1;
        }
        // Under the service's Shanghai rules 0x100 is an empty account, so every call
        // succeeds with no output.
        assert!(call(&mut service, P256VERIFY, &input).is_empty());
    }
    assert_eq!((accepted, refused, skipped), (173, 68, 21));
}
