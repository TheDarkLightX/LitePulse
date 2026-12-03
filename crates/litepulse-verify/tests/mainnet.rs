mod common;

use common::{Keccak, fixed, hex, nodes, proof_fixture, quantity, slot};
use litepulse_verify::{
    hex_prefix::Nibbles,
    rlp,
    trie::{self, Digest, Hasher},
};
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    Address,
    AccountFields,
    StorageValue,
    Proof,
}

fn expected_account(claims: &Value) -> Vec<u8> {
    let fields = [
        quantity(&claims["nonce"]),
        quantity(&claims["balance"]),
        hex(&claims["storageHash"]),
        hex(&claims["codeHash"]),
    ];
    let encoded = fields.map(|bytes| rlp::encode_bytes(&bytes).expect("account field"));
    let items = encoded
        .each_ref()
        .map(|bytes| rlp::decode(bytes).expect("canonical field"));
    rlp::encode_list(&items).expect("account bytes")
}

fn prove<'a>(
    root: Digest,
    key: &[u8],
    node_bytes: &'a [Vec<u8>],
) -> Result<Option<&'a [u8]>, Refusal> {
    let digest = Keccak.hash(key);
    let key = Nibbles::from_bytes(&digest).expect("digest path");
    let view: Vec<_> = node_bytes.iter().map(Vec::as_slice).collect();
    trie::verify(&Keccak, root, key, &view).map_err(|_| Refusal::Proof)
}

fn absent_claims(result: &Value) -> bool {
    ["balance", "nonce"]
        .iter()
        .all(|field| quantity(&result[field]).is_empty())
        && [
            ("codeHash", Keccak.hash(&[])),
            ("storageHash", Keccak.hash(trie::EMPTY_TRIE)),
        ]
        .iter()
        .all(|(field, digest)| {
            let claimed: Digest = fixed(&result[field]);
            claimed == Digest::default() || claimed == *digest
        })
}

// This test oracle reconstructs the claimed values as canonical bytes before comparison.
fn fixture_verify(root: Digest, address: &Value, claims: &Value) -> Result<bool, Refusal> {
    if claims["address"] != *address {
        return Err(Refusal::Address);
    }
    let account_nodes = nodes(&claims["accountProof"]);
    let account = prove(root, &hex(address), &account_nodes)?;
    let storage_root = match account {
        Some(bytes) if bytes == expected_account(claims) => fixed(&claims["storageHash"]),
        None if absent_claims(claims) => Keccak.hash(trie::EMPTY_TRIE),
        _ => return Err(Refusal::AccountFields),
    };
    for record in claims["storageProof"].as_array().expect("storage proofs") {
        let proof_nodes = nodes(&record["proof"]);
        let actual = prove(storage_root, &slot(&record["key"]), &proof_nodes)?;
        let value = quantity(&record["value"]);
        let expected = if value.is_empty() {
            None
        } else {
            Some(rlp::encode_bytes(&value).expect("storage bytes"))
        };
        if actual != expected.as_deref() {
            return Err(Refusal::StorageValue);
        }
    }
    Ok(account.is_some())
}

#[test]
fn recorded_account_and_storage_proofs() {
    let fixture = proof_fixture();
    let root: Digest = fixed(&fixture["header"]["stateRoot"]);
    let entries = fixture["entries"].as_array().expect("accounts");
    for entry in entries {
        assert_eq!(
            fixture_verify(root, &entry["address"], &entry["result"]),
            Ok(!absent_claims(&entry["result"])),
            "{}",
            entry["address"]
        );
    }
}

#[test]
fn upstream_proof_refusals_and_unused_item() {
    let fixture = proof_fixture();
    let root: Digest = fixed(&fixture["header"]["stateRoot"]);
    // Fixture order documented by the upstream tests: WPLS, alternate account,
    // the coinbase, and the deliberately absent address; WPLS slot 3 is nonzero.
    let [wpls, alternate, coinbase, absent, ..] =
        fixture["entries"].as_array().expect("accounts").as_slice()
    else {
        panic!("expected recorded accounts");
    };
    let address = &wpls["address"];
    let claims = &wpls["result"];
    for field in ["balance", "nonce", "codeHash", "storageHash"] {
        let mut altered = claims.clone();
        altered[field] = if field.ends_with("Hash") {
            json!(format!("0x{:064x}", 1))
        } else {
            json!("0x2")
        };
        assert_ne!(altered[field], claims[field]);
        assert_eq!(
            fixture_verify(root, address, &altered),
            Err(Refusal::AccountFields),
            "{field}"
        );
    }
    let mut altered = claims.clone();
    altered["storageProof"][3]["value"] = json!("0x1");
    assert_ne!(
        altered["storageProof"][3]["value"],
        claims["storageProof"][3]["value"]
    );
    assert_eq!(
        fixture_verify(root, address, &altered),
        Err(Refusal::StorageValue)
    );
    let mut altered = claims.clone();
    altered["storageProof"][3]["key"] = claims["storageProof"][0]["key"].clone();
    assert!(fixture_verify(root, address, &altered).is_err());

    let mut wrong_root = root;
    wrong_root[0] ^= 1;
    assert_eq!(
        fixture_verify(wrong_root, address, claims),
        Err(Refusal::Proof)
    );
    assert_eq!(
        fixture_verify(root, &alternate["address"], claims),
        Err(Refusal::Address)
    );
    let mut altered = claims.clone();
    altered["address"] = alternate["address"].clone();
    assert!(fixture_verify(root, &alternate["address"], &altered).is_err());

    let mut altered = claims.clone();
    altered["accountProof"]
        .as_array_mut()
        .expect("proof")
        .pop()
        .expect("nonempty proof");
    assert_eq!(fixture_verify(root, address, &altered), Err(Refusal::Proof));
    let mut altered = claims.clone();
    let proof = altered["accountProof"].as_array_mut().expect("proof");
    let mid = proof.len() / 2;
    let mut broken = hex(&proof[mid]);
    let byte = broken.len() / 2;
    broken[byte] ^= u8::MAX;
    use std::fmt::Write;
    let mut node = String::from("0x");
    for b in broken {
        write!(node, "{b:02x}").expect("write hex");
    }
    proof[mid] = json!(node);
    assert_eq!(fixture_verify(root, address, &altered), Err(Refusal::Proof));
    let mut altered = claims.clone();
    altered["storageProof"][3]["proof"]
        .as_array_mut()
        .expect("proof")
        .truncate(1);
    assert_eq!(fixture_verify(root, address, &altered), Err(Refusal::Proof));

    let mut altered = absent["result"].clone();
    altered["balance"] = json!("0x1");
    assert_eq!(
        fixture_verify(root, &absent["address"], &altered),
        Err(Refusal::AccountFields)
    );
    let mut altered = coinbase["result"].clone();
    altered["accountProof"]
        .as_array_mut()
        .expect("proof")
        .push(json!("0xb800"));
    assert_eq!(
        fixture_verify(root, &coinbase["address"], &altered),
        Ok(true)
    );
}

#[test]
fn production_state_api_matches_recorded_values_and_code() {
    use litepulse_verify::state::{self, Account, Address};
    let fixture = proof_fixture();
    let root: Digest = fixed(&fixture["header"]["stateRoot"]);
    let empty_code = Keccak.hash(&[]);
    for entry in fixture["entries"].as_array().expect("accounts") {
        let address: Address = fixed(&entry["address"]);
        let claims = &entry["result"];
        let sources = nodes(&claims["accountProof"]);
        let proof = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let want = if absent_claims(claims) {
            None
        } else {
            let mut nonce = [0; size_of::<u64>()];
            let digits = quantity(&claims["nonce"]);
            let offset = nonce.len() - digits.len();
            nonce[offset..].copy_from_slice(&digits);
            Some(Account {
                nonce: u64::from_be_bytes(nonce),
                balance: slot(&claims["balance"]),
                storage_root: fixed(&claims["storageHash"]),
                code_hash: fixed(&claims["codeHash"]),
            })
        };
        let account =
            state::verify_account(&Keccak, root, &address, &proof).expect("verified account");
        assert_eq!(account, want);
        if let Some(account) = account {
            if account.code_hash == empty_code {
                assert_eq!(
                    state::verify_code(&Keccak, root, &address, &proof, &[]),
                    Ok(&[][..])
                );
            }
            assert_eq!(
                state::verify_code(&Keccak, root, &address, &proof, b"different code"),
                Err(state::Error::CodeHashMismatch)
            );
            for record in claims["storageProof"].as_array().expect("storage proofs") {
                let sources = nodes(&record["proof"]);
                let proof = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
                let key = state::parse_storage_key(record["key"].as_str().expect("slot key"))
                    .expect("normalized slot");
                assert_eq!(key, slot(&record["key"]));
                assert_eq!(
                    state::verify_storage(&Keccak, account.storage_root, &key, &proof),
                    Ok(slot(&record["value"]))
                );
            }
        } else {
            assert_eq!(
                state::verify_code(&Keccak, root, &address, &proof, &[]),
                Err(state::Error::AbsentAccount)
            );
        }
    }
}

#[test]
fn block_execution_witness_proofs_and_code() {
    use common::block_fixture;
    use litepulse_verify::state::{self, Address};
    use std::collections::BTreeMap;

    let fixture = block_fixture();
    let root: Digest = fixed(&fixture["parent"]["stateRoot"]);
    let parent_number = quantity(&fixture["parent"]["number"])
        .into_iter()
        .fold(0_u64, |number, digit| (number << 8) | u64::from(digit))
        .to_string();
    let witness = &fixture["witness"];
    let mut checked = BTreeMap::new();
    for (key, claims) in witness["accounts"].as_object().expect("recorded accounts") {
        let (number, address) = key.split_once(':').expect("block:address");
        assert_eq!(number, parent_number);
        let address: Address = fixed(&json!(address));
        assert_eq!(address, fixed(&claims["address"]));
        let node_bytes = nodes(&claims["accountProof"]);
        let value = prove(root, &address, &node_bytes).expect("block witness account proof");
        let account = if absent_claims(claims) {
            assert_eq!(value, None, "{key}");
            None
        } else {
            let value = value.expect("present account");
            assert_eq!(value, expected_account(claims), "{key}");
            Some(state::decode_account(value).expect("account value"))
        };
        let duplicate = checked.insert(address, (account, node_bytes));
        assert!(duplicate.is_none());
    }
    for (key, record) in witness["slots"].as_object().expect("recorded slots") {
        let mut parts = key.split(':');
        assert_eq!(parts.next(), Some(parent_number.as_str()));
        let address: Address = fixed(&json!(parts.next().expect("address")));
        let key_slot = slot(&json!(parts.next().expect("slot")));
        assert_eq!(parts.next(), None);
        assert_eq!(key_slot, slot(&record["key"]));
        let (account, _) = checked.get(&address).expect("account proof for slot");
        let storage_root = account
            .map(|account| account.storage_root)
            .unwrap_or_else(|| Keccak.hash(trie::EMPTY_TRIE));
        let bytes = nodes(&record["proof"]);
        let proof: Vec<_> = bytes.iter().map(Vec::as_slice).collect();
        assert_eq!(
            state::verify_storage(&Keccak, storage_root, &key_slot, &proof),
            Ok(slot(&record["value"])),
            "{key}"
        );
    }
    for (key, code) in witness["codes"].as_object().expect("recorded code") {
        let (number, address) = key.split_once(':').expect("block:address");
        assert_eq!(number, parent_number);
        let address: Address = fixed(&json!(address));
        let (_, node_bytes) = checked.get(&address).expect("account proof for code");
        let proof: Vec<_> = node_bytes.iter().map(Vec::as_slice).collect();
        let code = hex(code);
        assert_eq!(
            state::verify_code(&Keccak, root, &address, &proof, &code),
            Ok(code.as_slice()),
            "{key}"
        );
    }
}
