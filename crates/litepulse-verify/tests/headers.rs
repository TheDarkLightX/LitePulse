mod common;

use common::{Keccak, block_fixture, fixed, header_wire, hex, proof_fixture};
use litepulse_verify::{
    header::{Error, Header},
    ordered, rlp,
    trie::{self, Hasher},
};

#[test]
fn recorded_headers_and_body_commitments() {
    let proof = proof_fixture();
    let recorded = &proof["header"];
    let rlp = header_wire(recorded);
    let header = Header::decode(&rlp).expect("proof fixture header");
    assert_eq!(header.state_root(), fixed(&recorded["stateRoot"]));
    assert_eq!(header.check_hash(&Keccak, fixed(&recorded["hash"])), Ok(()));

    let block = block_fixture();
    let recorded = &block["parent"];
    let parent_wire = header_wire(recorded);
    let parent = Header::decode(&parent_wire).expect("recorded parent header");
    assert_eq!(parent.check_hash(&Keccak, fixed(&recorded["hash"])), Ok(()));
    assert_eq!(parent.state_root(), fixed(&recorded["stateRoot"]));
    let block_bytes = hex(&block["block"]);
    let decoded = rlp::decode(&block_bytes).expect("recorded block");
    let wire: Vec<_> = decoded.items().expect("block list").collect();
    let [head, txs, _ommers, withdrawals] = wire.as_slice() else {
        panic!("post-Shanghai block fields");
    };
    let header = Header::decode(head.encoded()).expect("block header");
    assert_eq!(header.check_parent(&Keccak, &parent), Ok(()));
    assert_eq!(
        header.check_parent(&Keccak, &header),
        Err(Error::ParentHashMismatch)
    );
    assert_eq!(
        header.check_hash(&Keccak, parent.hash(&Keccak)),
        Err(Error::HeaderHashMismatch)
    );

    let mut transaction_values: Vec<_> = txs
        .items()
        .expect("transaction list")
        .map(|tx| tx.bytes().unwrap_or_else(|| tx.encoded()))
        .collect();
    assert!(transaction_values.len() >= 2);
    assert_eq!(
        header.check_transactions(&Keccak, &transaction_values),
        Ok(())
    );
    transaction_values.swap(0, 1);
    assert_eq!(
        header.check_transactions(&Keccak, &transaction_values),
        Err(Error::TransactionsRootMismatch)
    );
    let withdrawal_values: Vec<_> = withdrawals
        .items()
        .expect("withdrawals list")
        .map(rlp::Item::encoded)
        .collect();
    assert_eq!(
        header.check_withdrawals(&Keccak, Some(&withdrawal_values)),
        Ok(())
    );
    assert_eq!(
        header.check_withdrawals(&Keccak, None),
        Err(Error::WithdrawalsPresence)
    );
    assert_eq!(
        header.check_receipts(&Keccak, &[]),
        Err(Error::ReceiptsRootMismatch)
    );
}

#[test]
fn ordered_empty_and_singleton_known_wire() {
    assert_eq!(
        ordered::root(&Keccak, &[]),
        Ok(Keccak.hash(trie::EMPTY_TRIE))
    );
    // Key RLP(0) is 80, which becomes the leaf path [8, 0] and compact 2080.
    // RLP([2080, 01]) is c482208001.
    assert_eq!(
        ordered::root(&Keccak, &[&[1]]),
        Ok(Keccak.hash(&[0xc4, 0x82, 0x20, 0x80, 0x01]))
    );
}

#[test]
fn every_prefix_through_the_two_byte_index_boundary() {
    // Index 256 is the first two-byte index, so its prefix has 257 values.
    const LAST_INDEX: usize = 1 << u8::BITS;
    let values: Vec<_> = (0..=LAST_INDEX)
        .map(|index| {
            let byte = index.to_le_bytes()[0];
            let len = if index.is_multiple_of(2) {
                1
            } else {
                trie::HASH_BYTES
            };
            vec![byte; len]
        })
        .collect();
    let values: Vec<_> = values.iter().map(Vec::as_slice).collect();
    let vectors: Vec<_> = include_str!("data/ordered-prefix-roots.txt")
        .lines()
        .collect();
    assert_eq!(vectors.len(), values.len() + 1);
    for (n, line) in vectors.into_iter().enumerate() {
        let (count, digest) = line.split_once(' ').expect("count and digest");
        assert_eq!(count.parse(), Ok(n));
        let expected = fixed(&serde_json::json!(format!("0x{digest}")));
        assert_eq!(
            ordered::root(&Keccak, &values[..n]),
            Ok(expected),
            "length {n}"
        );
    }
}

#[test]
fn receipt_commitment_uses_the_receipt_field() {
    use std::fmt::Write;
    let recorded = proof_fixture();
    let mut fields = recorded["header"].clone();
    let root = Keccak.hash(trie::EMPTY_TRIE);
    let mut hex_root = String::from("0x");
    for byte in root {
        write!(hex_root, "{byte:02x}").expect("hex");
    }
    fields["receiptsRoot"] = serde_json::json!(hex_root);
    let wire = header_wire(&fields);
    let header = Header::decode(&wire).expect("synthetic header");
    assert_eq!(header.check_receipts(&Keccak, &[]), Ok(()));
    assert_eq!(
        header.check_receipts(&Keccak, &[&[0x01]]),
        Err(Error::ReceiptsRootMismatch)
    );
}
