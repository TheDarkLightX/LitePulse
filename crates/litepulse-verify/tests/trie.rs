mod common;

use common::Keccak;
use litepulse_verify::{
    hex_prefix::Nibbles,
    rlp,
    trie::{self, Digest, Error, Hasher, NodeStore, Walk},
};

#[test]
fn inline_leaf_branch_value_and_empty_root() {
    let empty = rlp::decode(trie::EMPTY_TRIE).expect("empty string");
    let leaf = rlp::decode(&[0xc2, 0x20, 0x01]).expect("empty-path leaf with value 1");
    let value = rlp::decode(&[0x02]).expect("branch value 2");
    // One field per nibble, then the branch value for the empty suffix.
    const RADIX: usize = 16;
    let mut fields = [empty; RADIX + 1];
    fields[2] = leaf;
    fields[RADIX] = value;
    let wire = rlp::encode_list(&fields).expect("branch");
    let root = Keccak.hash(&wire);
    let proof = [wire.as_slice()];
    let key = Nibbles::from_nibbles(&[2]).expect("nibble 2");
    assert_eq!(trie::verify(&Keccak, root, key, &proof), Ok(Some(&[1][..])));
    let absent = Nibbles::from_nibbles(&[3]).expect("nibble 3");
    assert_eq!(trie::verify(&Keccak, root, absent, &proof), Ok(None));
    let empty_key = Nibbles::from_nibbles(&[]).expect("empty key");
    assert_eq!(
        trie::verify(&Keccak, root, empty_key, &proof),
        Ok(Some(&[2][..]))
    );
    let empty_root = Keccak.hash(trie::EMPTY_TRIE);
    assert_eq!(trie::verify(&Keccak, empty_root, key, &[]), Ok(None));
    assert_eq!(
        trie::verify(&Keccak, empty_root, key, &[trie::EMPTY_TRIE]),
        Ok(None)
    );
}

#[test]
fn store_refusal_preserves_entries_and_missing_prefix() {
    let leaf = [0xc2, 0x20, 0x01];
    let root = Keccak.hash(&leaf);
    let key = Nibbles::from_nibbles(&[]).expect("empty key");
    let mut store = NodeStore::new(&Keccak);
    assert_eq!(
        store.walk(root, key),
        Ok(Walk::Missing {
            path: key,
            hash: root
        })
    );
    assert_eq!(
        store.admit(root, trie::EMPTY_TRIE),
        Err(Error::HashMismatch { expected: root })
    );
    assert_eq!(
        store.walk(root, key),
        Ok(Walk::Missing {
            path: key,
            hash: root
        })
    );
    assert_eq!(store.admit(root, &leaf), Ok(()));
    assert_eq!(store.admit(root, &leaf), Ok(()));
    assert_eq!(store.walk(root, key), Ok(Walk::Found(&[1])));

    // A deliberately non-cryptographic adapter isolates key collision handling.
    struct SingleBucket;
    impl Hasher for SingleBucket {
        fn hash(&self, _: &[u8]) -> Digest {
            Digest::default()
        }
    }
    let mut store = NodeStore::new(&SingleBucket);
    let root = Digest::default();
    assert_eq!(store.admit(root, &leaf), Ok(()));
    assert_eq!(
        store.admit(root, trie::EMPTY_TRIE),
        Err(Error::ConflictingNode { hash: root })
    );
    assert_eq!(store.walk(root, key), Ok(Walk::Found(&[1])));
}

#[test]
fn extension_must_advance_and_hash_child_must_meet_inline_boundary() {
    let key = Nibbles::from_nibbles(&[1]).expect("nibble 1");
    let leaf = [0xc2, 0x20, 0x01];
    let child_hash = Keccak.hash(&leaf);
    let hash_wire = rlp::encode_bytes(&child_hash).expect("hash field");
    let child = rlp::decode(&hash_wire).expect("hash item");
    let empty_prefix = rlp::decode(&[0x00]).expect("empty extension path");
    let empty_extension = rlp::encode_list(&[empty_prefix, child]).expect("extension encoding");
    let root = Keccak.hash(&empty_extension);
    assert_eq!(
        trie::verify(&Keccak, root, key, &[&empty_extension, &leaf]),
        Err(Error::EmptyExtension)
    );

    let one_nibble = rlp::decode(&[0x11]).expect("one-nibble extension path");
    let hashed_short = rlp::encode_list(&[one_nibble, child]).expect("extension encoding");
    let root = Keccak.hash(&hashed_short);
    assert_eq!(
        trie::verify(&Keccak, root, key, &[&hashed_short, &leaf]),
        Err(Error::InvalidReference)
    );
}

#[test]
fn hashed_continuation_distinguishes_missing_absence_and_foreign_nodes() {
    // A digest-sized value forces the leaf over the inline threshold.
    let key = Nibbles::from_nibbles(&[1]).unwrap();
    let wrong_key = Nibbles::from_nibbles(&[2]).unwrap();
    let value = [7; size_of::<Digest>()];
    let path = rlp::decode(&[0x20]).unwrap();
    let value_wire = rlp::encode_bytes(&value).unwrap();
    let leaf = rlp::encode_list(&[path, rlp::decode(&value_wire).unwrap()]).unwrap();
    let child_hash = Keccak.hash(&leaf);
    let child_wire = rlp::encode_bytes(&child_hash).unwrap();
    let extension = rlp::encode_list(&[
        rlp::decode(&[0x11]).unwrap(),
        rlp::decode(&child_wire).unwrap(),
    ])
    .unwrap();
    let root = Keccak.hash(&extension);
    let mut unrelated = leaf.clone();
    *unrelated.last_mut().unwrap() ^= 1;

    assert_eq!(
        trie::verify(&Keccak, root, wrong_key, &[&extension]),
        Ok(None)
    );
    assert_eq!(
        trie::verify(&Keccak, root, key, &[&extension]),
        Err(Error::MissingProofNode { hash: child_hash })
    );
    assert_eq!(
        trie::verify(&Keccak, root, key, &[&extension, &unrelated]),
        Err(Error::HashMismatch {
            expected: child_hash
        })
    );
    assert_eq!(
        trie::verify(&Keccak, root, key, &[&extension, &leaf]),
        Ok(Some(value.as_slice()))
    );
}
