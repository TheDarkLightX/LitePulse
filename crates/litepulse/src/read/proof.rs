//! Check singleton SNAP ranges before admitting state through the kernel.

use std::{collections::HashMap, fmt};

use super::Keccak;
use litepulse_verify::{
    consensus::{self, TrustedRoot, Verified},
    hex_prefix::{self, Nibbles},
    rlp,
    state::{self, Account, Address, Word},
    trie::{self, Digest, Hasher, NodeStore, Walk},
};
use litepulse_wire::{
    messages::{Slot, Snap},
    rlp::ListItem,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    WrongResponse,
    RangeShape,
    ValueMismatch,
    MissingStorageResponse,
    Kernel(consensus::Error),
    Trie(trie::Error),
    Rlp(rlp::Error),
    State(state::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongResponse => formatter.write_str("unexpected SNAP response"),
            Self::RangeShape => formatter.write_str("unexpected keys in singleton SNAP range"),
            Self::ValueMismatch => formatter.write_str("SNAP value disagrees with the trie proof"),
            Self::MissingStorageResponse => formatter.write_str("missing SNAP storage response"),
            Self::Kernel(error) => write!(formatter, "kernel refused state proof: {error:?}"),
            Self::Trie(error) => write!(formatter, "invalid SNAP trie proof: {error:?}"),
            Self::Rlp(error) => write!(formatter, "invalid SNAP RLP: {error:?}"),
            Self::State(error) => write!(formatter, "invalid SNAP state value: {error:?}"),
        }
    }
}

impl std::error::Error for Error {}

pub(super) fn account<H: Hasher>(
    root: &TrustedRoot<H>,
    address: &Address,
    response: &Snap<'_>,
) -> Result<Verified<Option<Account>>, Error> {
    let Snap::AccountRange {
        accounts, proof, ..
    } = response
    else {
        return Err(Error::WrongResponse);
    };
    let row = match accounts.as_slice() {
        [] => None,
        [row] => Some((row.hash, full_account(row.body.raw())?)),
        _ => return Err(Error::RangeShape),
    };
    let key = state::secure_account_key(&Keccak, address);
    let row = row.as_ref().map(|(hash, value)| (*hash, value.as_slice()));
    range_proof(root.digest(), &key, row, proof)?
        .check(|nodes| root.verify_account(address, nodes).map_err(Error::Kernel))
}

pub(super) fn storage<H: Hasher>(
    root: &TrustedRoot<H>,
    account: &Verified<Option<Account>>,
    slot: &Word,
    response: Option<&Snap<'_>>,
) -> Result<Verified<Word>, Error> {
    if account.root() != root.digest() {
        return Err(Error::Kernel(consensus::Error::DifferentRoot));
    }
    let (row, proof) = match response {
        Some(Snap::StorageRanges { slots, proof, .. }) => (storage_row(slots)?, proof.as_slice()),
        Some(_) => return Err(Error::WrongResponse),
        None => (None, &[][..]),
    };
    let Some(account_value) = account.value() else {
        if row.is_some() || !proof.is_empty() {
            return Err(Error::ValueMismatch);
        }
        return root
            .verify_storage(account, slot, &[])
            .map_err(Error::Kernel);
    };
    let storage_root = account_value.storage_root;
    if response.is_none() && storage_root != Keccak.hash(trie::EMPTY_TRIE) {
        return Err(Error::MissingStorageResponse);
    }
    let key = state::secure_storage_key(&Keccak, slot);
    range_proof(storage_root, &key, row, proof)?.check(|nodes| {
        root.verify_storage(account, slot, nodes)
            .map_err(Error::Kernel)
    })
}

pub(super) fn code<'a, H: Hasher>(
    root: &TrustedRoot<H>,
    account: &Verified<Option<Account>>,
    bytes: &'a [u8],
) -> Result<Verified<&'a [u8]>, Error> {
    root.verify_code(account, bytes).map_err(Error::Kernel)
}

fn storage_row<'a>(slots: &[Vec<Slot<'a>>]) -> Result<Option<(Digest, &'a [u8])>, Error> {
    match slots {
        [] => Ok(None),
        [entries] => match entries.as_slice() {
            [] => Ok(None),
            [entry] => {
                state::decode_storage(entry.body).map_err(Error::State)?;
                Ok(Some((entry.hash, entry.body)))
            }
            _ => Err(Error::RangeShape),
        },
        _ => Err(Error::RangeShape),
    }
}

fn full_account(slim: &[u8]) -> Result<Vec<u8>, Error> {
    let account = state::decode_slim_account(&Keccak, slim).map_err(Error::State)?;
    let nonce = account.nonce.to_be_bytes();
    let field = |bytes: &[u8]| rlp::encode_bytes(bytes).map_err(Error::Rlp);
    let nonce = field(without_leading_zeroes(&nonce))?;
    let balance = field(without_leading_zeroes(&account.balance))?;
    let storage_root = field(&account.storage_root)?;
    let code_hash = field(&account.code_hash)?;
    rlp::encode_list(&[
        rlp_item(&nonce)?,
        rlp_item(&balance)?,
        rlp_item(&storage_root)?,
        rlp_item(&code_hash)?,
    ])
    .map_err(Error::Rlp)
}

fn without_leading_zeroes(bytes: &[u8]) -> &[u8] {
    bytes
        .iter()
        .position(|&byte| byte != 0)
        .and_then(|index| bytes.get(index..))
        .unwrap_or_default()
}

fn rlp_item(bytes: &[u8]) -> Result<rlp::Item<'_>, Error> {
    rlp::decode(bytes).map_err(Error::Rlp)
}

enum Proof<'a> {
    Ordered(Vec<&'a [u8]>),
    Singleton(Vec<u8>),
}

impl Proof<'_> {
    fn check<T>(self, verify: impl FnOnce(&[&[u8]]) -> Result<T, Error>) -> Result<T, Error> {
        match self {
            Self::Ordered(nodes) => verify(&nodes),
            Self::Singleton(node) => verify(&[node.as_slice()]),
        }
    }
}

fn range_proof<'a>(
    root: Digest,
    key: &Digest,
    row: Option<(Digest, &[u8])>,
    wire: &[ListItem<'a>],
) -> Result<Proof<'a>, Error> {
    if row.is_some_and(|(hash, _)| hash < *key) {
        return Err(Error::RangeShape);
    }
    if wire.is_empty() {
        if let Some((hash, bytes)) = row {
            // One row without nodes suffices only for a complete singleton trie.
            let leaf = leaf_node(path(&hash)?, bytes)?;
            if Keccak.hash(&leaf) == root {
                return Ok(Proof::Singleton(leaf));
            }
        } else if root == Keccak.hash(trie::EMPTY_TRIE) {
            return Ok(Proof::Ordered(Vec::new()));
        }
        return Err(missing(root));
    }

    let mut nodes = NodeStore::new(&Keccak);
    let mut encodings = HashMap::new();
    encodings
        .try_reserve(wire.len())
        .map_err(|_| Error::Trie(trie::Error::Allocation))?;
    for &node in wire {
        let bytes = node.raw();
        let hash = nodes.admit_unaddressed(bytes).map_err(Error::Trie)?;
        encodings.insert(hash, bytes);
    }

    let wanted = path(key)?;
    let mut ordered = Vec::new();
    // Each branch or extension consumes a nibble, then the final node ends the walk.
    ordered
        .try_reserve_exact(wanted.len() + 1)
        .map_err(|_| Error::Trie(trie::Error::Allocation))?;
    let result = nodes
        .walk_observed(root, wanted, |_, hash, _| {
            if let Some(bytes) = hash.and_then(|hash| encodings.get(&hash)) {
                ordered.push(*bytes);
            }
        })
        .map_err(Error::Trie)?;
    let value = reached_value(result)?;
    match row {
        None if value.is_none() => {}
        Some((hash, bytes)) if hash == *key && value == Some(bytes) => {}
        Some((hash, bytes)) if hash > *key && value.is_none() => {
            // A higher boundary row is useful only when proven in the same trie.
            let boundary = nodes.walk(root, path(&hash)?).map_err(Error::Trie)?;
            if reached_value(boundary)? != Some(bytes) {
                return Err(Error::ValueMismatch);
            }
        }
        _ => return Err(Error::ValueMismatch),
    }
    Ok(Proof::Ordered(ordered))
}

fn leaf_node(key: Nibbles<'_>, value: &[u8]) -> Result<Vec<u8>, Error> {
    let key = hex_prefix::encode(key, true)
        .map_err(|error| Error::Trie(trie::Error::HexPrefix(error)))?;
    let key = rlp::encode_bytes(&key).map_err(Error::Rlp)?;
    let value = rlp::encode_bytes(value).map_err(Error::Rlp)?;
    rlp::encode_list(&[rlp_item(&key)?, rlp_item(&value)?]).map_err(Error::Rlp)
}

fn path(key: &Digest) -> Result<Nibbles<'_>, Error> {
    Nibbles::from_bytes(key).map_err(|error| Error::Trie(trie::Error::HexPrefix(error)))
}

fn missing(hash: Digest) -> Error {
    Error::Trie(trie::Error::MissingProofNode { hash })
}

fn reached_value<'a>(result: Walk<'a, '_>) -> Result<Option<&'a [u8]>, Error> {
    match result {
        Walk::Found(bytes) => Ok(Some(bytes)),
        Walk::Absent => Ok(None),
        Walk::Missing { hash, .. } => Err(missing(hash)),
    }
}

#[cfg(test)]
pub(crate) fn fixture_singleton_leaf(address: Address, slim: &[u8]) -> Vec<u8> {
    let key = state::secure_account_key(&Keccak, &address);
    let full = full_account(slim).unwrap();
    leaf_node(path(&key).unwrap(), &full).unwrap()
}

#[cfg(test)]
pub(crate) fn fixture_singleton_root(address: Address, slim: &[u8]) -> Digest {
    Keccak.hash(&fixture_singleton_leaf(address, slim))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(encoded: &[u8]) -> ListItem<'_> {
        ListItem::decode(encoded).unwrap()
    }

    fn branch(children: &[(usize, Digest)]) -> Vec<u8> {
        // A hexary branch has sixteen child fields and one terminal value field.
        let empty = rlp_item(trie::EMPTY_TRIE).unwrap();
        let mut fields = [empty; 17];
        let pointers: Vec<_> = children
            .iter()
            .map(|(_, digest)| rlp::encode_bytes(digest).unwrap())
            .collect();
        for ((index, _), pointer) in children.iter().zip(&pointers) {
            fields[*index] = rlp_item(pointer).unwrap();
        }
        rlp::encode_list(&fields).unwrap()
    }

    #[test]
    fn orders_hashed_nodes_for_the_kernel_and_checks_a_higher_boundary() {
        let first_key = [0x11; 32];
        let last_key = [0x88; 32];
        let absent_key = [0x44; 32];
        let value = &[7];
        let first = leaf_node(path(&first_key).unwrap().advance(1).unwrap(), value).unwrap();
        let last = leaf_node(path(&last_key).unwrap().advance(1).unwrap(), value).unwrap();
        let root_node = branch(&[(1, Keccak.hash(&first)), (8, Keccak.hash(&last))]);
        let root = Keccak.hash(&root_node);

        for proof in [
            [item(&root_node), item(&first), item(&last)],
            [item(&last), item(&first), item(&root_node)],
        ] {
            let result = range_proof(root, &first_key, Some((first_key, value)), &proof).unwrap();
            result
                .check(|nodes| {
                    assert_eq!(nodes, [root_node.as_slice(), first.as_slice()]);
                    assert_eq!(
                        trie::verify(&Keccak, root, path(&first_key)?, nodes),
                        Ok(Some(value.as_slice()))
                    );
                    Ok(())
                })
                .unwrap();
            let result = range_proof(root, &absent_key, Some((last_key, value)), &proof).unwrap();
            result
                .check(|nodes| {
                    assert_eq!(nodes, [root_node.as_slice()]);
                    assert_eq!(
                        trie::verify(&Keccak, root, path(&absent_key)?, nodes),
                        Ok(None)
                    );
                    Ok(())
                })
                .unwrap();
            for row in [
                None,
                Some((first_key, &[9][..])),
                Some((last_key, value.as_slice())),
            ] {
                assert!(matches!(
                    range_proof(root, &first_key, row, &proof),
                    Err(Error::ValueMismatch)
                ));
            }
            assert!(matches!(
                range_proof(root, &absent_key, Some((last_key, &[9])), &proof),
                Err(Error::ValueMismatch)
            ));
            assert!(matches!(
                range_proof(root, &absent_key, Some((first_key, value)), &proof),
                Err(Error::RangeShape)
            ));
        }
        assert!(matches!(
            range_proof(root, &first_key, Some((first_key, value)), &[item(&root_node)]),
            Err(Error::Trie(trie::Error::MissingProofNode { hash })) if hash == Keccak.hash(&first)
        ));
        assert!(matches!(
            range_proof(root, &absent_key, Some((last_key, value)), &[item(&root_node)]),
            Err(Error::Trie(trie::Error::MissingProofNode { hash })) if hash == Keccak.hash(&last)
        ));
    }

    #[test]
    fn reconstructs_only_a_complete_singleton_or_a_known_empty_trie() {
        let address = [0x42; state::ADDRESS_BYTES];
        let key = state::secure_account_key(&Keccak, &address);
        // RLP for [nonce=0, balance=7, default storage root, default code hash].
        let full = full_account(&[0xc4, 0x80, 0x07, 0x80, 0x80]).unwrap();
        let expected = Account {
            nonce: 0,
            balance: state::parse_storage_key("0x07").unwrap(),
            storage_root: Keccak.hash(trie::EMPTY_TRIE),
            code_hash: Keccak.hash(&[]),
        };
        assert_eq!(state::decode_account(&full), Ok(expected));
        let leaf = leaf_node(path(&key).unwrap(), &full).unwrap();
        let root = Keccak.hash(&leaf);
        let result = range_proof(root, &key, Some((key, &full)), &[]).unwrap();
        result
            .check(|nodes| {
                assert_eq!(
                    state::verify_account(&Keccak, root, &address, nodes),
                    Ok(Some(expected))
                );
                Ok(())
            })
            .unwrap();
        let absent_key = [0; 32];
        let result = range_proof(root, &absent_key, Some((key, &full)), &[]).unwrap();
        result
            .check(|nodes| {
                assert_eq!(
                    trie::verify(&Keccak, root, path(&absent_key)?, nodes),
                    Ok(None)
                );
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            range_proof(root, &key, None, &[]),
            Err(Error::Trie(trie::Error::MissingProofNode { .. }))
        ));
        assert!(matches!(
            range_proof(root, &key, Some((key, &[9])), &[]),
            Err(Error::Trie(trie::Error::MissingProofNode { .. }))
        ));
        assert!(
            matches!(range_proof(expected.storage_root, &key, None, &[]), Ok(Proof::Ordered(nodes)) if nodes.is_empty())
        );
    }

    #[test]
    fn decodes_wire_storage_and_rejects_invalid_singleton_shape() {
        let slot = [1; state::WORD_BYTES];
        let key = state::secure_storage_key(&Keccak, &slot);
        let value = &[7];
        let leaf = leaf_node(path(&key).unwrap(), value).unwrap();
        let root = Keccak.hash(&leaf);
        let row = Slot {
            hash: key,
            body: value,
        };
        let wire = Snap::StorageRanges {
            id: 1,
            slots: vec![vec![row]],
            proof: vec![],
        }
        .encode();
        let Snap::StorageRanges { slots, proof, .. } =
            Snap::decode(Snap::STORAGE_RANGES, &wire).unwrap()
        else {
            panic!("expected the encoded storage response");
        };
        let result = range_proof(root, &key, storage_row(&slots).unwrap(), &proof).unwrap();
        result
            .check(|nodes| {
                assert_eq!(
                    state::verify_storage(&Keccak, root, &slot, nodes),
                    state::parse_storage_key("0x07")
                );
                Ok(())
            })
            .unwrap();
        assert_eq!(storage_row(&[]), Ok(None));
        assert_eq!(storage_row(&[vec![]]), Ok(None));
        assert_eq!(storage_row(&[vec![row, row]]), Err(Error::RangeShape));
        assert_eq!(storage_row(&[vec![], vec![]]), Err(Error::RangeShape));
        assert!(matches!(
            storage_row(&[vec![Slot { body: &[0], ..row }]]),
            Err(Error::State(state::Error::IntegerLeadingZero))
        ));
    }
}
