//! Commitments for complete index-keyed or secure-keyed tries.

use crate::{
    hex_prefix::{self, Nibbles, RADIX},
    rlp,
    trie::{self, Digest, Hasher},
};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Rlp(rlp::Error),
    Path(hex_prefix::Error),
    Allocation,
    InvalidIndexPath,
    KeyOrder,
}

fn path(key: &impl AsRef<[u8]>) -> Result<Nibbles<'_>, Error> {
    Nibbles::from_bytes(key.as_ref()).map_err(Error::Path)
}

/// Commit to opaque protocol values keyed by RLP-encoded zero-based indices.
/// Typed transactions and receipts use their type byte and payload as the value.
/// The encodings of legacy transactions and withdrawals are their raw RLP lists.
pub fn root(hash: &impl Hasher, values: &[&[u8]]) -> Result<Digest, Error> {
    if values.is_empty() {
        return Ok(hash.hash(trie::EMPTY_TRIE));
    }
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(values.len())
        .map_err(|_| Error::Allocation)?;
    for (index, &value) in values.iter().enumerate() {
        let bytes = index.to_be_bytes();
        let offset = bytes
            .iter()
            .position(|&byte| byte != 0)
            .unwrap_or(bytes.len());
        let significant = bytes.get(offset..).ok_or(Error::InvalidIndexPath)?;
        let key = rlp::encode_bytes(significant).map_err(Error::Rlp)?;
        entries.push((key, value));
    }
    // RLP(0) sorts after the bare single-byte positive indices. Sorting by the
    // encoded bytes gives nibble order across every index-width transition.
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    encode_subtree(hash, &entries, 0).map(|wire| hash.hash(&wire))
}

/// Commit to a complete trie whose keys are already hashed and strictly ascending.
pub fn secure_root(hash: &impl Hasher, entries: &[(Digest, &[u8])]) -> Result<Digest, Error> {
    if entries.is_empty() {
        return Ok(hash.hash(trie::EMPTY_TRIE));
    }
    if entries
        .iter()
        .zip(entries.iter().skip(1))
        .any(|(left, right)| left.0 >= right.0)
    {
        return Err(Error::KeyOrder);
    }
    encode_subtree(hash, entries, 0).map(|wire| hash.hash(&wire))
}

fn encode_subtree(
    hash: &impl Hasher,
    entries: &[(impl AsRef<[u8]>, &[u8])],
    depth: usize,
) -> Result<Vec<u8>, Error> {
    let first = entries.first().ok_or(Error::InvalidIndexPath)?;
    let tail = path(&first.0)?
        .advance(depth)
        .ok_or(Error::InvalidIndexPath)?;
    if let [(_, value)] = entries {
        let value = rlp::encode_bytes(value).map_err(Error::Rlp)?;
        return encode_short(tail, true, &value);
    }

    let last = entries.last().ok_or(Error::InvalidIndexPath)?;
    let last_tail = path(&last.0)?
        .advance(depth)
        .ok_or(Error::InvalidIndexPath)?;
    let common = tail
        .iter()
        .zip(last_tail.iter())
        .take_while(|(a, b)| a == b)
        .count();
    if common != 0 {
        let next_depth = depth.checked_add(common).ok_or(Error::InvalidIndexPath)?;
        // Each call consumes at least one nibble of the fixed-width digest or
        // RLP index, both bounded by the caller.
        let child = encode_subtree(hash, entries, next_depth)?;
        let reference = child_reference(hash, child)?;
        let prefix = tail.prefix(common).ok_or(Error::InvalidIndexPath)?;
        return encode_short(prefix, false, &reference);
    }

    let mut ungrouped = entries;
    let mut children: [Vec<u8>; RADIX] = core::array::from_fn(|_| Vec::new());
    let next_depth = depth.checked_add(1).ok_or(Error::InvalidIndexPath)?;
    for (digit, encoding) in children.iter_mut().enumerate() {
        let length = ungrouped
            .iter()
            .take_while(|(key, _)| {
                path(key)
                    .ok()
                    .and_then(|path| path.get(depth))
                    .map(usize::from)
                    == Some(digit)
            })
            .count();
        let (bucket, rest) = ungrouped
            .split_at_checked(length)
            .ok_or(Error::InvalidIndexPath)?;
        if !bucket.is_empty() {
            *encoding = child_reference(hash, encode_subtree(hash, bucket, next_depth)?)?;
        }
        ungrouped = rest;
    }
    // Both key encodings are prefix-free, so branch value slots are empty.
    if !ungrouped.is_empty() {
        return Err(Error::InvalidIndexPath);
    }
    let children = children.iter().map(|wire| {
        if wire.is_empty() {
            trie::EMPTY_TRIE
        } else {
            wire.as_slice()
        }
    });
    rlp::encode_encoded_list(children.chain(core::iter::once(trie::EMPTY_TRIE))).map_err(Error::Rlp)
}

fn encode_short(path: Nibbles<'_>, leaf: bool, second: &[u8]) -> Result<Vec<u8>, Error> {
    let compact = hex_prefix::encode(path, leaf).map_err(Error::Path)?;
    let path_wire = rlp::encode_bytes(&compact).map_err(Error::Rlp)?;
    rlp::encode_encoded_list([path_wire.as_slice(), second].into_iter()).map_err(Error::Rlp)
}

fn child_reference(hash: &impl Hasher, bytes: Vec<u8>) -> Result<Vec<u8>, Error> {
    if bytes.len() < trie::HASH_BYTES {
        Ok(bytes)
    } else {
        rlp::encode_bytes(&hash.hash(&bytes)).map_err(Error::Rlp)
    }
}
