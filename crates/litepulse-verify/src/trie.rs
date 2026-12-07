//! Verification of Ethereum Merkle Patricia trie paths (Yellow Paper, Appendix D).

use alloc::vec::Vec;
use litepulse_proof_core::path::{DIGEST_BYTES, descends, same_digest};

use crate::{
    hex_prefix::{self, Nibbles, RADIX},
    rlp::{self, Item},
};

/// Width of an Ethereum Keccak-256 commitment and the inline-child threshold.
pub const HASH_BYTES: usize = DIGEST_BYTES;
pub type Digest = [u8; HASH_BYTES];

/// The hash adapter is expected to be total and deterministic.
pub trait Hasher {
    fn hash(&self, bytes: &[u8]) -> Digest;
}

/// Canonical RLP encoding of an empty byte string, used as the empty trie preimage.
pub const EMPTY_TRIE: &[u8] = &[0x80];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Rlp(rlp::Error),
    HexPrefix(hex_prefix::Error),
    Arity,
    ExpectedBytes,
    InvalidReference,
    EmptyExtension,
    HashMismatch { expected: Digest },
    MissingProofNode { hash: Digest },
    PathOverflow,
    ConflictingNode { hash: Digest },
    Allocation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reference<'a> {
    Hash(Digest),
    Inline(Item<'a>),
}

enum Step<'a, 'k> {
    Done(Option<&'a [u8]>),
    Leaf(Option<&'a [u8]>),
    Next(Reference<'a>, Nibbles<'k>),
}

/// A lookup in previously admitted nodes. A missing result borrows the key prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Walk<'a, 'k> {
    Found(&'a [u8]),
    Absent,
    Missing { path: Nibbles<'k>, hash: Digest },
}

/// Verify a root-to-leaf proof over a packed or expanded nibble key.
///
/// Supply the root node first, then each hashed descendant in traversal order.
/// An embedded child is read directly from its parent. Items after the answer
/// are ignored. An empty proof proves absence only for the empty-trie root.
/// The returned bytes borrow the proof. The caller supplies the root's authority.
pub fn verify<'a>(
    hash: &impl Hasher,
    root: Digest,
    key: Nibbles<'_>,
    proof: &[&'a [u8]],
) -> Result<Option<&'a [u8]>, Error> {
    let mut nodes = proof.iter().copied();
    match traverse(
        hash,
        root,
        key,
        |expected| {
            let Some(bytes) = nodes.next() else {
                return Ok(None);
            };
            if same_digest(&hash.hash(bytes), &expected) {
                Ok(Some(bytes))
            } else {
                Err(Error::HashMismatch { expected })
            }
        },
        |_, _, _| {},
    )? {
        Walk::Found(value) => Ok(Some(value)),
        Walk::Absent => Ok(None),
        Walk::Missing { hash, .. } => Err(Error::MissingProofNode { hash }),
    }
}

/// A sorted table of node encodings borrowed from its caller. Each entry is
/// admitted only under its claimed digest. The same hash instance is used for
/// every admission and walk, so it must remain deterministic for the store's life.
pub struct NodeStore<'a, 'h, H> {
    entries: Vec<(Digest, &'a [u8])>,
    hash: &'h H,
}

impl<'a, 'h, H: Hasher> NodeStore<'a, 'h, H> {
    pub fn new(hash: &'h H) -> Self {
        Self {
            entries: Vec::new(),
            hash,
        }
    }

    /// Idempotent for identical bytes. Conflicting bytes and hash mismatches
    /// leave the existing entry untouched even with a collision-prone hash.
    pub fn admit(&mut self, digest: Digest, bytes: &'a [u8]) -> Result<(), Error> {
        if !same_digest(&self.hash.hash(bytes), &digest) {
            return Err(Error::HashMismatch { expected: digest });
        }
        self.insert(digest, bytes)
    }

    /// Index an unaddressed wire blob by its computed digest. A later walk
    /// still requires that digest to be reachable from the supplied root.
    pub fn admit_unaddressed(&mut self, bytes: &'a [u8]) -> Result<Digest, Error> {
        let digest = self.hash.hash(bytes);
        self.insert(digest, bytes)?;
        Ok(digest)
    }

    fn insert(&mut self, digest: Digest, bytes: &'a [u8]) -> Result<(), Error> {
        match self.entries.binary_search_by_key(&digest, |entry| entry.0) {
            Ok(index) => match self.entries.get(index) {
                Some((_, previous)) if *previous == bytes => Ok(()),
                _ => Err(Error::ConflictingNode { hash: digest }),
            },
            Err(index) => {
                self.entries.try_reserve(1).map_err(|_| Error::Allocation)?;
                // A binary-search insertion point is at most the table's length.
                self.entries.insert(index, (digest, bytes));
                Ok(())
            }
        }
    }

    /// Walk from `root`. A miss gives the exact next prefix and digest to fetch.
    pub fn walk<'k>(&self, root: Digest, key: Nibbles<'k>) -> Result<Walk<'a, 'k>, Error> {
        self.walk_observed(root, key, |_, _, _| {})
    }

    /// Walk and observe reached nodes, including inline children. Each observation
    /// gives the starting nibble depth, the digest for a hashed node, and the
    /// leaf flag. The empty trie contains no visits.
    pub fn walk_observed<'k>(
        &self,
        root: Digest,
        key: Nibbles<'k>,
        observe: impl FnMut(usize, Option<Digest>, bool),
    ) -> Result<Walk<'a, 'k>, Error> {
        traverse(
            self.hash,
            root,
            key,
            |digest| {
                let found = self
                    .entries
                    .binary_search_by_key(&digest, |entry| entry.0)
                    .ok()
                    .and_then(|index| self.entries.get(index))
                    .map(|entry| entry.1);
                Ok(found)
            },
            observe,
        )
    }
}

fn traverse<'a, 'k>(
    hash: &impl Hasher,
    root: Digest,
    key: Nibbles<'k>,
    mut read: impl FnMut(Digest) -> Result<Option<&'a [u8]>, Error>,
    mut observe: impl FnMut(usize, Option<Digest>, bool),
) -> Result<Walk<'a, 'k>, Error> {
    let mut reference = Reference::Hash(root);
    let mut remaining = key;
    let mut at_root = true;
    loop {
        let (item, digest) = match reference {
            Reference::Inline(item) => (item, None),
            Reference::Hash(digest) => {
                let Some(bytes) = read(digest)? else {
                    if at_root && root == hash.hash(EMPTY_TRIE) {
                        return Ok(Walk::Absent);
                    }
                    let depth = key
                        .len()
                        .checked_sub(remaining.len())
                        .ok_or(Error::PathOverflow)?;
                    let path = key.prefix(depth).ok_or(Error::PathOverflow)?;
                    return Ok(Walk::Missing { path, hash: digest });
                };
                if at_root && bytes == EMPTY_TRIE {
                    return Ok(Walk::Absent);
                }
                if !at_root && bytes.len() < HASH_BYTES {
                    return Err(Error::InvalidReference);
                }
                (rlp::decode(bytes).map_err(Error::Rlp)?, Some(digest))
            }
        };
        let next = step(item, remaining)?;
        observe(
            key.len().saturating_sub(remaining.len()),
            digest,
            matches!(next, Step::Leaf(_)),
        );
        match next {
            Step::Done(Some(value)) | Step::Leaf(Some(value)) => return Ok(Walk::Found(value)),
            Step::Done(None) | Step::Leaf(None) => return Ok(Walk::Absent),
            Step::Next(child, tail) => {
                // Branches and extensions must consume a nonempty prefix.
                if !descends(remaining.len(), tail.len()) {
                    return Err(Error::PathOverflow);
                }
                reference = child;
                remaining = tail;
                at_root = false;
            }
        }
    }
}

fn step<'a, 'k>(item: Item<'a>, key: Nibbles<'k>) -> Result<Step<'a, 'k>, Error> {
    let mut fields = item.items().ok_or(Error::Arity)?;
    let first = fields.next().ok_or(Error::Arity)?;
    let second = fields.next().ok_or(Error::Arity)?;
    if let Some(third) = fields.next() {
        let branch = [first, second, third].into_iter().chain(fields);
        return step_branch(branch, key);
    }
    let compact =
        hex_prefix::decode(first.bytes().ok_or(Error::ExpectedBytes)?).map_err(Error::HexPrefix)?;
    if compact.leaf {
        let value = second.bytes().ok_or(Error::ExpectedBytes)?;
        return Ok(Step::Leaf((compact.path == key).then_some(value)));
    }
    if compact.path.is_empty() {
        return Err(Error::EmptyExtension);
    }
    let child = child_reference(second)?.ok_or(Error::InvalidReference)?;
    Ok(match key.strip_prefix(compact.path) {
        Some(tail) => Step::Next(child, tail),
        None => Step::Done(None),
    })
}

fn step_branch<'a, 'k>(
    mut fields: impl Iterator<Item = Item<'a>>,
    key: Nibbles<'k>,
) -> Result<Step<'a, 'k>, Error> {
    let selected = key.get(0).map(usize::from);
    let mut child = None;
    for nibble in 0..RADIX {
        let reference = child_reference(fields.next().ok_or(Error::Arity)?)?;
        if Some(nibble) == selected {
            child = reference;
        }
    }
    let value = fields
        .next()
        .ok_or(Error::Arity)?
        .bytes()
        .ok_or(Error::ExpectedBytes)?;
    if fields.next().is_some() {
        return Err(Error::Arity);
    }
    if selected.is_none() {
        return Ok(Step::Done((!value.is_empty()).then_some(value)));
    }
    Ok(match child {
        Some(child) => Step::Next(child, key.advance(1).ok_or(Error::PathOverflow)?),
        None => Step::Done(None),
    })
}

fn child_reference(item: Item<'_>) -> Result<Option<Reference<'_>>, Error> {
    match item.bytes() {
        Some([]) => Ok(None),
        Some(bytes) => {
            let hash = Digest::try_from(bytes).map_err(|_| Error::InvalidReference)?;
            Ok(Some(Reference::Hash(hash)))
        }
        None if item.encoded().len() < HASH_BYTES => Ok(Some(Reference::Inline(item))),
        None => Err(Error::InvalidReference),
    }
}
