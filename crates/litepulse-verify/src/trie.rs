//! Verification of Ethereum Merkle Patricia trie paths (Yellow Paper, Appendix D).

use alloc::vec::Vec;
use core::cell::RefCell;
use litepulse_proof_core::{
    path::{DIGEST_BYTES, same_digest},
    trie::{self as checked, NodeError, Outcome, Source, WalkError},
};

use crate::{
    hex_prefix::{self, Nibbles},
    rlp,
};

/// Width of an Ethereum Keccak-256 commitment and the inline-child threshold.
pub const HASH_BYTES: usize = DIGEST_BYTES;
pub type Digest = [u8; HASH_BYTES];

/// The hash adapter is expected to be total and deterministic.
pub trait Hasher {
    fn hash(&self, bytes: &[u8]) -> Digest;
}

/// Canonical RLP encoding of an empty byte string, used as the empty trie preimage.
pub const EMPTY_TRIE: &[u8] = &checked::EMPTY_TRIE;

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
    match traverse(
        hash,
        root,
        key,
        |index, _| proof.get(index).copied(),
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
            |_, digest| {
                self.entries
                    .binary_search_by_key(&digest, |entry| entry.0)
                    .ok()
                    .and_then(|index| self.entries.get(index))
                    .map(|entry| entry.1)
            },
            observe,
        )
    }
}

struct Input<'h, H, R, O> {
    hash: &'h H,
    read: R,
    observe: RefCell<O>,
}

impl<'a, H, R, O> Source<'a> for Input<'_, H, R, O>
where
    H: Hasher,
    R: Fn(usize, Digest) -> Option<&'a [u8]>,
    O: FnMut(usize, Option<Digest>, bool),
{
    fn read(&self, index: usize, reference: Digest) -> Option<&'a [u8]> {
        (self.read)(index, reference)
    }

    fn hash(&self, bytes: &[u8]) -> Digest {
        self.hash.hash(bytes)
    }

    fn observe(&self, depth: usize, digest: Option<Digest>, leaf: bool) {
        (self.observe.borrow_mut())(depth, digest, leaf);
    }
}

fn traverse<'a, 'k>(
    hash: &impl Hasher,
    root: Digest,
    key: Nibbles<'k>,
    read: impl Fn(usize, Digest) -> Option<&'a [u8]>,
    observe: impl FnMut(usize, Option<Digest>, bool),
) -> Result<Walk<'a, 'k>, Error> {
    let input = Input {
        hash,
        read,
        observe: RefCell::new(observe),
    };
    match checked::walk(&input, root, key.view()).map_err(walk_error)? {
        Outcome::Found(value) => Ok(Walk::Found(value)),
        Outcome::Absent => Ok(Walk::Absent),
        Outcome::Missing { depth, digest } => {
            let path = key.prefix(depth).ok_or(Error::PathOverflow)?;
            Ok(Walk::Missing { path, hash: digest })
        }
    }
}

fn walk_error(error: WalkError) -> Error {
    match error {
        WalkError::Rlp(error) => Error::Rlp(error.into()),
        WalkError::HashMismatch(expected) => Error::HashMismatch { expected },
        WalkError::InvalidReference => Error::InvalidReference,
        WalkError::PathOverflow => Error::PathOverflow,
        WalkError::Node(error) => match error {
            NodeError::Frame(error) => Error::Rlp(error.into()),
            NodeError::TrailingBytes => Error::Rlp(rlp::Error::TrailingBytes),
            NodeError::Arity => Error::Arity,
            NodeError::ExpectedBytes => Error::ExpectedBytes,
            NodeError::InvalidReference => Error::InvalidReference,
            NodeError::EmptyExtension => Error::EmptyExtension,
            NodeError::EmptyPath => Error::HexPrefix(hex_prefix::Error::Empty),
            NodeError::PathFlag => Error::HexPrefix(hex_prefix::Error::Flag),
            NodeError::PathPadding => Error::HexPrefix(hex_prefix::Error::Padding),
            NodeError::PathOverflow => Error::HexPrefix(hex_prefix::Error::LengthOverflow),
        },
    }
}
