//! Ethereum's committed-key rules for canonical RLP trie nodes.

#[cfg(not(verus_keep_ghost))]
use verus_builtin_macros::verus;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

use crate::{
    path::{
        DIGEST_BYTES, NIBBLES_PER_BYTE, NibbleView, RADIX, advance, matches_prefix, same_digest,
        same_path,
    },
    rlp::{DecodeError, FrameError, Piece, decode, split},
};

#[cfg(verus_keep_ghost)]
use crate::rlp::{ItemSpec, decode_spec, split_spec};

verus! {

pub type Digest = [u8; DIGEST_BYTES];

// Appendix C uses the high nibble for leaf and odd-path flags.
pub const ODD_PATH: u8 = 1;
pub const LEAF_PATH: u8 = 2;
pub const LAST_PATH_FLAG: u8 = LEAF_PATH | ODD_PATH;
pub const BRANCH_CHILDREN: usize = RADIX as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeError {
    Frame(FrameError),
    TrailingBytes,
    Arity,
    ExpectedBytes,
    InvalidReference,
    EmptyPath,
    PathFlag,
    PathPadding,
    EmptyExtension,
    PathOverflow,
}

pub enum Child<'a> {
    Hash(Digest),
    Inline(&'a [u8]),
}

#[cfg(verus_keep_ghost)]
pub ghost enum Link {
    Hash(Seq<u8>),
    Inline(Seq<u8>),
}

impl Child<'_> {
    pub open spec fn model(self) -> Link {
        match self {
            Self::Hash(digest) => Link::Hash(digest@),
            Self::Inline(bytes) => Link::Inline(bytes@),
        }
    }
}

pub enum Route<'a> {
    Found(&'a [u8]),
    Absent,
    Follow(Child<'a>, usize),
}

#[cfg(verus_keep_ghost)]
pub ghost enum Direction {
    Found(Seq<u8>),
    Absent,
    Follow(Link, nat),
}

impl Route<'_> {
    pub open spec fn model(self) -> Direction {
        match self {
            Self::Found(bytes) => Direction::Found(bytes@),
            Self::Absent => Direction::Absent,
            Self::Follow(child, count) => Direction::Follow(child.model(), count as nat),
        }
    }
}

pub open spec fn child_spec(item: ItemSpec) -> Result<Option<Link>, NodeError> {
    if item.list {
        if item.encoded.len() < DIGEST_BYTES {
            Ok(Some(Link::Inline(item.encoded)))
        } else {
            Err(NodeError::InvalidReference)
        }
    } else if item.payload.len() == 0 {
        Ok(None)
    } else if item.payload.len() == DIGEST_BYTES {
        Ok(Some(Link::Hash(item.payload)))
    } else {
        Err(NodeError::InvalidReference)
    }
}

pub open spec fn link_option(child: Option<Child<'_>>) -> Option<Link> {
    match child {
        Some(c) => Some(c.model()),
        None => None,
    }
}

fn digest_bytes(bytes: &[u8]) -> (digest: Digest)
    requires bytes@.len() == DIGEST_BYTES
    ensures digest@ == bytes@,
{
    let mut out = [0u8; DIGEST_BYTES];
    let mut i = 0;
    while i < DIGEST_BYTES
        invariant
            i <= DIGEST_BYTES,
            bytes@.len() == DIGEST_BYTES,
            forall |j: int| 0 <= j < i as int ==> out@[j] == bytes@[j],
        decreases DIGEST_BYTES - i,
    {
        out[i] = bytes[i];
        i += 1;
    }
    assert(out@ =~= bytes@);
    out
}

fn child(item: Piece<'_>) -> (out: Result<Option<Child<'_>>, NodeError>)
    ensures match out {
        Ok(c) => child_spec(item.model()) == Ok(link_option(c)),
        Err(e) => child_spec(item.model()) == Err(e),
    },
{
    if item.list {
        if item.encoded.len() < DIGEST_BYTES {
            Ok(Some(Child::Inline(item.encoded)))
        } else {
            Err(NodeError::InvalidReference)
        }
    } else if item.payload.is_empty() {
        Ok(None)
    } else if item.payload.len() == DIGEST_BYTES {
        Ok(Some(Child::Hash(digest_bytes(item.payload))))
    } else {
        Err(NodeError::InvalidReference)
    }
}

pub open spec fn compact_spec(bytes: Seq<u8>) -> Result<(usize, usize, bool), NodeError> {
    if bytes.len() == 0 {
        Err(NodeError::EmptyPath)
    } else {
        let flags = bytes[0] / RADIX;
        let odd = flags % 2 == ODD_PATH;
        let leaf = flags >= LEAF_PATH;
        let start = if odd { 1usize } else { NIBBLES_PER_BYTE };
        if flags > LAST_PATH_FLAG {
            Err(NodeError::PathFlag)
        } else if !odd && !bytes[0].is_multiple_of(RADIX) {
            Err(NodeError::PathPadding)
        } else if bytes.len() * NIBBLES_PER_BYTE > usize::MAX as int {
            Err(NodeError::PathOverflow)
        } else {
            Ok((start, (bytes.len() * NIBBLES_PER_BYTE - start) as usize, leaf))
        }
    }
}

pub fn compact(bytes: &[u8]) -> (view: Result<(NibbleView<'_>, bool), NodeError>)
    ensures match view {
        Ok((prefix, leaf)) => prefix.bytes == bytes && prefix.packed
            && compact_spec(bytes@) == Ok((prefix.start, prefix.len, leaf)),
        Err(e) => compact_spec(bytes@) == Err(e),
    },
{
    if bytes.is_empty() {
        return Err(NodeError::EmptyPath);
    }
    let flags = bytes[0] / RADIX;
    if flags > LAST_PATH_FLAG {
        return Err(NodeError::PathFlag);
    }
    let odd = flags % 2 == ODD_PATH;
    if !odd && !bytes[0].is_multiple_of(RADIX) {
        return Err(NodeError::PathPadding);
    }
    let start = if odd { 1 } else { NIBBLES_PER_BYTE };
    if bytes.len() > usize::MAX / NIBBLES_PER_BYTE {
        return Err(NodeError::PathOverflow);
    }
    let len = bytes.len() * NIBBLES_PER_BYTE - start;
    Ok((NibbleView { bytes, packed: true, start, len }, flags >= LEAF_PATH))
}

pub open spec fn starts_with(key: &NibbleView<'_>, prefix: &NibbleView<'_>) -> bool {
    prefix.len <= key.len && forall |i: int| 0 <= i < prefix.len as int ==>
        (#[trigger] key.at(i)).is_some() && key.at(i) == prefix.at(i)
}

// Decode one required field. Missing fields are arity errors.
pub open spec fn field_spec(bytes: Seq<u8>) -> Result<(ItemSpec, Seq<u8>), NodeError> {
    if bytes.len() == 0 {
        Err(NodeError::Arity)
    } else {
        match split_spec(bytes) {
            Ok(pair) => Ok(pair),
            Err(e) => Err(NodeError::Frame(e)),
        }
    }
}

fn field(bytes: &[u8]) -> (r: Result<(Piece<'_>, &[u8]), NodeError>)
    ensures match r {
        Ok((p, rest)) => field_spec(bytes@) == Ok((p.model(), rest@)),
        Err(e) => field_spec(bytes@) == Err(e),
    },
{
    if bytes.is_empty() {
        return Err(NodeError::Arity);
    }
    match split(bytes) {
        Ok(result) => Ok(result),
        Err(e) => Err(NodeError::Frame(e)),
    }
}

// The suffix of a branch consists of the remaining child references and
// its value field. Only the requested child contributes to the result.
pub open spec fn branch_spec(
    fields: Seq<u8>, slots: nat, target: Option<nat>,
) -> Result<Direction, NodeError>
    decreases slots,
{
    match field_spec(fields) {
        Err(e) => Err(e),
        Ok((item, rest)) => if slots == 0 {
            if item.list {
                Err(NodeError::ExpectedBytes)
            } else if rest.len() != 0 {
                Err(NodeError::Arity)
            } else if target.is_none() && item.payload.len() != 0 {
                Ok(Direction::Found(item.payload))
            } else {
                Ok(Direction::Absent)
            }
        } else {
            match child_spec(item) {
                Err(e) => Err(e),
                Ok(link) => {
                    let next = match target {
                        None => None,
                        Some(n) => Some(if n > 0 { (n - 1) as nat } else { slots }),
                    };
                    match branch_spec(rest, (slots - 1) as nat, next) {
                        Err(e) => Err(e),
                        Ok(tail) => match (target, link) {
                            (Some(n), Some(link)) if n == 0 => Ok(Direction::Follow(link, 1)),
                            _ => Ok(tail),
                        },
                    }
                },
            }
        },
    }
}

// The maximum recursion depth here is the branch arity plus its value field.
fn branch(fields: &[u8], slots: usize, target: Option<usize>) -> (r: Result<Route<'_>, NodeError>)
    requires slots <= BRANCH_CHILDREN
    ensures match r {
        Ok(route) => branch_spec(fields@, slots as nat, target_nat(target)) == Ok(route.model()),
        Err(e) => branch_spec(fields@, slots as nat, target_nat(target)) == Err(e),
    },
    decreases slots,
{
    let (item, rest) = match field(fields) {
        Ok(pair) => pair,
        Err(e) => return Err(e),
    };
    if slots == 0 {
        if item.list {
            return Err(NodeError::ExpectedBytes);
        }
        if !rest.is_empty() {
            return Err(NodeError::Arity);
        }
        return if target.is_none() && !item.payload.is_empty() {
            Ok(Route::Found(item.payload))
        } else {
            Ok(Route::Absent)
        };
    }
    let link = match child(item) {
        Ok(link) => link,
        Err(e) => return Err(e),
    };
    let next = match target {
        None => None,
        Some(n) => Some(if n > 0 { n - 1 } else { slots }),
    };
    let tail = match branch(rest, slots - 1, next) {
        Ok(tail) => tail,
        Err(e) => return Err(e),
    };
    match (target, link) {
        (Some(0), Some(link)) => Ok(Route::Follow(link, 1)),
        _ => Ok(tail),
    }
}

pub open spec fn target_nat(n: Option<usize>) -> Option<nat> {
    match n {
        Some(n) => Some(n as nat),
        None => None,
    }
}

pub open spec fn nibble_index(n: Option<u8>) -> Option<nat> {
    match n {
        Some(n) => Some(n as nat),
        None => None,
    }
}


pub open spec fn compact_nibble(bytes: Seq<u8>, offset: int) -> Option<u8> {
    let index = offset / NIBBLES_PER_BYTE as int;
    if offset < 0 || offset > usize::MAX as int || index >= bytes.len() {
        None
    } else {
        let b = bytes[index] as int;
        Some((if offset % NIBBLES_PER_BYTE as int == 0 {
            b / RADIX as int
        } else {
            b % RADIX as int
        }) as u8)
    }
}

pub open spec fn compact_matches(key: &NibbleView<'_>, bytes: Seq<u8>, start: usize, len: usize) -> bool {
    len <= key.len && forall |i: int| 0 <= i < len as int ==>
        (#[trigger] key.at(i)).is_some() && key.at(i) == compact_nibble(bytes, start as int + i)
}

proof fn compact_matches_view(key: &NibbleView<'_>, prefix: &NibbleView<'_>)
    requires prefix.packed,
    ensures compact_matches(key, prefix.bytes@, prefix.start, prefix.len) == starts_with(key, prefix),
{
    assert forall |i: int| 0 <= i < prefix.len as int implies
        (#[trigger] prefix.at(i)) == compact_nibble(prefix.bytes@, prefix.start as int + i)
    by { }
}

pub open spec fn pair_route(path: ItemSpec, value: ItemSpec, key: &NibbleView<'_>)
    -> Result<(Direction, bool), NodeError>
{
    if path.list {
        Err(NodeError::ExpectedBytes)
    } else {
        match compact_spec(path.payload) {
            Err(e) => Err(e),
            Ok((start, len, true)) => if value.list {
                Err(NodeError::ExpectedBytes)
            } else if len == key.len && compact_matches(key, path.payload, start, len) {
                Ok((Direction::Found(value.payload), true))
            } else {
                Ok((Direction::Absent, true))
            },
            Ok((start, len, false)) => if len == 0 {
                Err(NodeError::EmptyExtension)
            } else {
                match child_spec(value) {
                    Ok(Some(link)) => if compact_matches(key, path.payload, start, len) {
                        Ok((Direction::Follow(link, len as nat), false))
                    } else {
                        Ok((Direction::Absent, false))
                    },
                    _ => Err(NodeError::InvalidReference),
                }
            },
        }
    }
}

fn pair<'a>(path: Piece<'a>, value: Piece<'a>, key: &NibbleView<'_>)
    -> (r: Result<(Route<'a>, bool), NodeError>)
    ensures match r {
        Ok((route, leaf)) => pair_route(path.model(), value.model(), key) == Ok((route.model(), leaf)),
        Err(e) => pair_route(path.model(), value.model(), key) == Err(e),
    },
{
    if path.list {
        return Err(NodeError::ExpectedBytes);
    }
    let (prefix, leaf) = match compact(path.payload) {
        Ok(prefix) => prefix,
        Err(e) => return Err(e),
    };
    proof { compact_matches_view(key, &prefix); }
    if leaf {
        if value.list {
            return Err(NodeError::ExpectedBytes);
        }
        let value = if same_path(key, &prefix) { Route::Found(value.payload) } else { Route::Absent };
        return Ok((value, true));
    }
    if prefix.len == 0 {
        return Err(NodeError::EmptyExtension);
    }
    let link = match child(value) {
        Ok(Some(link)) => link,
        _ => return Err(NodeError::InvalidReference),
    };
    let route = if matches_prefix(key, &prefix) { Route::Follow(link, prefix.len) } else { Route::Absent };
    Ok((route, false))
}

#[verifier::opaque]
pub open spec fn node_direction(bytes: Seq<u8>, key: &NibbleView<'_>) -> Result<(Direction, bool), NodeError> {
    match split_spec(bytes) {
        Err(e) => Err(NodeError::Frame(e)),
        Ok((outer, tail)) => if tail.len() != 0 {
            Err(NodeError::TrailingBytes)
        } else if !outer.list {
            Err(NodeError::Arity)
        } else {
            match field_spec(outer.payload) {
                Err(e) => Err(e),
                Ok((first, rest)) => match field_spec(rest) {
                    Err(e) => Err(e),
                    Ok((second, tail)) => if tail.len() == 0 {
                        pair_route(first, second, key)
                    } else {
                        match branch_spec(outer.payload, BRANCH_CHILDREN as nat, nibble_index(key.at(0))) {
                            Ok(dir) => Ok((dir, false)),
                            Err(e) => Err(e),
                        }
                    },
                },
            }
        },
    }
}

pub fn route_node<'a>(bytes: &'a [u8], key: &NibbleView<'_>) -> (r: Result<(Route<'a>, bool), NodeError>)
    ensures match r {
        Ok((route, leaf)) => node_direction(bytes@, key) == Ok((route.model(), leaf)),
        Err(e) => node_direction(bytes@, key) == Err(e),
    },
{
    reveal(node_direction);
    let (outer, tail) = match split(bytes) {
        Ok(parts) => parts,
        Err(e) => return Err(NodeError::Frame(e)),
    };
    if !tail.is_empty() {
        return Err(NodeError::TrailingBytes);
    }
    if !outer.list {
        return Err(NodeError::Arity);
    }
    let (first, rest) = match field(outer.payload) {
        Ok(parts) => parts,
        Err(e) => return Err(e),
    };
    let (second, tail) = match field(rest) {
        Ok(parts) => parts,
        Err(e) => return Err(e),
    };
    if tail.is_empty() {
        return pair(first, second, key);
    }
    let target = match key.get(0) {
        Some(n) => Some(n as usize),
        None => None,
    };
    match branch(outer.payload, BRANCH_CHILDREN, target) {
        Ok(route) => Ok((route, false)),
        Err(e) => Err(e),
    }
}


// Appendix D commits the empty trie to the RLP empty string.
pub const EMPTY_TRIE: [u8; 1] = [0x80];

/// Adapter for an ordered proof or a digest-indexed store. The executable
/// walk independently authenticates every returned hashed node.
pub trait Source<'a> {
    spec fn lookup(&self, index: usize, reference: Seq<u8>) -> Option<&'a [u8]>;

    fn read(&self, index: usize, reference: Digest) -> (read: Option<&'a [u8]>)
        ensures read == self.lookup(index, reference@);

    spec fn digest(&self, bytes: Seq<u8>) -> Seq<u8>;

    fn hash(&self, bytes: &[u8]) -> (digest: Digest)
        ensures digest@ == self.digest(bytes@);

    fn observe(&self, depth: usize, digest: Option<Digest>, leaf: bool);
}

pub enum Outcome<'a> {
    Found(&'a [u8]),
    Absent,
    Missing { depth: usize, digest: Digest },
}

#[cfg(verus_keep_ghost)]
pub ghost enum Answer {
    Found(Seq<u8>),
    Absent,
    Missing { depth: usize, digest: Seq<u8> },
}

impl Outcome<'_> {
    pub open spec fn model(self) -> Answer {
        match self {
            Self::Found(bytes) => Answer::Found(bytes@),
            Self::Absent => Answer::Absent,
            Self::Missing { depth, digest } => Answer::Missing { depth, digest: digest@ },
        }
    }
}

pub enum WalkError {
    Rlp(DecodeError),
    Node(NodeError),
    InvalidReference,
    HashMismatch(Digest),
    PathOverflow,
}

#[cfg(verus_keep_ghost)]
pub ghost enum Refusal {
    Rlp(DecodeError),
    Node(NodeError),
    InvalidReference,
    HashMismatch(Seq<u8>),
    PathOverflow,
}

impl WalkError {
    pub open spec fn model(self) -> Refusal {
        match self {
            Self::Rlp(e) => Refusal::Rlp(e),
            Self::Node(e) => Refusal::Node(e),
            Self::InvalidReference => Refusal::InvalidReference,
            Self::HashMismatch(digest) => Refusal::HashMismatch(digest@),
            Self::PathOverflow => Refusal::PathOverflow,
        }
    }
}

#[cfg(verus_keep_ghost)]
pub ghost enum Resolved {
    Terminal(Answer),
    Invalid(Refusal),
    Node(Seq<u8>, usize),
}

#[verifier::opaque]
pub open spec fn resolved<'a, S: Source<'a>>(
    source: &S, link: Link, depth: usize, index: usize,
) -> Resolved {
    match link {
        Link::Inline(bytes) => Resolved::Node(bytes, index),
        Link::Hash(hash) => match source.lookup(index, hash) {
            None => if depth == 0 && hash == source.digest(EMPTY_TRIE@) {
                Resolved::Terminal(Answer::Absent)
            } else {
                Resolved::Terminal(Answer::Missing { depth, digest: hash })
            },
            Some(bytes) => if hash != source.digest(bytes@) {
                Resolved::Invalid(Refusal::HashMismatch(hash))
            } else if depth == 0 && bytes@ == EMPTY_TRIE@ {
                Resolved::Terminal(Answer::Absent)
            } else if depth != 0 && bytes@.len() < DIGEST_BYTES {
                Resolved::Invalid(Refusal::InvalidReference)
            } else if index == usize::MAX {
                Resolved::Invalid(Refusal::PathOverflow)
            } else {
                match decode_spec(bytes@) {
                    Err(e) => Resolved::Invalid(Refusal::Rlp(e)),
                    Ok(_) => Resolved::Node(bytes@, (index + 1) as usize),
                }
            },
        },
    }
}

/// Follow the commitment from the given link. The only results that answer
/// a lookup are terminal values, an empty branch or trie, or path divergence.
/// An unresolved hash has a distinct result and cannot answer the lookup.
#[verifier::opaque]
pub open spec fn committed_lookup<'a, S: Source<'a>>(
    source: &S, link: Link, key: NibbleView<'_>, depth: usize, index: usize,
) -> Result<Answer, Refusal>
    decreases key.len,
{
    match resolved(source, link, depth, index) {
        Resolved::Terminal(answer) => Ok(answer),
        Resolved::Invalid(error) => Err(error),
        Resolved::Node(bytes, new_index) => match node_direction(bytes, &key) {
            Err(e) => Err(Refusal::Node(e)),
            Ok((Direction::Found(value), _)) => Ok(Answer::Found(value)),
            Ok((Direction::Absent, _)) => Ok(Answer::Absent),
            Ok((Direction::Follow(child, count), _)) => {
                if count == 0 || count > key.len || key.start as int + count as int > usize::MAX
                    || depth as int + count as int > usize::MAX
                {
                    Err(Refusal::PathOverflow)
                } else {
                    committed_lookup(source, child, NibbleView {
                        bytes: key.bytes,
                        packed: key.packed,
                        start: (key.start as int + count as int) as usize,
                        len: (key.len as int - count as int) as usize,
                    }, (depth as int + count as int) as usize, new_index)
                }
            },
        },
    }
}

enum Resolution<'a> {
    Terminal(Outcome<'a>),
    Node(&'a [u8], Option<Digest>, usize),
}

fn resolve_link<'a, S: Source<'a>>(
    source: &S, link: Child<'a>, depth: usize, index: usize,
) -> (result: Result<Resolution<'a>, WalkError>)
    ensures
        result matches Err(WalkError::Rlp(DecodeError::Allocation))
        || resolved(source, link.model(), depth, index) == match result {
        Ok(Resolution::Terminal(outcome)) => Resolved::Terminal(outcome.model()),
        Ok(Resolution::Node(bytes, _, next)) => Resolved::Node(bytes@, next),
        Err(error) => Resolved::Invalid(error.model()),
    },
{
    reveal(resolved);
    match link {
        Child::Inline(bytes) => Ok(Resolution::Node(bytes, None, index)),
        Child::Hash(digest) => {
            let bytes = match source.read(index, digest) {
                Some(bytes) => bytes,
                None => {
                    if depth == 0 && same_digest(&digest, &source.hash(&EMPTY_TRIE)) {
                        return Ok(Resolution::Terminal(Outcome::Absent));
                    }
                    return Ok(Resolution::Terminal(Outcome::Missing { depth, digest }));
                },
            };
            if !same_digest(&digest, &source.hash(bytes)) {
                return Err(WalkError::HashMismatch(digest));
            }
            if depth == 0 && is_empty_trie(bytes) {
                return Ok(Resolution::Terminal(Outcome::Absent));
            }
            if depth != 0 && bytes.len() < DIGEST_BYTES {
                return Err(WalkError::InvalidReference);
            }
            if index == usize::MAX {
                return Err(WalkError::PathOverflow);
            }
            if let Err(error) = decode(bytes) {
                return Err(WalkError::Rlp(error));
            }
            Ok(Resolution::Node(bytes, Some(digest), index + 1))
        },
    }
}

fn is_empty_trie(bytes: &[u8]) -> (r: bool)
    ensures r == (bytes@ == EMPTY_TRIE@),
{
    if bytes.len() == 1 && bytes[0] == EMPTY_TRIE[0] {
        assert(bytes@ =~= EMPTY_TRIE@);
        true
    } else {
        false
    }
}

pub fn walk<'a, S: Source<'a>>(source: &S, root: Digest, key: NibbleView<'_>)
    -> (result: Result<Outcome<'a>, WalkError>)
    ensures
        result matches Err(WalkError::Rlp(DecodeError::Allocation))
        || committed_lookup(source, Link::Hash(root@), key, 0, 0) == match result {
        Ok(outcome) => Ok(outcome.model()),
        Err(error) => Err(error.model()),
    },
{
    let ghost initial = committed_lookup(source, Link::Hash(root@), key, 0, 0);
    let mut link = Child::Hash(root);
    let mut cursor = NibbleView { bytes: key.bytes, packed: key.packed, start: key.start, len: key.len };
    let mut depth = 0;
    let mut index = 0;
    loop
        invariant
            initial == committed_lookup(source, Link::Hash(root@), key, 0, 0),
            initial == committed_lookup(source, link.model(), cursor, depth, index),
        decreases cursor.len,
    {
        reveal(committed_lookup);
        let (bytes, digest, next_index) = match resolve_link(source, link, depth, index) {
            Ok(Resolution::Terminal(answer)) => return Ok(answer),
            Ok(Resolution::Node(bytes, digest, next)) => (bytes, digest, next),
            Err(error) => return Err(error),
        };
        let (route, leaf) = match route_node(bytes, &cursor) {
            Ok(route) => route,
            Err(error) => return Err(WalkError::Node(error)),
        };
        source.observe(depth, digest, leaf);
        match route {
            Route::Found(value) => return Ok(Outcome::Found(value)),
            Route::Absent => return Ok(Outcome::Absent),
            Route::Follow(child, count) => {
                if count == 0 || count > usize::MAX - depth {
                    return Err(WalkError::PathOverflow);
                }
                let (start, len) = match advance(cursor.start, cursor.len, count) {
                    Some(tail) => tail,
                    None => return Err(WalkError::PathOverflow),
                };
                cursor = NibbleView { start, len, ..cursor };
                depth += count;
                index = next_index;
                link = child;
            },
        }
    }
}

} // verus!
