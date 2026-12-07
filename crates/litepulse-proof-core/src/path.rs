//! Digest equality and bounded nibble paths for Ethereum trie decisions.

#[cfg(not(verus_keep_ghost))]
use verus_builtin_macros::verus;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

verus! {

// Ethereum uses Keccak-256 commitments and radix-16 paths (Yellow Paper,
// Appendices C and D). Two four-bit nibbles fit in one byte.
pub const DIGEST_BYTES: usize = 32;
pub const NIBBLES_PER_BYTE: usize = 2;
pub const RADIX: u8 = 16;


pub fn same_digest(left: &[u8; DIGEST_BYTES], right: &[u8; DIGEST_BYTES]) -> (equal: bool)
    ensures equal <==> left@ == right@,
{
    let mut index = 0;
    while index < DIGEST_BYTES
        invariant
            index <= DIGEST_BYTES,
            forall |i: int| 0 <= i < index as int ==> left@[i] == right@[i],
        decreases DIGEST_BYTES - index,
    {
        if left[index] != right[index] {
            assert(left@ != right@);
            return false;
        }
        index += 1;
    }
    assert(left@ =~= right@);
    true
}

/// A checked answer can cross the RPC boundary only for the pinned digest.
pub fn for_pinned_root<T>(pinned: &[u8; DIGEST_BYTES], checked: &[u8; DIGEST_BYTES], value: T)
    -> (answer: Option<T>)
    ensures answer == if pinned@ == checked@ { Some(value) } else { None },
{
    if same_digest(pinned, checked) { Some(value) } else { None }
}

/// A window into either packed bytes or a sequence of expanded nibbles.
pub struct NibbleView<'a> {
    pub bytes: &'a [u8],
    pub packed: bool,
    pub start: usize,
    pub len: usize,
}

impl NibbleView<'_> {
    pub open spec fn at(&self, index: int) -> Option<u8> {
        let absolute = self.start as int + index;
        if index < 0 || index >= self.len as int || absolute > usize::MAX as int {
            None
        } else if self.packed {
            let offset = absolute / NIBBLES_PER_BYTE as int;
            if offset >= self.bytes@.len() {
                None
            } else {
                let byte = self.bytes@[offset] as int;
                Some(if absolute % NIBBLES_PER_BYTE as int == 0 {
                    (byte / RADIX as int) as u8
                } else {
                    (byte % RADIX as int) as u8
                })
            }
        } else if absolute < self.bytes@.len() {
            Some(self.bytes@[absolute])
        } else {
            None
        }
    }

    /// Refuse any index outside the window or the backing, even for a
    /// caller that supplied an invalid window.
    pub fn get(&self, index: usize) -> (nibble: Option<u8>)
        ensures
            nibble == self.at(index as int),
            self.packed && nibble.is_some() ==> nibble.unwrap() < RADIX,
    {
        if index >= self.len || index > usize::MAX - self.start {
            return None;
        }
        let absolute = self.start + index;
        if self.packed {
            let offset = absolute / NIBBLES_PER_BYTE;
            if offset >= self.bytes.len() {
                return None;
            }
            let byte = self.bytes[offset];
            Some(if absolute.is_multiple_of(NIBBLES_PER_BYTE) { byte / RADIX } else { byte % RADIX })
        } else if absolute < self.bytes.len() {
            Some(self.bytes[absolute])
        } else {
            None
        }
    }
}

/// Accept a prefix only when every nibble exists and matches in order.
pub fn matches_prefix(key: &NibbleView<'_>, prefix: &NibbleView<'_>) -> (matches: bool)
    ensures matches <==> {
        prefix.len <= key.len && forall |index: int| 0 <= index < prefix.len as int ==> {
            (#[trigger] key.at(index)).is_some() && key.at(index) == prefix.at(index)
        }
    },
{
    if prefix.len > key.len {
        return false;
    }
    let mut index = 0;
    while index < prefix.len
        invariant
            index <= prefix.len <= key.len,
            forall |i: int| 0 <= i < index as int ==> {
                (#[trigger] key.at(i)).is_some() && key.at(i) == prefix.at(i)
            },
        decreases prefix.len - index,
    {
        let a = key.get(index);
        let b = prefix.get(index);
        match (a, b) {
            (Some(left), Some(right)) if left == right => (),
            _ => return false,
        }
        index += 1;
    }
    true
}

/// A leaf can return its value only for the entire remaining key.
pub fn same_path(key: &NibbleView<'_>, leaf: &NibbleView<'_>) -> (equal: bool)
    ensures equal <==> key.len == leaf.len && (forall |i: int| 0 <= i < key.len as int ==> {
        (#[trigger] key.at(i)).is_some() && key.at(i) == leaf.at(i)
    }),
{
    key.len == leaf.len && matches_prefix(key, leaf)
}

/// An extension continues only after matching its path at the key cursor.
pub fn strip_prefix(key: &NibbleView<'_>, prefix: &NibbleView<'_>)
    -> (tail: Option<(usize, usize)>)
    ensures
        tail.is_some() <==> {
            prefix.len <= key.len && key.start as int + prefix.len as int <= usize::MAX as int
                && forall |i: int| 0 <= i < prefix.len as int ==> {
                    (#[trigger] key.at(i)).is_some() && key.at(i) == prefix.at(i)
                }
        },
        tail matches Some((offset, remaining)) ==> {
            offset as int == key.start as int + prefix.len as int
                && remaining as int + prefix.len as int == key.len as int
                && (prefix.len == 0 || remaining < key.len)
        },
{
    if matches_prefix(key, prefix) {
        advance(key.start, key.len, prefix.len)
    } else {
        None
    }
}

pub fn advance(start: usize, len: usize, count: usize) -> (tail: Option<(usize, usize)>)
    ensures
        tail.is_some() <==> count <= len && start as int + count as int <= usize::MAX as int,
        tail matches Some((offset, remaining)) ==> {
            offset as int == start as int + count as int
                && remaining as int + count as int == len as int
                && (count == 0 || remaining < len)
        },
{
    if count <= len && count <= usize::MAX - start {
        Some((start + count, len - count))
    } else {
        None
    }
}

/// Every continued walk must consume at least one nibble of its key.
pub fn descends(previous: usize, remaining: usize) -> (progress: bool)
    ensures progress <==> remaining < previous,
{
    remaining < previous
}

} // verus!
