//! Selection from the ordered cache and single-use backing charges.

#[cfg(not(verus_keep_ghost))]
use verus_builtin_macros::verus;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

use alloc::vec::Vec;

use crate::{capacity::eviction_candidate, trie::Digest};

verus! {

pub type BlockKey = (u64, Digest);

pub trait RetainedBlock {
    spec fn receipts_present(&self) -> bool;

    fn has_receipts(&self) -> (held: bool)
        ensures held == self.receipts_present();
}

pub open spec fn ordered<T>(entries: Seq<(BlockKey, T)>) -> bool {
    forall |i: int, j: int| 0 <= i <= j < entries.len() ==>
        (#[trigger] entries[i]).0.0 <= (#[trigger] entries[j]).0.0
}

pub open spec fn eligible<T: RetainedBlock>(entry: (BlockKey, T), before: u64, receipts: bool) -> bool {
    entry.0.0 < before && (!receipts || entry.1.receipts_present())
}

/// With entries ordered by height, select the oldest held entry below
/// the incoming block. For equal heights use index order.
pub fn oldest<T: RetainedBlock>(entries: &[(BlockKey, T)], before: u64, receipts: bool)
    -> (selected: Option<usize>)
    requires ordered(entries@),
    ensures
        selected.is_none() <==> forall |i: int| 0 <= i < entries@.len() ==>
            !eligible(#[trigger] entries@[i], before, receipts),
        selected matches Some(index) ==> {
            index < entries@.len()
                && eligible(entries@[index as int], before, receipts)
                && forall |i: int| 0 <= i < entries@.len() &&
                    eligible(#[trigger] entries@[i], before, receipts) ==>
                    index <= i && entries@[index as int].0.0 <= entries@[i].0.0
        },
{
    let mut index = 0;
    while index < entries.len()
        invariant
            ordered(entries@),
            index <= entries@.len(),
            forall |i: int| 0 <= i < index as int ==>
                !eligible(#[trigger] entries@[i], before, receipts),
        decreases entries@.len() - index,
    {
        let entry = &entries[index];
        if !eviction_candidate(entry.0.0, before, true) {
            assert forall |i: int| 0 <= i < entries@.len() implies
                !eligible(#[trigger] entries@[i], before, receipts)
            by {
                if i >= index { assert(entries@[index as int].0.0 <= entries@[i].0.0); }
            }
            return None;
        }
        if !receipts || entry.1.has_receipts() {
            assert forall |i: int| 0 <= i < entries@.len()
                && eligible(#[trigger] entries@[i], before, receipts) implies
                index <= i && entries@[index as int].0.0 <= entries@[i].0.0
            by { }
            return Some(index);
        }
        index += 1;
    }
    None
}


/// Insert at the lexicographic search position, checking its height
/// boundaries before changing the retained index.
pub fn insert_ordered<T>(entries: &mut Vec<(BlockKey, T)>, at: usize, entry: (BlockKey, T))
    -> (inserted: bool)
    requires ordered(old(entries)@),
    ensures
        ordered(final(entries)@),
        inserted ==> at <= old(entries)@.len()
            && final(entries)@ == old(entries)@.insert(at as int, entry),
        !inserted ==> final(entries)@ == old(entries)@,
{
    if at > entries.len()
        || (at > 0 && entries[at - 1].0.0 > entry.0.0)
        || (at < entries.len() && entries[at].0.0 < entry.0.0)
    {
        return false;
    }
    let ghost prior = entries@;
    entries.insert(at, entry);
    assert forall |i: int, j: int| 0 <= i <= j < entries@.len() implies
        (#[trigger] entries@[i]).0.0 <= (#[trigger] entries@[j]).0.0
    by {
        if i < at && j >= at {
            assert(prior[i].0.0 <= prior[at as int - 1].0.0);
        }
        if i <= at && j > at {
            assert(prior[at as int].0.0 <= prior[j - 1].0.0);
        }
    }
    true
}

/// Remove a retained entry without changing the order of its peers.
pub fn remove_ordered<T>(entries: &mut Vec<(BlockKey, T)>, at: usize)
    -> (removed: (BlockKey, T))
    requires ordered(old(entries)@), at < old(entries)@.len(),
    ensures
        ordered(final(entries)@),
        removed == old(entries)@[at as int],
        final(entries)@ == old(entries)@.remove(at as int),
{
    let ghost prior = entries@;
    let entry = entries.remove(at);
    assert forall |i: int, j: int| 0 <= i <= j < entries@.len() implies
        (#[trigger] entries@[i]).0.0 <= (#[trigger] entries@[j]).0.0
    by {
        let left = if i < at { i } else { i + 1 };
        let right = if j < at { j } else { j + 1 };
        assert(prior[left].0.0 <= prior[right].0.0);
    }
    entry
}

/// One live charge for an owning Rust lease. Its contents are private and the
/// ticket has no Clone or Copy implementation.
#[derive(Debug)]
pub struct LeaseCharge {
    bytes: Option<usize>,
}

impl LeaseCharge {
    pub closed spec fn held(&self) -> Option<usize> {
        self.bytes
    }

    pub fn new(bytes: usize) -> (ticket: Self)
        ensures ticket.held() == Some(bytes),
    {
        Self { bytes: Some(bytes) }
    }

    pub fn bytes(&self) -> (bytes: usize)
        ensures bytes == self.held().unwrap_or(0),
    {
        match self.bytes {
            Some(bytes) => bytes,
            None => 0,
        }
    }

    /// Only the first caller obtains the owned charge.
    pub fn take(&mut self) -> (amount: Option<usize>)
        ensures amount == old(self).held(), final(self).held().is_none(),
    {
        let amount = self.bytes;
        self.bytes = None;
        amount
    }

    /// Transfer the complete source charge. A failed transfer leaves both
    /// tickets unchanged. The caller establishes that both leases use one budget.
    pub fn absorb(&mut self, source: &mut Self) -> (moved: bool)
        ensures
            moved <==> (old(self).held().is_some() && old(source).held().is_some()
                && old(self).held().unwrap() as int + old(source).held().unwrap() as int <= usize::MAX),
            if moved {
                old(self).held().is_some()
                    && old(source).held().is_some()
                    && final(source).held().is_none()
                    && final(self).held().is_some()
                    && final(self).held().unwrap() as int
                        == old(self).held().unwrap() as int + old(source).held().unwrap() as int
            } else {
                final(self).held() == old(self).held()
                    && final(source).held() == old(source).held()
            },
    {
        match (self.bytes, source.bytes) {
            (Some(current), Some(extra)) if extra <= usize::MAX - current => {
                self.bytes = Some(current + extra);
                source.bytes = None;
                true
            },
            _ => false,
        }
    }
}

} // verus!
