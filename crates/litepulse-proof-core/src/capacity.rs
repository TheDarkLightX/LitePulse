//! Checked capacity arithmetic and registry and cache selection decisions.

#[cfg(not(verus_keep_ghost))]
use verus_builtin_macros::verus;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

verus! {

// One dedicated slot lets status answer while all RPC slots are waiting.
pub const STATUS_SLOTS: usize = 1;


pub fn charge(used: usize, bytes: usize, cap: usize) -> (next: Option<usize>)
    ensures
        next.is_some() <==> used as int + bytes as int <= cap as int,
        next matches Some(total) ==> total <= cap && total as int == used as int + bytes as int,
{
    if used <= cap && bytes <= cap - used {
        Some(used + bytes)
    } else {
        None
    }
}

pub fn release(used: usize, bytes: usize) -> (next: Option<usize>)
    ensures
        next.is_some() <==> bytes <= used,
        next matches Some(total) ==> total <= used && total as int + bytes as int == used as int,
{
    if bytes <= used { Some(used - bytes) } else { None }
}

pub fn connection_slots(rpc: usize, status: bool) -> (slots: Option<usize>)
    ensures
        slots.is_some() <==> rpc as int + (if status { STATUS_SLOTS as int } else { 0 }) <= usize::MAX as int,
        slots matches Some(count) ==> count as int == rpc as int + (if status { STATUS_SLOTS as int } else { 0 }),
        status && slots.is_some() ==> rpc < slots.unwrap() && slots.unwrap() as int == rpc as int + 1,
{
    charge(rpc, if status { STATUS_SLOTS } else { 0 }, usize::MAX)
}

/// Return the first vacant slot. With all RPC slots occupied, a vacant slot
/// at the end of a reserved registry is therefore selected.
pub fn first_free<T>(slots: &[Option<T>]) -> (slot: Option<usize>)
    ensures
        slot matches Some(index) ==> {
            index < slots@.len() && slots@[index as int].is_none()
                && forall |i: int| 0 <= i < index as int ==> #[trigger] slots@[i].is_some()
        },
        slot.is_none() ==> forall |i: int| 0 <= i < slots@.len() ==> #[trigger] slots@[i].is_some(),
{
    let mut index = 0;
    while index < slots.len()
        invariant
            index <= slots@.len(),
            forall |i: int| 0 <= i < index as int ==> #[trigger] slots@[i].is_some(),
        decreases slots@.len() - index,
    {
        if slots[index].is_none() {
            return Some(index);
        }
        index += 1;
    }
    None
}

pub open spec fn occupied_prefix<T>(slots: Seq<Option<T>>, end: nat) -> nat
    decreases end,
{
    if end == 0 || end > slots.len() {
        0
    } else {
        occupied_prefix(slots, (end - 1) as nat)
            + (if slots[end as int - 1].is_some() { 1nat } else { 0nat })
    }
}

/// Count the live slots without exceeding the registry capacity.
pub fn occupied<T>(slots: &[Option<T>]) -> (count: usize)
    ensures count <= slots@.len() && count as nat == occupied_prefix(slots@, slots@.len()),
{
    let mut count = 0;
    let mut index = 0;
    while index < slots.len()
        invariant
            count <= index <= slots@.len(),
            count as nat == occupied_prefix(slots@, index as nat),
        decreases slots@.len() - index,
    {
        let next = index + 1;
        assert(occupied_prefix(slots@, next as nat)
            == occupied_prefix(slots@, index as nat)
                + (if slots@[index as int].is_some() { 1nat } else { 0nat }));
        if slots[index].is_some() {
            count += 1;
        }
        index = next;
    }
    count
}

/// An incoming block can displace held data only from strictly earlier blocks.
pub fn eviction_candidate(number: u64, incoming: u64, held: bool) -> (eligible: bool)
    ensures eligible <==> held && number < incoming,
{
    held && number < incoming
}

/// Accumulate the lowest held number from a stable observation of the cache.
pub fn lowest_held(previous: Option<u64>, number: u64, held: bool) -> (lowest: Option<u64>)
    ensures
        lowest.is_none() <==> previous.is_none() && !held,
        lowest == previous || (held && lowest == Some(number)),
        held ==> lowest.is_some() && lowest.unwrap() <= number,
        previous matches Some(prior) ==> lowest.is_some() && lowest.unwrap() <= prior,
{
    match previous {
        Some(prior) if held && number < prior => Some(number),
        None if held => Some(number),
        _ => previous,
    }
}

} // verus!
