//! Canonical RLP framing shared by the trie and the general decoder.

#[cfg(not(verus_keep_ghost))]
use verus_builtin_macros::verus;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

use alloc::vec::Vec;

verus! {

// Ethereum Yellow Paper, Appendix B.
pub const SINGLE_BYTE_LIMIT: u8 = 0x80;
pub const LIST_PREFIX: u8 = 0xc0;
pub const LONG_LENGTH_BYTES: u8 = 8;
pub const SHORT_PAYLOAD_LIMIT: u8 = LIST_PREFIX - SINGLE_BYTE_LIMIT - LONG_LENGTH_BYTES - 1;
pub const STRING_LONG_PREFIX: u8 = SINGLE_BYTE_LIMIT + SHORT_PAYLOAD_LIMIT;
pub const LIST_LONG_PREFIX: u8 = LIST_PREFIX + SHORT_PAYLOAD_LIMIT;
// Length digits are bytes in big-endian order.
pub const BYTE_RADIX: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    Truncated,
    NonCanonical,
    LengthOverflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub list: bool,
    pub start: usize,
    pub end: usize,
}

pub open spec fn length_digits(b: Seq<u8>, end: nat) -> nat
    recommends 1 <= end <= b.len()
    decreases end,
{
    if end <= 1 { 0 }
    else { length_digits(b, (end - 1) as nat) * BYTE_RADIX as nat + b[end - 1] as nat }
}

pub open spec fn payload_frame(
    b: Seq<u8>, list: bool, offset: nat, length: nat,
) -> Result<Frame, FrameError> {
    if offset + length > b.len() {
        Err(FrameError::Truncated)
    } else if !list && length == 1 && b[offset as int] < SINGLE_BYTE_LIMIT {
        Err(FrameError::NonCanonical)
    } else {
        Ok(Frame { list, start: offset as usize, end: (offset + length) as usize })
    }
}

pub open spec fn framing(b: Seq<u8>) -> Result<Frame, FrameError> {
    if b.len() == 0 {
        Err(FrameError::Truncated)
    } else if b[0] < SINGLE_BYTE_LIMIT {
        Ok(Frame { list: false, start: 0, end: 1 })
    } else {
        let list = b[0] >= LIST_PREFIX;
        let short = if list { LIST_PREFIX } else { SINGLE_BYTE_LIMIT };
        let long = if list { LIST_LONG_PREFIX } else { STRING_LONG_PREFIX };
        if b[0] <= long {
            payload_frame(b, list, 1, (b[0] - short) as nat)
        } else {
            let offset = (1 + b[0] - long) as nat;
            let length = length_digits(b, offset);
            if offset > b.len() {
                Err(FrameError::Truncated)
            } else if b[1] == 0 {
                Err(FrameError::NonCanonical)
            } else if length > usize::MAX as nat {
                Err(FrameError::LengthOverflow)
            } else if length <= SHORT_PAYLOAD_LIMIT as nat {
                Err(FrameError::NonCanonical)
            } else {
                payload_frame(b, list, offset, length)
            }
        }
    }
}

fn read_length(b: &[u8], end: usize) -> (r: Option<usize>)
    requires 1 <= end <= b@.len()
    ensures
        r.is_some() <==> length_digits(b@, end as nat) <= usize::MAX as nat,
        r matches Some(n) ==> n as nat == length_digits(b@, end as nat),
{
    let mut i = 1;
    let mut value = 0usize;
    while i < end
        invariant 1 <= i <= end <= b@.len(),
            value as nat == length_digits(b@, i as nat),
        decreases end - i,
    {
        let digit = b[i] as usize;
        assert(length_digits(b@, (i + 1) as nat)
            == length_digits(b@, i as nat) * BYTE_RADIX as nat + digit as nat);
        if value > (usize::MAX - digit) / BYTE_RADIX {
            proof { digits_monotone(b@, (i + 1) as nat, end as nat); }
            return None;
        }
        value = value * BYTE_RADIX + digit;
        i += 1;
    }
    Some(value)
}

proof fn digits_monotone(b: Seq<u8>, first: nat, last: nat)
    requires 1 <= first <= last <= b.len()
    ensures length_digits(b, first) <= length_digits(b, last)
    decreases last - first,
{
    if first < last {
        digits_monotone(b, first, (last - 1) as nat);
    }
}

/// Split one canonical frame. The payload and remainder indices always
/// refer to the original bytes, and the frame consumes at least one byte.
pub fn frame(bytes: &[u8]) -> (r: Result<Frame, FrameError>)
    ensures
        r == framing(bytes@),
        r matches Ok(f) ==> f.start <= f.end <= bytes@.len() && f.end > 0
            && (f.list ==> f.start > 0),
{
    if bytes.is_empty() {
        return Err(FrameError::Truncated);
    }
    let tag = bytes[0];
    if tag < SINGLE_BYTE_LIMIT {
        return Ok(Frame { list: false, start: 0, end: 1 });
    }
    let list = tag >= LIST_PREFIX;
    let short = if list { LIST_PREFIX } else { SINGLE_BYTE_LIMIT };
    let long = if list { LIST_LONG_PREFIX } else { STRING_LONG_PREFIX };
    let (start, length) = if tag <= long {
        (1, (tag - short) as usize)
    } else {
        let start = 1 + (tag - long) as usize;
        if start > bytes.len() {
            return Err(FrameError::Truncated);
        }
        if bytes[1] == 0 {
            return Err(FrameError::NonCanonical);
        }
        let length = match read_length(bytes, start) {
            Some(length) => length,
            None => return Err(FrameError::LengthOverflow),
        };
        if length <= SHORT_PAYLOAD_LIMIT as usize {
            return Err(FrameError::NonCanonical);
        }
        (start, length)
    };
    if length > bytes.len() - start {
        return Err(FrameError::Truncated);
    }
    if !list && length == 1 && bytes[start] < SINGLE_BYTE_LIMIT {
        return Err(FrameError::NonCanonical);
    }
    Ok(Frame { list, start, end: start + length })
}


pub struct Piece<'a> {
    pub encoded: &'a [u8],
    pub payload: &'a [u8],
    pub list: bool,
}

#[cfg(verus_keep_ghost)]
pub ghost struct ItemSpec {
    pub encoded: Seq<u8>,
    pub payload: Seq<u8>,
    pub list: bool,
}

impl Piece<'_> {
    pub open spec fn model(self) -> ItemSpec {
        ItemSpec { encoded: self.encoded@, payload: self.payload@, list: self.list }
    }
}

pub open spec fn split_spec(b: Seq<u8>) -> Result<(ItemSpec, Seq<u8>), FrameError> {
    match framing(b) {
        Err(e) => Err(e),
        Ok(f) => Ok((
            ItemSpec {
                encoded: b.take(f.end as int),
                payload: b.subrange(f.start as int, f.end as int),
                list: f.list,
            },
            b.skip(f.end as int),
        )),
    }
}

pub fn split(bytes: &[u8]) -> (r: Result<(Piece<'_>, &[u8]), FrameError>)
    ensures
        match r {
            Ok((head, tail)) => split_spec(bytes@) == Ok((head.model(), tail@))
                && tail@.len() < bytes@.len()
                && (head.list ==> head.payload@.len() + tail@.len() < bytes@.len()),
            Err(e) => split_spec(bytes@) == Err(e),
        },
{
    let f = match frame(bytes) {
        Ok(f) => f,
        Err(e) => return Err(e),
    };
    Ok((
        Piece { encoded: &bytes[..f.end], payload: &bytes[f.start..f.end], list: f.list },
        &bytes[f.end..],
    ))
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    Frame(FrameError),
    TrailingBytes,
    Allocation,
}

// A list payload is a forest of complete canonical frames. Descending into
// a list removes its framing bytes. Taking siblings removes the whole item.
#[verifier::opaque]
pub open spec fn forest(bytes: Seq<u8>) -> Option<FrameError>
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        None
    } else {
        match split_spec(bytes) {
            Err(e) => Some(e),
            Ok((head, tail)) => {
                if tail.len() >= bytes.len()
                    || (head.list && head.payload.len() + tail.len() >= bytes.len())
                {
                    Some(FrameError::LengthOverflow)
                } else if head.list && forest(head.payload).is_some() {
                    forest(head.payload)
                } else {
                    forest(tail)
                }
            },
        }
    }
}

pub open spec fn decode_spec(bytes: Seq<u8>) -> Result<ItemSpec, DecodeError> {
    match split_spec(bytes) {
        Err(e) => Err(DecodeError::Frame(e)),
        Ok((head, tail)) => if tail.len() != 0 {
            Err(DecodeError::TrailingBytes)
        } else if !head.list {
            Ok(head)
        } else {
            match forest(head.payload) {
                None => Ok(head),
                Some(e) => Err(DecodeError::Frame(e)),
            }
        },
    }
}

// The last saved sibling tail is the next one to validate.
#[verifier::opaque]
spec fn stack_result(stack: Seq<&[u8]>) -> Option<FrameError>
    decreases stack.len(),
{
    if stack.len() == 0 {
        None
    } else {
        first_failure(forest(stack.last()@), stack_result(stack.drop_last()))
    }
}

#[verifier::opaque]
spec fn stack_bytes(stack: Seq<&[u8]>) -> nat
    decreases stack.len(),
{
    if stack.len() == 0 { 0 }
    else { stack.last()@.len() + stack_bytes(stack.drop_last()) }
}

#[verifier::inline]
spec fn first_failure(current: Option<FrameError>, later: Option<FrameError>) -> Option<FrameError> {
    if current.is_some() { current } else { later }
}

#[verifier::inline]
spec fn pending_result(remaining: Seq<u8>, pending: Seq<&[u8]>) -> Option<FrameError> {
    first_failure(forest(remaining), stack_result(pending))
}

proof fn forest_step(bytes: Seq<u8>, head: ItemSpec, tail: Seq<u8>)
    requires
        split_spec(bytes) == Ok((head, tail)),
        bytes.len() > 0,
        tail.len() < bytes.len(),
        head.list ==> head.payload.len() + tail.len() < bytes.len(),
    ensures forest(bytes) == if head.list && forest(head.payload).is_some() {
        forest(head.payload)
    } else {
        forest(tail)
    },
{
    reveal(forest);
}

proof fn forest_empty()
    ensures forest(Seq::<u8>::empty()) == None,
{
    reveal(forest);
}

proof fn stack_push(pending: Seq<&[u8]>, tail: &[u8])
    ensures
        stack_result(pending.push(tail)) == pending_result(tail@, pending),
        stack_bytes(pending.push(tail)) == stack_bytes(pending) + tail@.len(),
{
    reveal(stack_result);
    reveal(stack_bytes);
    assert(pending.push(tail).drop_last() =~= pending);
}

proof fn stack_empty(pending: Seq<&[u8]>)
    requires pending.len() == 0,
    ensures stack_bytes(pending) == 0 && stack_result(pending) == None,
{
    reveal(stack_result);
    reveal(stack_bytes);
}

/// Decode one canonical item, including every nested list. The dynamically
/// allocated stack preserves iteration over arbitrarily nested witness bytes.
pub fn decode(bytes: &[u8]) -> (r: Result<Piece<'_>, DecodeError>)
    ensures match r {
        Ok(item) => decode_spec(bytes@) == Ok(item.model()),
        Err(DecodeError::Allocation) => true,
        Err(e) => decode_spec(bytes@) == Err(e),
    },
{
    let (root, rest) = match split(bytes) {
        Ok(pair) => pair,
        Err(e) => return Err(DecodeError::Frame(e)),
    };
    if !rest.is_empty() {
        return Err(DecodeError::TrailingBytes);
    }
    if !root.list {
        return Ok(root);
    }

    let mut pending: Vec<&[u8]> = Vec::new();
    let mut remaining = root.payload;
    proof {
        stack_empty(pending@);
        forest_empty();
        assert(rest@ =~= Seq::<u8>::empty());
        assert(remaining@ == root.payload@);
        assert(stack_result(pending@) == None);
        assert(pending_result(remaining@, pending@) == forest(root.payload@));
    }
    loop
        invariant
            root.list,
            split_spec(bytes@) == Ok((root.model(), Seq::<u8>::empty())),
            pending_result(remaining@, pending@) == forest(root.payload@),
        decreases remaining@.len() + stack_bytes(pending@), pending@.len(),
    {
        let ghost prior = pending@;
        if remaining.is_empty() {
            proof {
                forest_empty();
                assert(remaining@ =~= Seq::<u8>::empty());
            }
            match pending.pop() {
                Some(siblings) => {
                    assert(prior =~= pending@.push(siblings));
                    proof { stack_push(pending@, siblings); }
                    remaining = siblings;
                },
                None => {
                    proof { stack_empty(prior); }
                    return Ok(root);
                },
            }
        } else {
            let (head, siblings) = match split(remaining) {
                Ok(pair) => pair,
                Err(e) => {
                    reveal(forest);
                    assert(forest(remaining@) == Some(e));
                    return Err(DecodeError::Frame(e));
                }
            };
            proof { forest_step(remaining@, head.model(), siblings@); }
            if head.list && !head.payload.is_empty() {
                if !siblings.is_empty() {
                    if pending.try_reserve(1).is_err() {
                        return Err(DecodeError::Allocation);
                    }
                    pending.push(siblings);
                    proof { stack_push(prior, siblings); }
                } else {
                    proof {
                        forest_empty();
                        assert(siblings@ =~= Seq::<u8>::empty());
                    }
                }
                remaining = head.payload;
            } else {
                proof {
                    if head.list {
                        forest_empty();
                        assert(head.payload@ =~= Seq::<u8>::empty());
                    }
                }
                remaining = siblings;
            }
        }
    }
}

} // verus!
