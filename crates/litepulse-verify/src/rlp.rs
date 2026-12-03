//! Canonical Recursive Length Prefix encoding (Ethereum Yellow Paper, Appendix B).

use alloc::vec::Vec;

const SINGLE_BYTE_LIMIT: u8 = 0x80;
const LIST_PREFIX: u8 = 0xc0;
// Long prefixes dedicate eight tag values to length-of-length.
const LONG_LENGTH_BYTES: u8 = 8;
const SHORT_PAYLOAD_LIMIT: u8 = LIST_PREFIX - SINGLE_BYTE_LIMIT - LONG_LENGTH_BYTES - 1;
const STRING_LONG_PREFIX: u8 = SINGLE_BYTE_LIMIT + SHORT_PAYLOAD_LIMIT;
const LIST_LONG_PREFIX: u8 = LIST_PREFIX + SHORT_PAYLOAD_LIMIT;
const STRING_LONG_START: u8 = STRING_LONG_PREFIX + 1;
const LIST_LONG_START: u8 = LIST_LONG_PREFIX + 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    NonCanonical,
    TrailingBytes,
    LengthOverflow,
    Allocation,
}

/// One fully validated canonical RLP item backed by its input bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Item<'a> {
    encoded: &'a [u8],
    payload: &'a [u8],
    list: bool,
}

impl<'a> Item<'a> {
    pub fn encoded(self) -> &'a [u8] {
        self.encoded
    }

    pub fn bytes(self) -> Option<&'a [u8]> {
        (!self.list).then_some(self.payload)
    }

    pub fn items(self) -> Option<Items<'a>> {
        self.list.then_some(Items(self.payload))
    }
}

/// An iterator over the direct children of a validated RLP list.
#[derive(Clone, Debug)]
pub struct Items<'a>(&'a [u8]);

impl<'a> Iterator for Items<'a> {
    type Item = Item<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        // Every list payload was already walked by decode.
        let (item, rest) = split_item(self.0).ok()?;
        self.0 = rest;
        Some(item)
    }
}

/// Decode exactly one item, validating every nested list and rejecting trailing bytes.
/// A stack stores only sibling tails that remain after visiting a nested list.
pub fn decode(encoded: &[u8]) -> Result<Item<'_>, Error> {
    let (root, rest) = split_item(encoded)?;
    if !rest.is_empty() {
        return Err(Error::TrailingBytes);
    }
    if !root.list {
        return Ok(root);
    }

    let mut pending = Vec::new();
    let mut remaining = root.payload;
    loop {
        if remaining.is_empty() {
            match pending.pop() {
                Some(siblings) => remaining = siblings,
                None => return Ok(root),
            }
            continue;
        }
        let (item, siblings) = split_item(remaining)?;
        remaining = siblings;
        if item.list && !item.payload.is_empty() {
            if !siblings.is_empty() {
                pending.try_reserve(1).map_err(|_| Error::Allocation)?;
                pending.push(siblings);
            }
            remaining = item.payload;
        }
    }
}

fn split_item(encoded: &[u8]) -> Result<(Item<'_>, &[u8]), Error> {
    let (&tag, body) = encoded.split_first().ok_or(Error::Truncated)?;
    let (list, base, long) = match tag {
        ..SINGLE_BYTE_LIMIT => {
            let literal = encoded.get(..1).ok_or(Error::Truncated)?;
            return Ok((
                Item {
                    encoded: literal,
                    payload: literal,
                    list: false,
                },
                body,
            ));
        }
        SINGLE_BYTE_LIMIT..STRING_LONG_START => (false, SINGLE_BYTE_LIMIT, false),
        STRING_LONG_START..LIST_PREFIX => (false, STRING_LONG_PREFIX, true),
        LIST_PREFIX..LIST_LONG_START => (true, LIST_PREFIX, false),
        LIST_LONG_START.. => (true, LIST_LONG_PREFIX, true),
    };
    let size = usize::from(tag.checked_sub(base).ok_or(Error::LengthOverflow)?);
    let (length, payload) = if !long {
        (size, body)
    } else {
        let (digits, payload) = body.split_at_checked(size).ok_or(Error::Truncated)?;
        if digits.first() == Some(&0) {
            return Err(Error::NonCanonical);
        }
        let length = digits
            .iter()
            .try_fold(0_usize, |value, &digit| {
                value
                    .checked_mul(1 << u8::BITS)?
                    .checked_add(usize::from(digit))
            })
            .ok_or(Error::LengthOverflow)?;
        if length <= usize::from(SHORT_PAYLOAD_LIMIT) {
            return Err(Error::NonCanonical);
        }
        (length, payload)
    };
    let (payload, rest) = payload.split_at_checked(length).ok_or(Error::Truncated)?;
    if !list && matches!(payload, [byte] if *byte < SINGLE_BYTE_LIMIT) {
        return Err(Error::NonCanonical);
    }
    let used = encoded
        .len()
        .checked_sub(rest.len())
        .ok_or(Error::LengthOverflow)?;
    let encoded = encoded.get(..used).ok_or(Error::Truncated)?;
    Ok((
        Item {
            encoded,
            payload,
            list,
        },
        rest,
    ))
}

/// Encode a byte string, including the canonical bare single-byte form.
pub fn encode_bytes(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    if let [byte] = bytes
        && *byte < SINGLE_BYTE_LIMIT
    {
        return concatenate_with_len(&[], [bytes], bytes.len());
    }
    let mut tag = [0; 1 + LONG_LENGTH_BYTES as usize];
    let prefix = encode_prefix(bytes.len(), false, &mut tag)?;
    concatenate_with_len(prefix, [bytes], bytes.len())
}

/// Encode a list of validated encoded children. This composes bottom up for any tree.
pub fn encode_list(items: &[Item<'_>]) -> Result<Vec<u8>, Error> {
    // Validate once at the input boundary, then copy only the finished encodings.
    encode_encoded_list(items.iter().copied().map(Item::encoded))
}

pub(crate) fn encode_encoded_list<'a>(
    items: impl Iterator<Item = &'a [u8]> + Clone,
) -> Result<Vec<u8>, Error> {
    let length = total_len(0, items.clone())?;
    let mut tag = [0; 1 + LONG_LENGTH_BYTES as usize];
    let prefix = encode_prefix(length, true, &mut tag)?;
    concatenate_with_len(prefix, items, length)
}

fn encode_prefix(
    len: usize,
    list: bool,
    tag: &mut [u8; 1 + LONG_LENGTH_BYTES as usize],
) -> Result<&[u8], Error> {
    let [first, digits @ ..] = tag;
    if len <= usize::from(SHORT_PAYLOAD_LIMIT) {
        let base = if list { LIST_PREFIX } else { SINGLE_BYTE_LIMIT };
        *first = base
            .checked_add(u8::try_from(len).map_err(|_| Error::LengthOverflow)?)
            .ok_or(Error::LengthOverflow)?;
        return tag.get(..1).ok_or(Error::LengthOverflow);
    }
    let bytes = len.to_be_bytes();
    let start = bytes
        .iter()
        .position(|&byte| byte != 0)
        .ok_or(Error::LengthOverflow)?;
    let significant = bytes.get(start..).ok_or(Error::LengthOverflow)?;
    let length_len = significant.len();
    let destination = digits.get_mut(..length_len).ok_or(Error::LengthOverflow)?;
    for (slot, byte) in destination.iter_mut().zip(significant) {
        *slot = *byte;
    }
    let base = if list {
        LIST_LONG_PREFIX
    } else {
        STRING_LONG_PREFIX
    };
    *first = base
        .checked_add(u8::try_from(length_len).map_err(|_| Error::LengthOverflow)?)
        .ok_or(Error::LengthOverflow)?;
    let prefix_len = length_len.checked_add(1).ok_or(Error::LengthOverflow)?;
    tag.get(..prefix_len).ok_or(Error::LengthOverflow)
}

fn total_len<'a>(
    initial: usize,
    items: impl IntoIterator<Item = &'a [u8]>,
) -> Result<usize, Error> {
    items.into_iter().try_fold(initial, |length, bytes| {
        length.checked_add(bytes.len()).ok_or(Error::LengthOverflow)
    })
}

fn concatenate_with_len<'a>(
    prefix: &[u8],
    items: impl IntoIterator<Item = &'a [u8]>,
    payload_len: usize,
) -> Result<Vec<u8>, Error> {
    let len = prefix
        .len()
        .checked_add(payload_len)
        .ok_or(Error::LengthOverflow)?;
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| Error::Allocation)?;
    out.extend_from_slice(prefix);
    for bytes in items {
        out.extend_from_slice(bytes);
    }
    Ok(out)
}
