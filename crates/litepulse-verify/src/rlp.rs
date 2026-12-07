//! Canonical Recursive Length Prefix encoding (Ethereum Yellow Paper, Appendix B).

use alloc::vec::Vec;

use litepulse_proof_core::rlp::{
    DecodeError, FrameError, LIST_LONG_PREFIX, LIST_PREFIX, LONG_LENGTH_BYTES, SHORT_PAYLOAD_LIMIT,
    SINGLE_BYTE_LIMIT, STRING_LONG_PREFIX, decode as checked_decode, split,
};

impl From<FrameError> for Error {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::Truncated => Self::Truncated,
            FrameError::NonCanonical => Self::NonCanonical,
            FrameError::LengthOverflow => Self::LengthOverflow,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    NonCanonical,
    TrailingBytes,
    LengthOverflow,
    Allocation,
}

impl From<DecodeError> for Error {
    fn from(error: DecodeError) -> Self {
        match error {
            DecodeError::Frame(error) => error.into(),
            DecodeError::TrailingBytes => Self::TrailingBytes,
            DecodeError::Allocation => Self::Allocation,
        }
    }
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
    let item = checked_decode(encoded)?;
    Ok(Item {
        encoded: item.encoded,
        payload: item.payload,
        list: item.list,
    })
}

fn split_item(encoded: &[u8]) -> Result<(Item<'_>, &[u8]), Error> {
    let (piece, tail) = split(encoded)?;
    Ok((
        Item {
            encoded: piece.encoded,
            payload: piece.payload,
            list: piece.list,
        },
        tail,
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
