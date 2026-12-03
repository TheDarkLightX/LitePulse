//! Canonical Recursive Length Prefix (RLP).
//!
//! For a well-formed value, decoding its canonical serialization preserves its
//! shape and byte strings. Re-encoding an accepted item reproduces its input.
//! Integer fields additionally require a minimal big-endian magnitude.

use core::fmt;

// RLP uses these five prefix bands. Long strings and lists encode their length
// in one to eight bytes and are only used for payloads of at least 56 bytes.
// https://ethereum.org/developers/docs/data-structures-and-encoding/rlp/
const SINGLE_BYTE_END: u8 = 0x7f;
const STRING_START: u8 = 0x80;
const LONG_STRING_START: u8 = 0xb8;
const LIST_START: u8 = 0xc0;
const LONG_LIST_START: u8 = 0xf8;
const MAX_SHORT_LENGTH: usize = (LONG_STRING_START - STRING_START - 1) as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    TrailingBytes,
    NonCanonical,
    LengthOverflow,
    ExpectedBytes,
    ExpectedList,
    WrongLength,
    MissingField,
    ExtraFields,
    InvalidInteger,
    Allocation,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RLP {self:?}")
    }
}

impl std::error::Error for Error {}

/// A borrowed item whose full subtree has already been checked for canonical RLP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Item<'a> {
    raw: &'a [u8],
    payload: &'a [u8],
    is_list: bool,
}

impl<'a> Item<'a> {
    pub fn decode(input: &'a [u8]) -> Result<Self, Error> {
        let (item, rest) = Self::prefix(input)?;
        if !rest.is_empty() {
            return Err(Error::TrailingBytes);
        }
        Ok(item)
    }

    /// Validate one complete item, leaving all suffix bytes unexamined.
    pub fn prefix(input: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let (item, rest) = split(input)?;
        if item.is_list {
            validate_children(item.payload)?;
        }
        Ok((item, rest))
    }

    pub fn raw(self) -> &'a [u8] {
        self.raw
    }

    pub fn bytes(self) -> Result<&'a [u8], Error> {
        if self.is_list {
            return Err(Error::ExpectedBytes);
        }
        Ok(self.payload)
    }

    pub fn list(self) -> Result<List<'a>, Error> {
        Ok(List(self.as_list()?.0.payload))
    }

    pub fn as_list(self) -> Result<ListItem<'a>, Error> {
        if !self.is_list {
            return Err(Error::ExpectedList);
        }
        Ok(ListItem(self))
    }

    pub fn fixed<const N: usize>(self) -> Result<[u8; N], Error> {
        self.bytes()?.try_into().map_err(|_| Error::WrongLength)
    }

    pub fn magnitude(self) -> Result<Uint<'a>, Error> {
        Uint::new(self.bytes()?)
    }

    pub fn uint(self) -> Result<u64, Error> {
        let bytes = self.magnitude()?.bytes();
        if bytes.len() > size_of::<u64>() {
            return Err(Error::InvalidInteger);
        }
        Ok(bytes
            .iter()
            .fold(0, |acc, &byte| (acc << 8) | u64::from(byte)))
    }
}

/// An item known to be a list. The original bytes can be passed to a verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListItem<'a>(Item<'a>);

impl<'a> ListItem<'a> {
    pub fn decode(input: &'a [u8]) -> Result<Self, Error> {
        Item::decode(input)?.as_list()
    }

    pub fn raw(self) -> &'a [u8] {
        self.0.raw()
    }

    pub fn list(self) -> List<'a> {
        List(self.0.payload)
    }

    pub fn item(self) -> Item<'a> {
        self.0
    }
}

/// A minimal big-endian unsigned magnitude. Zero is the empty magnitude.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uint<'a>(&'a [u8]);

impl<'a> Uint<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.first() == Some(&0) {
            return Err(Error::InvalidInteger);
        }
        Ok(Self(bytes))
    }

    pub const fn zero() -> Self {
        Self(&[])
    }

    pub fn bytes(self) -> &'a [u8] {
        self.0
    }
}

/// A cursor over the children of an already validated RLP list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct List<'a>(&'a [u8]);

impl<'a> List<'a> {
    #[allow(clippy::should_implement_trait)] // End of the list is not a parse error.
    pub fn next(&mut self) -> Result<Option<Item<'a>>, Error> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let (item, remaining) = split(self.0)?;
        self.0 = remaining;
        Ok(Some(item))
    }

    pub fn required(&mut self) -> Result<Item<'a>, Error> {
        self.next()?.ok_or(Error::MissingField)
    }

    pub fn finish(self) -> Result<(), Error> {
        if !self.0.is_empty() {
            return Err(Error::ExtraFields);
        }
        Ok(())
    }
}

fn split(input: &[u8]) -> Result<(Item<'_>, &[u8]), Error> {
    let (&first, after_prefix) = input.split_first().ok_or(Error::Truncated)?;
    let (header_len, len, is_list) = match first {
        0..=SINGLE_BYTE_END => (0, 1, false),
        STRING_START..LONG_STRING_START => (1, usize::from(first - STRING_START), false),
        LONG_STRING_START..LIST_START => {
            let width = usize::from(first - LONG_STRING_START + 1);
            (1 + width, long_length(after_prefix, width)?, false)
        }
        LIST_START..LONG_LIST_START => (1, usize::from(first - LIST_START), true),
        LONG_LIST_START..=u8::MAX => {
            let width = usize::from(first - LONG_LIST_START + 1);
            (1 + width, long_length(after_prefix, width)?, true)
        }
    };
    let end = header_len.checked_add(len).ok_or(Error::LengthOverflow)?;
    let (raw, rest) = input.split_at_checked(end).ok_or(Error::Truncated)?;
    let payload = raw.get(header_len..).ok_or(Error::Truncated)?;
    if !is_list && header_len == 1 && matches!(payload, [0..=SINGLE_BYTE_END]) {
        return Err(Error::NonCanonical);
    }
    Ok((
        Item {
            raw,
            payload,
            is_list,
        },
        rest,
    ))
}

fn long_length(bytes: &[u8], width: usize) -> Result<usize, Error> {
    let prefix = bytes.get(..width).ok_or(Error::Truncated)?;
    if prefix.first() == Some(&0) {
        return Err(Error::NonCanonical);
    }
    let len = prefix.iter().try_fold(0usize, |acc, &byte| {
        acc.checked_mul(256)
            .and_then(|n| n.checked_add(usize::from(byte)))
            .ok_or(Error::LengthOverflow)
    })?;
    if len <= MAX_SHORT_LENGTH {
        return Err(Error::NonCanonical);
    }
    Ok(len)
}

fn validate_children(mut children: &[u8]) -> Result<(), Error> {
    let mut siblings = Vec::new();
    loop {
        if children.is_empty() {
            let Some(next) = siblings.pop() else {
                return Ok(());
            };
            children = next;
            continue;
        }
        let (item, rest) = split(children)?;
        children = rest;
        if item.is_list && !item.payload.is_empty() {
            // No stack frame is needed when the nested list has no sibling.
            // Each frame otherwise corresponds to a real remaining input byte.
            if !rest.is_empty() {
                push(&mut siblings, rest)?;
            }
            children = item.payload;
        }
    }
}

pub(crate) fn push<T>(items: &mut Vec<T>, item: T) -> Result<(), Error> {
    items.try_reserve(1).map_err(|_| Error::Allocation)?;
    items.push(item);
    Ok(())
}

pub fn encode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    if let [byte @ 0..=SINGLE_BYTE_END] = bytes {
        out.push(*byte);
    } else {
        encode_length(out, bytes.len(), STRING_START, LONG_STRING_START);
        out.extend_from_slice(bytes);
    }
}

pub fn encode_uint(out: &mut Vec<u8>, value: u64) {
    let bytes = value.to_be_bytes();
    encode_bytes(out, trim_leading_zeros(&bytes));
}

pub fn encode_list(out: &mut Vec<u8>, payload: &[u8]) {
    encode_length(out, payload.len(), LIST_START, LONG_LIST_START);
    out.extend_from_slice(payload);
}

fn encode_length(out: &mut Vec<u8>, len: usize, short: u8, long: u8) {
    if len <= MAX_SHORT_LENGTH {
        out.push(short + len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let bytes = trim_leading_zeros(&bytes);
        out.push(long + bytes.len() as u8 - 1);
        out.extend_from_slice(bytes);
    }
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nonzero = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len());
    &bytes[first_nonzero..]
}
