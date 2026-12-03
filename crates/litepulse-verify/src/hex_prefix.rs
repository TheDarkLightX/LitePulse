//! Nibble views and the Ethereum hex-prefix encoding (Yellow Paper, Appendix C).

use alloc::vec::Vec;

const NIBBLE_BITS: u32 = u8::BITS / 2;
pub(crate) const RADIX: usize = 1 << NIBBLE_BITS;
const MASK: u8 = (RADIX - 1) as u8;
const NIBBLES_PER_BYTE: usize = 2;
const ODD: u8 = 1;
const LEAF: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Empty,
    Flag,
    Padding,
    InvalidNibble,
    LengthOverflow,
    Allocation,
}

#[derive(Clone, Copy, Debug)]
enum Backing<'a> {
    Packed(&'a [u8]),
    Expanded(&'a [u8]),
}

/// A borrowed nibble sequence. The caller may supply packed keys or expanded paths.
#[derive(Clone, Copy, Debug)]
pub struct Nibbles<'a> {
    backing: Backing<'a>,
    start: usize,
    len: usize,
}

impl<'a> Nibbles<'a> {
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, Error> {
        let len = bytes
            .len()
            .checked_mul(NIBBLES_PER_BYTE)
            .ok_or(Error::LengthOverflow)?;
        Ok(Self {
            backing: Backing::Packed(bytes),
            start: 0,
            len,
        })
    }

    pub fn from_nibbles(nibbles: &'a [u8]) -> Result<Self, Error> {
        if nibbles.iter().any(|&nibble| nibble > MASK) {
            return Err(Error::InvalidNibble);
        }
        Ok(Self {
            backing: Backing::Expanded(nibbles),
            start: 0,
            len: nibbles.len(),
        })
    }

    pub fn len(self) -> usize {
        self.len
    }

    pub fn is_empty(self) -> bool {
        self.len == 0
    }

    pub fn get(self, index: usize) -> Option<u8> {
        if index >= self.len {
            return None;
        }
        let index = self.start.checked_add(index)?;
        match self.backing {
            Backing::Packed(bytes) => {
                let byte = *bytes.get(index / NIBBLES_PER_BYTE)?;
                Some(if index.is_multiple_of(NIBBLES_PER_BYTE) {
                    byte >> NIBBLE_BITS
                } else {
                    byte & MASK
                })
            }
            Backing::Expanded(nibbles) => nibbles.get(index).copied(),
        }
    }

    pub fn iter(self) -> impl Iterator<Item = u8> + 'a {
        (0..self.len).map_while(move |index| self.get(index))
    }

    pub fn prefix(self, len: usize) -> Option<Self> {
        (len <= self.len).then_some(Self { len, ..self })
    }

    pub fn advance(self, count: usize) -> Option<Self> {
        let len = self.len.checked_sub(count)?;
        let start = self.start.checked_add(count)?;
        Some(Self { start, len, ..self })
    }

    pub fn strip_prefix(self, prefix: Nibbles<'_>) -> Option<Self> {
        let front = self.prefix(prefix.len)?;
        if front == prefix {
            self.advance(prefix.len)
        } else {
            None
        }
    }
}

impl PartialEq for Nibbles<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.iter().eq(other.iter())
    }
}

impl Eq for Nibbles<'_> {}

/// The path and ending flag from a compact extension or leaf key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Compact<'a> {
    pub path: Nibbles<'a>,
    pub leaf: bool,
}

pub fn decode(bytes: &[u8]) -> Result<Compact<'_>, Error> {
    let first = *bytes.first().ok_or(Error::Empty)?;
    let flag = first >> NIBBLE_BITS;
    if flag & !(ODD | LEAF) != 0 {
        return Err(Error::Flag);
    }
    let odd = flag & ODD != 0;
    if !odd && first & MASK != 0 {
        return Err(Error::Padding);
    }
    let offset = if odd { 1 } else { NIBBLES_PER_BYTE };
    let path = Nibbles::from_bytes(bytes)?
        .advance(offset)
        .ok_or(Error::LengthOverflow)?;
    Ok(Compact {
        path,
        leaf: flag & LEAF != 0,
    })
}

pub fn encode(path: Nibbles<'_>, leaf: bool) -> Result<Vec<u8>, Error> {
    // The first byte carries a flag and either padding or the first nibble.
    let len = (path.len() / NIBBLES_PER_BYTE)
        .checked_add(1)
        .ok_or(Error::LengthOverflow)?;
    let mut encoded = Vec::new();
    encoded
        .try_reserve_exact(len)
        .map_err(|_| Error::Allocation)?;
    let mut nibbles = path.iter();
    let mut flag = if leaf { LEAF } else { 0 };
    let first = if path.len().is_multiple_of(NIBBLES_PER_BYTE) {
        0
    } else {
        flag |= ODD;
        nibbles.next().ok_or(Error::LengthOverflow)?
    };
    encoded.push((flag << NIBBLE_BITS) | first);
    while let Some(high) = nibbles.next() {
        let low = nibbles.next().ok_or(Error::LengthOverflow)?;
        encoded.push((high << NIBBLE_BITS) | low);
    }
    Ok(encoded)
}
