//! State trie keys, consensus account values and snap's slim account form.

use crate::{
    hex_prefix::Nibbles,
    rlp::{self, Item},
    trie::{self, Digest, Hasher},
};

/// Ethereum account addresses are 160 bits. Slots and state integers are 256 bits.
pub const ADDRESS_BYTES: usize = 20;
pub const WORD_BYTES: usize = 32;
pub type Address = [u8; ADDRESS_BYTES];
pub type Word = [u8; WORD_BYTES];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Account {
    pub nonce: u64,
    pub balance: Word,
    pub storage_root: Digest,
    pub code_hash: Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Rlp(rlp::Error),
    Trie(trie::Error),
    FieldCount,
    ExpectedBytes,
    IntegerLeadingZero,
    IntegerWidth,
    DigestWidth,
    SlotWidth,
    SlotDigit,
    AbsentAccount,
    CodeHashMismatch,
}

/// Decode the four-field account value committed to by the state root.
pub fn decode_account(bytes: &[u8]) -> Result<Account, Error> {
    decode_account_with(bytes, |field, _| {
        Digest::try_from(field).map_err(|_| Error::DigestWidth)
    })
}

/// Decode a snap slim account. An empty digest field means the protocol default.
pub fn decode_slim_account(hash: &impl Hasher, bytes: &[u8]) -> Result<Account, Error> {
    decode_account_with(bytes, |field, preimage| {
        if field.is_empty() {
            Ok(hash.hash(preimage))
        } else {
            Digest::try_from(field).map_err(|_| Error::DigestWidth)
        }
    })
}

fn decode_account_with(
    bytes: &[u8],
    digest: impl Fn(&[u8], &[u8]) -> Result<Digest, Error>,
) -> Result<Account, Error> {
    let mut fields = rlp::decode(bytes)
        .map_err(Error::Rlp)?
        .items()
        .ok_or(Error::FieldCount)?;
    let mut field = || fields.next().ok_or(Error::FieldCount).and_then(string);
    let nonce = u64::from_be_bytes(integer(field()?)?);
    let balance = integer(field()?)?;
    let storage_root = digest(field()?, trie::EMPTY_TRIE)?;
    let code_hash = digest(field()?, &[])?;
    if fields.next().is_some() {
        return Err(Error::FieldCount);
    }
    Ok(Account {
        nonce,
        balance,
        storage_root,
        code_hash,
    })
}

pub fn decode_storage(bytes: &[u8]) -> Result<Word, Error> {
    integer(string(rlp::decode(bytes).map_err(Error::Rlp)?)?)
}

fn string(item: Item<'_>) -> Result<&[u8], Error> {
    item.bytes().ok_or(Error::ExpectedBytes)
}

fn integer<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Error> {
    if bytes.len() > N {
        return Err(Error::IntegerWidth);
    }
    if bytes.first() == Some(&0) {
        return Err(Error::IntegerLeadingZero);
    }
    let mut out = [0; N];
    for (slot, &byte) in out.iter_mut().rev().zip(bytes.iter().rev()) {
        *slot = byte;
    }
    Ok(out)
}

/// Normalize a hexadecimal JSON-RPC storage key to a big-endian word.
/// The `0x` prefix and leading zeroes are optional.
pub fn parse_storage_key(hex: &str) -> Result<Word, Error> {
    // One hex digit is a nibble, so a 256-bit slot has at most 64 digits.
    const HEX_DIGITS_PER_BYTE: usize = 2;
    const SLOT_DIGITS: usize = WORD_BYTES * HEX_DIGITS_PER_BYTE;
    let digits = hex
        .strip_prefix("0x")
        .or_else(|| hex.strip_prefix("0X"))
        .unwrap_or(hex);
    if digits.len() > SLOT_DIGITS {
        return Err(Error::SlotWidth);
    }
    let digit = |ch: u8| {
        char::from(ch)
            .to_digit(16)
            .and_then(|value| u8::try_from(value).ok())
            .ok_or(Error::SlotDigit)
    };
    let mut raw = Word::default();
    for (slot, pair) in raw
        .iter_mut()
        .rev()
        .zip(digits.as_bytes().rchunks(HEX_DIGITS_PER_BYTE))
    {
        *slot = match pair {
            [high, low] => (digit(*high)? << 4) | digit(*low)?,
            [low] => digit(*low)?,
            _ => return Err(Error::SlotDigit),
        };
    }
    Ok(raw)
}

pub fn secure_account_key(hash: &impl Hasher, address: &Address) -> Digest {
    hash.hash(address)
}

pub fn secure_storage_key(hash: &impl Hasher, slot: &Word) -> Digest {
    hash.hash(slot)
}

/// Check an account against a caller-authenticated state root.
pub fn verify_account(
    hash: &impl Hasher,
    root: Digest,
    address: &Address,
    proof: &[&[u8]],
) -> Result<Option<Account>, Error> {
    let digest = secure_account_key(hash, address);
    let key =
        Nibbles::from_bytes(&digest).map_err(|error| Error::Trie(trie::Error::HexPrefix(error)))?;
    trie::verify(hash, root, key, proof)
        .map_err(Error::Trie)?
        .map(decode_account)
        .transpose()
}

/// Check a slot against an authenticated storage root. Absent slots are zero.
pub fn verify_storage(
    hash: &impl Hasher,
    root: Digest,
    slot: &Word,
    proof: &[&[u8]],
) -> Result<Word, Error> {
    let digest = secure_storage_key(hash, slot);
    let key =
        Nibbles::from_bytes(&digest).map_err(|error| Error::Trie(trie::Error::HexPrefix(error)))?;
    match trie::verify(hash, root, key, proof).map_err(Error::Trie)? {
        Some(value) => decode_storage(value),
        None => Ok(Word::default()),
    }
}

/// Admit code only after verifying the account that committed to its digest.
pub fn verify_code<'a>(
    hash: &impl Hasher,
    root: Digest,
    address: &Address,
    account_proof: &[&[u8]],
    code: &'a [u8],
) -> Result<&'a [u8], Error> {
    let account =
        verify_account(hash, root, address, account_proof)?.ok_or(Error::AbsentAccount)?;
    check_code(hash, account.code_hash, code)
}

/// Check bytecode against a digest already authenticated by the caller.
pub fn check_code<'a>(
    hash: &impl Hasher,
    expected: Digest,
    code: &'a [u8],
) -> Result<&'a [u8], Error> {
    if hash.hash(code) == expected {
        Ok(code)
    } else {
        Err(Error::CodeHashMismatch)
    }
}
