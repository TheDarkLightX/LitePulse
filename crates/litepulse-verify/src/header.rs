//! Execution-header hashing, parent links and index-keyed body commitments.

use crate::{
    ordered,
    rlp::{self, Item, Items},
    state,
    trie::{Digest, Hasher},
};

// The execution header carries a 2048-bit log bloom and a 64-bit nonce.
const BLOOM_BYTES: usize = 2048 / u8::BITS as usize;
const NONCE_BYTES: usize = size_of::<u64>();
const QUANTITY_BYTES: usize = size_of::<u64>();

// PulseChain mainnet schedule, including the inherited Ethereum history.
const LONDON_BLOCK: u64 = 12_965_000;
const PRIMORDIAL_PULSE_BLOCK: u64 = 17_233_000;
const ETHEREUM_SHANGHAI_TIMESTAMP: u64 = 1_681_338_455;
const PULSECHAIN_SHANGHAI_TIMESTAMP: u64 = 1_683_786_515;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Rlp(rlp::Error),
    Ordered(ordered::Error),
    FieldCount,
    ExpectedBytes,
    FieldWidth,
    IntegerLeadingZero,
    HeaderHashMismatch,
    ParentHashMismatch,
    ParentNumberMismatch,
    DifferentHead,
    OmmersHashMismatch,
    TransactionsRootMismatch,
    ReceiptsRootMismatch,
    WithdrawalsRootMismatch,
    WithdrawalsPresence,
}

/// Borrowed execution header. Header hashing uses exactly the decoded bytes.
/// Fork choice and authority for the expected block hash come from consensus.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header<'a> {
    wire: &'a [u8],
    parent_hash: Digest,
    ommers_hash: Digest,
    state_root: Digest,
    tx_root: Digest,
    receipts_root: Digest,
    withdrawals_root: Option<Digest>,
    number: u64,
}

impl<'a> Header<'a> {
    /// Decode a PulseChain mainnet execution header, including its inherited history.
    /// The block number and timestamp select the field count: 15 before London, 16
    /// from London, and 17 from Shanghai. The mainnet schedule ends at Shanghai.
    /// This checks the wire layout. Consensus determines the authoritative block hash.
    pub fn decode(wire: &'a [u8]) -> Result<Self, Error> {
        let mut fields = rlp::decode(wire)
            .map_err(Error::Rlp)?
            .items()
            .ok_or(Error::FieldCount)?;
        let parent_hash = digest(next(&mut fields)?)?;
        let ommers_hash = digest(next(&mut fields)?)?;
        width(next(&mut fields)?, state::ADDRESS_BYTES)?;
        let state_root = digest(next(&mut fields)?)?;
        let tx_root = digest(next(&mut fields)?)?;
        let receipts_root = digest(next(&mut fields)?)?;
        width(next(&mut fields)?, BLOOM_BYTES)?;
        integer(next(&mut fields)?, state::WORD_BYTES)?; // Difficulty.
        let number = quantity(next(&mut fields)?)?;
        integer(next(&mut fields)?, QUANTITY_BYTES)?; // Gas limit.
        integer(next(&mut fields)?, QUANTITY_BYTES)?; // Gas used.
        let timestamp = quantity(next(&mut fields)?)?;
        next(&mut fields)?; // Extra data. Consensus applies its fork-specific limit.
        width(next(&mut fields)?, size_of::<Digest>())?; // Mix hash or prevRandao.
        width(next(&mut fields)?, NONCE_BYTES)?;
        let withdrawals_root = decode_suffix(&mut fields, number, timestamp)?;
        if fields.next().is_some() {
            return Err(Error::FieldCount);
        }
        Ok(Self {
            wire,
            parent_hash,
            ommers_hash,
            state_root,
            tx_root,
            receipts_root,
            withdrawals_root,
            number,
        })
    }

    pub fn hash(&self, hash: &impl Hasher) -> Digest {
        hash.hash(self.wire)
    }
    pub fn parent_hash(&self) -> Digest {
        self.parent_hash
    }
    pub(crate) fn ommers_hash(&self) -> Digest {
        self.ommers_hash
    }
    pub fn state_root(&self) -> Digest {
        self.state_root
    }
    pub fn number(&self) -> u64 {
        self.number
    }
    pub fn transactions_root(&self) -> Digest {
        self.tx_root
    }
    pub fn receipts_root(&self) -> Digest {
        self.receipts_root
    }
    pub fn withdrawals_root(&self) -> Option<Digest> {
        self.withdrawals_root
    }

    pub fn check_hash(&self, hash: &impl Hasher, expected: Digest) -> Result<(), Error> {
        if self.hash(hash) == expected {
            Ok(())
        } else {
            Err(Error::HeaderHashMismatch)
        }
    }

    /// Link a supplied parent to this header. Authenticate this header first.
    pub fn check_parent(&self, hash: &impl Hasher, parent: &Self) -> Result<(), Error> {
        if parent.hash(hash) == self.parent_hash {
            Ok(())
        } else {
            Err(Error::ParentHashMismatch)
        }
    }

    pub fn check_transactions(&self, hash: &impl Hasher, values: &[&[u8]]) -> Result<(), Error> {
        check_root(hash, values, self.tx_root, Error::TransactionsRootMismatch)
    }

    pub fn check_receipts(&self, hash: &impl Hasher, values: &[&[u8]]) -> Result<(), Error> {
        check_root(
            hash,
            values,
            self.receipts_root,
            Error::ReceiptsRootMismatch,
        )
    }

    pub fn check_withdrawals(
        &self,
        hash: &impl Hasher,
        values: Option<&[&[u8]]>,
    ) -> Result<(), Error> {
        check_withdrawals(hash, self.withdrawals_root, values)
    }
}

fn next<'a>(fields: &mut Items<'a>) -> Result<&'a [u8], Error> {
    fields.next().ok_or(Error::FieldCount).and_then(bytes)
}

fn bytes(item: Item<'_>) -> Result<&[u8], Error> {
    item.bytes().ok_or(Error::ExpectedBytes)
}

fn digest(field: &[u8]) -> Result<Digest, Error> {
    Digest::try_from(field).map_err(|_| Error::FieldWidth)
}

fn width(field: &[u8], expected: usize) -> Result<(), Error> {
    if field.len() == expected {
        Ok(())
    } else {
        Err(Error::FieldWidth)
    }
}

fn integer(field: &[u8], maximum: usize) -> Result<(), Error> {
    if field.len() > maximum {
        return Err(Error::FieldWidth);
    }
    if field.first() == Some(&0) {
        return Err(Error::IntegerLeadingZero);
    }
    Ok(())
}

fn quantity(field: &[u8]) -> Result<u64, Error> {
    integer(field, QUANTITY_BYTES)?;
    let mut bytes = [0; QUANTITY_BYTES];
    for (slot, &digit) in bytes.iter_mut().rev().zip(field.iter().rev()) {
        *slot = digit;
    }
    Ok(u64::from_be_bytes(bytes))
}

fn decode_suffix(
    fields: &mut Items<'_>,
    number: u64,
    timestamp: u64,
) -> Result<Option<Digest>, Error> {
    if number < LONDON_BLOCK {
        return Ok(None);
    }
    integer(next(fields)?, state::WORD_BYTES)?; // EIP-1559 base fee.
    let shanghai_timestamp = if number < PRIMORDIAL_PULSE_BLOCK {
        ETHEREUM_SHANGHAI_TIMESTAMP
    } else {
        PULSECHAIN_SHANGHAI_TIMESTAMP
    };
    if timestamp < shanghai_timestamp {
        return Ok(None);
    }
    digest(next(fields)?).map(Some) // EIP-4895 withdrawals root.
}

pub(crate) fn check_withdrawals(
    hash: &impl Hasher,
    commitment: Option<Digest>,
    values: Option<&[&[u8]]>,
) -> Result<(), Error> {
    match (commitment, values) {
        (Some(expected), Some(values)) => {
            check_root(hash, values, expected, Error::WithdrawalsRootMismatch)
        }
        (None, None) => Ok(()),
        _ => Err(Error::WithdrawalsPresence),
    }
}

pub(crate) fn check_root(
    hash: &impl Hasher,
    values: &[&[u8]],
    expected: Digest,
    mismatch: Error,
) -> Result<(), Error> {
    let computed = ordered::root(hash, values).map_err(Error::Ordered)?;
    if computed == expected {
        Ok(())
    } else {
        Err(mismatch)
    }
}
