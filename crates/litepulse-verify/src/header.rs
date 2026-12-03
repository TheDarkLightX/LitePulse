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
    state_root: Digest,
    tx_root: Digest,
    receipts_root: Digest,
    withdrawals_root: Option<Digest>,
}

impl<'a> Header<'a> {
    /// Decode a legacy header or a header with the trailing fields defined through Prague.
    /// Fork activation and block-number checks are the responsibility of consensus.
    pub fn decode(wire: &'a [u8]) -> Result<Self, Error> {
        let mut fields = rlp::decode(wire)
            .map_err(Error::Rlp)?
            .items()
            .ok_or(Error::FieldCount)?;
        let parent_hash = digest(next(&mut fields)?)?;
        width(next(&mut fields)?, size_of::<Digest>())?; // Ommers hash.
        width(next(&mut fields)?, state::ADDRESS_BYTES)?;
        let state_root = digest(next(&mut fields)?)?;
        let tx_root = digest(next(&mut fields)?)?;
        let receipts_root = digest(next(&mut fields)?)?;
        width(next(&mut fields)?, BLOOM_BYTES)?;
        integer(next(&mut fields)?, state::WORD_BYTES)?; // Difficulty.
        integer(next(&mut fields)?, state::WORD_BYTES)?; // Number.
        integer(next(&mut fields)?, NONCE_BYTES)?; // Gas limit.
        integer(next(&mut fields)?, NONCE_BYTES)?; // Gas used.
        integer(next(&mut fields)?, NONCE_BYTES)?; // Timestamp.
        next(&mut fields)?; // Extra data. Consensus applies its fork-specific limit.
        width(next(&mut fields)?, size_of::<Digest>())?; // Mix hash or prevRandao.
        width(next(&mut fields)?, NONCE_BYTES)?;
        let withdrawals_root = decode_suffix(&mut fields)?;
        Ok(Self {
            wire,
            parent_hash,
            state_root,
            tx_root,
            receipts_root,
            withdrawals_root,
        })
    }

    pub fn hash(&self, hash: &impl Hasher) -> Digest {
        hash.hash(self.wire)
    }
    pub fn parent_hash(&self) -> Digest {
        self.parent_hash
    }
    pub fn state_root(&self) -> Digest {
        self.state_root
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
        match (self.withdrawals_root, values) {
            (Some(expected), Some(values)) => {
                check_root(hash, values, expected, Error::WithdrawalsRootMismatch)
            }
            (None, None) => Ok(()),
            _ => Err(Error::WithdrawalsPresence),
        }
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

fn decode_suffix(fields: &mut Items<'_>) -> Result<Option<Digest>, Error> {
    // EIP-1559, then EIP-4895, then Cancun's EIP-4844 pair and EIP-4788
    // beacon root, then Prague's EIP-7685 requests hash.
    let Some(base_fee) = fields.next() else {
        return Ok(None);
    };
    integer(bytes(base_fee)?, state::WORD_BYTES)?;
    let Some(withdrawals) = fields.next() else {
        return Ok(None);
    };
    let withdrawals_root = digest(bytes(withdrawals)?)?;
    if let Some(blob_gas_used) = fields.next() {
        integer(bytes(blob_gas_used)?, NONCE_BYTES)?;
        integer(next(fields)?, NONCE_BYTES)?;
        width(next(fields)?, size_of::<Digest>())?;
        if let Some(requests_hash) = fields.next() {
            width(bytes(requests_hash)?, size_of::<Digest>())?;
        }
        if fields.next().is_some() {
            return Err(Error::FieldCount);
        }
    }
    Ok(Some(withdrawals_root))
}

fn check_root(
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
