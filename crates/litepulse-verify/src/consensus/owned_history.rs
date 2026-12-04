use alloc::{boxed::Box, vec::Vec};

use super::{Body, Verified};

/// Owned encodings of a block body's commitments.
#[derive(Debug)]
pub struct OwnedBody {
    /// Ordered trie values. Typed envelopes omit the outer RLP string.
    pub transactions: Vec<Box<[u8]>>,
    /// The exact RLP-encoded ommers list.
    pub ommers: Box<[u8]>,
    /// Ordered withdrawal trie values, present from Shanghai onward.
    pub withdrawals: Option<Vec<Box<[u8]>>>,
}

/// Owned receipt trie values in their committed order.
#[derive(Debug)]
pub struct OwnedReceipts {
    /// Typed receipts omit the outer RLP string.
    pub receipts: Vec<Box<[u8]>>,
}

impl Verified<Body<'_>> {
    /// Copy the body encodings exactly and preserve their checked block hash.
    pub fn into_owned(self) -> Verified<OwnedBody> {
        let Body {
            transactions,
            ommers,
            withdrawals,
        } = self.value;
        Verified {
            root: self.root,
            value: OwnedBody {
                transactions: own_values(transactions),
                ommers: ommers.into(),
                withdrawals: withdrawals.map(own_values),
            },
        }
    }

    /// Keep only the exact transaction envelopes and their checked block hash.
    pub fn into_owned_transactions(self) -> Verified<Vec<Box<[u8]>>> {
        Verified {
            root: self.root,
            value: own_values(self.value.transactions),
        }
    }
}

impl Verified<&[&[u8]]> {
    /// Copy each receipt trie value exactly and preserve the checked block hash.
    pub fn into_owned(self) -> Verified<OwnedReceipts> {
        Verified {
            root: self.root,
            value: OwnedReceipts {
                receipts: own_values(self.value),
            },
        }
    }
}

fn own_values(values: &[&[u8]]) -> Vec<Box<[u8]>> {
    values.iter().map(|&value| Box::from(value)).collect()
}
