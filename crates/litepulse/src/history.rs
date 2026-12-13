//! Execution history authenticated by headers in the consensus-linked window.

use std::{fmt, sync::Arc, time::Instant};

use litepulse_verify::{
    consensus::{Body, Verified},
    header as kernel,
    state::{Address, Word},
    trie::{Digest, Hasher},
};
use litepulse_wire::{
    messages::{self, Eth},
    rlp::{self, Item, ListItem},
};
use revm::primitives::U256;
use serde_json::{Map, Value};

use crate::{
    head::Header,
    peers::{PeerPool, PoolError, Requester, WaveCounts},
    read::Keccak,
    transaction::{MinedLocation, Transaction, TxError, body_envelope},
};

// The execution-header bloom is 2048 bits; its nonce is 64 bits.
pub const BLOOM_BYTES: usize = 2048 / u8::BITS as usize;
const NONCE_BYTES: usize = size_of::<u64>();
// The largest RLP short-list payload is 55 bytes. An empty list encodes as 0xc0.
const RLP_SHORT_LIST_BYTES: usize = 55;
const RLP_EMPTY_LIST_BYTES: usize = 1;

#[derive(Debug)]
pub enum Error {
    Rlp(rlp::Error),
    Codec(messages::Error),
    Header(kernel::Error),
    Transaction(TxError),
    BodyCount,
    UntrustedHeader,
    OmmersHash,
    SizeOverflow,
}

impl From<rlp::Error> for Error {
    fn from(error: rlp::Error) -> Self {
        Self::Rlp(error)
    }
}

impl From<kernel::Error> for Error {
    fn from(error: kernel::Error) -> Self {
        Self::Header(error)
    }
}

impl From<TxError> for Error {
    fn from(error: TxError) -> Self {
        Self::Transaction(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rlp(error) => error.fmt(f),
            Self::Codec(error) => error.fmt(f),
            Self::Header(error) => write!(f, "history commitment: {error:?}"),
            Self::Transaction(error) => error.fmt(f),
            Self::BodyCount => f.write_str("unexpected body response count"),
            Self::UntrustedHeader => f.write_str("body requires a consensus-linked header"),
            Self::OmmersHash => f.write_str("ommers hash mismatch"),
            Self::SizeOverflow => f.write_str("encoded block size is out of range"),
        }
    }
}

impl std::error::Error for Error {}

/// The fields needed for header JSON, receipt derivation and the fee oracle.
pub struct HeaderFields<'a> {
    header: &'a Header,
    ommers_hash: Digest,
    beneficiary: Address,
    transactions_root: Digest,
    receipts_root: Digest,
    logs_bloom: [u8; BLOOM_BYTES],
    difficulty: U256,
    gas_limit: u64,
    gas_used: u64,
    extra_data: &'a [u8],
    mix_hash: Digest,
    nonce: [u8; NONCE_BYTES],
    base_fee: Option<U256>,
    withdrawals_root: Option<Digest>,
    blob_gas_used: Option<u64>,
    excess_blob_gas: Option<u64>,
    parent_beacon_root: Option<Digest>,
    requests_hash: Option<Digest>,
}

impl<'a> HeaderFields<'a> {
    pub fn decode(header: &'a Header) -> Result<Self, Error> {
        let mut fields = ListItem::decode(header.wire())?.list();
        fields.required()?; // Parent hash, already retained by Header.
        let ommers_hash = fields.required()?.fixed()?;
        let beneficiary = fields.required()?.fixed()?;
        fields.required()?; // State root, already retained by Header.
        let transactions_root = fields.required()?.fixed()?;
        let receipts_root = fields.required()?.fixed()?;
        let logs_bloom = fields.required()?.fixed()?;
        let difficulty = uint256(fields.required()?)?;
        fields.required()?; // Block number, already retained by Header.
        let gas_limit = fields.required()?.uint()?;
        let gas_used = fields.required()?.uint()?;
        fields.required()?; // Timestamp, already retained by Header.
        let extra_data = fields.required()?.bytes()?;
        let mix_hash = fields.required()?.fixed()?;
        let nonce = fields.required()?.fixed()?;
        let base_fee = fields.next()?.map(uint256).transpose()?;
        let withdrawals_root = fields.next()?.map(Item::fixed).transpose()?;
        let blob_gas_used = fields.next()?.map(Item::uint).transpose()?;
        let excess_blob_gas = fields.next()?.map(Item::uint).transpose()?;
        let parent_beacon_root = fields.next()?.map(Item::fixed).transpose()?;
        let requests_hash = fields.next()?.map(Item::fixed).transpose()?;
        fields.finish()?;
        Ok(Self {
            header,
            ommers_hash,
            beneficiary,
            transactions_root,
            receipts_root,
            logs_bloom,
            difficulty,
            gas_limit,
            gas_used,
            extra_data,
            mix_hash,
            nonce,
            base_fee,
            withdrawals_root,
            blob_gas_used,
            excess_blob_gas,
            parent_beacon_root,
            requests_hash,
        })
    }

    pub fn beneficiary(&self) -> Address {
        self.beneficiary
    }

    pub fn logs_bloom(&self) -> &[u8; BLOOM_BYTES] {
        &self.logs_bloom
    }

    pub fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    pub fn gas_used(&self) -> u64 {
        self.gas_used
    }

    pub fn base_fee(&self) -> Option<U256> {
        self.base_fee
    }

    pub fn transactions_root(&self) -> Digest {
        self.transactions_root
    }

    pub fn receipts_root(&self) -> Digest {
        self.receipts_root
    }

    pub fn withdrawals_root(&self) -> Option<Digest> {
        self.withdrawals_root
    }

    fn json_fields(&self) -> Map<String, Value> {
        let mut output = object_fields([
            ("number", quantity(self.header.number())),
            ("hash", data(self.header.hash())),
            ("parentHash", data(self.header.parent_hash())),
            ("nonce", data(self.nonce)),
            ("mixHash", data(self.mix_hash)),
            ("sha3Uncles", data(self.ommers_hash)),
            ("logsBloom", data(self.logs_bloom)),
            ("stateRoot", data(self.header.state_root())),
            ("miner", data(self.beneficiary)),
            ("difficulty", quantity(self.difficulty)),
            ("extraData", data(self.extra_data)),
            ("gasLimit", quantity(self.gas_limit)),
            ("gasUsed", quantity(self.gas_used)),
            ("timestamp", quantity(self.header.timestamp())),
            ("transactionsRoot", data(self.transactions_root)),
            ("receiptsRoot", data(self.receipts_root)),
            // The incumbent's block representation has an empty uncles list.
            ("uncles", Value::Array(Vec::new())),
        ]);
        for (field, value) in [
            ("baseFeePerGas", self.base_fee.map(quantity)),
            ("withdrawalsRoot", self.withdrawals_root.map(data)),
            ("blobGasUsed", self.blob_gas_used.map(quantity)),
            ("excessBlobGas", self.excess_blob_gas.map(quantity)),
            ("parentBeaconBlockRoot", self.parent_beacon_root.map(data)),
            ("requestsHash", self.requests_hash.map(data)),
        ] {
            if let Some(value) = value {
                output.insert(field.to_owned(), value);
            }
        }
        output
    }
}

pub fn header_json(header: &Header) -> Result<Value, Error> {
    Ok(Value::Object(HeaderFields::decode(header)?.json_fields()))
}

/// Insert owned fields directly. Collecting into the underlying BTreeMap
/// first allocates a temporary vector and sorts it, even for a small object.
pub(crate) fn object_fields<const N: usize>(fields: [(&str, Value); N]) -> Map<String, Value> {
    let mut object = Map::new();
    object.extend(
        fields
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value)),
    );
    object
}

pub(crate) fn quantity(value: impl fmt::LowerHex) -> Value {
    Value::String(format!("0x{value:x}"))
}

pub(crate) fn data(bytes: impl AsRef<[u8]>) -> Value {
    Value::String(revm::primitives::hex::encode_prefixed(bytes))
}

fn uint256(item: Item<'_>) -> Result<U256, rlp::Error> {
    let number = item.magnitude()?;
    let bytes = number.bytes();
    if bytes.len() > size_of::<Word>() {
        return Err(rlp::Error::InvalidInteger);
    }
    let mut value = Word::default();
    for (digit, &byte) in value.iter_mut().rev().zip(bytes.iter().rev()) {
        *digit = byte;
    }
    Ok(U256::from_be_bytes(value))
}

#[derive(Debug, Eq, PartialEq)]
pub struct Withdrawal {
    index: u64,
    validator_index: u64,
    address: Address,
    amount: u64,
}

impl Withdrawal {
    fn decode(item: ListItem<'_>) -> Result<Self, rlp::Error> {
        let mut fields = item.list();
        let withdrawal = Self {
            index: fields.required()?.uint()?,
            validator_index: fields.required()?.uint()?,
            address: fields.required()?.fixed()?,
            amount: fields.required()?.uint()?,
        };
        fields.finish()?;
        Ok(withdrawal)
    }

    pub fn json(&self) -> Value {
        Value::Object(object_fields([
            ("index", quantity(self.index)),
            ("validatorIndex", quantity(self.validator_index)),
            ("address", data(self.address)),
            ("amount", quantity(self.amount)),
        ]))
    }
}

/// A block body checked against the commitments of its pinned header.
///
/// ```compile_fail,E0451
/// use std::sync::Arc;
/// use litepulse::{head::Header, history::VerifiedBody};
/// use litepulse_verify::consensus::Verified;
/// fn forged(header: Arc<Header>, transactions: Verified<Vec<Box<[u8]>>>) -> VerifiedBody {
///     VerifiedBody { header, transactions, withdrawals: None, block_size: 0 }
/// }
/// ```
#[derive(Debug)]
pub struct VerifiedBody {
    header: Arc<Header>,
    transactions: Verified<Vec<Box<[u8]>>>,
    withdrawals: Option<Vec<Withdrawal>>,
    block_size: usize,
}

impl VerifiedBody {
    pub fn check(header: Arc<Header>, raw_body: &[u8]) -> Result<Self, Error> {
        let trusted = header.trusted().ok_or(Error::UntrustedHeader)?;
        let mut fields = ListItem::decode(raw_body)?.list();
        let transactions = fields.required()?.as_list()?;
        let ommers = fields.required()?.as_list()?;
        let withdrawals = fields.next()?.map(Item::as_list).transpose()?;
        fields.finish()?;

        let mut values = Vec::new();
        let mut items = transactions.list();
        while let Some(item) = items.next()? {
            values.push(body_envelope(item)?);
        }
        let (withdrawal_values, withdrawals, withdrawal_size) = match withdrawals {
            Some(list) => {
                let mut items = list.list();
                let mut values = Vec::new();
                let mut decoded = Vec::new();
                while let Some(item) = items.next()? {
                    let withdrawal = item.as_list()?;
                    values.push(withdrawal.raw());
                    decoded.push(Withdrawal::decode(withdrawal)?);
                }
                (Some(values), Some(decoded), list.raw().len())
            }
            None if trusted.has_withdrawals() => {
                // A peer may omit the field when the committed list is empty.
                (Some(Vec::new()), Some(Vec::new()), RLP_EMPTY_LIST_BYTES)
            }
            None => (None, None, 0),
        };
        let checked = trusted
            .verify_body(Body {
                transactions: &values,
                ommers: ommers.raw(),
                withdrawals: withdrawal_values.as_deref(),
            })
            .map_err(|error| match error {
                kernel::Error::OmmersHashMismatch => Error::OmmersHash,
                other => Error::Header(other),
            })?;
        let payload = [
            header.wire().len(),
            transactions.raw().len(),
            ommers.raw().len(),
            withdrawal_size,
        ]
        .into_iter()
        .try_fold(0_usize, usize::checked_add)
        .ok_or(Error::SizeOverflow)?;
        let block_size = list_size(payload)?;
        let transactions = checked.into_owned_transactions();
        Ok(Self {
            header,
            transactions,
            withdrawals,
            block_size,
        })
    }

    pub(crate) fn block_hash(&self) -> Digest {
        self.transactions.root()
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub(crate) fn backing_bytes(&self) -> usize {
        // Vec allocations have a representable layout. Include spare slots.
        self.transactions.value().capacity() * size_of::<Box<[u8]>>()
            + self.transactions().iter().map(|tx| tx.len()).sum::<usize>()
            + self.withdrawals.as_ref().map_or(0, |withdrawals| {
                withdrawals.capacity() * size_of::<Withdrawal>()
            })
    }

    /// Exact consensus envelopes, in their committed order.
    pub fn transactions(&self) -> &[Box<[u8]>] {
        self.transactions.value()
    }

    pub fn withdrawals(&self) -> Option<&[Withdrawal]> {
        self.withdrawals.as_deref()
    }

    pub fn block_size(&self) -> usize {
        self.block_size
    }

    pub fn block_json(&self, full: bool) -> Result<Value, Error> {
        self.render_block(|base_fee| {
            self.transactions()
                .iter()
                .enumerate()
                .map(|(index, envelope)| {
                    if full {
                        Ok(Transaction::decode(envelope)?.mined_json(MinedLocation {
                            block_hash: self.header.hash(),
                            block_number: self.header.number(),
                            transaction_index: u64::try_from(index)
                                .map_err(|_| Error::SizeOverflow)?,
                            base_fee,
                        })?)
                    } else {
                        Ok(data(Keccak.hash(envelope)))
                    }
                })
                .collect()
        })
    }

    pub(crate) fn render_block(
        &self,
        transactions: impl FnOnce(Option<U256>) -> Result<Vec<Value>, Error>,
    ) -> Result<Value, Error> {
        let head = HeaderFields::decode(&self.header)?;
        let mut output = head.json_fields();
        output.insert("size".to_owned(), quantity(self.block_size));
        output.insert(
            "transactions".to_owned(),
            Value::Array(transactions(head.base_fee())?),
        );
        if let Some(withdrawals) = &self.withdrawals {
            output.insert(
                "withdrawals".to_owned(),
                Value::Array(withdrawals.iter().map(Withdrawal::json).collect()),
            );
        }
        Ok(Value::Object(output))
    }
}

pub fn fetch_body(
    peers: &PeerPool,
    requester: Requester,
    header: Arc<Header>,
    deadline: Instant,
) -> Result<Arc<VerifiedBody>, PoolError<Error>> {
    fetch_body_observed(
        peers,
        requester,
        header,
        deadline,
        usize::MAX,
        &mut WaveCounts::default(),
    )
}

pub fn fetch_body_observed(
    peers: &PeerPool,
    requester: Requester,
    header: Arc<Header>,
    deadline: Instant,
    max_attempts: usize,
    counts: &mut WaveCounts,
) -> Result<Arc<VerifiedBody>, PoolError<Error>> {
    let request = Eth::GetBlockBodies {
        id: 0,
        hashes: vec![header.hash()],
    };
    peers.eth_observed(
        &request,
        requester,
        deadline,
        max_attempts,
        counts,
        |version, response| {
            let Eth::BlockBodies { bodies, .. } =
                Eth::decode(version.number(), Eth::BLOCK_BODIES, response).map_err(Error::Codec)?
            else {
                return Err(Error::BodyCount);
            };
            let [body] = bodies.as_slice() else {
                return Err(Error::BodyCount);
            };
            VerifiedBody::check(Arc::clone(&header), body.raw()).map(Arc::new)
        },
    )
}

fn list_size(payload: usize) -> Result<usize, Error> {
    let length_bytes = if payload > RLP_SHORT_LIST_BYTES {
        (usize::BITS - payload.leading_zeros()).div_ceil(u8::BITS) as usize
    } else {
        0
    };
    // Each list starts with a one-byte tag, followed by any long-form length.
    payload
        .checked_add(1 + length_bytes)
        .ok_or(Error::SizeOverflow)
}

#[cfg(test)]
pub(crate) fn empty_body_fixture() -> Arc<VerifiedBody> {
    let empty = [0xc0];
    let wire = tests::fixture_header(&[], &empty, None);
    let header = crate::head::fixture_header(Keccak.hash(&wire), &wire).unwrap();
    Arc::new(VerifiedBody::check(header, &tests::list(&[&empty, &empty])).unwrap())
}

/// A body of LEGACY transactions and no ommers, as a peer sends it, with the ommers hash and the
/// transactions root that a header commits to for it.
#[cfg(test)]
pub(crate) fn legacy_body_fixture(legacy: &[&[u8]]) -> (Digest, Digest, Vec<u8>) {
    let empty = [0xc0];
    let root = litepulse_verify::ordered::root(&Keccak, legacy).unwrap();
    let body = tests::list(&[&tests::list(legacy), &empty]);
    (Keccak.hash(&empty), root, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use litepulse_verify::ordered;
    use litepulse_wire::rlp::{encode_bytes, encode_list, encode_uint};

    fn check_fixture(header: &[u8], wire: &[u8]) -> Result<VerifiedBody, Error> {
        let header = crate::head::fixture_header(Keccak.hash(header), header).unwrap();
        VerifiedBody::check(header, wire)
    }

    pub(super) fn list(fields: &[&[u8]]) -> Vec<u8> {
        let mut wire = Vec::new();
        encode_list(&mut wire, &fields.concat());
        wire
    }

    fn bytes(value: &[u8]) -> Vec<u8> {
        let mut wire = Vec::new();
        encode_bytes(&mut wire, value);
        wire
    }

    pub(super) fn fixture_header(
        transactions: &[&[u8]],
        ommers: &[u8],
        withdrawals: Option<&[&[u8]]>,
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        for value in [[0; 32], Keccak.hash(ommers)] {
            encode_bytes(&mut payload, &value);
        }
        encode_bytes(&mut payload, &[0; 20]);
        encode_bytes(&mut payload, &[0; 32]);
        encode_bytes(&mut payload, &ordered::root(&Keccak, transactions).unwrap());
        encode_bytes(&mut payload, &ordered::root(&Keccak, &[]).unwrap());
        encode_bytes(&mut payload, &[0; BLOOM_BYTES]);
        // PulseChain's Shanghai activation in litepulse-verify/src/header.rs.
        let (number, timestamp) = if withdrawals.is_some() {
            (17_233_000, 1_683_786_515)
        } else {
            (1, 1)
        };
        for value in [0, number, 30_000_000, 0, timestamp] {
            encode_uint(&mut payload, value);
        }
        encode_bytes(&mut payload, &[]);
        encode_bytes(&mut payload, &[0; 32]);
        encode_bytes(&mut payload, &[0; NONCE_BYTES]);
        if let Some(withdrawals) = withdrawals {
            encode_uint(&mut payload, 1);
            encode_bytes(&mut payload, &ordered::root(&Keccak, withdrawals).unwrap());
        }
        let mut wire = Vec::new();
        encode_list(&mut wire, &payload);
        wire
    }

    #[test]
    fn verifies_legacy_and_unwrapped_typed_transaction_roots() {
        let legacy = list(&[
            &[0x80],
            &[0x80],
            &[0x80],
            &[0x80],
            &[0x80],
            &[0x80],
            &[27],
            &[1],
            &[1],
        ]);
        let access_list = list(&[]);
        let typed_fields = list(&[
            &[1],
            &[0x80],
            &[1],
            &[2],
            &[0x80],
            &[0x80],
            &[0x80],
            &[0x80],
            &access_list,
            &[0x80],
            &[1],
            &[1],
        ]);
        let typed: Vec<_> = std::iter::once(2).chain(typed_fields).collect();
        let typed_wire = bytes(&typed);
        let ommers = list(&[]);
        let transactions = list(&[&legacy, &typed_wire]);
        let header = fixture_header(&[&legacy, &typed], &ommers, None);
        let body = list(&[&transactions, &ommers]);
        let verified = check_fixture(&header, &body).unwrap();
        let envelopes: Vec<_> = verified.transactions().iter().map(Box::as_ref).collect();
        assert_eq!(envelopes, [legacy.as_slice(), typed.as_slice()]);
        assert_eq!(verified.withdrawals, None);
        assert_eq!(
            verified.block_size,
            list(&[&header, &transactions, &ommers]).len()
        );

        let reordered = list(&[&typed_wire, &legacy]);
        let wrong_tx = list(&[&reordered, &ommers]);
        assert!(matches!(
            check_fixture(&header, &wrong_tx),
            Err(Error::Header(kernel::Error::TransactionsRootMismatch))
        ));
        let changed_ommers = list(&[&list(&[])]);
        let wrong_ommers = list(&[&transactions, &changed_ommers]);
        assert!(matches!(
            check_fixture(&header, &wrong_ommers),
            Err(Error::OmmersHash)
        ));
    }

    #[test]
    fn verifies_withdrawal_contents_and_only_normalizes_a_proved_empty_list() {
        let empty = list(&[]);
        let address = bytes(&[1; 20]);
        let withdrawal = list(&[&[1], &[2], &address, &[3]]);
        let withdrawals = list(&[&withdrawal]);
        let shanghai_header = fixture_header(&[], &empty, Some(&[&withdrawal]));
        let body = list(&[&empty, &empty, &withdrawals]);
        let checked = check_fixture(&shanghai_header, &body).unwrap();
        assert_eq!(
            checked.withdrawals.unwrap(),
            [Withdrawal {
                index: 1,
                validator_index: 2,
                address: [1; 20],
                amount: 3
            }]
        );
        let omitted = list(&[&empty, &empty]);
        assert!(matches!(
            check_fixture(&shanghai_header, &omitted),
            Err(Error::Header(kernel::Error::WithdrawalsRootMismatch))
        ));

        let empty_shanghai = fixture_header(&[], &empty, Some(&[]));
        let checked = check_fixture(&empty_shanghai, &omitted).unwrap();
        assert_eq!(checked.withdrawals, Some(Vec::new()));
        assert_eq!(
            checked.block_size,
            list(&[&empty_shanghai, &empty, &empty, &empty]).len()
        );
        let legacy_header = fixture_header(&[], &empty, None);
        assert!(matches!(
            check_fixture(&legacy_header, &body),
            Err(Error::Header(kernel::Error::WithdrawalsPresence))
        ));
    }

    #[test]
    fn malformed_lists_and_out_of_range_sizes_are_refused() {
        let empty = list(&[]);
        let header = fixture_header(&[], &empty, None);
        for wire in [
            vec![],
            vec![0xc1],
            list(&[&empty]),
            list(&[&empty, &empty, &empty, &empty]),
        ] {
            assert!(matches!(check_fixture(&header, &wire), Err(Error::Rlp(_))));
        }
        assert!(matches!(list_size(usize::MAX), Err(Error::SizeOverflow)));
    }
}
