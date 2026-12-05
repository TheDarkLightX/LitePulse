//! Receipt normalization and checking against an authenticated header.

mod packed;
pub(crate) use packed::PackedReceipts;

use std::{fmt, time::Instant};

use litepulse_verify::{
    header,
    trie::{Digest, Hasher},
};
use litepulse_wire::{
    messages::{self, Eth},
    rlp::{self, Item},
    session::EthVersion,
};
use revm::primitives::U256;
use serde_json::{Value, json};

use crate::{
    head::Header,
    history::{HeaderFields, VerifiedBody},
    peers::{PeerPool, PoolError, Requester, WaveCounts},
    read::Keccak,
    transaction::{Transaction, TxError},
};

// The execution log bloom is 2,048 bits and selects three 11-bit positions
// from each Keccak-256 hash (Ethereum Yellow Paper, log bloom definition).
const BLOOM_BITS: usize = 2048;
const BLOOM_BYTES: usize = BLOOM_BITS / u8::BITS as usize;
const BLOOM_POSITIONS: usize = 3;
const RECEIPTS_MESSAGE: u64 = 0x10; // devp2p ETH/68 and ETH/69 Receipts.

#[derive(Debug)]
pub enum Error {
    Packet(messages::Error),
    Rlp(rlp::Error),
    Commitment(header::Error),
    Transaction(TxError),
    Header(crate::history::Error),
    Shape,
    Bloom,
    Gas,
}

impl fmt::Display for Error {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Packet(error) => error.fmt(fmt),
            Self::Rlp(error) => error.fmt(fmt),
            Self::Commitment(error) => write!(fmt, "receipt commitment: {error:?}"),
            Self::Transaction(error) => error.fmt(fmt),
            Self::Header(error) => error.fmt(fmt),
            Self::Shape => fmt.write_str("invalid receipt shape or transaction pairing"),
            Self::Bloom => fmt.write_str("receipt bloom disagrees with its logs"),
            Self::Gas => fmt.write_str("invalid cumulative receipt gas"),
        }
    }
}

impl std::error::Error for Error {}

impl From<rlp::Error> for Error {
    fn from(error: rlp::Error) -> Self {
        Self::Rlp(error)
    }
}

impl From<TxError> for Error {
    fn from(error: TxError) -> Self {
        Self::Transaction(error)
    }
}

#[derive(Clone, Copy)]
enum Outcome {
    Status(bool),
    PostState(Digest),
}

struct Receipt {
    kind: u8,
    outcome: Outcome,
    cumulative_gas: u64,
    bloom: [u8; BLOOM_BYTES],
    logs: Vec<Log>,
}

pub(crate) struct Log {
    address: [u8; 20],
    topics: Vec<Digest>,
    data: Box<[u8]>,
}

pub struct VerifiedReceipts {
    hash: Digest,
    receipts: Vec<Receipt>,
}

#[derive(Clone, Copy)]
struct ReceiptLocation<'a> {
    header: &'a Header,
    hash: Digest,
    index: usize,
    sender: [u8; 20],
    base_fee: Option<U256>,
}

struct ReceiptFields<'a> {
    kind: u8,
    outcome: Outcome,
    cumulative_gas: u64,
    gas_used: u64,
    bloom: &'a [u8; BLOOM_BYTES],
    logs: Vec<Value>,
}

impl VerifiedReceipts {
    pub fn check(body: &VerifiedBody, version: EthVersion, wire: &[u8]) -> Result<Self, Error> {
        let mut list = Item::decode(wire)?.list()?;
        let header = body.header();
        let mut receipts = Vec::new();
        let mut values = Vec::new();
        let mut previous_gas = 0;
        for _ in body.transactions() {
            let (receipt, encoded) = normalize(version, list.required()?)?;
            if receipt.cumulative_gas < previous_gas {
                return Err(Error::Gas);
            }
            previous_gas = receipt.cumulative_gas;
            values.push(encoded);
            receipts.push(receipt);
        }
        list.finish()?;
        let trusted = header
            .trusted()
            .ok_or(Error::Header(crate::history::Error::UntrustedHeader))?;
        let values: Vec<_> = values.iter().map(Vec::as_slice).collect();
        let checked = trusted
            .verify_receipts(&values)
            .map_err(Error::Commitment)?;
        let fields = HeaderFields::decode(header).map_err(Error::Header)?;
        if fields.gas_used() != previous_gas {
            return Err(Error::Gas);
        }
        Ok(Self {
            hash: checked.root(),
            receipts,
        })
    }

    pub fn cumulative_gas(&self) -> Vec<u64> {
        self.receipts
            .iter()
            .map(|receipt| receipt.cumulative_gas)
            .collect()
    }

    pub fn records(&self, body: &VerifiedBody) -> Result<Vec<Value>, Error> {
        let base_fee = self.base_fee(body)?;
        let mut previous_gas = 0;
        let mut next_log = 0_u64;
        self.receipts
            .iter()
            .zip(body.transactions())
            .enumerate()
            .map(|(index, (receipt, raw_tx))| {
                let transaction = receipt.transaction(raw_tx)?;
                let sender = transaction.sender()?;
                let location = ReceiptLocation {
                    header: body.header(),
                    hash: transaction.hash(),
                    index,
                    sender,
                    base_fee,
                };
                let gas_used = receipt.gas_used(previous_gas)?;
                previous_gas = receipt.cumulative_gas;
                let first_log = next_log;
                next_log = receipt.next_log(first_log)?;
                Ok(receipt.record(&transaction, location, gas_used, first_log))
            })
            .collect()
    }

    fn base_fee(&self, body: &VerifiedBody) -> Result<Option<U256>, Error> {
        let header = body.header();
        if body.block_hash() != self.hash || body.transactions().len() != self.receipts.len() {
            return Err(Error::Shape);
        }
        Ok(HeaderFields::decode(header)
            .map_err(Error::Header)?
            .base_fee())
    }
}

impl Receipt {
    fn transaction<'a>(&self, raw: &'a [u8]) -> Result<Transaction<'a>, Error> {
        let transaction = Transaction::decode(raw)?;
        if transaction.tx_type() != self.kind {
            return Err(Error::Shape);
        }
        Ok(transaction)
    }

    fn gas_used(&self, previous_gas: u64) -> Result<u64, Error> {
        self.cumulative_gas
            .checked_sub(previous_gas)
            .ok_or(Error::Gas)
    }

    fn next_log(&self, first_log: u64) -> Result<u64, Error> {
        let count = u64::try_from(self.logs.len()).map_err(|_| Error::Shape)?;
        first_log.checked_add(count).ok_or(Error::Shape)
    }

    fn record(
        &self,
        transaction: &Transaction<'_>,
        location: ReceiptLocation<'_>,
        gas_used: u64,
        first_log: u64,
    ) -> Value {
        let logs = self
            .logs
            .iter()
            .zip(first_log..)
            .map(|(log, ordinal)| log.json(location.header, location.hash, location.index, ordinal))
            .collect();
        receipt_json(
            ReceiptFields {
                kind: self.kind,
                outcome: self.outcome,
                cumulative_gas: self.cumulative_gas,
                gas_used,
                bloom: &self.bloom,
                logs,
            },
            transaction,
            location,
        )
    }
}

fn receipt_json(
    receipt: ReceiptFields<'_>,
    transaction: &Transaction<'_>,
    location: ReceiptLocation<'_>,
) -> Value {
    let ReceiptLocation {
        header,
        hash,
        index,
        sender,
        base_fee,
    } = location;
    let to = transaction.to();
    let mut fields = json!({
        "blockHash": data_hex(&header.hash()),
        "blockNumber": format!("0x{:x}", header.number()),
        "transactionHash": data_hex(&hash),
        "transactionIndex": format!("0x{index:x}"),
        "from": data_hex(&sender),
        "to": to.map(|address| data_hex(&address)),
        "contractAddress": to.is_none().then(|| data_hex(&created_address(sender, transaction.nonce()))),
        "gasUsed": format!("0x{:x}", receipt.gas_used),
        "cumulativeGasUsed": format!("0x{:x}", receipt.cumulative_gas),
        "logs": receipt.logs,
        "logsBloom": data_hex(receipt.bloom),
        "type": format!("0x{:x}", receipt.kind),
        "effectiveGasPrice": format!("0x{:x}", transaction.effective_gas_price(base_fee)),
    });
    if let Some(fields) = fields.as_object_mut() {
        match receipt.outcome {
            Outcome::Status(status) => {
                fields.insert("status".into(), json!(if status { "0x1" } else { "0x0" }));
            }
            Outcome::PostState(root) => {
                fields.insert("root".into(), json!(data_hex(&root)));
            }
        }
    }
    fields
}

pub fn fetch(
    peers: &PeerPool,
    requester: Requester,
    body: &VerifiedBody,
    deadline: Instant,
) -> Result<VerifiedReceipts, PoolError<Error>> {
    fetch_observed(
        peers,
        requester,
        body,
        deadline,
        usize::MAX,
        &mut WaveCounts::default(),
    )
}

pub fn fetch_observed(
    peers: &PeerPool,
    requester: Requester,
    body: &VerifiedBody,
    deadline: Instant,
    max_attempts: usize,
    counts: &mut WaveCounts,
) -> Result<VerifiedReceipts, PoolError<Error>> {
    let request = Eth::GetReceipts {
        id: 0,
        hashes: vec![body.header().hash()],
    };
    peers.eth_observed(
        &request,
        requester,
        deadline,
        max_attempts,
        counts,
        |version, bytes| {
            let Eth::Receipts { receipts, .. } =
                Eth::decode(version.number(), RECEIPTS_MESSAGE, bytes).map_err(Error::Packet)?
            else {
                return Err(Error::Shape);
            };
            let [wire] = receipts.as_slice() else {
                return Err(Error::Shape);
            };
            VerifiedReceipts::check(body, version, wire.raw())
        },
    )
}

fn normalize(version: EthVersion, item: Item<'_>) -> Result<(Receipt, Vec<u8>), Error> {
    let (kind, mut fields, supplied_bloom, envelope) = match version {
        EthVersion::V69 => {
            let mut fields = item.list()?;
            let kind = u8::try_from(fields.required()?.uint()?).map_err(|_| Error::Shape)?;
            (kind, fields, false, None)
        }
        EthVersion::V68 => match item.list() {
            Ok(fields) => (0, fields, true, Some(item.raw())),
            Err(_) => {
                let wire = item.bytes()?;
                let (&kind, encoded) = wire.split_first().ok_or(Error::Shape)?;
                if kind == 0 {
                    return Err(Error::Shape);
                }
                (kind, Item::decode(encoded)?.list()?, true, Some(wire))
            }
        },
    };
    // The PulseChain slice uses Shanghai receipt types (legacy, 2930, 1559).
    if kind > 2 {
        return Err(Error::Shape);
    }
    let status = fields.required()?;
    let outcome = match status.bytes()? {
        [] => Outcome::Status(false),
        [1] => Outcome::Status(true),
        root => Outcome::PostState(root.try_into().map_err(|_| Error::Shape)?),
    };
    let gas = fields.required()?;
    let cumulative_gas = gas.uint()?;
    let wire_bloom = if supplied_bloom {
        Some(fields.required()?.fixed::<BLOOM_BYTES>()?)
    } else {
        None
    };
    let logs_field = fields.required()?;
    fields.finish()?;
    let mut list = logs_field.list()?;
    let mut logs = Vec::new();
    let mut bloom = [0; BLOOM_BYTES];
    while let Some(item) = list.next()? {
        let mut fields = item.list()?;
        let address: [u8; 20] = fields.required()?.fixed()?;
        let mut topic_fields = fields.required()?.list()?;
        let mut topics = Vec::new();
        add_bloom(&mut bloom, &address);
        while let Some(topic) = topic_fields.next()? {
            let topic: Digest = topic.fixed()?;
            add_bloom(&mut bloom, &topic);
            topics.push(topic);
        }
        let data = fields.required()?.bytes()?.into();
        fields.finish()?;
        logs.push(Log {
            address,
            topics,
            data,
        });
    }
    if wire_bloom.is_some_and(|expected| expected != bloom) {
        return Err(Error::Bloom);
    }
    let encoded = match envelope {
        Some(envelope) => envelope.to_vec(),
        None => {
            let mut payload = status.raw().to_vec();
            payload.extend_from_slice(gas.raw());
            rlp::encode_bytes(&mut payload, &bloom);
            payload.extend_from_slice(logs_field.raw());
            let mut encoded = Vec::new();
            if kind != 0 {
                encoded.push(kind);
            }
            rlp::encode_list(&mut encoded, &payload);
            encoded
        }
    };
    Ok((
        Receipt {
            kind,
            outcome,
            cumulative_gas,
            bloom,
            logs,
        },
        encoded,
    ))
}

impl Log {
    pub(crate) fn json(
        &self,
        header: &Header,
        hash: Digest,
        index: usize,
        log_index: u64,
    ) -> Value {
        log_json(
            header,
            hash,
            index,
            log_index,
            &self.address,
            self.topics.iter().copied(),
            &self.data,
        )
    }
}

fn log_json(
    header: &Header,
    hash: Digest,
    index: usize,
    log_index: u64,
    address: &[u8; 20],
    topics: impl Iterator<Item = Digest>,
    data: &[u8],
) -> Value {
    json!({
        "address": data_hex(address),
        "topics": topics.map(|topic| data_hex(&topic)).collect::<Vec<_>>(),
        "data": data_hex(data),
        "blockHash": data_hex(&header.hash()),
        "blockNumber": format!("0x{:x}", header.number()),
        "blockTimestamp": format!("0x{:x}", header.timestamp()),
        "transactionHash": data_hex(&hash),
        "transactionIndex": format!("0x{index:x}"),
        "logIndex": format!("0x{log_index:x}"),
        "removed": false,
    })
}

fn data_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn created_address(sender: [u8; 20], nonce: u64) -> [u8; 20] {
    let mut payload = Vec::new();
    rlp::encode_bytes(&mut payload, &sender);
    rlp::encode_uint(&mut payload, nonce);
    let mut encoded = Vec::new();
    rlp::encode_list(&mut encoded, &payload);
    let hash = Keccak.hash(&encoded);
    let (_, address) = hash.split_at(12);
    let mut output = [0; 20];
    output.copy_from_slice(address);
    output
}

fn bloom_bits(digest: &Digest) -> impl Iterator<Item = (usize, u8)> {
    digest
        .chunks_exact(2)
        .take(BLOOM_POSITIONS)
        .filter_map(|pair| {
            let index = usize::from(u16::from_be_bytes(pair.try_into().ok()?)) & (BLOOM_BITS - 1);
            Some((BLOOM_BYTES - 1 - index / 8, 1 << (index % 8)))
        })
}

fn add_bloom(bloom: &mut [u8; BLOOM_BYTES], value: &[u8]) {
    for (byte, bit) in bloom_bits(&Keccak.hash(value)) {
        if let Some(byte) = bloom.get_mut(byte) {
            *byte |= bit;
        }
    }
}

pub fn bloom_has(bloom: &[u8; BLOOM_BYTES], value: &[u8]) -> bool {
    bloom_bits(&Keccak.hash(value))
        .all(|(byte, bit)| bloom.get(byte).is_some_and(|byte| byte & bit != 0))
}

#[cfg(test)]
pub(crate) fn log_fixture(address: [u8; 20], gas: u64) -> (Vec<u8>, Digest, [u8; BLOOM_BYTES]) {
    let mut payload = Vec::new();
    rlp::encode_bytes(&mut payload, &address);
    payload.push(0xc0); // Empty topic list.
    rlp::encode_bytes(&mut payload, &[]);
    let mut log = Vec::new();
    rlp::encode_list(&mut log, &payload);
    let mut receipt = Vec::new();
    rlp::encode_uint(&mut receipt, 0); // Legacy type in ETH/69.
    rlp::encode_uint(&mut receipt, 1); // Successful execution.
    rlp::encode_uint(&mut receipt, gas);
    rlp::encode_list(&mut receipt, &log);
    let mut item = Vec::new();
    rlp::encode_list(&mut item, &receipt);
    let (receipt, packed) = normalize(EthVersion::V69, Item::decode(&item).unwrap()).unwrap();
    let mut wire = Vec::new();
    rlp::encode_list(&mut wire, &item);
    let root = litepulse_verify::ordered::root(&Keccak, &[&packed]).unwrap();
    (wire, root, receipt.bloom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eth69_type_and_bloom_reconstruct_the_same_root_inputs() -> Result<(), Error> {
        // Typed EIP-1559, success, cumulative gas 1 and an empty logs list.
        let wire69 = [0xc4, 2, 1, 1, 0xc0];
        let (receipt, consensus) = normalize(EthVersion::V69, Item::decode(&wire69)?)?;
        assert_eq!(receipt.kind, 2);
        assert_eq!(receipt.bloom, [0; BLOOM_BYTES]);
        let mut wire68 = Vec::new();
        rlp::encode_bytes(&mut wire68, &consensus);
        let (previous, bytes) = normalize(EthVersion::V68, Item::decode(&wire68)?)?;
        assert_eq!(previous.cumulative_gas, 1);
        assert_eq!(bytes, consensus);
        assert!(matches!(
            normalize(EthVersion::V69, Item::decode(&[0xc4, 3, 1, 1, 0xc0])?),
            Err(Error::Shape)
        ));
        Ok(())
    }

    #[test]
    fn bloom_marks_all_three_positions() {
        let address = [0xab; 20];
        let topic = [0xef; 32];
        let mut bloom = [0; BLOOM_BYTES];
        assert!(!bloom_has(&bloom, &address));
        add_bloom(&mut bloom, &address);
        assert!(bloom_has(&bloom, &address));
        assert!(!bloom_has(&bloom, &topic));
        add_bloom(&mut bloom, &topic);
        assert!(bloom_has(&bloom, &topic));
    }
}
