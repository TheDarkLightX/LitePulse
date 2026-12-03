//! Receipt normalization and checking against an authenticated header.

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
use serde_json::{Value, json};

use crate::{
    head::Header,
    history::{HeaderFields, VerifiedBody},
    peers::{PeerPool, PoolError, WaveCounts},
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

struct Log {
    address: [u8; 20],
    topics: Vec<Digest>,
    data: Box<[u8]>,
}

pub struct VerifiedReceipts {
    hash: Digest,
    receipts: Vec<Receipt>,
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
        let parsed = header::Header::decode(header.wire()).map_err(Error::Commitment)?;
        let values: Vec<_> = values.iter().map(Vec::as_slice).collect();
        parsed
            .check_receipts(&Keccak, &values)
            .map_err(Error::Commitment)?;
        let fields = HeaderFields::decode(header).map_err(Error::Header)?;
        if fields.gas_used() != previous_gas {
            return Err(Error::Gas);
        }
        Ok(Self {
            hash: header.hash(),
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
        let header = body.header();
        if header.hash() != self.hash || body.transactions().len() != self.receipts.len() {
            return Err(Error::Shape);
        }
        let base = HeaderFields::decode(header)
            .map_err(Error::Header)?
            .base_fee();
        let mut previous_gas = 0;
        let mut next_log = 0_u64;
        self.receipts.iter().zip(body.transactions()).enumerate().map(|(index, (receipt, raw_tx))| {
            let transaction = Transaction::decode(raw_tx)?;
            if transaction.tx_type() != receipt.kind {
                return Err(Error::Shape);
            }
            let from = transaction.sender()?;
            let hash = transaction.hash();
            let to = transaction.to();
            let gas_used = receipt.cumulative_gas.checked_sub(previous_gas).ok_or(Error::Gas)?;
            previous_gas = receipt.cumulative_gas;
            let mut logs = Vec::new();
            for log in &receipt.logs {
                logs.push(log.json(header, hash, index, next_log));
                next_log = next_log.checked_add(1).ok_or(Error::Shape)?;
            }
            let mut fields = json!({
                "blockHash": data_hex(&header.hash()),
                "blockNumber": format!("0x{:x}", header.number()),
                "transactionHash": data_hex(&hash),
                "transactionIndex": format!("0x{index:x}"),
                "from": data_hex(&from),
                "to": to.map(|address| data_hex(&address)),
                "contractAddress": to.is_none().then(|| data_hex(&created_address(from, transaction.nonce()))),
                "gasUsed": format!("0x{gas_used:x}"),
                "cumulativeGasUsed": format!("0x{:x}", receipt.cumulative_gas),
                "logs": logs,
                "logsBloom": data_hex(&receipt.bloom),
                "type": format!("0x{:x}", receipt.kind),
                "effectiveGasPrice": format!("0x{:x}", transaction.effective_gas_price(base)),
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
            Ok(fields)
        }).collect()
    }
}

pub fn fetch(
    peers: &PeerPool,
    body: &VerifiedBody,
    deadline: Instant,
) -> Result<VerifiedReceipts, PoolError<Error>> {
    fetch_observed(
        peers,
        body,
        deadline,
        usize::MAX,
        &mut WaveCounts::default(),
    )
}

pub fn fetch_observed(
    peers: &PeerPool,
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
    fn json(&self, header: &Header, hash: Digest, index: usize, log_index: u64) -> Value {
        json!({
            "address": data_hex(&self.address),
            "topics": self.topics.iter().map(|topic| data_hex(topic)).collect::<Vec<_>>(),
            "data": data_hex(&self.data),
            "blockHash": data_hex(&header.hash()),
            "blockNumber": format!("0x{:x}", header.number()),
            "blockTimestamp": format!("0x{:x}", header.timestamp()),
            "transactionHash": data_hex(&hash),
            "transactionIndex": format!("0x{index:x}"),
            "logIndex": format!("0x{log_index:x}"),
            "removed": false,
        })
    }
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
