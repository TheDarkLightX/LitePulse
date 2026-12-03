//! Immutable compact backing for receipts that have passed commitment checks.

use litepulse_verify::{state::Address, trie::Digest};
use revm::primitives::U256;
use serde_json::Value;

use super::{
    BLOOM_BYTES, Error, Outcome, Receipt, ReceiptFields, ReceiptLocation, VerifiedReceipts,
    add_bloom, log_json, receipt_json,
};
use crate::{head::Header, history::VerifiedBody, transaction::Transaction};

const GAS_BYTES: usize = size_of::<u64>();
const TAG_BYTES: usize = size_of::<u8>();
const OFFSET_BYTES: usize = size_of::<u32>();
const ADDRESS_BYTES: usize = size_of::<Address>();
const TOPIC_BYTES: usize = size_of::<Digest>();
const RECEIPT_PREFIX: usize = GAS_BYTES + 2 * TAG_BYTES;
const LOG_PREFIX: usize = ADDRESS_BYTES + 2 * OFFSET_BYTES;
const FAILED: u8 = 0;
const SUCCEEDED: u8 = 1;
const POST_STATE: u8 = 2;

#[derive(Clone, Copy, Default)]
struct End {
    bytes: u32,
    logs: u32,
}

pub(crate) struct PackedReceipts {
    hash: Digest,
    base_fee: Option<U256>,
    arena: Box<[u8]>,
    ends: Box<[End]>,
}

impl VerifiedReceipts {
    pub(crate) fn into_packed(self, body: &VerifiedBody) -> Result<PackedReceipts, Error> {
        let base_fee = self.base_fee(body)?;
        let mut previous_gas = 0;
        for (receipt, raw) in self.receipts.iter().zip(body.transactions()) {
            receipt.transaction(raw)?;
            receipt.gas_used(previous_gas)?;
            previous_gas = receipt.cumulative_gas;
        }
        PackedReceipts::pack(self, base_fee)
    }
}

impl PackedReceipts {
    fn pack(verified: VerifiedReceipts, base_fee: Option<U256>) -> Result<Self, Error> {
        let mut ends = Vec::new();
        ends.try_reserve_exact(verified.receipts.len())
            .map_err(|_| Error::Shape)?;
        let mut end = End::default();
        for receipt in &verified.receipts {
            end.bytes = end
                .bytes
                .checked_add(record_bytes(receipt)?)
                .ok_or(Error::Shape)?;
            end.logs = end
                .logs
                .checked_add(width(receipt.logs.len())?)
                .ok_or(Error::Shape)?;
            ends.push(end);
        }

        let mut arena = Vec::new();
        arena
            .try_reserve_exact(index(end.bytes))
            .map_err(|_| Error::Shape)?;
        for receipt in verified.receipts {
            pack_record(&mut arena, receipt)?;
        }
        debug_assert_eq!(arena.len(), index(end.bytes));
        Ok(Self {
            hash: verified.hash,
            base_fee,
            arena: arena.into_boxed_slice(),
            ends: ends.into_boxed_slice(),
        })
    }

    #[cfg(test)]
    pub(crate) fn backing_bytes(&self) -> usize {
        self.arena.len() + size_of_val(self.ends.as_ref())
    }

    pub(crate) fn record(
        &self,
        body: &VerifiedBody,
        index: usize,
        sender: Address,
        hash: Digest,
    ) -> Result<Value, Error> {
        let header = body.header();
        if header.hash() != self.hash {
            return Err(Error::Shape);
        }
        let receipt = self.get(index).ok_or(Error::Shape)?;
        let transaction = Transaction::decode(body.transactions().get(index).ok_or(Error::Shape)?)?;
        if transaction.tx_type() != receipt.kind {
            return Err(Error::Shape);
        }
        let location = ReceiptLocation {
            header,
            hash,
            index,
            sender,
            base_fee: self.base_fee,
        };
        Ok(receipt.record(&transaction, location))
    }

    pub(crate) fn logs(&self) -> impl Iterator<Item = (usize, u64, PackedLog<'_>)> {
        let starts = std::iter::once(End::default()).chain(self.ends.iter().copied());
        starts.zip(self.ends.iter().copied()).enumerate().flat_map(
            move |(position, (start, end))| {
                let record = &self.arena[index(start.bytes)..index(end.bytes)];
                let tag = record[GAS_BYTES + TAG_BYTES];
                let prefix = RECEIPT_PREFIX + usize::from(tag == POST_STATE) * TOPIC_BYTES;
                let logs = Logs {
                    rest: &record[prefix..],
                    next: start.logs,
                    end: end.logs,
                };
                logs.map(move |log| (position, log.log_index, log))
            },
        )
    }

    #[cfg(test)]
    fn iter(&self) -> impl ExactSizeIterator<Item = PackedReceipt<'_>> + '_ {
        (0..self.ends.len()).map(|position| self.get(position).expect("packed receipt end"))
    }

    fn get(&self, position: usize) -> Option<PackedReceipt<'_>> {
        let end = *self.ends.get(position)?;
        let before = position.checked_sub(1).map(|previous| self.ends[previous]);
        let start = before.unwrap_or_default();
        let record = &self.arena[index(start.bytes)..index(end.bytes)];
        let previous_gas = match before {
            None => 0,
            Some(_) => {
                let previous_start = position.checked_sub(2).map_or(0, |i| self.ends[i].bytes);
                let previous = &self.arena[index(previous_start)..index(start.bytes)];
                let (gas, _) = fixed(previous);
                u64::from_le_bytes(*gas)
            }
        };
        let (gas, rest) = fixed(record);
        let (&[kind, tag], rest) = fixed(rest);
        let cumulative_gas = u64::from_le_bytes(*gas);
        let gas_used = cumulative_gas
            .checked_sub(previous_gas)
            .expect("verified cumulative gas");
        let (outcome, logs) = match tag {
            FAILED => (Outcome::Status(false), rest),
            SUCCEEDED => (Outcome::Status(true), rest),
            POST_STATE => {
                let (root, rest) = fixed(rest);
                (Outcome::PostState(*root), rest)
            }
            _ => unreachable!("packed receipt outcome"),
        };
        Some(PackedReceipt {
            kind,
            outcome,
            cumulative_gas,
            gas_used,
            logs,
            first_log: start.logs,
            next_receipt_log: end.logs,
        })
    }
}

struct PackedReceipt<'a> {
    kind: u8,
    outcome: Outcome,
    cumulative_gas: u64,
    gas_used: u64,
    logs: &'a [u8],
    first_log: u32,
    next_receipt_log: u32,
}

impl<'a> PackedReceipt<'a> {
    fn logs(&self) -> Logs<'a> {
        Logs {
            rest: self.logs,
            next: self.first_log,
            end: self.next_receipt_log,
        }
    }

    fn record(&self, transaction: &Transaction<'_>, location: ReceiptLocation<'_>) -> Value {
        let mut bloom = [0; BLOOM_BYTES];
        let logs = self
            .logs()
            .map(|log| {
                log.add_to_bloom(&mut bloom);
                log.json(
                    location.header,
                    location.hash,
                    location.index,
                    log.log_index,
                )
            })
            .collect();
        receipt_json(
            ReceiptFields {
                kind: self.kind,
                outcome: self.outcome,
                cumulative_gas: self.cumulative_gas,
                gas_used: self.gas_used,
                bloom: &bloom,
                logs,
            },
            transaction,
            location,
        )
    }
}

struct Logs<'a> {
    rest: &'a [u8],
    next: u32,
    end: u32,
}

impl<'a> Iterator for Logs<'a> {
    type Item = PackedLog<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next == self.end {
            debug_assert!(self.rest.is_empty());
            return None;
        }
        let (address, rest) = fixed(self.rest);
        let (topics, rest) = fixed(rest);
        let (data, rest) = fixed(rest);
        let (topics, rest) = rest.split_at(index(u32::from_le_bytes(*topics)) * TOPIC_BYTES);
        let (topics, remainder) = topics.as_chunks::<TOPIC_BYTES>();
        debug_assert!(remainder.is_empty());
        let (data, rest) = rest.split_at(index(u32::from_le_bytes(*data)));
        let log_index = self.next;
        self.rest = rest;
        self.next += 1;
        Some(PackedLog {
            address,
            topics,
            data,
            log_index: u64::from(log_index),
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let count = index(self.end - self.next);
        (count, Some(count))
    }
}

impl ExactSizeIterator for Logs<'_> {}

pub(crate) struct PackedLog<'a> {
    address: &'a Address,
    topics: &'a [Digest],
    data: &'a [u8],
    log_index: u64,
}

impl PackedLog<'_> {
    pub(crate) fn address(&self) -> &Address {
        self.address
    }

    pub(crate) fn topics(&self) -> &[Digest] {
        self.topics
    }

    pub(crate) fn json(&self, header: &Header, hash: Digest, index: usize, ordinal: u64) -> Value {
        debug_assert_eq!(ordinal, self.log_index);
        log_json(
            header,
            hash,
            index,
            self.log_index,
            self.address,
            self.topics.iter().copied(),
            self.data,
        )
    }

    fn add_to_bloom(&self, bloom: &mut [u8; BLOOM_BYTES]) {
        add_bloom(bloom, self.address);
        for topic in self.topics {
            add_bloom(bloom, topic);
        }
    }
}

fn record_bytes(receipt: &Receipt) -> Result<u32, Error> {
    let root = if matches!(receipt.outcome, Outcome::PostState(_)) {
        TOPIC_BYTES
    } else {
        0
    };
    let total = receipt
        .logs
        .iter()
        .try_fold(RECEIPT_PREFIX + root, |used, log| {
            let topics = log.topics.len().checked_mul(TOPIC_BYTES)?;
            used.checked_add(LOG_PREFIX)?
                .checked_add(topics)?
                .checked_add(log.data.len())
        })
        .ok_or(Error::Shape)?;
    width(total)
}

fn pack_record(arena: &mut Vec<u8>, receipt: Receipt) -> Result<(), Error> {
    arena.extend_from_slice(&receipt.cumulative_gas.to_le_bytes());
    arena.push(receipt.kind);
    match receipt.outcome {
        Outcome::Status(false) => arena.push(FAILED),
        Outcome::Status(true) => arena.push(SUCCEEDED),
        Outcome::PostState(root) => {
            arena.push(POST_STATE);
            arena.extend_from_slice(&root);
        }
    }
    for log in receipt.logs {
        arena.extend_from_slice(&log.address);
        arena.extend_from_slice(&width(log.topics.len())?.to_le_bytes());
        arena.extend_from_slice(&width(log.data.len())?.to_le_bytes());
        arena.extend_from_slice(log.topics.as_flattened());
        arena.extend_from_slice(&log.data);
    }
    Ok(())
}

fn width(value: usize) -> Result<u32, Error> {
    u32::try_from(value).map_err(|_| Error::Shape)
}

fn index(value: u32) -> usize {
    usize::try_from(value).expect("receipt arena offsets fit in usize")
}

fn fixed<const N: usize>(bytes: &[u8]) -> (&[u8; N], &[u8]) {
    bytes
        .split_first_chunk()
        .expect("packed receipt field width")
}

#[cfg(test)]
mod tests {
    use super::super::Log;
    use super::*;

    fn record(kind: u8, outcome: Outcome, gas: u64, logs: Vec<Log>) -> Receipt {
        let mut bloom = [0; BLOOM_BYTES];
        for log in &logs {
            add_bloom(&mut bloom, &log.address);
            for topic in &log.topics {
                add_bloom(&mut bloom, topic);
            }
        }
        Receipt {
            kind,
            outcome,
            cumulative_gas: gas,
            bloom,
            logs,
        }
    }

    #[test]
    fn empty_block_has_no_backing() {
        let verified = VerifiedReceipts {
            hash: [0; TOPIC_BYTES],
            receipts: Vec::new(),
        };
        let packed = PackedReceipts::pack(verified, None).unwrap();
        assert_eq!(packed.backing_bytes(), 0);
        assert!(packed.get(0).is_none());
        assert_eq!(packed.iter().len(), 0);
    }

    #[test]
    fn packed_projection_matches_the_parsed_receipt_and_log_bytes() {
        use crate::head::{BlockSelector, fixture_window};

        let header = fixture_window().resolve(BlockSelector::Latest).unwrap();
        // EIP-155's published signed legacy transaction fixture.
        let raw = hex::decode(concat!(
            "f86c098504a817c80082520894",
            "3535353535353535353535353535353535353535",
            "880de0b6b3a76400008025a0",
            "28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a0",
            "67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        ))
        .unwrap();
        let transaction = Transaction::decode(&raw).unwrap();
        let location = ReceiptLocation {
            header: &header,
            hash: transaction.hash(),
            index: 0,
            sender: transaction.sender().unwrap(),
            base_fee: None,
        };
        for outcome in [
            Outcome::Status(false),
            Outcome::Status(true),
            Outcome::PostState([19; TOPIC_BYTES]),
        ] {
            let parsed = record(
                0,
                outcome,
                21_000,
                vec![Log {
                    address: [42; ADDRESS_BYTES],
                    topics: vec![[7; TOPIC_BYTES], [8; TOPIC_BYTES]],
                    data: Box::new([31, 0, 255]),
                }],
            );
            let expected_log = parsed.logs[0].json(&header, location.hash, 0, 0);
            let expected_record = parsed.record(&transaction, location, 21_000, 0);
            let verified = VerifiedReceipts {
                hash: header.hash(),
                receipts: vec![parsed],
            };
            let packed = PackedReceipts::pack(verified, None).unwrap();
            let actual_record = packed.get(0).unwrap().record(&transaction, location);
            let (_, ordinal, log) = packed.logs().next().unwrap();
            let actual_log = log.json(&header, location.hash, 0, ordinal);
            assert_eq!(
                serde_json::to_vec(&actual_record).unwrap(),
                serde_json::to_vec(&expected_record).unwrap()
            );
            assert_eq!(
                serde_json::to_vec(&actual_log).unwrap(),
                serde_json::to_vec(&expected_log).unwrap()
            );
        }
    }

    #[test]
    fn records_preserve_gas_bloom_fields_and_global_log_indices() {
        let logs = vec![
            Log {
                address: [1; ADDRESS_BYTES],
                topics: vec![],
                data: Box::new([]),
            },
            Log {
                address: [2; ADDRESS_BYTES],
                topics: vec![[3; TOPIC_BYTES], [4; TOPIC_BYTES]],
                data: Box::new([0, 255]),
            },
        ];
        let first = record(0, Outcome::Status(true), 2, logs);
        let middle = record(1, Outcome::Status(false), 5, vec![]);
        let last = record(
            2,
            Outcome::PostState([5; TOPIC_BYTES]),
            13,
            vec![Log {
                address: [6; ADDRESS_BYTES],
                topics: vec![[7; TOPIC_BYTES]],
                data: Box::new([8]),
            }],
        );
        let blooms = [first.bloom, middle.bloom, last.bloom];
        let verified = VerifiedReceipts {
            hash: [9; TOPIC_BYTES],
            receipts: vec![first, middle, last],
        };
        let packed = PackedReceipts::pack(verified, None).unwrap();
        let expected_arena =
            3 * RECEIPT_PREFIX + TOPIC_BYTES + 3 * LOG_PREFIX + 3 * TOPIC_BYTES + 3;
        assert_eq!(
            packed.backing_bytes(),
            expected_arena + 3 * size_of::<End>()
        );
        let records: Vec<_> = packed.iter().collect();
        assert!(packed.get(3).is_none());
        let ordinals: Vec<_> = packed
            .logs()
            .map(|(position, ordinal, _)| (position, ordinal))
            .collect();
        assert_eq!(ordinals, [(0, 0), (0, 1), (2, 2)]);
        assert!(matches!(records[0].outcome, Outcome::Status(true)));
        assert!(matches!(records[1].outcome, Outcome::Status(false)));
        assert!(matches!(records[2].outcome, Outcome::PostState(root) if root == [5; TOPIC_BYTES]));
        for (receipt, (kind, cumulative, gas, bloom)) in records.iter().zip([
            (0, 2, 2, blooms[0]),
            (1, 5, 3, blooms[1]),
            (2, 13, 8, blooms[2]),
        ]) {
            assert_eq!(
                (receipt.kind, receipt.cumulative_gas, receipt.gas_used),
                (kind, cumulative, gas)
            );
            let mut reconstructed = [0; BLOOM_BYTES];
            for log in receipt.logs() {
                log.add_to_bloom(&mut reconstructed);
            }
            assert_eq!(reconstructed, bloom);
        }
        let mut logs = records[0].logs();
        assert_eq!(logs.len(), 2);
        let one = logs.next().unwrap();
        assert_eq!(
            (one.address, one.topics, one.data, one.log_index),
            (&[1; ADDRESS_BYTES], &[][..], &[][..], 0)
        );
        let two = logs.next().unwrap();
        assert_eq!(
            (two.address, two.topics, two.data, two.log_index),
            (
                &[2; ADDRESS_BYTES],
                &[[3; TOPIC_BYTES], [4; TOPIC_BYTES]][..],
                &[0, 255][..],
                1
            )
        );
        assert!(logs.next().is_none());
        assert_eq!(records[1].logs().len(), 0);
        let three = records[2].logs().next().unwrap();
        assert_eq!(
            (three.address, three.topics, three.data, three.log_index),
            (&[6; ADDRESS_BYTES], &[[7; TOPIC_BYTES]][..], &[8][..], 2)
        );
    }
}
