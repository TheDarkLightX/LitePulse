//! Replay a recorded history exchange against an independently supplied header hash.

use std::{env, error::Error, fs, path::PathBuf, sync::Arc};

use litepulse_verify::{
    header as kernel,
    trie::{Digest, Hasher},
};
use litepulse_wire::{
    messages::Eth,
    rlp::{ListItem, encode_bytes, encode_list},
    session::EthVersion,
};
use serde_json::Value;

use super::fixture_header;
use crate::{
    history::{self, VerifiedBody},
    read::Keccak,
    receipts::{self, VerifiedReceipts},
};

// The zero-based commitments in the execution header's canonical RLP list.
const OMMERS_FIELD: usize = 1;
const RECEIPTS_FIELD: usize = 5;

#[test]
#[ignore = "set LP_HISTORY_CAPTURE to a staged capture directory and LP_HISTORY_ETH to 68 or 69"]
fn captured_history() -> Result<(), Box<dyn Error>> {
    let root =
        PathBuf::from(env::var_os("LP_HISTORY_CAPTURE").ok_or("LP_HISTORY_CAPTURE is required")?);
    let version = match env::var("LP_HISTORY_ETH").as_deref() {
        Ok("68") => EthVersion::V68,
        Ok("69") => EthVersion::V69,
        _ => return Err("LP_HISTORY_ETH must be 68 or 69".into()),
    };
    let read = |name| fs::read(root.join(name));
    let metadata: Value = serde_json::from_slice(&read("trusted-header.json")?)?;
    let block_hash = named_hash(&metadata)?;
    let header_packet = read("headers.response.rlp")?;
    let body_packet = read("bodies.response.rlp")?;
    let receipt_packet = read("receipts.response.rlp")?;

    let Eth::BlockHeaders { headers, .. } =
        Eth::decode(version.number(), Eth::BLOCK_HEADERS, &header_packet)?
    else {
        return Err("capture did not contain block headers".into());
    };
    let mut matching = headers
        .iter()
        .filter(|item| Keccak.hash(item.raw()) == block_hash);
    let &named = matching
        .next()
        .ok_or("capture omitted the independently named header")?;
    assert!(
        matching.next().is_none(),
        "capture contains duplicate copies of the named header"
    );
    let header = fixture_header(block_hash, named.raw())?;
    assert_eq!(header.hash(), block_hash);

    let Eth::BlockBodies { bodies, .. } =
        Eth::decode(version.number(), Eth::BLOCK_BODIES, &body_packet)?
    else {
        return Err("capture did not contain block bodies".into());
    };
    let [body_item] = bodies.as_slice() else {
        return Err("capture was expected to return exactly one block body".into());
    };
    let body = VerifiedBody::check(Arc::clone(&header), body_item.raw())?;

    let Eth::Receipts { receipts, .. } =
        Eth::decode(version.number(), Eth::RECEIPTS, &receipt_packet)?
    else {
        return Err("capture did not contain receipts".into());
    };
    let [receipt_item] = receipts.as_slice() else {
        return Err("capture was expected to return exactly one block's receipts".into());
    };
    let receipts = VerifiedReceipts::check(&body, version, receipt_item.raw())?;
    let receipt_count = receipts.cumulative_gas().len();
    assert_eq!(receipt_count, body.transactions().len());

    assert!(fixture_header(changed(block_hash), named.raw()).is_err());
    let wrong_ommers = change_commitment(named, OMMERS_FIELD)?;
    let wrong_header = fixture_header(Keccak.hash(&wrong_ommers), &wrong_ommers)?;
    assert!(matches!(
        VerifiedBody::check(wrong_header, body_item.raw()),
        Err(history::Error::OmmersHash)
    ));

    let wrong_receipts = change_commitment(named, RECEIPTS_FIELD)?;
    let wrong_header = fixture_header(Keccak.hash(&wrong_receipts), &wrong_receipts)?;
    let wrong_body = VerifiedBody::check(wrong_header, body_item.raw())?;
    assert!(matches!(
        VerifiedReceipts::check(&wrong_body, version, receipt_item.raw()),
        Err(receipts::Error::Commitment(
            kernel::Error::ReceiptsRootMismatch
        ))
    ));

    let (_, truncated_body) = body_item.raw().split_last().ok_or("missing body bytes")?;
    let (_, truncated_receipts) = receipt_item
        .raw()
        .split_last()
        .ok_or("missing receipt bytes")?;
    assert!(VerifiedBody::check(Arc::clone(&header), truncated_body).is_err());
    assert!(VerifiedReceipts::check(&body, version, truncated_receipts).is_err());

    println!(
        "captured_history eth={} block={} hash=0x{} headers={} txs={} withdrawals={} receipts={} refusals=5",
        version.number(),
        header.number(),
        hex::encode(block_hash),
        headers.len(),
        body.transactions().len(),
        body.withdrawals()
            .map_or(0, |withdrawals| withdrawals.len()),
        receipt_count,
    );
    Ok(())
}

fn named_hash(metadata: &Value) -> Result<Digest, Box<dyn Error>> {
    // Live controls retain an RPC envelope; the loopback manifest names `head`.
    let name = ["/result/hash", "/hash", "/head"]
        .into_iter()
        .find_map(|pointer| metadata.pointer(pointer).and_then(Value::as_str))
        .ok_or("trusted metadata must name a block hash")?;
    let mut hash = Digest::default();
    hex::decode_to_slice(name.strip_prefix("0x").unwrap_or(name), &mut hash)?;
    Ok(hash)
}

fn changed(mut digest: Digest) -> Digest {
    let [first, ..] = &mut digest;
    *first ^= 1;
    digest
}

fn change_commitment(header: ListItem<'_>, position: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    // Construct a different, well-formed test header while preserving every other field.
    let mut fields = header.list();
    let mut payload = Vec::new();
    for _ in 0..position {
        payload.extend_from_slice(fields.required()?.raw());
    }
    let commitment = changed(fields.required()?.fixed()?);
    encode_bytes(&mut payload, &commitment);
    while let Some(field) = fields.next()? {
        payload.extend_from_slice(field.raw());
    }
    let mut wire = Vec::new();
    encode_list(&mut wire, &payload);
    Ok(wire)
}
