#![allow(
    dead_code,
    reason = "Each fixture test target uses a subset of these readers."
)]

use litepulse_verify::trie::{Digest, Hasher};
use serde_json::Value;

#[derive(Clone, Copy)]
pub struct Keccak;

impl Hasher for Keccak {
    fn hash(&self, bytes: &[u8]) -> Digest {
        use tiny_keccak::{Hasher as _, Keccak as Engine};
        let mut engine = Engine::v256();
        let mut result = Digest::default();
        engine.update(bytes);
        engine.finalize(&mut result);
        result
    }
}

pub fn proof_fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../../pulselite/testdata/mainnet_proofs.json"
    ))
    .expect("recorded proof fixture")
}

pub fn hex(value: &Value) -> Vec<u8> {
    let digits = value
        .as_str()
        .expect("hex string")
        .strip_prefix("0x")
        .expect("0x prefix");
    let mut out = Vec::with_capacity(digits.len().div_ceil(2));
    let nibbles = |digit: &u8| (*digit as char).to_digit(16).expect("hex digit") as u8;
    let even = if digits.len().is_multiple_of(2) {
        digits.as_bytes()
    } else {
        out.push(nibbles(&digits.as_bytes()[0]));
        &digits.as_bytes()[1..]
    };
    out.extend(
        even.chunks_exact(2)
            .map(|pair| nibbles(&pair[0]) * 16 + nibbles(&pair[1])),
    );
    out
}

pub fn fixed<const N: usize>(value: &Value) -> [u8; N] {
    hex(value).try_into().expect("fixed-width field")
}

pub fn quantity(value: &Value) -> Vec<u8> {
    let bytes = hex(value);
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

pub fn slot(value: &Value) -> Digest {
    let bytes = hex(value);
    let mut p = Digest::default();
    let first = p.len() - bytes.len();
    p[first..].copy_from_slice(&bytes);
    p
}

pub fn nodes(value: &Value) -> Vec<Vec<u8>> {
    value
        .as_array()
        .expect("proof node list")
        .iter()
        .map(hex)
        .collect()
}

pub fn block_fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../../pulselite/testdata/mainnet_block.json"
    ))
    .expect("recorded block fixture")
}

pub fn header_wire(header: &Value) -> Vec<u8> {
    use litepulse_verify::rlp;
    let fields = [
        ("parentHash", false),
        ("sha3Uncles", false),
        ("miner", false),
        ("stateRoot", false),
        ("transactionsRoot", false),
        ("receiptsRoot", false),
        ("logsBloom", false),
        ("difficulty", true),
        ("number", true),
        ("gasLimit", true),
        ("gasUsed", true),
        ("timestamp", true),
        ("extraData", false),
        ("mixHash", false),
        ("nonce", false),
        ("baseFeePerGas", true),
        ("withdrawalsRoot", false),
        ("blobGasUsed", true),
        ("excessBlobGas", true),
        ("parentBeaconBlockRoot", false),
        ("requestsHash", false),
    ];
    // Trim only the optional suffix absent from the recorded fork's envelope.
    let wires: Vec<_> = fields
        .into_iter()
        .take_while(|(key, _)| header[key].is_string())
        .map(|(key, is_quantity)| {
            let bytes = if is_quantity {
                quantity(&header[key])
            } else {
                hex(&header[key])
            };
            rlp::encode_bytes(&bytes).expect("field")
        })
        .collect();
    let items: Vec<_> = wires
        .iter()
        .map(|wire| rlp::decode(wire).expect("field view"))
        .collect();
    rlp::encode_list(&items).expect("header wire")
}
