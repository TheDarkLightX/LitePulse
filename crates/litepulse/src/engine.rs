//! RPC-mode Engine API. Beacon REST supplies the canonical execution head.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use litepulse_verify::{
    network::Network,
    ordered,
    state::{Address, Word, parse_storage_key},
    trie::{Digest, Hasher},
};
use litepulse_wire::rlp::{encode_bytes, encode_list, encode_uint};
use revm::primitives::U256;
use serde_json::{Value, json};

use crate::{
    follow::Follower,
    head::{BlockSelector, Header},
    history::{BLOOM_BYTES, VerifiedBody, fetch_body},
    jwt::JwtSecret,
    peers::Requester,
    read::Keccak,
    rpc::{
        Rpc,
        envelope::{RpcError, encode},
        fixed_hex,
    },
    serve::{Request, Response},
    transaction::Transaction,
};

// Engine API error codes from the JSON-RPC, Paris, Shanghai and Cancun specifications.
const INVALID_PARAMS: i32 = -32602;
const UNKNOWN_PAYLOAD: i32 = -38001;
const INVALID_ATTRIBUTES: i32 = -38003;
const TOO_LARGE_REQUEST: i32 = -38004;
const UNSUPPORTED_FORK: i32 = -38005;

/// The selected network's Shanghai activation time.
fn shanghai_time() -> u64 {
    Network::selected().params().shanghai_time
}
// Shanghai Engine API and pulselite/internal/engineapi/api.go:616,630.
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_RANGE_LIMIT: u64 = 1024;
// Execution payload extraData is bounded to one word. Header nonce is eight bytes.
const EXTRA_DATA_LIMIT: usize = size_of::<Word>();
const HEADER_NONCE_BYTES: usize = size_of::<u64>();
const PAYLOAD_ID_BYTES: usize = 8;

const CAPABILITIES: &[&str] = &[
    "engine_exchangeCapabilities",
    "engine_exchangeTransitionConfigurationV1",
    "engine_getClientVersionV1",
    "engine_newPayloadV1",
    "engine_newPayloadV2",
    "engine_forkchoiceUpdatedV1",
    "engine_forkchoiceUpdatedV2",
    "engine_getPayloadV1",
    "engine_getPayloadV2",
    "engine_getPayloadBodiesByHashV1",
    "engine_getPayloadBodiesByRangeV1",
];

pub struct Engine {
    secret: JwtSecret,
}

impl Engine {
    pub fn new(secret: JwtSecret) -> Self {
        Self { secret }
    }

    pub fn reply(
        &self,
        request: Request<'_>,
        rpc: &Rpc,
        follower: Option<&Follower>,
    ) -> serde_json::Result<Response> {
        if let Err(error) = self.secret.authorize(request.authorization) {
            return Ok(error.response());
        }
        let target = request
            .target
            .split_once('?')
            .map_or(request.target, |(path, _)| path);
        if target == "/" && request.method == "OPTIONS" {
            return Ok(Response::json(Vec::new()));
        }
        if target != "/" || !matches!(request.method, "POST" | "GET") {
            return Ok(Response {
                status: "404 Not Found",
                body: Vec::new(),
                headers: Vec::new(),
            });
        }
        encode(rpc.request_trace(), request.body, |method, params| {
            if method.starts_with("engine_") {
                dispatch_engine(follower, method, params)
            } else if ["eth_", "net_", "web3_"]
                .iter()
                .any(|prefix| method.starts_with(prefix))
            {
                // Execution history remains restricted to the checked local window.
                rpc.dispatch(follower, method, params)
            } else {
                Err(RpcError::method_not_found(method))
            }
        })
        .map(Response::json)
    }
}

/// An authenticated forkchoice's proposal for the safe pointer. Its hashes
/// are used only to select already linked Beacon headers.
pub(crate) struct SafeUpdate {
    head: Digest,
    safe: Digest,
}

impl SafeUpdate {
    pub(crate) fn head(&self) -> Digest {
        self.head
    }

    pub(crate) fn safe(&self) -> Digest {
        self.safe
    }
}

#[cfg(test)]
pub(crate) fn fixture_safe_update(head: Digest, safe: Digest) -> SafeUpdate {
    SafeUpdate { head, safe }
}

#[derive(Clone, Copy)]
enum Version {
    V1 = 1,
    V2 = 2,
    V3 = 3,
}

fn dispatch_engine(
    follower: Option<&Follower>,
    method: &str,
    params: Option<&Value>,
) -> Result<Value, RpcError> {
    match method {
        "engine_exchangeCapabilities" => {
            let [offered] = arguments(params)?;
            if !offered.is_null() {
                let entries = offered.as_array().ok_or_else(invalid_params)?;
                if entries.iter().any(|value| !value.is_string()) {
                    return Err(invalid_params());
                }
            }
            Ok(json!(CAPABILITIES))
        }
        "engine_exchangeTransitionConfigurationV1" => {
            let [config] = arguments(params)?;
            let difficulty = quantity_word(field(config, "terminalTotalDifficulty")?)?;
            let hash: Digest = fixed(field(config, "terminalBlockHash")?)?;
            let number = quantity(field(config, "terminalBlockNumber")?)?;
            Ok(json!({
                "terminalTotalDifficulty": format!("0x{difficulty:x}"),
                "terminalBlockHash": hex_data(&hash),
                "terminalBlockNumber": format!("0x{number:x}"),
            }))
        }
        "engine_getClientVersionV1" => {
            let [version] = arguments(params)?;
            if !version.is_object() {
                return Err(invalid_params());
            }
            for field in ["code", "name", "version", "commit"] {
                if version.get(field).is_some_and(|value| !value.is_string()) {
                    return Err(invalid_params());
                }
            }
            Ok(
                json!([{"code":"PL", "name":"pulselite", "version":concat!("v", env!("CARGO_PKG_VERSION")), "commit":"0x00000000"}]),
            )
        }
        "engine_newPayloadV1" => new_payload(Version::V1, params),
        "engine_newPayloadV2" => new_payload(Version::V2, params),
        "engine_newPayloadV3" => new_payload(Version::V3, params),
        "engine_forkchoiceUpdatedV1" => forkchoice(Version::V1, follower, params),
        "engine_forkchoiceUpdatedV2" => forkchoice(Version::V2, follower, params),
        "engine_forkchoiceUpdatedV3" => forkchoice(Version::V3, follower, params),
        "engine_getPayloadV1" | "engine_getPayloadV2" => {
            let [id] = arguments(params)?;
            let [version, ..]: [u8; PAYLOAD_ID_BYTES] = fixed(id)?;
            let accepted = version == Version::V1 as u8
                || (method == "engine_getPayloadV2" && version == Version::V2 as u8);
            if !accepted {
                return Err(unsupported_fork());
            }
            Err(RpcError::new(UNKNOWN_PAYLOAD, "Unknown payload"))
        }
        "engine_getPayloadBodiesByHashV1" => {
            let [hashes] = arguments(params)?;
            let hashes = hash_array(hashes)?;
            Ok(payload_bodies(
                follower,
                hashes.into_iter().map(|hash| BlockSelector::Hash {
                    hash,
                    require_canonical: false,
                }),
            ))
        }
        "engine_getPayloadBodiesByRangeV1" => {
            let [start, count] = arguments(params)?;
            let (start, count) = (quantity(start)?, quantity(count)?);
            if start == 0 || count == 0 {
                return Err(engine_invalid_params(format!(
                    "invalid start or count: {start} {count}"
                )));
            }
            if count > BODY_RANGE_LIMIT {
                return Err(engine_error(
                    TOO_LARGE_REQUEST,
                    "Too large request",
                    format!("requested count too large: {count}"),
                ));
            }
            let end = start
                .checked_add(count)
                .ok_or_else(|| engine_invalid_params("block range overflows"))?;
            Ok(payload_bodies(
                follower,
                (start..end).map(BlockSelector::Number),
            ))
        }
        _ => Err(RpcError::method_not_found(method)),
    }
}

fn forkchoice(
    version: Version,
    follower: Option<&Follower>,
    params: Option<&Value>,
) -> Result<Value, RpcError> {
    let params = params
        .and_then(Value::as_array)
        .ok_or_else(invalid_params)?;
    let (state, attributes) = match params.as_slice() {
        [state] => (state, None),
        [state, attributes] => (state, Some(attributes).filter(|value| !value.is_null())),
        _ => return Err(invalid_params()),
    };
    let head: Digest = optional_fixed(state, "headBlockHash")?.unwrap_or_default();
    let safe: Digest = optional_fixed(state, "safeBlockHash")?.unwrap_or_default();
    let _finalized: Option<Digest> = optional_fixed(state, "finalizedBlockHash")?;
    if !state.is_object() {
        return Err(invalid_params());
    }
    if let Some(attributes) = attributes {
        quantity(field(attributes, "timestamp")?)?;
        fixed::<32>(field(attributes, "prevRandao")?)?;
        fixed::<20>(field(attributes, "suggestedFeeRecipient")?)?;
        let withdrawals = withdrawals(attributes)?;
        let beacon_root: Option<Digest> = optional_fixed(attributes, "parentBeaconBlockRoot")?;
        if matches!(version, Version::V1) && withdrawals.is_some() {
            return Err(engine_error(
                INVALID_ATTRIBUTES,
                "Invalid payload attributes",
                "withdrawals not supported in V1",
            ));
        }
        if matches!(version, Version::V2) && beacon_root.is_some() {
            return Err(engine_error(
                INVALID_ATTRIBUTES,
                "Invalid payload attributes",
                "parentBeaconBlockRoot not supported in V2",
            ));
        }
    }
    if matches!(version, Version::V3) {
        return Err(unsupported_fork());
    }
    if head == Digest::default() {
        return Ok(forkchoice_result("INVALID"));
    }
    if let Some(follower) = follower
        && let Ok(mut window) = follower.window().write()
    {
        window.observe_engine_safe(SafeUpdate { head, safe });
    }
    Ok(forkchoice_result("SYNCING"))
}

fn forkchoice_result(status: &str) -> Value {
    json!({"payloadStatus": payload_status(status, None), "payloadId": null})
}

fn payload_status(status: &str, detail: Option<String>) -> Value {
    json!({"status": status, "latestValidHash": null, "validationError": detail})
}

fn new_payload(version: Version, params: Option<&Value>) -> Result<Value, RpcError> {
    let value = if matches!(version, Version::V3) {
        let params = params
            .and_then(Value::as_array)
            .ok_or_else(invalid_params)?;
        let (payload, hashes, parent) = match params.as_slice() {
            [payload, hashes] => (payload, hashes, None),
            [payload, hashes, parent] => (
                payload,
                hashes,
                Some(parent).filter(|value| !value.is_null()),
            ),
            _ => return Err(invalid_params()),
        };
        if !hashes.is_null() {
            hash_array(hashes)?;
        }
        if let Some(parent) = parent {
            fixed::<32>(parent)?;
        }
        payload
    } else {
        let [payload] = arguments(params)?;
        payload
    };
    let payload = Payload::parse(value)?;
    match version {
        Version::V1 if payload.withdrawals.is_some() => {
            return Err(engine_invalid_params("withdrawals not supported in V1"));
        }
        Version::V2 => {
            let shanghai = payload.timestamp >= shanghai_time();
            match (
                shanghai,
                payload.withdrawals.is_some(),
                payload.has_blob_fields,
            ) {
                (true, false, _) => {
                    return Err(engine_invalid_params("nil withdrawals post-shanghai"));
                }
                (false, true, _) => {
                    return Err(engine_invalid_params("non-nil withdrawals pre-shanghai"));
                }
                (_, _, true) => {
                    return Err(engine_invalid_params("blob fields not supported in V2"));
                }
                _ => (),
            }
        }
        Version::V3 => return Err(unsupported_fork()),
        Version::V1 => (),
    }
    Ok(match payload.check_hash() {
        Ok(()) => payload_status("SYNCING", None),
        Err(detail) => payload_status("INVALID", Some(detail)),
    })
}

struct Payload {
    parent_hash: Digest,
    fee_recipient: Address,
    state_root: Digest,
    receipts_root: Digest,
    logs_bloom: Vec<u8>,
    prev_randao: Digest,
    number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    extra_data: Vec<u8>,
    base_fee: U256,
    claimed_hash: Digest,
    transactions: Vec<Vec<u8>>,
    withdrawals: Option<Vec<Withdrawal>>,
    has_blob_fields: bool,
}

impl Payload {
    fn parse(value: &Value) -> Result<Self, RpcError> {
        let transactions = field(value, "transactions")?
            .as_array()
            .ok_or_else(invalid_params)?;
        let excess = value
            .get("excessBlobGas")
            .filter(|value| !value.is_null())
            .map(quantity)
            .transpose()?;
        let blob = value
            .get("blobGasUsed")
            .filter(|value| !value.is_null())
            .map(quantity)
            .transpose()?;
        Ok(Self {
            parent_hash: fixed(field(value, "parentHash")?)?,
            fee_recipient: fixed(field(value, "feeRecipient")?)?,
            state_root: fixed(field(value, "stateRoot")?)?,
            receipts_root: fixed(field(value, "receiptsRoot")?)?,
            logs_bloom: data(field(value, "logsBloom")?)?,
            prev_randao: fixed(field(value, "prevRandao")?)?,
            number: quantity(field(value, "blockNumber")?)?,
            gas_limit: quantity(field(value, "gasLimit")?)?,
            gas_used: quantity(field(value, "gasUsed")?)?,
            timestamp: quantity(field(value, "timestamp")?)?,
            extra_data: data(field(value, "extraData")?)?,
            base_fee: quantity_word(field(value, "baseFeePerGas")?)?,
            claimed_hash: fixed(field(value, "blockHash")?)?,
            transactions: transactions.iter().map(data).collect::<Result<_, _>>()?,
            withdrawals: withdrawals(value)?,
            has_blob_fields: excess.is_some() || blob.is_some(),
        })
    }

    fn check_hash(&self) -> Result<(), String> {
        let computed = self.hash()?;
        if computed != self.claimed_hash {
            return Err(format!(
                "blockhash mismatch, want {}, got {}",
                hex::encode(self.claimed_hash),
                hex::encode(computed)
            ));
        }
        Ok(())
    }

    /// Reconstruct the PoS header from the payload's EIP-2718 envelopes and
    /// EIP-4895 withdrawals. This identifies the payload without admitting it.
    fn hash(&self) -> Result<Digest, String> {
        if self.extra_data.len() > EXTRA_DATA_LIMIT {
            return Err(format!(
                "invalid extradata length: {}",
                self.extra_data.len()
            ));
        }
        if self.logs_bloom.len() != BLOOM_BYTES {
            return Err(format!(
                "invalid logsBloom length: {}",
                self.logs_bloom.len()
            ));
        }
        let mut values = Vec::new();
        for (index, wire) in self.transactions.iter().enumerate() {
            Transaction::decode(wire)
                .map_err(|error| format!("invalid transaction {index}: {error}"))?;
            values.push(wire.as_slice());
        }
        let tx_root = ordered::root(&Keccak, &values)
            .map_err(|error| format!("transactions root: {error:?}"))?;
        let mut fields = Vec::new();
        // 0xc0 is RLP's empty list. Post-Merge execution payloads carry no ommers.
        let ommers = Keccak.hash(&[0xc0]);
        for value in [
            self.parent_hash.as_slice(),
            &ommers,
            &self.fee_recipient,
            &self.state_root,
            &tx_root,
            &self.receipts_root,
            &self.logs_bloom,
        ] {
            encode_bytes(&mut fields, value);
        }
        // Difficulty and nonce are zero on execution payloads after the Merge.
        for value in [
            0,
            self.number,
            self.gas_limit,
            self.gas_used,
            self.timestamp,
        ] {
            encode_uint(&mut fields, value);
        }
        encode_bytes(&mut fields, &self.extra_data);
        encode_bytes(&mut fields, &self.prev_randao);
        encode_bytes(&mut fields, &[0; HEADER_NONCE_BYTES]);
        let fee = self.base_fee.to_be_bytes::<32>();
        let significant = fee.iter().position(|&byte| byte != 0).unwrap_or(fee.len());
        encode_bytes(&mut fields, fee.get(significant..).unwrap_or_default());
        if let Some(withdrawals) = &self.withdrawals {
            let encoded: Vec<_> = withdrawals.iter().map(Withdrawal::rlp).collect();
            let values: Vec<_> = encoded.iter().map(Vec::as_slice).collect();
            let root = ordered::root(&Keccak, &values)
                .map_err(|error| format!("withdrawals root: {error:?}"))?;
            encode_bytes(&mut fields, &root);
        }
        let mut wire = Vec::new();
        encode_list(&mut wire, &fields);
        Ok(Keccak.hash(&wire))
    }
}

struct Withdrawal {
    index: u64,
    validator_index: u64,
    address: Address,
    amount: u64,
}

impl Withdrawal {
    fn parse(value: &Value) -> Result<Self, RpcError> {
        Ok(Self {
            index: quantity(field(value, "index")?)?,
            validator_index: quantity(field(value, "validatorIndex")?)?,
            address: fixed(field(value, "address")?)?,
            amount: quantity(field(value, "amount")?)?,
        })
    }

    fn rlp(&self) -> Vec<u8> {
        let mut fields = Vec::new();
        encode_uint(&mut fields, self.index);
        encode_uint(&mut fields, self.validator_index);
        encode_bytes(&mut fields, &self.address);
        encode_uint(&mut fields, self.amount);
        let mut wire = Vec::new();
        encode_list(&mut wire, &fields);
        wire
    }
}

fn withdrawals(value: &Value) -> Result<Option<Vec<Withdrawal>>, RpcError> {
    value
        .get("withdrawals")
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_array()
                .ok_or_else(invalid_params)?
                .iter()
                .map(Withdrawal::parse)
                .collect()
        })
        .transpose()
}

fn payload_bodies(
    follower: Option<&Follower>,
    selectors: impl Iterator<Item = BlockSelector>,
) -> Value {
    let Some(follower) = follower else {
        return Value::Array(selectors.map(|_| Value::Null).collect());
    };
    let headers: Vec<Option<Arc<Header>>> = match follower.window().read() {
        Ok(window) => selectors
            .map(|selector| window.resolve(selector).ok())
            .collect(),
        Err(_) => return Value::Array(selectors.map(|_| Value::Null).collect()),
    };
    Value::Array(
        headers
            .into_iter()
            .map(|header| {
                let body = header.and_then(|header| {
                    crate::request_trace::pin(header.number(), header.hash());
                    let deadline = Instant::now().checked_add(BODY_TIMEOUT)?;
                    // A body it cannot fetch is answered null, and each has its own
                    // BODY_TIMEOUT, so waiting would add up across a range: it gives way.
                    fetch_body(follower.peers(), Requester::Background, header, deadline).ok()
                });
                body.map_or(Value::Null, |body| payload_body_json(&body))
            })
            .collect(),
    )
}

fn payload_body_json(body: &VerifiedBody) -> Value {
    let transactions: Vec<_> = body
        .transactions()
        .iter()
        .map(|wire| hex_data(wire))
        .collect();
    let withdrawals = body
        .withdrawals()
        .map(|items| items.iter().map(|item| item.json()).collect::<Vec<_>>());
    json!({"transactions": transactions, "withdrawals": withdrawals})
}

fn field<'a>(object: &'a Value, name: &str) -> Result<&'a Value, RpcError> {
    object.get(name).ok_or_else(invalid_params)
}

fn arguments<const N: usize>(params: Option<&Value>) -> Result<&[Value; N], RpcError> {
    params
        .and_then(Value::as_array)
        .and_then(|values| values.as_slice().try_into().ok())
        .ok_or_else(invalid_params)
}

fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], RpcError> {
    value
        .as_str()
        .and_then(fixed_hex)
        .ok_or_else(invalid_params)
}

fn optional_fixed<const N: usize>(object: &Value, name: &str) -> Result<Option<[u8; N]>, RpcError> {
    object
        .get(name)
        .filter(|value| !value.is_null())
        .map(fixed)
        .transpose()
}

fn hash_array(value: &Value) -> Result<Vec<Digest>, RpcError> {
    value
        .as_array()
        .ok_or_else(invalid_params)?
        .iter()
        .map(fixed)
        .collect()
}

fn hex_digits(value: &Value) -> Result<&str, RpcError> {
    let text = value.as_str().ok_or_else(invalid_params)?;
    text.strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .ok_or_else(invalid_params)
}

fn data(value: &Value) -> Result<Vec<u8>, RpcError> {
    hex::decode(hex_digits(value)?).map_err(|_| invalid_params())
}

fn quantity_digits(value: &Value) -> Result<&str, RpcError> {
    let digits = hex_digits(value)?;
    if digits.is_empty()
        || (digits.starts_with('0') && digits.len() > 1)
        || !digits.bytes().all(|digit| digit.is_ascii_hexdigit())
    {
        return Err(invalid_params());
    }
    Ok(digits)
}

fn quantity(value: &Value) -> Result<u64, RpcError> {
    u64::from_str_radix(quantity_digits(value)?, 16).map_err(|_| invalid_params())
}

fn quantity_word(value: &Value) -> Result<U256, RpcError> {
    parse_storage_key(quantity_digits(value)?)
        .map(U256::from_be_bytes)
        .map_err(|_| invalid_params())
}

fn hex_data(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn invalid_params() -> RpcError {
    RpcError::new(INVALID_PARAMS, "invalid params")
}

fn engine_invalid_params(detail: impl Into<String>) -> RpcError {
    engine_error(INVALID_PARAMS, "Invalid parameters", detail)
}

fn unsupported_fork() -> RpcError {
    RpcError::new(UNSUPPORTED_FORK, "Unsupported fork")
}

fn engine_error(code: i32, message: &'static str, detail: impl Into<String>) -> RpcError {
    RpcError::new(code, message).with_data(json!({"err": detail.into()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(method: &str, params: Value) -> Value {
        let request =
            serde_json::to_vec(&json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params}))
                .unwrap();
        let bytes = encode(None, &request, |method, params| {
            dispatch_engine(None, method, params)
        })
        .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn payload(timestamp: u64, withdrawals: Value) -> Value {
        let zero_hash = hex_data(&Digest::default());
        let mut body = json!({
            "parentHash": zero_hash, "feeRecipient": hex_data(&[0; 20]), "stateRoot": zero_hash,
            "receiptsRoot": zero_hash, "logsBloom": hex_data(&[0; BLOOM_BYTES]), "prevRandao": zero_hash,
            "blockNumber":"0x1", "gasLimit":"0x1", "gasUsed":"0x0", "timestamp":format!("0x{timestamp:x}"),
            "extraData":"0x", "baseFeePerGas":"0x1", "blockHash":zero_hash,
            "transactions":[], "withdrawals":withdrawals,
        });
        let hash = Payload::parse(&body).unwrap().hash().unwrap();
        body["blockHash"] = json!(hex_data(&hash));
        body
    }

    #[test]
    fn rejects_unauthorized_requests_before_decoding_or_dispatch() {
        let engine = Engine::new(JwtSecret::from_bytes([1; 32]));
        for (method, path, bytes) in [
            ("POST", "/", b"{".as_slice()),
            ("OPTIONS", "/", b"".as_slice()),
            ("GET", "/ready", b"".as_slice()),
        ] {
            let response = engine
                .reply(
                    Request {
                        method,
                        target: path,
                        body: bytes,
                        authorization: None,
                        accepts_html: false,
                        access: Default::default(),
                    },
                    &Rpc::default(),
                    None,
                )
                .unwrap();
            assert_eq!(response.status, "401 Unauthorized");
        }
    }

    #[test]
    fn accepts_matching_payload_hashes_optimistically_in_each_supported_fork() {
        let pre_shanghai = payload(shanghai_time() - 1, Value::Null);
        let post_shanghai = payload(shanghai_time(), json!([]));
        for (method, body) in [
            ("engine_newPayloadV1", pre_shanghai.clone()),
            ("engine_newPayloadV2", pre_shanghai),
            ("engine_newPayloadV2", post_shanghai.clone()),
        ] {
            assert_eq!(
                reply(method, json!([body]))["result"],
                json!({"status":"SYNCING","latestValidHash":null,"validationError":null})
            );
        }
        assert_eq!(
            reply("engine_newPayloadV1", json!([post_shanghai.clone()]))["error"]["code"],
            INVALID_PARAMS
        );
        assert_eq!(
            reply(
                "engine_newPayloadV3",
                json!([post_shanghai.clone(), [], Digest::default()])
            )["error"]["code"],
            INVALID_PARAMS
        );
        assert_eq!(
            reply(
                "engine_newPayloadV3",
                json!([post_shanghai.clone(), [], hex_data(&Digest::default())])
            )["error"]["code"],
            UNSUPPORTED_FORK
        );
        let mut wrong_hash = post_shanghai;
        wrong_hash["blockHash"] = json!(hex_data(&Digest::default()));
        assert_eq!(
            reply("engine_newPayloadV2", json!([wrong_hash]))["result"]["status"],
            "INVALID"
        );
    }

    #[test]
    fn forkchoice_updates_and_payload_lookups_do_not_claim_validation_or_builds() {
        let zero = hex_data(&Digest::default());
        let current = hex_data(&[1; 32]);
        let state = |head: &str| json!({"headBlockHash":head, "safeBlockHash":zero, "finalizedBlockHash":zero});
        for method in ["engine_forkchoiceUpdatedV1", "engine_forkchoiceUpdatedV2"] {
            assert_eq!(
                reply(method, json!([state(&zero), null]))["result"],
                forkchoice_result("INVALID")
            );
            assert_eq!(
                reply(method, json!([state(&current), null]))["result"],
                forkchoice_result("SYNCING")
            );
        }
        let attrs = json!({"timestamp":"0x1", "prevRandao":zero, "suggestedFeeRecipient":hex_data(&[0; 20]), "withdrawals":[]});
        assert_eq!(
            reply(
                "engine_forkchoiceUpdatedV1",
                json!([state(&current), attrs])
            )["error"]["code"],
            INVALID_ATTRIBUTES
        );
        assert_eq!(
            reply("engine_forkchoiceUpdatedV3", json!([state(&current), null]))["error"]["code"],
            UNSUPPORTED_FORK
        );
        assert_eq!(
            reply("engine_getPayloadV2", json!(["0x0100000000000000"]))["error"]["code"],
            UNKNOWN_PAYLOAD
        );
        assert_eq!(
            reply("engine_getPayloadV1", json!(["0x0200000000000000"]))["error"]["code"],
            UNSUPPORTED_FORK
        );
    }

    #[test]
    fn body_requests_keep_missing_positions_and_reject_invalid_ranges() {
        let hash = hex_data(&[1; 32]);
        assert_eq!(
            reply("engine_getPayloadBodiesByHashV1", json!([[hash, hash]]))["result"],
            json!([null, null])
        );
        assert_eq!(
            reply("engine_getPayloadBodiesByRangeV1", json!(["0x1", "0x3"]))["result"],
            json!([null, null, null])
        );
        assert_eq!(
            reply("engine_getPayloadBodiesByRangeV1", json!(["0x0", "0x1"]))["error"]["code"],
            INVALID_PARAMS
        );
        let excessive = format!("0x{:x}", BODY_RANGE_LIMIT + 1);
        assert_eq!(
            reply(
                "engine_getPayloadBodiesByRangeV1",
                json!(["0x1", excessive])
            )["error"]["code"],
            TOO_LARGE_REQUEST
        );
        assert_eq!(
            reply(
                "engine_getPayloadBodiesByRangeV1",
                json!(["0xffffffffffffffff", "0x1"])
            )["error"]["code"],
            INVALID_PARAMS
        );
    }

    #[test]
    #[ignore = "set LITEPULSE_ENGINE_REFERENCE to the staged Engine fixture.json"]
    fn recorded_engine_payload_bodies() -> Result<(), Box<dyn std::error::Error>> {
        use std::{collections::HashMap, env, fs};

        let path = env::var_os("LITEPULSE_ENGINE_REFERENCE")
            .ok_or("LITEPULSE_ENGINE_REFERENCE is required")?;
        let fixture: Value = serde_json::from_slice(&fs::read(path)?)?;
        let raw = |value: &Value, name: &str| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let data = value
                .get(name)
                .and_then(Value::as_str)
                .ok_or("missing fixture hex bytes")?;
            Ok(hex::decode(data.strip_prefix("0x").unwrap_or(data))?)
        };
        let mut verified = HashMap::new();
        for block in fixture
            .get("blocks")
            .and_then(Value::as_array)
            .ok_or("missing Engine fixture blocks")?
        {
            let hash =
                Digest::try_from(raw(block, "hash")?).map_err(|_| "invalid fixture hash width")?;
            let header = crate::head::fixture_header(hash, &raw(block, "header")?)?;
            let body = VerifiedBody::check(header, &raw(block, "body")?)?;
            assert!(
                verified.insert(hash, payload_body_json(&body)).is_none(),
                "duplicate Engine fixture block"
            );
        }
        let row = fixture
            .get("rows")
            .and_then(Value::as_array)
            .ok_or("missing Engine fixture rows")?
            .iter()
            .find(|row| {
                row.get("case")
                    .or_else(|| row.get("name"))
                    .and_then(Value::as_str)
                    == Some("bodies_hash_gap")
            })
            .ok_or("missing Engine body gap row")?;
        let hashes = row
            .pointer("/request/params/0")
            .and_then(Value::as_array)
            .ok_or("missing body gap request params")?;
        let expected = row
            .pointer("/reply/result")
            .ok_or("missing upstream body gap result")?;
        let mut actual = Vec::new();
        for hash in hashes {
            let hash: Digest = fixed(hash).map_err(|_| "invalid body gap request hash")?;
            actual.push(verified.get(&hash).cloned().unwrap_or(Value::Null));
        }
        assert!(
            actual.iter().any(Value::is_null),
            "reference needs a missing body slot"
        );
        assert!(
            actual.iter().any(Value::is_object),
            "reference needs a checked body slot"
        );
        assert_eq!(&Value::Array(actual), expected);
        Ok(())
    }
}
