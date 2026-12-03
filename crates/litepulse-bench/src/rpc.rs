use std::time::Duration;

use num_bigint::BigInt;
use reqwest::{Client, Url};
use serde::Serialize;
use serde_json::{Number, Value, value::RawValue};
use sha2::{Digest, Sha256};

// Use the incumbent's 25 MiB batch response budget (cmd/pulselite/main.go)
// as the driver memory guard for a single collected response.
const MAX_RESPONSE_BYTES: usize = 25 * 1024 * 1024;
pub(crate) const JSON_RPC_VERSION: &str = "2.0";
const EXECUTION_REVERTED_CODE: i64 = 3;
const IMPLEMENTATION_ERROR_CODE: i64 = -32000;
const LEGACY_REVERT_CODE: i64 = -32015;
const SERVER_TIMEOUT_CODE: i64 = -32002;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Role {
    Upstream,
    Candidate,
    Oracle,
}

pub(crate) struct Endpoint {
    pub(crate) role: Role,
    pub(crate) url: Url,
}

#[derive(Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub(crate) enum Outcome {
    Ok {
        result: Value,
    },
    Batch {
        replies: Vec<Outcome>,
    },
    RpcError {
        error_code: i64,
        error_class: String,
        error: Value,
    },
    Timeout {
        detail: String,
    },
    TransportError {
        detail: String,
    },
    HttpError {
        #[serde(skip_serializing_if = "Option::is_none")]
        http_rpc_error_code: Option<i64>,
    },
    InvalidResponse {
        detail: String,
    },
    ResponseTooLarge,
    Stopped {
        detail: &'static str,
    },
    Skipped {
        detail: &'static str,
    },
}

impl Outcome {
    pub(crate) fn result(&self) -> Option<&Value> {
        match self {
            Self::Ok { result } => Some(result),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Comparison {
    Equal,
    Different,
    Unavailable,
    Skipped,
}

pub(crate) fn compare(left: &Outcome, right: &Outcome) -> Comparison {
    use Comparison::{Different, Equal, Unavailable};
    let equal = match (left, right) {
        (Outcome::Ok { result: a }, Outcome::Ok { result: b }) => value_eq(a, b),
        (Outcome::RpcError { error_class: a, .. }, Outcome::RpcError { error_class: b, .. }) => {
            a == b
        }
        (Outcome::Ok { .. }, Outcome::RpcError { .. })
        | (Outcome::RpcError { .. }, Outcome::Ok { .. }) => false,
        (Outcome::Batch { replies: a }, Outcome::Batch { replies: b }) => {
            if a.len() != b.len() {
                return Different;
            }
            for (left, right) in a.iter().zip(b) {
                match compare(left, right) {
                    Equal => {}
                    comparison => return comparison,
                }
            }
            true
        }
        _ => return Unavailable,
    };
    if equal { Equal } else { Different }
}

// JSON numbers are exact decimal values. Normalize the significand and
// exponent without rounding or allocating an exponent-sized expansion.
fn decimal(number: &Number) -> (bool, String, BigInt) {
    let spelling = number.as_str();
    let (significand, exponent) = spelling
        .split_once(['e', 'E'])
        .map_or((spelling, BigInt::ZERO), |(s, e)| {
            (s, e.parse().expect("JSON exponent is a signed integer"))
        });
    let negative = significand.starts_with('-');
    let significand = significand.strip_prefix('-').unwrap_or(significand);
    let (integer, fraction) = significand.split_once('.').unwrap_or((significand, ""));
    let digits = format!("{integer}{fraction}");
    let nonzero = digits.trim_start_matches('0');
    let significant = nonzero.trim_end_matches('0');
    if significant.is_empty() {
        return (false, String::new(), BigInt::ZERO);
    }
    let exponent = exponent + (nonzero.len() - significant.len()) - fraction.len();
    (negative, significant.to_owned(), exponent)
}

fn value_eq(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(a), Value::Number(b)) => a == b || decimal(a) == decimal(b),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| value_eq(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(key, value)| b.get(key).is_some_and(|other| value_eq(value, other)))
        }
        _ => left == right,
    }
}

fn error_class(code: i64, message: &str) -> String {
    let message = message.to_ascii_lowercase();
    if code == EXECUTION_REVERTED_CODE
        || matches!(code, IMPLEMENTATION_ERROR_CODE | LEGACY_REVERT_CODE)
            && message.contains("execution reverted")
    {
        return "execution_reverted".into();
    }
    // Geth uses -32000 for generic Go errors as well as unavailable state
    // and headers. Keep the incumbent's typed availability refusal observable.
    if code == IMPLEMENTATION_ERROR_CODE {
        if message.contains("outside the recent block window")
            || message.starts_with("state for block #") && message.contains("not available")
            || message.contains("missing trie node")
            || message == "header not found"
            || message == "receipts not available"
        {
            return "unavailable_state_or_history".into();
        }
        if message.ends_with("is not currently canonical") {
            return "noncanonical_block".into();
        }
    }
    format!("rpc_code:{code}")
}

fn invalid(detail: impl Into<String>) -> Outcome {
    Outcome::InvalidResponse {
        detail: detail.into(),
    }
}

fn parse(body: &[u8], id: &str) -> Outcome {
    let packet: Value = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(error) => return invalid(error.to_string()),
    };
    parse_packet(packet, id)
}

fn parse_packet(packet: Value, id: &str) -> Outcome {
    if packet.get("jsonrpc").and_then(Value::as_str) != Some(JSON_RPC_VERSION)
        || packet.get("id").and_then(Value::as_str) != Some(id)
    {
        return invalid("JSON-RPC version or ID mismatch");
    }
    match (packet.get("result"), packet.get("error")) {
        (Some(result), None) => Outcome::Ok {
            result: result.clone(),
        },
        (None, Some(error)) => {
            let Some(code) = error.get("code").and_then(Value::as_i64) else {
                return invalid("JSON-RPC error code is missing or invalid");
            };
            let Some(message) = error.get("message").and_then(Value::as_str) else {
                return invalid("JSON-RPC error message is missing or invalid");
            };
            Outcome::RpcError {
                error_code: code,
                error_class: error_class(code, message),
                error: error.clone(),
            }
        }
        _ => invalid("expected exactly one JSON-RPC result or error"),
    }
}

fn parse_batch(body: &[u8], id: &str, batch_len: usize) -> Outcome {
    let Ok(packets) = serde_json::from_slice::<Vec<Value>>(body) else {
        return invalid("expected an array of JSON-RPC responses");
    };
    if packets.len() != batch_len {
        return invalid("unexpected JSON-RPC batch size");
    }
    let prefix = format!("{id}/");
    let mut replies = Vec::with_capacity(batch_len);
    replies.resize_with(batch_len, || None);
    for packet in packets {
        let Some(index) = packet
            .get("id")
            .and_then(Value::as_str)
            .and_then(|id| id.strip_prefix(&prefix))
            .and_then(|suffix| suffix.parse::<usize>().ok())
            .filter(|index| *index < batch_len)
        else {
            return invalid("unexpected JSON-RPC batch ID");
        };
        let outcome = parse_packet(packet, &batch_id(id, index));
        if matches!(outcome, Outcome::InvalidResponse { .. }) {
            return outcome;
        }
        if replies[index].replace(outcome).is_some() {
            return invalid("duplicate JSON-RPC batch ID");
        }
    }
    Outcome::Batch {
        replies: replies.into_iter().flatten().collect(),
    }
}

pub(crate) fn compact_params(params: &[Value]) -> Result<Box<RawValue>, serde_json::Error> {
    RawValue::from_string(serde_json::to_string(params)?)
}

pub(crate) fn params_digest(params: &RawValue) -> String {
    format!("{:x}", Sha256::digest(params.get().as_bytes()))
}

#[derive(Serialize)]
struct Packet<'a, P> {
    jsonrpc: &'static str,
    id: &'a str,
    method: &'a str,
    params: P,
}

pub(crate) fn encode(
    id: &str,
    method: &str,
    params: &RawValue,
) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&Packet {
        jsonrpc: JSON_RPC_VERSION,
        id,
        method,
        params,
    })
}

pub(crate) struct BatchItem<'a> {
    method: &'a str,
    params: &'a [Value],
}

pub(crate) fn batch_items(params: &[Value]) -> Result<Vec<BatchItem<'_>>, serde_json::Error> {
    params
        .iter()
        .map(|item| {
            let object = item
                .as_object()
                .ok_or_else(|| batch_input_error("expected a batch object"))?;
            let method = object
                .get("method")
                .and_then(Value::as_str)
                .filter(|method| !method.is_empty())
                .ok_or_else(|| batch_input_error("expected a nonempty RPC method"))?;
            let params = object
                .get("params")
                .and_then(Value::as_array)
                .ok_or_else(|| batch_input_error("expected positional batch params"))?;
            Ok(BatchItem { method, params })
        })
        .collect::<Result<Vec<_>, _>>()
        .and_then(|items| {
            if items.is_empty() {
                Err(batch_input_error("expected at least one batch item"))
            } else {
                Ok(items)
            }
        })
}

fn batch_input_error(message: &'static str) -> serde_json::Error {
    serde::de::Error::custom(message)
}

fn batch_id(id: &str, index: usize) -> String {
    format!("{id}/{index}")
}

pub(crate) fn encode_batch(id: &str, params: &[Value]) -> Result<Vec<u8>, serde_json::Error> {
    let items = batch_items(params)?;
    let ids: Vec<_> = (0..items.len()).map(|index| batch_id(id, index)).collect();
    let packets: Vec<_> = items
        .iter()
        .zip(&ids)
        .map(|(item, id)| Packet {
            jsonrpc: JSON_RPC_VERSION,
            id,
            method: item.method,
            params: item.params,
        })
        .collect();
    serde_json::to_vec(&packets)
}

#[derive(Clone, Copy, Serialize)]
pub(crate) struct PeerWork {
    waves: u64,
    exchanges: u64,
    messages_sent: u64,
    payload_sent: u64,
    payload_received: u64,
    frame_sent: u64,
    frame_received: u64,
}

#[derive(Serialize)]
pub(crate) struct StatePin {
    number: u64,
    hash: String,
}

pub(crate) struct WireReply {
    pub(crate) status: Option<u16>,
    pub(crate) response_bytes: usize,
    pub(crate) server_ns: Option<u128>,
    pub(crate) connection_id: Option<u64>,
    pub(crate) alloc_count: Option<u64>,
    pub(crate) alloc_bytes: Option<u64>,
    pub(crate) peer_work: Option<PeerWork>,
    pub(crate) state_pin: Option<StatePin>,
    response: Result<Vec<u8>, Outcome>,
}

impl WireReply {
    pub(crate) fn decode(self, id: &str, batch_len: usize) -> Outcome {
        match self.response {
            Ok(body) if batch_len > 0 => parse_batch(&body, id, batch_len),
            Ok(body) => parse(&body, id),
            Err(outcome) => outcome,
        }
    }
}

fn transport_error(error: reqwest::Error) -> Outcome {
    let timed_out = error.is_timeout();
    let detail = error.without_url().to_string();
    if timed_out {
        Outcome::Timeout { detail }
    } else {
        Outcome::TransportError { detail }
    }
}

pub(crate) async fn exchange(
    client: &Client,
    endpoint: &Endpoint,
    request: Vec<u8>,
    timeout: Duration,
) -> WireReply {
    let sent = client
        .post(endpoint.url.clone())
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .timeout(timeout)
        .body(request)
        .send()
        .await;
    let mut response = match sent {
        Ok(response) => response,
        Err(error) => {
            return WireReply {
                status: None,
                response_bytes: 0,
                server_ns: None,
                connection_id: None,
                alloc_count: None,
                alloc_bytes: None,
                peer_work: None,
                state_pin: None,
                response: Err(transport_error(error)),
            };
        }
    };
    let status = response.status();
    let number_header = |key| {
        response
            .headers()
            .get(key)?
            .to_str()
            .ok()?
            .parse::<u64>()
            .ok()
    };
    let server_ns = number_header("x-litepulse-serve-ns").map(u128::from);
    let connection_id = number_header("x-litepulse-connection");
    let alloc_count = number_header("x-litepulse-alloc-count");
    let alloc_bytes = number_header("x-litepulse-alloc-bytes");
    let peer_work = (|| {
        Some(PeerWork {
            waves: number_header("x-litepulse-round-trips")?,
            exchanges: number_header("x-litepulse-peer-exchanges")?,
            messages_sent: number_header("x-litepulse-peer-messages-sent")?,
            payload_sent: number_header("x-litepulse-peer-payload-sent")?,
            payload_received: number_header("x-litepulse-peer-payload-received")?,
            frame_sent: number_header("x-litepulse-peer-frame-sent")?,
            frame_received: number_header("x-litepulse-peer-frame-received")?,
        })
    })();
    let state_pin = (|| {
        let headers = response.headers();
        let number = headers
            .get("x-litepulse-state-block-number")?
            .to_str()
            .ok()?;
        let number = u64::from_str_radix(number.strip_prefix("0x")?, 16).ok()?;
        let hash = headers
            .get("x-litepulse-state-block-hash")?
            .to_str()
            .ok()?
            .to_owned();
        Some(StatePin { number, hash })
    })();
    let mut body = Vec::new();
    let mut response_bytes = 0;
    let result = loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                response_bytes += chunk.len();
                if response_bytes > MAX_RESPONSE_BYTES {
                    break Err(Outcome::ResponseTooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) if status.is_success() => break Ok(body),
            Ok(None) => {
                // net/http.TimeoutHandler can return this marker without an ID.
                let http_rpc_error_code = if status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
                    serde_json::from_slice::<Value>(&body)
                        .ok()
                        .and_then(|body| body.get("error")?.get("code")?.as_i64())
                        .filter(|code| *code == SERVER_TIMEOUT_CODE)
                } else {
                    None
                };
                break Err(Outcome::HttpError {
                    http_rpc_error_code,
                });
            }
            Err(error) => break Err(transport_error(error)),
        }
    };
    WireReply {
        status: Some(status.as_u16()),
        response_bytes,
        server_ns,
        connection_id,
        alloc_count,
        alloc_bytes,
        peer_work,
        state_pin,
        response: result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_matches_child_ids_instead_of_response_order() {
        let body = br#"[
            {"jsonrpc":"2.0","id":"case/1","error":{"code":-32601,"message":"missing"}},
            {"jsonrpc":"2.0","id":"case/0","result":"0x1"}
        ]"#;
        let Outcome::Batch { replies } = parse_batch(body, "case", 2) else {
            panic!("expected a batch");
        };
        assert!(matches!(&replies[0], Outcome::Ok { result } if result == "0x1"));
        assert!(matches!(
            &replies[1],
            Outcome::RpcError {
                error_code: -32601,
                ..
            }
        ));
        let duplicate = br#"[
            {"jsonrpc":"2.0","id":"case/0","result":"0x1"},
            {"jsonrpc":"2.0","id":"case/0","result":"0x1"}
        ]"#;
        assert!(matches!(
            parse_batch(duplicate, "case", 2),
            Outcome::InvalidResponse { .. }
        ));
    }

    #[test]
    fn parses_null_and_checks_rpc_id_and_error_shape() {
        let null = br#"{"jsonrpc":"2.0","id":"test/0","result":null}"#;
        assert!(matches!(
            parse(null, "test/0"),
            Outcome::Ok {
                result: Value::Null
            }
        ));
        assert!(matches!(
            parse(null, "test/1"),
            Outcome::InvalidResponse { .. }
        ));
        assert!(matches!(
            parse(
                br#"{"jsonrpc":"2.0","id":"test/0","result":1,"error":{"code":3,"message":"reverted"}}"#,
                "test/0"
            ),
            Outcome::InvalidResponse { .. }
        ));
    }

    #[test]
    fn compares_numbers_without_rounding_and_objects_without_key_order() {
        let v = |text| serde_json::from_str::<Value>(text).unwrap();
        assert!(value_eq(
            &v(r#"{"a":-0.0,"b":[1e2,1.2345678901234567890]}"#),
            &v(r#"{"b":[100.0,1234567890123456789e-18],"a":0}"#)
        ));
        assert!(!value_eq(
            &v("9007199254740992.0"),
            &v("9007199254740993.0")
        ));
        assert!(!value_eq(&v("[1,2]"), &v("[2,1]")));
        assert!(value_eq(
            &v("1e+18446744073709551616"),
            &v("10e18446744073709551615")
        ));
    }

    #[test]
    fn compares_error_classes_and_distinguishes_invalid_packets() {
        assert_eq!(
            error_class(3, "execution reverted: A"),
            error_class(-32000, "execution reverted: B")
        );
        assert_ne!(
            error_class(-32000, "state for block #42 not available yet"),
            error_class(-32000, "insufficient funds")
        );
        assert!(matches!(
            compare(
                &Outcome::HttpError {
                    http_rpc_error_code: None
                },
                &Outcome::HttpError {
                    http_rpc_error_code: None
                }
            ),
            Comparison::Unavailable
        ));
    }
}
