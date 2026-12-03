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

pub(crate) fn compact_params(params: &[Value]) -> Result<Box<RawValue>, serde_json::Error> {
    RawValue::from_string(serde_json::to_string(params)?)
}

pub(crate) fn params_digest(params: &RawValue) -> String {
    format!("{:x}", Sha256::digest(params.get().as_bytes()))
}

pub(crate) fn encode(
    id: &str,
    method: &str,
    params: &RawValue,
) -> Result<Vec<u8>, serde_json::Error> {
    #[derive(Serialize)]
    struct Packet<'a> {
        jsonrpc: &'static str,
        id: &'a str,
        method: &'a str,
        params: &'a RawValue,
    }
    serde_json::to_vec(&Packet {
        jsonrpc: JSON_RPC_VERSION,
        id,
        method,
        params,
    })
}

pub(crate) struct WireReply {
    pub(crate) status: Option<u16>,
    pub(crate) response_bytes: usize,
    response: Result<Vec<u8>, Outcome>,
}

impl WireReply {
    pub(crate) fn decode(self, id: &str) -> Outcome {
        match self.response {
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
                response: Err(transport_error(error)),
            };
        }
    };
    let status = response.status();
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
        response: result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
