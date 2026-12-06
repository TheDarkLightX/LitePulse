//! JSON-RPC request and response encoding for the HTTP service.

use std::collections::HashMap;

use serde_json::{Value, value::RawValue};

use crate::request_trace::{self, Outcome, Pending, RequestTrace};

// The incumbent calls SetBatchLimits with these limits in pulselite/cmd/pulselite/main.go:340.
pub const BATCH_LIMIT: usize = 100;
const BATCH_RESPONSE_BYTES: usize = 25 * 1024 * 1024;
pub(crate) const PARSE_ERROR_RESPONSE: &[u8] =
    br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}"#;
const INVALID_REQUEST: i32 = -32600;
const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
const RESPONSE_TOO_LARGE: i32 = -32003;

#[derive(Debug)]
pub(crate) struct RpcError {
    code: i32,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    pub(crate) fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub(crate) fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    fn trace_outcome(&self) -> Outcome {
        Outcome::Refusal {
            code: self.code,
            reason: self.trace_reason(),
            message_hash: request_trace::hash(&self.message),
        }
    }

    fn trace_reason(&self) -> &'static str {
        match self.code {
            INVALID_REQUEST => "invalid_request",
            INVALID_PARAMS => "invalid_params",
            METHOD_NOT_FOUND => "method_not_found",
            RESPONSE_TOO_LARGE => "response_too_large",
            -32002 => "execution_timeout",
            -38001 => "unknown_payload",
            -38003 => "invalid_payload_attributes",
            -38004 => "body_range_limit",
            -38005 => "unsupported_fork",
            3 => "execution_reverted",
            _ => match self.message.as_str() {
                "no head yet: waiting for the consensus client" => "no_head",
                "latest verified head is stale" => "stale_head",
                "safe block not known yet" => "safe_unknown",
                "finalized block not known yet" => "finalized_unknown",
                "verified cache unavailable" => "cache_unavailable",
                "verified state reader unavailable" => "state_reader_unavailable",
                "verified state root unavailable" => "root_unavailable",
                "execution reverted" => "execution_reverted",
                "no verified serving peers" => "no_serving_peers",
                "every serving peer is answering another request" => "in_use",
                "no eligible idle peer slots" => "no_eligible_peer",
                "peer pool closed" => "pool_closed",
                "peer pool state unavailable" => "pool_unavailable",
                "recent block cache byte limit" => "retention_capacity",
                "recent block data is not held" => "history_not_held",
                "block not linked to the head yet: older headers are still being fetched" => {
                    "header_gap"
                }
                message if message.starts_with("no verified peer answer after ") => {
                    "peer_exhausted"
                }
                message if message.starts_with("peer deadline elapsed after ") => "peer_deadline",
                message if message.starts_with("state discovery did not converge after ") => {
                    "read_round_limit"
                }
                message if message.starts_with("verified state is unavailable for ") => {
                    "read_no_progress"
                }
                message if message.contains("outside the recent block window") => "outside_window",
                _ => "application_error",
            },
        }
    }

    pub(crate) fn method_not_found(method: &str) -> Self {
        Self::new(
            METHOD_NOT_FOUND,
            format!("the method {method} does not exist/is not available"),
        )
    }
}

pub(crate) fn encode(
    trace: Option<&RequestTrace>,
    body: &[u8],
    dispatch: impl FnMut(&str, Option<&Value>) -> Result<Value, RpcError>,
) -> serde_json::Result<Vec<u8>> {
    encode_with_limits(trace, body, dispatch, BATCH_LIMIT, BATCH_RESPONSE_BYTES)
}

struct Reply<'a> {
    id: Option<&'a RawValue>,
    outcome: Result<Value, RpcError>,
    trace: Option<Pending<'a>>,
}

impl<'a> Reply<'a> {
    fn error(id: Option<&'a RawValue>, code: i32, message: &'static str) -> Self {
        Self {
            id,
            outcome: Err(RpcError::new(code, message)),
            trace: None,
        }
    }

    /// Append the response and return the number of encoded result bytes.
    fn write(self, output: &mut Vec<u8>) -> serde_json::Result<usize> {
        output.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
        output.extend_from_slice(self.id.map_or("null", RawValue::get).as_bytes());
        let result_bytes = match self.outcome {
            Ok(value) => {
                output.extend_from_slice(b",\"result\":");
                let start = output.len();
                serde_json::to_writer(&mut *output, &value)?;
                if let Some(trace) = self.trace {
                    trace.finish(Outcome::Answer {
                        result_hash: request_trace::hash(&output[start..]),
                        is_null: value.is_null(),
                    });
                }
                output.len() - start
            }
            Err(error) => {
                output.extend_from_slice(b",\"error\":{\"code\":");
                serde_json::to_writer(&mut *output, &error.code)?;
                output.extend_from_slice(b",\"message\":");
                serde_json::to_writer(&mut *output, &error.message)?;
                if let Some(data) = &error.data {
                    output.extend_from_slice(b",\"data\":");
                    serde_json::to_writer(&mut *output, data)?;
                }
                output.push(b'}');
                if let Some(trace) = self.trace {
                    trace.finish(error.trace_outcome());
                }
                0
            }
        };
        output.push(b'}');
        Ok(result_bytes)
    }
}

fn raw_fields(message: &RawValue) -> Option<HashMap<String, &RawValue>> {
    if !message.get().starts_with('{') {
        return None;
    }
    serde_json::from_str(message.get()).ok()
}

fn valid_id(id: &RawValue) -> bool {
    // The incumbent echoes any scalar ID, including booleans.
    matches!(id.get(), "null" | "true" | "false")
        || matches!(id.get().as_bytes().first(), Some(b'"' | b'-' | b'0'..=b'9'))
}

fn request_method(fields: &HashMap<String, &RawValue>) -> Option<String> {
    let version = fields
        .get("jsonrpc")
        .and_then(|raw| serde_json::from_str::<String>(raw.get()).ok());
    let method = fields
        .get("method")
        .and_then(|raw| serde_json::from_str::<String>(raw.get()).ok());
    method.filter(|method| !method.is_empty() && version.as_deref() == Some("2.0"))
}

fn handle<'a>(
    message: &'a RawValue,
    trace: Option<&'a RequestTrace>,
    dispatch: &mut impl FnMut(&str, Option<&Value>) -> Result<Value, RpcError>,
) -> Option<Reply<'a>> {
    let Some(fields) = raw_fields(message) else {
        return Some(Reply::error(None, INVALID_REQUEST, "invalid request"));
    };
    let id = fields.get("id").copied();
    let Some(method) = request_method(&fields).filter(|_| id.is_none_or(valid_id)) else {
        return Some(Reply::error(
            id.filter(|id| valid_id(id)),
            INVALID_REQUEST,
            "invalid request",
        ));
    };
    let raw_params = fields.get("params");
    let params = raw_params
        .map(|raw| serde_json::from_str::<Value>(raw.get()))
        .transpose();
    let mut pending = trace.map(|trace| {
        trace.begin(
            id.map(RawValue::get),
            &method,
            raw_params.map(|raw| raw.get()),
        )
    });
    let perform = || match params {
        Ok(params) => dispatch(&method, params.as_ref()),
        Err(_) => Err(RpcError::new(INVALID_PARAMS, "invalid params")),
    };
    let outcome = match &mut pending {
        Some(trace) => trace.observe(perform),
        None => perform(),
    };
    if id.is_none() {
        if let Some(trace) = pending {
            trace.finish(match outcome {
                Ok(_) => Outcome::Notification,
                Err(error) => error.trace_outcome(),
            });
        }
        return None;
    }
    Some(Reply {
        id,
        outcome,
        trace: pending,
    })
}

fn encode_with_limits(
    trace: Option<&RequestTrace>,
    body: &[u8],
    mut dispatch: impl FnMut(&str, Option<&Value>) -> Result<Value, RpcError>,
    item_limit: usize,
    response_limit: usize,
) -> serde_json::Result<Vec<u8>> {
    let mut output = Vec::new();
    // The incumbent reads the first JSON value. EOF before a value gives no reply.
    let message = match serde_json::Deserializer::from_slice(body)
        .into_iter::<&RawValue>()
        .next()
    {
        Some(Ok(message)) => message,
        None => return Ok(output),
        Some(Err(_)) => {
            output.extend_from_slice(PARSE_ERROR_RESPONSE);
            return Ok(output);
        }
    };
    if !message.get().starts_with('[') {
        if let Some(reply) = handle(message, trace, &mut dispatch) {
            reply.write(&mut output)?;
        }
        return Ok(output);
    }

    let messages: Vec<&RawValue> = serde_json::from_str(message.get())?;
    if messages.is_empty() {
        Reply::error(None, INVALID_REQUEST, "empty batch").write(&mut output)?;
        return Ok(output);
    }
    if messages.len() > item_limit {
        let id = messages.iter().find_map(|message| {
            let fields = raw_fields(message)?;
            let id = fields.get("id").copied().filter(|id| valid_id(id))?;
            request_method(&fields)?;
            Some(id)
        });
        output.push(b'[');
        Reply::error(id, INVALID_REQUEST, "batch too large").write(&mut output)?;
        output.push(b']');
        return Ok(output);
    }

    let mut result_bytes = 0usize;
    for message in messages {
        let reply = if result_bytes > response_limit {
            raw_fields(message)
                .and_then(|fields| fields.get("id").copied())
                .filter(|id| valid_id(id))
                .map(|id| Reply::error(Some(id), RESPONSE_TOO_LARGE, "response too large"))
        } else {
            handle(message, trace, &mut dispatch)
        };
        if let Some(reply) = reply {
            output.push(if output.is_empty() { b'[' } else { b',' });
            result_bytes = result_bytes.saturating_add(reply.write(&mut output)?);
        }
    }
    if !output.is_empty() {
        output.push(b']');
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dispatch(method: &str, params: Option<&Value>) -> Result<Value, RpcError> {
        match (method, params) {
            ("echo", Some(Value::Array(values))) => Ok(json!(values)),
            ("echo", _) => Err(RpcError::new(INVALID_PARAMS, "expected positional params")),
            ("refuse", _) => Err(RpcError::new(3, "execution reverted").with_data(json!("0x22"))),
            _ => Err(RpcError::method_not_found(method)),
        }
    }

    fn reply(input: &[u8]) -> Value {
        serde_json::from_slice(&encode(None, input, dispatch).unwrap()).unwrap()
    }

    #[test]
    fn preserves_rpc_ids_and_error_data() {
        let response = reply(br#"{"jsonrpc":"2.0","id":"caller","method":"refuse"}"#);
        assert_eq!(response["id"], "caller");
        assert_eq!(response["error"]["code"], 3);
        assert_eq!(response["error"]["data"], "0x22");

        let raw = encode(
            None,
            br#"{"jsonrpc":"2.0","id":18446744073709551617,"method":"echo","params":[4]}"#,
            dispatch,
        )
        .unwrap();
        let text = std::str::from_utf8(&raw).unwrap();
        assert!(text.contains(r#""id":18446744073709551617"#));
        assert!(text.contains(r#""result":[4]"#));
        for (id, message) in [
            (
                json!(true),
                br#"{"jsonrpc":"2.0","id":true,"method":"echo","params":[]}"#.as_slice(),
            ),
            (
                json!(1.25),
                br#"{"jsonrpc":"2.0","id":1.25,"method":"echo","params":[]}"#.as_slice(),
            ),
        ] {
            let response = reply(message);
            assert_eq!(response["id"], id);
            assert_eq!(response["result"], json!([]));
        }
    }

    #[test]
    fn distinguishes_parse_request_method_and_parameter_errors() {
        for (input, expected) in [
            (br#"{"#.as_slice(), -32700),
            (br#"3"#.as_slice(), INVALID_REQUEST),
            (
                br#"{"jsonrpc":"2.0","id":[1],"method":"echo"}"#.as_slice(),
                INVALID_REQUEST,
            ),
            (
                br#"{"jsonrpc":"2.0","id":5,"method":"unknown"}"#.as_slice(),
                METHOD_NOT_FOUND,
            ),
            (
                br#"{"jsonrpc":"2.0","id":6,"method":"echo","params":8}"#.as_slice(),
                INVALID_PARAMS,
            ),
            (br#"[]"#.as_slice(), INVALID_REQUEST),
        ] {
            let response = reply(input);
            assert_eq!(response["error"]["code"], expected, "{response}");
        }
    }

    #[test]
    fn handles_only_the_first_json_value_and_preserves_valid_ids_on_refusal() {
        assert!(encode(None, b"", dispatch).unwrap().is_empty());
        assert!(encode(None, b" \r\n\t", dispatch).unwrap().is_empty());
        let response = reply(br#"{"jsonrpc":"2.0","id":7,"method":"echo","params":[1]}junk"#);
        assert_eq!(response["id"], 7);
        assert_eq!(response["result"], json!([1]));
        for request in [
            br#"{"jsonrpc":"1.0","id":7,"method":"echo"}"#.as_slice(),
            br#"{"id":7,"method":"echo"}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":7}"#.as_slice(),
        ] {
            let response = reply(request);
            assert_eq!(response["id"], 7);
            assert_eq!(response["error"]["code"], INVALID_REQUEST);
        }
    }

    #[test]
    fn suppresses_notifications_and_keeps_errors_at_their_batch_positions() {
        let mut seen = Vec::new();
        let output = encode(
            None,
            br#"[
            {"jsonrpc":"2.0","id":7,"method":"echo","params":[1]},
            {"jsonrpc":"2.0","method":"unknown"},
            8,
            {"jsonrpc":"2.0","id":null,"method":"echo","params":[2]}
        ]"#,
            |method, params| {
                seen.push(method.to_owned());
                dispatch(method, params)
            },
        )
        .unwrap();
        let replies: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(seen, ["echo", "unknown", "echo"]);
        assert_eq!(replies.as_array().unwrap().len(), 3);
        assert_eq!(replies[0]["id"], 7);
        assert_eq!(replies[1]["error"]["code"], INVALID_REQUEST);
        assert_eq!(replies[2]["id"], Value::Null);
        assert_eq!(replies[2]["result"], json!([2]));
        assert!(
            encode(
                None,
                br#"{"jsonrpc":"2.0","method":"echo","params":[]}"#,
                dispatch
            )
            .unwrap()
            .is_empty()
        );
        assert!(encode(None, br#"[{"jsonrpc":"2.0","method":"echo","params":[]},{"jsonrpc":"2.0","method":"unknown"}]"#, dispatch).unwrap().is_empty());
    }

    #[test]
    fn refuses_an_over_limit_batch_before_dispatch() {
        let packet = br#"[{"jsonrpc":"1.0","id":9,"method":"echo","params":[]},{"jsonrpc":"2.0","id":10,"method":"echo","params":[]}]"#;
        let mut calls = 0;
        let output = encode_with_limits(
            None,
            packet,
            |method, params| {
                calls += 1;
                dispatch(method, params)
            },
            1,
            BATCH_RESPONSE_BYTES,
        )
        .unwrap();
        let response: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(calls, 0);
        assert_eq!(response.as_array().unwrap().len(), 1);
        assert_eq!(response[0]["id"], 10);
        assert_eq!(response[0]["error"]["code"], INVALID_REQUEST);
    }

    #[test]
    fn stops_dispatching_after_the_batch_result_budget_is_exceeded() {
        let packet = br#"[
            {"jsonrpc":"2.0","id":1,"method":"echo","params":[12]},
            {"jsonrpc":"2.0","id":2,"method":"echo","params":[34]},
            {"jsonrpc":"2.0","method":"unknown"},
            {"jsonrpc":"2.0","id":3,"method":"echo","params":[56]}
        ]"#;
        let mut calls = 0;
        let output = encode_with_limits(
            None,
            packet,
            |method, params| {
                calls += 1;
                dispatch(method, params)
            },
            BATCH_LIMIT,
            b"[12]".len(),
        )
        .unwrap();
        let response: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(calls, 2);
        assert_eq!(response[0]["result"], json!([12]));
        assert_eq!(response[1]["result"], json!([34]));
        assert_eq!(response[2]["id"], 3);
        assert_eq!(response[2]["error"]["code"], RESPONSE_TOO_LARGE);
        assert_eq!(response.as_array().unwrap().len(), 3);
    }
}
