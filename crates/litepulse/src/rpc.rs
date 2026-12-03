use std::{fmt, sync::RwLock};

use litepulse_verify::state::{Address, Word, parse_storage_key};
use serde_json::{Value, json};

use crate::{
    call::{self, DEFAULT_GAS_CAP},
    follow::Follower,
    head::{BlockSelector, HeaderWindow, ResolveError},
    per_head::{Context, History},
    serve::{Request, Response},
};

#[derive(Default)]
pub struct Rpc {
    history: History,
}

impl Rpc {
    pub fn prepare(&self, follower: &Follower) {
        self.history.prepare(follower);
    }

    pub fn reply(
        &self,
        request: Request<'_>,
        follower: Option<&Follower>,
    ) -> serde_json::Result<Response> {
        self.respond(
            request,
            follower.map(|follower| Context {
                window: follower.window(),
                peers: Some(follower.peers()),
            }),
        )
    }
}

pub fn reply(request: Request<'_>) -> serde_json::Result<Response> {
    reply_with_head(request, None)
}

pub fn reply_with_head(
    request: Request<'_>,
    head: Option<&RwLock<HeaderWindow>>,
) -> serde_json::Result<Response> {
    Rpc::default().respond(
        request,
        head.map(|window| Context {
            window,
            peers: None,
        }),
    )
}

impl Rpc {
    fn respond(
        &self,
        request: Request<'_>,
        context: Option<Context<'_>>,
    ) -> serde_json::Result<Response> {
        if request.method != "POST" || request.target != "/" {
            return Ok(Response {
                status: "404 Not Found",
                body: Vec::new(),
                headers: Vec::new(),
            });
        }
        let mut state_request = false;
        let message = match serde_json::from_slice::<Value>(request.body) {
            Err(_) => error(&Value::Null, -32700, "parse error".to_owned()),
            Ok(value) => match value.get("method").and_then(Value::as_str) {
                Some(method) if value.get("jsonrpc").and_then(Value::as_str) == Some("2.0") => {
                    let id = value.get("id").unwrap_or(&Value::Null);
                    match method {
                        "eth_getBalance"
                        | "eth_getTransactionCount"
                        | "eth_getCode"
                        | "eth_getStorageAt"
                        | "eth_call"
                        | "eth_estimateGas" => {
                            state_request = true;
                            match state(context.map(|ctx| ctx.window), method, value.get("params"))
                            {
                                Err(cause) => error(id, cause.code(), cause.to_string()),
                                Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
                            }
                        }
                        _ => match self.history.answer(context, method, value.get("params")) {
                            Some(Ok(result)) => {
                                json!({"jsonrpc": "2.0", "id": id, "result": result})
                            }
                            Some(Err(cause)) => error(id, cause.code(), cause.to_string()),
                            None => error(
                                id,
                                -32601,
                                format!("the method {method} does not exist/is not available"),
                            ),
                        },
                    }
                }
                _ => error(&Value::Null, -32600, "invalid request".to_owned()),
            },
        };
        let mut response = Response::json(serde_json::to_vec(&message)?);
        if state_request {
            // Requests currently refuse before the state transport. The reader's
            // WaveCounts supplies the same fields once the root issuer is wired.
            response.headers.extend([
                ("x-litepulse-round-trips", "0".to_owned()),
                ("x-litepulse-peer-exchanges", "0".to_owned()),
            ]);
        }
        Ok(response)
    }
}

fn error(id: &Value, code: i32, message: String) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

#[derive(Debug)]
enum StateError {
    InvalidParams,
    Call(call::Error),
    Resolve(ResolveError),
    WindowUnavailable,
    RootUnavailable,
}

impl StateError {
    fn code(&self) -> i32 {
        match self {
            Self::InvalidParams => -32602,
            Self::Call(error) => error.code(),
            Self::Resolve(error) => error.code(),
            Self::WindowUnavailable | Self::RootUnavailable => -32000,
        }
    }
}

impl fmt::Display for StateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParams => formatter.write_str("invalid state request parameters"),
            Self::Call(error) => error.fmt(formatter),
            Self::Resolve(error) => error.fmt(formatter),
            Self::WindowUnavailable => formatter.write_str("header window unavailable"),
            Self::RootUnavailable => formatter.write_str("verified state root unavailable"),
        }
    }
}

fn state(
    head: Option<&RwLock<HeaderWindow>>,
    method: &str,
    params: Option<&Value>,
) -> Result<String, StateError> {
    let selector = match method {
        "eth_call" | "eth_estimateGas" => {
            let method = if method == "eth_call" {
                call::Method::Call
            } else {
                call::Method::Estimate
            };
            call::parse(method, params, DEFAULT_GAS_CAP)
                .map_err(StateError::Call)?
                .selector
        }
        _ => {
            state_params(method, params)
                .ok_or(StateError::InvalidParams)?
                .2
        }
    };
    let head = head.ok_or(StateError::Resolve(ResolveError::NoHead))?;
    let _pinned = head
        .read()
        .map_err(|_| StateError::WindowUnavailable)?
        .resolve(selector)
        .map_err(StateError::Resolve)?;
    // The baseline kernel exposes no issuer from a checked header. The
    // state Reader accepts a kernel-issued root when that bridge is available.
    Err(StateError::RootUnavailable)
}

fn state_params(
    method: &str,
    params: Option<&Value>,
) -> Option<(Address, Option<Word>, BlockSelector)> {
    let params = params?.as_array()?;
    let (address, slot, selector) = match (method, params.as_slice()) {
        ("eth_getStorageAt", [address, slot, selector]) => (
            address,
            Some(parse_storage_key(slot.as_str()?).ok()?),
            selector,
        ),
        ("eth_getBalance" | "eth_getTransactionCount" | "eth_getCode", [address, selector]) => {
            (address, None, selector)
        }
        _ => return None,
    };
    Some((
        fixed_hex(address.as_str()?)?,
        slot,
        block_selector(selector)?,
    ))
}

pub(crate) fn fixed_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))?;
    let mut output = [0; N];
    hex::decode_to_slice(value, &mut output).ok()?;
    Some(output)
}

pub(crate) fn block_selector(value: &Value) -> Option<BlockSelector> {
    if let Some(token) = value.as_str() {
        return Some(match token {
            "latest" => BlockSelector::Latest,
            "pending" => BlockSelector::Pending,
            "safe" => BlockSelector::Safe,
            "finalized" => BlockSelector::Finalized,
            "earliest" => BlockSelector::Earliest,
            _ => match fixed_hex(token) {
                Some(hash) => BlockSelector::Hash {
                    hash,
                    require_canonical: false,
                },
                None => BlockSelector::Number(block_number(token)?),
            },
        });
    }
    let selector = value.as_object()?;
    match (selector.get("blockHash"), selector.get("blockNumber")) {
        (Some(hash), None) => Some(BlockSelector::Hash {
            hash: fixed_hex(hash.as_str()?)?,
            require_canonical: match selector.get("requireCanonical") {
                Some(value) => value.as_bool()?,
                None => false,
            },
        }),
        (None, Some(number)) => Some(BlockSelector::Number(block_number(number.as_str()?)?)),
        _ => None,
    }
}

pub(crate) fn block_number(token: &str) -> Option<u64> {
    let token = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))?;
    if !token.bytes().all(|digit| digit.is_ascii_hexdigit())
        || (token.len() > 1 && token.starts_with('0'))
    {
        return None;
    }
    let number = i64::from_str_radix(token, 16).ok()?;
    u64::try_from(number).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_requests_refuse_without_a_head_or_root() {
        let address = format!("0x{}", "ab".repeat(20));
        for method in [
            "eth_getBalance",
            "eth_getTransactionCount",
            "eth_getCode",
            "eth_getStorageAt",
        ] {
            let params = if method == "eth_getStorageAt" {
                json!([address, "0x1", "latest"])
            } else {
                json!([address, "latest"])
            };
            let body = serde_json::to_vec(
                &json!({"jsonrpc": "2.0", "id": 9, "method": method, "params": params}),
            )
            .unwrap();
            let response = reply(Request {
                method: "POST",
                target: "/",
                body: &body,
            })
            .unwrap();
            let response_body: Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(response_body["error"]["code"], -32000);
            assert_eq!(response_body["id"], 9);
            assert!(response_body.get("result").is_none());
            assert!(
                response
                    .headers
                    .iter()
                    .any(|(name, value)| *name == "x-litepulse-round-trips" && value == "0")
            );
        }
        assert_eq!(StateError::RootUnavailable.code(), -32000);
    }

    #[test]
    fn parses_state_selectors_with_exact_quantities_and_hashes() {
        assert_eq!(
            block_selector(&json!("0x0")),
            Some(BlockSelector::Number(0))
        );
        assert_eq!(
            block_selector(&json!("0x7fffffffffffffff")),
            Some(BlockSelector::Number(i64::MAX as u64))
        );
        for invalid in [
            json!("0x"),
            json!("0x01"),
            json!("0x+1"),
            json!("0xffffffffffffffff"),
            json!({}),
        ] {
            assert_eq!(block_selector(&invalid), None, "{invalid}");
        }
        let hash = format!("0x{}", "ab".repeat(32));
        assert_eq!(
            block_selector(&json!({"blockHash": hash, "requireCanonical":true})),
            Some(BlockSelector::Hash {
                hash: [0xab; 32],
                require_canonical: true
            })
        );
        assert_eq!(
            block_selector(&json!({"blockHash": hash, "blockNumber":"0x1"})),
            None
        );
    }
}
