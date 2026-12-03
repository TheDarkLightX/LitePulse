pub(crate) mod envelope;

use std::{fmt, sync::RwLock};

use litepulse_verify::state::{Address, Word, parse_storage_key};
use serde_json::Value;

use crate::{
    call::{self, DEFAULT_GAS_CAP},
    follow::Follower,
    head::{BlockSelector, HeaderWindow, ResolveError},
    per_head::{Context, History},
    serve::{Request, Response},
    submit,
};
pub use envelope::BATCH_LIMIT;
pub(crate) use envelope::PARSE_ERROR_RESPONSE;
use envelope::RpcError;

#[derive(Default)]
pub struct Rpc {
    history: History,
}

impl Rpc {
    pub fn prepare(&self, follower: &Follower) {
        self.history.prepare(follower);
    }

    pub fn operational_usage(&self, follower: Option<&Follower>) -> crate::status::Usage {
        self.history.operational_usage(follower)
    }

    pub fn reply(
        &self,
        request: Request<'_>,
        follower: Option<&Follower>,
    ) -> serde_json::Result<Response> {
        self.respond(request, follower.map(Context::from_follower))
    }

    pub(crate) fn dispatch(
        &self,
        follower: Option<&Follower>,
        method: &str,
        params: Option<&Value>,
    ) -> Result<Value, RpcError> {
        self.dispatch_in(follower.map(Context::from_follower), method, params)
            .1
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
        let target = request.target.split('?').next().unwrap_or(request.target);
        if target == "/" && request.method == "OPTIONS" {
            return Ok(Response::json(Vec::new()));
        }
        if !matches!(request.method, "POST" | "GET") || target != "/" {
            return Ok(Response {
                status: "404 Not Found",
                body: Vec::new(),
                headers: Vec::new(),
            });
        }
        let mut state_request = false;
        let body = envelope::encode(request.body, |method, params| {
            let (uses_state, result) = self.dispatch_in(context, method, params);
            state_request |= uses_state;
            result
        })?;
        let mut response = Response::json(body);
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

    fn dispatch_in(
        &self,
        context: Option<Context<'_>>,
        method: &str,
        params: Option<&Value>,
    ) -> (bool, Result<Value, RpcError>) {
        match method {
            "eth_getBalance"
            | "eth_getTransactionCount"
            | "eth_getCode"
            | "eth_getStorageAt"
            | "eth_call"
            | "eth_estimateGas" => (
                true,
                state(context.map(|ctx| ctx.window), method, params)
                    .map(Value::String)
                    .map_err(|cause| RpcError::new(cause.code(), cause.to_string())),
            ),
            "eth_sendRawTransaction" => (true, submit_raw(context.map(|ctx| ctx.window), params)),
            _ => (
                false,
                self.history.answer(context, method, params).map_or_else(
                    || Err(RpcError::method_not_found(method)),
                    |answer| answer.map_err(|cause| RpcError::new(cause.code(), cause.to_string())),
                ),
            ),
        }
    }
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

fn submit_raw(
    head: Option<&RwLock<HeaderWindow>>,
    params: Option<&Value>,
) -> Result<Value, RpcError> {
    let refusal = |error: submit::Error| RpcError::new(error.code(), error.to_string());
    let raw = submit::parse_params(params).map_err(refusal)?;
    let envelope = submit::Envelope::decode(&raw).map_err(refusal)?;
    let _header = head
        .ok_or(StateError::Resolve(ResolveError::NoHead))
        .and_then(|head| {
            head.read()
                .map_err(|_| StateError::WindowUnavailable)?
                .resolve(BlockSelector::Latest)
                .map_err(StateError::Resolve)
        })
        .map_err(|cause| RpcError::new(cause.code(), cause.to_string()))?;
    let _checked = envelope.check_signature().map_err(refusal)?;
    Err(refusal(submit::Error::RootUnavailable))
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
        return match fixed_hex(token) {
            Some(hash) => Some(BlockSelector::Hash {
                hash,
                require_canonical: false,
            }),
            None => numbered_selector(token),
        };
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
        (None, Some(number)) => numbered_selector(number.as_str()?),
        _ => None,
    }
}

fn numbered_selector(token: &str) -> Option<BlockSelector> {
    Some(match token {
        "latest" => BlockSelector::Latest,
        "pending" => BlockSelector::Pending,
        "safe" => BlockSelector::Safe,
        "finalized" => BlockSelector::Finalized,
        "earliest" => BlockSelector::Earliest,
        _ => BlockSelector::Number(block_number(token)?),
    })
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
    use serde_json::json;

    #[test]
    fn transaction_rpc_separates_invalid_params_from_invalid_envelopes() {
        for (params, code) in [
            (json!([]), -32602),
            (json!([null]), -32602),
            (json!(["abcd"]), -32602),
            (json!(["0x1"]), -32602),
            (json!(["0x", "latest"]), -32602),
            (json!(["0x"]), -32000),
            (json!(["0xc0"]), -32000),
        ] {
            let response = reply(Request {
                method: "POST",
                target: "/",
                body: &serde_json::to_vec(&json!({
                    "jsonrpc": "2.0", "id": 1,
                    "method": "eth_sendRawTransaction", "params": params,
                }))
                .unwrap(),
                authorization: None,
            })
            .unwrap();
            let body: Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(body["error"]["code"], code, "{params}");
            assert!(body.get("result").is_none());
        }
    }

    #[test]
    fn valid_signed_transaction_refuses_before_broadcast_without_authority() {
        use revm::primitives::U256;

        use crate::{
            exec::PULSE_CHAIN_ID,
            head::fixture_window,
            submit::fixtures::{FixtureDomain, signed_fixture},
        };

        let window = RwLock::new(fixture_window());
        for (domain, chain) in [
            (FixtureDomain::Legacy(None), true),
            (FixtureDomain::AccessList(PULSE_CHAIN_ID), true),
            (FixtureDomain::Dynamic(1), false),
        ] {
            let raw = signed_fixture(domain, true, 0, 21_000, U256::ONE, U256::ZERO);
            let params = [format!("0x{}", hex::encode(raw))];
            let body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0", "id": 1,
                "method": "eth_sendRawTransaction", "params": params,
            }))
            .unwrap();
            let response = reply_with_head(
                Request {
                    method: "POST",
                    target: "/",
                    body: &body,
                    authorization: None,
                },
                Some(&window),
            )
            .unwrap();
            let body: Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(body["error"]["code"], -32000);
            let message = body["error"]["message"].as_str().unwrap();
            if chain {
                assert_eq!(message, "verified state root unavailable");
            } else {
                assert!(message.contains("chain id"), "{message}");
            }
        }
    }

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
                authorization: None,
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
