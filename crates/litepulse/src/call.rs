//! Decode public call arguments and build an execution environment from an admitted header.

use std::fmt;

use litepulse_verify::{rlp, state::parse_storage_key};
use revm::{
    context::{BlockEnv, TxEnv},
    context_interface::transaction::{AccessList, AccessListItem},
    primitives::{Address, B256, TxKind, U256},
};
use serde_json::{Map, Value};

use crate::{
    exec::PULSE_CHAIN_ID,
    head::{BlockSelector, Header},
    rpc::{block_selector, fixed_hex},
};

// Upstream --rpc.gascap default in pulselite/internal/config/config.go:125.
pub const DEFAULT_GAS_CAP: u64 = 50_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Call,
    Estimate,
}

pub struct Request {
    pub selector: BlockSelector,
    pub transaction: TxEnv,
    pub requested_gas: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidParams,
    Overrides,
    ConflictingFees,
    FeeWidth,
    Header,
    UnsupportedFork,
}

impl Error {
    pub fn code(self) -> i32 {
        match self {
            Self::InvalidParams => -32602,
            _ => -32000,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidParams => "invalid call parameters",
            Self::Overrides => "state/block overrides are not supported by the lite node",
            Self::ConflictingFees => {
                "both gasPrice and (maxFeePerGas or maxPriorityFeePerGas) specified"
            }
            Self::FeeWidth => "call fee exceeds the execution engine's fee width",
            Self::Header => "execution header fields are unavailable",
            Self::UnsupportedFork => "state execution requires a Shanghai block",
        })
    }
}

impl std::error::Error for Error {}

pub fn parse(method: Method, params: Option<&Value>, gas_cap: u64) -> Result<Request, Error> {
    let params = params
        .and_then(Value::as_array)
        .ok_or(Error::InvalidParams)?;
    let (arguments, selector, overrides) = match (method, params.as_slice()) {
        (_, [args]) => (args, None, &[][..]),
        (_, [args, selector]) => (args, Some(selector), &[][..]),
        (_, [args, selector, override_value]) => {
            (args, Some(selector), std::slice::from_ref(override_value))
        }
        (Method::Call, [args, selector, overrides @ ..]) if overrides.len() == 2 => {
            (args, Some(selector), overrides)
        }
        _ => return Err(Error::InvalidParams),
    };
    let arguments = arguments.as_object().ok_or(Error::InvalidParams)?;
    if overrides
        .iter()
        .any(|value| !value.is_null() && !value.as_object().is_some_and(Map::is_empty))
    {
        return Err(Error::Overrides);
    }
    let selector = match selector.filter(|value| !value.is_null()) {
        Some(value) => block_selector(value).ok_or(Error::InvalidParams)?,
        None => BlockSelector::Latest,
    };
    let requested_gas = field(arguments, "gas", u64_quantity)?.unwrap_or(match method {
        Method::Call => gas_cap,
        Method::Estimate => 0,
    });
    let gas_price = field(arguments, "gasPrice", fee)?;
    let max_fee = field(arguments, "maxFeePerGas", fee)?;
    let tip = field(arguments, "maxPriorityFeePerGas", fee)?;
    if gas_price.is_some() && (max_fee.is_some() || tip.is_some()) {
        return Err(Error::ConflictingFees);
    }
    // These arguments must decode when present. The call path simulates with
    // the configured chain rules and skips nonce validation.
    field(arguments, "nonce", u64_quantity)?;
    field(arguments, "chainId", quantity)?;
    let input = field(arguments, "input", data)?;
    let fallback = field(arguments, "data", data)?;
    let access_list = field(arguments, "accessList", access_list)?.unwrap_or_default();
    let typed = !access_list.0.is_empty() || max_fee.is_some() || tip.is_some();
    let mut transaction = TxEnv {
        caller: field(arguments, "from", address)?.unwrap_or_default(),
        kind: field(arguments, "to", address)?.map_or(TxKind::Create, TxKind::Call),
        value: field(arguments, "value", quantity)?.unwrap_or_default(),
        gas_limit: if gas_cap == 0 {
            requested_gas
        } else {
            requested_gas.min(gas_cap)
        },
        gas_price: gas_price.or(max_fee).unwrap_or_default(),
        gas_priority_fee: (max_fee.is_some() || tip.is_some()).then_some(tip.unwrap_or_default()),
        chain_id: typed.then_some(PULSE_CHAIN_ID),
        data: input.or(fallback).unwrap_or_default().into(),
        access_list,
        ..TxEnv::default()
    };
    transaction
        .derive_tx_type()
        .map_err(|_| Error::InvalidParams)?;
    Ok(Request {
        transaction,
        selector,
        requested_gas,
    })
}

pub fn block_env(header: &Header) -> Result<BlockEnv, Error> {
    // Execution header fields counted from the RLP list's first field.
    const BENEFICIARY: usize = 2;
    const GAS_LIMIT: usize = 9;
    const PREVRANDAO: usize = 13;
    const BASE_FEE: usize = 15;
    const WITHDRAWALS_ROOT: usize = 16;
    let list = rlp::decode(header.wire())
        .map_err(|_| Error::Header)?
        .items()
        .ok_or(Error::Header)?;
    let field = |index| {
        list.clone()
            .nth(index)
            .map(|item| item.bytes().ok_or(Error::Header))
            .transpose()
    };
    if field(WITHDRAWALS_ROOT)?.is_none() {
        return Err(Error::UnsupportedFork);
    }
    let beneficiary: [u8; 20] = field(BENEFICIARY)?
        .ok_or(Error::Header)?
        .try_into()
        .map_err(|_| Error::Header)?;
    let mix: [u8; 32] = field(PREVRANDAO)?
        .ok_or(Error::Header)?
        .try_into()
        .map_err(|_| Error::Header)?;
    let gas_limit = header_uint(field(GAS_LIMIT)?.ok_or(Error::Header)?)?;
    let basefee = field(BASE_FEE)?.map(header_uint).transpose()?;
    Ok(BlockEnv {
        number: U256::from(header.number()),
        timestamp: U256::from(header.timestamp()),
        gas_limit,
        basefee: basefee.unwrap_or_default(),
        beneficiary: beneficiary.into(),
        difficulty: U256::ZERO,
        prevrandao: Some(mix.into()),
        blob_excess_gas_and_price: None,
        ..BlockEnv::default()
    })
}

fn header_uint(bytes: &[u8]) -> Result<u64, Error> {
    bytes
        .iter()
        .try_fold(0_u64, |value, byte| {
            value
                .checked_mul(u64::from(u8::MAX) + 1)?
                .checked_add(u64::from(*byte))
        })
        .ok_or(Error::Header)
}

fn field<T>(
    object: &Map<String, Value>,
    name: &str,
    parse: impl FnOnce(&Value) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    object
        .get(name)
        .filter(|value| !value.is_null())
        .map(parse)
        .transpose()
}

fn address(value: &Value) -> Result<Address, Error> {
    value
        .as_str()
        .and_then(fixed_hex::<20>)
        .map(Address::from)
        .ok_or(Error::InvalidParams)
}

fn quantity(value: &Value) -> Result<U256, Error> {
    let value = value
        .as_str()
        .and_then(|value| {
            value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
        })
        .filter(|value| !value.is_empty() && (value.len() == 1 || !value.starts_with('0')))
        .ok_or(Error::InvalidParams)?;
    let value = parse_storage_key(value).map_err(|_| Error::InvalidParams)?;
    Ok(U256::from_be_bytes(value))
}

fn fee(value: &Value) -> Result<u128, Error> {
    quantity(value)?.try_into().map_err(|_| Error::FeeWidth)
}

fn u64_quantity(value: &Value) -> Result<u64, Error> {
    quantity(value)?
        .try_into()
        .map_err(|_| Error::InvalidParams)
}

fn data(value: &Value) -> Result<Vec<u8>, Error> {
    let value = value
        .as_str()
        .and_then(|value| {
            value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
        })
        .ok_or(Error::InvalidParams)?;
    hex::decode(value).map_err(|_| Error::InvalidParams)
}

fn access_list(value: &Value) -> Result<AccessList, Error> {
    let entries = value
        .as_array()
        .ok_or(Error::InvalidParams)?
        .iter()
        .map(|value| {
            let address = address(value.get("address").ok_or(Error::InvalidParams)?)?;
            let storage_keys = value
                .get("storageKeys")
                .and_then(Value::as_array)
                .ok_or(Error::InvalidParams)?
                .iter()
                .map(|slot| {
                    slot.as_str()
                        .and_then(fixed_hex::<32>)
                        .map(B256::from)
                        .ok_or(Error::InvalidParams)
                })
                .collect::<Result<_, _>>()?;
            Ok(AccessListItem {
                address,
                storage_keys,
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(AccessList(entries))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn call_and_estimate_share_defaults_and_enforce_the_gas_cap() {
        let params = json!([{"data":"0x12", "input":"0x34", "gas":"0x10000000", "nonce":"0x1"}]);
        let request = parse(Method::Call, Some(&params), DEFAULT_GAS_CAP).unwrap();
        assert_eq!(request.transaction.data.as_ref(), &[0x34]);
        assert_eq!(request.transaction.gas_limit, DEFAULT_GAS_CAP);
        assert_eq!(request.transaction.nonce, 0);
        assert_eq!(request.selector, BlockSelector::Latest);
        let estimate = parse(
            Method::Estimate,
            Some(&json!([{}, "safe", {}])),
            DEFAULT_GAS_CAP,
        )
        .unwrap();
        assert_eq!(estimate.selector, BlockSelector::Safe);
        assert_eq!(estimate.requested_gas, 0);
    }

    #[test]
    fn rejects_unsupported_overrides_conflicting_fees_and_malformed_fields() {
        for (params, expected) in [
            (json!([{}, "latest", {"0x1":{}}]), Error::Overrides),
            (
                json!([{"gasPrice":"0x0", "maxFeePerGas":"0x1"}]),
                Error::ConflictingFees,
            ),
            (json!([{"gas":"0x00"}]), Error::InvalidParams),
            (json!([{"gas":"0x0x"}]), Error::InvalidParams),
            (json!([{"data":"0x1"}]), Error::InvalidParams),
        ] {
            assert!(
                matches!(parse(Method::Call, Some(&params), DEFAULT_GAS_CAP), Err(error) if error == expected)
            );
        }
    }
}
