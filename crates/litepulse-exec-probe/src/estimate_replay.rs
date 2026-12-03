use std::{fs, path::Path};

use revm::DatabaseRef;
use revm::context::result::{EVMError, ExecutionResult, HaltReason, InvalidTransaction};
use revm::primitives::{Address, KECCAK_EMPTY, TxKind, U256};
use serde::{Deserialize, Serialize};

use crate::estimate::{Affordability, EstimateError, EstimateLimits, Trial, search};
use crate::fixture::{Dataset, Failure, Input, Memory, encode, word};
use crate::{Engine, EngineError, ReadKey, block_env, check_precompiles, prepare, run_at, tx_env};

// The previous executor fixture passes this server cap to the Go estimator.
const EXEC_FIXTURE_RPC_CAP: u64 = 30_000_000;

#[derive(Deserialize)]
struct EstimateFixture {
    #[serde(flatten)]
    state: Dataset,
    estimates: Vec<EstimateCase>,
}

#[derive(Deserialize)]
struct EstimateCase {
    name: String,
    rpc_cap: u64,
    input: EstimateInput,
}

#[derive(Deserialize)]
struct EstimateInput {
    from: String,
    to: Option<String>,
    requested_gas: Option<String>,
    value: String,
    fee: String,
    tip: String,
    typed: bool,
    data: String,
}

impl EstimateInput {
    fn into_call(self) -> Result<(Input, Option<u64>), Failure> {
        let requested = self
            .requested_gas
            .as_deref()
            .map(|gas| -> Result<u64, Failure> {
                word(gas)?
                    .try_into()
                    .map_err(|_| "request gas limit exceeds u64".into())
            })
            .transpose()?;
        let call = Input {
            from: self.from,
            to: self.to,
            nonce: 0,
            value: self.value,
            gas: requested.unwrap_or_default(),
            fee: self.fee,
            tip: self.tip,
            typed: self.typed,
            data: self.data,
            access_list: None,
            coinbase_override: None,
        };
        Ok((call, requested))
    }
}

#[derive(Serialize)]
struct Receipt {
    #[serde(skip_serializing_if = "Option::is_none")]
    estimate: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    class: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

impl Receipt {
    fn success(gas: u64) -> Self {
        Self {
            estimate: Some(gas),
            code: None,
            class: None,
            data: None,
            message: None,
        }
    }

    fn error(
        code: i32,
        class: &'static str,
        data: Option<String>,
        message: Option<String>,
    ) -> Self {
        Self {
            estimate: None,
            code: Some(code),
            class: Some(class),
            data,
            message,
        }
    }
}

#[derive(Serialize)]
struct Attempt {
    gas: u64,
    vm_entered: Option<bool>,
    outcome: &'static str,
    charged: Option<u64>,
    pre_refund: Option<u64>,
}

#[derive(Serialize)]
struct Replay {
    case: String,
    outcome: Option<Receipt>,
    refusal: Option<String>,
    vm_executions: usize,
    attempts: Vec<Attempt>,
}

fn balance_limit(
    database: &impl DatabaseRef<Error = ReadKey>,
    caller: Address,
    value: U256,
    fee: u128,
) -> Result<Affordability, ReadKey> {
    if fee == 0 {
        return Ok(Affordability::Unlimited);
    }
    let balance = database
        .basic_ref(caller)?
        .map_or(U256::ZERO, |account| account.balance);
    if balance <= value {
        return Ok(Affordability::InsufficientFunds);
    }
    let allowed = (balance - value) / U256::from(fee);
    Ok(Affordability::Limited(
        allowed.try_into().unwrap_or(u64::MAX),
    ))
}

fn trial(
    result: Result<ExecutionResult, EngineError>,
    gas: u64,
    last_success: &mut Option<ExecutionResult>,
    observe: &mut impl FnMut(Attempt),
) -> Result<Trial, EngineError> {
    let mut attempt = Attempt {
        gas,
        vm_entered: Some(result.is_ok()),
        outcome: "refused",
        charged: None,
        pre_refund: None,
    };
    let trial = match result {
        Ok(result) => {
            let charged = result.tx_gas_used();
            let pre_refund = result.gas().total_gas_spent();
            attempt.charged = Some(charged);
            attempt.pre_refund = Some(pre_refund);
            let (label, trial) = match result {
                ExecutionResult::Success { .. } => {
                    *last_success = Some(result);
                    (
                        "success",
                        Trial::Success {
                            charged,
                            pre_refund,
                        },
                    )
                }
                ExecutionResult::Revert { output, .. } => {
                    ("revert", Trial::Revert(output.to_vec()))
                }
                ExecutionResult::Halt {
                    reason: HaltReason::OutOfGas(_),
                    ..
                } => ("out_of_gas", Trial::GasTooLow),
                ExecutionResult::Halt {
                    reason: HaltReason::OutOfFunds,
                    ..
                } => ("insufficient_funds", Trial::InsufficientFunds),
                ExecutionResult::Halt { reason, .. } => ("halt", Trial::Halt(reason.to_string())),
            };
            attempt.outcome = label;
            Ok(trial)
        }
        Err(EVMError::Transaction(InvalidTransaction::CallGasCostMoreThanGasLimit { .. })) => {
            attempt.outcome = "intrinsic_gas";
            Ok(Trial::GasTooLow)
        }
        Err(EVMError::Transaction(InvalidTransaction::LackOfFundForMaxFee { .. })) => {
            attempt.outcome = "insufficient_funds";
            Ok(Trial::InsufficientFunds)
        }
        Err(error @ EVMError::Transaction(_)) => {
            attempt.outcome = "invalid_transaction";
            Ok(Trial::Invalid(error.to_string()))
        }
        Err(error) => {
            attempt.vm_entered = None; // The database may have stopped execution before or after VM entry.
            Err(error)
        }
    };
    observe(attempt);
    trial
}

fn run_estimate(
    evm: &mut Engine<'_>,
    tx: &revm::context::TxEnv,
    requested_gas: Option<u64>,
    rpc_cap: u64,
    mut observe: impl FnMut(Attempt),
) -> Result<(u64, ExecutionResult), EstimateError<EngineError>> {
    let database = &evm.ctx.journaled_state.database;
    let missing_state = |key| EstimateError::Backend(EVMError::Database(key));
    let affordability =
        balance_limit(database, tx.caller, tx.value, tx.gas_price).map_err(missing_state)?;
    let plain_transfer = match tx.kind {
        TxKind::Call(address) if tx.data.is_empty() => database
            .basic_ref(address)
            .map_err(missing_state)?
            .is_none_or(|account| account.code_hash == KECCAK_EMPTY),
        _ => false,
    };
    let limits = EstimateLimits {
        block_gas: evm.ctx.block.gas_limit,
        rpc_cap,
        caller_gas: requested_gas,
        affordability,
        plain_transfer,
    };
    let mut last_success = None;
    let gas = search(limits, |gas| {
        trial(run_at(evm, tx, gas), gas, &mut last_success, &mut observe)
    })?;
    let result = last_success
        .ok_or_else(|| EstimateError::Execution("estimate has no successful trial".into()))?;
    Ok((gas, result))
}

pub(crate) fn estimate_case(
    evm: &mut Engine<'_>,
    tx: &revm::context::TxEnv,
) -> Result<(u64, ExecutionResult), EngineError> {
    run_estimate(evm, tx, Some(tx.gas_limit), EXEC_FIXTURE_RPC_CAP, |_| {}).map_err(|error| {
        match error {
            EstimateError::Backend(error) => error,
            EstimateError::GasAllowance(limit) => {
                EVMError::Custom(format!("gas required exceeds allowance ({limit})"))
            }
            EstimateError::Revert(data) => {
                EVMError::Custom(format!("execution reverted: {}", encode(&data)))
            }
            EstimateError::InsufficientFunds => EVMError::Custom("insufficient funds".into()),
            EstimateError::Execution(reason) => EVMError::Custom(reason),
        }
    })
}

fn receipt(result: Result<u64, EstimateError<EngineError>>) -> Result<Receipt, String> {
    // These are the JSON-RPC codes exposed by the measured incumbent method.
    const RPC_REVERT_CODE: i32 = 3;
    const RPC_EXECUTION_ERROR: i32 = -32000;
    let response = match result {
        Ok(gas) => Receipt::success(gas),
        Err(EstimateError::Revert(data)) => {
            Receipt::error(RPC_REVERT_CODE, "revert", Some(encode(&data)), None)
        }
        Err(EstimateError::GasAllowance(limit)) => Receipt::error(
            RPC_EXECUTION_ERROR,
            "gas_allowance",
            None,
            Some(format!("gas required exceeds allowance ({limit})")),
        ),
        Err(EstimateError::InsufficientFunds) => {
            Receipt::error(RPC_EXECUTION_ERROR, "insufficient_funds", None, None)
        }
        Err(EstimateError::Execution(reason)) => {
            Receipt::error(RPC_EXECUTION_ERROR, "execution_error", None, Some(reason))
        }
        Err(EstimateError::Backend(error)) => return Err(error.to_string()),
    };
    Ok(response)
}

pub(crate) fn run(file: impl AsRef<Path>, output: impl AsRef<Path>) -> Result<(), Failure> {
    let fixture: EstimateFixture = serde_json::from_reader(fs::File::open(file)?)?;
    check_precompiles(&fixture.state)?;
    let state = Memory::verify(&fixture.state)?;
    let block = block_env(&fixture.state.head)?;
    let mut rows = Vec::with_capacity(fixture.estimates.len());
    for case in fixture.estimates {
        let (call, requested_gas) = case.input.into_call()?;
        let tx = tx_env(&call, false)?;
        let mut row = Replay {
            case: case.name,
            outcome: None,
            refusal: None,
            vm_executions: 0,
            attempts: Vec::new(),
        };
        let mut evm = prepare(&state, None, &block, false);
        let observation = run_estimate(&mut evm, &tx, requested_gas, case.rpc_cap, |attempt| {
            row.attempts.push(attempt);
        });
        let observed = receipt(observation.map(|(gas, _)| gas));
        match observed {
            Ok(outcome) => row.outcome = Some(outcome),
            Err(refusal) => row.refusal = Some(refusal),
        }
        row.vm_executions = row
            .attempts
            .iter()
            .filter(|attempt| attempt.vm_entered == Some(true))
            .count();
        rows.push(row);
    }
    serde_json::to_writer_pretty(fs::File::create(output)?, &rows)?;
    Ok(())
}
