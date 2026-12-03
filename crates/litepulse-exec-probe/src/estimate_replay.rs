use std::{fs, path::Path};

use litepulse::exec::estimate::{EstimateError, run_estimate};
use revm::context::result::{EVMError, ExecutionResult};
use serde::{Deserialize, Serialize};

use crate::fixture::{Dataset, Failure, Input, Memory, encode, word};
use crate::{Engine, EngineError, block_env, check_precompiles, prepare, tx_env};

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
            row.attempts.push(Attempt {
                gas: attempt.gas,
                vm_entered: attempt.vm_entered,
                outcome: attempt.outcome,
                charged: attempt.charged,
                pre_refund: attempt.pre_refund,
            });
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
