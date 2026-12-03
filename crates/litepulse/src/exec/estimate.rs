//! Gas estimation from call trials and the caller's state-backed balance.

use revm::context::TxEnv;
use revm::context::result::{EVMError, ExecutionResult, HaltReason, InvalidTransaction};
use revm::database_interface::DBErrorMarker;
use revm::primitives::{Address, KECCAK_EMPTY, TxKind, U256};
use revm::{Database, DatabaseRef};

use super::{Engine, EngineError, run_at};

const TRANSFER_GAS: u64 = 21_000; // Shanghai intrinsic gas for an empty-calldata transfer.
const CALL_STIPEND: u64 = 2_300; // Gas stipend used in the optimistic trial.
const FORWARDING_DENOMINATOR: u128 = 64; // EIP-150 retains 1/64 in the caller.
const RELATIVE_TOLERANCE_NUMERATOR: u128 = 3; // Observed 1.5% stopping tolerance.
const RELATIVE_TOLERANCE_DENOMINATOR: u128 = 200;
const PADDING_DENOMINATOR: u64 = 5; // The RPC returns a 20% gas cushion.

#[derive(Clone, Copy)]
enum Affordability {
    Unlimited,
    Limited(u64),
    InsufficientFunds,
}

struct EstimateLimits {
    block_gas: u64,
    rpc_cap: u64,
    caller_gas: Option<u64>,
    affordability: Affordability,
    plain_transfer: bool,
}

enum Trial {
    Success { charged: u64, pre_refund: u64 },
    Revert(Vec<u8>),
    GasTooLow,
    InsufficientFunds,
    Halt(String),
    Invalid(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum EstimateError<E> {
    GasAllowance(u64),
    Revert(Vec<u8>),
    InsufficientFunds,
    Execution(String),
    Backend(E),
}

struct Bounds {
    lower: u64,
    upper: u64,
}

impl Bounds {
    fn converge(&self) -> bool {
        let width = self.upper - self.lower;
        width <= 1
            || u128::from(width) * RELATIVE_TOLERANCE_DENOMINATOR
                < u128::from(self.upper) * RELATIVE_TOLERANCE_NUMERATOR
    }

    fn midpoint(&self) -> u64 {
        let halfway = self.lower + (self.upper - self.lower) / 2;
        // Near the lower bound, a smaller probe can reduce the successful side sooner.
        // Max with lower + 1 keeps every probe strictly within an unconverged interval.
        halfway.min(self.lower.saturating_mul(2).max(self.lower + 1))
    }

    fn observe<E>(&mut self, gas: u64, result: Trial) -> Result<(), EstimateError<E>> {
        match result {
            Trial::Success { .. } => self.upper = gas,
            Trial::GasTooLow | Trial::Revert(_) | Trial::Halt(_) => self.lower = gas,
            Trial::InsufficientFunds => return Err(EstimateError::InsufficientFunds),
            Trial::Invalid(message) => return Err(EstimateError::Execution(message)),
        }
        Ok(())
    }
}

fn padded(gas: u64, balance_cap: u64) -> u64 {
    gas.saturating_add(gas / PADDING_DENOMINATOR)
        .min(balance_cap)
}

fn search<E>(
    limits: EstimateLimits,
    mut simulate: impl FnMut(u64) -> Result<Trial, E>,
) -> Result<u64, EstimateError<E>> {
    let balance_cap = match limits.affordability {
        Affordability::Unlimited => u64::MAX,
        Affordability::Limited(gas) => gas,
        Affordability::InsufficientFunds => return Err(EstimateError::InsufficientFunds),
    };
    let mut upper = limits
        .caller_gas
        .filter(|&gas| gas >= TRANSFER_GAS)
        .unwrap_or(limits.block_gas)
        .min(balance_cap);
    if limits.rpc_cap != 0 {
        upper = upper.min(limits.rpc_cap);
    }

    if limits.plain_transfer
        && matches!(
            simulate(TRANSFER_GAS).map_err(EstimateError::Backend)?,
            Trial::Success { .. }
        )
    {
        return Ok(padded(TRANSFER_GAS, balance_cap));
    }

    let (charged, pre_refund) = match simulate(upper).map_err(EstimateError::Backend)? {
        Trial::Success {
            charged,
            pre_refund,
        } => (charged, pre_refund),
        Trial::Revert(data) => return Err(EstimateError::Revert(data)),
        Trial::GasTooLow => return Err(EstimateError::GasAllowance(upper)),
        Trial::InsufficientFunds => return Err(EstimateError::InsufficientFunds),
        Trial::Halt(message) | Trial::Invalid(message) => {
            return Err(EstimateError::Execution(message));
        }
    };

    let mut bounds = Bounds {
        lower: charged.saturating_sub(1).min(upper.saturating_sub(1)),
        upper,
    };
    let optimistic = (u128::from(pre_refund) + u128::from(CALL_STIPEND)) * FORWARDING_DENOMINATOR
        / (FORWARDING_DENOMINATOR - 1);
    if let Ok(gas) = u64::try_from(optimistic)
        && gas > bounds.lower
        && gas < bounds.upper
    {
        bounds.observe(gas, simulate(gas).map_err(EstimateError::Backend)?)?;
    }
    while !bounds.converge() {
        let gas = bounds.midpoint();
        bounds.observe(gas, simulate(gas).map_err(EstimateError::Backend)?)?;
    }

    Ok(padded(bounds.upper, balance_cap))
}

/// One simulated trial of a gas estimate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attempt {
    pub gas: u64,
    pub vm_entered: Option<bool>,
    pub outcome: &'static str,
    pub charged: Option<u64>,
    pub pre_refund: Option<u64>,
}

fn balance_limit<D: DatabaseRef>(
    database: &D,
    caller: Address,
    value: U256,
    fee: u128,
) -> Result<Affordability, D::Error> {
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

fn trial<E: DBErrorMarker>(
    result: Result<ExecutionResult, EVMError<E>>,
    gas: u64,
    last_success: &mut Option<ExecutionResult>,
    observe: &mut impl FnMut(Attempt),
) -> Result<Trial, EVMError<E>> {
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

pub fn run_estimate<D>(
    evm: &mut Engine<D>,
    tx: &TxEnv,
    requested_gas: Option<u64>,
    rpc_cap: u64,
    mut observe: impl FnMut(Attempt),
) -> Result<(u64, ExecutionResult), EstimateError<EngineError<D>>>
where
    D: Database + DatabaseRef<Error = <D as Database>::Error>,
{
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;

    const BLOCK_GAS: u64 = 30_000_000; // Same generated fixture as the Go referee.
    const STORE_GAS: u64 = 43_438; // Charged gas for the fixture's fresh-slot write.

    fn limits() -> EstimateLimits {
        EstimateLimits {
            block_gas: BLOCK_GAS,
            rpc_cap: 0,
            caller_gas: None,
            affordability: Affordability::Unlimited,
            plain_transfer: false,
        }
    }

    fn store(gas: u64) -> Result<Trial, Infallible> {
        Ok(if gas < STORE_GAS {
            Trial::GasTooLow
        } else {
            Trial::Success {
                charged: STORE_GAS,
                pre_refund: STORE_GAS,
            }
        })
    }

    #[test]
    fn fresh_slot_estimate_matches_ordered_trials() {
        let mut seen = Vec::new();
        let gas = search(limits(), |gas| {
            seen.push(gas);
            store(gas)
        });
        assert_eq!(gas, Ok(52_578));
        assert_eq!(seen, [BLOCK_GAS, 46_464, 44_950, 44_193, 43_815]);
    }

    #[test]
    fn only_the_balance_cap_bounds_the_padded_quote() {
        const CAP: u64 = 50_000; // Above the trial minimum and below the padded write quote.
        let rpc = EstimateLimits {
            rpc_cap: CAP,
            ..limits()
        };
        let affordable = EstimateLimits {
            affordability: Affordability::Limited(CAP),
            ..limits()
        };
        assert_eq!(search(rpc, store), Ok(52_578));
        assert_eq!(search(affordable, store), Ok(CAP));
    }

    #[test]
    fn every_unconverged_midpoint_moves_both_possible_brackets_inward() {
        // Exhaust small intervals including zero, and translated intervals at the top of u64.
        const WIDTH: u64 = 32;
        for base in [0, u64::MAX - WIDTH] {
            for lower in base..base + WIDTH {
                for upper in lower + 1..=base + WIDTH {
                    let bounds = Bounds { lower, upper };
                    if !bounds.converge() {
                        assert!((lower + 1..upper).contains(&bounds.midpoint()));
                    }
                }
            }
        }
    }
}
