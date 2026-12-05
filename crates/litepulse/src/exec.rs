//! PulseChain simulation over caller-supplied state access.

pub mod estimate;
#[cfg(test)]
mod precompile_vectors;

use std::marker::PhantomData;

use litepulse_verify::network::Network;
use revm::context::result::{EVMError, ExecutionResult, HaltReason};
use revm::context::{BlockEnv, CfgEnv, TxEnv};
use revm::context_interface::LocalContextTr;
use revm::handler::{FrameResult, Handler, MainnetContext};
use revm::primitives::hardfork::SpecId;
use revm::{Database, ExecuteEvm, MainBuilder, MainnetEvm};

/// The EIP-155 chain ID of the network this process follows.
pub fn chain_id() -> u64 {
    Network::selected().params().chain_id
}

pub type Engine<D> = MainnetEvm<MainnetContext<D>>;
pub type EngineError<D> = EVMError<<D as Database>::Error>;

fn configure(cfg: &mut CfgEnv, signed: bool) {
    cfg.chain_id = chain_id();
    cfg.disable_nonce_check = !signed;
    cfg.disable_base_fee = !signed;
    cfg.disable_eip3607 = !signed;
    cfg.disable_block_gas_limit = !signed;
}

pub fn prepare<D: Database>(database: D, block: &BlockEnv, signed: bool) -> Engine<D> {
    MainnetContext::new(database, SpecId::SHANGHAI)
        .with_block(block.clone())
        .modify_cfg_chained(|cfg| configure(cfg, signed))
        .build_mainnet()
}

/// Start an independent execution while retaining the interpreter's frame allocations.
/// A cached database must be supplied fresh so provisional values and commits
/// from the previous execution cannot enter the new context.
pub fn reset<D: Database>(
    evm: &mut Engine<D>,
    database: D,
    block: &BlockEnv,
    tx: &TxEnv,
    signed: bool,
) {
    let _ = evm.finalize();
    evm.frame_stack.clear();
    evm.ctx.local.clear();
    evm.ctx.error = Ok(());
    evm.ctx.journaled_state.database = database;
    evm.ctx.block = block.clone();
    evm.ctx.tx = tx.clone();
    configure(&mut evm.ctx.cfg, signed);
}

// Fee-free simulations discard the journal. Skipping the final credit of zero
// keeps Shanghai's beneficiary warmth and the normal execution and validation reads.
struct FeeFreeCall<D>(PhantomData<fn() -> D>);

impl<D: Database> Handler for FeeFreeCall<D> {
    type Evm = Engine<D>;
    type Error = EngineError<D>;
    type HaltReason = HaltReason;

    fn reward_beneficiary(
        &self,
        _evm: &mut Self::Evm,
        _result: &mut FrameResult,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Run the configured simulation without committing its journal to the database.
pub fn replay_call<D: Database>(evm: &mut Engine<D>) -> Result<ExecutionResult, EngineError<D>> {
    let tx = &evm.ctx.tx;
    if tx.gas_price != 0 || tx.gas_priority_fee.unwrap_or_default() != 0 {
        return evm.replay().map(|execution| execution.result);
    }
    let result = FeeFreeCall::<D>(PhantomData).run(evm);
    let _ = evm.finalize();
    result
}

pub fn run_at<D: Database>(
    evm: &mut Engine<D>,
    base: &TxEnv,
    gas: u64,
) -> Result<ExecutionResult, EngineError<D>> {
    evm.ctx.tx = base.clone();
    evm.ctx.tx.gas_limit = gas;
    replay_call(evm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use revm::DatabaseRef;
    use revm::bytecode::{Bytecode, opcode};
    use revm::database::CacheDB;
    use revm::database_interface::DBErrorMarker;
    use revm::primitives::{Address, B256, TxKind, U256};
    use revm::state::AccountInfo;

    // Gives the Shanghai storage write fixture room above intrinsic and SSTORE costs.
    const CALL_GAS: u64 = 100_000;

    #[derive(Debug)]
    struct MissingSlot;

    impl std::fmt::Display for MissingSlot {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("fixture storage read unavailable")
        }
    }

    impl std::error::Error for MissingSlot {}
    impl DBErrorMarker for MissingSlot {}

    struct Fixture {
        contract: Option<Bytecode>,
        slot: Option<U256>,
    }

    fn recipient() -> Address {
        [0x11; 20].into()
    }

    impl DatabaseRef for Fixture {
        type Error = MissingSlot;

        fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
            Ok(self
                .contract
                .as_ref()
                .filter(|_| address == recipient())
                .map(|code| AccountInfo {
                    code_hash: code.hash_slow(),
                    code: Some(code.clone()),
                    ..AccountInfo::default()
                }))
        }

        fn code_by_hash_ref(&self, _hash: B256) -> Result<Bytecode, Self::Error> {
            self.contract.clone().ok_or(MissingSlot)
        }

        fn storage_ref(&self, _address: Address, _slot: U256) -> Result<U256, Self::Error> {
            self.slot.ok_or(MissingSlot)
        }

        fn block_hash_ref(&self, _number: u64) -> Result<B256, Self::Error> {
            Err(MissingSlot)
        }
    }

    fn state(slot: Option<u8>) -> CacheDB<Fixture> {
        use opcode::{MSTORE, PUSH0, PUSH1, RETURN, SLOAD, SSTORE};

        // Return the original value of slot zero after writing 42 to it.
        let bytecode = [
            PUSH0, SLOAD, PUSH0, MSTORE, PUSH1, 42, PUSH0, SSTORE, PUSH1, 32, PUSH0, RETURN,
        ];
        CacheDB::new(Fixture {
            contract: Some(Bytecode::new_legacy(bytecode.to_vec().into())),
            slot: slot.map(U256::from),
        })
    }

    fn block(number: u64) -> BlockEnv {
        BlockEnv {
            number: U256::from(number),
            gas_limit: CALL_GAS,
            prevrandao: Some(B256::ZERO),
            ..BlockEnv::default()
        }
    }

    fn call() -> TxEnv {
        TxEnv {
            kind: TxKind::Call(recipient()),
            gas_limit: CALL_GAS,
            chain_id: Some(chain_id()),
            ..TxEnv::default()
        }
    }

    #[test]
    fn reused_engine_replaces_provisional_absence_and_recovers_from_a_database_error() {
        let head = block(1);
        let tx = call();
        let absent = CacheDB::new(Fixture {
            contract: None,
            slot: None,
        });
        let mut reused = prepare(absent, &head, false);
        let provisional = run_at(&mut reused, &tx, CALL_GAS).unwrap();
        assert!(provisional.is_success());
        assert!(provisional.output().unwrap().is_empty());

        reset(&mut reused, state(None), &head, &tx, false);
        assert!(matches!(
            replay_call(&mut reused),
            Err(EVMError::Database(MissingSlot))
        ));

        for (number, slot) in [(2, 7), (3, 9)] {
            let head = block(number);
            reset(&mut reused, state(Some(slot)), &head, &tx, false);
            let mut fresh = prepare(state(Some(slot)), &head, false);
            let expected = run_at(&mut fresh, &tx, CALL_GAS).unwrap();
            assert!(expected.is_success());
            assert_eq!(
                expected.output().unwrap().as_ref(),
                &U256::from(slot).to_be_bytes::<32>()
            );
            assert_eq!(replay_call(&mut reused).unwrap(), expected);
            // Replaying the write must start from the fixture value in every trial.
            assert_eq!(replay_call(&mut reused).unwrap(), expected);
        }
    }

    #[test]
    fn reused_estimator_matches_the_fresh_result_and_ordered_trials() {
        let head = block(1);
        let tx = call();
        let mut reused = prepare(state(Some(7)), &head, false);
        let _ = run_at(&mut reused, &tx, CALL_GAS).unwrap();
        reset(&mut reused, state(Some(9)), &head, &tx, false);
        let mut fresh = prepare(state(Some(9)), &head, false);
        let mut fresh_trials = Vec::new();
        let mut reused_trials = Vec::new();
        let expected = estimate::run_estimate(&mut fresh, &tx, None, CALL_GAS, |trial| {
            fresh_trials.push(trial);
        })
        .unwrap();
        let observed = estimate::run_estimate(&mut reused, &tx, None, CALL_GAS, |trial| {
            reused_trials.push(trial);
        })
        .unwrap();
        assert_eq!(observed, expected);
        assert_eq!(reused_trials, fresh_trials);
    }
}
