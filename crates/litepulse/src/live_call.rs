//! Execute a call only after resolving every read under its pinned header.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    convert::Infallible,
    mem,
    num::NonZeroUsize,
    sync::RwLock,
    time::{Duration, Instant},
};

use litepulse_verify::consensus::TrustedRoot;
use revm::{
    DatabaseRef,
    bytecode::Bytecode,
    context::{BlockEnv, result::ExecutionResult},
    database_interface::WrapDatabaseRef,
    primitives::{Address, B256, Bytes, KECCAK_EMPTY, U256},
    state::AccountInfo,
};
use serde_json::Value;

use crate::{
    call::{self, DEFAULT_GAS_CAP, Method},
    discover::{self, DEFAULT_MAX_ROUNDS, Discovery, Pass, ReadKey, Stats},
    exec::{self, Engine, estimate::EstimateError},
    head::{Header, HeaderWindow},
    peers::{PeerPool, Requester, WaveCounts},
    read::{Keccak, Reader, Witness},
    rpc::envelope::RpcError,
};

// Upstream public execution budget, pulselite/internal/config/config.go:126.
const EXECUTION_DEADLINE: Duration = Duration::from_secs(20);

type Database = WrapDatabaseRef<CallDb>;

#[derive(Default)]
struct Reads {
    state: Witness,
    blocks: HashMap<u64, [u8; 32]>,
}

#[derive(Default)]
struct CallDb {
    reads: Reads,
    pass: RefCell<Pass>,
}

impl DatabaseRef for CallDb {
    type Error = Infallible;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        let key = address.into_array();
        let available = self.reads.state.accounts.get(&key).map(|token| {
            token.value().as_ref().map(|account| AccountInfo {
                balance: U256::from_be_bytes(account.balance),
                nonce: account.nonce,
                code_hash: account.code_hash.into(),
                code: None,
                ..AccountInfo::default()
            })
        });
        Ok(self
            .pass
            .borrow_mut()
            .read(ReadKey::Account(key), available))
    }

    fn code_by_hash_ref(&self, hash: B256) -> Result<Bytecode, Self::Error> {
        if hash == KECCAK_EMPTY {
            return Ok(Bytecode::default());
        }
        let available = self
            .reads
            .state
            .codes
            .get(&hash.0)
            .map(|token| Bytecode::new_legacy(Bytes::copy_from_slice(token.value())));
        Ok(self
            .pass
            .borrow_mut()
            .read(ReadKey::Code(hash.0), available))
    }

    fn storage_ref(&self, address: Address, slot: U256) -> Result<U256, Self::Error> {
        let key = (address.into_array(), slot.to_be_bytes());
        let available = self
            .reads
            .state
            .slots
            .get(&key)
            .map(|token| U256::from_be_bytes(*token.value()));
        Ok(self
            .pass
            .borrow_mut()
            .read(ReadKey::Storage(key.0, key.1), available))
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        let available = self.reads.blocks.get(&number).copied().map(B256::from);
        Ok(self
            .pass
            .borrow_mut()
            .read(ReadKey::BlockHash(number), available))
    }
}

pub(crate) struct Source<'a> {
    pub(crate) reader: &'a Reader,
    pub(crate) peers: &'a PeerPool,
    pub(crate) window: &'a RwLock<HeaderWindow>,
    pub(crate) header: &'a Header,
    pub(crate) root: &'a TrustedRoot<Keccak>,
}

pub(crate) struct Calls {
    discovery: Discovery,
}

impl Calls {
    pub(crate) fn new(budget: NonZeroUsize) -> Result<Self, discover::ConfigError> {
        Ok(Self {
            discovery: Discovery::new(budget, DEFAULT_MAX_ROUNDS)?,
        })
    }

    pub(crate) fn cache_usage(&self) -> Option<crate::CacheUsage> {
        self.discovery.cache_usage()
    }

    pub(crate) fn answer(
        &self,
        source: Source<'_>,
        method: Method,
        call: &call::Request,
        identity: [u8; 32],
        counts: &mut WaveCounts,
        stats: &mut Stats,
    ) -> Result<Value, RpcError> {
        let block = call::block_env(source.header)
            .map_err(|error| RpcError::new(error.code(), error.to_string()))?;
        let deadline = Instant::now() + EXECUTION_DEADLINE;
        let mut reads = Reads::default();
        let mut engine = None;
        let passes = Cell::new(0_usize);
        let waves = Cell::new(0_usize);
        let prefetched = Cell::new(false);

        let completed = self.discovery.run(
            identity,
            &mut reads,
            |reads, pass| {
                passes.set(passes.get() + 1);
                check_deadline(deadline)?;
                let outcome = execution_pass(&mut engine, &block, method, call, reads, pass);
                check_deadline(deadline)?;
                Ok(outcome)
            },
            |reads, keys| {
                check_deadline(deadline)?;
                waves.set(waves.get() + 1);
                if passes.get() == 0 {
                    prefetched.set(true);
                }
                let mut numbers = keys
                    .iter()
                    .filter_map(|key| match key {
                        ReadKey::BlockHash(number) => Some(*number),
                        _ => None,
                    })
                    .peekable();
                if numbers.peek().is_some() {
                    let window = source
                        .window
                        .read()
                        .map_err(|_| RpcError::new(-32000, "header window unavailable"))?;
                    for number in numbers {
                        let hash = window
                            .ancestor_hash(source.header, number)
                            .map_err(|error| RpcError::new(error.code(), error.to_string()))?;
                        reads.blocks.insert(number, hash);
                    }
                }
                source
                    .reader
                    .hydrate(
                        source.peers,
                        Requester::Caller,
                        source.root,
                        keys,
                        &mut reads.state,
                        deadline,
                        counts,
                    )
                    .map_err(|error| RpcError::new(-32000, error.to_string()))
            },
        );
        *stats = Stats {
            passes: passes.get(),
            waves: waves.get(),
            prefetch_attempted: prefetched.get(),
        };
        match completed {
            Ok(completed) => completed.value,
            Err(discover::Error::Execution(error) | discover::Error::Fetch(error)) => Err(error),
            Err(discover::Error::NoProgress(key)) => Err(RpcError::new(
                -32000,
                format!("verified state is unavailable for {key:?}"),
            )),
            Err(discover::Error::RoundLimit { rounds, missing }) => Err(RpcError::new(
                -32000,
                format!(
                    "state discovery did not converge after {rounds} rounds ({missing} reads missing)"
                ),
            )),
        }
    }
}

fn execution_pass(
    engine: &mut Option<Engine<Database>>,
    block: &BlockEnv,
    method: Method,
    call: &call::Request,
    reads: &mut Reads,
    pass: &mut Pass,
) -> Result<Value, RpcError> {
    let engine = engine.get_or_insert_with(|| exec::prepare(Database::default(), block, false));
    let database = CallDb {
        reads: mem::take(reads),
        pass: RefCell::new(Pass::default()),
    };
    exec::reset(
        engine,
        WrapDatabaseRef(database),
        block,
        &call.transaction,
        false,
    );
    let outcome = simulate(engine, method, call);
    let database = mem::take(&mut engine.ctx.journaled_state.database).0;
    *reads = database.reads;
    *pass = database.pass.into_inner();
    outcome
}

fn check_deadline(deadline: Instant) -> Result<(), RpcError> {
    if Instant::now() < deadline {
        Ok(())
    } else {
        Err(RpcError::new(-32002, "request timed out"))
    }
}

fn simulate(
    engine: &mut Engine<Database>,
    method: Method,
    call: &call::Request,
) -> Result<Value, RpcError> {
    match method {
        Method::Call => match exec::replay_call(engine) {
            Ok(ExecutionResult::Success { output, .. }) => Ok(Value::String(format!(
                "0x{}",
                hex::encode(output.into_data())
            ))),
            Ok(ExecutionResult::Revert { output, .. }) => Err(revert(&output)),
            Ok(ExecutionResult::Halt { reason, .. }) => {
                Err(RpcError::new(-32000, reason.to_string()))
            }
            Err(error) => Err(RpcError::new(-32000, error.to_string())),
        },
        Method::Estimate => {
            match exec::estimate::run_estimate(
                engine,
                &call.transaction,
                Some(call.requested_gas),
                DEFAULT_GAS_CAP,
                |_| {},
            ) {
                Ok((gas, _)) => Ok(Value::String(format!("0x{gas:x}"))),
                Err(EstimateError::Revert(output)) => Err(revert(&output)),
                Err(EstimateError::GasAllowance(limit)) => Err(RpcError::new(
                    -32000,
                    format!("gas required exceeds allowance ({limit})"),
                )),
                Err(EstimateError::InsufficientFunds) => Err(RpcError::new(
                    -32000,
                    "insufficient funds for gas * price + value",
                )),
                Err(EstimateError::Execution(error)) => Err(RpcError::new(-32000, error)),
                Err(EstimateError::Backend(error)) => Err(RpcError::new(-32000, error.to_string())),
            }
        }
    }
}

fn revert(output: &[u8]) -> RpcError {
    if output.is_empty() {
        return RpcError::new(-32000, "execution reverted");
    }
    let message = revert_reason(output).map_or_else(
        || "execution reverted".to_owned(),
        |reason| format!("execution reverted: {reason}"),
    );
    RpcError::new(3, message).with_data(Value::String(format!("0x{}", hex::encode(output))))
}

fn revert_reason(output: &[u8]) -> Option<&str> {
    // Solidity's Error(string) has this four-byte selector. ABI offsets and
    // lengths for its single dynamic field are unsigned 256-bit words.
    const ERROR_STRING: [u8; 4] = [0x08, 0xc3, 0x79, 0xa0];
    const WORD: usize = size_of::<[u8; 32]>();
    let body = output.strip_prefix(&ERROR_STRING)?;
    let offset = usize::try_from(U256::from_be_slice(body.get(..WORD)?)).ok()?;
    let string = body.get(offset..)?;
    let size = usize::try_from(U256::from_be_slice(string.get(..WORD)?)).ok()?;
    str::from_utf8(string.get(WORD..WORD.checked_add(size)?)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use revm::{context::TxEnv, primitives::TxKind};

    #[test]
    fn request_execution_recovers_after_intrinsic_gas_refusal() {
        let block = BlockEnv {
            prevrandao: Some(B256::ZERO),
            ..BlockEnv::default()
        };
        // This empty Shanghai call needs only the 21,000 intrinsic gas.
        let mut request = call::Request {
            selector: crate::head::BlockSelector::Latest,
            transaction: TxEnv {
                kind: TxKind::Call(Address::ZERO),
                gas_limit: 21_000,
                chain_id: None,
                ..TxEnv::default()
            },
            requested_gas: 21_000,
        };
        let mut reads = Reads::default();
        let mut pass = Pass::default();
        let mut request_engine = None;
        let expected = execution_pass(
            &mut request_engine,
            &block,
            Method::Call,
            &request,
            &mut reads,
            &mut pass,
        )
        .expect("empty call succeeds");
        request.transaction.gas_limit = 0;
        assert!(
            execution_pass(
                &mut request_engine,
                &block,
                Method::Call,
                &request,
                &mut reads,
                &mut pass,
            )
            .is_err()
        );
        request.transaction.gas_limit = request.requested_gas;
        assert_eq!(
            execution_pass(
                &mut request_engine,
                &block,
                Method::Call,
                &request,
                &mut reads,
                &mut pass,
            )
            .expect("same request recovers after reset"),
            expected
        );
        drop(request_engine);
        let mut next_request_engine = None;
        assert_eq!(
            execution_pass(
                &mut next_request_engine,
                &block,
                Method::Call,
                &request,
                &mut Reads::default(),
                &mut Pass::default(),
            )
            .expect("fresh request succeeds"),
            expected
        );
    }
}
