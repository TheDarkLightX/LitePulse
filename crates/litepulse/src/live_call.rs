//! Execute a call only after resolving every read under its pinned header.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    convert::Infallible,
    mem,
    num::NonZeroUsize,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use litepulse_verify::consensus::{TrustedRoot, Verified};
use revm::{
    DatabaseRef,
    bytecode::Bytecode,
    context::{BlockEnv, result::ExecutionResult},
    database_interface::WrapDatabaseRef,
    primitives::{Address, B256, Bytes, KECCAK_EMPTY, U256, eip170::MAX_CODE_SIZE},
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
type CodeToken = Arc<Verified<Vec<u8>>>;
type Analysis = (CodeToken, Bytecode);

// Retained analyses cover at most 192 KiB of source per request, plus revm's
// padding, jump bitsets and metadata. Additional contracts still run normally.
const MAX_ANALYZED_CONTRACTS: usize = 8;

#[derive(Default)]
struct Reads {
    state: Witness,
    blocks: HashMap<u64, [u8; 32]>,
    analyzed: RefCell<[Option<Analysis>; MAX_ANALYZED_CONTRACTS]>,
}

impl Reads {
    fn bytecode(&self, hash: B256) -> Option<Bytecode> {
        // Only a token still present in this pass's witness permits reuse.
        // revm shares immutable analysis across clones, including gas trials.
        let token = self.state.codes.get(&hash.0)?;
        let analyze = || Bytecode::new_legacy(Bytes::copy_from_slice(token.value()));
        if token.value().len() <= MAX_CODE_SIZE {
            // Fill slots in order so the first empty slot always ends the search.
            for slot in self.analyzed.borrow_mut().iter_mut() {
                let (held, code) = slot.get_or_insert_with(|| (Arc::clone(token), analyze()));
                if Arc::ptr_eq(held, token) {
                    return Some(code.clone());
                }
            }
        }
        Some(analyze())
    }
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
        let available = self.reads.bytecode(hash);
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
            Ok(ExecutionResult::Success { output, .. }) => {
                Ok(crate::history::data(output.into_data()))
            }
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
    RpcError::new(3, message).with_data(crate::history::data(output))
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
    use litepulse_verify::trie::Hasher;
    use litepulse_wire::{
        messages::{Account as WireAccount, Snap},
        rlp::ListItem,
    };
    use revm::{context::TxEnv, primitives::TxKind};

    fn verified_code(bytes: &[u8]) -> (B256, CodeToken) {
        let address = [1; 20];
        let hash = Keccak.hash(bytes);
        // Slim account with zero nonce and balance, empty storage and this code hash.
        let mut slim = vec![0xe4, 0x80, 0x80, 0x80, 0xa0];
        slim.extend_from_slice(&hash);
        let digest = crate::read::fixture_singleton_root(address, &slim);
        let (_, root) = crate::head::fixture_state_root(digest);
        let reply = Snap::AccountRange {
            id: 0,
            accounts: vec![WireAccount {
                hash: Keccak.hash(&address),
                body: ListItem::decode(&slim).unwrap(),
            }],
            proof: Vec::new(),
        };
        let account = crate::read::checked_account(&root, &address, &[reply]).unwrap();
        let token = root.verify_code(&account, bytes).unwrap().into_owned();
        (hash.into(), Arc::new(token))
    }

    #[test]
    fn repeated_code_requires_a_witness_and_records_each_pass() {
        let bytes = [0x5b, 0x60, 0x01];
        let (hash, token) = verified_code(&bytes);
        let mut db = CallDb::default();
        db.reads.state.codes.insert(hash.0, Arc::clone(&token));
        let first = db.reads.bytecode(hash).unwrap();
        db.reads.state.codes.clear();

        // Even a previously analyzed contract must be fetched when its proof is absent.
        let discovery = Discovery::new(crate::limits::READ_SET_BYTES, DEFAULT_MAX_ROUNDS).unwrap();
        let completed = discovery
            .run(
                [1; 32],
                &mut db,
                |db, pass| {
                    let code = db.code_by_hash_ref(hash)?;
                    *pass = db.pass.take();
                    Ok::<_, Infallible>(code)
                },
                |db, missing| {
                    assert_eq!(missing, &[ReadKey::Code(hash.0)]);
                    db.reads.state.codes.insert(hash.0, Arc::clone(&token));
                    Ok::<_, Infallible>(())
                },
            )
            .unwrap();
        assert_eq!(completed.stats.passes, 2);
        assert_eq!(completed.stats.waves, 1);
        // A verified code read on the final pass populated the next request's read set.
        assert!(discovery.cache_usage().unwrap().bytes > 0);
        assert_eq!(completed.value.original_byte_slice(), bytes);
        assert!(std::ptr::eq(
            first.original_byte_slice(),
            completed.value.original_byte_slice()
        ));

        let mut other = Reads::default();
        other.state.codes.insert(hash.0, token);
        assert!(!std::ptr::eq(
            first.original_byte_slice(),
            other.bytecode(hash).unwrap().original_byte_slice()
        ));
    }

    #[cfg(feature = "alloc-profile")]
    #[test]
    fn allocations_for_repeated_bytecode_analysis() {
        let bytes = [0x5b; 4096];
        let (hash, token) = verified_code(&bytes);
        let mut reads = Reads::default();
        reads.state.codes.insert(hash.0, Arc::clone(&token));
        let before = allocation_counter::measure(|| {
            for _ in 0..10 {
                std::hint::black_box(Bytecode::new_legacy(Bytes::copy_from_slice(token.value())));
            }
        });
        let after = allocation_counter::measure(|| {
            for _ in 0..10 {
                std::hint::black_box(reads.bytecode(hash).unwrap());
            }
        });
        eprintln!(
            "Ten 4 KiB contract reads: {} -> {} allocations, {} -> {} allocated bytes",
            before.count_total, after.count_total, before.bytes_total, after.bytes_total
        );
        assert!(after.count_total < before.count_total);
        assert!(after.bytes_total < before.bytes_total);
    }

    #[test]
    fn analysis_limits_do_not_restrict_which_code_can_run() {
        let mut reads = Reads::default();
        let oversized = vec![0; MAX_CODE_SIZE + 1];
        let (hash, token) = verified_code(&oversized);
        reads.state.codes.insert(hash.0, token);
        assert_eq!(
            reads.bytecode(hash).unwrap().original_byte_slice(),
            oversized
        );
        assert!(reads.analyzed.borrow().iter().all(Option::is_none));

        for index in 0..=MAX_ANALYZED_CONTRACTS {
            let bytes = [0x60, u8::try_from(index).unwrap(), 0x00];
            let (hash, token) = verified_code(&bytes);
            reads.state.codes.insert(hash.0, token);
            assert_eq!(reads.bytecode(hash).unwrap().original_byte_slice(), bytes);
        }
        assert!(reads.analyzed.borrow().iter().all(Option::is_some));
    }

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
