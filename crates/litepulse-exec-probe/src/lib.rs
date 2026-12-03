#![forbid(unsafe_code)]

mod blocking;
mod discovery;
mod fixture;

use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::hint::black_box;
use std::time::Instant;

use revm::bytecode::Bytecode;
use revm::context::result::{EVMError, ExecutionResult, InvalidTransaction};
use revm::context::{BlockEnv, TxEnv};
use revm::context_interface::transaction::{AccessList, AccessListItem};
use revm::database::CacheDB;
use revm::database_interface::DBErrorMarker;
use revm::handler::MainnetContext;
use revm::primitives::{Address, B256, TxKind, U256, hardfork::SpecId};
use revm::state::AccountInfo;
use revm::{DatabaseRef, ExecuteCommitEvm, ExecuteEvm, MainBuilder, MainnetEvm};
use serde::{Deserialize, Serialize};

pub use crate::fixture::Failure;

use crate::fixture::{
    Case, Dataset, Header, Input, Log, Memory, Outcome, bytes, encode, fixed, word,
};

// PulseChain's vendored chain configuration identifies this chain.
const PULSE_CHAIN_ID: u64 = 369;
// The intrinsic gas lower bound for an empty-calldata call under Shanghai.
const CALL_INTRINSIC_GAS: u64 = 21_000;
// The incumbent exposes a 20% estimate cushion at the RPC boundary.
const ESTIMATE_PAD_DENOMINATOR: u64 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReadKey {
    Account(Address),
    Code(B256),
    Storage(Address, U256),
    BlockHash(u64),
}

impl fmt::Display for ReadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Account(addr) => write!(f, "account:{}", encode(addr.as_slice())),
            Self::Code(hash) => write!(f, "code:{}", encode(hash.as_slice())),
            Self::Storage(addr, slot) => {
                write!(f, "storage:{}:{slot:#066x}", encode(addr.as_slice()))
            }
            Self::BlockHash(number) => write!(f, "block_hash:{number}"),
        }
    }
}

impl std::error::Error for ReadKey {}
impl DBErrorMarker for ReadKey {}

struct Access<'a> {
    memory: &'a Memory,
    allow: Option<&'a dyn Fn(ReadKey) -> bool>,
}

impl Access<'_> {
    fn permit(&self, key: ReadKey) -> Result<(), ReadKey> {
        if self.allow.is_none_or(|allow| allow(key)) {
            Ok(())
        } else {
            Err(key)
        }
    }
}

impl DatabaseRef for Access<'_> {
    type Error = ReadKey;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, ReadKey> {
        let key = ReadKey::Account(address);
        self.permit(key)?;
        self.memory.account(address).ok_or(key)
    }

    fn code_by_hash_ref(&self, hash: B256) -> Result<Bytecode, ReadKey> {
        let key = ReadKey::Code(hash);
        self.permit(key)?;
        self.memory.code(hash).ok_or(key)
    }

    fn storage_ref(&self, address: Address, slot: U256) -> Result<U256, ReadKey> {
        let key = ReadKey::Storage(address, slot);
        self.permit(key)?;
        self.memory.slot(address, slot).ok_or(key)
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, ReadKey> {
        let key = ReadKey::BlockHash(number);
        self.permit(key)?;
        self.memory.headers.get(&number).copied().ok_or(key)
    }
}

type Engine<'a> = MainnetEvm<MainnetContext<CacheDB<Access<'a>>>>;
type EngineError = EVMError<ReadKey>;

fn block_env(head: &Header) -> Result<BlockEnv, Failure> {
    Ok(BlockEnv {
        number: word(&head.number)?,
        timestamp: word(&head.timestamp)?,
        gas_limit: word(&head.gas_limit)?
            .try_into()
            .map_err(|_| "block gas limit exceeds u64")?,
        basefee: word(&head.base_fee_per_gas)?
            .try_into()
            .map_err(|_| "block base fee exceeds u64")?,
        beneficiary: fixed::<{ litepulse_verify::state::ADDRESS_BYTES }>(&head.miner)?.into(),
        difficulty: U256::ZERO,
        prevrandao: Some(fixed::<{ litepulse_verify::trie::HASH_BYTES }>(&head.mix_hash)?.into()),
        blob_excess_gas_and_price: None,
        ..BlockEnv::default()
    })
}

fn tx_env(input: &Input, signed: bool) -> Result<TxEnv, Failure> {
    let access_list = input
        .access_list
        .iter()
        .flatten()
        .map(|access| {
            Ok(AccessListItem {
                address: fixed::<{ litepulse_verify::state::ADDRESS_BYTES }>(&access.address)?
                    .into(),
                storage_keys: access
                    .storage_keys
                    .iter()
                    .map(|slot| word(slot).map(|word| B256::from(word.to_be_bytes::<32>())))
                    .collect::<Result<_, _>>()?,
            })
        })
        .collect::<Result<_, Failure>>()?;
    let mut tx = TxEnv {
        caller: fixed::<{ litepulse_verify::state::ADDRESS_BYTES }>(&input.from)?.into(),
        gas_limit: input.gas,
        gas_price: word(&input.fee)?
            .try_into()
            .map_err(|_| "gas price exceeds u128")?,
        gas_priority_fee: input
            .typed
            .then(|| -> Result<u128, Failure> {
                word(&input.tip)?
                    .try_into()
                    .map_err(|_| "priority fee exceeds u128".into())
            })
            .transpose()?,
        kind: input
            .to
            .as_ref()
            .map(|to| {
                fixed::<{ litepulse_verify::state::ADDRESS_BYTES }>(to)
                    .map(|to| TxKind::Call(to.into()))
            })
            .transpose()?
            .unwrap_or(TxKind::Create),
        nonce: input.nonce,
        chain_id: signed.then_some(PULSE_CHAIN_ID),
        data: bytes(&input.data)?.into(),
        value: word(&input.value)?,
        access_list: AccessList(access_list),
        ..TxEnv::default()
    };
    tx.derive_tx_type()?;
    Ok(tx)
}

fn prepare<'a>(
    memory: &'a Memory,
    allow: Option<&'a dyn Fn(ReadKey) -> bool>,
    head: &BlockEnv,
    signed: bool,
) -> Engine<'a> {
    MainnetContext::new(CacheDB::new(Access { memory, allow }), SpecId::SHANGHAI)
        .with_block(head.clone())
        .modify_cfg_chained(|cfg| {
            cfg.chain_id = PULSE_CHAIN_ID;
            cfg.disable_nonce_check = !signed;
            cfg.disable_base_fee = !signed;
            cfg.disable_eip3607 = !signed;
            cfg.disable_block_gas_limit = !signed;
        })
        .build_mainnet()
}

fn outcome(result: &ExecutionResult, estimate: Option<u64>) -> Outcome {
    let status = match result {
        ExecutionResult::Success { .. } => "success",
        ExecutionResult::Revert { .. } => "revert",
        ExecutionResult::Halt { .. } => "halt",
    };
    let logs = match result {
        ExecutionResult::Success { logs, .. } => logs
            .iter()
            .map(|log| Log {
                address: encode(log.address.as_slice()),
                topics: log
                    .data
                    .topics()
                    .iter()
                    .map(|topic| encode(topic.as_slice()))
                    .collect(),
                data: encode(&log.data.data),
            })
            .collect(),
        _ => Vec::new(),
    };
    Outcome {
        status: status.into(),
        gas: result.tx_gas_used(),
        output: encode(result.output().map_or(&[], |bytes| bytes.as_ref())),
        logs,
        estimate,
    }
}

fn run_at(evm: &mut Engine<'_>, base: &TxEnv, gas: u64) -> Result<ExecutionResult, EngineError> {
    let mut tx = base.clone();
    tx.gas_limit = gas;
    Ok(evm.transact(tx)?.result)
}

// Independent exact-search fixture candidate. These transfer and storage
// fixtures have a monotone success predicate over their gas limits. The
// caller times the search separately from verifying execution at its answer.
fn estimate(evm: &mut Engine<'_>, tx: &TxEnv) -> Result<(u64, ExecutionResult), EngineError> {
    let first = run_at(evm, tx, CALL_INTRINSIC_GAS);
    if let Err(EVMError::Database(key)) = first {
        return Err(EVMError::Database(key));
    }
    if first.as_ref().is_ok_and(ExecutionResult::is_success) {
        let gas = CALL_INTRINSIC_GAS * (ESTIMATE_PAD_DENOMINATOR + 1) / ESTIMATE_PAD_DENOMINATOR;
        return Ok((gas, first?));
    }
    let mut unsuccessful = CALL_INTRINSIC_GAS;
    let mut successful = tx.gas_limit;
    let mut last = run_at(evm, tx, successful)?;
    if !last.is_success() {
        return Ok((successful, last));
    }
    while successful - unsuccessful > 1 {
        let gas = unsuccessful + (successful - unsuccessful) / 2;
        match run_at(evm, tx, gas) {
            Ok(result) if result.is_success() => {
                successful = gas;
                last = result;
            }
            Ok(_)
            | Err(EVMError::Transaction(InvalidTransaction::CallGasCostMoreThanGasLimit {
                ..
            })) => {
                unsuccessful = gas;
            }
            Err(error) => return Err(error),
        }
    }
    Ok((successful + successful / ESTIMATE_PAD_DENOMINATOR, last))
}

struct PreparedCase {
    block: BlockEnv,
    tx: TxEnv,
    prefix: Vec<TxEnv>,
    signed: bool,
    estimate: bool,
}

impl PreparedCase {
    fn new(data: &Dataset, case: &Case, index: Option<usize>) -> Result<Self, Failure> {
        let signed = index.is_some();
        let block = if signed {
            &data.head
        } else {
            data.parent.as_ref().unwrap_or(&data.head)
        };
        let prefix = data.transactions.as_deref().unwrap_or_default()[..index.unwrap_or_default()]
            .iter()
            .map(|case| tx_env(&case.input, true))
            .collect::<Result<_, _>>()?;
        let mut block = block_env(block)?;
        if let Some(address) = &case.input.coinbase_override {
            block.beneficiary =
                fixed::<{ litepulse_verify::state::ADDRESS_BYTES }>(address)?.into();
        }
        Ok(Self {
            block,
            tx: tx_env(&case.input, signed)?,
            prefix,
            signed,
            estimate: case.result.estimate.is_some(),
        })
    }

    fn setup<'a>(
        &self,
        memory: &'a Memory,
        allow: Option<&'a dyn Fn(ReadKey) -> bool>,
    ) -> Result<Engine<'a>, EngineError> {
        let mut evm = prepare(memory, allow, &self.block, self.signed);
        for tx in &self.prefix {
            evm.transact_commit(tx.clone())?;
        }
        evm.ctx.tx = self.tx.clone();
        Ok(evm)
    }

    fn execute(&self, evm: &mut Engine<'_>) -> Result<(ExecutionResult, Option<u64>), EngineError> {
        if self.estimate {
            estimate(evm, &self.tx).map(|(gas, result)| (result, Some(gas)))
        } else {
            evm.replay().map(|result| (result.result, None))
        }
    }

    fn run(
        &self,
        memory: &Memory,
        allow: Option<&dyn Fn(ReadKey) -> bool>,
    ) -> Result<Outcome, EngineError> {
        let mut evm = self.setup(memory, allow)?;
        let (result, estimate) = self.execute(&mut evm)?;
        let result = if let Some(gas) = estimate {
            run_at(&mut evm, &self.tx, gas)?
        } else {
            result
        };
        Ok(outcome(&result, estimate))
    }
}

#[derive(Serialize)]
struct Check<'a> {
    case: &'a str,
    verdict: &'static str,
    go: &'a Outcome,
    revm: Option<Outcome>,
    error: Option<String>,
    read_set: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
struct Sample {
    preparation_ns: u128,
    execution_ns: u128,
    allocations: Option<u64>,
    allocated_bytes: Option<u64>,
}

fn time_one(prepared: &PreparedCase, memory: &Memory) -> Result<Sample, EngineError> {
    let start = Instant::now();
    let mut evm = prepared.setup(memory, None)?;
    let preparation_ns = start.elapsed().as_nanos();
    let start = Instant::now();
    let (result, estimate) = prepared.execute(&mut evm)?;
    let execution_ns = start.elapsed().as_nanos();
    black_box((result, estimate));
    Ok(Sample {
        preparation_ns,
        execution_ns,
        ..Sample::default()
    })
}

#[cfg(feature = "alloc-profile")]
fn allocation_sample(prepared: &PreparedCase, memory: &Memory) -> Result<Sample, Failure> {
    let mut measured = None;
    let counter = allocation_counter::measure(|| {
        measured = Some(time_one(prepared, memory));
    });
    let mut sample = measured.ok_or("missing allocation sample")??;
    sample.allocations = Some(counter.count_total);
    sample.allocated_bytes = Some(counter.bytes_total);
    Ok(sample)
}

fn check_case<'a>(case: &'a Case, prepared: &PreparedCase, memory: &Memory) -> Check<'a> {
    let reads = RefCell::new(Vec::new());
    let track = |key| {
        reads.borrow_mut().push(key);
        true
    };
    let observed = prepared.run(memory, Some(&track));
    let mut seen = HashSet::new();
    let read_set = reads
        .into_inner()
        .into_iter()
        .filter(|key| seen.insert(*key))
        .map(|key| key.to_string())
        .collect();
    let (verdict, revm, error) = match observed {
        Ok(observed) if observed == case.result => ("equal", Some(observed), None),
        Ok(observed) => ("different", Some(observed), None),
        Err(EVMError::Database(key)) => ("missing_witness", None, Some(key.to_string())),
        Err(error) => ("error", None, Some(error.to_string())),
    };
    Check {
        case: &case.name,
        verdict,
        go: &case.result,
        revm,
        error,
        read_set,
    }
}

fn check_precompiles(data: &Dataset) -> Result<(), Failure> {
    let spec = revm::precompile::PrecompileSpecId::from_spec_id(SpecId::SHANGHAI);
    let expected = data
        .precompiles
        .iter()
        .map(|address| fixed(address))
        .collect::<Result<HashSet<_>, _>>()?;
    let observed: HashSet<_> = revm::precompile::Precompiles::new(spec)
        .addresses()
        .map(|address| address.into_array())
        .collect();
    if observed != expected {
        return Err(format!("precompile set differs at {}", data.head.number).into());
    }
    Ok(())
}

#[derive(Deserialize)]
struct WarmSeed {
    #[serde(flatten)]
    data: Dataset,
    call_gas_limit: u64,
}

/// Verified values at one generated Serve fixture head. The caller supplies
/// the fixture root and must match RPC block selectors before dispatch.
pub struct WarmFixture {
    state: Memory,
    head: BlockEnv,
    call_gas_limit: u64,
}

impl WarmFixture {
    pub fn from_value(value: serde_json::Value) -> Result<Self, Failure> {
        let seed: WarmSeed = serde_json::from_value(value)?;
        if seed.data.parent.is_some() {
            return Err("warm serving fixture requires state at its named head".into());
        }
        check_precompiles(&seed.data)?;
        Ok(Self {
            state: Memory::verify(&seed.data)?,
            head: block_env(&seed.data.head)?,
            call_gas_limit: seed.call_gas_limit,
        })
    }

    pub fn balance(&self, address: &str) -> Result<String, Failure> {
        let address = fixed::<{ litepulse_verify::state::ADDRESS_BYTES }>(address)?.into();
        let account = self
            .state
            .account(address)
            .ok_or_else(|| ReadKey::Account(address).to_string())?;
        let balance = account.map_or(U256::ZERO, |account| account.balance);
        Ok(format!("{balance:#x}"))
    }

    pub fn call(&self, from: &str, to: &str, calldata: &str) -> Result<String, Failure> {
        let address =
            |text| fixed::<{ litepulse_verify::state::ADDRESS_BYTES }>(text).map(Address::from);
        let mut evm = prepare(&self.state, None, &self.head, false);
        let tx = TxEnv {
            caller: address(from)?,
            gas_limit: self.call_gas_limit,
            kind: TxKind::Call(address(to)?),
            data: bytes(calldata)?.into(),
            ..TxEnv::default()
        };
        let result = evm.transact(tx)?.result;
        if !result.is_success() {
            return Err(format!("verified fixture call failed: {result:?}").into());
        }
        Ok(encode(
            result.output().map_or(&[], |output| output.as_ref()),
        ))
    }
}

pub fn run_cli() -> Result<(), Failure> {
    let mut arguments = std::env::args_os().skip(1);
    let mode = arguments.next().ok_or("mode required")?;
    let file = arguments.next().ok_or("fixture file required")?;
    let output = arguments.next().ok_or("output file required")?;
    let datasets: Vec<Dataset> = serde_json::from_reader(fs::File::open(file)?)?;
    let mut checks = Vec::new();
    let mut samples: BTreeMap<&str, Vec<Sample>> = BTreeMap::new();
    let mut proof_preparation = Vec::new();
    let mut discoveries = BTreeMap::new();
    let selected = std::env::var("LP_EXEC_CASES").unwrap_or_default();
    let count = std::env::var("LP_EXEC_COUNT")
        .ok()
        .map(|count| count.parse())
        .transpose()?
        .unwrap_or_default();
    for data in &datasets {
        check_precompiles(data)?;
        let start = Instant::now();
        let memory = Memory::verify(data)?;
        proof_preparation.push(serde_json::json!({
            "block": data.head.number,
            "ns": start.elapsed().as_nanos(),
            "checks": memory.proof_checks
        }));
        let calls = data.cases.iter().flatten().map(|case| (case, None));
        let transactions = data
            .transactions
            .iter()
            .flatten()
            .enumerate()
            .map(|(index, case)| (case, Some(index)));
        for (case, index) in calls.chain(transactions) {
            if mode != "check" && !selected.split_whitespace().any(|name| name == case.name) {
                continue;
            }
            let prepared = PreparedCase::new(data, case, index)?;
            if mode == "check" {
                checks.push(check_case(case, &prepared, &memory));
                continue;
            }
            if count == 0 {
                return Err(
                    "LP_EXEC_COUNT must specify the registered positive sample count".into(),
                );
            }
            if mode == "discover" {
                let qualified = discovery::qualify(&prepared, &memory, &case.result);
                let row = match qualified {
                    Ok(qualified) => match discovery::measure(&prepared, &memory, count) {
                        Ok(samples) => {
                            serde_json::json!({"qualification": qualified, "samples": samples})
                        }
                        Err(error) => serde_json::json!({"error": error.to_string()}),
                    },
                    Err(error) => serde_json::json!({"error": error.to_string()}),
                };
                discoveries.insert(&case.name, row);
                continue;
            }
            let rows = samples.entry(&case.name).or_default();
            for _ in 0..count {
                match mode.to_str() {
                    Some("sample") => rows.push(time_one(&prepared, &memory)?),
                    #[cfg(feature = "alloc-profile")]
                    Some("allocation") => rows.push(allocation_sample(&prepared, &memory)?),
                    _ => return Err("unknown or disabled mode".into()),
                }
            }
        }
    }
    let output = fs::File::create(output)?;
    if mode == "check" {
        serde_json::to_writer(
            output,
            &serde_json::json!({
                "cases": checks,
                "proof_preparation": proof_preparation
            }),
        )?;
    } else if mode == "discover" {
        serde_json::to_writer(output, &discoveries)?;
    } else {
        serde_json::to_writer(output, &samples)?;
    }
    Ok(())
}
