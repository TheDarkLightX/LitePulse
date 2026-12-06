//! Discover the reads that a call needs and remember them for its next execution.

use std::{
    collections::BTreeSet,
    fmt,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
};

use litepulse_verify::{
    state::{Address, Word},
    trie::Digest,
};

use crate::{
    CacheUsage,
    retained_index::{Index, ReserveError, Retained, arc_backing},
};

// Incumbent --exec.max-rounds default and minimum, pulselite/internal/config/config.go:122,217.
pub const DEFAULT_MAX_ROUNDS: usize = 40;
const MIN_ROUNDS: usize = 2;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ReadKey {
    Account(Address),
    Code(Digest),
    Storage(Address, Word),
    BlockHash(u64),
}

/// Records the reads of one execution. The adapter supplies `Some` only for a
/// value verified for this execution's root. A verified absent account is
/// `Some(None)` and an unavailable proof is `None`.
#[derive(Default)]
pub struct Pass {
    verified: BTreeSet<ReadKey>,
    missing: BTreeSet<ReadKey>,
}

impl Pass {
    pub fn read<T: Default>(&mut self, key: ReadKey, available: Option<T>) -> T {
        match available {
            Some(value) => {
                self.verified.insert(key);
                value
            }
            None => {
                self.missing.insert(key);
                T::default()
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stats {
    pub passes: usize,
    /// Attempted batches. The fetch adapter records the wire exchanges they require.
    pub waves: usize,
    pub prefetch_attempted: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Completed<T> {
    pub value: T,
    pub stats: Stats,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigError;

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "exec.max-rounds must be at least {MIN_ROUNDS}")
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Eq, PartialEq)]
pub enum Error<E, F> {
    Execution(E),
    Fetch(F),
    NoProgress(ReadKey),
    RoundLimit { rounds: usize, missing: usize },
}

impl<E: fmt::Display, F: fmt::Display> fmt::Display for Error<E, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Execution(error) => error.fmt(f),
            Self::Fetch(error) => error.fmt(f),
            Self::NoProgress(key) => {
                write!(f, "state discovery still needs {key:?} after fetching it")
            }
            Self::RoundLimit { rounds, missing } => {
                write!(
                    f,
                    "state discovery did not converge after {rounds} rounds ({missing} items still missing)"
                )
            }
        }
    }
}

impl<E: std::error::Error + 'static, F: std::error::Error + 'static> std::error::Error
    for Error<E, F>
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Execution(error) => Some(error),
            Self::Fetch(error) => Some(error),
            _ => None,
        }
    }
}

type Remembered = Arc<Box<[ReadKey]>>;

impl Retained for Remembered {
    fn bytes(&self) -> usize {
        arc_backing::<Box<[ReadKey]>>() + size_of_val(self.as_ref().as_ref())
    }

    fn uniquely_owned(&mut self) -> bool {
        Arc::get_mut(self).is_some()
    }
}

#[cfg(test)]
fn entry_bytes(keys: usize) -> Option<usize> {
    let payload = keys.checked_mul(size_of::<ReadKey>())?;
    payload.checked_add(Index::<Digest, Remembered>::entry_bytes(arc_backing::<
        Box<[ReadKey]>,
    >()))
}

pub struct Discovery {
    max_rounds: usize,
    budget: NonZeroUsize,
    memory: Mutex<Index<Digest, Remembered>>,
}

impl Discovery {
    /// Charge requested identity-index backing and read-set allocations,
    /// including a retired hint until active users release it.
    pub fn new(budget: NonZeroUsize, max_rounds: usize) -> Result<Self, ConfigError> {
        if max_rounds < MIN_ROUNDS {
            return Err(ConfigError);
        }
        Ok(Self {
            max_rounds,
            budget,
            memory: Mutex::new(Index::new()),
        })
    }

    pub fn cache_usage(&self) -> Option<CacheUsage> {
        let mut memory = self.memory.lock().ok()?;
        memory.reap();
        Some(CacheUsage {
            bytes: memory.bytes(),
            cap: Some(self.budget),
        })
    }

    fn remembered(&self, call: Digest) -> Option<Remembered> {
        self.memory.lock().ok()?.get(&call).map(Arc::clone)
    }

    fn remember(&self, call: Digest, keys: BTreeSet<ReadKey>) {
        let limit = self.budget.get();
        let Ok(mut memory) = self.memory.lock() else {
            return;
        };
        memory.reap();
        if memory
            .get(&call)
            .is_some_and(|previous| previous.iter().eq(keys.iter()))
        {
            return;
        }
        memory.retire(&call);
        let Some(payload) = keys.len().checked_mul(size_of::<ReadKey>()) else {
            return;
        };
        let entry = Index::<Digest, Remembered>::entry_bytes(arc_backing::<Box<[ReadKey]>>());
        let Some(minimum) = entry.checked_add(payload) else {
            return;
        };
        if keys.is_empty() || minimum > limit {
            return;
        }
        let keys = Arc::new(keys.into_iter().collect::<Box<[ReadKey]>>());
        if memory.insert(call, Arc::clone(&keys), limit) == Err(ReserveError::Limit) {
            // Hints only change fetch order. Keep retired owners charged until
            // all current users finish, even after clearing the lookup index.
            memory.retire_all();
            let _ = memory.insert(call, keys, limit);
        }
    }

    /// The caller uses a stable call identity across roots and pins `state` to
    /// the requested root. Each `probe` starts the execution again with a fresh
    /// journal. A successful `fetch` makes the requested inputs available to
    /// later passes, including verified absence.
    pub fn run<S, T, E, F>(
        &self,
        call: Digest,
        state: &mut S,
        mut probe: impl FnMut(&mut S, &mut Pass) -> Result<T, E>,
        mut fetch: impl FnMut(&mut S, &[ReadKey]) -> Result<(), F>,
    ) -> Result<Completed<T>, Error<E, F>> {
        let mut stats = Stats::default();
        let remembered = self.remembered(call);
        crate::request_trace::cache(
            "read_set",
            if remembered.is_some() { "hit" } else { "miss" },
        );
        if let Some(keys) = remembered {
            stats.prefetch_attempted = true;
            stats.waves += 1;
            // Keys can change between roots. Determine current needs by running
            // the execution even when this prediction fails to hydrate the data.
            let _ = fetch(state, &keys);
        }
        let mut fetched = BTreeSet::new();
        loop {
            stats.passes += 1;
            let mut pass = Pass::default();
            let outcome = probe(state, &mut pass);
            if pass.missing.is_empty() {
                let value = outcome.map_err(Error::Execution)?;
                self.remember(call, pass.verified);
                return Ok(Completed { value, stats });
            }
            // This outcome used provisional defaults, even if execution returned an error.
            drop(outcome);
            if let Some(key) = pass
                .missing
                .iter()
                .copied()
                .find(|key| fetched.contains(key))
            {
                return Err(Error::NoProgress(key));
            }
            if stats.passes == self.max_rounds {
                return Err(Error::RoundLimit {
                    rounds: stats.passes,
                    missing: pass.missing.len(),
                });
            }
            let missing: Vec<_> = pass.missing.into_iter().collect();
            stats.waves += 1;
            fetch(state, &missing).map_err(Error::Fetch)?;
            fetched.extend(missing);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const ROUTE: ReadKey = ReadKey::Account([1; 20]);
    const LEFT: ReadKey = ReadKey::Account([2; 20]);
    const RIGHT: ReadKey = ReadKey::Account([3; 20]);
    const CALL: Digest = [1; 32];

    #[derive(Default)]
    struct Fixture {
        verified: BTreeMap<ReadKey, u8>,
        route: u8,
        waves: Vec<Vec<ReadKey>>,
        reject_next: bool,
    }

    fn fetch(state: &mut Fixture, keys: &[ReadKey]) -> Result<(), &'static str> {
        state.waves.push(keys.to_vec());
        if std::mem::take(&mut state.reject_next) {
            return Err("fixture refused a wave");
        }
        for &key in keys {
            let value = match key {
                ROUTE => state.route,
                LEFT => 4,
                _ => 5,
            };
            state.verified.insert(key, value);
        }
        Ok(())
    }

    fn dependent_call(state: &mut Fixture, pass: &mut Pass) -> Result<u8, &'static str> {
        let route = pass.read(ROUTE, state.verified.get(&ROUTE).copied());
        let key = if route == 0 { LEFT } else { RIGHT };
        let result = pass.read(key, state.verified.get(&key).copied());
        if result == 0 {
            return Err("the provisional value cannot execute this call");
        }
        Ok(result)
    }

    fn discovery(bytes: usize) -> Discovery {
        Discovery::new(NonZeroUsize::new(bytes).unwrap(), DEFAULT_MAX_ROUNDS).unwrap()
    }

    fn preferred(discovery: &Discovery, digest: Digest) -> Option<Vec<ReadKey>> {
        discovery.remembered(digest).map(|keys| keys.to_vec())
    }

    #[test]
    #[ignore = "requires the recorded call traces named in bench/LIMITS.md"]
    fn measure_offline_limits_read_sets() {
        use std::{
            fs::File,
            io::{BufRead, BufReader},
        };

        use serde_json::Value;

        use crate::limits::{READ_SET_BYTES, evidence};

        let input = File::open(std::env::var_os("LP_LIMITS_READS").unwrap()).unwrap();
        let cap = READ_SET_BYTES;
        let discovery = Discovery::new(cap, DEFAULT_MAX_ROUNDS).unwrap();
        let mut records = 0;
        let mut complete = 0;
        let mut calls = BTreeSet::new();
        let mut max_keys = 0;
        let mut peak = 0;
        let mut empty = 0;
        let mut oversized = 0;
        for line in BufReader::new(input).lines() {
            let trace: Value = serde_json::from_str(&line.unwrap()).unwrap();
            records += 1;
            let node = &trace["node"];
            let status = trace["status"].as_str();
            if !matches!(status, Some("success" | "revert"))
                || trace["within_service_rounds"].as_bool() != Some(true)
                || trace["status"] != node["status"]
                || trace.get("output").is_none_or(Value::is_null)
                || trace["output"] != node["output"]
            {
                continue;
            }
            let keys: BTreeSet<_> = trace["reads"]
                .as_array()
                .unwrap()
                .iter()
                .map(|read| fixture_read_key(read.as_str().unwrap()))
                .collect();
            let id = fixture_fixed_hex(trace["hash"].as_str().unwrap());
            calls.insert(id);
            complete += 1;
            max_keys = max_keys.max(keys.len());
            if keys.is_empty() {
                empty += 1;
            } else if entry_bytes(keys.len()).unwrap() > cap.get() {
                oversized += 1;
            }
            discovery.remember(id, keys);
            peak = peak.max(discovery.cache_usage().unwrap().bytes);
        }
        assert!(complete > 0 && max_keys > 0);
        assert!(peak <= cap.get());
        assert_eq!(complete, calls.len());
        assert_eq!(empty, 0);
        assert_eq!(oversized, 0);
        evidence::check(&[(
            "--exec.read-set-bytes",
            format!(
                "{records} records, {complete} matching complete traces, {max_keys} keys in largest set, {} bytes for that entry, {peak} peak charged bytes",
                entry_bytes(max_keys).unwrap()
            ),
        )]);
    }

    fn fixture_fixed_hex<const N: usize>(value: &str) -> [u8; N] {
        let mut bytes = [0; N];
        hex::decode_to_slice(value.strip_prefix("0x").unwrap(), &mut bytes).unwrap();
        bytes
    }

    fn fixture_read_key(read: &str) -> ReadKey {
        let (kind, key) = read.split_once(':').unwrap();
        match kind {
            "account" => ReadKey::Account(fixture_fixed_hex(key)),
            "code" => ReadKey::Code(fixture_fixed_hex(key)),
            "storage" => {
                let (address, slot) = key.split_once(':').unwrap();
                ReadKey::Storage(
                    fixture_fixed_hex(address),
                    litepulse_verify::state::parse_storage_key(slot).unwrap(),
                )
            }
            "block_hash" => ReadKey::BlockHash(key.parse().unwrap()),
            _ => panic!("unknown recorded read kind {kind}"),
        }
    }

    #[test]
    fn discovers_grouped_misses_and_reuses_only_the_completed_path() {
        let discovery = discovery(entry_bytes(2).unwrap());
        let mut initial = Fixture {
            route: 1,
            ..Fixture::default()
        };
        let first = discovery
            .run(CALL, &mut initial, dependent_call, fetch)
            .unwrap();
        assert_eq!(
            first,
            Completed {
                value: 5,
                stats: Stats {
                    passes: 3,
                    waves: 2,
                    prefetch_attempted: false
                }
            }
        );
        assert_eq!(initial.waves, [vec![ROUTE, LEFT], vec![RIGHT]]);
        assert_eq!(preferred(&discovery, CALL), Some(vec![ROUTE, RIGHT]));

        let mut repeated = Fixture {
            route: 1,
            ..Fixture::default()
        };
        let result = discovery
            .run(CALL, &mut repeated, dependent_call, fetch)
            .unwrap();
        assert_eq!(
            result,
            Completed {
                value: 5,
                stats: Stats {
                    passes: 1,
                    waves: 1,
                    prefetch_attempted: true
                }
            }
        );
        assert_eq!(repeated.waves, [vec![ROUTE, RIGHT]]);

        let mut changed = Fixture::default();
        let result = discovery
            .run(CALL, &mut changed, dependent_call, fetch)
            .unwrap();
        assert_eq!(
            result,
            Completed {
                value: 4,
                stats: Stats {
                    passes: 2,
                    waves: 2,
                    prefetch_attempted: true
                }
            }
        );
        assert_eq!(changed.waves, [vec![ROUTE, RIGHT], vec![LEFT]]);
        assert_eq!(preferred(&discovery, CALL), Some(vec![ROUTE, LEFT]));
    }

    #[test]
    fn a_failed_prediction_can_recover_but_a_required_fetch_error_is_returned() {
        let discovery = discovery(entry_bytes(2).unwrap());
        let mut cold = Fixture {
            reject_next: true,
            ..Fixture::default()
        };
        assert_eq!(
            discovery.run(CALL, &mut cold, dependent_call, fetch),
            Err(Error::Fetch("fixture refused a wave"))
        );
        assert_eq!(preferred(&discovery, CALL), None);

        discovery
            .run(CALL, &mut Fixture::default(), dependent_call, fetch)
            .unwrap();
        let mut repeated = Fixture {
            reject_next: true,
            ..Fixture::default()
        };
        let result = discovery
            .run(CALL, &mut repeated, dependent_call, fetch)
            .unwrap();
        assert_eq!(result.value, 4);
        assert_eq!(
            result.stats,
            Stats {
                passes: 2,
                waves: 2,
                prefetch_attempted: true
            }
        );
        assert_eq!(repeated.waves, [vec![ROUTE, LEFT], vec![ROUTE, LEFT]]);
    }

    #[test]
    fn verified_absence_can_yield_a_complete_execution_error() {
        let discovery = discovery(entry_bytes(1).unwrap());
        let execute = |_: &mut (), pass: &mut Pass| {
            let account: Option<u8> = pass.read(ROUTE, Some(None));
            assert_eq!(account, None);
            Err::<(), _>("the verified sender is absent")
        };
        let fetch = |_: &mut (), _: &[ReadKey]| -> Result<(), ()> {
            panic!("verified absence needs no fetch")
        };
        let result = discovery.run(CALL, &mut (), execute, fetch);
        assert_eq!(
            result,
            Err(Error::Execution("the verified sender is absent"))
        );
        assert_eq!(preferred(&discovery, CALL), None);
    }

    #[test]
    fn a_missing_key_after_fetch_and_the_round_limit_are_distinct_refusals() {
        let discovery = discovery(entry_bytes(2).unwrap());
        let execute = |_: &mut (), pass: &mut Pass| Ok::<_, ()>(pass.read::<u8>(ROUTE, None));
        let fetch_nothing = |_: &mut (), _: &[ReadKey]| Ok::<_, ()>(());
        assert_eq!(
            discovery.run(CALL, &mut (), execute, fetch_nothing),
            Err(Error::NoProgress(ROUTE))
        );
        assert_eq!(preferred(&discovery, CALL), None);

        assert!(matches!(
            Discovery::new(NonZeroUsize::MIN, MIN_ROUNDS - 1),
            Err(ConfigError)
        ));
        let limited = Discovery::new(NonZeroUsize::MIN, MIN_ROUNDS).unwrap();
        let mut expanding = Fixture {
            route: 1,
            ..Fixture::default()
        };
        assert_eq!(
            limited.run(CALL, &mut expanding, dependent_call, fetch),
            Err(Error::RoundLimit {
                rounds: MIN_ROUNDS,
                missing: 1
            })
        );
        assert_eq!(expanding.waves, [vec![ROUTE, LEFT]]);
    }

    #[test]
    fn retired_read_set_stays_charged_until_its_reader_releases_it() {
        let exact = entry_bytes(1).unwrap();
        let memo = discovery(exact);
        memo.remember(CALL, BTreeSet::from([ROUTE]));
        let pin = memo.remembered(CALL).unwrap();
        memo.remember(CALL, BTreeSet::from([LEFT]));
        assert_eq!(preferred(&memo, CALL), None);
        assert_eq!(size_of_val(pin.as_ref().as_ref()), size_of::<ReadKey>());
        assert_eq!(memo.cache_usage().unwrap().bytes, exact);
        drop(pin);
        assert_eq!(memo.cache_usage().unwrap().bytes, 0);
        memo.remember(CALL, BTreeSet::from([LEFT]));
        assert_eq!(preferred(&memo, CALL), Some(vec![LEFT]));
        assert_eq!(memo.cache_usage().unwrap().bytes, exact);
    }

    #[test]
    fn refusing_a_read_hint_preserves_a_completed_verified_absence() {
        let exact = entry_bytes(1).unwrap();
        for cap in [exact - 1, exact] {
            let memo = discovery(cap);
            let complete = memo
                .run(
                    CALL,
                    &mut (),
                    |_, pass| Ok::<_, ()>(pass.read::<Option<u8>>(ROUTE, Some(None))),
                    |_, _| -> Result<(), ()> { panic!("verified absence must not fetch") },
                )
                .unwrap();
            assert_eq!(complete.value, None);
            assert_eq!(complete.stats.passes, 1);
            assert_eq!(complete.stats.waves, 0);
            assert_eq!(
                memo.cache_usage().unwrap().bytes,
                if cap == exact { exact } else { 0 }
            );
        }
    }

    #[test]
    fn capacity_clears_stale_entries_and_an_oversized_or_empty_set_retires_its_hint() {
        let one = entry_bytes(1).unwrap();
        let first = [1; 32];
        let second = [2; 32];
        let third = [3; 32];
        let memo = discovery(2 * one);
        memo.remember(first, BTreeSet::from([ROUTE]));
        memo.remember(second, BTreeSet::from([LEFT]));
        assert_eq!(memo.memory.lock().unwrap().bytes(), 2 * one);
        memo.remember(third, BTreeSet::from([RIGHT]));
        assert_eq!(preferred(&memo, first), None);
        assert_eq!(preferred(&memo, second), None);
        assert_eq!(preferred(&memo, third), Some(vec![RIGHT]));
        assert_eq!(memo.memory.lock().unwrap().bytes(), one);

        let small = discovery(one);
        small.remember(first, BTreeSet::from([ROUTE]));
        small.remember(first, BTreeSet::from([ROUTE, LEFT]));
        assert_eq!(preferred(&small, first), None);
        assert_eq!(small.memory.lock().unwrap().bytes(), 0);
        small.remember(first, BTreeSet::from([RIGHT]));
        small.remember(first, BTreeSet::new());
        assert_eq!(preferred(&small, first), None);
        assert_eq!(small.memory.lock().unwrap().bytes(), 0);
    }
}
