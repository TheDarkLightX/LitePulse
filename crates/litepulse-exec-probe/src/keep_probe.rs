//! Paired measurement of fresh construction and resetting a kept executor.

use std::{
    borrow::BorrowMut,
    env, fs,
    hint::black_box,
    io::{BufWriter, Write},
    path::Path,
};

#[cfg(not(feature = "alloc-profile"))]
use std::time::Instant;

use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    Case, Dataset, Engine, EngineError, Failure, Memory, Outcome, PreparedCase, check_precompiles,
    outcome, run_at,
};

// The earlier paired executor study used 13 chunks of 23 pairs, giving 299
// draws per arm for p99 exposure. Its allocation pass used one 23-pair chunk.
const PAIRS_PER_CHUNK: usize = 23;
const CHUNKS: usize = if cfg!(feature = "alloc-profile") {
    1
} else {
    13
};
const ROWS_FILE: &str = if cfg!(feature = "alloc-profile") {
    "allocations.jsonl"
} else {
    "timings.jsonl"
};

struct ProbeCase<'a> {
    dataset: usize,
    case: &'a Case,
    prepared: PreparedCase,
    memory: &'a Memory,
    state_root: &'a str,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Observed<T> {
    Value(T),
    Error { error: String },
}

impl<T> Observed<T> {
    fn capture(result: Result<T, impl std::fmt::Display>) -> Self {
        match result {
            Ok(value) => Self::Value(value),
            Err(error) => Self::Error {
                error: error.to_string(),
            },
        }
    }

    fn value(&self) -> Option<&T> {
        match self {
            Self::Value(value) => Some(value),
            Self::Error { .. } => None,
        }
    }
}

#[derive(Serialize)]
struct Parity<'a> {
    dataset: usize,
    case: &'a str,
    state_root: &'a str,
    proof_checks: usize,
    expected: &'a Outcome,
    fresh: Observed<Outcome>,
    kept_first: Observed<Outcome>,
    kept_second: Observed<Outcome>,
    equal: bool,
}

fn kept_outcome<'a>(case: &ProbeCase<'a>, evm: &mut Engine<'a>) -> Result<Outcome, EngineError> {
    case.prepared.reset(evm, case.memory, None)?;
    let (result, estimate) = case.prepared.execute(evm)?;
    // Parity checks execution at the returned limit as the original probe
    // does. The timed estimate ends when the search produces its result.
    let result = match estimate {
        Some(gas) => run_at(evm, &case.prepared.tx, gas)?,
        None => result,
    };
    Ok(outcome(&result, estimate))
}

#[derive(Clone, Copy, Serialize)]
struct Reading {
    #[cfg(not(feature = "alloc-profile"))]
    ns: u128,
    #[cfg(feature = "alloc-profile")]
    allocations: u64,
    #[cfg(feature = "alloc-profile")]
    allocated_bytes: u64,
}

fn observe<T>(operation: impl FnOnce() -> T) -> Result<(T, Reading), Failure> {
    #[cfg(not(feature = "alloc-profile"))]
    {
        let start = Instant::now();
        let result = operation();
        Ok((
            result,
            Reading {
                ns: start.elapsed().as_nanos(),
            },
        ))
    }
    #[cfg(feature = "alloc-profile")]
    {
        let mut result = None;
        // allocation-counter supports nested measures and includes the inner
        // totals in the surrounding call's allocation count.
        let stats = allocation_counter::measure(|| result = Some(operation()));
        Ok((
            result.ok_or("allocation observation did not execute")?,
            Reading {
                allocations: stats.count_total,
                allocated_bytes: stats.bytes_total,
            },
        ))
    }
}

#[derive(Serialize)]
struct ArmSample {
    setup: Reading,
    execution: Reading,
    whole: Reading,
}

fn sample<'a, Evm>(
    case: &ProbeCase<'a>,
    setup: impl FnOnce() -> Result<Evm, EngineError>,
) -> Result<ArmSample, Failure>
where
    Evm: BorrowMut<Engine<'a>>,
{
    let (parts, whole) = observe(|| -> Result<_, Failure> {
        let (engine, setup) = observe(setup)?;
        let mut engine = engine?;
        let (result, execution) = observe(|| case.prepared.execute(engine.borrow_mut()))?;
        drop(black_box(result?));
        // Ownership makes teardown part of the fresh call and lets the kept
        // call return the engine to the next iteration.
        drop(engine);
        Ok((setup, execution))
    })?;
    let (setup, execution) = parts?;
    Ok(ArmSample {
        setup,
        execution,
        whole,
    })
}

fn sample_kept<'a>(case: &ProbeCase<'a>, engine: &mut Engine<'a>) -> Result<ArmSample, Failure> {
    sample(case, move || {
        case.prepared.reset(engine, case.memory, None)?;
        Ok(engine)
    })
}

#[derive(Serialize)]
struct Pair<'a> {
    dataset: usize,
    case: &'a str,
    chunk: usize,
    ordinal: usize,
    first: &'static str,
    fresh: Observed<ArmSample>,
    kept: Observed<ArmSample>,
}

fn paired_samples<'a>(
    case: &ProbeCase<'a>,
    engine: &mut Engine<'a>,
    output: &mut impl Write,
) -> Result<Vec<Pair<'a>>, Failure> {
    let mut pairs = Vec::with_capacity(CHUNKS * PAIRS_PER_CHUNK);
    for chunk in 0..CHUNKS {
        let fresh = || {
            (0..PAIRS_PER_CHUNK)
                .map(|_| Observed::capture(sample(case, || case.prepared.setup(case.memory, None))))
                .collect::<Vec<_>>()
        };
        let mut kept = || {
            (0..PAIRS_PER_CHUNK)
                .map(|_| Observed::capture(sample_kept(case, engine)))
                .collect::<Vec<_>>()
        };
        let (first, fresh, kept) = if chunk % 2 == 0 {
            ("fresh", fresh(), kept())
        } else {
            let kept = kept();
            ("kept", fresh(), kept)
        };
        for (ordinal, (fresh, kept)) in fresh.into_iter().zip(kept).enumerate() {
            let pair = Pair {
                dataset: case.dataset,
                case: &case.case.name,
                chunk,
                ordinal,
                first,
                fresh,
                kept,
            };
            serde_json::to_writer(&mut *output, &pair)?;
            output.write_all(b"\n")?;
            pairs.push(pair);
        }
        output.flush()?;
    }
    Ok(pairs)
}

#[derive(Serialize)]
struct Distribution<T> {
    n: usize,
    p50: T,
    p90: T,
    p99: T,
}

fn distribution<T: Ord + Copy>(mut samples: Vec<T>) -> Option<Distribution<T>> {
    samples.sort_unstable();
    let n = samples.len();
    // Nearest rank. A stratum contains at most the registered 299 samples.
    let at = |percent: usize| {
        samples
            .get((n * percent).div_ceil(100).saturating_sub(1))
            .copied()
    };
    Some(Distribution {
        n,
        p50: at(50)?,
        p90: at(90)?,
        p99: at(99)?,
    })
}

fn summarize(readings: Vec<Reading>) -> Value {
    #[cfg(not(feature = "alloc-profile"))]
    {
        json!({"ns": distribution(readings.iter().map(|r| r.ns).collect())})
    }
    #[cfg(feature = "alloc-profile")]
    {
        json!({
            "allocations": distribution(readings.iter().map(|r| r.allocations).collect()),
            "allocated_bytes": distribution(readings.iter().map(|r| r.allocated_bytes).collect()),
        })
    }
}

fn summarize_arm(samples: &[&ArmSample]) -> Value {
    json!({
        "setup": summarize(samples.iter().map(|s| s.setup).collect()),
        "execution": summarize(samples.iter().map(|s| s.execution).collect()),
        "whole": summarize(samples.iter().map(|s| s.whole).collect()),
    })
}

/// Run the paired probe on standard executor case fixtures. `LP_EXEC_CASES`
/// selects whitespace-separated unsigned call or estimate names, if supplied.
/// The normal and allocation-profile binaries write separate fresh directories.
pub fn run(fixture: &Path, output_dir: &Path) -> Result<(), Failure> {
    let datasets: Vec<Dataset> = serde_json::from_reader(fs::File::open(fixture)?)?;
    let selected = match env::var("LP_EXEC_CASES") {
        Ok(names) => names,
        Err(env::VarError::NotPresent) => String::new(),
        Err(error) => return Err(error.into()),
    };
    let selected: Vec<_> = selected.split_whitespace().collect();
    let selected_case = |case: &Case| selected.is_empty() || selected.contains(&case.name.as_str());
    let mut memories = Vec::with_capacity(datasets.len());
    for data in &datasets {
        let memory = if data.cases.iter().flatten().any(selected_case) {
            check_precompiles(data)?;
            Some(Memory::verify(data)?)
        } else {
            None
        };
        memories.push(memory);
    }
    let mut cases = Vec::new();
    for (dataset, (data, memory)) in datasets.iter().zip(&memories).enumerate() {
        if let Some(memory) = memory {
            let state_root = &data.parent.as_ref().unwrap_or(&data.head).state_root;
            for case in data
                .cases
                .iter()
                .flatten()
                .filter(|case| selected_case(case))
            {
                cases.push(ProbeCase {
                    dataset,
                    case,
                    prepared: PreparedCase::new(data, case, None)?,
                    memory,
                    state_root,
                });
            }
        }
    }
    let seed = cases
        .first()
        .ok_or("no selected unsigned call or estimate cases")?;
    for name in &selected {
        if !cases.iter().any(|case| case.case.name == *name) {
            return Err(format!("selected unsigned case not found: {name}").into());
        }
    }

    fs::create_dir(output_dir)?;
    let mut kept = seed.prepared.setup(seed.memory, None)?;
    let mut parity = Vec::with_capacity(cases.len());
    for case in &cases {
        let expected = &case.case.result;
        let fresh = Observed::capture(case.prepared.run(case.memory, None));
        let kept_first = Observed::capture(kept_outcome(case, &mut kept));
        let kept_second = Observed::capture(kept_outcome(case, &mut kept));
        let equal = [fresh.value(), kept_first.value(), kept_second.value()]
            .into_iter()
            .all(|value| value == Some(expected));
        parity.push(Parity {
            dataset: case.dataset,
            case: &case.case.name,
            state_root: case.state_root,
            proof_checks: case.memory.proof_checks,
            expected,
            fresh,
            kept_first,
            kept_second,
            equal,
        });
    }
    serde_json::to_writer_pretty(fs::File::create(output_dir.join("parity.json"))?, &parity)?;
    if parity.iter().any(|case| !case.equal) {
        return Err("fresh/kept fixture parity failed; see parity.json".into());
    }

    drop(kept);
    let (kept, initialization) = observe(|| seed.prepared.setup(seed.memory, None))?;
    let mut kept = kept?;
    let mut rows = BufWriter::new(fs::File::create(output_dir.join(ROWS_FILE))?);
    let mut summary = Vec::with_capacity(cases.len());
    let mut complete = true;
    for case in &cases {
        let pairs = paired_samples(case, &mut kept, &mut rows)?;
        let successful: Vec<_> = pairs
            .iter()
            .filter_map(|p| Some((p.fresh.value()?, p.kept.value()?)))
            .collect();
        complete &= successful.len() == pairs.len();
        let fresh: Vec<_> = successful.iter().map(|&(fresh, _)| fresh).collect();
        let kept: Vec<_> = successful.iter().map(|&(_, kept)| kept).collect();
        summary.push(json!({
            "dataset": case.dataset, "case": case.case.name,
            "scheduled_pairs": pairs.len(), "successful_pairs": successful.len(),
            "fresh": summarize_arm(&fresh), "kept": summarize_arm(&kept),
        }));
    }
    rows.flush()?;
    serde_json::to_writer_pretty(
        fs::File::create(output_dir.join("summary.json"))?,
        &json!({
            "fixture": fixture.to_string_lossy(), "rows": ROWS_FILE, "complete": complete,
            "chunks_per_case": CHUNKS, "pairs_per_chunk": PAIRS_PER_CHUNK,
            "kept_initialization": initialization, "cases": summary,
        }),
    )?;
    if complete {
        Ok(())
    } else {
        Err("one or more pairs failed; see sample rows".into())
    }
}
