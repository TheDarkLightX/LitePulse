//! Compare replaying a call with retaining its stack at a missing read.

use std::cell::RefCell;
use std::collections::HashSet;
use std::hint::black_box;
use std::time::Instant;

use revm::context::result::EVMError;
use serde::Serialize;

use crate::blocking::{BlockingGate, with_broker};
use crate::{EngineError, Failure, Memory, Outcome, PreparedCase, ReadKey};

#[derive(Serialize)]
pub(crate) struct Qualification {
    first_reads: Vec<String>,
    restart_misses: Vec<String>,
    parked_misses: Vec<String>,
    restart_passes: usize,
}

#[derive(Serialize)]
pub(crate) struct Sample {
    parked_first: bool,
    worker_setup_ns: Option<u128>,
    one_shot: Arm,
    restart: Arm,
    parked: Arm,
}

#[derive(Serialize)]
struct Arm {
    wall_ns: u128,
    process_cpu_ns: Option<u128>,
    passes: usize,
    misses: usize,
    allocations: Option<u64>,
    allocated_bytes: Option<u64>,
}

fn restart(
    prepared: &PreparedCase,
    memory: &Memory,
    mut on_miss: impl FnMut(ReadKey),
) -> Result<(Outcome, usize), EngineError> {
    let mut held = HashSet::new();
    loop {
        let allow = |key| held.contains(&key);
        match prepared.run(memory, Some(&allow)) {
            Err(EVMError::Database(key)) if memory.has(key) && held.insert(key) => on_miss(key),
            result => return result.map(|outcome| (outcome, held.len() + 1)),
        }
    }
}

fn parked(
    prepared: &PreparedCase,
    memory: &Memory,
    gate: &mut BlockingGate,
) -> Result<Outcome, EngineError> {
    gate.clear();
    let gate = RefCell::new(gate);
    prepared.run(memory, Some(&|key| gate.borrow_mut().allows(key)))
}

pub(crate) fn qualify(
    prepared: &PreparedCase,
    memory: &Memory,
    expected: &Outcome,
) -> Result<Qualification, Failure> {
    let first_reads = RefCell::new(Vec::new());
    let allow = |key| {
        first_reads.borrow_mut().push(key);
        true
    };
    let outcome = prepared.run(memory, Some(&allow))?;
    if &outcome != expected {
        return Err("one-shot discovery case disagrees with the Go outcome".into());
    }
    let mut restart_misses = Vec::new();
    let (restarted, restart_passes) = restart(prepared, memory, |key| restart_misses.push(key))?;
    let mut parked_misses = Vec::new();
    let suspended = with_broker(
        |gate| parked(prepared, memory, gate),
        |key| {
            parked_misses.push(key);
            memory.has(key)
        },
    )?
    .map_err(|_| "parked qualification worker panicked")??;
    if restarted != outcome || suspended != outcome {
        return Err("restart or parked execution changed the call outcome".into());
    }
    let mut seen = HashSet::new();
    let first_reads: Vec<_> = first_reads
        .into_inner()
        .into_iter()
        .filter(|key| seen.insert(*key))
        .collect();
    if first_reads != restart_misses || first_reads != parked_misses {
        return Err("one-shot, restart, and parked first-read orders differ".into());
    }
    let names = |keys: Vec<ReadKey>| keys.into_iter().map(|key| key.to_string()).collect();
    Ok(Qualification {
        first_reads: names(first_reads),
        restart_misses: names(restart_misses),
        parked_misses: names(parked_misses),
        restart_passes,
    })
}

#[cfg(all(feature = "discovery-cpu", target_os = "linux"))]
fn process_cpu_ns() -> Option<u128> {
    use rustix::time::{ClockId, clock_gettime};

    let time = clock_gettime(ClockId::ProcessCPUTime);
    let seconds = u64::try_from(time.tv_sec).ok()?;
    let nanoseconds = u32::try_from(time.tv_nsec).ok()?;
    Some(std::time::Duration::new(seconds, nanoseconds).as_nanos())
}

#[cfg(not(all(feature = "discovery-cpu", target_os = "linux")))]
fn process_cpu_ns() -> Option<u128> {
    None
}

fn time(
    run: impl FnOnce() -> Result<(Outcome, usize, usize), EngineError>,
) -> Result<Arm, Failure> {
    let cpu_start = process_cpu_ns();
    let start = Instant::now();
    #[cfg(feature = "alloc-profile")]
    let (result, allocations, allocated_bytes) = {
        let mut result = None;
        let allocations = allocation_counter::measure(|| result = Some(run()));
        (
            result.ok_or("allocation profile produced no sample")?,
            Some(allocations.count_total),
            Some(allocations.bytes_total),
        )
    };
    #[cfg(not(feature = "alloc-profile"))]
    let (result, allocations, allocated_bytes) = (run(), None, None);
    let wall_ns = start.elapsed().as_nanos();
    let process_cpu_ns = cpu_start
        .zip(process_cpu_ns())
        .map(|(start, end)| end - start);
    let (outcome, passes, misses) = result?;
    black_box(outcome);
    Ok(Arm {
        wall_ns,
        process_cpu_ns,
        passes,
        misses,
        allocations,
        allocated_bytes,
    })
}

/// Measure in pairs after qualification. Each arm uses the same scoped worker.
pub(crate) fn measure(
    prepared: &PreparedCase,
    memory: &Memory,
    count: usize,
) -> Result<Vec<Sample>, Failure> {
    let started = Instant::now();
    with_broker(
        |gate| {
            let worker_setup_ns = started.elapsed().as_nanos();
            let mut samples = Vec::with_capacity(count);
            let one_shot = || time(|| prepared.run(memory, None).map(|outcome| (outcome, 1, 0)));
            let restart =
                || time(|| restart(prepared, memory, |_| {}).map(|(out, n)| (out, n, n - 1)));
            let mut resume = || {
                time(|| parked(prepared, memory, gate).map(|outcome| (outcome, 1, gate.admitted())))
            };
            for index in 0..count {
                let parked_first = index % 2 == 1;
                let (one_shot, restart, parked) = if parked_first {
                    let parked = resume()?;
                    let restarted = restart()?;
                    (one_shot()?, restarted, parked)
                } else {
                    (one_shot()?, restart()?, resume()?)
                };
                samples.push(Sample {
                    parked_first,
                    worker_setup_ns: (index == 0).then_some(worker_setup_ns),
                    one_shot,
                    restart,
                    parked,
                });
            }
            Ok(samples)
        },
        |key| memory.has(key),
    )?
    .map_err(|_| "parked measurement worker panicked")?
}
