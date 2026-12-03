#![forbid(unsafe_code)]

mod cache;
mod fixture;
mod refresh;

use std::{hint::black_box, path::Path, time::Instant};

use serde_json::json;

use cache::{Added, Cache};
use fixture::{Head, Prepared, Result, Witness, error, hex};
use litepulse_verify::trie::Digest;

// Match the incumbent's default RPC-cache byte budget. The snapshot size just
// below the limit is checked by a separate replay using the actual file size.
const SNAPSHOT_CAP: u64 = 1 << 30;

fn main() -> std::process::ExitCode {
    if let Err(error) = run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("{error}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

fn run(args: &[String]) -> Result<()> {
    match args {
        [command, file] if command == "oracle" => oracle(&fixture::load(Path::new(file))?),
        [command, file, arm, draws, offset, snapshot] if command == "bench" => bench(
            &fixture::load(Path::new(file))?, arm, draws.parse().map_err(error)?,
            offset.parse().map_err(error)?, Path::new(snapshot),
        ),
        [command, file, arm, snapshot] if command == "carry" => carry(
            &fixture::load(Path::new(file))?, arm, Path::new(snapshot),
        ),
        [command, file] if command == "refresh" => {
            refresh::analyse(&fixture::load(Path::new(file))?, refresh::Scope::Live)
        }
        [command, file] if command == "refresh-shape" => {
            refresh::analyse(&fixture::load(Path::new(file))?, refresh::Scope::Generated)
        }
        _ => Err("usage: litepulse-cache-probe oracle FILE | bench FILE ARM DRAWS OFFSET SNAPSHOT | carry FILE ARM SNAPSHOT | refresh FILE | refresh-shape FILE".to_owned()),
    }
}

fn oracle(heads: &[Head]) -> Result<()> {
    for head in heads {
        for entry in &head.entries {
            let proof = entry.prepare(entry.check()?)?;
            let mut path = Cache::create("path")?;
            let mut arena = Cache::create("arena")?;
            for cache in [&mut path, &mut arena] {
                let wrong_root = Digest::default();
                cache.insert(&proof);
                if cache.lookup(proof.root, proof.key) != Some(proof.observation)
                    || (wrong_root != proof.root && cache.lookup(wrong_root, proof.key).is_some())
                {
                    return Err(format!("{}: cache outcome mismatch", entry.id));
                }
            }
            println!(
                "{}",
                json!({"id": entry.id, "root": hex(&head.root), "observation": proof.observation.json()})
            );
        }
    }
    Ok(())
}

fn bench(heads: &[Head], arm: &str, draws: usize, offset: usize, snapshot: &Path) -> Result<()> {
    let head = heads
        .first()
        .ok_or_else(|| "no benchmark head".to_owned())?;
    for kind in ["account", "storage"] {
        let entries = head
            .entries
            .iter()
            .filter(|entry| entry.key.kind() == kind)
            .collect::<Vec<_>>();
        if entries.is_empty() {
            continue;
        }
        for draw in 0..draws {
            let entry = entries[(offset + draw) % entries.len()];
            let mut cache = Cache::create(arm)?;
            let check = measure(|| entry.check())?;
            let check_row = check.row();
            let prepare = measure(|| entry.prepare(check.value))?;
            let insert = measure(|| Ok(cache.insert(black_box(&prepare.value))))?;
            let lookup = measure(|| find(&cache, &prepare.value))?;
            write_row(arm, entry, draw, "check", check_row, None);
            write_row(arm, entry, draw, "prepare", prepare.row(), None);
            write_row(arm, entry, draw, "insert", insert.row(), Some(insert.value));
            write_row(arm, entry, draw, "lookup", lookup.row(), None);
        }
        retained(arm, kind, &entries, snapshot)?;
    }
    Ok(())
}

fn find(cache: &Cache, prepared: &Prepared<'_>) -> Result<()> {
    let value = black_box(cache.lookup(black_box(prepared.root), black_box(prepared.key)));
    if value != Some(prepared.observation) {
        return Err(format!("incorrect cache lookup at {}", hex(&prepared.root)));
    }
    Ok(())
}

// Separate timing from allocation measurement. Default builds do not install
// the counting allocator or read allocation counters around measured calls.
struct Measurement<T> {
    value: T,
    ns: u128,
    allocations: Option<u64>,
    allocated: Option<u64>,
    retained: Option<i64>,
}

#[derive(Clone, Copy)]
struct TimeRow {
    ns: u128,
    allocations: Option<u64>,
    allocated: Option<u64>,
    retained: Option<i64>,
}

impl<T> Measurement<T> {
    fn row(&self) -> TimeRow {
        TimeRow {
            ns: self.ns,
            allocations: self.allocations,
            allocated: self.allocated,
            retained: self.retained,
        }
    }
}

fn measure<T>(operation: impl FnOnce() -> Result<T>) -> Result<Measurement<T>> {
    let start = Instant::now();
    #[cfg(feature = "alloc-profile")]
    let (value, allocations, allocated, retained) = {
        let mut value = None;
        let stats = allocation_counter::measure(|| value = Some(operation()));
        (
            value.expect("allocation profiler ran the operation")?,
            Some(stats.count_total),
            Some(stats.bytes_total),
            Some(stats.bytes_current),
        )
    };
    #[cfg(not(feature = "alloc-profile"))]
    let (value, allocations, allocated, retained) = (operation()?, None, None, None);
    let ns = start.elapsed().as_nanos();
    Ok(Measurement {
        value,
        ns,
        allocations,
        allocated,
        retained,
    })
}

fn write_row(
    arm: &str,
    entry: &Witness,
    draw: usize,
    operation: &str,
    time: TimeRow,
    added: Option<Added>,
) {
    println!(
        "{}",
        json!({
            "arm": arm, "id": entry.id, "root": hex(&entry.root), "kind": entry.key.kind(),
            "draw": draw, "op": operation, "ns": time.ns,
            "allocs": time.allocations, "allocated_bytes": time.allocated, "retained_heap_bytes": time.retained,
            "new_nodes": added.as_ref().map(|bytes| bytes.nodes),
            "node_bytes": added.as_ref().map(|bytes| bytes.node_bytes),
            "logical_bytes": added.map(|bytes| bytes.node_bytes + bytes.node_index_bytes + bytes.value_index_bytes),
        })
    );
}

fn retained(arm: &str, kind: &str, entries: &[&Witness], snapshot: &Path) -> Result<()> {
    let prepared = entries
        .iter()
        .map(|entry| entry.prepare(entry.check()?))
        .collect::<Result<Vec<_>>>()?;
    let mut cache = Cache::create(arm)?;
    let measurement = measure(|| {
        let mut retained = 0;
        let mut nodes = 0;
        for proof in &prepared {
            let added = cache.insert(proof);
            retained += added.node_bytes + added.node_index_bytes + added.value_index_bytes;
            nodes += added.node_bytes;
        }
        Ok((retained, nodes))
    })?;
    for proof in &prepared {
        find(&cache, proof)?;
    }
    println!(
        "{}",
        json!({"arm": arm, "op": "retained", "kind": kind,
        "keys": prepared.len(), "logical_bytes": measurement.value.0,
        "node_bytes": measurement.value.1, "retained_heap_bytes": measurement.retained})
    );
    snapshot_replay(cache, arm, kind, &prepared, snapshot)
}

fn snapshot_replay(
    cache: Cache,
    arm: &str,
    kind: &str,
    prepared: &[Prepared<'_>],
    path: &Path,
) -> Result<()> {
    let Cache::Arena(arena) = cache else {
        return Ok(());
    };
    let written = measure(|| arena.snapshot(path, SNAPSHOT_CAP))?;
    let length = written.value;
    let previous = std::fs::metadata(path).map_err(error)?.len();
    if length != previous || arena.snapshot(path, length - 1).is_ok() {
        return Err("snapshot byte cap changed the published file".to_owned());
    }
    let roster = prepared
        .iter()
        .map(|proof| (proof.root, proof.key))
        .collect::<Vec<_>>();
    let restored = measure(|| cache::ArenaCache::restore(path, length, &roster))?;
    let restored_row = restored.row();
    let restored = Cache::Arena(restored.value);
    for proof in prepared {
        find(&restored, proof)?;
    }
    std::fs::remove_file(path).map_err(error)?;
    for (op, row) in [
        ("snapshot_write", written.row()),
        ("snapshot_restore", restored_row),
    ] {
        println!(
            "{}",
            json!({"arm": arm, "op": op, "kind": kind,
            "keys": prepared.len(), "file_bytes": length, "ns": row.ns,
            "allocs": row.allocations, "allocated_bytes": row.allocated})
        );
    }
    Ok(())
}

fn carry(heads: &[Head], arm: &str, _snapshot: &Path) -> Result<()> {
    for (draw, pair) in heads.windows(2).enumerate() {
        let [old, new] = pair else { unreachable!() };
        refresh::check_pair(old, new)?;
        for (prior, next) in old.entries.iter().zip(&new.entries) {
            let mut cache = Cache::create(arm)?;
            cache.insert(&prior.prepare(prior.check()?)?);
            let update = measure(|| {
                let proof = next.prepare(next.check()?)?;
                Ok((cache.insert(&proof), proof))
            })?;
            find(&cache, &update.value.1)?;
            let row = update.row();
            write_row(arm, next, draw, "carry", row, Some(update.value.0));
        }
    }
    Ok(())
}
