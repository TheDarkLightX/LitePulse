//! Drive discovery and transfer proof-admitted sessions to the RPC pool.

use std::{
    collections::VecDeque,
    fs::File,
    io::{self, BufRead, BufReader, Read},
    num::{NonZeroU32, NonZeroUsize},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use k256::SecretKey;
use litepulse_peers::{
    ConfiguredPeer, DialGuard, DialPolicy, Limits, Order, PeerId, PeerPool, Probe,
    REMEMBERED_RECORD_BYTES, Remembered, RememberedFile, Widen,
    discovery::{self, DiscoveredCandidate, DiscoveryConfig, DiscoveryEvent, DiscoveryStats},
    parse_enode,
};
use litepulse_verify::network::Network;
use litepulse_wire::{
    discovery::Neighbor,
    messages::Hash,
    session::{MAX_OUTBOUND, RANGE_TIMEOUT},
};

use crate::{
    disk::DiskGuard,
    follow::Follower,
    peers::{MAX_REMEMBERED_PEERS, PEER_REDIAL_DELAY, SLOT_HOLD},
    request_trace::{Measurement, TraceMeasurements, duration_ns},
    runtime::{SHUTDOWN_GRACE, Shutdown},
};

// Two independently admitted peers make replacement of one possible without
// losing every serving session. Requests still validate each exchange.
const HOLD: usize = 2;
pub const DEFAULT_POLICY: (Order, bool) = (Order::SignedFirst(Widen::Idle(RANGE_TIMEOUT)), true);

// Maximum discovery table size from the incumbent's vendor
// p2p/discover/table.go:43–49. Each discovery pass queries an identity once.
const DISCOVERY_NODES: NonZeroUsize = nonzero((size_of::<Hash>() * 8 / 15) * 16);
const DISCOVERY_QUERIES: NonZeroUsize = DISCOVERY_NODES;
// The maximum pass span is the Go table's refresh interval (discover/common.go:70–72).
const DISCOVERY_PASS: Duration = Duration::from_secs(30 * 60);
// Manager cadence is one-tenth of the discv4 500 ms response window. Always
// wait on a dial completion or shutdown between passes.
const MANAGER_TICK: Duration = Duration::from_millis(50);
// The outer deadline makes connection, proof, and worker join fit the shutdown grace.
const CONNECT_WINDOW: Duration = SHUTDOWN_GRACE.saturating_sub(RANGE_TIMEOUT);
// Existing dial work has at most one manager pass left. A caller holding a
// slot at the end of that pass has at most one reply budget left.
const RECOVERY_DRAIN: Duration = SHUTDOWN_GRACE.saturating_add(SLOT_HOLD);
const REMEMBERED_PEERS: NonZeroUsize = nonzero(MAX_REMEMBERED_PEERS);
// The incumbent's discv4 table seed age (vendor p2p/discover/table.go:55–57).
const REMEMBERED_AGE: Duration = Duration::from_secs(5 * 24 * 60 * 60);
const SNAPSHOT_BYTES: usize = REMEMBERED_PEERS.get() * REMEMBERED_RECORD_BYTES;
const LEGACY_PEERS: &str = "good-peers.txt";

const fn nonzero(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).expect("shipped peer bound is positive")
}

#[derive(Clone)]
pub struct Config {
    pub fixed: Vec<ConfiguredPeer>,
    pub key: Arc<SecretKey>,
    pub remembered: PathBuf,
    pub disk: Arc<DiskGuard>,
    pub discovery: bool,
    pub proxy: Option<std::net::SocketAddr>,
    pub order: Order,
    pub adaptive: bool,
    pub dial_guard: Option<DialGuard>,
}

impl Config {
    pub(crate) fn trace_header(&self, recovery: bool) -> Measurement {
        let limits = self.limits();
        let dial_mode = if self.adaptive {
            "adaptive"
        } else if matches!(self.order, Order::CompatibleFork) {
            "fork"
        } else {
            "signed"
        };
        Measurement::Header {
            schema: 1,
            clock: "service_entry",
            dial_mode,
            discovery: self.discovery,
            recovery,
            hold: HOLD,
            max_inflight: limits.inflight.get(),
            max_launches: MAX_OUTBOUND,
            launch_window_ns: duration_ns(PEER_REDIAL_DELAY),
            retry_ns: duration_ns(limits.retry_delay),
            refusal_ns: duration_ns(limits.refusal_delay),
            connect_ns: duration_ns(limits.connect_timeout),
            proof_ns: duration_ns(RANGE_TIMEOUT),
        }
    }

    fn limits(&self) -> Limits {
        let discovery = if self.discovery {
            // The current and legacy files each retain at most one book.
            DISCOVERY_NODES.get() + 2 * REMEMBERED_PEERS.get()
        } else {
            0
        };
        // Active identities and cooldowns occupy this same bounded index.
        let identities = (discovery + self.fixed.len()).max(HOLD);
        Limits {
            inflight: nonzero(MAX_OUTBOUND),
            identities: nonzero(identities),
            attempts: NonZeroUsize::MAX,
            attempts_per_identity: NonZeroU32::MAX,
            connect_timeout: CONNECT_WINDOW,
            retry_delay: PEER_REDIAL_DELAY,
            refusal_delay: PEER_REDIAL_DELAY,
        }
    }

    fn policy(&self) -> DialPolicy {
        DialPolicy {
            order: self.order,
            adaptive: self.adaptive,
            probe_timeout: RANGE_TIMEOUT,
            hold: HOLD,
        }
    }

    /// Upper charge for peer-manager userspace backing, independent of when
    /// the discovery pass is running. Session slots owned by the RPC pool are
    /// charged by that pool.
    pub fn retention_usage(&self) -> Option<crate::retention::Usage> {
        let limits = self.limits();
        let mut bytes = litepulse_peers::pool_backing_ceiling(limits, HOLD)?;
        // The discovery front and the bounded ready-candidate channel are
        // alive together during a pass. The manager buffers no trace events.
        if self.discovery {
            bytes = bytes.checked_add(discovery::backing_ceiling(DISCOVERY_NODES)?)?;
            let records = litepulse_peers::remembered_backing_ceiling(REMEMBERED_PEERS)?;
            bytes = bytes.checked_add(records + 2 * SNAPSHOT_BYTES)?;
        }
        bytes = bytes.checked_add(self.remembered.capacity())?;
        bytes = bytes.checked_add(self.fixed.capacity() * size_of::<ConfiguredPeer>())?;
        bytes = bytes.checked_add(MAX_OUTBOUND * size_of::<Instant>())?;
        Some(crate::retention::Usage { bytes, cap: bytes })
    }
}

/// Optional, operator-only measurement control. Ordinary service never registers
/// this signal or changes its peer lifecycle handling.
pub struct RecoveryControl {
    requested: Arc<AtomicBool>,
    state: Mutex<&'static str>,
    signal: signal_hook::SigId,
}

impl RecoveryControl {
    pub fn arm() -> io::Result<Self> {
        let requested = Arc::new(AtomicBool::new(false));
        let signal =
            signal_hook::flag::register(signal_hook::consts::SIGUSR1, Arc::clone(&requested))?;
        Ok(Self {
            requested,
            state: Mutex::new("armed"),
            signal,
        })
    }

    pub fn state(&self) -> &'static str {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set(&self, state: &'static str) {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = state;
    }
}

impl Drop for RecoveryControl {
    fn drop(&mut self) {
        signal_hook::low_level::unregister(self.signal);
    }
}

pub fn run(
    follower: Arc<Follower>,
    config: Config,
    shutdown: Shutdown,
    trace: Option<TraceMeasurements>,
    recovery: Option<Arc<RecoveryControl>>,
) -> io::Result<()> {
    let start = Instant::now();
    let mut pool = PeerPool::new_guarded(
        config.key.clone(),
        config.policy(),
        config.limits(),
        start,
        config.dial_guard.clone(),
    )
    .map_err(io::Error::other)?
    .with_proxy(config.proxy)
    .without_attempt_payloads();
    for peer in &config.fixed {
        pool.offer_configured(peer);
    }
    let mut remembered = if config.discovery {
        load_hints(&config, &mut pool)
    } else {
        RememberedFile::default()
    };
    let mut held: [Option<PeerId>; HOLD] = [None; HOLD];
    let mut dial_times = VecDeque::with_capacity(MAX_OUTBOUND);
    let mut pass = None::<DiscoveryPass>;
    let mut next_discovery = start;
    let mut had_peer = false;
    let mut exhausted_logged = false;
    let mut recovery_deadline = None;
    let mut consumed = false;
    while !shutdown.is_stopping() {
        let now = Instant::now();
        let peers = follower.peers();
        for slot in &mut held {
            if let Some(id) = *slot
                && !peers.managed_connected(id)
            {
                pool.retire(id, None, now).map_err(io::Error::other)?;
                *slot = None;
            }
        }
        if let Some(control) = recovery.as_ref() {
            if !consumed && control.requested.swap(false, Ordering::Relaxed) {
                consumed = true;
                control.set("draining");
                recovery_deadline = Some(now + RECOVERY_DRAIN);
            }
            if let Some(deadline) = recovery_deadline {
                let result = if now >= deadline {
                    Some((now, "drain_timeout", 0))
                } else if pool.inflight() == 0 {
                    peers
                        .drop_for_recovery()
                        .map_err(io::Error::other)?
                        .map(|(at, dropped)| {
                            let outcome = if dropped == 0 {
                                "no_serving_peers"
                            } else {
                                "dropped"
                            };
                            (at, outcome, dropped)
                        })
                } else {
                    None
                };
                if let Some((at, outcome, dropped)) = result {
                    for slot in &mut held {
                        if let Some(id) = *slot
                            && !peers.managed_connected(id)
                        {
                            pool.retire(id, None, at).map_err(io::Error::other)?;
                            *slot = None;
                        }
                    }
                    if let Some(trace) = &trace {
                        trace.record(Measurement::Recovery {
                            at_ns: trace.at(at),
                            outcome,
                            dropped,
                            dials_before: pool.attempts(),
                        });
                    }
                    control.set(outcome);
                    recovery_deadline = None;
                    continue;
                }
            }
        }
        let mut held_count = held.iter().flatten().count();
        let exhausted = config.dial_guard.as_ref().is_some_and(DialGuard::exhausted);
        if exhausted && !exhausted_logged {
            log_event("dial_budget_exhausted", start, held_count);
            exhausted_logged = true;
        }
        if recovery_deadline.is_none()
            && let Some(probe) = peers.managed_probe()
        {
            let need_discovery = config.discovery && !exhausted && held_count < HOLD;
            if !need_discovery && let Some(worker) = pass.as_ref() {
                worker.cancel();
            }
            if let Some(worker) = pass.as_ref() {
                let finished = worker.finished();
                for candidate in worker.candidates.try_iter() {
                    pool.offer_discovered(&candidate);
                }
                if finished && let Some(worker) = pass.take() {
                    worker.finish()?;
                    pool.discovery_exhausted();
                    next_discovery = now + PEER_REDIAL_DELAY;
                }
            } else if need_discovery && now >= next_discovery {
                pool.start_discovery(now);
                pass = Some(DiscoveryPass::start(config.key.clone(), probe, now)?);
            }
            // Allow a rolling outbound cohort per incumbent dial-history interval.
            while dial_times
                .front()
                .is_some_and(|at| now.duration_since(*at) >= PEER_REDIAL_DELAY)
            {
                dial_times.pop_front();
            }
            let before = pool.attempts();
            pool.launch_at_most(probe, now + SHUTDOWN_GRACE, MAX_OUTBOUND - dial_times.len())
                .map_err(io::Error::other)?;
            // Use the same conservative timestamp for all launches in this batch.
            let launched_at = Instant::now();
            let total = pool.attempts();
            dial_times.extend((before..total).map(|_| launched_at));
            if total != before
                && let Some(trace) = &trace
            {
                trace.record(Measurement::Dials {
                    at_ns: trace.at(launched_at),
                    launched: total - before,
                    total,
                    inflight: pool.inflight(),
                    in_window: dial_times.len(),
                });
            }
        }
        let wait = if pool.inflight() == 0 {
            shutdown.wait_timeout(MANAGER_TICK);
            Duration::ZERO
        } else {
            MANAGER_TICK
        };
        if let Some(attempt) = pool.receive(wait).map_err(io::Error::other)? {
            let id = attempt.peer.node_id();
            let record = pool
                .serving()
                .find_map(|(held_id, peer)| (id == held_id).then(|| peer.remembered()));
            if let Some(record) = record
                && let Some(admitted) = pool.take_admitted(id)
                && !shutdown.is_stopping()
            {
                let slot = held.iter_mut().find(|slot| slot.is_none()).ok_or_else(|| {
                    io::Error::other("proof-admitted peer has no service hold slot")
                })?;
                if let Err(error) = peers.admit_managed(admitted) {
                    pool.retire(id, None, Instant::now())
                        .map_err(io::Error::other)?;
                    if shutdown.is_stopping() {
                        break;
                    }
                    return Err(io::Error::other(error));
                }
                *slot = Some(id);
                held_count += 1;
                if !had_peer {
                    log_event("first_verified", start, held_count);
                    had_peer = true;
                }
                if held_count == HOLD {
                    log_event("hold_target", start, held_count);
                }
                if config.discovery && discovery::is_public(&record.peer) {
                    record_peer(&config, &mut pool, &mut remembered, record);
                }
            }
        }
    }
    if let Some(worker) = pass.take() {
        worker.finish()?;
    }
    Ok(())
}

fn load_hints(config: &Config, pool: &mut PeerPool) -> RememberedFile {
    let remembered = guarded_snapshot(&config.disk, &config.remembered)
        .and_then(|file| match file {
            Some(file) => {
                RememberedFile::read(file, SystemTime::now(), REMEMBERED_AGE, REMEMBERED_PEERS)
            }
            None => Ok(RememberedFile::default()),
        })
        .unwrap_or_else(|error| {
            eprintln!("LitePulse remembered peers: {error}");
            RememberedFile::default()
        });
    let mut newest: Vec<_> = remembered.peers.values().collect();
    newest.sort_unstable_by_key(|record| std::cmp::Reverse(record.verified_at));
    for record in newest {
        pool.offer_remembered(record.clone());
    }

    let legacy = config.remembered.with_file_name(LEGACY_PEERS);
    match guarded_snapshot(&config.disk, &legacy) {
        Ok(Some(file)) => {
            for line in file.lines().take(REMEMBERED_PEERS.get()) {
                match line {
                    Ok(line) => {
                        if let Ok(peer) = parse_enode(line.trim()) {
                            pool.offer_hint(peer);
                        }
                    }
                    Err(error) => {
                        eprintln!("LitePulse legacy peer hints: {error}");
                        break;
                    }
                }
            }
        }
        Ok(None) => {}
        Err(error) => eprintln!("LitePulse legacy peer hints: {error}"),
    }
    remembered
}

fn guarded_snapshot(
    disk: &DiskGuard,
    path: &Path,
) -> io::Result<Option<BufReader<io::Take<File>>>> {
    disk.owns(path).map_err(io::Error::other)?;
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.is_file() || metadata.len() > SNAPSHOT_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized peer snapshot",
        ));
    }
    let file = File::open(path)?;
    Ok(Some(BufReader::with_capacity(
        REMEMBERED_RECORD_BYTES,
        file.take(SNAPSHOT_BYTES as u64),
    )))
}

fn record_peer(
    config: &Config,
    pool: &mut PeerPool,
    book: &mut RememberedFile,
    record: Remembered,
) {
    let id = record.peer.node_id();
    if book.peers.len() == REMEMBERED_PEERS.get()
        && !book.peers.contains_key(&id)
        && let Some((&old, _)) = book
            .peers
            .iter()
            .min_by_key(|(_, record)| record.verified_at)
    {
        book.peers.remove(&old);
        pool.forget_hint(old);
    }
    pool.offer_hint(record.peer.clone());
    book.peers.insert(id, record);
    let staging_upper = (book.peers.len() * REMEMBERED_RECORD_BYTES) as u64;
    if let Err(error) = config.disk.write(&config.remembered, staging_upper, || {
        if let Some(parent) = config.remembered.parent() {
            std::fs::create_dir_all(parent)?;
        }
        book.save(&config.remembered)
    }) {
        eprintln!("LitePulse remembered peers: {error}");
    }
}

fn log_event(event: &str, start: Instant, held: usize) {
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_millis());
    eprintln!(
        "LitePulse managed peer event={event} elapsed_ms={} unix_ms={unix_ms} held={held}",
        start.elapsed().as_millis()
    );
}

struct DiscoveryPass {
    stop: Arc<AtomicBool>,
    candidates: mpsc::Receiver<Box<DiscoveredCandidate>>,
    thread: Option<JoinHandle<Result<DiscoveryStats, discovery::DiscoveryError>>>,
}

impl DiscoveryPass {
    fn start(key: Arc<SecretKey>, probe: Probe, now: Instant) -> io::Result<Self> {
        let seeds = bootnodes()?;
        let config = DiscoveryConfig {
            start: now,
            deadline: now + DISCOVERY_PASS,
            max_queries: DISCOVERY_QUERIES,
            max_nodes: DISCOVERY_NODES,
            follow_neighbors: true,
        };
        // A completed query emits one candidate, and the actor issues at most
        // DISCOVERY_QUERIES queries. There is space even if the consumer is stalled.
        let (send, candidates) = mpsc::sync_channel(DISCOVERY_QUERIES.get());
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = stop.clone();
        let thread = thread::Builder::new()
            .name("litepulse-discovery".to_owned())
            .spawn(move || {
                discovery::discover(
                    &key,
                    probe.head,
                    seeds,
                    config,
                    &cancel,
                    |_| true,
                    |event| {
                        if let DiscoveryEvent::Candidate(candidate) = event {
                            let _ = send.try_send(candidate);
                        }
                    },
                )
            })?;
        Ok(Self {
            stop,
            candidates,
            thread: Some(thread),
        })
    }

    fn cancel(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    fn finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    fn finish(mut self) -> io::Result<()> {
        self.cancel();
        if let Some(thread) = self.thread.take() {
            match thread
                .join()
                .map_err(|_| io::Error::other("discovery worker panicked"))?
            {
                Ok(stats) => eprintln!(
                    "LitePulse discovery stop={:?} queries={} nodes={}",
                    stats.stop, stats.queries, stats.nodes
                ),
                Err(error) => eprintln!("LitePulse peer discovery: {error}"),
            }
        }
        Ok(())
    }
}

impl Drop for DiscoveryPass {
    fn drop(&mut self) {
        self.cancel();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn bootnodes() -> io::Result<Vec<Neighbor>> {
    bootnodes_of(Network::selected())
}

fn bootnodes_of(network: Network) -> io::Result<Vec<Neighbor>> {
    // Use the go-pulse declaration named by the network; for mainnet it is
    // the incumbent's PulseChainBootnodes (pulselite/cmd/pulselite/main.go:240–243).
    const GO_BOOTNODES: &str = include_str!(
        "../../../pulselite/vendor/github.com/ethereum/go-ethereum/params/bootnodes.go"
    );
    let declaration = GO_BOOTNODES
        .split_once(&format!("var {} = []string{{", network.params().bootnodes))
        .and_then(|(_, tail)| tail.split_once('}'))
        .map(|(declaration, _)| declaration)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "PulseChain bootnodes unavailable",
            )
        })?;
    let seeds: Result<Vec<_>, _> = declaration
        .lines()
        .filter_map(|line| {
            let (_, quoted) = line.split_once('"')?;
            let (url, _) = quoted.split_once('"')?;
            Some(parse_enode(url).map_err(io::Error::other))
        })
        .collect();
    seeds.and_then(|seeds| {
        if seeds.is_empty() {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PulseChain bootnode list is empty",
            ))
        } else {
            Ok(seeds)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incumbent_bootnodes_fit_the_public_discovery_frontier() {
        let seeds = bootnodes().unwrap();
        assert!(seeds.len() <= DISCOVERY_NODES.get());
        assert!(seeds.iter().all(discovery::is_public));
    }

    /// Each network's go-pulse declaration parses into its own public
    /// bootnodes; the two networks share none.
    #[test]
    fn every_network_has_its_own_bootnodes() {
        let lists: Vec<_> = Network::ALL
            .into_iter()
            .map(|network| bootnodes_of(network).unwrap())
            .collect();
        for seeds in &lists {
            assert!(!seeds.is_empty());
            assert!(seeds.len() <= DISCOVERY_NODES.get());
            assert!(seeds.iter().all(discovery::is_public));
        }
        assert!(
            lists[0]
                .iter()
                .all(|seed| lists[1].iter().all(|other| other.key != seed.key))
        );
    }
}
