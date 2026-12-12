//! Readiness and status observations for the running RPC service.

use std::{
    fmt::Write as _,
    num::NonZeroUsize,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use litepulse_proof_core::time::{acceptance_floor, effective_unix_seconds};

#[cfg(test)]
use litepulse_proof_core::time::MAX_HEAD_AGE;
pub(crate) use litepulse_proof_core::time::{head_age, head_age_is_fresh};
use litepulse_verify::{network::Network, state::Address, trie::Digest};
use litepulse_wire::session::RANGE_TIMEOUT;
use serde_json::{Map, Value, json};

use crate::{
    exec::chain_id,
    follow::{Follower, HEAD_RANGE_BUDGET},
    head::{Beacon, BlockSelector, Header, HeaderWindow},
    history::HeaderFields,
    peers::{PeerStatus, PoolError, Requester, SLOT_HOLD, VerifiedRead, WaveCounts},
    read::{self, Reader},
};

// Incumbent readiness cadence and thresholds, pulselite/internal/status/status.go:34–46,187–212.
pub const STATUS_POLL_INTERVAL: Duration = Duration::from_secs(5);
pub const STATUS_POLL_BUDGET: Duration = Duration::from_secs(4);
const RECENT_BLOCKS: usize = 12;
/// When the latest head was accepted: the later of its timestamp and the
/// wall clock then, in Unix milliseconds, and the monotonic instant. Head ages
/// are read from no earlier than this plus the monotonic time since, so a wall
/// clock stepped back after acceptance cannot make the head look younger, and
/// no head looks fresh for more than `MAX_HEAD_AGE` of monotonic time after it
/// was accepted, whatever the wall clock says.
///
/// Reason: promise S2 in RELIABILITY.md refuses `latest` and clears readiness
/// once the checked head is older than `MAX_HEAD_AGE`, the 90 seconds of Go
/// readiness. Read from the wall clock alone, a clock stepped back during a
/// Beacon stall kept a 101-second-old head answering. A head stamped ahead of
/// the wall clock is read from its timestamp, so its age never starts below
/// zero.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Acceptance {
    unix_ms: u128,
    at: Instant,
}

impl Acceptance {
    pub(crate) fn new(timestamp: u64, wall: SystemTime, at: Instant) -> Self {
        Self {
            unix_ms: acceptance_floor(unix_millis(wall), timestamp),
            at,
        }
    }

    pub(crate) fn now(timestamp: u64) -> Self {
        Self::new(timestamp, SystemTime::now(), Instant::now())
    }
}

/// Unix seconds for head ages at `now`: the wall clock, but no earlier than
/// the latest head's acceptance plus the monotonic time since.
pub(crate) fn unix_seconds(acceptance: Option<Acceptance>, wall: SystemTime, now: Instant) -> u64 {
    effective_unix_seconds(
        unix_millis(wall),
        acceptance.map(|acceptance| {
            (
                acceptance.unix_ms,
                now.saturating_duration_since(acceptance.at).as_millis(),
            )
        }),
    )
}

/// `unix_seconds` on the system clocks.
pub(crate) fn unix_now_since(acceptance: Option<Acceptance>) -> u64 {
    unix_seconds(acceptance, SystemTime::now(), Instant::now())
}

fn unix_millis(wall: SystemTime) -> u128 {
    wall.duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_millis())
}
const MAX_HEAD_LAG: u64 = 3;
/// One execution block per consensus slot: `SECONDS_PER_SLOT: 10` in the `pulsechain` network
/// configuration built into lighthouse-pulse v2.5.1 (the one with `DEPOSIT_CHAIN_ID: 369`).
const BLOCK_INTERVAL: Duration = Duration::from_secs(10);
// Allow the optional range and one slot hold plus one responsive singleton exchange.
// Together they take up to 18 s, under the 30 s in which MAX_HEAD_LAG blocks arrive.
const _: () = assert!(
    HEAD_RANGE_BUDGET.as_millis() + SLOT_HOLD.as_millis() + RANGE_TIMEOUT.as_millis()
        < BLOCK_INTERVAL.as_millis() * MAX_HEAD_LAG as u128
);
// Idle maintenance holds a slot for at most its share of the status pass budget.
const _: () = assert!(STATUS_POLL_BUDGET.as_millis() <= SLOT_HOLD.as_millis());
const MAX_PROBE_LAG: u64 = 6;
const STARTUP_GRACE: Duration = Duration::from_secs(5 * 60);
const HEAD_STALL: i64 = 5 * 60;
const CONSENSUS_DOWN: Duration = Duration::from_secs(3 * 60);
const SYNC_STALL: Duration = Duration::from_secs(5 * 60);
// The incumbent treats at most two slots of consensus sync distance as caught up.
const MAX_SYNC_DISTANCE: u64 = 2;
const WEI_PER_GWEI: f64 = 1_000_000_000.0;
// The incumbent's WPLS readiness account, pulselite/internal/status/status.go:30–32.
pub(crate) const STATE_PROBE_ACCOUNT: Address = [
    0xa1, 0x07, 0x7a, 0x29, 0x4d, 0xde, 0x1b, 0x09, 0xbb, 0x07, 0x88, 0x44, 0xdf, 0x40, 0x75, 0x8a,
    0x5d, 0x0f, 0x9a, 0x27,
];

/// Observations owned by the disk monitor, cache and history layers.
#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    pub execution_bytes: Option<u64>,
    pub watched_bytes: Option<u64>,
    pub disk_limit: Option<u64>,
    pub transactions: Option<usize>,
    pub head_transactions: Option<usize>,
    pub gas_price_gwei: Option<f64>,
    pub(crate) history_prefetch: Option<HistoryPrefetch>,
    pub(crate) history_coverage: Option<HistoryCoverage>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct HistoryCoverage {
    pub(crate) head_number: u64,
    pub(crate) head_hash: Digest,
    pub(crate) expected_blocks: u64,
    pub(crate) canonical_headers: u64,
    pub(crate) canonical_bodies: u64,
    pub(crate) canonical_receipts: u64,
    pub(crate) bodies_from: Option<u64>,
    pub(crate) bodies_through: Option<u64>,
    pub(crate) receipts_from: Option<u64>,
    pub(crate) receipts_through: Option<u64>,
}

impl HistoryCoverage {
    fn matches(self, head: &Block) -> bool {
        self.head_number == head.number && format!("0x{}", hex::encode(self.head_hash)) == head.hash
    }

    fn json(self) -> Value {
        json!({
            "headNumber": self.head_number,
            "headHash": format!("0x{}", hex::encode(self.head_hash)),
            "expectedBlocks": self.expected_blocks,
            "canonicalHeaders": self.canonical_headers,
            "canonicalBodies": self.canonical_bodies,
            "canonicalReceipts": self.canonical_receipts,
            "complete": self.canonical_headers == self.expected_blocks
                && self.canonical_bodies == self.expected_blocks
                && self.canonical_receipts == self.expected_blocks,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct HistoryPrefetch {
    pub(crate) number: u64,
    pub(crate) hash: Digest,
    pub(crate) counts: WaveCounts,
}

impl HistoryPrefetch {
    fn json(self) -> Value {
        json!({
            "blockNumber": self.number,
            "blockHash": format!("0x{}", hex::encode(self.hash)),
            "requests": self.counts.messages_sent,
            "exchanges": self.counts.messages_completed,
            "payloadSent": self.counts.payload_bytes_sent,
            "payloadReceived": self.counts.payload_bytes_received,
            "frameSent": self.counts.bytes_sent,
            "frameReceived": self.counts.bytes_received,
        })
    }
}

#[derive(Clone, Copy)]
struct SyncSample {
    head_slot: u64,
    sync_distance: u64,
    is_syncing: bool,
    is_optimistic: bool,
    peers: Option<u64>,
    network_head: Option<u64>,
}

#[derive(Default)]
struct BeaconObservation {
    sample: Option<SyncSample>,
    error: Option<Box<str>>,
    down_since: Option<Instant>,
    last_slot: Option<(u64, Instant)>,
}

#[derive(Default)]
struct Consensus {
    sample: Option<SyncSample>,
    error: Option<Box<str>>,
    down: Duration,
    stalled: Duration,
}

#[derive(Clone, Copy, Default)]
struct RpcTimes {
    requests: u64,
    duration: Duration,
}

#[derive(Clone, Copy)]
struct StateProbe {
    block: u64,
    hash: Digest,
    at: u64,
    completed: Instant,
    latency: Duration,
    ok: bool,
}

impl StateProbe {
    fn is_current(self, window: &HeaderWindow) -> bool {
        self.ok
            && window.resolve(BlockSelector::Latest).is_ok_and(|head| {
                head.number()
                    .checked_sub(self.block)
                    .is_some_and(|age| age <= MAX_PROBE_LAG.min(window.config().state))
            })
            && window
                .resolve(BlockSelector::Number(self.block))
                .is_ok_and(|header| header.hash() == self.hash)
    }

    /// A caller's read that a peer answered and that verified is a successful state check.
    fn read(read: VerifiedRead) -> Self {
        Self {
            block: read.block,
            hash: read.hash,
            at: read.at,
            completed: read.completed,
            latency: read.latency,
            ok: true,
        }
    }

    fn json(self) -> Value {
        json!({
            "block": self.block, "ok": self.ok, "at": self.at,
            "latencyMs": self.latency.as_secs_f64() * 1000.0,
            "error": (!self.ok).then_some("verified account read failed"),
        })
    }
}

/// The latest state check: the probe's last result, or the last verified read a caller's request
/// got from a peer while the freshness rule still accepts it, whichever finished later. The later
/// one decides: a probe that fails after a read clears readiness, and a read after a failed probe
/// restores it.
fn last_check(
    probe: Option<StateProbe>,
    read: Option<VerifiedRead>,
    window: &HeaderWindow,
) -> Option<StateProbe> {
    let read = read
        .map(StateProbe::read)
        .filter(|read| read.is_current(window));
    match (probe, read) {
        (Some(probe), Some(read)) if read.completed > probe.completed => Some(read),
        (None, read) => read,
        (probe, _) => probe,
    }
}

pub struct Status {
    start: Instant,
    beacon: Mutex<BeaconObservation>,
    rpc: Mutex<RpcTimes>,
    probe: Mutex<Option<StateProbe>>,
}

impl Default for Status {
    fn default() -> Self {
        Self::new()
    }
}

impl Status {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            beacon: Mutex::new(BeaconObservation::default()),
            rpc: Mutex::new(RpcTimes::default()),
            probe: Mutex::new(None),
        }
    }

    /// Run from the background status poll. All requests share the same deadline.
    pub fn poll_beacon(&self, beacon: &Beacon) {
        let Some(deadline) = Instant::now().checked_add(STATUS_POLL_BUDGET) else {
            return;
        };
        let observed = beacon.syncing(deadline).map(|status| {
            let peers = beacon.peer_count(deadline).ok();
            let estimate = beacon.head_until(deadline).ok().map(|head| {
                if status.sync_distance <= MAX_SYNC_DISTANCE {
                    head.number()
                } else {
                    head.number().saturating_add(status.sync_distance)
                }
            });
            SyncSample {
                head_slot: status.head_slot,
                sync_distance: status.sync_distance,
                is_syncing: status.is_syncing,
                is_optimistic: status.is_optimistic,
                peers,
                network_head: estimate,
            }
        });
        let now = Instant::now();
        if let Ok(mut state) = self.beacon.lock() {
            match observed {
                Ok(sample) => {
                    if state
                        .last_slot
                        .is_none_or(|(slot, _)| slot != sample.head_slot)
                    {
                        state.last_slot = Some((sample.head_slot, now));
                    }
                    state.sample = Some(sample);
                    state.error = None;
                    state.down_since = None;
                }
                Err(error) => {
                    state.sample = None;
                    let mut message = error.to_string();
                    let end =
                        message.floor_char_boundary(beacon.response_limit().min(message.len()));
                    message.truncate(end);
                    state.error = Some(message.into_boxed_str());
                    state.down_since.get_or_insert(now);
                }
            }
        }
    }

    pub fn diagnostic_retention(&self, beacon: &Beacon) -> crate::retention::Usage {
        // Diagnostics share the endpoint's positive caller-supplied input bound.
        let cap = beacon.response_limit();
        let bytes = self.beacon.lock().map_or(cap, |state| {
            state.error.as_ref().map_or(0, |error| error.len())
        });
        crate::retention::Usage { bytes, cap }
    }

    /// Count one public HTTP RPC request, including a whole JSON-RPC batch.
    pub fn observe_rpc(&self, duration: Duration) {
        if let Ok(mut times) = self.rpc.lock() {
            times.requests = times.requests.saturating_add(1);
            times.duration = times.duration.saturating_add(duration);
        }
    }

    /// Check one account through the proof reader on each observed head.
    pub fn poll_state(&self, follower: &Follower) {
        let probe = self.probe.lock().ok().and_then(|probe| *probe);
        let Ok(window) = follower.window().read() else {
            return;
        };
        let Ok((header, root)) = window.resolve_state(BlockSelector::Latest) else {
            return;
        };
        let last = last_check(probe, follower.peers().last_verified_read(), &window);
        drop(window);
        // Recheck a quiet chain after one normal head poll interval so a
        // half-open serving socket cannot mask a failed state check. A
        // caller's read that a peer answered at this head is such a check.
        if last.is_some_and(|probe| {
            probe.ok
                && probe.hash == header.hash()
                && probe.completed.elapsed() < crate::follow::POLL_INTERVAL
        }) {
            return;
        }
        let start = Instant::now();
        // A one-entry fresh reader exercises the peer for the single probe key.
        // The probe gives way to callers: it never waits for a peer answering another request.
        let read = Reader::new(NonZeroUsize::MIN).account(
            follower.peers(),
            Requester::Background,
            &root,
            STATE_PROBE_ACCOUNT,
            start + STATUS_POLL_BUDGET,
            &mut WaveCounts::default(),
        );
        // Every serving peer answering another request, or a caller's read waiting for one, is
        // not a failed read.
        // The last result stands, and it still expires after MAX_PROBE_LAG
        // blocks unless callers' verified reads keep the check current; a
        // peer that cannot serve ends its session, which the next probe
        // records as a failure.
        if matches!(read, Err(read::Error::Peer(PoolError::InUse))) {
            return;
        }
        let ok = read.is_ok();
        if let Ok(mut probe) = self.probe.lock() {
            *probe = Some(StateProbe {
                block: header.number(),
                hash: header.hash(),
                at: unix_now(),
                completed: Instant::now(),
                latency: start.elapsed(),
                ok,
            });
        }
    }

    pub fn snapshot(&self, follower: Option<&Follower>, usage: Usage) -> Snapshot {
        let now = Instant::now();
        let unix = unix_now();
        let uptime = now.saturating_duration_since(self.start);
        let consensus = self.beacon.lock().map_or_else(
            |_| Consensus::default(),
            |status| {
                let stalled = status
                    .sample
                    .filter(|sample| sample.is_syncing)
                    .and_then(|_| status.last_slot)
                    .map_or(Duration::ZERO, |(_, updated)| {
                        now.saturating_duration_since(updated)
                    });
                Consensus {
                    sample: status.sample,
                    error: status.error.clone(),
                    down: status
                        .down_since
                        .map_or(Duration::ZERO, |since| now.saturating_duration_since(since)),
                    stalled,
                }
            },
        );
        let probe = self.probe.lock().ok().and_then(|probe| *probe);
        let (chain, probe, current_probe) = follower
            .and_then(|follower| Some((follower, follower.window().read().ok()?)))
            .map_or_else(
                || (ChainStatus::default(), probe, None),
                |(follower, window)| {
                    let unix = unix.max(unix_now_since(window.acceptance()));
                    let last = last_check(probe, follower.peers().last_verified_read(), &window);
                    (
                        ChainStatus::read(&window, unix, usage.head_transactions),
                        last,
                        last.filter(|probe| probe.is_current(&window)),
                    )
                },
            );
        let peers = follower.and_then(|follower| follower.peers().status().ok());
        let network_head = consensus
            .sample
            .and_then(|sample| sample.network_head)
            .unwrap_or(0)
            .max(chain.recent.first().map_or(0, |head| head.number));
        let readiness = evaluate(
            &consensus,
            chain.recent.first(),
            network_head,
            peers.as_ref(),
            uptime,
            current_probe,
        );
        let rpc = self.rpc.lock().ok().map(|times| *times);
        Snapshot {
            source_configured: follower.is_some(),
            chain,
            consensus,
            network_head,
            peers,
            readiness,
            rpc,
            uptime,
            usage,
            probe,
        }
    }
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

#[derive(Default)]
struct ChainStatus {
    recent: Vec<Block>,
    finalized: Option<u64>,
    headers: u64,
    logs_from: Option<u64>,
    state_from: Option<u64>,
}

impl ChainStatus {
    fn read(window: &HeaderWindow, now: u64, head_transactions: Option<usize>) -> Self {
        let Ok(head) = window.resolve(BlockSelector::Latest) else {
            return Self::default();
        };
        let number = head.number();
        let config = window.config();
        let lower = window
            .backfill_tip()
            .map_or(number.saturating_sub(config.headers), |header| {
                header.number()
            });
        let recent = (lower..=number)
            .rev()
            .take(RECENT_BLOCKS)
            .map_while(|height| {
                window
                    .resolve(BlockSelector::Number(height))
                    .ok()
                    .map(|header| {
                        let txs = if height == number {
                            head_transactions
                        } else {
                            None
                        };
                        Block::from_header(&header, now, txs)
                    })
            })
            .collect();
        Self {
            recent,
            finalized: window
                .resolve(BlockSelector::Finalized)
                .ok()
                .map(|header| header.number()),
            headers: number.saturating_sub(lower).saturating_add(1),
            logs_from: Some(lower.max(number.saturating_sub(config.logs))),
            state_from: Some(number.saturating_sub(config.state)),
        }
    }
}

struct Block {
    number: u64,
    hash: String,
    timestamp: u64,
    age: i64,
    transactions: Option<usize>,
    gas_used: Option<u64>,
    gas_limit: Option<u64>,
    base_fee_gwei: Option<f64>,
}

impl Block {
    fn from_header(header: &Header, now: u64, transactions: Option<usize>) -> Self {
        let timestamp = header.timestamp();
        let age = head_age(now, timestamp);
        let fields = HeaderFields::decode(header).ok();
        let base_fee_gwei = fields.as_ref().map(|fields| {
            fields.base_fee().map_or(0.0, |value| {
                value
                    .to_be_bytes::<32>()
                    .into_iter()
                    .fold(0.0, |sum, byte| sum * 256.0 + f64::from(byte))
                    / WEI_PER_GWEI
            })
        });
        Self {
            number: header.number(),
            hash: format!("0x{}", hex::encode(header.hash())),
            timestamp,
            age,
            transactions,
            gas_used: fields.as_ref().map(HeaderFields::gas_used),
            gas_limit: fields.as_ref().map(HeaderFields::gas_limit),
            base_fee_gwei,
        }
    }

    fn json(&self) -> Value {
        json!({
            "number": self.number,
            "hash": self.hash,
            "time": self.timestamp,
            "ageSec": self.age,
            "txs": self.transactions.map_or(json!(-1), |count| json!(count)),
            "gasUsed": self.gas_used,
            "gasLimit": self.gas_limit,
            "baseFeeGwei": self.base_fee_gwei,
        })
    }
}

const NO_STATE_PROBE: &str = "verified state reader unavailable";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CheckState {
    Ok,
    Pending,
    Fail,
}

struct Check {
    id: &'static str,
    label: &'static str,
    state: CheckState,
    detail: String,
    failure: &'static str,
}

impl Check {
    fn json(&self) -> Value {
        let state = match self.state {
            CheckState::Ok => "ok",
            CheckState::Pending => "pending",
            CheckState::Fail => "fail",
        };
        json!({"id": self.id, "label": self.label, "ok": self.state == CheckState::Ok, "state": state, "detail": self.detail})
    }
}

struct Readiness {
    state: &'static str,
    summary: String,
    checks: [Check; 4],
}

fn pending_or_fail(pending: bool) -> CheckState {
    if pending {
        CheckState::Pending
    } else {
        CheckState::Fail
    }
}

fn evaluate(
    consensus: &Consensus,
    head: Option<&Block>,
    network_head: u64,
    peers: Option<&PeerStatus>,
    uptime: Duration,
    probe: Option<StateProbe>,
) -> Readiness {
    use CheckState::{Fail, Ok, Pending};
    let grace = uptime < STARTUP_GRACE;
    let synced = consensus
        .sample
        .is_some_and(|status| !status.is_syncing && status.sync_distance <= MAX_SYNC_DISTANCE);
    let (consensus_state, detail) = match consensus.sample {
        None if grace || consensus.down < CONSENSUS_DOWN => (
            Pending,
            "consensus client starting (fresh checkpoint sync)".to_owned(),
        ),
        None => (
            Fail,
            format!(
                "not reachable for {}s: {}",
                consensus.down.as_secs(),
                consensus.error.as_deref().unwrap_or_default()
            ),
        ),
        Some(status) if synced => (
            Ok,
            status.peers.map_or_else(
                || format!("head slot {}", status.head_slot),
                |peers| format!("head slot {}, {peers} peers", status.head_slot),
            ),
        ),
        Some(status) if consensus.stalled >= SYNC_STALL => (
            Fail,
            format!(
                "sync stalled at slot {} for {}s ({} slots behind)",
                status.head_slot,
                consensus.stalled.as_secs(),
                status.sync_distance,
            ),
        ),
        Some(status) => (
            Pending,
            format!(
                "syncing: {} slots behind (head slot {})",
                status.sync_distance, status.head_slot
            ),
        ),
    };
    let consensus = Check {
        id: "consensus",
        label: "Consensus client synced",
        state: consensus_state,
        detail,
        failure: "consensus client not running, unreachable or stalled",
    };
    let (head_state, detail) = match head {
        None => (
            pending_or_fail(!synced || grace),
            "waiting for the first block from the consensus client".to_owned(),
        ),
        Some(head) => {
            let lag = network_head.saturating_sub(head.number);
            let state = if head_age_is_fresh(head.age) && lag <= MAX_HEAD_LAG {
                Ok
            } else {
                pending_or_fail(!synced || head.age <= HEAD_STALL)
            };
            let prefix = match state {
                Ok => "",
                Pending => "catching up: ",
                Fail => "no new blocks: ",
            };
            let mut detail = format!("{prefix}block #{}, {}s old", head.number, head.age);
            if lag != 0 {
                let _ = write!(detail, ", {lag} behind network");
            }
            (state, detail)
        }
    };
    let head = Check {
        id: "head",
        label: "Following the chain head",
        state: head_state,
        detail,
        failure: "no new blocks from the consensus client",
    };
    let peers_ok = peers.is_some_and(|counts| counts.eth > 0 && counts.snap > 0);
    let peers_state = if peers_ok { Ok } else { pending_or_fail(grace) };
    let detail = peers.map_or_else(
        || "no peer observation".to_owned(),
        |counts| {
            let prefix = if peers_state == Pending {
                "connecting: "
            } else {
                ""
            };
            format!(
                "{prefix}{} peers, {} serving state (snap)",
                counts.eth, counts.snap
            )
        },
    );
    let peers = Check {
        id: "peers",
        label: "Connected to PulseChain peers",
        state: peers_state,
        detail,
        failure: "no PulseChain peers serving state",
    };
    let state = Check {
        id: "state",
        label: "Verified state reads working",
        state: if probe.is_some() { Ok } else { Fail },
        detail: probe.map_or_else(
            || NO_STATE_PROBE.to_owned(),
            |probe| {
                format!(
                    "read at #{} verified in {:.0} ms",
                    probe.block,
                    probe.latency.as_secs_f64() * 1000.0
                )
            },
        ),
        failure: "verified state reads unavailable",
    };
    let checks = [consensus, head, peers, state];
    let failures: Vec<_> = checks
        .iter()
        .filter(|check| check.state == Fail)
        .map(|check| check.failure)
        .collect();
    let (state, summary) = if checks.iter().all(|check| check.state == Ok) {
        ("ready", "Ready: serving verified state.".to_owned())
    } else if failures.is_empty() {
        ("syncing", "Waiting for readiness checks.".to_owned())
    } else {
        ("degraded", format!("Not working: {}.", failures.join(", ")))
    };
    Readiness {
        state,
        summary,
        checks,
    }
}

pub struct Snapshot {
    source_configured: bool,
    probe: Option<StateProbe>,
    chain: ChainStatus,
    consensus: Consensus,
    network_head: u64,
    peers: Option<PeerStatus>,
    readiness: Readiness,
    rpc: Option<RpcTimes>,
    uptime: Duration,
    usage: Usage,
}

impl Snapshot {
    pub fn is_ready(&self) -> bool {
        self.readiness
            .checks
            .iter()
            .all(|check| check.state == CheckState::Ok)
    }

    pub fn ready_json(&self) -> Value {
        Value::Object(self.ready_fields())
    }

    fn next_action(&self) -> &'static str {
        if !self.source_configured {
            return "Start LitePulse with --beacon for verified reads, or use the installer to start both services.";
        }
        let [consensus, head, peers, state] =
            self.readiness.checks.each_ref().map(|check| check.state);
        use CheckState::{Fail, Ok, Pending};
        match (consensus, head, peers, state) {
            (Fail, _, _, _) => {
                "Check the consensus client with litepulse service logs. Verify the --beacon endpoint and network."
            }
            (Pending, _, _, _) => {
                "Wait for the consensus client to sync. Follow progress with litepulse service status --wait."
            }
            (Ok, Fail, _, _) => {
                "Check that --beacon and --network point to the same chain. Review the service logs for head errors."
            }
            (Ok, _, Fail, _) => {
                "Allow execution peer connections or check the configured --peers roster for serving peers."
            }
            (Ok, Pending, _, _) => {
                "Wait for the first linked execution head. If it stalls, check litepulse service logs."
            }
            (Ok, Ok, Pending, _) => {
                "Wait for an execution peer that serves state. Check --peers if discovery is off."
            }
            (Ok, Ok, Ok, Fail | Pending) => {
                "Retry the verified read with litepulse service status --wait."
            }
            (Ok, Ok, Ok, Ok) => {
                "Connect your wallet to the RPC endpoint, or run the verified balance check."
            }
        }
    }

    fn ready_fields(&self) -> Map<String, Value> {
        Map::from_iter([
            ("ready".into(), json!(self.is_ready())),
            ("state".into(), json!(self.readiness.state)),
            ("summary".into(), json!(self.readiness.summary)),
            ("nextAction".into(), json!(self.next_action())),
            (
                "checks".into(),
                Value::Array(self.readiness.checks.iter().map(Check::json).collect()),
            ),
        ])
    }

    fn total_disk(&self) -> Option<u64> {
        Some(
            self.usage
                .execution_bytes?
                .saturating_add(self.usage.watched_bytes?),
        )
    }

    pub fn status_with_privacy(&self, privacy: &Value) -> Value {
        let mut status = self.status_json();
        status["privacy"] = privacy.clone();
        status
    }

    pub fn status_json(&self) -> Value {
        let mut status = self.ready_fields();
        let sample = self.consensus.sample;
        let mut consensus = json!({
            "reachable": sample.is_some(),
            "headSlot": sample.map(|sample| sample.head_slot),
            "syncDistance": sample.map(|sample| sample.sync_distance),
            "isSyncing": sample.map(|sample| sample.is_syncing),
            "isOptimistic": sample.map(|sample| sample.is_optimistic),
            "peers": sample.and_then(|sample| sample.peers),
        });
        if let Some(fields) = consensus.as_object_mut() {
            if let Some(error) = &self.consensus.error {
                fields.insert("error".into(), json!(error));
            }
            if !self.consensus.down.is_zero() {
                fields.insert("downSec".into(), json!(self.consensus.down.as_secs()));
            }
            if !self.consensus.stalled.is_zero() {
                fields.insert("stalledSec".into(), json!(self.consensus.stalled.as_secs()));
            }
        }
        let head = self.chain.recent.first();
        let coverage = self
            .usage
            .history_coverage
            .filter(|coverage| head.is_some_and(|head| coverage.matches(head)));
        if let Some(head) = head {
            status.insert("head".into(), head.json());
        }
        if let Some(number) = self.chain.finalized.filter(|&number| number != 0) {
            status.insert("finalized".into(), json!(number));
        }
        if let Some(peers) = &self.peers {
            status.insert("p2p".into(), json!({"eth": peers.eth, "snap": peers.snap}));
        }
        status.extend([
            ("version".into(), json!(env!("CARGO_PKG_VERSION"))),
            ("mode".into(), json!("rpc")),
            ("validation".into(), json!(false)),
            ("chainId".into(), json!(chain_id())),
            ("networkName".into(), json!(Network::selected().params().wallet_name)),
            ("currencySymbol".into(), json!(Network::selected().params().currency_symbol)),
            ("uptimeSec".into(), json!(self.uptime.as_secs())),
            ("networkHead".into(), json!(self.network_head)),
            ("recentBlocks".into(), json!(self.chain.recent.iter().map(Block::json).collect::<Vec<_>>())),
            ("gas".into(), json!({"baseFeeGwei": head.and_then(|head| head.base_fee_gwei), "gasPriceGwei": self.usage.gas_price_gwei})),
            ("consensus".into(), consensus),
            ("stateProbe".into(), self.probe.map_or_else(
                || json!({"block": null, "ok": false, "latencyMs": null, "at": null, "error": NO_STATE_PROBE}),
                StateProbe::json,
            )),
            ("historyPrefetch".into(), self.usage.history_prefetch.map_or(Value::Null, HistoryPrefetch::json)),
            ("historyCoverage".into(), coverage.map_or(Value::Null, HistoryCoverage::json)),
            ("disk".into(), json!({"execution": self.usage.execution_bytes, "consensus": self.usage.watched_bytes, "total": self.total_disk(), "limit": self.usage.disk_limit})),
            ("window".into(), json!({
                "headers": self.chain.headers,
                "txs": self.usage.transactions,
                "logsFrom": self.chain.logs_from,
                "stateFrom": self.chain.state_from,
                "bodiesFrom": coverage.and_then(|coverage| coverage.bodies_from),
                "bodiesThrough": coverage.and_then(|coverage| coverage.bodies_through),
                "receiptsFrom": coverage.and_then(|coverage| coverage.receipts_from),
                "receiptsThrough": coverage.and_then(|coverage| coverage.receipts_through),
            })),
            ("rpc".into(), json!({
                "requests": self.rpc.map(|rpc| rpc.requests),
                "avgLatencyMs": self.rpc.filter(|rpc| rpc.requests > 0).map(|rpc| rpc.duration.as_secs_f64() * 1000.0 / rpc.requests as f64),
            })),
        ]);
        Value::Object(status)
    }

    /// Prometheus exposition. Uninstrumented upstream families have metadata
    /// alone. Samples come from this process's observations.
    pub fn metrics(&self) -> String {
        let mut output = String::new();
        for (name, kind, help) in METRICS {
            let _ = writeln!(output, "# HELP {name} {help}\n# TYPE {name} {kind}");
            match *name {
                "pulselite_head_block" => sample(
                    &mut output,
                    name,
                    self.chain.recent.first().map(|head| head.number),
                ),
                "pulselite_disk_bytes" => {
                    sample(
                        &mut output,
                        "pulselite_disk_bytes{component=\"execution\"}",
                        self.usage.execution_bytes,
                    );
                    sample(
                        &mut output,
                        "pulselite_disk_bytes{component=\"watched\"}",
                        self.usage.watched_bytes,
                    );
                    sample(
                        &mut output,
                        "pulselite_disk_bytes{component=\"total\"}",
                        self.total_disk(),
                    );
                }
                "pulselite_p2p_peers" => sample(
                    &mut output,
                    name,
                    self.peers.as_ref().map(|peers| peers.eth),
                ),
                "pulselite_p2p_snap_peers" => sample(
                    &mut output,
                    name,
                    self.peers.as_ref().map(|peers| peers.snap),
                ),
                "pulselite_rpc_http_requests_total" => {
                    sample(&mut output, name, self.rpc.map(|rpc| rpc.requests))
                }
                "pulselite_rpc_http_seconds" => {
                    sample(
                        &mut output,
                        "pulselite_rpc_http_seconds_sum",
                        self.rpc.map(|rpc| rpc.duration.as_secs_f64()),
                    );
                    sample(
                        &mut output,
                        "pulselite_rpc_http_seconds_count",
                        self.rpc.map(|rpc| rpc.requests),
                    );
                }
                _ => (),
            }
        }
        output
    }
}

fn sample(output: &mut String, name: &str, value: Option<impl std::fmt::Display>) {
    if let Some(value) = value {
        let _ = writeln!(output, "{name} {value}");
    }
}

// README Metrics and pulselite/internal/metrics/metrics.go:171–229.
const METRICS: &[(&str, &str, &str)] = &[
    (
        "pulselite_cache_bytes",
        "gauge",
        "Logical bytes written to the cache generations",
    ),
    (
        "pulselite_cache_hits_total",
        "counter",
        "Verified cache lookups served locally",
    ),
    (
        "pulselite_cache_misses_total",
        "counter",
        "Verified cache lookups that missed",
    ),
    (
        "pulselite_cache_rotations_total",
        "counter",
        "Cache generation rotations",
    ),
    (
        "pulselite_code_verifications_total",
        "counter",
        "Contract code hash verifications",
    ),
    (
        "pulselite_deposit_logs",
        "gauge",
        "Deposit contract logs held locally",
    ),
    (
        "pulselite_deposit_scan_progress",
        "gauge",
        "Deposit history scan progress",
    ),
    ("pulselite_disk_bytes", "gauge", "Measured disk usage"),
    (
        "pulselite_exec_rounds",
        "summary",
        "Speculative fetch and execution rounds per block",
    ),
    (
        "pulselite_exec_seconds",
        "summary",
        "Wall time to validate a block",
    ),
    ("pulselite_head_block", "gauge", "Current head block number"),
    (
        "pulselite_header_verifications_total",
        "counter",
        "Header hash and linkage verifications",
    ),
    (
        "pulselite_newpayload_total",
        "counter",
        "engine_newPayload results",
    ),
    ("pulselite_p2p_peers", "gauge", "Connected eth peers"),
    ("pulselite_p2p_requests_total", "counter", "devp2p requests"),
    (
        "pulselite_p2p_snap_peers",
        "gauge",
        "Connected peers serving snap",
    ),
    (
        "pulselite_proof_verifications_total",
        "counter",
        "Merkle proof verifications",
    ),
    (
        "pulselite_receipt_verifications_total",
        "counter",
        "Receipt root verifications",
    ),
    (
        "pulselite_reorgs_total",
        "counter",
        "Canonical chain reorganisations",
    ),
    (
        "pulselite_rpc_http_requests_total",
        "counter",
        "Public JSON-RPC HTTP requests",
    ),
    (
        "pulselite_rpc_http_seconds",
        "summary",
        "Public JSON-RPC HTTP request latency",
    ),
    (
        "pulselite_sibling_searches_total",
        "counter",
        "Collapse-sibling key searches",
    ),
    (
        "pulselite_validated_block",
        "gauge",
        "Highest block validated by local execution",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        head::{WindowConfig, fixture_advance, fixture_authority},
        peers::loopback_pool,
        read::Keccak,
    };
    use litepulse_verify::consensus::HeadAuthority;
    use std::sync::Arc;

    fn block(age: i64) -> Block {
        Block {
            number: 100,
            hash: String::new(),
            timestamp: 1,
            age,
            transactions: None,
            gas_used: None,
            gas_limit: None,
            base_fee_gwei: None,
        }
    }

    fn synced() -> Consensus {
        Consensus {
            sample: Some(SyncSample {
                head_slot: 100,
                sync_distance: MAX_SYNC_DISTANCE,
                is_syncing: false,
                is_optimistic: false,
                peers: Some(1),
                network_head: Some(101),
            }),
            ..Consensus::default()
        }
    }

    #[test]
    fn first_blocking_stage_supplies_the_same_action_on_both_endpoints() {
        use CheckState::{Fail, Ok, Pending};

        let mut snapshot = Status::new().snapshot(None, Usage::default());
        assert!(snapshot.next_action().contains("--beacon"));
        snapshot.source_configured = true;
        for (stages, action) in [
            ([Fail, Fail, Fail, Fail], "Verify the --beacon endpoint"),
            ([Pending, Fail, Fail, Fail], "Wait for the consensus client"),
            ([Ok, Fail, Fail, Fail], "--beacon and --network"),
            ([Ok, Pending, Fail, Fail], "--peers roster"),
            ([Ok, Pending, Pending, Fail], "linked execution head"),
            ([Ok, Ok, Pending, Fail], "serves state"),
            ([Ok, Ok, Ok, Fail], "Retry the verified read"),
            ([Ok, Ok, Ok, Ok], "Connect your wallet"),
        ] {
            for (check, state) in snapshot.readiness.checks.iter_mut().zip(stages) {
                check.state = state;
            }
            let readiness = snapshot.ready_json();
            let status = snapshot.status_json();
            assert!(readiness["nextAction"].as_str().unwrap().contains(action));
            assert_eq!(readiness["nextAction"], status["nextAction"]);
        }
    }

    #[test]
    fn a_current_head_and_serving_peers_do_not_stand_in_for_a_verified_probe() {
        let consensus = synced();
        let peers = PeerStatus {
            configured: 1,
            eth: 1,
            snap: 1,
            closed: false,
        };
        let head = block(MAX_HEAD_AGE);
        let ready = evaluate(
            &consensus,
            Some(&head),
            head.number + MAX_HEAD_LAG,
            Some(&peers),
            STARTUP_GRACE,
            None,
        );
        assert_eq!(
            ready.checks.map(|check| check.state),
            [
                CheckState::Ok,
                CheckState::Ok,
                CheckState::Ok,
                CheckState::Fail
            ]
        );
        assert_eq!(ready.state, "degraded");
        assert_eq!(
            ready.summary,
            "Not working: verified state reads unavailable."
        );
    }

    #[test]
    fn readiness_accepts_a_success_only_for_the_canonical_block() {
        let window = crate::head::fixture_window();
        let tip = window.resolve(BlockSelector::Latest).unwrap();
        let probe = StateProbe {
            block: tip.number(),
            hash: tip.hash(),
            at: 1,
            completed: Instant::now(),
            latency: Duration::ZERO,
            ok: true,
        };
        assert!(probe.is_current(&window));
        assert!(!StateProbe { ok: false, ..probe }.is_current(&window));
        assert!(
            !StateProbe {
                hash: [0; 32],
                ..probe
            }
            .is_current(&window)
        );
        let head = block(MAX_HEAD_AGE);
        let peers = PeerStatus {
            configured: 1,
            eth: 1,
            snap: 1,
            closed: false,
        };
        let ready = evaluate(
            &synced(),
            Some(&head),
            head.number,
            Some(&peers),
            STARTUP_GRACE,
            Some(probe),
        );
        assert_eq!(ready.state, "ready");
        assert!(
            ready
                .checks
                .iter()
                .all(|check| check.state == CheckState::Ok)
        );
    }

    /// A follower over a fixture chain of one head, with one loopback peer slot. The window holds
    /// the test authority until the test returns it.
    fn one_slot_follower(authority: &mut Option<HeadAuthority<Keccak>>) -> Follower {
        let mut window =
            HeaderWindow::with_authority(WindowConfig::default(), authority.take().unwrap())
                .unwrap();
        let claim = fixture_advance(&mut window, [7; 32]);
        Follower::new(
            Beacon::new("http://127.0.0.1:1", NonZeroUsize::MIN).unwrap(),
            loopback_pool(&claim, [1]),
            window,
        )
    }

    fn latest(follower: &Follower) -> Arc<Header> {
        follower
            .window()
            .read()
            .unwrap()
            .resolve(BlockSelector::Latest)
            .unwrap()
    }

    fn advance(follower: &Follower) -> Arc<Header> {
        fixture_advance(&mut follower.window().write().unwrap(), [7; 32]);
        latest(follower)
    }

    /// What poll_state records when the probe's read verifies at HEADER.
    fn probe_result(status: &Status, header: &Header, ok: bool) {
        *status.probe.lock().unwrap() = Some(StateProbe {
            block: header.number(),
            hash: header.hash(),
            at: unix_now(),
            completed: Instant::now(),
            latency: Duration::ZERO,
            ok,
        });
    }

    /// What a caller's read records when a peer answers it and it verifies at HEADER.
    fn verified_read(follower: &Follower, header: &Header) {
        follower.peers().note_verified_read(VerifiedRead {
            block: header.number(),
            hash: header.hash(),
            at: unix_now(),
            completed: Instant::now(),
            latency: Duration::ZERO,
        });
    }

    fn state_check(status: &Status, follower: &Follower) -> CheckState {
        let snapshot = status.snapshot(Some(follower), Usage::default());
        let check = snapshot
            .readiness
            .checks
            .iter()
            .find(|check| check.id == "state");
        check.unwrap().state
    }

    /// Callers' reads keep the only peer's slot busy for more than MAX_PROBE_LAG blocks, so every
    /// probe gives way. Each read succeeds at the new head, and the state check stays current.
    #[test]
    fn verified_reads_keep_the_state_check_while_the_probe_gives_way() {
        let mut authority = fixture_authority();
        let follower = one_slot_follower(&mut authority);
        let status = Status::new();
        let first = latest(&follower);
        probe_result(&status, &first, true);
        assert_eq!(state_check(&status, &follower), CheckState::Ok);
        follower.peers().with_slots_held(|| {
            for _ in 0..=MAX_PROBE_LAG {
                let head = advance(&follower);
                status.poll_state(&follower);
                let probe = status.probe.lock().unwrap().map(|probe| probe.block);
                assert_eq!(probe, Some(first.number()), "the probe gave way");
                verified_read(&follower, &head);
                assert_eq!(state_check(&status, &follower), CheckState::Ok);
            }
        });
        *authority = follower.window().write().unwrap().take_authority();
    }

    /// Reads fail while every probe gives way, so nothing refreshes the last success, here a
    /// caller's read after the probe's: the state check clears once the head is more than
    /// MAX_PROBE_LAG blocks past it.
    #[test]
    fn the_state_check_expires_when_reads_fail_and_the_probe_gives_way() {
        let mut authority = fixture_authority();
        let follower = one_slot_follower(&mut authority);
        let status = Status::new();
        probe_result(&status, &latest(&follower), true);
        let success = advance(&follower);
        verified_read(&follower, &success);
        follower.peers().with_slots_held(|| {
            for lag in 1..=MAX_PROBE_LAG + 1 {
                advance(&follower);
                status.poll_state(&follower);
                let expected = if lag > MAX_PROBE_LAG {
                    CheckState::Fail
                } else {
                    CheckState::Ok
                };
                assert_eq!(state_check(&status, &follower), expected, "lag {lag}");
            }
        });
        *authority = follower.window().write().unwrap().take_authority();
    }

    /// The later of the probe's result and a caller's verified read decides. A read too old for
    /// the freshness rule, or at an older block than the last one recorded, changes nothing.
    #[test]
    fn the_later_state_check_decides() {
        let mut authority = fixture_authority();
        let follower = one_slot_follower(&mut authority);
        let status = Status::new();
        let oldest = latest(&follower);
        for _ in 0..=MAX_PROBE_LAG {
            advance(&follower);
        }
        let parent = latest(&follower);
        let head = advance(&follower);
        probe_result(&status, &head, true);
        verified_read(&follower, &oldest);
        assert_eq!(state_check(&status, &follower), CheckState::Ok);
        verified_read(&follower, &head);
        probe_result(&status, &head, false);
        assert_eq!(state_check(&status, &follower), CheckState::Fail);
        verified_read(&follower, &parent);
        assert_eq!(state_check(&status, &follower), CheckState::Fail);
        verified_read(&follower, &head);
        assert_eq!(state_check(&status, &follower), CheckState::Ok);
        probe_result(&status, &head, false);
        assert_eq!(state_check(&status, &follower), CheckState::Fail);
        *authority = follower.window().write().unwrap().take_authority();
    }

    /// A caller's read verified at the current head within one head poll interval stands in for
    /// the probe, which then does not ask the peers; at a new head the probe runs again.
    #[test]
    fn a_verified_read_at_the_head_stands_in_for_the_probe() {
        let mut authority = fixture_authority();
        let follower = one_slot_follower(&mut authority);
        let status = Status::new();
        // A probe that ran would find no peer to ask, and record a failure.
        follower.peers().defer_redials();
        verified_read(&follower, &latest(&follower));
        status.poll_state(&follower);
        assert!(status.probe.lock().unwrap().is_none());
        assert_eq!(state_check(&status, &follower), CheckState::Ok);
        advance(&follower);
        status.poll_state(&follower);
        let probe = status.probe.lock().unwrap().map(|probe| probe.ok);
        assert_eq!(probe, Some(false));
        assert_eq!(state_check(&status, &follower), CheckState::Fail);
        *authority = follower.window().write().unwrap().take_authority();
    }

    #[test]
    fn differentiates_startup_syncing_and_stalled_sources() {
        let cold = evaluate(&Consensus::default(), None, 0, None, Duration::ZERO, None);
        assert_eq!(
            cold.checks.map(|check| check.state),
            [
                CheckState::Pending,
                CheckState::Pending,
                CheckState::Pending,
                CheckState::Fail
            ]
        );

        let down = Consensus {
            down: CONSENSUS_DOWN,
            ..Consensus::default()
        };
        let failed = evaluate(&down, None, 0, None, STARTUP_GRACE, None);
        assert_eq!(
            failed.checks.map(|check| check.state),
            [
                CheckState::Fail,
                CheckState::Pending,
                CheckState::Fail,
                CheckState::Fail
            ]
        );

        let consensus = synced();
        let old = block(HEAD_STALL + 1);
        let failed = evaluate(
            &consensus,
            Some(&old),
            old.number,
            None,
            STARTUP_GRACE,
            None,
        );
        assert_eq!(
            failed.checks.map(|check| check.state),
            [
                CheckState::Ok,
                CheckState::Fail,
                CheckState::Fail,
                CheckState::Fail
            ]
        );
        let near = block(MAX_HEAD_AGE + 1);
        let catching_up = evaluate(
            &consensus,
            Some(&near),
            near.number,
            None,
            STARTUP_GRACE,
            None,
        );
        assert_eq!(
            catching_up.checks.map(|check| check.state),
            [
                CheckState::Ok,
                CheckState::Pending,
                CheckState::Fail,
                CheckState::Fail
            ]
        );

        let mut stalled = synced();
        stalled.sample.as_mut().unwrap().is_syncing = true;
        stalled.stalled = SYNC_STALL;
        let failure = evaluate(&stalled, None, 0, None, STARTUP_GRACE, None);
        assert_eq!(
            failure.checks.map(|check| check.state),
            [
                CheckState::Fail,
                CheckState::Pending,
                CheckState::Fail,
                CheckState::Fail
            ]
        );
    }

    #[test]
    fn an_unconfigured_process_reports_only_observed_samples() {
        let status = Status::new();
        let cold = status.snapshot(None, Usage::default());
        assert!(!cold.is_ready());
        let cold_json = cold.status_json();
        assert_eq!(
            cold_json.pointer("/consensus/reachable"),
            Some(&json!(false))
        );
        assert_eq!(cold_json.pointer("/stateProbe/ok"), Some(&json!(false)));
        assert_eq!(cold_json.pointer("/recentBlocks"), Some(&json!([])));
        assert_eq!(cold_json.pointer("/disk/total"), Some(&Value::Null));
        assert!(cold_json.get("head").is_none());

        status.observe_rpc(Duration::from_millis(10));
        status.observe_rpc(Duration::from_millis(30));
        let usage = Usage {
            execution_bytes: Some(46),
            watched_bytes: Some(4),
            disk_limit: Some(120),
            ..Usage::default()
        };
        let snapshot = status.snapshot(None, usage);
        let report = snapshot.status_json();
        assert_eq!(report.pointer("/rpc/requests"), Some(&json!(2)));
        assert_eq!(
            report.pointer("/rpc/avgLatencyMs").and_then(Value::as_f64),
            Some(20.0)
        );
        assert_eq!(report.pointer("/disk/total"), Some(&json!(50)));
        // Per-store memory charges and caps are reported once, in
        // retainedMemory; there is no separate verified-cache total.
        assert!(report.get("cache").is_none());
        let metrics = snapshot.metrics();
        assert!(metrics.contains("# TYPE pulselite_cache_bytes gauge\n"));
        assert!(
            !metrics
                .lines()
                .any(|line| line.starts_with("pulselite_cache_bytes"))
        );
        for line in [
            "pulselite_disk_bytes{component=\"total\"} 50",
            "pulselite_rpc_http_requests_total 2",
            "pulselite_rpc_http_seconds_sum 0.04",
            "pulselite_rpc_http_seconds_count 2",
        ] {
            assert!(metrics.lines().any(|sample| sample == line), "{line}");
        }
        assert!(
            !metrics
                .lines()
                .any(|line| line.starts_with("pulselite_p2p_peers "))
        );
    }

    #[test]
    fn status_reports_held_history_bounds_for_the_sampled_head() {
        let mut snapshot = Status::new().snapshot(None, Usage::default());
        let mut head = block(0);
        let hash = [7; 32];
        head.hash = format!("0x{}", hex::encode(hash));
        snapshot.usage.history_coverage = Some(HistoryCoverage {
            head_number: head.number,
            head_hash: hash,
            expected_blocks: 10,
            canonical_headers: 10,
            canonical_bodies: 4,
            canonical_receipts: 2,
            bodies_from: Some(97),
            bodies_through: Some(100),
            receipts_from: Some(99),
            receipts_through: Some(100),
        });
        snapshot.chain.recent.push(head);
        let status = snapshot.status_json();
        assert_eq!(status["window"]["bodiesFrom"], 97);
        assert_eq!(status["window"]["bodiesThrough"], 100);
        assert_eq!(status["window"]["receiptsFrom"], 99);
        assert_eq!(status["window"]["receiptsThrough"], 100);
        assert_eq!(status["historyCoverage"]["canonicalBodies"], 4);
        assert_eq!(status["historyCoverage"]["canonicalReceipts"], 2);
        snapshot.chain.recent[0].number += 1;
        let stale = snapshot.status_json();
        for bound in [
            "bodiesFrom",
            "bodiesThrough",
            "receiptsFrom",
            "receiptsThrough",
        ] {
            assert_eq!(stale["window"].get(bound), Some(&Value::Null));
        }
        assert_eq!(stale.get("historyCoverage"), Some(&Value::Null));
    }

    #[test]
    fn status_omits_unused_verification_counters() {
        let status = Status::new().snapshot(None, Usage::default()).status_json();
        assert!(status.get("verified").is_none());
    }

    // A wall-clock step larger than any head age, in either direction.
    const STEP: Duration = Duration::from_secs(3_600);
    const ACCEPTED_AT: u64 = 1_800_000_000;

    fn wall(unix: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(unix)
    }

    fn age(acceptance: Option<Acceptance>, wall: SystemTime, now: Instant, timestamp: u64) -> i64 {
        head_age(unix_seconds(acceptance, wall, now), timestamp)
    }

    #[test]
    fn a_wall_clock_stepped_back_after_acceptance_cannot_make_the_head_younger() {
        let at = Instant::now();
        // Accepted ten seconds after its timestamp, by a correct clock.
        let timestamp = ACCEPTED_AT - 10;
        let acceptance = Acceptance::new(timestamp, wall(ACCEPTED_AT), at);
        let held = Duration::from_secs(81);
        let stepped = wall(ACCEPTED_AT) - STEP + held;
        assert_eq!(age(Some(acceptance), stepped, at + held, timestamp), 91);
        assert!(!head_age_is_fresh(age(
            Some(acceptance),
            stepped,
            at + held,
            timestamp
        )));
        // The wall clock alone calls the head new.
        assert!(head_age_is_fresh(age(None, stepped, at + held, timestamp)));
    }

    #[test]
    fn no_head_looks_fresh_once_held_past_the_age_limit_whatever_the_wall_clock() {
        let at = Instant::now();
        // The wall clock was already behind when the head was accepted.
        let acceptance = Acceptance::new(ACCEPTED_AT, wall(ACCEPTED_AT) - STEP, at);
        let limit = Duration::from_secs(MAX_HEAD_AGE.unsigned_abs());
        let behind = wall(ACCEPTED_AT) - STEP;
        assert!(head_age_is_fresh(age(
            Some(acceptance),
            behind + limit,
            at + limit,
            ACCEPTED_AT
        )));
        let past = limit + Duration::from_secs(1);
        assert!(!head_age_is_fresh(age(
            Some(acceptance),
            behind + past,
            at + past,
            ACCEPTED_AT
        )));
    }

    #[test]
    fn a_forward_step_refuses_until_the_clock_is_corrected() {
        let at = Instant::now();
        let timestamp = ACCEPTED_AT - 5;
        let acceptance = Some(Acceptance::new(timestamp, wall(ACCEPTED_AT), at));
        let held = Duration::from_secs(10);
        let ahead = wall(ACCEPTED_AT) + STEP + held;
        assert!(!head_age_is_fresh(age(
            acceptance,
            ahead,
            at + held,
            timestamp
        )));
        let corrected = wall(ACCEPTED_AT) + held;
        assert_eq!(age(acceptance, corrected, at + held, timestamp), 15);
    }

    #[test]
    fn a_head_accepted_while_the_clock_ran_ahead_looks_old_until_the_next_head() {
        let at = Instant::now();
        let timestamp = ACCEPTED_AT - 5;
        let ahead = Acceptance::new(timestamp, wall(ACCEPTED_AT) + STEP, at);
        let held = Duration::from_secs(10);
        let corrected = wall(ACCEPTED_AT) + held;
        assert!(!head_age_is_fresh(age(
            Some(ahead),
            corrected,
            at + held,
            timestamp
        )));
        // The next head, accepted by the corrected clock, is read from that clock.
        let next = ACCEPTED_AT + 5;
        let accepted = Acceptance::new(next, corrected, at + held);
        assert_eq!(age(Some(accepted), corrected, at + held, next), 5);
    }

    #[test]
    fn a_head_stamped_ahead_of_the_wall_clock_at_acceptance_ages_from_its_timestamp() {
        let at = Instant::now();
        // The wall clock is 30 seconds behind the head's timestamp when the
        // head is accepted, and stays behind.
        let lead = Duration::from_secs(30);
        let behind = wall(ACCEPTED_AT) - lead;
        let acceptance = Some(Acceptance::new(ACCEPTED_AT, behind, at));
        assert_eq!(age(acceptance, behind, at, ACCEPTED_AT), 0);
        // The wall clock alone would read a negative age.
        assert_eq!(age(None, behind, at, ACCEPTED_AT), -30);
        let limit = Duration::from_secs(MAX_HEAD_AGE.unsigned_abs());
        assert_eq!(
            age(acceptance, behind + limit, at + limit, ACCEPTED_AT),
            MAX_HEAD_AGE
        );
        let past = limit + Duration::from_secs(1);
        assert!(!head_age_is_fresh(age(
            acceptance,
            behind + past,
            at + past,
            ACCEPTED_AT
        )));
        // The wall clock alone would keep the head fresh 30 seconds longer.
        assert!(head_age_is_fresh(age(
            None,
            behind + past,
            at + past,
            ACCEPTED_AT
        )));
    }

    #[test]
    fn a_backward_step_followed_by_a_new_head_reads_the_new_head_from_its_acceptance() {
        let at = Instant::now();
        // The first head, accepted ten seconds after its timestamp by a correct clock.
        let first = ACCEPTED_AT - 10;
        let first_acceptance = Acceptance::new(first, wall(ACCEPTED_AT), at);
        // The clock steps back an hour; twelve seconds later the next head,
        // stamped ten seconds after the first acceptance, is accepted.
        let arrived = Duration::from_secs(12);
        let next = ACCEPTED_AT + 10;
        let stepped = |held: Duration| wall(ACCEPTED_AT) - STEP + held;
        assert_eq!(
            age(
                Some(first_acceptance),
                stepped(arrived),
                at + arrived,
                first
            ),
            22
        );
        let acceptance = Some(Acceptance::new(next, stepped(arrived), at + arrived));
        // The new head is read from its own timestamp, not from the stepped
        // clock and not from the first head's acceptance.
        assert_eq!(age(acceptance, stepped(arrived), at + arrived, next), 0);
        let limit = Duration::from_secs(MAX_HEAD_AGE.unsigned_abs());
        let held = arrived + limit;
        assert_eq!(
            age(acceptance, stepped(held), at + held, next),
            MAX_HEAD_AGE
        );
        let past = held + Duration::from_secs(1);
        assert!(!head_age_is_fresh(age(
            acceptance,
            stepped(past),
            at + past,
            next
        )));
        // Once the clock is corrected, the reading is the true age.
        let corrected = wall(ACCEPTED_AT) + past;
        assert_eq!(
            age(acceptance, corrected, at + past, next),
            head_age(ACCEPTED_AT + past.as_secs(), next)
        );
    }

    fn splitmix(state: u64) -> u64 {
        let mut z = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// One wall-clock step while Beacon is stalled, on seeded schedules. The
    /// four classes: the clock steps back or ahead, after or before the held
    /// head was accepted. The age is read every second until the head has been
    /// held past two age limits, with the clock still stepped and corrected.
    #[test]
    fn seeded_clock_step_schedules() {
        let limit = MAX_HEAD_AGE.unsigned_abs();
        // Steps beyond the age limit, up to an hour either way.
        let steps = limit + 1..=STEP.as_secs();
        // A head reaches the follower within one poll and one Beacon exchange of its slot.
        let latency_limit = (crate::follow::POLL_INTERVAL + crate::head::BEACON_DEADLINE).as_secs();
        let held_limit = 2 * limit + latency_limit;
        crate::fault_schedule::cases(4, |seed| {
            let ahead = seed % 2 == 1;
            let before_acceptance = (seed / 2) % 2 == 1;
            let mut state = seed;
            let mut draw = |range: std::ops::RangeInclusive<u64>| {
                state = splitmix(state);
                range.start() + state % (range.end() - range.start() + 1)
            };
            let step = Duration::from_secs(draw(steps.clone()));
            let latency = draw(0..=latency_limit);
            let timestamp = ACCEPTED_AT - latency;
            let stepped = |unix: u64| {
                if ahead {
                    wall(unix) + step
                } else {
                    wall(unix) - step
                }
            };
            let at = Instant::now();
            let accepted_wall = if before_acceptance {
                stepped(ACCEPTED_AT)
            } else {
                wall(ACCEPTED_AT)
            };
            let acceptance = Some(Acceptance::new(timestamp, accepted_wall, at));
            for held in 0..=held_limit {
                let now = at + Duration::from_secs(held);
                let truth = head_age(ACCEPTED_AT + held, timestamp);
                let read = age(acceptance, stepped(ACCEPTED_AT + held), now, timestamp);
                let corrected = age(acceptance, wall(ACCEPTED_AT + held), now, timestamp);
                let context = (seed, step, latency, held, truth, read, corrected);
                // No head is fresh once held past the limit, whatever the clock.
                if held > limit {
                    assert!(
                        !head_age_is_fresh(read) && !head_age_is_fresh(corrected),
                        "{context:?}"
                    );
                }
                // A head is never read younger than it was when accepted, plus the time held.
                assert!(
                    read >= truth - i64::try_from(latency).unwrap(),
                    "{context:?}"
                );
                if !before_acceptance || ahead {
                    // A clock right or ahead at acceptance never reads a head younger than it is.
                    assert!(read >= truth && corrected >= truth, "{context:?}");
                }
                if !before_acceptance {
                    // Right at acceptance: once corrected, the reading is exact.
                    assert_eq!(corrected, truth, "{context:?}");
                }
            }
            // The next head, accepted by a correct clock, is read exactly.
            let next = at + Duration::from_secs(held_limit);
            let arrived = ACCEPTED_AT + held_limit;
            let accepted = Some(Acceptance::new(arrived - latency, wall(arrived), next));
            assert_eq!(
                age(accepted, wall(arrived), next, arrived - latency),
                i64::try_from(latency).unwrap()
            );
        });
    }
}
