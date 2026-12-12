//! Authenticated PulseChain sessions and bounded wallet exchanges.

use std::{
    collections::{HashSet, VecDeque},
    convert::Infallible,
    fmt, fs,
    io::{self, Read, Write},
    net::SocketAddr,
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use k256::{PublicKey, SecretKey, elliptic_curve::sec1::ToSec1Point};
use litepulse_peers::{AdmittedSession, ConfiguredPeer, DialGuard, Order, PeerId, Probe};
use litepulse_verify::{
    consensus::Verified,
    network::Network,
    trie::{Digest, Hasher},
};
use litepulse_wire::{
    chain::Head,
    discovery::{node_id, public_key},
    messages::{Eth, Hash, Snap},
    session::{
        self, EthVersion, Exchange, MAX_OUTBOUND, NODE_TIMEOUT, RANGE_TIMEOUT, RequestTiming,
        Session, SnapExchange, TransactionPacket,
    },
};
use rand_core::{OsRng, RngCore};

use crate::{
    disk,
    head::HeadClaim,
    managed_peers,
    read::Keccak,
    request_trace::{self as trace, Event},
    schedule::{Delays, attempt_deadline, start_attempt},
    submit::AdmittedTransaction,
};

pub(crate) mod shadow;

const CLIENT_NAME: &str = concat!("LitePulse/", env!("CARGO_PKG_VERSION"));
// go-pulse p2p/dial.go:43 retains dial history for 35 s, beyond the
// inbound throttle in p2p/server.go:53.
pub(crate) const PEER_REDIAL_DELAY: Duration = Duration::from_secs(35);
// go-pulse SNAP handler softResponseLimit and maxCodeLookups. The wire
// client separately checks the negotiated 10 MiB message ceiling.
const SNAP_RESPONSE_LIMIT: u64 = 2 * 1024 * 1024;
const SNAP_CODE_LOOKUP_LIMIT: usize = 1024;
// The Go service's BroadcastTx stops after eight successful writes
// (pulselite/internal/p2pnet/node.go:1288–1302).
pub(crate) const MAX_TRANSACTION_RECIPIENTS: usize = 8;
// Incumbent pulselite/internal/p2pnet/goodpeers.go:14,67–79.
pub(crate) const MAX_REMEMBERED_PEERS: usize = 16;
/// The longest one request holds a peer slot. An exchange holds it for one reply timeout:
/// NODE_TIMEOUT (5 s) for code and trie nodes, RANGE_TIMEOUT (4 s) for account and storage
/// ranges, headers, bodies and receipts. A transaction write gets the same
/// ([`TRANSACTION_WRITE_TIMEOUT`]); idle maintenance gets its share of the status pass budget
/// (status.rs STATUS_POLL_BUDGET, 4 s). The service's pool is managed: sessions open outside the
/// slots, so no dial holds one. Every other request gives way to a waiting head fetch, so it
/// takes the first slot released: it waits at most this long.
pub(crate) const SLOT_HOLD: Duration = NODE_TIMEOUT;
const _: () = assert!(RANGE_TIMEOUT.as_millis() <= SLOT_HOLD.as_millis());
/// A transaction write holds its session's slot as an exchange does, so it gets no longer than
/// the longest exchange; a peer that cannot take it in that time is not reading, and the write
/// ends its session.
const TRANSACTION_WRITE_TIMEOUT: Duration = SLOT_HOLD;
// An enode has 64 uncompressed coordinate bytes in hex, an IP socket
// address, and optionally the 16-bit discovery port. Bound even an IPv6
// address with a numeric interface index, embedded IPv4 and a CRLF ending.
const MAX_REMEMBERED_LINE: usize = "enode://".len()
    + 2 * (2 * size_of::<Hash>())
    + "@".len()
    + "[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255%4294967295]:65535".len()
    + "?discport=65535\r\n".len();
const MAX_REMEMBERED_BYTES: usize = MAX_REMEMBERED_PEERS * MAX_REMEMBERED_LINE;

// SEC1 scalar encoded as two hexadecimal digits per byte.
const NODE_KEY_BYTES: u64 = 2 * size_of::<Hash>() as u64;

#[derive(Debug)]
pub enum ConfigError {
    Io(io::Error),
    Disk(disk::Error),
    InvalidPeer(usize),
    NoPeers,
    TooManyPeers,
    InvalidKey,
    Random(rand_core::Error),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Disk(error) => error.fmt(f),
            Self::InvalidPeer(line) => write!(f, "invalid enode on peer list line {line}"),
            Self::NoPeers => f.write_str("no configured peers"),
            Self::TooManyPeers => write!(f, "peer list exceeds {MAX_OUTBOUND} node identities"),
            Self::InvalidKey => f.write_str("invalid secp256k1 node key"),
            Self::Random(error) => write!(f, "could not generate node key: {error}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<io::Error> for ConfigError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<disk::Error> for ConfigError {
    fn from(error: disk::Error) -> Self {
        Self::Disk(error)
    }
}

#[derive(Debug)]
pub enum PoolError<E> {
    NoHead,
    Closed,
    /// No peer slot could take the request, and none was held by another
    /// exchange: every slot lacks a session or waits to redial.
    Busy,
    /// No peer slot could take the request because another exchange holds
    /// it. A held slot has a session that is answering a request now.
    InUse,
    NoServingPeers,
    Poisoned,
    InvalidRequest,
    InvalidSnap(SnapRefusal),
    Persistence(PersistenceError),
    Deadline(Vec<Attempt<E>>),
    Exhausted(Vec<Attempt<E>>),
}

impl<E> PoolError<E> {
    pub(crate) fn trace_reason(&self) -> &'static str {
        match self {
            Self::NoHead => "no_head",
            Self::Closed => "pool_closed",
            Self::Busy => "no_eligible_peer",
            Self::InUse => "in_use",
            Self::NoServingPeers => "no_serving_peers",
            Self::Poisoned => "pool_unavailable",
            Self::InvalidRequest => "invalid_request",
            Self::InvalidSnap(_) => "invalid_snap_wave",
            Self::Persistence(_) => "peer_persistence",
            Self::Deadline(_) => "peer_deadline",
            Self::Exhausted(_) => "peer_exhausted",
        }
    }
}

impl<E> fmt::Display for PoolError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHead => f.write_str("no consensus head for the peer handshake"),
            Self::Closed => f.write_str("peer pool closed"),
            Self::Busy => f.write_str("no eligible idle peer slots"),
            Self::InUse => f.write_str("every serving peer is answering another request"),
            Self::NoServingPeers => f.write_str("no verified serving peers"),
            Self::Poisoned => f.write_str("peer pool state unavailable"),
            Self::InvalidRequest => f.write_str("unsupported ETH request"),
            Self::InvalidSnap(SnapRefusal::StrictPrivacy) => {
                f.write_str("strict privacy refuses uncovered state reads")
            }
            Self::InvalidSnap(reason) => write!(f, "invalid SNAP wave: {reason:?}"),
            Self::Persistence(error) => error.fmt(f),
            Self::Deadline(attempts) => {
                write!(f, "peer deadline elapsed after {} attempts", attempts.len())
            }
            Self::Exhausted(attempts) => write!(
                f,
                "no verified peer answer after {} attempts",
                attempts.len()
            ),
        }
    }
}

impl<E: fmt::Debug> std::error::Error for PoolError<E> {}

#[derive(Debug)]
pub enum PersistenceError {
    Io(io::Error),
    Disk(disk::Error),
    LockUnavailable,
}

impl fmt::Display for PersistenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "remembered peers: {error}"),
            Self::Disk(error) => error.fmt(f),
            Self::LockUnavailable => f.write_str("remembered peers unavailable"),
        }
    }
}

impl std::error::Error for PersistenceError {}

/// Why no peer took a complete Transactions frame.
#[derive(Debug)]
pub enum BroadcastError {
    /// The service is shutting down.
    Closed,
    /// The request budget ended before any complete write.
    Deadline,
    /// The peer pool's state could not be read.
    Unavailable,
    /// No peer session was open.
    NoPeers,
    /// Every open session was serving another exchange.
    Busy,
    /// Every attempted write failed; those sessions were retired.
    WriteFailed,
    /// The transaction does not fit one ETH Transactions message.
    Packet(session::Error),
}

impl fmt::Display for BroadcastError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("peer pool closed"),
            Self::Deadline => f.write_str("transaction broadcast deadline elapsed"),
            Self::Unavailable => f.write_str("peer pool state unavailable"),
            // The Go service's wording (pulselite/cmd/pulselite/main.go).
            Self::NoPeers => f.write_str("no p2p peers to broadcast to"),
            Self::Busy => f.write_str("every p2p peer is busy; transaction not sent"),
            Self::WriteFailed => f.write_str("transaction write failed on every p2p peer"),
            Self::Packet(error) => write!(f, "transaction does not fit one ETH message: {error}"),
        }
    }
}

impl std::error::Error for BroadcastError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Packet(error) => Some(error),
            _ => None,
        }
    }
}

/// What one peer did with the transaction frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Delivery {
    /// The complete frame was written.
    Written,
    /// Another exchange held the session.
    Busy,
    /// The session ended before the write.
    Gone,
    /// The write failed and the session was retired.
    Failed,
}

impl From<io::Error> for PersistenceError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<disk::Error> for PersistenceError {
    fn from(error: disk::Error) -> Self {
        Self::Disk(error)
    }
}

pub struct Attempt<E> {
    pub endpoint: SocketAddr,
    pub peer_id: PeerId,
    pub failure: AttemptError<E>,
}

impl<E: fmt::Debug> fmt::Debug for Attempt<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Pool errors can reach service logs through a boxed error's Debug formatter.
        f.debug_struct("Attempt")
            .field("peer_id", &hex::encode(self.peer_id))
            .field("failure", &self.failure)
            .finish()
    }
}

#[derive(Debug)]
pub enum AttemptError<E> {
    Wire(session::Error),
    Empty,
    MissingReply(u64),
    Invalid(E),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapRefusal {
    StrictPrivacy,
    Empty,
    UnsupportedRequest(u64),
    DuplicateId(u64),
    NotSingleKey(u64),
    CodeLookupLimit(u64),
    ResponseBudget(u64),
}

/// Request-scoped ETH and SNAP telemetry, including failed attempts. A wave
/// starts when an authenticated session attempts an exchange. Message and
/// byte counts cover fully observed frames, including replies later refused by validation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WaveCounts {
    pub waves: usize,
    pub messages_sent: usize,
    pub messages_completed: usize,
    /// RLPx frame bytes, including framing, padding and tags.
    pub bytes_sent: usize,
    pub bytes_received: usize,
    /// Uncompressed RLP payload bytes, comparable with the incumbent trace.
    pub payload_bytes_sent: usize,
    pub payload_bytes_received: usize,
}

impl WaveCounts {
    fn record_wave(&mut self, entries: &[SnapExchange<'_>]) {
        self.record_attempt(
            entries
                .iter()
                .map(|entry| (&entry.timing, entry.response.is_some())),
        );
    }

    fn record_attempt<'a>(
        &mut self,
        messages: impl IntoIterator<Item = (&'a RequestTiming, bool)>,
    ) {
        self.waves = self.waves.saturating_add(1);
        for (timing, completed) in messages {
            if let Some(sent) = timing.sent {
                self.messages_sent = self.messages_sent.saturating_add(1);
                self.bytes_sent = self.bytes_sent.saturating_add(sent.wire);
                self.payload_bytes_sent = self.payload_bytes_sent.saturating_add(sent.raw);
            }
            if let Some(received) = timing.received {
                self.bytes_received = self.bytes_received.saturating_add(received.wire);
                self.payload_bytes_received =
                    self.payload_bytes_received.saturating_add(received.raw);
            }
            if completed {
                self.messages_completed = self.messages_completed.saturating_add(1);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PeerStatus {
    pub configured: usize,
    pub eth: usize,
    pub snap: usize,
    pub closed: bool,
}

#[derive(Clone)]
struct Enode {
    endpoint: SocketAddr,
    key: PublicKey,
}

#[derive(Default)]
struct Slot {
    session: Option<Session>,
    redial_at: Option<Instant>,
    eth_delays: Delays,
    snap_delays: Delays,
}

impl Slot {
    fn can_exchange(&self, now: Instant) -> bool {
        self.redial_at.is_none_or(|at| now >= at)
    }

    fn defer_redial(&mut self, now: Instant) {
        self.redial_at = Some(now + PEER_REDIAL_DELAY);
    }
}

/// Counts the releases of held peer slots, the admitted peers and the shutdown, so that a
/// request that found every serving slot held can wait for a change instead of refusing at once,
/// and keeps the requests that wait, in their order.
///
/// The slot scan of an exchange runs under `state` and takes no slot for longer than the scan,
/// so one scan never sees another scan's brief lock as a held slot. Every other holder releases
/// through [`SlotGuard`], which counts after the unlock. A scan that found a slot held has read a
/// count that precedes that slot's release, so the wait cannot miss it.
///
/// Order: a waiting head fetch ([`Requester::Follower`]) goes first; waiting callers' requests
/// take released slots in the order they first waited; background work gives way to any waiter.
#[derive(Default)]
struct Releases {
    state: Mutex<Released>,
    changed: Condvar,
    trace: AtomicBool,
}

#[derive(Default)]
struct Released {
    count: u64,
    notices: VecDeque<Notice>,
    /// The tickets of callers' requests that wait, in the order they first waited. Each request
    /// joins at its first refusal and leaves when it takes a slot or returns, so the queue never
    /// holds more than the requests in progress.
    callers: VecDeque<u64>,
    next_ticket: u64,
    /// Head fetches that wait for a slot. The follower runs one at a time.
    followers: usize,
}

impl Released {
    /// Whether REQUESTER, holding TICKET if it already waits, may take a free slot now.
    fn may_take(&self, requester: Requester, ticket: Option<u64>) -> bool {
        match requester {
            Requester::Follower => true,
            // A caller that does not wait yet goes behind every caller that does.
            Requester::Caller => {
                self.followers == 0
                    && match ticket {
                        Some(ticket) => self.callers.front() == Some(&ticket),
                        None => self.callers.is_empty(),
                    }
            }
            Requester::Background => self.followers == 0 && self.callers.is_empty(),
        }
    }
}

#[derive(Clone, Copy)]
struct Notice {
    at: Instant,
    generation: u64,
    change: &'static str,
    peer: Option<PeerId>,
}

impl Releases {
    fn notice_time(&self) -> Option<Instant> {
        self.trace.load(Ordering::Relaxed).then(Instant::now)
    }

    fn advance(
        state: &mut Released,
        at: Option<Instant>,
        change: &'static str,
        peer: impl FnOnce() -> Option<PeerId>,
    ) -> Option<Notice> {
        state.count = state.count.wrapping_add(1);
        let at = at?;
        // Retain at most one record's event budget of recent notifications.
        // A waiter that missed an older generation drops its incomplete record.
        const NOTICES: usize = trace::EVENT_BYTES / size_of::<Notice>();
        if state.notices.len() == NOTICES {
            state.notices.pop_front();
        }
        if state.notices.len() == state.notices.capacity() {
            let capacity = state.notices.capacity().saturating_mul(2).clamp(1, NOTICES);
            if state
                .notices
                .try_reserve_exact(capacity - state.notices.len())
                .is_err()
            {
                state.notices.clear();
                trace::lose();
                return None;
            }
        }
        let notice = Notice {
            at,
            generation: state.count,
            change,
            peer: peer(),
        };
        state.notices.push_back(notice);
        Some(notice)
    }

    fn announce_change(&self, change: &'static str, peer: impl FnOnce() -> Option<PeerId>) {
        // A slot has been unlocked when its guard calls here. Take its
        // timestamp before contending for the notification lock.
        let at = self.notice_time();
        let notice = self
            .state
            .lock()
            .ok()
            .and_then(|mut state| Self::advance(&mut state, at, change, peer));
        self.changed.notify_all();
        if let (
            "slot_release",
            Some(Notice {
                peer: Some(peer),
                at,
                ..
            }),
        ) = (change, notice)
        {
            trace::event(|origin| Event::SlotRelease {
                peer,
                at_ns: trace::ns(origin, at),
            });
        }
    }

    #[cfg(test)]
    fn announce(&self) {
        self.announce_change("test", || None);
    }

    /// Waits until the count differs from SEEN, for at most TIMEOUT. False when it did not.
    fn wait<E>(&self, seen: u64, timeout: Duration) -> Result<bool, PoolError<E>> {
        let started = trace::active().then(Instant::now);
        let state = self.state.lock().map_err(|_| PoolError::Poisoned)?;
        let (state, _) = self
            .changed
            .wait_timeout_while(state, timeout, |state| state.count == seen)
            .map_err(|_| PoolError::Poisoned)?;
        let changed = state.count != seen;
        if let Some(started) = started {
            let finished = Instant::now();
            trace::event(|origin| Event::Wait {
                started_ns: trace::ns(origin, started),
                finished_ns: trace::ns(origin, finished),
                budget_ns: trace::duration_ns(timeout),
                seen,
                observed: changed.then_some(state.count),
                outcome: if changed { "notified" } else { "expired" },
            });
            let count = state.count.wrapping_sub(seen);
            if count > state.notices.len() as u64 {
                trace::lose();
            } else {
                for notice in state
                    .notices
                    .iter()
                    .skip(state.notices.len() - count as usize)
                {
                    trace::event(|origin| Event::Notification {
                        generation: notice.generation,
                        at_ns: trace::ns(origin, notice.at),
                        change: notice.change,
                        peer: notice.peer,
                    });
                }
            }
        }
        Ok(changed)
    }

    /// Enter REQUESTER in the order of waiting requests, under the state lock STATE. Background
    /// work does not wait.
    fn enter<'a>(&'a self, state: &mut Released, requester: Requester) -> Option<Waiting<'a>> {
        let place = match requester {
            Requester::Caller => {
                let ticket = state.next_ticket;
                state.next_ticket = state.next_ticket.wrapping_add(1);
                state.callers.push_back(ticket);
                Place::Caller(ticket)
            }
            Requester::Follower => {
                // At most one per thread in an exchange, so the count cannot overflow.
                state.followers = state.followers.saturating_add(1);
                Place::Follower
            }
            Requester::Background => return None,
        };
        Some(Waiting {
            releases: self,
            place,
        })
    }
}

#[derive(Clone, Copy)]
enum Place {
    Caller(u64),
    Follower,
}

/// A request in the order of waiting requests, from its first refusal until it takes a slot or
/// returns.
struct Waiting<'a> {
    releases: &'a Releases,
    place: Place,
}

impl Waiting<'_> {
    fn ticket(&self) -> Option<u64> {
        match self.place {
            Place::Caller(ticket) => Some(ticket),
            Place::Follower => None,
        }
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        // The request must leave even after a panic elsewhere, or no one behind it would run.
        let mut state = self
            .releases
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match self.place {
            Place::Caller(ticket) => state.callers.retain(|waiting| *waiting != ticket),
            Place::Follower => state.followers = state.followers.saturating_sub(1),
        }
        // The next request in order may take a free slot now.
        Releases::advance(
            &mut state,
            self.releases.notice_time(),
            "queue_advance",
            || None,
        );
        drop(state);
        self.releases.changed.notify_all();
    }
}

/// A peer slot held beyond a scan. The fields drop in declaration order, so the slot is unlocked
/// before its release is counted: a waiter woken by the count finds the slot free.
struct SlotGuard<'a> {
    slot: MutexGuard<'a, Slot>,
    _release: Announce<'a>,
}

struct Announce<'a>(&'a Releases, &'a Peer);

impl Drop for Announce<'_> {
    fn drop(&mut self) {
        self.0.announce_change("slot_release", || Some(self.1.id()));
    }
}

impl Deref for SlotGuard<'_> {
    type Target = Slot;

    fn deref(&self) -> &Slot {
        &self.slot
    }
}

impl DerefMut for SlotGuard<'_> {
    fn deref_mut(&mut self) -> &mut Slot {
        &mut self.slot
    }
}

/// Who waits for a peer request's answer. It decides what the request does when every serving
/// peer is answering another request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Requester {
    /// A caller waits on the answer: an RPC read of state, of a block's transactions, receipts
    /// or logs, a call's state, or a transaction's sender check. The request waits for a release
    /// while more than one reply timeout is left before its deadline, then refuses as in use.
    /// Waiting callers take released slots in the order they first waited, after a waiting head
    /// fetch.
    Caller,
    /// The head follower's fetch of the header the consensus client names as head. Every answer
    /// at `latest` depends on it, so it waits as a caller does, within its own pass budget, and
    /// takes the first slot released ahead of every waiting caller. Its wait is therefore at most
    /// one slot hold in progress (`SLOT_HOLD`, 5 s).
    Follower,
    /// No caller waits on it, or the caller can be answered without it: the follower's backfill
    /// of older headers, the history prefetch, the state probe, the engine API's body lookups
    /// and the body of a block read without full transactions. The request refuses as in use at
    /// once when every serving slot is held, and while any request waits, so it never takes a
    /// peer a waiting request needs.
    Background,
}

impl Requester {
    fn label(self) -> &'static str {
        match self {
            Self::Caller => "caller",
            Self::Follower => "follower",
            Self::Background => "background",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Protocol {
    Eth,
    Snap { timeout: Duration },
}

impl Protocol {
    fn label(self) -> &'static str {
        match self {
            Self::Eth => "eth",
            Self::Snap { .. } => "snap",
        }
    }

    fn score(self, slot: &Slot) -> ((bool, Duration), (bool, Duration)) {
        let eth = slot.eth_delays.preference();
        match self {
            Self::Eth => (eth, eth),
            // An ETH sample breaks ties until this connection verifies a wave.
            Self::Snap { .. } => (slot.snap_delays.preference(), eth),
        }
    }

    fn delays(self, slot: &mut Slot) -> (&mut Delays, Duration) {
        match self {
            Self::Eth => (&mut slot.eth_delays, self.reply_timeout()),
            Self::Snap { .. } => (&mut slot.snap_delays, self.reply_timeout()),
        }
    }

    /// The longest an honest peer may take to answer one exchange.
    fn reply_timeout(self) -> Duration {
        match self {
            Self::Eth => RANGE_TIMEOUT,
            Self::Snap { timeout } => timeout,
        }
    }
}

struct Peer {
    address: Enode,
    slot: Mutex<Slot>,
    connected: AtomicBool,
}

impl Peer {
    fn take_session(&self, slot: &mut Slot) -> Option<Session> {
        self.connected.store(false, Ordering::Relaxed);
        slot.eth_delays = Delays::default();
        slot.snap_delays = Delays::default();
        slot.session.take()
    }

    fn defer_redial(&self, slot: &mut Slot, event: &str, detail: fmt::Arguments<'_>) {
        let at = unix_millis();
        slot.defer_redial(Instant::now());
        self.observe(event, at, detail);
    }

    fn id(&self) -> PeerId {
        node_id(&self.address.key)
    }

    fn observe(&self, event: &str, at: u128, detail: fmt::Arguments<'_>) {
        let id = hex::encode(self.id());
        let _ = writeln!(
            io::stderr().lock(),
            "LitePulse peer event={event} peer_id={id} unix_ms={at} {detail}"
        );
    }
}

fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_millis())
}

#[derive(Default)]
struct Control {
    head: Option<Head>,
    probe: Option<Probe>,
    shutdown: Option<Instant>,
}

/// Peers remembered for one network never seed another: the default
/// network keeps the original location and every other network has its own
/// directory. The node key identifies this node on every network.
fn remembered_path(datadir: &Path, network: Network) -> PathBuf {
    let p2p = datadir.join("p2p");
    let directory = if network == Network::DEFAULT {
        p2p
    } else {
        p2p.join(network.params().name)
    };
    directory.join("verified-peers.txt")
}

/// Each admitted node identity owns one session slot. Independent callers
/// can use independent peers, with a busy slot skipped without a lock wait.
#[cfg(test)]
type FixtureSnap = Box<dyn Fn(&mut [SnapExchange<'_>], Head, Instant) + Send + Sync>;

pub struct PeerPool {
    // Only library callers that select the fixed dial-on-demand constructor
    // have a key here. Managed service sockets enter through admit_managed.
    secret: Option<SecretKey>,
    cover_seed: Option<[u8; 32]>,
    peers: RwLock<Vec<Arc<Peer>>>,
    control: RwLock<Control>,
    bootstrapped: AtomicBool,
    remembered: Option<RememberedPeers>,
    releases: Releases,
    verified: Mutex<Option<VerifiedRead>>,
    #[cfg(test)]
    fixture_snap: Option<FixtureSnap>,
}

/// A caller's state read that a peer answered during the read and that the reader verified
/// against the state root of BLOCK. Readiness counts it as a state check (status.rs).
#[derive(Clone, Copy, Debug)]
pub(crate) struct VerifiedRead {
    pub(crate) block: u64,
    pub(crate) hash: Digest,
    /// Unix seconds when the read returned.
    pub(crate) at: u64,
    pub(crate) completed: Instant,
    pub(crate) latency: Duration,
}

impl PeerPool {
    pub fn new(
        peers_file: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> Result<Self, ConfigError> {
        Self::with_remembered(peers_file, key_path, None)
    }

    /// A missing remembered list is an empty list. Fixed addresses take
    /// precedence when the same identity appears in both lists.
    pub fn with_remembered(
        peers_file: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
        remembered: Option<&Path>,
    ) -> Result<Self, ConfigError> {
        Self::open(peers_file.as_ref(), key_path.as_ref(), remembered, None)
    }

    /// Use the guard for both persistent artifacts and their staging files.
    pub fn with_disk_guard(
        peers_file: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
        remembered: Option<&Path>,
        guard: Arc<disk::DiskGuard>,
    ) -> Result<Self, ConfigError> {
        Self::open(
            peers_file.as_ref(),
            key_path.as_ref(),
            remembered,
            Some(guard),
        )
    }

    fn open(
        peers_file: &Path,
        key_path: &Path,
        remembered: Option<&Path>,
        guard: Option<Arc<disk::DiskGuard>>,
    ) -> Result<Self, ConfigError> {
        if let Some(guard) = guard.as_ref() {
            guard.check()?;
            guard.owns(key_path)?;
            if let Some(path) = remembered {
                guard.owns(path)?;
            }
        }
        let fixed = fs::read_to_string(peers_file)?;
        let remembered = remembered
            .map(|path| RememberedPeers::load(path, guard.clone()))
            .transpose()?;
        let mut ids = HashSet::new();
        let mut peers = Vec::new();
        read_peers(&fixed, &mut ids, &mut peers)?;
        if let Some(book) = remembered.as_ref() {
            let state = book
                .state
                .lock()
                .map_err(|_| io::Error::other("remembered peers unavailable"))?;
            for address in &state.nodes {
                if peers.len() == MAX_OUTBOUND {
                    break;
                }
                add_peer(address.clone(), &mut ids, &mut peers)?;
            }
        }
        if peers.is_empty() {
            return Err(ConfigError::NoPeers);
        }
        Ok(Self {
            cover_seed: None,
            secret: Some(load_key_with_guard(key_path, guard.as_deref())?),
            peers: RwLock::new(peers.into_iter().map(Arc::new).collect()),
            control: RwLock::default(),
            bootstrapped: AtomicBool::new(false),
            remembered,
            releases: Releases::default(),
            verified: Mutex::default(),
            #[cfg(test)]
            fixture_snap: None,
        })
    }

    pub fn managed(
        fixed: Option<&Path>,
        datadir: PathBuf,
        discovery: bool,
        disk: Arc<disk::DiskGuard>,
    ) -> Result<(Self, managed_peers::Config), ConfigError> {
        Self::managed_with_policy(
            fixed,
            datadir,
            discovery,
            disk,
            crate::privacy::Policy::default(),
        )
    }

    pub fn managed_with_policy(
        fixed: Option<&Path>,
        datadir: PathBuf,
        discovery: bool,
        disk: Arc<disk::DiskGuard>,
        policy: crate::privacy::Policy,
    ) -> Result<(Self, managed_peers::Config), ConfigError> {
        let discovery = discovery && !policy.protected();
        let mut roster = Vec::new();
        if let Some(path) = fixed {
            let mut text = String::new();
            // The fixed roster has the same maximum record count and enode
            // width as the persisted roster. The extra byte detects overflow.
            fs::File::open(path)?
                .take((MAX_REMEMBERED_BYTES + 1) as u64)
                .read_to_string(&mut text)?;
            if text.len() > MAX_REMEMBERED_BYTES {
                return Err(ConfigError::TooManyPeers);
            }
            let mut addresses = Vec::new();
            read_peers(&text, &mut HashSet::new(), &mut addresses)?;
            if addresses.is_empty() {
                return Err(ConfigError::NoPeers);
            }
            roster.extend(
                addresses
                    .into_iter()
                    .map(|peer| ConfiguredPeer::new(peer.address.endpoint, peer.address.key)),
            );
        } else if !discovery {
            return Err(ConfigError::NoPeers);
        }
        let key_path = datadir.join("nodekey");
        let remembered = remembered_path(&datadir, Network::selected());
        disk.check()?;
        disk.owns(&key_path)?;
        disk.owns(&remembered)?;
        let (key, dial_guard) = if policy.protected() {
            (Arc::new(generate_key()?), None)
        } else {
            (
                Arc::new(load_key_with_guard(&key_path, Some(&disk))?),
                std::env::var_os("LITEPULSE_DIAL_JOURNAL")
                    .map(DialGuard::open)
                    .transpose()?,
            )
        };
        let cover_seed = if policy.strict() {
            let mut seed = [0; 32];
            OsRng
                .try_fill_bytes(&mut seed)
                .map_err(ConfigError::Random)?;
            Some(seed)
        } else {
            None
        };
        let default = managed_peers::DEFAULT_POLICY;
        let (order, adaptive) = match std::env::var("LITEPULSE_PEER_POLICY") {
            Err(std::env::VarError::NotPresent) => default,
            Ok(value) if value == "signed" => (default.0, false),
            Ok(value) if value == "fork" => (Order::CompatibleFork, false),
            Ok(value) if value == "adaptive" => default,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected signed, fork or adaptive peer policy",
                )
                .into());
            }
        };
        Ok((
            Self {
                secret: None,
                cover_seed,
                peers: RwLock::new(Vec::with_capacity(MAX_OUTBOUND)),
                control: RwLock::default(),
                bootstrapped: AtomicBool::new(false),
                remembered: None,
                releases: Releases::default(),
                verified: Mutex::default(),
                #[cfg(test)]
                fixture_snap: None,
            },
            managed_peers::Config {
                proxy: policy.proxy(),
                fixed: roster,
                key,
                remembered,
                disk,
                discovery,
                order,
                adaptive,
                dial_guard,
            },
        ))
    }

    pub(crate) fn cover_seed(&self) -> Option<&[u8; 32]> {
        self.cover_seed.as_ref()
    }

    pub(crate) fn is_managed(&self) -> bool {
        self.secret.is_none()
    }

    pub(crate) fn set_head_claim(&self, claim: &HeadClaim) -> Result<(), PoolError<Infallible>> {
        let mut control = self.control.write().map_err(|_| PoolError::Poisoned)?;
        if control.shutdown.is_some() {
            return Err(PoolError::Closed);
        }
        let head = claim.wire_head();
        control.head = Some(head);
        if self.is_managed() {
            control.probe = Some(Probe {
                head,
                root: claim.state_root(),
                key: Keccak.hash(&crate::status::STATE_PROBE_ACCOUNT),
            });
        }
        Ok(())
    }

    pub(crate) fn managed_probe(&self) -> Option<Probe> {
        let control = self.control.read().ok()?;
        control
            .shutdown
            .is_none()
            .then_some(control.probe)
            .flatten()
    }

    pub(crate) fn managed_connected(&self, id: PeerId) -> bool {
        self.peers.read().is_ok_and(|peers| {
            peers.iter().any(|peer| {
                peer.connected.load(Ordering::Relaxed) && node_id(&peer.address.key) == id
            })
        })
    }

    pub(crate) fn admit_managed(
        &self,
        admitted: AdmittedSession,
    ) -> Result<(), PoolError<Infallible>> {
        let control = self.control.read().map_err(|_| PoolError::Poisoned)?;
        control.head()?;
        if !self.is_managed() {
            return Err(PoolError::InvalidRequest);
        }
        let mut peers = self.peers.write().map_err(|_| PoolError::Poisoned)?;
        peers.retain(|peer| peer.connected.load(Ordering::Relaxed));
        let neighbor = admitted.peer();
        let id = neighbor.node_id();
        if peers.iter().any(|peer| node_id(&peer.address.key) == id) || peers.len() == MAX_OUTBOUND
        {
            return Err(PoolError::Busy);
        }
        let address = Enode {
            endpoint: admitted.endpoint(),
            key: neighbor.key,
        };
        let session = admitted.into_session();
        peers.push(Arc::new(Peer {
            address,
            slot: Mutex::new(Slot {
                session: Some(session),
                ..Slot::default()
            }),
            connected: AtomicBool::new(true),
        }));
        drop((peers, control));
        // A new serving slot, for a read waiting on held ones.
        self.releases.announce_change("admission", || Some(id));
        Ok(())
    }

    pub fn enable_request_trace(&self) {
        self.releases.trace.store(true, Ordering::Relaxed);
    }

    fn slots<E>(&self) -> Result<Vec<Arc<Peer>>, PoolError<E>> {
        Ok(self.peers.read().map_err(|_| PoolError::Poisoned)?.clone())
    }

    /// Every slot held beyond an exchange's scan is locked through here, so that its release is
    /// counted.
    fn try_slot<'a>(&'a self, peer: &'a Peer) -> Result<SlotGuard<'a>, TryLockError<()>> {
        match peer.slot.try_lock() {
            Ok(slot) => Ok(SlotGuard {
                slot,
                _release: Announce(&self.releases, peer),
            }),
            Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
            Err(TryLockError::Poisoned(_)) => Err(TryLockError::Poisoned(PoisonError::new(()))),
        }
    }

    /// The beacon-named metadata seeds ETH Status on future dials.
    /// An upper charge for occupied session backing and the peer indexes.
    pub fn retention_usage(&self) -> Option<crate::retention::Usage> {
        // snap 1.1.2 compress.rs allocates at most MAX_TABLE_SIZE = 2^14
        // u16s in Encoder.big. The small table is inline in the Peer slot.
        const SNAPPY_TABLE_BYTES: usize = (1 << 14) * size_of::<u16>();
        // Session's optional socket counter has two AtomicU64 fields.
        let per_session = SNAPPY_TABLE_BYTES
            + crate::retention::shared_bytes::<[std::sync::atomic::AtomicU64; 2]>();
        let peers = self.peers.read().ok()?;
        let capacity = if self.is_managed() {
            MAX_OUTBOUND
        } else {
            peers.len()
        };
        let index = peers.capacity() * size_of::<Arc<Peer>>();
        let owner = crate::retention::shared_bytes::<Peer>();
        let (remembered, remembered_cap) = if let Some(book) = &self.remembered {
            // Restoring grows up to MAX_REMEMBERED_PEERS. Recording clones that
            // vector, appends at most one entry, then truncates to the limit.
            let cap = 2 * MAX_REMEMBERED_PEERS * size_of::<Enode>();
            let bytes = book
                .state
                .lock()
                .map_or(cap, |state| state.nodes.capacity() * size_of::<Enode>());
            (
                bytes.checked_add(book.path.capacity())?,
                cap.checked_add(book.path.capacity())?,
            )
        } else {
            (0, 0)
        };
        let active = peers
            .iter()
            .filter(|peer| peer.connected.load(Ordering::Relaxed))
            .count();
        Some(crate::retention::Usage {
            bytes: index
                .checked_add(peers.len() * owner)?
                .checked_add(remembered)?
                .checked_add(active * per_session)?,
            cap: index
                .checked_add(capacity * owner)?
                .checked_add(remembered_cap)?
                .checked_add(capacity * per_session)?,
        })
    }

    pub fn set_head(&self, head: Head) -> Result<(), PoolError<Infallible>> {
        let mut control = self.control.write().map_err(|_| PoolError::Poisoned)?;
        if control.shutdown.is_some() {
            return Err(PoolError::Closed);
        }
        control.head = Some(head);
        Ok(())
    }

    /// Keep the verified read at the highest block: a read at an older block, such as one a
    /// caller names by number, never replaces a newer one.
    pub(crate) fn note_verified_read(&self, read: VerifiedRead) {
        if let Ok(mut last) = self.verified.lock()
            && last.is_none_or(|last| read.block >= last.block)
        {
            *last = Some(read);
        }
    }

    pub(crate) fn last_verified_read(&self) -> Option<VerifiedRead> {
        self.verified.lock().ok().and_then(|read| *read)
    }

    pub fn status(&self) -> Result<PeerStatus, PoolError<Infallible>> {
        let control = self.control.read().map_err(|_| PoolError::Poisoned)?;
        let peers = self.peers.read().map_err(|_| PoolError::Poisoned)?;
        let connected = peers
            .iter()
            .filter(|peer| peer.connected.load(Ordering::Relaxed))
            .count();
        Ok(PeerStatus {
            configured: peers.len(),
            eth: connected,
            snap: connected,
            closed: control.shutdown.is_some(),
        })
    }

    /// Drain queued frames on idle sessions and answer base protocol messages.
    /// Each slot gets a share of the pass deadline so a partial frame on one
    /// connection leaves time for the other sessions.
    pub fn poll_idle(&self, deadline: Instant) -> Result<(), PoolError<Infallible>> {
        let peers = self.slots()?;
        let count = u32::try_from(peers.len()).map_err(|_| PoolError::InvalidRequest)?;
        for (peer, remaining) in peers.iter().zip((1..=count).rev()) {
            if Instant::now() >= deadline {
                break;
            }
            let control = self.control.read().map_err(|_| PoolError::Poisoned)?;
            if control.shutdown.is_some() {
                return Err(PoolError::Closed);
            }
            let mut slot = match self.try_slot(peer) {
                Ok(slot) => slot,
                Err(TryLockError::WouldBlock) => continue,
                Err(TryLockError::Poisoned(_)) => return Err(PoolError::Poisoned),
            };
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if !slot.can_exchange(now) {
                continue;
            }
            let Some(session) = slot.session.as_mut() else {
                continue;
            };
            drop(control);
            let until = attempt_deadline(now, deadline, remaining);
            let drained = loop {
                match session.poll_peer_if_ready(until) {
                    Ok(true) => {}
                    result => break result,
                }
            };
            if let Err(error) = drained {
                drop(peer.take_session(&mut slot));
                peer.defer_redial(
                    &mut slot,
                    "end",
                    format_args!("reason=idle_poll error={error:?}"),
                );
            }
            let control = self.control.read().map_err(|_| PoolError::Poisoned)?;
            if let Some(shutdown) = control.shutdown {
                drop(control);
                close(peer, &mut slot, shutdown);
                return Err(PoolError::Closed);
            }
            // Release the slot before handing shutdown the control lock.
            drop(slot);
        }
        Ok(())
    }

    /// Publish an admitted transaction to connected, idle ETH sessions.
    /// The returned count is the number of complete frame writes.
    pub(crate) fn broadcast(
        &self,
        transaction: &AdmittedTransaction<'_>,
        deadline: Instant,
    ) -> Result<usize, BroadcastError> {
        trace::event(|origin| Event::ExchangeStart {
            operation: "relay",
            messages: 1,
            deadline_ns: trace::ns(origin, deadline),
        });
        let result = self.broadcast_inner(transaction, deadline);
        trace::event(|_| Event::ExchangeEnd {
            outcome: match &result {
                Ok(_) => "accepted",
                Err(BroadcastError::Closed) => "pool_closed",
                Err(BroadcastError::Deadline) => "deadline",
                Err(BroadcastError::Unavailable) => "pool_unavailable",
                Err(BroadcastError::NoPeers) => "no_peers",
                Err(BroadcastError::Busy) => "in_use",
                Err(BroadcastError::WriteFailed) => "write_failed",
                Err(BroadcastError::Packet(_)) => "bad_packet",
            },
        });
        result
    }

    fn broadcast_inner(
        &self,
        transaction: &AdmittedTransaction<'_>,
        deadline: Instant,
    ) -> Result<usize, BroadcastError> {
        let open = self
            .control
            .read()
            .map_err(|_| BroadcastError::Unavailable)?;
        if open.shutdown.is_some() {
            return Err(BroadcastError::Closed);
        }
        let scanned_at = Instant::now();
        if scanned_at >= deadline {
            return Err(BroadcastError::Deadline);
        }
        let packet =
            TransactionPacket::from_envelope(transaction.raw()).map_err(BroadcastError::Packet)?;
        let peers = self
            .slots::<Infallible>()
            .map_err(|_| BroadcastError::Unavailable)?;
        // Idle sessions go first, fastest first. A slot held by another
        // exchange is offered last: it may be free by the time it is reached.
        let mut idle = Vec::with_capacity(peers.len());
        let mut held = Vec::new();
        for peer in &peers {
            match self.try_slot(peer) {
                Ok(slot) if slot.session.is_some() => {
                    idle.push((slot.eth_delays.preference(), peer));
                }
                Ok(_) => {}
                Err(TryLockError::WouldBlock) => held.push(peer),
                Err(TryLockError::Poisoned(_)) => return Err(BroadcastError::Unavailable),
            }
        }
        drop(open);
        if idle.is_empty() && held.is_empty() {
            return Err(BroadcastError::NoPeers);
        }
        idle.sort_by_key(|(delay, _)| *delay);
        trace::event(|origin| Event::Scan {
            at_ns: trace::ns(origin, scanned_at),
            deadline_ns: trace::ns(origin, deadline),
            reply_ns: trace::duration_ns(TRANSACTION_WRITE_TIMEOUT),
            protocol: "relay",
            requester: "caller",
            decision: "ranked",
            generation: None,
            ticket: None,
            attempt_limit: idle.len() + held.len(),
            eligible: idle.len() + held.len(),
            excluded: 0,
        });
        if trace::active() {
            for (rank, ((unmeasured, duration), peer)) in idle.iter().enumerate() {
                trace::event(|_| Event::Candidate {
                    peer: peer.id(),
                    state: "eligible",
                    rank: Some(rank),
                    primary_ns: (!unmeasured).then(|| trace::duration_ns(*duration)),
                    secondary_ns: None,
                });
            }
            for (rank, peer) in held.iter().enumerate() {
                trace::event(|_| Event::Candidate {
                    peer: peer.id(),
                    state: "relay_busy",
                    rank: Some(idle.len() + rank),
                    primary_ns: None,
                    secondary_ns: None,
                });
            }
        }
        let order: Vec<_> = idle.into_iter().map(|(_, peer)| peer).chain(held).collect();
        let count = u32::try_from(order.len()).map_err(|_| BroadcastError::Unavailable)?;
        relay_transaction(
            order.into_iter().zip((1..=count).rev()),
            |(peer, remaining)| self.write_transaction(peer, &packet, deadline, remaining),
        )
    }

    fn write_transaction(
        &self,
        peer: &Peer,
        packet: &TransactionPacket,
        deadline: Instant,
        remaining: u32,
    ) -> Result<Delivery, BroadcastError> {
        let now = Instant::now();
        if now >= deadline {
            return Err(BroadcastError::Deadline);
        }
        let control = self
            .control
            .read()
            .map_err(|_| BroadcastError::Unavailable)?;
        if control.shutdown.is_some() {
            return Err(BroadcastError::Closed);
        }
        let mut slot = match self.try_slot(peer) {
            Ok(slot) => slot,
            Err(TryLockError::WouldBlock) => {
                trace::event(|origin| Event::Skip {
                    peer: peer.id(),
                    at_ns: trace::ns(origin, now),
                    reason: "busy",
                });
                return Ok(Delivery::Busy);
            }
            Err(TryLockError::Poisoned(_)) => return Err(BroadcastError::Unavailable),
        };
        drop(control);
        let Some(session) = slot.session.as_mut() else {
            trace::event(|origin| Event::Skip {
                peer: peer.id(),
                at_ns: trace::ns(origin, now),
                reason: "gone",
            });
            return Ok(Delivery::Gone);
        };
        let until = attempt_deadline(now, deadline, remaining).min(now + TRANSACTION_WRITE_TIMEOUT);
        let sent = match session.send_transaction(packet, until) {
            Ok(_) => Delivery::Written,
            Err(error) => {
                // A partial frame leaves the encrypted egress unusable.
                drop(peer.take_session(&mut slot));
                peer.defer_redial(
                    &mut slot,
                    "end",
                    format_args!("reason=transaction_write error={error:?}"),
                );
                Delivery::Failed
            }
        };
        trace::event(|origin| {
            let finished = Instant::now();
            Event::Attempt {
                peer: peer.id(),
                started_ns: trace::ns(origin, now),
                finished_ns: trace::ns(origin, finished),
                duration_ns: trace::duration_ns(finished.saturating_duration_since(now)),
                deadline_ns: trace::ns(origin, until),
                outcome: if matches!(sent, Delivery::Written) {
                    "written"
                } else {
                    "write_failed"
                },
            }
        });
        if let Ok(control) = self.control.read() {
            if let Some(shutdown) = control.shutdown {
                drop(control);
                close(peer, &mut slot, shutdown);
            } else {
                // Release the slot before handing shutdown the control lock.
                drop(slot);
            }
        }
        Ok(sent)
    }

    /// Send one ETH request to each needed candidate. Only a caller-verified
    /// answer contributes a delay sample. The first query probes the fixed
    /// candidates once so subsequent requests can start with a measured peer.
    pub fn eth<T, E>(
        &self,
        request: &Eth<'_>,
        requester: Requester,
        deadline: Instant,
        verify: impl FnMut(EthVersion, &[u8]) -> Result<T, E>,
    ) -> Result<T, PoolError<E>> {
        self.eth_observed(
            request,
            requester,
            deadline,
            MAX_OUTBOUND,
            &mut WaveCounts::default(),
            verify,
        )
    }

    /// Try at most `max_attempts` peer candidates, including any failed dials.
    /// Record exchanges that reach an authenticated session.
    pub fn eth_observed<T, E>(
        &self,
        request: &Eth<'_>,
        requester: Requester,
        deadline: Instant,
        max_attempts: usize,
        counts: &mut WaveCounts,
        mut verify: impl FnMut(EthVersion, &[u8]) -> Result<T, E>,
    ) -> Result<T, PoolError<E>> {
        self.eth_checked(
            request,
            requester,
            deadline,
            max_attempts,
            counts,
            |version, payload| verify(version, payload).map(Some),
        )
    }

    /// A checked reply can be insufficient for this request. The pool leaves that peer
    /// connected and ranks only replies whose data the caller can use.
    pub(crate) fn eth_checked<T, E>(
        &self,
        request: &Eth<'_>,
        requester: Requester,
        deadline: Instant,
        max_attempts: usize,
        counts: &mut WaveCounts,
        mut verify: impl FnMut(EthVersion, &[u8]) -> Result<Option<T>, E>,
    ) -> Result<T, PoolError<E>> {
        if !matches!(
            request,
            Eth::GetBlockHeaders { .. } | Eth::GetBlockBodies { .. } | Eth::GetReceipts { .. }
        ) {
            return Err(PoolError::InvalidRequest);
        }
        if max_attempts == 0 {
            return Err(PoolError::Exhausted(Vec::new()));
        }
        trace::event(|origin| Event::ExchangeStart {
            operation: match request {
                Eth::GetBlockHeaders { .. } => "headers",
                Eth::GetBlockBodies { .. } => "bodies",
                Eth::GetReceipts { .. } => "receipts",
                _ => "eth",
            },
            messages: 1,
            deadline_ns: trace::ns(origin, deadline),
        });
        self.exchange(
            Protocol::Eth,
            requester,
            deadline,
            max_attempts,
            |session, until| {
                let version = session.eth_version();
                let mut timing = RequestTiming::default();
                let response = session.request_eth(request, until, &mut timing);
                counts.record_attempt([(&timing, response.is_ok())]);
                let response = response.map_err(AttemptError::Wire)?;
                if response.empty {
                    return Err(AttemptError::Empty);
                }
                let value = verify(version, &response.payload)
                    .map_err(AttemptError::Invalid)?
                    .ok_or(AttemptError::Empty)?;
                Ok((value, timing.elapsed))
            },
        )
        .map(|(value, _)| value)
    }

    /// Exchange one dependency-free wave on one session per attempt. The
    /// verifier sees fully decoded replies in request order, including empty
    /// ranges, and decides whether their proofs justify the requested reads.
    pub fn snap<T, E>(
        &self,
        requests: &[Snap<'_>],
        requester: Requester,
        deadline: Instant,
        counts: &mut WaveCounts,
        verify: impl FnMut(&[Snap<'_>]) -> Result<T, E>,
    ) -> Result<T, PoolError<E>> {
        // Contract, storage and code misses can disclose the account or its dependencies.
        if self.cover_seed.is_some() && requester == Requester::Caller {
            return Err(PoolError::InvalidSnap(SnapRefusal::StrictPrivacy));
        }
        self.snap_from(requests, requester, deadline, counts, verify)
            .map(|(value, _)| value)
    }

    /// Use a kernel proof result from this wave to remember its serving peer.
    /// The verifier must check the packets from this attempt under the
    /// requested root. ETH and generic SNAP exchanges have no such effect.
    pub fn snap_verified<T, E>(
        &self,
        requests: &[Snap<'_>],
        requester: Requester,
        deadline: Instant,
        counts: &mut WaveCounts,
        verify: impl FnMut(&[Snap<'_>]) -> Result<Verified<T>, E>,
    ) -> Result<Verified<T>, PoolError<E>> {
        if self.cover_seed.is_some()
            && requester == Requester::Caller
            && (requests.len() != crate::privacy::ACCOUNT_BATCH
                || !requests
                    .iter()
                    .all(|r| matches!(r, Snap::GetAccountRange { .. })))
        {
            return Err(PoolError::InvalidSnap(SnapRefusal::StrictPrivacy));
        }
        let (value, peer) = self.snap_from(requests, requester, deadline, counts, verify)?;
        if let Some(book) = self.remembered.as_ref() {
            book.record(&peer.address).map_err(PoolError::Persistence)?;
        }
        Ok(value)
    }

    fn snap_from<T, E>(
        &self,
        requests: &[Snap<'_>],
        requester: Requester,
        deadline: Instant,
        counts: &mut WaveCounts,
        mut verify: impl FnMut(&[Snap<'_>]) -> Result<T, E>,
    ) -> Result<(T, Arc<Peer>), PoolError<E>> {
        let timeout = check_snap_requests(requests).map_err(PoolError::InvalidSnap)?;
        trace::event(|origin| Event::ExchangeStart {
            operation: "snap",
            messages: requests.len(),
            deadline_ns: trace::ns(origin, deadline),
        });
        let protocol = Protocol::Snap { timeout };
        #[cfg(test)]
        if let Some(fixture) = &self.fixture_snap {
            let result = self.exchange_with(
                protocol,
                requester,
                deadline,
                MAX_OUTBOUND,
                Instant::now,
                |_, _, head, until| {
                    let wire = (Instant::now() + timeout).min(until);
                    trace::event(|origin| Event::WireDeadline {
                        until_ns: trace::ns(origin, wire),
                    });
                    snap_wave(requests, counts, &mut verify, |entries| {
                        fixture(entries, head, wire);
                        Ok(())
                    })
                    .map(|(value, _)| value)
                },
            );
            return trace_exchange_end(result);
        }
        self.exchange(
            protocol,
            requester,
            deadline,
            MAX_OUTBOUND,
            |session, until| {
                snap_wave(requests, counts, &mut verify, |entries| {
                    session.exchange_snap_batch(entries, until)
                })
            },
        )
    }

    fn exchange<T, E>(
        &self,
        protocol: Protocol,
        requester: Requester,
        deadline: Instant,
        max_attempts: usize,
        mut exchange: impl FnMut(&mut Session, Instant) -> Result<(T, Duration), AttemptError<E>>,
    ) -> Result<(T, Arc<Peer>), PoolError<E>> {
        let result = self.exchange_with(
            protocol,
            requester,
            deadline,
            max_attempts,
            Instant::now,
            |peer, slot, head, until| {
                self.attempt(peer, slot, head, protocol, until, &mut exchange)
            },
        );
        trace_exchange_end(result)
    }

    /// A caller's request or a head fetch that finds every serving slot held by another exchange
    /// waits for a release while more than one reply timeout is left before its deadline, and
    /// only then refuses as in use. An exchange started with less could be cut short by the
    /// deadline, and a cut exchange ends an honest peer's session. The wait adds no limit: the
    /// deadline is the requester's, the reply timeout the protocol's, and the waiters are
    /// requests the service admitted. Waiting requests take released slots in the order
    /// [`Releases`] keeps. Background requests refuse as in use instead of waiting.
    fn exchange_with<T, E>(
        &self,
        protocol: Protocol,
        requester: Requester,
        deadline: Instant,
        max_attempts: usize,
        now: impl Fn() -> Instant,
        mut attempt: impl FnMut(&Peer, &mut Slot, Head, Instant) -> Result<T, AttemptError<E>>,
    ) -> Result<(T, Arc<Peer>), PoolError<E>> {
        // How long a request may still wait: the time left less one reply timeout.
        let patience = || {
            deadline
                .saturating_duration_since(now())
                .saturating_sub(protocol.reply_timeout())
        };
        // The request's place among waiting requests: taken at its first refusal, given up when
        // it takes a slot or returns. Requests behind it, and background work, give way to it
        // in between, even to a slot just released for it.
        let mut waiting = None;
        // Whether the request has waited: once it has, a pass with no time left refuses.
        let mut waited = false;
        loop {
            // A pass after a wait that ran out refuses as the pass before it did.
            if waited && patience().is_zero() {
                return Err(PoolError::InUse);
            }
            let mut seen = 0;
            match self.exchange_once(
                protocol,
                requester,
                deadline,
                max_attempts,
                &now,
                &mut attempt,
                &mut seen,
                &mut waiting,
            ) {
                Err(PoolError::InUse) if requester != Requester::Background => {
                    let left = patience();
                    if left.is_zero() {
                        return Err(PoolError::InUse);
                    }
                    if waiting.is_none() {
                        // A slot taken by another request between this pass's scan and its
                        // attempt: wait from the back.
                        let mut state = self
                            .releases
                            .state
                            .lock()
                            .map_err(|_| PoolError::Poisoned)?;
                        waiting = self.releases.enter(&mut state, requester);
                    }
                    waited = true;
                    if !self.releases.wait(seen, left)? {
                        return Err(PoolError::InUse);
                    }
                }
                result => return result,
            }
        }
    }

    /// One pass over the slots. It refuses as in use when no attempt started and a slot was held
    /// by another exchange, and when a request ahead of this one waits; SEEN is the release count
    /// its scan read. A refused caller or head fetch takes its place in WAITING under the scan's
    /// lock, and gives it up once it holds a slot.
    #[allow(
        clippy::too_many_arguments,
        reason = "one pass of exchange_with, with its arguments, the release count it read and \
                  the request's place among waiting requests"
    )]
    fn exchange_once<'a, T, E>(
        &'a self,
        protocol: Protocol,
        requester: Requester,
        deadline: Instant,
        max_attempts: usize,
        now: &impl Fn() -> Instant,
        attempt: &mut impl FnMut(&Peer, &mut Slot, Head, Instant) -> Result<T, AttemptError<E>>,
        seen: &mut u64,
        waiting: &mut Option<Waiting<'a>>,
    ) -> Result<(T, Arc<Peer>), PoolError<E>> {
        let control = self.control.read().map_err(|_| PoolError::Poisoned)?;
        control.head::<E>()?;
        let scanned_at = now();
        if scanned_at >= deadline {
            return Err(PoolError::Deadline(Vec::new()));
        }
        let scan = |decision, generation, ticket, eligible, excluded| {
            trace::event(|origin| Event::Scan {
                at_ns: trace::ns(origin, scanned_at),
                deadline_ns: trace::ns(origin, deadline),
                reply_ns: trace::duration_ns(protocol.reply_timeout()),
                protocol: protocol.label(),
                requester: requester.label(),
                decision,
                generation,
                ticket,
                attempt_limit: max_attempts,
                eligible,
                excluded,
            })
        };
        let peers = self.slots()?;
        if self.is_managed()
            && !peers
                .iter()
                .any(|peer| peer.connected.load(Ordering::Relaxed))
        {
            scan("no_serving_peers", None, None, 0, 0);
            return Err(PoolError::NoServingPeers);
        }
        let traced = trace::active();
        let mut excluded = Vec::new();
        let mut eligible = Vec::with_capacity(peers.len());
        // A slot held by another exchange belongs to a peer answering now;
        // a free slot without a session, or waiting to redial, does not.
        let mut held = false;
        let mut released = self
            .releases
            .state
            .lock()
            .map_err(|_| PoolError::Poisoned)?;
        *seen = released.count;
        if !released.may_take(requester, waiting.as_ref().and_then(Waiting::ticket)) {
            if waiting.is_none() {
                *waiting = self.releases.enter(&mut released, requester);
            }
            let ticket = waiting.as_ref().and_then(Waiting::ticket);
            drop(released);
            scan("queue_blocked", Some(*seen), ticket, 0, 0);
            return Err(PoolError::InUse);
        }
        for peer in &peers {
            match peer.slot.try_lock() {
                Ok(slot)
                    if slot.can_exchange(now())
                        && (!self.is_managed() || slot.session.is_some()) =>
                {
                    eligible.push((protocol.score(&slot), Arc::clone(peer)));
                }
                Ok(slot) => {
                    if traced {
                        let state = if slot.session.is_none() && self.is_managed() {
                            "gone"
                        } else {
                            "cooldown"
                        };
                        excluded.push((peer, state));
                    }
                }
                Err(TryLockError::WouldBlock) => {
                    held = true;
                    if traced {
                        excluded.push((peer, "busy"));
                    }
                }
                Err(TryLockError::Poisoned(_)) => return Err(PoolError::Poisoned),
            }
        }
        if eligible.is_empty() && held && waiting.is_none() {
            *waiting = self.releases.enter(&mut released, requester);
        }
        drop(released);
        drop(control);
        eligible.sort_by_key(|(preference, _)| *preference);
        scan(
            "ranked",
            Some(*seen),
            waiting.as_ref().and_then(Waiting::ticket),
            eligible.len(),
            excluded.len(),
        );
        if traced {
            let sample = |(unmeasured, elapsed): (bool, Duration)| {
                (!unmeasured).then(|| trace::duration_ns(elapsed))
            };
            for (rank, (score, peer)) in eligible.iter().enumerate() {
                trace::event(|_| Event::Candidate {
                    peer: peer.id(),
                    state: "eligible",
                    rank: Some(rank),
                    primary_ns: sample(score.0),
                    secondary_ns: sample(score.1),
                });
            }
            for (peer, state) in excluded {
                trace::event(|_| Event::Candidate {
                    peer: peer.id(),
                    state,
                    rank: None,
                    primary_ns: None,
                    secondary_ns: None,
                });
            }
        }
        eligible.truncate(max_attempts);
        if eligible.is_empty() {
            return Err(unavailable(held));
        }
        let mut shadow =
            if traced && matches!(protocol, Protocol::Snap { .. }) && trace::take_shadow_scan() {
                eligible.get(1).map(|(_, peer)| Arc::clone(peer))
            } else {
                None
            };
        let bootstrap = !self.is_managed()
            && matches!(protocol, Protocol::Eth)
            && !self.bootstrapped.swap(true, Ordering::Relaxed);
        let mut verified = None;
        let mut failures = Vec::new();
        let count = u32::try_from(eligible.len()).map_err(|_| PoolError::InvalidRequest)?;
        for ((_, peer), untried) in eligible.into_iter().zip((1..=count).rev()) {
            if now() >= deadline {
                break;
            }
            let control = self.control.read().map_err(|_| PoolError::Poisoned)?;
            let head = control.head::<E>()?;
            let mut slot = match self.try_slot(&peer) {
                Ok(slot) => slot,
                Err(TryLockError::WouldBlock) => {
                    held = true;
                    trace::event(|origin| Event::Skip {
                        peer: peer.id(),
                        at_ns: trace::ns(origin, Instant::now()),
                        reason: "busy",
                    });
                    continue;
                }
                Err(TryLockError::Poisoned(_)) => return Err(PoolError::Poisoned),
            };
            drop(control);
            // Holding a slot, the request no longer waits: the next one in order may take
            // another.
            drop(waiting.take());
            let started = now();
            let Some(until) = start_attempt(started, deadline, untried) else {
                break;
            };
            if !slot.can_exchange(started) {
                trace::event(|origin| Event::Skip {
                    peer: peer.id(),
                    at_ns: trace::ns(origin, started),
                    reason: "cooldown",
                });
                continue;
            }
            let warm = shadow.is_some() && slot.session.is_some();
            let answer = attempt(&peer, &mut slot, head, until);
            trace::event(|origin| {
                let finished = Instant::now();
                Event::Attempt {
                    peer: peer.id(),
                    started_ns: trace::ns(origin, started),
                    finished_ns: trace::ns(origin, finished),
                    duration_ns: trace::duration_ns(finished.saturating_duration_since(started)),
                    deadline_ns: trace::ns(origin, until),
                    outcome: answer.as_ref().map_or_else(attempt_outcome, |_| "accepted"),
                }
            });
            let control = self.control.read().map_err(|_| PoolError::Poisoned)?;
            if let Some(shutdown) = control.shutdown {
                drop(control);
                close(&peer, &mut slot, shutdown);
                return Err(PoolError::Closed);
            }
            // Release the slot before handing shutdown the control lock.
            drop(slot);
            drop(control);
            if let Some(target) = shadow.take()
                && untried == count
                && warm
            {
                trace::shadow_target(shadow::ProbeTarget::new(&target, head, deadline));
            }
            match answer {
                Ok(answer) if !bootstrap => return Ok((answer, peer)),
                Ok(answer) => {
                    if verified.is_none() {
                        verified = Some((answer, peer));
                    }
                }
                Err(failure) => failures.push(Attempt {
                    endpoint: peer.address.endpoint,
                    peer_id: peer.id(),
                    failure,
                }),
            }
        }
        if let Some(answer) = verified {
            Ok(answer)
        } else if now() >= deadline {
            Err(PoolError::Deadline(failures))
        } else if failures.is_empty() {
            Err(unavailable(held))
        } else {
            Err(PoolError::Exhausted(failures))
        }
    }

    fn attempt<T, E>(
        &self,
        peer: &Peer,
        slot: &mut Slot,
        head: Head,
        protocol: Protocol,
        deadline: Instant,
        exchange: &mut impl FnMut(&mut Session, Instant) -> Result<(T, Duration), AttemptError<E>>,
    ) -> Result<T, AttemptError<E>> {
        if slot.session.is_none() {
            let Some(secret) = self.secret.as_ref() else {
                return Err(AttemptError::Wire(session::Error::Disconnected(None)));
            };
            let dial_started = unix_millis();
            let connected = Session::connect(
                peer.address.endpoint,
                secret,
                &peer.address.key,
                CLIENT_NAME,
                head,
                deadline,
                &mut Exchange::default(),
            );
            let session = match connected {
                Ok(session) => session,
                Err(error) => {
                    peer.defer_redial(
                        slot,
                        "dial_failed",
                        format_args!("dial_started_unix_ms={dial_started} reason={error:?}"),
                    );
                    return Err(AttemptError::Wire(error));
                }
            };
            let supports_snap = session.supports_snap();
            peer.observe(
                "open",
                unix_millis(),
                format_args!(
                    "dial_started_unix_ms={dial_started} eth={} snap={supports_snap}",
                    session.eth_version().number()
                ),
            );
            if !supports_snap {
                let _ = session.close(deadline);
                peer.defer_redial(slot, "end", format_args!("reason=no_snap"));
                return Err(AttemptError::Wire(session::Error::NoSnap));
            }
            slot.session = Some(session);
            slot.redial_at = None;
            peer.connected.store(true, Ordering::Relaxed);
        }

        let (_, protocol_timeout) = protocol.delays(slot);
        // A past round trip ranks peers. A later exchange still receives the
        // wire budget within its share of the caller's remaining deadline.
        let now = Instant::now();
        let until = (now + protocol_timeout).min(deadline);
        trace::event(|origin| Event::WireDeadline {
            until_ns: trace::ns(origin, until),
        });
        let session = slot
            .session
            .as_mut()
            .ok_or_else(|| AttemptError::Wire(session::Error::Disconnected(None)))?;
        match exchange(session, until) {
            Ok((value, elapsed)) => {
                protocol.delays(slot).0.record(elapsed);
                Ok(value)
            }
            Err(error) => {
                let reason = match &error {
                    AttemptError::Empty => return Err(error),
                    AttemptError::Wire(wire) => format!("exchange_wire error={wire:?}"),
                    AttemptError::MissingReply(id) => format!("missing_reply request_id={id}"),
                    AttemptError::Invalid(_) => String::from("verification_failed"),
                };
                drop(peer.take_session(slot));
                peer.defer_redial(slot, "end", format_args!("reason={reason}"));
                Err(error)
            }
        }
    }

    /// An all-or-none reset for the manager's opt-in recovery observation.
    /// The manager pauses new dials first. A busy exchange can finish before
    /// the next try, and the control lock gives status a single reset boundary.
    pub(crate) fn drop_for_recovery(
        &self,
    ) -> Result<Option<(Instant, usize)>, PoolError<Infallible>> {
        let control = self.control.write().map_err(|_| PoolError::Poisoned)?;
        if control.shutdown.is_some() {
            return Err(PoolError::Closed);
        }
        let peers = self.slots()?;
        let mut slots = Vec::with_capacity(peers.len());
        for peer in &peers {
            match self.try_slot(peer) {
                Ok(slot) => slots.push(slot),
                Err(TryLockError::WouldBlock) => return Ok(None),
                Err(TryLockError::Poisoned(_)) => return Err(PoolError::Poisoned),
            }
        }
        let mut dropped = 0;
        for (peer, slot) in peers.iter().zip(&mut slots) {
            if let Some(session) = peer.take_session(slot) {
                drop(session);
                dropped += 1;
            }
        }
        let at = Instant::now();
        drop(slots);
        drop(control);
        Ok(Some((at, dropped)))
    }

    /// Refuse new queries and close idle sessions. A busy query closes its
    /// own session on return from the bounded exchange.
    pub fn shutdown(&self, deadline: Instant) -> Result<(), PoolError<Infallible>> {
        self.control
            .write()
            .map_err(|_| PoolError::Poisoned)?
            .shutdown = Some(deadline);
        let mut busy = false;
        for peer in &self.slots()? {
            match self.try_slot(peer) {
                Ok(mut slot) => close(peer, &mut slot, deadline),
                Err(TryLockError::WouldBlock) => busy = true,
                Err(TryLockError::Poisoned(_)) => return Err(PoolError::Poisoned),
            }
        }
        // A read waiting on held slots wakes and finds the pool closed.
        self.releases.announce_change("shutdown", || None);
        if busy { Err(PoolError::Busy) } else { Ok(()) }
    }
}

/// Offer the frame to peers in order until `MAX_TRANSACTION_RECIPIENTS` took
/// it. Any complete write makes the broadcast a success, even if a later
/// attempt stops early. With none, the first stopping error is returned;
/// otherwise a failed write outranks a busy session, which outranks a session
/// that ended, because each names a later point the transaction reached.
fn relay_transaction<T>(
    peers: impl IntoIterator<Item = T>,
    mut publish: impl FnMut(T) -> Result<Delivery, BroadcastError>,
) -> Result<usize, BroadcastError> {
    let mut sent = 0;
    let mut unsent = Delivery::Gone;
    for peer in peers {
        match publish(peer) {
            Ok(Delivery::Written) => sent += 1,
            Ok(Delivery::Failed) => unsent = Delivery::Failed,
            Ok(Delivery::Busy) if unsent == Delivery::Gone => unsent = Delivery::Busy,
            Ok(_) => {}
            Err(error) => return if sent == 0 { Err(error) } else { Ok(sent) },
        }
        if sent == MAX_TRANSACTION_RECIPIENTS {
            return Ok(sent);
        }
    }
    match (sent, unsent) {
        (0, Delivery::Failed) => Err(BroadcastError::WriteFailed),
        (0, Delivery::Busy) => Err(BroadcastError::Busy),
        (0, _) => Err(BroadcastError::NoPeers),
        _ => Ok(sent),
    }
}

impl Control {
    fn head<E>(&self) -> Result<Head, PoolError<E>> {
        if self.shutdown.is_some() {
            return Err(PoolError::Closed);
        }
        self.head.ok_or(PoolError::NoHead)
    }
}

fn check_snap_requests(requests: &[Snap<'_>]) -> Result<Duration, SnapRefusal> {
    if requests.is_empty() {
        return Err(SnapRefusal::Empty);
    }
    let mut ids = HashSet::new();
    let mut timeout = RANGE_TIMEOUT;
    for request in requests {
        let id = request.request_id();
        if !ids.insert(id) {
            return Err(SnapRefusal::DuplicateId(id));
        }
        let bytes = match request {
            Snap::GetAccountRange {
                origin,
                limit,
                bytes,
                ..
            } => {
                if origin != limit {
                    return Err(SnapRefusal::NotSingleKey(id));
                }
                *bytes
            }
            Snap::GetStorageRanges {
                accounts,
                origin,
                limit,
                bytes,
                ..
            } => {
                if accounts.len() != 1 || origin.len() != size_of::<Hash>() || origin != limit {
                    return Err(SnapRefusal::NotSingleKey(id));
                }
                *bytes
            }
            Snap::GetByteCodes { hashes, bytes, .. } => {
                if !(1..=SNAP_CODE_LOOKUP_LIMIT).contains(&hashes.len()) {
                    return Err(SnapRefusal::CodeLookupLimit(id));
                }
                timeout = timeout.max(NODE_TIMEOUT);
                *bytes
            }
            _ => return Err(SnapRefusal::UnsupportedRequest(request.code())),
        };
        if !(1..=SNAP_RESPONSE_LIMIT).contains(&bytes) {
            return Err(SnapRefusal::ResponseBudget(id));
        }
    }
    Ok(timeout)
}

fn trace_exchange_end<T, E>(
    result: Result<(T, Arc<Peer>), PoolError<E>>,
) -> Result<(T, Arc<Peer>), PoolError<E>> {
    trace::event(|_| Event::ExchangeEnd {
        outcome: result
            .as_ref()
            .map_or_else(PoolError::trace_reason, |_| "accepted"),
    });
    result
}

fn snap_wave<T, E>(
    requests: &[Snap<'_>],
    counts: &mut WaveCounts,
    verify: &mut impl FnMut(&[Snap<'_>]) -> Result<T, E>,
    send: impl FnOnce(&mut [SnapExchange<'_>]) -> Result<(), session::Error>,
) -> Result<(T, Duration), AttemptError<E>> {
    let mut entries: Vec<_> = requests.iter().cloned().map(SnapExchange::new).collect();
    let started = Instant::now();
    let exchanged = send(&mut entries);
    let elapsed = started.elapsed();
    counts.record_wave(&entries);
    exchanged.map_err(AttemptError::Wire)?;
    let replies = snap_replies(&entries)?;
    let value = verify(&replies).map_err(AttemptError::Invalid)?;
    Ok((value, elapsed))
}

fn snap_replies<'a, E>(entries: &'a [SnapExchange<'_>]) -> Result<Vec<Snap<'a>>, AttemptError<E>> {
    entries
        .iter()
        .map(|entry| {
            let response = entry
                .response
                .as_ref()
                .ok_or_else(|| AttemptError::MissingReply(entry.request.request_id()))?;
            // The session matched the negotiated code and request ID before storing
            // the response. The SNAP response code follows its request code.
            Snap::decode(entry.request.code() + 1, &response.payload)
                .map_err(|error| AttemptError::Wire(error.into()))
        })
        .collect()
}

/// The refusal when no slot took the request: in use if another exchange
/// held a slot, otherwise busy.
fn attempt_outcome<E>(error: &AttemptError<E>) -> &'static str {
    match error {
        AttemptError::Empty => "empty",
        AttemptError::MissingReply(_) => "missing_reply",
        AttemptError::Invalid(_) => "invalid",
        AttemptError::Wire(session::Error::Disconnected(_)) => "gone",
        AttemptError::Wire(error) => {
            let mut cause: &dyn std::error::Error = error;
            loop {
                if let Some(io) = cause.downcast_ref::<io::Error>() {
                    return match io.kind() {
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "timeout",
                        io::ErrorKind::ConnectionReset
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionAborted => "gone",
                        _ => "wire_error",
                    };
                }
                let Some(inner) = cause.source() else {
                    return "wire_error";
                };
                cause = inner;
            }
        }
    }
}

fn unavailable<E>(held: bool) -> PoolError<E> {
    if held {
        PoolError::InUse
    } else {
        PoolError::Busy
    }
}

fn close(peer: &Peer, slot: &mut Slot, deadline: Instant) {
    if let Some(session) = peer.take_session(slot) {
        let close_error = session.close(deadline).err();
        peer.defer_redial(
            slot,
            "end",
            format_args!("reason=shutdown close_error={close_error:?}"),
        );
    }
}

#[derive(Default)]
struct RememberedState {
    nodes: Vec<Enode>,
    needs_sync: bool,
}

struct RememberedPeers {
    path: PathBuf,
    state: Mutex<RememberedState>,
    guard: Option<Arc<disk::DiskGuard>>,
}

impl RememberedPeers {
    fn load(path: &Path, guard: Option<Arc<disk::DiskGuard>>) -> io::Result<Self> {
        let nodes = match fs::symlink_metadata(path) {
            Ok(info) if info.is_file() => {
                let mut bytes = Vec::new();
                fs::File::open(path)?
                    .take((MAX_REMEMBERED_BYTES + 1) as u64)
                    .read_to_end(&mut bytes)?;
                if bytes.len() > MAX_REMEMBERED_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "remembered-peer file exceeds the enode list bound",
                    ));
                }
                let mut ids = HashSet::new();
                // Ignore invalid records as the incumbent does. Treat each
                // restored address as a dial hint until an exchange succeeds.
                bytes
                    .split(|byte| *byte == b'\n')
                    .filter_map(|line| std::str::from_utf8(line).ok())
                    .filter_map(|line| parse_enode(line.trim()))
                    .filter(|peer| ids.insert(node_id(&peer.key)))
                    .take(MAX_REMEMBERED_PEERS)
                    .collect()
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "remembered-peer path is not a regular file",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        Ok(Self {
            path: path.to_path_buf(),
            state: Mutex::new(RememberedState {
                nodes,
                needs_sync: false,
            }),
            guard,
        })
    }

    fn record(&self, address: &Enode) -> Result<(), PersistenceError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PersistenceError::LockUnavailable)?;
        let id = node_id(&address.key);
        let index = state.nodes.iter().position(|peer| node_id(&peer.key) == id);
        let unchanged = index
            .and_then(|index| state.nodes.get(index))
            .is_some_and(|peer| peer.endpoint == address.endpoint);
        if !unchanged {
            let mut next = state.nodes.clone();
            if let Some(existing) = index.and_then(|index| next.get_mut(index)) {
                *existing = address.clone();
            } else {
                next.insert(0, address.clone());
                next.truncate(MAX_REMEMBERED_PEERS);
            }
            let bytes = encode_peers(&next)?;
            let publish = || replace_peer_file(&self.path, &bytes);
            if let Some(guard) = self.guard.as_ref() {
                guard.write(&self.path, bytes.len() as u64, publish)?;
            } else {
                publish()?;
            }
            // Commit the in-memory list at rename. A failed directory sync
            // reports uncertain durability and can be retried without another
            // update or ignoring the already published file.
            state.nodes = next;
            state.needs_sync = true;
        }
        if state.needs_sync {
            sync_parent(&self.path)?;
            state.needs_sync = false;
        }
        Ok(())
    }
}

fn encode_peers(peers: &[Enode]) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for peer in peers {
        let public = peer.key.to_sec1_point(false);
        let coordinates = public
            .as_bytes()
            .get(1..)
            .ok_or_else(|| io::Error::other("cannot obtain enode coordinates"))?;
        writeln!(
            &mut bytes,
            "enode://{}@{}",
            hex::encode(coordinates),
            peer.endpoint
        )?;
    }
    if bytes.len() > MAX_REMEMBERED_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "remembered-peer file exceeds the enode list bound",
        ));
    }
    Ok(bytes)
}

fn replace_peer_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = containing_directory(path);
    fs::create_dir_all(parent)?;
    let mut staged = path.as_os_str().to_os_string();
    staged.push(".tmp");
    let staged = Path::new(&staged);
    // Only this one pathname is used for staging. A crash may have left it
    // behind; removal here leaves the previously published list intact.
    match fs::remove_file(staged) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = private_new_file(staged)?;
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| fs::rename(staged, path));
    if result.is_err() {
        let _ = fs::remove_file(staged);
    }
    result
}

fn containing_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn sync_parent(path: &Path) -> io::Result<()> {
    fs::File::open(containing_directory(path))?.sync_all()
}

fn private_new_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn read_peers(
    text: &str,
    ids: &mut HashSet<Hash>,
    peers: &mut Vec<Peer>,
) -> Result<(), ConfigError> {
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let address = parse_enode(line).ok_or(ConfigError::InvalidPeer(index + 1))?;
        add_peer(address, ids, peers)?;
    }
    Ok(())
}

fn add_peer(
    address: Enode,
    ids: &mut HashSet<Hash>,
    peers: &mut Vec<Peer>,
) -> Result<(), ConfigError> {
    if ids.insert(node_id(&address.key)) {
        if peers.len() == MAX_OUTBOUND {
            return Err(ConfigError::TooManyPeers);
        }
        peers.push(Peer {
            address,
            slot: Mutex::default(),
            connected: AtomicBool::new(false),
        });
    }
    Ok(())
}

fn parse_enode(line: &str) -> Option<Enode> {
    let (key, address) = line.strip_prefix("enode://")?.split_once('@')?;
    let mut coordinates = [0; 64]; // Enode uses both secp256k1 coordinates, 32 bytes each.
    hex::decode_to_slice(key, &mut coordinates).ok()?;
    let key = public_key(coordinates).ok()?;
    // The optional UDP discovery port does not affect our static TCP dial.
    let address = match address.split_once("?discport=") {
        Some((address, udp)) => {
            udp.parse::<u16>().ok()?;
            address
        }
        None => address,
    };
    let endpoint: SocketAddr = address.parse().ok()?;
    (endpoint.port() != 0).then_some(Enode { endpoint, key })
}

fn read_key(path: &Path) -> Result<SecretKey, ConfigError> {
    let encoded = fs::read_to_string(path)?;
    let encoded = encoded.trim();
    let mut bytes = [0; 32]; // secp256k1 scalar width in bytes.
    hex::decode_to_slice(encoded.strip_prefix("0x").unwrap_or(encoded), &mut bytes)
        .map_err(|_| ConfigError::InvalidKey)?;
    SecretKey::from_slice(&bytes).map_err(|_| ConfigError::InvalidKey)
}

fn load_key_with_guard(
    path: &Path,
    guard: Option<&disk::DiskGuard>,
) -> Result<SecretKey, ConfigError> {
    match read_key(path) {
        Ok(key) => return Ok(key),
        Err(ConfigError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let key = generate_key()?;
    let publish = || publish_key(path, &key);
    let published = if let Some(guard) = guard {
        // The key and staging pathname can coexist during hard-link publish.
        guard.write(path, NODE_KEY_BYTES + NODE_KEY_BYTES, publish)?
    } else {
        publish()?
    };
    if published { Ok(key) } else { read_key(path) }
}

fn generate_key() -> Result<SecretKey, ConfigError> {
    loop {
        let mut bytes = [0; 32]; // Draw uniformly from valid secp256k1 scalars.
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(ConfigError::Random)?;
        if let Ok(key) = SecretKey::from_slice(&bytes) {
            return Ok(key);
        }
    }
}

fn publish_key(path: &Path, key: &SecretKey) -> io::Result<bool> {
    fs::create_dir_all(containing_directory(path))?;
    let mut temp = path.as_os_str().to_os_string();
    temp.push(".tmp-");
    temp.push(hex::encode(node_id(&key.public_key())));
    let temp = Path::new(&temp);
    let mut file = private_new_file(temp)?;
    // Link the fully written key without replacing one published by another
    // process while this process was generating it.
    let saved = file
        .write_all(hex::encode(key.to_bytes()).as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::hard_link(temp, path));
    drop(file);
    fs::remove_file(temp)?;
    let published = match saved {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
        Err(error) => return Err(error),
    };
    sync_parent(path)?;
    Ok(published)
}

/// A pool with one loopback slot per port under a checked head, tried in the order given.
#[cfg(test)]
pub(crate) fn loopback_pool<const N: usize>(claim: &HeadClaim, ports: [u16; N]) -> PeerPool {
    let peers = ports.map(|port| {
        let key = u8::try_from(port).unwrap();
        Arc::new(Peer {
            address: Enode {
                endpoint: SocketAddr::from(([127, 0, 0, 1], port)),
                key: SecretKey::from_slice(&[key; 32]).unwrap().public_key(),
            },
            slot: Mutex::default(),
            connected: AtomicBool::new(false),
        })
    });
    PeerPool {
        cover_seed: None,
        secret: Some(SecretKey::from_slice(&[1; 32]).unwrap()),
        peers: RwLock::new(peers.into()),
        control: RwLock::new(Control {
            head: Some(claim.wire_head()),
            ..Control::default()
        }),
        bootstrapped: AtomicBool::new(true),
        remembered: None,
        releases: Releases::default(),
        verified: Mutex::default(),
        #[cfg(test)]
        fixture_snap: None,
    }
}

#[cfg(test)]
impl PeerPool {
    /// Supply decoded-frame contents at the wire seam of the real SNAP path.
    pub(crate) fn with_fixture_snap(
        mut self,
        exchange: impl Fn(&mut [SnapExchange<'_>], Head, Instant) + Send + Sync + 'static,
    ) -> Self {
        self.fixture_snap = Some(Box::new(exchange));
        self
    }

    pub(crate) fn with_slot_held<R>(&self, index: usize, work: impl FnOnce() -> R) -> R {
        let peers = self.slots::<()>().unwrap();
        let _held = self.try_slot(&peers[index]).unwrap();
        work()
    }

    /// Run WORK with every slot held, as exchanges in progress hold them.
    pub(crate) fn with_slots_held<R>(&self, work: impl FnOnce() -> R) -> R {
        let peers = self.slots::<()>().unwrap();
        let _held: Vec<_> = peers.iter().map(|peer| peer.slot.lock().unwrap()).collect();
        work()
    }

    /// The callers' requests and the head fetches that wait for a slot.
    pub(crate) fn waiting_requests(&self) -> (usize, usize) {
        let state = self.releases.state.lock().unwrap();
        (state.callers.len(), state.followers)
    }

    /// Make every slot wait to redial, so a request finds no peer to ask and no peer answering.
    pub(crate) fn defer_redials(&self) {
        for peer in self.slots::<()>().unwrap() {
            peer.slot.lock().unwrap().defer_redial(Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fault_schedule::{Clock, cases},
        head::fixture_state_root,
        per_head::RPC_DEADLINE,
    };
    use k256::elliptic_curve::sec1::ToSec1Point;
    use litepulse_verify::trie::EMPTY_TRIE;
    use litepulse_wire::{MessageSize, session::Response};
    use std::{cell::Cell, path::PathBuf, sync::atomic::AtomicUsize};

    /// A pool with two loopback slots under a checked head. The exchange
    /// loop tries them in order: port 1, then port 2.
    fn two_peer_pool(claim: &HeadClaim) -> PeerPool {
        loopback_pool(claim, [1, 2])
    }

    #[test]
    fn strict_refuses_uncovered_caller_before_dispatch() {
        let (claim, _) = fixture_state_root(Keccak.hash(EMPTY_TRIE));
        let mut pool = two_peer_pool(&claim);
        pool.cover_seed = Some([7; 32]);
        let result = pool.snap(
            &[],
            Requester::Caller,
            Instant::now(),
            &mut WaveCounts::default(),
            |_| Ok::<(), ()>(()),
        );
        assert!(matches!(
            result,
            Err(PoolError::InvalidSnap(SnapRefusal::StrictPrivacy))
        ));
    }

    #[test]
    fn recovery_drop_waits_for_every_slot_and_keeps_the_pool_open() {
        let (claim, _) = fixture_state_root(Keccak.hash(EMPTY_TRIE));
        let pool = two_peer_pool(&claim);
        let slots = pool.slots::<Infallible>().unwrap();
        let held = pool.try_slot(&slots[1]).unwrap();
        assert!(pool.drop_for_recovery().unwrap().is_none());
        drop(held);
        let (_, dropped) = pool.drop_for_recovery().unwrap().unwrap();
        assert_eq!(dropped, 0);
        assert!(!pool.status().unwrap().closed);
    }

    #[test]
    fn recorded_request_decisions_include_wait_release_and_checked_reply() {
        let (claim, _) = fixture_state_root(Keccak.hash(EMPTY_TRIE));
        let pool = two_peer_pool(&claim);
        pool.enable_request_trace();
        let custom_path = std::env::var_os("LITEPULSE_TRACE_FIXTURE").map(PathBuf::from);
        let path = custom_path.clone().unwrap_or_else(|| {
            std::env::temp_dir().join(format!(
                "litepulse-request-decisions-{}.jsonl",
                std::process::id()
            ))
        });
        let sink = crate::RequestTrace::new(path.clone(), std::num::NonZeroUsize::MIN, None);
        let slots = pool.slots::<Infallible>().unwrap();
        let held: Vec<_> = slots
            .iter()
            .map(|peer| pool.try_slot(peer).unwrap())
            .collect();

        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let mut record = sink.begin(Some("\"fixture\""), "eth_getBalance", Some("[]"));
                let result = record.observe(|| {
                    trace::pin(claim.number(), claim.hash());
                    trace::cache("account", "miss");
                    let deadline = Instant::now() + RPC_DEADLINE;
                    trace::event(|origin| Event::ExchangeStart {
                        operation: "snap",
                        messages: 1,
                        deadline_ns: trace::ns(origin, deadline),
                    });
                    let reply = pool.exchange_with(
                        Protocol::Snap {
                            timeout: RANGE_TIMEOUT,
                        },
                        Requester::Caller,
                        deadline,
                        MAX_OUTBOUND,
                        Instant::now,
                        |_, _, _, _| Ok::<_, AttemptError<Infallible>>(42),
                    );
                    trace::event(|_| Event::ExchangeEnd {
                        outcome: reply
                            .as_ref()
                            .map_or_else(PoolError::trace_reason, |_| "accepted"),
                    });
                    reply.unwrap().0
                });
                assert_eq!(result, 42);
                record.finish(trace::Outcome::Answer {
                    result_hash: trace::hash("\"0x2a\""),
                    is_null: false,
                });
            });
            let deadline = Instant::now() + RANGE_TIMEOUT;
            while pool.waiting_requests().0 == 0 {
                assert!(
                    Instant::now() < deadline,
                    "the fixture caller did not take a wait ticket"
                );
                std::thread::yield_now();
            }
            drop(held);
            reader.join().unwrap();
        });
        sink.finish(Instant::now() + RANGE_TIMEOUT);
        let capture: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let events = capture["events"].as_array().unwrap();
        for kind in [
            "pin",
            "cache",
            "scan",
            "wait",
            "notification",
            "candidate",
            "attempt",
            "slot_release",
        ] {
            assert!(
                events.iter().any(|event| event["kind"] == kind),
                "missing {kind}"
            );
        }
        assert_eq!(capture["outcome"]["kind"], "answer");
        if custom_path.is_none() {
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn request_model_traces_replay_through_the_exchange_loop() {
        // Each trace is a path of the finite request model, from a fresh
        // head. Its events become scripted attempt outcomes on the two
        // peers: a failed attempt, a checked answer, an attempt that runs to
        // its own deadline, and an answer checked exactly as the request
        // deadline expires. Freshness at publication is enforced by the RPC
        // layer, outside this loop.
        #[derive(Clone, Copy)]
        enum Step {
            Fail,
            Check,
            Expire,
            CheckAtDeadline,
        }
        enum End {
            Answered(u16),
            Exhausted(usize),
            Deadline(usize),
        }
        use {End::*, Step::*};
        let traces: &[(&str, &[Step], End)] = &[
            ("request checked_answer publish", &[Check], Answered(1)),
            (
                "request failed_attempt checked_answer publish",
                &[Fail, Check],
                Answered(2),
            ),
            (
                "request failed_attempt failed_attempt",
                &[Fail, Fail],
                Exhausted(2),
            ),
            (
                "request failed_attempt deadline",
                &[Fail, Expire],
                Deadline(2),
            ),
            (
                "request checked_answer deadline publish",
                &[CheckAtDeadline],
                Answered(1),
            ),
            ("request deadline", &[], Deadline(0)),
        ];
        const ADDRESS: [u8; 20] = [0; 20];
        let expected_root = Keccak.hash(EMPTY_TRIE);
        let (claim, root) = fixture_state_root(expected_root);
        let pool = two_peer_pool(&claim);
        let protocol = Protocol::Snap {
            timeout: NODE_TIMEOUT,
        };
        for (trace, steps, end) in traces {
            let clock = Clock::new();
            let deadline = clock.now() + RPC_DEADLINE;
            if steps.is_empty() {
                clock.arrive(deadline);
            }
            let mut script = steps.iter();
            let result = pool.exchange_with(
                protocol,
                Requester::Caller,
                deadline,
                steps.len().max(1),
                || clock.now(),
                |_, _, _, until| match script.next().expect("an attempt outside the trace") {
                    Fail => Err(AttemptError::Empty),
                    Expire => {
                        clock.arrive(until);
                        Err(AttemptError::Wire(
                            io::Error::from(io::ErrorKind::TimedOut).into(),
                        ))
                    }
                    Check | CheckAtDeadline => {
                        if matches!(steps[..], [CheckAtDeadline]) {
                            assert_eq!(until, deadline);
                            clock.arrive(until);
                        }
                        root.verify_account(&ADDRESS, &[EMPTY_TRIE])
                            .map_err(AttemptError::Invalid)
                    }
                },
            );
            assert!(script.next().is_none(), "{trace}: steps left unplayed");
            match (end, result) {
                (Answered(port), Ok((value, peer))) => {
                    assert_eq!(peer.address.endpoint.port(), *port, "{trace}");
                    assert_eq!(value.root(), expected_root, "{trace}");
                }
                (Exhausted(count), Err(PoolError::Exhausted(failures)))
                | (Deadline(count), Err(PoolError::Deadline(failures))) => {
                    assert_eq!(failures.len(), *count, "{trace}");
                }
                (_, Ok(_)) => panic!("{trace}: unexpected answer"),
                (_, Err(error)) => panic!("{trace}: unexpected {error:?}"),
            }
        }
    }

    #[test]
    fn no_attempt_starts_once_a_clock_read_reaches_the_deadline() {
        // The deadline arrives at the n-th clock read, for every n until a
        // whole exchange finishes before it. No attempt may start once a
        // read has returned the deadline.
        let expected_root = Keccak.hash(EMPTY_TRIE);
        let (claim, _) = fixture_state_root(expected_root);
        let pool = two_peer_pool(&claim);
        let protocol = Protocol::Snap {
            timeout: NODE_TIMEOUT,
        };
        let deadline = Instant::now() + RPC_DEADLINE;
        let before = deadline - Duration::from_nanos(1);
        for reads_before_deadline in 0.. {
            let reads = Cell::new(0);
            let last = Cell::new(before);
            let now = || {
                let read = reads.get();
                reads.set(read + 1);
                last.set(if read < reads_before_deadline {
                    before
                } else {
                    deadline
                });
                last.get()
            };
            let result = pool.exchange_with(
                protocol,
                Requester::Caller,
                deadline,
                2,
                now,
                |_, _, _, _| {
                    assert!(
                        last.get() < deadline,
                        "an attempt started after clock read {} returned the deadline",
                        reads.get()
                    );
                    Err::<(), _>(AttemptError::<()>::Empty)
                },
            );
            match result {
                Err(PoolError::Deadline(_) | PoolError::Exhausted(_)) => {}
                Err(error) => panic!("{error:?}"),
                Ok(_) => panic!("an answer from attempts that all failed"),
            }
            if reads.get() <= reads_before_deadline {
                break;
            }
        }
    }

    #[test]
    fn seeded_peer_fault_schedules() {
        #[derive(Debug, Clone, Copy)]
        enum Fault {
            Refuse,
            Silent,
            Stall,
            Close,
            Slow,
            Invalid,
            Empty,
            Oversize,
            OtherRoot,
            Honest,
        }
        use Fault::*;
        const FAULTS: &[Fault] = &[
            Refuse, Silent, Stall, Close, Slow, Invalid, Empty, Oversize, OtherRoot, Honest,
        ];
        const ADDRESS: [u8; 20] = [0; 20];
        let expected_root = Keccak.hash(EMPTY_TRIE);
        let (claim, root) = fixture_state_root(expected_root);
        let pool = two_peer_pool(&claim);
        let attempts = 2;
        // A fault for each of the two peers, tried in order. The seed also
        // fixes when each scripted reply arrives inside its attempt.
        let schedule = |seed: u64, faults: [Fault; 2]| {
            let clock = Clock::new();
            let deadline = clock.now() + RPC_DEADLINE;
            let mut ports = Vec::new();
            let protocol = Protocol::Snap {
                timeout: NODE_TIMEOUT,
            };
            let outcome = pool.exchange_with(
                protocol,
                Requester::Caller,
                deadline,
                attempts,
                || clock.now(),
                |peer, _, _, until| {
                    let port = peer.address.endpoint.port();
                    ports.push(port);
                    let fault = faults[usize::from(port - 1)];
                    clock.arrive(match fault {
                        Silent | Stall => until,
                        Slow => until - Duration::from_nanos(1),
                        _ => clock.before(until, seed ^ u64::from(port)),
                    });
                    let wire = |kind| AttemptError::Wire(io::Error::from(kind).into());
                    match fault {
                        Refuse => Err(wire(io::ErrorKind::ConnectionRefused)),
                        Silent | Stall => Err(wire(io::ErrorKind::TimedOut)),
                        Close => Err(wire(io::ErrorKind::UnexpectedEof)),
                        Empty => Err(AttemptError::Empty),
                        Oversize => Err(AttemptError::Wire(session::Error::Codec(
                            litepulse_wire::messages::Error::MessageTooLarge,
                        ))),
                        Invalid => root
                            .verify_account(&ADDRESS, &[&[0x81]])
                            .map_err(AttemptError::Invalid),
                        OtherRoot => root
                            .verify_account(&ADDRESS, &[b"another root"])
                            .map_err(AttemptError::Invalid),
                        Slow | Honest => root
                            .verify_account(&ADDRESS, &[EMPTY_TRIE])
                            .map_err(AttemptError::Invalid),
                    }
                },
            );
            // The referee: the first peer that answers honestly supplies the
            // answer, and nothing else ever does.
            let answers = |fault| matches!(fault, Honest | Slow);
            let context = format!("faults {faults:?}, attempts {ports:?}");
            match (faults, outcome) {
                ([first, _], Ok((value, peer))) if answers(first) => {
                    assert_eq!(ports, [1], "{context}");
                    assert_eq!(peer.address.endpoint.port(), 1, "{context}");
                    assert_eq!(value.root(), expected_root, "{context}");
                    assert_eq!(value.value(), &None, "{context}");
                }
                ([_, second], Ok((value, peer))) if answers(second) => {
                    assert_eq!(ports, [1, 2], "{context}");
                    assert_eq!(peer.address.endpoint.port(), 2, "{context}");
                    assert_eq!(value.root(), expected_root, "{context}");
                    assert_eq!(value.value(), &None, "{context}");
                }
                ([first, second], Err(PoolError::Deadline(failures)))
                    if !answers(first) && matches!(second, Silent | Stall) =>
                {
                    assert_eq!(
                        (ports.as_slice(), failures.len()),
                        (&[1, 2][..], 2),
                        "{context}"
                    );
                    assert_eq!(clock.now(), deadline, "{context}");
                }
                ([first, second], Err(PoolError::Exhausted(failures)))
                    if !answers(first) && !answers(second) =>
                {
                    assert_eq!(
                        (ports.as_slice(), failures.len()),
                        (&[1, 2][..], 2),
                        "{context}"
                    );
                    assert!(clock.now() < deadline, "{context}");
                }
                (_, Ok(_)) => panic!("{context}: an answer the referee did not expect"),
                (_, Err(error)) => panic!("{context}: {error:?}"),
            }
            assert!(clock.now() <= deadline, "{context}");

            // A value that passed the kernel's checks as its attempt's
            // deadline expired is still the request's answer: the deadline
            // stops new attempts, it does not discard checked work.
            let clock = Clock::new();
            let deadline = clock.now() + RPC_DEADLINE;
            let (late, _) = pool
                .exchange_with(
                    protocol,
                    Requester::Caller,
                    deadline,
                    1,
                    || clock.now(),
                    |_, _, _, until| {
                        clock.arrive(until);
                        root.verify_account(&ADDRESS, &[EMPTY_TRIE])
                            .map_err(AttemptError::Invalid)
                    },
                )
                .unwrap();
            assert_eq!(late.root(), expected_root);
            assert_eq!(clock.now(), deadline);
            // No attempt starts at or after the deadline.
            let expired = pool.exchange_with(
                protocol,
                Requester::Caller,
                deadline,
                attempts,
                || clock.now(),
                |_, _, _, _| -> Result<(), AttemptError<()>> {
                    panic!("an attempt started after the request deadline")
                },
            );
            assert!(matches!(expired, Err(PoolError::Deadline(failures)) if failures.is_empty()));
        };
        // Each fault class against an honest second peer.
        cases(FAULTS.len(), |seed| {
            schedule(
                seed,
                [FAULTS[(seed % FAULTS.len() as u64) as usize], Honest],
            );
        });
        // Pairs drawn by seed: by default every ordered pair once.
        let classes = FAULTS.len() as u64;
        cases(FAULTS.len() * FAULTS.len(), |seed| {
            let pair = seed % (classes * classes);
            schedule(
                seed,
                [
                    FAULTS[(pair / classes) as usize],
                    FAULTS[(pair % classes) as usize],
                ],
            );
        });
    }

    /// The held slots in these tests are released only when a test says so, so any positive wait
    /// shows that a read waited as long as it may; a short one keeps the tests fast.
    const HELD_WAIT: Duration = Duration::from_millis(50);
    /// A state read and a block read. A caller's read waits until its protocol's reply timeout is
    /// left.
    const READS: [Protocol; 2] = [
        Protocol::Snap {
            timeout: NODE_TIMEOUT,
        },
        Protocol::Eth,
    ];

    fn held_read(
        pool: &PeerPool,
        protocol: Protocol,
        requester: Requester,
        deadline: Instant,
    ) -> Result<u16, PoolError<()>> {
        pool.exchange_with(
            protocol,
            requester,
            deadline,
            MAX_OUTBOUND,
            Instant::now,
            |_, _, _, _| -> Result<u16, AttemptError<()>> {
                panic!("an attempt started without a free slot")
            },
        )
        .map(|(port, _)| port)
    }

    /// A request that finds a slot held by another exchange says so: that peer is answering now.
    /// Slots that only wait to redial are busy, so a caller can tell a working peer from an
    /// unavailable one. Background work refuses on a held slot at once; a caller's read refuses
    /// only when no more than one reply timeout is left with every slot still held.
    #[test]
    fn a_held_slot_is_in_use_and_a_waiting_slot_is_busy() {
        for protocol in READS {
            let reply = protocol.reply_timeout();
            let (claim, _) = fixture_state_root(Keccak.hash(EMPTY_TRIE));
            let pool = two_peer_pool(&claim);
            let peers = pool.slots::<()>().unwrap();
            let now = Instant::now();
            for peer in &peers {
                peer.slot.lock().unwrap().defer_redial(now);
            }
            for requester in [Requester::Background, Requester::Caller] {
                let deadline = Instant::now() + RPC_DEADLINE;
                let busy = held_read(&pool, protocol, requester, deadline);
                assert!(
                    matches!(busy, Err(PoolError::Busy)),
                    "{protocol:?} {requester:?}"
                );
            }
            let first = peers[0].slot.lock().unwrap();
            // A caller's wait would last until one reply timeout before the deadline: nothing
            // releases the slot.
            let start = Instant::now();
            let refused = held_read(&pool, protocol, Requester::Background, start + RPC_DEADLINE);
            assert!(matches!(refused, Err(PoolError::InUse)), "{protocol:?}");
            assert!(start.elapsed() < RPC_DEADLINE - reply, "{protocol:?}");
            let second = peers[1].slot.lock().unwrap();
            // With no more than one reply timeout left, a caller's read does not wait.
            let start = Instant::now();
            let refused = held_read(&pool, protocol, Requester::Caller, start + reply);
            assert!(matches!(refused, Err(PoolError::InUse)), "{protocol:?}");
            assert!(start.elapsed() < reply, "{protocol:?}");
            let deadline = Instant::now() + reply + HELD_WAIT;
            let refused = held_read(&pool, protocol, Requester::Caller, deadline);
            assert!(matches!(refused, Err(PoolError::InUse)), "{protocol:?}");
            let returned = Instant::now();
            assert!(
                returned >= deadline - reply && returned < deadline,
                "{protocol:?}"
            );
            drop((first, second));
            let busy = held_read(
                &pool,
                protocol,
                Requester::Caller,
                Instant::now() + RPC_DEADLINE,
            );
            assert!(matches!(busy, Err(PoolError::Busy)), "{protocol:?}");
        }
    }

    /// What a read in its own thread sends back: its deadline, when it returned, and its result.
    type ReadResult = (Instant, Instant, Result<u16, String>);

    /// One caller's read in its own thread, with a deadline WAIT after it starts, counting its
    /// clock reads in READS. A read's first pass reads the clock twice before it waits: against
    /// the deadline before its scan, and for the time left after it.
    fn spawn_read(
        pool: &Arc<PeerPool>,
        protocol: Protocol,
        reads: &Arc<AtomicUsize>,
        wait: Duration,
        results: &std::sync::mpsc::Sender<ReadResult>,
    ) {
        let (pool, reads, results) = (Arc::clone(pool), Arc::clone(reads), results.clone());
        std::thread::spawn(move || {
            let deadline = Instant::now() + wait;
            let result = pool
                .exchange_with(
                    protocol,
                    Requester::Caller,
                    deadline,
                    MAX_OUTBOUND,
                    || {
                        reads.fetch_add(1, Ordering::SeqCst);
                        Instant::now()
                    },
                    |peer, _, _, _| Ok::<_, AttemptError<()>>(peer.address.endpoint.port()),
                )
                .map(|(port, _)| port)
                .map_err(|error| format!("{error:?}"));
            results.send((deadline, Instant::now(), result)).unwrap();
        });
    }

    /// Returns once READS reaches COUNT. A read that waits reaches its second clock read at
    /// once; one that refuses without waiting never does, and the test fails at the bound.
    fn await_reads(reads: &AtomicUsize, count: usize) {
        let bound = Instant::now() + RPC_DEADLINE;
        while reads.load(Ordering::SeqCst) < count {
            assert!(Instant::now() < bound, "a read refused without waiting");
            std::thread::yield_now();
        }
    }

    /// Returns once COUNT callers' reads are counted as waiting.
    fn await_callers(pool: &PeerPool, count: usize) {
        let bound = Instant::now() + RPC_DEADLINE;
        while pool.waiting_requests().0 < count {
            assert!(
                Instant::now() < bound,
                "a caller's read was not counted as waiting"
            );
            std::thread::yield_now();
        }
    }

    /// A caller's read that finds every serving slot held takes the first one released before
    /// its deadline.
    #[test]
    fn a_read_that_finds_every_slot_held_waits_for_a_release() {
        for protocol in READS {
            let (claim, _) = fixture_state_root(Keccak.hash(EMPTY_TRIE));
            let pool = Arc::new(two_peer_pool(&claim));
            let peers = pool.slots::<()>().unwrap();
            let first = pool.try_slot(&peers[0]).unwrap();
            let second = pool.try_slot(&peers[1]).unwrap();
            let reads = Arc::new(AtomicUsize::new(0));
            let (results, finished) = std::sync::mpsc::channel();
            spawn_read(&pool, protocol, &reads, RPC_DEADLINE, &results);
            await_reads(&reads, 2);
            drop(second);
            // A read that returns at all returns by its deadline; a hang never does.
            let (_, _, result) = finished.recv_timeout(RPC_DEADLINE * 2).unwrap();
            assert_eq!(result, Ok(2), "{protocol:?}");
            drop(first);
        }
    }

    /// A shutdown wakes a caller's read waiting on a held slot, which then refuses as closed.
    #[test]
    fn a_shutdown_ends_a_read_waiting_on_a_held_slot() {
        for protocol in READS {
            let (claim, _) = fixture_state_root(Keccak.hash(EMPTY_TRIE));
            let pool = Arc::new(two_peer_pool(&claim));
            let peers = pool.slots::<()>().unwrap();
            let first = pool.try_slot(&peers[0]).unwrap();
            let second = pool.try_slot(&peers[1]).unwrap();
            let reads = Arc::new(AtomicUsize::new(0));
            let (results, finished) = std::sync::mpsc::channel();
            spawn_read(&pool, protocol, &reads, RPC_DEADLINE, &results);
            await_reads(&reads, 2);
            // Both slots are still held, so the shutdown reports them busy.
            assert!(matches!(
                pool.shutdown(Instant::now()),
                Err(PoolError::Busy)
            ));
            let (deadline, returned, result) = finished.recv_timeout(RPC_DEADLINE * 2).unwrap();
            assert_eq!(result, Err("Closed".to_owned()), "{protocol:?}");
            assert!(returned < deadline, "{protocol:?}");
            drop((first, second));
        }
    }

    /// Several callers' reads wait on one slot. Those that run out of time while it is held
    /// refuse as in use, one reply timeout before their deadline; after it is released, each of
    /// the others takes it in turn, since every release wakes the reads still waiting. None
    /// hangs.
    #[test]
    fn waiters_on_one_slot_take_it_in_turn_or_refuse_when_out_of_time() {
        // More readers than the one slot, so a release wakes readers that lose the race for it
        // and wait again.
        const READERS: usize = 4;
        for protocol in READS {
            let reply = protocol.reply_timeout();
            let (claim, _) = fixture_state_root(Keccak.hash(EMPTY_TRIE));
            let pool = Arc::new(two_peer_pool(&claim));
            let peers = pool.slots::<()>().unwrap();
            // The second peer waits to redial: free, but not serving.
            peers[1].slot.lock().unwrap().defer_redial(Instant::now());
            let slot = pool.try_slot(&peers[0]).unwrap();
            let (results, finished) = std::sync::mpsc::channel();
            // Only the long reads are counted: they are all waiting before the slot is released.
            let long = Arc::new(AtomicUsize::new(0));
            let short = Arc::new(AtomicUsize::new(0));
            for _ in 0..READERS {
                spawn_read(&pool, protocol, &short, reply + HELD_WAIT, &results);
                spawn_read(&pool, protocol, &long, RPC_DEADLINE, &results);
            }
            await_reads(&long, 2 * READERS);
            // A read that returns at all returns by its deadline; a hang never does.
            let bound = RPC_DEADLINE * 2;
            for _ in 0..READERS {
                let (deadline, returned, result) = finished.recv_timeout(bound).unwrap();
                assert_eq!(result, Err("InUse".to_owned()), "{protocol:?}");
                assert!(
                    returned >= deadline - reply && returned < deadline,
                    "{protocol:?}"
                );
            }
            drop(slot);
            for _ in 0..READERS {
                let (_, _, result) = finished.recv_timeout(bound).unwrap();
                assert_eq!(result, Ok(1), "{protocol:?}");
            }
        }
    }

    /// While a caller's read waits, background work (the history prefetch, the head follower)
    /// gives way at once, even to a slot just freed, so it cannot take the peer the caller waits
    /// for and make it miss its deadline. Once no caller waits, background work takes a free
    /// slot.
    #[test]
    fn background_work_gives_way_while_a_callers_read_waits() {
        let port = |peer: &Peer, _: &mut Slot, _, _| {
            Ok::<_, AttemptError<()>>(peer.address.endpoint.port())
        };
        for protocol in READS {
            let (claim, _) = fixture_state_root(Keccak.hash(EMPTY_TRIE));
            let pool = Arc::new(two_peer_pool(&claim));
            let peers = pool.slots::<()>().unwrap();
            peers[1].slot.lock().unwrap().defer_redial(Instant::now());
            // Locked directly, so that unlocking it frees the slot without waking the caller.
            let held = peers[0].slot.lock().unwrap();
            let reads = Arc::new(AtomicUsize::new(0));
            let (results, finished) = std::sync::mpsc::channel();
            spawn_read(&pool, protocol, &reads, RPC_DEADLINE, &results);
            await_callers(&pool, 1);
            drop(held);
            let start = Instant::now();
            let background = pool.exchange_with(
                protocol,
                Requester::Background,
                start + RPC_DEADLINE,
                MAX_OUTBOUND,
                Instant::now,
                port,
            );
            assert!(matches!(background, Err(PoolError::InUse)), "{protocol:?}");
            assert!(start.elapsed() < RPC_DEADLINE - protocol.reply_timeout());
            pool.releases.announce();
            let (_, _, result) = finished.recv_timeout(RPC_DEADLINE * 2).unwrap();
            assert_eq!(result, Ok(1), "{protocol:?}");
            let background = pool.exchange_with(
                protocol,
                Requester::Background,
                Instant::now() + RPC_DEADLINE,
                MAX_OUTBOUND,
                Instant::now,
                port,
            );
            assert!(matches!(background, Ok((1, _))), "{protocol:?}");
        }
    }

    /// A request in its own thread on POOL's one slot: its attempt records LABEL in ORDER and
    /// holds the slot for HOLD.
    fn spawn_labelled(
        pool: &Arc<PeerPool>,
        requester: Requester,
        label: &'static str,
        hold: Duration,
        order: &Arc<Mutex<Vec<&'static str>>>,
    ) -> std::thread::JoinHandle<Result<(), String>> {
        let (pool, order) = (Arc::clone(pool), Arc::clone(order));
        std::thread::spawn(move || {
            pool.exchange_with(
                Protocol::Eth,
                requester,
                Instant::now() + RPC_DEADLINE,
                MAX_OUTBOUND,
                Instant::now,
                |_, _, _, _| -> Result<(), AttemptError<()>> {
                    order.lock().unwrap().push(label);
                    std::thread::sleep(hold);
                    Ok(())
                },
            )
            .map(|_| ())
            .map_err(|error| format!("{error:?}"))
        })
    }

    fn await_followers(pool: &PeerPool, count: usize) {
        let bound = Instant::now() + RPC_DEADLINE;
        while pool.waiting_requests().1 < count {
            assert!(
                Instant::now() < bound,
                "a head fetch was not counted as waiting"
            );
            std::thread::yield_now();
        }
    }

    /// While an exchange holds the only slot and callers wait, a head fetch that arrives last
    /// takes the slot as soon as that exchange ends, ahead of every waiting caller: it waits for
    /// one exchange in progress, not for the queue.
    #[test]
    fn a_head_fetch_waits_for_one_exchange_ahead_of_waiting_callers() {
        let (claim, _) = fixture_state_root(Keccak.hash(EMPTY_TRIE));
        let pool = Arc::new(loopback_pool(&claim, [1]));
        let order = Arc::new(Mutex::new(Vec::new()));
        let (release, released) = std::sync::mpsc::channel::<()>();
        let in_progress = {
            let (pool, order) = (Arc::clone(&pool), Arc::clone(&order));
            std::thread::spawn(move || {
                pool.exchange_with(
                    Protocol::Eth,
                    Requester::Caller,
                    Instant::now() + RPC_DEADLINE,
                    MAX_OUTBOUND,
                    Instant::now,
                    |_, _, _, _| -> Result<(), AttemptError<()>> {
                        order.lock().unwrap().push("in progress");
                        released.recv_timeout(RPC_DEADLINE).unwrap();
                        Ok(())
                    },
                )
                .map(|_| ())
                .map_err(|error| format!("{error:?}"))
            })
        };
        while order.lock().unwrap().is_empty() {
            std::thread::yield_now();
        }
        let mut callers = Vec::new();
        for (waiting, label) in ["first caller", "second caller", "third caller"]
            .into_iter()
            .enumerate()
        {
            callers.push(spawn_labelled(
                &pool,
                Requester::Caller,
                label,
                Duration::ZERO,
                &order,
            ));
            await_callers(&pool, waiting + 1);
        }
        let head = spawn_labelled(&pool, Requester::Follower, "head", Duration::ZERO, &order);
        await_followers(&pool, 1);
        release.send(()).unwrap();
        for request in [in_progress, head].into_iter().chain(callers) {
            assert_eq!(request.join().unwrap(), Ok(()));
        }
        assert_eq!(
            *order.lock().unwrap(),
            [
                "in progress",
                "head",
                "first caller",
                "second caller",
                "third caller"
            ]
        );
    }

    /// Waiting callers take a released slot in the order they first waited. A caller that
    /// arrives while others wait goes behind them, even when it finds the slot free before they
    /// wake.
    #[test]
    fn waiting_callers_take_released_slots_in_arrival_order() {
        let (claim, _) = fixture_state_root(Keccak.hash(EMPTY_TRIE));
        let pool = Arc::new(loopback_pool(&claim, [1]));
        let peers = pool.slots::<()>().unwrap();
        let order = Arc::new(Mutex::new(Vec::new()));
        // Locked directly, so that unlocking it frees the slot without waking the waiters.
        let held = peers[0].slot.lock().unwrap();
        let mut requests = Vec::new();
        for (waiting, label) in ["first", "second", "third"].into_iter().enumerate() {
            requests.push(spawn_labelled(
                &pool,
                Requester::Caller,
                label,
                Duration::ZERO,
                &order,
            ));
            await_callers(&pool, waiting + 1);
        }
        drop(held);
        requests.push(spawn_labelled(
            &pool,
            Requester::Caller,
            "late",
            Duration::ZERO,
            &order,
        ));
        await_callers(&pool, 4);
        assert!(
            order.lock().unwrap().is_empty(),
            "a request passed the waiting callers"
        );
        pool.releases.announce();
        for request in requests {
            assert_eq!(request.join().unwrap(), Ok(()));
        }
        assert_eq!(*order.lock().unwrap(), ["first", "second", "third", "late"]);
    }

    /// A waiting caller that takes a slot leaves the queue at once, so the caller behind it
    /// takes another free slot while the first exchange is still in progress.
    #[test]
    fn a_caller_that_takes_a_slot_lets_the_next_take_another() {
        let (claim, _) = fixture_state_root(Keccak.hash(EMPTY_TRIE));
        let pool = Arc::new(loopback_pool(&claim, [1, 2]));
        let peers = pool.slots::<()>().unwrap();
        let held: Vec<_> = peers.iter().map(|peer| peer.slot.lock().unwrap()).collect();
        let (started, second_started) = std::sync::mpsc::channel::<()>();
        let first = {
            let pool = Arc::clone(&pool);
            std::thread::spawn(move || {
                pool.exchange_with(
                    Protocol::Eth,
                    Requester::Caller,
                    Instant::now() + RPC_DEADLINE,
                    MAX_OUTBOUND,
                    Instant::now,
                    |_, _, _, _| -> Result<bool, AttemptError<()>> {
                        Ok(second_started.recv_timeout(RPC_DEADLINE).is_ok())
                    },
                )
                .map(|(overlapped, _)| overlapped)
                .map_err(|error| format!("{error:?}"))
            })
        };
        await_callers(&pool, 1);
        let second = {
            let pool = Arc::clone(&pool);
            std::thread::spawn(move || {
                pool.exchange_with(
                    Protocol::Eth,
                    Requester::Caller,
                    Instant::now() + RPC_DEADLINE,
                    MAX_OUTBOUND,
                    Instant::now,
                    |_, _, _, _| -> Result<(), AttemptError<()>> {
                        started.send(()).unwrap();
                        Ok(())
                    },
                )
                .map(|_| ())
                .map_err(|error| format!("{error:?}"))
            })
        };
        await_callers(&pool, 2);
        drop(held);
        pool.releases.announce();
        assert_eq!(second.join().unwrap(), Ok(()));
        assert_eq!(
            first.join().unwrap(),
            Ok(true),
            "the second caller waited for the first caller's exchange"
        );
    }

    /// The block fetchers hand their requester to the pool: with every slot held, a caller's
    /// fetch waits until one reply timeout is left, and background work refuses at once.
    #[test]
    fn block_fetches_wait_only_for_a_caller() {
        let (claim, _) = fixture_state_root(Keccak.hash(EMPTY_TRIE));
        let pool = two_peer_pool(&claim);
        let peers = pool.slots::<()>().unwrap();
        let held = (peers[0].slot.lock().unwrap(), peers[1].slot.lock().unwrap());
        let body = crate::history::empty_body_fixture();
        let header =
            crate::head::fixture_header(body.header().hash(), body.header().wire()).unwrap();
        let request = Eth::GetBlockBodies {
            id: 0,
            hashes: vec![header.hash()],
        };
        let eth = |requester, deadline| {
            let verify = |_, _: &[u8]| Ok::<_, Infallible>(());
            let counts = &mut WaveCounts::default();
            let result =
                pool.eth_observed(&request, requester, deadline, MAX_OUTBOUND, counts, verify);
            matches!(result, Err(PoolError::InUse))
        };
        let body_fetch = |requester, deadline| {
            let counts = &mut WaveCounts::default();
            let header = Arc::clone(&header);
            let result = crate::history::fetch_body_observed(
                &pool,
                requester,
                header,
                deadline,
                MAX_OUTBOUND,
                counts,
            );
            matches!(result, Err(PoolError::InUse))
        };
        let receipt_fetch = |requester, deadline| {
            let counts = &mut WaveCounts::default();
            let result = crate::receipts::fetch_observed(
                &pool,
                requester,
                &body,
                deadline,
                MAX_OUTBOUND,
                counts,
            );
            matches!(result, Err(PoolError::InUse))
        };
        // Whether a fetch by REQUESTER with DEADLINE refused as in use.
        type Fetch<'a> = &'a dyn Fn(Requester, Instant) -> bool;
        let fetches: [(&str, Fetch<'_>); 3] = [
            ("eth_observed", &eth),
            ("fetch_body_observed", &body_fetch),
            ("receipts::fetch_observed", &receipt_fetch),
        ];
        let reply = Protocol::Eth.reply_timeout();
        for (name, fetch) in fetches {
            let start = Instant::now();
            assert!(fetch(Requester::Background, start + RPC_DEADLINE), "{name}");
            assert!(start.elapsed() < RPC_DEADLINE - reply, "{name}");
            let deadline = Instant::now() + reply + HELD_WAIT;
            assert!(fetch(Requester::Caller, deadline), "{name}");
            assert!(Instant::now() >= deadline - reply, "{name} did not wait");
        }
        drop(held);
    }

    #[test]
    fn peer_redial_cooldown_expires_at_thirty_five_seconds() {
        let start = Instant::now();
        let cooldown = Duration::from_secs(35);
        let mut slot = Slot::default();
        assert!(slot.can_exchange(start));

        slot.defer_redial(start);
        assert!(!slot.can_exchange(start));
        assert!(!slot.can_exchange(start + cooldown - Duration::from_nanos(1)));
        let first_retry = start + cooldown;
        assert!(slot.can_exchange(first_retry));

        slot.defer_redial(first_retry);
        assert!(!slot.can_exchange(first_retry));
        assert!(slot.can_exchange(first_retry + cooldown));
    }

    #[test]
    fn transaction_broadcast_caps_successes_and_skips_failed_writes() {
        let mut attempted = Vec::new();
        let candidates = 0..=(2 * MAX_TRANSACTION_RECIPIENTS);
        let sent = relay_transaction(candidates, |peer| {
            attempted.push(peer);
            Ok(if peer % 2 == 1 {
                Delivery::Written
            } else {
                Delivery::Failed
            })
        })
        .unwrap();
        assert_eq!(sent, MAX_TRANSACTION_RECIPIENTS);
        assert_eq!(
            attempted,
            (0..2 * MAX_TRANSACTION_RECIPIENTS).collect::<Vec<_>>()
        );
    }

    #[test]
    fn transaction_broadcast_names_why_nothing_was_sent() {
        use Delivery::{Busy, Failed, Gone};
        let outcome = |deliveries: &[Delivery]| {
            relay_transaction(deliveries.iter().copied(), Ok).map_err(|error| error.to_string())
        };
        let no_peers = BroadcastError::NoPeers.to_string();
        let busy = BroadcastError::Busy.to_string();
        let failed = BroadcastError::WriteFailed.to_string();
        assert_eq!(outcome(&[]), Err(no_peers.clone()));
        assert_eq!(outcome(&[Gone, Gone]), Err(no_peers));
        assert_eq!(outcome(&[Gone, Busy]), Err(busy.clone()));
        assert_eq!(outcome(&[Busy, Busy]), Err(busy));
        assert_eq!(outcome(&[Busy, Failed, Gone]), Err(failed.clone()));
        assert_eq!(outcome(&[Failed, Busy]), Err(failed));
    }

    /// Every sequence of per-peer results up to one past the recipient cap,
    /// against the rule the refusal table states: success with the number of
    /// writes, capped, if any write completed before an error; otherwise the
    /// first error, else a failed write, else a busy session, else no peers.
    #[test]
    fn transaction_broadcast_outcome_over_every_short_sequence() {
        #[derive(Clone, Copy, Debug)]
        enum Step {
            Deliver(Delivery),
            Stop(fn() -> BroadcastError),
        }
        let steps = [
            Step::Deliver(Delivery::Written),
            Step::Deliver(Delivery::Busy),
            Step::Deliver(Delivery::Gone),
            Step::Deliver(Delivery::Failed),
            Step::Stop(|| BroadcastError::Deadline),
            Step::Stop(|| BroadcastError::Closed),
        ];
        let expected = |sequence: &[Step]| -> (Result<usize, String>, usize) {
            let mut sent = 0;
            for (index, step) in sequence.iter().enumerate() {
                match step {
                    Step::Deliver(Delivery::Written) => sent += 1,
                    Step::Deliver(_) => {}
                    Step::Stop(error) if sent == 0 => return (Err(error().to_string()), index + 1),
                    Step::Stop(_) => return (Ok(sent), index + 1),
                }
                if sent == MAX_TRANSACTION_RECIPIENTS {
                    return (Ok(sent), index + 1);
                }
            }
            let seen = |wanted| {
                sequence
                    .iter()
                    .any(|step| matches!(step, Step::Deliver(found) if *found == wanted))
            };
            let result = if sent > 0 {
                Ok(sent)
            } else if seen(Delivery::Failed) {
                Err(BroadcastError::WriteFailed.to_string())
            } else if seen(Delivery::Busy) {
                Err(BroadcastError::Busy.to_string())
            } else {
                Err(BroadcastError::NoPeers.to_string())
            };
            (result, sequence.len())
        };
        let mut sequences = vec![Vec::new()];
        let mut checked = 0;
        while let Some(sequence) = sequences.pop() {
            let mut offered = 0;
            let actual = relay_transaction(sequence.iter().copied(), |step| {
                offered += 1;
                match step {
                    Step::Deliver(delivery) => Ok(delivery),
                    Step::Stop(error) => Err(error()),
                }
            })
            .map_err(|error| error.to_string());
            assert_eq!((actual, offered), expected(&sequence), "{sequence:?}");
            checked += 1;
            // A stop or the cap ends the offers, so longer sequences add nothing.
            let open = !matches!(sequence.last(), Some(Step::Stop(_)));
            if open && sequence.len() <= MAX_TRANSACTION_RECIPIENTS && sent_before_cap(&sequence) {
                for step in steps {
                    let mut longer = sequence.clone();
                    longer.push(step);
                    sequences.push(longer);
                }
            }
        }
        assert!(checked > MAX_TRANSACTION_RECIPIENTS);

        fn sent_before_cap(sequence: &[Step]) -> bool {
            sequence
                .iter()
                .filter(|step| matches!(step, Step::Deliver(Delivery::Written)))
                .count()
                < MAX_TRANSACTION_RECIPIENTS
        }
    }

    #[test]
    fn transaction_broadcast_preserves_partial_success_on_shutdown() {
        let sent = relay_transaction(
            [
                Ok(Delivery::Busy),
                Ok(Delivery::Written),
                Err(BroadcastError::Closed),
            ],
            |outcome| outcome,
        )
        .unwrap();
        assert_eq!(sent, 1);
        assert!(matches!(
            relay_transaction([Err(BroadcastError::Deadline)], |outcome| outcome),
            Err(BroadcastError::Deadline)
        ));
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("litepulse-peer-test-{}-{id}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fixture_enode() -> String {
        let key = SecretKey::from_slice(&[1; 32]).unwrap().public_key();
        let point = key.to_sec1_point(false);
        hex::encode(&point.as_bytes()[1..])
    }

    #[test]
    fn fixed_and_remembered_endpoints_share_one_slot_per_identity() {
        let tmp = TempDir::new();
        let fixed = tmp.0.join("fixed");
        let remembered = tmp.0.join("remembered");
        let key = tmp.0.join("nodekey");
        let enode = fixture_enode();
        fs::write(
            &fixed,
            format!("# fixed\nenode://{enode}@[::1]:30303?discport=0\n"),
        )
        .unwrap();
        fs::write(&remembered, format!("enode://{enode}@127.0.0.1:30304\n")).unwrap();
        let a = PeerPool::with_remembered(&fixed, &key, Some(&remembered)).unwrap();
        let b = PeerPool::new(&fixed, &key).unwrap();
        assert_eq!(a.status().unwrap().configured, 1);
        assert_eq!(
            a.peers.read().unwrap()[0].address.endpoint,
            "[::1]:30303".parse().unwrap()
        );
        assert_eq!(
            a.secret.as_ref().unwrap().public_key(),
            b.secret.as_ref().unwrap().public_key()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(key).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn a_request_requires_head_and_shutdown_refuses_new_work() {
        let tmp = TempDir::new();
        let peers = tmp.0.join("peers");
        fs::write(
            &peers,
            format!("enode://{}@127.0.0.1:30303\n", fixture_enode()),
        )
        .unwrap();
        let pool = PeerPool::new(&peers, tmp.0.join("nodekey")).unwrap();
        let deadline = Instant::now();
        let request = Eth::GetBlockBodies {
            id: 1,
            hashes: Vec::new(),
        };
        let verify = |_, _: &[u8]| Ok::<_, Infallible>(());
        let mut counts = WaveCounts::default();
        assert!(matches!(
            pool.eth_observed(&request, Requester::Caller, deadline, 0, &mut counts, verify),
            Err(PoolError::Exhausted(attempts)) if attempts.is_empty()
        ));
        assert_eq!(counts, WaveCounts::default());
        assert!(matches!(
            pool.eth(&request, Requester::Caller, deadline, verify),
            Err(PoolError::NoHead)
        ));
        pool.set_head(Head {
            number: 0,
            timestamp: 0,
            hash: litepulse_wire::chain::genesis(),
        })
        .unwrap();
        assert!(matches!(
            pool.eth(&request, Requester::Caller, deadline, verify),
            Err(PoolError::Deadline(attempts)) if attempts.is_empty()
        ));
        pool.shutdown(deadline).unwrap();
        assert!(matches!(
            pool.eth(&request, Requester::Caller, deadline, verify),
            Err(PoolError::Closed)
        ));
        assert!(pool.status().unwrap().closed);
    }

    #[test]
    fn simultaneous_creators_use_the_same_complete_node_key() {
        let tmp = TempDir::new();
        let path = tmp.0.join("nodekey");
        let (first, second) = std::thread::scope(|scope| {
            let first = scope.spawn(|| load_key_with_guard(&path, None).unwrap().public_key());
            let second = scope.spawn(|| load_key_with_guard(&path, None).unwrap().public_key());
            (first.join().unwrap(), second.join().unwrap())
        });
        assert_eq!(first, second);
        assert_eq!(first, read_key(&path).unwrap().public_key());
        assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 1);
    }

    fn remembered_enode(seed: u8, port: u16) -> Enode {
        Enode {
            key: SecretKey::from_slice(&[seed; 32]).unwrap().public_key(),
            endpoint: SocketAddr::from(([127, 0, 0, 1], port)),
        }
    }

    #[test]
    fn remembered_peers_restart_with_a_bounded_unique_order() {
        let tmp = TempDir::new();
        let path = tmp.0.join("good-peers.txt");
        let book = RememberedPeers::load(&path, None).unwrap();
        let last = u8::try_from(MAX_REMEMBERED_PEERS + 1).unwrap();
        for seed in 1..=last {
            book.record(&remembered_enode(seed, 30303)).unwrap();
        }
        let recovered = RememberedPeers::load(&path, None).unwrap();
        {
            let state = recovered.state.lock().unwrap();
            assert_eq!(state.nodes.len(), MAX_REMEMBERED_PEERS);
            assert_eq!(state.nodes[0].key, remembered_enode(last, 30303).key);
            assert_eq!(
                state.nodes.last().unwrap().key,
                remembered_enode(2, 30303).key
            );
        }
        recovered.record(&remembered_enode(last, 30304)).unwrap();
        let after_update = RememberedPeers::load(&path, None).unwrap();
        assert_eq!(
            after_update.state.lock().unwrap().nodes[0].endpoint.port(),
            30304
        );
        assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 1);
    }

    #[test]
    fn disk_guard_refuses_peer_publication_without_changing_the_book() {
        let tmp = TempDir::new();
        let path = tmp.0.join("good-peers.txt");
        let guard = Arc::new(
            disk::DiskGuard::new(
                &tmp.0,
                Vec::new(),
                disk::DiskLimits {
                    execution: 1,
                    total: 1,
                },
            )
            .unwrap(),
        );
        let book = RememberedPeers::load(&path, Some(guard)).unwrap();
        assert!(matches!(
            book.record(&remembered_enode(1, 30303)),
            Err(PersistenceError::Disk(disk::Error::Exceeded { .. }))
        ));
        assert!(book.state.lock().unwrap().nodes.is_empty());
        assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 0);
    }

    #[test]
    fn snap_profile_checks_response_budget_and_code_count_before_dialing() {
        let key = [0; size_of::<Hash>()];
        let account = Snap::GetAccountRange {
            id: 1,
            root: key,
            origin: key,
            limit: key,
            bytes: 1, // The singleton range still includes its proof.
        };
        let codes = |count, bytes| Snap::GetByteCodes {
            id: 2,
            hashes: vec![key; count],
            bytes,
        };
        assert_eq!(
            check_snap_requests(std::slice::from_ref(&account)),
            Ok(RANGE_TIMEOUT)
        );
        assert_eq!(
            check_snap_requests(&[
                account.clone(),
                codes(SNAP_CODE_LOOKUP_LIMIT, SNAP_RESPONSE_LIMIT)
            ]),
            Ok(NODE_TIMEOUT),
        );
        assert_eq!(
            check_snap_requests(&[account.clone(), account]),
            Err(SnapRefusal::DuplicateId(1)),
        );
        assert_eq!(
            check_snap_requests(&[codes(SNAP_CODE_LOOKUP_LIMIT + 1, SNAP_RESPONSE_LIMIT)]),
            Err(SnapRefusal::CodeLookupLimit(2)),
        );
        assert_eq!(
            check_snap_requests(&[codes(1, SNAP_RESPONSE_LIMIT + 1)]),
            Err(SnapRefusal::ResponseBudget(2)),
        );
    }

    #[test]
    fn eth_counts_an_observed_frame_even_when_the_reply_is_refused() {
        let frame = MessageSize {
            raw: 9,
            compressed: 10,
            wire: 64,
        };
        let timing = RequestTiming {
            sent: Some(frame),
            received: Some(frame),
            ..RequestTiming::default()
        };
        let mut counts = WaveCounts::default();
        counts.record_attempt([(&timing, false)]);
        assert_eq!(counts.waves, 1);
        assert_eq!(counts.messages_sent, 1);
        assert_eq!(counts.messages_completed, 0);
        assert_eq!(counts.bytes_sent, frame.wire);
        assert_eq!(counts.bytes_received, frame.wire);
        assert_eq!(counts.payload_bytes_sent, frame.raw);
        assert_eq!(counts.payload_bytes_received, frame.raw);

        counts.record_attempt([(&timing, true)]);
        assert_eq!(counts.waves, 2);
        assert_eq!(counts.messages_completed, 1);
    }

    #[test]
    fn partial_wave_counts_frames_and_empty_ranges_remain_available_to_verify() {
        let key = [0; size_of::<Hash>()];
        let mut entries = [
            SnapExchange::new(Snap::GetAccountRange {
                id: 1,
                root: key,
                origin: key,
                limit: key,
                bytes: 1,
            }),
            SnapExchange::new(Snap::GetStorageRanges {
                id: 2,
                root: key,
                accounts: vec![key],
                origin: &key,
                limit: &key,
                bytes: 1,
            }),
        ];
        let frame = MessageSize {
            raw: 4,
            compressed: 5,
            wire: 64,
        };
        for entry in &mut entries {
            entry.timing.sent = Some(frame);
        }
        let storage = Snap::StorageRanges {
            id: 2,
            slots: Vec::new(),
            proof: Vec::new(),
        };
        entries[1].response = Some(Response {
            payload: storage.encode(),
            empty: true,
        });
        entries[1].timing.received = Some(frame);
        let mut counts = WaveCounts::default();
        counts.record_wave(&entries);
        assert_eq!(counts.waves, 1);
        assert_eq!(counts.messages_sent, 2);
        assert_eq!(counts.messages_completed, 1);
        assert_eq!(counts.bytes_sent, 2 * frame.wire);
        assert_eq!(counts.bytes_received, frame.wire);
        assert_eq!(counts.payload_bytes_received, frame.raw);
        assert!(matches!(
            snap_replies::<Infallible>(&entries),
            Err(AttemptError::MissingReply(1))
        ));

        let account = Snap::AccountRange {
            id: 1,
            accounts: Vec::new(),
            proof: Vec::new(),
        };
        entries[0].response = Some(Response {
            payload: account.encode(),
            empty: true,
        });
        assert_eq!(
            snap_replies::<Infallible>(&entries).unwrap(),
            vec![account, storage]
        );
    }

    #[test]
    fn each_network_remembers_its_peers_apart() {
        let datadir = Path::new("data");
        assert_eq!(
            remembered_path(datadir, Network::PulseChain),
            datadir.join("p2p").join("verified-peers.txt")
        );
        assert_eq!(
            remembered_path(datadir, Network::PulseChainTestnetV4),
            datadir
                .join("p2p")
                .join("pulsechain-testnet-v4")
                .join("verified-peers.txt")
        );
    }
}
