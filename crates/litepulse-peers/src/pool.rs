use std::{
    collections::BTreeMap,
    num::{NonZeroU32, NonZeroUsize},
    sync::{Arc, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime},
};

use k256::SecretKey;
use litepulse_wire::{
    discovery::Neighbor,
    messages::{Eth, Snap},
    session::{
        self, ConnectionObservation, RequestTiming, Response, Session, SnapExchange, SocketBytes,
    },
};

use crate::{
    Life, PeerId, Probe, ProbeError, Remembered, VerifiedAccount,
    discovery::{DiscoveredCandidate, is_public},
    lifecycle::{Ledger, Resting},
    probe::{Negotiated, Probing},
};

const CLIENT: &str = concat!("LitePulse/", env!("CARGO_PKG_VERSION"));

#[derive(Clone, Copy, Debug)]
pub enum Order {
    Any,
    SignedFirst(Widen),
    SignedOnly,
    CompatibleFork,
}

#[derive(Clone, Copy, Debug)]
pub enum Widen {
    DiscoveryExhausted,
    Idle(Duration),
}

#[derive(Clone, Copy, Debug)]
pub struct DialPolicy {
    pub order: Order,
    /// After obtaining a serving session, launch only for unfilled hold slots.
    pub adaptive: bool,
    pub probe_timeout: Duration,
    /// Hold target. A census uses zero and releases every session.
    pub hold: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub inflight: NonZeroUsize,
    pub identities: NonZeroUsize,
    pub attempts: NonZeroUsize,
    pub attempts_per_identity: NonZeroU32,
    pub connect_timeout: Duration,
    pub retry_delay: Duration,
    pub refusal_delay: Duration,
}

#[derive(Debug)]
pub enum PoolError {
    Limits,
    Clock,
    WorkerSpawn(std::io::Error),
    WorkerPanicked,
    WorkerState,
}

impl std::fmt::Display for PoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "peer pool: {self:?}")
    }
}

impl std::error::Error for PoolError {}

#[derive(Debug)]
pub enum AttemptOutcome {
    Verified,
    Censored,
    Connect(session::Error),
    Probe(ProbeError),
}

impl AttemptOutcome {
    pub fn disconnect(&self) -> Option<Option<u8>> {
        match self {
            Self::Connect(session::Error::Disconnected(reason))
            | Self::Probe(ProbeError::Wire(session::Error::Disconnected(reason))) => Some(*reason),
            _ => None,
        }
    }
}

pub struct Attempt {
    pub peer: Neighbor,
    pub started: Instant,
    pub ended: Instant,
    pub released: Instant,
    pub connect_elapsed: Duration,
    pub connection: ConnectionObservation,
    pub probe: Probe,
    pub probe_elapsed: Option<Duration>,
    pub probe_answer: Option<Vec<u8>>,
    pub cutoff: bool,
    pub measured_bytes: SocketBytes,
    pub close_bytes: SocketBytes,
    pub outcome: AttemptOutcome,
}

pub struct ServingPeer {
    peer: Neighbor,
    verified_at: SystemTime,
    proof: VerifiedAccount,
    round_trip: Duration,
    session: Session,
}

impl ServingPeer {
    pub fn peer(&self) -> &Neighbor {
        &self.peer
    }

    pub fn proof(&self) -> &VerifiedAccount {
        &self.proof
    }

    pub fn probe_round_trip(&self) -> Duration {
        self.round_trip
    }

    pub fn remembered(&self) -> Remembered {
        Remembered {
            peer: self.peer.clone(),
            verified_at: self.verified_at,
        }
    }
}

/// Request access to one verified session. The borrow pins it to its identity
/// until the request finishes. Verify each reply against its own trusted root.
pub struct SessionRequests<'a>(&'a mut Session);

impl SessionRequests<'_> {
    pub fn request_snap(
        &mut self,
        request: &Snap<'_>,
        until: Instant,
        timing: &mut RequestTiming,
    ) -> Result<Response, session::Error> {
        self.0.request_snap(request, until, timing)
    }

    pub fn request_eth(
        &mut self,
        request: &Eth<'_>,
        until: Instant,
        timing: &mut RequestTiming,
    ) -> Result<Response, session::Error> {
        self.0.request_eth(request, until, timing)
    }

    pub fn exchange_snap_batch(
        &mut self,
        requests: &mut [SnapExchange<'_>],
        until: Instant,
    ) -> Result<(), session::Error> {
        self.0.exchange_snap_batch(requests, until)
    }

    pub fn poll_peer(&mut self, until: Instant) -> Result<bool, session::Error> {
        self.0.poll_peer(until)
    }

    pub fn socket_bytes(&self) -> SocketBytes {
        self.0.socket_bytes()
    }
}

struct Address {
    peer: Neighbor,
    signed: Option<Neighbor>,
    predicted: bool,
    fork_only: bool,
    remembered: bool,
    sequence: usize,
    attempts: u32,
}

struct Completion {
    id: PeerId,
    attempt: Attempt,
    serving: Option<ServingPeer>,
    stop: Instant,
}

/// Owns at most one connection attempt or serving session per node identity.
/// The caller drives discovery, supplies the current root at launch, and calls
/// retire after loss of a serving session. Socket workers finish before drop.
pub struct PeerPool {
    key: Arc<SecretKey>,
    policy: DialPolicy,
    limits: Limits,
    ledger: Ledger<ServingPeer>,
    addresses: BTreeMap<PeerId, Address>,
    tx: mpsc::Sender<Completion>,
    rx: mpsc::Receiver<Completion>,
    workers: BTreeMap<PeerId, JoinHandle<()>>,
    attempts: usize,
    idle_since: Instant,
    discovery_exhausted: bool,
    widened: bool,
}

impl PeerPool {
    pub fn new(
        key: Arc<SecretKey>,
        policy: DialPolicy,
        limits: Limits,
        start: Instant,
    ) -> Result<Self, PoolError> {
        if policy.probe_timeout.is_zero()
            || limits.connect_timeout.is_zero()
            || limits.retry_delay.is_zero()
            || limits.refusal_delay < limits.retry_delay
            || policy.hold > limits.identities.get()
            || matches!(policy.order, Order::SignedFirst(Widen::Idle(wait)) if wait.is_zero())
        {
            return Err(PoolError::Limits);
        }
        let (tx, rx) = mpsc::channel();
        Ok(Self {
            key,
            policy,
            limits,
            ledger: Ledger::new(limits.inflight),
            addresses: BTreeMap::new(),
            tx,
            rx,
            workers: BTreeMap::new(),
            attempts: 0,
            idle_since: start,
            discovery_exhausted: false,
            widened: false,
        })
    }

    pub fn discovery_exhausted(&mut self) {
        self.discovery_exhausted = true;
    }

    fn offer(&mut self, address: Address) {
        if (!is_public(&address.peer)
            && address.signed.as_ref().is_none_or(|peer| !is_public(peer)))
            || address.peer.key == self.key.public_key()
        {
            return;
        }
        let id = address.peer.node_id();
        if let Some(old) = self.addresses.get_mut(&id) {
            if address.signed.is_some() {
                if old.remembered {
                    old.peer = address.signed.as_ref().unwrap_or(&address.peer).clone();
                } else {
                    old.peer = address.peer;
                }
                old.signed = address.signed;
                old.predicted = address.predicted;
                old.fork_only = address.fork_only;
            }
        } else if self.addresses.len() < self.limits.identities.get() {
            self.ledger.learn(id, address.remembered);
            self.addresses.insert(id, address);
        }
    }

    pub fn offer_remembered(&mut self, record: Remembered) {
        self.offer(Address {
            peer: record.peer,
            signed: None,
            predicted: false,
            fork_only: false,
            remembered: true,
            sequence: self.addresses.len(),
            attempts: 0,
        });
    }

    pub fn offer_discovered(&mut self, candidate: &DiscoveredCandidate, probe: Probe) {
        let fork_only = candidate
            .enr
            .as_ref()
            .and_then(|record| record.fork_id())
            .is_some_and(|fork| probe.head.accepts_fork(fork));
        let signed = candidate.signed_peer();
        self.offer(Address {
            peer: candidate.learned.neighbor.clone(),
            predicted: candidate.predicted_peer.is_some(),
            signed,
            fork_only,
            remembered: false,
            sequence: self.addresses.len(),
            attempts: 0,
        });
    }

    pub fn life(&self, id: PeerId) -> Option<Life> {
        self.ledger.life(id)
    }

    pub fn attempts(&self) -> usize {
        self.attempts
    }

    pub fn inflight(&self) -> usize {
        self.ledger.inflight()
    }

    pub fn serving(&self) -> impl Iterator<Item = (PeerId, &ServingPeer)> {
        self.ledger.serving()
    }

    /// Obtain request access after inspecting the serving peer's identity and
    /// RTT. Pass terminal wire errors to `retire` before requesting again.
    pub fn session(&mut self, id: PeerId) -> Option<SessionRequests<'_>> {
        self.ledger
            .serving_mut(id)
            .map(|peer| SessionRequests(&mut peer.session))
    }

    /// Call after a failed service request or session poll. A disconnect always
    /// receives the refusal delay, including a Disconnect without a reason.
    pub fn retire(
        &mut self,
        id: PeerId,
        error: Option<&session::Error>,
        now: Instant,
    ) -> Result<bool, PoolError> {
        let refused = matches!(error, Some(session::Error::Disconnected(_)));
        let (cause, until) = self.rest(now, refused, false)?;
        Ok(self.ledger.retire(id, cause, until).is_some())
    }

    fn rest(
        &self,
        now: Instant,
        refused: bool,
        silent: bool,
    ) -> Result<(Resting, Instant), PoolError> {
        let (cause, delay) = if refused {
            (Resting::Refused, self.limits.refusal_delay)
        } else if silent {
            (Resting::Silent, self.limits.retry_delay)
        } else {
            (Resting::CoolingDown, self.limits.retry_delay)
        };
        Ok((cause, now.checked_add(delay).ok_or(PoolError::Clock)?))
    }

    /// Fill available slots at the current head. An attempt keeps its slot
    /// through connection, SNAP negotiation and proof verification.
    pub fn launch(&mut self, probe: Probe, stop: Instant) -> Result<(), PoolError> {
        let target = self.policy.hold;
        let held = self.serving().count();
        let capacity = if held != 0 && self.policy.adaptive {
            self.limits.inflight.get().min(target.saturating_sub(held))
        } else {
            self.limits.inflight.get()
        };
        if target != 0 && held >= target {
            return Ok(());
        }
        while self.inflight() < capacity && self.attempts < self.limits.attempts.get() {
            let now = Instant::now();
            if now >= stop {
                break;
            }
            let Some((id, peer)) = self.next(now) else {
                break;
            };
            if !self.ledger.begin(id, now) {
                return Err(PoolError::WorkerState);
            }
            let key = self.key.clone();
            let tx = self.tx.clone();
            let dial_stop = now
                .checked_add(self.limits.connect_timeout)
                .unwrap_or(stop)
                .min(stop);
            let window = AttemptWindow {
                started: now,
                dial_stop,
                stop,
                wait: self.policy.probe_timeout,
            };
            let worker = thread::Builder::new().spawn(move || {
                let completion = attempt(id, peer, &key, probe, window);
                let _ = tx.send(completion);
            });
            let worker = match worker {
                Ok(worker) => worker,
                Err(error) => {
                    let rest = self.rest(now, false, false)?;
                    self.ledger.finish(id, Err(rest));
                    return Err(PoolError::WorkerSpawn(error));
                }
            };
            self.workers.insert(id, worker);
            let Some(address) = self.addresses.get_mut(&id) else {
                return Err(PoolError::WorkerState);
            };
            address.attempts = address.attempts.saturating_add(1);
            self.attempts = self.attempts.saturating_add(1);
        }
        Ok(())
    }

    fn next(&mut self, now: Instant) -> Option<(PeerId, Neighbor)> {
        let choose = |widened: bool| {
            self.addresses
                .iter()
                .filter_map(|(id, address)| {
                    if !self.ledger.ready(*id, now)
                        || address.attempts >= self.limits.attempts_per_identity.get()
                    {
                        return None;
                    }
                    let (rank, endpoint) = if address.remembered && address.attempts == 0 {
                        (0, &address.peer)
                    } else {
                        match self.policy.order {
                            Order::Any => (
                                2,
                                address
                                    .signed
                                    .as_ref()
                                    .filter(|_| address.predicted)
                                    .unwrap_or(&address.peer),
                            ),
                            Order::CompatibleFork if address.fork_only => {
                                (1, address.signed.as_ref()?)
                            }
                            Order::SignedOnly | Order::SignedFirst(_) if address.predicted => {
                                (1, address.signed.as_ref()?)
                            }
                            Order::SignedFirst(_) if widened => (2, &address.peer),
                            _ => return None,
                        }
                    };
                    is_public(endpoint).then(|| ((rank, address.sequence), (*id, endpoint.clone())))
                })
                .min_by_key(|(rank, _)| *rank)
                .map(|(_, next)| next)
        };
        if let Some(next) = choose(self.widened) {
            if matches!(self.policy.order, Order::SignedFirst(_))
                && self
                    .addresses
                    .get(&next.0)
                    .is_some_and(|address| address.predicted)
            {
                self.idle_since = now;
            }
            return Some(next);
        }
        if !self.widened
            && let Order::SignedFirst(rule) = self.policy.order
            && (self.discovery_exhausted
                || matches!(rule, Widen::Idle(wait) if now.saturating_duration_since(self.idle_since) >= wait))
        {
            self.widened = true;
            return choose(true);
        }
        None
    }

    pub fn receive(&mut self, wait: Duration) -> Result<Option<Attempt>, PoolError> {
        let mut completion = match self.rx.recv_timeout(wait) {
            Ok(completion) => completion,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if self.workers.values().any(JoinHandle::is_finished) {
                    // An already-finished worker can have a message queued after the timeout.
                    match self.rx.try_recv() {
                        Ok(completion) => completion,
                        Err(_) => return Err(PoolError::WorkerPanicked),
                    }
                } else {
                    return Ok(None);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(PoolError::WorkerState),
        };
        let worker = self
            .workers
            .remove(&completion.id)
            .ok_or(PoolError::WorkerState)?;
        worker.join().map_err(|_| PoolError::WorkerPanicked)?;
        let refused = completion.attempt.outcome.disconnect().is_some();
        let silent = matches!(
            completion.attempt.outcome,
            AttemptOutcome::Probe(ProbeError::Wire(ref error)) if error.is_timeout()
        );
        let result = if let Some(serving) = completion.serving.take() {
            if self.serving().count() < self.policy.hold {
                Ok(serving)
            } else {
                close(serving.session, &mut completion.attempt, completion.stop);
                Err(self.rest(Instant::now(), false, false)?)
            }
        } else {
            Err(self.rest(completion.attempt.ended, refused, silent)?)
        };
        completion.attempt.released = Instant::now();
        if !self.ledger.finish(completion.id, result) {
            return Err(PoolError::WorkerState);
        }
        Ok(Some(completion.attempt))
    }
}

impl Drop for PeerPool {
    fn drop(&mut self) {
        for (_, worker) in std::mem::take(&mut self.workers) {
            let _ = worker.join();
        }
    }
}

struct AttemptWindow {
    started: Instant,
    dial_stop: Instant,
    stop: Instant,
    wait: Duration,
}

fn attempt(
    id: PeerId,
    peer: Neighbor,
    key: &SecretKey,
    probe: Probe,
    window: AttemptWindow,
) -> Completion {
    let AttemptWindow {
        started,
        dial_stop,
        stop,
        wait,
    } = window;
    let mut connection = ConnectionObservation::default();
    let connected = Session::connect_observed(
        peer.endpoint.tcp_addr(),
        key,
        &peer.key,
        CLIENT,
        probe.head,
        dial_stop,
        &mut connection,
    );
    let connected_at = Instant::now();
    let mut attempt = Attempt {
        peer: peer.clone(),
        started,
        ended: connected_at,
        released: connected_at,
        connect_elapsed: connected_at.saturating_duration_since(started),
        measured_bytes: connection.bytes,
        close_bytes: SocketBytes::default(),
        connection,
        probe,
        probe_elapsed: None,
        probe_answer: None,
        cutoff: connected_at >= stop,
        outcome: AttemptOutcome::Verified,
    };
    let probing = match connected.map(Probing::begin) {
        Ok(Negotiated::Snap(probing)) => probing,
        Ok(Negotiated::EthOnly(session)) => {
            attempt.outcome = AttemptOutcome::Probe(ProbeError::Wire(session::Error::NoSnap));
            close(session, &mut attempt, stop);
            return Completion {
                id,
                attempt,
                serving: None,
                stop,
            };
        }
        Err(error) => {
            attempt.outcome = AttemptOutcome::Connect(error);
            return Completion {
                id,
                attempt,
                serving: None,
                stop,
            };
        }
    };
    let result = probing.answer(probe, wait, stop);
    let session = result.session;
    attempt.ended = Instant::now();
    attempt.measured_bytes = session.socket_bytes();
    attempt.probe_elapsed = result.elapsed;
    attempt.probe_answer = result.answer;
    attempt.cutoff = attempt.ended >= stop;
    let serving = match result.verified {
        Ok(_) if attempt.cutoff => {
            attempt.outcome = AttemptOutcome::Censored;
            None
        }
        Ok(proof) => Some(ServingPeer {
            peer,
            verified_at: SystemTime::now(),
            proof,
            round_trip: result.elapsed.unwrap_or_default(),
            session,
        }),
        Err(error) => {
            let disconnected = matches!(error, ProbeError::Wire(session::Error::Disconnected(_)));
            attempt.outcome = AttemptOutcome::Probe(error);
            if !disconnected {
                close(session, &mut attempt, stop);
            }
            None
        }
    };
    Completion {
        id,
        attempt,
        serving,
        stop,
    }
}

fn close(session: Session, attempt: &mut Attempt, stop: Instant) {
    // Give Disconnect the smallest existing request allowance, further bounded
    // by the already elapsed probe timeout when there was one.
    let now = Instant::now();
    let wait = attempt
        .probe_elapsed
        .map_or(session::RANGE_TIMEOUT, |elapsed| {
            elapsed.min(session::RANGE_TIMEOUT)
        });
    let until = now.checked_add(wait).unwrap_or(now).min(stop);
    let (_, total) = session.close_observed(until);
    attempt.close_bytes.written = total.written.saturating_sub(attempt.measured_bytes.written);
    attempt.close_bytes.read = total.read.saturating_sub(attempt.measured_bytes.read);
}
