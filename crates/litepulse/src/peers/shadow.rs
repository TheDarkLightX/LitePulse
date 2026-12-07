//! Isolated measurement of a second peer's pinned account response.

use std::{
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
};

use litepulse_verify::{consensus::TrustedRoot, state::Address};

use super::*;
use crate::read::{self, StateValue};

// A rendezvous has no backlog and one worker can own only one live probe.
// One extra request observes rank 1, the only alternative in a two-peer scan.
const PENDING_PROBES: usize = 0;

pub(crate) struct AccountRead {
    pub root: TrustedRoot<Keccak>,
    pub address: Address,
    pub pin_hash: Digest,
    pub balance: bool,
    pub checks_freshness: bool,
}

pub(crate) struct ProbeTarget {
    address: Enode,
    id: PeerId,
    head: Head,
    deadline: Instant,
}

impl ProbeTarget {
    pub(super) fn new(peer: &Peer, head: Head, deadline: Instant) -> Self {
        Self {
            address: peer.address.clone(),
            id: peer.id(),
            head,
            deadline,
        }
    }
}

pub(crate) struct Job {
    pub request_id: u64,
    pub origin: Instant,
    pub read: AccountRead,
    pub target: ProbeTarget,
}

pub(crate) struct Worker {
    sender: SyncSender<Job>,
    done: Mutex<Receiver<()>>,
}

impl Worker {
    pub fn start(mut emit: impl FnMut(trace::ShadowRecord) + Send + 'static) -> io::Result<Self> {
        let secret = generate_key().map_err(io::Error::other)?;
        let (sender, jobs) = mpsc::sync_channel::<Job>(PENDING_PROBES);
        let (finished, done) = mpsc::channel();
        thread::Builder::new()
            .name("litepulse-shadow".into())
            .spawn(move || {
                let mut measure = Measure {
                    secret,
                    connection: None,
                    next_dial: Instant::now(),
                };
                loop {
                    let job = match &measure.connection {
                        Some(connection) => match jobs.recv_timeout(
                            connection.expires.saturating_duration_since(Instant::now()),
                        ) {
                            Ok(job) => job,
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                measure.connection = None;
                                continue;
                            }
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        },
                        None => match jobs.recv() {
                            Ok(job) => job,
                            Err(_) => break,
                        },
                    };
                    if let Some(record) = measure.probe(job) {
                        emit(record);
                    }
                }
                drop(measure);
                let _ = finished.send(());
            })?;
        Ok(Self {
            sender,
            done: Mutex::new(done),
        })
    }

    pub fn submit(&self, job: Job) {
        // If the only worker is busy, a missing pair stays missing in replay.
        let _ = self.sender.try_send(job);
    }

    pub fn finish(self, deadline: Instant) {
        drop(self.sender);
        if let Ok(done) = self.done.into_inner() {
            let _ = done.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        }
    }
}

struct Connection {
    id: PeerId,
    endpoint: SocketAddr,
    expires: Instant,
    session: Session,
}

struct Measure {
    secret: SecretKey,
    connection: Option<Connection>,
    next_dial: Instant,
}

impl Measure {
    fn probe(&mut self, job: Job) -> Option<trace::ShadowRecord> {
        let started = Instant::now();
        let target = job.target;
        let deadline = probe_deadline(started, target.deadline)?;
        let warm = self.connection.as_ref().is_some_and(|connection| {
            connection.id == target.id
                && connection.endpoint == target.address.endpoint
                && started < connection.expires
        });
        if !warm && started < self.next_dial {
            return None;
        }

        let mut wire = None;
        let mut outcome = self.exchange(&target, &job.read, started, deadline, warm, &mut wire);
        let finished = Instant::now();
        if finished > deadline {
            outcome = Err("deadline");
        }
        if outcome.is_err() {
            self.connection = None;
        }
        Some(trace::ShadowRecord::new(
            job.request_id,
            job.read.pin_hash,
            target.id,
            job.origin,
            started,
            finished,
            deadline,
            wire,
            warm,
            job.read.checks_freshness,
            outcome,
        ))
    }

    fn exchange(
        &mut self,
        target: &ProbeTarget,
        read: &AccountRead,
        started: Instant,
        deadline: Instant,
        warm: bool,
        wire: &mut Option<(Instant, Instant)>,
    ) -> Result<String, &'static str> {
        if !warm {
            self.connection = None;
            // Share the serving dial cadence. One additional dial can occupy
            // the peer's inbound throttle window even after our socket closes.
            self.next_dial = started + PEER_REDIAL_DELAY;
            let session = Session::connect(
                target.address.endpoint,
                &self.secret,
                &target.address.key,
                CLIENT_NAME,
                target.head,
                deadline,
                &mut Exchange::default(),
            )
            .map_err(|error| attempt_outcome(&AttemptError::<Infallible>::Wire(error)))?;
            if !session.supports_snap() {
                return Err("no_snap");
            }
            self.connection = Some(Connection {
                id: target.id,
                endpoint: target.address.endpoint,
                expires: deadline,
                session,
            });
        }

        let connection = self.connection.as_mut().expect("probe owns its connection");
        let wire_start = Instant::now();
        if wire_start >= deadline {
            return Err("deadline");
        }
        let until = (wire_start + RANGE_TIMEOUT).min(deadline);
        // A successful probe may reuse the socket only until this job's slot
        // deadline. No serving slot or manager state is held at any point.
        connection.expires = deadline;
        *wire = Some((wire_start, until));
        let mut entries = [SnapExchange::new(read::account_request(
            &read.root,
            read.address,
        ))];
        connection
            .session
            .exchange_snap_batch(&mut entries, until)
            .map_err(|error| attempt_outcome(&AttemptError::<Infallible>::Wire(error)))?;
        let replies =
            snap_replies::<Infallible>(&entries).map_err(|error| attempt_outcome(&error))?;
        verified_fingerprint(read, &replies)
    }
}

fn verified_fingerprint(read: &AccountRead, replies: &[Snap<'_>]) -> Result<String, &'static str> {
    let checked =
        read::checked_account(&read.root, &read.address, replies).map_err(|_| "invalid")?;
    let value = if read.balance {
        StateValue::Balance(&checked)
    } else {
        StateValue::Nonce(&checked)
    };
    // The projection is a hex quantity. Its JSON encoding matches the
    // single result field hashed by the RPC envelope.
    let json = serde_json::to_string(&value.quantity_or_data()).map_err(|_| "invalid")?;
    Ok(trace::hash(json))
}

fn probe_deadline(started: Instant, caller_deadline: Instant) -> Option<Instant> {
    (started < caller_deadline).then(|| (started + SLOT_HOLD).min(caller_deadline))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_fingerprints_only_an_answer_checked_against_the_pinned_root() {
        use litepulse_verify::trie::EMPTY_TRIE;

        let (head, root) = crate::head::fixture_state_root(Keccak.hash(EMPTY_TRIE));
        let (_, other_root) = crate::head::fixture_state_root([1; 32]);
        let mut read = AccountRead {
            root,
            address: [0; 20],
            pin_hash: head.hash(),
            balance: true,
            checks_freshness: false,
        };
        let replies = [Snap::AccountRange {
            id: 0,
            accounts: Vec::new(),
            proof: Vec::new(),
        }];
        let zero = trace::hash(br#""0x0""#);
        assert_eq!(verified_fingerprint(&read, &replies), Ok(zero.clone()));
        read.balance = false;
        assert_eq!(verified_fingerprint(&read, &replies), Ok(zero));
        read.root = other_root;
        assert_eq!(verified_fingerprint(&read, &replies), Err("invalid"));
        assert_eq!(verified_fingerprint(&read, &[]), Err("invalid"));
    }

    #[test]
    fn shadow_never_gets_a_fresh_deadline_or_extends_the_slot_hold() {
        let now = Instant::now();
        let caller_deadline = now + SLOT_HOLD + RANGE_TIMEOUT;
        assert_eq!(probe_deadline(now, caller_deadline), Some(now + SLOT_HOLD));
        assert_eq!(
            probe_deadline(caller_deadline - RANGE_TIMEOUT, caller_deadline),
            Some(caller_deadline)
        );
        assert_eq!(probe_deadline(caller_deadline, caller_deadline), None);
        assert_eq!(
            probe_deadline(caller_deadline + SLOT_HOLD, caller_deadline),
            None
        );
    }
}
