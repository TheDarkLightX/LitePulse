//! Follow the configured consensus client's execution head.

use std::{
    error::Error,
    fmt, io,
    sync::{Arc, RwLock, mpsc},
    thread,
    time::{Duration, Instant},
};

use litepulse_wire::{
    messages::{self, BlockOrigin, Eth, Hash},
    rlp::ListItem,
    session::{EthVersion, MAX_OUTBOUND, RANGE_TIMEOUT},
};

use crate::{
    head::{BEACON_DEADLINE, Beacon, BlockSelector, HeadClaim, Header, HeaderError, HeaderWindow},
    peers::{PeerPool, PoolError, Requester, SLOT_HOLD, WaveCounts},
    runtime::Shutdown,
    status::Acceptance,
};

// Incumbent follower interval and pass budget in cmd/pulselite/main.go and
// internal/follow/follower.go. The event stream wakes the same follower pass.
pub const POLL_INTERVAL: Duration = Duration::from_secs(10);
const PASS_BUDGET: Duration = Duration::from_secs(120);
// Maximum headers in one exchange, matching the Go backfill in follow/follower.go.
const HEADER_BATCH: u64 = 512;
// The range is optional. Reserve one slot wait and one ETH exchange for it before
// returning to the ordinary single-header path.
pub(crate) const HEAD_RANGE_BUDGET: Duration = SLOT_HOLD.saturating_add(RANGE_TIMEOUT);
const HEAD_RANGE_ATTEMPTS: usize = 1;
// A single queued wake suffices. Each wake reads the current head again.
const EVENT_QUEUE: usize = 1;
// ETH/68 and ETH/69 assign BlockHeaders code 0x04.
const BLOCK_HEADERS: u64 = 0x04;

pub struct Follower {
    beacon: Beacon,
    peers: PeerPool,
    window: RwLock<HeaderWindow>,
}

impl Follower {
    pub fn new(beacon: Beacon, peers: PeerPool, window: HeaderWindow) -> Self {
        Self {
            beacon,
            peers,
            window: RwLock::new(window),
        }
    }

    pub(crate) fn window(&self) -> &RwLock<HeaderWindow> {
        &self.window
    }

    pub fn header_retention(&self) -> Option<crate::retention::Usage> {
        self.window.read().ok()?.retention_usage()
    }

    pub fn peers(&self) -> &PeerPool {
        &self.peers
    }

    pub fn beacon(&self) -> &Beacon {
        &self.beacon
    }

    pub fn run(&self) -> Result<(), Box<dyn Error>> {
        self.run_with(|_| {})
    }

    pub fn run_with(&self, prepare: impl Fn(&Self)) -> Result<(), Box<dyn Error>> {
        self.follow(None, prepare)
    }

    pub fn run_until(
        &self,
        shutdown: &Shutdown,
        prepare: impl Fn(&Self),
    ) -> Result<(), Box<dyn Error>> {
        self.follow(Some(shutdown), prepare)
    }

    fn follow(
        &self,
        shutdown: Option<&Shutdown>,
        prepare: impl Fn(&Self),
    ) -> Result<(), Box<dyn Error>> {
        let beacon = self.beacon.clone();
        let event_shutdown = shutdown.cloned();
        let (wake, events) = mpsc::sync_channel(EVENT_QUEUE);
        thread::Builder::new()
            .name("litepulse-beacon-events".to_owned())
            .spawn(move || watch_events(&beacon, &wake, event_shutdown.as_ref()))?;
        while !stopping(shutdown) {
            if let Err(error) = self.tick() {
                // Pool attempts format their peer ID without the transport endpoint.
                eprintln!("LitePulse head update: {error:?}");
            }
            if stopping(shutdown) {
                break;
            }
            prepare(self);
            if !stopping(shutdown)
                && let Err(mpsc::RecvTimeoutError::Disconnected) =
                    events.recv_timeout(POLL_INTERVAL)
            {
                pause(shutdown);
            }
        }
        Ok(())
    }

    fn tick(&self) -> Result<(), Box<dyn Error>> {
        let until = deadline(PASS_BUDGET)?;
        let claim = self.beacon.head()?;
        // The handshake uses the consensus announcement as its view. Header
        // admission still requires the bytes and hash check in the head module.
        self.peers.set_head_claim(&claim)?;
        self.adopt_head(&claim, until)?;
        self.backfill(until)?;
        let finalized = self.beacon.finalized()?;
        // A finalized pointer outside the linked window has no local answer.
        if let Some(header) = self.cached(finalized.hash())? {
            self.window
                .write()
                .map_err(|_| poisoned())?
                .observe_finalized(&finalized, header.wire())?;
        }
        Ok(())
    }

    fn adopt_head(&self, claim: &HeadClaim, until: Instant) -> Result<(), Box<dyn Error>> {
        self.adopt_head_with(claim, until, |request, until| {
            self.fetch(request, Requester::Follower, until, |headers| {
                self.adopt_fetched_head(claim, headers)
            })
        })
    }

    fn adopt_head_with(
        &self,
        claim: &HeadClaim,
        until: Instant,
        mut fetch: impl FnMut(&Eth<'_>, Instant) -> Result<Arc<Header>, Box<dyn Error>>,
    ) -> Result<(), Box<dyn Error>> {
        let (old, amount) = self.head_adoption(claim)?;
        let range = if amount > 1 {
            let range_until = deadline(HEAD_RANGE_BUDGET)?.min(until);
            match fetch(&header_request(claim.hash(), amount), range_until) {
                Ok(head) => Some(head),
                Err(error) if range_unavailable(error.as_ref()) => None,
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let header = if let Some(head) = range {
            head
        } else if let Some(cached) = self.cached(claim.hash())? {
            self.window
                .write()
                .map_err(|_| poisoned())?
                .observe_head(claim, cached.wire())?
        } else {
            // Leave any gap to background backfill after this checked head is adopted.
            fetch(&header_request(claim.hash(), 1), until)?
        };
        if old != Some(header.hash()) {
            self.window
                .write()
                .map_err(|_| poisoned())?
                .note_acceptance(Acceptance::now(header.timestamp()));
            eprintln!(
                "LitePulse accepted head {} 0x{}",
                header.number(),
                hex::encode(header.hash())
            );
        }
        Ok(())
    }

    fn head_adoption(&self, claim: &HeadClaim) -> io::Result<(Option<Hash>, u64)> {
        let window = self.window.read().map_err(|_| poisoned())?;
        let head = window.resolve(BlockSelector::Latest).ok();
        let amount = head.as_ref().map_or(1, |head| {
            claim
                .number()
                .saturating_sub(head.number())
                .clamp(1, HEADER_BATCH)
                .min(window.config().headers.saturating_add(1))
        });
        Ok((head.map(|head| head.hash()), amount))
    }

    fn adopt_fetched_head(
        &self,
        claim: &HeadClaim,
        headers: &[ListItem<'_>],
    ) -> Result<Arc<Header>, FetchError> {
        let [head, parents @ ..] = headers else {
            return Err(FetchError::Count);
        };
        let parents: Vec<_> = parents.iter().map(|parent| parent.raw()).collect();
        self.window
            .write()
            .map_err(|_| FetchError::Window)?
            .observe_head_with_parents(claim, head.raw(), &parents)
            .map_err(FetchError::Header)
    }

    fn cached(&self, hash: Hash) -> io::Result<Option<Arc<Header>>> {
        Ok(self
            .window
            .read()
            .map_err(|_| poisoned())?
            .resolve(BlockSelector::Hash {
                hash,
                require_canonical: false,
            })
            .ok())
    }

    fn backfill(&self, until: Instant) -> Result<(), Box<dyn Error>> {
        let (child, amount) = {
            let window = self.window.read().map_err(|_| poisoned())?;
            let Some(child) = window.backfill_tip() else {
                return Ok(());
            };
            let latest = window.resolve(BlockSelector::Latest)?;
            let floor = latest.number().saturating_sub(window.config().headers);
            let amount = child.number().saturating_sub(floor).min(HEADER_BATCH);
            (child, amount)
        };
        // Older headers give way to callers' reads, and the next pass asks again.
        self.fetch(
            &header_request(child.parent_hash(), amount),
            Requester::Background,
            until,
            |headers| {
                let wire: Vec<_> = headers.iter().map(|header| header.raw()).collect();
                self.window
                    .write()
                    .map_err(|_| FetchError::Window)?
                    .backfill_from(&child, &wire)
                    .map_err(FetchError::Header)
            },
        )?;
        Ok(())
    }

    fn fetch<T>(
        &self,
        request: &Eth<'_>,
        requester: Requester,
        until: Instant,
        mut accept: impl FnMut(&[ListItem<'_>]) -> Result<T, FetchError>,
    ) -> Result<T, Box<dyn Error>> {
        let Eth::GetBlockHeaders { amount, .. } = *request else {
            return Err(Box::new(PoolError::<FetchError>::InvalidRequest));
        };
        let complete = requester == Requester::Follower && amount > 1;
        let attempts = if complete {
            HEAD_RANGE_ATTEMPTS
        } else {
            MAX_OUTBOUND
        };
        Ok(self.peers.eth_checked(
            request,
            requester,
            until,
            attempts,
            &mut WaveCounts::default(),
            |version, bytes| header_reply(version, bytes, amount, complete, &mut accept),
        )??)
    }
}

fn header_request(origin: Hash, amount: u64) -> Eth<'static> {
    Eth::GetBlockHeaders {
        id: 0,
        origin: BlockOrigin::Hash(origin),
        amount,
        skip: 0,
        reverse: true,
    }
}

fn header_reply<T>(
    version: EthVersion,
    bytes: &[u8],
    amount: u64,
    complete: bool,
    accept: impl FnOnce(&[ListItem<'_>]) -> Result<T, FetchError>,
) -> Result<Option<Result<T, FetchError>>, FetchError> {
    let Eth::BlockHeaders { headers, .. } =
        Eth::decode(version.number(), BLOCK_HEADERS, bytes).map_err(FetchError::Codec)?
    else {
        return Err(FetchError::Count);
    };
    let count = u64::try_from(headers.len()).map_err(|_| FetchError::Count)?;
    if count > amount {
        return Err(FetchError::Count);
    }
    if count == 0 || (complete && count < amount) {
        return Ok(None);
    }
    match accept(&headers) {
        // A checked response can exceed the local retention budget.
        // Keep the peer session available for other requests.
        Err(error @ FetchError::Header(HeaderError::Capacity)) => Ok(Some(Err(error))),
        Ok(value) => Ok(Some(Ok(value))),
        Err(error) => Err(error),
    }
}

fn range_unavailable(error: &(dyn Error + 'static)) -> bool {
    matches!(
        error.downcast_ref::<PoolError<FetchError>>(),
        Some(PoolError::Busy | PoolError::InUse | PoolError::Exhausted(_) | PoolError::Deadline(_))
    )
}

fn watch_events(beacon: &Beacon, wake: &mpsc::SyncSender<()>, shutdown: Option<&Shutdown>) {
    while !stopping(shutdown) {
        if let Ok(mut events) = beacon.connect_events() {
            while !stopping(shutdown)
                && let Ok(until) = deadline(BEACON_DEADLINE)
            {
                if !matches!(events.next_head(until), Ok(true)) {
                    break;
                }
                if let Err(mpsc::TrySendError::Disconnected(())) = wake.try_send(()) {
                    return;
                }
            }
        }
        pause(shutdown);
    }
}

fn stopping(shutdown: Option<&Shutdown>) -> bool {
    shutdown.is_some_and(Shutdown::is_stopping)
}

fn pause(shutdown: Option<&Shutdown>) {
    if let Some(shutdown) = shutdown {
        shutdown.wait_timeout(POLL_INTERVAL);
    } else {
        thread::sleep(POLL_INTERVAL);
    }
}

fn deadline(budget: Duration) -> io::Result<Instant> {
    Instant::now()
        .checked_add(budget)
        .ok_or_else(|| io::Error::other("head deadline out of range"))
}

fn poisoned() -> io::Error {
    io::Error::other("header window unavailable")
}

#[derive(Debug)]
enum FetchError {
    Codec(messages::Error),
    Count,
    Header(HeaderError),
    Window,
}

impl fmt::Display for FetchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) => error.fmt(formatter),
            Self::Count => formatter.write_str("unexpected header response count"),
            Self::Header(error) => error.fmt(formatter),
            Self::Window => formatter.write_str("header window unavailable"),
        }
    }
}

impl Error for FetchError {}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use litepulse_verify::consensus::HeadAuthority;

    use super::*;
    use crate::{
        head::{WindowConfig, fixture_advance, fixture_authority, fixture_claim},
        peers::loopback_pool,
        per_head::RPC_DEADLINE,
        read::Keccak,
    };

    /// A follower at one fixture head, with one peer slot.
    fn follower(authority: &mut Option<HeadAuthority<Keccak>>) -> Follower {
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

    /// Waits until DONE holds, for at most one request deadline.
    fn settle(done: impl Fn() -> bool) {
        let bound = Instant::now() + RPC_DEADLINE;
        while !done() && Instant::now() < bound {
            thread::yield_now();
        }
    }

    /// Runs FETCH while the only slot is held and a caller's read waits for it, and returns the
    /// waiting callers and head fetches once FETCH has waited or returned, and whether it
    /// returned. Closing the pool then ends both.
    fn while_a_caller_waits(
        follower: &Follower,
        fetch: impl FnOnce() -> Result<(), String> + Send,
    ) -> ((usize, usize), bool) {
        let peers = follower.peers();
        let request = Eth::GetBlockHeaders {
            id: 0,
            origin: BlockOrigin::Number(0),
            amount: 1,
            skip: 0,
            reverse: false,
        };
        let until = Instant::now() + RPC_DEADLINE;
        peers.with_slots_held(|| {
            thread::scope(|scope| {
                let caller = scope.spawn(|| {
                    peers
                        .eth(&request, Requester::Caller, until, |_, _| Ok::<_, ()>(()))
                        .is_ok()
                });
                settle(|| peers.waiting_requests() == (1, 0));
                assert_eq!(peers.waiting_requests(), (1, 0), "the caller waits");
                let fetch = scope.spawn(fetch);
                settle(|| fetch.is_finished() || peers.waiting_requests() != (1, 0));
                let seen = (peers.waiting_requests(), fetch.is_finished());
                let _busy = peers.shutdown(Instant::now());
                assert!(
                    !caller.join().unwrap(),
                    "the closed pool refuses the caller"
                );
                assert!(
                    fetch.join().unwrap().is_err(),
                    "the closed pool refuses the fetch"
                );
                seen
            })
        })
    }

    #[test]
    fn head_update_log_identifies_peers_without_addresses() {
        use crate::peers::{Attempt, AttemptError, PoolError};

        let peer_id = [0x7e; 32];
        // The documentation ranges cover both formats of transport endpoint.
        for address in ["192.0.2.18:30303", "[2001:db8::18]:30303"] {
            let endpoint: std::net::SocketAddr = address.parse().unwrap();
            for error in [PoolError::Exhausted, PoolError::Deadline] {
                let error: Box<dyn Error> = Box::new(error(vec![Attempt::<FetchError> {
                    endpoint,
                    peer_id,
                    failure: AttemptError::Empty,
                }]));
                let line = format!("LitePulse head update: {error:?}");
                assert!(line.contains(&format!("peer_id: \"{}\"", hex::encode(peer_id))));
                assert!(line.contains("failure: Empty"));
                assert!(!line.contains(&endpoint.ip().to_string()));
                assert!(!line.contains(&endpoint.port().to_string()));
            }
        }
    }

    #[test]
    fn a_two_block_head_jump_links_the_skipped_header_in_one_exchange() {
        let mut authority = fixture_authority();
        let follower = follower(&mut authority);
        let old = latest(&follower);
        let (skipped, parent_wire) = fixture_claim(old.hash(), old.number() + 1, [7; 32]);
        let (jump, head_wire) = fixture_claim(skipped.hash(), old.number() + 2, [7; 32]);
        let (previous, amount) = follower.head_adoption(&jump).unwrap();
        let head = ListItem::decode(&head_wire).unwrap();
        let parent = ListItem::decode(&parent_wire).unwrap();

        // A bad parent must leave the previously linked chain in place.
        let refused = follower.adopt_fetched_head(&jump, &[head, head]);
        let head_after_refusal = latest(&follower).hash();
        let headers = [head, parent]
            .into_iter()
            .take(usize::try_from(amount).unwrap())
            .collect();
        let reply = Eth::BlockHeaders { id: 0, headers }.encode();
        header_reply(EthVersion::V69, &reply, amount, true, |headers| {
            follower.adopt_fetched_head(&jump, headers)
        })
        .unwrap()
        .unwrap()
        .unwrap();
        let mut window = follower.window().write().unwrap();
        let linked = window.resolve_state(BlockSelector::Number(skipped.number()));
        *authority = window.take_authority();
        assert_eq!(previous, Some(old.hash()));
        assert!(refused.is_err());
        assert_eq!(head_after_refusal, old.hash());
        assert_eq!(
            window.resolve(BlockSelector::Latest).unwrap().hash(),
            jump.hash()
        );
        assert_eq!(linked.unwrap().0.hash(), skipped.hash());
        assert_eq!(
            window
                .resolve(BlockSelector::Number(old.number()))
                .unwrap()
                .hash(),
            old.hash()
        );
    }

    #[test]
    fn an_empty_or_short_range_retries_the_head_and_leaves_the_gap() {
        use crate::peers::{Attempt, AttemptError};

        let mut authority = fixture_authority();
        for short in [false, true] {
            let follower = follower(&mut authority);
            let old = latest(&follower);
            let (skipped, _) = fixture_claim(old.hash(), old.number() + 1, [7; 32]);
            let (jump, wire) = fixture_claim(skipped.hash(), old.number() + 2, [7; 32]);
            let head = ListItem::decode(&wire).unwrap();
            let mut requests = Vec::new();
            let until = Instant::now() + RPC_DEADLINE;
            let adopted = follower.adopt_head_with(&jump, until, |request, deadline| {
                let Eth::GetBlockHeaders {
                    id,
                    origin,
                    amount,
                    skip,
                    reverse,
                } = Eth::decode(EthVersion::V69.number(), request.code(), &request.encode())
                    .unwrap()
                else {
                    panic!("expected GetBlockHeaders");
                };
                assert!(matches!(origin, BlockOrigin::Hash(hash) if hash == jump.hash()));
                assert_eq!(skip, 0);
                assert!(reverse);
                requests.push(amount);
                let headers = if amount == 1 {
                    assert_eq!(latest(&follower).hash(), old.hash());
                    assert_eq!(deadline, until);
                    vec![head]
                } else if short {
                    vec![head]
                } else {
                    Vec::new()
                };
                let bytes = Eth::BlockHeaders { id, headers }.encode();
                let answer =
                    header_reply(EthVersion::V69, &bytes, amount, amount > 1, |headers| {
                        follower.adopt_fetched_head(&jump, headers)
                    })?;
                // An empty reply or a decoded reply with insufficient data leaves the
                // exchange as an empty attempt, without giving it a delay sample.
                if let Some(result) = answer {
                    return Ok(result?);
                }
                Err(Box::new(PoolError::Exhausted(vec![
                    Attempt::<FetchError> {
                        endpoint: ([192, 0, 2, 18], 30303).into(),
                        peer_id: [7; 32],
                        failure: AttemptError::Empty,
                    },
                ])))
            });
            let mut window = follower.window().write().unwrap();
            *authority = window.take_authority();
            adopted.unwrap();
            assert_eq!(requests, [2, 1]);
            assert_eq!(
                window.resolve(BlockSelector::Latest).unwrap().hash(),
                jump.hash()
            );
            assert_eq!(
                window.resolve(BlockSelector::Number(skipped.number())),
                Err(crate::head::ResolveError::NotLinked)
            );
            assert_eq!(window.backfill_tip().unwrap().hash(), jump.hash());
            assert!(window.acceptance().is_some());
        }
    }

    /// The fetch of the header the consensus client names as head waits for the held slot, as
    /// a head fetch: ahead of the waiting caller, not behind it, and without refusing at once.
    #[test]
    fn the_head_fetch_waits_ahead_of_waiting_callers() {
        let mut authority = fixture_authority();
        let follower = follower(&mut authority);
        let head = latest(&follower);
        let (next, _) = fixture_claim(head.hash(), head.number() + 1, [7; 32]);
        let until = Instant::now() + RPC_DEADLINE;
        let seen = while_a_caller_waits(&follower, || {
            follower
                .adopt_head(&next, until)
                .map_err(|error| error.to_string())
        });
        assert_eq!(
            seen,
            ((1, 1), false),
            "the head fetch waits as a head fetch"
        );
        *authority = follower.window().write().unwrap().take_authority();
    }

    /// The backfill of older headers gives way: with a caller waiting it refuses at once and
    /// tries again at the next pass.
    #[test]
    fn backfill_gives_way_to_a_waiting_caller() {
        let mut authority = fixture_authority();
        let follower = follower(&mut authority);
        let head = latest(&follower);
        // A head beyond a gap leaves the headers below it to backfill.
        let (jump, wire) = fixture_claim([9; 32], head.number() + 4, [7; 32]);
        follower
            .window()
            .write()
            .unwrap()
            .observe_head(&jump, &wire)
            .unwrap();
        assert!(follower.window().read().unwrap().backfill_tip().is_some());
        let until = Instant::now() + RPC_DEADLINE;
        let seen = while_a_caller_waits(&follower, || {
            follower.backfill(until).map_err(|error| error.to_string())
        });
        assert_eq!(seen, ((1, 0), true), "the backfill refused at once");
        *authority = follower.window().write().unwrap().take_authority();
    }
}
