//! Bounded public discovery v4 with first-seen provenance and authenticated ENRs.

use std::{
    collections::{HashSet, TryReserveError, VecDeque},
    error::Error,
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    num::NonZeroUsize,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, SystemTimeError, UNIX_EPOCH},
};

use k256::{FieldBytes, PublicKey, SecretKey};
use litepulse_wire::{
    chain::Head,
    discovery::{self as wire, Endpoint, MAX_DATAGRAM, Neighbor, Packet, Payload, Record},
    messages::{ForkId, Hash},
};
use rand_core::{OsRng, RngCore};

// Vendored go-pulse p2p/discover/v4_udp.go:52–53. The reciprocal-bond wait
// and FindNode pacing use the same 500 ms window as the recorded census.
const RESPONSE_WINDOW: Duration = Duration::from_millis(500);
const EXPIRATION: Duration = Duration::from_secs(20);
// Vendored go-pulse p2p/discover/table.go:43 and v4_udp.go:608–610.
const BUCKET_SIZE: usize = 16;
const LAST_LOW_UDP_PORT: u16 = 1024;
const VERSION: u64 = 4;

#[derive(Clone, Copy, Debug)]
pub struct DiscoveryConfig {
    /// Monotonic origin shared with the caller's trace.
    pub start: Instant,
    pub deadline: Instant,
    /// At most one Ping, ENRRequest, FindNode and reciprocal Pong per query.
    pub max_queries: NonZeroUsize,
    /// Total distinct viable identities retained in this run, including seeds.
    pub max_nodes: NonZeroUsize,
    /// Expand FindNode replies beyond the supplied bootnode set.
    pub follow_neighbors: bool,
}

/// Upper charge for a frontier, seed list and the queued candidate backing
/// when a caller buffers at most one candidate per queried identity.
pub fn backing_ceiling(nodes: NonZeroUsize) -> Option<usize> {
    let count = nodes.get();
    // The standard HashSet uses power-of-two buckets at up to a 7/8 load.
    // Charge two power-of-two bounds for its entries plus control bytes.
    let slots = count.checked_next_power_of_two()?.checked_mul(2)?.max(4);
    // The pinned HashSet mirrors one group of control bytes after the buckets.
    const CONTROL_GROUP: usize = size_of::<u128>();
    let seen = slots
        .checked_mul(size_of::<Hash>() + size_of::<u8>())?
        .checked_add(CONTROL_GROUP)?;
    // VecDeque and Vec grow geometrically. A signed record is smaller than
    // its complete datagram. A buffered candidate owns one such record.
    let frontier = slots.checked_mul(size_of::<LearnedNode>() + size_of::<Neighbor>())?;
    let candidates = count.checked_add(1)?.checked_mul(
        size_of::<DiscoveredCandidate>()
            + size_of::<(usize, Box<DiscoveredCandidate>)>()
            + MAX_DATAGRAM,
    )?;
    seen.checked_add(frontier)?.checked_add(candidates)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoverySource {
    Bootnode,
    Neighbors(Hash),
}

#[derive(Clone, Debug)]
pub struct LearnedNode {
    pub neighbor: Neighbor,
    pub source: DiscoverySource,
    pub observed: Duration,
}

/// A signed ENR from the matching address and identity in an outstanding exchange.
#[derive(Clone, Debug)]
pub struct AuthenticatedEnr {
    bytes: Vec<u8>,
    key: PublicKey,
    sequence: u64,
    fork: Option<ForkId>,
    snap: bool,
    ipv4: Option<Endpoint>,
    ipv6: Option<Endpoint>,
}

impl AuthenticatedEnr {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn fork_id(&self) -> Option<ForkId> {
        self.fork
    }

    pub fn advertises_snap(&self) -> bool {
        self.snap
    }

    pub fn ipv4_endpoint(&self) -> Option<Endpoint> {
        self.ipv4
    }

    pub fn ipv6_endpoint(&self) -> Option<Endpoint> {
        self.ipv6
    }

    fn from_reply(record: Record<'_>, peer: &Neighbor, token: Hash, reply: Hash) -> Option<Self> {
        (reply == token && record.key() == &peer.key).then(|| Self {
            bytes: record.encode().to_vec(),
            key: *record.key(),
            sequence: record.sequence(),
            fork: record.fork_id(),
            snap: record.advertises_snap(),
            ipv4: record.ipv4_endpoint(),
            ipv6: record.ipv6_endpoint(),
        })
    }

    fn predicted_peer(&self, bonded: &Neighbor, head: Head) -> Option<Neighbor> {
        if !self.advertises_snap() || !self.fork_id().is_some_and(|fork| head.accepts_fork(fork)) {
            return None;
        }
        self.signed_peer(bonded)
    }

    fn signed_peer(&self, bonded: &Neighbor) -> Option<Neighbor> {
        if self.key != bonded.key {
            return None;
        }
        let signed = [self.ipv4_endpoint(), self.ipv6_endpoint()]
            .into_iter()
            .flatten()
            .find(|endpoint| {
                endpoint.ip.to_canonical() == bonded.endpoint.ip.to_canonical() && endpoint.tcp != 0
            })?;
        // The record supplies the dial port. The observed UDP exchange supplies the IP.
        let peer = Neighbor {
            key: bonded.key,
            endpoint: Endpoint {
                tcp: signed.tcp,
                ..bonded.endpoint
            },
        };
        is_public(&peer).then_some(peer)
    }
}

#[derive(Clone, Debug)]
pub struct DiscoveredCandidate {
    pub learned: LearnedNode,
    pub observed: Duration,
    pub udp_bonded: bool,
    pub enr: Option<AuthenticatedEnr>,
    /// Public endpoint with compatible fork, snap and a TCP port signed by the bonded identity.
    pub predicted_peer: Option<Neighbor>,
}

impl DiscoveredCandidate {
    /// An authenticated public TCP endpoint on the bonded IP, regardless of advertised capabilities.
    pub fn signed_peer(&self) -> Option<Neighbor> {
        self.enr.as_ref()?.signed_peer(&self.learned.neighbor)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryStage {
    Ping,
    Enr,
    FindNode,
}

#[derive(Debug)]
pub enum DiscoveryEvent {
    Learned(LearnedNode),
    Candidate(Box<DiscoveredCandidate>),
    QueryError {
        node: Hash,
        observed: Duration,
        stage: DiscoveryStage,
        error: DiscoveryError,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryStop {
    Canceled,
    Deadline,
    QueryLimit,
    NodeLimit,
    Exhausted,
}

#[derive(Debug)]
pub struct DiscoveryStats {
    pub stop: DiscoveryStop,
    pub nodes: usize,
    pub queries: usize,
    pub query_errors: usize,
    pub udp_sent_bytes: usize,
    /// Bytes returned by the socket. Oversize datagrams may count only their received prefix.
    pub udp_received_bytes: usize,
}

#[derive(Debug)]
pub enum DiscoveryError {
    InvalidWindow,
    NoIpv6Socket,
    MissingToken,
    ExpirationOverflow,
    Entropy(rand_core::Error),
    Io(io::Error),
    Wire(wire::Error),
    Clock(SystemTimeError),
    Allocation(TryReserveError),
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWindow => f.write_str("discovery deadline must follow its start"),
            Self::NoIpv6Socket => f.write_str("no IPv6 discovery socket"),
            Self::MissingToken => f.write_str("signed discovery request has no packet hash"),
            Self::ExpirationOverflow => f.write_str("discovery packet expiration overflow"),
            Self::Entropy(error) => write!(f, "discovery lookup target: {error}"),
            Self::Io(error) => write!(f, "discovery UDP: {error}"),
            Self::Wire(error) => write!(f, "{error}"),
            Self::Clock(error) => write!(f, "discovery clock: {error}"),
            Self::Allocation(error) => write!(f, "discovery frontier: {error}"),
        }
    }
}

impl Error for DiscoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Wire(error) => Some(error),
            Self::Clock(error) => Some(error),
            Self::Allocation(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for DiscoveryError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<wire::Error> for DiscoveryError {
    fn from(error: wire::Error) -> Self {
        Self::Wire(error)
    }
}

impl From<TryReserveError> for DiscoveryError {
    fn from(error: TryReserveError) -> Self {
        Self::Allocation(error)
    }
}

/// Run an ephemeral discovery actor. Call from a worker with a nonblocking
/// event sink to drive dials concurrently. Only one UDP query is active at a
/// time, and the caller can stop it with `cancel` or `config.deadline`.
pub fn discover(
    key: &SecretKey,
    head: Head,
    seeds: impl IntoIterator<Item = Neighbor>,
    config: DiscoveryConfig,
    cancel: &AtomicBool,
    allow_query: impl Fn(&Neighbor) -> bool,
    mut emit: impl FnMut(DiscoveryEvent),
) -> Result<DiscoveryStats, DiscoveryError> {
    if config.deadline <= config.start {
        return Err(DiscoveryError::InvalidWindow);
    }
    let window = Window { config, cancel };
    let mut frontier = Frontier::new(wire::node_id(&key.public_key()), config.max_nodes);
    let mut stats = DiscoveryStats {
        stop: DiscoveryStop::Exhausted,
        nodes: 0,
        queries: 0,
        query_errors: 0,
        udp_sent_bytes: 0,
        udp_received_bytes: 0,
    };
    for seed in seeds {
        if window.stop().is_some() || frontier.limited {
            break;
        }
        frontier.offer(
            seed,
            DiscoverySource::Bootnode,
            config.start.elapsed(),
            &mut emit,
        )?;
    }
    if frontier.pending.is_empty() || window.stop().is_some() {
        stats.nodes = frontier.seen.len();
        stats.stop = window.stop().unwrap_or(DiscoveryStop::Exhausted);
        return Ok(stats);
    }

    let ipv4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    let ipv6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok();
    let mut next_lookup = config.start;
    stats.stop = loop {
        if let Some(stop) = window.stop() {
            break stop;
        }
        let Some(learned) = frontier.pending.pop_front() else {
            break if frontier.limited {
                DiscoveryStop::NodeLimit
            } else {
                DiscoveryStop::Exhausted
            };
        };
        if !allow_query(&learned.neighbor) {
            continue;
        }
        if stats.queries == config.max_queries.get() {
            break DiscoveryStop::QueryLimit;
        }
        stats.queries += 1;
        let socket = match learned.neighbor.endpoint.ip {
            IpAddr::V4(_) => Some(&ipv4),
            IpAddr::V6(_) => ipv6.as_ref(),
        };
        let mut query = Query {
            socket,
            key,
            window,
            stats: &mut stats,
            pong_sent: false,
        };
        let node = learned.neighbor.node_id();
        let (udp_bonded, enr) = query.qualify(&learned.neighbor, node, &mut emit);
        let peer = udp_bonded.then(|| learned.neighbor.clone());
        let predicted_peer = enr
            .as_ref()
            .and_then(|enr| enr.predicted_peer(&learned.neighbor, head));
        emit(DiscoveryEvent::Candidate(Box::new(DiscoveredCandidate {
            learned,
            observed: config.start.elapsed(),
            udp_bonded,
            enr,
            predicted_peer,
        })));
        if config.follow_neighbors
            && let Some(peer) = peer
        {
            let result = query.find_neighbors(&peer, &mut next_lookup, |neighbor, observed| {
                frontier.offer(
                    neighbor,
                    DiscoverySource::Neighbors(node),
                    observed,
                    &mut emit,
                )
            });
            match result {
                Err(error @ DiscoveryError::Allocation(_)) => return Err(error),
                Err(error) => query.report(&mut emit, node, DiscoveryStage::FindNode, error),
                Ok(()) => {}
            }
        }
    };
    stats.nodes = frontier.seen.len();
    Ok(stats)
}

struct Frontier {
    own_id: Hash,
    cap: NonZeroUsize,
    seen: HashSet<Hash>,
    pending: VecDeque<LearnedNode>,
    limited: bool,
}

impl Frontier {
    fn new(own_id: Hash, cap: NonZeroUsize) -> Self {
        Self {
            own_id,
            cap,
            seen: HashSet::new(),
            pending: VecDeque::new(),
            limited: false,
        }
    }

    fn offer(
        &mut self,
        mut neighbor: Neighbor,
        source: DiscoverySource,
        observed: Duration,
        emit: &mut impl FnMut(DiscoveryEvent),
    ) -> Result<(), DiscoveryError> {
        neighbor.endpoint.ip = neighbor.endpoint.ip.to_canonical();
        if neighbor.endpoint.udp <= LAST_LOW_UDP_PORT || !public_ip(neighbor.endpoint.ip) {
            return Ok(());
        }
        let id = neighbor.node_id();
        if id == self.own_id || self.seen.contains(&id) {
            return Ok(());
        }
        if self.seen.len() == self.cap.get() {
            self.limited = true;
            return Ok(());
        }
        self.seen.try_reserve(1)?;
        self.pending.try_reserve(1)?;
        self.seen.insert(id);
        let learned = LearnedNode {
            neighbor,
            source,
            observed,
        };
        emit(DiscoveryEvent::Learned(learned.clone()));
        self.pending.push_back(learned);
        Ok(())
    }
}

/// Public TCP fallback eligibility. The session must still authenticate the peer.
pub fn is_public(peer: &Neighbor) -> bool {
    peer.endpoint.tcp != 0 && public_ip(peer.endpoint.ip)
}

fn public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_documentation()
                // Unspecified network, shared addressing, protocol assignments,
                // 6to4 relay anycast, benchmarking, reserved and broadcast.
                && !matches!(
                    ip.octets(),
                    [0, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [198, 18..=19, ..]
                        | [240..=255, ..]
                )
        }
        // Global unicast allocation with protocol assignments, documentation
        // and transition prefixes excluded conservatively.
        IpAddr::V6(ip) => {
            matches!(ip.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    ip.segments(),
                    [0x2001, 0x0000..=0x01ff, ..]
                        | [0x2001, 0x0db8, ..]
                        | [0x2002, ..]
                        | [0x3fff, 0x0000..=0x0fff, ..]
                )
        }
    }
}

#[derive(Clone, Copy)]
struct Window<'a> {
    config: DiscoveryConfig,
    cancel: &'a AtomicBool,
}

impl Window<'_> {
    fn stop(self) -> Option<DiscoveryStop> {
        if self.cancel.load(Ordering::Relaxed) {
            Some(DiscoveryStop::Canceled)
        } else if Instant::now() >= self.config.deadline {
            Some(DiscoveryStop::Deadline)
        } else {
            None
        }
    }

    fn exchange_deadline(self) -> Instant {
        let now = Instant::now();
        now.checked_add(RESPONSE_WINDOW)
            .unwrap_or(self.config.deadline)
            .min(self.config.deadline)
    }

    fn random_target(self) -> Result<Option<PublicKey>, DiscoveryError> {
        let mut bytes = FieldBytes::default();
        while self.stop().is_none() {
            OsRng
                .try_fill_bytes(&mut bytes)
                .map_err(DiscoveryError::Entropy)?;
            if let Ok(key) = SecretKey::from_bytes(&bytes) {
                return Ok(Some(key.public_key()));
            }
        }
        Ok(None)
    }
}

struct Query<'a> {
    socket: Option<&'a UdpSocket>,
    key: &'a SecretKey,
    window: Window<'a>,
    stats: &'a mut DiscoveryStats,
    pong_sent: bool,
}

impl Query<'_> {
    fn qualify(
        &mut self,
        peer: &Neighbor,
        node: Hash,
        emit: &mut impl FnMut(DiscoveryEvent),
    ) -> (bool, Option<AuthenticatedEnr>) {
        let bonded = match self.bond(peer) {
            Ok(bonded) => bonded,
            Err(error) => {
                self.report(emit, node, DiscoveryStage::Ping, error);
                false
            }
        };
        let enr = if bonded {
            match self.enr(peer) {
                Ok(enr) => enr,
                Err(error) => {
                    self.report(emit, node, DiscoveryStage::Enr, error);
                    None
                }
            }
        } else {
            None
        };
        (bonded, enr)
    }

    fn report(
        &mut self,
        emit: &mut impl FnMut(DiscoveryEvent),
        node: Hash,
        stage: DiscoveryStage,
        error: DiscoveryError,
    ) {
        self.stats.query_errors = self.stats.query_errors.saturating_add(1);
        emit(DiscoveryEvent::QueryError {
            node,
            observed: self.window.config.start.elapsed(),
            stage,
            error,
        });
    }

    fn socket(&self) -> Result<&UdpSocket, DiscoveryError> {
        self.socket.ok_or(DiscoveryError::NoIpv6Socket)
    }

    fn bond(&mut self, peer: &Neighbor) -> Result<bool, DiscoveryError> {
        let local = self.socket()?.local_addr()?;
        let request = Payload::Ping {
            version: VERSION,
            from: Endpoint {
                ip: local.ip(),
                udp: local.port(),
                tcp: 0,
            },
            to: peer.endpoint,
            expires: expiration()?,
            sequence: None,
        };
        let mut bonded = false;
        self.exchange(peer, &request, |packet, token| {
            bonded = matches!(packet.into_payload(), Payload::Pong { reply, .. } if reply == token);
            Ok(bonded)
        })?;
        Ok(bonded)
    }

    fn enr(&mut self, peer: &Neighbor) -> Result<Option<AuthenticatedEnr>, DiscoveryError> {
        // The other node still needs time to issue its challenge and observe our Pong.
        let bond_deadline = self.window.exchange_deadline();
        self.receive_until(peer, bond_deadline, |_| Ok(false))?;
        let mut enr = None;
        let request = Payload::EnrRequest {
            expires: expiration()?,
        };
        self.exchange(peer, &request, |packet, token| {
            if let Payload::EnrResponse { reply, record } = packet.into_payload() {
                enr = AuthenticatedEnr::from_reply(record, peer, token, reply);
            }
            Ok(enr.is_some())
        })?;
        Ok(enr)
    }

    fn find_neighbors(
        &mut self,
        peer: &Neighbor,
        next_lookup: &mut Instant,
        mut learn: impl FnMut(Neighbor, Duration) -> Result<(), DiscoveryError>,
    ) -> Result<(), DiscoveryError> {
        if let Some(wait) = next_lookup.checked_duration_since(Instant::now())
            && self.window.stop().is_none()
        {
            thread::sleep(wait);
        }
        let Some(target) = self.window.random_target()? else {
            return Ok(());
        };
        let request = Payload::FindNode {
            target,
            expires: expiration()?,
        };
        let mut remaining = BUCKET_SIZE;
        let start = self.window.config.start;
        let result = self.exchange(peer, &request, |packet, _| {
            if let Payload::Neighbors { nodes, .. } = packet.into_payload() {
                let observed = start.elapsed();
                for node in nodes.into_iter().take(remaining) {
                    learn(node, observed)?;
                    remaining -= 1;
                }
            }
            Ok(remaining == 0)
        });
        *next_lookup = self.window.exchange_deadline();
        result
    }

    fn exchange(
        &mut self,
        peer: &Neighbor,
        request: &Payload<'_>,
        mut receive: impl FnMut(Packet<'_>, Hash) -> Result<bool, DiscoveryError>,
    ) -> Result<(), DiscoveryError> {
        let bytes = request.sign(self.key)?;
        let token = bytes
            .first_chunk::<{ size_of::<Hash>() }>()
            .copied()
            .ok_or(DiscoveryError::MissingToken)?;
        let end = self.window.exchange_deadline();
        if self.send(&bytes, peer.endpoint.udp_addr(), end)? {
            self.receive_until(peer, end, |packet| receive(packet, token))?;
        }
        Ok(())
    }

    fn send(&mut self, bytes: &[u8], to: SocketAddr, end: Instant) -> Result<bool, DiscoveryError> {
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() || self.window.stop().is_some() {
            return Ok(false);
        }
        let socket = self.socket()?;
        socket.set_write_timeout(Some(remaining))?;
        let sent = socket.send_to(bytes, to)?;
        self.stats.udp_sent_bytes = self.stats.udp_sent_bytes.saturating_add(sent);
        if sent != bytes.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "partial datagram").into());
        }
        Ok(true)
    }

    fn receive_until(
        &mut self,
        peer: &Neighbor,
        end: Instant,
        mut receive: impl FnMut(Packet<'_>) -> Result<bool, DiscoveryError>,
    ) -> Result<(), DiscoveryError> {
        let address = peer.endpoint.udp_addr();
        // The extra byte distinguishes a truncated oversize packet at recv_from.
        let mut buffer = [0; MAX_DATAGRAM + 1];
        while self.window.stop().is_none() {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let socket = self.socket()?;
            socket.set_read_timeout(Some(remaining))?;
            let (length, source) = match socket.recv_from(&mut buffer) {
                Ok(result) => result,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            };
            self.stats.udp_received_bytes = self.stats.udp_received_bytes.saturating_add(length);
            if source != address || Instant::now() >= end {
                continue;
            }
            let Some(bytes) = buffer.get(..length) else {
                continue;
            };
            let Ok(packet) = Packet::decode(bytes) else {
                continue;
            };
            if packet.signer() != &peer.key || expired(&packet)? {
                continue;
            }
            if let Payload::Ping { from, .. } = packet.payload() {
                if !self.pong_sent {
                    let pong = Payload::Pong {
                        to: Endpoint {
                            ip: source.ip(),
                            udp: source.port(),
                            tcp: from.tcp,
                        },
                        reply: packet.hash(),
                        expires: expiration()?,
                        sequence: None,
                    };
                    self.pong_sent = self.send(&pong.sign(self.key)?, address, end)?;
                }
            } else if receive(packet)? {
                break;
            }
        }
        Ok(())
    }
}

fn timestamp() -> Result<u64, DiscoveryError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|now| now.as_secs())
        .map_err(DiscoveryError::Clock)
}

fn expired(packet: &Packet<'_>) -> Result<bool, DiscoveryError> {
    match packet.payload().expiry() {
        Some(expiry) => Ok(expiry < timestamp()?),
        None => Ok(false),
    }
}

fn expiration() -> Result<u64, DiscoveryError> {
    timestamp()?
        .checked_add(EXPIRATION.as_secs())
        .ok_or(DiscoveryError::ExpirationOverflow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::{ecdsa::SigningKey, elliptic_curve::sec1::ToEncodedPoint};
    use litepulse_wire::rlp::{encode_bytes, encode_list, encode_uint};
    use sha3::{Digest, Keccak256};

    fn key(number: u8) -> SecretKey {
        let mut bytes = FieldBytes::default();
        *bytes.last_mut().unwrap() = number;
        SecretKey::from_bytes(&bytes).unwrap()
    }

    fn neighbor(key: &SecretKey, ip: &str) -> Neighbor {
        Neighbor {
            key: key.public_key(),
            endpoint: Endpoint {
                ip: ip.parse().unwrap(),
                udp: 30303,
                tcp: 30303,
            },
        }
    }

    fn head() -> Head {
        Head {
            number: 28_000_000,
            timestamp: 1_800_000_000,
            hash: [0; size_of::<Hash>()],
        }
    }

    fn signed_record(
        peer: &Neighbor,
        key: &SecretKey,
        fork: Option<ForkId>,
        snap: bool,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        encode_uint(&mut body, 7);
        if let Some(fork) = fork {
            let mut entry = Vec::new();
            encode_bytes(&mut entry, &fork.hash);
            encode_uint(&mut entry, fork.next);
            let mut entries = Vec::new();
            encode_list(&mut entries, &entry);
            encode_bytes(&mut body, b"eth");
            encode_list(&mut body, &entries);
        }
        encode_bytes(&mut body, b"id");
        encode_bytes(&mut body, b"v4");
        match peer.endpoint.ip {
            IpAddr::V4(ip) => {
                encode_bytes(&mut body, b"ip");
                encode_bytes(&mut body, &ip.octets());
            }
            IpAddr::V6(ip) => {
                encode_bytes(&mut body, b"ip6");
                encode_bytes(&mut body, &ip.octets());
            }
        }
        encode_bytes(&mut body, b"secp256k1");
        encode_bytes(
            &mut body,
            key.public_key().to_encoded_point(true).as_bytes(),
        );
        if snap {
            encode_bytes(&mut body, b"snap");
            encode_list(&mut body, &[]);
        }
        encode_bytes(&mut body, b"tcp");
        encode_uint(&mut body, u64::from(peer.endpoint.tcp));
        encode_bytes(&mut body, b"udp");
        encode_uint(&mut body, u64::from(peer.endpoint.udp));
        let mut signed = Vec::new();
        encode_list(&mut signed, &body);
        let (signature, _) = SigningKey::from(key)
            .sign_prehash_recoverable(&Keccak256::digest(signed))
            .unwrap();
        let mut envelope = Vec::new();
        encode_bytes(&mut envelope, &signature.to_bytes());
        envelope.extend_from_slice(&body);
        let mut record = Vec::new();
        encode_list(&mut record, &envelope);
        record
    }

    #[test]
    fn authenticated_prediction_binds_record_identity_token_and_bonded_ip() {
        let key = key(1);
        let learned = neighbor(&key, "8.8.4.4");
        let mut signed = learned.clone();
        signed.endpoint.tcp = 30305;
        signed.endpoint.udp = 30307;
        let token = [0; size_of::<Hash>()];
        let fork = head().fork_id();
        let raw = signed_record(&signed, &key, Some(fork), true);
        let record = Record::decode(&raw).unwrap();

        assert!(
            AuthenticatedEnr::from_reply(record.clone(), &learned, token, [1; size_of::<Hash>()])
                .is_none()
        );
        let wrong_identity = neighbor(&self::key(2), "8.8.4.4");
        assert!(
            AuthenticatedEnr::from_reply(record.clone(), &wrong_identity, token, token).is_none()
        );
        let enr = AuthenticatedEnr::from_reply(record, &learned, token, token).unwrap();
        assert_eq!(enr.bytes(), raw);
        assert_eq!(enr.sequence(), 7);
        assert_eq!(enr.ipv4_endpoint(), Some(signed.endpoint));
        assert_eq!(
            enr.predicted_peer(&learned, head()).unwrap().endpoint,
            Endpoint {
                tcp: signed.endpoint.tcp,
                ..learned.endpoint
            }
        );
        assert!(
            enr.predicted_peer(&neighbor(&key, "8.8.8.8"), head())
                .is_none()
        );

        for (fork, snap, port) in [
            (None, true, 30303),
            (Some(fork), false, 30303),
            (Some(fork), true, 0),
            (
                Some(ForkId {
                    hash: fork.hash,
                    next: 1,
                }),
                true,
                30303,
            ),
        ] {
            signed.endpoint.tcp = port;
            let raw = signed_record(&signed, &key, fork, snap);
            let record = Record::decode(&raw).unwrap();
            let enr = AuthenticatedEnr::from_reply(record, &learned, token, token).unwrap();
            assert!(enr.predicted_peer(&learned, head()).is_none());
        }
    }

    #[test]
    fn frontier_keeps_first_source_and_respects_the_distinct_node_cap() {
        let own = neighbor(&key(1), "8.8.4.4");
        let first = neighbor(&key(2), "8.8.8.8");
        let duplicate = neighbor(&key(2), "1.1.1.1");
        let second = neighbor(&key(3), "2606:4700:4700::1111");
        let private = neighbor(&key(4), "::ffff:127.0.0.1");
        let source = DiscoverySource::Neighbors(own.node_id());
        let observed = RESPONSE_WINDOW;
        let mut frontier = Frontier::new(own.node_id(), NonZeroUsize::MIN);
        let mut events = Vec::new();
        let mut emit = |event| events.push(event);

        frontier.offer(own, source, observed, &mut emit).unwrap();
        frontier
            .offer(private, source, observed, &mut emit)
            .unwrap();
        frontier
            .offer(first.clone(), source, observed, &mut emit)
            .unwrap();
        frontier
            .offer(duplicate, DiscoverySource::Bootnode, observed, &mut emit)
            .unwrap();
        assert!(!frontier.limited);
        assert_eq!(frontier.pending.pop_front().unwrap().neighbor, first);
        frontier.offer(second, source, observed, &mut emit).unwrap();
        assert!(frontier.limited);
        assert_eq!(frontier.seen.len(), 1);
        assert!(frontier.pending.is_empty());
        assert!(
            matches!(events.as_slice(), [DiscoveryEvent::Learned(learned)]
            if learned.source == source && learned.observed == observed && learned.neighbor == first)
        );
    }

    #[test]
    fn fallback_requires_a_public_endpoint_even_for_ipv4_mapped_addresses() {
        let key = key(1);
        for ip in [
            "10.0.0.1",
            "100.64.0.1",
            "::1",
            "::ffff:169.254.0.1",
            "fc00::1",
            "2001:db8::1",
            "2002:7f00:1::",
        ] {
            assert!(!is_public(&neighbor(&key, ip)), "{ip}");
        }
        let mut public = neighbor(&key, "::ffff:8.8.8.8");
        assert!(is_public(&public));
        public.endpoint.tcp = 0;
        assert!(!is_public(&public));
    }
}
