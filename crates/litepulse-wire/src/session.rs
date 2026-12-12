//! An outbound state-reading session. Only a compatible session has a request API.

use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{
    chain::Head,
    messages::{Capability, Eth, Hello, MAX_SUBPROTOCOL_MESSAGE_SIZE, P2p, Snap},
    rlp::{self, Item},
    transport::{Message, MessageSize, Transport},
};
use k256::{PublicKey, SecretKey, elliptic_curve::sec1::ToSec1Point};

mod socks;

// RLPx capability negotiation reserves the first 16 codes for base protocol.
const CAPABILITY_START: u64 = 0x10;
// go-pulse p2p/peer.go baseProtocolMaxMsgSize bounds the initial Hello.
const BASE_MESSAGE_SIZE: usize = 2 * 1024;
// eth and snap capability lengths from go-pulse eth/protocols/*/protocol.go.
const ETH68_LENGTH: u64 = 17;
const ETH69_LENGTH: u64 = 18;
const SNAP_LENGTH: u64 = 8;
// devp2p v5 is the first version using Snappy.
const SNAPPY_VERSION: u64 = 5;
const SNAP_VERSION: u64 = 1;
// eth Transactions is the same unsolicited capability message in eth/68
// and eth/69. The envelope list follows the devp2p ETH protocol specification.
const TRANSACTIONS: u64 = 0x02;

/// Vendored go-pulse p2p/server.go defaultDialTimeout.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Incumbent p2pnet/node.go Status deadline, also the RLPx handshake deadline.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Incumbent account and storage request timeout.
pub const RANGE_TIMEOUT: Duration = Duration::from_secs(4);
/// Incumbent code and trie-node request timeout.
pub const NODE_TIMEOUT: Duration = Duration::from_secs(5);
/// Incumbent MaxPeers 50 with the go-pulse default dial ratio of 3.
pub const MAX_OUTBOUND: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EthVersion {
    V68,
    V69,
}

impl EthVersion {
    pub const fn number(self) -> u64 {
        match self {
            Self::V68 => 68,
            Self::V69 => 69,
        }
    }

    fn length(self) -> u64 {
        match self {
            Self::V68 => ETH68_LENGTH,
            Self::V69 => ETH69_LENGTH,
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Transport(crate::transport::Error),
    Codec(crate::messages::Error),
    Disconnected(Option<u8>),
    NoEth,
    NoSnap,
    Unexpected { code: u64, phase: &'static str },
    WrongIdentity,
    WrongStatus,
    NotRequest,
    InvalidTransactionEnvelope,
    WrongResponse(u64, u64),
    DuplicateRequest(u64),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "TCP: {error}"),
            Self::Transport(error) => error.fmt(f),
            Self::Codec(error) => write!(f, "invalid message: {error}"),
            Self::Disconnected(reason) => write!(f, "peer disconnected, reason {reason:?}"),
            reason => write!(f, "peer session {reason:?}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Transport(error) => Some(error),
            Self::Codec(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<crate::transport::Error> for Error {
    fn from(error: crate::transport::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<crate::messages::Error> for Error {
    fn from(error: crate::messages::Error) -> Self {
        Self::Codec(error)
    }
}

impl Error {
    pub fn is_timeout(&self) -> bool {
        let error = match self {
            Self::Io(error) | Self::Transport(crate::transport::Error::Io(error)) => error,
            _ => return false,
        };
        matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        )
    }
}

struct DeadlineStream {
    socket: TcpStream,
    until: Instant,
    counter: Option<Arc<SocketCounter>>,
}

impl DeadlineStream {
    fn time_left(&self) -> io::Result<Duration> {
        self.until
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "phase deadline"))
    }

    fn peek_frame(&self, until: Instant, wait: bool) -> io::Result<bool> {
        let mut first = [0; 1];
        loop {
            let remaining = until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            if wait {
                self.socket.set_read_timeout(Some(remaining))?;
            }
            match self.socket.peek(&mut first) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(_) => return Ok(true),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Ok(false);
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn peek_ready(&mut self, until: Instant) -> io::Result<bool> {
        if Instant::now() >= until {
            return Ok(false);
        }
        self.socket.set_nonblocking(true)?;
        let ready = self.peek_frame(until, false);
        self.socket.set_nonblocking(false)?;
        ready
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.time_left()?))?;
        if let Some(counter) = &self.counter {
            let count = self.socket.read(bytes)?;
            SocketCounter::add(&counter.read, count);
            return Ok(count);
        }
        self.socket.read(bytes)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.time_left()?))?;
        if let Some(counter) = &self.counter {
            let count = self.socket.write(bytes)?;
            SocketCounter::add(&counter.written, count);
            return Ok(count);
        }
        self.socket.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

#[derive(Default, Debug)]
pub struct Exchange {
    pub tcp: Option<Duration>,
    pub auth_ack: Option<Duration>,
    pub hello: Option<Duration>,
    pub status: Option<Duration>,
    pub client: Option<String>,
    pub capabilities: Vec<(String, u64)>,
    pub eth: Option<u64>,
    pub snap: bool,
    pub hello_payload: Option<Vec<u8>>,
    pub status_payload: Option<Vec<u8>>,
}

/// Bytes delivered by successful TCP reads and accepted by successful TCP writes.
/// Includes partial transfers before errors. Counts saturate at `u64::MAX`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketBytes {
    pub read: u64,
    pub written: u64,
}

#[derive(Default)]
struct SocketCounter {
    read: AtomicU64,
    written: AtomicU64,
}

impl SocketCounter {
    fn add(counter: &AtomicU64, count: usize) {
        // The stream has exclusive access during I/O and is the only writer.
        let total = counter.load(Ordering::Relaxed);
        counter.store(total.saturating_add(count as u64), Ordering::Relaxed);
    }

    fn snapshot(&self) -> SocketBytes {
        SocketBytes {
            read: self.read.load(Ordering::Relaxed),
            written: self.written.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionPhase {
    Tcp,
    AuthAck,
    Hello,
    Status,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhaseObservation {
    pub elapsed: Duration,
    pub bytes: SocketBytes,
}

/// Capture from a single `Session::connect_observed` call. Each phase has a
/// sample if started, including on failure. A best-effort Disconnect on failure
/// is charged to the phase that failed.
#[derive(Debug, Default)]
pub struct ConnectionObservation {
    pub exchange: Exchange,
    pub tcp: Option<PhaseObservation>,
    pub auth_ack: Option<PhaseObservation>,
    pub hello: Option<PhaseObservation>,
    pub status: Option<PhaseObservation>,
    pub failure_phase: Option<ConnectionPhase>,
    pub bytes: SocketBytes,
}

struct ConnectionRecorder<'a> {
    observation: &'a mut ConnectionObservation,
    counter: Arc<SocketCounter>,
    active: Option<(ConnectionPhase, Instant)>,
}

impl ConnectionRecorder<'_> {
    fn begin(&mut self, phase: ConnectionPhase, now: Instant) {
        self.finish(now);
        self.active = Some((phase, now));
    }

    fn finish(&mut self, now: Instant) {
        let Some((phase, start)) = self.active.take() else {
            return;
        };
        let previous = self.observation.bytes;
        let bytes = self.counter.snapshot();
        let sample = match phase {
            ConnectionPhase::Tcp => &mut self.observation.tcp,
            ConnectionPhase::AuthAck => &mut self.observation.auth_ack,
            ConnectionPhase::Hello => &mut self.observation.hello,
            ConnectionPhase::Status => &mut self.observation.status,
        };
        *sample = Some(PhaseObservation {
            elapsed: now.saturating_duration_since(start),
            bytes: SocketBytes {
                read: bytes.read.saturating_sub(previous.read),
                written: bytes.written.saturating_sub(previous.written),
            },
        });
        self.observation.bytes = bytes;
    }
}

#[derive(Default, Debug)]
pub struct RequestTiming {
    /// Monotonic elapsed time including any in-flight peer control messages.
    pub elapsed: Duration,
    pub sent: Option<MessageSize>,
    /// The exact canonical payload supplied to framing.
    pub request_payload: Option<Vec<u8>>,
    /// Populated when a response for the request is present.
    pub received: Option<MessageSize>,
}

pub struct Response {
    pub payload: Vec<u8>,
    pub empty: bool,
}

/// The ETH Transactions payload containing one transaction envelope.
pub struct TransactionPacket(Vec<u8>);

impl TransactionPacket {
    pub fn from_envelope(envelope: &[u8]) -> Result<Self, Error> {
        if envelope.len() > MAX_SUBPROTOCOL_MESSAGE_SIZE {
            return Err(crate::messages::Error::MessageTooLarge.into());
        }
        let (&tag, remainder) = envelope
            .split_first()
            .ok_or(Error::InvalidTransactionEnvelope)?;
        let wrapped;
        let entry = match tag {
            // EIP-2718 typed transactions are RLP byte strings in the packet.
            0x00..=0x7f if !remainder.is_empty() => {
                let mut encoded = transaction_rlp_buffer(envelope.len())?;
                rlp::encode_bytes(&mut encoded, envelope);
                wrapped = encoded;
                wrapped.as_slice()
            }
            0xc0..=0xff => {
                Item::decode(envelope)
                    .and_then(Item::as_list)
                    .map_err(crate::messages::Error::from)?;
                envelope
            }
            _ => return Err(Error::InvalidTransactionEnvelope),
        };
        let mut payload = transaction_rlp_buffer(entry.len())?;
        rlp::encode_list(&mut payload, entry);
        if payload.len() > MAX_SUBPROTOCOL_MESSAGE_SIZE {
            return Err(crate::messages::Error::MessageTooLarge.into());
        }
        Ok(Self(payload))
    }
}

fn transaction_rlp_buffer(payload_len: usize) -> Result<Vec<u8>, Error> {
    // A canonical RLP length requires at most the native width and one tag.
    const MAX_RLP_PREFIX: usize = size_of::<usize>() + 1;
    let capacity = payload_len
        .checked_add(MAX_RLP_PREFIX)
        .ok_or(crate::messages::Error::MessageTooLarge)?;
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(capacity)
        .map_err(|_| crate::messages::Error::Rlp(rlp::Error::Allocation))?;
    Ok(buffer)
}

/// One request and its capture in a batch. Completed responses remain available
/// when a subsequent read fails or the peer disconnects.
pub struct SnapExchange<'a> {
    pub request: Snap<'a>,
    pub timing: RequestTiming,
    pub send_started: Option<Instant>,
    pub receive_finished: Option<Instant>,
    pub response: Option<Response>,
}

impl<'a> SnapExchange<'a> {
    pub fn new(request: Snap<'a>) -> Self {
        Self {
            request,
            timing: RequestTiming::default(),
            send_started: None,
            receive_finished: None,
            response: None,
        }
    }
}

/// Construction requires authenticated Hello and a compatible, authenticated Status.
/// Only this type exposes eth and snap request methods.
pub struct Session {
    link: Transport<DeadlineStream>,
    version: EthVersion,
    snap_offset: Option<u64>,
}

impl Session {
    /// The caller supplies an absolute stop time to enforce the pass allocation.
    pub fn connect(
        endpoint: SocketAddr,
        local: &SecretKey,
        remote: &PublicKey,
        local_name: &str,
        head: Head,
        until: Instant,
        observed: &mut Exchange,
    ) -> Result<Self, Error> {
        Self::connect_inner(
            endpoint, local, remote, local_name, head, until, observed, None, None,
        )
    }

    /// Like `connect`, with phase durations and socket byte counts even on error.
    /// The supplied observation is reset before starting the attempt.
    pub fn connect_observed(
        endpoint: SocketAddr,
        local: &SecretKey,
        remote: &PublicKey,
        local_name: &str,
        head: Head,
        until: Instant,
        observed: &mut ConnectionObservation,
    ) -> Result<Self, Error> {
        Self::connect_observed_via(
            endpoint, local, remote, local_name, head, until, observed, None,
        )
    }

    /// The proxy handshake shares the TCP budget. No retry on the direct route.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_observed_via(
        endpoint: SocketAddr,
        local: &SecretKey,
        remote: &PublicKey,
        local_name: &str,
        head: Head,
        until: Instant,
        observed: &mut ConnectionObservation,
        proxy: Option<SocketAddr>,
    ) -> Result<Self, Error> {
        *observed = ConnectionObservation::default();
        let mut exchange = Exchange::default();
        let mut recorder = ConnectionRecorder {
            observation: observed,
            counter: Arc::new(SocketCounter::default()),
            active: None,
        };
        let result = Self::connect_inner(
            endpoint,
            local,
            remote,
            local_name,
            head,
            until,
            &mut exchange,
            Some(&mut recorder),
            proxy,
        );
        if result.is_err() {
            recorder.observation.failure_phase = recorder.active.map(|(phase, _)| phase);
        }
        recorder.finish(Instant::now());
        observed.exchange = exchange;
        result
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shares the connect path with optional observation"
    )]
    fn connect_inner(
        endpoint: SocketAddr,
        local: &SecretKey,
        remote: &PublicKey,
        local_name: &str,
        head: Head,
        until: Instant,
        observed: &mut Exchange,
        mut recorder: Option<&mut ConnectionRecorder<'_>>,
        proxy: Option<SocketAddr>,
    ) -> Result<Self, Error> {
        let start = Instant::now();
        if let Some(recorder) = &mut recorder {
            recorder.begin(ConnectionPhase::Tcp, start);
        }
        let timeout = budget(start, CONNECT_TIMEOUT, until).saturating_duration_since(start);
        if timeout.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "pass deadline").into());
        }
        let socket = match proxy {
            Some(proxy) => socks::connect(proxy, endpoint, start + timeout)?,
            None => TcpStream::connect_timeout(&endpoint, timeout)?,
        };
        observed.tcp = Some(start.elapsed());
        socket.set_nodelay(true)?;
        let handshake_start = Instant::now();
        if let Some(recorder) = &mut recorder {
            recorder.begin(ConnectionPhase::AuthAck, handshake_start);
        }
        let link = DeadlineStream {
            socket,
            until: budget(handshake_start, HANDSHAKE_TIMEOUT, until),
            counter: recorder
                .as_ref()
                .map(|recorder| Arc::clone(&recorder.counter)),
        };
        let mut link = Transport::connect(link, local, remote)?;
        observed.auth_ack = Some(handshake_start.elapsed());

        if let Some(recorder) = &mut recorder {
            recorder.begin(ConnectionPhase::Hello, Instant::now());
        }
        let hello = exchange_hello(&mut link, local, remote, local_name, observed);
        let (version, snap_offset) = match hello {
            Ok(negotiated) => negotiated,
            Err(error) => {
                link.io_mut().until = budget(Instant::now(), HANDSHAKE_TIMEOUT, until);
                if !matches!(error, Error::Disconnected(_)) {
                    // devp2p reason 0x06: incompatible protocol, or 0x02 for bad wire.
                    let reason = if matches!(error, Error::NoEth) {
                        0x06
                    } else {
                        0x02
                    };
                    let _ = send_disconnect(&mut link, reason);
                }
                return Err(error);
            }
        };
        let status_start = Instant::now();
        if let Some(recorder) = &mut recorder {
            recorder.begin(ConnectionPhase::Status, status_start);
        }
        link.io_mut().until = budget(status_start, HANDSHAKE_TIMEOUT, until);
        let status = Eth::Status(head.status(version));
        let result = (|| {
            link.write_message(CAPABILITY_START, &status.encode())?;
            loop {
                let message = link.read_message_limited(MAX_SUBPROTOCOL_MESSAGE_SIZE)?;
                if handle_control(&mut link, &message)? {
                    continue;
                }
                if message.code != CAPABILITY_START {
                    return Err(Error::Unexpected {
                        code: message.code,
                        phase: "Status",
                    });
                }
                let Eth::Status(remote_status) =
                    Eth::decode(version.number(), 0, &message.payload)?
                else {
                    return Err(Error::WrongStatus);
                };
                let accepted = head.accepts_status(&remote_status);
                observed.status_payload = Some(message.payload);
                if !accepted {
                    return Err(Error::WrongStatus);
                }
                break;
            }
            Ok(())
        })();
        if let Err(error) = result {
            link.io_mut().until = budget(Instant::now(), HANDSHAKE_TIMEOUT, until);
            if !matches!(error, Error::Disconnected(_)) {
                let _ = send_disconnect(&mut link, 0x10); // devp2p subprotocol reason
            }
            return Err(error);
        }
        observed.status = Some(status_start.elapsed());
        Ok(Self {
            link,
            version,
            snap_offset,
        })
    }

    pub fn eth_version(&self) -> EthVersion {
        self.version
    }

    pub fn supports_snap(&self) -> bool {
        self.snap_offset.is_some()
    }

    /// Cumulative bytes for an observed session, including failed attempts.
    /// Sessions opened with `connect` return zero counts.
    pub fn socket_bytes(&self) -> SocketBytes {
        self.link
            .io()
            .counter
            .as_deref()
            .map_or_else(SocketBytes::default, SocketCounter::snapshot)
    }

    /// Send a normal Disconnect (reason 0x00, disconnect requested).
    pub fn close(mut self, until: Instant) -> Result<(), Error> {
        self.disconnect(until)
    }

    /// Send a normal Disconnect and return the final cumulative byte counts.
    pub fn close_observed(mut self, until: Instant) -> (Result<(), Error>, SocketBytes) {
        let result = self.disconnect(until);
        (result, self.socket_bytes())
    }

    fn disconnect(&mut self, until: Instant) -> Result<(), Error> {
        self.link.io_mut().until = budget(Instant::now(), HANDSHAKE_TIMEOUT, until);
        send_disconnect(&mut self.link, 0x00)
    }

    /// Write an unsolicited ETH Transactions packet under the caller deadline.
    pub fn send_transaction(
        &mut self,
        packet: &TransactionPacket,
        until: Instant,
    ) -> Result<MessageSize, Error> {
        self.link.io_mut().until = until;
        Ok(self
            .link
            .write_message(CAPABILITY_START + TRANSACTIONS, &packet.0)?)
    }

    pub fn request_eth(
        &mut self,
        request: &Eth<'_>,
        until: Instant,
        timing: &mut RequestTiming,
    ) -> Result<Response, Error> {
        let id = match request {
            Eth::GetBlockHeaders { id, .. }
            | Eth::GetBlockBodies { id, .. }
            | Eth::GetReceipts { id, .. } => *id,
            _ => return Err(Error::NotRequest),
        };
        self.request(
            CAPABILITY_START + request.code(),
            id,
            request.encode(),
            until,
            timing,
        )
    }

    pub fn request_snap(
        &mut self,
        request: &Snap<'_>,
        until: Instant,
        timing: &mut RequestTiming,
    ) -> Result<Response, Error> {
        let code = self.snap_request_code(request)?;
        self.request(code, request.request_id(), request.encode(), until, timing)
    }

    fn snap_request_code(&self, request: &Snap<'_>) -> Result<u64, Error> {
        match request {
            Snap::GetAccountRange { .. }
            | Snap::GetStorageRanges { .. }
            | Snap::GetByteCodes { .. }
            | Snap::GetTrieNodes { .. } => {
                Ok(self.snap_offset.ok_or(Error::NoSnap)? + request.code())
            }
            _ => Err(Error::NotRequest),
        }
    }

    /// Write all SNAP requests before reading replies. The caller owns the pace
    /// and batch size. Reply IDs are matched independently of arrival order.
    /// A transport error ends the batch and the caller must close the session.
    pub fn exchange_snap_batch(
        &mut self,
        entries: &mut [SnapExchange<'_>],
        until: Instant,
    ) -> Result<(), Error> {
        use std::collections::BTreeMap;

        let mut pending = BTreeMap::new();
        for (index, entry) in entries.iter().enumerate() {
            let code = self.snap_request_code(&entry.request)?;
            let id = entry.request.request_id();
            if pending.insert(id, (index, code)).is_some() {
                return Err(Error::DuplicateRequest(id));
            }
        }
        for entry in &mut *entries {
            entry.timing = RequestTiming::default();
            entry.send_started = None;
            entry.receive_finished = None;
            entry.response = None;
        }
        self.link.io_mut().until = until;
        for entry in &mut *entries {
            let code = self.snap_request_code(&entry.request)?;
            let payload = entry.timing.request_payload.insert(entry.request.encode());
            entry.send_started = Some(Instant::now());
            entry.timing.sent = Some(self.link.write_message(code, payload)?);
        }
        while !pending.is_empty() {
            let incoming = self
                .link
                .read_message_limited(MAX_SUBPROTOCOL_MESSAGE_SIZE)?;
            let Some((id, empty)) = self.handle_incoming(&incoming)? else {
                continue;
            };
            let Some((index, code)) = pending.remove(&id) else {
                continue;
            };
            let entry = &mut entries[index];
            entry.timing.received = Some(incoming.size);
            // All supported request codes are immediately followed by their reply code.
            if incoming.code != code + 1 {
                return Err(Error::WrongResponse(id, incoming.code));
            }
            let received = Instant::now();
            entry.receive_finished = Some(received);
            if let Some(start) = entry.send_started {
                entry.timing.elapsed = received.saturating_duration_since(start);
            }
            entry.response = Some(Response {
                payload: incoming.payload,
                empty,
            });
        }
        Ok(())
    }

    fn request(
        &mut self,
        code: u64,
        id: u64,
        payload: Vec<u8>,
        until: Instant,
        timing: &mut RequestTiming,
    ) -> Result<Response, Error> {
        let start = Instant::now();
        timing.sent = None;
        timing.received = None;
        self.link.io_mut().until = until;
        let result = self.exchange_request(code, id, &payload, timing);
        timing.request_payload = Some(payload);
        timing.elapsed = start.elapsed();
        result
    }

    fn exchange_request(
        &mut self,
        code: u64,
        id: u64,
        payload: &[u8],
        timing: &mut RequestTiming,
    ) -> Result<Response, Error> {
        timing.sent = Some(self.link.write_message(code, payload)?);
        loop {
            let incoming = self
                .link
                .read_message_limited(MAX_SUBPROTOCOL_MESSAGE_SIZE)?;
            if let Some((received_id, empty)) = self.handle_incoming(&incoming)?
                && received_id == id
            {
                timing.received = Some(incoming.size);
                // All supported request codes are immediately followed by their reply code.
                if incoming.code != code + 1 {
                    return Err(Error::WrongResponse(id, incoming.code));
                }
                return Ok(Response {
                    payload: incoming.payload,
                    empty,
                });
            }
        }
    }

    /// Service one inbound message while the caller holds an idle session.
    ///
    /// A quiet deadline returns false without consuming bytes or disturbing
    /// the encrypted ingress state. A partial authenticated frame still uses
    /// the same terminal read-failure rule as a request.
    pub fn poll_peer(&mut self, until: Instant) -> Result<bool, Error> {
        if !self.link.io().peek_frame(until, true)? {
            return Ok(false);
        }
        let incoming = self.read_peer_frame(until)?;
        self.handle_incoming(&incoming)?;
        Ok(true)
    }

    /// Service one queued inbound frame, answering base protocol control messages.
    /// A quiet socket returns false immediately. Once a frame starts, normal
    /// blocking reads and writes use `until` and any error ends the session.
    pub fn poll_peer_if_ready(&mut self, until: Instant) -> Result<bool, Error> {
        if !self.link.io_mut().peek_ready(until)? || Instant::now() >= until {
            return Ok(false);
        }
        let incoming = self.read_peer_frame(until)?;
        handle_control(&mut self.link, &incoming)?;
        Ok(true)
    }

    fn read_peer_frame(&mut self, until: Instant) -> Result<Message, Error> {
        self.link.io_mut().until = until;
        Ok(self
            .link
            .read_message_limited(MAX_SUBPROTOCOL_MESSAGE_SIZE)?)
    }

    fn handle_incoming(&mut self, incoming: &Message) -> Result<Option<(u64, bool)>, Error> {
        if handle_control(&mut self.link, incoming)? {
            return Ok(None);
        }

        let mut response = None;
        if let Some(offset) = self.snap_offset
            && (offset..offset + SNAP_LENGTH).contains(&incoming.code)
        {
            let packet = Snap::decode(incoming.code - offset, &incoming.payload)?;
            match packet {
                Snap::GetAccountRange { id, .. } => self.reply_snap(
                    offset,
                    Snap::AccountRange {
                        id,
                        accounts: vec![],
                        proof: vec![],
                    },
                )?,
                Snap::GetStorageRanges { id, .. } => self.reply_snap(
                    offset,
                    Snap::StorageRanges {
                        id,
                        slots: vec![],
                        proof: vec![],
                    },
                )?,
                Snap::GetByteCodes { id, .. } => {
                    self.reply_snap(offset, Snap::ByteCodes { id, codes: vec![] })?
                }
                Snap::GetTrieNodes { id, .. } => {
                    self.reply_snap(offset, Snap::TrieNodes { id, nodes: vec![] })?
                }
                Snap::AccountRange {
                    id,
                    accounts,
                    proof,
                } => response = Some((id, accounts.is_empty() && proof.is_empty())),
                Snap::StorageRanges { id, slots, proof } => {
                    response = Some((id, slots.is_empty() && proof.is_empty()))
                }
                Snap::ByteCodes { id, codes } => response = Some((id, codes.is_empty())),
                Snap::TrieNodes { id, nodes } => {
                    response = Some((id, nodes.iter().all(Option::is_none)))
                }
            }
        } else if let Some(local_code) = incoming.code.checked_sub(CAPABILITY_START)
            && local_code < self.version.length()
        {
            // eth announcements and broadcasts have no consumer in this client.
            if matches!(local_code, 0x01 | TRANSACTIONS | 0x07 | 0x08) {
                return Ok(None);
            }
            let packet = Eth::decode(self.version.number(), local_code, &incoming.payload)?;
            match packet {
                Eth::BlockRangeUpdate { .. } => return Ok(None),
                Eth::Status(_) => {
                    return Err(Error::Unexpected {
                        code: incoming.code,
                        phase: "request",
                    });
                }
                Eth::GetBlockHeaders { id, .. } => self.reply_eth(Eth::BlockHeaders {
                    id,
                    headers: vec![],
                })?,
                Eth::GetBlockBodies { id, .. } => {
                    self.reply_eth(Eth::BlockBodies { id, bodies: vec![] })?
                }
                Eth::GetReceipts { id, .. } => self.reply_eth(Eth::Receipts {
                    id,
                    receipts: vec![],
                })?,
                Eth::GetPooledTransactions { id, .. } => {
                    self.reply_eth(Eth::PooledTransactions {
                        id,
                        transactions: vec![],
                    })?
                }
                Eth::PooledTransactions { id, transactions } => {
                    response = Some((id, transactions.is_empty()))
                }
                Eth::BlockHeaders { id, headers } => response = Some((id, headers.is_empty())),
                Eth::BlockBodies { id, bodies } => response = Some((id, bodies.is_empty())),
                Eth::Receipts { id, receipts } => response = Some((id, receipts.is_empty())),
            }
        }
        Ok(response)
    }

    fn reply_eth(&mut self, message: Eth<'_>) -> Result<(), Error> {
        self.link
            .write_message(CAPABILITY_START + message.code(), &message.encode())?;
        Ok(())
    }

    fn reply_snap(&mut self, offset: u64, message: Snap<'_>) -> Result<(), Error> {
        self.link
            .write_message(offset + message.code(), &message.encode())?;
        Ok(())
    }
}

fn exchange_hello(
    link: &mut Transport<DeadlineStream>,
    local: &SecretKey,
    remote: &PublicKey,
    name: &str,
    observed: &mut Exchange,
) -> Result<(EthVersion, Option<u64>), Error> {
    let start = Instant::now();
    let hello = P2p::Hello(Hello {
        version: SNAPPY_VERSION,
        client_id: name.as_bytes(),
        capabilities: vec![
            Capability {
                name: b"eth",
                version: EthVersion::V68.number(),
            },
            Capability {
                name: b"eth",
                version: EthVersion::V69.number(),
            },
            Capability {
                name: b"snap",
                version: SNAP_VERSION,
            },
        ],
        listen_port: 0, // outbound-only node
        node_id: node_id(&local.public_key())?,
        extension: vec![],
    });
    link.write_message(hello.code(), &hello.encode())?;
    let message = link.read_message_limited(BASE_MESSAGE_SIZE)?;
    let parsed = P2p::decode(message.code, &message.payload)?;
    let hello = match parsed {
        P2p::Hello(hello) => hello,
        P2p::Disconnect(reason) => return Err(Error::Disconnected(reason)),
        P2p::LegacyDisconnect(reason) => return Err(Error::Disconnected(Some(reason))),
        _ => {
            return Err(Error::Unexpected {
                code: message.code,
                phase: "Hello",
            });
        }
    };
    observed.hello = Some(start.elapsed());
    observed.client = Some(String::from_utf8_lossy(hello.client_id).into_owned());
    observed.capabilities = hello
        .capabilities
        .iter()
        .map(|cap| (String::from_utf8_lossy(cap.name).into_owned(), cap.version))
        .collect();
    if hello.node_id != node_id(remote)? {
        observed.hello_payload = Some(message.payload);
        return Err(Error::WrongIdentity);
    }
    link.set_snappy(hello.version >= SNAPPY_VERSION);
    let supports = |name: &[u8], version| {
        hello
            .capabilities
            .iter()
            .any(|c| c.name == name && c.version == version)
    };
    let version = [EthVersion::V69, EthVersion::V68]
        .into_iter()
        .find(|version| supports(b"eth", version.number()));
    let snap = supports(b"snap", SNAP_VERSION);
    observed.hello_payload = Some(message.payload);
    observed.snap = snap;
    observed.eth = version.map(EthVersion::number);
    let version = version.ok_or(Error::NoEth)?;
    Ok((version, snap.then_some(CAPABILITY_START + version.length())))
}

fn handle_control(link: &mut Transport<DeadlineStream>, message: &Message) -> Result<bool, Error> {
    if message.code >= CAPABILITY_START {
        return Ok(false);
    }
    match P2p::decode(message.code, &message.payload)? {
        P2p::Ping => {
            let pong = P2p::Pong;
            link.write_message(pong.code(), &pong.encode())?;
        }
        P2p::Pong => {}
        P2p::Disconnect(reason) => return Err(Error::Disconnected(reason)),
        P2p::LegacyDisconnect(reason) => return Err(Error::Disconnected(Some(reason))),
        P2p::Hello(_) => {
            return Err(Error::Unexpected {
                code: message.code,
                phase: "after Hello",
            });
        }
    }
    Ok(true)
}

fn send_disconnect(link: &mut Transport<DeadlineStream>, reason: u8) -> Result<(), Error> {
    let message = P2p::Disconnect(Some(reason));
    link.write_disconnect(&message.encode())?;
    Ok(())
}

fn node_id(key: &PublicKey) -> Result<[u8; 64], Error> {
    key.to_sec1_point(false)
        .as_bytes()
        .get(1..)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::WrongIdentity)
}

fn budget(start: Instant, duration: Duration, stop: Instant) -> Instant {
    start.checked_add(duration).unwrap_or(stop).min(stop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Shutdown, TcpListener};

    #[test]
    fn ready_peek_preserves_bytes_and_distinguishes_quiet_from_eof() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut remote, _) = listener.accept().unwrap();
        let until = Instant::now() + HANDSHAKE_TIMEOUT;
        let mut stream = DeadlineStream {
            socket,
            until,
            counter: None,
        };

        assert!(!stream.peek_ready(until).unwrap());
        remote.write_all(&[0x42]).unwrap();
        assert!(stream.peek_frame(until, true).unwrap());
        assert!(stream.peek_ready(until).unwrap());
        let mut byte = [0; 1];
        stream.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [0x42]);
        assert!(!stream.peek_ready(until).unwrap());

        remote.shutdown(Shutdown::Write).unwrap();
        assert_eq!(
            stream.peek_frame(until, true).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            stream.peek_ready(until).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn expired_connect_reports_tcp_failure_and_resets_previous_capture() {
        let local = SecretKey::from_slice(&[1; 32]).unwrap();
        let remote = SecretKey::from_slice(&[2; 32]).unwrap().public_key();
        let head = Head {
            number: 0,
            timestamp: 0,
            hash: crate::chain::genesis(),
        };
        let previous_phase = PhaseObservation {
            elapsed: Duration::ZERO,
            bytes: SocketBytes::default(),
        };
        let mut observed = ConnectionObservation {
            exchange: Exchange {
                tcp: Some(Duration::ZERO),
                client: Some(String::from("previous attempt")),
                ..Exchange::default()
            },
            auth_ack: Some(previous_phase),
            hello: Some(previous_phase),
            status: Some(previous_phase),
            bytes: SocketBytes {
                read: 17,
                written: 19,
            },
            ..ConnectionObservation::default()
        };
        let result = Session::connect_observed(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            &local,
            &remote,
            "test",
            head,
            Instant::now(),
            &mut observed,
        );
        assert!(matches!(result, Err(ref error) if error.is_timeout()));
        assert_eq!(observed.failure_phase, Some(ConnectionPhase::Tcp));
        assert_eq!(observed.tcp.unwrap().bytes, SocketBytes::default());
        assert_eq!(observed.bytes, SocketBytes::default());
        assert!(observed.auth_ack.is_none());
        assert!(observed.hello.is_none());
        assert!(observed.status.is_none());
        assert!(observed.exchange.tcp.is_none());
        assert!(observed.exchange.client.is_none());
    }

    #[test]
    fn phase_samples_capture_deltas_and_preserve_total() {
        let mut observed = ConnectionObservation::default();
        let counter = Arc::new(SocketCounter::default());
        let mut recorder = ConnectionRecorder {
            observation: &mut observed,
            counter: Arc::clone(&counter),
            active: None,
        };
        let start = Instant::now();
        let auth_time = Duration::from_millis(3);
        let hello_time = Duration::from_millis(7);
        let auth_bytes = SocketBytes {
            read: 13,
            written: 17,
        };
        let hello_bytes = SocketBytes {
            read: 5,
            written: 7,
        };
        recorder.begin(ConnectionPhase::AuthAck, start);
        SocketCounter::add(&counter.read, 13);
        SocketCounter::add(&counter.written, 17);
        recorder.begin(ConnectionPhase::Hello, start + auth_time);
        SocketCounter::add(&counter.read, 5);
        SocketCounter::add(&counter.written, 7);
        recorder.finish(start + auth_time + hello_time);

        assert_eq!(
            observed.auth_ack,
            Some(PhaseObservation {
                elapsed: auth_time,
                bytes: auth_bytes,
            }),
        );
        assert_eq!(
            observed.hello,
            Some(PhaseObservation {
                elapsed: hello_time,
                bytes: hello_bytes,
            }),
        );
        assert_eq!(
            observed.bytes,
            SocketBytes {
                read: 18,
                written: 24,
            },
        );
    }
}

#[cfg(test)]
mod transaction_packet_tests {
    use super::*;

    #[test]
    fn transaction_packet_uses_one_embedded_legacy_list_or_one_typed_string() {
        let legacy = TransactionPacket::from_envelope(&[0xc1, 0x80]).unwrap();
        let typed = TransactionPacket::from_envelope(&[0x02, 0xc1, 0x80]).unwrap();
        assert_eq!(CAPABILITY_START + TRANSACTIONS, 0x12);
        assert_eq!(legacy.0, [0xc2, 0xc1, 0x80]);
        assert_eq!(typed.0, [0xc4, 0x83, 0x02, 0xc1, 0x80]);
    }

    #[test]
    fn malformed_and_oversized_transaction_packets_are_refused() {
        for invalid in [&[][..], &[0x02], &[0x81, 0x80], &[0xc0, 0x80]] {
            assert!(TransactionPacket::from_envelope(invalid).is_err());
        }
        // The envelope itself fits, but the typed string and outer list make
        // its actual capability payload too large.
        let envelope = vec![0x02; MAX_SUBPROTOCOL_MESSAGE_SIZE];
        assert!(matches!(
            TransactionPacket::from_envelope(&envelope),
            Err(Error::Codec(crate::messages::Error::MessageTooLarge))
        ));
    }
}
