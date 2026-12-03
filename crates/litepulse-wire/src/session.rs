//! An outbound state-reading session. Only a compatible session has a request API.

use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

use k256::{PublicKey, SecretKey, elliptic_curve::sec1::ToEncodedPoint};
use thiserror::Error;

use crate::{
    chain::Head,
    messages::{Capability, Eth, Hello, MAX_SUBPROTOCOL_MESSAGE_SIZE, P2p, Snap},
    transport::{Message, MessageSize, Transport},
};

// RLPx capability negotiation reserves the first 16 codes for base protocol.
const CAPABILITY_START: u64 = 0x10;
// eth and snap capability lengths from go-pulse eth/protocols/*/protocol.go.
const ETH68_LENGTH: u64 = 17;
const ETH69_LENGTH: u64 = 18;
const SNAP_LENGTH: u64 = 8;
// devp2p v5 is the first version using Snappy.
const SNAPPY_VERSION: u64 = 5;
const SNAP_VERSION: u64 = 1;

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

#[derive(Debug, Error)]
pub enum Error {
    #[error("TCP: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Transport(#[from] crate::transport::Error),
    #[error("invalid message: {0}")]
    Codec(#[from] crate::messages::Error),
    #[error("peer disconnected, reason {0:?}")]
    Disconnected(Option<u8>),
    #[error("peer did not negotiate eth/68 or eth/69")]
    NoEth,
    #[error("peer did not negotiate snap/1")]
    NoSnap,
    #[error("unexpected message {code:#x} during {phase}")]
    Unexpected { code: u64, phase: &'static str },
    #[error("Hello node ID differs from remote key")]
    WrongIdentity,
    #[error("incompatible eth Status")]
    WrongStatus,
    #[error("message is not a request")]
    NotRequest,
    #[error("request ID {0} answered by an unexpected response code {1:#x}")]
    WrongResponse(u64, u64),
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
}

impl DeadlineStream {
    fn time_left(&self) -> io::Result<Duration> {
        self.until
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "phase deadline"))
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.time_left()?))?;
        self.socket.read(bytes)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.time_left()?))?;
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

#[derive(Default, Debug)]
pub struct RequestTiming {
    /// Monotonic elapsed time including any in-flight peer control messages.
    pub elapsed: Duration,
    pub sent: Option<MessageSize>,
    /// Populated when a response for the request is present.
    pub received: Option<MessageSize>,
}

pub struct Response {
    pub payload: Vec<u8>,
    pub empty: bool,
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
        let start = Instant::now();
        let timeout = budget(start, CONNECT_TIMEOUT, until).saturating_duration_since(start);
        if timeout.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "pass deadline").into());
        }
        let socket = TcpStream::connect_timeout(&endpoint, timeout)?;
        observed.tcp = Some(start.elapsed());
        socket.set_nodelay(true)?;
        let handshake_start = Instant::now();
        let link = DeadlineStream {
            socket,
            until: budget(handshake_start, HANDSHAKE_TIMEOUT, until),
        };
        let mut link = Transport::connect(link, local, remote)?;
        observed.auth_ack = Some(handshake_start.elapsed());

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

    /// Send a normal Disconnect (reason 0x00, disconnect requested).
    pub fn close(mut self, until: Instant) -> Result<(), Error> {
        self.link.io_mut().until = budget(Instant::now(), HANDSHAKE_TIMEOUT, until);
        send_disconnect(&mut self.link, 0x00)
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
            &request.encode(),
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
        let id = match request {
            Snap::GetAccountRange { id, .. }
            | Snap::GetStorageRanges { id, .. }
            | Snap::GetByteCodes { id, .. }
            | Snap::GetTrieNodes { id, .. } => *id,
            _ => return Err(Error::NotRequest),
        };
        let offset = self.snap_offset.ok_or(Error::NoSnap)?;
        self.request(
            offset + request.code(),
            id,
            &request.encode(),
            until,
            timing,
        )
    }

    fn request(
        &mut self,
        code: u64,
        id: u64,
        payload: &[u8],
        until: Instant,
        timing: &mut RequestTiming,
    ) -> Result<Response, Error> {
        let start = Instant::now();
        timing.sent = None;
        timing.received = None;
        self.link.io_mut().until = until;
        let result = self.exchange_request(code, id, payload, timing);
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
            if handle_control(&mut self.link, &incoming)? {
                continue;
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
                if matches!(local_code, 0x01 | 0x02 | 0x07 | 0x08 | 0x11) {
                    continue;
                }
                let packet = Eth::decode(self.version.number(), local_code, &incoming.payload)?;
                match packet {
                    Eth::BlockRangeUpdate { .. } => continue,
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
            if let Some((received_id, empty)) = response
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
    let message = link.read_message_limited(MAX_SUBPROTOCOL_MESSAGE_SIZE)?;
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
    key.to_encoded_point(false)
        .as_bytes()
        .get(1..)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::WrongIdentity)
}

fn budget(start: Instant, duration: Duration, stop: Instant) -> Instant {
    start.checked_add(duration).unwrap_or(stop).min(stop)
}
