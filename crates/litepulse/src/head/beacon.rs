//! Blocking access to the configured consensus client's Beacon API.

use std::{
    fmt,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs},
    num::{NonZeroU16, NonZeroUsize},
    time::{Duration, Instant},
};

use serde_json::Value;

use super::HeadClaim;

// The incumbent uses this request deadline in pulselite/internal/follow/beacon.go:26.
pub const BEACON_DEADLINE: Duration = Duration::from_secs(15);
// Preserve std's native BufReader default (sys/io/mod.rs in Rust 1.97).
const BEACON_READ_BUFFER_BYTES: usize = 8 * 1024;
const BLINDED_BLOCKS: &str = "/eth/v1/beacon/blinded_blocks/";
const HEAD_EVENTS: &str = "/eth/v1/events?topics=head";
const EVENT_STREAM: &str = "text/event-stream";
const SYNCING: &str = "/eth/v1/node/syncing";
const PEER_COUNT: &str = "/eth/v1/node/peer_count";

#[derive(Debug)]
pub enum BeaconError {
    InvalidAuthority,
    ResponseTooLarge,
    HttpStatus(u16),
    InvalidHttp(&'static str),
    InvalidPayload(&'static str),
    Json(serde_json::Error),
    Io(io::Error),
}

impl fmt::Display for BeaconError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAuthority => formatter.write_str("expected an http:// beacon authority"),
            Self::ResponseTooLarge => {
                formatter.write_str("beacon response exceeded its byte budget")
            }
            Self::HttpStatus(status) => write!(formatter, "beacon HTTP status {status}"),
            Self::InvalidHttp(reason) => {
                write!(formatter, "invalid beacon HTTP response: {reason}")
            }
            Self::InvalidPayload(field) => {
                write!(formatter, "missing or invalid beacon field {field}")
            }
            Self::Json(error) => write!(formatter, "invalid beacon JSON: {error}"),
            Self::Io(error) => write!(formatter, "beacon transport: {error}"),
        }
    }
}

impl std::error::Error for BeaconError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for BeaconError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::FileTooLarge {
            Self::ResponseTooLarge
        } else {
            Self::Io(error)
        }
    }
}

#[derive(Clone)]
pub struct Beacon {
    authority: String,
    host: String,
    port: u16,
    response_bytes: NonZeroUsize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncStatus {
    pub head_slot: u64,
    pub sync_distance: u64,
    pub is_syncing: bool,
    pub is_optimistic: bool,
}

impl Beacon {
    /// The byte budget applies separately to HTTP headers, a REST body, and each SSE event.
    pub fn new(url: &str, response_bytes: NonZeroUsize) -> Result<Self, BeaconError> {
        let authority = url
            .strip_prefix("http://")
            .ok_or(BeaconError::InvalidAuthority)?;
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (host, suffix) = bracketed
                .split_once(']')
                .ok_or(BeaconError::InvalidAuthority)?;
            host.parse::<Ipv6Addr>()
                .map_err(|_| BeaconError::InvalidAuthority)?;
            let port = if suffix.is_empty() {
                None
            } else {
                Some(
                    suffix
                        .strip_prefix(':')
                        .ok_or(BeaconError::InvalidAuthority)?,
                )
            };
            (host, port)
        } else {
            let (host, port) = authority
                .split_once(':')
                .map_or((authority, None), |(host, port)| (host, Some(port)));
            if host.is_empty()
                || !host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
            {
                return Err(BeaconError::InvalidAuthority);
            }
            (host, port)
        };
        // The default port for the http scheme is 80 (RFC 9110 §4.2.1).
        let port = match port {
            None => 80,
            Some(port) if port.bytes().all(|byte| byte.is_ascii_digit()) => port
                .parse::<NonZeroU16>()
                .map(NonZeroU16::get)
                .map_err(|_| BeaconError::InvalidAuthority)?,
            Some(_) => return Err(BeaconError::InvalidAuthority),
        };
        Ok(Self {
            authority: authority.into(),
            host: host.into(),
            port,
            response_bytes,
        })
    }

    pub fn numeric_loopback(&self) -> bool {
        self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    /// Detect an authority that names a LitePulse listener directly.
    /// This check does not resolve external DNS names during startup.
    pub fn points_at(&self, listener: SocketAddr) -> bool {
        if self.port != listener.port() {
            return false;
        }
        let bound = listener.ip().to_canonical();
        if self
            .host
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost")
        {
            return bound.is_loopback() || bound.is_unspecified();
        }
        self.host.parse::<IpAddr>().is_ok_and(|target| {
            let target = target.to_canonical();
            bound == target
                || (bound.is_unspecified()
                    && target.is_loopback()
                    && (!bound.is_ipv4() || target.is_ipv4()))
        })
    }

    pub(crate) fn response_limit(&self) -> usize {
        self.response_bytes.get()
    }

    /// One event watcher keeps a cloned endpoint, two read buffers, and one
    /// capped line each for HTTP chunk framing and event parsing.
    pub fn retained_bytes(&self) -> Option<usize> {
        [
            self.authority.capacity(),
            self.host.capacity(),
            self.authority.len(),
            self.host.len(),
            self.response_limit().checked_mul(2)?,
            2 * BEACON_READ_BUFFER_BYTES,
        ]
        .into_iter()
        .try_fold(0, usize::checked_add)
    }

    pub fn head(&self) -> Result<HeadClaim, BeaconError> {
        self.execution_payload("head")
    }

    pub fn finalized(&self) -> Result<HeadClaim, BeaconError> {
        self.execution_payload("finalized")
    }

    pub fn head_until(&self, until: Instant) -> Result<HeadClaim, BeaconError> {
        self.head_with(until, Instant::now, || self.open(until))
    }

    pub fn syncing(&self, until: Instant) -> Result<SyncStatus, BeaconError> {
        parse_sync_status(&self.json_body(SYNCING, until)?)
    }

    pub fn peer_count(&self, until: Instant) -> Result<u64, BeaconError> {
        parse_peer_count(&self.json_body(PEER_COUNT, until)?)
    }

    pub fn connect_events(&self) -> Result<HeadEvents, BeaconError> {
        let response = self.get(HEAD_EVENTS, EVENT_STREAM)?;
        if !response.event_stream {
            return Err(BeaconError::InvalidHttp("expected text/event-stream"));
        }
        Ok(HeadEvents {
            reader: BufReader::with_capacity(BEACON_READ_BUFFER_BYTES, response.body),
            limit: self.response_bytes.get(),
            state: EventParser::default(),
        })
    }

    fn execution_payload(&self, name: &str) -> Result<HeadClaim, BeaconError> {
        let response = self.get(&format!("{BLINDED_BLOCKS}{name}"), "application/json")?;
        parse_claim(&response.body.read_bounded(self.response_bytes.get())?)
    }

    fn json_body(&self, target: &str, until: Instant) -> Result<Vec<u8>, BeaconError> {
        self.get_until(target, "application/json", until)?
            .body
            .read_bounded(self.response_bytes.get())
    }

    fn get(
        &self,
        target: &str,
        accept: &str,
    ) -> Result<Response<BufReader<DeadlineStream>>, BeaconError> {
        self.get_until(target, accept, Instant::now() + BEACON_DEADLINE)
    }

    fn get_until(
        &self,
        target: &str,
        accept: &str,
        until: Instant,
    ) -> Result<Response<BufReader<DeadlineStream>>, BeaconError> {
        self.get_with(target, accept, self.open(until)?)
    }

    fn head_with<S: Read + Write>(
        &self,
        until: Instant,
        now: impl Fn() -> Instant,
        open: impl FnOnce() -> io::Result<S>,
    ) -> Result<HeadClaim, BeaconError> {
        time_left(until, now())?;
        let target = format!("{BLINDED_BLOCKS}head");
        let body = self.get_with(&target, "application/json", open()?)?.body;
        parse_claim(&body.read_bounded(self.response_limit())?)
    }

    fn open(&self, until: Instant) -> io::Result<DeadlineStream> {
        let mut last_error = io::Error::new(io::ErrorKind::AddrNotAvailable, "no beacon addresses");
        for address in (self.host.as_str(), self.port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&address, remaining(until)?) {
                Ok(stream) => return Ok(DeadlineStream { stream, until }),
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    fn get_with<S: Read + Write>(
        &self,
        target: &str,
        accept: &str,
        mut stream: S,
    ) -> Result<Response<BufReader<S>>, BeaconError> {
        let request = format!(
            "GET {target} HTTP/1.1\r\nHost: {}\r\nAccept: {accept}\r\nConnection: close\r\n\r\n",
            self.authority,
        );
        stream.write_all(request.as_bytes())?;
        parse_response(
            BufReader::with_capacity(BEACON_READ_BUFFER_BYTES, stream),
            self.response_limit(),
        )
    }
}

fn parse_sync_status(contents: &[u8]) -> Result<SyncStatus, BeaconError> {
    let value: Value = serde_json::from_slice(contents).map_err(BeaconError::Json)?;
    let data = value
        .get("data")
        .ok_or(BeaconError::InvalidPayload("data"))?;
    let boolean = |name| {
        data.get(name)
            .and_then(Value::as_bool)
            .ok_or(BeaconError::InvalidPayload(name))
    };
    Ok(SyncStatus {
        head_slot: decimal_field(data, "head_slot")?,
        sync_distance: decimal_field(data, "sync_distance")?,
        is_syncing: boolean("is_syncing")?,
        is_optimistic: boolean("is_optimistic")?,
    })
}

fn parse_peer_count(contents: &[u8]) -> Result<u64, BeaconError> {
    let value: Value = serde_json::from_slice(contents).map_err(BeaconError::Json)?;
    let data = value
        .get("data")
        .ok_or(BeaconError::InvalidPayload("data"))?;
    decimal_field(data, "connected")
}

fn decimal_field(data: &Value, name: &'static str) -> Result<u64, BeaconError> {
    let value = data
        .get(name)
        .and_then(Value::as_str)
        .ok_or(BeaconError::InvalidPayload(name))?;
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(BeaconError::InvalidPayload(name));
    }
    value.parse().map_err(|_| BeaconError::InvalidPayload(name))
}

#[cfg(test)]
mod status_tests {
    use super::*;

    #[test]
    fn decodes_beacon_status_fields_and_rejects_missing_or_invalid_values() {
        let body = br#"{"data":{"head_slot":"18","sync_distance":"2","is_syncing":false,"is_optimistic":true}}"#;
        assert_eq!(
            parse_sync_status(body).unwrap(),
            SyncStatus {
                head_slot: 18,
                sync_distance: 2,
                is_syncing: false,
                is_optimistic: true,
            }
        );
        assert_eq!(
            parse_peer_count(br#"{"data":{"connected":"3"}}"#).unwrap(),
            3
        );
        assert!(matches!(
            parse_peer_count(br#"{"data":{"connected":-1}}"#),
            Err(BeaconError::InvalidPayload("connected"))
        ));
        assert!(matches!(
            parse_peer_count(br#"{"data":{"connected":"18446744073709551616"}}"#),
            Err(BeaconError::InvalidPayload("connected"))
        ));
        let missing = br#"{"data":{"head_slot":"18","sync_distance":"2","is_syncing":false}}"#;
        assert!(matches!(
            parse_sync_status(missing),
            Err(BeaconError::InvalidPayload("is_optimistic"))
        ));
    }
}

fn parse_claim(contents: &[u8]) -> Result<HeadClaim, BeaconError> {
    let envelope: Value = serde_json::from_slice(contents).map_err(BeaconError::Json)?;
    let body = envelope
        .pointer("/data/message/body")
        .ok_or(BeaconError::InvalidPayload("data.message.body"))?;
    let payload = body
        .get("execution_payload_header")
        .filter(|value| !value.is_null())
        .or_else(|| body.get("execution_payload"))
        .ok_or(BeaconError::InvalidPayload("execution payload"))?;
    let field = |name| {
        payload
            .get(name)
            .and_then(Value::as_str)
            .ok_or(BeaconError::InvalidPayload(name))
    };
    let hash = |name| digest(field(name)?).ok_or(BeaconError::InvalidPayload(name));
    Ok(HeadClaim {
        hash: hash("block_hash")?,
        number: decimal_field(payload, "block_number")?,
        timestamp: decimal_field(payload, "timestamp")?,
        state_root: hash("state_root")?,
    })
}

fn digest(value: &str) -> Option<[u8; 32]> {
    let hex = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))?;
    let mut digest = [0; 32];
    if hex.len() != digest.len() * 2 {
        return None;
    }
    let nibble = |byte| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    for (output, pair) in digest.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        let [high, low] = pair else { return None };
        *output = nibble(*high)? << 4 | nibble(*low)?;
    }
    Some(digest)
}

fn remaining(until: Instant) -> io::Result<Duration> {
    time_left(until, Instant::now())
}

fn time_left(until: Instant, now: Instant) -> io::Result<Duration> {
    until
        .checked_duration_since(now)
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "beacon deadline elapsed"))
}

struct DeadlineStream {
    stream: TcpStream,
    until: Instant,
}

impl Read for DeadlineStream {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(remaining(self.until)?))?;
        self.stream.read(output)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(remaining(self.until)?))?;
        self.stream.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

struct Response<R> {
    event_stream: bool,
    body: Body<R>,
}

fn parse_response<R: BufRead>(mut reader: R, limit: usize) -> Result<Response<R>, BeaconError> {
    let mut budget = limit;
    let mut line = Vec::new();
    loop {
        http_line(&mut reader, &mut budget, &mut line)?;
        let mut status_line = line.split(|byte| *byte == b' ');
        let version = status_line.next();
        let status = status_line.next().and_then(|bytes| {
            if bytes.len() != 3 || !bytes.iter().all(u8::is_ascii_digit) {
                return None;
            }
            std::str::from_utf8(bytes).ok()?.parse::<u16>().ok()
        });
        let Some(status @ 100..=599) = status else {
            return Err(BeaconError::InvalidHttp("malformed status code"));
        };
        if !matches!(version, Some(b"HTTP/1.0" | b"HTTP/1.1")) {
            return Err(BeaconError::InvalidHttp("unsupported HTTP version"));
        }
        let mut length = None;
        let mut chunked = false;
        let mut event_stream = false;
        loop {
            http_line(&mut reader, &mut budget, &mut line)?;
            if line.is_empty() {
                break;
            }
            let (name, value) = header_field(&line)?;
            if name.eq_ignore_ascii_case(b"content-length") {
                if length.is_some() || !value.iter().all(u8::is_ascii_digit) {
                    return Err(BeaconError::InvalidHttp("invalid Content-Length"));
                }
                length = Some(
                    std::str::from_utf8(value)
                        .ok()
                        .and_then(|value| value.parse::<u64>().ok())
                        .ok_or(BeaconError::InvalidHttp("invalid Content-Length"))?,
                );
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                if chunked || !value.eq_ignore_ascii_case(b"chunked") {
                    return Err(BeaconError::InvalidHttp("unsupported Transfer-Encoding"));
                }
                chunked = true;
            } else if name.eq_ignore_ascii_case(b"content-type") {
                let mime = value.split(|byte| *byte == b';').next().unwrap_or_default();
                event_stream = mime
                    .trim_ascii()
                    .eq_ignore_ascii_case(EVENT_STREAM.as_bytes());
            }
        }
        if chunked && length.is_some() {
            return Err(BeaconError::InvalidHttp("conflicting body framing"));
        }
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        if status != 200 {
            return Err(BeaconError::HttpStatus(status));
        }
        let framing = if chunked {
            Framing::Chunked {
                remaining: 0,
                terminator: false,
                limit,
                line,
            }
        } else {
            length.map_or(Framing::Close, Framing::Length)
        };
        return Ok(Response {
            event_stream,
            body: Body { reader, framing },
        });
    }
}

fn header_field(line: &[u8]) -> io::Result<(&[u8], &[u8])> {
    let mut parts = line.splitn(2, |byte| *byte == b':');
    let name = parts.next().unwrap_or_default();
    // HTTP field names are tokens (RFC 9110 §5.1 and §5.6.2).
    if name.is_empty()
        || !name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(byte))
    {
        return Err(bad_http("invalid HTTP header name"));
    }
    let value = parts
        .next()
        .ok_or_else(|| bad_http("missing HTTP header separator"))?;
    if value
        .iter()
        .any(|byte| byte.is_ascii_control() && *byte != b'\t')
    {
        return Err(bad_http("invalid HTTP header value"));
    }
    Ok((name, value.trim_ascii()))
}

fn too_large() -> io::Error {
    io::Error::new(
        io::ErrorKind::FileTooLarge,
        "beacon response exceeded its byte budget",
    )
}

fn bad_http(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn http_line(reader: &mut impl BufRead, budget: &mut usize, line: &mut Vec<u8>) -> io::Result<()> {
    if !limited_line(reader, budget, line, |byte| byte == b'\n')? || !line.ends_with(b"\r\n") {
        return Err(bad_http("expected CRLF in HTTP framing"));
    }
    line.truncate(line.len() - b"\r\n".len());
    Ok(())
}

fn limited_line(
    reader: &mut impl BufRead,
    budget: &mut usize,
    line: &mut Vec<u8>,
    ends_line: impl Fn(u8) -> bool,
) -> io::Result<bool> {
    line.clear();
    let limit = *budget;
    loop {
        let buffered = reader.fill_buf()?;
        if buffered.is_empty() {
            return Ok(false);
        }
        let end = buffered.iter().copied().position(&ends_line);
        let count = end.map_or(buffered.len(), |end| end + 1);
        *budget = budget.checked_sub(count).ok_or_else(too_large)?;
        let needed = line.len().checked_add(count).ok_or_else(too_large)?;
        if needed > line.capacity() {
            let grown = line.capacity().saturating_mul(2).max(needed).min(limit);
            line.try_reserve_exact(grown - line.len())
                .map_err(io::Error::other)?;
        }
        line.extend_from_slice(&buffered[..count]);
        reader.consume(count);
        if end.is_some() {
            return Ok(true);
        }
    }
}

enum Framing {
    Length(u64),
    Chunked {
        remaining: u64,
        terminator: bool,
        limit: usize,
        line: Vec<u8>,
    },
    Close,
    End,
}

struct Body<R> {
    reader: R,
    framing: Framing,
}

impl<R: BufRead> Body<R> {
    fn read_bounded(self, budget: usize) -> Result<Vec<u8>, BeaconError> {
        if matches!(self.framing, Framing::Length(length) if length > budget as u64) {
            return Err(BeaconError::ResponseTooLarge);
        }
        let mut contents = Vec::new();
        self.take((budget as u64).saturating_add(1))
            .read_to_end(&mut contents)?;
        if contents.len() > budget {
            return Err(BeaconError::ResponseTooLarge);
        }
        Ok(contents)
    }
}

impl<R: BufRead> Read for Body<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        match &mut self.framing {
            Framing::Length(remaining) => read_body_bytes(&mut self.reader, output, remaining),
            Framing::Close => self.reader.read(output),
            Framing::End => Ok(0),
            Framing::Chunked {
                remaining,
                terminator,
                limit,
                line,
            } => {
                if *remaining == 0 {
                    if *terminator {
                        let mut ending = [0; b"\r\n".len()];
                        self.reader.read_exact(&mut ending)?;
                        if ending != *b"\r\n" {
                            return Err(bad_http("expected chunk terminator"));
                        }
                    }
                    let mut budget = *limit;
                    http_line(&mut self.reader, &mut budget, line)?;
                    let size = line.split(|byte| *byte == b';').next().unwrap_or_default();
                    if !size.iter().all(u8::is_ascii_hexdigit) {
                        return Err(bad_http("invalid chunk size"));
                    }
                    *remaining = std::str::from_utf8(size)
                        .ok()
                        .and_then(|size| u64::from_str_radix(size, 16).ok())
                        .ok_or_else(|| bad_http("invalid chunk size"))?;
                    if *remaining == 0 {
                        http_line(&mut self.reader, &mut budget, line)?;
                        while !line.is_empty() {
                            header_field(line)?;
                            http_line(&mut self.reader, &mut budget, line)?;
                        }
                        self.framing = Framing::End;
                        return Ok(0);
                    }
                    *terminator = true;
                }
                read_body_bytes(&mut self.reader, output, remaining)
            }
        }
    }
}

fn read_body_bytes(
    reader: &mut impl Read,
    output: &mut [u8],
    remaining: &mut u64,
) -> io::Result<usize> {
    let count = output
        .len()
        .min(usize::try_from(*remaining).unwrap_or(usize::MAX));
    if count == 0 {
        return Ok(0);
    }
    let count = reader.read(&mut output[..count])?;
    if count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated beacon HTTP body",
        ));
    }
    *remaining -= count as u64;
    Ok(count)
}

pub struct HeadEvents {
    reader: BufReader<Body<BufReader<DeadlineStream>>>,
    limit: usize,
    state: EventParser,
}

impl HeadEvents {
    /// Return true for a head wakeup, false for a closed stream, or an error.
    /// Reconnect after an error. The wakeup carries no execution-header authority.
    pub fn next_head(&mut self, until: Instant) -> Result<bool, BeaconError> {
        remaining(until)?;
        self.reader.get_mut().reader.get_mut().until = until;
        self.state
            .next_head(&mut self.reader, self.limit)
            .map_err(Into::into)
    }
}

#[derive(Default)]
struct EventParser {
    started: bool,
    skip_lf: bool,
    line: Vec<u8>,
}

impl EventParser {
    fn next_head(&mut self, reader: &mut impl BufRead, limit: usize) -> io::Result<bool> {
        let mut budget = limit;
        let mut head = false;
        loop {
            // SSE accepts LF, CRLF and bare CR as line endings. Defer looking
            // for the optional LF until the next line is needed.
            if self.skip_lf && reader.fill_buf()?.first() == Some(&b'\n') {
                budget = budget.checked_sub(1).ok_or_else(too_large)?;
                reader.consume(1);
            }
            if !limited_line(reader, &mut budget, &mut self.line, |byte| {
                matches!(byte, b'\r' | b'\n')
            })? {
                return Ok(false);
            }
            self.skip_lf = self.line.pop() == Some(b'\r');
            let mut field = self.line.as_slice();
            if !self.started {
                self.started = true;
                field = field.strip_prefix(b"\xef\xbb\xbf").unwrap_or(field);
            }
            if field.is_empty() {
                if head {
                    return Ok(true);
                }
                budget = limit;
            } else if field == b"event" {
                head = false;
            } else if let Some(value) = field.strip_prefix(b"event:") {
                head = value.strip_prefix(b" ").unwrap_or(value) == b"head";
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fault_schedule::{Clock, cases};

    // Larger than each valid fixture below. The limit tests use exact fixture lengths.
    const FIXTURE_BYTES: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

    #[test]
    fn measure_offline_limits_beacon() {
        use crate::limits::{BEACON_BYTES, evidence};

        let limit = BEACON_BYTES.get();
        let fixture = envelope(serde_json::json!({"execution_payload_header": payload()}));
        let head = parse_claim(&fixture).unwrap();
        for length in [limit, limit + 1] {
            let mut http =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n").into_bytes();
            let header_bytes = http.len();
            http.extend_from_slice(&fixture);
            http.resize(header_bytes + length, b' ');
            let contents = parse_response(http.as_slice(), limit)
                .unwrap()
                .body
                .read_bounded(limit);
            if length == limit {
                assert_eq!(parse_claim(&contents.unwrap()).unwrap(), head);
            } else {
                assert!(matches!(contents, Err(BeaconError::ResponseTooLarge)));
            }

            let mut http = b"HTTP/1.1 200 OK\r\nX-Padding: ".to_vec();
            http.resize(length - b"\r\n\r\n".len(), b' ');
            http.extend_from_slice(b"\r\n\r\n");
            let response = parse_response(http.as_slice(), limit);
            if length == limit {
                assert!(response.is_ok());
            } else {
                assert!(matches!(response, Err(BeaconError::ResponseTooLarge)));
            }

            let mut frame = b"event: head\ndata: ".to_vec();
            frame.resize(length - b"\n\n".len(), b' ');
            frame.extend_from_slice(b"\n\n");
            let result = EventParser::default().next_head(&mut frame.as_slice(), limit);
            if length == limit {
                assert!(result.unwrap());
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::FileTooLarge);
            }
        }
        evidence::check(&[(
            "--beacon.max-response-bytes",
            format!(
                "{} fixture bytes, {limit} accepted bytes, {} first refused bytes",
                fixture.len(),
                limit + 1
            ),
        )]);
    }

    #[test]
    fn beacon_detects_its_own_listener_without_resolving_names() {
        let beacon = Beacon::new("http://localhost:5052", FIXTURE_BYTES).unwrap();
        assert!(beacon.points_at("127.0.0.1:5052".parse().unwrap()));
        assert!(beacon.points_at("[::]:5052".parse().unwrap()));
        assert!(!beacon.points_at("127.0.0.1:8545".parse().unwrap()));
        let beacon = Beacon::new("http://[::1]:5052", FIXTURE_BYTES).unwrap();
        assert!(beacon.points_at("[::1]:5052".parse().unwrap()));
        assert!(!beacon.points_at("0.0.0.0:5052".parse().unwrap()));
        let beacon = Beacon::new("http://other:5052", FIXTURE_BYTES).unwrap();
        assert!(!beacon.points_at("0.0.0.0:5052".parse().unwrap()));
    }

    #[test]
    fn parses_only_http_authorities() {
        for (url, host, port) in [
            ("http://127.0.0.1:3500/", "127.0.0.1", 3500),
            ("http://beacon.local", "beacon.local", 80),
            ("http://[::1]:3500", "::1", 3500),
        ] {
            let beacon = Beacon::new(url, FIXTURE_BYTES).unwrap();
            assert_eq!((beacon.host.as_str(), beacon.port), (host, port));
        }
        for url in [
            "https://beacon.local",
            "http://",
            "http://[not-ip]",
            "http://::1",
            "http://beacon:0",
            "http://beacon:65536",
            "http://beacon:+80",
            "http://user@beacon",
            "http://beacon/path",
            "http://beacon?query",
            "http://beacon\r\nHost: other",
        ] {
            assert!(
                matches!(
                    Beacon::new(url, FIXTURE_BYTES),
                    Err(BeaconError::InvalidAuthority)
                ),
                "{url:?}"
            );
        }
    }

    fn envelope(body: Value) -> Vec<u8> {
        serde_json::json!({"data": {"message": {"body": body}}})
            .to_string()
            .into_bytes()
    }

    fn payload() -> Value {
        serde_json::json!({
            "block_hash": format!("0x{}", "a1".repeat(32)),
            "block_number": "28100000",
            "timestamp": "12345678",
            "state_root": format!("0x{}", "2B".repeat(32)),
        })
    }

    #[test]
    fn seeded_beacon_fault_schedules() {
        #[derive(Clone, Copy, Debug)]
        enum Fault {
            Refused,
            Late,
            Status,
            Oversize,
            Malformed,
            Healthy,
        }
        use Fault::*;
        const FAULTS: &[Fault] = &[Refused, Late, Status, Oversize, Malformed, Healthy];

        // The production parser reads the scripted response from the stream.
        // The first read advances the test clock to the delivery instant.
        // Reads honour the deadline as `DeadlineStream` does: none starts
        // after it, and a reply that would arrive at or after it times out
        // (Linux reports an expired SO_RCVTIMEO as `WouldBlock`).
        struct Delivery<'a> {
            clock: &'a Clock,
            at: Instant,
            until: Instant,
            body: io::Cursor<Vec<u8>>,
        }

        impl Read for Delivery<'_> {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                time_left(self.until, self.clock.now())?;
                if self.at >= self.until {
                    self.clock.arrive(self.until);
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                self.clock.arrive(self.at);
                self.body.read(output)
            }
        }

        impl Write for Delivery<'_> {
            fn write(&mut self, input: &[u8]) -> io::Result<usize> {
                Ok(input.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let beacon = Beacon::new("http://127.0.0.1", FIXTURE_BYTES).unwrap();
        let healthy = envelope(serde_json::json!({"execution_payload_header": payload()}));
        cases(FAULTS.len(), |seed| {
            let index = (seed % FAULTS.len() as u64) as usize;
            let fault = FAULTS[index];
            let clock = Clock::new();
            let until = clock.now() + crate::status::STATUS_POLL_BUDGET;
            let attempt = |fault| {
                beacon.head_with(
                    until,
                    || clock.now(),
                    || {
                        let (status, body) = match fault {
                            Refused => return Err(io::ErrorKind::ConnectionRefused.into()),
                            Status => ("503 Service Unavailable", Vec::new()),
                            Oversize => ("200 OK", vec![b' '; FIXTURE_BYTES.get() + 1]),
                            Malformed => ("200 OK", b"{".to_vec()),
                            Late | Healthy => ("200 OK", healthy.clone()),
                        };
                        let mut response = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        response.extend(body);
                        Ok(Delivery {
                            clock: &clock,
                            at: if matches!(fault, Late) {
                                until
                            } else {
                                clock.before(until, seed)
                            },
                            until,
                            body: io::Cursor::new(response),
                        })
                    },
                )
            };
            let result = attempt(fault);
            match fault {
                Refused => assert!(matches!(
                    result,
                    Err(BeaconError::Io(error)) if error.kind() == io::ErrorKind::ConnectionRefused
                )),
                Late => assert!(matches!(
                    result,
                    Err(BeaconError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock
                )),
                Status => assert!(matches!(result, Err(BeaconError::HttpStatus(503)))),
                Oversize => assert!(matches!(result, Err(BeaconError::ResponseTooLarge))),
                Malformed => assert!(matches!(result, Err(BeaconError::Json(_)))),
                Healthy => assert_eq!(result.unwrap().state_root, [0x2b; 32]),
            }
        });
    }

    #[test]
    fn reads_both_payload_shapes_and_prefers_the_header() {
        for body in [
            serde_json::json!({"execution_payload_header": payload()}),
            serde_json::json!({"execution_payload_header": null, "execution_payload": payload()}),
            serde_json::json!({"execution_payload_header": payload(), "execution_payload": false}),
        ] {
            let claim = parse_claim(&envelope(body)).unwrap();
            assert_eq!(claim.hash, [0xa1; 32]);
            assert_eq!(claim.number, 28_100_000);
            assert_eq!(claim.timestamp, 12_345_678);
            assert_eq!(claim.state_root, [0x2b; 32]);
        }
    }

    #[test]
    fn rejects_malformed_payloads_without_using_the_fallback_to_hide_a_bad_header() {
        for (field, invalid) in [
            ("block_number", serde_json::json!(0)),
            ("block_number", serde_json::json!("18446744073709551616")),
            ("timestamp", serde_json::json!("+123")),
            ("timestamp", Value::Null),
            ("block_hash", serde_json::json!("0x11")),
            (
                "state_root",
                serde_json::json!(format!("0x{}", "å".repeat(32))),
            ),
        ] {
            let mut header = payload();
            header[field] = invalid;
            let body = serde_json::json!({"execution_payload_header": header, "execution_payload": payload()});
            assert!(
                matches!(parse_claim(&envelope(body)), Err(BeaconError::InvalidPayload(name)) if name == field)
            );
        }
        assert!(matches!(parse_claim(b"{"), Err(BeaconError::Json(_))));
        assert!(matches!(
            parse_claim(&envelope(serde_json::json!({}))),
            Err(BeaconError::InvalidPayload("execution payload"))
        ));
    }

    #[test]
    fn handles_content_length_chunked_and_close_delimited_responses() {
        for response in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloextra"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n2;name=value\r\nhe\r\n3\r\nllo\r\n0\r\nX-Trailer: fine\r\n\r\n"[..],
            &b"HTTP/1.0 200 OK\r\n\r\nhello"[..],
            &b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"[..],
        ] {
            let body = parse_response(response, FIXTURE_BYTES.get()).unwrap().body;
            assert_eq!(body.read_bounded(b"hello".len()).unwrap(), b"hello");
            let body = parse_response(response, FIXTURE_BYTES.get()).unwrap().body;
            assert!(matches!(body.read_bounded(b"hello".len() - 1), Err(BeaconError::ResponseTooLarge)));
        }
    }

    #[test]
    fn refuses_oversize_headers_ambiguous_framing_and_truncated_bodies() {
        let response = b"HTTP/1.1 200 OK\r\n\r\n";
        assert!(parse_response(response.as_slice(), response.len()).is_ok());
        assert!(matches!(
            parse_response(response.as_slice(), response.len() - 1),
            Err(BeaconError::ResponseTooLarge)
        ));
        assert!(matches!(
            parse_response(
                &b"HTTP/1.1 503 Service Unavailable\r\n\r\n"[..],
                FIXTURE_BYTES.get()
            ),
            Err(BeaconError::HttpStatus(503))
        ));
        for response in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n"[..],
        ] {
            assert!(matches!(
                parse_response(response, FIXTURE_BYTES.get()),
                Err(BeaconError::InvalidHttp(_))
            ));
        }
        for response in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\naXX0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n"[..],
        ] {
            let mut body = parse_response(response, FIXTURE_BYTES.get()).unwrap().body;
            assert!(body.read_to_end(&mut Vec::new()).is_err());
        }
    }

    #[test]
    fn wakes_only_for_complete_head_events_and_bounds_lines_across_reads() {
        let events = b"\xef\xbb\xbf: keepalive\r\n\r\nevent: finalized\ndata: unused\n\nevent: head\r\revent:head\r\n\r\nevent: head\n";
        let mut reader = BufReader::with_capacity(1, events.as_slice());
        let mut parser = EventParser::default();
        assert!(parser.next_head(&mut reader, FIXTURE_BYTES.get()).unwrap());
        assert!(parser.next_head(&mut reader, FIXTURE_BYTES.get()).unwrap());
        assert!(!parser.next_head(&mut reader, FIXTURE_BYTES.get()).unwrap());

        let mut too_long = &b"event: head\n\n"[..];
        let limit = too_long.len() - 1;
        let error = EventParser::default()
            .next_head(&mut too_long, limit)
            .unwrap_err();
        assert!(matches!(
            BeaconError::from(error),
            BeaconError::ResponseTooLarge
        ));
    }
}
