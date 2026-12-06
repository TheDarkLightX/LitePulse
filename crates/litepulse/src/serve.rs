//! Blocking HTTP/1.1 transport shared by the service and the serving probe.

use std::{
    error::Error,
    io::{self, BufRead, BufReader, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

use crate::per_head::RPC_DEADLINE;

// Go net/http.DefaultMaxHeaderBytes, Go RPC defaultBodyLimit, and
// pulselite/cmd/pulselite/main.go's ReadHeaderTimeout, respectively.
pub const HEADER_LIMIT: usize = 1024 * 1024;
pub const BODY_LIMIT: usize = 5 * 1024 * 1024;
pub const HEADER_DEADLINE: Duration = Duration::from_secs(10);
// The incumbent reads the request body inside its handler, which
// http.TimeoutHandler bounds by RPC_DEADLINE (pulselite/cmd/pulselite/main.go,
// timeoutWrap). The body therefore gets that budget from the end of the
// header. The incumbent sets no write timeout; a caller that stops reading
// would hold one of the bounded connection slots for as long as it stays, so
// each response gets the same budget for its write.
const BODY_DEADLINE: Duration = RPC_DEADLINE;
const WRITE_DEADLINE: Duration = RPC_DEADLINE;

// Go 1.24 net/http/internal/chunked.go and net/http/transfer.go bound chunk
// lines and trailers by a 4 KiB buffer and bound excess framing/extensions.
const CHUNK_LINE_LIMIT: usize = 4096;
const TRAILER_LIMIT: usize = 4096;
// Hold one upstream-sized trailer section in the fixed transport read-ahead buffer.
pub(crate) const HTTP_READ_BUFFER_BYTES: usize = TRAILER_LIMIT;
const CHUNK_OVERHEAD_LIMIT: usize = 16 * 1024;
const CHUNK_OVERHEAD_ALLOWANCE: usize = 16;
const CHUNK_OVERHEAD_PER_BYTE: usize = 2;
const CRLF: &[u8; 2] = b"\r\n";

pub struct Request<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub body: &'a [u8],
    pub authorization: Option<&'a str>,
    /// Whether an `Accept` header lists `text/html`, as a browser's navigation does.
    pub accepts_html: bool,
    /// The headers that the listener's access rules read.
    pub access: AccessHeaders<'a>,
}

/// The request headers that decide access: the `Host` a DNS-rebinding page
/// cannot choose, and the `Origin` and CORS preflight fields a browser sends
/// with a cross-origin request. Each is absent when the request has none.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AccessHeaders<'a> {
    pub host: Option<&'a str>,
    pub origin: Option<&'a str>,
    /// `Access-Control-Request-Method`, present only in a CORS preflight.
    pub preflight_method: Option<&'a str>,
    /// `Access-Control-Request-Headers` of a CORS preflight.
    pub preflight_headers: Option<&'a str>,
}

pub struct Response {
    pub status: &'static str,
    pub body: Vec<u8>,
    pub headers: Vec<(&'static str, String)>,
}

impl Response {
    pub fn json(body: Vec<u8>) -> Self {
        Self {
            status: "200 OK",
            body,
            headers: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Framing {
    Fixed(usize),
    Chunked,
}

struct RequestHead<'a> {
    method: &'a str,
    target: &'a str,
    content_type: Option<&'a str>,
    authorization: Option<&'a str>,
    accepts_html: bool,
    access: AccessHeaders<'a>,
    framing: Framing,
    expect_continue: bool,
    close: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    BadRequest,
    HeaderTooLarge,
    BodyTooLarge(u64),
    ChunkBodyTooLarge,
    UnsupportedTransfer,
    UnsupportedType,
    UnsupportedMethod,
    ExpectationFailed,
    ConnectionLimit,
    Timeout,
    Allocation,
}

impl Refusal {
    fn response(self) -> Response {
        let (status, explanation) = match self {
            Self::BadRequest => ("400 Bad Request", "bad request\n"),
            Self::HeaderTooLarge => (
                "431 Request Header Fields Too Large",
                "request headers too large\n",
            ),
            Self::BodyTooLarge(length) => {
                return Response {
                    status: "413 Request Entity Too Large",
                    body: format!("content length too large ({length}>{BODY_LIMIT})\n")
                        .into_bytes(),
                    headers: Vec::new(),
                };
            }
            Self::ChunkBodyTooLarge => {
                return Response::json(crate::rpc::PARSE_ERROR_RESPONSE.to_vec());
            }
            Self::UnsupportedTransfer => ("501 Not Implemented", "unsupported transfer encoding\n"),
            Self::UnsupportedType => (
                "415 Unsupported Media Type",
                "invalid content type, only application/json is supported\n",
            ),
            Self::UnsupportedMethod => ("405 Method Not Allowed", "method not allowed\n"),
            Self::ExpectationFailed => ("417 Expectation Failed", "unsupported expectation\n"),
            Self::ConnectionLimit => ("503 Service Unavailable", "HTTP RPC connection limit\n"),
            Self::Timeout => ("408 Request Timeout", "request timeout\n"),
            Self::Allocation => ("500 Internal Server Error", "request buffer unavailable\n"),
        };
        Response {
            status,
            body: explanation.as_bytes().to_vec(),
            headers: Vec::new(),
        }
    }
}

#[derive(Debug)]
enum InputError {
    Refuse(Refusal),
    Io(io::Error),
}

impl From<Refusal> for InputError {
    fn from(error: Refusal) -> Self {
        Self::Refuse(error)
    }
}

impl From<io::Error> for InputError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::UnexpectedEof => Refusal::BadRequest.into(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Refusal::Timeout.into(),
            _ => Self::Io(error),
        }
    }
}

/// The absolute deadlines of the current request: one for reading (header,
/// then body) and one for writing the response.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Deadlines {
    read: Option<Instant>,
    write: Option<Instant>,
}

struct Socket {
    stream: TcpStream,
    deadlines: Deadlines,
    timed_read: bool,
    timed_write: bool,
}

impl Socket {
    fn set_deadlines(&mut self, deadlines: Deadlines) {
        self.deadlines = deadlines;
    }
}

impl Read for Socket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if let Some(deadline) = self.deadlines.read {
            self.stream
                .set_read_timeout(Some(time_left(deadline, Instant::now())?))?;
            self.timed_read = true;
        } else if self.timed_read {
            self.stream.set_read_timeout(None)?;
            self.timed_read = false;
        }
        self.stream.read(bytes)
    }
}

fn time_left(deadline: Instant, now: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(now)
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "request deadline elapsed"))
}

fn deadline_after(now: Instant, budget: Duration) -> io::Result<Instant> {
    now.checked_add(budget)
        .ok_or_else(|| io::Error::other("request deadline out of range"))
}

/// A reply (a refusal or a response) gets its own write budget from the
/// moment it is ready, never the remainder of an expired read deadline.
fn reply_deadlines(now: Instant) -> io::Result<Deadlines> {
    Ok(Deadlines {
        read: None,
        write: Some(deadline_after(now, WRITE_DEADLINE)?),
    })
}

impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(deadline) = self.deadlines.write {
            self.stream
                .set_write_timeout(Some(time_left(deadline, Instant::now())?))?;
            self.timed_write = true;
        } else if self.timed_write {
            self.stream.set_write_timeout(None)?;
            self.timed_write = false;
        }
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

pub fn connection(
    stream: TcpStream,
    handler: impl FnMut(Request<'_>) -> Result<Response, Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    connection_with_lifecycle(stream, |_| true, handler)
}

pub(crate) enum RequestPhase<'a> {
    Headers {
        method: &'a str,
        target: &'a str,
        accepts_html: bool,
        has_body: bool,
    },
    Begin,
    Response,
    Idle,
}

pub(crate) fn connection_with_lifecycle(
    stream: TcpStream,
    lifecycle: impl FnMut(RequestPhase<'_>) -> bool,
    handler: impl FnMut(Request<'_>) -> Result<Response, Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    stream.set_nodelay(true)?;
    let socket = Socket {
        stream,
        deadlines: Deadlines::default(),
        timed_read: false,
        timed_write: false,
    };
    serve(
        &mut BufReader::with_capacity(HTTP_READ_BUFFER_BYTES, socket),
        Instant::now,
        Socket::set_deadlines,
        lifecycle,
        handler,
    )
}

fn serve<T: Read + Write>(
    reader: &mut BufReader<T>,
    now: impl Fn() -> Instant,
    mut set_deadlines: impl FnMut(&mut T, Deadlines),
    mut lifecycle: impl FnMut(RequestPhase<'_>) -> bool,
    mut handler: impl FnMut(Request<'_>) -> Result<Response, Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    loop {
        let mut header = Vec::new();
        let mut body = Vec::new();
        let mut chunk_line = Vec::new();
        let mut output = Vec::new();
        let header_deadline = Deadlines {
            read: Some(deadline_after(now(), HEADER_DEADLINE)?),
            write: None,
        };
        set_deadlines(reader.get_mut(), header_deadline);
        let head = match read_header(reader, &mut header) {
            Ok(Some(head)) => head,
            Ok(None) => return Ok(()),
            Err(error) => {
                set_deadlines(reader.get_mut(), reply_deadlines(now())?);
                return refuse(reader.get_mut(), &mut output, error, true);
            }
        };
        if let Err(error) = check_rpc_headers(&head) {
            set_deadlines(reader.get_mut(), reply_deadlines(now())?);
            return refuse(reader.get_mut(), &mut output, error.into(), true);
        }
        let send_body = head.method != "HEAD";
        if !lifecycle(RequestPhase::Headers {
            method: head.method,
            target: head.target,
            accepts_html: head.accepts_html,
            has_body: head.framing != Framing::Fixed(0),
        }) {
            set_deadlines(reader.get_mut(), reply_deadlines(now())?);
            return refuse(
                reader.get_mut(),
                &mut output,
                Refusal::ConnectionLimit.into(),
                send_body,
            );
        }
        // The body and an interim 100 response are bounded too: without a
        // deadline a stalled caller would keep its connection slot.
        let header_read = now();
        let body_deadline = Deadlines {
            read: Some(deadline_after(header_read, BODY_DEADLINE)?),
            write: Some(deadline_after(header_read, WRITE_DEADLINE)?),
        };
        set_deadlines(reader.get_mut(), body_deadline);
        if head.expect_continue && head.framing != Framing::Fixed(0) {
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        }
        if let Err(error) = read_body(reader, head.framing, &mut body, &mut chunk_line) {
            set_deadlines(reader.get_mut(), reply_deadlines(now())?);
            return refuse(reader.get_mut(), &mut output, error, send_body);
        }
        set_deadlines(reader.get_mut(), Deadlines::default());
        if !lifecycle(RequestPhase::Begin) {
            return Ok(());
        }
        let response = handler(Request {
            method: head.method,
            target: head.target,
            body: &body,
            authorization: head.authorization,
            accepts_html: head.accepts_html,
            access: head.access,
        })?;
        set_deadlines(reader.get_mut(), reply_deadlines(now())?);
        let close = head.close || !lifecycle(RequestPhase::Response);
        write_response(
            reader.get_mut(),
            &mut output,
            response,
            "application/json",
            close,
            send_body,
        )?;
        drop((header, body, chunk_line, output));
        if close || !lifecycle(RequestPhase::Idle) {
            return Ok(());
        }
    }
}

fn refuse(
    writer: &mut impl Write,
    output: &mut Vec<u8>,
    error: InputError,
    send_body: bool,
) -> Result<(), Box<dyn Error>> {
    match error {
        InputError::Refuse(refusal) => {
            let content_type = if refusal == Refusal::ChunkBodyTooLarge {
                "application/json"
            } else {
                "text/plain; charset=utf-8"
            };
            Ok(write_response(
                writer,
                output,
                refusal.response(),
                content_type,
                true,
                send_body,
            )?)
        }
        InputError::Io(error) => Err(error.into()),
    }
}

fn write_response(
    writer: &mut impl Write,
    output: &mut Vec<u8>,
    response: Response,
    content_type: &str,
    close: bool,
    send_body: bool,
) -> io::Result<()> {
    output.clear();
    write!(output, "HTTP/1.1 {}\r\n", response.status)?;
    if !response
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
    {
        write!(output, "Content-Type: {content_type}\r\n")?;
    }
    write!(output, "Content-Length: {}\r\n", response.body.len())?;
    for (name, value) in response.headers {
        write!(output, "{name}: {value}\r\n")?;
    }
    if close {
        output.extend_from_slice(b"Connection: close\r\n");
    }
    output.extend_from_slice(CRLF);
    if send_body {
        output.extend_from_slice(&response.body);
    }
    writer.write_all(output)
}

fn read_header<'a>(
    reader: &mut impl BufRead,
    buffer: &'a mut Vec<u8>,
) -> Result<Option<RequestHead<'a>>, InputError> {
    buffer.clear();
    loop {
        let start = buffer.len();
        let remaining = HEADER_LIMIT - start;
        if remaining == 0 {
            return Err(Refusal::HeaderTooLarge.into());
        }
        let line = bounded_line(reader, buffer, remaining, Refusal::HeaderTooLarge)?;
        match line {
            None if start == 0 => return Ok(None),
            None => return Err(Refusal::BadRequest.into()),
            Some(line) if line.is_empty() && start > 0 => break,
            Some(_) => (),
        }
    }
    Ok(Some(parse_header(buffer)?))
}

fn bounded_line<'a>(
    reader: &mut impl BufRead,
    buffer: &'a mut Vec<u8>,
    limit: usize,
    oversized: Refusal,
) -> Result<Option<&'a [u8]>, InputError> {
    let start = buffer.len();
    let n = reader.take(limit as u64).read_until(b'\n', buffer)?;
    if n == 0 {
        return Ok(None);
    }
    let line = buffer.get(start..).ok_or(Refusal::BadRequest)?;
    if let Some(line) = line.strip_suffix(CRLF) {
        return Ok(Some(line));
    }
    if n == limit && !line.ends_with(b"\n") {
        return Err(oversized.into());
    }
    Err(Refusal::BadRequest.into())
}

fn parse_header(buffer: &[u8]) -> Result<RequestHead<'_>, Refusal> {
    let header = std::str::from_utf8(buffer).map_err(|_| Refusal::BadRequest)?;
    let mut lines = header.split_terminator("\r\n");
    let mut request = lines.next().ok_or(Refusal::BadRequest)?.split(' ');
    let (Some(method), Some(target), Some(version @ ("HTTP/1.1" | "HTTP/1.0")), None) = (
        request.next(),
        request.next(),
        request.next(),
        request.next(),
    ) else {
        return Err(Refusal::BadRequest);
    };
    if !is_token(method)
        || !target.starts_with('/')
        || target.bytes().any(|byte| !byte.is_ascii_graphic())
    {
        return Err(Refusal::BadRequest);
    }
    let mut content_length = None;
    let mut chunked = false;
    let mut close = false;
    let mut keepalive = false;
    let mut expect_continue = false;
    let mut authorization = None;
    let mut content_type = None;
    let mut accepts_html = false;
    let mut access = AccessHeaders::default();
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = header_field(line)?;
        if name.eq_ignore_ascii_case("content-length") {
            if !value.bytes().all(|byte| byte.is_ascii_digit())
                || value.is_empty()
                || content_length.is_some_and(|previous| previous != value)
            {
                return Err(Refusal::BadRequest);
            }
            content_length = Some(value);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") || version == "HTTP/1.0" {
                return Err(Refusal::UnsupportedTransfer);
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("host") {
            if value.is_empty() || value.bytes().any(|byte| !byte.is_ascii_graphic()) {
                return Err(Refusal::BadRequest);
            }
            single(&mut access.host, value)?;
        } else if name.eq_ignore_ascii_case("origin") {
            single(&mut access.origin, value)?;
        } else if name.eq_ignore_ascii_case("access-control-request-method") {
            single(&mut access.preflight_method, value)?;
        } else if name.eq_ignore_ascii_case("access-control-request-headers") {
            single(&mut access.preflight_headers, value)?;
        } else if name.eq_ignore_ascii_case("connection") {
            for token in value.split(',').map(trim_ows) {
                close |= token.eq_ignore_ascii_case("close");
                keepalive |= token.eq_ignore_ascii_case("keep-alive");
            }
        } else if name.eq_ignore_ascii_case("expect") {
            if !value.eq_ignore_ascii_case("100-continue") || version == "HTTP/1.0" {
                return Err(Refusal::ExpectationFailed);
            }
            expect_continue = true;
        } else if name.eq_ignore_ascii_case("authorization") {
            if authorization.replace(value).is_some() {
                return Err(Refusal::BadRequest);
            }
        } else if name.eq_ignore_ascii_case("content-type") && content_type.is_none() {
            content_type = Some(value);
        } else if name.eq_ignore_ascii_case("accept") {
            accepts_html |= lists_html(value);
        }
    }
    if (access.host.is_none() && version == "HTTP/1.1") || (chunked && content_length.is_some()) {
        return Err(Refusal::BadRequest);
    }
    let framing = if chunked {
        Framing::Chunked
    } else {
        let length = content_length
            .map(str::parse::<i64>)
            .transpose()
            .map_err(|_| Refusal::BadRequest)?
            .unwrap_or(0)
            .unsigned_abs();
        if length > BODY_LIMIT as u64 {
            return Err(Refusal::BodyTooLarge(length));
        }
        Framing::Fixed(usize::try_from(length).map_err(|_| Refusal::BodyTooLarge(length))?)
    };
    Ok(RequestHead {
        method,
        target,
        content_type,
        authorization,
        accepts_html,
        access,
        framing,
        expect_continue,
        close: close || (version == "HTTP/1.0" && !keepalive),
    })
}

fn check_rpc_headers(head: &RequestHead<'_>) -> Result<(), Refusal> {
    match head.method {
        "HEAD"
            if matches!(
                head.target.split('?').next(),
                Some("/ready" | "/api/status" | "/metrics" | "/dashboard")
            ) =>
        {
            Ok(())
        }
        "OPTIONS" => Ok(()),
        "GET" if head.framing == Framing::Fixed(0) => Ok(()),
        "GET" | "POST" if head.content_type.is_some_and(supported_type) => Ok(()),
        "GET" | "POST" => Err(Refusal::UnsupportedType),
        _ => Err(Refusal::UnsupportedMethod),
    }
}

fn read_body(
    reader: &mut impl BufRead,
    framing: Framing,
    body: &mut Vec<u8>,
    line: &mut Vec<u8>,
) -> Result<(), InputError> {
    body.clear();
    match framing {
        Framing::Fixed(length) => append_data(reader, body, length),
        Framing::Chunked => {
            let mut excess = 0_usize;
            loop {
                line.clear();
                let chunk = bounded_line(reader, line, CHUNK_LINE_LIMIT, Refusal::BadRequest)?
                    .ok_or(Refusal::BadRequest)?;
                let text = std::str::from_utf8(chunk).map_err(|_| Refusal::BadRequest)?;
                if text
                    .bytes()
                    .any(|byte| byte.is_ascii_control() && byte != b'\t')
                {
                    return Err(Refusal::BadRequest.into());
                }
                let size = text
                    .trim_end_matches([' ', '\t'])
                    .split(';')
                    .next()
                    .unwrap_or_default();
                if size.is_empty()
                    || size.len() > u64::BITS.div_ceil(4) as usize
                    || !size.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    return Err(Refusal::BadRequest.into());
                }
                let size = u64::from_str_radix(size, 16).map_err(|_| Refusal::BadRequest)?;
                let declared = (body.len() as u64).saturating_add(size);
                if declared > BODY_LIMIT as u64 {
                    return Err(Refusal::ChunkBodyTooLarge.into());
                }
                let size = usize::try_from(size).map_err(|_| Refusal::ChunkBodyTooLarge)?;
                excess = (excess + chunk.len() + CRLF.len())
                    .saturating_sub(CHUNK_OVERHEAD_ALLOWANCE + CHUNK_OVERHEAD_PER_BYTE * size);
                if excess > CHUNK_OVERHEAD_LIMIT {
                    return Err(Refusal::BadRequest.into());
                }
                if size == 0 {
                    return read_trailers(reader, line);
                }
                append_data(reader, body, size)?;
                let mut ending = [0; CRLF.len()];
                reader.read_exact(&mut ending)?;
                if ending != *CRLF {
                    return Err(Refusal::BadRequest.into());
                }
            }
        }
    }
}

fn append_data(
    reader: &mut impl Read,
    body: &mut Vec<u8>,
    length: usize,
) -> Result<(), InputError> {
    let start = body.len();
    let declared = (start as u64).saturating_add(length as u64);
    let end = start
        .checked_add(length)
        .filter(|&end| end <= BODY_LIMIT)
        .ok_or(Refusal::BodyTooLarge(declared))?;
    body.try_reserve(length).map_err(|_| Refusal::Allocation)?;
    body.resize(end, 0);
    let data = body.get_mut(start..end).ok_or(Refusal::BadRequest)?;
    Ok(reader.read_exact(data)?)
}

fn read_trailers(reader: &mut impl BufRead, buffer: &mut Vec<u8>) -> Result<(), InputError> {
    let mut remaining = TRAILER_LIMIT;
    loop {
        if remaining == 0 {
            return Err(Refusal::BadRequest.into());
        }
        buffer.clear();
        let line = bounded_line(reader, buffer, remaining, Refusal::BadRequest)?
            .ok_or(Refusal::BadRequest)?;
        if line.is_empty() {
            return Ok(());
        }
        remaining -= line.len() + CRLF.len();
        let (name, _) = header_field(std::str::from_utf8(line).map_err(|_| Refusal::BadRequest)?)?;
        if [
            "content-length",
            "transfer-encoding",
            "trailer",
            "host",
            "authorization",
        ]
        .iter()
        .any(|prohibited| name.eq_ignore_ascii_case(prohibited))
        {
            return Err(Refusal::BadRequest.into());
        }
    }
}

/// Keeps the one value of a field that a request may send only once.
fn single<'a>(slot: &mut Option<&'a str>, value: &'a str) -> Result<(), Refusal> {
    match slot.replace(value) {
        None => Ok(()),
        Some(_) => Err(Refusal::BadRequest),
    }
}

fn trim_ows(value: &str) -> &str {
    value.trim_matches([' ', '\t'])
}

fn header_field(line: &str) -> Result<(&str, &str), Refusal> {
    let (name, value) = line.split_once(':').ok_or(Refusal::BadRequest)?;
    if !is_token(name)
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() && byte != b'\t')
    {
        return Err(Refusal::BadRequest);
    }
    Ok((name, trim_ows(value)))
}

// HTTP field and method names are tokens (RFC 9110 §5.1 and §5.6.2).
fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&byte))
}

/// Whether an `Accept` value lists the media type `text/html`, whatever its parameters.
fn lists_html(value: &str) -> bool {
    value.split(',').any(|range| {
        let media_type = range.split(';').next().unwrap_or(range);
        trim_ows(media_type).eq_ignore_ascii_case("text/html")
    })
}

fn supported_type(value: &str) -> bool {
    let (kind, parameters) = value.split_once(';').unwrap_or((value, ""));
    [
        "application/json",
        "application/json-rpc",
        "application/jsonrequest",
    ]
    .iter()
    .any(|expected| trim_ows(kind).eq_ignore_ascii_case(expected))
        && valid_parameters(parameters)
}

fn valid_parameters(mut parameters: &str) -> bool {
    loop {
        parameters = trim_ows(parameters);
        if parameters.is_empty() {
            return true;
        }
        let Some((attribute, value)) = parameters.split_once('=') else {
            return false;
        };
        if !is_token(trim_ows(attribute)) {
            return false;
        }
        let value = trim_ows(value);
        if let Some(quoted) = value.strip_prefix('"') {
            let mut escaped = false;
            let end = quoted.bytes().enumerate().find_map(|(index, byte)| {
                if escaped {
                    escaped = false;
                    None
                } else if byte == b'\\' {
                    escaped = true;
                    None
                } else {
                    (byte == b'"').then_some(index)
                }
            });
            let Some(rest) = end.and_then(|end| quoted.get(end + 1..)) else {
                return false;
            };
            match trim_ows(rest).strip_prefix(';') {
                Some(rest) => parameters = rest,
                None => return trim_ows(rest).is_empty(),
            }
        } else {
            let (token, rest) = value.split_once(';').unwrap_or((value, ""));
            if !is_token(trim_ows(token)) {
                return false;
            }
            parameters = rest;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fault_schedule::Clock;
    use std::io::Cursor;

    #[derive(Default)]
    struct MemoryStream {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for MemoryStream {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.input.read(buffer)
        }
    }

    impl Write for MemoryStream {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.output.write(buffer)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn memory_stream(bytes: &[u8]) -> BufReader<MemoryStream> {
        BufReader::new(MemoryStream {
            input: Cursor::new(bytes.to_vec()),
            output: Vec::new(),
        })
    }

    #[test]
    fn the_reserved_connection_answers_status_and_closes_before_reuse() {
        use crate::runtime::status_slot_allows;

        for target in ["/ready", "/api/status", "/metrics", "/dashboard"] {
            let request = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            let mut reader = memory_stream(request.repeat(2).as_bytes());
            serve(
                &mut reader,
                Instant::now,
                |_, _| {},
                |phase| status_slot_allows(&phase),
                |request| {
                    assert_eq!(request.target, target);
                    Ok(Response::json(b"{}".to_vec()))
                },
            )
            .unwrap();
            let output = std::str::from_utf8(&reader.get_ref().output).unwrap();
            assert_eq!(output.matches("HTTP/1.1 200 OK\r\n").count(), 1);
            assert!(output.contains("Connection: close\r\n"));
        }
    }

    #[test]
    fn the_reserved_connection_refuses_rpc_and_status_bodies_before_reading_them() {
        use crate::runtime::status_slot_allows;

        for (method, target) in [("POST", "/"), ("GET", "/ready")] {
            let input = format!(
                "{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
                 Expect: 100-continue\r\nContent-Length: 2\r\n\r\n"
            );
            let mut reader = memory_stream(input.as_bytes());
            serve(
                &mut reader,
                Instant::now,
                |_, _| {},
                |phase| status_slot_allows(&phase),
                |_| panic!("a request with a body reached the status reserve"),
            )
            .unwrap();
            let output = std::str::from_utf8(&reader.get_ref().output).unwrap();
            assert!(
                output.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                "{output}"
            );
            assert!(output.contains("Connection: close\r\n"));
        }
    }

    #[test]
    fn fixed_read_buffer_keeps_pipeline_after_larger_request_scratch_is_dropped() {
        let large = vec![b'x'; HTTP_READ_BUFFER_BYTES * 2];
        let mut input = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            large.len()
        ).into_bytes();
        input.extend_from_slice(&large);
        input.extend_from_slice(
            b"GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let mut reader = BufReader::with_capacity(
            HTTP_READ_BUFFER_BYTES,
            MemoryStream {
                input: Cursor::new(input),
                output: Vec::new(),
            },
        );
        let mut bodies = [&large[..], &[][..]].into_iter();
        let mut idles = 0;
        serve(
            &mut reader,
            Instant::now,
            |_, _| {},
            |phase| {
                if matches!(phase, RequestPhase::Idle) {
                    idles += 1;
                }
                true
            },
            |request| {
                assert_eq!(request.body, bodies.next().unwrap());
                Ok(Response::json(b"ok".to_vec()))
            },
        )
        .unwrap();
        assert!(bodies.next().is_none());
        assert_eq!(idles, 1);
        assert_eq!(reader.capacity(), HTTP_READ_BUFFER_BYTES);
        let output = std::str::from_utf8(&reader.get_ref().output).unwrap();
        assert_eq!(output.matches("HTTP/1.1 200 OK").count(), 2);
    }

    #[test]
    fn carries_the_access_headers_and_refuses_a_repeated_one() {
        let head = parse_header(
            b"OPTIONS / HTTP/1.1\r\nHost: localhost:8545\r\nOrigin: https://app.example\r\n\
              Access-Control-Request-Method: POST\r\n\
              Access-Control-Request-Headers: content-type\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            head.access,
            AccessHeaders {
                host: Some("localhost:8545"),
                origin: Some("https://app.example"),
                preflight_method: Some("POST"),
                preflight_headers: Some("content-type"),
            }
        );
        let plain = parse_header(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        assert_eq!(plain.access, AccessHeaders::default());
        for field in [
            "Host: localhost",
            "Origin: https://a",
            "Access-Control-Request-Method: POST",
            "Access-Control-Request-Headers: x",
        ] {
            let host = if field.starts_with("Host") {
                ""
            } else {
                "Host: localhost\r\n"
            };
            let twice = format!("POST / HTTP/1.1\r\n{host}{field}\r\n{field}\r\n\r\n");
            assert!(
                matches!(parse_header(twice.as_bytes()), Err(Refusal::BadRequest)),
                "{field}"
            );
        }
    }

    #[test]
    fn preserves_pipelined_requests_and_keeps_authorization_on_the_request() {
        let input = b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
            Transfer-Encoding: chunked\r\nAuthorization: Bearer A\r\nTrailer: X-End\r\n\r\n\
            1;x=1\r\n{\r\n1\r\n}\r\n0\r\nX-End: yes\r\n\r\n\
            GET / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json; charset=utf-8\r\n\
            Content-Length: 2\r\nAuthorization: Bearer B\r\n\r\n[]\
            GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let mut reader = memory_stream(input);
        let mut seen = Vec::new();
        serve(
            &mut reader,
            Instant::now,
            |_, _| (),
            |_| true,
            |request| {
                seen.push((
                    request.method.to_owned(),
                    request.target.to_owned(),
                    request.body.to_vec(),
                    request.authorization.map(str::to_owned),
                ));
                Ok(Response::json(Vec::new()))
            },
        )
        .unwrap();
        assert_eq!(
            seen,
            [
                (
                    "POST".into(),
                    "/".into(),
                    b"{}".to_vec(),
                    Some("Bearer A".into())
                ),
                (
                    "GET".into(),
                    "/".into(),
                    b"[]".to_vec(),
                    Some("Bearer B".into())
                ),
                ("GET".into(), "/ready".into(), Vec::new(), None),
            ]
        );
        let output = std::str::from_utf8(&reader.get_ref().output).unwrap();
        assert_eq!(output.matches("HTTP/1.1 200 OK").count(), 3);
        assert_eq!(output.matches("Connection: close").count(), 1);
    }

    #[test]
    fn valid_empty_http_requests_reach_the_handler() {
        for (method, fields) in [
            ("GET", ""),
            ("OPTIONS", ""),
            ("POST", "Content-Type: application/json\r\n"),
            (
                "POST",
                "Content-Type: application/json\r\nContent-Length: 0\r\n",
            ),
        ] {
            let input = format!(
                "{method} / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer A\r\n{fields}\r\n"
            );
            let mut reader = memory_stream(input.as_bytes());
            let mut was_called = false;
            serve(
                &mut reader,
                Instant::now,
                |_, _| (),
                |_| true,
                |request| {
                    assert_eq!(request.method, method);
                    assert_eq!(request.authorization, Some("Bearer A"));
                    assert!(request.body.is_empty());
                    was_called = true;
                    Ok(Response::json(Vec::new()))
                },
            )
            .unwrap();
            assert!(was_called);
        }
    }

    #[test]
    fn recognises_html_in_an_accept_header() {
        for value in [
            "text/html",
            "TEXT/HTML",
            "text/html;q=0.9",
            "application/json, text/html",
            "text/html , */*;q=0.8",
        ] {
            assert!(lists_html(value), "{value}");
        }
        for value in [
            "",
            "*/*",
            "text/*",
            "application/json",
            "text/htmlx",
            "application/xhtml+xml",
        ] {
            assert!(!lists_html(value), "{value}");
        }
    }

    #[test]
    fn tells_the_handler_whether_the_client_accepts_html() {
        for (accept, expected) in [
            ("Accept: text/html,application/xhtml+xml;q=0.9\r\n", true),
            ("Accept: application/json\r\nAccept: text/html\r\n", true),
            ("Accept: application/json\r\n", false),
            ("", false),
        ] {
            let request =
                format!("GET / HTTP/1.1\r\nHost: localhost\r\n{accept}Connection: close\r\n\r\n");
            let mut reader = memory_stream(request.as_bytes());
            serve(
                &mut reader,
                Instant::now,
                |_, _| (),
                |_| true,
                |request| {
                    assert_eq!(request.accepts_html, expected, "{accept:?}");
                    Ok(Response::json(Vec::new()))
                },
            )
            .unwrap();
        }
    }

    #[test]
    fn head_is_limited_to_operations_routes_and_sends_only_headers() {
        for target in [
            "/ready",
            "/api/status",
            "/metrics?format=text",
            "/dashboard",
        ] {
            let request =
                format!("HEAD {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut reader = memory_stream(request.as_bytes());
            serve(
                &mut reader,
                Instant::now,
                |_, _| (),
                |_| true,
                |request| {
                    assert_eq!(request.method, "HEAD");
                    assert_eq!(request.target, target);
                    Ok(Response::json(b"body".to_vec()))
                },
            )
            .unwrap();
            let output = std::str::from_utf8(&reader.get_ref().output).unwrap();
            assert!(output.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(output.contains("\r\nContent-Length: 4\r\n"));
            assert!(output.ends_with("\r\n\r\n"));
        }

        let mut reader = memory_stream(b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        serve(
            &mut reader,
            Instant::now,
            |_, _| (),
            |_| true,
            |_| panic!("unsupported method reached the handler"),
        )
        .unwrap();
        assert!(
            reader
                .get_ref()
                .output
                .starts_with(b"HTTP/1.1 405 Method Not Allowed\r\n")
        );
    }

    #[test]
    fn accepts_only_supported_media_and_closes_on_ambiguous_headers() {
        for good in [
            "application/json",
            "Application/JSON; charset=utf-8",
            "application/json-rpc",
            "application/jsonrequest",
            "application/json; hint=\"x;y\"; version=1",
        ] {
            assert!(supported_type(good), "{good}");
        }
        for bad in [
            "text/plain",
            "application/json; =",
            "application/json; charset=\"x",
            "application/json; charset=\"x\"y",
            "application/json; charset=a=b",
        ] {
            assert!(!supported_type(bad), "{bad}");
        }
        let cases = [
            (
                "Content-Length: 2\r\nContent-Length: 3",
                Refusal::BadRequest,
            ),
            (
                "Transfer-Encoding: chunked\r\nContent-Length: 2",
                Refusal::BadRequest,
            ),
            ("Content-Length : 2", Refusal::BadRequest),
            (
                "Content-Length: 9999999999999999999999999999999",
                Refusal::BadRequest,
            ),
            ("Authorization: A\r\nAuthorization: B", Refusal::BadRequest),
            ("Transfer-Encoding: gzip", Refusal::UnsupportedTransfer),
        ];
        for (field, expected) in cases {
            let input = format!("POST / HTTP/1.1\r\nHost: localhost\r\n{field}\r\n\r\n");
            assert!(
                matches!(parse_header(input.as_bytes()), Err(refusal) if refusal == expected),
                "{field}"
            );
        }
        let allowed =
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n";
        assert_eq!(parse_header(allowed).unwrap().framing, Framing::Fixed(2));

        let mut reader = memory_stream(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}");
        serve(
            &mut reader,
            Instant::now,
            |_, _| (),
            |_| true,
            |_| panic!("unsupported media reached the handler"),
        )
        .unwrap();
        let response = std::str::from_utf8(&reader.get_ref().output).unwrap();
        assert!(response.starts_with("HTTP/1.1 415 Unsupported Media Type\r\n"));
        assert!(
            response
                .ends_with("\r\n\r\ninvalid content type, only application/json is supported\n")
        );
    }

    #[test]
    fn exact_header_and_decoded_body_byte_limits() {
        let mut header = Vec::new();
        let prefix = b"GET /ready HTTP/1.1\r\nHost: localhost\r\nX-Fill: ";
        let ending = b"\r\n\r\n";
        for extra in [0, 1] {
            let mut request = prefix.to_vec();
            request.resize(HEADER_LIMIT + extra - ending.len(), b'x');
            request.extend_from_slice(ending);
            let result = read_header(&mut request.as_slice(), &mut header);
            if extra == 0 {
                assert_eq!(result.unwrap().unwrap().target, "/ready");
            } else {
                assert!(matches!(
                    result,
                    Err(InputError::Refuse(Refusal::HeaderTooLarge))
                ));
            }
        }

        let declared = BODY_LIMIT + 1;
        let header =
            format!("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {declared}\r\n\r\n");
        assert!(
            matches!(parse_header(header.as_bytes()), Err(Refusal::BodyTooLarge(length)) if length == declared as u64)
        );
        let mut checked = Vec::new();
        let mut scratch = Vec::new();
        let plain = vec![b'x'; BODY_LIMIT];
        read_body(
            &mut plain.as_slice(),
            Framing::Fixed(BODY_LIMIT),
            &mut checked,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(checked, plain);

        let mut framed = format!("{BODY_LIMIT:x}\r\n").into_bytes();
        framed.extend_from_slice(&plain);
        framed.extend_from_slice(b"\r\n0\r\n\r\n");
        read_body(
            &mut framed.as_slice(),
            Framing::Chunked,
            &mut checked,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(checked, plain);

        let oversized = format!("{declared:x}\r\n");
        let result = read_body(
            &mut oversized.as_bytes(),
            Framing::Chunked,
            &mut checked,
            &mut scratch,
        );
        assert!(matches!(
            result,
            Err(InputError::Refuse(Refusal::ChunkBodyTooLarge))
        ));
    }

    #[test]
    fn rejects_chunk_overflow_truncation_and_invalid_trailers() {
        let mut body = Vec::new();
        let mut scratch = Vec::new();
        for mut framed in [
            &b"10000000000000000\r\n"[..],
            &b"1\na\r\n0\r\n\r\n"[..],
            &b"1\r\naXX0\r\n\r\n"[..],
            &b"2\r\na"[..],
            &b"0\r\nAuthorization: Bearer injected\r\n\r\n"[..],
            &b"0\r\nContent-Length: 1\r\n\r\n"[..],
            &b"0\r\nX-Late: unfinished\r\n"[..],
        ] {
            assert!(matches!(
                read_body(&mut framed, Framing::Chunked, &mut body, &mut scratch),
                Err(InputError::Refuse(Refusal::BadRequest))
            ));
        }

        let extension_chunk =
            format!("1;{}\r\nx\r\n", "x".repeat(CHUNK_LINE_LIMIT - 5)).into_bytes();
        let mut excess = Vec::new();
        // Each nearly maximal extension exceeds the allowance by almost 4 KiB.
        // Five chunks exceed Go's 16 KiB cumulative allowance.
        for _ in 0..5 {
            excess.extend_from_slice(&extension_chunk);
        }
        excess.extend_from_slice(b"0\r\n\r\n");
        assert!(matches!(
            read_body(
                &mut excess.as_slice(),
                Framing::Chunked,
                &mut body,
                &mut scratch
            ),
            Err(InputError::Refuse(Refusal::BadRequest))
        ));
    }

    #[test]
    fn header_time_budget_uses_one_absolute_deadline() {
        let start = Instant::now();
        let deadline = start + HEADER_DEADLINE;
        assert_eq!(time_left(deadline, start).unwrap(), HEADER_DEADLINE);
        assert_eq!(
            time_left(deadline, start + HEADER_DEADLINE / 2).unwrap(),
            HEADER_DEADLINE / 2
        );
        assert_eq!(
            time_left(deadline, deadline).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    /// A caller on a test clock that sends `input` and then nothing. Its
    /// reads and writes honour the deadlines as `Socket` does: none starts
    /// after its deadline, and one that cannot progress waits until the
    /// deadline (Linux reports an expired socket timeout as `WouldBlock`).
    /// Without a deadline such a read or write would block for as long as
    /// the caller keeps the connection open.
    struct StalledCaller<'a> {
        clock: &'a Clock,
        input: Cursor<Vec<u8>>,
        reads_output: bool,
        output: Vec<u8>,
        deadlines: Deadlines,
        stalled_reads: usize,
    }

    impl<'a> StalledCaller<'a> {
        fn new(clock: &'a Clock, input: impl Into<Vec<u8>>, reads_output: bool) -> Self {
            Self {
                clock,
                input: Cursor::new(input.into()),
                reads_output,
                output: Vec::new(),
                deadlines: Deadlines::default(),
                stalled_reads: 0,
            }
        }

        fn stall(&self, deadline: Option<Instant>) -> io::Error {
            match deadline {
                Some(deadline) => {
                    self.clock.arrive(deadline);
                    io::ErrorKind::WouldBlock.into()
                }
                None => io::Error::other("blocked with no deadline"),
            }
        }
    }

    impl Read for StalledCaller<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if let Some(deadline) = self.deadlines.read {
                time_left(deadline, self.clock.now())?;
            }
            let read = self.input.read(buffer)?;
            if read != 0 || buffer.is_empty() {
                return Ok(read);
            }
            self.stalled_reads += 1;
            Err(self.stall(self.deadlines.read))
        }
    }

    impl Write for StalledCaller<'_> {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            if let Some(deadline) = self.deadlines.write {
                time_left(deadline, self.clock.now())?;
            }
            if !self.reads_output {
                return Err(self.stall(self.deadlines.write));
            }
            self.output.write(buffer)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_caller_that_stalls_inside_its_body_gets_a_timeout_reply() {
        let fixed = "Content-Length: 2\r\n\r\n[";
        let chunked = "Transfer-Encoding: chunked\r\n\r\n1\r\n[\r\n";
        for (framing, interim) in [(fixed, false), (fixed, true), (chunked, false)] {
            let expect = if interim {
                "Expect: 100-continue\r\n"
            } else {
                ""
            };
            let input = format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{expect}{framing}"
            );
            let clock = Clock::new();
            let start = clock.now();
            let mut reader = BufReader::new(StalledCaller::new(&clock, input, true));
            serve(
                &mut reader,
                || clock.now(),
                |caller, deadlines| caller.deadlines = deadlines,
                |_| true,
                |_| panic!("an incomplete body reached the handler"),
            )
            .unwrap();
            let caller = reader.get_ref();
            assert_eq!(caller.stalled_reads, 1);
            // The header arrived at once, so the body budget ran from the start.
            assert_eq!(clock.now(), start + BODY_DEADLINE);
            let interim = if interim {
                "HTTP/1.1 100 Continue\r\n\r\n"
            } else {
                ""
            };
            let output = std::str::from_utf8(&caller.output).unwrap();
            assert!(
                output.starts_with(&format!("{interim}HTTP/1.1 408 Request Timeout\r\n")),
                "{output}"
            );
            assert!(output.contains("Connection: close\r\n"), "{output}");
        }
    }

    const COMPLETE: &[u8] =
        b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
        Content-Length: 2\r\n\r\n[]";

    #[test]
    fn a_response_ready_late_in_its_budget_still_has_its_write_budget() {
        let clock = Clock::new();
        let start = clock.now();
        let mut reader = BufReader::new(StalledCaller::new(&clock, COMPLETE, true));
        serve(
            &mut reader,
            || clock.now(),
            |caller, deadlines| caller.deadlines = deadlines,
            |_| true,
            |request| {
                assert_eq!(request.body, b"[]");
                // The handler uses all but the last instant of its budget.
                clock.arrive(start + RPC_DEADLINE - Duration::from_nanos(1));
                Ok(Response::json(b"{}".to_vec()))
            },
        )
        .unwrap();
        let caller = reader.get_ref();
        let output = std::str::from_utf8(&caller.output).unwrap();
        // The answer, then a 408 when the idle connection's header budget ends.
        assert!(output.starts_with("HTTP/1.1 200 OK\r\n"), "{output}");
        assert_eq!(
            output.matches("HTTP/1.1 408 Request Timeout\r\n").count(),
            1
        );
        assert_eq!(caller.stalled_reads, 1);
        assert_eq!(
            clock.now(),
            start + RPC_DEADLINE - Duration::from_nanos(1) + HEADER_DEADLINE
        );
    }

    #[test]
    fn a_caller_that_stops_reading_releases_its_connection_at_the_write_deadline() {
        let clock = Clock::new();
        let start = clock.now();
        let mut reader = BufReader::new(StalledCaller::new(&clock, COMPLETE, false));
        let result = serve(
            &mut reader,
            || clock.now(),
            |caller, deadlines| caller.deadlines = deadlines,
            |_| true,
            |_| Ok(Response::json(b"{}".to_vec())),
        );
        let error = result.unwrap_err().downcast::<io::Error>().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(clock.now(), start + WRITE_DEADLINE);
    }

    #[test]
    fn a_caller_that_stops_reading_before_the_interim_reply_is_released_at_the_write_deadline() {
        // A pipelining caller that stopped reading can leave the send buffer
        // full before the 100 Continue reply, so that write is bounded too.
        let input = b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
            Expect: 100-continue\r\nContent-Length: 2\r\n\r\n[]";
        let clock = Clock::new();
        let start = clock.now();
        let mut reader = BufReader::new(StalledCaller::new(&clock, &input[..], false));
        let result = serve(
            &mut reader,
            || clock.now(),
            |caller, deadlines| caller.deadlines = deadlines,
            |_| true,
            |_| panic!("the request was handled before its interim reply was sent"),
        );
        let error = result.unwrap_err().downcast::<io::Error>().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(clock.now(), start + WRITE_DEADLINE);
    }
}
