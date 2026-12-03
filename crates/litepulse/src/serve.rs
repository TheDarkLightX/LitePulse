//! Blocking HTTP/1.1 transport shared by the service and the serving probe.

use std::{
    error::Error,
    io::{self, BufRead, BufReader, Read, Write},
    net::TcpStream,
    time::Duration,
};

// Upstream's inherited Go HTTP header cap (net/http.DefaultMaxHeaderBytes),
// RPC HTTP body cap (defaultBodyLimit), and listener deadline
// (pulselite/cmd/pulselite/main.go, startHTTP).
pub const HEADER_LIMIT: usize = 1024 * 1024;
pub const BODY_LIMIT: usize = 5 * 1024 * 1024;
pub const HEADER_DEADLINE: Duration = Duration::from_secs(10);

pub struct Request<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub body: &'a [u8],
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

struct RequestHead<'a> {
    method: &'a str,
    target: &'a str,
    body_len: usize,
    close: bool,
}

pub fn connection(
    stream: TcpStream,
    handler: impl FnMut(Request<'_>) -> Result<Response, Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(HEADER_DEADLINE))?;
    serve(&mut BufReader::new(stream), handler)
}

fn serve<T: Read + Write>(
    reader: &mut BufReader<T>,
    mut handler: impl FnMut(Request<'_>) -> Result<Response, Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let mut header = Vec::new();
    let mut body = Vec::new();
    while let Some(head) = read_header(reader, &mut header)? {
        body.resize(head.body_len, 0);
        reader.read_exact(&mut body)?;
        let response = handler(Request {
            method: head.method,
            target: head.target,
            body: &body,
        })?;
        let close = head.close;
        header.clear();
        write!(
            header,
            "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            response.status,
            response.body.len()
        )?;
        for (name, value) in response.headers {
            write!(header, "{name}: {value}\r\n")?;
        }
        if close {
            header.extend_from_slice(b"Connection: close\r\n");
        }
        header.extend_from_slice(b"\r\n");
        header.extend_from_slice(&response.body);
        reader.get_mut().write_all(&header)?;
        if close {
            break;
        }
    }
    Ok(())
}

fn invalid_header(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn read_header<'a>(
    reader: &mut impl BufRead,
    buffer: &'a mut Vec<u8>,
) -> io::Result<Option<RequestHead<'a>>> {
    buffer.clear();
    loop {
        // The previous read was capped at this remaining capacity.
        let remaining = HEADER_LIMIT.saturating_sub(buffer.len());
        let start = buffer.len();
        let bytes_read = (&mut *reader)
            .take(remaining as u64)
            .read_until(b'\n', buffer)?;
        if bytes_read == 0 && start == 0 {
            return Ok(None);
        }
        let line = buffer
            .get(start..)
            .filter(|line| line.ends_with(b"\r\n"))
            .ok_or_else(|| invalid_header("invalid or oversized HTTP header"))?;
        if line == b"\r\n" && start > 0 {
            break;
        }
    }
    parse_header(buffer).map(Some)
}

fn parse_header(buffer: &[u8]) -> io::Result<RequestHead<'_>> {
    let header = std::str::from_utf8(buffer).map_err(|_| invalid_header("invalid HTTP header"))?;
    let mut lines = header.split_terminator("\r\n");
    let line = lines
        .next()
        .ok_or_else(|| invalid_header("missing request line"))?;
    let mut parts = line.split(' ');
    let (Some(method @ ("POST" | "GET")), Some(target), Some("HTTP/1.1"), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid_header("invalid HTTP/1.1 request line"));
    };
    if !target.starts_with('/') || target.bytes().any(|byte| !byte.is_ascii_graphic()) {
        return Err(invalid_header("invalid request target"));
    }
    let mut body_len = None;
    let mut has_host = false;
    let mut close = false;
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid_header("expected an HTTP header field"))?;
        if name.is_empty() || !name.bytes().all(is_field_name_byte) {
            return Err(invalid_header("invalid HTTP header name"));
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            if body_len.is_some() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid_header("invalid HTTP content length"));
            }
            let len = value
                .parse::<usize>()
                .ok()
                .filter(|size| *size <= BODY_LIMIT)
                .ok_or_else(|| invalid_header("oversized or invalid HTTP request body"))?;
            body_len = Some(len);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(invalid_header("expected content-length framing"));
        } else if name.eq_ignore_ascii_case("host") {
            if has_host || value.is_empty() {
                return Err(invalid_header("invalid HTTP Host"));
            }
            has_host = true;
        } else if name.eq_ignore_ascii_case("connection") {
            close |= value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"));
        }
    }
    if !has_host {
        return Err(invalid_header("expected an HTTP Host field"));
    }
    let body_len = match (method, body_len) {
        ("POST", None) => return Err(invalid_header("expected HTTP content length")),
        (_, len) => len.unwrap_or_default(),
    };
    Ok(RequestHead {
        method,
        target,
        body_len,
        close,
    })
}

// HTTP field names are tokens (RFC 9110 §5.1 and §5.6.2).
fn is_field_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&byte)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_body_and_the_next_request() {
        let mut reader = &b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"[..];
        let mut buffer = Vec::new();
        let header = read_header(&mut reader, &mut buffer).unwrap().unwrap();
        assert_eq!(
            (header.method, header.target, header.body_len),
            ("POST", "/", 2)
        );
        let mut body = [0; 2];
        reader.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"{}");
        let header = read_header(&mut reader, &mut buffer).unwrap().unwrap();
        assert_eq!(
            (header.target, header.body_len, header.close),
            ("/ready", 0, true)
        );
        assert!(read_header(&mut reader, &mut buffer).unwrap().is_none());
    }

    #[test]
    fn refuses_ambiguous_or_unbounded_framing() {
        for field in [
            "Content-Length: 2\r\nContent-Length: 3",
            "Transfer-Encoding: chunked\r\nContent-Length: 2",
            "Content-Length : 2",
            "Content-Length: 9999999999999999999999999999999",
        ] {
            let header = format!("POST / HTTP/1.1\r\nHost: localhost\r\n{field}\r\n\r\n");
            assert!(parse_header(header.as_bytes()).is_err(), "{field}");
        }
        let mut header = Vec::new();
        let oversized = vec![b'x'; HEADER_LIMIT + 1];
        assert!(read_header(&mut oversized.as_slice(), &mut header).is_err());
        assert_eq!(header.len(), HEADER_LIMIT);
    }
}
