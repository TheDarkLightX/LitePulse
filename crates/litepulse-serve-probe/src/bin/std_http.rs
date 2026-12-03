#![forbid(unsafe_code)]

use std::{
    error::Error,
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
};

use litepulse_serve_probe::{
    ALLOC_BYTES, ALLOC_COUNT, BODY_LIMIT, CONNECTION_ID, Fixture, HEADER_DEADLINE, HEADER_LIMIT,
    SERVER_TIME, invalid_data, settings,
};

#[derive(Debug)]
struct Request {
    body_len: usize,
    close: bool,
}

fn read_header(reader: &mut impl BufRead, buffer: &mut Vec<u8>) -> io::Result<Option<Request>> {
    buffer.clear();
    loop {
        let remaining = HEADER_LIMIT - buffer.len();
        let start = buffer.len();
        let bytes_read = (&mut *reader)
            .take(u64::try_from(remaining).expect("header limit fits in u64"))
            .read_until(b'\n', buffer)?;
        if bytes_read == 0 && start == 0 {
            return Ok(None);
        }
        let line = &buffer[start..];
        if !line.ends_with(b"\r\n") {
            return Err(invalid_data("invalid or oversized HTTP header"));
        }
        if line == b"\r\n" && start > 0 {
            break;
        }
    }
    parse_header(buffer).map(Some)
}

fn parse_header(buffer: &[u8]) -> io::Result<Request> {
    let header = std::str::from_utf8(buffer).map_err(|_| invalid_data("invalid HTTP header"))?;
    let mut lines = header.split_terminator("\r\n");
    if lines.next() != Some("POST / HTTP/1.1") {
        return Err(invalid_data("expected an HTTP/1.1 POST at /"));
    }
    let mut body_len = None;
    let mut has_host = false;
    let mut close = false;
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid_data("expected an HTTP header field"))?;
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            if body_len.is_some() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid_data("invalid HTTP content length"));
            }
            body_len = value
                .parse::<usize>()
                .ok()
                .filter(|size| *size <= BODY_LIMIT);
            if body_len.is_none() {
                return Err(invalid_data("oversized or invalid HTTP request body"));
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(invalid_data("expected content-length framing"));
        } else if name.eq_ignore_ascii_case("host") {
            if has_host || value.is_empty() {
                return Err(invalid_data("invalid HTTP Host"));
            }
            has_host = true;
        } else if name.eq_ignore_ascii_case("connection") {
            close |= value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"));
        }
    }
    if !has_host {
        return Err(invalid_data("expected an HTTP Host field"));
    }
    let body_len = body_len.ok_or_else(|| invalid_data("expected HTTP content length"))?;
    Ok(Request { body_len, close })
}

fn serve(stream: TcpStream, fixture: &Fixture, id: usize) -> Result<(), Box<dyn Error>> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(HEADER_DEADLINE))?;
    let mut reader = BufReader::new(stream);
    let mut header = Vec::new();
    let mut body = Vec::new();
    while let Some(request) = read_header(&mut reader, &mut header)? {
        body.resize(request.body_len, 0);
        reader.read_exact(&mut body)?;
        let measured = fixture.measure(&body)?;
        header.clear();
        write!(
            header,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{SERVER_TIME}: {}\r\n{CONNECTION_ID}: {id}\r\n",
            measured.reply.len(),
            measured.elapsed_ns,
        )?;
        if let Some((count, bytes)) = measured.allocations {
            write!(
                header,
                "{ALLOC_COUNT}: {count}\r\n{ALLOC_BYTES}: {bytes}\r\n"
            )?;
        }
        if request.close {
            header.extend_from_slice(b"Connection: close\r\n");
        }
        header.extend_from_slice(b"\r\n");
        header.extend_from_slice(&measured.reply);
        reader.get_mut().write_all(&header)?;
        if request.close {
            break;
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let (fixture, address) = settings()?;
    let listener = TcpListener::bind(address)?;
    println!("READY {}", listener.local_addr()?);
    for (id, stream) in listener.incoming().enumerate() {
        let stream = stream?;
        if let Err(err) = serve(stream, &fixture, id) {
            eprintln!("connection {id}: {err}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_the_next_request_and_rejects_ambiguous_framing() {
        let request = b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";
        let mut reader = request.as_slice();
        let header = read_header(&mut reader, &mut Vec::new()).unwrap().unwrap();
        assert_eq!(header.body_len, 2);
        assert_eq!(reader, b"{}");
        assert!(parse_header(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n").is_err());
        assert!(parse_header(b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n").is_err());
    }
}
