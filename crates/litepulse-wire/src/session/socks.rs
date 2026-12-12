//! Numeric destinations only. Tor SOCKS format 0 requests per-connection
//! isolation. Never retry a rejected handshake without isolation or directly.
use super::{DeadlineStream, Instant, Read, SocketAddr, TcpStream, Write, io};
use rand_core::{OsRng, RngCore};
use std::net::IpAddr;

pub(super) fn connect(
    proxy: SocketAddr,
    target: SocketAddr,
    until: Instant,
) -> io::Result<TcpStream> {
    if !proxy.ip().is_loopback() || proxy.port() == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut isolation = [0; 16];
    OsRng
        .try_fill_bytes(&mut isolation)
        .map_err(|_| io::Error::other("isolation randomness unavailable"))?;
    let socket =
        TcpStream::connect_timeout(&proxy, until.saturating_duration_since(Instant::now()))?;
    let mut stream = DeadlineStream {
        socket,
        until,
        counter: None,
    };
    negotiate(&mut stream, target, isolation)?;
    stream.time_left()?;
    Ok(stream.socket)
}

fn negotiate(
    stream: &mut (impl Read + Write),
    target: SocketAddr,
    isolation: [u8; 16],
) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "SOCKS negotiation refused");
    stream.write_all(&[5, 1, 2])?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply)?;
    if reply != [5, 2] {
        return Err(invalid());
    }
    // RFC 1929 and spec.torproject.org/socks-extensions.html
    let mut auth = [0; 28];
    auth[..12].copy_from_slice(b"\x01\x09<torS0X>0\x10");
    auth[12..].copy_from_slice(&isolation);
    stream.write_all(&auth)?;
    stream.read_exact(&mut reply)?;
    if reply != [1, 0] {
        return Err(invalid());
    }
    let mut request = [0; 22];
    request[..3].copy_from_slice(&[5, 1, 0]);
    let end = match target.ip() {
        IpAddr::V4(ip) => {
            request[3] = 1;
            request[4..8].copy_from_slice(&ip.octets());
            8
        }
        IpAddr::V6(ip) => {
            request[3] = 4;
            request[4..20].copy_from_slice(&ip.octets());
            20
        }
    };
    request[end..end + 2].copy_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request[..end + 2])?;
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    if header[..3] != [5, 0, 0] {
        return Err(invalid());
    }
    let size = match header[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut length = [0];
            stream.read_exact(&mut length)?;
            if length[0] == 0 {
                return Err(invalid());
            }
            usize::from(length[0])
        }
        _ => return Err(invalid()),
    };
    stream.read_exact(&mut [0; 257][..size + 2])
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Mock<'a>(&'a [u8], Vec<u8>);
    impl Read for Mock<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl Write for Mock<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.1.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn rejected_proxy_never_connects_to_the_target() {
        use std::{net::TcpListener, thread, time::Duration};
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        target.set_nonblocking(true).unwrap();
        let addr = proxy.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = proxy.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            socket.write_all(&[5, 0]).unwrap();
        });
        let err = connect(
            addr,
            target.local_addr().unwrap(),
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        server.join().unwrap();
        assert_eq!(
            target.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn numeric_destinations_and_exact_reply_boundary() {
        for (peer, kind) in [("192.0.2.1:30303", 1), ("[2001:db8::1]:30303", 4)] {
            let mut io = Mock(&[5, 2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0, 42], vec![]);
            negotiate(&mut io, peer.parse().unwrap(), [7; 16]).unwrap();
            assert_eq!(io.0, [42]);
            assert_eq!(&io.1[..3], &[5, 1, 2]);
            assert_eq!(&io.1[15..31], &[7; 16]);
            assert_eq!(&io.1[31..35], &[5, 1, 0, kind]);
            assert!(io.1.ends_with(&30303u16.to_be_bytes()));
        }
    }
    #[test]
    fn downgrade_refusal_and_truncation_are_terminal() {
        let ok = [5, 2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let peer = "192.0.2.1:80".parse().unwrap();
        for n in 0..ok.len() {
            assert!(negotiate(&mut Mock(&ok[..n], vec![]), peer, [0; 16]).is_err());
        }
        for i in 0..8 {
            let mut bad = ok;
            bad[i] = 0xff;
            assert!(negotiate(&mut Mock(&bad, vec![]), peer, [0; 16]).is_err());
        }
        let mut downgrade = Mock(&[5, 0], vec![]);
        assert!(negotiate(&mut downgrade, peer, [0; 16]).is_err());
        assert_eq!(downgrade.1, [5, 1, 2]);
    }
}
