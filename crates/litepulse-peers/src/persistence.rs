use std::{
    collections::{BTreeMap, btree_map::Entry},
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    net::SocketAddr,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use k256::elliptic_curve::sec1::ToEncodedPoint;
use litepulse_wire::discovery::{self, Endpoint, Neighbor};

use crate::{PeerId, btree_backing, discovery::is_public};

#[derive(Debug)]
pub enum EnodeError {
    Format,
    Key,
    Address,
    Port,
    Timestamp,
}

impl std::fmt::Display for EnodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "enode: {self:?}")
    }
}

impl std::error::Error for EnodeError {}

pub fn parse_enode(value: &str) -> Result<Neighbor, EnodeError> {
    let (key, address) = value
        .strip_prefix("enode://")
        .and_then(|tail| tail.split_once('@'))
        .ok_or(EnodeError::Format)?;
    let mut coordinates = [0; 64];
    hex::decode_to_slice(key, &mut coordinates).map_err(|_| EnodeError::Key)?;
    let key = discovery::public_key(coordinates).map_err(|_| EnodeError::Key)?;
    let (address, discovery_port) = address
        .split_once("?discport=")
        .map_or((address, None), |(address, port)| (address, Some(port)));
    let address: SocketAddr = address.parse().map_err(|_| EnodeError::Address)?;
    let udp = discovery_port
        .map(str::parse)
        .transpose()
        .map_err(|_| EnodeError::Port)?
        .unwrap_or(address.port());
    if address.port() == 0 || udp == 0 {
        return Err(EnodeError::Port);
    }
    Ok(Neighbor {
        key,
        endpoint: Endpoint {
            ip: address.ip(),
            tcp: address.port(),
            udp,
        },
    })
}

pub fn enode(peer: &Neighbor) -> String {
    let sec1 = peer.key.to_encoded_point(false);
    let coordinates = sec1.as_bytes().get(1..).unwrap_or_default();
    let mut url = format!(
        "enode://{}@{}",
        hex::encode(coordinates),
        peer.endpoint.tcp_addr()
    );
    if peer.endpoint.udp != peer.endpoint.tcp {
        use std::fmt::Write as _;
        let _ = write!(&mut url, "?discport={}", peer.endpoint.udp);
    }
    url
}

#[derive(Clone, Debug)]
pub struct Remembered {
    pub peer: Neighbor,
    pub verified_at: SystemTime,
}

impl Remembered {
    fn parse(line: &[u8]) -> Result<Self, EnodeError> {
        let line = std::str::from_utf8(line).map_err(|_| EnodeError::Format)?;
        let (url, seconds) = line.trim().split_once('\t').ok_or(EnodeError::Format)?;
        let seconds = seconds.parse().map_err(|_| EnodeError::Timestamp)?;
        let verified_at = UNIX_EPOCH
            .checked_add(Duration::from_secs(seconds))
            .ok_or(EnodeError::Timestamp)?;
        let peer = parse_enode(url)?;
        if !is_public(&peer) {
            return Err(EnodeError::Address);
        }
        Ok(Self { peer, verified_at })
    }
}

// Bound layout: scheme (8), 128 hex digits, @ (1), bracketed IPv6
// with decimal scope and port (at most 58), discport (15), tab (1),
// decimal u64 (20), CRLF (2). Keep layout arithmetic explicit.
pub const REMEMBERED_RECORD_BYTES: usize = 8 + 128 + 1 + 58 + 15 + 1 + 20 + 2;

#[derive(Default)]
pub struct RememberedFile {
    pub peers: BTreeMap<PeerId, Remembered>,
    pub malformed: usize,
    pub stale: usize,
}

/// Upper charge for the backing of one remembered-peer index.
pub fn remembered_backing_ceiling(peers: std::num::NonZeroUsize) -> Option<usize> {
    btree_backing::<PeerId, Remembered>(peers.get())
}

impl RememberedFile {
    /// Read at most one bounded record into scratch at a time.
    /// The caller supplies the maximum number of retained identities.
    pub fn read(
        mut input: impl BufRead,
        now: SystemTime,
        max_age: Duration,
        max_peers: std::num::NonZeroUsize,
    ) -> io::Result<Self> {
        let mut result = Self::default();
        let mut line = Vec::with_capacity(REMEMBERED_RECORD_BYTES);
        let mut oversized = false;
        loop {
            let bytes = input.fill_buf()?;
            if bytes.is_empty() {
                if oversized || !line.is_empty() {
                    result.add(&line, oversized, now, max_age, max_peers.get());
                }
                return Ok(result);
            }
            let newline = bytes.iter().position(|&byte| byte == b'\n');
            let consumed = newline.map_or(bytes.len(), |position| position.saturating_add(1));
            if line.len().saturating_add(consumed) > REMEMBERED_RECORD_BYTES {
                oversized = true;
            }
            if !oversized && let Some(part) = bytes.get(..consumed) {
                line.extend_from_slice(part);
            }
            input.consume(consumed);
            if newline.is_some() {
                result.add(&line, oversized, now, max_age, max_peers.get());
                line.clear();
                oversized = false;
            }
        }
    }

    fn add(&mut self, line: &[u8], oversized: bool, now: SystemTime, age: Duration, max: usize) {
        match (!oversized).then(|| Remembered::parse(line)) {
            Some(Ok(record))
                if now
                    .duration_since(record.verified_at)
                    .is_ok_and(|span| span <= age) =>
            {
                let vacant = self.peers.len() < max;
                match self.peers.entry(record.peer.node_id()) {
                    Entry::Occupied(mut entry) if entry.get().verified_at < record.verified_at => {
                        entry.insert(record);
                    }
                    Entry::Vacant(entry) if vacant => {
                        entry.insert(record);
                    }
                    _ => {}
                }
            }
            Some(Ok(_)) => self.stale = self.stale.saturating_add(1),
            _ => self.malformed = self.malformed.saturating_add(1),
        }
    }

    pub fn load(
        path: &Path,
        now: SystemTime,
        max_age: Duration,
        max_peers: std::num::NonZeroUsize,
    ) -> io::Result<Self> {
        match File::open(path) {
            Ok(file) => Self::read(BufReader::new(file), now, max_age, max_peers),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }

    /// Replace a snapshot atomically. The owner of the path serializes writers.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        static WRITE_SERIAL: AtomicU64 = AtomicU64::new(0);
        let mut temporary = path.as_os_str().to_owned();
        temporary.push(format!(
            ".{}.{}.new",
            std::process::id(),
            WRITE_SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        let temporary = std::path::PathBuf::from(temporary);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        let result = (|| {
            for record in self.peers.values() {
                let stamp = record
                    .verified_at
                    .duration_since(UNIX_EPOCH)
                    .map_err(io::Error::other)?;
                writeln!(file, "{}\t{}", enode(&record.peer), stamp.as_secs())?;
            }
            file.sync_all()?;
            fs::rename(&temporary, path)?;
            #[cfg(unix)]
            if let Some(parent) = path.parent() {
                let directory = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                File::open(directory)?.sync_all()?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Cursor, num::NonZeroUsize};

    #[test]
    fn remembered_lines_skip_bad_data_and_remain_unverified() {
        // secp256k1 generator is the public key for scalar one.
        let key = concat!(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        );
        let enode = format!("enode://{key}@1.1.1.1:30303");
        let mut bytes = vec![b'x'; REMEMBERED_RECORD_BYTES + 1];
        bytes.extend_from_slice(b"\n\xff\n");
        bytes.extend_from_slice(
            format!("{enode}\t10\n{enode}\t89\n{enode}\t99\n{enode}\t101").as_bytes(),
        );
        let loaded = RememberedFile::read(
            BufReader::with_capacity(17, Cursor::new(bytes)),
            UNIX_EPOCH + Duration::from_secs(100),
            Duration::from_secs(20),
            NonZeroUsize::MIN,
        )
        .unwrap();
        assert_eq!(loaded.malformed, 2);
        assert_eq!(loaded.stale, 2);
        let [record] = loaded
            .peers
            .values()
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        assert_eq!(record.verified_at, UNIX_EPOCH + Duration::from_secs(99));
        assert_eq!(super::enode(&record.peer), enode);
    }
}
