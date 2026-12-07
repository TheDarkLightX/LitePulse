//! Checks for settings that would make the service unreachable, unsafe, or unusable.

use std::{
    fmt,
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use litepulse_verify::network::Network;

#[derive(Clone, Copy, Debug)]
pub(super) enum Problem {
    PublicAuth,
    EnginePair,
    EngineExposure,
    ListenerOverlap,
    BeaconSelf,
    PeerRoster,
    TraceFile,
    DataBusy,
    DataNetwork,
    DataInvalid,
    InstallLoopback,
    InstallRpcPort,
    InstallEnginePort,
    InstallBeaconPort,
    InstallP2pPort,
    InstallOverlap,
    InstallNetwork,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PublicAuth => "--listen opens public RPC beyond loopback. Use a loopback address or set --http.jwtsecret. Use --http.unauthenticated only with a port published on loopback.",
            Self::EnginePair => "Engine options need both --authrpc.listen and --authrpc.jwtsecret. Set both or remove the Engine options.",
            Self::EngineExposure => "--authrpc.listen opens Engine beyond loopback. Use loopback or set --authrpc.allow-nonloopback on an isolated network.",
            Self::ListenerOverlap => "--authrpc.listen overlaps --listen. Choose a separate Engine port.",
            Self::BeaconSelf => "--beacon points to a LitePulse listener. Use the consensus client's Beacon REST endpoint.",
            Self::PeerRoster => "--no-discovery requires --peers. Provide a peer roster or enable discovery.",
            Self::TraceFile => "--trace-requests-max-bytes requires --trace-requests. Choose a new trace file or remove the limit.",
            Self::DataBusy => "--datadir is in use by another LitePulse process. Stop it or choose a separate directory.",
            Self::DataNetwork => "--network differs from the network recorded in --datadir. Use the recorded network or choose a new directory.",
            Self::DataInvalid => "--datadir has an unreadable network record. Use a new directory or restore the record from a backup.",
            Self::InstallLoopback => "--listen for the systemd service must be on loopback. Use a loopback IP and a wallet RPC port.",
            Self::InstallRpcPort => "--listen requires a fixed nonzero port for service status. Choose an unused port.",
            Self::InstallEnginePort => "--engine-port must be nonzero. Choose an unused port.",
            Self::InstallBeaconPort => "--beacon-port must be nonzero. Choose an unused port.",
            Self::InstallP2pPort => "--p2p-port needs a nonzero port and the next port for QUIC. Choose a lower unused pair.",
            Self::InstallOverlap => "--listen, --engine-port, --beacon-port, and --p2p-port overlap. Give each TCP listener a separate port.",
            Self::InstallNetwork => "--network differs from service.json. Use the recorded network or back up the data and run service uninstall --purge before installing the other network.",
        })
    }
}

impl std::error::Error for Problem {}

impl Problem {
    #[cfg(test)]
    fn bit(self) -> u32 {
        1 << self as u32
    }
}

/// Detect address conflicts that imply a bind collision without touching the network.
/// OS-dependent bindings and sockets owned by another process are checked by bind.
fn overlap(a: SocketAddr, b: SocketAddr) -> bool {
    let first = a.ip().to_canonical();
    let second = b.ip().to_canonical();
    a.port() != 0
        && a.port() == b.port()
        && (first == second
            || (first.is_ipv4() == second.is_ipv4()
                && (first.is_unspecified() || second.is_unspecified())))
}

pub(super) struct Runtime {
    pub public: SocketAddr,
    pub public_jwt: bool,
    pub public_opt_in: bool,
    pub engine: Option<SocketAddr>,
    pub engine_jwt: bool,
    pub engine_limit: bool,
    pub engine_opt_in: bool,
    pub discovery: bool,
    pub roster: bool,
    pub trace: bool,
    pub trace_limit: bool,
    pub beacon_conflict: bool,
}

impl Runtime {
    fn problems(&self) -> impl IntoIterator<Item = Option<Problem>> {
        use Problem::*;
        let public_local = self.public.ip().to_canonical().is_loopback();
        let engine_configured = self.engine.is_some() && self.engine_jwt;
        [
            (!public_local && !self.public_jwt && !self.public_opt_in).then_some(PublicAuth),
            (!engine_configured
                && (self.engine.is_some()
                    || self.engine_jwt
                    || self.engine_limit
                    || self.engine_opt_in))
                .then_some(EnginePair),
            self.engine
                .filter(|_| engine_configured && !self.engine_opt_in)
                .filter(|address| !address.ip().to_canonical().is_loopback())
                .map(|_| EngineExposure),
            self.engine
                .filter(|_| engine_configured)
                .filter(|&address| overlap(self.public, address))
                .map(|_| ListenerOverlap),
            self.beacon_conflict.then_some(BeaconSelf),
            (!self.discovery && !self.roster).then_some(PeerRoster),
            (self.trace_limit && !self.trace).then_some(TraceFile),
        ]
    }

    pub fn validate(&self) -> Result<(), Problem> {
        self.problems()
            .into_iter()
            .flatten()
            .next()
            .map_or(Ok(()), Err)
    }
}

pub(super) struct Install {
    pub rpc: SocketAddr,
    pub engine: u16,
    pub beacon: u16,
    pub p2p: u16,
    pub changing_network: bool,
}

impl Install {
    fn problems(&self) -> impl IntoIterator<Item = Option<Problem>> {
        use Problem::*;
        let engine = (Ipv4Addr::LOCALHOST, self.engine).into();
        let beacon = (Ipv4Addr::LOCALHOST, self.beacon).into();
        let p2p = (Ipv4Addr::UNSPECIFIED, self.p2p).into();
        let overlaps = [engine, beacon, p2p]
            .into_iter()
            .any(|address| overlap(self.rpc, address))
            || overlap(engine, beacon)
            || overlap(engine, p2p)
            || overlap(beacon, p2p);
        [
            (!self.rpc.ip().is_loopback()).then_some(InstallLoopback),
            (self.rpc.port() == 0).then_some(InstallRpcPort),
            (self.engine == 0).then_some(InstallEnginePort),
            (self.beacon == 0).then_some(InstallBeaconPort),
            (self.p2p == 0 || self.p2p.checked_add(1).is_none()).then_some(InstallP2pPort),
            overlaps.then_some(InstallOverlap),
            self.changing_network.then_some(InstallNetwork),
        ]
    }

    pub fn validate(&self) -> Result<(), Problem> {
        self.problems()
            .into_iter()
            .flatten()
            .next()
            .map_or(Ok(()), Err)
    }
}

#[derive(Clone, Copy)]
enum DataState {
    Free,
    Busy,
    WrongNetwork,
    Invalid,
}

impl DataState {
    fn problem(self) -> Option<Problem> {
        match self {
            Self::Free => None,
            Self::Busy => Some(Problem::DataBusy),
            Self::WrongNetwork => Some(Problem::DataNetwork),
            Self::Invalid => Some(Problem::DataInvalid),
        }
    }

    fn check(self) -> Result<(), Problem> {
        self.problem().map_or(Ok(()), Err)
    }
}

// Both the lock and the network record live in one file. Leave the file in
// place across restarts so competing processes lock the same inode.
const DATA_OWNER: &str = ".litepulse-owner";

pub(super) fn claim_directory(
    path: &Path,
    network: Network,
) -> Result<File, Box<dyn std::error::Error>> {
    let owner = path.join(DATA_OWNER);
    match fs::symlink_metadata(&owner) {
        Ok(metadata) if !metadata.is_file() => return Err(Problem::DataInvalid.into()),
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(io::Error::new(
            error.kind(),
            format!(
                "--datadir cannot read its ownership record ({error}). Use a readable directory."
            ),
        )
        .into()),
    }
    let result = || -> io::Result<File> {
        fs::create_dir_all(path)?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(owner)
    };
    let mut file = result().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("--datadir cannot be opened ({error}). Choose a writable directory."),
        )
    })?;
    match file.try_lock() {
        Ok(()) => (),
        Err(TryLockError::WouldBlock) => DataState::Busy.check()?,
        Err(TryLockError::Error(error)) => return Err(io::Error::new(
            error.kind(), format!("--datadir cannot be locked ({error}). Choose a directory on a filesystem that supports file locks.")
        ).into()),
    }
    let record = format!("{}\n", network.params().name);
    // One line naming a supported network. The extra byte detects a longer file.
    let record_limit = Network::ALL
        .into_iter()
        .map(|network| network.params().name.len() + 1)
        .max()
        .expect("a supported network");
    let mut bytes = Vec::new();
    (&file)
        .take((record_limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Problem::DataInvalid)?;
    if bytes.is_empty() {
        file.write_all(record.as_bytes()).and_then(|()| file.sync_all()).map_err(|error| {
            io::Error::new(error.kind(), format!("--datadir cannot record its network ({error}). Choose a writable directory."))
        })?;
    } else {
        let state = if bytes == record.as_bytes() {
            DataState::Free
        } else if std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| text.strip_suffix('\n'))
            .and_then(Network::from_name)
            .is_some()
        {
            DataState::WrongNetwork
        } else {
            DataState::Invalid
        };
        state.check()?;
    }
    Ok(file)
}

#[cfg(test)]
#[rustfmt::skip]
mod referee;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_process_and_one_network_own_a_data_directory() {
        let path = std::env::temp_dir().join(format!("litepulse-owner-{}", std::process::id()));
        let main = Network::PulseChain;
        let testnet = Network::PulseChainTestnetV4;
        let guard = claim_directory(&path, main).unwrap();
        let busy = claim_directory(&path, main).unwrap_err().to_string();
        assert!(busy.contains("--datadir") && busy.contains("Stop it"));
        drop(guard);
        drop(claim_directory(&path, main).unwrap());
        let mismatch = claim_directory(&path, testnet).unwrap_err().to_string();
        assert!(mismatch.contains("--network") && mismatch.contains("choose a new directory"));
        fs::write(path.join(DATA_OWNER), b"invalid network record").unwrap();
        let invalid = claim_directory(&path, main).unwrap_err().to_string();
        assert!(invalid.contains("--datadir") && invalid.contains("restore the record"));
        fs::remove_file(path.join(DATA_OWNER)).unwrap();
        fs::create_dir(path.join(DATA_OWNER)).unwrap();
        let directory = claim_directory(&path, main).unwrap_err().to_string();
        assert!(directory.contains("unreadable network record"));
        fs::remove_dir_all(path).unwrap();
    }
}
