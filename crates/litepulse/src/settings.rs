//! Shipped command-line defaults and their reference rows.

use std::{
    fmt::Write,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
};

use litepulse::{CacheLimits, disk::DiskLimits, head::WindowConfig};
use litepulse_verify::network::Network as Chain;

// Match the PulseChain wallet port in pulselite/internal/config/config.go:101.
// A local wallet can connect without exposing an unauthenticated listener.
pub(super) const LISTEN: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 8545);
pub(super) const DATADIR: &str = "litepulse-data";

// Verified memory profile documented in the service reference. Each cache
// charge includes backing and indexes. No Engine listener runs by default.
pub(super) const HTTP_CONNECTIONS: NonZeroUsize = nonzero(4);
pub(super) const BEACON_BYTES: NonZeroUsize = nonzero(5 << 20);
pub(super) const HEADER_BYTES: NonZeroUsize = nonzero(16 << 20);
pub(super) const BODY_BYTES: NonZeroUsize = nonzero(64 << 20);
// The verified full-window receipt store charged 51,920,540 bytes. Use
// the next binary power of two above that observed charge.
pub(super) const RECEIPT_BYTES: NonZeroUsize = nonzero(64 << 20);
pub(super) const STATE_ENTRIES: NonZeroUsize = nonzero(15_540);
pub(super) const STATE_BYTES: NonZeroUsize = nonzero(16 << 20);
pub(super) const CODE_BYTES: NonZeroUsize = nonzero(1_032_192);
pub(super) const READ_SET_BYTES: NonZeroUsize = nonzero(995_456);

const fn nonzero(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).expect("shipped count or byte limit is positive")
}

pub(super) fn cache() -> CacheLimits {
    CacheLimits {
        state_entries: STATE_ENTRIES,
        state_bytes: STATE_BYTES,
        code_bytes: CODE_BYTES,
        read_set_bytes: READ_SET_BYTES,
        body_bytes: BODY_BYTES,
        receipt_bytes: RECEIPT_BYTES,
    }
}

#[derive(Clone, Copy)]
pub(super) enum Flag {
    Help,
    Network,
    Listen,
    HttpConnections,
    HttpHosts,
    HttpOrigins,
    HttpJwt,
    HttpUnauthenticated,
    Beacon,
    BeaconBytes,
    Peers,
    NoDiscovery,
    NoTransactionRelay,
    DataDir,
    HeadersWindow,
    LogsWindow,
    BlocksWindow,
    StateWindow,
    HeadersBytes,
    BodyBytes,
    ReceiptBytes,
    StateEntries,
    StateBytes,
    CodeBytes,
    ReadSetBytes,
    DiskLimit,
    DiskTotal,
    DiskWatch,
    AuthListen,
    AuthJwt,
    AuthConnections,
}

struct Row {
    flag: Flag,
    name: &'static str,
    unit: &'static str,
    default: String,
    reason: &'static str,
}

fn rows() -> Vec<Row> {
    use Flag::*;
    let window = WindowConfig::default();
    let disk = DiskLimits::default();
    let row = |flag, name, unit, default: String, reason| Row {
        flag,
        name,
        unit,
        default,
        reason,
    };
    let none = || "unset".to_owned();
    let empty = || "empty".to_owned();
    vec![
        row(
            Help,
            "--help, -h",
            "switch",
            "off".into(),
            "Print this reference and exit.",
        ),
        row(
            Network,
            "--network",
            "name",
            Chain::DEFAULT.params().name.into(),
            "Follow PulseChain mainnet (chain ID 369) or pulsechain-testnet-v4 (chain ID 943).",
        ),
        row(
            Listen,
            "--listen",
            "IP:port",
            LISTEN.to_string(),
            "Use the Go wallet port on loopback.",
        ),
        row(
            HttpConnections,
            "--http.max-connections",
            "connections",
            HTTP_CONNECTIONS.to_string(),
            "The measured wallet profile admits a driver, a readiness poll, a control call and a sampler.",
        ),
        row(
            HttpHosts,
            "--http.vhosts",
            "names",
            litepulse::access::DEFAULT_HOSTS.into(),
            "Serve these Host names, as geth does by default, so a DNS-rebinding page cannot reach the service. IP addresses are always served; `*` serves every name.",
        ),
        row(
            HttpOrigins,
            "--http.corsdomain",
            "origins",
            empty(),
            "Send no CORS headers, so a web page cannot read the answers; `*` admits every origin.",
        ),
        row(
            HttpJwt,
            "--http.jwtsecret",
            "file path",
            none(),
            "Require an HS256 bearer token on every request; a nonloopback listen address needs one.",
        ),
        row(
            HttpUnauthenticated,
            "--http.unauthenticated",
            "switch",
            "off".into(),
            "Serve a nonloopback listen address without a token, only behind a port published on loopback.",
        ),
        row(
            Beacon,
            "--beacon",
            "HTTP URL",
            none(),
            "Select the trusted consensus endpoint. Unset runs without chain data.",
        ),
        row(
            BeaconBytes,
            "--beacon.max-response-bytes",
            "bytes",
            BEACON_BYTES.to_string(),
            "Use the measured Beacon input profile.",
        ),
        row(
            Peers,
            "--peers",
            "file path",
            none(),
            "Try an operator-supplied roster before network candidates.",
        ),
        row(
            NoDiscovery,
            "--no-discovery",
            "switch",
            "off".into(),
            "Discover PulseChain peers by default.",
        ),
        row(
            NoTransactionRelay,
            "--no-transaction-relay",
            "switch",
            "off".into(),
            "Send checked transactions to peers by default, as the Go service does. Measurement runs turn relay off.",
        ),
        row(
            DataDir,
            "--datadir",
            "directory path",
            DATADIR.into(),
            "Keep node identity and remembered peers in a writable local directory.",
        ),
        row(
            HeadersWindow,
            "--headers.window",
            "blocks",
            window.headers.to_string(),
            "Match the Go header window.",
        ),
        row(
            LogsWindow,
            "--logs.window",
            "blocks",
            window.logs.to_string(),
            "Match the Go body and receipt window.",
        ),
        row(
            BlocksWindow,
            "--blocks.window",
            "blocks",
            window.blocks.to_string(),
            "Match the Go reorganization window.",
        ),
        row(
            StateWindow,
            "--state.window",
            "blocks",
            window.state.to_string(),
            "Match the Go state availability window.",
        ),
        row(
            HeadersBytes,
            "--headers.cache-bytes",
            "bytes",
            HEADER_BYTES.to_string(),
            "Use the measured full-window header and index allowance.",
        ),
        row(
            BodyBytes,
            "--history.body-cache-bytes",
            "bytes",
            BODY_BYTES.to_string(),
            "Use the measured full-window checked-body allowance.",
        ),
        row(
            ReceiptBytes,
            "--history.receipt-cache-bytes",
            "bytes",
            RECEIPT_BYTES.to_string(),
            "Round observed full-window packed receipt backing up to the next binary power of two.",
        ),
        row(
            StateEntries,
            "--state.cache-entries",
            "entries",
            STATE_ENTRIES.to_string(),
            "Use the measured state arena profile.",
        ),
        row(
            StateBytes,
            "--state.cache-bytes",
            "bytes",
            STATE_BYTES.to_string(),
            "Use the measured state arena and index allowance.",
        ),
        row(
            CodeBytes,
            "--state.code-cache-bytes",
            "bytes",
            CODE_BYTES.to_string(),
            "Use the measured bytecode allowance.",
        ),
        row(
            ReadSetBytes,
            "--exec.read-set-bytes",
            "bytes",
            READ_SET_BYTES.to_string(),
            "Use the measured allowance for completed call read sets.",
        ),
        row(
            DiskLimit,
            "--disk.limit",
            "bytes",
            disk.execution.to_string(),
            "Match the Go RPC data directory allowance.",
        ),
        row(
            DiskTotal,
            "--disk.total-limit",
            "bytes",
            disk.total.to_string(),
            "Match the Go RPC combined disk allowance.",
        ),
        row(
            DiskWatch,
            "--disk.watch",
            "directory paths",
            empty(),
            "Monitor only the execution data directory by default.",
        ),
        row(
            AuthListen,
            "--authrpc.listen",
            "IP:port",
            none(),
            "The authenticated Engine listener is opt-in.",
        ),
        row(
            AuthJwt,
            "--authrpc.jwtsecret",
            "file path",
            none(),
            "An enabled Engine listener requires a shared JWT secret.",
        ),
        row(
            AuthConnections,
            "--authrpc.max-connections",
            "connections",
            HTTP_CONNECTIONS.to_string(),
            "Reserve independent slots using the measured HTTP connection profile.",
        ),
    ]
}

pub(super) struct Flags(Vec<Row>);

impl Flags {
    pub(super) fn new() -> Self {
        Self(rows())
    }

    pub(super) fn get(&self, name: &str) -> Option<Flag> {
        self.0
            .iter()
            .find(|row| row.name.split(", ").any(|alias| alias == name))
            .map(|row| row.flag)
    }
}

pub(super) fn help() -> String {
    let mut help = String::from(
        "Usage: litepulse [--beacon URL] [OPTIONS]\n       \
         litepulse service install|start|stop|status|logs|uninstall (see litepulse service --help)\n\n",
    );
    for row in rows() {
        writeln!(
            help,
            "  {} ({}, default {})\n      {}",
            row.name, row.unit, row.default, row.reason,
        )
        .expect("writing to String");
    }
    help
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_matches_shipped_flag_schema() {
        let reference: Vec<_> = include_str!("../README.md")
            .lines()
            .filter(|line| line.starts_with("| `--"))
            .collect();
        let expected: Vec<_> = rows()
            .into_iter()
            .map(|row| {
                format!(
                    "| `{}` | {} | `{}` | {} |",
                    row.name, row.unit, row.default, row.reason
                )
            })
            .collect();
        assert_eq!(
            reference,
            expected,
            "replace the flag rows with:\n{}",
            expected.join("\n")
        );
    }
}
