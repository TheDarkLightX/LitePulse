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

// Connection and memory limits (README, Limits). Each cache charge includes
// its backing and indexes. The limits are adjustable and fail closed.
pub(super) const HTTP_CONNECTIONS: NonZeroUsize = litepulse::runtime::DEFAULT_HTTP_CONNECTIONS;
// An adjustable starting point for bounding the Engine listener's buffers and workers.
// Offline on x86-64 Threadripper 1950X, 2026-12-06: 32 bytes of registry and a 16,416-byte total ceiling.
// cargo test --locked --workspace --lib measure_offline_limits_connections -- --ignored --nocapture
// Fixture and environment: bench/LIMITS.md.
pub(super) const AUTH_CONNECTIONS: NonZeroUsize = nonzero(4);
/// `--beacon.max-response-bytes`: a longer Beacon response is refused and no
/// head is taken from it (head/beacon.rs,
/// `refuses_oversize_headers_ambiguous_framing_and_truncated_bodies`).
// Offline on x86-64 Threadripper 1950X, 2026-12-06: 5,242,880 bytes accepted, 5,242,881 refused.
// cargo test --locked --workspace --lib measure_offline_limits_beacon -- --ignored --nocapture
// Fixture and environment: bench/LIMITS.md.
pub(super) const BEACON_BYTES: NonZeroUsize = nonzero(5 << 20);
/// `--headers.cache-bytes`: a header that does not fit is refused and the
/// previous verified chain stays (head.rs,
/// `head_and_backfill_refusal_keep_the_previous_chain`).
// Offline on x86-64 Threadripper 1950X, 2026-12-06: 1,500,788 charged bytes for the recorded window.
// cargo test --locked --workspace --lib measure_offline_limits_history -- --ignored --nocapture
// Fixture and environment: bench/LIMITS.md.
pub(super) const HEADER_BYTES: NonZeroUsize = nonzero(16 << 20);
/// `--history.body-cache-bytes` bounds the bodies retained after oldest-first eviction.
// Offline on x86-64 Threadripper 1950X, 2026-12-06: 37,167,709 charged bytes with a 345,544-byte per-block peak.
// cargo test --locked --workspace --lib measure_offline_limits_history -- --ignored --nocapture
// Fixture and environment: bench/LIMITS.md.
pub(super) const BODY_BYTES: NonZeroUsize = nonzero(64 << 20);
/// `--history.receipt-cache-bytes` bounds the receipts retained after oldest-first eviction.
// Offline on x86-64 Threadripper 1950X, 2026-12-06: 44,459,972 charged bytes with a 327,990-byte per-block peak.
// cargo test --locked --workspace --lib measure_offline_limits_history -- --ignored --nocapture
// Fixture and environment: bench/LIMITS.md.
pub(super) const RECEIPT_BYTES: NonZeroUsize = nonzero(64 << 20);
/// `--state.cache-entries`: past it, a checked account or storage value is
/// served but not kept (read/store.rs,
/// `old_snapshot_cannot_answer_a_new_root_or_alias_an_evicted_slot`).
// Offline on x86-64 Threadripper 1950X, 2026-12-06: 1,732 checked account and slot entries in one snapshot.
// cargo test --locked --workspace --lib measure_offline_limits_state -- --ignored --nocapture
// Fixture and environment: bench/LIMITS.md.
pub(super) const STATE_ENTRIES: NonZeroUsize = nonzero(15_540);
/// `--state.cache-bytes`: as for entries (read/store.rs,
/// `exact_fit_eviction_hides_the_key_but_charges_pins_until_retry`).
// Offline on x86-64 Threadripper 1950X, 2026-12-06: 293,208 charged bytes for the recorded snapshot.
// cargo test --locked --workspace --lib measure_offline_limits_state -- --ignored --nocapture
// Fixture and environment: bench/LIMITS.md.
pub(super) const STATE_BYTES: NonZeroUsize = nonzero(16 << 20);
/// The largest contract code EIP-170 allows, in bytes.
const EIP170_MAX_CODE_BYTES: usize = 0x6000;
/// `--state.code-cache-bytes`: 42 contracts of the EIP-170 maximum size, before
/// the charges for their indexes. Past it, checked bytecode is used but not
/// kept (read/store.rs,
/// `code_retention_charges_spare_capacity_and_preserves_exact_fit`).
// Offline on x86-64 Threadripper 1950X, 2026-12-06: 378,861 charged bytes for 39 distinct codes.
// cargo test --locked --workspace --lib measure_offline_limits_state -- --ignored --nocapture
// Fixture and environment: bench/LIMITS.md.
pub(super) const CODE_BYTES: NonZeroUsize = nonzero(42 * EIP170_MAX_CODE_BYTES);
/// `--exec.read-set-bytes`: past it, a completed call's read set is not
/// remembered, and the next call with the same input discovers its reads
/// again (discover.rs,
/// `capacity_clears_stale_entries_and_an_oversized_or_empty_set_retires_its_hint`).
// Offline on x86-64 Threadripper 1950X, 2026-12-06: 994,136 charged bytes at the recorded high water mark.
// cargo test --locked --workspace --lib measure_offline_limits_read_sets -- --ignored --nocapture
// Fixture and environment: bench/LIMITS.md.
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
            "Match Chromium and Firefox’s normal HTTP connection group, with one additional status-only connection.",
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
            "A sizing choice. A longer Beacon response is refused, and no head is taken from it (Limits).",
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
            "A sizing choice. A header that does not fit is refused; the previous verified chain stays (Limits).",
        ),
        row(
            BodyBytes,
            "--history.body-cache-bytes",
            "bytes",
            BODY_BYTES.to_string(),
            "A sizing choice. Newer bodies can evict the oldest held bodies (Limits).",
        ),
        row(
            ReceiptBytes,
            "--history.receipt-cache-bytes",
            "bytes",
            RECEIPT_BYTES.to_string(),
            "A sizing choice. Newer receipts can evict the oldest held receipts (Limits).",
        ),
        row(
            StateEntries,
            "--state.cache-entries",
            "entries",
            STATE_ENTRIES.to_string(),
            "A sizing choice. Past it, checked account and storage values are served but not kept (Limits).",
        ),
        row(
            StateBytes,
            "--state.cache-bytes",
            "bytes",
            STATE_BYTES.to_string(),
            "A sizing choice. Past it, checked account and storage values are served but not kept (Limits).",
        ),
        row(
            CodeBytes,
            "--state.code-cache-bytes",
            "bytes",
            CODE_BYTES.to_string(),
            "A sizing choice: 42 contracts of the EIP-170 maximum, 24,576 bytes. Past it, checked code is used but not kept (Limits).",
        ),
        row(
            ReadSetBytes,
            "--exec.read-set-bytes",
            "bytes",
            READ_SET_BYTES.to_string(),
            "A sizing choice. Past it, a completed call's read set is not remembered and is discovered again (Limits).",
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
            AUTH_CONNECTIONS.to_string(),
            "Adjust the independent memory and worker bound for overlapping Engine calls.",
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

    /// The README's Limits section gives each connection and memory limit a
    /// row, and each row names a test that exists in the named file.
    #[test]
    fn limits_section_cites_an_existing_test_for_each_limit() {
        use Flag::*;
        let limits = [
            HttpConnections,
            AuthConnections,
            BeaconBytes,
            HeadersBytes,
            BodyBytes,
            ReceiptBytes,
            StateEntries,
            StateBytes,
            CodeBytes,
            ReadSetBytes,
        ];
        let mut names: Vec<_> = rows()
            .into_iter()
            .filter(|row| limits.iter().any(|flag| *flag as u8 == row.flag as u8))
            .map(|row| row.name)
            .collect();
        assert_eq!(names.len(), limits.len());

        let readme = include_str!("../README.md");
        let start = readme.find("\n## Limits\n").expect("a Limits section");
        let section = &readme[start + 1..];
        let section = &section[..section[1..]
            .find("\n## ")
            .map_or(section.len(), |end| end + 1)];
        let mut cited = Vec::new();
        for line in section.lines().filter(|line| line.contains("| `--")) {
            let code: Vec<_> = line.split('`').skip(1).step_by(2).collect();
            let flag = code[0];
            let file = code.iter().position(|text| text.ends_with(".rs"));
            let (file, test) = file
                .and_then(|at| Some((code[at], *code.get(at + 1)?)))
                .unwrap_or_else(|| panic!("{flag}: no `file.rs` `test` pair"));
            let source = std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("src")
                    .join(file),
            )
            .unwrap_or_else(|error| panic!("{flag}: {file}: {error}"));
            assert!(
                source.contains(&format!("fn {test}()")),
                "{flag}: {file} has no test {test}"
            );
            cited.push(flag);
        }
        cited.sort_unstable();
        names.sort_unstable();
        assert_eq!(cited, names);
    }
}
