//! Shipped limits for the service and their measurement references.

use std::num::NonZeroUsize;

// EIP-170 defines the maximum deployed contract code length.
const EIP170_MAX_CODE_BYTES: usize = 0x6000;
// Adjustable sizing baseline, expressed as a count of maximal payloads.
const CODE_PAYLOADS: usize = 42;

/// Chromium and Firefox use six connections for ordinary direct HTTP groups.
/// Sources read 2026-12-05: Chromium net/socket/client_socket_pool_manager.cc
/// and Firefox modules/libpref/init/all.js.
/// Measured on x86-64 AMD Ryzen Threadripper 1950X, 2026-12-06.
/// Run `cargo test --locked --workspace --lib measure_offline_limits_connections -- --nocapture`
/// using the arguments and fixtures in `bench/LIMITS.md`.
pub const HTTP_CONNECTIONS: NonZeroUsize = nonzero(6);

/// Adjustable worker and buffer budget for the Engine listener.
/// Live overlap among Engine methods is a separate measurement.
/// Measured on x86-64 AMD Ryzen Threadripper 1950X, 2026-12-06.
/// Run `cargo test --locked --workspace --lib measure_offline_limits_connections -- --nocapture`
/// using the arguments and fixtures in `bench/LIMITS.md`.
pub const AUTH_CONNECTIONS: NonZeroUsize = nonzero(4);

/// Adjustable sizing budget for Beacon response framing, bodies and events.
/// Excess data is refused before a head is taken from it.
/// Measured on x86-64 AMD Ryzen Threadripper 1950X, 2026-12-06.
/// Run `cargo test --locked --workspace --lib measure_offline_limits_beacon -- --nocapture`
/// using the arguments and fixtures in `bench/LIMITS.md`.
pub const BEACON_BYTES: NonZeroUsize = nonzero(5 << 20);

/// Adjustable sizing budget for linked headers and their indexes.
/// The previous chain stays available if the next header cannot fit.
/// Measured on x86-64 AMD Ryzen Threadripper 1950X, 2026-12-06.
/// Run `cargo test --locked --workspace --lib measure_offline_limits_history -- --ignored --nocapture`
/// using the arguments and fixtures in `bench/LIMITS.md`.
pub const HEADER_BYTES: NonZeroUsize = nonzero(16 << 20);

/// Adjustable history cache budget. Newer bodies can evict the oldest held ones.
/// The recorded block window fits under this sizing choice.
/// Measured on x86-64 AMD Ryzen Threadripper 1950X, 2026-12-06.
/// Run `cargo test --locked --workspace --lib measure_offline_limits_history -- --ignored --nocapture`
/// using the arguments and fixtures in `bench/LIMITS.md`.
pub const BODY_BYTES: NonZeroUsize = nonzero(64 << 20);

/// Adjustable history cache budget. Newer receipts can evict the oldest held ones.
/// The recorded block window fits under this sizing choice.
/// Measured on x86-64 AMD Ryzen Threadripper 1950X, 2026-12-06.
/// Run `cargo test --locked --workspace --lib measure_offline_limits_history -- --ignored --nocapture`
/// using the arguments and fixtures in `bench/LIMITS.md`.
pub const RECEIPT_BYTES: NonZeroUsize = nonzero(64 << 20);

/// Adjustable count budget for checked account and slot values.
/// At capacity, a fresh value can be served without retaining it.
/// Measured on x86-64 AMD Ryzen Threadripper 1950X, 2026-12-06.
/// Run `cargo test --locked --workspace --lib measure_offline_limits_state -- --nocapture`
/// using the arguments and fixtures in `bench/LIMITS.md`.
pub const STATE_ENTRIES: NonZeroUsize = nonzero(15_540);

/// Adjustable backing budget for checked state values and their indexes.
/// At capacity, a fresh value can be served without retaining it.
/// Measured on x86-64 AMD Ryzen Threadripper 1950X, 2026-12-06.
/// Run `cargo test --locked --workspace --lib measure_offline_limits_state -- --nocapture`
/// using the arguments and fixtures in `bench/LIMITS.md`.
pub const STATE_BYTES: NonZeroUsize = nonzero(16 << 20);

/// Adjustable bytecode budget, including its index. The sizing baseline is
/// 42 maximum-size EIP-170 payloads before the index charge.
/// Measured on x86-64 AMD Ryzen Threadripper 1950X, 2026-12-06.
/// Run `cargo test --locked --workspace --lib measure_offline_limits_state -- --nocapture`
/// using the arguments and fixtures in `bench/LIMITS.md`.
pub const CODE_BYTES: NonZeroUsize = nonzero(CODE_PAYLOADS * EIP170_MAX_CODE_BYTES);

/// Adjustable budget for completed call read sets. The replay measures
/// occupancy at the shipped cap. Retired hints can be discovered again.
/// Measured on x86-64 AMD Ryzen Threadripper 1950X, 2026-12-06.
/// Run `cargo test --locked --workspace --lib measure_offline_limits_read_sets -- --ignored --nocapture`
/// using the arguments and fixtures in `bench/LIMITS.md`.
pub const READ_SET_BYTES: NonZeroUsize = nonzero(995_456);

const fn nonzero(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).expect("shipped count or byte limit is positive")
}

#[cfg(test)]
pub(crate) mod evidence {
    use super::*;

    const RESULTS: &str = include_str!("../../../bench/LIMITS.md");

    fn row(flag: &str) -> (usize, &'static str) {
        let prefix = format!("| `{flag}` | ");
        let mut rows = RESULTS
            .lines()
            .filter_map(|line| line.strip_prefix(&prefix));
        let row = rows
            .next()
            .unwrap_or_else(|| panic!("missing measurement for {flag}"));
        assert!(rows.next().is_none(), "duplicate measurement for {flag}");
        let (default, measurement) = row.strip_suffix(" |").unwrap().split_once(" | ").unwrap();
        (default.parse().unwrap(), measurement)
    }

    #[test]
    fn recorded_limits_match_defaults() {
        let defaults = [
            ("--http.max-connections", HTTP_CONNECTIONS),
            ("--authrpc.max-connections", AUTH_CONNECTIONS),
            ("--beacon.max-response-bytes", BEACON_BYTES),
            ("--headers.cache-bytes", HEADER_BYTES),
            ("--history.body-cache-bytes", BODY_BYTES),
            ("--history.receipt-cache-bytes", RECEIPT_BYTES),
            ("--state.cache-entries", STATE_ENTRIES),
            ("--state.cache-bytes", STATE_BYTES),
            ("--state.code-cache-bytes", CODE_BYTES),
            ("--exec.read-set-bytes", READ_SET_BYTES),
        ];
        let shipped: Vec<_> = defaults
            .iter()
            .map(|&(flag, cap)| (flag, cap.get()))
            .collect();
        let recorded: Vec<_> = defaults
            .iter()
            .map(|&(flag, _)| (flag, row(flag).0))
            .collect();
        assert_eq!(
            shipped, recorded,
            "shipped limits differ from bench/LIMITS.md"
        );
    }

    pub(crate) fn check(measured: &[(&str, String)]) {
        for (flag, result) in measured {
            println!("{flag}: {result}");
        }
        // Rust layout contributes to the byte charges in the Linux x86-64 record.
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            let actual: Vec<_> = measured
                .iter()
                .map(|(flag, result)| (*flag, result.as_str()))
                .collect();
            let recorded: Vec<_> = measured
                .iter()
                .map(|(flag, _)| (*flag, row(flag).1))
                .collect();
            assert_eq!(
                actual, recorded,
                "offline measurements differ from bench/LIMITS.md"
            );
        }
    }
}
