# Offline limit measurements

Recorded on 2026-12-06 on an x86-64 AMD Ryzen Threadripper 1950X, using CPU 10
and the pinned Rust toolchain in the debug test profile. Byte charges cover
the backing allocations tracked by LitePulse. Kernel socket buffers, thread
stacks and allocator overhead are outside that accounting.

## Reproduce

Run from the repository root with cached Cargo dependencies. Keep the
temporary directory, Cargo home and target directory on the work drive.
Set `HISTORY_CAPTURE` and `LP_LIMITS_READS` to the recorded inputs for the
history and call replays. The state witness is in the repository.

| Input | SHA-256 |
| --- | --- |
| Gzip-compressed block window (`HISTORY_CAPTURE`) | `6746beebda211b2321516deadb0e467a4712035e35e228c825db28e3ca549bbf` |
| Line-delimited call traces (`LP_LIMITS_READS`) | `5a2aa6739baf9a54b2c7dbba375293da7b9d6bae5c50c192404d3114a37b6434` |
| `pulselite/testdata/mainnet_block.json` | `95b966af82f09e375270346f4e9fb7e012eeffe18b1bdf8d37a823a616861bb9` |

```sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 RUST_TEST_THREADS=1
taskset -c 10 cargo test --locked --workspace --lib measure_offline_limits -- --nocapture

sha256sum "${HISTORY_CAPTURE:?}" "${LP_LIMITS_READS:?}" pulselite/testdata/mainnet_block.json
export LP_LIMITS_HISTORY="${TMPDIR:?}/limits-window.jsonl" LP_LIMITS_READS
gzip -dc "$HISTORY_CAPTURE" > "$LP_LIMITS_HISTORY"
taskset -c 10 cargo test --locked --workspace --lib measure_offline_limits -- --ignored --nocapture
```

The first run measures the connection registries, Beacon parser and state
witness. The second verifies recorded headers, bodies and receipts at the
shipped caps, and replays completed call read sets with the shipped cap.
The read-set replay uses transaction hashes to keep traces distinct.
Live RPC keys hints by method and call parameters, so its occupancy
also depends on caller reuse and concurrency.

## Results

The replay tests check the table below on Linux x86-64, where Rust layout
contributes to the byte charges. The default checks also run on other
targets. Defaults use the units shown by `litepulse --help`. The Beacon
probe tests HTTP response framing, the response body and one SSE event
independently using a padded blinded-block fixture. History charges include
the cache indexes. The per-block peaks cover the prepared objects.

| Flag | Shipped default | Measured result |
| --- | --- | --- |
| `--http.max-connections` | 6 | 7 total slots, 56 registry bytes, 4096 bytes per read buffer, 28728 bytes at capacity |
| `--authrpc.max-connections` | 4 | 4 total slots, 32 registry bytes, 4096 bytes per read buffer, 16416 bytes at capacity |
| `--beacon.max-response-bytes` | 5242880 | 273 fixture bytes, 5242880 accepted bytes, 5242881 first refused bytes |
| `--headers.cache-bytes` | 16777216 | 1025 linked headers from 28215290 through 28216314, 1500788 charged bytes including 327720 canonical index bytes |
| `--history.body-cache-bytes` | 67108864 | 1025 verified bodies, 37167709 charged bytes, 345544 peak bytes per prepared body |
| `--history.receipt-cache-bytes` | 67108864 | 1025 verified receipt sets, 44459972 charged bytes, 327990 peak bytes per prepared set |
| `--state.cache-entries` | 15540 | block 28099313, 89 checked accounts, 1643 checked slots, 1732 retained entries |
| `--state.cache-bytes` | 16777216 | 293208 charged bytes including indexes |
| `--state.code-cache-bytes` | 1032192 | 65 verified code records, 39 distinct hashes, 378861 charged bytes including index, 24353 bytes in largest code |
| `--exec.read-set-bytes` | 995456 | 6890 records, 4037 matching complete traces, 1645 keys in largest set, 92200 bytes for that entry, 994136 peak charged bytes |

The artifacts cover one historical block window, one state root, and one
sequence of calls. The measurement branch keeps the release defaults.
Live Engine connection overlap and Beacon response sizes are the two
remaining mainnet measurements for sizing those defaults.
