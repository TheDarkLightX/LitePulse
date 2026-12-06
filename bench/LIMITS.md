# Offline limit measurements

Measured on 2026-12-06 on an x86-64 AMD Ryzen Threadripper 1950X, with
a single CPU (10) and the pinned Rust toolchain in the debug test profile.
The figures are the service's charges for requested backing allocations,
including indexes where indicated. Socket buffers in the kernel, thread
stacks and allocator overhead are outside these figures.

## Reproduce

Set `HISTORY_CAPTURE` to the recorded block window and `LP_LIMITS_READS` to
the recorded calls. Keep the temporary directory, Cargo home and target
directory on the work drive. The two captures are kept with the fixture
archive. The state execution witness is checked into the repository.

| Input | SHA-256 |
| --- | --- |
| `b3-canonical-fixture.d840wa3p.window.jsonl.gz` | `6746beebda211b2321516deadb0e467a4712035e35e228c825db28e3ca549bbf` |
| `recorded-calls.jsonl` | `5a2aa6739baf9a54b2c7dbba375293da7b9d6bae5c50c192404d3114a37b6434` |
| `pulselite/testdata/mainnet_block.json` | `95b966af82f09e375270346f4e9fb7e012eeffe18b1bdf8d37a823a616861bb9` |

Run from the repository root with cached Cargo dependencies.

```sh
export LP_LIMITS_HISTORY="${TMPDIR:?}/window.jsonl"
export LP_LIMITS_READS="${LP_LIMITS_READS:?}"
gzip -dc "${HISTORY_CAPTURE:?}" > "$LP_LIMITS_HISTORY"
export LP_LIMITS_ENGINE_CONNECTIONS=4 LP_LIMITS_BEACON_BYTES=5242880
export LP_LIMITS_READ_SET_BYTES=995456
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 RUST_TEST_THREADS=1
taskset -c 10 cargo test --locked --workspace --lib measure_offline_limits -- --ignored --nocapture
```

The filename for the block window and its digest are those of the compressed
capture. The state and history measurements use wide byte caps so all the
recorded data under measurement can be admitted. The read-set replay uses
the shipped cap and remembers each completed trace under its transaction
hash. It measures the store's charge for the recorded key sets and insertion
order. The live RPC uses a call identity derived from the method and call
parameters, and its cache occupancy depends on the callers' reuse patterns.

## Results

| Limit | Measured backing or boundary |
| --- | --- |
| Public HTTP | The seven slots, including the status reserve, occupy 56 bytes. Each occupied slot permits a 4,096-byte read buffer, for a 28,728-byte ceiling. |
| Engine HTTP | Four slots occupy 32 bytes. With their read buffers the ceiling is 16,416 bytes. |
| Beacon | The blinded-block JSON fixture is 273 bytes. With padding, the parser accepted 5,242,880 bytes and refused 5,242,881 bytes independently for HTTP response framing, the response body and one SSE event. |
| Headers | The 1,025 linked headers from 28,215,290 through 28,216,314 charged 1,500,788 bytes, including 327,720 bytes reserved for the canonical number index. |
| Bodies | The 1,025 verified bodies charged 37,167,709 bytes with their index. The largest prepared body charged 345,544 bytes. |
| Receipts | The 1,025 verified receipt sets charged 44,459,972 bytes. The largest prepared set charged 327,990 bytes. |
| State entries | One recorded parent state root at block 28,099,313 supplied 89 checked account values and 1,643 checked storage values, for 1,732 retained entries. |
| State bytes | The state snapshot and its indexes charged 293,208 bytes. |
| Code bytes | The witness's 65 verified bytecodes resolved to 39 distinct hashes and charged 378,861 bytes including the index. The largest bytecode was 24,353 bytes. |
| Remembered read sets | Of 6,890 records, 4,037 completed within the service round bound and matched the reference output and status. The largest set had 1,645 keys and needed 92,200 bytes for a standalone entry. Sequential admission peaked at 994,136 bytes under the 995,456-byte cap. |

The block replay checks links, body commitments and receipt commitments. Body
and receipt totals include the cache charges made by LitePulse, and each
per-block peak reports the object's own charge. The block capture covers one
contiguous stretch of mainnet. These samples give the retained cost of those
workloads. Choosing new defaults would also need live workload and coverage
observations. The measurement branch keeps the release defaults.
