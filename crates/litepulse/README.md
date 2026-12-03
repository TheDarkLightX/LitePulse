# LitePulse for Rust

LitePulse is a PulseChain light JSON-RPC client under construction. The Go
service remains the supported implementation.

Run beside a PulseChain consensus client with its Beacon REST listener
enabled. Supply a file with one serving peer enode URL per line and set
`BEACON_MAX_RESPONSE_BYTES` for the largest Beacon response the deployment
will accept.

```sh
cargo run --locked -p litepulse -- \
  --listen 127.0.0.1:8546 \
  --beacon http://127.0.0.1:3500 \
  --beacon.max-response-bytes "$BEACON_MAX_RESPONSE_BYTES" \
  --peers /path/to/serving-peers.txt \
  --datadir /path/to/litepulse-data
```

LitePulse follows the execution hash announced by the configured Beacon URL.
It checks the exact RLP header hash before admitting the header and checks
backfill headers against their child's parent hash. The header window
supports upstream's `--headers.window`, `--logs.window`, `--blocks.window`,
and `--state.window` flags. The Beacon-only follower has no safe pointer.
The data directory holds this client's devp2p key and any remembered
serving peer endpoints. An empty fixed-peer file is accepted when the
directory already has remembered peers.

The binary prints the bound address and the block hash of each accepted
head. It checks block bodies and receipts against those headers and serves
recent block, transaction, receipt, log, and fee queries from verified data.
State reads and calls refuse until the verification kernel can issue roots
from the checked headers. The proof reader accepts kernel-issued roots and
keeps verified accounts and slots scoped by root. Live EVM execution and
Engine API support are pending.

`GET /ready` returns the status of each readiness check and responds
with 503 while a check is pending or failing. `GET /api/status` gives the
operational snapshot. `GET /metrics` exposes Prometheus text metrics on
the same listener. The verified state check stays failed until the root
issuer is connected.

The default execution-directory ceiling is 3 GiB. The execution directory
plus directories listed in `--disk.watch` have an 8 GB ceiling. Use
`--disk.limit` and `--disk.total-limit` to set explicit ceilings. A disk
limit violation exits with a failure status. SIGINT and SIGTERM stop new
work and allow active HTTP handlers up to ten seconds to finish.

The wallet workload tools can freeze requests at a sampled block and
compare JSON-RPC answers from the Rust and Go services. See the
[workload guide](../../bench/WORKLOAD.md) for the sampler, paired driver
and timing eligibility rules.
