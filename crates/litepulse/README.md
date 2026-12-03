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
The default build refuses state reads and calls. Build with
`--features provisional-head` to enable proof-backed `eth_getBalance`,
`eth_getTransactionCount`, `eth_getStorageAt` and `eth_getCode` at the
latest block or a linked block inside the state window. Supply
`--state.cache-entries` for retained account and storage entries and
`--state.code-cache-bytes` for retained code and its index entries.
The experimental build identifies itself at startup and in `/api/status`.
Its head module authenticates the claims supplied to the kernel's root
issuer. The service has no local transaction pool.

State responses report SNAP waves, completed exchanges and bytes in
`x-litepulse-*` headers. A wave can send several requests. Payload bytes
count uncompressed RLP data, while frame bytes include RLPx framing.
Responses pinned to one state block include its hash and number.

To enable the RPC-mode Engine API, add `--authrpc.listen 127.0.0.1:8551`
and `--authrpc.jwtsecret /path/to/jwt.hex`. Use the same 32-byte hex secret
on the consensus client. Engine traffic uses this separate listener and
requires a signed HS256 bearer token. Payloads in RPC mode are handled
optimistically. Beacon REST supplies the latest and finalized heads.
An authenticated forkchoice update can name a safe block already linked
to the same latest head. Validator execution and deposit history are pending.

`GET /ready` returns the status of each readiness check and responds
with 503 while a check is pending or failing. `GET /api/status` gives the
operational snapshot. `GET /metrics` exposes Prometheus text metrics on
the same listener. With the experimental feature, the state check requires
a verified WPLS account proof from a recent canonical head.

The default execution-directory ceiling is 3 GiB. The execution directory
plus directories listed in `--disk.watch` have an 8 GB ceiling. Use
`--disk.limit` and `--disk.total-limit` to set explicit ceilings. A disk
limit violation exits with a failure status. SIGINT and SIGTERM stop new
work and allow active HTTP handlers up to ten seconds to finish.

The wallet workload tools can freeze requests at a sampled block and
compare JSON-RPC answers from the Rust and Go services. See the
[workload guide](../../bench/WORKLOAD.md) for the sampler, paired driver
and timing eligibility rules.
