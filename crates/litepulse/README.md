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
  --http.max-connections "$HTTP_MAX_CONNECTIONS" \
  --beacon http://127.0.0.1:3500 \
  --beacon.max-response-bytes "$BEACON_MAX_RESPONSE_BYTES" \
  --peers /path/to/serving-peers.txt \
  --datadir /path/to/litepulse-data \
  --headers.cache-bytes "$HEADERS_CACHE_BYTES" \
  --history.body-cache-bytes "$BODY_CACHE_BYTES" \
  --history.receipt-cache-bytes "$RECEIPT_CACHE_BYTES" \
  --state.cache-entries "$STATE_CACHE_ENTRIES" \
  --state.cache-bytes "$STATE_CACHE_BYTES" \
  --state.code-cache-bytes "$STATE_CODE_CACHE_BYTES" \
  --exec.read-set-bytes "$EXEC_READ_SET_BYTES"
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
The window keeps transaction envelopes with their checked sender, hash and
fee inputs. Packed receipt and log records share a contiguous buffer per
block. The service builds the requested JSON only when the data is read.
At startup and after a new head it fills recent canonical bodies and receipts
within the logs window. The background pass uses up to 64 history messages
per head and reports its payload and frame bytes in `/api/status`.
The status report also counts canonical headers, bodies and receipts in
the configured history window at its displayed head. `historyCoverage`
is null when that observation is unavailable.
The service provides proof-backed `eth_getBalance`,
`eth_getTransactionCount`, `eth_getStorageAt` and `eth_getCode` at the
latest block or a linked block inside the state window. The configured
consensus ingress owns the kernel's authority to name execution headers.
Ancestor roots are derived through the kernel's checked parent links.
Supply a positive `--state.cache-entries` limit and `--state.cache-bytes`
budget for retained accounts, storage values and their indexes. Set
`--state.code-cache-bytes` for retained code and its index. `eth_call` and `eth_estimateGas` run Shanghai execution
against verified state. The service groups missing reads and remembers
completed read sets within the caller's `--exec.read-set-bytes` budget.
`eth_sendRawTransaction` checks the signature, chain ID, nonce and
maximum transaction cost against the sender's verified account at the
current head. Transaction propagation is disabled.

State responses report SNAP waves, completed exchanges and bytes in
`x-litepulse-*` headers. A wave can send several requests. Payload bytes
count uncompressed RLP data, while frame bytes include RLPx framing.
Responses pinned to one state block include its hash and number. Call
responses also report execution passes and logical discovery waves,
including cache-only waves.

An explicit `--features alloc-profile` build reports allocations and
requested bytes as `count/bytes` in `x-litepulse-alloc-*` headers. The
counts cover JSON decoding and encoding, method dispatch, and ordinary
response telemetry on the handler thread. HTTP framing and the
allocation report's own headers are outside this scope.

Open the listen address in a browser for the status page: readiness with
each check, wallet connection details, the chain head, peers, work and
storage, and recent blocks. It is one static document compiled into the
binary, served at `/dashboard` and at `/` to a client that accepts
`text/html`. It reads `/api/status` from the same address every three
seconds, loads nothing from elsewhere, and is sent with a content security
policy that admits only its own script.

To enable the RPC-mode Engine API, add `--authrpc.listen 127.0.0.1:8551`
with `--authrpc.max-connections "$ENGINE_MAX_CONNECTIONS"` and
`--authrpc.jwtsecret /path/to/jwt.hex`. Use the same 32-byte hex secret
on the consensus client. Engine traffic uses this separate listener and
requires a signed HS256 bearer token. Payloads in RPC mode are handled
optimistically. Beacon REST supplies the latest and finalized heads.
An authenticated forkchoice update can name a safe block already linked
to the same latest head. Validator execution and deposit history are pending.

`GET /ready` returns the status of each readiness check and responds
with 503 while a check is pending or failing. `GET /api/status` gives the
operational snapshot. `GET /metrics` exposes Prometheus text metrics on
the same listener. The state check requires a verified WPLS account proof
from a recent canonical head.

### Retained memory limits

The service prints the retained-memory ceiling at startup and exposes it
as `retainedMemory.ceilingBytes` in `GET /api/status`. Each entry under
`retainedMemory.stores` reports charged `bytes` and its `cap`. The sum of
the store caps gives the ceiling. Header, body, receipt, state, code and
read-set figures include spare entries in their backing indexes and
allocations still held by a reader. Header charges include a conservative
share for their consensus nominations. Session, connection and Beacon
buffer figures can be upper charges for backing they may hold.

Set each verified-cache budget in bytes using the height window and
observed block mix of the deployment. The byte settings have no
implicit defaults. The header cache includes an inclusive canonical
index reserved at startup. Allow room for the next checked header batch
and for shared values still held by readers. A valid history object
that exceeds the remaining byte budget is refused. The follower and
cache still enforce the configured height windows. State, code and
read-set retention is optional for the result of a successful verified
read. A cache at capacity can cause later requests to fetch again.
Choose `--http.max-connections` for the highest concurrent connection
population the public listener should admit. The Engine listener has
an independent limit.

The ceiling accounts for retained application storage. Active request
scratch, thread stacks, allocator arenas, kernel sockets, mapped code
and files contribute separately to process memory. The Go service's
`cache.bytes` and `cache.cap` describe its disk-backed verified state
and code cache. Rust's `retainedMemory` measures its in-process caches
and buffers.

The default execution-directory ceiling is 3 GiB. The execution directory
plus directories listed in `--disk.watch` have an 8 GB ceiling. Use
`--disk.limit` and `--disk.total-limit` to set explicit ceilings. A disk
limit violation exits with a failure status. SIGINT and SIGTERM stop new
work and allow active HTTP handlers up to ten seconds to finish.

The wallet workload tools can freeze requests at a sampled block and
compare JSON-RPC answers from the Rust and Go services. See the
[workload guide](../../bench/WORKLOAD.md) for the sampler, paired driver
and timing eligibility rules.
