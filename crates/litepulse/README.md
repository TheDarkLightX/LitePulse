# LitePulse for Rust

LitePulse is a PulseChain light JSON-RPC client. Give it a trusted Beacon
REST endpoint and a writable working directory. It discovers execution peers
and verifies state before serving a wallet. See the repository
[changelog](../../CHANGELOG.md#020) for 0.2.0 release notes.

```sh
cargo build --locked --release -p litepulse
./target/release/litepulse --beacon http://127.0.0.1:3500
```

On Linux with systemd, one command installs LitePulse and lighthouse-pulse as
background services: see
[Install as a background service](QUICKSTART.md#install-as-a-background-service-linux).
See [Run LitePulse](QUICKSTART.md) also for a balance check, Docker Compose,
a hand-made systemd unit, and troubleshooting. If the Go service occupies the
wallet port, add `--listen 127.0.0.1:8546` to the Rust command.

## Trust

The configured Beacon endpoint names the latest and finalized execution
heads. Use a Beacon node you trust to follow PulseChain. Its optimistic
execution status is visible in `consensus.isOptimistic`.

LitePulse checks the byte-for-byte hash of an execution header against the
Beacon nomination. Each older header must match its checked child's
parent hash and the preceding height. A proof for a state query must match the checked header's state
root. A storage proof must also match the account's checked storage root.

LitePulse verifies code against the code hash in the checked account. It
verifies transactions, withdrawals, and receipts against the commitments in
checked headers. Contract calls and gas estimates execute locally using
verified reads.

LitePulse validates the signature, chain ID, nonce, and maximum cost of a
submitted transaction against verified state, then sends it to peers; see
[Transaction submission](#transaction-submission). RPC-mode Engine payloads
remain optimistic. The [checked Rust decisions](RELIABILITY.md#checked-rust-decisions)
section lists the Verus contracts, their trust boundaries and the checker command.

## Flags

`litepulse --help` prints the same defaults. Each flag takes its value as the
next argument, as in `--listen 127.0.0.1:8546`; the form `--listen=...` is
refused. Byte and connection limits accept positive values. Direct
listeners accept port zero to let the OS choose a free port. The systemd
installer requires fixed, nonzero ports. `--http.vhosts`,
`--http.corsdomain` and `--disk.watch` take comma-separated lists. The disk
limits also accept a unit and a decimal amount, such as `3GiB`, `8 GB` or
`1.5TB`; a plain number is bytes.

| Flag | Unit | Default | Reason |
| --- | --- | --- | --- |
| `--help, -h` | switch | `off` | Print this reference and exit. |
| `--network` | name | `pulsechain` | Follow PulseChain mainnet (chain ID 369) or pulsechain-testnet-v4 (chain ID 943). |
| `--listen` | IP:port | `127.0.0.1:8545` | Use the Go wallet port on loopback. |
| `--privacy` | mode | `standard` | Choose standard, private, tor or strict. Protected modes require fixed peers and a local Beacon. |
| `--tor-proxy` | IP:port | `127.0.0.1:9050` | Local SOCKS5 listener for tor and strict modes only. |
| `--http.max-connections` | connections | `6` | Match Chromium and Firefox’s normal HTTP connection group, with one additional status-only connection. |
| `--http.vhosts` | names | `localhost` | Serve these Host names, as geth does by default, so a DNS-rebinding page cannot reach the service. IP addresses are always served; `*` serves every name. |
| `--http.corsdomain` | origins | `empty` | Send no CORS headers, so a web page cannot read the answers; `*` admits every origin. |
| `--http.jwtsecret` | file path | `unset` | Require an HS256 bearer token on every request. A nonloopback listener requires this option or --http.unauthenticated. |
| `--http.unauthenticated` | switch | `off` | Serve a nonloopback listen address without a token, only behind a port published on loopback. |
| `--trace-requests` | file path | `unset` | Record JSON-RPC request decisions in a new, owner-only JSON Lines file. LITEPULSE_TRACE_REQUESTS supplies the path when the flag is absent. |
| `--trace-requests-max-bytes` | bytes | `unset` | Stop recording before the trace exceeds this file size. Requires a trace path. |
| `--measure-peer-order` | switch | `off` | Measure an isolated second-peer attempt for uncached balance and nonce reads. Requires --beacon and tracing. For measurement only. |
| `--beacon` | HTTP URL | `unset` | Select the trusted consensus endpoint. Unset runs without chain data. |
| `--beacon.max-response-bytes` | bytes | `5242880` | A sizing choice. A longer Beacon response is refused, and no head is taken from it (Limits). |
| `--peers` | file path | `unset` | Try an operator-supplied roster before network candidates. |
| `--no-discovery` | switch | `off` | Disable peer discovery. Requires --peers. |
| `--no-transaction-relay` | switch | `off` | Send checked transactions to peers by default, as the Go service does. Measurement runs turn relay off. |
| `--datadir` | directory path | `litepulse-data` | Keep node identity and remembered peers in a writable local directory. |
| `--headers.window` | blocks | `8192` | Match the Go header window. |
| `--logs.window` | blocks | `1024` | Match the Go body and receipt window. |
| `--blocks.window` | blocks | `128` | Match the Go reorganization window. |
| `--state.window` | blocks | `120` | Match the Go state availability window. |
| `--headers.cache-bytes` | bytes | `16777216` | A sizing choice. A header that does not fit is refused; the previous verified chain stays (Limits). |
| `--history.body-cache-bytes` | bytes | `67108864` | A sizing choice. Newer bodies can evict the oldest held bodies (Limits). |
| `--history.receipt-cache-bytes` | bytes | `67108864` | A sizing choice. Newer receipts can evict the oldest held receipts (Limits). |
| `--state.cache-entries` | entries | `15540` | A sizing choice. Past it, checked account and storage values are served but not kept (Limits). |
| `--state.cache-bytes` | bytes | `16777216` | A sizing choice. Past it, checked account and storage values are served but not kept (Limits). |
| `--state.code-cache-bytes` | bytes | `1032192` | A sizing choice based on the maximum EIP-170 contract size and index charges. Past it, checked code is used but not kept (Limits). |
| `--exec.read-set-bytes` | bytes | `995456` | A sizing choice. Past it, a completed call's read set is not remembered and is discovered again (Limits). |
| `--disk.limit` | bytes | `3221225472` | Match the Go RPC data directory allowance. |
| `--disk.total-limit` | bytes | `8000000000` | Match the Go RPC combined disk allowance. |
| `--disk.watch` | directory paths | `empty` | Monitor only the execution data directory by default. |
| `--authrpc.listen` | IP:port | `unset` | The authenticated Engine listener is opt-in. |
| `--authrpc.allow-nonloopback` | switch | `off` | Permit authenticated Engine traffic beyond loopback on an isolated network. |
| `--authrpc.jwtsecret` | file path | `unset` | An enabled Engine listener requires a shared JWT secret. |
| `--authrpc.max-connections` | connections | `4` | Adjust the independent memory and worker bound for overlapping Engine calls. |

Chromium’s `g_max_sockets_per_group` and Firefox’s
`network.http.max-persistent-connections-per-server`, checked on 2026-12-05,
both set the normal direct HTTP connection group to six. The extra public
status connection serves bodyless `GET` or `HEAD` requests to `/ready`,
`/api/status`, `/metrics`, and the dashboard, then closes.

The Go RPC port and four block windows come from
[`pulselite/internal/config/config.go`](../../pulselite/internal/config/config.go#L102),
and the two disk limits from its
[RPC-mode defaults](../../pulselite/internal/config/config.go#L44).
As in the Go service, `--logs.window` is raised to at least `--blocks.window`
and `--headers.window` to at least `--logs.window`, and the headers window
must then be at least 300 blocks, since `BLOCKHASH` reads 256 ancestors.
Rust binds loopback by default. The public listener applies three access
rules, in go-ethereum's order (`node/rpcstack.go`):

1. **Host names.** A request whose `Host` names a host outside `--http.vhosts`
   gets `403 Forbidden` with `invalid host specified`. This stops a web page
   that re-points its own name at 127.0.0.1 (DNS rebinding) from reaching the
   service. A `Host` that is an IP address, and a request without a `Host`, are
   always served, since DNS cannot re-point them.
2. **Browser origins.** With no `--http.corsdomain`, no response carries a CORS
   header, so a web page cannot read the answers, and its JSON requests fail
   their preflight. A listed origin gets `Access-Control-Allow-Origin` on every
   answer, and its preflight gets `204 No Content` before any token check.
   The rule does not change what the service sent before it existed: it never
   sent CORS headers.
3. **Token.** With `--http.jwtsecret`, every request on the public listener,
   including `/ready`, `/metrics` and the dashboard, needs
   `Authorization: Bearer` with an HS256 token whose `iat` is within 60 seconds
   of the service's clock, as for the Engine API. Otherwise the answer is
   `401 Unauthorized`.

A nonloopback `--listen` address exposes the listener to the network, so the
service refuses to start with one unless `--http.jwtsecret` or
`--http.unauthenticated` is set. The
container image listens on all of its own interfaces and passes
`--http.unauthenticated`; publish its port on loopback only, as
[`docker-compose.litepulse.yml`](../../deploy/docker-compose.litepulse.yml)
does. Wallets cannot send a token. To use a wallet on another machine, keep
LitePulse on loopback and forward the port over SSH
(`ssh -N -L 8545:127.0.0.1:8545 HOST`).

`--http.max-connections` sizes the public listener's connection registry
(see [Limits](#limits)). Engine connections use a separate registry. For the Engine API, set both
`--authrpc.listen` and `--authrpc.jwtsecret`. The JWT secret file contains a
32-byte hexadecimal JWT key shared with the consensus client. Engine requests
require an HS256 bearer token. Use a distinct loopback address and port for
Engine. A deployment on an isolated network can explicitly use
`--authrpc.allow-nonloopback`. Set `--beacon` to the consensus client's REST
endpoint, separate from both LitePulse listeners.

When a chain source is configured, `--datadir` belongs to one LitePulse process
at a time and records the selected network. Use a separate directory for
another instance or network.

A peer file contains one numeric enode URL per line. Use `--no-discovery`
with `--peers` to confine all connections to that file. With discovery on,
configured peers come first, followed by remembered hints and discovery.

`LITEPULSE_PEER_POLICY` can select `signed`, `fork`, or `adaptive`.
The default is the adaptive policy in
[`managed_peers.rs`](src/managed_peers.rs). Leave the override unset for
ordinary service. `LITEPULSE_DIAL_JOURNAL` can name an existing shared attempt journal. The first
line of a journal is a positive decimal limit padded to 20 digits. Each `+`
after the newline reserves an attempt before the socket is opened.

### Startup refusals

The option parser prints the offending flag for an unknown name, a missing
value or an invalid value. Run `litepulse --help` for its accepted format.
Configuration refusals below occur before binding the RPC or Engine
listener. The first matching check supplies the message and repair.

| Diagnostic begins with | Repair |
| --- | --- |
| `--listen opens public RPC beyond loopback` | Use loopback or set `--http.jwtsecret`. Use `--http.unauthenticated` only behind a port published on loopback. |
| `Engine options need both --authrpc.listen and --authrpc.jwtsecret` | Supply both options or remove the Engine options, including the Engine cap and nonloopback override. |
| `--authrpc.listen opens Engine beyond loopback` | Use loopback or set `--authrpc.allow-nonloopback` on an isolated network. |
| `--authrpc.listen overlaps --listen` | Choose a separate Engine port. |
| `--beacon needs an HTTP authority` or `--beacon points to a LitePulse listener` | Use the consensus client's HTTP Beacon REST authority without a path. |
| `--no-discovery requires --peers` | Supply a peer roster or enable discovery. |
| `--trace-requests-max-bytes requires --trace-requests` | Set a fresh trace path or remove the file limit. |
| `--measure-peer-order requires --trace-requests and --beacon` | Provide a trace path and Beacon source for the measurement, or omit the switch. |
| `--datadir is in use` | Stop the other LitePulse process or choose a separate directory. |
| `--network differs from the network recorded in --datadir` | Use the recorded network or choose a separate directory. |
| `--datadir has an unreadable network record` | Use a new directory or restore the record from a backup. |

An unreadable or malformed JWT key produces `could not load a JWT secret`
with the affected flag. Use a readable file holding a 32-byte hexadecimal
key. If the operating system reports `cannot bind`, choose an available
address and port with the flag named in the message.

A configured chain source also checks the data directory, peer roster and
disk at startup. A `disk limit exceeded` refusal names the exceeded budget.
Free space or adjust the relevant limit before restarting. The diagnostics
and order are in
[`startup.rs`](src/startup.rs) and [`main.rs`](src/main.rs), with
[CLI fixtures](tests/network.rs) that check refusals before listening.
For systemd installation see the
[install diagnostics](QUICKSTART.md#install-refusals).

## Limits

The public RPC connection default follows the browser connection group
described above. The other connection and memory defaults are sizing choices.
Each cap can be changed with its flag. At the cap the service closes the
connection, refuses the request, evicts held data, or uses a freshly checked
value without keeping it.
The constants and their reasons are in [`limits.rs`](src/limits.rs).
`/api/status` reports each store's charge and cap under `retainedMemory`,
and their sum as `ceilingBytes`.

The [offline measurements](../../bench/LIMITS.md) record the charged backing
for a verified block window, state witness and call trace replay, along with
the connection and Beacon boundaries. The probes use the shipped defaults
listed in the flag reference.

| Limit | Flag | Reaching it | Test that reaches it |
| --- | --- | --- | --- |
| Public connections | `--http.max-connections` | The additional slot serves a status request while all RPC connections are waiting. | `runtime.rs` `default_rpc_load_leaves_status_responsive` |
| Engine connections | `--authrpc.max-connections` | Connections above the independent Engine cap are closed. | `runtime.rs` `bounded_listener_releases_capacity_after_refusal_and_recovers` |
| Beacon response | `--beacon.max-response-bytes` | A longer Beacon response or SSE event is refused, and no head is taken from it. | `head/beacon.rs` `refuses_oversize_headers_ambiguous_framing_and_truncated_bodies` |
| Header cache | `--headers.cache-bytes` | A header that does not fit is refused; the previous verified chain stays and keeps answering until it is stale. | `head.rs` `head_and_backfill_refusal_keep_the_previous_chain` |
| Body cache | `--history.body-cache-bytes` | A newer body evicts the oldest held bodies until it fits. A reader keeps its charge after eviction until it releases the body. | `per_head.rs` `newest_body_evicts_the_lowest_block` |
| Receipt cache | `--history.receipt-cache-bytes` | The same admission and charge rules apply to receipts. | `per_head.rs` `newest_receipts_evict_the_lowest_block_and_fee_history_answers_at_head` |
| State values | `--state.cache-entries` | A checked account or storage value is served but not kept, so the next read fetches and checks it again. | `read/store.rs` `old_snapshot_cannot_answer_a_new_root_or_alias_an_evicted_slot` |
| State bytes | `--state.cache-bytes` | As for entries. | `read/store.rs` `exact_fit_eviction_hides_the_key_but_charges_pins_until_retry` |
| Code cache | `--state.code-cache-bytes` | Checked bytecode is used but not kept. | `read/store.rs` `code_retention_charges_spare_capacity_and_preserves_exact_fit` |
| Remembered read sets | `--exec.read-set-bytes` | A completed call's read set is not remembered, and the next call with the same input discovers its reads again. | `discover.rs` `capacity_clears_stale_entries_and_an_oversized_or_empty_set_retires_its_hint` |

These tests drive the store or listener to its configured cap. The
other limits in the flag table come from the Go service: its four block
windows, its two disk limits and its 300-block floor for the headers
window, which leaves room for the 256 ancestors `BLOCKHASH` reads.

## Networks

`--network` selects the chain once, at start: `pulsechain` (the default) or
`pulsechain-testnet-v4`. Every network constant follows from that one choice:
the chain ID for `eth_chainId`, `net_version`, transaction checks and calls;
the network ID, genesis hash and fork list for peer Status messages and fork
identifiers; the header layout schedule; the Engine API Shanghai time; and the
bootnode list.

| Network | Chain ID | PrimordialPulse block | Shanghai time | Current fork ID |
| --- | --- | --- | --- | --- |
| `pulsechain` | 369 | 17,233,000 | 1,683,786,515 | `0x62ebcfaf` |
| `pulsechain-testnet-v4` | 943 | 16,492,700 | 1,682,700,369 | `0x5682e287` |

The values come from go-pulse v3.3.0 (`params/pulse.go`, `params/bootnodes.go`,
`core/genesis.go`, `cmd/utils/flags.go`), the release vendored for the Go
service, and agree with lighthouse-pulse v2.5.1's built-in network
configuration. The [network table](../litepulse-verify/src/network.rs) names
the source beside each value, and the fork identifiers are tested against
go-pulse's own computation.

Point `--beacon` at a consensus client following the same network. For the
testnet, the published instructions run lighthouse-pulse with
`--network=pulsechain_testnet_v4` and
`--checkpoint-sync-url https://checkpoint.v4.testnet.pulsechain.com`. Peers
remembered on the testnet are kept in `p2p/pulsechain-testnet-v4/` under the
data directory, apart from mainnet's; the node key is shared.

On 2026-12-04, discovery from go-pulse's testnet v4 bootnodes found no
execution peer on chain 943. Give the testnet peers yourself: `--peers FILE`
takes a file with one `enode://` URL per line, and the service tries those
peers before discovered ones. A peer is admitted only after it proves state at
the current head over the `snap` protocol, so at least one listed node must
serve `snap` and follow the head. The service has such a peer when
`/api/status` reports `p2p.snap` of 1 or more and the `peers` check is `ok`;
the log line `LitePulse managed peer event=first_verified` marks the first one.

## Peer limits

The service reads the selected network's bootnodes from go-pulse's
[seed declarations](../../pulselite/vendor/github.com/ethereum/go-ethereum/params/bootnodes.go),
the same file the Go service reads for mainnet.
A connected candidate must present a WPLS account proof for the root named by
Beacon before it joins the serving roster. The service aims to hold two
admitted peers so one can replace a failed peer.

The signed policy prioritizes signed compatible fork records that advertise
SNAP. It widens at discovery exhaustion or after the SNAP response interval
without an eligible preferred candidate. The fork policy uses the Go
[static fork filter](../../pulselite/internal/p2pnet/node.go#L291).
Session Status is checked again against the active head.
The default adaptive policy reduces the number of new attempts when a peer is
held. Set `LITEPULSE_PEER_POLICY=signed` to retain the fixed fan-out.

At most 16 outbound attempts can be in flight. The service also permits at most
16 launches per rolling 35-second interval. The Go settings behind these bounds
are the default 50 peer capacity, the outbound ratio of three, and the
[dial history and inbound throttle](../../pulselite/vendor/github.com/ethereum/go-ethereum/p2p/server.go#L45).

A discovery pass caps its identities and queries at the Go discovery table's
capacity: 17 buckets of 16 nodes, 272 in all. It uses the Go refresh interval as its deadline. The manager
pauses discovery when it holds enough serving peers. The peer book keeps the
most recent 16 admissions and ignores entries older than the Go discovery seed
age. It writes the book to `p2p/verified-peers.txt` under the data directory.
The old `p2p/good-peers.txt` is also read as a list of hints with discovery on.
[Go table limits](../../pulselite/vendor/github.com/ethereum/go-ethereum/p2p/discover/table.go#L42) · [Go peer book](../../pulselite/internal/p2pnet/goodpeers.go)

## JSON-RPC methods

The public listener answers the methods below, and any other method gets
`-32601`. The Engine listener also answers the standard `eth_`, `net_` and
`web3_` methods alongside its `engine_` methods. The `litepulse_` extension
is available only on the public JSON-RPC listener.

| Methods | Answer |
| --- | --- |
| `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt` | Verified state at a block within `--state.window` of the head. |
| `litepulse_getAccount` | [Account details at one verified block](#account-lookup) in the state window. |
| `eth_call`, `eth_estimateGas` | Executed locally on verified state. |
| `eth_sendRawTransaction` | Checked, then sent to peers (see [Transaction submission](#transaction-submission)). |
| `eth_getBlockByNumber`, `eth_getBlockByHash` | Checked headers within `--headers.window`, with bodies within `--logs.window`. |
| `eth_getBlockTransactionCountByNumber`, `eth_getBlockTransactionCountByHash`, `eth_getTransactionByBlockNumberAndIndex`, `eth_getTransactionByBlockHashAndIndex`, `eth_getTransactionByHash`, `eth_getTransactionReceipt`, `eth_getBlockReceipts` | Checked bodies and receipts within `--logs.window`. |
| `eth_getLogs` | Checked receipts within `--logs.window`. A query that matches more than 10,000 logs is refused with `query returned more than 10000 results` (`-32000`), the Go service's cap. |
| `eth_gasPrice`, `eth_maxPriorityFeePerGas`, `eth_feeHistory` | Computed from checked recent blocks. |
| `eth_chainId`, `net_version`, `eth_blockNumber`, `eth_syncing`, `net_peerCount`, `net_listening`, `web3_clientVersion`, `web3_sha3` | The network's identity, the verified head, the peer count, and local facts. |
| `eth_accounts`, `eth_mining`, `eth_hashrate` | Constants `[]`, `false` and `0x0`. |
| `eth_getUncleCountByBlockHash`, `eth_getUncleCountByBlockNumber` | `0x0` for a resolved header. Missing or unlinked blocks follow the rules below. |

`net_peerCount` is the number of
open `eth` peer sessions; the Go service always answers `0x0`. `net_listening`
is `false`, since the service only dials out; the Go service listens on its
devp2p port and answers `true`.

## Execution privacy

Choose a mode when starting the 0.3 development binary. Standard is the default.
The dashboard shows the configured policy. It cannot verify who runs the proxy
or whether traffic has reached Tor.

| Mode | Execution peer connections | Account reads on cache miss |
| --- | --- | --- |
| `standard` | Direct, normal discovery settings and saved identity | Single lookup |
| `private` | Direct, fixed peers and a fresh identity at startup | Single lookup |
| `tor` | Fixed peers through a required local SOCKS5 proxy | Single lookup |
| `strict` | Same proxy requirement, transaction relay disabled | One lookup plus three cover lookups |

Example with a local Beacon client, a file containing one numeric `enode://`
URL per line and a separately operated Tor SOCKS listener:

```sh
litepulse --privacy tor --tor-proxy 127.0.0.1:9050 \
  --beacon http://127.0.0.1:3500 --peers ./peers.txt --datadir ./private-data
```

All three opt-in modes require loopback listeners, a numeric loopback Beacon
endpoint and a fixed peer file. They disable UDP discovery, use a new execution
node key on each start and reject request tracing, peer measurement and dial
journaling. Existing files remain on disk. In private mode peers still see your
public IP. Peers can link sessions using the same node key during a run.

Tor and strict require a trusted local proxy (default `127.0.0.1:9050`).
LitePulse requests [Tor SOCKS isolation](https://spec.torproject.org/socks-extensions.html)
with fresh credentials per connection. Check that the listener honors SOCKS
authentication isolation and permits numeric targets. Exit policies, proxy
refusal or long circuit setup can leave the node without peers. LitePulse
does not retry directly. Only execution peer TCP connections use this route.
The consensus client, wallet and other applications manage their own traffic.

Strict groups each uncached caller account lookup with three pseudorandom
addresses. The group and order stay stable for that account until restart.
All four responses must verify against the same root. Only the requested
account enters the cache. Expect four times the account request count and
additional proof work. Uncovered state requests are refused, so storage,
code, contract calls and gas estimates can fail. Block and receipt requests
do not receive cover. Peers can still recognize known account hashes, identify
a funded account among empty decoys or correlate timing. These modes cannot
guarantee anonymity or hide on-chain activity.

## Account lookup

On the 0.3 development branch, paste a public address into the dashboard
to check a balance and nonce together. The result includes the exact block
number and hash, so you can tell which state the node checked. A developer
can request that same snapshot directly.

```sh
curl -s http://127.0.0.1:8545/ -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"litepulse_getAccount","params":["0x0000000000000000000000000000000000000000","latest"]}'
```

Supply a 20-byte address and the same block selector you would pass to
`eth_getBalance`. The service selects the block once and reads one verified
account. It needs no extra fetch for code or storage. The response includes
`address`, `blockHash`, `blockNumber`, `balance` in wei, `nonce`, `exists`,
`codeHash` and `storageRoot`. Numbers are hexadecimal quantities. The two
commitments are 32-byte hashes when the account exists.

Proved absence returns `exists: false`, zero balance and nonce, and null
commitments. An unavailable or rejected proof returns an error. The result
does not contain the proof nodes. A recent head can change after the read.
For a repeatable follow-up, pass the returned hash as
`{"blockHash":"0x…","requireCanonical":true}` while the block remains in
the local state window.

For a transaction hash, the dashboard calls `eth_getTransactionReceipt`
and reports the execution outcome and gas cost when available. A missing
receipt leaves the outcome unknown. Inclusion alone does not imply finality.
These lookups run only when you request them. The dashboard sends the input
to the same listener that served the page. A peer may observe a request
for missing data. Enter public addresses or transaction hashes only.

## Block reads

- **A block read without full transactions.** `eth_getBlockByNumber` and
  `eth_getBlockByHash` with `false` can try a peer whose slot is already free.
  If the service has yet to hold the body and cannot fetch it, it can return
  the header fields and an empty `uncles`. That response omits
  `transactions`, `size` and `withdrawals`. The Go service answers the same way for a body it
  lacks: its `GetBlockByNumber` fetches a body only for full transactions
  ([eth.go line 514](../../pulselite/internal/rpcapi/eth.go#L514)), and
  `marshalBlock` returns the header's fields for a missing body
  ([marshal.go lines 54 to 59](../../pulselite/internal/rpcapi/marshal.go#L54)).
  With `true`, or when the block's body was evicted, the read waits for the
  body and refuses with `-32000` when it cannot supply it.
- **Block numbers.** The service keeps the latest `--headers.window` headers
  (8,192 by default). A number above the head, or below those headers,
  answers null. When the head jumps ahead, its header exchange also requests
  the skipped headers, up to the header batch limit. An empty or short reply
  falls back to fetching the new head alone. Background backfill handles the
  remaining gap. A number inside the window that is not linked to the head yet is refused with `-32000`
  `block not linked to the head yet: older headers are still being fetched`,
  because a block may exist there. The same refusal applies to every method
  that takes a block number (blocks, transaction and uncle counts, a
  transaction by block and index, receipts, logs, state reads and calls). A
  block named by its hash answers if the service holds its header, linked or
  not, and an unknown hash answers null.
- **Transactions by hash.** `eth_getTransactionByHash` and
  `eth_getTransactionReceipt` search the bodies the service holds from the
  latest `--logs.window` blocks. A transaction not found there answers null,
  as in the Go service, which answers null for a transaction it has not
  indexed from a body it holds
  ([eth.go lines 627 to 630](../../pulselite/internal/rpcapi/eth.go#L627)).
  It is found once its block is linked and its body fetched. If a body was
  evicted and the transaction could be in it, a lookup that finds no match
  refuses with `recent block data is not held`.
- **Uncle counts.** `eth_getUncleCountByBlockNumber` and
  `eth_getUncleCountByBlockHash` answer `0x0` for a block the service holds,
  since a proof-of-stake block has no uncles (EIP-3675). They follow the
  rules above: null above the head, below the window or for an unknown
  hash, and the refusal for a number not linked yet.
- **Differences from the Go service.**
  - The Go service answers `0x0` for the uncle count of any block number or
    hash, including a block that does not exist
    ([eth.go lines 594 to 609](../../pulselite/internal/rpcapi/eth.go#L594)).
  - The Go service answers null for a number it has not linked to the head
    ([chain.go lines 189 to 196](../../pulselite/internal/chain/chain.go#L189)),
    where LitePulse refuses as above.

## Transaction submission

`eth_sendRawTransaction` takes one `0x`-prefixed transaction. The service
checks it in the order below and returns the first refusal; every refusal
except the first is application error `-32000`. A transaction that fails a
check is never sent. If every check passes, the service writes one ETH
`Transactions` message to open peer sessions, fastest first, and stops after
eight complete writes, the Go service's cap
([`BroadcastTx`](../../pulselite/internal/p2pnet/node.go#L1288)). One complete
write is a success, and the reply is the transaction hash, as the Go service
returns it. Admission and relay share the 25-second chain RPC budget.

| Order | Refusal | Message |
| --- | --- | --- |
| 1 | Parameters are not one `0x` byte string (`-32602`) | `expected one 0x-prefixed transaction byte string` |
| 2 | Memory for the decoded bytes cannot be reserved | `transaction input allocation failed` |
| 3 | The bytes are not one canonical transaction | the decoder's reason |
| 4 | A protected transaction names another chain | `invalid chain id N (want 369)` |
| 5 | No usable verified head | the head's reason, such as `no head yet: waiting for the consensus client` |
| 6 | The signature does not recover a sender | the signature's reason |
| 7 | The head has no authenticated state root | `verified state root unavailable` |
| 8 | The state reader is missing (only in library use: without `--beacon`, the program refuses at row 5) | `verified state reader unavailable` |
| 9 | The sender's account cannot be read and verified | `verified sender state unavailable: ...` |
| 10 | The verified account is for another root | `verified sender state is for a different root` |
| 11 | The nonce is below the account's nonce | `nonce too low: next nonce N, tx nonce M` |
| 12 | The maximum cost exceeds the balance | `insufficient funds for gas * price + value: balance B, tx cost C` |
| 13 | Relay is off (`--no-transaction-relay`) | `transaction propagation not available` |
| 14 | No peer session is open | `no p2p peers to broadcast to` |
| 15 | Every open session is serving another exchange | `every p2p peer is busy; transaction not sent` |
| 16 | Every write failed; those sessions are retired | `transaction write failed on every p2p peer` |
| 17 | The budget ended before a complete write | `transaction broadcast deadline elapsed` |
| 18 | The service is shutting down | `peer pool closed` |
| 19 | The peer pool's state cannot be read | `peer pool state unavailable` |
| 20 | The transaction does not fit one ETH message | `transaction does not fit one ETH message: ...` |

Rows 14 to 20 describe one broadcast that completed no write. A stop in rows
17 to 20 is reported when one ended it; otherwise a failed write is reported
before a busy session, and a busy session before no session. Rows 4, 5, 11
and 12 use the Go service's messages, and rows 13 and 14 its wording. Rows 7
to 10 are stricter than the Go service: when its state read fails, it skips
the nonce and balance checks and sends the transaction. The chain ID in row 4
is the selected network's.

## Readiness and failure behavior

`GET /ready` returns 200 when all checks pass and 503 otherwise. Its JSON fields
are `ready`, `state`, `summary`, `nextAction`, and `checks`. Each check has an `id`, `label`,
`ok` boolean, `state` and `detail`. Individual states are `ok`, `pending`,
and `fail`. `nextAction` names the earliest blocking stage and a next step.
The dashboard displays it beside readiness.

| Check | Passing condition |
| --- | --- |
| `consensus` | Beacon is reachable, reports it is synced, and is at most two slots behind. |
| `head` | The checked execution head is at most 90 seconds old and at most three blocks behind the observed network head. |
| `peers` | At least one proof-admitted serving session is available. |
| `state` | The latest state check succeeded on the current canonical chain and is within six blocks and the configured state window. |

The state check is the WPLS probe, or a caller's state read (a balance, nonce,
code or storage read, or a call) that a peer answered and that verified, at a
block within those limits, whichever finished later. A read served from the
cache alone does not count, and a failed read changes nothing. A probe that
finds every serving peer answering another request records nothing: the last
result stands until it is six blocks old, so readiness holds while callers'
reads keep verifying. A peer that cannot answer ends its session, and the next
probe records the failure. The probe does not ask while a check at the
current head succeeded less than one head poll interval (10 seconds) ago,
whether that check was its own read or a caller's.

The head limits match [Go readiness](../../pulselite/internal/status/status.go#L34).
Latest and pending RPC reads check freshness against the timestamp of the
pinned head. The age boundary also applies after a slow exchange finishes.
Age is read from the later of the wall clock and the moment the head was
accepted plus the monotonic time since, so a wall clock stepped back does not
make a held head look new; a clock that runs ahead makes `latest` refuse until
it is corrected.

An idle TCP disconnect is checked within one operations cycle and the next
idle pass. The four-second idle, Beacon and proof budgets and the five-second
polling interval give 21 seconds, plus scheduling time. A serving socket
that goes silent is checked by request deadlines and the periodic state probe.

| Fault | Service behavior | Check |
| --- | --- | --- |
| All serving peers disappear | The readiness peer check clears when terminal sessions retire. A fresh request without a serving peer returns application error `-32000`. The peer manager retries or replaces lost peers without a restart. | Loopback timeout and return fixture |
| Beacon becomes unreachable | The consensus check reports the outage after a failed poll. The head check ages out at 90 seconds, and a stale `latest` returns `-32000`. Polling continues until Beacon recovers. | Loopback Beacon relay |
| Every serving peer is answering other requests | A caller's read (state, a block with its transactions, a transaction in a block, receipts, logs, a call's state, a transaction's sender check) waits for a peer to finish while more than one peer reply timeout (4 seconds for blocks, receipts, account and storage proofs, 5 seconds for code) is left of its 25-second deadline, so an exchange it starts has the peer's full reply time. If none finishes by then, it returns application error `-32000`. Waiting reads take freed peers in the order they arrived. A header-only block read can use an available peer without waiting for a slot. A read of an evicted body uses the caller's wait (see [Block reads](#block-reads)). The head follower takes the first freed peer ahead of waiting reads. A jump can use a bounded range exchange and then a single-header retry. The follower's fetch of older headers, the history prefetch and the state probe give way at once while any read waits. The state check keeps its last result, and callers' reads that verify refresh it, so readiness holds while the peer serves them. | Loopback held SNAP replies |
| Peer stops mid-exchange | The attempt deadline ends the session. An eligible peer can finish the operation, or it returns an application error within the 25-second chain RPC budget. | Loopback SNAP stall |
| Peer returns invalid state | Admission refuses an invalid probe. A later verification failure retires the session and the caller gets a verified retry or an application error. | Loopback changed account proof |
| Process restarts | The verified peer book supplies dial hints for public peers. A fresh proof is required on the new connection. | Peer-book fixtures and startup comparison |
| Wall clock steps back or ahead | A held head is refused once its true age passes 90 seconds if the clock was right when the head was accepted, and once it has been held for 90 seconds in any case. A clock ahead refuses `latest` until it is corrected. | Clock-step unit and seeded tests; loopback clock-step case |
| SIGINT or SIGTERM during a request | Listeners stop accepting new work and active handlers can drain for up to ten seconds. | Runtime tests and loopback SIGTERM |
| Configured disk limit is exceeded | Startup refuses an already-over-limit directory. Runtime charges prospective writes and checks filesystem usage every minute. Actual over-limit usage causes a nonzero exit. | Disk unit tests and loopback cap fixture |

## Status

`GET /api/status` includes all readiness fields. It adds the following fields.
Unavailable observations may be null. `head`, `finalized` and `p2p` are
omitted until they can be reported.

| Field | Meaning |
| --- | --- |
| `version`, `mode`, `validation`, `chainId` | Build version, RPC mode, execution-validation setting, and chain identifier. |
| `networkName`, `currencySymbol` | The wallet settings of the selected network. |
| `uptimeSec`, `networkHead`, `finalized` | Seconds since startup, observed head number and finalized block number. |
| `head`, `recentBlocks` | Checked blocks. Each has `number`, `hash`, Unix `time`, `ageSec`, `txs`, `gasUsed`, `gasLimit` and `baseFeeGwei`. An unknown transaction count is −1. |
| `p2p` | Live `eth` and serving `snap` session counts. |
| `gas` | `baseFeeGwei` and local `gasPriceGwei` observations. |
| `consensus` | Beacon `reachable`, `headSlot`, `syncDistance`, `isSyncing`, `isOptimistic`, `peers`, and optional `error`, `downSec` and `stalledSec`. |
| `stateProbe` | Latest state check (see `/ready`) with `block`, `ok`, `at` in Unix seconds, `latencyMs` and `error`. |
| `historyPrefetch` | Last pass `blockNumber`, `blockHash`, `requests`, `exchanges`, `payloadSent`, `payloadReceived`, `frameSent` and `frameReceived`. Payload and frame amounts are bytes. |
| `historyCoverage` | Scope `headNumber` and `headHash`, `expectedBlocks`, `canonicalHeaders`, `canonicalBodies`, `canonicalReceipts`, and `complete`. |
| `disk` | `execution`, `consensus` (watched directories), `total`, and execution `limit` in bytes. |
| `window` | Retained `headers` and `txs`, configured `logsFrom` and `stateFrom` block floors, and the lowest and highest canonical blocks with a held body (`bodiesFrom`/`bodiesThrough`) or held receipts (`receiptsFrom`/`receiptsThrough`). Bounds are null when coverage is unavailable or no such block is held. Use the held counts in `historyCoverage` to distinguish gaps within the bounds. |
| `rpc` | Public JSON-RPC `requests` and `avgLatencyMs`. A batch counts as one HTTP request. |
| `retainedMemory` | Total `ceilingBytes` and named `stores` with their charged `bytes` and `cap`. |
| `requestTrace` | `dropped` counts records lost since startup. The object is omitted when tracing is off. |

Open `/dashboard` or navigate to the wallet RPC URL in a browser. The
overview shows verified readiness, blockers and the next step, head
freshness, peers by kind, held history bounds and trace drops. The page
reads the same-origin status endpoint. A manual [lookup](#account-lookup)
sends one JSON-RPC POST. The page can pause status updates and offers a
raw-status link when JavaScript is blocked. Wallet setup, recent blocks
and the detailed readiness checks are in separate disclosures. See
[`dashboard.rs`](src/dashboard.rs) and the
[shipped page](assets/dashboard.html).

The service prints the retained-memory ceiling at startup. It is the sum of
the cap for each reported store. A request can retain checked objects after
they leave a live index, and their backing stays charged until it is released.

Header, body and receipt charges include their indexes. The header index
admits an inclusive canonical window and leaves room for the next checked
batch. History prefetch starts at the head and stops when older data cannot
fit. A caller can fetch evicted data again within its deadline.
When required data cannot be supplied, the service refuses the request.
A block that cannot fit its cache can produce a capacity error.

The state, code and call read-set limits may cause subsequent requests to
fetch verified data again. Session and input-buffer charges reserve upper
bounds. Process RSS also includes allocator arenas, thread stacks, mapped
code and active request scratch.

## Refusals

Every way the service refuses a request, by layer. A JSON-RPC error's
`message` gives the particular reason; the [source](src/) has each message
text beside the condition that produces it.

**Connections.** The public listener closes a connection that exceeds its
RPC slots and its status slot. The Engine listener closes a connection
above `--authrpc.max-connections`.

**HTTP**, on both listeners unless noted:

| Status | Body | When |
| --- | --- | --- |
| `400 Bad Request` | `bad request` | The request line or a header is malformed, an HTTP/1.1 request has no `Host`, or `Host`, `Origin`, `Authorization` or a CORS preflight header appears twice. |
| `401 Unauthorized` | `missing token`, `invalid token`, `missing issued-at`, `token is expired`, `stale token`, `future token` or `invalid local clock` | The Engine listener always, and the public listener with `--http.jwtsecret`: the bearer token is absent, badly signed, or its `iat` is more than 60 seconds from the service's clock. |
| `403 Forbidden` | `invalid host specified` | Public listener: the `Host` names a host outside `--http.vhosts` (see [Flags](#flags)). |
| `404 Not Found` | empty | A `GET`, `POST` or `OPTIONS` request to a path that is neither `/` nor one of the operations routes. |
| `405 Method Not Allowed` | `method not allowed` | A method other than `GET`, `HEAD`, `POST` or `OPTIONS`, or `HEAD` outside a status or dashboard route. |
| `408 Request Timeout` | `request timeout` | The header did not arrive within 10 seconds, or the body within 25 seconds after it. |
| `413 Request Entity Too Large` | `content length too large (N>5242880)` | The declared body exceeds 5 MiB. A chunked body that grows past it gets the JSON-RPC parse error below instead. |
| `415 Unsupported Media Type` | `invalid content type, only application/json is supported` | A `POST`, or a `GET` with a body, whose `Content-Type` is not `application/json`, `application/json-rpc` or `application/jsonrequest`. |
| `417 Expectation Failed` | `unsupported expectation` | An `Expect` other than `100-continue`, or one on HTTP/1.0. |
| `431 Request Header Fields Too Large` | `request headers too large` | The header exceeds 1 MiB. |
| `500 Internal Server Error` | `request buffer unavailable` | The service could not allocate the request buffer. |
| `501 Not Implemented` | `unsupported transfer encoding` | A `Transfer-Encoding` other than one `chunked`, or one on HTTP/1.0. |
| `503 Service Unavailable` | `HTTP RPC connection limit` | The only free slot is reserved for status and the request needs an RPC slot. The service refuses it before reading the request body. |
| `503 Service Unavailable` | the readiness JSON | `GET /ready` while a check is not passing (see [Readiness](#readiness-and-failure-behavior)). |

**JSON-RPC errors** on the public listener, and for the `eth_`, `net_` and
`web3_` methods on the Engine listener:

| Code | Message | When |
| --- | --- | --- |
| `-32700` | `parse error` | The body is not JSON. |
| `-32600` | `invalid request`, `empty batch` or `batch too large` | The message is not a JSON-RPC request, a batch is empty, or a batch has more than 100 requests. |
| `-32601` | `the method NAME does not exist/is not available` | The method is not served. |
| `-32602` | `invalid params` and more specific texts | The parameters do not have the method's form. |
| `-32000` | the reason, for example `no head yet: waiting for the consensus client`, `latest verified head is stale`, `no verified serving peers`, `every serving peer is answering another request`, `no eligible idle peer slots`, `recent block data is not held`, `recent block cache byte limit`, `not available in lite node: outside the recent block window`, `block not linked to the head yet: older headers are still being fetched`, `execution reverted` or a transaction refusal such as a low nonce or insufficient funds | The service cannot give a verified answer now, or the request asks for something outside what it keeps, or a submitted transaction fails its checks. |
| `-32002` | `request timed out` | A call or gas estimate ran past its 20-second execution budget. |
| `-32003` | `response too large` | Once a batch's answers exceed 25 MiB, each later request in it gets this error. |
| `3` | `execution reverted` or `execution reverted: REASON`, with the revert data in `data` | A call or gas estimate reverted with data. |

**Engine API errors**, on the Engine listener only:

| Code | Message | When |
| --- | --- | --- |
| `-32602` | `Invalid parameters` or `invalid params` | The parameters do not have the method's form. |
| `-38001` | `Unknown payload` | `engine_getPayloadV1` or `V2`: the service builds no payloads. |
| `-38003` | `Invalid payload attributes` | Withdrawals in V1 attributes, or a beacon root in V2 attributes. |
| `-38004` | `Too large request` | `engine_getPayloadBodiesByRangeV1` asks for more than 1024 bodies. |
| `-38005` | `Unsupported fork` | A V3 method (the service follows Shanghai's rules), or `engine_getPayload` with a payload ID of another version. |

## Request decision trace

Use `--trace-requests PATH` to record one JSON Lines entry per dispatched
JSON-RPC item on the public or Engine listener. A batch has one entry per
dispatched item. Items rejected by HTTP or the JSON-RPC envelope before
dispatch are outside the trace. `LITEPULSE_TRACE_REQUESTS` supplies the path
when the flag is absent, including in the environment of an installed
service. The writer creates a new file with owner-only permissions.
Choose a fresh path outside the watched chain directories for each run.

Each request entry has a service-local request ID, method, optional SHA-256 of the
wire RPC ID and parameters, cache verdict, and ordered events. Pin events
give the checked block number and hash. Local or unresolved requests can
have an empty pin history. Each peer scan records its eligibility and rank
snapshot, request deadline, reply budget and queue position. Waits record
the release, admission or queue notifications the caller observed. Attempts
give the node ID, start, deadline, duration through verification and outcome.
A successful result is represented by the SHA-256 of its encoded JSON
result, with null identified explicitly. Refusals record a code, a reason
category and a hash of the emitted message. The trace carries no raw caller
IDs, parameters, results, error messages, peer IPs or ports.

The background writer owns the file. Request workers submit complete records
without waiting for it. The queue holds one record per configured RPC or
Engine connection, and each record's event storage is bounded by the HTTP
body byte budget. Excess events, missed notifications, a full queue, file
open or write errors, and exhaustion of the optional file cap drop records.
`/api/status` reports the number as `requestTrace.dropped`. The optional
positive file cap uses the same units as the disk flags. It does not rotate
or replace the file. Instrumentation takes local CPU time. Peer budgets,
verification and response rules use the same clocks and decisions with
the trace enabled or disabled.

For a service with a consensus source, the first line gives the effective
dial mode and exposure ceilings. Dial batches in the trace share the
service entry clock with the request records. The opt-in conformance
recovery control uses an operator signal to retire serving peers once,
after earlier dials drain. The service records the retirement time and
continues using the configured dial policy.

The conformance artifact includes `request-trace.jsonl`. Run
`python3.12 -B bench/request_trace.py FILE --require-records` from the
repository root to check record completeness. The workflow also joins the
paired driver's candidate replies by RPC ID. The trace captures decisions
and observations from the path actually taken. Comparing another policy
also requires outcomes for the actions that policy would take.

For a dedicated conformance run, select **Record a verified shadow attempt
for peer-order measurement** in the workflow. The equivalent service
switch is `--measure-peer-order`, which requires request tracing and a
consensus source. The switch defaults to off and is for measurement
only. Leave it off during regular service. For an uncached
balance or nonce read with at least two eligible SNAP peers, the recorder
can ask rank 1 for the same pinned account after the primary response is
determined. A separate session and node identity run the same account
verifier and quantity encoder. The worker has no access to the service's
peer scores, cache, or response. Network measurements can still affect
shared CPU and peer resources.

One worker with no queue admits at most one extra attempt per request and
one in flight for the whole process. A busy worker skips the attempt. The
measurement uses the earlier of the original request deadline and the
existing slot hold limit, with the existing SNAP range reply timeout.
An idle measurement session can be reused until its last slot deadline.
The worker uses the existing peer redial interval to limit extra dials.
Each shadow line links the parent request ID and pin to a node ID, measures
setup and verification, and records its outcome and any verified answer
fingerprint. The conformance reader checks that the line belongs to the
second-ranked peer in the parent's first offered SNAP scan.


## Metrics and response telemetry

`GET /metrics` serves Prometheus text on the public listener. It samples
`pulselite_head_block`, `pulselite_disk_bytes` with an `execution`,
`watched` or `total` component, and `pulselite_p2p_peers` and
`pulselite_p2p_snap_peers`.

It also samples `pulselite_rpc_http_requests_total` and the
`pulselite_rpc_http_seconds` sum and count. Fields without a current
observation have no sample. Other Go-compatible metric families expose
HELP and TYPE metadata only. Among them, `pulselite_cache_bytes` measures the
Go service's two-generation cache, which this service does not have. This
service's memory charges and caps are in `/api/status` under
`retainedMemory`, one entry per store. The full list comes from
[`status.rs`](src/status.rs).

Public responses pinned to one block include its hash and number in the
`x-litepulse-state-block-*` headers. State and call responses also expose
SNAP exchanges and data volume. A build with Cargo feature
`alloc-profile` includes JSON, dispatch and telemetry allocation counts.

The dashboard is served at `/dashboard` and to HTML clients at `/`. It reads
`/api/status` and sends manual account and receipt queries to the same listener. The
[wallet workload guide](../../bench/WORKLOAD.md) covers pinned comparisons.

## Loopback fault check

[RELIABILITY.md](RELIABILITY.md) states the service's reliability promises,
lists every fault check with its evidence, and also covers the Beacon, host
and caller fault scripts.

Build the Rust binary and the Go fixture with the checkout's toolchains.
Use a writable temporary directory for the fixture binary and test data.

```sh
cargo build --locked -p litepulse
(cd pulselite && go build -mod=vendor -o "$TMPDIR/litepulse-fixture" \
  ../crates/litepulse/tests/fixtures/peer.go)
python3 -B crates/litepulse/tests/loopback_faults.py --service target/debug/litepulse \
  --peer "$TMPDIR/litepulse-fixture" --tmpdir "$TMPDIR"
```

The relay case signs two transactions with the fixture key. With
`--no-transaction-relay` both are refused and nothing reaches the fixture.
With relay on, an unfunded transaction is refused, and a zero-cost one
returns its hash; the fixture records exactly one `Transactions` message,
with the submitted bytes.

The busy-peer case holds every `snap` reply for half the request timeout while
reads of absent accounts keep the only peer answering. Readiness must stay
true for two state-probe periods, at least one read must be served, and every
other read must be refused as in use. Readiness must then clear once the peer
stops.
