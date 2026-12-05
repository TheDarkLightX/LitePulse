# LitePulse for Rust

LitePulse is a PulseChain light JSON-RPC client. Give it a trusted Beacon
REST endpoint and a writable working directory. It discovers execution peers
and verifies state before serving a wallet.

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
Beacon nomination. It checks each older header against its checked child's
parent hash. A proof for a state query must match the checked header's state
root. A storage proof must also match the account's checked storage root.

LitePulse verifies code against the code hash in the checked account. It
verifies transactions, withdrawals, and receipts against the commitments in
checked headers. Contract calls and gas estimates execute locally using
verified reads.

LitePulse validates the signature, chain ID, nonce, and maximum cost of a
submitted transaction against verified state, then sends it to peers; see
[Transaction submission](#transaction-submission). RPC-mode Engine payloads
remain optimistic.

## Flags

`litepulse --help` prints the same defaults. Byte and connection limits accept
positive values. The port in a listen address can be zero to let the OS
choose a free port.

| Flag | Unit | Default | Reason |
| --- | --- | --- | --- |
| `--help, -h` | switch | `off` | Print this reference and exit. |
| `--network` | name | `pulsechain` | Follow PulseChain mainnet (chain ID 369) or pulsechain-testnet-v4 (chain ID 943). |
| `--listen` | IP:port | `127.0.0.1:8545` | Use the Go wallet port on loopback. |
| `--http.max-connections` | connections | `4` | The measured wallet profile admits a driver, a readiness poll, a control call and a sampler. |
| `--http.vhosts` | names | `localhost` | Serve these Host names, as geth does by default, so a DNS-rebinding page cannot reach the service. IP addresses are always served; `*` serves every name. |
| `--http.corsdomain` | origins | `empty` | Send no CORS headers, so a web page cannot read the answers; `*` admits every origin. |
| `--http.jwtsecret` | file path | `unset` | Require an HS256 bearer token on every request; a nonloopback listen address needs one. |
| `--http.unauthenticated` | switch | `off` | Serve a nonloopback listen address without a token, only behind a port published on loopback. |
| `--beacon` | HTTP URL | `unset` | Select the trusted consensus endpoint. Unset runs without chain data. |
| `--beacon.max-response-bytes` | bytes | `5242880` | Use the measured Beacon input profile. |
| `--peers` | file path | `unset` | Try an operator-supplied roster before network candidates. |
| `--no-discovery` | switch | `off` | Discover PulseChain peers by default. |
| `--no-transaction-relay` | switch | `off` | Send checked transactions to peers by default, as the Go service does. Measurement runs turn relay off. |
| `--datadir` | directory path | `litepulse-data` | Keep node identity and remembered peers in a writable local directory. |
| `--headers.window` | blocks | `8192` | Match the Go header window. |
| `--logs.window` | blocks | `1024` | Match the Go body and receipt window. |
| `--blocks.window` | blocks | `128` | Match the Go reorganization window. |
| `--state.window` | blocks | `120` | Match the Go state availability window. |
| `--headers.cache-bytes` | bytes | `16777216` | Use the measured full-window header and index allowance. |
| `--history.body-cache-bytes` | bytes | `67108864` | Use the measured full-window checked-body allowance. |
| `--history.receipt-cache-bytes` | bytes | `67108864` | Round observed full-window packed receipt backing up to the next binary power of two. |
| `--state.cache-entries` | entries | `15540` | Use the measured state arena profile. |
| `--state.cache-bytes` | bytes | `16777216` | Use the measured state arena and index allowance. |
| `--state.code-cache-bytes` | bytes | `1032192` | Use the measured bytecode allowance. |
| `--exec.read-set-bytes` | bytes | `995456` | Use the measured allowance for completed call read sets. |
| `--disk.limit` | bytes | `3221225472` | Match the Go RPC data directory allowance. |
| `--disk.total-limit` | bytes | `8000000000` | Match the Go RPC combined disk allowance. |
| `--disk.watch` | directory paths | `empty` | Monitor only the execution data directory by default. |
| `--authrpc.listen` | IP:port | `unset` | The authenticated Engine listener is opt-in. |
| `--authrpc.jwtsecret` | file path | `unset` | An enabled Engine listener requires a shared JWT secret. |
| `--authrpc.max-connections` | connections | `4` | Reserve independent slots using the measured HTTP connection profile. |

The Go RPC port, four block windows, and two disk limits come from
[`pulselite/internal/config/config.go`](../../pulselite/internal/config/config.go#L97).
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
service refuses to start with one unless `--http.jwtsecret` is set. The
container image listens on all of its own interfaces and passes
`--http.unauthenticated`; publish its port on loopback only, as
[`docker-compose.litepulse.yml`](../../deploy/docker-compose.litepulse.yml)
does. Wallets cannot send a token. To use a wallet on another machine, keep
LitePulse on loopback and forward the port over SSH
(`ssh -N -L 8545:127.0.0.1:8545 HOST`).

The measured wallet profile sizes the HTTP connection registry. Engine
connections use a separate registry. For the Engine API, set both
`--authrpc.listen` and `--authrpc.jwtsecret`. The JWT secret file contains a
32-byte hexadecimal JWT key shared with the consensus client. Engine requests
require an HS256 bearer token.

A peer file contains one numeric enode URL per line. Use `--no-discovery`
with `--peers` to confine all connections to that file. With discovery on,
configured peers come first, followed by remembered hints and discovery.

`LITEPULSE_PEER_POLICY` can select `signed`, `fork`, or `adaptive`.
`LITEPULSE_DIAL_JOURNAL` can name an existing shared attempt journal. The first
line of a journal is a positive decimal limit padded to 20 digits. Each `+`
after the newline reserves an attempt before the socket is opened.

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
[static fork filter](../../pulselite/internal/p2pnet/node.go#L288).
Session Status is checked again against the active head.
The default adaptive policy reduces the number of new attempts when a peer is
held. Set `LITEPULSE_PEER_POLICY=signed` to retain the fixed fan-out.

At most 16 outbound attempts can be in flight. The service also permits at most
16 launches per rolling 35-second interval. The Go settings behind these bounds
are the default 50 peer capacity, the outbound ratio of three, and the
[dial history and inbound throttle](../../pulselite/vendor/github.com/ethereum/go-ethereum/p2p/server.go#L45).

A discovery pass caps its identities and queries at the Go discovery table's
bucket capacity. It uses the Go refresh interval as its deadline. The manager
pauses discovery when it holds enough serving peers. The peer book keeps the
most recent 16 admissions and ignores entries older than the Go discovery seed
age. It writes the book to `p2p/verified-peers.txt` under the data directory.
The old `p2p/good-peers.txt` is also read as a list of hints with discovery on.
[Go table limits](../../pulselite/vendor/github.com/ethereum/go-ethereum/p2p/discover/table.go#L42) · [Go peer book](../../pulselite/internal/p2pnet/goodpeers.go)

## Block reads

- **A block read without full transactions.** `eth_getBlockByNumber` and
  `eth_getBlockByHash` with `false` wait for no peer. When the service holds
  no body for the block and no peer can send it within the request, the answer
  has the header's fields and an empty `uncles`, without `transactions`,
  `size` and `withdrawals`. The Go service answers the same way for a body it
  lacks: its `GetBlockByNumber` fetches a body only for full transactions
  ([eth.go line 514](../../pulselite/internal/rpcapi/eth.go#L514)), and
  `marshalBlock` returns the header's fields for a missing body
  ([marshal.go lines 54 to 59](../../pulselite/internal/rpcapi/marshal.go#L54)).
  With `true`, the read waits for the body and refuses with `-32000` when no
  peer sends it.
- **Block numbers.** The service keeps the latest `--headers.window` headers
  (8,192 by default). A number above the head, or below those headers,
  answers null. At a start or after
  the head jumps ahead, the head is linked to the headers below it only once
  the follower has fetched the headers between. Until then, a number inside
  the window that is not linked to the head yet is refused with `-32000`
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
  It is found once its block is linked and its body fetched.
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
| 2 | The bytes are not one canonical transaction | the decoder's reason |
| 3 | A protected transaction names another chain | `invalid chain id N (want 369)` |
| 4 | No usable verified head | the head's reason, such as `no head yet: waiting for the consensus client` |
| 5 | The signature does not recover a sender | the signature's reason |
| 6 | The head has no authenticated state root | `verified state root unavailable` |
| 7 | The service runs without chain data | `verified state reader unavailable` |
| 8 | The sender's account cannot be read and verified | `verified sender state unavailable: ...` |
| 9 | The verified account is for another root | `verified sender state is for a different root` |
| 10 | The nonce is below the account's nonce | `nonce too low: next nonce N, tx nonce M` |
| 11 | The maximum cost exceeds the balance | `insufficient funds for gas * price + value: balance B, tx cost C` |
| 12 | Relay is off (`--no-transaction-relay`) | `transaction propagation not available` |
| 13 | No peer session is open | `no p2p peers to broadcast to` |
| 14 | Every open session is serving another exchange | `every p2p peer is busy; transaction not sent` |
| 15 | Every write failed; those sessions are retired | `transaction write failed on every p2p peer` |
| 16 | The budget ended before a complete write | `transaction broadcast deadline elapsed` |
| 17 | The service is shutting down | `peer pool closed` |
| 18 | The peer pool's state cannot be read | `peer pool state unavailable` |
| 19 | The transaction does not fit one ETH message | `transaction does not fit one ETH message: ...` |

Rows 13 to 19 describe one broadcast that completed no write. A stop in rows
16 to 19 is reported when one ended it; otherwise a failed write is reported
before a busy session, and a busy session before no session. Rows 1 to 11
follow the Go service's checks and messages; rows 12 and 13 use its wording.
The chain ID in row 3 is the selected network's.

## Readiness and failure behavior

`GET /ready` returns 200 when all checks pass and 503 otherwise. Its JSON fields
are `ready`, `state`, `summary`, and `checks`. Each check has an `id`, `label`,
`ok` boolean, `state` and `detail`. Individual states are `ok`, `pending`,
and `fail`.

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
| Every serving peer is answering other requests | A caller's read (state, a block with its transactions, a transaction in a block, receipts, logs, a call's state, a transaction's sender check) waits for a peer to finish while more than one peer reply timeout (4 seconds for blocks, receipts, account and storage proofs, 5 seconds for code) is left of its 25-second deadline, so an exchange it starts has the peer's full reply time. If none finishes by then, it returns application error `-32000`. Waiting reads take freed peers in the order they arrived. A block read without full transactions does not wait: when no peer can send the body now, it answers with the header only, as the Go service does for a body it lacks (see [Block reads](#block-reads)). The head follower's fetch of a new head's header waits too, ahead of every waiting read: it takes the first peer freed, so it waits for one exchange in progress at most, then takes its own 4-second header exchange. The follower's fetch of older headers, the history prefetch and the state probe give way at once while any read waits. The state check keeps its last result, and callers' reads that verify refresh it, so readiness holds while the peer serves them. | Loopback held SNAP replies |
| Peer stops mid-exchange | The attempt deadline ends the session. An eligible peer can finish the operation, or it returns an application error within the 25-second chain RPC budget. | Loopback SNAP stall |
| Peer returns invalid state | Admission refuses an invalid probe. A later verification failure retires the session and the caller gets a verified retry or an application error. | Loopback changed account proof |
| Process restarts | The verified peer book supplies dial hints for public peers. A fresh proof is required on the new connection. | Peer-book fixtures and startup comparison |
| Wall clock steps back or ahead | A held head is refused once its true age passes 90 seconds if the clock was right when the head was accepted, and once it has been held for 90 seconds in any case. A clock ahead refuses `latest` until it is corrected. | Clock-step unit and seeded tests; loopback clock-step case |
| SIGINT or SIGTERM during a request | Listeners stop accepting new work and active handlers can drain for up to ten seconds. | Runtime tests and loopback SIGTERM |
| Configured disk limit is exceeded | Startup refuses an already-over-limit directory. Runtime charges prospective writes and checks filesystem usage every minute. Actual over-limit usage causes a nonzero exit. | Disk unit tests and loopback cap fixture |

## Status

`GET /api/status` includes all readiness fields. It adds the following fields.
Unavailable observations may be null. Head, finalized, and peer objects are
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
| `stateProbe` | The latest state check (see `/ready`): its `block`, `ok`, `at` in Unix seconds, `latencyMs` and `error`. |
| `cache` | Verified cache `bytes` and `cap`. |
| `historyPrefetch` | Last pass `blockNumber`, `blockHash`, `requests`, `exchanges`, `payloadSent`, `payloadReceived`, `frameSent` and `frameReceived`. Payload and frame amounts are bytes. |
| `historyCoverage` | Scope `headNumber` and `headHash`, `expectedBlocks`, `canonicalHeaders`, `canonicalBodies`, `canonicalReceipts`, and `complete`. |
| `disk` | `execution`, `consensus` (watched directories), `total`, and execution `limit` in bytes. |
| `window` | Retained `headers`, `txs`, and earliest `logsFrom` and `stateFrom` block numbers. |
| `verified` | Reserved fields `proofs`, `proofsFailed`, `headers`, `receipts`, `codes`, and `cacheHitRatio` currently report null. |
| `rpc` | Public JSON-RPC `requests` and `avgLatencyMs`. A batch counts as one HTTP request. |
| `retainedMemory` | Total `ceilingBytes` and named `stores` with their charged `bytes` and `cap`. |

The service prints the retained-memory ceiling at startup. It is the sum of
the cap for each reported store. A request can retain checked objects after
they leave a live index, and their backing stays charged until it is released.

Header, body and receipt charges include their indexes. The header index
admits an inclusive canonical window and leaves room for the next checked
batch. If checked history exceeds its byte allowance, a request can receive
a capacity error even inside its block window.

The state, code and call read-set limits may cause subsequent requests to
fetch verified data again. Session and input-buffer charges reserve upper
bounds. Process RSS also includes allocator arenas, thread stacks, mapped
code and active request scratch.

## Refusals

Every way the service refuses a request, by layer. A JSON-RPC error's
`message` gives the particular reason; the [source](src/) has each message
text beside the condition that produces it.

**Connections.** A connection beyond `--http.max-connections` (or
`--authrpc.max-connections`) is accepted and closed at once, with no answer.

**HTTP**, on both listeners unless noted:

| Status | Body | When |
| --- | --- | --- |
| `400 Bad Request` | `bad request` | The request line or a header is malformed, an HTTP/1.1 request has no `Host`, or `Host`, `Origin`, `Authorization` or a CORS preflight header appears twice. |
| `401 Unauthorized` | `missing token`, `invalid token`, `missing issued-at`, `token is expired`, `stale token`, `future token` or `invalid local clock` | The Engine listener always, and the public listener with `--http.jwtsecret`: the bearer token is absent, badly signed, or its `iat` is more than 60 seconds from the service's clock. |
| `403 Forbidden` | `invalid host specified` | Public listener: the `Host` names a host outside `--http.vhosts` (see [Flags](#flags)). |
| `404 Not Found` | empty | A `GET`, `POST` or `OPTIONS` request to a path that is neither `/` nor one of the operations routes. |
| `405 Method Not Allowed` | `method not allowed` | A method other than `GET`, `HEAD`, `POST` or `OPTIONS`, or `HEAD` outside `/ready`, `/api/status`, `/metrics` and `/dashboard`. |
| `408 Request Timeout` | `request timeout` | The header did not arrive within 10 seconds, or the body within 25 seconds after it. |
| `413 Request Entity Too Large` | `content length too large (N>5242880)` | The declared body exceeds 5 MiB. A chunked body that grows past it gets the JSON-RPC parse error below instead. |
| `415 Unsupported Media Type` | `invalid content type, only application/json is supported` | A `POST`, or a `GET` with a body, whose `Content-Type` is not `application/json`, `application/json-rpc` or `application/jsonrequest`. |
| `417 Expectation Failed` | `unsupported expectation` | An `Expect` other than `100-continue`, or one on HTTP/1.0. |
| `431 Request Header Fields Too Large` | `request headers too large` | The header exceeds 1 MiB. |
| `500 Internal Server Error` | `request buffer unavailable` | The service could not allocate the request buffer. |
| `501 Not Implemented` | `unsupported transfer encoding` | A `Transfer-Encoding` other than one `chunked`, or one on HTTP/1.0. |
| `503 Service Unavailable` | the readiness JSON | `GET /ready` while a check is not passing (see [Readiness](#readiness-and-failure-behavior)). |

**JSON-RPC errors** on the public listener, and for the `eth_`, `net_` and
`web3_` methods on the Engine listener:

| Code | Message | When |
| --- | --- | --- |
| `-32700` | `parse error` | The body is not JSON. |
| `-32600` | `invalid request`, `empty batch` or `batch too large` | The message is not a JSON-RPC request, a batch is empty, or a batch has more than 100 requests. |
| `-32601` | `the method NAME does not exist/is not available` | The method is not served. |
| `-32602` | `invalid params` and more specific texts | The parameters do not have the method's form. |
| `-32000` | the reason, for example `no head yet: waiting for the consensus client`, `latest verified head is stale`, `no verified serving peers`, `every serving peer is answering another request`, `no eligible idle peer slots`, `not available in lite node: outside the recent block window`, `block not linked to the head yet: older headers are still being fetched`, `execution reverted` or a transaction refusal such as a low nonce or insufficient funds | The service cannot give a verified answer now, or the request asks for something outside what it keeps, or a submitted transaction fails its checks. |
| `-32002` | `request timed out` | A call or gas estimate ran past its 20-second execution budget. |
| `-32003` | `response too large` | Once a batch's answers exceed 25 MiB, each later request in it gets this error. |
| `3` | `execution reverted` or `execution reverted: REASON`, with the revert data in `data` | A call or gas estimate reverted with data. |

**Engine API errors**, on the Engine listener only:

| Code | Message | When |
| --- | --- | --- |
| `-32602` | `Invalid parameters` or `invalid params` | The parameters do not have the method's form. |
| `-38001` | `Unknown payload` | `engine_getPayloadV1` or `V2`: the service builds no payloads. |
| `-38003` | `Invalid payload attributes` | Withdrawals in V1 attributes, or a beacon root in V2 attributes. |
| `-38004` | `Too large request` | `engine_getPayloadBodiesByRangeV1` asks for too many bodies. |
| `-38005` | `Unsupported fork` | A V3 method (the service follows Shanghai's rules), or `engine_getPayload` with a payload ID of another version. |

## Metrics and response telemetry

`GET /metrics` serves Prometheus text on the public listener. It samples
`pulselite_head_block`, `pulselite_cache_bytes`, `pulselite_disk_bytes`
with an `execution`, `watched` or `total` component, and
`pulselite_p2p_peers` and `pulselite_p2p_snap_peers`.

It also samples `pulselite_rpc_http_requests_total` and the
`pulselite_rpc_http_seconds` sum and count. Fields without a current
observation have no sample. Other Go-compatible metric families expose
HELP and TYPE metadata. The full list comes from
[`status.rs`](src/status.rs).

Public responses pinned to one block include its hash and number in the
`x-litepulse-state-block-*` headers. State and call responses also expose
SNAP exchanges and data volume. A build with Cargo feature
`alloc-profile` includes JSON, dispatch and telemetry allocation counts.

The dashboard is served at `/dashboard` and to HTML clients at `/`. It reads
`/api/status` from the same listener. The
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
