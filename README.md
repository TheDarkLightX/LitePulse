<img src="site/litepulse-icon.svg" alt="" width="72" height="72">

# LitePulse

LitePulse is a light JSON-RPC client for PulseChain: your own endpoint for wallets, dapps and scripts, without a
full node and without a third-party RPC provider. It keeps no full copy of the chain's state. It fetches the
accounts, storage slots and contract code a request touches from ordinary PulseChain peers, and serves a value
only after checking it against a state root named by an unmodified consensus client.

LitePulse is an independent open-source project affiliated with the PulseChain community, licensed under
Apache-2.0.

Website: [thedarklightx.github.io/LitePulse](https://thedarklightx.github.io/LitePulse/).

## Credit

LitePulse started as a fork of [PulseChain Lite RPC](https://gitlab.com/DevJuyoung/pulsechain-lite-rpc) by
DevJuyoung, taken at commit `ea16eb2`. The Go service in `pulselite/`, its Compose stack, scripts and proxy in
`deploy/` and the second half of this document are their work. So is the idea everything here builds on: a private
RPC that trusts only a consensus client and verifies whatever peers send. Thank you, DevJuyoung.

From that commit on, the two projects are developed separately. Questions, issues and requests about LitePulse
belong in this repository, not upstream.

## Status (December 2026)

**Experimental. Not independently security-audited. Provided "as is", without warranty of any kind (see
[LICENSE.txt](LICENSE.txt)). You are responsible for how you use it and for any transaction you send through
it.**

**Before leaving a node running**, read [Disk space and writes](#disk-space-and-writes-rpc-mode).
Lighthouse can generate substantial disk writes even with a small database.
The startup choices and storage stop described here apply to builds from this
source tree. Existing installations keep their previous behaviour until upgraded.

Two things live in this repository:

1. **The Go service in `pulselite/` works today.** It is upstream's service at `ea16eb2`, with updated
   dependencies, additional tests, and an optional tracing and fixed-peer measurement profile. To run it, see
   [The Go service](#the-go-service-pulsechain-lite-rpc) below.
2. **LitePulse 0.2.0 is the Rust service in `crates/`.** See the [changelog](CHANGELOG.md#020).
   In a comparison on 4 December 2026, an earlier Rust build answered 10 of 23 request types faster
   than the Go service, up to 12×, with identical comparable answers. See [Speed](#speed).
   The Rust service follows the head named by the consensus client, finds and checks its own peers, and answers
   from data it has checked: balances, nonces, storage, code, contract calls and gas estimates at recent
   blocks, and block, transaction, receipt, log and fee queries. It checks a transaction you submit against the
   sender's verified account and then sends it to its peers, as the Go service does
   (`--no-transaction-relay` turns sending off). The [service reference](crates/litepulse/README.md) lists
   its methods, flags, startup refusals and status fields. The [quick start](crates/litepulse/QUICKSTART.md)
   covers installation and the verified-read wait. The dashboard puts readiness, blockers, next steps,
   peer counts, held history and trace drops in the overview.

   In the **0.3 development build**, you can also [look up an address or transaction](crates/litepulse/README.md#account-lookup)
   directly in the dashboard. Check a balance and nonce at the same block or see the outcome and gas cost of a recent transaction.

The Rust service can write a local [request decision trace](crates/litepulse/README.md#request-decision-trace)
with `--trace-requests PATH`. The optional `--measure-peer-order` switch adds isolated second-peer
observations for conformance. It requires tracing and a Beacon source and defaults to off.
The [reliability reference](crates/litepulse/RELIABILITY.md#checked-rust-decisions) explains which
shipped Rust decision cores Verus checks, their trusted boundaries and how to rerun them.

| Crate | What it is |
|---|---|
| [`litepulse-verify`](crates/litepulse-verify) | The verification kernel: RLP, hex-prefix paths, Merkle-Patricia proofs, accounts, storage, code, headers and body commitments. Safe Rust and `no_std`, with shared checked Rust decision cores. A value checked against a trusted root is carried in a type that code outside the crate cannot construct. |
| [`litepulse`](crates/litepulse) | The service. It follows the head through the consensus client's Beacon REST interface, checks headers, block bodies and receipts against it, and serves JSON-RPC over HTTP, with readiness, status and metrics endpoints. Balances, storage, code, calls and gas estimates are answered from state the kernel has checked. |
| [`litepulse-proof-core`](crates/litepulse-proof-core) | The shipped Rust decisions checked by Verus and compiled into the service and verification kernel. |
| [`litepulse-peers`](crates/litepulse-peers) | Finds and keeps peers that serve state: discovery, a pool of dial slots, a probe whose answer the kernel checks, and peers remembered between starts. |
| [`litepulse-wire`](crates/litepulse-wire) | A minimal outbound devp2p client: RLPx, `eth/68` and `eth/69`, `snap/1`, discovery v4 and node records. |
| [`litepulse-bench`](crates/litepulse-bench) and [`bench/`](bench) | The paired benchmark and conformance driver, and the tools that sample and freeze a workload, used to compare two endpoints request by request. |
| [`litepulse-netprobe`](crates/litepulse-netprobe), [`litepulse-exec-probe`](crates/litepulse-exec-probe), [`litepulse-cache-probe`](crates/litepulse-cache-probe), [`litepulse-serve-probe`](crates/litepulse-serve-probe) | Measurement probes behind the design choices: request shapes against live peers, EVM execution compared with the Go implementation, cache layouts, and HTTP serving. |

### Speed

The Rust service answered faster than the Go service in 10 of the 23 request types with data, and at least twice as
fast in 7 of them. All 182 answers that could be compared were identical. This was measured on 4 December 2026 at
commit `b18b238`, with both services on the same CPU core and the same 13 PulseChain mainnet peers. Times are medians:

| Request | Go | Rust | Rust is |
|---|---:|---:|---|
| `eth_feeHistory`, cold | 5.8 ms | 0.49 ms | 12× faster |
| `eth_getLogs`, cold | 4.6 ms | 0.53 ms | 8.7× faster |
| `eth_getBlockByHash`, warm | 29 ms | 3.4 ms | 8.6× faster |
| `eth_getLogs`, warm | 4.0 ms | 0.55 ms | 7.2× faster |
| `eth_getBlockByHash`, cold | 32 ms | 5.3 ms | 6.0× faster |
| `eth_feeHistory`, warm | 3.7 ms | 0.75 ms | 5.0× faster |
| `eth_getTransactionReceipt`, warm | 5.0 ms | 1.0 ms | 4.8× faster |
| `eth_getStorageAt`, first read | 145 ms | 37 ms | 3.9× faster |
| `eth_getBalance` again, right after a new block | 119 ms | 36 ms | 3.3× faster |
| `eth_getStorageAt`, warm | 1.3 ms | 0.59 ms | 2.2× faster |

In the other 13 types, the rule fixed before the runs showed no difference:
- **Six warm reads:** the Rust median was 36% to 52% of the Go median, but eight pairs were too few to show it.
- **A cold receipt query:** no difference shown.
- **Six first reads** (balance, code, nonce, gas estimate and two contract calls) were close. In one, a first
  `eth_getCode`, the Rust median was slower: 81 ms against 72 ms.

Later commits were not re-measured. Since then the Go service has also moved to Go 1.27 and newer modules, including
x/crypto's pure-Go Keccak and the GODEBUG defaults of Go 1.26, and neither service's speed at the current commit was
measured. The full table, the method, the data and the command that reproduces the report are in
[bench/results/2026-12-04](bench/results/2026-12-04/README.md).

## Building and testing the Rust crates

The toolchain is pinned in `rust-toolchain.toml` (Rust 1.97.1).

```bash
cargo test --locked --workspace
```

Tests marked ignored name the separately staged inputs they need, such as Go
fixtures, live-session captures and raw timing data. The
[checked Rust decisions](crates/litepulse/RELIABILITY.md#checked-rust-decisions)
section gives the pinned Verus command separately.

## Repository layout

```
crates/                 the Rust crates listed above
bench/                  workload sampling and freezing, analysis of benchmark rows
pulselite/              the Go service (from upstream); every Go dependency is vendored in vendor/
deploy/                 Compose files, scripts and proxy for the Go service (from upstream), and LitePulse's
                        installer, systemd unit, Dockerfile, Compose overlay and their check scripts
pulsechain-mainnet/     PulseChain mainnet node configuration and notes, as shipped upstream
site/                   the project website, published to GitHub Pages by .github/workflows/pages.yml
third_party/            patched copies of three Rust crates (see each PATCHED.md), used through
                        [patch.crates-io] in Cargo.toml
```

## Licence

Apache-2.0, see [LICENSE.txt](LICENSE.txt). The Go dependencies vendored under `pulselite/vendor/` and the
crates under `third_party/` keep their own licences.

---

# The Go service: PulseChain Lite RPC

The rest of this document describes the Go service. It is upstream's text, kept so that the service can be run
as before; statements in it about testing and measurements are upstream's, from their runs on their machines.
Upstream reports its setup scripts as untested on macOS and Linux.

> **Beta software (upstream's note).** PulseChain Lite RPC has been tested extensively, with
> automated tests, side-by-side comparisons against a full node, and
> multi-hour runs, but it hasn't been independently security-audited. It is
> provided "as is", without warranty of any kind. By running it, you accept
> full responsibility for its use and for any transactions you send through
> it; the authors aren't liable for any loss or damage.

Your own PulseChain JSON-RPC endpoint in a few GB of disk, **without a full
node and without any third-party RPC provider**. Point MetaMask (or any
wallet/dapp/script) at it and it answers balances, contract calls, gas
estimates, receipts and recent logs, and broadcasts your transactions.

It runs next to an **official, unmodified** PulseChain consensus client
(lighthouse-pulse; checkpoint sync, JWT Engine API) and gets all execution
data from the **PulseChain devp2p network**, using the same `eth/68`, `eth/69` and
`snap/1` protocols go-pulse nodes use to sync each other:

* **No full state on disk.** The accounts, storage slots and contract code a
  request touches are fetched from ordinary go-pulse peers and **verified
  with Merkle proofs** against the state root the consensus client delivers
  (go-pulse's own `trie.VerifyProof`/trie code). A peer cannot feed you a
  wrong balance. Verified data is kept in a **bounded cache** (1 GiB by default in RPC mode).
* **No event-log history.** Only a recent block window is kept (headers 8192,
  bodies/receipts/logs ~1024 blocks).
* **Validation is off in this release.** The consensus client follows the
  chain optimistically; block execution for validators exists in the code
  but is disabled (see *Experimental validator modes*).

![PulseChain Lite RPC dashboard](deploy/dashboard.png)

```
 wallets / dapps ──► pulselite JSON-RPC + dashboard :8545
                            │
 lighthouse-pulse ──Engine API + JWT──► pulselite ── head, state roots (trusted: consensus)
 (checkpoint sync)          │
             verified partial state (trie.VerifyProof, hash links)
                            │                                   ▲
             bounded cache + recent block window                │ snap/1: range proofs, trie nodes, code
                                                                │ eth/68, eth/69: headers, bodies,
                                         PulseChain devp2p peers   receipts, tx broadcast
```

## At a glance

PulseChain Lite RPC is a **personal, private RPC** for people who want to
check balances and send transactions through their own node, without the
hundreds of GB a full node needs and without trusting a public RPC provider.
It doesn't store the chain's state. It fetches just the pieces each request
needs from ordinary PulseChain nodes and checks them cryptographically
against the chain's state root, so peers can't feed it false data. It
**isn't a replacement for a full-node RPC** and isn't meant for businesses,
public endpoints or services with many users. It has no archive history,
cold reads are slower than a local full node, and it depends on the
PulseChain peer network being available.

| | |
|---|---|
| **What it is** | A private RPC for one person's wallet and dapp use: balances, contract calls, gas estimates, recent receipts and logs, and sending transactions |
| **What it isn't** | A full node, an archive node, a public or shared RPC, infrastructure for businesses, indexers, explorers or bots, or a validator (validator modes are experimental and off) |
| **What it relies on** | Docker; the official lighthouse-pulse consensus client; PulseChain's checkpoint server (`checkpoint.pulsechain.com`) on initial sync; ordinary go-pulse peers on the PulseChain p2p network for state, blocks and transaction broadcast |
| **Strengths** | ~0.25 GB of chain data at first start, with storage thresholds; no third-party RPC sees your queries or transactions before they're public; every balance and call result is Merkle-proof verified; private by default (only reachable from your computer) |
| **Weaknesses** | State only for the latest ~120 blocks and logs/receipts for ~1,000 blocks (no history, traces or `debug_*`); cold reads take ~150–500 ms instead of a few ms; depends on peers that serve state; trusts consensus (validator signatures plus the checkpoint server) without re-executing blocks; no local mempool or rebroadcast; doesn't protect against sandwiching (transactions go to the public mempool); new, unaudited software |

## Quick start

Requirements: Docker (Docker Desktop on Windows/macOS) with Compose v2,
**~8 GB free disk** (see *Disk space and writes*), 4 GB+ RAM, and the `pulselite/` and `deploy/` folders of
this repository. The image builds from source, using only
`pulselite/vendor/` for Go dependencies; no Go modules are downloaded (see
*Go dependencies*).

**1. Start Docker first.** Open Docker Desktop (Windows/macOS) and wait
until it shows **Engine running**. On Linux, make sure the Docker service is
running (`sudo systemctl start docker`). If Docker Desktop is installed but
not running, the setup scripts try to start it and wait up to 3 minutes;
if that fails, they stop with "Unable to start Docker. Please start Docker
Desktop ... and try again."

**2. Run setup.**

**Windows:** double-click `deploy\setup.cmd` (or run it from a command
prompt). It starts `scripts\setup.ps1` without tripping PowerShell's
"running scripts is disabled" policy, and doesn't change any system setting.
Running `.\scripts\setup.ps1` directly also works if your policy allows it,
and so does `./scripts/setup.sh` in Git Bash.

**Linux/macOS:**

```bash
cd deploy
./scripts/setup.sh
```

If that doesn't work, try adding bash

```bash
cd deploy
bash scripts/setup.sh
```

Setup checks the data location where possible and warns about SSD wear.
Docker Desktop, named volumes and remote engines may hide the physical disk.
The same choice applies to every drive, including unknown devices.

| Choice | Bash | PowerShell | What happens |
|---|---|---|---|
| **manual** (default) | `--manual` | `-Startup Manual` | Leave the configured stack stopped. Start later with `docker compose up -d`. |
| **once** | `--start-once` | `-Startup Once` | Start in the background now, with automatic restart off. |
| **auto** | `--autostart` | `-Startup Auto` | Start now and when Docker restarts unless explicitly stopped. |

With no terminal or a blank or unrecognized answer, setup chooses manual.
This stops a previously running stack. Setup saves the restart policy in
`deploy/.env`. Direct Compose commands do not prompt. Use `docker compose stop`
to stop the stack. When starting, setup waits up to 20 minutes for readiness.

```
Dashboard + RPC: http://127.0.0.1:8545  (open it in a browser)
Waiting for the node to become ready (Ctrl+C to stop waiting; the node keeps running)...
  [21:31:01] Starting: waiting for the consensus client.
READY: serving verified state and accepting transactions.
Wallet settings: RPC URL http://127.0.0.1:8545 | Chain ID 369 | Symbol PLS | Explorer https://scan.pulsechain.com
```

Options: `-Lan` / `--lan` (reachable from phones and other PCs on your
network), `-Proxy` / `--proxy` (single endpoint on :8080 that also exposes
the Beacon API), `-NoWait` / `--no-wait`.

For more peers, open/forward **TCP+UDP 30303** (execution p2p) and
**TCP+UDP 13000** (consensus p2p; with prysm, TCP 13000 and UDP 12000) on
your router. It works without this, with fewer peers.

### Troubleshooting the first start

* If `setup.cmd` or the deploy script gets stuck, close it and run it again. If Docker closes, restart it. If
  Docker problems persist, delete the container and rerun setup for a fresh install. The service can take a
  minute or so to come online, depending on your connection.
* **"Docker is not running" / "Unable to start Docker"**: open Docker
  Desktop, wait for **Engine running** (the first start after a reboot can
  take a minute or two), then run setup again. "Docker is not installed"
  means the `docker` command wasn't found: install Docker Desktop and
  reopen your terminal.
* **"running scripts is disabled on this system"** (PowerShell): use
  `setup.cmd`, or run
  `powershell -ExecutionPolicy Bypass -File .\scripts\setup.ps1`.
  If the repository was downloaded as a ZIP, `Get-ChildItem -Recurse | Unblock-File`
  in the repository folder also clears Windows' "downloaded from the
  internet" flag.
* **`go mod download` ... "checksum mismatch ... SECURITY ERROR"**: this
  came from older versions that downloaded Go modules during the build
  (a hash of `h1:G7mAYYxgmS0lVkHyy2hEOLQCFB0DlQFTMLWggykrydY=` means a file
  arrived empty, usually a corrupt Docker build cache). The build now uses
  the vendored dependencies, so update to the current files (including
  `pulselite/vendor/`) and rerun setup. `docker builder prune -af` clears
  any old build cache.
* **"inconsistent vendoring"**: `go.mod` was changed without refreshing
  `vendor/`; see *Go dependencies*.
* **Docker base images** (`golang`, `debian`, lighthouse) are downloaded
  from Docker Hub/GitLab once per machine, then reused from Docker's local
  image store.

### Go dependencies

Every Go dependency, including the go-pulse packages pulselite uses, is
checked into `pulselite/vendor/` (~56 MB in 3,150 files, 80 modules). The
Docker build sets `GOFLAGS=-mod=vendor GOPROXY=off`, so it compiles only from
that folder and fails rather than fetching anything. Builds work offline and can't receive
a substituted dependency. The vendored code is the code under review, so
changes to it show up in diffs like any other source.

The go-pulse packages come from go-pulse commit
`60db0c8ad721b778c4ddfd0d72c0e675f1bb472a` (the head of
[go-pulse](https://gitlab.com/pulsechaincom/go-pulse)'s master: release
v3.3.0 plus two CI-only commits) with two patches from `pulselite/patches/`
applied, in this order:

1. `go-pulse-60db0c8ad-pion-stun-v3.patch` moves go-pulse's STUN client
   (`p2p/nat/stun.go`) from `github.com/pion/stun/v2` to `v3`, as go-ethereum
   did in commit 45698e9 (PR #34980). stun v2 pulls in
   `github.com/pion/dtls/v2`, which has security advisories that no v2 release
   fixes.
2. `go-pulse-60db0c8ad-geth-security.patch` carries go-ethereum's p2p
   security fixes from v1.16.8 and v1.16.9. go-pulse is based on go-ethereum
   v1.16.3 and doesn't have them yet:
   - GO-2026-4314 (GHSA-mq3p-rrmp-79jg, CVE-2026-22868) and GO-2026-4315
     (GHSA-mr7q-c9w9-wh4h, CVE-2026-22862): the `crypto/ecies` and
     `core/txpool` parts of go-ethereum commit abeb78c6 (v1.16.8), which come
     from commits 638741b0 and fdfd1235. That commit's `eth/fetcher` change is
     left out: the service doesn't vendor or compile `eth/fetcher`.
   - GO-2026-4511 (GHSA-m6j8-rg6r-7mv8, CVE-2026-26315): commit 46bee92f
     (v1.16.9), with its test.
   - GO-2026-4507 (GHSA-2gjw-fg97-vg3r, CVE-2026-26314): commit 895a8597
     (v1.16.9).

The two patches change different files. Apart from the files they change,
each vendored go-pulse file equals that commit's file byte for byte.

govulncheck can't check the go-pulse code: go.mod replaces go-ethereum with
the go-pulse folder, which has no version to match advisories against. Read
go-ethereum's security advisories when moving go-pulse. One is still open:
GO-2026-4508 (GHSA-689v-6xwf-5jf3, CVE-2026-26313, high memory use from a
crafted p2p message) is fixed in go-ethereum v1.17.0, and neither the advisory
nor the release notes name the commit that fixes it.

Until go-pulse has that fix, any peer can connect to pulselite and send it eth
and snap messages: by default it listens on `--p2p.port` and runs discovery.

`--p2p.fixed-peers FILE` limits who can send pulselite p2p messages to the
peers listed in the file. In that mode pulselite opens no p2p listening port
and no discovery socket, and it dials only the listed peers. It is a
measurement profile, not a setting for everyday use:

* It needs rpc mode, no `--upstream` or `--p2p.bootnodes`, a `--datadir` and
  an `--authrpc.jwtsecret` other than the defaults, and a `--beacon` URL with
  a numeric loopback address and port.
* It binds RPC, the Engine API and metrics to ephemeral loopback ports.
* It turns transaction sending off: `eth_sendRawTransaction` answers
  "transaction propagation not available".
* The Docker stack in `deploy/` cannot use it: the stack uses the default
  data and JWT paths and reaches the consensus client by name
  (`http://consensus:3500`).

It limits exposure to the listed peers; it doesn't fix the advisory.

Without the GO-2026-4511 fix, an attacker may be able to extract bits of the
p2p node key, and go-ethereum advises a new node key after the update. For
pulselite, delete `p2p/nodekey` under the data folder (`--datadir`; in the
Docker stack, `execution/p2p/nodekey` in the data volume, `DATA_DIR`) before
the first start with this build. pulselite then makes a new key, and the
node's ID changes.

To change dependencies (or to move to a newer go-pulse), refresh the folder
on a machine with network access and commit the result. From the repository
root:

```bash
git clone https://gitlab.com/pulsechaincom/go-pulse.git   # beside pulselite/; not committed
git -C go-pulse checkout 60db0c8ad721b778c4ddfd0d72c0e675f1bb472a
git -C go-pulse apply ../pulselite/patches/go-pulse-60db0c8ad-pion-stun-v3.patch
git -C go-pulse apply ../pulselite/patches/go-pulse-60db0c8ad-geth-security.patch
cd pulselite
go mod tidy && go mod vendor && go mod verify   # verify checks every module against go.sum
```

When moving to a newer go-pulse, check each patch with
`git -C go-pulse apply --check ...` first. Drop the pion patch once go-pulse
itself imports `github.com/pion/stun/v3`, and the security patch once
go-pulse is based on go-ethereum v1.16.9 or later.

or without a local Go install (after the clone, checkout and patches above):

```bash
docker run --rm -v "$PWD/..:/src" -w /src/pulselite golang:1.27-trixie sh -c "go mod vendor && go mod verify"
```

## How to know it is ready

Open **http://127.0.0.1:8545** in a browser. The dashboard shows a status
badge (**Ready** / Syncing / Starting / Not working) and four checks. Each
check shows a green ✓ when done, a **spinner** while it is still working
(starting up, syncing, connecting to peers, retrying a read), and a red ✕
only when something has stopped working: the consensus client unreachable
for 3 minutes (after the first 5 minutes), its sync stalled for 5 minutes,
no new block for 5 minutes although it is synced, no execution peer or no
peer serving state 5 minutes after startup, or state reads failing for
2 minutes.
The node is ready (serving verified state and accepting transactions) when
all four are green:

| Check | Passes when |
|---|---|
| Consensus client synced | lighthouse is reachable and at most 2 slots behind the wall clock (its head is reported "optimistic", which is expected with validation off) |
| Following the chain head | the newest block is at most 90 s old and at most 3 blocks behind the network |
| Connected to PulseChain peers | at least one execution peer, and one serving state (snap) |
| Verified state reads working | a Merkle-verified state read at (or within 6 blocks of) the newest block succeeded |

It also shows head/network block, gas price, peers, state-read latency, RPC
request count and latency, proofs verified, cache and disk usage, and the
latest blocks.

For scripts and monitoring:

* `GET http://127.0.0.1:8545/ready` returns **200** when ready and **503**
  otherwise, with every check and its state in the JSON body.
* `GET /api/status` returns the full dashboard data as JSON.
* `eth_syncing` returns `false` once the head is within 3 blocks of the
  network, and a `{startingBlock, currentBlock, highestBlock}` object while
  catching up.

## Disk space and writes (RPC mode)

In [#54](https://github.com/TheDarkLightX/LitePulse/issues/54), the previous
launcher recorded **434 GB of Lighthouse container writes in 47.6 hours**
at a **1,000 MiB** threshold, with eight resets. The execution container
wrote 0.3 GB. The 2,000 MiB default and native write rates remain unmeasured.
Block I/O and database size measure different things. Continuous writes can
wear an SSD even if free space barely changes.

| Part | At a fresh start | Approximate threshold | What bounds it |
|---|---|---|---|
| Consensus database (lighthouse) | ~0.15 GB | ~2.0 GB | `LH_DB_BUDGET_MB=2000` stops Lighthouse above the threshold. Detection can lag by a check interval. |
| Verified state cache | grows with use | ~1.1–1.6 GB on disk | `CACHE_MAX_BYTES` (rpc default 1 GiB, two generations evicted wholesale) |
| Recent blocks, receipts, peers | ~0.1 GB | ~0.1 GB | fixed windows (8192 headers, 1024 blocks) |
| **Chain data total** | **~0.25 GB** | **~3.5–4 GB** | hard stop at `TOTAL_DISK_LIMIT` (rpc default 8 GB); the execution folder alone is capped at 3 GiB |
| Docker images + build cache | ~2.5 GB | ~2.5 GB | lighthouse 0.4 GB + pulselite 0.2 GB + Go build image 1.3 GB (measured with `golang:1.24-bookworm`; the trixie build image was not re-measured) and its cache (`docker builder prune -af` and `docker image rm golang:1.27-trixie` free ~1.5–2 GB after the first build) |

**A storage stop takes RPC offline as the head goes stale.** The first
start uses checkpoint sync. Further starts reuse the database and may
need time to catch up. Lighthouse-Pulse v2.5.1 still tries to backfill
roughly 17 weeks of blocks, which can exceed the default threshold. The
launcher checks before starting and every 300 seconds. It keeps the data
and records the reason in `litepulse-storage-stop` under Lighthouse's data
directory. Even an automatic restart respects that marker. Legacy settings
of `LH_FRESH_START=true` no longer trigger deletion.

**Recovery.** Stop the stack and read `docker compose logs lighthouse`.
Review available storage, the total limit and the settings in `deploy/.env`
before allowing more writes. To resume an oversized database, choose a
threshold above its current size that fits the total budget. Remove only
the stop marker after addressing the cause. For the Compose volume, run
these commands from `deploy/` with the Lighthouse profile active.

```sh
docker compose stop
docker compose run --rm --no-deps --entrypoint cat lighthouse /blockchain/consensus/lighthouse/litepulse-storage-stop
# After reviewing the stop and adjusting the limits
docker compose run --rm --no-deps --entrypoint rm lighthouse /blockchain/consensus/lighthouse/litepulse-storage-stop
docker compose up -d
```

`LH_WRITE_BUDGET_MB` optionally stops the RPC launcher after a chosen
number of MiB of Linux process writes. It samples `/proc` approximately every
10 seconds and includes child restarts. It can overshoot and resets when the
launcher itself restarts. It defaults to 0 (off). The soak scripts use 8,192
MiB per launcher unless a positive limit is set and turn off container
autostart during the run. This is an experiment cutoff, not a drive rating.

`LH_RANGE_SECONDS` optionally limits block range requests to 32 slots per
peer per configured interval. It also slows forward catch-up. Leave it at
0 for stock behaviour. Neither option disables backfill. RPC storage stops
and throttling do not apply to validator or full mode.

Lighthouse's own debug log files are disabled (`--logfile-max-number=0`).
Docker keeps at most 3 × 10 MB of console logs for the execution and
lighthouse containers and 3 × 50 MB for prysm; the proxy and validator
containers use Docker's own log settings.

## Point your wallet or dapp at it

**MetaMask (or Rabby, etc.):** click **Add to MetaMask** on the dashboard,
or add the network manually:

| Field | Value |
|---|---|
| Network name | PulseChain (Lite RPC) |
| RPC URL | `http://127.0.0.1:8545` |
| Chain ID | `369` |
| Currency symbol | `PLS` |
| Block explorer | `https://scan.pulsechain.com` |

Then select that network. Dapps that use your wallet's connection (the usual
"Connect wallet" flow: swaps, staking, token pages) automatically read
through and send transactions via your node. Some dapps also read through
their own RPC; those reads aren't affected.

**Other devices:** `127.0.0.1` only works on the computer running the node.
Run setup with `-Lan` / `--lan` (or set `RPC_BIND=0.0.0.0` in `deploy/.env`
and `docker compose up -d`), then use `http://<this computer's LAN IP>:8545`.
Don't forward port 8545 to the internet: the endpoint has no authentication.

**Developers:** it's a standard JSON-RPC endpoint, e.g.
`new ethers.JsonRpcProvider("http://127.0.0.1:8545")` or
`createPublicClient({ transport: http("http://127.0.0.1:8545") })`.
Batch requests are supported (up to 100 per batch).

## Sending transactions

`eth_sendRawTransaction` checks the signed transaction's chain ID (when the
transaction is replay-protected) and, against verified state, that its nonce
is not already used and the balance covers gas + value. If that state read
fails, it skips the nonce and balance checks. It then **broadcasts the
transaction directly to the connected PulseChain peers**, the same way a full
node propagates transactions. It returns the hash immediately. Once a
validator includes it, `eth_getTransactionReceipt` returns the receipt
(usually within one or two 10 s blocks). There's no local mempool: pending
transactions aren't visible through this node, and wallets track their own
pending nonces as usual.

## What it cannot do

* State (balances, `eth_call`) only for the **latest ~120 blocks**
  (≈ 20 minutes), because that's what snap peers serve.
* Blocks/receipts/logs only for the latest **~1024 blocks**; there's no
  archive, `debug_*`/`trace_*`, `eth_getProof`, filters/subscriptions or
  txpool. Use an explorer for history. State and log requests outside the
  window fail fast with a `not available` error (-32000); block, transaction
  and receipt lookups outside it return `null`.
* Cold reads cost a network round trip (~150–500 ms); cached reads take a few ms.

## Managing the stack

Run from `deploy/`:

| Task | Command |
|---|---|
| Status of containers | `docker compose ps` |
| Logs | `docker compose logs -f execution` / `docker compose logs -f lighthouse` |
| Stop (data kept) | `docker compose down` |
| Start again | `docker compose up -d` (or rerun the setup script) |
| Update after pulling new code | rerun the setup script (rebuilds the image) |
| Erase all data | `docker compose down -v` |

Data lives in the Docker named volume `pulselite-data` (`DATA_DIR` in
`.env`), which Docker lists as `pulselite_pulselite-data`. On Linux you can
use a host path such as `./data` instead; on Docker Desktop keep the named
volume, because bind mounts are very slow for databases.

| Endpoint | Address |
|---|---|
| JSON-RPC + dashboard + `/ready` + `/api/status` | `http://127.0.0.1:8545` |
| Single endpoint (RPC at `/`, Beacon API at `/eth/...`) | `http://127.0.0.1:8080` (`-Proxy`) |
| Beacon API | `http://127.0.0.1:3500` |
| Metrics (Prometheus) / health / ready | `http://127.0.0.1:6060/metrics`, `/health`, `/ready` |

### Consensus client choice

`COMPOSE_PROFILES` in `.env` selects `lighthouse` (default) or `prysm`.
**prysm-pulse v2.3.0 (the latest release) currently cannot import new blocks
from PulseChain peers**: it reads the 4-byte fork digest of p2p responses
with a single `stream.Read`, which can return only 3 bytes, and then rejects
every response as `saw digest=0x845ee500` (the real Capella digest is
`0x845ee52a`). It stays stuck at its last slot. lighthouse-pulse v2.5.1 is
not affected, which is why it is the default.

## Modes (`PULSELITE_MODE`, `-Mode` / first script argument)

| Mode | Executes every block | Validator duties | Public RPC |
|---|---|---|---|
| `rpc` (default) | no: consensus client runs optimistically | **no** | full |
| `validator` (experimental) | yes | yes (attest + propose) | status methods only (`eth_chainId`, `eth_blockNumber`, `eth_syncing`, and the `net_*` and `web3_*` methods) |
| `full` (experimental) | yes | yes (attest + propose) | full |

In `rpc` mode lighthouse runs with `--disable-deposit-contract-sync`
(`LIGHTHOUSE_EXTRA_FLAGS` in `.env`) and pulselite doesn't scan the
deposit-contract history; neither is needed without validators.

## Experimental validator modes

**Disabled by default.** Block validation over p2p is correct (0 mismatches
in testing) but not yet fast enough: a block must be validated within ~3 s
for reliable attestations, and over p2p it takes ~6–60 s (see
*Limitations*). The code is kept for future work. To run it anyway:

```powershell
.\scripts\setup.ps1 -Mode full -ExperimentalValidator [-Validator]
```

This sets `PULSELITE_EXPERIMENTAL_VALIDATOR=true` and an empty
`LIGHTHOUSE_EXTRA_FLAGS` (so lighthouse syncs deposit logs again). Without
the flag, pulselite refuses to start in `validator`/`full` mode.

The consensus client does everything consensus-related; pulselite only
validates payloads and builds blocks.

1. Run in `full` or `validator` mode with the experimental flag.
2. Import keys with the lighthouse-pulse (or prysm-pulse) validator tooling
   into `<DATA_DIR>/validator/<client>`, set `FEE_RECIPIENT` in `.env`.
3. Start with `-Validator` (adds the `validator` profile, or `validator-prysm`
   with prysm).

* **Attesting** needs a non-optimistic head, i.e. pulselite must answer
  `VALID` in time. Check `curl 127.0.0.1:3500/eth/v1/node/syncing`
  (`"is_optimistic": false`). See *Limitations* for current p2p latency.
* **Proposing**: `engine_forkchoiceUpdated` with payload attributes builds a
  block with the **withdrawals only (no transactions)** on the validated
  head (no mempool), its state root computed from verified state. Valid,
  but earns no priority fees.
* **Deposits**: the deposit-contract history is rebuilt once from p2p data
  (see below) and served to the consensus client's `eth_getLogs`.

## Where every piece of data comes from

| Data | Source | Verification |
|---|---|---|
| State roots, block hashes, head/finalized | consensus client (Engine API, Beacon API) | trusted (consensus) |
| Accounts, storage | snap `GetAccountRange`/`GetStorageRanges` single-key range proofs, snap `GetTrieNodes` by path | `trie.VerifyProof` against the state root; trie nodes reachable only through hash links from the root |
| Contract code | snap `GetByteCodes` | keccak == code hash in the verified account |
| Headers | eth `GetBlockHeaders` | by hash, or parent-hash linkage to a consensus-trusted header |
| Bodies / receipts | eth `GetBlockBodies` / `GetReceipts` | transactions/withdrawals/uncles roots, receipts root |
| Deposit logs | headers (bloom filter) + receipts of matching blocks | header chain linked back from the finalized block; receipts root |
| Checkpoint state (consensus client) | `checkpoint.pulsechain.com`, on initial sync | weak-subjectivity checkpoint (inherent to checkpoint sync) |

No RPC provider is contacted. `--upstream` can opt in to RPC endpoints
instead of p2p (same verification), but is empty by default.

## How block validation works (experimental modes)

1. **Discovery rounds**: the block is executed with go-pulse's state
   processor on a `state.Reader` backed by the partial trie. Every lookup
   that hits a missing trie node records *which* node (path + hash) it
   stopped at, and execution continues (pre-checks relaxed, since a round
   with misses is never accepted).
2. **Bulk fetch**: all missing nodes are requested with snap `GetTrieNodes`
   by path — including every deeper prefix of each key's path, so a whole
   missing branch arrives in one round trip — split across peers, with
   hedged requests (slow peers are raced by the next best peer). Contract
   code of newly resolved accounts is fetched in the same pass; cold
   accounts fall back to single-key range proofs.
3. Rounds repeat until one completes with **zero misses**; only that result
   counts. Branch-collapse siblings (needed when deleting keys) are fetched
   by path the same way.
4. State root, receipts root, gas used and bloom are compared with the
   payload → `VALID`; the post-state is committed into the cache, so the
   next block starts warm.

The service never reports `INVALID` for a block it merely could not process
(timeouts, unavailable peers): it answers `SYNCING` and the consensus client
imports optimistically. `INVALID` is only returned for malformed payloads.

## Supported RPC methods

| Method | Notes |
|---|---|
| `eth_chainId`, `net_version`, `net_listening`, `net_peerCount`, `web3_clientVersion`, `web3_sha3`, `eth_syncing`, `eth_blockNumber`, `eth_accounts`, `eth_mining`, `eth_hashrate` | `net_peerCount` always returns `0x0` |
| `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt` | verified; `latest`/`safe`/`finalized`/number/hash within the state window (~120 blocks, what snap peers serve) |
| `eth_call`, `eth_estimateGas` | verified state; state/block overrides not supported |
| `eth_getBlockByNumber`, `eth_getBlockByHash`, `eth_getTransactionByHash`, … | headers for 8192 blocks, bodies for 1024 blocks |
| `eth_getTransactionReceipt`, `eth_getBlockReceipts`, `eth_getLogs` | 1024-block window only (no log history) |
| `eth_gasPrice`, `eth_maxPriorityFeePerGas`, `eth_feeHistory` | computed from the window |
| `eth_sendRawTransaction` | checked against verified nonce/balance when that state read succeeds, broadcast to devp2p peers |

Not supported: historical state beyond the window, archive/`debug_*`/`trace_*`,
`eth_getProof`, filters/subscriptions, txpool. `pending` is answered as
`latest` (there is no mempool). State and log requests outside the window
(state methods, `eth_call`, `eth_estimateGas`, `eth_getLogs`,
`eth_getBlockReceipts`, `eth_feeHistory`) fail fast with a
`-32000 ... not available` error; block, transaction and receipt lookups
outside it return `null`.

## Configuration

Every flag has a `PULSELITE_*` environment variable: the flag's name in
capitals, with `.` and `-` written as `_` (`--logs.window` is
`PULSELITE_LOGS_WINDOW`). The one exception is `--authrpc.jwtsecret`, which is
`PULSELITE_JWT`. The Compose stack passes only the variables listed in
`deploy/docker-compose.yml`, mostly from settings in `deploy/.env`.
`PULSELITE_TRACE=FILE`, which has no flag, appends one JSON line per JSON-RPC
request to FILE with its timings; tracing is off when it is unset.

| Flag | Default | |
|---|---|---|
| `--mode` | `rpc` | `rpc` \| `validator` \| `full` |
| `--experimental.validator` | `false` | required for `validator` / `full` |
| `--rpc.port` / `--rpc.corsdomain` / `--rpc.vhosts` | 8545 / `*` / `*` | public RPC (host binding: `RPC_BIND` in `.env`) |
| `--p2p.port` / `--p2p.maxpeers` / `--p2p.nat` / `--p2p.bootnodes` | 30303 / 50 / any / PulseChain bootnodes | devp2p |
| `--p2p.fixed-peers` | unset | RPC isolation profile with one numeric enode per line, a loopback Beacon URL, explicit data and JWT paths, and ephemeral loopback listeners. Disables peer discovery, inbound devp2p and transaction propagation. |
| `--upstream` | *(empty)* | opt-in RPC endpoints instead of p2p |
| `--logs.window` / `--headers.window` / `--blocks.window` | 1024 / 8192 / 128 | bodies+receipts / headers / side-chain retention |
| `--cache.max-bytes` / `--disk.limit` / `--disk.total-limit` | rpc: `1GiB` / `3GiB` / `8GB`; validator/full: `4GiB` / `10GiB` / `25GB` | cache cap; hard limits (execution / execution+consensus), exceeding them exits non-zero, and Compose then restarts the container. Empty env values use the mode default |
| `--exec.deadline` | `7s` | experimental modes: max time `newPayload` waits before answering `SYNCING` |
| `--datadir` | `/blockchain/execution` | data directory |
| `--rpc.addr` | `0.0.0.0` | public RPC listen address inside the container |
| `--authrpc.addr` / `--authrpc.port` / `--authrpc.jwtsecret` | `0.0.0.0` / 8551 / `/blockchain/jwt.hex` | Engine API for the consensus client, and the path of the shared JWT secret |
| `--beacon` | `http://consensus:3500` | the consensus client's Beacon REST endpoint |
| `--metrics.addr` | `0.0.0.0:6060` | metrics, `/health` and `/ready`; empty turns them off |
| `--state.window` | 120 | blocks behind the head for which upstream state is assumed available |
| `--disk.watch` / `--disk.interval` / `--disk.fail-hard` | empty / `1m` / `true` | comma-separated extra directories counted in the total (Compose: the consensus data); how often disk use is measured; whether exceeding a hard limit exits |
| `--exec.max-rounds` / `--exec.sibling-depth` / `--exec.prefetch-parallel` | 40 / 6 / -1 | fetch-and-execute rounds per block or call; trie depth (nibbles) searched for collapse siblings; per-transaction prefetch runs (-1: 0 with p2p, 64 with `--upstream`) |
| `--rpc.gascap` / `--rpc.evmtimeout` | 50000000 / `20s` | gas cap and time limit for `eth_call` and `eth_estimateGas` |
| `--miner.gaslimit` / `--miner.extradata` | 0 / `pulselite` | experimental modes: built payloads' target gas limit (0 keeps the parent's) and extra data |
| `--log.level` | `info` | `trace`, `debug`, `info`, `warn` or `error` |

## Reproduce the Go and Rust comparison

The [paired comparison runbook](bench/COMPARE.md) builds both arms, freezes the
wallet workload, and produces raw observations and a versioned results table.

## Metrics

`pulselite_p2p_peers`, `pulselite_p2p_snap_peers`,
`pulselite_p2p_requests_total{result}`, `pulselite_cache_*`,
`pulselite_proof_verifications_total{result}`,
`pulselite_code|header|receipt_verifications_total{result}`,
`pulselite_newpayload_total{status}`, `pulselite_exec_seconds`,
`pulselite_exec_rounds`, `pulselite_sibling_searches_total{result}`,
`pulselite_deposit_scan_progress`, `pulselite_deposit_logs`,
`pulselite_head_block`, `pulselite_validated_block`, `pulselite_reorgs_total`,
`pulselite_disk_bytes{component=execution|watched|total}`,
`pulselite_rpc_http_requests_total`, `pulselite_rpc_http_seconds`.

## Verification scripts

Run from `deploy/` while the stack is up (`.sh` and `.ps1` versions):

| Script | What it checks |
|---|---|
| `compare-rpc` | balances, nonces, code, storage (incl. mapping slots), `eth_call`, `eth_estimateGas`, logs, receipts at the same block against an independent reference node (test oracle only, default `https://rpc.pulsechain.com`); exits 1 on any mismatch |
| `measure-disk` | consensus + execution disk usage → `measurements.csv`; exits 1 above 25 GB |
| `bloat-test` | query load → restart cycles; fails if the cache exceeds its cap or the datadir grows unboundedly |
| `soak` | multi-hour disk + health + comparison loop; **resumable** (progress in `data/soak-state` for `soak.sh` and `data\soak-state.json` for `soak.ps1`, downtime not counted); `soak-autoresume.ps1` installs a logon task that resumes it after a reboot |

Unit/integration tests, offline from the vendor folder, run from the repository root rather than `deploy/` (`docker run --rm -v "$PWD/pulselite:/src" -w /src golang:1.27-trixie go test ./...`):

* `internal/proof` — mainnet `eth_getProof` fixtures against a real state
  root; every tamper case (balance, nonce, code hash, storage root, values,
  swapped keys, wrong root, truncated/corrupted proofs, junk nodes).
* `internal/p2pnet` — a fake go-pulse snap peer built from a generated chain:
  whole chain validated from snap range proofs; collapse siblings via
  `GetTrieNodes`; warm-cache node-by-path fetching; complete-storage
  responses rebuilt and checked; forged storage rejected.
* `internal/deposits` — bloom/receipt deposit scan across linked batches;
  forged header chains rejected.
* `internal/exec` — generated chain (account creation, storage writes and
  deletes, CREATE, SELFDESTRUCT, withdrawals) cold/warm; malicious data
  rejected; withdrawals-only payload root equals full-state execution;
  offline re-validation of a captured mainnet block.
* `internal/engineapi`, `internal/rpcapi`, `internal/chain`, `internal/store`
  — Engine API flows incl. build/getPayload/re-import and reorgs, JWT;
  every RPC method against full state; reorg rewind; cache cap/restarts.

## Measured results

Upstream's measurements of the Go service, on upstream's machine: see
[deploy/MEASUREMENTS.md](deploy/MEASUREMENTS.md).

## Limitations versus a full node

* **RPC history**: see *What it cannot do* above.
* **Trust model**: the chain head and state roots come from the consensus
  client (signed by validators, checkpoint-synced); with validation off,
  pulselite doesn't re-execute blocks, the same trust a light client
  places in consensus. Everything fetched from peers is verified against
  those roots.
* **Validation latency over p2p (experimental modes).** Every cold trie node is a network round
  trip to peers that serve requests one at a time. Measured on a home
  connection with ~12 snap peers over 100 minutes: median 9.8 s, p90 37 s,
  47% of blocks within 9 s. Blocks not validated within `--exec.deadline`
  (7 s by default) are answered `SYNCING`; the next `VALID` block restores
  the head. Until latency is consistently below a few seconds, attestations
  will be missed in a fraction of slots. More/closer peers, a larger warm
  cache, or the opt-in `--upstream` (median ≈ 5 s with access-list hints)
  improve this.
* **State window.** Snap peers serve only the most recent ~128 state roots;
  after long downtime the node validates again once the consensus client is
  near the head.
* **Deposit history.** lighthouse-pulse starts from the deposit snapshot it
  receives with checkpoint sync and then needs only recent deposit logs and
  headers, which pulselite serves from p2p data (its deposit cache synced
  within minutes in testing). Consumers that need the *full* deposit history
  (e.g. prysm-pulse) must wait for pulselite's one-time background scan of
  ~11M headers from peers, which is bandwidth-heavy, takes hours, and pauses
  while blocks are being validated. Historical `eth_call`s against the
  deposit contract more than ~128 blocks back cannot be served (no peer keeps
  that state).
* **Proposals contain no transactions** (no mempool).
* **No historical state, archive, traces or log history.**
* PulseChain mainnet is at Shanghai/Capella; Engine API V3+ is not
  implemented.

## Layout of the Go module

```
pulselite/              Go module (imports ../go-pulse via replace; all deps vendored in vendor/)
  cmd/pulselite         the service
  cmd/litecheck         compare / disk / load / health checks (in the image)
  cmd/capture           fixture capture, live p2p smoke test, benchmark
  internal/p2pnet       devp2p client (eth/68, eth/69 + snap/1) and p2p state backend
  internal/proof        EIP-1186 verification (trie.VerifyProof)
  internal/verified     partial-trie state reader, discovery rounds, bulk fetch, collapse siblings
  internal/exec         block execution, payload building, eth_call/estimate
  internal/engineapi    Engine API
  internal/rpcapi       eth/net/web3
  internal/status       readiness checks, /ready, /api/status, dashboard page
  internal/deposits     deposit-contract history from p2p data
  internal/chain        recent block window, canonical index, reorgs
  internal/store        bounded 2-generation cache (ethdb.KeyValueStore)
  internal/follow       beacon API follower, header/body/receipt backfill
  internal/upstream     opt-in RPC upstream pool
  internal/config       flags and PULSELITE_* environment variables
  internal/disk         disk measurement and hard limits
  internal/metrics      Prometheus metrics
  internal/rpctrace     opt-in request tracing (PULSELITE_TRACE)
  internal/testutil     shared test helpers
deploy/                 docker compose, .env, proxy, scripts
go-pulse/ prysm-pulse/  upstream clients (not committed; go-pulse carries pulselite/patches/)
```
