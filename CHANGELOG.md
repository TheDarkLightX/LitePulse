# Changelog

## 0.1.0

The first release of `litepulse`, the Rust service in `crates/`. It's a light JSON-RPC endpoint for PulseChain that
answers only from data checked against a consensus client.

**Experimental. Not independently security-audited.** See the status section of the README.

### What it serves

- **State checked against the consensus client's state root:** `eth_getBalance`, `eth_getTransactionCount`,
  `eth_getStorageAt`, `eth_getCode`, `eth_call` and `eth_estimateGas` at recent blocks.
- **Block data checked against the head:** blocks, transactions, receipts and logs. Each is checked against the
  header's commitments: `eth_getBlockByHash`, `eth_getBlockByNumber`, `eth_getBlockReceipts`,
  `eth_getTransactionByHash`, `eth_getTransactionReceipt`, `eth_getLogs` and the block-count methods.
- **Fees:** `eth_feeHistory`, `eth_gasPrice`, `eth_maxPriorityFeePerGas`.
- **Transactions:** `eth_sendRawTransaction`. The service checks the transaction against the sender's verified
  account and relays it to its peers, as the Go service does. `--no-transaction-relay` turns relaying off.
- **Status endpoints:** `/ready` for readiness, `/metrics` for Prometheus and `/dashboard` for a status page.

### Networks

- PulseChain mainnet (chain 369), the default.
- PulseChain testnet v4 (chain 943), with `--network pulsechain-testnet-v4`.

The service needs the Beacon REST URL of a consensus client (`--beacon`), such as lighthouse-pulse.

### Peers

- Finds its own peers through discovery v4 (`--no-discovery` turns discovery off).
- Admits a peer only after the kernel has checked its answer to a state probe.
- Remembers good peers between starts.
- `--peers` takes a fixed list.

### Install and run

- **One command** installs LitePulse with lighthouse-pulse v2.5.1 as background services that start at boot and
  restart after a failure, then waits until LitePulse answers a balance read it has verified:
  `curl -fsSL https://raw.githubusercontent.com/TheDarkLightX/LitePulse/main/deploy/install.sh | sh`.
  - **Root or user.** Run as root, it installs sandboxed system services that run as a `litepulse` account. Run as
    a user, it installs user services with lingering.
  - **Checked downloads.** Both archives are checked against pinned SHA-256 values. A temporary download failure is
    retried for up to an hour, and `--archive` and `--lighthouse-archive` take copies you already have.
- **`litepulse service install|start|stop|status|logs|uninstall`** manages both services. `status --wait` shows
  what is still pending, and `uninstall --purge` removes the data too.
- **Measured** on fresh GitHub-hosted Ubuntu 24.04 machines, reading mainnet: a root install took 202 to 1,535 s from
  the command to a verified read over four runs. Nearly all of that time goes to finding the first peers that serve
  state. A restart after `kill -9` came back in about 35 s, and an upgrade in about 30 s. `crates/litepulse/QUICKSTART.md`
  has the table.
- **Access rules for the HTTP server:** a Host allowlist (`--http.vhosts`), no CORS unless `--http.corsdomain` is
  given, an optional HS256 token (`--http.jwtsecret`), and a refusal to listen beyond loopback without a token
  unless `--http.unauthenticated` is set.
- Linux with systemd only. On other systems, run from source or with Docker.
- Static Linux binaries for x86-64 and arm64 are attached to the release.
- `deploy/litepulse.Dockerfile` builds a container image, and a check builds it on every pull request.

### Limits and reliability

- Every store is bounded in bytes. Every HTTP body read and reply write is bounded.
- Accept errors back off as Go's HTTP server does.
- A backward step of the wall clock can't make a stale head look fresh, because a head's age also counts monotonic
  time since it arrived.
- Every push runs seeded fault tests, one schedule per fault class. A weekly reliability workflow runs many more
  schedules, plus loopback scripts covering faults in peers, in the consensus client and the host, and from callers.

### Speed

Measured on 4 December 2026 at commit `b18b238`, against the Go service on the same CPU core with the same 13 peers:
- faster in 10 of 23 request types with data, and at least twice as fast in 7 of them, up to 12×;
- all 182 comparable answers identical;
- no difference shown in the other 13 types, one of which had a slower median.

The data and the command that reproduces the report are in `bench/results/2026-12-04`.

### Supply chain

- `cargo deny` checks licences, advisories and sources on every pull request. It passes with no advisory exception.
- Three crates are carried as patched copies under `third_party/`: `alloy-eip7702` 0.6.4, `alloy-primitives` 1.7.3
  and `revm-precompile` 43.0.3. The patch moves them to `k256` and `p256` 0.14 and replaces the unmaintained `paste`
  with `pastey`. Each folder's `PATCHED.md` lists every change.
- The signature precompiles are tested on the Project Wycheproof ECDSA vectors, run through the same path as
  `eth_call`.
- **The Go service in `pulselite/`**, the upstream service LitePulse is compared against, also has its open
  advisories closed. It now builds with Go 1.27 and newer modules, and two patches to its go-pulse code carry
  go-ethereum's fixes:
  - **Patches:** go-ethereum's move to pion/stun v3, and go-ethereum's p2p security fixes from v1.16.8 and v1.16.9.
  - **Checks:** govulncheck reports no finding, and every Dependabot alert on it is fixed.
  - **One advisory stays open:** GO-2026-4508, which go-ethereum has fixed only in v1.17.0, without publishing the
    fix. Its README explains how `--p2p.fixed-peers` limits exposure until then, and says to make a new node key
    after updating.
  - **Startup check:** the Go service now stops at startup on a `--beacon` or `--upstream` URL that no request
    could use.
