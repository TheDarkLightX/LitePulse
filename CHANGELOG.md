# Changelog

## Unreleased

### Added

- Publish a container image of LitePulse for `linux/amd64` and
  `linux/arm64` with each release, as
  `ghcr.io/thedarklightx/litepulse:<version>` (and `latest` for a release
  that is not a prerelease). The image holds the release's own static
  binary on an empty base and runs as a non-root account.
  [Release workflow](https://github.com/TheDarkLightX/LitePulse/blob/main/.github/workflows/release.yml).
- Run the node test against the Docker stack with the Node test (Docker)
  workflow: the setup script on a GitHub-hosted Ubuntu machine, two rounds
  of answers compared with a reference node around a restart, and the
  containers' memory and the data volume's disk use. GitHub's hosted
  Windows and macOS machines cannot run Linux containers, so Docker Desktop
  is not tested there.
  [Workflow](https://github.com/TheDarkLightX/LitePulse/blob/main/.github/workflows/node-test-docker.yml).

### Changed

- Make LitePulse the Docker stack's default. `docker compose up` in
  `deploy/` and the setup scripts (`setup.cmd` on Windows, `setup.sh` on
  Linux and macOS) start LitePulse on `127.0.0.1:8545` with lighthouse-pulse,
  wired as a native install: LitePulse serves lighthouse-pulse's Engine API
  on the Compose network only, with a JWT secret a one-off container
  creates once (mode 0600), and both keep their data in the named volume
  `litepulse-data`. The stack pulls the published image pinned by version;
  `--build` builds it from the checkout instead. The setup scripts wait
  until ready without a time limit unless given `--wait-minutes N`.
  [Run with Docker](https://github.com/TheDarkLightX/LitePulse/blob/main/crates/litepulse/QUICKSTART.md#run-with-docker).
- Keep the Go service as an explicit opt-in (`--go`, `-Go` or
  `COMPOSE_PROFILES=go`). The Compose project is now `litepulse`: stop the
  earlier `pulselite` project with `docker compose -p pulselite down` before
  upgrading. The setup scripts refuse to start while it runs.
- Build `deploy/litepulse.Dockerfile` as a static binary on an empty base
  from source or from release binaries. The container listens on port 8545.

### Removed

- prysm-pulse from the Docker stack. Its latest release, v2.3.0, cannot
  import new blocks from PulseChain peers; lighthouse-pulse is the supported
  consensus client.
- `deploy/docker-compose.litepulse.yml`, the overlay that ran LitePulse
  beside the Go service. The default stack replaces it.

### Security

- Update `ecdsa` to 0.17.1 and `serde` to 1.0.230. Their publishers
  yanked the versions 0.2.0 locked (0.17.0 and 1.0.229). The `ecdsa`
  release fixes P-521 prehash conversion; LitePulse uses secp256k1.
  [ecdsa changelog](https://github.com/RustCrypto/signatures/blob/master/ecdsa/CHANGELOG.md).

## [0.2.0]

### Added

- Opt in to JSON-RPC decision tracing with `--trace-requests PATH`. The
  JSON Lines trace records block pins, cache decisions, eligible peer ranks,
  waits, checked attempt outcomes and response fingerprints. The status
  endpoint reports dropped records. Conformance checks and scans the trace
  before retaining it with the comparison.
  [Trace tests](https://github.com/TheDarkLightX/LitePulse/blob/2dba1f0/bench/test_request_trace.py).
- Opt in to isolated peer-order measurement with `--measure-peer-order`
  during conformance. After a caller's uncached balance or nonce result is
  determined, an idle worker can verify the same pinned read on a separate
  session to the second-ranked peer. The trace records timing, outcome and
  any verified fingerprint. The mode defaults to off and serves measurement
  data only.
  [Shadow checks](https://github.com/TheDarkLightX/LitePulse/blob/2dba1f0/crates/litepulse/src/peers/shadow.rs).
- Check shipped Rust decision cores with Verus in CI. The contracts cover
  pinned-root answer admission, the committed-key trie walk and nested RLP
  decoding, parent-header admission, head age and sampled deadlines,
  oldest-first cache eviction and lease accounting, and HTTP slot
  selection and counts.
  [Proof scope and reproduction](https://github.com/TheDarkLightX/LitePulse/blob/2dba1f0/crates/litepulse/RELIABILITY.md#checked-rust-decisions).
- Check competing request paths across head advance and eviction with a
  bounded referee and a native RPC fixture. They check pinned answers,
  wrong-root refusal, caller order and charges retained by readers.
  [Request-path fixture](https://github.com/TheDarkLightX/LitePulse/blob/2dba1f0/crates/litepulse/src/rpc/request_path.rs).
- Select the LitePulse dial mode in the Conformance workflow and, opt in,
  measure the first verified read after the service drops its serving
  peers once. The results and trace header record the mode.
  [Workflow](https://github.com/TheDarkLightX/LitePulse/blob/main/.github/workflows/conformance.yml).

### Changed

- Refuse conflicting or unsafe startup options before listening, with the
  affected flag and a repair in the message. A chain source requires a data
  directory owned by one running process and the recorded network.
  [Startup tests](https://github.com/TheDarkLightX/LitePulse/blob/2dba1f0/crates/litepulse/tests/network.rs).
- Check installer option names and required values before downloading.
  Bind the checksum to the selected LitePulse archive, require one
  executable and validate the service plan before downloading the
  lighthouse-pulse archive. Run `litepulse service install --wait` to
  install from unpacked archives and wait for a verified balance.
  [Installer tests](https://github.com/TheDarkLightX/LitePulse/blob/2dba1f0/bench/test_install_entrypoint.py).
- Put verified readiness, blockers, next steps, head age, peer counts,
  held history and trace drops in the dashboard overview. The page can
  pause updates and has a raw-status link when scripts are blocked.
  `/api/status` now reports `bodiesThrough` and `receiptsThrough` beside
  the existing lowest held blocks. The held counts identify holes.
  [Dashboard tests](https://github.com/TheDarkLightX/LitePulse/blob/2dba1f0/crates/litepulse/src/dashboard.rs).

### Fixed

- Retry one transient read while conformance samples its workload. Reserve
  the additional attempt at the existing sampler pace and check that the
  sampled answer still has the same block anchor.
  [Sampling tests](https://github.com/TheDarkLightX/LitePulse/blob/2dba1f0/bench/test_freeze_workload.py).
- Count a pair as unavailable, not different, when the reference service
  returns no result and LitePulse returns a checked answer; the case is
  asked again in a later cohort within the run's pace and deadline.
  [Comparison rules](https://github.com/TheDarkLightX/LitePulse/blob/main/bench/COMPARE.md).

### Security

- Update `serde_json` to 1.0.157 for the `RawValue` validation and nesting
  advisories.
  [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html)
  [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html).

### Documentation

- Record measured connection, Beacon and memory limits for verified
  headers, state and call replay. The moving-head cache fixture checks
  admission at the shipped budgets and verifies that pressure does not
  release the charge of a reader-held value.
  [Limit measurements](https://github.com/TheDarkLightX/LitePulse/blob/2dba1f0/bench/LIMITS.md)
  [Cache fixture](https://github.com/TheDarkLightX/LitePulse/blob/2dba1f0/crates/litepulse/src/read/store/moving_head.rs).
- Document the startup and installer repairs, the verified-read wait,
  the dashboard and measurement controls, and the proof boundaries.
  [Operational reference](https://github.com/TheDarkLightX/LitePulse/blob/2dba1f0/crates/litepulse/README.md).

### Measured and unchanged

- Keep the 0.1.0 peer order for state reads. Policy synthesis replayed
  three traced conformance runs under a rule registered before the data
  was read: the first-ranked peer answered every in-scope request, all four
  held-out replays tied, and no alternative order had a measured gain.
  Three further runs with `--measure-peer-order` recorded no second-peer
  result, because no measured read had two eligible peers in the CI
  workload; a workload with two eligible peers is needed to decide.
  [Traced runs](https://github.com/TheDarkLightX/LitePulse/actions/runs/47717351666) [held-out run](https://github.com/TheDarkLightX/LitePulse/actions/runs/47755580382)
  [paired run](https://github.com/TheDarkLightX/LitePulse/actions/runs/47873052176).
- Keep the `adaptive` dial mode. Two independent sets of nine conformance
  runs (three modes, three rounds, recovery measured) applied a rule
  registered before the data. In the first set one fit run lost readiness
  before its recovery step, so no challenger qualified. In the second set,
  mean fit startup was 200.5 s for `adaptive`, 205.5 s for `signed` and
  608.7 s for `fork`, against a run-to-run spread of 70.2 s, and neither
  alternative qualified. The held-out rounds ranked the modes differently in
  the two sets (in the second, `fork` started 220 s sooner than `adaptive`);
  the rule picks a challenger from the fit rounds only, so a held-out result
  alone cannot change the default.
  [First set, held-out adaptive](https://github.com/TheDarkLightX/LitePulse/actions/runs/47885796303)
  [second set, held-out adaptive](https://github.com/TheDarkLightX/LitePulse/actions/runs/47904783828).

## 0.1.0

The first release of `litepulse`, the Rust light JSON-RPC service for PulseChain.
It checks execution data against the head named by a trusted consensus client.
The service is experimental and has had no independent security audit.

### Added

- Serve recent balances, nonces, storage, bytecode, calls and gas estimates from
  verified state. Serve blocks, transaction lookups and counts, uncle counts,
  receipts, logs and fees from checked header commitments. Validate
  `eth_sendRawTransaction` against verified state before relaying it.
- Follow PulseChain mainnet by default. Select testnet v4 with
  `--network pulsechain-testnet-v4`. Use `--beacon` to point to a trusted
  consensus client. An opt-in authenticated Engine listener supports the
  Shanghai-era methods used by lighthouse-pulse.
- Discover execution peers, verify a state probe before admitting a serving
  peer, and remember serving peers across starts. Use `--peers` for configured
  peers, `--no-discovery` to disable discovery and `--no-transaction-relay` to
  disable transaction relaying.
- Install LitePulse and lighthouse-pulse as system or user services with one
  command on Linux with systemd. The installer verifies archive checksums and
  supports local archives. The service command manages both units and can wait
  for a verified balance read. Release builds package static Linux binaries for
  x86-64 and arm64. A Dockerfile and Compose profile are available.
- Serve `/ready`, `/api/status`, `/metrics` and `/dashboard`. Apply the configured
  HTTP Host and CORS allowlists and JWT access rules.
- Add a release-candidate conformance workflow against the Go service on
  PulseChain mainnet. It compares block-pinned and constant answers and retries
  pairs left pending by peer availability or lost readiness. It saves the final
  LitePulse status and scans results and service logs for peer addresses.
  Conformance run [47563225083](https://github.com/TheDarkLightX/LitePulse/actions/runs/47563225083)
  on `159e9f3` matched all 40 block-pinned and all 20 constant pairs, with zero
  differences. One moving-head balance pair went unanswered when the harness
  stopped both services. The log check passed, LitePulse's peak RSS (VmHWM) was
  76.0 MB, and it recorded zero restarts in that run.

### Changed

- State and history reads can wait for a busy peer within the caller's deadline.
  Waiting callers take free peers in arrival order, with a new head fetch
  taking priority. Older-header backfill, history prefetch and state probes
  yield to waiting callers. A caller's verified state read or call can refresh
  readiness while the background probe yields.
- Keep newer block bodies and receipts by evicting the oldest held data first.
  Readers keep their budget charge until release. Prefetch fills from the head
  downward. A read that needs evicted data fetches it again or refuses, and log
  ranges require complete coverage. The status window reports `bodiesFrom`
  and `receiptsFrom`, the lowest canonical blocks whose data is held.
- Reserve a public HTTP slot for status while RPC slots are occupied. The
  public RPC default is six, matching Chromium and Firefox's ordinary HTTP
  connection group. The Engine listener has a separate adjustable default of
  four connections as a worker and buffer sizing choice.
- Log peer attempts by hex node ID. Remove the unused `verified` counters and
  dashboard proof rows. The `retainedMemory` status object reports per-store
  memory instead of the old aggregate cache field and dashboard meter.
- Preserve the install record on a plain uninstall so reinstall can reuse its
  settings. `--purge` removes that record and the service data. Installer
  `--help` exits before downloading, and `--dry-run` exits after printing the
  unit files.
- Build the Go service with Go 1.27 in CI. Vendor updated modules and the
  go-pulse STUN and p2p-security patches. Reject unusable Beacon and upstream
  URLs at Go startup. Ship the patched Rust cryptography dependencies with
  source and advisory checks. See the repository README for the patch record.

### Fixed

- Request skipped execution headers with a new head. An empty or short range
  reply falls back to fetching the single head, and background backfill can
  close the gap.
- Refuse block-number reads when the number lies in a header gap. Transaction
  hash lookups return null when the transaction has not been indexed, and
  refuse if an evicted body could contain it. Uncle counts resolve the
  specified header before reporting zero.
- Encode whole `eth_feeHistory` gas-used ratios the same way as the Go service.
- Back off on HTTP accept errors and use monotonic elapsed time to preserve
  head freshness checks across backward clock steps. Exercise peer, Beacon,
  host and caller faults with seeded tests and loopback scripts. Reliability
  run [47563224415](https://github.com/TheDarkLightX/LitePulse/actions/runs/47563224415)
  passed the 100,000-seed run and the loopback scripts on `159e9f3`.
  [Checks 47563226871](https://github.com/TheDarkLightX/LitePulse/actions/runs/47563226871)
  passed on the same commit.

### Documentation

- Align the service and installer help, quick start, supported methods,
  refusal messages, flags and status fields with the shipped behavior.
  Explain the configurable connection and memory limits, the moving-head
  reliability checks and the reproducible [speed comparison](bench/results/2026-12-04).
- Document how the Go fixed-peer measurement profile constrains exposure
  and when to replace a saved node key.
- Generate the draft release notes from this changelog after verifying that
  the tag, crate and installer name the same version.

### Known limits

- The command-to-verified-read time depends on finding peers that serve state.
  On the two mainnet conformance runs it ranged from 934 s in
  [47547452039](https://github.com/TheDarkLightX/LitePulse/actions/runs/47547452039)
  to 3,358 s in
  [47563225083](https://github.com/TheDarkLightX/LitePulse/actions/runs/47563225083).
- The vendored go-pulse code in the Go service still has the open
  GO-2026-4508 advisory. Go Ethereum fixes it in v1.17.0. The Go section of the
  [repository README](README.md#the-go-service-pulsechain-lite-rpc) explains
  the fixed-peer measurement profile's exposure limits and the node-key
  replacement guidance. [Go advisory](https://pkg.go.dev/vuln/GO-2026-4508)
