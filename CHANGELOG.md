# Changelog

## Unreleased

### Added

- Opt in to JSON-RPC request decision traces with `--trace-requests PATH`.
  Record block pins, cache verdicts, peer ranks, waits, checked attempt outcomes
  and final response fingerprints. Report dropped trace records in `/api/status`.
  Conformance saves and checks the trace alongside the paired results.
- Opt in to peer-order measurement for uncached balance and nonce reads.
  Conformance can record a second peer's checked result on an isolated session.

## Unreleased

### Documentation

- Document measured connection and Beacon boundaries and the retained cache
  costs of a verified block window, state witness, and call replay. The
  [limit measurements](bench/LIMITS.md) include the commands and recorded
  inputs. Existing flags keep their defaults.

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
