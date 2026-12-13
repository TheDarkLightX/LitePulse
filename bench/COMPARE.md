# LitePulse paired comparison v1

Run the Go and Rust clients on one Linux machine, against the same PulseChain
heads and fixed serving-peer roster. This runbook covers wallet JSON-RPC latency,
conformance, peer work where reported, and process resources.

## Prepare the inputs

- Use Python 3.12, Git, Linux `taskset`, Go 1.27 and the Rust toolchain pinned
  by this checkout. Build both services and the driver from the revisions you
  plan to report. The manifest records this checkout's commit and the binaries'
  versions, SHA-256 digests and sizes.
- Run a synced lighthouse-pulse with Beacon REST on a numeric loopback address
  and an explicit port. Have a separate, ready wallet RPC on loopback for
  sampling recent blocks. Using a measured client as the sampler changes its
  cache history.
- Supply a private file with one complete numeric enode URL per line. Blank
  lines and comment lines are ignored. Both services use that roster. The
  interfaces use ephemeral loopback ports. The supplied Beacon and sampler
  can continue to use their own existing ports.
- Choose equal-size CPU sets for the arms and a set for the driver, freezer and
  relay. All CPUs must be in the runner's allowed affinity. Reserve equivalent
  cores if possible and record overlap if resources are shared.
- Set the Rust service's deployment limits for the Beacon response, the state
  cache, the code cache and retained execution read sets. Their units and flags
  are in the [Rust service guide](../crates/litepulse/README.md). Supply matching
  overrides for common data windows and hard disk limits. RPC defaults are
  already matched for those settings. Cache and execution settings are specific
  to each implementation and their effective policies can differ.

Build from the repository root.

```sh
(cd pulselite && go build -mod=vendor -o ../pulselite-go ./cmd/pulselite)
cargo build --locked --release -p litepulse -p litepulse-bench
```

## Run

Use a new output path and a local filesystem with space for both data
directories. Set the shell variables below to the paths, URLs, CPU lists and
limits for this run. Give the Go and Rust service arguments as repeated
`--go-arg=TOKEN` and `--rust-arg=TOKEN` options, one per argument token.
Arguments are passed through in order, including separate values. Service
working directories are the output directory. Use absolute runtime paths
for external files. The runner controls launch, listener, peer, Beacon,
and logging flags.

```sh
python3.12 bench/compare.py spawn \
  --go ./pulselite-go --rust ./target/release/litepulse \
  --driver ./target/release/litepulse-bench \
  --beacon "$BEACON" --peers "$PEER_FILE" --sampler "$SAMPLER" \
  --out comparison-trial --replicates 2 --cohorts 1 \
  --go-cpus "$GO_CPUS" --rust-cpus "$RUST_CPUS" --driver-cpus "$DRIVER_CPUS" \
  --startup-seconds "$STARTUP_SECONDS" --min-free-bytes "$MIN_FREE_BYTES" \
  --rust-arg=--http.max-connections --rust-arg="$HTTP_MAX_CONNECTIONS" \
  --rust-arg=--beacon.max-response-bytes --rust-arg="$BEACON_MAX_RESPONSE_BYTES" \
  --rust-arg=--headers.cache-bytes --rust-arg="$HEADERS_CACHE_BYTES" \
  --rust-arg=--history.body-cache-bytes --rust-arg="$HISTORY_BODY_CACHE_BYTES" \
  --rust-arg=--history.receipt-cache-bytes --rust-arg="$HISTORY_RECEIPT_CACHE_BYTES" \
  --rust-arg=--state.cache-entries --rust-arg="$STATE_CACHE_ENTRIES" \
  --rust-arg=--state.cache-bytes --rust-arg="$STATE_CACHE_BYTES" \
  --rust-arg=--state.code-cache-bytes --rust-arg="$STATE_CODE_CACHE_BYTES" \
  --rust-arg=--exec.read-set-bytes --rust-arg="$EXEC_READ_SET_BYTES"
```

The Rust service refuses to start without each of these limits. Its
[README](../crates/litepulse/README.md) says what each one bounds.

For a full run choose the replicate count and cohort count in advance.
`--targets comparison-trial/summary.json` carries the trial's per-stratum
sample-size targets into the full-run report. The summary also includes
targets recomputed from the rows it describes. If a tested resource profile
needs overriding, record the chosen Go and Rust settings in the run command.

`attach` accepts `--upstream URL --candidate URL` instead of service binaries,
Beacon, peers and service CPU sets. It neither starts nor stops those services;
start an attached Rust service with `--no-transaction-relay`.
Use the same sampling options or repeat `--workload FILE` to run one already
frozen workload per cohort. Optionally pass `--upstream-ready URL` and
`--candidate-ready URL` for HTTP 200 readiness checks. Attach mode measures
where the driver runs and has no process resource samples from either service.

## What happens

The Go arm starts in read-only fixed-peer mode with fresh data; that mode never
broadcasts a transaction. The Rust arm starts with `--no-transaction-relay`, so
neither arm sends anything to the network. The relay starts
once the Engine listener is known. The Rust arm starts at least 35 seconds after
the Go listeners are observed. The vendored server throttles repeated inbound
attempts from an Internet address for 30 seconds, and its dialer remembers a
dial for 35 seconds. Startup separation reduces contention between the
processes. Individual peer dial times can vary.
[Inbound interval](../pulselite/vendor/github.com/ethereum/go-ethereum/p2p/server.go#L53)
[LAN exception](../pulselite/vendor/github.com/ethereum/go-ethereum/p2p/server.go#L847)
[Dial history](../pulselite/vendor/github.com/ethereum/go-ethereum/p2p/dial.go#L39)

Both arms must pass readiness before sampling. For each cohort the runner takes
a new snapshot, freezes the workload and checks that both arms recognize its
anchor. It retains explicit case selection reservations across cohorts. The
driver rechecks the anchor before dispatch, alternates which arm goes first per
case, and flips the starting arm between cohorts. The runner checks the anchor
again afterward. It polls readiness while sampling and driving. An interruption,
readiness loss or a disk free-space stop keeps the sealed schedule and complete
prefix of rows. The runner stops and reaps what it launched.

The runner spaces workload dispatches by at least 500 ms, with one request in
flight globally. Sampler calls leave a 500 ms gap after completion. The
500 ms interval follows the Go SNAP hedge interval. The client allows 26 s per
request, which includes the Go 20 s EVM budget, the 5 s HTTP allowance and 1 s
for local transport. If you change the Go EVM deadline, set
`--timeout-ms` to the new deadline plus 6 s and record the profile.
The same client deadline applies to both arms. The head-change control waits up to 90 s.
Readiness polls use the Go service's 5 s cadence.

Two limits are yours to state, because nothing outside your machine defines
them. `--startup-seconds` is how long each service may take, from its start, to
open its listeners and to pass readiness for the first time. `--min-free-bytes`
is the free space below which the run stops, checked on the root filesystem
and on the output filesystem. Zero turns that check off. The manifest records
both values.
[SNAP hedge](../pulselite/internal/p2pnet/node.go#L862)
[EVM budget](../pulselite/internal/config/config.go#L131)
[HTTP allowance](../pulselite/cmd/pulselite/main.go#L344)
[Readiness timing](../pulselite/internal/status/status.go#L35)

### Head feed

The runner's Go arm has its own Engine listener and JWT secret. The public
[head feed](head_feed.py) reads
`GET /eth/v1/beacon/blinded_blocks/head` from the configured loopback Beacon
REST endpoint every 10 s. It sends one authenticated JSON-RPC
`engine_forkchoiceUpdatedV2` to that arm's loopback Engine listener. The Beacon
execution block hash becomes `headBlockHash`. The safe and finalized hashes
are zero and payload attributes are null. The feed supplies the head
announcement. The execution client still fetches and checks execution data
through its configured backend. A feed row may show Engine status `SYNCING`.
The Rust arm reads Beacon REST itself.
[Go follower cadence](../pulselite/cmd/pulselite/main.go#L302)
[Go Engine lookup budget](../pulselite/internal/engineapi/api.go#L404)

## Read the report

| Endpoint | Meaning |
| --- | --- |
| E1 | Warm state reads, calls and estimates |
| E2 | Fee suggestions, fee history, blocks, receipts and logs |
| E3 | First sampled state reads, calls and estimates |
| E4 | First read of a primed key after a canonical head successor |
| E5 | Startup with remembered peers, requiring a separate repeated-start experiment |
| E6 | Observed fresh-data time to ready, reported per arm for this run |

The latency table keys every stratum by endpoint, phase, scenario and method.
It counts scheduled pairs, including empty sample slots, then eligible pairs
whose successful replies have the same request and block evidence. Compared
pairs additionally have equal successful results. Unpinned fee suggestions are
diagnostic. They contribute no speed ratios. The report lists conformance
counts and identifies every differing pair, including diagnostic differences,
by run, cohort, case and raw RPC ID.

The arm latency columns use compared pairs. For an even sample the median is
the arithmetic mean of its middle two values. Nearest-rank p50, p90 and p99
are the observations at ranks ceil(q × n), and max is the last observation.
The p99 tail-exposure floor is 299 draws. With two or more compared pairs the
report also estimates the registered target from the maximum of the endpoint
and paired sample sizes, each using
`ceil((1.96 × sample_sd(log latency or ratio) / log(1.10))²)` and the tail floor.
Precision and tail exposure depend on the sampling assumptions.

Go divided by Rust is the speed ratio. One estimate divides the two arm
medians. Its percentile-bootstrap interval resamples pairs with replacement
9,999 times, then uses the 250th and 9,750th sorted values. The other estimate
takes the median of per-pair ratios. Its order-statistic interval runs from
the k-th to the (n+1−k)-th sorted ratio, where k is the largest integer with
`P(Bin(n, 1/2) ≤ k−1) ≤ 0.025`. Both intervals require six pairs. At five,
the widest symmetric finite order-statistic interval has 93.75% coverage
under continuous IID sampling. The binomial interval gives at least 95%
coverage for a population median under IID sampling. The paired bootstrap
is an approximation for its distinct estimand.

- **At least 2x faster** requires both lower ends at least 2.
- **Faster** requires both lower ends above 1.
- **Slower** requires both upper ends below 1.
- **No difference shown** covers every other case, including a missing interval.
  Results with wide intervals can leave meaningful differences unresolved.

The bootstrap is reproducible from these bytes. Visit paired rows in manifest
SHA-256 order, then manifest cohort order, then frozen request order. For
each stratum initialize an independent stream. The SHA-256 input is the ASCII
string `litepulse-paired-bootstrap-v1`, a single zero byte, the stratum key
JSON array `[endpoint,phase,scenario,method]`, and an unsigned 64-bit
big-endian counter starting at zero. Use compact JSON with literal commas
and no spaces, and Python's `json.dumps(..., ensure_ascii=True,
separators=(",", ":"))` escaping. Interpret each digest in order as four
unsigned 64-bit big-endian words. Reject words at least
`2**64 - (2**64 % n)`. For each accepted word, use its remainder modulo n
as a zero-based index into the paired rows. Consume n accepted indices per
resample, keeping the same index for each arm, and continue the stream for
the next resample.

## Files and publication

| File | Contents |
| --- | --- |
| `manifest.json` | Versioned run metadata, binaries and commit, machine, process commands and timing, readiness, cohort schedule, file digests and exit statuses. Paths are relative aliases. The peer roster is represented by its count. |
| `cohort-*/snapshot.json` | Sampler's frozen blocks, probes and incoming cold-key reservations. Present for sampled cohorts. |
| `cohort-*/workload.json` | Requests, unavailable slots, anchor, optional snapshot digest and frozen cold-key reservations. |
| `cohort-*/rpc.jsonl` | Raw driver control and timed rows. See the [driver schema](../crates/litepulse-bench/README.md#raw-rows). |
| `readiness.jsonl`, `anchors.jsonl` | Observed readiness and before/after anchor checks, when reached. |
| `resources.jsonl` | Ready, per-cohort and final samples where reached. Linux RSS from `smaps_rollup` and `status`, high-water RSS, threads, CPU seconds since process start, allocated directory bytes and binary bytes. Missing measurements are null. |
| `head-feed.jsonl` | Loopback head delivery status or failure category for each poll. |
| `*.log` | Redacted tool and service diagnostics. |
| `upstream.trace.jsonl` | Optional Go request traces with `--traced`. Traced runs show counts and medians and suppress speed ratios. |
| `summary.json`, `RESULTS.md` | Machine-readable summary and Markdown tables. |

The scratch data and JWT are removed after the managed services stop. The
manifest's `private/`, `inputs/` and `tools/` paths identify roles and can
be mapped to the reader's files. Published inputs deliberately omit the peer
list and service secrets. Share the same roster through an authorized channel
when exact roster replay is possible.

`summary.json` uses schema `litepulse-compare-summary-v1`. The `runs` array
carries manifest digests, machine and profile metadata and cohort workload and
row digests. The `strata` array contains keys, counts, latency distributions in
nanoseconds, two estimates, corresponding interval bounds or null, the
verdict, registered and estimated targets, and peer work and reliability
summaries per role. Distribution objects give n, median, p50, p90, p99 and
max when observed. `conformance` contains overall counts. `differences`
contains row references. `resources` carries samples with their run number.
`speed_ratio_suppression` identifies the reason when estimates are withheld.
Resource and latency fields use different units as labeled. Peer trips
are completed exchanges and the comparable payload bytes are uncompressed
RLP. Missing reports differ from observed zeros.

Regenerate from the same frozen inputs at any time. Multiple run folders are
included in their entirety. The report suppresses pooled speed ratios when
machine, deployment or binary evidence differs or is unavailable.

```sh
python3.12 bench/report.py comparison-trial
python3.12 bench/report.py run-a run-b --out pooled-report
python3.12 bench/scan_results.py comparison-trial
```

### Draw the figure

```sh
python3.12 bench/chart.py comparison-trial/summary.json --out comparison-trial \
  --source "comparison-trial/summary.json"
```

This writes `comparison-light.svg` and `comparison-dark.svg`: one row for each
kind of request that has a compared pair, with both medians on a logarithmic
axis and, as text, the medians, the ratio of medians, its bootstrap interval
and the verdict. The order of the rows is fixed in the script and does not
depend on the results. No kind is left out; one the script has no name for
is drawn under its raw name. The same summary always gives the same bytes.
`--table FILE` also writes those rows as a Markdown table, with the same
order, rounding and words.

The scanner exits nonzero for known local identities, home paths, enodes,
non-loopback IP addresses and unscannable files. Use `--name` for the known
host or user names of a different capture machine. Inspect the results
folder before publishing.

## Release-candidate conformance

`conformance.py run` checks that the Rust service gives the Go service's
answers, pair by pair. It reuses this runbook's parts: `freeze_workload.py`
samples one cohort, `compare.py attach` sends both services each request
through the paired driver, and `report.py` decides which pairs are bound to
the same block. The [Conformance workflow](../.github/workflows/conformance.yml)
runs it on a fresh GitHub-hosted machine through
[check-conformance.sh](../deploy/scripts/check-conformance.sh). LitePulse
and lighthouse-pulse are installed by `deploy/install.sh --archive`. The Go
service is built from the same commit and runs in its default discovery mode
against the same lighthouse Beacon, on its own loopback ports, with the head
feed above. The run reads PulseChain mainnet and sends no transaction.

```sh
python3.12 bench/conformance.py run \
  --upstream "$GO_RPC" --upstream-ready "$GO_METRICS/ready" \
  --candidate "$RUST_RPC" --candidate-ready "$RUST_RPC/ready" \
  --driver ./target/release/litepulse-bench --out conformance-run --deadline "$DEADLINE"
```

`--deadline` is in seconds since the epoch. The run exits 0 when it passes
and 1 when it fails. `conformance.py reserve` prints the longest one full
cohort can take.

**Cohorts.** A cohort samples the workload at the current head, so at a new
anchor, and sends it. Sampling has one extra attempt for a transient read,
paced like the original reads. It retries the same method and parameters
and checks the final anchor as usual. The comparison keeps its own handling
of unavailable pairs. These conditions leave pairs of a cohort unjudged
and send their families to the next cohort:

- **A peer-availability refusal** on either side: application error `-32000`
  with one of the Rust service's messages for "no peer or head can serve this
  now", exactly as the [refusal table](../crates/litepulse/README.md#refusals)
  lists them: `every serving peer is answering another request`,
  `no eligible idle peer slots`, `no verified serving peers`,
  `no head yet: waiting for the consensus client` and
  `latest verified head is stale`.
- **Reference unavailable.** The Go service returned null, an RPC error or an HTTP error
  while LitePulse returned a non-null answer supported by block evidence.
  The next eligible cohort tries that family under the same pace and
  deadline. An unavailable reference supplies no identical pair. Two
  unequal non-null answers and a LitePulse null against a reference answer
  count as differences.
- **A cohort that stops**, for example when a service loses readiness: its
  pairs not sent, not answered, or answered without block evidence (the anchor
  was not confirmed after the requests) are left. Its judged pairs stand.

The next cohort waits until both services are ready again, then samples and
sends every case of each family left: a family is a case's cold, warm and
head-change cases (the same case name without its phase), so a warm case is
never sent without its cold case. Cohorts continue until no family is left
and one cohort has completed, or until the services are not ready in time for
the next cohort to finish before the deadline. Its time is the sampling plus
the driving time of the families it sends, counted as for `reserve`.

**Dial and recovery measurements.** Conformance can select LitePulse's
execution peer dial mode. The default input uses the service's shipped
default. The effective mode and exposure ceilings appear in the request
trace header and the results. The trace records dial launch batches and
uses the service entry clock for verified request timing.

With recovery measurement selected, the harness checks that the service
armed its operator control and sends one local service-manager signal
after a successful comparison. The peer manager pauses new dials, drains
prior attempts, then retires all serving slots together. The process
continues with the same dial policy. The harness probes paced, pinned
wallet reads and joins a checked result to the retirement marker on the
trace clock. The recovery read window uses the largest observed default
install-to-read timing in the fit cohort, rounded up. The comparison
reserves this window and the local control time in advance. Incomplete
measurements carry an explicit outcome in the dial result artifact.

**Request set.** Every method the Rust service checks is asked on every case
of the frozen workload ([WORKLOAD.md](WORKLOAD.md)), with one replicate, at
one anchor block. The workload's 13 scenarios cover the state methods, fee
history, the fee suggestions, `eth_getBlockByHash`, `eth_getLogs` and
`eth_getTransactionReceipt`. `extend` adds the other checked block methods
beside each case of a source scenario, with that case's block or transaction:

| Source scenario | Added methods |
| --- | --- |
| `block` | `eth_getBlockByNumber` with full transactions, and the transaction and uncle counts by block hash and by block number |
| `receipt` | `eth_getTransactionByHash`, `eth_getTransactionByBlockHashAndIndex`, `eth_getTransactionByBlockNumberAndIndex` and `eth_getBlockReceipts` |

Methods whose answer depends on no block are compared as constant pairs, in
the cold and warm phases: `eth_chainId`, `net_version`, `eth_accounts`,
`eth_mining`, `eth_hashrate`, and `web3_sha3` with five inputs (empty, one
byte, the JSON-RPC specification's `hello world`, and 135 and 136 bytes, the
two lengths around Keccak-256's 136-byte rate). A head-change case names the
block parameter the driver moves to the new head, so a constant has no
head-change case.

A test compares the methods in the Rust service's dispatch with the compared
methods plus `NOT_CHECKED`, which names the reason for each method left out:
`eth_sendRawTransaction` would send a transaction; `web3_clientVersion` names
each program; `eth_blockNumber`, `eth_syncing` and `net_peerCount` describe the
node's own head, progress and peers (the Go service always answers `0x0` for
peers); and `net_listening` says whether the node accepts connections, which
the Go service does on its devp2p port and LitePulse, which only dials out,
does not. The Go service has no counterpart to the Rust extension
`litepulse_getAccount`. The Rust request fixture checks its balance and
nonce against the two individual reads at the same pinned block.
The Go service is the sampler: the machine has no third wallet RPC,
and its changed cache history only matters to speed, which this run does not
report.

**Block evidence.** A pair counts as block-pinned when `report.py` finds the
same block evidence in both replies; a constant method's pair needs none, and
its basis is `constant`. Besides the rules above, the added methods are bound
as follows. A block number is bound when both services
confirmed the anchor before and after the driver and the snapshot links that
number to the anchor. A block hash is bound when the snapshot holds it. Block
receipts are bound when every receipt names the requested block. A
transaction is bound when both replies name the same block, the requested
hash, or block and index, matches the snapshot, and a block given by number
meets the rule for numbers.

**Pass rule.** The run passes only when:

- every block-pinned and every constant pair is identical: both services
  answered, and their results are the same canonical JSON bytes (object
  members sorted, no white space, each number spelled as the service wrote
  it, strings escaped as `json.dumps` escapes them). The driver's rows keep
  each service's number spelling but not its member order, so member order
  is not compared;
- every compared method has at least one identical pair;
- at least one cohort completed rather than stopped; and
- each completed cohort's anchor block was confirmed on both services.

A different value, a different number spelling (such as `0` and `0.0`),
different revert data, or one service answering where the other refused,
fails the run in any cohort, stopped or not, and each is listed by method
and case. Reported and never failed: the unpinned fee suggestions, pairs both
services refused with the same error class or reverted with the same data,
pairs where a service gave no answer, replies without block evidence, cases
the sampler could not fill, and pairs left to a later cohort, each with the
cohort that sent its family again or the note that none did before the
deadline.

**Outputs.** `verdict.json` (schema `litepulse-conformance-v1`) holds the
counts for the block-pinned and the constant pairs and per method, with each
method's group, every difference, each cohort with its anchor, status and
stop reason, the pairs left to a later cohort, the families still left at the
end, and the methods not checked. Each `cohort-N/` holds `inputs/` (the
snapshot, the frozen workload and the workload sent: the extended workload,
or after the first cohort its families left) and `comparison/`, the
`compare.py` folder with its report. `conformance.py verdict` judges such
folders again, given in the order they ran. The workflow adds
`results.txt` with one line per result, `memory.json` and
`memory-samples.txt` for LitePulse's resident memory (VmRSS every 5 s, the
readiness polling cadence, from before its unit starts until the finish step;
its VmHWM; systemd's MemoryPeak for its unit; and its restart count, which
must be zero), and the head feed's rows. The time to readiness is the
installer's line `one command from an empty folder to a verified read`, and
the Go service's time to `/ready` is beside it. The folder is scanned with
`scan_results.py` before it is kept, and LitePulse's logs are checked for
other hosts' addresses as in the Install workflow.

**Limits.** The job may run GitHub's limit for one job, 360 minutes, unless
`job_minutes` says less. The deadline for every wait is the job's start plus
that limit, less the finish step's three stops (each within `STOP_SECONDS`)
and the measured time of its logs check and of keeping the results. The
readiness waits end `conformance.py reserve` seconds before that deadline, so
the comparison keeps the longest one full cohort can take: each sampler call,
request and control read at the 26 s client deadline plus the 500 ms pace,
including one sampling retry, each readiness check at the 5 s local timeout, and the 90 s head-change wait.
Later cohorts run only when they fit before the same deadline.

## Scope of the comparison

This is a sample of one machine and its run hours. The peer roster,
the network, the chain and client cache state can change. A longer run
crosses more of those changes. It does not establish independence between
adjacent observations. Cold draws need new explicit keys, and shared
EVM dependencies, readiness and background following can still warm data.
Small or exhausted sample pools appear in the schedule and can leave a
stratum below target. Trace output adds work and changes latency.

Choose cohorts that fit the recent state window. The Go default is 120
blocks and PulseChain targets 10 s blocks. There can be up to five complete
history draws in a 20-block sample because the four history scenarios
reserve distinct block hashes. Allow for sampler time, RPC completion,
the head-change barrier and anchor checks when sizing a cohort. Cross-cohort
reservations can further limit coverage. The run records the actual coverage.
[State window](../pulselite/internal/config/config.go#L119)
[Target block time](../pulselite/internal/status/status.go#L35)
[Workload rules](WORKLOAD.md)

An empty peer file selects an offline lifecycle diagnostic. Go uses a local
RPC refusal fixture and Rust runs its source-free HTTP listener. Both real
binaries otherwise reject an empty peer roster with fresh data. This profile
can exercise the relay and readiness deadline without any devp2p connection.
