# LitePulse paired comparison v1

Run the Go and Rust clients on one Linux machine, against the same PulseChain
heads and fixed serving-peer roster. This runbook covers wallet JSON-RPC latency,
conformance, peer work where reported, and process resources.

## Prepare the inputs

- Use Python 3.12, Git, Linux `taskset`, Go 1.24.4 and the Rust toolchain pinned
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
