# LitePulse reliability

This page states what the Rust service promises when its peers, its Beacon
node, its host or its callers misbehave, which check backs each promise, how
to run those checks again, and what they do not cover.

## Promises

| Promise | Statement |
| --- | --- |
| S1, checked answers | Every successful chain-data answer comes from a value the verification kernel checked against the pinned head's root, or from a checked header, body or receipts commitment. A transport success or an empty peer reply is never an answer. |
| S2, no stale answers | When the checked head is older than 90 seconds, `latest` and `pending` state reads are refused and readiness is false. Age is checked when the reply is formed and when readiness is read, so a head that ages during a slow exchange is refused too. The 90 seconds come from [Go readiness](../../pulselite/internal/status/status.go#L34). |
| S3, bounded resources | Memory, open files, threads and the data directory stay within their limits under every fault below. Retained stores are charged against the [retained-memory ceiling](README.md#status), connections against `--http.max-connections`, and the data directory against the configured disk limit. Sampled maxima are observations, not lifetime peaks. |
| P1, recovery | Once a fault clears and an honest peer and a Beacon node with a fresh head are reachable, readiness and a checked answer return on the same process, with no restart. |
| P2, timely replies | Every accepted request ends with an answer or a typed refusal by its deadline: 25 seconds for chain RPC (the Go service's `RPCEVMTimeout` plus its 5-second handler margin), and the same budget for reading a request body and for writing each reply. A process that is paused or killed cannot reply while it is stopped; that case is reported apart. |
| P3, restart | After an abrupt stop at any point, the service restarts on the same data directory with no cleanup and serves a checked answer. |

A service that refuses everything would keep S1 and S2 and could keep P2. It
fails P1 and P3, because both require a checked answer. Every fault check
below therefore ends with a correct answer through the service, not only with
the absence of a wrong one.

## Evidence labels

| Label | Meaning | Where it runs |
| --- | --- | --- |
| unit | A deterministic test of one behavior. | `cargo test` |
| seeded | A test that draws a fault schedule from a seed. A test clock decides when each reply arrives, so a seed replays exactly. | `cargo test` (one seed per fault class, and every ordered pair of peer faults); longer runs on schedule |
| table | Every transition of an exhaustive finite model of the peer lifecycle, checked row by row against the Rust code. | `cargo test` |
| loopback | Real processes on 127.0.0.1: the service, a Go fixture peer and a fixture Beacon node, with faults applied by the test. Every chain-data answer is compared with the fixture's known value. | on demand, and on schedule |
| open | Not covered; see the last section. | |

## Faults and their checks

### Peers

| Fault | Behavior | Evidence |
| --- | --- | --- |
| Refused connection, silent peer, stall mid-message, close mid-exchange, empty reply, oversize reply | The attempt fails; the next eligible peer gets the rest of the budget. With no peer left, a typed refusal before the deadline. | seeded: `peers::tests::seeded_peer_fault_schedules` |
| Slow but honest reply | Used, if checked before its attempt deadline. A value checked as the deadline expires is still the answer; no new attempt starts after it. | seeded: same test; unit: `peers::tests::request_model_traces_replay_through_the_exchange_loop`, `peers::tests::no_attempt_starts_once_a_clock_read_reaches_the_deadline` |
| Invalid proof, proof for another root | Refused by the kernel; never an answer. | seeded: same test; loopback: `bad-admission`, `bad-serving-reply` |
| A fault on each of two peers at once | The first honest peer answers; with none, a typed refusal (deadline or exhausted). | seeded: every ordered pair of the ten peer faults |
| All peers disconnect, then return | Readiness clears; requests are refused; readiness and a checked answer return without a restart. | loopback: `all-peers-disconnect`, `all-peers-reconnect`, `all-peers-return` |
| Peer lifecycle under any sequence of dial, admission, failure and rest events | Each state change matches the model's table. | table: `lifecycle::tests::peer_transitions_match_finite_cases` |

### Beacon

| Fault | Behavior | Evidence |
| --- | --- | --- |
| Unreachable | The consensus check fails; the head ages out at 90 seconds and `latest` is refused; service returns when Beacon does. | loopback: `beacon-stale`, `beacon-back` |
| Slow (past the 15-second Beacon deadline), error status, oversize, malformed | The poll fails and readiness reports it; reads answer from the still-fresh checked head, or are refused once it is stale. Readiness returns with a healthy Beacon. | seeded: `head::beacon::tests::seeded_beacon_fault_schedules`; loopback: `beacon-slow`, `beacon-status`, `beacon-oversize`, `beacon-malformed` |
| Head goes back, head jumps ahead, two heads at one height | A head no peer can serve with a matching header is never adopted. A second head at the same height that a peer does serve may be adopted. Answers stay correct throughout. | loopback: `beacon-head-goes-back`, `beacon-head-jumps-ahead`, `beacon-two-heads-one-height` |

### Host

| Fault | Behavior | Evidence |
| --- | --- | --- |
| Pause until the head is stale, then resume | On resume, `latest` is refused as stale and readiness is false; a fresh head restores both on the same process. | loopback: `pause-past-head-age` |
| Abrupt stop (idle, request in flight, seeded points during startup), then restart | The restart on the same data directory reaches readiness and a checked answer. | loopback: `abrupt-stops` (cut points fixed by `--seed`) |
| Every data-directory state a stop can leave while the node key is written | A start reaches readiness and a checked answer; a published key is kept. A staging file left by a stop stays on disk. | loopback: `crash-states` |
| Open-file limit just above steady use | No wrong answer, and the service serves afterwards. Callers it cannot accept wait in the listen queue: after a descriptor error the accept loop waits 10 seconds before it tries again, so a caller can time out without a reply. | loopback: `open-file-limit` |
| Memory limit below steady use | Under half the resident set the service keeps serving correct answers; under half its anonymous memory the kernel stops it before it serves. A restart without the limit on the same directory serves. | loopback: `memory-limit` (needs `systemd-run --user`) |
| SIGINT or SIGTERM during a request | Listeners stop; active handlers drain for up to ten seconds. | unit (runtime); loopback: `sigterm-in-flight` |
| Disk limit exceeded at start or at runtime | Startup refuses; at runtime the process exits nonzero. | unit (disk); loopback: `disk-limit-at-start`, `disk-limit-at-runtime` |

### Callers

| Fault | Behavior | Evidence |
| --- | --- | --- |
| Stall inside the request body | `408 Request Timeout` at the body deadline, then the connection closes. | unit: `serve::tests::a_caller_that_stalls_inside_its_body_gets_a_timeout_reply`; loopback: `stalled-bodies-hold-every-slot` |
| Stop reading replies | The connection is released at the write deadline, for the interim `100 Continue` reply as for every other reply. | unit: `serve::tests::a_caller_that_stops_reading_releases_its_connection_at_the_write_deadline`, `serve::tests::a_caller_that_stops_reading_before_the_interim_reply_is_released_at_the_write_deadline`; loopback: `slow-readers-hold-every-slot` |
| Leave mid-body | The connection slot is released at once. | loopback: `departure-mid-body` |
| Oversize body | `413` without reading the body. | loopback: `oversize-body` |
| Many callers at once | Each is answered correctly or turned away; the service serves afterwards. | loopback: `burst` |
| Service paused across a caller's deadline | No reply while paused; `408` after resume. | loopback: `paused-across-the-body-deadline` |

## Running the checks again

**Unit, seeded and table checks** run with the workspace tests:

```sh
cargo test --locked --workspace
```

By default each seeded test runs one seed per fault class, and the peer test
also runs every ordered pair of peer faults once. To run more seeds, or to
replay the seed a failure names:

```sh
LITEPULSE_FAULT_SEEDS=100000 cargo test --locked -p litepulse seeded_
LITEPULSE_FAULT_SEED=1234 cargo test --locked -p litepulse seeded_
```

A failing seed prints `failing schedule: LITEPULSE_FAULT_SEED=<seed>`.

**Loopback checks** need the Rust service, the Go fixture peer and Python 3.12.
They bind only 127.0.0.1 and start every process they fault.

```sh
cargo build --locked -p litepulse
(cd pulselite && go build -mod=vendor -o "$TMPDIR/litepulse-fixture" \
  ../crates/litepulse/tests/fixtures/peer.go)
python3 -B crates/litepulse/tests/loopback_faults.py --service target/debug/litepulse \
  --peer "$TMPDIR/litepulse-fixture" --tmpdir "$TMPDIR"
python3 -B crates/litepulse/tests/loopback_beacon_host.py --service target/debug/litepulse \
  --peer "$TMPDIR/litepulse-fixture" --tmpdir "$TMPDIR" --seed 0
python3 -B crates/litepulse/tests/loopback_callers.py --service target/debug/litepulse \
  --tmpdir "$TMPDIR"
```

Each script prints one JSON line per case and exits nonzero if any case fails.
`loopback_beacon_host.py --only abrupt_stops --seed N --cuts K` runs K seeded
stop points; the memory case needs `systemd-run --user`.

**Scheduled run.** [`.github/workflows/reliability.yml`](../../.github/workflows/reliability.yml)
runs the seeded tests with more seeds and the loopback checks once a week, and
can be started on demand with a chosen seed count.

## Not covered

- **The live network.** No check applies faults to public peers or a public
  Beacon node; all peers and Beacon nodes are local fixtures.
- **Wall-clock steps.** Deadlines use the monotonic clock, but head age uses
  wall time; a clock step is not exercised.
- **A full filesystem.** The disk checks use the configured limit, not a
  filesystem that runs out of space.
- **A stopped process.** No reply can arrive while the service is paused or
  killed; P2 is checked for the running process only.
- **Callers the service has not accepted.** P2 starts when a connection is
  accepted. Under descriptor exhaustion a caller can wait in the listen queue
  past its own timeout.
- **Lifetime peaks.** Resource figures are sampled, so a short spike between
  samples can be missed.
- **Faults outside the listed sets.** The model and the seeded schedules cover
  only the faults named above, and the loopback fixture serves one account.
