# LitePulse reliability

This page states what the Rust service promises when its peers, its Beacon
node, its host or its callers misbehave, which check backs each promise, how
to run those checks again, and what they do not cover.

## Promises

| Promise | Statement |
| --- | --- |
| S1, checked answers | Every successful chain-data answer comes from a value the verification kernel checked against the pinned head's root, or from a checked header, body or receipts commitment. A reply supplies an answer only after the kernel accepts its evidence, including authenticated absence. |
| S2, no stale answers | When the checked head is older than 90 seconds, `latest` and `pending` state reads are refused and readiness is false. Age is checked when the reply is formed and when readiness is read, so a head that ages during a slow exchange is refused too. Age is read from the later of the wall clock and the moment the head was accepted (the later of its timestamp and the wall clock then) plus the monotonic time since, so a backward wall-clock step cannot move the age below that elapsed-time floor. The 90 seconds come from [Go readiness](../../pulselite/internal/status/status.go#L34). |
| S3, bounded resources | Retained stores are charged against the [retained-memory ceiling](README.md#status), connections against their RPC or Engine cap, and the data directory against the configured disk limit. The fault fixtures also sample memory, open files and threads. These samples give observed maxima. |
| P1, recovery | Once a fault clears and an honest peer and a Beacon node with a fresh head are reachable, readiness and a checked answer return on the same process, with no restart. |
| P2, timely replies | Every accepted request ends with an answer or a typed refusal by its deadline: 25 seconds for chain RPC (the Go service's `RPCEVMTimeout` plus its 5-second handler margin), and the same budget for reading a request body and for writing each reply. A process that is paused or killed cannot reply while it is stopped; that case is reported apart. |
| P3, restart | After an abrupt stop at any point, the service restarts on the same data directory with no cleanup and serves a checked answer. |

A service that refuses everything would keep S1 and S2 and could keep P2. It
fails P1 and P3, because both require a checked answer. Every fault check
below therefore ends with a correct answer through the service, not only with
the absence of a wrong one.

## Checked Rust decisions

The [proof cores](../litepulse-proof-core/src) use Verus contracts around
the same executable Rust bodies that Cargo compiles into the service and
verification kernel. Cargo erases the proof syntax with the upstream
macros. [The CI job](../../.github/workflows/checks.yml) pins Verus
`0.2026.11.29.f823b28`, verifies the release archive's SHA-256, and
installs its Rust 1.100.0 toolchain. Run the same check from the
repository root with that release and its toolchain installed:

```sh
sh deploy/scripts/check-verus.sh "$VERUS"
```

Set `VERUS` to the installed checker binary. The script uses one verifier
worker to fit a single CPU and the release's default solver allowance.

| Checked decision | Trusted inputs and boundary |
| --- | --- |
| A verified state token reaches the RPC renderer only for the pinned root. A trie walk follows the committed key, validates nested canonical RLP, and distinguishes inclusion, exclusion and a missing witness. | The caller supplies the authoritative root and key. Keccak supplies the digest and the node source supplies available bytes. Allocation can cause a refusal. |
| A parent header matches the consensus nomination and the child's named parent digest and is exactly one height earlier. | The consensus client supplies the nomination, the decoder supplies the fields and Keccak supplies the digest. |
| Cache insertion and removal preserve height order. The scan picks the oldest eligible entry and reports the lowest held blocks. Charges stay within their arithmetic caps and a lease ticket can be consumed once. | The service supplies a stable index view and Rust supplies vector, atomic and reference-counting semantics. The owner of a reader-held value controls when it is released. |
| A monotonic acceptance floor bounds head age. A peer attempt requires a positive sampled remaining budget. The HTTP layout reserves a status slot and checks slot selection and counts. | The service wires public and Engine registries separately. Clock sampling, OS scheduling, listener admission and network delivery belong to the runtime. |

EVM execution, live peer availability and consensus finality remain
runtime boundaries. The [request-path fixture](src/rpc/request_path.rs)
and its [bounded referee](src/rpc/request_path/contract.rs) exercise
additional interactions among competing callers, changing heads and
evicted values.

## Evidence labels

| Label | Meaning | Where it runs |
| --- | --- | --- |
| unit | A deterministic test of one behavior. | `cargo test` |
| seeded | A test that draws a fault schedule from a seed. A test clock decides when each reply arrives, so a seed replays exactly. | `cargo test` (one seed per fault class, and every ordered pair of peer faults); longer runs on schedule |
| table | Every transition of an exhaustive finite model of the peer lifecycle, checked row by row against the Rust code. | `cargo test` |
| loopback | Real processes on 127.0.0.1: the service, a Go fixture peer and a fixture Beacon node, with faults applied by the test. Every chain-data answer is compared with the fixture's known value. | on demand, and on schedule |
| model | A finite model of the behavior, checked over every history of its declared faults: no history breaks the promise, and the service can always get back to a correct answer. | when the behavior changes |
| open | Not covered; see the last section. | |

## Faults and their checks

The fault checks expect zero wrong answers. **Recovers within** gives the
test bound and includes historical measurements where recorded. 25 s is the request deadline of P2. 20 s is two of the loopback
scripts' 10-second grace periods, and 55 s is their recovery limit: a
35-second redial allowance plus two grace periods.

### Peers

| Fault | Behavior | Recovers within | Evidence |
| --- | --- | --- | --- |
| Refused connection, silent peer, stall mid-message, close mid-exchange, empty reply, oversize reply | The attempt fails; the next eligible peer gets the rest of the budget. With no peer left, a typed refusal before the deadline. | 25 s per request (exactly at the deadline on the test clock; 4.1 s for a mid-exchange timeout on loopback) | seeded: `peers::tests::seeded_peer_fault_schedules` |
| Slow but honest reply | Used, if checked before its attempt deadline. A value checked as the deadline expires is still the answer; no new attempt starts after it. | 25 s per request | seeded: same test; unit: `peers::tests::request_model_traces_replay_through_the_exchange_loop`, `peers::tests::no_attempt_starts_once_a_clock_read_reaches_the_deadline`; model: the request loop |
| Invalid proof, proof for another root | Refused by the kernel; never an answer. | 25 s per request | seeded: same test; loopback: `bad-admission`, `bad-serving-reply` |
| A fault on each of two peers at once | The first honest peer answers; with none, a typed refusal (deadline or exhausted). | 25 s per request | seeded: every ordered pair of the ten peer faults |
| Every serving peer is answering other requests | A caller's read (state, a block with its transactions, a transaction in a block, receipts, logs, a call's state, a transaction's sender check) waits for a peer to finish while more than one reply timeout (4 s for blocks, receipts, account and storage proofs, 5 s for code) is left of its deadline, so an exchange it starts has the peer's full reply time; then a typed refusal (`-32000`). Every release of a peer wakes the waiting reads. Waiting reads take released peers in the order they first waited. A block read without full transactions does not wait: when no peer can send the body now, it answers with the header only, as the Go service does for a body it lacks. The follower's fetch of a new head's header waits as well, ahead of every waiting read, so it takes the first peer released. The 5 s slot hold and 4 s header reply timeout give a responsive singleton path a 9 s budget. A head jump can spend another 9 s on one optional range exchange. The combined 18 s is below the 30 s head-lag allowance, checked in `status.rs`. This holds for the service's pool, which opens sessions outside the slots; the fixed dial-on-demand pool that library callers can choose may also dial inside a slot. The follower's fetch of older headers, the history prefetch and the state probe never wait: they give way at once while any read waits, even to a peer just released, so they cannot make it miss its deadline. The state check keeps its last result, and callers' reads that a peer answers and that verify refresh it, so readiness holds while they succeed; once reads fail, it clears six blocks after the last success. | 25 s per request; a refusal 4 or 5 s before it (with each state reply held 2 s, 16 reads served and none refused in 30 s, slowest 2.0 s, debug build). The historical loopback study below observed at most two blocks of lag with up to eight readers | unit, for state and block reads: `peers::tests::a_read_that_finds_every_slot_held_waits_for_a_release`, `peers::tests::waiters_on_one_slot_take_it_in_turn_or_refuse_when_out_of_time`, `peers::tests::a_held_slot_is_in_use_and_a_waiting_slot_is_busy`, `peers::tests::a_shutdown_ends_a_read_waiting_on_a_held_slot`; unit: `peers::tests::background_work_gives_way_while_a_callers_read_waits`, `peers::tests::block_fetches_wait_only_for_a_caller`, `per_head::tests::background_receipts_give_way_to_a_fetch_in_progress`, `status::tests::verified_reads_keep_the_state_check_while_the_probe_gives_way`, `status::tests::the_state_check_expires_when_reads_fail_and_the_probe_gives_way`; unit, for the order: `peers::tests::a_head_fetch_waits_for_one_exchange_ahead_of_waiting_callers`, `peers::tests::waiting_callers_take_released_slots_in_arrival_order`, `peers::tests::a_caller_that_takes_a_slot_lets_the_next_take_another`, `follow::tests::the_head_fetch_waits_ahead_of_waiting_callers`, `follow::tests::backfill_gives_way_to_a_waiting_caller`; loopback: `busy-peer-ready` |
| All peers disconnect, then return | Readiness clears; requests are refused; readiness and a checked answer return without a restart. | 55 s after the peers return (36.1 s and 40.2 s measured) | loopback: `all-peers-disconnect`, `all-peers-reconnect`, `all-peers-return` |
| Peer lifecycle under any sequence of dial, admission, failure and rest events | Each state change matches the model's table; a silent peer never keeps an honest one from being dialled. | the honest peer is dialled once its turn comes (model) | table: `lifecycle::tests::peer_transitions_match_finite_cases`; model: the dial-slot view |

### Beacon

| Fault | Behavior | Recovers within | Evidence |
| --- | --- | --- | --- |
| Unreachable | The consensus check fails; the head ages out at 90 seconds and `latest` is refused; service returns when Beacon does. | refused from head age 91 s; 20 s after Beacon returns (9.9 s measured) | loopback: `beacon-stale`, `beacon-back` |
| Slow (past the 15-second Beacon deadline), error status, oversize, malformed | The poll fails and readiness reports it; reads answer from the still-fresh checked head, or are refused once it is stale. Readiness returns with a healthy Beacon. | 20 s after Beacon is healthy (2.8 to 5.1 s measured) | seeded: `head::beacon::tests::seeded_beacon_fault_schedules`; loopback: `beacon-slow`, `beacon-status`, `beacon-oversize`, `beacon-malformed` |
| Head goes back, head jumps ahead, two heads at one height | A head no peer can serve with a matching header is never adopted. A second head at the same height that a peer does serve may be adopted. A jumped head can arrive with its skipped headers. An empty or short range falls back to a checked singleton, leaving the gap to backfill. | 20 s (0 to 5.1 s measured) | loopback: `beacon-head-goes-back`, `beacon-head-jumps-ahead`, `beacon-two-heads-one-height`; unit: `follow::tests::a_two_block_head_jump_links_the_skipped_header_in_one_exchange`, `follow::tests::an_empty_or_short_range_retries_the_head_and_leaves_the_gap` |

### Host

| Fault | Behavior | Recovers within | Evidence |
| --- | --- | --- | --- |
| Pause until the head is stale, then resume | On resume, `latest` is refused as stale and readiness is false; a fresh head restores both on the same process. The pause lasts 5.6 s, across the moment the head ages out, and stays under 6 s: the fixture peers' 30-second frame timeout less their 15-second ping interval and the 9 s a running service can take to answer a ping, so the peers keep their sessions whatever the ping's phase. | 20 s after a fresh head (10.1 s measured; 62 of 62 runs passed on two builds, where 5 of 10 failed with the earlier pause of about 20 s, which could outlast the peers' frame timeout) | loopback: `pause-past-head-age` |
| Wall clock steps forward by an hour, then is corrected | `latest` is refused as stale and readiness clears while the clock is ahead. | the first read after the correction (under 1 ms measured); if a head was accepted while the clock ran ahead, until the next head is accepted (at most 90.4 s in 100,000 seeded schedules) | unit: `status::tests::a_forward_step_refuses_until_the_clock_is_corrected`, `status::tests::a_head_accepted_while_the_clock_ran_ahead_looks_old_until_the_next_head`; seeded: `status::tests::seeded_clock_step_schedules`; loopback: `clock-step-forward` |
| Wall clock steps back by an hour while Beacon stalls | The stepped clock calls the held head new, but its age is read from its acceptance plus monotonic time: `latest` is refused and readiness clears once its true age passes 90 seconds (last answer at 90.6 s measured). A head accepted while the clock was already behind is refused once held for 90 seconds. | 20 s after the clock is corrected and a fresh head arrives (7.9 s measured) | unit: `status::tests::a_wall_clock_stepped_back_after_acceptance_cannot_make_the_head_younger`, `status::tests::no_head_looks_fresh_once_held_past_the_age_limit_whatever_the_wall_clock`; seeded: `status::tests::seeded_clock_step_schedules`; loopback: `clock-step-backward`; model: the age reading under one clock step and one stall |
| Abrupt stop (idle, request in flight, seeded points during startup), then restart | The restart on the same data directory reaches readiness and a checked answer. | 55 s from restart (10.1 to 15.2 s measured) | loopback: `abrupt-stops` (cut points fixed by `--seed`) |
| Every data-directory state a stop can leave while the node key is written | A start reaches readiness and a checked answer; a published key is kept. A staging file left by a stop stays on disk. | 55 s from start (10.1 to 15.2 s measured) | loopback: `crash-states` |
| Open-file limit just above steady use | No wrong answer, and the service serves afterwards. Callers it cannot accept wait in the listen queue. After a descriptor error the accept loop tries again as Go's HTTP server does: after 5 ms, doubling on each further error up to 1 second, so a queued caller is accepted within about a second of a descriptor becoming free. | 55 s after the burst (served at once measured) | loopback: `open-file-limit` |
| Memory limit below steady use | Under half the resident set the service keeps serving correct answers; under half its anonymous memory the kernel stops it before it serves. A restart without the limit on the same directory serves. | 55 s from restart | loopback: `memory-limit` (needs `systemd-run --user`) |
| SIGINT or SIGTERM during a request | Listeners stop; active handlers drain for up to ten seconds. | exits within the 10 s drain (3.9 s measured) | unit (runtime); loopback: `sigterm-in-flight` |
| Disk limit exceeded at start or at runtime | Startup refuses; at runtime the process exits nonzero. | does not recover by itself: once space is freed or the limit raised, a restart serves (P3) | unit (disk); loopback: `disk-limit-at-start`, `disk-limit-at-runtime` |

### Callers

| Fault | Behavior | Recovers within | Evidence |
| --- | --- | --- | --- |
| Stall inside the request body | `408 Request Timeout` at the body deadline, then the connection closes. | 25 s on the test clock; on loopback 25 s plus the 10-second grace a worker has after its socket deadline (25.1 and 25.3 s measured), then the slot is free | unit: `serve::tests::a_caller_that_stalls_inside_its_body_gets_a_timeout_reply`; loopback: `stalled-bodies-hold-every-slot` |
| Stop reading replies | The connection is released at the write deadline, for the interim `100 Continue` reply as for every other reply. | 25 s after the last byte the service accepted on the test clock; on loopback that plus the 10-second grace (25.5 s measured) | unit: `serve::tests::a_caller_that_stops_reading_releases_its_connection_at_the_write_deadline`, `serve::tests::a_caller_that_stops_reading_before_the_interim_reply_is_released_at_the_write_deadline`; loopback: `slow-readers-hold-every-slot` |
| Leave mid-body | The connection slot is released at once. | 10 s (at once measured) | loopback: `departure-mid-body` |
| Oversize body | `413` without reading the body. | at once | loopback: `oversize-body` |
| Many callers at once | Each is answered correctly or turned away; the service serves afterwards. With four connection slots, 14 and 11 of 128 simultaneous callers were answered in two runs and the rest turned away. | 10 s after the burst | loopback: `burst` |
| All public RPC slots are occupied | The reserved slot still answers a bodyless status request, including the dashboard. | Before the waiting RPC requests finish | unit: `runtime::tests::default_rpc_load_leaves_status_responsive` |
| Service paused across a caller's deadline | No reply while paused; `408` after resume. | at resume (under 1 ms measured) | loopback: `paused-across-the-body-deadline` |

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

**Conformance observations.** Request traces are opt-in. The writer can
drop records and reports its count in `/api/status`. The conformance
harness checks trace completeness and joins the recorded decisions to the
candidate replies. An optional isolated second-peer attempt measures a
specific pinned read. The service's answer and peer order still come from
the ordinary request path. Use the
[request trace and shadow measurement reference](README.md#request-decision-trace)
for the flags and the trace-reader command.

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
stop points; the memory case needs `systemd-run --user`; the clock case builds
a small preload library from `tests/fixtures/wall_clock_step.c` with `cc`
(`--cc` names another compiler).

**Scheduled run.** [`.github/workflows/reliability.yml`](../../.github/workflows/reliability.yml)
runs the seeded tests with more seeds and the loopback checks once a week, and
can be started on demand with a chosen seed count.

## Not covered

- **The live network.** No check applies faults to public peers or a public
  Beacon node; all peers and Beacon nodes are local fixtures.
- **A clock that is already wrong when a head is accepted.** If the wall
  clock is behind when a head is accepted and Beacon then stalls, the head is
  refused once held for 90 seconds, which is late by the head's age at
  acceptance (10.4 s measured on loopback). If the clock runs ahead, `latest`
  is refused until it is corrected.
- **A full filesystem.** The disk checks use the configured limit, not a
  filesystem that runs out of space.
- **A stopped process.** No reply can arrive while the service is paused or
  killed; P2 is checked for the running process only.
- **Callers the service has not accepted.** P2 starts when a connection is
  accepted. Under descriptor exhaustion a caller waits in the listen queue
  until a descriptor is free, and can time out there if none frees in time.
- **Readiness during a remaining header gap under load.** A range request
  can link a jump during head adoption. After a singleton fallback, the
  old state check needs a canonical link to remain current. Background
  backfill yields to callers, and a verified read at the new head can
  refresh the state check. The following loopback study predates the
  range request and status slot. It served 12 fixture heads 10 s apart,
  held each state reply for 2 s and measured 120 s per row on a release
  build on 2026-12-05:

  | Readers | Head behind Beacon, max (median) | Not ready | `latest` refused as stale | Slowest served read |
  | --- | --- | --- | --- | --- |
  | 0 | 2 (0) blocks | 0 of 595 samples | 0 | none sent |
  | 1 | 2 (0) blocks | 0 of 595 samples | 0 | 2.0 s, 60 of 60 served |
  | 3 | 1 (1) blocks | 0 of 595 samples | 0 | 6.0 s, 62 of 62 served |
  | 8 | 2 (0) blocks | 79 of 595 samples, for 15.7 s after the jump | 0 | 16.0 s, 67 of 67 served |

  The fixture's consensus client sends no head events, so the follower asks
  it every 10 s, and when each ask falls against the new heads sets the lag.
  In the 0, 1 and 8-reader rows the head jumped once, from the first head to
  the third, 10 s in; every not-ready sample was the state check, in the
  seconds after that jump. In the 3-reader row each ask came just before a new
  head, so the service followed every head one ask later, one block behind for
  about 10 s each time, and never jumped. Every row ran with
  `--http.max-connections 16`. At that time the default was four and
  eight readers turned the status requests themselves away. Before the follower's head fetch went
  ahead of callers, the head stayed at the first one under one or three
  readers, readiness cleared after 25 to 35 s, and `latest` was refused once
  the head was 90 s old.
- **Block reads that need the peer, on loopback.** The fixture peer serves two
  blocks, and the prefetch keeps both before any read, so the loopback checks
  never send a block read to a busy peer; the unit tests cover it.
- **Lifetime peaks.** Resource figures are sampled, so a short spike between
  samples can be missed.
- **Faults outside the listed sets.** The model and the seeded schedules cover
  only the faults named above, and the loopback fixture serves one account.
