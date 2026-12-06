#!/usr/bin/env python3
"""Exercise Beacon and host faults against an owned, loopback-only service.

Beacon faults: slow, error status, oversize, malformed, a head that goes back,
a head that jumps ahead, and two heads at one height. Host faults: a pause that
carries the head past the age rule, wall-clock steps forward and back, abrupt stops at seeded cut points followed
by a restart on the same data directory, every data-directory state an abrupt
stop can leave, an open-file limit and a memory limit.

Every chain-data answer is refereed against the fixture state: the balance is
0x2a or the request ends in a typed refusal. A sampler records the service's
resident memory, threads, open files and data directory size throughout.
"""

import argparse
import collections
import contextlib
import os
from pathlib import Path
import random
import re
import signal
import subprocess
import tempfile
import threading
import time

from loopback_faults import (
    GRACE, HEAD_MAX_AGE, RECOVERY_LIMIT, RPC_DEADLINE, TICK, Beacon, BeaconHandler,
    available, balance, peer, record, request, shipped_limit, stop, until,
)

# The fixture account's balance: the referee for every answer.
FIXTURE_BALANCE = "0x2a"
# follow.rs POLL_INTERVAL: the follower asks Beacon for the head this often.
FOLLOW_POLL = 10
# head/beacon.rs BEACON_DEADLINE: the longest one Beacon exchange may take.
BEACON_DEADLINE = 15
# A fault is held for two follower polls, so the service meets it at least twice.
FAULT_WINDOW = 2 * FOLLOW_POLL
# Four RPC-sized waves keep a burst above the descriptor budget as calls complete.
NOFILE_CALLER_WAVES = 4


def refereed(url, case):
    """One wallet read: the fixture value or a typed refusal, never another value."""
    started = time.monotonic()
    answer = balance(url)
    seconds = time.monotonic() - started
    if "result" in answer:
        assert answer["result"] == FIXTURE_BALANCE, (case, answer)
        return "answer", seconds
    assert answer.get("error", {}).get("code") == -32000, (case, answer)
    assert seconds <= RPC_DEADLINE + TICK, (case, seconds)
    return answer["error"]["message"], seconds


class Sampler:
    """Observation-only maxima of one process's resources, every TICK."""

    def __init__(self, process, datadir):
        self.process, self.datadir = process, datadir
        self.maxima = {"rss_kib": 0, "threads": 0, "open_files": 0, "datadir_bytes": 0}
        self.samples = 0
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def sample(self):
        status = Path(f"/proc/{self.process.pid}/status").read_text()
        rss = int(re.search(r"VmRSS:\s+(\d+)", status).group(1))
        threads = int(re.search(r"Threads:\s+(\d+)", status).group(1))
        files = len(os.listdir(f"/proc/{self.process.pid}/fd"))
        disk = sum(path.stat().st_size for path in self.datadir.rglob("*") if path.is_file())
        for name, value in (("rss_kib", rss), ("threads", threads), ("open_files", files),
                            ("datadir_bytes", disk)):
            self.maxima[name] = max(self.maxima[name], value)
        self.samples += 1

    def run(self):
        while not self.done.wait(TICK) and self.process.poll() is None:
            with contextlib.suppress(OSError, AttributeError):
                self.sample()

    def finish(self):
        self.done.set()
        self.thread.join()
        return {**self.maxima, "samples": self.samples}


class FaultyBeacon(Beacon):
    def __init__(self, head):
        super().__init__(head)
        self.fault = None
        self.response_bytes = None


class FaultyBeaconHandler(BeaconHandler):
    def do_GET(self):
        fault = self.server.fault
        if fault == "slow":
            time.sleep(BEACON_DEADLINE + TICK)
        elif fault == "status":
            self.send_error(503)
            return
        elif fault in ("oversize", "malformed"):
            body = b" " * (self.server.response_bytes + 1) if fault == "oversize" else b"{"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()


@contextlib.contextmanager
def serve_faulty_beacon(head):
    server = FaultyBeacon(head)
    server.RequestHandlerClass = FaultyBeaconHandler
    with server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def start(stack, binary, root, beacon, endpoints, *flags, prefix=(), env=None):
    peers = root / "configured-peers"
    peers.write_text("".join(url + "\n" for url in endpoints))
    log = root / f"service-{len(list(root.glob('service-*.log')))}.log"
    diagnostics = stack.enter_context(log.open("w"))
    process = subprocess.Popen(
        [*prefix, binary, "--beacon", beacon.url, "--listen", "127.0.0.1:0",
         "--datadir", root / "data", "--peers", peers, "--no-discovery", *flags],
        cwd=root, stdout=diagnostics, stderr=diagnostics,
        env=None if env is None else {**os.environ, **env},
    )
    stack.callback(stop, process)
    match = until(lambda: process.poll() is not None or re.search(
        r"LitePulse listening on (127\.0\.0\.1:\d+)", log.read_text()), GRACE)
    assert process.poll() is None, log.read_text()
    return process, "http://" + match.group(1), log


def replace_peer(stack, args, root, identity, old):
    """Stop a fixture peer and start it again on the same port with a fresh head."""
    process, _, endpoint, _ = old
    stop(process)
    replacement = peer(stack, args.peer, root, identity, int(time.time()),
                       int(endpoint.rsplit(":", 1)[1]))
    assert replacement[2] == endpoint
    return replacement


def in_thread(target):
    """Run target in a thread, keeping its result or its exception."""
    outcome = {}

    def run():
        try:
            outcome["value"] = target()
        except Exception as error:
            outcome["error"] = repr(error)

    thread = threading.Thread(target=run)
    thread.start()
    return thread, outcome


BEACON_FAULTS = ("slow", "status", "oversize", "malformed", "head-goes-back",
                 "head-jumps-ahead", "two-heads-one-height")


def beacon_faults(args, root, resources):
    """Each fault in a fresh setup, held for two follower polls. Expected: every
    answer is the fixture value or a typed refusal, a head the peers cannot
    serve is never adopted, and the service stays up; once Beacon is healthy
    again, readiness and a refereed answer return within two GRACE periods."""
    maxima = {}
    for index, name in enumerate(BEACON_FAULTS):
        case = root / name
        case.mkdir()
        with contextlib.ExitStack() as stack:
            _, _, endpoint, head = peer(stack, args.peer, case, 20 + index, int(time.time()))
            # One second earlier: the same height with a different block hash.
            _, _, other, other_head = peer(stack, args.peer, case, 40 + index,
                                           int(head["timestamp"]) - 1)
            assert other_head["block_number"] == head["block_number"]
            assert other_head["block_hash"] != head["block_hash"]
            beacon = stack.enter_context(serve_faulty_beacon(head))
            beacon.response_bytes = args.beacon_bytes
            process, url, _ = start(stack, args.service, case, beacon, [endpoint, other])
            sampler = Sampler(process, case / "data")
            until(lambda: available(url).get("ready"))
            assert refereed(url, "healthy")[0] == "answer"
            bogus = {
                "head-goes-back": {**head, "block_number": "0", "block_hash": "0x" + "11" * 32},
                "head-jumps-ahead": {**head, "block_number": str(int(head["block_number"]) + 1000),
                                     "block_hash": "0x" + "22" * 32},
            }
            if name in bogus:
                beacon.head = bogus[name]
            elif name == "two-heads-one-height":
                beacon.head = other_head
            else:
                beacon.fault = name
            beacon_head = beacon.head["block_hash"]
            outcomes, adopted = [], set()
            ends = time.monotonic() + FAULT_WINDOW
            while time.monotonic() < ends:
                outcomes.append(refereed(url, name)[0])
                adopted.add(available(url, "/api/status").get("head", {}).get("hash"))
                time.sleep(args.read_interval)
            assert process.poll() is None, name
            assert all(head["block_hash"] not in adopted for head in bogus.values()), adopted
            at_end = available(url, "/api/status").get("head", {}).get("hash")
            beacon.fault = None
            beacon.head = head
            started = time.monotonic()
            until(lambda: available(url).get("ready"), 2 * GRACE)
            assert refereed(url, name)[0] == "answer"
            record(f"beacon-{name}", outcomes=sorted(set(outcomes)), reads=len(outcomes),
                   heads_seen=sorted(filter(None, adopted)), head_at_end=at_end,
                   served_head=beacon_head, recovered_seconds=time.monotonic() - started)
            maxima[name] = sampler.finish()
    resources["beacon_faults"] = maxima


# The fixture peer ends a session that has sent it no frame for this long:
# frameReadTimeout in the vendored go-ethereum p2p/server.go:57.
PEER_FRAME_TIMEOUT = 30
# The fixture peer pings every session this often (p2p/peer.go:48 pingInterval);
# the service's pong is its only frame to a peer it asks nothing.
PEER_PING_INTERVAL = 15
# The longest from a ping's arrival to the idle poll that answers it, while the
# service runs: one status cycle, STATUS_POLL_BUDGET (4 s) for the idle poll and
# STATUS_POLL_INTERVAL (5 s) between polls (status.rs). The Beacon and probe
# polls in between answer at once from loopback fixtures.
SERVICE_PONG_DELAY = 4 + 5
# A pause delays the pong to a ping by at most its own length, and the fixture
# peer waits PEER_FRAME_TIMEOUT from the pong before that ping, at least
# PEER_PING_INTERVAL earlier. A pause shorter than this therefore never meets
# the peer's frame timeout, whatever the ping's phase: 30 - 15 - 9 = 6 s.
PAUSE_LIMIT = PEER_FRAME_TIMEOUT - PEER_PING_INTERVAL - SERVICE_PONG_DELAY
# The pause starts this long before the head's whole-second age passes the rule,
# and ends at the first TICK after: one TICK for that, one for the signals.
PAUSE = PAUSE_LIMIT - 2 * TICK


def pause_past_head_age(args, root, resources):
    """The service is paused while the last head it verified becomes older than
    the age rule, for PAUSE, however fast the service started. Expected: on
    resume `latest` is refused as stale and readiness is false; with a fresh
    head from Beacon, readiness and a refereed answer return within two GRACE
    periods on the same process."""
    with contextlib.ExitStack() as stack:
        timestamp = int(time.time()) - (HEAD_MAX_AGE - 3 * GRACE)
        _, _, endpoint, head = peer(stack, args.peer, root, 13, timestamp)
        _, _, alternate, new_head = peer(stack, args.peer, root, 33, int(time.time()))
        beacon = stack.enter_context(serve_faulty_beacon(head))
        process, url, _ = start(stack, args.service, root, beacon, [endpoint, alternate])
        sampler = Sampler(process, root / "data")
        until(lambda: available(url).get("ready"))
        assert refereed(url, "before-pause")[0] == "answer"
        pid = process.pid
        # The age in whole seconds passes HEAD_MAX_AGE at this wall-clock time.
        stale_at = timestamp + HEAD_MAX_AGE + AGE_ROUNDING
        pause_at = stale_at - PAUSE
        assert time.time() < pause_at, ("the service took too long to start", pause_at - time.time())
        time.sleep(pause_at - time.time())
        process.send_signal(signal.SIGSTOP)
        paused = time.monotonic()
        while int(time.time()) - timestamp <= HEAD_MAX_AGE:
            time.sleep(TICK)
        process.send_signal(signal.SIGCONT)
        pause = time.monotonic() - paused
        assert pause < PAUSE_LIMIT, ("the pause reached the peer's frame timeout", pause)
        outcome, seconds = refereed(url, "after-pause")
        ready = request(url + "/ready")[0]
        assert outcome == "latest verified head is stale", outcome
        assert ready == 503, ready
        beacon.head = new_head
        started = time.monotonic()
        until(lambda: available(url).get("ready"), 2 * GRACE)
        assert refereed(url, "after-recovery")[0] == "answer" and process.pid == pid
        record("pause-past-head-age", paused_seconds=pause, after_resume=outcome,
               reply_seconds=seconds, ready_status=ready,
               recovered_seconds=time.monotonic() - started)
        resources["pause"] = sampler.finish()


def abrupt_stops(args, root, resources):
    """SIGKILL at cut points: while ready and idle, at seeded delays after
    launch (the seed fixes them), and with a request in flight; then a restart
    on the same data directory, with the fixture peer restarted for a fresh
    head. Expected for every cut: the restart reaches readiness and a refereed
    answer within RECOVERY_LIMIT."""
    rng = random.Random(args.seed)
    with contextlib.ExitStack() as stack:
        fixture = peer(stack, args.peer, root, 14, int(time.time()))
        beacon = stack.enter_context(serve_faulty_beacon(fixture[3]))
        launched = time.monotonic()
        process, url, _ = start(stack, args.service, root, beacon, [fixture[2]])
        until(lambda: available(url).get("ready"))
        to_ready = time.monotonic() - launched
        cuts = [("ready-idle", None), ("request-in-flight", None)]
        cuts += [(f"seeded-{index}", rng.uniform(0, to_ready)) for index in range(args.cuts)]
        results = []
        for name, delay in cuts:
            if name == "request-in-flight":
                fixture[1].write_text("stall")
                # The service is killed while this request waits on the stalled peer.
                in_thread(lambda: balance(url, "0x" + "00" * 20))
                until(lambda: "held a SNAP reply" in (root / "peer-14.log").read_text())
            elif delay is not None:
                # Cut a fresh start of the same data directory at the seeded delay.
                process.kill()
                process.wait()
                launched = time.monotonic()
                process, url, _ = start(stack, args.service, root, beacon, [fixture[2]])
                time.sleep(max(0, launched + delay - time.monotonic()))
            process.kill()
            process.wait()
            fixture[1].write_text("good")
            fixture = replace_peer(stack, args, root, 14, fixture)
            beacon.head = fixture[3]
            started = time.monotonic()
            process, url, _ = start(stack, args.service, root, beacon, [fixture[2]])
            until(lambda: available(url).get("ready"), RECOVERY_LIMIT)
            assert refereed(url, name)[0] == "answer"
            results.append({"cut": name, "after_launch_seconds": delay,
                            "restart_to_ready": time.monotonic() - started})
        record("abrupt-stops", seed=args.seed, time_to_ready=to_ready, cuts=results)
        resources["restarts"] = {"cuts": len(results)}


# A valid secp256k1 scalar, hex-encoded as the service stores its node key.
STAGED_KEY = "11" * 32
# The node key's staging name: the key file name, ".tmp-" and a node identity.
STAGED_NAME = "nodekey.tmp-" + "ab" * 64
# Every data-directory state an abrupt stop can leave while the node key is
# written (peers.rs publish_key: create the staging file, write it, sync it,
# hard-link it to `nodekey`, remove the staging file). With --no-discovery the
# node key is the only file the service writes.
CRASH_STATES = {
    "no-data-directory": {},
    "staged-empty": {STAGED_NAME: ""},
    "staged-partial": {STAGED_NAME: STAGED_KEY[:31]},
    "staged-full": {STAGED_NAME: STAGED_KEY},
    "linked": {STAGED_NAME: STAGED_KEY, "nodekey": STAGED_KEY},
    "published": {"nodekey": STAGED_KEY},
    "two-crashes-staged": {STAGED_NAME: STAGED_KEY[:7], "nodekey.tmp-" + "cd" * 64: STAGED_KEY},
}


def crash_states(args, root, resources):
    """Each state of CRASH_STATES, then a start on it. Expected for every
    state: readiness and a refereed answer within RECOVERY_LIMIT; a published
    key is kept, and otherwise a complete new key is published."""
    results = {}
    for index, (name, files) in enumerate(CRASH_STATES.items()):
        case = root / name
        case.mkdir()
        if files:
            (case / "data").mkdir()
        for file, text in files.items():
            (case / "data" / file).write_text(text)
        with contextlib.ExitStack() as stack:
            _, _, endpoint, head = peer(stack, args.peer, case, 70 + index, int(time.time()))
            beacon = stack.enter_context(serve_faulty_beacon(head))
            started = time.monotonic()
            _, url, _ = start(stack, args.service, case, beacon, [endpoint])
            until(lambda: available(url).get("ready"), RECOVERY_LIMIT)
            assert refereed(url, name)[0] == "answer"
            key = (case / "data" / "nodekey").read_text()
            if "nodekey" in files:
                assert key == files["nodekey"], (name, key)
            else:
                assert re.fullmatch("[0-9a-f]{64}", key), (name, key)
            results[name] = {"to_ready": time.monotonic() - started,
                             "files_after": sorted(path.name for path in (case / "data").iterdir())}
    record("crash-states", **results)


# A wall-clock step larger than any head age the service accepts, in either
# direction: one hour, forty times HEAD_MAX_AGE.
CLOCK_STEP = 3600
# Head ages are whole seconds (status.rs head_age), so a refusal may come up
# to one second after the age limit.
AGE_ROUNDING = 1
STALE = "latest verified head is stale"


def clock_steps(args, root, resources):
    """The service's wall clock steps forward, then back, by CLOCK_STEP while
    it runs (a preload library shifts CLOCK_REALTIME; monotonic time is
    unchanged). Expected: after the forward step `latest` is refused as stale
    and readiness clears; with the clock correct again both return within two
    GRACE periods. After the backward step, with no new head, `latest` is
    refused and readiness clears once the head has been held for HEAD_MAX_AGE
    since the service was ready, though the stepped clock calls the head new;
    with the clock correct and a fresh head from Beacon both return within two
    GRACE periods. No answer other than 0x2a, and one process throughout."""
    library = root / "wall_clock_step.so"
    source = Path(__file__).resolve().parent / "fixtures" / "wall_clock_step.c"
    subprocess.run([args.cc, "-shared", "-fPIC", "-O2", "-o", library, source, "-ldl"],
                   check=True)
    offset = root / "wall-offset"
    offset.write_text("0")
    preload = {"LD_PRELOAD": str(library), "LITEPULSE_WALL_OFFSET_FILE": str(offset)}

    def cleared(seconds):
        try:
            until(lambda: request(url + "/ready")[0] == 503, seconds)
        except AssertionError:
            return False
        return True

    def recovered():
        started = time.monotonic()
        try:
            until(lambda: available(url).get("ready"), 2 * GRACE)
        except AssertionError:
            return None
        return time.monotonic() - started

    with contextlib.ExitStack() as stack:
        started_at = int(time.time())
        _, _, endpoint, head = peer(stack, args.peer, root, 17, started_at)
        # A second head, still fresh when the first is past the age rule.
        _, _, alternate, later = peer(stack, args.peer, root, 18, started_at + HEAD_MAX_AGE)
        assert later["block_hash"] != head["block_hash"]
        beacon = stack.enter_context(serve_faulty_beacon(head))
        process, url, _ = start(stack, args.service, root, beacon, [endpoint, alternate],
                                env=preload)
        until(lambda: available(url).get("ready"))
        # The service accepted the head no later than this.
        ready_at = time.time()
        assert refereed(url, "before-steps")[0] == "answer"
        pid = process.pid

        offset.write_text(str(CLOCK_STEP))
        forward = refereed(url, "forward-step")[0]
        forward_cleared = cleared(2 * GRACE)
        offset.write_text("0")
        forward_recovered = recovered()
        after_forward = refereed(url, "after-forward-step")[0]
        record("clock-step-forward", step_seconds=CLOCK_STEP, latest=forward,
               ready_cleared=forward_cleared, recovered_seconds=forward_recovered,
               after=after_forward)
        assert forward == STALE, forward
        assert forward_cleared
        assert forward_recovered is not None and after_forward == "answer", after_forward

        # The head stays the same, so its true age grows from here.
        offset.write_text(str(-CLOCK_STEP))
        answered_at, refused = [], collections.Counter()
        limit = ready_at + HEAD_MAX_AGE + AGE_ROUNDING
        while time.time() <= limit + 2 * TICK:
            outcome = refereed(url, "backward-step")[0]
            if outcome == "answer":
                answered_at.append(time.time())
            else:
                refused[outcome] += 1
            time.sleep(args.read_interval)
        late = refereed(url, "backward-step-late")[0]
        backward_cleared = cleared(2 * GRACE)
        offset.write_text("0")
        assert time.time() >= int(later["timestamp"])
        beacon.head = later
        backward_recovered = recovered()
        after_backward = refereed(url, "after-backward-step")[0]
        record("clock-step-backward", step_seconds=-CLOCK_STEP, answers=len(answered_at),
               last_answer_head_age=None if not answered_at
               else answered_at[-1] - int(head["timestamp"]),
               head_age_at_ready=ready_at - int(head["timestamp"]), refusals=dict(refused),
               latest_after_limit=late, ready_cleared=backward_cleared,
               recovered_seconds=backward_recovered, after=after_backward)
        assert process.poll() is None and process.pid == pid
        assert late == STALE, late
        assert backward_cleared
        assert backward_recovered is not None and after_backward == "answer", after_backward


def open_file_limit(args, root, resources):
    """RLIMIT_NOFILE set to the steady-state open files plus the shipped HTTP
    connection count. Expected: callers beyond the limit are turned away or
    get typed errors, no wrong answer, and the service serves afterwards."""
    with contextlib.ExitStack() as stack:
        _, _, endpoint, head = peer(stack, args.peer, root, 15, int(time.time()))
        beacon = stack.enter_context(serve_faulty_beacon(head))
        process, url, _ = start(stack, args.service, root, beacon, [endpoint])
        sampler = Sampler(process, root / "data")
        until(lambda: available(url).get("ready"))
        steady = len(os.listdir(f"/proc/{process.pid}/fd"))
        sampler.finish()
        stop(process)
        # Leave one descriptor per public RPC slot above the warm baseline.
        limit = steady + args.rpc_slots
        process, url, _ = start(stack, args.service, root, beacon, [endpoint],
                                prefix=("prlimit", f"--nofile={limit}"))
        sampler = Sampler(process, root / "data")
        until(lambda: available(url).get("ready"), RECOVERY_LIMIT)
        callers = [in_thread(lambda: refereed(url, "nofile")[0]) for _ in range(args.callers)]
        for thread, _ in callers:
            thread.join(RPC_DEADLINE + GRACE)
        outcomes = [str(outcome.get("value", outcome.get("error"))) for _, outcome in callers]
        assert not any("AssertionError" in str(outcome) for outcome in outcomes), outcomes
        assert process.poll() is None
        recovered = until(lambda: available(url).get("ready"), 2 * GRACE)
        assert refereed(url, "nofile-after")[0] == "answer"
        record("open-file-limit", steady_open_files=steady, limit=limit,
               outcomes=dict(collections.Counter(outcomes)), callers=len(outcomes),
               recovered=bool(recovered))
        resources["nofile"] = sampler.finish()


def memory_limit(args, root, resources):
    """The service starts under a kernel memory limit (a cgroup with no swap)
    of half its steady resident set, then of half its steady anonymous
    memory, which cannot be reclaimed. Expected under each: no wrong answer,
    whether it keeps serving or is stopped; then a restart without the limit
    on the same data directory reaches readiness and a refereed answer."""
    with contextlib.ExitStack() as stack:
        fixture = peer(stack, args.peer, root, 16, int(time.time()))
        endpoint = fixture[2]
        beacon = stack.enter_context(serve_faulty_beacon(fixture[3]))
        process, url, _ = start(stack, args.service, root, beacon, [endpoint])
        until(lambda: available(url).get("ready"))
        status = Path(f"/proc/{process.pid}/status").read_text()
        steady = {name: int(re.search(rf"{field}:\s+(\d+)", status).group(1))
                  for name, field in (("rss_kib", "VmRSS"), ("anonymous_kib", "RssAnon"))}
        stop(process)
        results = {}
        for name, kib in (("half-resident", steady["rss_kib"]),
                          ("half-anonymous", steady["anonymous_kib"])):
            # Half the sampled need: below it even allowing for the spread
            # between samples, which the resource maxima record.
            limit = kib * 1024 // 2
            fixture = replace_peer(stack, args, root, 16, fixture)
            beacon.head = fixture[3]
            log = root / f"limited-{name}.log"
            with log.open("w") as diagnostics:
                limited = subprocess.Popen(
                    ["systemd-run", "--user", "--scope", "--quiet", "-p", f"MemoryMax={limit}",
                     "-p", "MemorySwapMax=0", args.service, "--beacon", beacon.url,
                     "--listen", "127.0.0.1:0", "--datadir", root / "data",
                     "--peers", root / "configured-peers", "--no-discovery"],
                    cwd=root, stdout=diagnostics, stderr=diagnostics)
            stack.callback(stop, limited)
            served = None
            with contextlib.suppress(AssertionError):
                served = until(lambda: limited.poll() is not None or re.search(
                    r"LitePulse listening on (127\.0\.0\.1:\d+)", log.read_text()), RECOVERY_LIMIT)
            answer = None
            if limited.poll() is None and served is not True and served is not None:
                limited_url = "http://" + served.group(1)
                with contextlib.suppress(AssertionError):
                    until(lambda: limited.poll() is not None or available(limited_url).get("ready"),
                          RECOVERY_LIMIT)
                if limited.poll() is None:
                    answer = refereed(limited_url, f"memory-{name}")[0]
            # None: still running under the limit when the case ended.
            exited = limited.poll()
            stop(limited)
            fixture = replace_peer(stack, args, root, 16, fixture)
            beacon.head = fixture[3]
            started = time.monotonic()
            process, url, _ = start(stack, args.service, root, beacon, [endpoint])
            until(lambda: available(url).get("ready"), RECOVERY_LIMIT)
            assert refereed(url, f"memory-after-{name}")[0] == "answer"
            stop(process)
            results[name] = {"limit_bytes": limit, "exit": exited,
                             "limited_answer": answer, "log_tail": log.read_text()[-300:],
                             "restart_to_ready": time.monotonic() - started}
        record("memory-limit", steady=steady, **results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--peer", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--tmpdir", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=0, help="fixes the abrupt-stop cut points")
    parser.add_argument("--cuts", type=int, default=3, help="seeded abrupt-stop cut points")
    parser.add_argument("--read-interval", type=float, default=1.0,
                        help="seconds between refereed reads while a Beacon fault is held")
    parser.add_argument("--cc", default="cc", help="C compiler for the wall-clock step library")
    parser.add_argument("--callers", type=int,
                        help="concurrent callers under the open-file limit (more than the slots)")
    parser.add_argument("--only", nargs="*", help="run only these checks")
    args = parser.parse_args()
    assert args.cuts >= 0 and args.read_interval > 0
    help_text = subprocess.check_output([args.service, "--help"], text=True)
    args.rpc_slots = shipped_limit(help_text, "--http.max-connections")
    args.beacon_bytes = shipped_limit(help_text, "--beacon.max-response-bytes")
    if args.callers is None:
        args.callers = NOFILE_CALLER_WAVES * args.rpc_slots
    if args.callers <= args.rpc_slots:
        parser.error("--callers must exceed the public RPC slot count")
    resources = {}
    with tempfile.TemporaryDirectory(dir=args.tmpdir) as temporary:
        root = Path(temporary)
        failures = []
        for check in (beacon_faults, pause_past_head_age, clock_steps, abrupt_stops,
                      crash_states, open_file_limit, memory_limit):
            if args.only and check.__name__ not in args.only:
                continue
            directory = root / check.__name__
            directory.mkdir()
            try:
                check(args, directory, resources)
            except Exception as error:
                for log in sorted(directory.glob("*.log")):
                    print(f"{log.name}\n{log.read_text()[-4000:]}")
                failures.append((check.__name__, repr(error)))
                record("failed", name=check.__name__, error=repr(error))
        record("resource-maxima", **resources)
        assert not failures, failures


if __name__ == "__main__":
    main()
