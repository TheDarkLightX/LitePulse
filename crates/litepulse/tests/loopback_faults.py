#!/usr/bin/env python3
"""Exercise the service against synthetic Beacon and ETH/SNAP fixtures."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
from hashlib import sha256
import http.server
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "bench"))
from dial_conformance import summarize
from request_trace import read_trace as read_paired_trace, records as read_trace
from scan_results import findings as scan_findings

WPLS = "0xa1077a294dde1b09bb078844df40758a5d0f9a27"
ABSENT = "0x0000000000000000000000000000000000000000"
# Rust runtime SHUTDOWN_GRACE and Go readiness/dial-history boundaries.
GRACE = 10
HEAD_MAX_AGE = 90
# peers.rs PEER_REDIAL_DELAY: go-pulse keeps dial history for 35 s
# (p2p/dial.go), so a lost peer is dialled again after that long.
REDIAL = 35
# Rust polling cadence plus the readiness State/SSE budgets.
RECOVERY_LIMIT = REDIAL + 2 * GRACE
# The service's RPC request budget (per_head.rs RPC_DEADLINE). The HTTP body
# read and each response write get the same budget (serve.rs).
RPC_DEADLINE = 25
# The HTTP test client must outlive that budget.
HTTP_TIMEOUT = RPC_DEADLINE + 1
# Reuse the service readiness cadence at finer resolution for loopback assertions.
TICK = 0.2
# The service's SNAP account request timeout (litepulse-wire session.rs
# RANGE_TIMEOUT). A reply held for half of it keeps the peer in an exchange
# for most of each read and still arrives in time.
RANGE_TIMEOUT = 4
HOLD = RANGE_TIMEOUT / 2
# On a quiet chain the state probe runs again one head poll interval after its
# last result (follow.rs POLL_INTERVAL) and is checked once per status interval
# (status.rs STATUS_POLL_INTERVAL). Two such periods contain at least one probe
# attempt, with room for the status loop's own work.
PROBE_PERIOD = 10 + 5
BUSY_SPAN = 2 * PROBE_PERIOD
# The state check's time (/api/status stateProbe.at) is in whole Unix seconds.
AT_RESOLUTION = 1


def shipped_limit(help_text, flag):
    """Read a positive numeric default from the built service's flag schema."""
    pattern = rf"^  {re.escape(flag)} \([^,\n]+, default ([1-9][0-9]*)\)$"
    matches = re.findall(pattern, help_text, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError(f"missing or ambiguous shipped limit for {flag}")
    return int(matches[0])


def request(url, payload=None):
    try:
        data = None if payload is None else json.dumps(payload).encode()
        req = Request(url, data, {"Content-Type": "application/json"})
        with urlopen(req, timeout=HTTP_TIMEOUT) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        return error.code, json.load(error)


def balance(url, address=WPLS, selector="latest"):
    return request(url, {"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance",
                         "params": [address, selector]})[1]


def available(url, path="/ready"):
    try:
        return request(url + path)[1]
    except (OSError, URLError, ValueError):
        return {}


def until(predicate, seconds=RECOVERY_LIMIT):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(TICK)
    raise AssertionError(f"fixture condition did not hold within {seconds} seconds")


def record(case, **result):
    print(json.dumps({"case": case, "unix_s": time.time(), **result}), flush=True)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(GRACE + TICK * 5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise AssertionError("process exceeded its drain deadline")


class Beacon(http.server.ThreadingHTTPServer):
    def __init__(self, head):
        super().__init__(("127.0.0.1", 0), BeaconHandler)
        self.head = head
        self.outage = False

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_port}"


class BeaconHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.server.outage:
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        if self.path.startswith("/eth/v1/beacon/blinded_blocks/"):
            data = {"message": {"body": {"execution_payload_header": self.server.head}}}
        elif self.path == "/eth/v1/node/syncing":
            data = {"head_slot": "1", "sync_distance": "0",
                    "is_syncing": False, "is_optimistic": False}
        elif self.path == "/eth/v1/node/peer_count":
            data = {"connected": "1"}
        else:
            data = {}
        body = json.dumps({"data": data}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@contextlib.contextmanager
def serve_beacon(head):
    with Beacon(head) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def peer(stack, binary, root, identity, timestamp, port=0, transactions=None, shadow_mode=None):
    mode_file = root / f"mode-{identity}"
    if not mode_file.exists():
        mode_file.write_text("good")
    diagnostics = stack.enter_context((root / f"peer-{identity}.log").open("a"))
    recording = () if transactions is None else ("--transactions-file", transactions)
    shadow = () if shadow_mode is None else ("--shadow-mode-file", shadow_mode)
    process = stack.enter_context(subprocess.Popen(
        [binary, "--mode-file", mode_file, "--port", str(port),
         "--timestamp", str(timestamp), "--identity", str(identity), *recording, *shadow],
        stdout=subprocess.PIPE, stderr=diagnostics, text=True,
    ))
    stack.callback(stop, process)
    url = process.stdout.readline().strip()
    assert url.startswith("enode://") and "@127.0.0.1:" in url, url
    head = json.loads(process.stdout.readline())
    if transactions is None:
        return process, mode_file, url, head
    return process, mode_file, url, head, json.loads(process.stdout.readline())


def service(stack, binary, root, beacon, fixed, *flags, instance="", env=None):
    if fixed is not None:
        peers = root / "configured-peers"
        peers.write_text("".join(url + "\n" for url in fixed))
        flags = ("--peers", peers, "--no-discovery", *flags)
    log = root / f"service{instance}.log"
    diagnostics = stack.enter_context(log.open("w"))
    process = stack.enter_context(subprocess.Popen(
        [binary, "--beacon", beacon.url, "--listen", "127.0.0.1:0",
         "--datadir", root / f"data{instance}", *flags],
        cwd=root, stdout=diagnostics, stderr=diagnostics, env=env,
    ))
    stack.callback(stop, process)
    try:
        match = until(lambda: re.search(r"LitePulse listening on (127\.0\.0\.1:\d+)", log.read_text()), GRACE)
    except AssertionError:
        raise AssertionError(log.read_text()) from None
    return process, "http://" + match.group(1), log


def retained_ceiling(url):
    stores = request(url + "/api/status")[1]["retainedMemory"]
    assert stores["ceilingBytes"] == sum(store["cap"] for store in stores["stores"].values()), stores
    assert all(0 <= store["bytes"] <= store["cap"] for store in stores["stores"].values()), stores
    record("retained-memory", **stores)


def verify_recovery(args, root):
    with contextlib.ExitStack() as stack:
        timestamp = int(time.time())
        (root / "mode-1").write_text("bad")
        first, mode, endpoint, head = peer(stack, args.peer, root, 1, timestamp)
        beacon = stack.enter_context(serve_beacon(head))
        process, url, log = service(stack, args.service, root, beacon, [endpoint])
        until(lambda: "invalid account reply" in (root / "peer-1.log").read_text())
        refused = balance(url)
        assert refused.get("error", {}).get("code") == -32000, refused
        assert request(url + "/api/status")[1]["p2p"]["snap"] == 0
        assert "event=first_verified" not in log.read_text()
        record("bad-admission", result=refused)

        mode.write_text("good")
        start = time.monotonic()
        until(lambda: available(url).get("ready"))
        assert balance(url).get("result") == "0x2a"
        record("verified-recovery", seconds=time.monotonic() - start)
        retained_ceiling(url)

        # Leave one active exchange without a response. The absent account
        # deliberately misses the cache entry populated by the verified read.
        mode.write_text("stall")
        start = time.monotonic()
        refused = balance(url, ABSENT)
        elapsed = time.monotonic() - start
        assert refused.get("error", {}).get("code") == -32000 and elapsed <= HTTP_TIMEOUT, refused
        assert "held a SNAP reply" in (root / "peer-1.log").read_text()
        assert request(url + "/ready")[0] == 503
        assert request(url + "/api/status")[1]["p2p"]["snap"] == 0
        stop(first)
        record("mid-exchange-timeout", seconds=elapsed, result=refused)

        mode.write_text("good")
        start = time.monotonic()
        _, _, replacement, head = peer(
            stack, args.peer, root, 1, int(time.time()), int(endpoint.rsplit(":", 1)[1]),
        )
        assert replacement == endpoint
        beacon.head = head
        until(lambda: available(url).get("ready"))
        assert balance(url).get("result") == "0x2a"
        assert process.poll() is None
        record("all-peers-return", seconds=time.monotonic() - start)

        # Stop the service while a request is blocked on the peer.
        mode.write_text("stall")
        active_reply = []
        active = threading.Thread(target=lambda: active_reply.append(balance(url, ABSENT)))
        active.start()
        until(lambda: (root / "peer-1.log").read_text().count("held a SNAP reply") >= 2)
        start = time.monotonic()
        stop(process)
        active.join(HTTP_TIMEOUT)
        assert not active.is_alive()
        assert active_reply and active_reply[0].get("error", {}).get("code") == -32000, active_reply
        assert process.returncode == 0, log.read_text()
        record("sigterm-in-flight", seconds=time.monotonic() - start, result=active_reply[0])


def verify_disconnect(args, root):
    with contextlib.ExitStack() as stack:
        first, _, endpoint, head = peer(stack, args.peer, root, 6, int(time.time()))
        beacon = stack.enter_context(serve_beacon(head))
        process, url, _ = service(stack, args.service, root, beacon, [endpoint])
        until(lambda: available(url).get("ready"))
        assert balance(url).get("result") == "0x2a"
        started = time.monotonic()
        stop(first)
        until(lambda: available(url, "/api/status").get("p2p", {}).get("snap") == 0, 2 * GRACE + 1)
        refusal = balance(url)
        assert refusal.get("error", {}).get("message") == "no verified serving peers", refusal
        assert request(url + "/ready")[0] == 503
        record("all-peers-disconnect", seconds=time.monotonic() - started, result=refusal)
        started = time.monotonic()
        _, _, replacement, head = peer(
            stack, args.peer, root, 6, int(time.time()), int(endpoint.rsplit(":", 1)[1]),
        )
        assert replacement == endpoint
        beacon.head = head
        until(lambda: available(url).get("ready"))
        assert process.poll() is None and balance(url).get("result") == "0x2a"
        record("all-peers-reconnect", seconds=time.monotonic() - started)


def verify_busy_peer(args, root):
    with contextlib.ExitStack() as stack:
        first, mode, endpoint, head = peer(stack, args.peer, root, 8, int(time.time()))
        beacon = stack.enter_context(serve_beacon(head))
        _, url, _ = service(stack, args.service, root, beacon, [endpoint])
        until(lambda: available(url).get("ready"))
        assert balance(url).get("result") == "0x2a"

        # Keep the only peer answering: every reply is held, and each read
        # names a new absent account, so it misses the verified cache. The
        # state probe competes with the reads for the peer. A read that finds
        # the peer answering the probe waits for it while more than one
        # reply timeout is left of its deadline (RPC_DEADLINE - RANGE_TIMEOUT,
        # 21 s): one held reply (HOLD) is far shorter, so no read is refused.
        mode.write_text(f"hold {HOLD}s")
        replies = []
        seconds = []
        done = threading.Event()

        def read_absent_accounts():
            index = 0
            while not done.is_set():
                index += 1
                start = time.monotonic()
                replies.append(balance(url, f"0x{index:040x}"))
                seconds.append(time.monotonic() - start)

        reader = threading.Thread(target=read_absent_accounts)
        reader.start()
        dropped = []
        try:
            until(lambda: "delayed a SNAP reply" in (root / "peer-8.log").read_text())
            start = time.monotonic()
            busy_from = time.time()
            while time.monotonic() - start < BUSY_SPAN:
                status, body = request(url + "/ready")
                if status != 200:
                    dropped.append(body)
                time.sleep(TICK)
            check = request(url + "/api/status")[1]["stateProbe"]
        finally:
            done.set()
            reader.join(HTTP_TIMEOUT)
        assert not reader.is_alive()
        assert not dropped, dropped[0]
        # The probe gives way to the reads, and each read that verifies refreshes the state
        # check: its last result is from the second half of the span.
        assert check["ok"] and check["at"] >= busy_from + BUSY_SPAN / 2, check
        served = [reply for reply in replies if reply.get("result") == "0x0"]
        refused = [reply for reply in replies if reply not in served]
        assert served and not refused, refused
        record("busy-peer-ready", seconds=BUSY_SPAN, served=len(served), refused=len(refused),
               slowest=max(seconds))

        # Readiness still clears when no peer can serve.
        started = time.monotonic()
        stop(first)
        until(lambda: request(url + "/ready")[0] == 503, 2 * GRACE + 1)
        record("busy-peer-gone", seconds=time.monotonic() - started)


def verify_request_trace(args, root):
    trace_path = root / "request-trace.jsonl"
    with contextlib.ExitStack() as stack:
        _, mode, endpoint, head = peer(stack, args.peer, root, 9, int(time.time()))
        beacon = stack.enter_context(serve_beacon(head))
        process, url, _ = service(stack, args.service, root, beacon, [endpoint],
                                  "--trace-requests", trace_path)
        until(lambda: available(url).get("ready"))
        mode.write_text(f"hold {HOLD}s")

        def read(id_, address):
            return request(url, {"jsonrpc": "2.0", "id": id_, "method": "eth_getBalance",
                                 "params": [address, "latest"]})[1]

        first_id, second_id, warm_id = "first", "second", "warm"
        another = "0x" + "01" * 20
        with ThreadPoolExecutor(max_workers=2) as readers:
            first = readers.submit(read, first_id, ABSENT)
            until(lambda: "delayed a SNAP reply" in (root / "peer-9.log").read_text())
            second = readers.submit(read, second_id, another)
            assert first.result().get("result") == "0x0"
            assert second.result().get("result") == "0x0"
        assert read(warm_id, ABSENT).get("result") == "0x0"
        assert available(url, "/api/status")["requestTrace"]["dropped"] == 0
        stop(process)

    by_id = {entry["rpc_id_hash"]: entry for entry in read_trace(trace_path)}
    def observed(id_):
        return by_id[sha256(json.dumps(id_).encode()).hexdigest()]

    cold = observed(first_id)
    waiting = observed(second_id)
    warm = observed(warm_id)
    assert cold["cache_verdict"] == "miss" and warm["cache_verdict"] == "hit"
    assert any(event["kind"] == "attempt" and event["outcome"] == "accepted" for event in cold["events"])
    assert any(event["kind"] == "wait" and event["outcome"] == "notified" for event in waiting["events"])
    assert not any(event["kind"] == "attempt" for event in warm["events"])
    record("request-trace", complete=len(by_id))


def verify_conformance_recovery(args, root):
    trace = root / "request-trace.jsonl"
    with contextlib.ExitStack() as stack:
        _, _, endpoint, head = peer(stack, args.peer, root, 9, int(time.time()))
        beacon = stack.enter_context(serve_beacon(head))
        process, url, _ = service(
            stack, args.service, root, beacon, [endpoint], "--trace-requests", trace,
            env=os.environ | {"LITEPULSE_CONFORMANCE_RECOVERY": "1", "LITEPULSE_PEER_POLICY": "signed"},
        )
        until(lambda: available(url).get("ready"))
        assert balance(url).get("result") == "0x2a"
        assert available(url, "/api/status")["conformanceRecovery"] == "armed"
        process.send_signal(signal.SIGUSR1)
        until(lambda: available(url, "/api/status").get("conformanceRecovery") == "dropped")
        # Duplicate triggers must leave the recovery session and sample intact.
        process.send_signal(signal.SIGUSR1)
        until(lambda: available(url).get("ready"))
        rpc_id = "conformance-recovery/fixture"
        _, reply = request(url, {"jsonrpc": "2.0", "method": "eth_getBalance",
                                 "params": [ABSENT, "latest"], "id": rpc_id})
        assert reply.get("result") == "0x0"
        assert process.poll() is None
        status = available(url, "/api/status")
        stop(process)
    probe = {"outcome": "verified", "rpc_id_hash": sha256(json.dumps(rpc_id).encode()).hexdigest()}
    result = summarize(trace, status, probe, "signed")
    assert result["trace_dropped"] == 0
    assert result["recovery"]["drop"]["dropped"] == 1
    assert result["recovery"]["outcome"] == "verified"
    assert result["recovery"]["dials"] > 0
    record("conformance-recovery", elapsed_ns=result["recovery"]["elapsed_ns"])


def verify_shadow_measurement(args, root):
    trace_dir = root / "trace"
    trace_dir.mkdir()
    trace_path = trace_dir / "request-trace.jsonl"
    with contextlib.ExitStack() as stack:
        timestamp = int(time.time())
        shadow_mode = root / "shadow-mode"
        shadow_mode.write_text("good")
        first, second = 10, 11
        _, _, endpoint, head = peer(stack, args.peer, root, first, timestamp, shadow_mode=shadow_mode)
        _, _, other, _ = peer(stack, args.peer, root, second, timestamp, shadow_mode=shadow_mode)
        beacon = stack.enter_context(serve_beacon(head))
        process, url, _ = service(stack, args.service, root, beacon, [endpoint, other],
                                  "--trace-requests", trace_path, "--measure-peer-order")
        until(lambda: available(url).get("ready") and available(url, "/api/status")["p2p"]["snap"] == 2)
        logs = [root / f"peer-{identity}.log" for identity in (first, second)]
        def read(rpc_id, address):
            payload = {"jsonrpc": "2.0", "id": rpc_id, "method": "eth_getBalance",
                       "params": [address, hex(int(head["block_number"]))]}
            assert request(url, payload)[1] == {"jsonrpc": "2.0", "id": rpc_id, "result": "0x0"}

        def wrote_checked_shadow():
            try:
                _, shadows = read_paired_trace(trace_path)
            except (OSError, ValueError):
                return False
            return any(shadow["outcome"] == "accepted" for shadow in shadows.values())

        read("paired", ABSENT)
        until(wrote_checked_shadow, RANGE_TIMEOUT)
        shadow_mode.write_text("stall")
        read("shadowed", "0x" + "01" * 20)
        until(lambda: any("fixture held a SNAP reply" in path.read_text() for path in logs), RANGE_TIMEOUT)
        # The reply has returned while the shadow still waits. Its session
        # remains separate from both ready serving slots.
        assert all("fixture released the stalled SNAP stream" not in path.read_text() for path in logs)
        assert available(url, "/api/status")["p2p"]["snap"] == 2
        until(lambda: any("fixture released the stalled SNAP stream" in path.read_text() for path in logs),
              RANGE_TIMEOUT + PROBE_PERIOD)
        assert available(url, "/api/status")["p2p"]["snap"] == 2
        stop(process)

    parents, shadows = read_paired_trace(trace_path)
    by_id = {row["rpc_id_hash"]: row for row in parents}
    checked = by_id[sha256(b'"paired"').hexdigest()]
    pair = shadows[checked["request_id"]]
    assert pair["outcome"] == "accepted"
    assert pair["result_hash"] == checked["outcome"]["result_hash"]
    parent = by_id[sha256(b'"shadowed"').hexdigest()]
    shadow = shadows[parent["request_id"]]
    assert shadow["warm"] and shadow["outcome"] == "timeout"
    assert parent["completed_ns"] <= shadow["started_ns"] < shadow["wire_deadline_ns"]
    assert shadow["wire_deadline_ns"] <= shadow["finished_ns"] <= shadow["deadline_ns"]
    assert not list(scan_findings(trace_dir))
    record("shadow-measurement", outcome=shadow["outcome"])


def verify_bad_exchange(args, root):
    with contextlib.ExitStack() as stack:
        _, mode, endpoint, head = peer(stack, args.peer, root, 2, int(time.time()))
        beacon = stack.enter_context(serve_beacon(head))
        _, url, log = service(stack, args.service, root, beacon, [endpoint])
        until(lambda: available(url).get("ready"))
        # The readiness probe uses a separate reader, so the wallet
        # request forces a fresh account proof.
        mode.write_text("bad")
        switched = time.time()
        # The read below finishes in a later second than any probe the peer
        # answered before the switch.
        time.sleep(2 * AT_RESOLUTION)
        response = balance(url)
        assert response.get("error", {}).get("code") == -32000, response
        assert "verification_failed" in log.read_text()
        status = request(url + "/api/status")[1]
        assert status["p2p"]["snap"] == 0
        # The peer answered that read, but the answer failed to verify: it is
        # no state check, so the last success is still from before the switch.
        check = status["stateProbe"]
        assert not (check["ok"] and check["at"] > switched + AT_RESOLUTION), check
        record("bad-serving-reply", result=response)


def verify_beacon(args, root):
    with contextlib.ExitStack() as stack:
        # The initial head stays within the age cutoff until the test
        # disconnects Beacon and observes the real clock cross it.
        timestamp = int(time.time()) - (HEAD_MAX_AGE - 2 * GRACE)
        _, _, endpoint, head = peer(stack, args.peer, root, 3, timestamp)
        _, _, alternate, new_head = peer(stack, args.peer, root, 5, int(time.time()))
        beacon = stack.enter_context(serve_beacon(head))
        process, url, _ = service(stack, args.service, root, beacon, [endpoint, alternate])
        until(lambda: available(url).get("ready"))
        assert balance(url).get("result") == "0x2a"
        beacon.outage = True
        until(lambda: not available(url, "/api/status").get("consensus", {}).get("reachable", True), 2 * GRACE)
        until(lambda: int(time.time()) - timestamp > HEAD_MAX_AGE, 2 * GRACE + 1)
        result = balance(url)
        assert result.get("error", {}).get("message") == "latest verified head is stale", result
        assert request(url + "/ready")[0] == 503
        head_status = request(url + "/api/status")[1]["head"]
        assert head_status["ageSec"] > HEAD_MAX_AGE, head_status
        record("beacon-stale", head_age=head_status["ageSec"], result=result)
        beacon.head = new_head
        beacon.outage = False
        start = time.monotonic()
        until(lambda: available(url).get("ready") and available(url, "/api/status").get(
            "head", {}).get("hash") == new_head["block_hash"], 2 * GRACE)
        assert process.poll() is None and balance(url).get("result") == "0x2a"
        record("beacon-back", seconds=time.monotonic() - start)


def send(url, raw):
    return request(url, {"jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": [raw]})[1]


def refused(reply, message):
    error = reply.get("error", {})
    assert error.get("code") == -32000 and message in error.get("message", ""), reply
    return reply


def relay_service(stack, binary, root, beacon, endpoint, enabled):
    flags, instance = ((), "-relay-on") if enabled else (("--no-transaction-relay",), "-relay-off")
    return service(stack, binary, root, beacon, [endpoint], *flags, instance=instance)[1]


def verify_relay(args, root, run_service=relay_service):
    received = root / "received-transactions"
    with contextlib.ExitStack() as fixture:
        _, _, endpoint, head, signed = peer(fixture, args.peer, root, 8, int(time.time()), transactions=received)
        beacon = fixture.enter_context(serve_beacon(head))
        # The fixture admits one peer, so the two services meet it in turn, and
        # one session's messages are read in order before the next session.
        with contextlib.ExitStack() as off:
            url = run_service(off, args.service, root, beacon, endpoint, False)
            until(lambda: available(url).get("ready"))
            switched_off = refused(send(url, signed["free"]), "transaction propagation not available")
            off_unfunded = refused(send(url, signed["unfunded"]), "insufficient funds")
        record("relay-off", refused=off_unfunded, result=switched_off)
        with contextlib.ExitStack() as on:
            url = run_service(on, args.service, root, beacon, endpoint, True)
            until(lambda: available(url).get("ready"))
            # This session opened after the first one ended and was read out.
            assert not received.exists(), received.read_text()
            unfunded = refused(send(url, signed["unfunded"]), "insufficient funds")
            relayed = send(url, signed["free"])
            assert relayed.get("result") == signed["free_hash"].lower(), relayed
            # Nothing was sent before the relayed transaction, on either session.
            until(lambda: received.exists() and received.read_text().split())
        lines = received.read_text().split()
        assert lines == [signed["free"][2:]], lines
        record("relay-on", refused=unfunded, result=relayed, received=len(lines))


def verify_disk_at_start(args, root):
    with serve_beacon({}) as beacon:
        datadir = root / "data"
        datadir.mkdir()
        (datadir / "existing").write_bytes(b"\0" * 2)
        result = subprocess.run(
            [args.service, "--beacon", beacon.url, "--listen", "127.0.0.1:0",
             "--datadir", datadir, "--disk.limit", "1B", "--no-discovery", "--peers", root / "peers"],
            capture_output=True, text=True, timeout=GRACE,
        )
        assert result.returncode != 0 and "disk limit exceeded" in result.stderr.lower(), result.stderr
        record("disk-limit-at-start", exit=result.returncode)


def verify_disk_at_runtime(args, root):
    with contextlib.ExitStack() as stack:
        _, _, endpoint, head = peer(stack, args.peer, root, 7, int(time.time()))
        beacon = stack.enter_context(serve_beacon(head))
        process, url, log = service(stack, args.service, root, beacon, [endpoint], "--disk.limit", "1MiB")
        until(lambda: available(url).get("ready"))
        file = root / "data" / "over-limit"
        started = time.monotonic()
        file.write_bytes(b"\0" * ((1 << 20) + 1))
        # Go disk.interval default is one minute. One status polling pass
        # can already be running when the interval elapses.
        code = process.wait(timeout=60 + 2 * GRACE)
        assert code != 0 and "disk limit exceeded" in log.read_text().lower(), log.read_text()
        record("disk-limit-at-runtime", exit=code, seconds=time.monotonic() - started)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--service", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--peer", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--tmpdir", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.tmpdir) as temporary:
        root = Path(temporary)
        failures = []
        for check in (verify_recovery, verify_disconnect, verify_busy_peer, verify_bad_exchange,
                      verify_request_trace, verify_conformance_recovery, verify_shadow_measurement,
                      verify_beacon, verify_relay,
                      verify_disk_at_start, verify_disk_at_runtime):
            directory = root / check.__name__
            directory.mkdir()
            if check == verify_disk_at_start:
                with contextlib.ExitStack() as stack:
                    _, _, endpoint, _ = peer(stack, args.peer, directory, 4, int(time.time()))
                    (directory / "peers").write_text(endpoint + "\n")
            try:
                check(args, directory)
            except Exception as error:
                for log in directory.glob("*.log"):
                    print(f"{log.name}\n{log.read_text()}")
                failures.append((check.__name__, str(error)))
        assert not failures, failures


if __name__ == "__main__":
    main()
