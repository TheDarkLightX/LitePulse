#!/usr/bin/env python3
"""Exercise caller faults against an owned, loopback-only service.

Callers that stall inside a body, stop reading their responses, leave in the
middle of a request, send too much, or arrive all at once. Every answer is
refereed against the chain ID, and every case ends by checking that the next
caller is served. A caller may be delayed or refused; it never gets a wrong
answer.
"""

import argparse
import concurrent.futures
import contextlib
import json
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import threading
import time
from urllib.error import URLError
from urllib.parse import urlsplit

from loopback_faults import GRACE, RPC_DEADLINE, TICK, record, request, shipped_limit, stop, until

# serve.rs: the body read and each response write get the RPC request budget.
BODY_DEADLINE = RPC_DEADLINE
WRITE_DEADLINE = RPC_DEADLINE
# serve.rs BODY_LIMIT and rpc/envelope.rs BATCH_LIMIT.
BODY_LIMIT = 5 * 1024 * 1024
BATCH_LIMIT = 100
# Rust's TcpListener::bind listens with a backlog of 128 on Linux.
BURST = 128
# The referee: PulseChain's chain ID is 369.
CHAIN_ID_CALL = {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId"}
CHAIN_ID = {"jsonrpc": "2.0", "id": 1, "result": "0x171"}
TIMEOUT = "HTTP/1.1 408 Request Timeout"


def served(url):
    """One fresh caller: True when refereed correct, False when turned away."""
    try:
        _, answer = request(url, CHAIN_ID_CALL)
    except (OSError, URLError, ValueError):
        return False
    assert answer == CHAIN_ID, answer
    return True


def connect(url, receive_buffer=None):
    endpoint = urlsplit(url)
    caller = socket.socket()
    if receive_buffer is not None:
        caller.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer)
    caller.settimeout(GRACE)
    caller.connect((endpoint.hostname, endpoint.port))
    return caller


class StalledBody:
    """A caller whose header the service has read, followed by part of its body."""

    def __init__(self, url):
        self.caller = connect(url)
        self.received = b""
        self.started = time.monotonic()
        self.caller.sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\n"
                            b"Content-Type: application/json\r\nContent-Length: 2\r\n"
                            b"Expect: 100-continue\r\n\r\n")
        interim, _ = self.status(self.started + GRACE)
        assert interim.startswith("HTTP/1.1 100 "), interim
        assert self.status(self.started + GRACE)[0] == "", "no end of the interim reply"
        self.caller.sendall(b"[")

    def status(self, by):
        """The next line and when it arrived, or how the exchange ended, by an absolute time."""
        try:
            while b"\r\n" not in self.received:
                remaining = by - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                self.caller.settimeout(remaining)
                chunk = self.caller.recv(4096)
                if not chunk:
                    return "closed without a reply", time.monotonic()
                self.received += chunk
        except TimeoutError:
            return "client timed out", time.monotonic()
        except ConnectionError:
            return "connection reset", time.monotonic()
        line, self.received = self.received.split(b"\r\n", 1)
        return line.decode("ascii"), time.monotonic()

    def close(self):
        self.caller.close()


# How long a caller watches past a deadline before it calls the slot held:
# the service's own SHUTDOWN_GRACE for a worker after its socket deadline.
# Every observed overshoot is recorded; the bound only separates a released
# slot from one held indefinitely.
OVERSHOOT_LIMIT = GRACE


def stalled_bodies(url, slots):
    """Every slot held by a stalled body. Expected: the next caller is turned
    away while they hold the slots, each stalled caller gets 408 by the body
    deadline (the overshoot is recorded), and the next caller is then served."""
    callers = [StalledBody(url) for _ in range(slots)]
    turned_away = not served(url)
    replies = [caller.status(caller.started + BODY_DEADLINE + OVERSHOOT_LIMIT)
               for caller in callers]
    statuses = [status for status, _ in replies]
    seconds = [at - caller.started for caller, (_, at) in zip(callers, replies)]
    for caller in callers:
        caller.close()
    recovered = until(lambda: served(url), GRACE)
    record("stalled-bodies-hold-every-slot", turned_away=turned_away, statuses=statuses,
           seconds=seconds, overshoot=max(seconds) - BODY_DEADLINE, served_after=recovered)
    assert turned_away
    assert statuses == [TIMEOUT] * slots, statuses
    assert max(seconds) <= BODY_DEADLINE + OVERSHOOT_LIMIT, seconds


def slow_readers(url, slots):
    """Every slot held by a caller that pipelines batches and never reads.
    Expected: the service stops reading once its writes block; the next caller
    is turned away, and is served by the write deadline after the last byte
    the service accepted (the overshoot is recorded)."""
    batch = json.dumps([CHAIN_ID_CALL] * BATCH_LIMIT).encode()
    message = memoryview(b"POST / HTTP/1.1\r\nHost: localhost\r\n"
                         b"Content-Type: application/json\r\n"
                         b"Content-Length: " + str(len(batch)).encode() + b"\r\n\r\n" + batch)

    def fill():
        # The smallest receive buffer the kernel grants, so few replies fit.
        caller = connect(url, receive_buffer=1)
        last_progress = time.monotonic()
        offset = 0
        try:
            while True:
                offset = (offset + caller.send(message[offset:])) % len(message)
                last_progress = time.monotonic()
        except TimeoutError:
            # No progress for GRACE: the service is not reading this connection.
            return caller, last_progress, "blocked"
        except ConnectionError:
            return caller, last_progress, "closed by the service"

    with concurrent.futures.ThreadPoolExecutor(slots) as pool:
        filled = list(pool.map(lambda _: fill(), range(slots)))
    outcomes = [outcome for _, _, outcome in filled]
    accepted = max(last for _, last, _ in filled)
    turned_away = not served(url)
    try:
        until(lambda: served(url),
              accepted + WRITE_DEADLINE + OVERSHOOT_LIMIT - time.monotonic())
        recovered = time.monotonic() - accepted
    except AssertionError:
        recovered = None
    for caller, _, _ in filled:
        caller.close()
    record("slow-readers-hold-every-slot", outcomes=outcomes, turned_away=turned_away,
           served_after_last_accepted_byte=recovered,
           overshoot=None if recovered is None else recovered - WRITE_DEADLINE)
    assert outcomes == ["blocked"] * slots, outcomes
    assert turned_away
    assert recovered is not None, "the slots stayed held past the write deadline"


def departure_mid_body(url):
    """A caller leaves after part of its body. Expected: its slot is released and
    the next caller is served within one tick-polled grace period."""
    caller = StalledBody(url)
    caller.close()
    started = time.monotonic()
    until(lambda: served(url), GRACE)
    record("departure-mid-body", seconds=time.monotonic() - started)


def oversize(url):
    """A declared body above the limit. Expected: 413 without reading the body."""
    caller = connect(url)
    started = time.monotonic()
    caller.sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                   b"Content-Length: " + str(BODY_LIMIT + 1).encode() + b"\r\n\r\n")
    with caller, caller.makefile("rb") as reply:
        status = reply.readline().decode("ascii").strip()
    record("oversize-body", status=status, seconds=time.monotonic() - started)
    assert status == "HTTP/1.1 413 Request Entity Too Large", status
    assert served(url)


def burst(url):
    """BURST callers at once. Expected: each is answered correctly or turned
    away, none gets another answer, and the service serves afterwards."""
    start = threading.Barrier(BURST)

    def call(_):
        start.wait()
        return served(url)

    with concurrent.futures.ThreadPoolExecutor(BURST) as pool:
        results = list(pool.map(call, range(BURST)))
    record("burst", callers=BURST, answered=sum(results), turned_away=results.count(False))
    assert any(results)
    assert until(lambda: served(url), GRACE)


def paused_service(url, process):
    """The service is paused with a body in flight across its deadline. Expected
    (and stated in the promises): no reply arrives while it is paused; after it
    resumes the caller gets 408 and the next caller is served."""
    caller = StalledBody(url)
    process.send_signal(signal.SIGSTOP)
    try:
        during, _ = caller.status(caller.started + BODY_DEADLINE + TICK)
    finally:
        process.send_signal(signal.SIGCONT)
    resumed = time.monotonic()
    after, at = caller.status(resumed + GRACE)
    caller.close()
    recovered = until(lambda: served(url), GRACE)
    record("paused-across-the-body-deadline", while_paused=during, after_resume=after,
           seconds_after_resume=at - resumed, served_after=recovered)
    assert during == "client timed out", during
    assert after == TIMEOUT, after


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--tmpdir", type=Path, required=True)
    args = parser.parse_args()
    help_text = subprocess.check_output([args.service, "--help"], text=True)
    slots = shipped_limit(help_text, "--http.max-connections")
    with tempfile.TemporaryDirectory(dir=args.tmpdir) as temporary, contextlib.ExitStack() as stack:
        root = Path(temporary)
        log = root / "service.log"
        peers = root / "peers"
        peers.touch()
        diagnostics = stack.enter_context(log.open("w"))
        process = stack.enter_context(subprocess.Popen(
            [args.service, "--listen", "127.0.0.1:0", "--no-discovery", "--peers", peers,
             "--datadir", root / "data"],
            cwd=root, stdout=diagnostics, stderr=diagnostics,
        ))
        stack.callback(stop, process)
        try:
            match = until(lambda: re.search(
                r"LitePulse listening on (127\.0\.0\.1:\d+)", log.read_text()), GRACE)
        except AssertionError:
            raise AssertionError(log.read_text()) from None
        url = "http://" + match.group(1)
        failures = []
        cases = [(oversize, ()), (departure_mid_body, ()), (burst, ()),
                 (stalled_bodies, (slots,)), (slow_readers, (slots,)),
                 (paused_service, (process,))]
        for case, extra in cases:
            try:
                case(url, *extra)
            except Exception as error:
                failures.append((case.__name__, repr(error)))
                record("failed", name=failures[-1][0], error=failures[-1][1])
        assert process.poll() is None, log.read_text()
        assert not failures, failures


if __name__ == "__main__":
    main()
