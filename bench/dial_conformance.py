#!/usr/bin/env python3.12
"""Collect a bounded recovery probe and correlate it with the service trace."""

import argparse
from hashlib import sha256
from http.client import HTTPException
import json
import math
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from compare import PACE_MS, RPC_TIMEOUT_MS, STOP_SECONDS, url
from conformance import STATUS_SECONDS
from freeze_workload import ABI_ADDRESS, NoRedirect
from request_trace import DIAL_MODES, digest, entries, require

# Round up the longest of the two default install-to-verified-read fit runs
# (637.821 s, conformance 47717351666). This gives a lost pool one observed
# cold-start envelope to recover. Failure to recover within it is censored.
READ_SECONDS = math.ceil(637.821)
# Service control drains for SHUTDOWN_GRACE + SLOT_HOLD (10 + 5 s).
# Allow the existing stop budget (grace plus local control allowance), one
# longest held peer slot, and time for one status request and its pace.
SLOT_HOLD_SECONDS = 5  # peers.rs SLOT_HOLD, the longest SNAP reply timeout.
CONTROL_SECONDS = STOP_SECONDS + SLOT_HOLD_SECONDS + STATUS_SECONDS + math.ceil(PACE_MS / 1000)
# The same local-control allowance applies to the arming check and to the
# system manager's signal request.
RECOVERY_RESERVE_SECONDS = 2 * STATUS_SECONDS + CONTROL_SECONDS + READ_SECONDS
PACE_SECONDS = PACE_MS / 1000
RPC_SECONDS = RPC_TIMEOUT_MS / 1000
NS_PER_SECOND = 1_000_000_000
PROBE_METHOD = "eth_getBalance"
PROBE_LABEL = "conformance-recovery"
PROBE_OUTCOMES = ("verified", "read_timeout", "control_unobserved", "no_serving_peers", "drain_timeout")


def proof_read(row):
    return (
        row["method"] == PROBE_METHOD
        and row["outcome"]["kind"] == "answer" and not row["outcome"]["is_null"]
        and any(event["kind"] == "pin" for event in row["events"])
        and any(event["kind"] == "scan" and event["protocol"] == "snap" for event in row["events"])
        and any(event["kind"] == "attempt" and event["outcome"] == "accepted" for event in row["events"])
    )


def probe_id(sequence):
    return f"{PROBE_LABEL}/{sequence}"


def hash_id(value):
    return sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()


def wait_paced(deadline):
    time.sleep(min(PACE_SECONDS, max(0, deadline - time.monotonic())))


def recovery_state(http, candidate, timeout):
    try:
        with http.open(candidate + "/api/status", timeout=timeout) as response:
            status = json.load(response)
        return status.get("conformanceRecovery") if isinstance(status, dict) else None
    except (OSError, ValueError, HTTPException):
        return None


def signal_service(timeout):
    # Only the operator's existing local service-management privileges can
    # trigger the measurement. An RPC request cannot send the signal.
    subprocess.run(
        ["sudo", "-n", "systemctl", "kill", "--kill-whom=main", "--signal=SIGUSR1", "litepulse.service"],
        check=True, timeout=timeout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def observe_recovery(candidate, stop):
    """Request the one-shot drop from the local operator control and probe it."""
    require(urlsplit(candidate).hostname in ("127.0.0.1", "::1", "localhost"),
            "recovery needs the local service")
    http = build_opener(ProxyHandler({}), NoRedirect())
    left = stop - time.monotonic()
    if left <= 0 or recovery_state(http, candidate, min(left, STATUS_SECONDS)) != "armed":
        return {"outcome": "control_unobserved", "rpc_id_hash": None}
    left = stop - time.monotonic()
    if left <= 0:
        return {"outcome": "control_unobserved", "rpc_id_hash": None}
    try:
        signal_service(min(left, STATUS_SECONDS))
    except (OSError, subprocess.SubprocessError):
        return {"outcome": "control_unobserved", "rpc_id_hash": None}

    control_stop = min(stop, time.monotonic() + CONTROL_SECONDS)
    while (left := control_stop - time.monotonic()) > 0:
        state = recovery_state(http, candidate, min(left, STATUS_SECONDS))
        if state in ("no_serving_peers", "drain_timeout"):
            return {"outcome": state, "rpc_id_hash": None}
        if state == "dropped":
            break
        wait_paced(control_stop)
    else:
        return {"outcome": "control_unobserved", "rpc_id_hash": None}

    read_stop = min(stop, time.monotonic() + READ_SECONDS)
    sequence = 0
    while (left := read_stop - time.monotonic()) > 0:
        sequence += 1
        identity = probe_id(sequence)
        # The same cold-key sequence for each mode avoids a prior probe's cache
        # hit. Addresses and response values stay out of the artifact.
        account = sha256(identity.encode()).digest()[:ABI_ADDRESS].hex()
        payload = {"jsonrpc": "2.0", "id": identity, "method": PROBE_METHOD,
                   "params": ["0x" + account, "latest"]}
        req = Request(candidate, json.dumps(payload).encode(), {"Content-Type": "application/json"})
        try:
            with http.open(req, timeout=min(left, RPC_SECONDS)) as response:
                reply = json.load(response)
                checked = int(response.headers.get("x-litepulse-peer-exchanges", "0")) > 0
                block = response.headers.get("x-litepulse-state-block-hash", "")
                if (checked and re.fullmatch(r"0x[0-9a-f]{64}", block)
                        and isinstance(reply, dict) and reply.get("id") == identity
                        and isinstance(reply.get("result"), str)
                        and re.fullmatch(r"0x[0-9a-f]+", reply["result"])):
                    return {"outcome": "verified", "rpc_id_hash": hash_id(identity)}
        except (OSError, ValueError, HTTPException):
            pass
        wait_paced(read_stop)
    return {"outcome": "read_timeout", "rpc_id_hash": None}


def read_capture(path):
    rows = list(entries(path))
    require(bool(rows) and rows[0].get("kind") == "header", "missing dial measurement header")
    header = rows[0]
    require(all(type(value) is not int or value > 0 for value in header.values()),
            "invalid dial budget")
    previous_ns = previous_total = 0
    batches = []
    recovery = None
    for row in rows[1:]:
        kind = row.get("kind")
        if kind == "dials":
            require(row["at_ns"] >= previous_ns and row["launched"] > 0
                    and row["total"] == previous_total + row["launched"],
                    "incomplete dial batches")
            require(row["launched"] <= row["inflight"] <= header["max_inflight"]
                    and row["launched"] <= row["in_window"] <= header["max_launches"],
                    "dial batch exceeds exposure budget")
            batches.append(row)
            previous_ns, previous_total = row["at_ns"], row["total"]
        elif kind == "recovery":
            require(header["recovery"] and recovery is None and row["at_ns"] >= previous_ns
                    and row["dials_before"] == previous_total, "unbound recovery marker")
            require((row["outcome"] == "dropped") == (0 < row["dropped"] <= header["hold"]),
                    "invalid retired peer count")
            require(row["outcome"] == "dropped" or row["dropped"] == 0,
                    "unexpected retired peer count")
            recovery, previous_ns = row, row["at_ns"]
    requests = [row for row in rows if "request_id" in row and row.get("kind") != "shadow"]
    return header, batches, recovery, requests


def total_at(batches, timestamp):
    return max((batch["total"] for batch in batches if batch["at_ns"] <= timestamp), default=0)


def summarize(trace, status, probe=None, mode="default"):
    header, batches, recovery, requests = read_capture(trace)
    require(mode == "default" or mode == header["dial_mode"], "selected dial mode was not used")
    require((probe is not None) == header["recovery"], "recovery setting does not match the run")
    drops = status["requestTrace"]["dropped"]
    require(type(drops) is int and drops >= 0, "invalid trace drop count")
    startup = min((row["completed_ns"] for row in requests if proof_read(row)), default=None)
    startup_dials = total_at(batches, startup) if startup is not None else None
    require(startup_dials is None or startup_dials > 0, "startup answer has no observed dial")
    observed = {"outcome": "off"}
    if probe is not None:
        require(probe["outcome"] in PROBE_OUTCOMES, "invalid recovery probe outcome")
        observed = {"outcome": probe["outcome"], "drop": recovery, "read_ns": None,
                    "elapsed_ns": None, "dials": None}
        if probe["outcome"] == "verified":
            require(recovery is not None and recovery["outcome"] == "dropped",
                    "verified recovery read has no drop marker")
            wanted = probe["rpc_id_hash"]
            require(digest(wanted), "missing recovery read fingerprint")
            matches = [row for row in requests if row["rpc_id_hash"] == wanted]
            require(len(matches) == 1 and proof_read(matches[0])
                    and matches[0]["started_ns"] >= recovery["at_ns"], "unbound recovery read")
            end = matches[0]["completed_ns"]
            elapsed = end - recovery["at_ns"]
            recovery_dials = total_at(batches, end) - recovery["dials_before"]
            require(recovery_dials > 0, "recovery answer has no observed replacement dial")
            observed.update(read_ns=end, elapsed_ns=elapsed, dials=recovery_dials)
            if elapsed > READ_SECONDS * NS_PER_SECOND:
                observed["outcome"] = "read_timeout"
        elif probe["outcome"] != "control_unobserved":
            expected = "dropped" if probe["outcome"] == "read_timeout" else probe["outcome"]
            require(recovery is not None and recovery["outcome"] == expected, "missing recovery marker")
    return {"header": header, "trace_dropped": drops, "startup_read_ns": startup,
            "startup_dials": startup_dials, "dial_batches": len(batches),
            "recovery_read_budget_ns": READ_SECONDS * NS_PER_SECOND, "recovery": observed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="command", required=True)
    modes.add_parser("reserve", help="seconds reserved after comparison for recovery")
    recover = modes.add_parser("recover")
    recover.add_argument("--candidate", type=url, required=True)
    recover.add_argument("--deadline", type=float, required=True)
    recover.add_argument("--out", type=Path, required=True)
    read = modes.add_parser("summarize")
    read.add_argument("--trace", type=Path, required=True)
    read.add_argument("--status", type=Path, required=True)
    read.add_argument("--probe", type=Path)
    read.add_argument("--mode", choices=("default", *DIAL_MODES), default="default")
    read.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "reserve":
            print(RECOVERY_RESERVE_SECONDS)
            return 0
        if args.command == "recover":
            wall_left = args.deadline - time.time()
            require(math.isfinite(wall_left), "invalid recovery deadline")
            result = observe_recovery(args.candidate, time.monotonic() + max(0, wall_left))
        else:
            probe = json.loads(args.probe.read_text()) if args.probe else None
            result = summarize(args.trace, json.loads(args.status.read_text()), probe, args.mode)
        with args.out.open("x", encoding="utf-8") as output:
            json.dump(result, output, sort_keys=True, indent=2)
            output.write("\n")
        if args.command == "summarize":
            print(f"dial mode: {result['header']['dial_mode']}")
            print(f"startup verified-read timestamp (ns): {result['startup_read_ns']}")
            print(f"recovery outcome: {result['recovery']['outcome']}")
            if result["recovery"]["outcome"] == "verified":
                print(f"recovery to verified read (ns): {result['recovery']['elapsed_ns']}")
    except (OSError, KeyError, TypeError, ValueError):
        print("could not complete the dial conformance record", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
