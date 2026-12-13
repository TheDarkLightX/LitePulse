#!/usr/bin/env python3.12
"""Read and validate completed LitePulse request decisions for offline replay."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys


DIGEST = re.compile(r"[0-9a-f]{64}")
METHOD = re.compile(r"(?:eth|net|web3|engine)_[A-Za-z0-9]+|litepulse_getAccount|unknown")
UINT64 = 1 << 64


def require(condition, message):
    if not condition:
        raise ValueError(message)


def uint(value):
    return type(value) is int and 0 <= value < UINT64


def digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def optional(predicate):
    return lambda value: value is None or predicate(value)


def choice(*values):
    return values.__contains__


def object_fields(value, fields):
    require(isinstance(value, dict), "expected a JSON object")
    require(value.keys() == fields.keys(), "missing or unexpected fields")
    for name, validate in fields.items():
        require(validate(value[name]), f"invalid {name}")


def tagged(value, schema):
    require(isinstance(value, dict), "expected a tagged object")
    kind = value.get("kind")
    require(isinstance(kind, str) and kind in schema, "unknown object kind")
    object_fields(value, {"kind": choice(kind), **schema[kind]})
    return kind


POOL_OUTCOMES = (
    "accepted", "no_head", "pool_closed", "no_eligible_peer", "in_use", "no_serving_peers",
    "pool_unavailable", "invalid_request", "invalid_snap_wave", "peer_persistence",
    "peer_deadline", "peer_exhausted", "no_peers", "write_failed", "deadline", "bad_packet",
)
EVENTS = {
    "pin": {"number": uint, "hash": digest},
    "cache": {"at_ns": uint, "store": choice("fee_tip", "account", "storage", "code", "read_set", "body", "receipts",
                              "transaction_index"), "verdict": choice("hit", "miss", "evicted")},
    "exchange_start": {"operation": choice("headers", "bodies", "receipts", "snap", "relay"),
                       "messages": uint, "deadline_ns": uint},
    "scan": {"at_ns": uint, "deadline_ns": uint, "reply_ns": uint,
             "protocol": choice("eth", "snap", "relay"),
             "requester": choice("caller", "follower", "background"),
             "decision": choice("ranked", "no_serving_peers", "queue_blocked"),
             "generation": optional(uint), "ticket": optional(uint), "attempt_limit": uint,
             "eligible": uint, "excluded": uint},
    "candidate": {"peer": digest, "state": choice("eligible", "busy", "gone", "cooldown", "relay_busy"),
                  "rank": optional(uint), "primary_ns": optional(uint), "secondary_ns": optional(uint)},
    "skip": {"peer": digest, "at_ns": uint, "reason": choice("busy", "cooldown", "gone")},
    "wire_deadline": {"until_ns": uint},
    "attempt": {"peer": digest, "started_ns": uint, "finished_ns": uint, "duration_ns": uint, "deadline_ns": uint,
                "outcome": choice("accepted", "empty", "missing_reply", "invalid", "timeout",
                                  "gone", "wire_error", "written", "write_failed")},
    "slot_release": {"peer": digest, "at_ns": uint},
    "wait": {"started_ns": uint, "finished_ns": uint, "budget_ns": uint, "seen": uint,
             "observed": optional(uint), "outcome": choice("notified", "expired")},
    "notification": {"generation": uint, "at_ns": uint,
                     "change": choice("admission", "slot_release", "queue_advance", "shutdown"),
                     "peer": optional(digest)},
    "exchange_end": {"outcome": choice(*POOL_OUTCOMES)},
}
OUTCOMES = {
    "answer": {"result_hash": digest, "is_null": lambda value: type(value) is bool},
    "refusal": {"code": lambda value: type(value) is int,
                "reason": lambda value: isinstance(value, str) and re.fullmatch(r"[a-z_]+", value),
                "message_hash": digest},
    "notification": {},
}
RECORD = {
    "schema": lambda value: uint(value) and value == 1,
    "request_id": uint, "rpc_id_hash": optional(digest),
    "method": lambda value: isinstance(value, str) and METHOD.fullmatch(value),
    "method_hash": optional(digest), "params_hash": optional(digest),
    "started_ns": uint, "completed_ns": uint,
    "cache_verdict": choice("hit", "miss", "mixed", "not_checked"),
    "events": lambda value: isinstance(value, list), "outcome": lambda value: isinstance(value, dict),
}


DIAL_MODES = ("adaptive", "signed", "fork")
MEASUREMENTS = {
    "header": {
        "schema": RECORD["schema"], "clock": choice("service_entry"), "dial_mode": choice(*DIAL_MODES),
        "recovery": lambda value: type(value) is bool, "discovery": lambda value: type(value) is bool,
        **{field: uint for field in ("hold", "max_inflight", "max_launches", "launch_window_ns",
                                   "retry_ns", "refusal_ns", "connect_ns", "proof_ns")},
    },
    "dials": {field: uint for field in ("at_ns", "launched", "total", "inflight", "in_window")},
    "recovery": {"at_ns": uint, "outcome": choice("dropped", "no_serving_peers", "drain_timeout"),
                 "dropped": uint, "dials_before": uint},
}


DIRECT_ACCOUNT_METHODS = frozenset(("eth_getBalance", "eth_getTransactionCount"))
SHADOW = {
    "kind": choice("shadow"), "schema": RECORD["schema"], "request_id": uint,
    "pin_hash": digest, "peer": digest, "started_ns": uint, "finished_ns": uint,
    "duration_ns": uint, "deadline_ns": uint, "wire_started_ns": optional(uint),
    "wire_deadline_ns": optional(uint), "warm": lambda value: type(value) is bool,
    "checks_freshness": lambda value: type(value) is bool,
    "outcome": choice("accepted", "empty", "missing_reply", "invalid", "timeout", "gone",
                      "wire_error", "deadline", "no_snap"),
    "result_hash": optional(digest),
}


def validate_shadow(shadow, parent):
    object_fields(shadow, SHADOW)
    require(parent["method"] in DIRECT_ACCOUNT_METHODS, "shadow parent is not a direct account read")
    require(parent["cache_verdict"] == "miss", "shadow parent is not a cache miss")
    pins = {event["hash"] for event in parent["events"] if event["kind"] == "pin"}
    require(pins == {shadow["pin_hash"]}, "shadow pin does not match parent")
    require(shadow["started_ns"] >= parent["completed_ns"], "shadow preceded parent completion")
    require(shadow["started_ns"] < shadow["deadline_ns"], "shadow started at or after its deadline")
    require(shadow["finished_ns"] - shadow["started_ns"] == shadow["duration_ns"],
            "invalid shadow duration")
    accepted = shadow["outcome"] == "accepted"
    require(accepted == (shadow["result_hash"] is not None), "invalid shadow result fingerprint")
    require(shadow["finished_ns"] <= shadow["deadline_ns"] or shadow["outcome"] == "deadline",
            "shadow finished after its deadline")
    start, until = shadow["wire_started_ns"], shadow["wire_deadline_ns"]
    require((start is None) == (until is None), "incomplete shadow wire budget")
    require(start is not None or not accepted, "shadow verified without an exchange")
    if start is not None:
        require(shadow["started_ns"] <= start <= shadow["finished_ns"]
                and start < until <= shadow["deadline_ns"], "invalid shadow wire interval")

    events = iter(parent["events"])
    exchange = next((event for event in events
                     if event["kind"] == "exchange_start" and event["operation"] == "snap"), None)
    require(exchange is not None and exchange["messages"] == 1, "missing parent account exchange")
    require(shadow["deadline_ns"] <= exchange["deadline_ns"], "shadow exceeds parent exchange budget")
    for event in events:
        require(event["kind"] != "exchange_end", "no offered parent scan")
        if event["kind"] == "scan" and event["decision"] == "ranked" and event["eligible"]:
            roster = list(validate_roster(events, event))
            require(len(roster) >= 2 and roster[1] == shadow["peer"], "shadow peer was not rank 1")
            if start is not None:
                require(until - start <= event["reply_ns"], "shadow exceeds parent protocol budget")
            require(any(step["kind"] == "attempt" and step["peer"] == roster[0]
                        for step in first_scan_tail(events)), "parent skipped rank 0")
            return
    raise ValueError("no offered parent scan")


def first_scan_tail(events):
    for event in events:
        if event["kind"] in ("scan", "exchange_end"):
            break
        yield event


def next_item(events, expected):
    event = next(events, None)
    require(event is not None and event["kind"] == expected, f"missing {expected}")
    return event


def validate_roster(events, scan):
    roster = []
    for rank in range(scan["eligible"]):
        entry = next_item(events, "candidate")
        require((entry["state"] == "eligible" or scan["protocol"] == "relay" and entry["state"] == "relay_busy")
                and entry["rank"] == rank, "invalid eligible rank")
        roster.append(entry["peer"])
    peers = set(roster)
    require(len(peers) == len(roster), "duplicate peer")
    for _ in range(scan["excluded"]):
        entry = next_item(events, "candidate")
        require(entry["state"] not in ("eligible", "relay_busy") and entry["rank"] is None
                and entry["primary_ns"] is None and entry["secondary_ns"] is None,
                "invalid excluded peer")
        require(entry["peer"] not in peers, "duplicate peer")
        peers.add(entry["peer"])
    if scan["decision"] != "ranked":
        require(not peers, "unscanned roster")
    return iter(roster[:scan["attempt_limit"]])


def validate_wait(events, wait):
    require(wait["started_ns"] <= wait["finished_ns"] and wait["budget_ns"] > 0, "invalid wait interval")
    observed = wait["observed"]
    require((observed is not None) == (wait["outcome"] == "notified"), "missing wake observation")
    if observed is None:
        return
    generation = wait["seen"]
    require(generation != observed, "unchanged wake generation")
    while generation != observed:
        generation = (generation + 1) % UINT64
        notice = next_item(events, "notification")
        require(notice["generation"] == generation and notice["at_ns"] <= wait["finished_ns"],
                "invalid wake notification")
        peer_expected = notice["change"] in ("slot_release", "admission")
        require((notice["peer"] is not None) == peer_expected, "missing notification peer")


def validate_events(record):
    for event in record["events"]:
        tagged(event, EVENTS)
    events = iter(record["events"])
    operation = None
    deadline = None
    available = iter(())
    cache = set()
    pinned = False
    last_wire_deadline = None
    attempted_peer = None
    for event in events:
        kind = event["kind"]
        if kind == "pin":
            pinned = True
        elif kind == "cache":
            cache.add(event["verdict"] == "hit")
        elif kind == "exchange_start":
            require(operation is None, "nested exchange")
            require(pinned or event["operation"] == "relay", "peer exchange has no block pin")
            require(event["messages"] > 0, "empty exchange")
            operation = event["operation"]
            deadline = event["deadline_ns"]
            available = iter(())
        elif kind == "exchange_end":
            require(operation is not None and last_wire_deadline is None
                    and attempted_peer is None, "exchange with unfinished work")
            operation = None
        elif kind == "scan":
            require(operation is not None and last_wire_deadline is None
                    and attempted_peer is None, "scan with unfinished work")
            require(event["at_ns"] <= event["deadline_ns"] == deadline and event["reply_ns"] > 0, "invalid scan deadline")
            available = validate_roster(events, event)
        elif kind in ("skip", "attempt"):
            peer = event["peer"]
            require(operation is not None and peer == next(available, None), "peer is outside the current scan order")
            if kind == "attempt":
                require(attempted_peer is None, "peer slot was not released")
                require(event["started_ns"] <= min(event["finished_ns"], event["deadline_ns"])
                        and event["deadline_ns"] <= deadline,
                        "invalid attempt interval")
                require(event["finished_ns"] - event["started_ns"] == event["duration_ns"],
                        "attempt duration does not match timestamps")
                if last_wire_deadline is not None:
                    require(event["started_ns"] <= last_wire_deadline <= event["deadline_ns"],
                            "wire deadline outside attempt")
                attempted_peer = peer
                last_wire_deadline = None
        elif kind == "wire_deadline":
            require(operation is not None and last_wire_deadline is None
                    and attempted_peer is None, "unexpected wire deadline")
            last_wire_deadline = event["until_ns"]
        elif kind == "slot_release":
            require(operation is not None, "release outside exchange")
            if attempted_peer is not None:
                require(event["peer"] == attempted_peer, "wrong slot released")
                attempted_peer = None
        elif kind == "wait":
            require(operation is not None and attempted_peer is None, "unexpected slot wait")
            validate_wait(events, event)
        else:
            raise ValueError(f"unexpected {kind}")
    require(operation is None, "unfinished exchange")
    expected = "not_checked" if not cache else "mixed" if len(cache) == 2 else "hit" if True in cache else "miss"
    require(expected == record["cache_verdict"], "cache verdict does not match events")


def validate(record):
    object_fields(record, RECORD)
    tagged(record["outcome"], OUTCOMES)
    require((record["method"] == "unknown") == (record["method_hash"] is not None), "invalid method fingerprint")
    require(record["started_ns"] <= record["completed_ns"], "invalid request interval")
    validate_events(record)
    return record


def unique_object(pairs):
    value = {}
    for name, item in pairs:
        require(name not in value, "duplicate JSON field")
        value[name] = item
    return value


def entries(path):
    """Yield validated request and measurement rows."""
    parents = {}
    shadows = set()
    saw_header = False
    with Path(path).open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            try:
                require(line.endswith("\n"), "partial line")
                record = json.loads(line, object_pairs_hook=unique_object)
                kind = record.get("kind") if isinstance(record, dict) else None
                if isinstance(kind, str) and kind in MEASUREMENTS:
                    tagged(record, MEASUREMENTS)
                    if kind == "header":
                        require(line_number == 1, "trace header must be first")
                        saw_header = True
                    else:
                        require(saw_header, "measurement needs a trace header")
                elif kind == "shadow":
                    request_id = record.get("request_id")
                    require(uint(request_id) and request_id in parents, "shadow has no preceding parent")
                    require(request_id not in shadows, "duplicate shadow")
                    validate_shadow(record, parents[request_id])
                    shadows.add(request_id)
                else:
                    validate(record)
                    request_id = record["request_id"]
                    require(request_id not in parents, "duplicate request ID")
                    parents[request_id] = record
            except ValueError as error:
                raise ValueError(f"line {line_number}: {error}") from None
            yield record


def read_trace(path):
    parents = []
    shadows = {}
    for row in entries(path):
        if row.get("kind") == "shadow":
            shadows[row["request_id"]] = row
        elif "request_id" in row:
            parents.append(row)
    return parents, shadows


def records(path):
    return (row for row in entries(path) if "request_id" in row and row.get("kind") != "shadow")


def check_conformance(directory, trace):
    observed = {record["rpc_id_hash"] for record in trace}
    replies = 0
    for path in sorted(Path(directory).rglob("rpc.jsonl")):
        with path.open(encoding="utf-8") as stream:
            for number, line in enumerate(stream, 1):
                row = json.loads(line)
                if row.get("endpoint") != "candidate" or row.get("http_status") != 200:
                    continue
                rpc_id = row.get("rpc_id")
                require(isinstance(rpc_id, str), "candidate driver reply is missing its ID")
                # litepulse-bench appends the item index to the envelope ID for batch requests.
                ids = (f"{rpc_id}/{index}" for index in range(len(row["params"]))) if row.get("outcome") == "batch" else (rpc_id,)
                for item in ids:
                    wire_id = json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode()
                    require(sha256(wire_id).hexdigest() in observed,
                            f"{path.name}:{number}: candidate reply missing from trace")
                    replies += 1
    require(replies > 0, "no candidate driver replies found")
    return replies


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--require-records", action="store_true")
    parser.add_argument("--conformance", type=Path, help="require traces for candidate HTTP 200 driver replies")
    args = parser.parse_args()
    try:
        trace, shadows = read_trace(args.path)
        count = len(trace)
        if args.conformance is not None:
            replies = check_conformance(args.conformance, trace)
            print(f"{replies} candidate replies joined by RPC ID")
        if shadows:
            print(f"{len(shadows)} shadow attempts joined by request ID and pin")
        require(not args.require_records or count > 0, "trace has no records")
    except (OSError, ValueError) as error:
        print(f"request trace: {error}", file=sys.stderr)
        return 1
    print(f"{count} complete request decision records")
    return 0


if __name__ == "__main__":
    sys.exit(main())
