"""Exercise trace shape, causal completeness and conformance correlation."""

import copy
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from request_trace import read_trace, records, validate, check_conformance


PEER = "aa" * 32
PIN = "bb" * 32
HASH = "cc" * 32


def recorded_shape():
    def scan(**fields):
        return {"kind": "scan", "at_ns": 2, "deadline_ns": 30, "reply_ns": 4,
                "protocol": "snap", "requester": "caller", "decision": "ranked",
                "generation": 2, "ticket": 3, "attempt_limit": 2,
                "eligible": 1, "excluded": 0, **fields}
    return {
        "schema": 1, "request_id": 0, "rpc_id_hash": sha256(b'"fixture/1"').hexdigest(),
        "method": "eth_getBalance", "method_hash": None, "params_hash": HASH,
        "started_ns": 1, "completed_ns": 12, "cache_verdict": "miss",
        "events": [
            {"kind": "pin", "number": 42, "hash": PIN},
            {"kind": "cache", "at_ns": 2, "store": "account", "verdict": "miss"},
            {"kind": "exchange_start", "operation": "snap", "messages": 1, "deadline_ns": 30},
            scan(eligible=0, excluded=1),
            {"kind": "candidate", "peer": PEER, "state": "busy", "rank": None,
             "primary_ns": None, "secondary_ns": None},
            {"kind": "wait", "started_ns": 3, "finished_ns": 5, "budget_ns": 23,
             "seen": 2, "observed": 3, "outcome": "notified"},
            {"kind": "notification", "generation": 3, "at_ns": 4, "change": "slot_release", "peer": PEER},
            scan(at_ns=5, generation=3),
            {"kind": "candidate", "peer": PEER, "state": "eligible", "rank": 0,
             "primary_ns": 3, "secondary_ns": None},
            {"kind": "wire_deadline", "until_ns": 10},
            {"kind": "attempt", "peer": PEER, "started_ns": 6, "finished_ns": 9,
             "deadline_ns": 20, "duration_ns": 3, "outcome": "accepted"},
            {"kind": "slot_release", "at_ns": 9, "peer": PEER},
            {"kind": "exchange_end", "outcome": "accepted"},
        ],
        "outcome": {"kind": "answer", "result_hash": HASH, "is_null": False},
    }


def recorded_pair():
    parent = recorded_shape()
    second = "dd" * 32
    parent["events"][7]["eligible"] = 2
    parent["events"].insert(9, {"kind": "candidate", "peer": second, "state": "eligible",
                                "rank": 1, "primary_ns": 5, "secondary_ns": None})
    shadow = {
        "kind": "shadow", "schema": 1, "request_id": parent["request_id"], "pin_hash": PIN,
        "peer": second, "started_ns": 13, "finished_ns": 15, "duration_ns": 2, "deadline_ns": 17,
        "wire_started_ns": 13, "wire_deadline_ns": 17, "warm": True, "checks_freshness": False,
        "outcome": "accepted", "result_hash": HASH,
    }
    return parent, shadow


class TraceReaderTests(unittest.TestCase):
    def test_only_the_known_litepulse_extension_can_be_named(self):
        record = recorded_shape()
        validate(record | {"method": "litepulse_getAccount"})
        with self.assertRaises(ValueError):
            validate(record | {"method": "litepulse_arbitrary"})

    def test_reads_record_and_checks_its_driver_id(self):
        with TemporaryDirectory() as directory:
            directory = Path(directory)
            trace = directory / "request-trace.jsonl"
            shape = recorded_shape()
            trace.write_text(json.dumps(shape) + "\n")
            self.assertEqual(list(records(trace)), [shape])
            driver = directory / "rpc.jsonl"
            row = {"endpoint": "candidate", "http_status": 200, "rpc_id": "fixture/1"}
            driver.write_text(json.dumps(row) + "\n")
            self.assertEqual(check_conformance(directory, [shape]), 1)
            driver.write_text(json.dumps(row | {"rpc_id": "different"}) + "\n")
            with self.assertRaisesRegex(ValueError, "missing"):
                check_conformance(directory, [shape])
            driver.write_text(json.dumps(row | {"outcome": "batch", "params": [{}, {}]}) + "\n")
            batch = [shape | {"rpc_id_hash": sha256(json.dumps(f"fixture/1/{index}").encode()).hexdigest()}
                     for index in range(2)]
            self.assertEqual(check_conformance(directory, batch), 2)

    def test_checks_shadow_pin_rank_and_parent_budget(self):
        parent, shadow = recorded_pair()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "request-trace.jsonl"

            def write(row):
                path.write_text(json.dumps(parent) + "\n" + json.dumps(row) + "\n")

            write(shadow)
            self.assertEqual(read_trace(path), ([parent], {parent["request_id"]: shadow}))
            for fields, reason in (
                ({"pin_hash": HASH}, "pin"),
                ({"peer": PEER}, "rank"),
                ({"started_ns": 11}, "completion"),
                ({"deadline_ns": 31}, "exchange budget"),
                ({"wire_deadline_ns": None}, "wire budget"),
                ({"result_hash": None}, "fingerprint"),
            ):
                with self.subTest(reason=reason):
                    write(shadow | fields)
                    with self.assertRaisesRegex(ValueError, reason):
                        read_trace(path)

    def test_refuses_incomplete_path(self):
        for drop in (0, 1, 2, 4, 6, 8, 10, 11, 12):
            with self.subTest(drop=drop):
                record = recorded_shape()
                record["events"].pop(drop)
                with self.assertRaises(ValueError):
                    validate(record)

    def test_refuses_unscanned_peer_leak_and_wrong_deadline(self):
        for key, value in (("peer", "192.0.2.1"), ("peer", PIN), ("started_ns", 21)):
            record = recorded_shape()
            record["events"][10][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                validate(record)

    def test_refuses_duplicate_ids_partial_lines_and_extra_fields(self):
        record = recorded_shape()
        original = json.dumps(record)
        with TemporaryDirectory() as directory:
            trace = Path(directory) / "request-trace.jsonl"
            for text in (original, (original + "\n") * 2,
                         json.dumps(record | {"address": "anything"}) + "\n"):
                trace.write_text(text)
                with self.assertRaises(ValueError):
                    list(records(trace))

    def test_refusal_and_notification_can_end_without_peer_work(self):
        record = copy.deepcopy(recorded_shape())
        record["cache_verdict"] = "not_checked"
        record["events"] = []
        record["outcome"] = {"kind": "refusal", "code": -32000, "reason": "no_head", "message_hash": HASH}
        validate(record)
        record["rpc_id_hash"] = None
        record["outcome"] = {"kind": "notification"}
        validate(record)
