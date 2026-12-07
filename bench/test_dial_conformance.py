"""Bound the operator action and join it to proof-bearing request traces."""

from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from dial_conformance import hash_id, observe_recovery, summarize
from request_trace import read_trace, records
from test_request_trace import recorded_pair, recorded_shape


def header():
    return {
        "kind": "header", "schema": 1, "clock": "service_entry", "dial_mode": "signed",
        "discovery": True, "recovery": True, "hold": 2, "max_inflight": 16,
        "max_launches": 16, "launch_window_ns": 35_000_000_000, "retry_ns": 35_000_000_000,
        "refusal_ns": 35_000_000_000, "connect_ns": 6_000_000_000, "proof_ns": 4_000_000_000,
    }


def dials(at, total):
    return {"kind": "dials", "at_ns": at, "launched": 1, "total": total, "inflight": 1, "in_window": total}


def recovery(at):
    return {"kind": "recovery", "at_ns": at, "outcome": "dropped", "dropped": 1, "dials_before": 1}


def later_balance(delta):
    row = recorded_shape()
    row.update(request_id=1, rpc_id_hash=hash_id("conformance-recovery/1"))
    for clock in (row, *row["events"]):
        for field in clock.keys() & {"at_ns", "started_ns", "finished_ns", "completed_ns", "deadline_ns", "until_ns"}:
            clock[field] += delta
    return row


class DialCaptureTest(unittest.TestCase):
    def setUp(self):
        self.trace = Path(self.enterContext(TemporaryDirectory())) / "request-trace.jsonl"
        self.status = {"requestTrace": {"dropped": 0}}
        self.probe = {"outcome": "verified", "rpc_id_hash": hash_id("conformance-recovery/1")}

    def write(self, *rows):
        self.trace.write_text("".join(json.dumps(row) + "\n" for row in rows))

    def test_joins_the_drop_and_read_on_the_service_clock(self):
        self.write(header(), dials(1, 1), recorded_shape(), recovery(30), dials(35, 2), later_balance(40))
        report = summarize(self.trace, self.status, self.probe, "signed")
        self.assertEqual(report["header"]["dial_mode"], "signed")
        self.assertEqual((report["startup_read_ns"], report["startup_dials"]), (12, 1))
        self.assertEqual((report["recovery"]["elapsed_ns"], report["recovery"]["dials"]), (22, 1))

    def test_shares_the_stream_with_peer_order_measurement(self):
        parent, shadow = recorded_pair()
        replacement = later_balance(40)
        self.write(header(), dials(1, 1), parent, shadow, recovery(30), dials(35, 2), replacement)
        self.assertEqual(list(records(self.trace)), [parent, replacement])
        self.assertEqual(read_trace(self.trace), ([parent, replacement], {parent["request_id"]: shadow}))
        report = summarize(self.trace, self.status, self.probe, "signed")
        self.assertEqual(report["startup_read_ns"], parent["completed_ns"])
        self.assertEqual(report["recovery"]["elapsed_ns"], 22)

    def test_refuses_unknown_mode_exposure_gap_and_pre_drop_answer(self):
        for rows, mode, reason in (
            ((header(), dials(1, 1), recovery(30), dials(35, 2), later_balance(40)), "fork", "dial mode"),
            ((header(), dials(1, 1), recovery(30), dials(35, 3), later_balance(40)), "signed", "dial batches"),
            ((header(), dials(1, 1), recovery(43), later_balance(40)), "signed", "unbound recovery read"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                self.write(*rows)
                summarize(self.trace, self.status, self.probe, mode)

    def test_records_a_timeout_without_a_read_duration(self):
        self.write(header(), dials(1, 1), recorded_shape(), recovery(30))
        report = summarize(self.trace, self.status, {"outcome": "read_timeout", "rpc_id_hash": None})
        self.assertEqual(report["recovery"]["outcome"], "read_timeout")
        self.assertIsNone(report["recovery"]["elapsed_ns"])


class RecoveryControlTest(unittest.TestCase):
    def test_unarmed_service_does_not_receive_the_signal(self):
        with (patch("dial_conformance.time.monotonic", return_value=0),
              patch("dial_conformance.recovery_state", return_value=None),
              patch("dial_conformance.signal_service") as signal):
            result = observe_recovery("http://localhost", 10)
        signal.assert_not_called()
        self.assertEqual(result["outcome"], "control_unobserved")

    def test_armed_service_receives_one_signal_and_probes_after_acknowledgment(self):
        reply = BytesIO(b'{"jsonrpc":"2.0","id":"conformance-recovery/1","result":"0x0"}')
        reply.headers = {"x-litepulse-peer-exchanges": "1", "x-litepulse-state-block-hash": "0x" + "ab" * 32}
        opener = Mock()
        opener.open.return_value = reply
        with (patch("dial_conformance.time.monotonic", return_value=0),
              patch("dial_conformance.build_opener", return_value=opener),
              patch("dial_conformance.recovery_state", side_effect=["armed", "draining", "dropped"]),
              patch("dial_conformance.time.sleep"),
              patch("dial_conformance.signal_service") as signal):
            result = observe_recovery("http://localhost", 10)
        signal.assert_called_once()
        opener.open.assert_called_once()
        request = opener.open.call_args.args[0]
        self.assertEqual(json.loads(request.data)["method"], "eth_getBalance")
        self.assertEqual(result, {"outcome": "verified", "rpc_id_hash": hash_id("conformance-recovery/1")})


if __name__ == "__main__":
    unittest.main()
