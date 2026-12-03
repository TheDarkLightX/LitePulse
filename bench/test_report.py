"""Check report qualification, stopped schedules and deterministic output offline."""

from collections import Counter
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import report


ANCHOR = {"number": "0x2a", "hash": f"0x{42:064x}"}
NEXT_HASH = f"0x{43:064x}"


def case(name, *, phase="cold", method="eth_getBalance", params=None, compare=True, **extra):
    return {"case_id": name, "phase": phase, "scenario": name, "method": method,
            "params": ["0xdead", ANCHOR["number"]] if params is None else params,
            "compare": compare, **extra}


def pair(item, *, outcome="ok", right_outcome=None, duration=(200, 100), result="0x1", **extra):
    rows = []
    for index, role in enumerate(report.ROLES):
        current = right_outcome if index == 1 and right_outcome is not None else outcome
        row = {key: item[key] for key in ("case_id", "phase", "scenario", "method", "params", "compare")}
        row.update(row_type="request", endpoint=role, order=index, outcome=current,
                   params_sha256=sha256(json.dumps(item["params"]).encode()).hexdigest(),
                   start_ns=0, end_ns=duration[index], rpc_id=f"{item['case_id']}/{index}",
                   comparison={"upstream": "equal"} if index else {}, **extra)
        if current == "ok":
            row["result"] = result
        if current == "rpc_error":
            row["error_class"] = "rpc_code:3"
        rows.append(row)
    return rows


def controls():
    return [{"case_id": "_workload_anchor", "row_type": "preflight", "endpoint": role,
             "method": report.HEAD_METHOD, "params": [ANCHOR["number"], False],
             "outcome": "ok", "result": ANCHOR} for role in report.ROLES]


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def make_run(root, cases, rows, *, unavailable=(), traced=False, bound=True, mode="attach", extra=None):
    directory = root / "cohort"
    directory.mkdir(parents=True)
    write_json(root / "manifest.json",
               {"schema": report.RUN_SCHEMA, "status": "stopped", "mode": mode, "traced": traced,
                "cohorts": [{"directory": "cohort", "status": "stopped",
                             "anchor_before": bound, "anchor_after": bound}], **(extra or {})})
    write_json(directory / "workload.json",
               {"version": 1, "head_anchor": ANCHOR, "requests": cases, "unavailable": unavailable})
    (directory / "rpc.jsonl").write_text("".join(json.dumps(row) + "\n" for row in controls() + rows),
                                       encoding="utf-8")
    return directory


class ReportTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.root = Path(directory)

    def test_schedule_counts_and_replay(self):
        good, different, missing, timeout = map(case, ("good", "different", "missing", "timeout"))
        unpinned = case("gas", method="eth_gasPrice", params=[], compare=False)
        unavailable = [{"replicate": 0, "scenario": "unsampled", "method": "eth_getBalance", "phases": ["cold", "warm"]}]
        diff_rows = pair(different)
        diff_rows[1]["result"] = "0x0"  # Contradict the equality marker.
        unpinned_rows = pair(unpinned)
        unpinned_rows[1]["result"] = "0x0"
        timeout_rows = pair(timeout, right_outcome="timeout")
        timeout_rows[1]["comparison"] = {"upstream": "unavailable"}
        run = self.root / "run"
        directory = make_run(run, [good, different, missing, timeout, unpinned],
                             pair(good) + diff_rows + timeout_rows + unpinned_rows, unavailable=unavailable)
        with (directory / "rpc.jsonl").open("a", encoding="utf-8") as stream:
            stream.write('{"row_type":')
        resource = {"sample": "end", "utc": "2026-12-03T00:00:00Z",
                    "upstream": {"rss_status_bytes": 1}, "candidate": {"rss_status_bytes": 2}}
        (run / "resources.jsonl").write_text(json.dumps(resource) + "\n", encoding="utf-8")
        a, b = self.root / "a", self.root / "b"
        summary = report.write_report([run], a)
        report.write_report([run], b)
        for name in report.REPORT_NAMES:
            self.assertEqual((a / name).read_bytes(), (b / name).read_bytes())
        self.assertEqual(summary["conformance"], Counter(equal=1, different=1, unavailable=4, skipped=1))
        self.assertEqual([row["diagnostic"] for row in summary["differences"]], [False, True])
        groups = {(row["scenario"], row["phase"]): row for row in summary["strata"]}
        self.assertEqual({(row["scheduled"], row["eligible"], row["compared"])
                          for (name, phase), row in groups.items() if name == "unsampled"}, {(1, 0, 0)})
        self.assertEqual((groups["different", "cold"]["eligible"], groups["different", "cold"]["compared"]), (1, 0))
        self.assertEqual(groups["good", "cold"]["ratio_of_medians"], 2)
        self.assertIsNone(groups["good", "cold"]["bootstrap_95"])
        self.assertEqual(groups["timeout", "cold"]["arms"]["candidate"]["right_censored"], 1)
        self.assertTrue(summary["runs"][0]["cohorts"][0]["torn_final_driver_record"])
        self.assertEqual(summary["resources"], [{"run": 1, **resource}])
        results = (a / "RESULTS.md").read_text()
        self.assertIn("RSS from status (B) | 1 | 2", results)
        self.assertIn("no interval", results)

    def test_block_evidence_gates_timing(self):
        numeric = case("state")
        canonical = case("head", phase="head_change", head_param=1)
        other = case("unpinned", params=["0xdead", "latest"])
        head_request = {**canonical, "params": ["0xdead", {"blockHash": NEXT_HASH, "requireCanonical": True}]}
        for mode, bound, pin, expected in (
            ("attach", True, None, (1, 1)),
            ("attach", False, None, (0, 1)),
            ("spawn", True, None, (0, 0)),
            ("spawn", True, {"number": 42, "hash": ANCHOR["hash"]}, (1, 0)),
        ):
            with self.subTest(mode=mode, bound=bound, pin=pin):
                rows = pair(numeric) + pair(head_request) + pair(other)
                if pin:
                    for row in rows:
                        if row["endpoint"] == "candidate":
                            row["state_pin"] = pin
                run = self.root / f"{mode}-{bound}-{pin is not None}"
                make_run(run, [numeric, canonical, other], rows, bound=bound, mode=mode)
                by_case = {row["scenario"]: row for row in report.summarize([run])["strata"]}
                self.assertEqual([by_case[name]["compared"] for name in ("state", "head", "unpinned")],
                                 [*expected, 0])

    def test_equal_error_is_conformance_only_and_traced_has_no_ratios(self):
        valid, error = case("state"), case("error")
        run = self.root / "run"
        make_run(run, [valid, error], pair(valid) + pair(error, outcome="rpc_error"), traced=True)
        summary = report.summarize([run])
        groups = {row["scenario"]: row for row in summary["strata"]}
        self.assertEqual(summary["conformance"]["equal"], 2)
        self.assertEqual(groups["error"]["compared"], 0)
        self.assertEqual(groups["state"]["upstream_latency_ns"]["median"], 200)
        self.assertIsNone(groups["state"]["ratio_of_medians"])
        self.assertIsNone(groups["state"]["median_of_ratios"])
        self.assertIsNotNone(summary["speed_ratio_suppression"])

    def test_incompatible_runs_suppress_pooled_ratios(self):
        item = case("state")
        a, b = self.root / "a", self.root / "b"
        make_run(a, [item], pair(item), extra={"machine": {"cpu": "A"}})
        make_run(b, [item], pair(item), extra={"machine": {"cpu": "B"}})
        left = report.summarize([a, b])
        self.assertEqual(left, report.summarize([b, a]))
        self.assertEqual(left["strata"][0]["compared"], 2)
        self.assertIsNone(left["strata"][0]["ratio_of_medians"])
        with self.assertRaisesRegex(ValueError, "duplicate run"):
            report.summarize([a, a])

    def test_numeric_comparison_preserves_exact_decimal_and_type(self):
        self.assertTrue(report.json_equal({"z": [Decimal("1.0"), 0]}, {"z": [1, Decimal("-0.0")]}))
        self.assertFalse(report.json_equal(Decimal("9007199254740992.0"), Decimal("9007199254740993.0")))
        self.assertFalse(report.json_equal(True, 1))

    def test_row_key_collisions_and_snapshot_digest_refuse(self):
        item = case("state")
        run = self.root / "run"
        directory = make_run(run, [item], pair(item) + pair(item))
        with self.assertRaisesRegex(ValueError, "duplicate request"):
            report.summarize([run])
        (directory / "rpc.jsonl").unlink()
        write_json(directory / "snapshot.json", {})
        with self.assertRaisesRegex(ValueError, "does not match workload digest"):
            report.summarize([run])

    def test_trace_torn_suffix_and_manifest_digest(self):
        item = case("state")
        run = self.root / "run"
        make_run(run, [item], pair(item), traced=True)
        (run / report.TRACE_NAME).write_text('{"rpc_id":', encoding="utf-8")
        summary = report.summarize([run])
        self.assertTrue(summary["runs"][0]["upstream_trace"]["torn_final_record"])
        self.assertEqual(summary["strata"][0]["compared"], 1)
        manifest_file = run / "manifest.json"
        manifest = json.loads(manifest_file.read_text())
        manifest["cohorts"][0]["workload_sha256"] = "changed"
        write_json(manifest_file, manifest)
        with self.assertRaisesRegex(ValueError, "does not match manifest digest"):
            report.summarize([run])


if __name__ == "__main__":
    unittest.main()
