"""Check how the macOS acceptance grader grades saved replies and launchd evidence."""

import argparse
import json
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

import macos_reference as grader
import node_test


def result(value):
    return {"jsonrpc": "2.0", "id": 1, "result": value}


def error(code, message):
    return {"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": message}}


def row(check, method, litepulse, reference=None, verdict="same"):
    return {"check": check, "method": method, "params": [], "verdict": verdict,
            "litepulse": litepulse, "reference": reference}


def c7_rows(methods):
    return [row("C7", method, result([]), result([])) for method in methods]


REFUSAL = error(-32000, "unsupported transaction type 0x0")

JOB = """gui/501/io.github.thedarklightx.litepulse-qual.rpc = {
\tactive count = 1
\tpath = /Users/me/Library/LaunchAgents/io.github.thedarklightx.litepulse-qual.rpc.plist
\tstate = running

\tprogram = /Users/me/Library/Application Support/LitePulse-qual/bin/litepulse
\targuments = {
\t\t/Users/me/Library/Application Support/LitePulse-qual/bin/litepulse
\t\t--network
\t\tpulsechain
\t\t--listen
\t\t127.0.0.1:28545
\t\t--no-transaction-relay
\t}

\tpid = 41
}
"""


class GradeTest(unittest.TestCase):
    def test_c7_needs_every_method_the_driver_plans(self):
        grades = grader.grade(node_test, c7_rows(grader.C7_METHODS))
        self.assertEqual(grades["C7"], "PASS")
        empty_block = grader.C7_METHODS - {"eth_getTransactionByHash", "eth_getTransactionReceipt"}
        self.assertEqual(grader.grade(node_test, c7_rows(empty_block))["C7"], "BLOCKED")
        rows = c7_rows(grader.C7_METHODS)
        rows[0]["verdict"] = "different"
        self.assertEqual(grader.grade(node_test, rows)["C7"], "FAIL")

    def test_c9_needs_the_decode_refusal_and_relay_disabled_in_the_loaded_job(self):
        def c9(reply, relay):
            return grader.grade(node_test, [row("C9", "eth_sendRawTransaction", reply)], relay)["C9"]

        self.assertEqual(c9(REFUSAL, True), "PASS")
        self.assertEqual(c9(REFUSAL, None), "BLOCKED")
        self.assertEqual(c9(REFUSAL, False), "FAIL")
        missing = error(-32601, "the method eth_sendRawTransaction does not exist/is not available")
        self.assertEqual(c9(missing, True), "FAIL")
        self.assertEqual(c9(error(-32000, "transaction propagation not available"), True), "FAIL")
        self.assertEqual(c9(None, True), "BLOCKED")
        self.assertEqual(grader.grade(node_test, [], True)["C9"], "BLOCKED")


class LaunchdEvidenceTest(unittest.TestCase):
    def test_reads_state_and_arguments_of_the_loaded_job(self):
        job = grader.parse_job(JOB)
        self.assertEqual(job["state"], "running")
        self.assertEqual(job["arguments"][0], "/Users/me/Library/Application Support/LitePulse-qual/bin/litepulse")
        self.assertEqual(job["arguments"][-1], "--no-transaction-relay")
        self.assertIsNone(grader.parse_job(JOB.replace("\t}\n\n\tpid", "\n\tpid")))
        self.assertIsNone(grader.parse_job(""))

    def test_relay_evidence_names_the_switch_of_the_compared_listener(self):
        job = grader.parse_job(JOB)
        self.assertIs(grader.relay_disabled(job, 28545)[0], True)
        self.assertIsNone(grader.relay_disabled(job, 8545)[0])
        self.assertIsNone(grader.relay_disabled(grader.parse_job(JOB.replace("running", "spawn scheduled")), 28545)[0])
        self.assertIs(grader.relay_disabled(grader.parse_job(JOB.replace("\t\t--no-transaction-relay\n", "")), 28545)[0], False)
        enabled = JOB.replace("--no-transaction-relay", "--enable-transaction-relay")
        self.assertIs(grader.relay_disabled(grader.parse_job(enabled), 28545)[0], False)
        self.assertIsNone(grader.relay_disabled(None, 28545)[0])

    def test_targets_are_the_rpc_labels_of_the_gui_domain(self):
        self.assertTrue(grader.RPC_TARGET.fullmatch("gui/501/io.github.thedarklightx.litepulse.rpc"))
        self.assertTrue(grader.RPC_TARGET.fullmatch("gui/501/io.github.thedarklightx.litepulse-qual-1.rpc"))
        self.assertFalse(grader.RPC_TARGET.fullmatch("gui/501/io.github.thedarklightx.litepulse.beacon"))
        self.assertFalse(grader.RPC_TARGET.fullmatch("system/io.github.thedarklightx.litepulse.rpc"))


def fake_driver(roots_by_query):
    """A pinned-driver stand-in whose n-th block query returns roots_by_query[n] for LitePulse."""
    driver = types.SimpleNamespace(LITEPULSE="http://127.0.0.1:28545", REFERENCE="https://reference",
                                   NoReply=node_test.NoReply)
    queries = []

    def call(url, method, params, *args, **kwargs):
        index = len(queries) // 2
        queries.append(url)
        root = roots_by_query[min(index, len(roots_by_query) - 1)] if url == driver.LITEPULSE else "0xgood"
        return result({"hash": "0xh", "stateRoot": root})

    def shared_block(reference):
        ours = driver.call(driver.LITEPULSE, "eth_getBlockByNumber", ["0x10", False])["result"]
        theirs = driver.call(reference, "eth_getBlockByNumber", ["0x10", False])["result"]
        if ours["stateRoot"] != theirs["stateRoot"]:
            return "0x10", "0xh", "C7 block 16: same hash, state roots differ"
        return "0x10", "0xh", None

    def one_round(params, directory):
        _, _, failure = driver.shared_block(params.reference)
        return (1, True) if failure else (0, True)

    driver.call, driver.shared_block, driver.one_round = call, shared_block, one_round
    return driver


class OriginalRepliesTest(unittest.TestCase):
    def test_a_state_root_failure_stays_a_failure_when_a_later_query_agrees(self):
        driver = fake_driver(["0xbad", "0xgood"])
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            with patch("builtins.print"):
                code = grader.run_round(driver, "round-1", out, 28545, "gui/501/io.github.thedarklightx.litepulse.rpc")
            self.assertEqual(code, 1)
            receipt = json.loads((out / "round-1-attempt-1.canonical.json").read_text())
            self.assertEqual(receipt["proof"], "FAIL")
            roots = [probe["reply"]["result"]["stateRoot"] for probe in receipt["before"]]
            self.assertEqual(roots, ["0xbad", "0xgood"])

    def test_restart_check_saves_the_replies_it_graded(self):
        driver = fake_driver(["0xbad", "0xgood"])
        driver.succeeded = node_test.succeeded
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            previous = out / "round-2.jsonl"
            previous.write_text("".join(json.dumps({
                "check": "C4", "method": "eth_getBalance", "params": [f"0x{i}", {"blockHash": "0xold"}],
                "verdict": "same", "litepulse": result("0x1"), "reference": result("0x1")}) + "\n" for i in range(3)))
            with patch("builtins.print"):
                self.assertEqual(grader.restart_balances(driver, previous, out / "restart.jsonl"), 1)
            saved = json.loads((out / "restart.jsonl").read_text())
            self.assertEqual([probe["reply"]["result"]["stateRoot"] for probe in saved["replies"]], ["0xbad", "0xgood"])

    def test_round_two_waits_for_the_runbook_spacing(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            (out / "round-1.started").write_text("1000.000\n")
            with patch.object(grader.time, "time", return_value=1000 + grader.ROUND_SPACING_SECONDS - 1):
                with self.assertRaises(ValueError):
                    grader.run_round(fake_driver(["0xgood"]), "round-2", out, 28545, "")


if __name__ == "__main__":
    unittest.main()
