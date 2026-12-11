"""Check how the macOS acceptance grader grades saved replies and launchd evidence."""

import json
import subprocess
import sys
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


HASH = "0x" + "ab" * 32
TX = "0x" + "cd" * 32
BLOCK = {"hash": HASH, "number": "0x10", "stateRoot": "0x" + "ef" * 32, "gasUsed": "0x5"}
TRANSACTION = {"hash": TX, "blockHash": HASH, "blockNumber": "0x10", "transactionIndex": "0x0", "nonce": "0x1"}
RECEIPT = {"transactionHash": TX, "blockHash": HASH, "blockNumber": "0x10", "transactionIndex": "0x0",
           "status": "0x1", "logs": [{"address": "0x01", "logIndex": "0x0", "blockHash": HASH,
                                      "blockNumber": "0x10", "transactionHash": TX}]}
C7_REPLIES = {
    "eth_getBlockByNumber": (["0x10", False], BLOCK),
    "eth_getBlockByHash": ([HASH, False], BLOCK),
    "eth_getBlockReceipts": (["0x10"], [RECEIPT]),
    "eth_getTransactionByHash": ([TX], TRANSACTION),
    "eth_getTransactionReceipt": ([TX], RECEIPT),
    "eth_getLogs": ([{"fromBlock": "0xb", "toBlock": "0x10"}], RECEIPT["logs"]),
}


def c7_rows(methods, litepulse=None):
    """Matching C7 rows; `litepulse` overrides LitePulse's result for some methods."""
    rows = []
    for method in methods:
        params, reference = C7_REPLIES[method]
        ours = (litepulse or {}).get(method, reference)
        item = row("C7", method, result(ours), result(reference))
        item["params"] = params
        rows.append(item)
    return rows


REFUSAL = error(-32000, "unsupported transaction type 0x0")

EXECUTABLE = "/Users/me/Library/Application Support/LitePulse-qual/bin/litepulse"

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
    def test_c7_needs_the_identities_the_reference_carries(self):
        # The pinned comparator compares only shared keys, so these rows say "same".
        self.assertEqual(grader.grade(node_test, c7_rows(grader.C7_METHODS, {"eth_getTransactionReceipt": {}}))["C7"], "FAIL")
        other = dict(TRANSACTION, blockHash="0x" + "00" * 32)
        self.assertEqual(grader.grade(node_test, c7_rows(grader.C7_METHODS, {"eth_getTransactionByHash": other}))["C7"], "FAIL")
        wrong_block = dict(BLOCK, number="0x11")
        self.assertEqual(grader.grade(node_test, c7_rows(grader.C7_METHODS, {"eth_getBlockByHash": wrong_block}))["C7"], "FAIL")
        nested = [dict(RECEIPT, logs=[{"address": "0x01"}])]
        self.assertEqual(grader.grade(node_test, c7_rows(grader.C7_METHODS, {"eth_getBlockReceipts": nested}))["C7"], "FAIL")
        partial = {key: value for key, value in RECEIPT.items() if key != "status"}
        self.assertEqual(grader.grade(node_test, c7_rows(grader.C7_METHODS, {"eth_getTransactionReceipt": partial}))["C7"], "FAIL")
        self.assertEqual(grader.grade(node_test, c7_rows(grader.C7_METHODS, {"eth_getLogs": [{}]}))["C7"], "FAIL")

    def test_c7_allows_only_the_named_shape_differences(self):
        def grade(method, reference):
            rows = c7_rows(grader.C7_METHODS)
            for item in rows:
                if item["method"] == method:
                    item["reference"] = result(reference)
            return grader.grade(node_test, rows)["C7"]
        self.assertEqual(grade("eth_getBlockByNumber", dict(BLOCK, totalDifficulty="0x0")), "PASS")
        self.assertEqual(grade("eth_getBlockByNumber", dict(BLOCK, difficulty="0x0")), "FAIL")
        # LitePulse's additions are not graded.
        self.assertEqual(grade("eth_getTransactionByHash",
                               {key: value for key, value in TRANSACTION.items() if key != "nonce"}), "PASS")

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
        def evidence(text=JOB, executable=EXECUTABLE):
            job = grader.parse_job(text)
            return {"job": job, "executable": executable, "arguments": job and job["arguments"]}

        url = "http://127.0.0.1:28545"
        self.assertEqual(grader.parse_job(JOB)["pid"], 41)
        self.assertIs(grader.relay_disabled(evidence(), url)[0], True)
        self.assertIsNone(grader.relay_disabled(evidence(), "http://127.0.0.1:8545")[0])
        # The same port on another address is a different listener.
        self.assertIsNone(grader.relay_disabled(evidence(JOB.replace("127.0.0.1:28545", "[::1]:28545")), url)[0])
        self.assertIs(grader.relay_disabled(evidence(JOB.replace("127.0.0.1:28545", "[::1]:28545")), "http://[::1]:28545")[0], True)
        self.assertIsNone(grader.relay_disabled(evidence(executable="/usr/local/bin/other"), url)[0])
        self.assertIsNone(grader.relay_disabled(evidence(JOB.replace("running", "spawn scheduled")), url)[0])
        self.assertIs(grader.relay_disabled(evidence(JOB.replace("\t\t--no-transaction-relay\n", "")), url)[0], False)
        enabled = JOB.replace("--no-transaction-relay", "--enable-transaction-relay")
        self.assertIs(grader.relay_disabled(evidence(enabled), url)[0], False)
        self.assertIsNone(grader.relay_disabled(None, url)[0])

    def test_c9_evidence_must_name_one_process_across_the_request(self):
        job = grader.parse_job(JOB)
        before = {"job": job, "executable": EXECUTABLE, "arguments": job["arguments"]}
        url = "http://127.0.0.1:28545"
        self.assertIs(grader.c9_relay(before, before, url)[0], True)
        restarted = dict(before, job=dict(job, pid=42))
        self.assertIsNone(grader.c9_relay(before, restarted, url)[0])
        self.assertIsNone(grader.c9_relay(before, None, url)[0])

    def test_reads_the_generation_script_a_wrapped_job_runs(self):
        root = "/Users/me/Library/Application Support/LitePulse-qual"
        script = (f"#!/bin/sh\nexec '{root}/generations/7/bin/litepulse' '--listen' '127.0.0.1:28545' "
                  "'--datadir' '/Users/me/it'\\''s' '--no-transaction-relay'\n")
        self.assertEqual(grader.exec_arguments(script),
                         [f"{root}/generations/7/bin/litepulse", "--listen", "127.0.0.1:28545",
                          "--datadir", "/Users/me/it's", "--no-transaction-relay"])
        self.assertIsNone(grader.exec_arguments("#!/bin/sh\nexec 'a'\nexec 'b'\n"))
        self.assertIsNone(grader.exec_arguments("#!/bin/bash\nexec 'a'\n"))
        job = {"state": "running", "pid": 41, "arguments": ["/bin/sh", f"{root}/current/rpc.sh"]}
        reads = []
        arguments = grader.effective_arguments(
            job, lambda path: reads.append(path) or script,
            lambda path: path.replace("/current/", "/generations/7/"))
        self.assertEqual(reads, [f"{root}/generations/7/rpc.sh"])
        self.assertEqual(arguments[0], f"{root}/generations/7/bin/litepulse")
        self.assertEqual(grader.executable_from_lsof("p41\nftxt\nn/a/litepulse\nftxt\nn/usr/lib/dyld\n"), "/a/litepulse")
        self.assertEqual(grader.socket_address("[::1]:28545"), grader.url_address("http://[::1]:28545"))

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
                code = grader.run_round(driver, "round-1", out, 28545, "", evidence=lambda when: None)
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

    def test_restart_check_starts_its_window_at_the_selection_replies(self):
        # Both selection replies name root A; every later query names root B for the same hash.
        driver = fake_driver(["0xgood", "0xother"])
        driver.succeeded = node_test.succeeded
        driver.pair = lambda method, params, reference: ("same", [], (result("0x1"), result("0x1")))

        def call(url, method, params, *args, **kwargs):
            driver.calls = getattr(driver, "calls", 0) + 1
            return result({"hash": "0xh", "stateRoot": "0xgood" if driver.calls <= 2 else "0xother"})

        driver.call = call
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            previous = out / "round-2.jsonl"
            previous.write_text("".join(json.dumps({
                "check": "C4", "method": "eth_getBalance", "params": [f"0x{i}", {"blockHash": "0xold"}],
                "verdict": "same", "litepulse": result("0x1"), "reference": result("0x1")}) + "\n" for i in range(3)))
            with patch("builtins.print"):
                self.assertEqual(grader.restart_balances(driver, previous, out / "restart.jsonl"), 1)

    def test_round_two_waits_for_the_runbook_spacing(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            (out / "round-1.started").write_text("1000.000\n")
            (out / "round-1.jsonl").write_text("")
            (out / "round-1.grades.json").write_text(json.dumps({"code": 0, "height": "0x10"}))
            with patch.object(grader.time, "time", return_value=1000 + grader.ROUND_SPACING_SECONDS - 1):
                with self.assertRaises(ValueError):
                    grader.run_round(fake_driver(["0xgood"]), "round-2", out, 28545, "")

    def test_round_two_needs_a_passing_round_one_and_a_new_height(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            (out / "round-1.started").write_text("1000.000\n")
            with patch.object(grader.time, "time", return_value=1000 + grader.ROUND_SPACING_SECONDS):
                with self.assertRaises(ValueError):
                    grader.run_round(fake_driver(["0xgood"]), "round-2", out, 28545, "")
                (out / "round-1.jsonl").write_text("")
                (out / "round-1.grades.json").write_text(json.dumps({"code": 2, "height": "0x10"}))
                with self.assertRaises(ValueError):
                    grader.run_round(fake_driver(["0xgood"]), "round-2", out, 28545, "")
                (out / "round-1.grades.json").write_text(json.dumps({"code": 0, "height": "0x10"}))
                driver = fake_driver(["0xgood"])

                def one_round(params, directory):
                    driver.shared_block(params.reference)
                    (directory / f"{params.round}.jsonl").write_text("")
                    driver.call(driver.LITEPULSE, "eth_sendRawTransaction", ["0x00"])
                    driver.call(driver.LITEPULSE, "eth_getBlockByNumber", ["0x10", False])
                    driver.call(driver.REFERENCE, "eth_getBlockByNumber", ["0x10", False])
                    return 0, True

                driver.one_round = one_round
                with patch("builtins.print") as printed:
                    self.assertEqual(grader.run_round(driver, "round-2", out, 28545, "", evidence=lambda when: None), 2)
                self.assertIn("round 1's", " ".join(str(call) for call in printed.call_args_list))


class ExportTest(unittest.TestCase):
    def test_an_export_that_differs_from_the_commit_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            bench = Path(directory) / "bench"
            bench.mkdir()
            (bench / "node_test.py").write_bytes(b"x = 1\n")
            blob = grader.git_blob_id(b"x = 1\n", "sha1")
            listing = f"100644 blob {blob}\tbench/node_test.py\0".encode()
            grader.check_export(listing, bench, "sha1")
            missing = listing + f"100644 blob {blob}\tbench/compare.py\0".encode()
            with self.assertRaises(ImportError):
                grader.check_export(missing, bench, "sha1")
            (bench / "node_test.py").write_bytes(b"x = 2\n")
            with self.assertRaises(ImportError):
                grader.check_export(listing, bench, "sha1")
        # git hash-object agrees with the blob id.
        self.assertEqual(grader.git_blob_id(b"", "sha1"), "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")

    def test_the_pinned_driver_loads_only_from_its_export(self):
        checkout = Path(__file__).resolve().parent.parent
        if subprocess.run(["git", "-C", str(checkout), "cat-file", "-e", f"{grader.PR_HEAD}^{{commit}}"],
                          capture_output=True).returncode != 0:
            self.skipTest("the pinned commit is not in this checkout")
        # A new interpreter, so no module is already imported from the working tree.
        script = ("import sys, tempfile; from pathlib import Path; import macos_reference as g\n"
                  "with tempfile.TemporaryDirectory() as d:\n"
                  "    driver = g.load_driver(Path(sys.argv[1]), Path(d))\n"
                  "    print(Path(driver.__file__).parent == (Path(d) / 'bench').resolve())\n")
        loaded = subprocess.run([sys.executable, "-B", "-c", script, str(checkout)], capture_output=True, text=True,
                                cwd=Path(__file__).resolve().parent)
        self.assertEqual(loaded.stdout.strip(), "True", loaded.stderr)


if __name__ == "__main__":
    unittest.main()
