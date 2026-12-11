"""Check how the macOS acceptance grader grades saved replies and launchd evidence."""

import ctypes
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
BLOCK = {"hash": HASH, "number": "0x10", "stateRoot": "0x" + "ef" * 32, "gasUsed": "0x5", "transactions": [TX]}
TRANSACTION = {"hash": TX, "blockHash": HASH, "blockNumber": "0x10", "transactionIndex": "0x0", "nonce": "0x1"}
RECEIPT = {"transactionHash": TX, "blockHash": HASH, "blockNumber": "0x10", "transactionIndex": "0x0",
           "status": "0x1", "logs": [{"address": "0x01", "logIndex": "0x0", "blockHash": HASH,
                                      "blockNumber": "0x10", "transactionHash": TX, "transactionIndex": "0x0"}]}
PIN = {key: BLOCK[key] for key in ("hash", "number", "stateRoot", "transactions")} | {"sampled": [TX]}
FULL = dict(BLOCK, transactions=[TRANSACTION | {"from": "0x" + "11" * 20}])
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

ROOT = "/Users/me/Library/Application Support/LitePulse"
EXECUTABLE = f"{ROOT}/generations/7-8/bin/litepulse"
ARGUMENTS = [EXECUTABLE, "--listen", "127.0.0.1:28545", "--datadir", f"{ROOT}/data/litepulse",
             "--no-transaction-relay"]
JOB = f"""gui/501/{grader.LABEL} = {{
\tactive count = 1
\tpath = /Users/me/Library/LaunchAgents/{grader.LABEL}.plist
\tstate = running

\tprogram = /bin/sh
\targuments = {{
\t\t/bin/sh
\t\t-c
\t\texec /bin/sh "$1"
\t\t{grader.LABEL}
\t\t{ROOT}/launch-agent.sh
\t}}

\tpid = 41
}}
"""


def grades(rows):
    return grader.grade(node_test, rows, pin=PIN)


class GradeTest(unittest.TestCase):
    def test_c7_needs_the_identities_the_reference_carries(self):
        # The pinned comparator compares only shared keys, so these rows say "same".
        self.assertEqual(grades(c7_rows(grader.C7_METHODS, {"eth_getTransactionReceipt": {}}))["C7"], "FAIL")
        other = dict(TRANSACTION, blockHash="0x" + "00" * 32)
        self.assertEqual(grades(c7_rows(grader.C7_METHODS, {"eth_getTransactionByHash": other}))["C7"], "FAIL")
        wrong_block = dict(BLOCK, number="0x11")
        self.assertEqual(grades(c7_rows(grader.C7_METHODS, {"eth_getBlockByHash": wrong_block}))["C7"], "FAIL")
        nested = [dict(RECEIPT, logs=[{"address": "0x01"}])]
        self.assertEqual(grades(c7_rows(grader.C7_METHODS, {"eth_getBlockReceipts": nested}))["C7"], "FAIL")
        partial = {key: value for key, value in RECEIPT.items() if key != "status"}
        self.assertEqual(grades(c7_rows(grader.C7_METHODS, {"eth_getTransactionReceipt": partial}))["C7"], "FAIL")
        self.assertEqual(grades(c7_rows(grader.C7_METHODS, {"eth_getLogs": [{}]}))["C7"], "FAIL")

    def test_c7_allows_only_the_named_shape_differences(self):
        def grade(method, reference):
            rows = c7_rows(grader.C7_METHODS)
            for item in rows:
                if item["method"] == method:
                    item["reference"] = result(reference)
            return grades(rows)["C7"]
        self.assertEqual(grade("eth_getBlockByNumber", dict(BLOCK, totalDifficulty="0x0")), "PASS")
        self.assertEqual(grade("eth_getBlockByNumber", dict(BLOCK, difficulty="0x0")), "FAIL")
        # LitePulse's additions are not graded.
        self.assertEqual(grade("eth_getTransactionByHash",
                               {key: value for key, value in TRANSACTION.items() if key != "nonce"}), "PASS")

    def test_c7_needs_every_method_the_driver_plans(self):
        self.assertEqual(grades(c7_rows(grader.C7_METHODS))["C7"], "PASS")
        empty_block = grader.C7_METHODS - {"eth_getTransactionByHash", "eth_getTransactionReceipt"}
        self.assertEqual(grades(c7_rows(empty_block))["C7"], "BLOCKED")
        rows = c7_rows(grader.C7_METHODS)
        rows[0]["verdict"] = "different"
        self.assertEqual(grades(rows)["C7"], "FAIL")

    def test_c7_requires_both_lookups_for_each_expected_transaction(self):
        rows = c7_rows(grader.C7_METHODS)
        second = "0x" + "21" * 32
        # All transaction lookup method names are present, but only for TX.
        self.assertFalse(grader.complete_transaction_samples(rows, [TX, second]))
        for method in ("eth_getTransactionByHash", "eth_getTransactionReceipt"):
            rows.append(dict(c7_rows([method])[0], params=[second]))
        self.assertTrue(grader.complete_transaction_samples(rows, [TX, second]))

    def test_full_block_planning_reply_checks_root_and_ordered_roster(self):
        def issue(value):
            return grader.full_block_problem([{"url": node_test.LITEPULSE, "params": [HASH, True],
                                               "reply": result(value)}], PIN, node_test.LITEPULSE)

        self.assertIsNone(issue(FULL))
        different = "0x" + "10" * 32
        for block in (dict(FULL, hash=different), dict(FULL, number="0x11"),
                      dict(FULL, stateRoot=different), dict(FULL, transactions=[]),
                      dict(FULL, transactions=[dict(FULL["transactions"][0], hash=different)])):
            self.assertEqual(issue(block)[0], "FAIL")


    def test_c7_rejects_both_nodes_agreeing_on_the_wrong_selection_or_transaction(self):
        for method, params, value in (
            ("eth_getBlockByNumber", ["0x11", False], dict(BLOCK, number="0x11")),
            ("eth_getBlockByHash", [HASH, False], dict(BLOCK, stateRoot="0x" + "00" * 32)),
            ("eth_getTransactionReceipt", [TX], dict(RECEIPT, transactionHash="0x" + "00" * 32)),
        ):
            with self.subTest(method=method):
                item = row("C7", method, result(value), result(value))
                item["params"] = params
                self.assertEqual(grades([item])["C7"], "FAIL")

    def test_c7_observed_failure_precedes_an_unavailable_sample(self):
        rows = c7_rows(grader.C7_METHODS, {"eth_getTransactionReceipt": {}})
        for item in rows:
            if item["method"] == "eth_getLogs":
                item.update(litepulse=None, verdict="unavailable")
        self.assertEqual(grades(rows)["C7"], "FAIL")

    def test_c9_needs_the_decode_refusal_and_relay_disabled_in_the_loaded_job(self):
        def c9(reply, relay):
            item = row("C9", "eth_sendRawTransaction", reply)
            item["params"] = ["0x00"]
            return grader.grade(node_test, [item], relay)["C9"]

        self.assertEqual(c9(REFUSAL, True), "PASS")
        self.assertEqual(c9(REFUSAL, None), "BLOCKED")
        self.assertEqual(c9(REFUSAL, False), "FAIL")
        missing = error(-32601, "the method eth_sendRawTransaction does not exist/is not available")
        self.assertEqual(c9(missing, True), "FAIL")
        self.assertEqual(c9(error(-32000, "transaction propagation not available"), True), "FAIL")
        self.assertEqual(c9(None, True), "BLOCKED")
        self.assertEqual(grader.grade(node_test, [], True)["C9"], "BLOCKED")


class LaunchdEvidenceTest(unittest.TestCase):
    def evidence(self, **changes):
        return {"job": grader.parse_job(JOB), "pid": 81, "parent": 41,
                "executable": EXECUTABLE, "arguments": ARGUMENTS, **changes}

    def test_reads_state_and_arguments_of_the_loaded_job(self):
        job = grader.parse_job(JOB)
        self.assertEqual(job, {"state": "running", "pid": 41,
                               "arguments": ["/bin/sh", "-c", 'exec /bin/sh "$1"', grader.LABEL,
                                             f"{ROOT}/launch-agent.sh"]})
        self.assertIsNone(grader.parse_job(JOB.replace("\t}\n\n\tpid", "\n\tpid")))
        self.assertIsNone(grader.parse_job(""))

    def test_relay_evidence_names_the_compared_listener(self):
        url = "http://127.0.0.1:28545"
        self.assertIs(grader.relay_disabled(self.evidence(), url)[0], True)
        self.assertIsNone(grader.relay_disabled(self.evidence(), "http://127.0.0.1:8545")[0])
        ipv6 = self.evidence(arguments=[arg.replace("127.0.0.1:28545", "[::1]:28545") for arg in ARGUMENTS])
        self.assertIsNone(grader.relay_disabled(ipv6, url)[0])
        self.assertIs(grader.relay_disabled(ipv6, "http://[::1]:28545")[0], True)
        self.assertIsNone(grader.relay_disabled(self.evidence(executable="/usr/local/bin/other"), url)[0])
        self.assertIsNone(grader.relay_disabled(self.evidence(parent=79), url)[0])
        self.assertIsNone(grader.relay_disabled(self.evidence(pid=None), url)[0])
        self.assertIs(grader.relay_disabled(self.evidence(arguments=ARGUMENTS[:-1]), url)[0], False)
        self.assertIs(grader.relay_disabled(self.evidence(arguments=ARGUMENTS + ["--enable-transaction-relay"]), url)[0], False)

    def test_c9_evidence_must_name_one_process_across_the_request(self):
        before = self.evidence()
        url = "http://127.0.0.1:28545"
        self.assertIs(grader.c9_relay(before, before, url)[0], True)
        self.assertIsNone(grader.c9_relay(before, self.evidence(pid=82), url)[0])
        self.assertIsNone(grader.c9_relay(before, None, url)[0])

    def test_kernel_argv_retains_spaces_and_ignores_the_environment(self):
        argc = len(ARGUMENTS).to_bytes(ctypes.sizeof(ctypes.c_int), sys.byteorder)
        data = (argc + EXECUTABLE.encode() + b"\0\0"
                + b"\0".join(arg.encode() for arg in ARGUMENTS) + b"\0HOME=/Users/me\0")
        self.assertEqual(grader.process_arguments(data), ARGUMENTS)
        self.assertIsNone(grader.process_arguments(data[:len(argc)]))
        self.assertEqual(grader.listener_pid("p81\np81\n"), 81)
        self.assertIsNone(grader.listener_pid("p81\np82\n"))
        self.assertIsNone(grader.listener_pid("p81\npbad\n"))

    def test_stack_needs_positive_listeners_and_changed_identities(self):
        self.assertEqual(grader.exact_listener("p8\nn127.0.0.1:8551\n", 8551), 8)
        self.assertIsNone(grader.exact_listener("p8\nn127.0.0.1:8551\np9\nn*:8551\n", 8551))
        self.assertIsNone(grader.exact_listener("p8\n", 8551))
        before = {"generation": "1-2", "supervisor": 7, "rpc": 8, "lighthouse": 9}
        after = {"generation": "1-2", "supervisor": 11, "rpc": 12, "lighthouse": 13}
        self.assertTrue(grader.different_stack(before, after))
        self.assertFalse(grader.different_stack(before, dict(after, lighthouse=9)))
        self.assertFalse(grader.different_stack(before, before))


GOOD_ROOT = BLOCK["stateRoot"]
BAD_ROOT = "0x" + "01" * 32
OTHER_ROOT = "0x" + "02" * 32


def fake_driver(roots_by_query):
    """A pinned-driver stand-in whose n-th block query returns roots_by_query[n] for LitePulse."""
    driver = types.SimpleNamespace(LITEPULSE="http://127.0.0.1:28545", REFERENCE="https://reference",
                                   NoReply=node_test.NoReply)
    queries = []

    def call(url, method, params, *args, **kwargs):
        if method == "eth_getBlockByHash" and params == [HASH, True]:
            return result(FULL)
        index = len(queries) // 2
        queries.append(url)
        root = roots_by_query[min(index, len(roots_by_query) - 1)] if url == driver.LITEPULSE else GOOD_ROOT
        return result(dict(BLOCK, stateRoot=root))

    def shared_block(reference):
        ours = driver.call(driver.LITEPULSE, "eth_getBlockByNumber", ["0x10", False])["result"]
        theirs = driver.call(reference, "eth_getBlockByNumber", ["0x10", False])["result"]
        if ours["stateRoot"] != theirs["stateRoot"]:
            return "0x10", HASH, "C7 block 16: same hash, state roots differ"
        return "0x10", HASH, None

    def one_round(params, directory):
        _, _, failure = driver.shared_block(params.reference)
        return (1, True) if failure else (0, True)

    driver.call, driver.shared_block, driver.one_round = call, shared_block, one_round
    return driver


class OriginalRepliesTest(unittest.TestCase):
    def test_full_block_failure_is_saved_before_the_driver_can_plan(self):
        driver = fake_driver([GOOD_ROOT])
        call = driver.call
        bad = result(dict(FULL, stateRoot=BAD_ROOT, transactions=[]))

        def call_bad(url, method, params, *args, **kwargs):
            return bad if method == "eth_getBlockByHash" else call(url, method, params, *args, **kwargs)

        def one_round(params, directory):
            driver.shared_block(params.reference)
            self.assertIsNone(driver.call(driver.LITEPULSE, "eth_getBlockByHash", [HASH, True])["result"])
            return 1, True

        driver.call, driver.one_round = call_bad, one_round
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            with patch("builtins.print"):
                self.assertEqual(grader.run_round(driver, "round-1", out), 1)
            saved = json.loads((out / "round-1-attempt-1.canonical.json").read_text())
            self.assertEqual(saved["full_blocks"][0]["reply"], bad)

    def test_a_state_root_failure_stays_a_failure_when_a_later_query_agrees(self):
        driver = fake_driver([BAD_ROOT, GOOD_ROOT])
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            with patch("builtins.print"):
                code = grader.run_round(driver, "round-1", out, evidence=lambda when: None)
            self.assertEqual(code, 1)
            receipt = json.loads((out / "round-1-attempt-1.canonical.json").read_text())
            self.assertEqual(receipt["proof"], "FAIL")
            roots = [probe["reply"]["result"]["stateRoot"] for probe in receipt["before"]]
            self.assertEqual(roots, [BAD_ROOT, GOOD_ROOT])

    def test_restart_check_saves_the_replies_it_graded(self):
        driver = fake_driver([BAD_ROOT, GOOD_ROOT])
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
            self.assertEqual([probe["reply"]["result"]["stateRoot"] for probe in saved["replies"]], [BAD_ROOT, GOOD_ROOT])

    def test_restart_check_starts_its_window_at_the_selection_replies(self):
        # Both selection replies name root A; every later query names root B for the same hash.
        driver = fake_driver([GOOD_ROOT, OTHER_ROOT])
        driver.succeeded = node_test.succeeded
        driver.pair = lambda method, params, reference: ("same", [], (result("0x1"), result("0x1")))

        def call(url, method, params, *args, **kwargs):
            driver.calls = getattr(driver, "calls", 0) + 1
            return result(dict(BLOCK, stateRoot=GOOD_ROOT if driver.calls <= 2 else OTHER_ROOT))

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
                    grader.run_round(fake_driver([GOOD_ROOT]), "round-2", out)

    def test_round_two_needs_a_passing_round_one_and_a_new_height(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            (out / "round-1.started").write_text("1000.000\n")
            with patch.object(grader.time, "time", return_value=1000 + grader.ROUND_SPACING_SECONDS):
                with self.assertRaises(ValueError):
                    grader.run_round(fake_driver([GOOD_ROOT]), "round-2", out)
                (out / "round-1.jsonl").write_text("")
                (out / "round-1.grades.json").write_text(json.dumps({"code": 2, "height": "0x10"}))
                with self.assertRaises(ValueError):
                    grader.run_round(fake_driver([GOOD_ROOT]), "round-2", out)
                (out / "round-1.grades.json").write_text(json.dumps({"code": 0, "height": "0x10"}))
                driver = fake_driver([GOOD_ROOT])

                def one_round(params, directory):
                    driver.shared_block(params.reference)
                    driver.call(driver.LITEPULSE, "eth_getBlockByHash", [HASH, True])
                    (directory / f"{params.round}.jsonl").write_text("")
                    driver.call(driver.LITEPULSE, "eth_sendRawTransaction", ["0x00"])
                    driver.call(driver.LITEPULSE, "eth_getBlockByNumber", ["0x10", False])
                    driver.call(driver.REFERENCE, "eth_getBlockByNumber", ["0x10", False])
                    return 0, True

                driver.one_round = one_round
                with patch("builtins.print") as printed:
                    self.assertEqual(grader.run_round(driver, "round-2", out, evidence=lambda when: None), 2)
                self.assertIn("round 1's", " ".join(str(call) for call in printed.call_args_list))

    def test_spacing_refuses_a_wait_that_would_spend_the_cleanup_reserve(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            (out / "round-1.started").write_text("1000.000\n")
            (out / "round-1.jsonl").touch()
            (out / "round-1.grades.json").write_text(json.dumps({"code": 0, "height": "0x10"}))
            with patch.object(grader.time, "time", return_value=1000), patch.object(grader.time, "sleep") as sleep:
                deadline = grader.time.monotonic() + grader.ROUND_SPACING_SECONDS / 2
                with self.assertRaises(grader.DeadlineExpired):
                    grader.run_round(fake_driver([GOOD_ROOT]), "round-2", out, wait_for_spacing=True, deadline=deadline)
                sleep.assert_not_called()

    def test_expired_cli_still_runs_the_caller_cleanup_trap(self):
        executable = Path(grader.__file__).resolve()
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            command = ["/bin/sh", "-c", '''set -e
out=$1
trap 'touch "$out/cleanup-ran"' 0
shift
exec_status=0
"$@" || exec_status=$?
exit "$exec_status"
''', "sh", str(out), sys.executable, "-I", "-S", "-B", str(executable), "--deadline", "0",
                       "--port", "8545", "--out", str(out), "--pr-checkout", str(out), "--round", "round-1"]
            run = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(run.returncode, 2, run.stderr)
            self.assertTrue((out / "cleanup-ran").is_file(), run.stderr)
            self.assertFalse((out / "round-1.started").exists())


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
        script = ("import sys, tempfile, types; from pathlib import Path\n"
                  "sys.path.insert(0, str(Path(sys.argv[1]) / 'bench'))\n"
                  "import macos_reference as g; sys.path.pop(0)\n"
                  "if '--preload' in sys.argv:\n"
                  "    sys.modules['compare'] = types.ModuleType('compare')\n"
                  "with tempfile.TemporaryDirectory() as d:\n"
                  "    driver = g.load_driver(Path(sys.argv[1]), Path(d))\n"
                  "    print(Path(driver.__file__).parent == (Path(d) / 'bench').resolve())\n")
        command = [sys.executable, "-I", "-S", "-B", "-c", script, str(checkout)]
        loaded = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(loaded.stdout.strip(), "True", loaded.stderr)
        shadowed = subprocess.run([*command, "--preload"], capture_output=True, text=True)
        self.assertNotEqual(shadowed.returncode, 0)
        self.assertIn("driver modules were preloaded: compare", shadowed.stderr)


if __name__ == "__main__":
    unittest.main()
