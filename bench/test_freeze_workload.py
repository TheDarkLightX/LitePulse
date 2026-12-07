"""Local sampler tests for the workload roles and frozen replay."""
from contextlib import contextmanager
from functools import partial
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
import freeze_workload as workload


SEED = "litepulse/measure/r0/v1/2026-12-03"
PILOT_REPLICATES = 2
# Time to receive one loopback response from the test server.
TEST_TIMEOUT_MS = 1000
# Exercise pacing without a live-network wait.
TEST_PACE_MS = 1
TRANSFER_AMOUNT = 100


def address(number):
    return "0x" + number.to_bytes(workload.ABI_ADDRESS, "big").hex()


def block_hash(number):
    return "0x" + workload.word(number).hex()


def swap(router, path, sender, tx_hash):
    # The swapExactTokensForTokens ABI has five head words and one dynamic path.
    token_swap = "0x38ed1739"
    args = [workload.word(TRANSFER_AMOUNT), workload.word(0),
            workload.word(5 * workload.ABI_WORD), workload.address_word(sender),
            workload.word(0), workload.word(len(path))]
    args.extend(workload.address_word(token) for token in path)
    return {"to": router, "from": sender, "hash": tx_hash,
            "input": token_swap + b"".join(args).hex()}


class Fixture:
    def __init__(self, quote_error=False, reorg=False):
        self.blocks = {}
        self.logs = {}
        self.quote_error = quote_error
        self.reorg = reorg
        for number in range(1, workload.RECENT_BLOCKS + 1):
            tx_hash = block_hash(1000 + number)
            sender = address(number)
            token = address(100 + number)
            path = [token, address(200 + number), address(300 + number)]
            tx = swap(address(500), path, sender, tx_hash)
            tx["accessList"] = [{"address": address(400 + number),
                                 "storageKeys": [block_hash(number)]}]
            digest = block_hash(number)
            self.blocks[digest] = {
                "number": hex(number), "hash": digest, "parentHash": block_hash(number - 1),
                "transactions": [tx],
            }
            self.logs[digest] = [{"blockHash": digest, "address": token, "removed": False,
                                  "topics": [workload.TRANSFER, "0x" + workload.address_word(sender).hex(),
                                             "0x" + workload.address_word(address(600 + number)).hex()],
                                  "data": block_hash(TRANSFER_AMOUNT)}]

    def rpc(self, method, params):
        if method == "eth_getBlockByNumber":
            number = workload.RECENT_BLOCKS if params[0] == "latest" else int(params[0], 16)
            block = self.blocks[block_hash(number)]
            if self.reorg and params[0] != "latest":
                return {**block, "hash": block_hash(number + 1)}
            return block
        if method == "eth_getBlockByHash":
            return self.blocks[params[0]]
        if method == "eth_getLogs":
            return self.logs[params[0]["blockHash"]]
        if self.quote_error:
            raise workload.RPCError("execution reverted")
        assert method == "eth_call" and workload.quote_input(params) == TRANSFER_AMOUNT
        return "0x" + b"".join(map(workload.word, [workload.ABI_WORD, workload.ROUTE_TOKENS,
                                                   TRANSFER_AMOUNT, 90, 80])).hex()


class Handler(BaseHTTPRequestHandler):
    def __init__(self, fixture, *server_args):
        self.fixture = fixture
        super().__init__(*server_args)

    def do_POST(self):
        call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        result = {"jsonrpc": "2.0", "id": call["id"]}
        try:
            result["result"] = self.fixture.rpc(call["method"], call["params"])
        except workload.RPCError as error:
            result["error"] = {"code": 3, "message": str(error)}
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@contextmanager
def server(fixture):
    with HTTPServer(("127.0.0.1", 0), partial(Handler, fixture)) as httpd:
        thread = threading.Thread(target=httpd.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{httpd.server_port}"
        finally:
            httpd.shutdown()
            thread.join()


class RetryTest(unittest.TestCase):
    def sampler(self, *, enabled=True):
        return workload.Sampler("http://localhost", TEST_TIMEOUT_MS, TEST_PACE_MS,
                                retry_transient_read=enabled)

    def test_sampling_retries_the_same_pinned_read_and_rechecks_the_anchor(self):
        sampler = self.sampler()
        fixture = Fixture()
        clock = 0.0
        calls = []

        def sleep(seconds):
            nonlocal clock
            clock += seconds

        def open_request(request, *, timeout):
            call = json.loads(request.data)
            calls.append((clock, call))
            if len(calls) == 2:
                raise URLError(ConnectionResetError("fixture transport interrupted"))
            return BytesIO(json.dumps({"jsonrpc": "2.0", "id": call["id"],
                                       "result": fixture.rpc(call["method"], call["params"])}).encode())

        with (patch.object(sampler.opener, "open", side_effect=open_request),
              patch.object(workload.time, "monotonic", side_effect=lambda: clock),
              patch.object(workload.time, "sleep", side_effect=sleep),
              patch.object(sys, "stderr", new_callable=StringIO) as stderr):
            snapshot = workload.sample(sampler, SEED, PILOT_REPLICATES)
        prior_at, prior = calls[1]
        retry_at, retry = calls[2]
        self.assertEqual(prior["method"], "eth_getBlockByHash")
        self.assertEqual(retry, prior | {"id": prior["id"] + 1})
        self.assertAlmostEqual(retry_at - prior_at, sampler.pace)
        self.assertEqual(calls[-1][1]["params"], [snapshot["head_anchor"]["number"], False])
        self.assertEqual(stderr.getvalue().count("retrying transient"), 1)

    def test_retry_allowance_is_one_per_sample_and_off_by_default(self):
        for enabled, attempts in ((True, 2), (False, 1)):
            sampler = self.sampler(enabled=enabled)
            with (self.subTest(enabled=enabled),
                  patch.object(sampler.opener, "open", side_effect=TimeoutError()) as open_request,
                  patch.object(sys, "stderr", new_callable=StringIO)):
                with self.assertRaises(TimeoutError):
                    sampler.call("eth_getLogs", [])
                self.assertEqual(open_request.call_count, attempts)

    def test_a_recovered_http_failure_uses_the_budget_for_later_reads(self):
        sampler = self.sampler()
        unavailable = HTTPError("http://localhost", 503, "fixture", {}, None)
        with (patch.object(sampler.opener, "open", side_effect=[
            unavailable, BytesIO(b'{"jsonrpc":"2.0","id":2,"result":[]}'), unavailable,
        ]) as open_request, patch.object(sys, "stderr", new_callable=StringIO)):
            self.assertEqual(sampler.call("eth_getLogs", []), [])
            with self.assertRaises(HTTPError):
                sampler.call("eth_getBlockByNumber", ["latest", False])
            self.assertEqual(open_request.call_count, 3)

    def test_permanent_failure_and_retry_after_surface_on_the_first_read(self):
        for code, headers in ((400, {}), (503, {"Retry-After": "1"})):
            sampler = self.sampler()
            failure = HTTPError("http://localhost", code, "fixture", headers, None)
            with (self.subTest(code=code),
                  patch.object(sampler.opener, "open", side_effect=failure) as open_request):
                with self.assertRaises(HTTPError):
                    sampler.call("eth_getLogs", [])
                self.assertEqual(open_request.call_count, 1)

    def test_known_rpc_availability_failure_uses_the_allowance(self):
        sampler = self.sampler()
        with (patch.object(sampler.opener, "open", side_effect=[
            BytesIO(b'{"jsonrpc":"2.0","id":1,"error":{"code":-32000,'
                    b'"message":"receipts for #11: no suitable p2p peers connected"}}'),
            BytesIO(b'{"jsonrpc":"2.0","id":2,"result":[]}'),
        ]) as open_request,
            patch.object(sys, "stderr", new_callable=StringIO)):
            self.assertEqual(sampler.call("eth_getLogs", []), [])
            self.assertEqual(open_request.call_count, 2)
        self.assertFalse(workload.transient_rpc_error({"code": -32000, "message": "receipts root mismatch"}))


class WorkloadTest(unittest.TestCase):
    def test_sample_and_freeze_cli(self):
        with server(Fixture()) as endpoint, tempfile.TemporaryDirectory() as directory:
            snapshot = Path(directory) / "snapshot.json"
            cohort = Path(directory) / "workload.json"
            replay = Path(directory) / "replay.json"
            cli = [sys.executable, str(Path(workload.__file__))]
            subprocess.run([*cli, "sample", "--rpc", endpoint, "--seed", SEED,
                            "--replicates", str(PILOT_REPLICATES), "--timeout-ms", str(TEST_TIMEOUT_MS),
                            "--pace-ms", str(TEST_PACE_MS), "--out", str(snapshot)], check=True)
            for output in (cohort, replay):
                subprocess.run([*cli, "freeze", "--snapshot", str(snapshot), "--out", str(output)],
                               check=True)
            self.assertEqual(cohort.read_bytes(), replay.read_bytes())
            frozen = json.loads(cohort.read_bytes())

        self.assertEqual(frozen["unavailable"], [])
        cold = [row for row in frozen["requests"] if row["phase"] == "cold"]
        warm = [row for row in frozen["requests"] if row["phase"] == "warm"]
        head_change = [row for row in frozen["requests"] if row["phase"] == "head_change"]
        roles = {"balance", "nonce", "code", "storage", "token_balance", "router_quote",
                 "estimate_transfer", "gas_price", "priority_fee", "fee_history", "block",
                 "receipt", "logs"}
        self.assertEqual(len(cold), PILOT_REPLICATES * len(roles))
        self.assertEqual({row["scenario"] for row in cold}, roles)
        self.assertEqual(cold[0]["params"][1], frozen["head_anchor"]["number"])
        self.assertEqual([(row["method"], row["params"]) for row in cold],
                         [(row["method"], row["params"]) for row in warm])
        self.assertEqual(len(head_change), PILOT_REPLICATES)
        warm_balances = {row["params"][0] for row in warm if row["scenario"] == "balance"}
        self.assertEqual({row["params"][0] for row in head_change}, warm_balances)
        self.assertEqual(len({row["case_id"] for row in frozen["requests"]}), len(frozen["requests"]))
        self.assertTrue(all(row["compare"] == (row["scenario"] not in {"gas_price", "priority_fee"})
                            for row in cold))

    def test_new_cohort_keeps_previous_cold_keys_reserved(self):
        with server(Fixture()) as endpoint:
            rpc = workload.Sampler(endpoint, TEST_TIMEOUT_MS, TEST_PACE_MS)
            first = workload.freeze(workload.sample(rpc, SEED, PILOT_REPLICATES), "first")
            reserved = json.loads(json.dumps(first["reservations"]))
            second = workload.freeze(workload.sample(rpc, SEED + "/next", PILOT_REPLICATES, reserved), "second")

        def state_inputs(plan):
            return {row["params"][0] for row in plan["requests"] if row["phase"] == "cold"
                    and row["scenario"] in {"balance", "nonce", "storage", "code"}}

        self.assertTrue(state_inputs(first))
        self.assertTrue(state_inputs(second))
        self.assertFalse(state_inputs(first) & state_inputs(second))
        self.assertTrue(set(reserved["blocks"]) <= set(second["reservations"]["blocks"]))
        history_methods = {"block", "receipt", "logs", "fee_history"}
        for scenario in history_methods:
            old = {json.dumps(row["params"]) for row in first["requests"] if row["scenario"] == scenario}
            new = {json.dumps(row["params"]) for row in second["requests"] if row["scenario"] == scenario}
            self.assertFalse(old & new)
        old_routes = {tuple(pair) for pair in reserved["route_pairs"]}
        self.assertTrue(old_routes)
        self.assertTrue(old_routes <= {tuple(pair) for pair in second["reservations"]["route_pairs"]})

    def test_reverts_become_unavailable(self):
        with server(Fixture(quote_error=True)) as endpoint:
            rpc = workload.Sampler(endpoint, TEST_TIMEOUT_MS, TEST_PACE_MS)
            snapshot = workload.sample(rpc, SEED, PILOT_REPLICATES)
        frozen = workload.freeze(snapshot, "mock")
        self.assertEqual(len(snapshot["quote_probes"]),
                         PILOT_REPLICATES * workload.QUOTE_ATTEMPTS_PER_REPLICATE)
        self.assertEqual([row["scenario"] for row in frozen["unavailable"]],
                         ["router_quote"] * PILOT_REPLICATES)

    def test_anchor_reorg_fails_capture(self):
        with server(Fixture(reorg=True)) as endpoint:
            rpc = workload.Sampler(endpoint, TEST_TIMEOUT_MS, TEST_PACE_MS)
            with self.assertRaisesRegex(ValueError, "sampling anchor reorged"):
                workload.sample(rpc, SEED, PILOT_REPLICATES)


if __name__ == "__main__":
    unittest.main()
