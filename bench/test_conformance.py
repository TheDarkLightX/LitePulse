"""Check the conformance request set, the block evidence, the pair verdict and an offline run."""

from contextlib import contextmanager
from functools import partial
from hashlib import sha256
from io import BytesIO
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from unittest.mock import patch

import compare
import conformance
import freeze_workload as workload
import report
from scan_results import findings
from test_freeze_workload import Fixture, TEST_PACE_MS, TEST_TIMEOUT_MS, block_hash

HERE = Path(__file__).resolve().parent
RUST_SOURCES = [HERE.parent / "crates/litepulse/src" / name for name in ("rpc.rs", "per_head.rs")]
ANCHOR = {"number": "0x2a", "hash": f"0x{42:064x}"}
PARENT = f"0x{41:064x}"
TX = f"0x{1041:064x}"
# Keccak-256 of the empty input.
HASH = "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"


def snapshot_blocks():
    """The anchor and its parent; the parent holds one transaction."""
    parent = {"number": "0x29", "hash": PARENT, "parentHash": f"0x{40:064x}",
              "transactions": [{"hash": TX, "transactionIndex": "0x0", "blockHash": PARENT, "blockNumber": "0x29"}]}
    anchor = {**ANCHOR, "parentHash": PARENT, "transactions": []}
    return {"head_anchor": ANCHOR, "blocks": [{"block": anchor, "transfer_logs": []},
                                              {"block": parent, "transfer_logs": []}]}


def case(case_id, method, params, *, phase="cold", scenario=None, compare=True):
    return {"case_id": case_id, "phase": phase, "scenario": scenario or case_id, "method": method,
            "params": params, "compare": compare}


def rows_for(item, upstream, candidate):
    """The driver's two request rows; each outcome is a result or an (error class, error) pair."""
    rows = []
    for index, (role, answer) in enumerate(zip(report.ROLES, (upstream, candidate))):
        row = {key: item[key] for key in ("case_id", "phase", "scenario", "method", "params", "compare")}
        row.update(row_type="request", endpoint=role, order=index, rpc_id=f"{item['case_id']}/{index}",
                   params_sha256=sha256(json.dumps(item["params"]).encode()).hexdigest(),
                   start_ns=0, end_ns=1, comparison={})
        if isinstance(answer, tuple):
            row.update(outcome="rpc_error", error_class=answer[0], error=answer[1])
        elif answer is HTTP_ERROR:
            row.update(outcome="http_error")
        elif answer is NULL_RESULT:
            row.update(outcome="ok", result=None)
        elif answer is None:
            row.update(outcome="timeout")
        else:
            row.update(outcome="ok", result=answer)
        rows.append(row)
    left, right = rows
    if "result" in left and "result" in right:
        right["comparison"] = {"upstream": "equal" if report.json_equal(left["result"], right["result"])
                               else "different"}
    elif left["outcome"] == "rpc_error" and right["outcome"] == "rpc_error":
        right["comparison"] = {"upstream": "equal" if left["error_class"] == right["error_class"] else "different"}
    elif {left["outcome"], right["outcome"]} == {"ok", "rpc_error"}:
        right["comparison"] = {"upstream": "different"}
    else:
        right["comparison"] = {"upstream": "unavailable"}
    return rows


# The methods whose pairs in every_method_identical name the block by its number, so they have
# block evidence only when the anchor was confirmed before and after the requests.
UNBOUND_METHODS = {"eth_getBalance", "eth_getTransactionCount", "eth_getCode", "eth_getStorageAt", "eth_call",
                   "eth_estimateGas", "eth_feeHistory", "eth_getBlockByNumber", "eth_getBlockTransactionCountByNumber",
                   "eth_getUncleCountByBlockNumber", "eth_getTransactionByBlockNumberAndIndex"}
# A pair answer that leaves the case unsent: the cohort stopped before it.
UNSENT = object()
NULL_RESULT = object()
HTTP_ERROR = object()
IN_USE = ("rpc_code:-32000", {"code": -32000, "message": "every serving peer is answering another request"})


def write_run(root, pairs, *, bound=True, status="complete", snapshot=True, raw=None):
    """A sealed attach run of one cohort. PAIRS is a list of (case, upstream answer, candidate answer)."""
    cohort = root / "cohort-0001"
    cohort.mkdir(parents=True)
    manifest = {"schema": report.RUN_SCHEMA, "mode": "attach", "traced": False, "status": status,
                "stop_reason": None if status == "complete" else "readiness lost during the comparison",
                "cohorts": [{"directory": cohort.name, "status": status,
                             "anchor_before": bound, "anchor_after": bound}]}
    (root / "manifest.json").write_text(json.dumps(manifest))
    blocks = snapshot_blocks()
    snapshot_bytes = json.dumps(blocks).encode()
    plan = {"version": 1, "head_anchor": ANCHOR, "requests": [item for item, _, _ in pairs], "unavailable": []}
    if snapshot:
        (cohort / "snapshot.json").write_bytes(snapshot_bytes)
        plan["snapshot_sha256"] = sha256(snapshot_bytes).hexdigest()
    (cohort / "workload.json").write_text(json.dumps(plan))
    rows = [{"case_id": "_workload_anchor", "row_type": "preflight", "endpoint": role,
             "method": report.HEAD_METHOD, "params": [ANCHOR["number"], False], "outcome": "ok",
             "result": {"number": ANCHOR["number"], "hash": ANCHOR["hash"]}} for role in report.ROLES]
    for item, upstream, candidate in pairs:
        if upstream is not UNSENT:
            rows.extend(rows_for(item, upstream, candidate))
    text = "".join(json.dumps(row) + "\n" for row in rows)
    for old, new in (raw or {}).items():
        text = text.replace(old, new)
    (cohort / "rpc.jsonl").write_text(text)
    return root


def block_result(number, digest):
    return {"number": number, "hash": digest, "parentHash": f"0x{int(number, 16) - 1:064x}", "transactions": []}


def tx_result(index="0x0"):
    return {"hash": TX, "blockHash": PARENT, "blockNumber": "0x29", "transactionIndex": index}


def receipt_result():
    return {"transactionHash": TX, "blockHash": PARENT, "blockNumber": "0x29", "status": "0x1", "logs": []}


def every_method_identical():
    """One pinned case per checked method, answered alike by both services."""
    return [({**item, "case_id": f"cold/every/{item['case_id']}"}, upstream, candidate)
            for item, upstream, candidate in every_method_pair()]


def every_method_pair():
    balance = [workload.WPLS, ANCHOR["number"]]
    log_filter = [{"blockHash": PARENT, "address": workload.WPLS, "topics": [workload.TRANSFER]}]
    log = {"address": workload.WPLS, "blockHash": PARENT, "blockNumber": "0x29", "logIndex": "0x0"}
    fees = {"oldestBlock": "0x29", "baseFeePerGas": ["0x1", "0x1"], "gasUsedRatio": [0.5], "reward": [["0x0"]]}
    return [
        (case("balance", "eth_getBalance", balance), "0x1", "0x1"),
        (case("nonce", "eth_getTransactionCount", balance), "0x1", "0x1"),
        (case("code", "eth_getCode", balance), "0x60", "0x60"),
        (case("storage", "eth_getStorageAt", [workload.WPLS, workload.ZERO_SLOT, ANCHOR["number"]]), "0x0", "0x0"),
        (case("token_balance", "eth_call", [{"to": workload.WPLS}, ANCHOR["number"]]), "0x2", "0x2"),
        (case("estimate_transfer", "eth_estimateGas", [{"to": workload.WPLS}, ANCHOR["number"]]),
         "0x5208", "0x5208"),
        (case("fee_history", "eth_feeHistory", [workload.FEE_HISTORY_BLOCKS, "0x29", [50]]), fees, fees),
        (case("block", "eth_getBlockByHash", [PARENT, True]), block_result("0x29", PARENT),
         block_result("0x29", PARENT)),
        (case("receipt", "eth_getTransactionReceipt", [TX]), receipt_result(), receipt_result()),
        (case("logs", "eth_getLogs", log_filter), [log], [log]),
        (case("block/eth_getBlockByNumber", "eth_getBlockByNumber", ["0x29", True], scenario="block"),
         block_result("0x29", PARENT), block_result("0x29", PARENT)),
        *[(case(f"block/{method}", method, [selector], scenario="block"), "0x1", "0x1")
          for method, selector in (("eth_getBlockTransactionCountByHash", PARENT),
                                   ("eth_getBlockTransactionCountByNumber", "0x29"),
                                   ("eth_getUncleCountByBlockHash", PARENT),
                                   ("eth_getUncleCountByBlockNumber", "0x29"))],
        (case("receipt/eth_getTransactionByHash", "eth_getTransactionByHash", [TX], scenario="receipt"),
         tx_result(), tx_result()),
        (case("receipt/eth_getTransactionByBlockHashAndIndex", "eth_getTransactionByBlockHashAndIndex",
              [PARENT, "0x0"], scenario="receipt"), tx_result(), tx_result()),
        (case("receipt/eth_getTransactionByBlockNumberAndIndex", "eth_getTransactionByBlockNumberAndIndex",
              ["0x29", "0x0"], scenario="receipt"), tx_result(), tx_result()),
        (case("receipt/eth_getBlockReceipts", "eth_getBlockReceipts", [PARENT], scenario="receipt"),
         [receipt_result()], [receipt_result()]),
        (case("gas_price", "eth_gasPrice", [], compare=False), "0x1", "0x2"),
        *[(case(f"constant/{method}", method, params, scenario="constant"), answer, answer)
          for method, params, answer in (("eth_chainId", [], "0x171"), ("net_version", [], "369"),
                                         ("web3_sha3", ["0x"], HASH), ("eth_accounts", [], []),
                                         ("eth_mining", [], False), ("eth_hashrate", [], "0x0"))],
    ]


class DefinitionTest(unittest.TestCase):
    def test_every_served_method_is_checked_or_named_as_not_checked(self):
        served = set()
        for path in RUST_SOURCES:
            served |= set(re.findall(r'"((?:eth|net|web3|litepulse)_[A-Za-z0-9]+)"', path.read_text()))
        self.assertFalse(conformance.CHECKED_METHODS & set(conformance.NOT_CHECKED))
        self.assertEqual(served, conformance.CHECKED_METHODS | set(conformance.NOT_CHECKED))
        self.assertEqual(set(conformance.CONSTANT_INPUTS), report.CONSTANT_METHODS)

    def test_availability_refusals_are_the_rust_services_own(self):
        readme = (HERE.parent / "crates/litepulse/README.md").read_text()
        row = next(line for line in readme.splitlines() if line.startswith(f"| `{conformance.AVAILABILITY_CODE}` |"))
        sources = "".join((HERE.parent / "crates/litepulse/src" / name).read_text() for name in ("peers.rs", "head.rs", "per_head.rs"))
        for message in conformance.AVAILABILITY_REFUSALS:
            self.assertIn(f"`{message}`", row)
            # rustfmt may put the argument on a line of its own, with a trailing comma.
            self.assertRegex(sources, r'write_str\(\s*"' + re.escape(message) + r'",?\s*\)')

    def test_a_family_is_a_case_without_its_phase(self):
        self.assertEqual({conformance.family(name) for name in ("cold/0/balance", "warm/0/balance",
                                                                "head_change/0/balance")}, {"0/balance"})
        self.assertEqual(conformance.family("warm/constant/web3_sha3/0-bytes"), "constant/web3_sha3/0-bytes")

    def test_reserve_counts_every_read_and_wait(self):
        call = (compare.RPC_TIMEOUT_MS + compare.PACE_MS) / 1000
        reads = 1 + 2 * workload.RECENT_BLOCKS + workload.QUOTE_ATTEMPTS_PER_REPLICATE + 1
        self.assertEqual(conformance.sampling_seconds(), call * (reads + 1))
        sampling = reads + 1
        # Thirteen scenarios cold and warm, nine added methods cold and warm, one head change, and
        # ten constant cases (five methods, and web3_sha3 with five inputs), cold and warm.
        requests = 2 * 13 + 2 * 9 + 1 + 2 * (5 + 5)
        expected = (call * (sampling + 2 * (1 + requests) + 2 * conformance.CONTROL_READS)
                    + conformance.READINESS_CHECKS * 2 * compare.LOCAL_TIMEOUT_SECONDS
                    + compare.HEAD_WAIT_MS / 1000)
        self.assertEqual(conformance.reserve_seconds(), int(expected) + (expected % 1 > 0))

    def test_extend_adds_each_method_beside_its_source_case(self):
        fixture = Chain()
        with server(fixture) as endpoint:
            sampler = workload.Sampler(endpoint, TEST_TIMEOUT_MS, TEST_PACE_MS)
            snapshot = workload.sample(sampler, conformance.SEED, conformance.REPLICATES)
        frozen = workload.freeze(snapshot, "digest")
        extended = conformance.extend(frozen, snapshot)
        requests = extended["requests"]
        self.assertEqual([row["phase"] for row in requests],
                         sorted((row["phase"] for row in requests), key=["cold", "warm", "head_change"].index))
        self.assertEqual(len({row["case_id"] for row in requests}), len(requests))
        self.assertEqual({row["method"] for row in requests},
                         conformance.CHECKED_METHODS)
        source = {row["scenario"]: row for row in frozen["requests"] if row["phase"] == "cold"}
        digest = source["block"]["params"][0]
        number = fixture.blocks[digest]["number"]
        tx_hash = source["receipt"]["params"][0]
        tx_block = next(block for block in fixture.blocks.values()
                        if any(tx["hash"] == tx_hash for tx in block["transactions"]))
        added = {(row["phase"], row["method"]): row for row in requests if row["method"] in conformance.EXTENSIONS}
        self.assertEqual(len(added), 2 * len(conformance.EXTENSIONS))
        self.assertEqual(added["cold", "eth_getBlockByNumber"]["params"], [number, True])
        self.assertEqual(added["warm", "eth_getUncleCountByBlockHash"]["params"], [digest])
        self.assertEqual(added["cold", "eth_getTransactionByBlockNumberAndIndex"]["params"],
                         [tx_block["number"], "0x0"])
        self.assertEqual(added["cold", "eth_getBlockReceipts"]["params"], [tx_block["hash"]])
        self.assertEqual(added["cold", "eth_getTransactionByHash"]["scenario"], "receipt")
        self.assertEqual(extended["snapshot_sha256"], "digest")
        constants = [row for row in requests if row["scenario"] == "constant"]
        self.assertEqual({row["method"] for row in constants}, report.CONSTANT_METHODS)
        self.assertEqual([row["phase"] for row in constants], ["cold"] * 10 + ["warm"] * 10)
        sha3 = {row["case_id"]: row["params"] for row in constants if row["method"] == "web3_sha3"}
        self.assertEqual(sha3["cold/constant/web3_sha3/0-bytes"], ["0x"])
        self.assertEqual(sha3["warm/constant/web3_sha3/11-bytes"], ["0x68656c6c6f20776f726c64"])
        self.assertEqual(len(sha3["cold/constant/web3_sha3/136-bytes"][0]), 2 + 2 * 136)
        # Each phase's constants follow that phase's other cases.
        last_cold = max(index for index, row in enumerate(requests) if row["phase"] == "cold")
        self.assertEqual(requests[last_cold]["case_id"], "cold/constant/web3_sha3/136-bytes")

    def test_unsampled_source_cases_carry_to_their_added_methods(self):
        frozen = {"requests": [case("cold/0/balance", "eth_getBalance", ["0x1", "0x2a"], scenario="balance")],
                  "unavailable": [{"replicate": 0, "scenario": "receipt", "method": "eth_getTransactionReceipt",
                                   "phases": ["cold", "warm"], "reason": "eligible sample pool exhausted"}]}
        extended = conformance.extend(frozen, {"blocks": []})
        self.assertEqual({row["method"] for row in extended["unavailable"]},
                         {"eth_getTransactionReceipt", "eth_getTransactionByHash", "eth_getBlockReceipts",
                          "eth_getTransactionByBlockHashAndIndex", "eth_getTransactionByBlockNumberAndIndex"})


class CanonicalTest(unittest.TestCase):
    def test_member_order_is_free_and_numbers_keep_their_spelling(self):
        def load(text):
            return json.loads(text, parse_int=conformance.Number, parse_float=conformance.Number)

        self.assertEqual(conformance.canonical(load('{"b": [1, "x"], "a": null}')),
                         conformance.canonical(load('{"a":null,"b":[1,"x"]}')))
        self.assertEqual(conformance.canonical(load('{"b":1,"a":true}')), '{"a":true,"b":1}')
        self.assertNotEqual(conformance.canonical(load("[0]")), conformance.canonical(load("[0.0]")))
        self.assertNotEqual(conformance.canonical(load("[1e-07]")), conformance.canonical(load("[1e-7]")))
        self.assertEqual(conformance.canonical(load('"\\u0041"')), conformance.canonical(load('"A"')))
        with self.assertRaises(ValueError):
            json.loads("[NaN]", parse_constant=conformance.refuse_constant)


class VerdictTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def write(self, pairs, **options):
        return write_run(self.root / f"run-{len(list(self.root.iterdir()))}", pairs, **options)

    def judge(self, pairs, **options):
        return conformance.judge([self.write(pairs, **options)])

    def test_every_checked_method_identical_passes(self):
        verdict = self.judge(every_method_identical())
        self.assertEqual(verdict["reasons"], [])
        self.assertEqual(verdict["status"], "pass")
        self.assertEqual(verdict["pairs"],
                         {"identical": 19, "different": 0, "unpinned": 0, "unanswered": 0, "unavailable": 0})
        self.assertEqual(verdict["constant_pairs"], {"identical": 6, "different": 0, "unanswered": 0, "unavailable": 0})
        groups = {item["method"]: item["group"] for item in verdict["methods"]}
        self.assertEqual({method for method, group in groups.items() if group == "constant"},
                         report.CONSTANT_METHODS)
        self.assertEqual(verdict["anchors"], [{"cohort": 1, "number": 42, "hash": ANCHOR["hash"], "confirmed": True}])
        self.assertEqual(verdict["cohorts"], [{"cohort": 1, "status": "complete", "stop_reason": None, "anchor": 42,
                                               "compared": 25, "unavailable": 0}])
        self.assertEqual(verdict["pending"], [])
        gas = next(item for item in verdict["diagnostic"] if item["method"] == "eth_gasPrice")
        self.assertEqual((gas["equal"], gas["different"]), (0, 1))

    def test_each_block_method_needs_its_block_evidence(self):
        mismatched = {
            "eth_getBlockByNumber": block_result("0x29", f"0x{99:064x}"),
            "eth_getTransactionByHash": {**tx_result(), "blockHash": f"0x{99:064x}"},
            "eth_getTransactionByBlockHashAndIndex": tx_result(index="0x1"),
            "eth_getTransactionByBlockNumberAndIndex": {**tx_result(), "blockNumber": "0x28"},
            "eth_getBlockReceipts": [{**receipt_result(), "blockHash": f"0x{99:064x}"}],
        }
        pairs = [(item, mismatched.get(item["method"], a), mismatched.get(item["method"], b))
                 for item, a, b in every_method_identical()]
        verdict = self.judge(pairs)
        unpinned = {item["method"] for item in verdict["methods"] if item["unpinned"]}
        self.assertEqual(unpinned, set(mismatched))
        self.assertEqual(verdict["uncovered"], sorted(mismatched))
        # Without a confirmed anchor, the numbered selectors have no evidence either.
        unbound = self.judge(every_method_identical(), bound=False)
        self.assertEqual({item["method"] for item in unbound["methods"] if item["unpinned"]}, UNBOUND_METHODS)
        self.assertIn("anchor block was not confirmed", " ".join(unbound["reasons"]))

    def test_differences_fail_and_name_method_and_case(self):
        pairs = every_method_identical()
        revert = ("execution_reverted", {"code": 3, "message": "execution reverted", "data": "0x01"})
        other_revert = ("execution_reverted", {"code": 3, "message": "reverted", "data": "0x02"})
        refused = ("unavailable_state_or_history", {"code": -32000, "message": "header not found"})
        pairs += [
            (case("cold/0/code", "eth_getCode", [workload.WPLS, "0x2a"], scenario="code"), "0x60", "0x61"),
            (case("cold/0/nonce", "eth_getTransactionCount", [workload.WPLS, "0x2a"], scenario="nonce"),
             "0x1", refused),
            (case("cold/0/router_quote", "eth_call", [{"to": workload.ZERO_ADDRESS}, "0x2a"],
                  scenario="router_quote"), revert, other_revert),
            (case("warm/0/router_quote", "eth_call", [{"to": workload.ZERO_ADDRESS}, "0x2a"], phase="warm",
                  scenario="router_quote"), revert, revert),
            (case("cold/0/storage", "eth_getStorageAt", [workload.WPLS, "0x0", "0x2a"], scenario="storage"),
             refused, ("rpc_code:-32000", {"code": -32000, "message": "no free peer"})),
            (case("cold/0/estimate", "eth_estimateGas", [{"to": workload.WPLS}, "0x2a"],
                  scenario="estimate_transfer"), "0x5208", None),
            (case("cold/0/fee_history", "eth_feeHistory", ["0x1", "0x29", [50]], scenario="fee_history"),
             {"oldestBlock": "0x29", "gasUsedRatio": ["SPELLING-UPSTREAM"]},
             {"oldestBlock": "0x29", "gasUsedRatio": ["SPELLING-CANDIDATE"]}),
            (case("cold/constant/eth_chainId", "eth_chainId", [], scenario="constant"), "0x171", "0x3af"),
            (case("cold/constant/eth_accounts", "eth_accounts", [], scenario="constant"), [], refused),
        ]
        # The driver records numbers as each service wrote them; plant 0 against 0.0.
        verdict = self.judge(pairs, raw={'"SPELLING-UPSTREAM"': "0", '"SPELLING-CANDIDATE"': "0.0"})
        self.assertEqual(verdict["status"], "fail")
        self.assertEqual([(item["method"], item["case_id"], item["kind"]) for item in verdict["differences"]], [
            ("eth_getCode", "cold/0/code", "value"),
            ("eth_getTransactionCount", "cold/0/nonce", "outcome"),
            ("eth_call", "cold/0/router_quote", "revert data"),
            ("eth_feeHistory", "cold/0/fee_history", "number spelling"),
            ("eth_chainId", "cold/constant/eth_chainId", "value"),
            ("eth_accounts", "cold/constant/eth_accounts", "outcome"),
        ])
        self.assertEqual([item["group"] for item in verdict["differences"]], ["block-pinned"] * 4 + ["constant"] * 2)
        self.assertIn("block-pinned pairs that differ: 4", verdict["reasons"])
        self.assertIn("constant pairs that differ: 2", verdict["reasons"])
        self.assertEqual(verdict["differences"][1]["candidate"], "rpc_error unavailable_state_or_history")
        notes = {item["case_id"]: item["note"] for item in verdict["unanswered"]}
        self.assertEqual(notes, {"warm/0/router_quote": "both reverted with the same revert data",
                                 "cold/0/storage": "both refused", "cold/0/estimate": "a service gave no answer"})
        lines = list(conformance.summary_lines(verdict))
        self.assertIn("DIFFERENT eth_getCode cold/0/code (value)", lines)
        self.assertIn("DIFFERENT eth_getTransactionCount cold/0/nonce (outcome): Go ok, "
                      "Rust rpc_error unavailable_state_or_history", lines)
        self.assertIn("DIFFERENT eth_chainId cold/constant/eth_chainId (constant, value)", lines)
        self.assertEqual(lines[0], "FAIL 19 block-pinned pairs identical and 4 different, at block 42; "
                                   "6 constant pairs identical and 2 different; 0 answered without block "
                                   "evidence, 3 unanswered, 0 left to a later cohort")
        self.assertIn("NOTE eth_chainId (constant): 1 identical, 1 different, 0 unanswered, "
                      "0 left to a later cohort", lines)

    def test_a_stopped_run_or_a_missing_method_fails(self):
        stopped = self.judge(every_method_identical(), status="stopped")
        self.assertEqual(["no cohort completed: readiness lost during the comparison"], stopped["reasons"])
        missing = self.judge([pair for pair in every_method_identical() if pair[0]["method"] != "eth_getLogs"])
        self.assertEqual(missing["uncovered"], ["eth_getLogs"])
        self.assertEqual(missing["status"], "fail")


    def test_a_peer_availability_refusal_is_left_to_a_later_cohort(self):
        pairs = every_method_identical()
        balance = [workload.WPLS, ANCHOR["number"]]
        refusals = sorted(conformance.AVAILABILITY_REFUSALS)
        for index, message in enumerate(refusals):
            refused = ("rpc_code:-32000", {"code": -32000, "message": message})
            answers = ("0x1", refused) if index % 2 else (refused, "0x1")
            pairs.append((case(f"cold/{index}/balance", "eth_getBalance", balance, scenario="balance"), *answers))
        verdict = self.judge(pairs)
        self.assertEqual(verdict["reasons"], [])
        self.assertEqual(verdict["pairs"]["unavailable"], len(refusals))
        self.assertEqual(verdict["pending"], [f"{index}/balance" for index in range(len(refusals))])
        lines = list(conformance.summary_lines(verdict))
        self.assertIn("NOTE left to a later cohort eth_getBalance cold/1/balance (cohort 1): Rust refused for "
                      f"peer availability ({conformance.AVAILABILITY_REFUSALS[refusals[1]]}: {refusals[1]}); "
                      "not sent again before the deadline", lines)
        self.assertIn(f"NOTE cohort 1 at block 42: complete; 25 pairs judged, {len(refusals)} left to a later cohort",
                      lines)
        # Only the exact code and message: anything else is a refusal against an answer.
        near = [("rpc_code:-32000", {"code": -32000, "message": refusals[0] + "."}),
                ("rpc_code:-32603", {"code": -32603, "message": refusals[0]})]
        pairs = every_method_identical() + [
            (case(f"cold/{index}/nonce", "eth_getTransactionCount", balance, scenario="nonce"), "0x1", refused)
            for index, refused in enumerate(near)]
        verdict = self.judge(pairs)
        self.assertEqual([item["kind"] for item in verdict["differences"]], ["outcome", "outcome"])
        self.assertEqual(verdict["pairs"]["unavailable"], 0)

    def test_reference_null_and_error_wait_for_a_later_cohort(self):
        body = block_result("0x29", PARENT)
        missing = ("unavailable_state_or_history", {"code": -32000, "message": "header not found"})
        block = case("cold/0/block", "eth_getBlockByNumber", ["0x29", True], scenario="block")
        receipt = case("cold/0/receipt", "eth_getTransactionReceipt", [TX], scenario="receipt")
        first = self.write(every_method_identical()
                           + [(block, NULL_RESULT, body), (receipt, missing, receipt_result())])
        initial = conformance.judge([first])
        self.assertEqual(initial["pending"], ["0/block", "0/receipt"])
        self.assertEqual(initial["pairs"]["identical"], 19)
        self.assertEqual(initial["pairs"]["different"], 0)
        self.assertEqual(initial["pairs"]["unavailable"], 2)
        self.assertEqual([item["note"] for item in initial["unavailable"]],
                         ["reference unavailable (null)", "reference unavailable (RPC error)"])

        second = self.write([(block, body, body), (receipt, missing, receipt_result())])
        final = conformance.judge([first, second])
        self.assertEqual(final["pending"], ["0/receipt"])
        self.assertEqual(final["pairs"]["identical"], 20)
        self.assertEqual(final["pairs"]["different"], 0)
        self.assertEqual(final["pairs"]["unavailable"], 3)
        self.assertEqual([item["sent_again_in"] for item in final["unavailable"]], [2, 2, None])

    def test_reference_http_error_is_unavailable_with_block_evidence(self):
        block = case("cold/0/block", "eth_getBlockByNumber", ["0x29", True], scenario="block")
        verdict = self.judge([(block, HTTP_ERROR, block_result("0x29", PARENT))])
        self.assertEqual(verdict["pending"], ["0/block"])
        self.assertEqual(verdict["pairs"]["identical"], 0)
        self.assertEqual(verdict["unavailable"][0]["note"], "reference unavailable (HTTP error)")

    def test_candidate_null_and_unverified_results_remain_differences(self):
        body = block_result("0x29", PARENT)
        wrong = block_result("0x29", ANCHOR["hash"])
        method = "eth_getBlockByNumber"
        pairs = [
            (case("cold/0/reverse", method, ["0x29", True]), body, NULL_RESULT),
            (case("cold/0/unequal", method, ["0x29", True]), body, wrong),
            (case("cold/0/unbound", method, ["0x29", True]), NULL_RESULT, wrong),
        ]
        verdict = self.judge(pairs)
        self.assertEqual(verdict["pairs"]["unavailable"], 0)
        self.assertEqual([(item["case_id"], item["kind"]) for item in verdict["differences"]],
                         [(item["case_id"], "value") for item, _, _ in pairs])

    def test_a_later_cohort_sends_the_families_left_by_a_stop_or_a_refusal(self):
        balance = [workload.WPLS, ANCHOR["number"]]

        def family(name, first, second):
            return [(case(f"cold/0/{name}", "eth_getBalance", balance, scenario=name), *first),
                    (case(f"warm/0/{name}", "eth_getBalance", balance, phase="warm", scenario=name), *second)]

        # The first cohort stops after a refused warm read and before a family is sent.
        first = self.write(every_method_identical() + family("refused", ("0x1", "0x1"), ("0x1", IN_USE))
                           + family("unsent", (UNSENT, UNSENT), (UNSENT, UNSENT)), status="stopped")
        verdict = conformance.judge([first])
        self.assertEqual(verdict["pending"], ["0/refused", "0/unsent"])
        self.assertEqual(verdict["reasons"], ["no cohort completed: readiness lost during the comparison"])
        # The pairs judged before the stop stand.
        self.assertEqual(verdict["pairs"]["identical"], 20)
        second = self.write(family("refused", ("0x1", "0x1"), ("0x1", "0x1"))
                            + family("unsent", ("0x1", "0x1"), ("0x1", "0x1")))
        verdict = conformance.judge([first, second])
        self.assertEqual(verdict["reasons"], [])
        self.assertEqual(verdict["pending"], [])
        self.assertEqual([(item["cohort"], item["status"]) for item in verdict["cohorts"]],
                         [(1, "stopped"), (2, "complete")])
        self.assertEqual({(item["case_id"], item["sent_again_in"]) for item in verdict["unavailable"]},
                         {("warm/0/refused", 2), ("cold/0/unsent", 2), ("warm/0/unsent", 2)})
        self.assertEqual(verdict["pairs"]["identical"], 24)
        # A cohort that stopped before its anchor was confirmed again leaves the pairs pinned by it.
        unbound = conformance.judge([self.write(every_method_identical(), status="stopped", bound=False)])
        self.assertEqual({item["method"] for item in unbound["unavailable"]}, UNBOUND_METHODS)
        self.assertEqual(unbound["pairs"]["unpinned"], 0)
        # A difference in any cohort fails the run, stopped or not.
        third = self.write(family("refused", ("0x1", "0x2"), ("0x1", "0x1")), status="stopped")
        self.assertIn("block-pinned pairs that differ: 1", conformance.judge([first, second, third])["reasons"])


@contextmanager
def server(chain):
    handler = partial(Handler, chain)
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as httpd:
        thread = threading.Thread(target=httpd.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{httpd.server_port}"
        finally:
            httpd.shutdown()
            thread.join()


class Handler(BaseHTTPRequestHandler):
    def __init__(self, chain, *args):
        self.chain = chain
        super().__init__(*args)

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/ready":
            self.reply(b"", 404)
        elif self.chain.ready():
            self.reply(b'{"ready":true}', 200)
        else:
            self.reply(b'{"ready":false}', 503)

    def do_POST(self):
        call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        answer = {"jsonrpc": "2.0", "id": call["id"]}
        try:
            answer["result"] = self.chain.rpc(call["method"], call["params"])
        except workload.RPCError as error:
            answer["error"] = {"code": -32000, "message": str(error)}
        self.reply(self.chain.encode(answer, call["method"]), 200)

    def reply(self, body, status):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Chain(Fixture):
    """The sampler fixture's twenty blocks, served for every checked method, with a head that
    moves to a child block after a hot key is primed. PLANT changes three answers. REFUSE maps a
    method to the error message its first request gets. After LOSE_AFTER requests, the next
    readiness check fails once."""

    def __init__(self, plant=False, refuse=None, lose_after=None):
        super().__init__()
        self.plant = plant
        self.refuse = dict(refuse or {})
        self.lose_after = lose_after
        self.requests = 0
        self.lock = threading.Lock()
        self.head = workload.RECENT_BLOCKS
        self.polls_since_prime = None
        for digest, block in self.blocks.items():
            for index, tx in enumerate(block["transactions"]):
                tx.update(blockHash=digest, blockNumber=block["number"], transactionIndex=hex(index))
            for log in self.logs[digest]:
                log["blockNumber"] = block["number"]

    def block(self, number):
        if number == workload.RECENT_BLOCKS + 1:
            return {"number": hex(number), "hash": block_hash(number), "parentHash": block_hash(number - 1),
                    "transactions": []}
        return self.blocks[block_hash(number)]

    def receipt(self, tx):
        return {"transactionHash": tx["hash"], "blockHash": tx["blockHash"], "blockNumber": tx["blockNumber"],
                "transactionIndex": tx["transactionIndex"], "status": "0x1", "logs": []}

    def transaction(self, tx_hash):
        return next(tx for block in self.blocks.values() for tx in block["transactions"] if tx["hash"] == tx_hash)

    def encode(self, answer, method):
        text = json.dumps(answer)
        if method == "eth_feeHistory" and self.plant:
            text = text.replace('"gasUsedRatio": [0]', '"gasUsedRatio": [0.0]')
        return text.encode()

    def rpc(self, method, params):
        with self.lock:
            self.requests += 1
            if method in self.refuse:
                raise workload.RPCError(self.refuse.pop(method))
            return self.answer(method, params)

    def ready(self):
        with self.lock:
            if self.lose_after is not None and self.requests >= self.lose_after:
                self.lose_after = None
                return False
            return True

    def answer(self, method, params):
        if params and isinstance(params[-1], dict) and params[-1].get("requireCanonical"):
            self.polls_since_prime = 0  # A primed or measured head-change read.
            return "0x10"
        if method == "eth_getBlockByNumber" and params[0] == "latest":
            if self.polls_since_prime is not None:
                self.polls_since_prime += 1
                if self.polls_since_prime > 1:
                    self.head = workload.RECENT_BLOCKS + 1
            return self.block(self.head)
        if method in {"eth_getBlockByNumber", "eth_getBlockTransactionCountByNumber",
                      "eth_getUncleCountByBlockNumber", "eth_getTransactionByBlockNumberAndIndex"}:
            block = self.block(int(params[0], 16))
        elif method in {"eth_getBlockByHash", "eth_getBlockTransactionCountByHash", "eth_getUncleCountByBlockHash",
                        "eth_getTransactionByBlockHashAndIndex", "eth_getBlockReceipts"}:
            block = self.blocks[params[0]]
        match method:
            case "eth_getBlockByNumber" | "eth_getBlockByHash":
                return block
            case "eth_getBlockTransactionCountByNumber" | "eth_getBlockTransactionCountByHash":
                return hex(len(block["transactions"]))
            case "eth_getUncleCountByBlockNumber":
                return "0x1" if self.plant else "0x0"
            case "eth_getUncleCountByBlockHash":
                return "0x0"
            case "eth_getTransactionByBlockNumberAndIndex" | "eth_getTransactionByBlockHashAndIndex":
                return block["transactions"][int(params[1], 16)]
            case "eth_getBlockReceipts":
                return [self.receipt(tx) for tx in block["transactions"]]
            case "eth_getTransactionByHash":
                return self.transaction(params[0])
            case "eth_getTransactionReceipt":
                return self.receipt(self.transaction(params[0]))
            case "eth_getLogs":
                return [log for log in self.logs[params[0]["blockHash"]]
                        if params[0].get("address") in (None, log["address"])]
            case "eth_call" if params[0].get("data", "").startswith(workload.BALANCE_OF):
                return "0x" + workload.word(7).hex()
            case "eth_call":
                return super().rpc(method, params)
            case "eth_getBalance" | "eth_getTransactionCount":
                return "0x10"
            case "eth_getCode":
                return "0x6000"
            case "eth_getStorageAt":
                return "0x" + workload.word(0).hex()
            case "eth_estimateGas":
                return "0x5208"
            case "eth_gasPrice" | "eth_maxPriorityFeePerGas":
                return "0x1"
            case "eth_feeHistory":
                return {"oldestBlock": params[1], "baseFeePerGas": ["0x1", "0x1"], "gasUsedRatio": [0],
                        "reward": [["0x0"]]}
            case "web3_clientVersion":
                return "fixture"
            case "eth_chainId":
                return "0x3af" if self.plant else "0x171"
            case "net_version":
                return "369"
            case "web3_sha3":
                # A stand-in: the standard library has no Keccak-256, and both arms are this fixture.
                return "0x" + sha256(bytes.fromhex(params[0][2:])).hexdigest()
            case "eth_accounts":
                return []
            case "eth_mining":
                return False
            case "eth_hashrate":
                return "0x0"
        raise workload.RPCError(f"the fixture does not serve {method}")


class StatusTest(unittest.TestCase):
    def test_saves_one_address_free_status_sample(self):
        sample = {"window": {"bodiesFrom": 41, "receiptsFrom": 42},
                  "consensus": {"error": "connection to 192.0.2.1 failed"}}
        with TemporaryDirectory() as directory, patch.object(conformance, "build_opener") as opener:
            output = Path(directory) / "litepulse-status.json"
            read = opener.return_value.open
            read.return_value = BytesIO(json.dumps(sample).encode())
            conformance.main(["status", "--candidate", "http://localhost", "--out", str(output)])
            read.assert_called_once_with("http://localhost/api/status", timeout=conformance.STATUS_SECONDS)
            sample = json.loads(output.read_text())
            self.assertEqual(sample["window"], {"bodiesFrom": 41, "receiptsFrom": 42})
            self.assertEqual(sample["consensus"]["error"], "connection to [IP address] failed")
            self.assertEqual(list(findings(directory)), [])


class RunTest(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("LITEPULSE_BENCH_BINARY"), "build the driver and set LITEPULSE_BENCH_BINARY")
    def test_run_samples_extends_compares_and_judges(self):
        first_read = Chain(refuse={"eth_getBlockByNumber": "no head yet: waiting for the consensus client"})
        with (TemporaryDirectory() as directory, server(first_read) as upstream,
              server(Chain(plant=True)) as candidate):
            out = Path(directory) / "out"
            result = subprocess.run(
                [sys.executable, "-B", HERE / "conformance.py", "run", "--upstream", upstream,
                 "--upstream-ready", upstream + "/ready", "--candidate", candidate,
                 "--candidate-ready", candidate + "/ready", "--driver", os.environ["LITEPULSE_BENCH_BINARY"],
                 "--out", out, "--deadline", str(time.time() + conformance.reserve_seconds())],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("retrying transient eth_getBlockByNumber read", result.stderr)
            verdict = json.loads((out / "verdict.json").read_text())
            self.assertEqual(sorted((item["method"], item["phase"], item["kind"]) for item in verdict["differences"]), [
                ("eth_chainId", "cold", "value"), ("eth_chainId", "warm", "value"),
                ("eth_feeHistory", "cold", "number spelling"), ("eth_feeHistory", "warm", "number spelling"),
                ("eth_getUncleCountByBlockNumber", "cold", "value"),
                ("eth_getUncleCountByBlockNumber", "warm", "value"),
            ])
            self.assertEqual(verdict["uncovered"], ["eth_chainId", "eth_feeHistory", "eth_getUncleCountByBlockNumber"])
            identical = {item["method"]: item["identical"] for item in verdict["methods"]}
            self.assertEqual(identical.pop("eth_getBalance"), 3)  # Cold, warm and the head change.
            self.assertEqual(identical.pop("eth_call"), 4)  # A token balance and a quote, cold and warm.
            self.assertEqual(identical.pop("web3_sha3"), 10)  # Five inputs, cold and warm.
            self.assertEqual(identical, {method: 0 if method in verdict["uncovered"] else 2 for method in identical})
            self.assertEqual(verdict["pairs"]["unanswered"] + verdict["pairs"]["unpinned"], 0)
            self.assertEqual(verdict["constant_pairs"],
                             {"identical": 18, "different": 2, "unanswered": 0, "unavailable": 0})
            self.assertEqual([item["status"] for item in verdict["cohorts"]], ["complete"])
            self.assertIn("DIFFERENT eth_getUncleCountByBlockNumber", result.stdout)
            self.assertEqual(list(findings(out)), [])

    @unittest.skipUnless(os.environ.get("LITEPULSE_BENCH_BINARY"), "build the driver and set LITEPULSE_BENCH_BINARY")
    def test_run_sends_again_what_a_lost_readiness_or_a_refusal_left(self):
        # The candidate refuses its first balance read for peer availability, and loses readiness
        # once during the cold cases: the cohort's cold phase has more requests than this.
        refusal = "every serving peer is answering another request"
        candidate_chain = Chain(refuse={"eth_getBalance": refusal}, lose_after=20)
        with TemporaryDirectory() as directory, server(Chain()) as upstream, server(candidate_chain) as candidate:
            out = Path(directory) / "out"
            result = subprocess.run(
                [sys.executable, "-B", HERE / "conformance.py", "run", "--upstream", upstream,
                 "--upstream-ready", upstream + "/ready", "--candidate", candidate,
                 "--candidate-ready", candidate + "/ready", "--driver", os.environ["LITEPULSE_BENCH_BINARY"],
                 "--out", out, "--deadline", str(time.time() + 2 * conformance.reserve_seconds())],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            verdict = json.loads((out / "verdict.json").read_text())
            self.assertEqual([(item["status"], item["stop_reason"]) for item in verdict["cohorts"]],
                             [("stopped", "readiness lost during the comparison"), ("complete", None)])
            refused = [item for item in verdict["unavailable"] if "peer availability" in item["note"]]
            self.assertEqual([(item["method"], item["cohort"], item["sent_again_in"], item["note"])
                              for item in refused],
                             [("eth_getBalance", 1, 2, f"Rust refused for peer availability (in use: {refusal})")])
            self.assertTrue(all(item["sent_again_in"] == 2 for item in verdict["unavailable"]))
            self.assertEqual((verdict["pending"], verdict["uncovered"], verdict["differences"]), ([], [], []))
            self.assertEqual(sorted(path.name for path in out.iterdir()), ["cohort-1", "cohort-2", "verdict.json"])
            self.assertEqual(list(findings(out)), [])


if __name__ == "__main__":
    unittest.main()
