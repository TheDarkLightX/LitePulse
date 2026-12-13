#!/usr/bin/env python3.12
"""Compare the Rust service's answers with the Go service's, pair by pair, on one machine.

    conformance.py run --upstream URL --upstream-ready URL --candidate URL --candidate-ready URL
                       --driver PATH --out DIR --deadline EPOCH
    conformance.py status --candidate URL --out FILE
    conformance.py reserve
    conformance.py go-listeners --log FILE --pid PID --deadline EPOCH
    conformance.py extend --snapshot FILE --workload FILE --out FILE
    conformance.py verdict RUN... [--out FILE]

`run` samples a workload from the upstream (the Go service) with freeze_workload.py, extends it
to every method the Rust service checks and every constant method (`extend`), sends both
services each request with compare.py attach and the paired driver, and judges the pairs
(`verdict`). That is one cohort. A peer-availability refusal or a missing reference result
against a checked candidate answer leaves the pair pending. A cohort can also stop when a service
loses readiness. Pending families run again at a new anchor when both services are ready and
another cohort fits before the deadline. `run` exits 1 when a block-pinned or constant pair differs,
when a checked method has no identical pair, when no cohort completed, or when a completed cohort's
anchor block was not confirmed on both services. `reserve` prints the longest one full cohort
can take.
`go-listeners` waits for the Go service's three loopback listeners and prints them as JSON.
"""

import argparse
from collections import Counter
from decimal import Decimal
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.request import ProxyHandler, build_opener, urlopen

import compare
from freeze_workload import (QUOTE_ATTEMPTS_PER_REPLICATE, RECENT_BLOCKS, SAMPLE_READ_RETRIES, SCENARIO_METHODS,
                             ABI_WORD, NoRedirect,
                             normalized, phases, verify_header)
import report
from scan_results import sanitize

HERE = Path(__file__).resolve().parent
SCHEMA = "litepulse-conformance-v1"
SEED = "litepulse/conformance/v1"
# One case per scenario. The request set is every checked method on the workload's cases at one
# pinned block; a further replicate would repeat the same methods on other inputs.
REPLICATES = 1
# Methods the Rust service answers from checked chain data (crates/litepulse/src/rpc.rs and
# per_head.rs) that the paired workload does not send, each with the workload scenario whose
# sampled block or transaction it is called with, and that call's parameters.
EXTENSIONS = {
    "eth_getBlockByNumber": ("block", lambda block, tx: [block["number"], True]),
    "eth_getBlockTransactionCountByHash": ("block", lambda block, tx: [block["hash"]]),
    "eth_getBlockTransactionCountByNumber": ("block", lambda block, tx: [block["number"]]),
    "eth_getUncleCountByBlockHash": ("block", lambda block, tx: [block["hash"]]),
    "eth_getUncleCountByBlockNumber": ("block", lambda block, tx: [block["number"]]),
    "eth_getTransactionByHash": ("receipt", lambda block, tx: [tx["hash"]]),
    "eth_getTransactionByBlockHashAndIndex": ("receipt", lambda block, tx: [block["hash"], tx["index"]]),
    "eth_getTransactionByBlockNumberAndIndex": ("receipt", lambda block, tx: [block["number"], tx["index"]]),
    "eth_getBlockReceipts": ("receipt", lambda block, tx: [block["hash"]]),
}
# The parameters each constant method (report.CONSTANT_METHODS) is called with. web3_sha3 hashes
# the empty input, one byte, the "hello world" of the Ethereum JSON-RPC specification's example,
# and the two lengths around Keccak-256's 136-byte rate: 135 bytes pad within one block, and 136
# bytes need a second block of padding alone.
CONSTANT_INPUTS = {
    "eth_chainId": [[]], "net_version": [[]], "eth_accounts": [[]], "eth_mining": [[]], "eth_hashrate": [[]],
    "web3_sha3": [["0x" + data.hex()] for data in (b"", b"\x00", b"hello world", b"a" * 135, b"a" * 136)],
}
# The phases a constant is sent in. A head-change case names the block parameter the driver moves
# to the new head, and a constant has none.
CONSTANT_PHASES = ("cold", "warm")
CHECKED_METHODS = set(SCENARIO_METHODS.values()) | set(EXTENSIONS) | report.CONSTANT_METHODS
# Methods the Rust service serves whose answers are not compared, with the reason.
NOT_CHECKED = {
    "litepulse_getAccount": "LitePulse extension with no Go counterpart",
    "eth_sendRawTransaction": "submits a transaction; this check sends none",
    "web3_clientVersion": "each program's own name and version",
    "net_peerCount": "this node's peers; the Go service always answers 0x0",
    "net_listening": ("whether this node accepts connections: the Go service listens on its devp2p port "
                      "and answers true, LitePulse only dials out and answers false"),
    "eth_syncing": "this node's progress", "eth_blockNumber": "this node's head, which moves",
}
# The Rust service's refusals that say no peer, head or linked header could serve a request now:
# application error -32000 with one of these messages, exactly as crates/litepulse/README.md's
# refusal table lists them, each with its class. A pair with one on either side is not judged;
# its inputs are sent again in the next cohort.
AVAILABILITY_CODE = -32000
AVAILABILITY_REFUSALS = {
    "every serving peer is answering another request": "in use",
    "no eligible idle peer slots": "busy",
    "no verified serving peers": "no serving peers",
    "no head yet: waiting for the consensus client": "no head",
    "latest verified head is stale": "stale head",
    "recent block data is not held": "history not held",
    "block not linked to the head yet: older headers are still being fetched": "not linked",
}
# compare.py attach reads each service's version and readiness, and the anchor block before and
# after the driver: four reads per service besides the driver's.
CONTROL_READS = 4
# The readiness checks compare.py's run() and cohort() can make for one cohort outside the
# driver's run: after readiness, before the cohort, before each anchor read (two before and two
# after the driver), once the driver ends, after the driver, and at the end.
READINESS_CHECKS = 9
# A single local control read, with the same allowance as compare.py's readiness reads.
STATUS_SECONDS = compare.LOCAL_TIMEOUT_SECONDS


class Number(str):
    """A JSON number as the service wrote it."""


def refuse_constant(name):
    raise ValueError(f"non-standard JSON constant {name}")


def canonical(value):
    """One byte string per JSON value: members sorted by name, no space, numbers as written."""
    if isinstance(value, Number):
        return str(value)
    if isinstance(value, str) or value is None or isinstance(value, bool):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(map(canonical, value)) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(key, ensure_ascii=False) + ":" + canonical(value[key])
                              for key in sorted(value)) + "}"
    raise ValueError(f"unexpected JSON value {type(value).__name__}")


def written_results(path):
    """Each request row's result or error, keeping every number as the driver recorded it."""
    results = {}
    if not path.exists():
        return results
    with path.open("rb") as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                row = json.loads(line, parse_int=Number, parse_float=Number, parse_constant=refuse_constant)
            except (json.JSONDecodeError, UnicodeDecodeError):
                if line.endswith(b"\n"):
                    raise
                break  # A torn final row, as report.read_rows keeps the prefix.
            if row["row_type"] == "request":
                results[row["case_id"], row["endpoint"]] = {key: row[key] for key in ("result", "error") if key in row}
    return results


# One read at its full deadline and pacing.
CALL_SECONDS = (compare.RPC_TIMEOUT_MS + compare.PACE_MS) / 1000


def sampling_seconds():
    """The longest freeze_workload.sample can take: the head, then each recent block and its logs,
    the quote probes, and the head again, including one paced retry at its full read deadline."""
    reads = 1 + 2 * RECENT_BLOCKS + REPLICATES * QUOTE_ATTEMPTS_PER_REPLICATE + 1
    return CALL_SECONDS * (reads + SAMPLE_READ_RETRIES)


def driving_seconds(requests, head_changes):
    """The longest compare.py attach can take on a workload of REQUESTS cases, HEAD_CHANGES of
    them in the head-change phase."""
    # The driver confirms the anchor, then sends each request, to each service.
    driving = len(compare.ARMS) * (1 + requests)
    controls = len(compare.ARMS) * CONTROL_READS
    checks = READINESS_CHECKS * len(compare.ARMS) * compare.LOCAL_TIMEOUT_SECONDS
    waits = head_changes * compare.HEAD_WAIT_MS / 1000
    return CALL_SECONDS * (driving + controls) + checks + waits


def full_cohort():
    """The number of cases in a full cohort, and how many are in the head-change phase."""
    constants = sum(map(len, CONSTANT_INPUTS.values())) * len(CONSTANT_PHASES)
    requests = REPLICATES * (sum(len(phases(scenario)) for scenario in SCENARIO_METHODS)
                             + len(EXTENSIONS) * len(("cold", "warm"))) + constants
    head_changes = REPLICATES * sum("head_change" in phases(scenario) for scenario in SCENARIO_METHODS)
    return requests, head_changes


def reserve_seconds():
    """The longest one full cohort can take: every read at its full deadline and pacing, plus
    every wait."""
    return math.ceil(sampling_seconds() + driving_seconds(*full_cohort()))


def cohort_size(cases):
    """The number of CASES, and how many of them are in the head-change phase."""
    return len(cases), sum(case["phase"] == "head_change" for case in cases)


def family_sizes(cases):
    """Each family's cohort_size."""
    members = {}
    for case in cases:
        members.setdefault(family(case["case_id"]), []).append(case)
    return {name: cohort_size(group) for name, group in members.items()}


def family(case_id):
    """A case's name without its phase: the cold, warm and head-change cases of one input share
    it, so a warm case is never sent again without the cold case before it."""
    return case_id.partition("/")[2]


def ready(urls, until):
    """True once every readiness URL answers 200, polled at compare.py's readiness interval;
    False if that has not happened by UNTIL (seconds since the epoch)."""
    while True:
        left = until - time.time()
        if left <= 0:
            return False
        if all(answers_ready(url, min(compare.LOCAL_TIMEOUT_SECONDS, left)) for url in urls):
            return True
        time.sleep(max(0, min(compare.READY_POLL_SECONDS, until - time.time())))


def answers_ready(url, timeout):
    try:
        with urlopen(url, timeout=timeout) as response:
            return response.status == 200
    except (OSError, URLError, ValueError):
        return False


def go_listeners(log, pid, deadline):
    """Waits until the Go service's log names its three loopback listeners."""
    while time.time() < deadline:
        endpoints = compare.go_listeners(log.read_text(errors="replace"), False)
        if endpoints:
            return endpoints
        if not Path(f"/proc/{pid}").exists():
            raise SystemExit("the Go service exited before it opened its listeners")
        time.sleep(compare.POLL_SECONDS)
    raise SystemExit("the Go service did not open its listeners before the deadline")


def constant_cases(phase):
    """One case per constant method and input, in PHASE."""
    cases = []
    for method, inputs in sorted(CONSTANT_INPUTS.items()):
        for params in inputs:
            # web3_sha3's cases are named by the input's length in bytes.
            name = f"{method}/{(len(params[0]) - 2) // 2}-bytes" if params else method
            cases.append({"case_id": f"{phase}/constant/{name}", "phase": phase, "scenario": "constant",
                          "method": method, "params": params, "compare": True})
    return cases


def extend(workload, snapshot):
    """Adds a case for each method in EXTENSIONS beside each case of its source scenario, and the
    constant cases in each of CONSTANT_PHASES."""
    blocks, transactions = {}, {}
    for item in snapshot["blocks"]:
        number, digest, _ = verify_header(item["block"])
        block = {"number": number, "hash": digest}
        blocks[digest] = block
        for tx in item["block"]["transactions"]:
            index = tx.get("transactionIndex")
            tx_hash = normalized(tx.get("hash"), ABI_WORD)
            if tx_hash is not None and isinstance(index, str):
                transactions[tx_hash] = (block, {"hash": tx_hash, "index": hex(int(index, 16))})
    requests = workload["requests"]
    cold = [case for case in requests if case["phase"] == "cold"]
    added = []
    for case in cold:
        for method, (scenario, params) in EXTENSIONS.items():
            if case["scenario"] != scenario:
                continue
            if scenario == "block":
                block, tx = blocks[normalized(case["params"][0], ABI_WORD)], None
            else:
                block, tx = transactions[normalized(case["params"][0], ABI_WORD)]
            added.append({**case, "case_id": f"{case['case_id']}/{method}", "method": method,
                          "params": params(block, tx)})
    warm = [{**case, "case_id": case["case_id"].replace("cold/", "warm/", 1), "phase": "warm"} for case in added]
    unavailable = list(workload.get("unavailable", ()))
    unavailable += [{**entry, "method": method, "phases": ["cold", "warm"]}
                    for entry in workload.get("unavailable", ())
                    for method, (scenario, _) in EXTENSIONS.items() if entry["scenario"] == scenario]
    by_phase = {phase: [case for case in requests if case["phase"] == phase] for phase in ("warm", "head_change")}
    constants = {phase: constant_cases(phase) for phase in CONSTANT_PHASES}
    return {**workload, "unavailable": unavailable, "extended_methods": sorted(EXTENSIONS),
            "constant_methods": sorted(CONSTANT_INPUTS),
            "requests": (cold + added + constants["cold"] + by_phase["warm"] + warm + constants["warm"]
                         + by_phase["head_change"])}


# Pair notes that leave the pair to a later cohort when its cohort stopped: the stop can be why.
NOT_SENT = "not sent to both services with the same parameters"
NO_ANSWER = "a service gave no answer"


def judge(runs):
    """Classifies every pair of the sealed compare.py runs, one cohort each, in the order they
    ran, and decides the conformance run.

    A peer-availability refusal or missing reference result against a checked candidate answer
    leaves the pair unavailable. A stopped cohort can also leave a pair unsent, unanswered or
    without block evidence. The family stays pending until a later cohort can judge it."""
    counts = {method: Counter() for method in sorted(CHECKED_METHODS - report.UNPINNED_METHODS)}
    diagnostic = {method: Counter() for method in sorted(report.UNPINNED_METHODS)}
    differences, unanswered, unavailable, reasons, anchors, cohorts = [], [], [], [], [], []
    unsampled, sent, pending = {}, [], None
    for number, run in enumerate(runs, 1):
        manifest = report.load_json(run / "manifest.json")
        spawn = manifest["mode"] == "spawn"
        complete = manifest.get("status") == "complete"
        families, waiting, compared, anchor = set(), set(), 0, None
        for cohort in manifest["cohorts"]:
            path = report.cohort_path(run, cohort["directory"])
            if not (path / "workload.json").exists():
                continue
            plan = report.load_json(path / "workload.json", parse_float=Decimal)
            snapshot = report.load_json(path / "snapshot.json") if (path / "snapshot.json").exists() else None
            rows, requests, _ = report.observations(path / "rpc.jsonl")
            written = written_results(path / "rpc.jsonl")
            pins = report.BlockEvidence(cohort, plan, snapshot, rows, spawn=spawn)
            if pins.anchor is not None:
                anchor = pins.anchor[0]
                anchors.append({"cohort": number, "number": pins.anchor[0], "hash": pins.anchor[1],
                                "confirmed": pins.bound})
            if complete and not pins.bound:
                reasons.append(f"cohort {number}: the anchor block was not confirmed on both services"
                               " before and after the requests")
            for entry in plan.get("unavailable", ()):
                item = {key: entry.get(key) for key in ("scenario", "method", "reason")}
                unsampled[json.dumps(item, sort_keys=True)] = item
            for case in plan["requests"]:
                cid, method = case["case_id"], case["method"]
                families.add(family(cid))
                left, right = (requests.get((cid, role)) for role in report.ROLES)
                entry = {"cohort": number, "case_id": cid, "scenario": case["scenario"], "method": method,
                         "phase": case["phase"],
                         **{role: outcome(row) for role, row in zip(report.ROLES, (left, right))}}
                if not case.get("compare", True) or method in report.UNPINNED_METHODS:
                    answered = (report.matching_request(case, left, right)
                                and left["outcome"] == right["outcome"] == "ok")
                    same = answered and report.json_equal(left["result"], right["result"])
                    diagnostic.setdefault(method, Counter())["equal" if same else
                                                             "different" if answered else "unanswered"] += 1
                    continue
                label, note = classify(case, left, right, written, pins)
                if not complete and (label == "unpinned" or note in (NOT_SENT, NO_ANSWER)):
                    label, note = "unavailable", f"{note or 'answered alike, without block evidence'}; the cohort stopped"
                counts.setdefault(method, Counter())[label.partition(" ")[0]] += 1
                if label == "unavailable":
                    waiting.add(family(cid))
                    unavailable.append({**entry, "note": note})
                    continue
                compared += 1
                if label.startswith("different"):
                    differences.append({**entry, "group": group_of(method), "kind": label.partition(" ")[2]})
                elif label != "identical":
                    unanswered.append({**entry, "note": note})
        sent.append(families)
        cohorts.append({"cohort": number, "status": manifest.get("status"), "stop_reason": manifest.get("stop_reason"),
                        "anchor": anchor, "compared": compared,
                        "unavailable": sum(item["cohort"] == number for item in unavailable)})
        pending = waiting | (pending - families if pending is not None else set())
    for item in unavailable:
        later = [number for number, families in enumerate(sent, 1)
                 if number > item["cohort"] and family(item["case_id"]) in families]
        item["sent_again_in"] = later[0] if later else None
    if not any(cohort["status"] == "complete" for cohort in cohorts):
        last = cohorts[-1]["stop_reason"] if cohorts else "no cohort ran"
        reasons.append(f"no cohort completed: {last}")
    uncovered = [method for method, tally in counts.items() if not tally["identical"]]
    for group in GROUPS:
        count = sum(item["group"] == group for item in differences)
        if count:
            reasons.append(f"{group} pairs that differ: {count}")
    if uncovered:
        reasons.append(f"no identical pair for {', '.join(uncovered)}")
    keys = ("identical", "different", "unpinned", "unanswered", "unavailable")
    totals = {group: Counter() for group in GROUPS}
    for method, tally in counts.items():
        totals[group_of(method)].update(tally)
    return {
        "schema": SCHEMA, "status": "fail" if reasons else "pass", "reasons": reasons, "anchors": anchors,
        "cohorts": cohorts,
        "pairs": {key: totals["block-pinned"][key] for key in keys},
        "constant_pairs": {key: totals["constant"][key]
                           for key in ("identical", "different", "unanswered", "unavailable")},
        "methods": [{"method": method, "group": group_of(method), **{key: tally[key] for key in keys}}
                    for method, tally in counts.items()],
        "diagnostic": [{"method": method, **{key: tally[key] for key in ("equal", "different", "unanswered")}}
                       for method, tally in diagnostic.items()],
        "differences": differences, "unanswered": unanswered, "unavailable": unavailable,
        "pending": sorted(pending or ()), "unsampled": list(unsampled.values()), "uncovered": uncovered,
        "not_checked": NOT_CHECKED,
    }


# Compared pairs are block-pinned, or constant when the answer depends on no block.
GROUPS = ("block-pinned", "constant")


def group_of(method):
    return "constant" if method in report.CONSTANT_METHODS else "block-pinned"


def availability(row):
    """The class of ROW's peer-availability refusal (AVAILABILITY_REFUSALS), or None."""
    error = row.get("error") if row is not None and row["outcome"] == "rpc_error" else None
    if not isinstance(error, dict) or type(error.get("code")) is not int or error["code"] != AVAILABILITY_CODE:
        return None
    return AVAILABILITY_REFUSALS.get(error.get("message"))


def classify(case, left, right, written, pins):
    """One pair's label (identical, different KIND, unpinned, unanswered or unavailable) and a note."""
    if not report.matching_request(case, left, right):
        return "unanswered", NOT_SENT
    reference_failure = {"rpc_error": "RPC error", "http_error": "HTTP error"}.get(left["outcome"])
    if left["outcome"] == "ok" and left["result"] is None:
        reference_failure = "null"
    if (reference_failure
            and right["outcome"] == "ok" and right["result"] is not None
            and case["method"] not in report.CONSTANT_METHODS
            # Check the candidate against the same anchor and snapshot used
            # for pair evidence. The missing reference supplies no payload.
            and pins.same_block(case, right, right) is not None):
        return "unavailable", f"reference unavailable ({reference_failure})"
    refusals = [f"{name} refused for peer availability ({availability(row)}: {row['error']['message']})"
                for name, row in (("Go", left), ("Rust", right)) if availability(row)]
    if refusals:
        return "unavailable", "; ".join(refusals)
    cid = case["case_id"]
    upstream, candidate = written[cid, "upstream"], written[cid, "candidate"]
    if left["outcome"] == right["outcome"] == "ok":
        if not report.json_equal(left["result"], right["result"]):
            return "different value", None
        if canonical(upstream["result"]) != canonical(candidate["result"]):
            return "different number spelling", None
        if pins.same_block(case, left, right) is None:
            return "unpinned", "both answered alike, without block evidence"
        return "identical", None
    if left["outcome"] == right["outcome"] == "rpc_error":
        # Two refusals are not an answer to compare, but two reverts carry the call's revert data.
        if left["error_class"] == right["error_class"] == "execution_reverted":
            data = [canonical(row["error"].get("data")) if isinstance(row["error"], dict) else None
                    for row in (upstream, candidate)]
            if data[0] != data[1]:
                return "different revert data", None
            return "unanswered", "both reverted with the same revert data"
        return "unanswered", "both refused"
    if "ok" in (left["outcome"], right["outcome"]) and "rpc_error" in (left["outcome"], right["outcome"]):
        # The paired driver counts an answer against a refusal as a difference.
        return "different outcome", None
    return "unanswered", NO_ANSWER


def outcome(row):
    if row is None:
        return "not sent"
    if row["outcome"] == "rpc_error":
        return f"rpc_error {row['error_class']}"
    return row["outcome"]


def summary_lines(verdict):
    anchor = ", ".join(f"block {item['number']:,}" for item in verdict["anchors"]) or "no anchor block"
    pairs, constants = verdict["pairs"], verdict["constant_pairs"]
    yield (f"{verdict['status'].upper()} {pairs['identical']} block-pinned pairs identical and "
           f"{pairs['different']} different, at {anchor}; {constants['identical']} constant pairs identical and "
           f"{constants['different']} different; {pairs['unpinned']} answered without block evidence, "
           f"{pairs['unanswered'] + constants['unanswered']} unanswered, "
           f"{pairs['unavailable'] + constants['unavailable']} left to a later cohort")
    for item in verdict["cohorts"]:
        state = item["status"] if item["status"] == "complete" else f"{item['status']} ({item['stop_reason']})"
        at = f" at block {item['anchor']:,}" if item["anchor"] is not None else ""
        yield (f"NOTE cohort {item['cohort']}{at}: {state}; {item['compared']} pairs judged, "
               f"{item['unavailable']} left to a later cohort")
    for item in verdict["methods"]:
        if item["group"] == "constant":
            yield (f"NOTE {item['method']} (constant): {item['identical']} identical, "
                   f"{item['different']} different, {item['unanswered']} unanswered, "
                   f"{item['unavailable']} left to a later cohort")
        else:
            yield (f"NOTE {item['method']}: {item['identical']} identical, {item['different']} different, "
                   f"{item['unpinned']} without block evidence, {item['unanswered']} unanswered, "
                   f"{item['unavailable']} left to a later cohort")
    for item in verdict["diagnostic"]:
        yield (f"NOTE {item['method']} (no block pin, diagnostic only): {item['equal']} equal, "
               f"{item['different']} different, {item['unanswered']} unanswered")
    for item in verdict["differences"]:
        outcomes = f": Go {item['upstream']}, Rust {item['candidate']}" if item["kind"] == "outcome" else ""
        group = "constant, " if item["group"] == "constant" else ""
        yield f"DIFFERENT {item['method']} {item['case_id']} ({group}{item['kind']}){outcomes}"
    for item in verdict["unanswered"]:
        yield (f"NOTE not compared {item['method']} {item['case_id']}: Go {item['upstream']}, "
               f"Rust {item['candidate']}; {item['note']}")
    for item in verdict["unavailable"]:
        again = (f"sent again in cohort {item['sent_again_in']}" if item["sent_again_in"]
                 else "not sent again before the deadline")
        yield (f"NOTE left to a later cohort {item['method']} {item['case_id']} (cohort {item['cohort']}): "
               f"{item['note']}; {again}")
    for item in verdict["unsampled"]:
        yield f"NOTE not sampled: {item['scenario']} {item['method']} ({item['reason']})"
    for reason in verdict["reasons"]:
        yield f"FAIL {reason}"


def tool(command, deadline):
    """Runs one tool to completion, or stops it at the deadline, and returns its exit status."""
    # Standard output carries the verdict lines only.
    process = subprocess.Popen([sys.executable, "-B", *map(str, command)], stdout=sys.stderr)
    try:
        return process.wait(timeout=max(0, deadline - time.time()))
    except subprocess.TimeoutExpired:
        # compare.py stops its driver and seals its manifest on SIGTERM.
        process.terminate()
        process.wait()
        print(f"{Path(command[0]).name} did not finish before the deadline", file=sys.stderr)
        return process.returncode or 1


def sample(args, snapshot, frozen):
    """Samples and freezes a workload at the current head; True when both tools succeeded."""
    return not any(tool(command, args.deadline) for command in (
        [HERE / "freeze_workload.py", "sample", "--rpc", args.upstream, "--seed", SEED,
         "--replicates", REPLICATES, "--timeout-ms", compare.RPC_TIMEOUT_MS, "--pace-ms", compare.PACE_MS,
         "--retry-transient-read", "--out", snapshot],
        [HERE / "freeze_workload.py", "freeze", "--snapshot", snapshot, "--out", frozen],
    ))


def run(args):
    """Sends cohorts until every family has been judged in one, or no further cohort fits before
    the deadline, then judges them all."""
    args.out.mkdir()
    runs, pending, complete, sizes = [], None, False, {}
    urls = (args.upstream_ready, args.candidate_ready)
    while pending is None or pending or not complete:
        # A cohort sends the pending families again, or every case when none is pending. The
        # caller reserved the first cohort's time (`reserve`), and compare.py waits for readiness
        # within it; a later cohort starts only once both services are ready in time for it to
        # finish before the deadline.
        resend = pending or None
        size = tuple(map(sum, zip(*(sizes[name] for name in resend)))) if resend else full_cohort()
        budget = sampling_seconds() + driving_seconds(*size)
        if runs and not ready(urls, args.deadline - budget):
            print(f"no further cohort: the services were not both ready {math.ceil(budget)} s before the deadline",
                  file=sys.stderr)
            break
        cohort = args.out / f"cohort-{len(runs) + 1}"
        inputs = cohort / "inputs"
        inputs.mkdir(parents=True)
        snapshot, frozen, extended = (inputs / name for name in ("snapshot.json", "workload.json", "extended.json"))
        if not sample(args, snapshot, frozen):
            if not runs:
                raise SystemExit("sampling the workload failed")
            print("no further cohort: sampling the workload failed", file=sys.stderr)
            break
        workload = extend(json.loads(frozen.read_text()), json.loads(snapshot.read_text()))
        sizes.update(family_sizes(workload["requests"]))
        if resend:
            workload["requests"] = [case for case in workload["requests"] if family(case["case_id"]) in resend]
            if not workload["requests"]:
                print("no further cohort: no pending case was sampled at the new anchor", file=sys.stderr)
                break
        extended.write_text(json.dumps(workload, sort_keys=True, indent=2) + "\n")
        comparison = cohort / "comparison"
        cpus = ",".join(map(str, sorted(os.sched_getaffinity(0))))
        # No speed is reported, so the driver may use every CPU. The services keep their own disk
        # limits (Go's --disk.limit, LitePulse's --disk.limit, lighthouse's database budget), and a
        # service that stops serving fails compare.py's readiness check, so its free-space stop is
        # off. compare.py may wait for readiness until this cohort's own time is left.
        startup = max(1, int(args.deadline - driving_seconds(*cohort_size(workload["requests"])) - time.time()))
        tool([HERE / "compare.py", "attach", "--driver", args.driver, "--out", comparison, "--driver-cpus", cpus,
              "--startup-seconds", startup, "--min-free-bytes", 0,
              "--upstream", args.upstream, "--candidate", args.candidate, "--upstream-ready", args.upstream_ready,
              "--candidate-ready", args.candidate_ready, "--workload", extended], args.deadline)
        if not (comparison / "manifest.json").exists():
            raise SystemExit("compare.py stopped before it wrote its manifest")
        # compare.py attach copies the frozen workload only; the snapshot gives the history pairs
        # their block evidence, and its digest is the one the workload names.
        for item in json.loads((comparison / "manifest.json").read_text())["cohorts"]:
            if (comparison / item["directory"]).is_dir():
                shutil.copyfile(snapshot, comparison / item["directory"] / "snapshot.json")
        report.write_report([comparison], comparison)
        runs.append(comparison)
        verdict = judge(runs)
        pending, complete = set(verdict["pending"]), any(item["status"] == "complete" for item in verdict["cohorts"])
    verdict = judge(runs)
    (args.out / "verdict.json").write_text(json.dumps(verdict, indent=2, sort_keys=True) + "\n")
    for line in summary_lines(verdict):
        print(line)
    return 0 if verdict["status"] == "pass" else 1


def sample_status(candidate, output):
    """Save one final LitePulse status response with machine identities redacted."""
    http = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with http.open(candidate + "/api/status", timeout=STATUS_SECONDS) as response:
            sample = json.load(response)
        if not isinstance(sample, dict):
            raise ValueError("expected a status object")
        output.write_text(sanitize(json.dumps(sample, indent=2, sort_keys=True)) + "\n")
    except (OSError, ValueError):
        # Request and decoding errors can include private endpoints or response text.
        raise SystemExit("could not save the final LitePulse status sample") from None


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    modes = cli.add_subparsers(dest="mode", required=True)
    start = modes.add_parser("run")
    for name in ("upstream", "upstream-ready", "candidate", "candidate-ready"):
        start.add_argument(f"--{name}", type=compare.url, required=True)
    start.add_argument("--driver", type=Path, required=True)
    start.add_argument("--out", type=Path, required=True)
    start.add_argument("--deadline", type=float, required=True, help="seconds since the epoch")
    status = modes.add_parser("status")
    status.add_argument("--candidate", type=compare.url, required=True)
    status.add_argument("--out", type=Path, required=True)
    modes.add_parser("reserve")
    listeners = modes.add_parser("go-listeners")
    listeners.add_argument("--log", type=Path, required=True)
    listeners.add_argument("--pid", type=int, required=True)
    listeners.add_argument("--deadline", type=float, required=True)
    grow = modes.add_parser("extend")
    grow.add_argument("--snapshot", type=Path, required=True)
    grow.add_argument("--workload", type=Path, required=True)
    grow.add_argument("--out", type=Path, required=True)
    decide = modes.add_parser("verdict")
    decide.add_argument("run", type=Path, nargs="+", help="each cohort's compare.py run, in the order they ran")
    decide.add_argument("--out", type=Path)
    args = cli.parse_args(argv)
    if args.mode == "run":
        args.driver = args.driver.resolve(strict=True)
        args.out = args.out.resolve()
        return run(args)
    if args.mode == "status":
        sample_status(args.candidate, args.out)
    elif args.mode == "reserve":
        print(reserve_seconds())
    elif args.mode == "go-listeners":
        print(json.dumps(go_listeners(args.log, args.pid, args.deadline), sort_keys=True))
    elif args.mode == "extend":
        workload = extend(json.loads(args.workload.read_text()), json.loads(args.snapshot.read_text()))
        with args.out.open("x") as stream:
            stream.write(json.dumps(workload, sort_keys=True, indent=2) + "\n")
    else:
        verdict = judge(args.run)
        if args.out:
            args.out.write_text(json.dumps(verdict, indent=2, sort_keys=True) + "\n")
        for line in summary_lines(verdict):
            print(line)
        return 0 if verdict["status"] == "pass" else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
