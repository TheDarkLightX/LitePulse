#!/usr/bin/env python3
"""Report a sealed LitePulse comparison from its frozen plans and raw rows."""

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from decimal import Decimal, DecimalException
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys

import analyze
from compare_stats import MIN_INTERVAL_PAIRS, distributions, intervals
from freeze_workload import ABI_WORD, FEE_HISTORY_BLOCKS, normalized


RUN_SCHEMA = "litepulse-compare-v1"
SUMMARY_SCHEMA = "litepulse-compare-summary-v1"
ROLES = ("upstream", "candidate")
STATUSES = ("equal", "different", "unavailable", "skipped")
KEY_FIELDS = ("endpoint", "phase", "scenario", "method")
TRACE_NAME = "upstream.trace.jsonl"
REPORT_NAMES = ("summary.json", "RESULTS.md")
NS_PER_MS = 1_000_000  # SI conversion.
HEAD_METHOD = "eth_getBlockByNumber"
UNPINNED_METHODS = {"eth_gasPrice", "eth_maxPriorityFeePerGas"}
# Methods whose answer depends on no block: the chain's identity, the Keccak-256 hash of the
# parameter, and the fixed answers of a node that holds no keys and does not mine. Their pairs
# need no block evidence; their basis is "constant".
CONSTANT_METHODS = {"eth_chainId", "net_version", "web3_sha3", "eth_accounts", "eth_mining", "eth_hashrate"}
# Block methods outside the paired workload, which conformance.py adds to it: those that
# select a block by number, by hash, and those that answer with a transaction.
HISTORY_NUMBER_METHODS = {"eth_getBlockTransactionCountByNumber", "eth_getUncleCountByBlockNumber"}
HISTORY_HASH_METHODS = {"eth_getBlockTransactionCountByHash", "eth_getUncleCountByBlockHash",
                        "eth_getBlockReceipts"}
TRANSACTION_METHODS = {"eth_getTransactionByHash", "eth_getTransactionByBlockHashAndIndex",
                       "eth_getTransactionByBlockNumberAndIndex"}
# Zero-based block selector positions in the wallet JSON-RPC methods.
STATE_BLOCK_PARAM = {method: 1 for method in analyze.STATE_METHODS} | {"eth_getStorageAt": 2}
RESOURCE_FIELDS = {
    "rss_rollup_bytes": "RSS from smaps_rollup (B)",
    "rss_status_bytes": "RSS from status (B)",
    "rss_high_water_bytes": "RSS high-water mark (B)",
    "threads": "Threads",
    "cpu_seconds": "Process CPU (s)",
    "allocated_bytes": "Allocated data (B)",
    "binary_bytes": "Binary size (B)",
}


def json_equal(left, right):
    """Compare decoded JSON with exact decimals, keeping booleans distinct."""
    if type(left) in (int, Decimal) and type(right) in (int, Decimal):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(json_equal(value, right[key]) for key, value in left.items())
    if isinstance(left, list):
        return len(left) == len(right) and all(map(json_equal, left, right))
    return left == right


def read_rows(path):
    """Keep the complete prefix and identify a torn final line."""
    if not path.exists():
        return [], False
    rows = []
    with path.open("rb") as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line, parse_float=Decimal))
            except (json.JSONDecodeError, UnicodeDecodeError):
                if line.endswith(b"\n"):
                    raise
                return rows, True
    return rows, False


def block_hash(value):
    if isinstance(value, str) and len(value) == len("0x") + 2 * ABI_WORD:
        return normalized(value, ABI_WORD)
    return None


def block_number(value):
    if not isinstance(value, str) or not value.startswith("0x"):
        return None
    try:
        number = int(value[2:], 16)
    except ValueError:
        return None
    return number if hex(number) == value.lower() else None


def block_identity(value, *, number="number", digest="hash"):
    if not isinstance(value, dict):
        return None
    height, hash_ = block_number(value.get(number)), block_hash(value.get(digest))
    return (height, hash_) if height is not None and hash_ is not None else None


def preflight_ok(anchor, rows):
    expected = block_identity(anchor)
    if expected is None:
        return False
    controls = [row for row in rows if row["row_type"] == "preflight" and row["endpoint"] in ROLES]
    return (sorted(row["endpoint"] for row in controls) == sorted(ROLES)
            and all(row["outcome"] == "ok" and row["method"] == HEAD_METHOD
                    and json_equal(row["params"], [anchor["number"], False])
                    and block_identity(row.get("result")) == expected for row in controls))


class BlockEvidence:
    """Frozen anchor controls and optional snapshot index for history queries."""

    def __init__(self, cohort, plan, snapshot, rows, *, spawn):
        self.spawn = spawn
        anchor = plan.get("head_anchor")
        self.anchor = block_identity(anchor)
        self.bound = (cohort.get("anchor_before") is True and cohort.get("anchor_after") is True
                      and preflight_ok(anchor, rows))
        self.blocks = {}
        self.transactions = {}
        self.snapshot = snapshot is not None
        if snapshot is None:
            return
        if block_identity(snapshot["head_anchor"]) != self.anchor or self.anchor is None:
            raise ValueError("snapshot anchor does not match workload")
        expected = self.anchor
        for item in snapshot["blocks"]:
            block = item["block"]
            identity = block_identity(block)
            if identity != expected or identity is None:
                raise ValueError("snapshot block does not link to workload anchor")
            number, digest = identity
            self.blocks[number] = digest
            self.transactions.update((tx["hash"], identity) for tx in block["transactions"])
            expected = number - 1, block_hash(block.get("parentHash"))

    def same_block(self, case, left, right):
        """Qualify a successful pair and return the basis when block-bound."""
        method, params = case["method"], left["params"]
        if method in CONSTANT_METHODS:
            return "constant"
        if method in STATE_BLOCK_PARAM:
            index = STATE_BLOCK_PARAM[method]
            if index >= len(params):
                return None
            selector = params[index]
            if isinstance(selector, dict):
                digest = block_hash(selector.get("blockHash"))
                if selector.get("requireCanonical") is not True or digest is None:
                    return None
                number = None
                basis = "canonical_block_hash"
            elif self.bound and case["phase"] != "head_change" and block_number(selector) == self.anchor[0]:
                number, digest = self.anchor
                basis = "frozen_anchor"
            else:
                return None
            for row in (left, right):
                pin = row.get("state_pin")
                if pin is None:
                    if self.spawn and row["endpoint"] == "candidate":
                        return None
                    continue
                if (block_hash(pin.get("hash")) != digest or type(pin.get("number")) is not int
                        or pin["number"] < 0 or (number is not None and pin["number"] != number)):
                    return None
            return basis

        a, b = left["result"], right["result"]
        first = params[0] if params else None
        second = params[1] if len(params) > 1 else None
        if method in {"eth_getBlockByHash", HEAD_METHOD}:
            identities = [block_identity(result) for result in (a, b)]
            identity = identities[0]
            if identity is None or identity != identities[1]:
                return None
            number, digest = identity
            if method == "eth_getBlockByHash" and block_hash(first) == digest:
                if not self.snapshot or self.blocks.get(number) == digest:
                    return "history_hash"
            if method == HEAD_METHOD and self.bound and identity == self.anchor and block_number(first) == number:
                return "frozen_anchor"
            if (method == HEAD_METHOD and self.bound and block_number(first) == number
                    and self.blocks.get(number) == digest):
                return "frozen_history_number"
        elif method == "eth_getTransactionReceipt":
            identities = [block_identity(result, number="blockNumber", digest="blockHash") for result in (a, b)]
            if (identities[0] is not None and identities[0] == identities[1] and block_hash(first) is not None
                    and all(result.get("transactionHash") == first for result in (a, b))
                    and (not self.snapshot or self.transactions.get(first) == identities[0])):
                return "receipt_block"
        elif method == "eth_getLogs" and isinstance(first, dict):
            digest = block_hash(first.get("blockHash"))
            identities = [[block_identity(item, number="blockNumber", digest="blockHash") for item in result]
                          for result in (a, b) if isinstance(result, list)]
            if digest is not None and len(identities) == len(ROLES):
                observed = {identity for source in identities for identity in source}
                if (None not in observed and len(observed) == 1
                        and all(value == digest and (not self.snapshot or self.blocks.get(number) == value)
                                for number, value in observed)):
                    return "log_block"
        elif method == "eth_feeHistory" and first == FEE_HISTORY_BLOCKS and self.bound:
            number = block_number(second)
            if (number is not None and (number == self.anchor[0] or number in self.blocks)
                    and all(isinstance(result, dict) and block_number(result.get("oldestBlock")) == number
                            for result in (a, b))):
                return "frozen_fee_history"
        return self.more_block_evidence(method, first, second, a, b)

    def more_block_evidence(self, method, first, second, a, b):
        """The rules for the block methods that conformance.py adds to a workload."""
        if method in HISTORY_NUMBER_METHODS:
            # A number names the same block on both services when both confirmed the anchor
            # before and after, and the snapshot links that block to the anchor.
            number = block_number(first)
            if self.bound and number is not None and number in self.blocks:
                return "frozen_history_number"
        elif method in HISTORY_HASH_METHODS:
            digest = block_hash(first)
            if digest is None or (self.snapshot and digest not in self.blocks.values()):
                return None
            if method != "eth_getBlockReceipts":
                return "history_hash"
            # Every receipt names the requested block. A block without transactions has none.
            names = [block_identity(item, number="blockNumber", digest="blockHash")
                     for result in (a, b) if isinstance(result, list) for item in result]
            if (isinstance(a, list) and isinstance(b, list) and len(set(names)) <= 1
                    and all(name is not None and name[1] == digest
                            and (not self.snapshot or self.blocks.get(name[0]) == digest) for name in names)):
                return "receipt_block"
        elif method in TRANSACTION_METHODS:
            identities = [block_identity(result, number="blockNumber", digest="blockHash") for result in (a, b)]
            identity = identities[0]
            if identity is None or identity != identities[1]:
                return None
            number, digest = identity
            if method == "eth_getTransactionByHash":
                named = (block_hash(first) is not None and all(result.get("hash") == first for result in (a, b))
                         and (not self.snapshot or self.transactions.get(first) == identity))
            else:
                # A number selects the same block on both services only with the anchor confirmed.
                selected = (block_hash(first) == digest if method.endswith("HashAndIndex")
                            else self.bound and block_number(first) == number)
                named = (selected and block_number(second) is not None
                         and all(result.get("transactionIndex") == second for result in (a, b))
                         and (not self.snapshot or self.blocks.get(number) == digest))
            if named:
                return "transaction_block"
        return None


def stratum_key(case):
    phase, scenario, method = (case[key] for key in ("phase", "scenario", "method"))
    if phase == "head_change":
        endpoint = "E4"
    elif method not in analyze.STATE_METHODS:
        endpoint = "E2"
    else:
        endpoint = "E1" if phase == "warm" else "E3"
    return endpoint, phase, scenario, method


def matching_request(case, left, right):
    if left is None or right is None:
        return False
    phase_scenario_method = stratum_key(case)[1:]
    if (not all(tuple(row.get(key) for key in ("phase", "scenario", "method")) == phase_scenario_method
                and row.get("compare") is case.get("compare", True) for row in (left, right))
            or left["params_sha256"] != right["params_sha256"] or not json_equal(left["params"], right["params"])):
        return False
    params = case["params"]
    actual = left["params"]
    if case["phase"] == "head_change":
        index = case["head_param"]
        return (len(params) == len(actual) and index == STATE_BLOCK_PARAM.get(case["method"])
                and json_equal(params[:index] + params[index + 1:], actual[:index] + actual[index + 1:]))
    return json_equal(params, actual)


def latency(row):
    if row is None or row.get("rpc_id") is None:
        return None
    start, end = row["start_ns"], row["end_ns"]
    if type(start) is not int or type(end) is not int or start < 0 or end < start:
        raise ValueError("invalid dispatch timestamps")
    return end - start


def conformance(case, left, right, matched):
    if not matched:
        return "unavailable", False
    driver = [row["comparison"][other] for row, other in ((left, "candidate"), (right, "upstream"))
              if other in row["comparison"]]
    successes = left["outcome"] == right["outcome"] == "ok"
    unequal = successes and not json_equal(left["result"], right["result"])
    if not case.get("compare", True) or case["method"] in UNPINNED_METHODS:
        return "skipped", unequal
    if unequal or driver == ["different"]:
        return "different", False
    if driver == ["equal"]:
        return "equal", False
    if driver == ["skipped"]:
        return "skipped", False
    return "unavailable", False


def upstream_trace(row, traces):
    if row is None or row.get("rpc_id") is None:
        return "unobserved", None, None
    trace = traces.get(row["rpc_id"])
    if trace is None:
        return "missing_or_ambiguous", None, None
    if trace["method"] != row["method"] or trace["params_sha256"] != row["params_sha256"]:
        return "identity_mismatch", None, None
    if trace["scope"] != "http":
        return "scope_mismatch", None, None
    metrics = analyze.partition(trace)
    status = "partial_at_response" if metrics["unfinished_peer_attempts"] else "observed"
    return status, metrics, trace


@dataclass
class Arm:
    outcomes: Counter = field(default_factory=Counter)
    error_classes: Counter = field(default_factory=Counter)
    trace_coverage: Counter = field(default_factory=Counter)
    latencies: dict = field(default_factory=lambda: defaultdict(list))
    traces: dict = field(default_factory=lambda: defaultdict(list))
    attempts: dict = field(default_factory=lambda: defaultdict(list))
    work: dict = field(default_factory=lambda: defaultdict(list))
    server_timeouts: int = 0

    def add(self, role, row, duration, traces, compared):
        outcome = "unobserved" if row is None else row["outcome"]
        self.outcomes[outcome] += 1
        if row is None:
            return
        if duration is not None:
            self.latencies[outcome].append(duration)
        if outcome == "rpc_error":
            self.error_classes[row["error_class"]] += 1
        if row.get("http_rpc_error_code") == analyze.SERVER_TIMEOUT_CODE:
            self.server_timeouts += 1
        if role == "upstream":
            status, metrics, raw = upstream_trace(row, traces)
            self.trace_coverage[status] += 1
            if metrics is not None:
                self.traces[outcome].append(metrics)
                for attempt in raw["peers"]:
                    self.attempts[attempt["kind"], attempt["outcome"], attempt["hedge"]].append(attempt)
            peer_work = ({"round_trips": metrics["peer_round_trips"], "messages_sent": metrics["peer_sends"],
                          "payload_sent": metrics["sent_bytes"], "payload_received": metrics["received_bytes"]}
                         if status == "observed" else None)
        else:
            peer_work = row.get("peer_work")
            self.trace_coverage["response_counters" if peer_work is not None else "missing"] += 1
            if peer_work is not None:
                peer_work = {**peer_work, "round_trips": peer_work["exchanges"]}
        if compared and peer_work is not None:
            for key, value in peer_work.items():
                self.work[key].append(value)

    def summary(self):
        return {
            "scheduled": sum(self.outcomes.values()),
            "started": sum(map(len, self.latencies.values())),
            "outcomes": self.outcomes,
            "rpc_error_classes": self.error_classes,
            "right_censored": (sum(self.outcomes[o] for o in ("timeout", "stopped", "unobserved"))
                               + self.error_classes[analyze.SERVER_TIMEOUT] + self.server_timeouts),
            "trace_coverage": self.trace_coverage,
            "latency_ns_by_outcome": {key: distributions(values) for key, values in self.latencies.items()},
            "trace_by_outcome": {key: analyze.trace_quality(values) for key, values in self.traces.items()},
            "peer_attempts": [
                {"kind": kind, "outcome": outcome, "hedge": hedge,
                 "latency_ns": distributions(row["end_ns"] - row["start_ns"] for row in rows),
                 "sent_bytes": distributions(row["sent_bytes"] for row in rows),
                 "received_bytes": distributions(row["received_bytes"] for row in rows)}
                for (kind, outcome, hedge), rows in sorted(self.attempts.items())
            ],
        }

    def work_summary(self):
        return {key: {**distributions(values), "total": sum(values), "histogram": analyze.histogram(values)}
                for key, values in self.work.items()}


@dataclass
class Stratum:
    conformance: Counter = field(default_factory=lambda: Counter(dict.fromkeys(STATUSES, 0)))
    eligible: int = 0
    unsampled: int = 0
    pins: Counter = field(default_factory=Counter)
    pairs: list = field(default_factory=list)
    arms: dict = field(default_factory=lambda: {role: Arm() for role in ROLES})

    def add_unsampled(self, count):
        self.unsampled += count
        self.conformance["unavailable"] += count
        for arm in self.arms.values():
            arm.outcomes["unsampled"] += count

    def add(self, case, left, right, pins, traces):
        durations = tuple(latency(row) for row in (left, right))
        matched = matching_request(case, left, right)
        status, diagnostic_difference = conformance(case, left, right, matched)
        self.conformance[status] += 1
        basis = None
        if (matched and case.get("compare", True) and all(duration and duration > 0 for duration in durations)
                and left["outcome"] == right["outcome"] == "ok"):
            basis = pins.same_block(case, left, right)
        eligible = basis is not None
        if eligible:
            self.eligible += 1
            self.pins[basis] += 1
        compared = eligible and status == "equal"
        if compared:
            self.pairs.append(durations)
        for role, row, duration in zip(ROLES, (left, right), durations, strict=True):
            self.arms[role].add(role, row, duration, traces, compared)
        return status, diagnostic_difference

    def summary(self, key, suppression, registered_target):
        go, rust = map(list, zip(*self.pairs)) if self.pairs else ([], [])
        log_go, log_rust = [math.log(value) for value in go], [math.log(value) for value in rust]
        log_ratios = [u - c for u, c in zip(log_go, log_rust, strict=True)]
        precision = {name: analyze.precision(logs) for name, logs in
                     (("upstream", log_go), ("candidate", log_rust), ("paired", log_ratios))}
        targets = [entry["target"] for entry in precision.values() if entry["target"] is not None]
        correlation = (statistics.correlation(log_go, log_rust)
                       if len(go) > 1 and statistics.stdev(log_go) and statistics.stdev(log_rust) else None)
        return {
            **dict(zip(KEY_FIELDS, key, strict=True)),
            "scheduled": sum(self.conformance.values()),
            "eligible": self.eligible,
            "compared": len(self.pairs),
            "unsampled": self.unsampled,
            "conformance": self.conformance,
            "block_evidence": self.pins,
            "upstream_latency_ns": distributions(go),
            "candidate_latency_ns": distributions(rust),
            **intervals(self.pairs, key, traced=suppression is not None),
            "sample_size": precision,
            "tail_floor": analyze.TAIL_FLOOR,
            "registered_target": registered_target,
            "full_run_target": max(targets, default=None),
            "paired_log_pearson": correlation,
            **{f"{role}_work": arm.work_summary() for role, arm in self.arms.items()},
            "arms": {role: arm.summary() for role, arm in self.arms.items()},
        }


def load_json(path, *, parse_float=float):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream, parse_float=parse_float)


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def cohort_path(root, directory):
    relative = Path(directory)
    path = (root / relative).resolve()
    if relative.is_absolute() or ".." in relative.parts or not path.is_relative_to(root.resolve()):
        raise ValueError("cohort directory must be relative to its run")
    return path


def observations(path):
    rows, torn = read_rows(path)
    request_rows = {}
    for row in rows:
        if row["row_type"] == "request" and row["endpoint"] in ROLES:
            key = row["case_id"], row["endpoint"]
            if key in request_rows:
                raise ValueError("duplicate request observation")
            request_rows[key] = row
    return rows, request_rows, torn


def add_unsampled(groups, entries):
    for entry in entries:
        count = entry.get("count", 1)
        if type(count) is not int or count <= 0:
            raise ValueError("invalid unsampled count")
        for phase in entry["phases"]:
            groups[stratum_key({**entry, "phase": phase})].add_unsampled(count)


def collect_run(root, manifest, groups, run_number):
    trace_path = root / TRACE_NAME
    torn_trace = Counter()
    traces = analyze.trace_index(trace_path, torn_trace)
    trace_provenance = ({"sha256": file_hash(trace_path), "torn_final_record": bool(torn_trace)}
                        if trace_path.exists() else None)
    differences = []
    cohorts = []
    directories = set()
    for cohort in manifest["cohorts"]:
        path = cohort_path(root, cohort["directory"])
        if path in directories:
            raise ValueError("duplicate cohort directory")
        directories.add(path)
        cohort_summary = {key: cohort.get(key) for key in ("directory", "status", "anchor_before", "anchor_after")}
        cohorts.append(cohort_summary)
        plan_path = path / "workload.json"
        if not plan_path.exists():
            if cohort["status"] == "complete" or (path / "rpc.jsonl").exists():
                raise ValueError("missing workload for an observed cohort")
            add_unsampled(groups, cohort.get("planned", ()))
            continue
        plan = load_json(plan_path, parse_float=Decimal)
        if plan["version"] != 1:
            raise ValueError("unsupported workload version")
        workload_hash = file_hash(plan_path)
        cohort_summary["workload_sha256"] = workload_hash
        if cohort.get("workload_sha256", workload_hash) != workload_hash:
            raise ValueError("workload does not match manifest digest")
        snapshot_path = path / "snapshot.json"
        snapshot = None
        if snapshot_path.exists():
            cohort_summary["snapshot_sha256"] = file_hash(snapshot_path)
            if plan.get("snapshot_sha256") != cohort_summary["snapshot_sha256"]:
                raise ValueError("snapshot does not match workload digest")
            snapshot = load_json(snapshot_path)
        if "snapshot_sha256" in cohort and cohort["snapshot_sha256"] != cohort_summary.get("snapshot_sha256"):
            raise ValueError("snapshot does not match manifest digest")
        raw_path = path / "rpc.jsonl"
        rows, requests, torn = observations(raw_path)
        if raw_path.exists():
            cohort_summary["rpc_sha256"] = file_hash(raw_path)
        cohort_summary["torn_final_driver_record"] = torn
        cohort_summary["controls"] = [
            {"row_type": kind, "role": role, "outcome": outcome, "n": n}
            for (kind, role, outcome), n in sorted(Counter(
                (r["row_type"], r["endpoint"], r["outcome"]) for r in rows if r["row_type"] != "request"
            ).items())
        ]
        pins = BlockEvidence(cohort, plan, snapshot, rows, spawn=manifest["mode"] == "spawn")
        add_unsampled(groups, plan.get("unavailable", ()))
        seen = set()
        for case in plan["requests"]:
            cid = case["case_id"]
            if cid in seen:
                raise ValueError("duplicate scheduled case")
            seen.add(cid)
            left, right = (requests.pop((cid, role), None) for role in ROLES)
            key = stratum_key(case)
            status, diagnostic = groups[key].add(case, left, right, pins, traces)
            if status == "different" or diagnostic:
                differences.append({
                    **dict(zip(KEY_FIELDS, key, strict=True)),
                    "run": run_number, "cohort": cohort["directory"], "case_id": cid, "diagnostic": diagnostic,
                    **{role: {"rpc_id": row.get("rpc_id"), "outcome": row["outcome"]}
                       for role, row in zip(ROLES, (left, right), strict=True)},
                })
        if requests:
            raise ValueError("RPC rows name requests outside the frozen workload")
    return cohorts, differences, trace_provenance


def speed_suppression(manifests):
    if any(manifest["traced"] for manifest in manifests):
        return "A traced run is present. Speed ratios and intervals are suppressed."
    if len(manifests) == 1:
        return None
    if any(manifest["mode"] != "spawn" for manifest in manifests):
        return "Attached endpoints have unverified service profiles across runs. Pooled speed ratios are suppressed."
    fields = ("machine", "binaries", "profile")
    if any(not all(manifest.get(key) for key in fields) for manifest in manifests):
        return "Run metadata is incomplete. Pooled speed ratios are suppressed."
    reference = tuple(manifests[0][key] for key in fields)
    if any(tuple(manifest[key] for key in fields) != reference for manifest in manifests[1:]):
        return "Machine, binaries or profile differ across runs. Pooled speed ratios are suppressed."
    return None


def summarize(directories):
    if not directories:
        raise ValueError("at least one run is required")
    inputs = []
    manifest_ids = set()
    for directory in map(Path, directories):
        path = directory / "manifest.json"
        manifest = load_json(path)
        if (manifest.get("schema") != RUN_SCHEMA or manifest.get("mode") not in {"spawn", "attach"}
                or type(manifest.get("traced")) is not bool or manifest.get("status") not in {"complete", "stopped"}):
            raise ValueError("expected a sealed comparison manifest")
        digest = file_hash(path)
        if digest in manifest_ids:
            raise ValueError("duplicate run manifest")
        manifest_ids.add(digest)
        inputs.append((digest, directory, manifest))
    inputs.sort(key=lambda entry: entry[0])
    suppression = speed_suppression([entry[2] for entry in inputs])
    groups = defaultdict(Stratum)
    differences = []
    runs = []
    resources = []
    targets = {}
    for index, (digest, directory, manifest) in enumerate(inputs, start=1):
        cohorts, diff, trace = collect_run(directory, manifest, groups, index)
        differences.extend(diff)
        runs.append({
            **{key: manifest.get(key) for key in
               ("mode", "traced", "status", "machine", "binaries", "profile", "ready_seconds", "start_gap_seconds",
                "commit", "started_utc", "sealed_utc", "stop_reason")},
            "run": index, "manifest_sha256": digest, "cohorts": cohorts, "upstream_trace": trace,
        })
        for entry in manifest.get("targets", ()):
            key = tuple(entry[field] for field in KEY_FIELDS)
            target = entry["target"]
            if type(target) is not int or target < analyze.TAIL_FLOOR:
                raise ValueError("registered target is below the registered tail floor")
            if key in targets and target != targets[key]:
                raise ValueError("conflicting registered targets")
            targets[key] = target
        for sample in analyze.read_rows(directory / "resources.jsonl"):
            resources.append({"run": index, **sample})
    conformance_total = Counter(dict.fromkeys(STATUSES, 0))
    for group in groups.values():
        conformance_total.update(group.conformance)
    return {
        "schema": SUMMARY_SCHEMA,
        "runs": runs,
        "speed_ratio_suppression": suppression,
        "strata": [group.summary(key, suppression, targets.get(key)) for key, group in sorted(groups.items())],
        "conformance": conformance_total,
        "differences": differences,
        "resources": resources,
    }


def cell(value):
    if value is None:
        return "—"
    return str(value).replace("&", "&amp;").replace("|", "&#124;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", " ").replace("\n", " ")


def table(lines, columns, rows):
    lines.extend(["", "| " + " | ".join(columns) + " |", "|" + "|".join("---" for _ in columns) + "|"])
    lines.extend("| " + " | ".join(map(cell, row)) + " |" for row in rows)


def value(number, divisor=1):
    return "—" if number is None else f"{number / divisor:,.6g}"


def latency_cell(entry):
    return " / ".join(value(entry.get(key), NS_PER_MS) for key in ("median", "p50", "p90", "p99", "max"))


def interval_cell(bounds):
    return "—" if bounds is None else "–".join(map(value, bounds))


def arm_sample(sample, role, key):
    arm = sample.get(role)
    return arm.get(key) if arm else None


def render(summary):
    lines = ["# LitePulse paired comparison v1", "",
             "Latency cells show median / nearest-rank p50 / p90 / p99 / max in ms.",
             "The sample target columns show the registered target, when supplied, and the estimate from these rows.",
             "The registered p99 tail floor applies to every stratum with a measurable speed endpoint.",
             f"Fewer than {MIN_INTERVAL_PAIRS} compared pairs means no interval."]
    if summary["speed_ratio_suppression"]:
        lines.extend(["", summary["speed_ratio_suppression"]])
    if len(summary["runs"]) > 1:
        lines.extend(["", "Runs can cover different input schedules and times. The manifest records the number of peers."])
    if not summary["strata"]:
        lines.extend(["", "There are no frozen workload rows in this run."])
    table(lines, ("Endpoint", "Phase", "Scenario", "Method", "Scheduled", "Eligible", "Compared", "Go ms", "Rust ms",
                  "Registered n", "Estimated n", "Tail floor", "Go/Rust medians [95%]", "Median pair ratio [95%]", "Verdict"),
          ([*(row[k] for k in KEY_FIELDS), *(row[k] for k in ("scheduled", "eligible", "compared")),
            latency_cell(row["upstream_latency_ns"]), latency_cell(row["candidate_latency_ns"]),
            row["registered_target"], row["full_run_target"], row["tail_floor"],
            f"{value(row['ratio_of_medians'])} [{interval_cell(row['bootstrap_95'])}]",
            f"{value(row['median_of_ratios'])} [{interval_cell(row['order_statistics_95'])}]",
            ("speed ratios suppressed" if summary["speed_ratio_suppression"]
             else f"{row['verdict']} (no interval)" if row["bootstrap_95"] is None
             else row["verdict"])]
           for row in summary["strata"]))
    lines.extend(["", "## Peer work", "",
                  "Cells give median / total / observed compared pairs. Payload bytes are uncompressed RLP."])
    work_fields = ("round_trips", "payload_sent", "payload_received")

    def work_cell(row, role, field):
        observed = row[f"{role}_work"].get(field)
        return "—" if observed is None else " / ".join(value(observed[k]) for k in ("median", "total", "n"))

    table(lines, ("Endpoint", "Phase", "Scenario", "Method", "Go trips", "Rust exchanges",
                  "Go sent B", "Rust sent B", "Go received B", "Rust received B"),
          ([*(row[k] for k in KEY_FIELDS),
            *(work_cell(row, role, field) for field in work_fields for role in ROLES)] for row in summary["strata"]))
    lines.extend(["", "## Conformance"])
    table(lines, ("Endpoint", "Phase", "Scenario", "Method", "Equal", "Different", "Unavailable", "Skipped"),
          [["All", "—", "—", "—", *(summary["conformance"][k] for k in STATUSES)],
           *([*(row[k] for k in KEY_FIELDS), *(row["conformance"][k] for k in STATUSES)] for row in summary["strata"])])
    if summary["differences"]:
        lines.extend(["", "### Differing replies", "",
                      "Diagnostic differences come from unpinned requests and are counted as skipped above."])
        table(lines, ("Run", "Cohort", "Case", "Go RPC ID", "Rust RPC ID", "Diagnostic"),
              ([row["run"], row["cohort"], row["case_id"], row["upstream"]["rpc_id"], row["candidate"]["rpc_id"],
                "yes" if row["diagnostic"] else "no"] for row in summary["differences"]))
    lines.extend(["", "## Startup and resources", "",
                  "E6 observations give first observed readiness after a fresh start. E5 needs starts with remembered peers."])
    table(lines, ("Run", "Mode", "Status", "Go ready (s)", "Rust ready (s)", "Launch gap (s)"),
          ([row["run"], row["mode"], row["status"],
            *((row["ready_seconds"] or {}).get(role) for role in ROLES), row["start_gap_seconds"]]
           for row in summary["runs"]))
    table(lines, ("Run", "Sample", "UTC", "Metric", "Go", "Rust"),
          ([sample["run"], sample["sample"], sample["utc"], label,
            *(arm_sample(sample, role, key) for role in ROLES)]
           for sample in summary["resources"] for key, label in RESOURCE_FIELDS.items()))
    lines.extend(["", "## Inputs", "",
                  "Run numbers follow the manifest SHA-256 order. See the manifests for commands, placement and machine details."])
    table(lines, ("Run", "Manifest SHA-256", "Cohort", "Cohort status", "Workload SHA-256"),
          ([row["run"], row["manifest_sha256"], cohort["directory"], cohort["status"], cohort.get("workload_sha256")]
           for row in summary["runs"] for cohort in row["cohorts"]))
    return "\n".join(lines) + "\n"


def write_report(directories, output):
    summary = summarize(directories)
    markdown = render(summary)
    output.mkdir(parents=True, exist_ok=True)
    (output / REPORT_NAMES[0]).write_text(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False) + "\n",
                                          encoding="utf-8")
    (output / REPORT_NAMES[1]).write_text(markdown, encoding="utf-8")
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", metavar="RUN", type=Path, nargs="+")
    parser.add_argument("--out", type=Path, help="report directory (defaults to the single input run)")
    args = parser.parse_args(argv)
    if args.out is None and len(args.runs) != 1:
        parser.error("--out is required for multiple runs")
    try:
        write_report(args.runs, args.out or args.runs[0])
    except (ValueError, DecimalException, OSError, KeyError, TypeError) as error:
        print(f"report: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
