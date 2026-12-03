#!/usr/bin/env python3
"""Replay LitePulse request, trace, and fixture statistics from JSONL."""
import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import statistics as stats

# The stock RPC server uses this class for the server-side time limit.
SERVER_TIMEOUT_CODE = -32002
SERVER_TIMEOUT = f"rpc_code:{SERVER_TIMEOUT_CODE}"

PERCENT = 100
QUANTILES = {"p50": 50, "p90": 90, "p99": 99}
ALPHA = .05  # One-sided tail-exposure probability and two-sided CI level.
NORMAL_95 = 1.96
RELATIVE_PRECISION = .10
TAIL_FLOOR = max(math.ceil(math.log(ALPHA) / math.log(q / PERCENT)) for q in QUANTILES.values())
STAGE_PRIORITY = ("verify", "peer_wait", "evm")
STATE_METHODS = {
    "eth_getBalance", "eth_getTransactionCount", "eth_getCode",
    "eth_getStorageAt", "eth_call", "eth_estimateGas",
}
PRIMARY = {"upstream", "candidate"}
# Trace qualification gates from the R0 registration.
CLOSURE_NS = 1_000
CLOCK_P50_NS = 10_000
CLOCK_P99_NS = 100_000
OVERHEAD_P50 = 1.15
OVERHEAD_P90 = 1.30
COLD_PEER_FRACTION = .50
COLD_VERIFY_FRACTION = .10
ROUTER_REPEATED_ROUNDS = 2
HEAD_ACQUISITION_ATTEMPTS = 1


def read_rows(path, torn=None):
    if path is None or not path.exists():
        return []
    rows = []
    with path.open("rb") as stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except (json.JSONDecodeError, UnicodeDecodeError):
                if torn is None or line.endswith(b"\n"):
                    raise
                torn[str(path)] += 1
    return rows


def quantiles(values):
    ordered = sorted(values)
    if not ordered:
        return {"n": 0}
    return {"n": len(ordered), **{
        label: ordered[(q * len(ordered) - 1) // PERCENT] for label, q in QUANTILES.items()
    }, "max": ordered[-1]}


def histogram(values):
    return dict(sorted(Counter(values).items()))


def precision(values):
    values = list(values)
    if len(values) < 2:  # Two observations identify a sample variance.
        return {"n": len(values), "tail_floor": TAIL_FLOOR, "target": None}
    sd = stats.stdev(values)
    interval_n = math.ceil((NORMAL_95 * sd / math.log1p(RELATIVE_PRECISION)) ** 2)
    return {"n": len(values), "log_sample_sd": sd, "precision_n": interval_n,
            "tail_floor": TAIL_FLOOR, "target": max(interval_n, TAIL_FLOOR)}


def partition(row):
    start, end = row["start_ns"], row["end_ns"]
    if end < start:
        raise ValueError(f"backwards trace clock on {row['rpc_id']}")
    events = defaultdict(Counter, {start: Counter(), end: Counter()})
    raw_evm = Counter()
    clipped = 0
    for span in row["spans"]:
        kind = span["kind"]
        if kind not in STAGE_PRIORITY or span["end_ns"] < span["start_ns"]:
            raise ValueError(f"invalid trace stage on {row['rpc_id']}")
        left, right = max(start, span["start_ns"]), min(end, span["end_ns"])
        if (left, right) != (span["start_ns"], span["end_ns"]):
            clipped += 1
        if right <= left:
            continue
        events[left][kind] += 1
        events[right][kind] -= 1
        if kind == "evm":
            raw_evm[span["round"]] += right - left
    active = Counter()
    stage_ns = dict.fromkeys((*STAGE_PRIORITY, "other"), 0)
    previous = start
    for now, changes in sorted(events.items()):
        occupied = next((kind for kind in STAGE_PRIORITY if active[kind] > 0), "other")
        stage_ns[occupied] += now - previous
        active.update(changes)
        previous = now
    wall = end - start
    return {
        "wall_ns": wall,
        "stage_ns": stage_ns,
        "closure_ns": abs(sum(stage_ns.values()) - wall),
        "clipped_spans": clipped,
        "rounds": len(row["rounds"]),
        "inline_fetches": sum(r["inline_fetches"] for r in row["rounds"]),
        "inline_successes": sum(r["inline_success"] for r in row["rounds"]),
        "evm_raw_per_round_ns": [raw_evm[i + 1] for i, _ in enumerate(row["rounds"])],
        "logical_peer_requests": sum(span["kind"] == "peer_wait" for span in row["spans"]),
        "peer_sends": sum(p["sent_bytes"] > 0 for p in row["peers"]),
        "peer_round_trips": sum(p["sent_bytes"] > 0 and p["received_bytes"] > 0
                                for p in row["peers"]),
        "unfinished_peer_attempts": sum(p["outcome"] == "in_flight_at_end" for p in row["peers"]),
        "peer_attempts": len(row["peers"]),
        "sent_bytes": sum(p["sent_bytes"] for p in row["peers"]),
        "received_bytes": sum(p["received_bytes"] for p in row["peers"]),
        "cache": row["cache"],
    }


def trace_index(path, torn=None):
    out = {}
    for row in read_rows(path, torn):
        rid = row["rpc_id"]
        if row["endpoint"] == "public" and isinstance(rid, str):
            # A measured driver run must generate distinct ids. IDs from
            # other callers can collide, so flag their join as ambiguous.
            out[rid] = row if rid not in out else None
    return out


def trace_quality(rows):
    return {
        "trace_wall_ns": quantiles([r["wall_ns"] for r in rows]),
        "stage_ns": {k: quantiles([r["stage_ns"][k] for r in rows])
                     for k in (*STAGE_PRIORITY, "other")},
        "max_closure_ns": max((r["closure_ns"] for r in rows), default=None),
        "clipped_spans": sum(r["clipped_spans"] for r in rows),
        **{k: histogram(r[k] for r in rows)
           for k in ("rounds", "logical_peer_requests", "peer_sends", "peer_round_trips",
                     "peer_attempts", "unfinished_peer_attempts",
                     "inline_fetches", "inline_successes")},
        **{k: quantiles([r[k] for r in rows]) for k in ("sent_bytes", "received_bytes")},
        "evm_raw_ns_by_round": {
            str(i + 1): quantiles([r["evm_raw_per_round_ns"][i] for r in rows
                                    if len(r["evm_raw_per_round_ns"]) > i])
            for i in range(max((r["rounds"] for r in rows), default=0))
        },
        "cache": {
            kind: {
                key: {"total": sum(counts), **quantiles(counts)}
                for key in ("reads", "hits")
                for counts in ([r["cache"].get(kind, {}).get(key, 0) for r in rows],)
            }
            for kind in sorted({k for r in rows for k in r["cache"]})
        },
    }


def verdict(value, predicate):
    return {"value": value, "verdict": "open" if value is None else
            ("pass" if predicate(value) else "fail")}


def fixture(args):
    pairs = read_rows(args.pairs)
    traces = trace_index(args.trace)
    seen = []
    ratios = []
    wall_deltas = []
    groups = defaultdict(list)
    missing = 0
    for pair in pairs:
        row = traces.get(pair["rpc_id"])
        if not row or row["scope"] != "http" or row["method"] != pair["method"]:
            missing += 1
            continue
        summary = partition(row)
        seen.append(summary)
        delta = abs(summary["wall_ns"] - pair["inner_on_ns"])
        wall_deltas.append(delta)
        ratio = pair["on_ns"] / pair["off_ns"]
        if pair["phase"] == "warm":
            ratios.append(ratio)
        groups[pair["phase"], pair["scenario"], row["method"]].append((summary, ratio))
    delta_quantiles = quantiles(wall_deltas)
    overhead = quantiles(ratios)
    med = stats.median(ratios) if ratios else None
    structural = all(r["closure_ns"] <= CLOSURE_NS and r["clipped_spans"] == 0 for r in seen)
    h7_pass = (missing == 0 and structural and
               stats.median(wall_deltas) <= CLOCK_P50_NS and delta_quantiles["p99"] <= CLOCK_P99_NS) if wall_deltas else False
    return {
        "pairs": len(pairs), "unmatched": missing,
        "trace": trace_quality(seen),
        "absolute_independent_clock_delta_ns": delta_quantiles,
        "warm_on_off_ratio": overhead,
        "hypotheses": {
            "H6": verdict(med, lambda value: value <= OVERHEAD_P50 and overhead["p90"] <= OVERHEAD_P90),
            "H7": {"verdict": "pass" if h7_pass else "fail",
                   "clock_median_ns": stats.median(wall_deltas) if seen else None,
                   "structural": structural},
        },
        "groups": [
            {"phase": phase, "scenario": scenario, "method": method,
             "on_off_ratio": quantiles([r for _, r in pairs]), **trace_quality([t for t, _ in pairs])}
            for (phase, scenario, method), pairs in sorted(groups.items())
        ],
    }


def new_group():
    return {"outcomes": Counter(), "rpc_error_classes": Counter(), "latency": defaultdict(list),
            "traces": [], "trace_status": Counter(), "http_server_timeouts": 0, "null_results": 0, "comparisons": Counter()}


def cohort(d, torn):
    settings = json.loads((d / "metadata.json").read_text())
    plan = json.loads((d / "workload.json").read_text())
    rows = read_rows(d / "rpc.jsonl", torn)
    idx = {(r["endpoint"], r["case_id"]): r for r in rows if r["row_type"] == "request"}
    if len(idx) != sum(r["row_type"] == "request" for r in rows):
        raise ValueError(f"duplicate request observation in {d}")
    roles = settings["roles"]
    traces = {role: trace_index(d / f"{role}.trace.jsonl") for role in roles if role in PRIMARY}
    return roles, plan, rows, idx, traces


def resources(directory):
    """Summarize the recorded readiness bound and payload counter deltas."""
    output = []
    readiness = defaultdict(list)
    path = directory / "readiness.tsv"
    if path.exists():
        for line in path.read_text().splitlines():
            role, elapsed, code = line.split("\t")
            readiness[role].append((int(elapsed), code))
    by_role = defaultdict(dict)
    for row in read_rows(directory / "resources.jsonl"):
        by_role[row["role"]][row["phase"]] = row
    for role in sorted(by_role.keys() | readiness.keys()):
        polls = readiness[role]
        last_not_ready = 0
        upper = None
        for elapsed, code in polls:
            if code == "200":
                upper = elapsed
                break
            last_not_ready = elapsed
        metrics = by_role[role]
        rates = {}
        for phase in ("idle", "workload"):
            start, end = metrics.get(f"{phase}_start"), metrics.get(f"{phase}_end")
            if not start or not end:
                continue
            a = (start["health"] or {}).get("background_payload")
            b = (end["health"] or {}).get("background_payload")
            elapsed = end["sample_ns"] - start["sample_ns"]
            if a and b and elapsed > 0 and all(b[k] >= a[k] for k in a):
                rates[phase] = {f"{k}_per_s": (b[k] - a[k]) * 1e9 / elapsed for k in a}
        output.append({
            "endpoint": role, "ready_polls": len(polls),
            "start_to_ready_lower_ns": last_not_ready if polls else None,
            "start_to_ready_upper_ns": upper,
            "snapshots": list(metrics.values()), "background_payload_rate": rates,
        })
    return output


def comparable_pair(upstream, candidate):
    """Require the driver's shared request and successful conformance verdict."""
    if upstream is None or candidate is None:
        return False
    if any(row["outcome"] != "ok" or not row["compare"] for row in (upstream, candidate)):
        return False
    return (upstream["params_sha256"] == candidate["params_sha256"]
            and (upstream["comparison"].get("candidate") == "equal"
                 or candidate["comparison"].get("upstream") == "equal"))


def live(args):
    groups = defaultdict(new_group)
    comparison = defaultdict(Counter)
    ratio_groups = defaultdict(list)
    peer_groups = defaultdict(list)
    controls = Counter()
    eligible = defaultdict(list)
    torn = Counter()
    for directory in args.cohort:
        roles, plan, raw, index, traces = cohort(directory, torn)
        for row in raw:
            if row["row_type"] != "request":
                controls[row["row_type"], row["endpoint"], row["outcome"]] += 1
        for absent in plan.get("unavailable", ()):
            for role in roles:
                for phase in absent["phases"]:
                    groups[role, phase, absent["scenario"], absent["method"]]["outcomes"]["unsampled"] += 1
        for case in plan["requests"]:
            cid = case["case_id"]
            key = (case["phase"], case["scenario"], case["method"])
            matched_pair = comparable_pair(index.get(("upstream", cid)), index.get(("candidate", cid)))
            for role in roles:
                group = groups[(role, *key)]
                row = index.pop((role, cid), None)
                if row is None:
                    group["outcomes"]["unobserved_after_stop"] += 1
                    if role in PRIMARY:
                        ratio_groups[key].append((role, cid, None))
                    continue
                if tuple(row[name] for name in ("phase", "scenario", "method")) != key:
                    raise ValueError(f"schedule/observation disagreement in {directory}: {cid}")
                outcome = row["outcome"]
                group["outcomes"][outcome] += 1
                if row.get("http_rpc_error_code") == SERVER_TIMEOUT_CODE:
                    group["http_server_timeouts"] += 1
                if outcome == "rpc_error":
                    group["rpc_error_classes"][row["error_class"]] += 1
                if outcome == "ok" and row["result"] is None:
                    group["null_results"] += 1
                duration = row["end_ns"] - row["start_ns"] if row.get("rpc_id") is not None else None
                if duration is not None:
                    if duration < 0:
                        raise ValueError(f"backwards driver clock in {directory}: {cid}")
                    group["latency"][outcome].append(duration)
                if role in PRIMARY:
                    ratio_groups[key].append((role, cid, (directory, duration) if matched_pair else None))
                for paired_role, result in row["comparison"].items():
                    pair = "/".join(sorted((role, paired_role)))
                    comparison[(*key, pair)][result] += 1
                    group["comparisons"][result] += 1
                if duration is None or role not in PRIMARY:
                    continue
                trace = traces[role].get(row["rpc_id"])
                if trace is None:
                    group["trace_status"]["missing_or_ambiguous"] += 1
                    continue
                if trace["method"] != row["method"] or trace["params_sha256"] != row["params_sha256"]:
                    group["trace_status"]["identity_mismatch"] += 1
                    continue
                if trace["scope"] != "http":
                    group["trace_status"]["scope_mismatch"] += 1
                    continue
                traced = partition(trace)
                trace_state = "joined"
                if traced["clipped_spans"]:
                    trace_state = "clipped"
                elif traced["unfinished_peer_attempts"]:
                    trace_state = "unfinished_peer_attempt"
                group["trace_status"][trace_state] += 1
                group["traces"].append((outcome, traced))
                for attempt in trace["peers"]:
                    peer_groups[(role, *key, attempt["kind"], attempt["hedge"], attempt["outcome"])].append(attempt)
                if outcome == "ok" and role == "upstream":
                    eligible[key].append(traced)
        if index:
            raise ValueError(f"unexpected request observations in {directory}: {list(index)[:1]}")

    successful_state = [t for (phase, _, method), rows in eligible.items()
                        if phase == "cold" and method in STATE_METHODS for t in rows if t["wall_ns"] and not t["unfinished_peer_attempts"]
                        and not t["clipped_spans"]]
    def median(values):
        values = list(values)
        return stats.median(values) if values else None

    def ratio_summary(key, rows):
        # The cohort path distinguishes repeated case IDs across fresh cohorts.
        by_case = defaultdict(dict)
        for role, cid, value in rows:
            if value is not None and value[1] > 0:
                directory, duration = value
                by_case[directory, cid][role] = duration
        pairs = [(item["upstream"], item["candidate"]) for item in by_case.values() if PRIMARY <= item.keys()]
        ratios = [u / c for u, c in pairs]
        logs_u = [math.log(u) for u, _ in pairs]
        logs_c = [math.log(c) for _, c in pairs]
        paired = precision(math.log(r) for r in ratios)
        corr = stats.correlation(logs_u, logs_c) if len(pairs) >= 2 and stats.stdev(logs_u) and stats.stdev(logs_c) else None
        up = groups.get(("upstream", *key))
        candidate = groups.get(("candidate", *key))
        scheduled = min(sum(g["outcomes"].values()) - g["outcomes"]["unsampled"] for g in (up, candidate))
        return {"paired": len(pairs), "unavailable": scheduled - len(pairs),
                "upstream_over_candidate": quantiles(ratios), "paired_log_pearson": corr,
                "sample_size": paired}

    group_rows = []
    for (ro, phase, scenario, method), g in sorted(groups.items()):
        good = g["latency"]["ok"]
        outcomes = g["outcomes"]
        group_rows.append({
            "endpoint": ro, "phase": phase, "scenario": scenario, "method": method,
            "scheduled": sum(outcomes.values()) - outcomes["unsampled"],
            "started": sum(map(len, g["latency"].values())),
            "outcomes": outcomes, "rpc_error_classes": g["rpc_error_classes"],
            "stopped_or_unobserved": outcomes["unobserved_after_stop"] + outcomes["stopped"],
            "right_censored": (outcomes["timeout"] + outcomes["stopped"] + outcomes["unobserved_after_stop"]
                               + g["rpc_error_classes"][SERVER_TIMEOUT] + g["http_server_timeouts"]),
            "ok_null_results": g["null_results"], "comparison": g["comparisons"],
            "latency_ns_by_outcome": {k: quantiles(v) for k, v in sorted(g["latency"].items())},
            "trace_coverage": g["trace_status"],
            "sample_size": precision(math.log(d) for d in good if d > 0) if ro in PRIMARY else None,
            "trace_by_outcome": {
                outcome: trace_quality([r for status, r in g["traces"] if status == outcome])
                for outcome in sorted({status for status, _ in g["traces"]})
            },
        })
    paired_rows = [
        {"phase": phase, "scenario": scenario, "method": method,
         **ratio_summary((phase, scenario, method), rows)}
        for (phase, scenario, method), rows in sorted(ratio_groups.items())
        if {"upstream", "candidate"} <= {r for r, _, _ in rows}
    ]
    targets = defaultdict(list)
    for row in group_rows + paired_rows:
        if row.get("sample_size") and row["sample_size"]["target"] is not None:
            targets[row["phase"], row["scenario"], row["method"]].append(row["sample_size"]["target"])

    return {
        "groups": group_rows, "paired": paired_rows,
        "resources": [{"cohort": str(d), "observations": resources(d)} for d in args.cohort],
        "sample_targets": [
            {"phase": phase, "scenario": scenario, "method": method, "target": max(v)}
            for (phase, scenario, method), v in sorted(targets.items())
        ],
        "comparison": [{"phase": ph, "scenario": s, "method": m, "pair": p, "counts": c}
                       for (ph, s, m, p), c in sorted(comparison.items())],
        "torn_final_driver_records": torn,
        "controls": [{"row_type": k, "endpoint": e, "outcome": o, "n": n}
                     for (k, e, o), n in sorted(controls.items())],
        "peer_attempts": [
            {"endpoint": role, "phase": ph, "scenario": s, "method": m,
             "kind": k, "hedge": hedge, "outcome": o,
             "latency_ns": quantiles([p["end_ns"] - p["start_ns"] for p in peers]),
             "sent_bytes": quantiles([p["sent_bytes"] for p in peers]),
             "received_bytes": quantiles([p["received_bytes"] for p in peers])}
            for (role, ph, s, m, k, hedge, o), peers in sorted(peer_groups.items())
        ],
        "hypotheses": {
            "H1": verdict(median(t["stage_ns"]["peer_wait"] / t["wall_ns"] for t in successful_state),
                          lambda x: x >= COLD_PEER_FRACTION),
            "H2": verdict(median(t["rounds"] for t in eligible["cold", "router_quote", "eth_call"]),
                          lambda x: x >= ROUTER_REPEATED_ROUNDS),
            "H3": verdict(median(t["peer_attempts"] for t in eligible["warm", "router_quote", "eth_call"]),
                          lambda x: x == 0),
            "H4": verdict(median(t["stage_ns"]["verify"] / t["wall_ns"] for t in successful_state),
                          lambda x: x <= COLD_VERIFY_FRACTION),
            "H5": verdict(median(t["peer_attempts"] for (ph, _, _), rows in eligible.items()
                                 if ph == "head_change" for t in rows),
                          lambda x: x >= HEAD_ACQUISITION_ATTEMPTS),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_subparsers(required=True)
    f = mode.add_parser("fixture")
    f.add_argument("--pairs", type=Path, required=True)
    f.add_argument("--trace", type=Path, required=True)
    f.set_defaults(run=fixture)
    l = mode.add_parser("live")
    l.add_argument("--cohort", type=Path, action="append", required=True,
                   help="Directory with metadata.json, workload.json, rpc.jsonl and per-role traces")
    l.set_defaults(run=live)
    args = parser.parse_args()
    print(json.dumps(args.run(args), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
