#!/usr/bin/env python3
"""Check and summarize logical network waves from offline Go state replay."""

import argparse
from collections import Counter
from functools import cache
from itertools import product
import json
from pathlib import Path
from statistics import median


KINDS = ("account", "slot", "code")
POLICIES = (
    "one-at-a-time",
    "absent-rounds-incumbent-sequence",
    "absent-rounds-batched",
    "oracle-cold-code",
    "oracle-held-code",
)
MEASURES = ("passes", "waves", "wasted_keys", "answer_bytes", "wasted_answer_bytes")
ORACLES = POLICIES[-2:]
FORMULAS = {
    "passes": "number of starts of the executor; one estimate pass includes the estimator and the equal-outcome confirmation at its returned gas limit",
    "waves": "number of nonempty scheduled network batches",
    "keys_by_kind": "count requested occurrences of each kind in the wave",
    "wasted_keys": "cardinality of the distinct union of requested identities minus the complete execution demand set",
    "answer_bytes": "sum of individually authenticated path sizes or code blob lengths, with repeated requests charged each time",
    "wasted_answer_bytes": "sum of answer sizes for request occurrences outside the complete execution demand set",
    "repeat_requests": "number of request occurrences minus distinct requested identities",
    "lower_bound": "count all attempted waves/keys/passes and sum proof sizes only from completed waves",
    "delta": "policy value minus the same case's oracle value",
    "distribution": "exact frequency map of complete cases, with integer support and median; open counts retained",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(row):
    return row["kind"], row["address"], row["hash"]


def cost(batches, true_reads):
    """Sequence fold. The carrier retains a set until the final cardinality."""
    wave_count = 0
    waste = set()
    total = 0
    extra_bytes = 0
    for batch in batches:
        if not batch:
            continue
        wave_count += 1
        for key, size in batch:
            total += size
            if key not in true_reads:
                waste.add(key)
                extra_bytes += size
    return wave_count, frozenset(waste), total, extra_bytes


def subsets(mask):
    subset = mask
    while subset:
        yield subset
        subset = (subset - 1) & mask


def finite_check():
    # Smallest universe with distinct sender, slot owner, slot and code.
    # Exhaust all truth sets, optional requests, byte valuations in {0, 1},
    # and legal nonempty ordered waves. The only edge is owner -> code.
    # Check both cold code and code whose binding is supplied up front.
    sender, owner, slot, code = range(4)
    keys = (sender, owner, slot, code)
    universe = (1 << len(keys)) - 1
    owner_bit, code_bit = 1 << owner, 1 << code
    schedule_count = 0
    domain_count = 0

    def names(mask):
        return frozenset(key for key in keys if mask & (1 << key))

    for binding_held in (False, True):
        for demand in range(universe + 1):
            true_reads = names(demand)
            for want in range(universe + 1):
                if demand & ~want:
                    continue
                requested = names(want)
                for sizes in product((0, 1), repeat=len(keys)):
                    domain_count += 1

                    @cache
                    def recurrence(done):
                        if done == want:
                            return Counter({(0, frozenset(), 0, 0): 1})
                        choices = want & ~done
                        if not binding_held and not done & owner_bit:
                            choices &= ~code_bit
                        result = Counter()
                        for wave in subsets(choices):
                            batch = tuple((k, sizes[k]) for k in names(wave))
                            n, wasted, byte_count, wasted_bytes = cost((batch,), true_reads)
                            for (tail, more_waste, more_bytes, more_wasted_bytes), count in recurrence(done | wave).items():
                                result[n + tail, wasted | more_waste, byte_count + more_bytes, wasted_bytes + more_wasted_bytes] += count
                        return result

                    expected = Counter()
                    if not requested:
                        expected[(0, frozenset(), 0, 0)] = 1
                    for count in range(1, len(requested) + 1):
                        assigned = sorted(requested)
                        for levels in product(range(count), repeat=len(assigned)):
                            level = dict(zip(assigned, levels, strict=True))
                            if len(set(levels)) != count:
                                continue
                            if code in requested and not binding_held and (owner not in requested or level[owner] >= level[code]):
                                continue
                            wasted = requested - true_reads
                            observation = (count, wasted, sum(sizes[k] for k in requested), sum(sizes[k] for k in wasted))
                            expected[observation] += 1
                            batches = [[(k, sizes[k]) for k in assigned if level[k] == n] for n in range(count)]
                            require(cost(batches, true_reads) == observation, "fold disagrees with literal schedule")
                    result = recurrence(0)
                    require(result == expected, f"counted profiles differ for {binding_held, demand, want, sizes}")
                    schedule_count += sum(expected.values())

    # A repeated wasted key contributes bytes twice and cardinality once.
    repeated = [[(owner, 1), (sender, 2)], [(owner, 1)], [(slot, 3)]]
    require(cost(repeated, {sender, slot}) == (3, frozenset({owner}), 7, 2), "repeat-request control")
    # Local minimization of wasted cardinality loses a valid continuation.
    # Keeping the larger suffix can yield less waste
    # after composition if its identities lie inside a larger common prefix.
    prefix = frozenset({owner, sender})
    small, large = frozenset({slot}), frozenset({owner, sender})
    require(len(small) < len(large) and len(prefix | small) > len(prefix | large), "cardinality pruning negative control")
    return {"domain_cells": domain_count, "schedules": schedule_count, "mismatches": 0, "repeat_request_control": "pass", "cardinality_pruning_negative_control": "pass"}


def metric(value, status="derived", bound=None):
    cell = {"status": status, "value": value}
    if bound is not None:
        cell["lower_bound"] = bound
    return cell


def summarize(case, arm):
    true_rows = {identity(row): row["bytes"] for row in case["true_reads"]}
    expected = arm["outcome"] == "equal"
    rows = []
    failures = []
    completed = []
    requested = []
    for step_index, step in enumerate(arm["steps"] or (), start=1):
        for batch in step["waves"] or ():
            counts = Counter()
            values = []
            for item in batch["keys"]:
                key = identity(item)
                counts[key[0]] += 1
                requested.append(key)
                if item["bytes"] is None:
                    require(key not in true_rows, "oracle failed on a true demand")
                    failures.append({**item, "wave": len(rows) + 1})
                else:
                    require(key not in true_rows or item["bytes"] == true_rows[key], "proof size changes at one root")
                    values.append((key, item["bytes"]))
            open_wave = len(values) != len(batch["keys"])
            if not open_wave:
                completed.append(values)
            rows.append({
                "step": step_index,
                "phase": batch["phase"],
                "keys_by_kind": metric({kind: counts[kind] for kind in KINDS}),
                "answer_bytes": metric(None, "open") if open_wave else metric(sum(size for _, size in values)),
            })
    require(bool(failures) == (arm["outcome"] == "witness_refusal"), "refusal count inconsistent")
    if arm["policy"] == "one-at-a-time" and expected:
        require(requested == list(true_rows), "one-at-a-time request order differs from complete read order")
        require(arm["passes"] == len(requested) + 1, "unexpected first-miss pass count")
    if arm["policy"] in ORACLES and expected:
        need = {k for k in true_rows if arm["policy"] == ORACLES[0] or k[0] != "code"}
        require(set(requested) == need and len(requested) == len(need), "oracle requested different keys")
        require(arm["passes"] == 1, "oracle reran execution")
    wave_count, completed_waste, total, waste_bytes = cost(completed, true_rows)
    waste = set(requested) - true_rows.keys()
    if expected:
        require(wave_count == len(rows) and waste == completed_waste, "profile fold differs from raw requests")
    observations = dict(zip(MEASURES, (arm["passes"], len(rows), len(waste), total, waste_bytes), strict=True))
    metrics = {}
    for name, value in observations.items():
        if expected:
            metrics[name] = metric(value, "measured" if name == "passes" else "derived")
        else:
            metrics[name] = metric(None, "open", value if failures else None)
    metrics["repeat_requests"] = metric(len(requested) - len(set(requested))) if expected else metric(None, "open", len(requested) - len(set(requested)))
    return {
        "case": case["case"],
        "stratum": case["stratum"],
        "pre_root": case["pre_root"],
        "tx_hash": case["tx_hash"],
        "policy": arm["policy"],
        "outcome": arm["outcome"],
        "metrics": metrics,
        "wave_schedule": rows,
        "wasted_key_identities": [dict(zip(("kind", "address", "hash"), k, strict=True)) for k in sorted(waste)],
        "unavailable_keys": failures,
        "error": arm.get("error"),
    }


def distribution(rows, name, source):
    values = [value for row in rows if (value := source(row)[name]["value"]) is not None]
    return {"status": "derived" if values else "open", "complete": len(values), "open": len(rows) - len(values), "histogram": dict(sorted(Counter(values).items())), "median": median(values) if values else None}


def predictions(raw, rows, finite):
    recorded = [case for case in raw["cases"] if case["stratum"] == "recorded-contract-transaction"]
    lookup = {(row["case"], row["policy"]): row for row in rows}

    def observed(case, policy, field="waves"):
        return lookup[case, policy]["metrics"][field]["value"]

    def half(case):
        batch = observed(case, POLICIES[2])
        once = observed(case, POLICIES[0])
        return batch is not None and once is not None and 2 * batch <= once

    recorded_names = {case["case"] for case in recorded}
    batched = sum(half(case) for case in recorded_names)
    one_code_wave = sum(
        lookup[case, ORACLES[0]]["delta_from_oracle"][ORACLES[1]]["waves"]["value"] == 1
        for case in recorded_names
    )
    waste = sum(bool(row.get("wasted_key_identities")) for row in rows if row["policy"] in POLICIES[1:3])
    token = lookup.get(("token_balance", POLICIES[2]))
    token_delta = token["delta_from_oracle"][ORACLES[0]]["waves"]["value"] if token else None
    return {
        "W1": {"passes": len(recorded_names) == len(recorded) == 8, "recorded_cases_with_equal_complete_passes": len(recorded_names)},
        "W2": {"passes": batched >= 6, "recorded_cases_at_most_half_the_waves": batched},
        "W3": {"passes": one_code_wave == 8, "recorded_cases_with_one_extra_wave": one_code_wave},
        "W4": {"passes": waste >= 1, "absence_rows_with_waste": waste},
        "W5": {"passes": token_delta is not None and token_delta <= 1, "token_delta_waves": token_delta},
        "W6": {"passes": finite["mismatches"] == 0, "finite_schedules": finite["schedules"]},
    }


def table(raw, evidence, checked):
    rows = []
    for case in raw["cases"]:
        case_rows = [summarize(case, arm) for arm in case["policies"]]
        require(tuple(row["policy"] for row in case_rows) == POLICIES, "unexpected policy order")
        oracle = {row["policy"]: row["metrics"] for row in case_rows if row["policy"] in ORACLES}
        for row in case_rows:
            row["delta_from_oracle"] = {
                policy: {
                    name: metric(row["metrics"][name]["value"] - oracle[policy][name]["value"])
                    if row["metrics"][name]["value"] is not None and oracle[policy][name]["value"] is not None
                    else metric(None, "open")
                    for name in MEASURES
                }
                for policy in ORACLES
            }
        rows.extend(case_rows)
    for name, reason in raw["unavailable"].items():
        for policy in POLICIES:
            rows.append({
                "case": name,
                "stratum": "frozen-scenario",
                "policy": policy,
                "outcome": "missing_complete_witness",
                "metrics": {measure: metric(None, "open") for measure in (*MEASURES, "repeat_requests")},
                "delta_from_oracle": {oracle: {measure: metric(None, "open") for measure in MEASURES} for oracle in ORACLES},
                "error": reason,
            })
    groups = {}
    for stratum in sorted({row["stratum"] for row in rows}):
        groups[stratum] = {}
        for policy in POLICIES:
            selected = [row for row in rows if row["stratum"] == stratum and row["policy"] == policy]
            values = {name: distribution(selected, name, lambda row: row["metrics"]) for name in MEASURES}
            delta = {
                oracle: {name: distribution(selected, name, lambda row, oracle=oracle: row["delta_from_oracle"][oracle]) for name in MEASURES}
                for oracle in ORACLES
            }
            groups[stratum][policy] = {"metrics": values, "delta_from_oracle": delta}
    return {"evidence": evidence, "formulas": FORMULAS, "finite_check": checked, "predictions": predictions(raw, rows, checked), "distributions": groups, "rows": rows}


def summary_markdown(data):
    def show(cell):
        if cell["value"] is not None:
            return f"{cell['value']:,} {cell['status'][0].upper()}"
        return f"open (≥{cell['lower_bound']:,})" if "lower_bound" in cell else "open"

    def median_range(cell):
        if not cell["complete"]:
            return "open"
        values = sorted(int(value) for value in cell["histogram"])
        return f"{cell['median']:,} [{values[0]:,}–{values[-1]:,}]"

    lines = [
        "## Registered predictions",
        "",
        "| ID | Verdict | Observation |",
        "| --- | --- | ---: |",
    ]
    for name, prediction in data["predictions"].items():
        verdict = "pass" if prediction["passes"] else "fail"
        observation = next(value for key, value in prediction.items() if key != "passes")
        lines.append(f"| {name} | {verdict} | {observation if observation is not None else 'open'} |")
    lines += [
        "",
        "## Distribution by workload",
        "",
        "Derived medians [minimum–maximum] use complete cases. Open cases stay in the denominator. The JSON contains exact frequency maps and per-case values for both oracle differences.",
        "",
        "| Workload | Policy | Complete / total | Waves | Wasted keys | Answer bytes | Δ waves vs cold-code oracle | Δ waves vs held-code oracle |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for stratum, group in data["distributions"].items():
        for policy, row in group.items():
            m = row["metrics"]
            d = row["delta_from_oracle"]
            complete = m["waves"]["complete"]
            total = complete + m["waves"]["open"]
            lines.append(f"| {stratum} | `{policy}` | {complete} / {total} | {median_range(m['waves'])} | {median_range(m['wasted_keys'])} | {median_range(m['answer_bytes'])} | {median_range(d[ORACLES[0]]['waves'])} | {median_range(d[ORACLES[1]]['waves'])} |")
    lines += [
        "",
        "## Cases and policies",
        "",
        "M marks measured passes. D marks derived quantities. For open rows, the lower bounds count attempted waves and wasted identities. Byte lower bounds sum completed waves. An unavailable case retains every policy row.",
        "",
        "| Case | Policy | Passes | Waves | Wasted keys | Answer bytes | Wasted bytes | Result |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for row in data["rows"]:
        m = row["metrics"]
        values = " | ".join(show(m[name]) for name in MEASURES)
        lines.append(f"| `{row['case']}` | `{row['policy']}` | {values} | {row['outcome'].replace('_', ' ')} |")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--markdown", type=Path)
    args = parser.parse_args()
    checked = finite_check()
    print(json.dumps(checked, sort_keys=True))
    if args.raw:
        require(args.evidence and args.json and args.markdown, "--raw requires --evidence, --json and --markdown")
        data = table(json.loads(args.raw.read_text()), json.loads(args.evidence.read_text()), checked)
        args.json.write_text(json.dumps(data, indent=2) + "\n")
        args.markdown.write_text(summary_markdown(data))


if __name__ == "__main__":
    main()
