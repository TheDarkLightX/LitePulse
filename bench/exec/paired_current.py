#!/usr/bin/env python3
"""Compare two revm releases against the same Go execution fixture."""

import argparse
import json
import os
from collections import Counter
from pathlib import Path

from paired import CHUNKS, DRAWS, SELECTED_TRANSACTION, command, distribution, interval

ARMS = ("go", "revm-3", "revm-43")
TIMED = ("estimate_transfer", "sload", "sstore", "token_balance_coinbase_control",
         SELECTED_TRANSACTION)


def minimal_call_witness(data, read_set):
    """Keep the proven account, slot and code inputs of a standalone call."""
    observed = {tuple(key.split(":")) for key in read_set}
    source = data["witness"]
    account_keys = {
        address for kind, address, *_ in observed if kind in {"account", "storage"}
    }
    slot_keys = {
        (address, int(slot, 16)) for kind, address, *tail in observed
        if kind == "storage" for slot in tail
    }
    code_hashes = {code for kind, code, *_ in observed if kind == "code"}
    code_keys = {key for key, account in source["accounts"].items()
                 if account.get("codeHash", "").lower() in code_hashes}
    return {
        "accounts": {key: proof for key, proof in source["accounts"].items()
                     if key.split(":")[1].lower() in account_keys or key in code_keys},
        "slots": {key: proof for key, proof in source["slots"].items()
                  if (key.split(":")[1].lower(), int(key.split(":")[2], 16)) in slot_keys},
        "codes": {key: code for key, code in source["codes"].items() if key in code_keys},
        "headers": source["headers"],
    }


def make_replays(args, fixture, comparisons, log):
    datasets = json.loads(fixture.read_text())
    destination = args.out / "replays"
    destination.mkdir(exist_ok=True)
    for arm, checks in comparisons.items():
        for row in checks["cases"]:
            if row["verdict"] == "equal":
                continue
            name = row["case"]
            for data in datasets:
                if name.startswith("tx_"):
                    transactions = data.get("transactions") or []
                    match = next((i for i, c in enumerate(transactions) if c["name"] == name), None)
                    if match is None:
                        continue
                    replay = dict(data, cases=[], transactions=transactions[:match + 1])
                else:
                    call = next((c for c in data.get("cases") or [] if c["name"] == name), None)
                    if call is None:
                        continue
                    witness = minimal_call_witness(data, row["read_set"])
                    replay = dict(data, transactions=[], cases=[call], witness=witness)
                path = destination / f"{arm}-{name}.json"
                path.write_text(json.dumps([replay]) + "\n")
                observed = destination / f"{arm}-{name}-result.json"
                if not command([args.binaries / arm, "check", path, observed],
                               args.go_dir, os.environ, log):
                    raise SystemExit(f"cannot replay {arm} {name}")
                reproduced = next(c for c in json.loads(observed.read_text())["cases"]
                                  if c["case"] == name)
                for field in ("verdict", "error", "go", "revm"):
                    if row[field] != reproduced[field]:
                        raise SystemExit(f"standalone replay changed {arm} {name} {field}")
                break


def qualify(args, log, fixture, go_cmd):
    if not command(go_cmd, args.go_dir, dict(os.environ, LP_EXEC_MODE="export",
                                              LP_EXEC_OUT=str(fixture)), log):
        raise SystemExit("Go witness export failed")
    result = {}
    for arm in ARMS[1:]:
        output = args.out / f"{arm}-parity.json"
        if not command([args.binaries / arm, "check", fixture, output], args.go_dir, os.environ, log):
            raise SystemExit(f"{arm} refused fixture export")
        result[arm] = json.loads(output.read_text())
    make_replays(args, fixture, result, log)
    admitted = set(TIMED)
    for checks in result.values():
        admitted &= {row["case"] for row in checks["cases"] if row["verdict"] == "equal"}
    qualification = {
        "timing_cases": [case for case in TIMED if case in admitted],
        "ineligible_timing_cases": [case for case in TIMED if case not in admitted],
        "parity_counts": {
            arm: dict(Counter(row["verdict"] for row in checks["cases"]))
            for arm, checks in result.items()
        },
    }
    (args.out / "qualification.json").write_text(json.dumps(qualification, indent=2) + "\n")
    return qualification["timing_cases"]


def collect(args, fixture, go_cmd, cases, log):
    with (args.out / "samples.jsonl").open("w") as samples:
        for mode, chunks in (("sample", CHUNKS), ("allocation", 1)):
            # Cyclic forward and reverse orders keep the three processes paired
            # within each chunk and spread each arm across the three positions.
            for chunk in range(chunks):
                base_order = ARMS if chunk % 2 == 0 else ARMS[::-1]
                offset = (chunk // 2) % len(ARMS)
                order = base_order[offset:] + base_order[:offset]
                for position, arm in enumerate(order):
                    output = args.scratch / f"{mode}-{chunk}-{arm}.json"
                    name = f"{arm}-alloc" if mode == "allocation" else arm
                    cmd = go_cmd if arm == "go" else [args.binaries / name, mode, fixture, output]
                    env = dict(os.environ, LP_EXEC_CASES=" ".join(cases), LP_EXEC_COUNT=str(DRAWS),
                               LP_EXEC_MODE=mode, LP_EXEC_OUT=str(output))
                    fields = dict(arm=arm, mode=mode, chunk=chunk, position=position)
                    if not command(cmd, args.go_dir, env, log):
                        samples.write(json.dumps(dict(fields, censored=DRAWS, cases=cases)) + "\n")
                        continue
                    observed = json.loads(output.read_text())
                    for case in cases:
                        values = observed.get(case, [])
                        if len(values) != DRAWS:
                            samples.write(json.dumps(dict(fields, case=case,
                                                          censored=DRAWS, emitted=len(values))) + "\n")
                            continue
                        for ordinal, sample in enumerate(values):
                            samples.write(json.dumps(dict(fields, **sample, case=case,
                                                          ordinal=ordinal)) + "\n")
                samples.flush()


def analyze(out, cases):
    data = [json.loads(line) for line in (out / "samples.jsonl").read_text().splitlines()]
    metrics = {
        "sample": ("execution_ns", "preparation_ns"),
        "allocation": ("allocations", "allocated_bytes"),
    }
    result = {"censored": [row for row in data if "censored" in row], "cases": {}}
    for case in cases:
        cohort = {
            arm: {mode: {
                (row["chunk"], row["ordinal"]): row for row in data
                if row.get("case") == case and row["arm"] == arm and row["mode"] == mode
                and "censored" not in row
            } for mode in metrics} for arm in ARMS
        }
        summary = {arm: {} for arm in ARMS}
        for arm, modes in cohort.items():
            for mode, rows in modes.items():
                for metric in metrics[mode]:
                    values = [row[metric] for row in rows.values() if row.get(metric) is not None]
                    if values:
                        summary[arm][metric] = distribution(values)
        for arm in ARMS[1:]:
            baseline, treatment = cohort["go"]["sample"], cohort[arm]["sample"]
            summary[f"paired_go_over_{arm}"] = {}
            for metric in metrics["sample"]:
                by_chunk = {}
                for key in sorted(baseline.keys() & treatment.keys()):
                    numerator, denominator = baseline[key][metric], treatment[key][metric]
                    if numerator and denominator:
                        by_chunk.setdefault(key[0], []).append(numerator / denominator)
                if by_chunk:
                    summary[f"paired_go_over_{arm}"][metric] = interval(by_chunk, f"{case}/{metric}")
        result["cases"][case] = summary
    (out / "summary.json").write_text(json.dumps(result, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-dir", type=Path, required=True)
    parser.add_argument("--binaries", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    args.scratch.mkdir(parents=True, exist_ok=True)
    args.out.mkdir(parents=True, exist_ok=True)
    fixture = args.scratch / "fixture.json"
    go_cmd = [args.binaries / "go-exec.test", "-test.run", "^TestR2AExec$", "-test.v"]
    with (args.out / "commands.jsonl").open("w") as log:
        cases = qualify(args, log, fixture, go_cmd)
        if args.check_only:
            return
        collect(args, fixture, go_cmd, cases, log)
    analyze(args.out, cases)


if __name__ == "__main__":
    main()
