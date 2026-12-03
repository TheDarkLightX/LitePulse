#!/usr/bin/env python3
"""Collect and reduce paired EVM timings after differential fixture admission."""

import argparse
import datetime as dt
import json
import math
import os
import random
import statistics
import subprocess
from pathlib import Path

# 13 * 23 = 299: the registered p99 exposure floor. Odd chunks alternate order.
CHUNKS = 13
DRAWS = 23
BOOTSTRAPS = 10_000  # Keep bootstrap percentile endpoints stable at the reported precision.
SEED = "litepulse/measure/r0/v1/2026-12-03/exec"
SELECTED_TRANSACTION = "tx_1"  # Block 28,099,314, index 1, fixed ahead of measurement.


def timestamp():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def command(argv, cwd, env, output):
    started = timestamp()
    proc = subprocess.run(argv, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output.write(json.dumps({
        "argv": list(map(str, argv)),
        "cwd": str(cwd),
        "start": started,
        "finish": timestamp(),
        "exit": proc.returncode,
        "output": proc.stdout,
    }) + "\n")
    output.flush()
    return proc.returncode == 0


def collect(args):
    args.scratch.mkdir(parents=True, exist_ok=True)
    args.out.mkdir(parents=True, exist_ok=True)
    fixture = args.scratch / "fixture.json"
    check_path = args.out / "parity.json"
    go_cmd = [args.go, "-test.run", "^TestR2AExec$", "-test.v"]
    with (args.out / "commands.jsonl").open("w") as log:
        if not command(go_cmd, args.go_dir, dict(os.environ, LP_EXEC_MODE="export", LP_EXEC_OUT=str(fixture)), log):
            raise SystemExit("Go fixture export failed")
        if not command([args.rust, "check", fixture, check_path], args.go_dir, os.environ, log):
            raise SystemExit("revm fixture check failed")
        checks = json.loads(check_path.read_text())
        cases = [
            c["case"] for c in checks["cases"]
            if c["verdict"] == "equal"
            and (not c["case"].startswith("tx_") or c["case"] == SELECTED_TRANSACTION)
        ]
        if not cases:
            raise SystemExit("no equal cases")
        with (args.out / "samples.jsonl").open("w") as rows:
            for mode, chunks, count in [("sample", CHUNKS, DRAWS), ("allocation", 1, DRAWS)]:
                # A separate instrumentation pass uses one chunk only. It reports median
                # allocation counts and bytes, whose distributions are usually discrete.
                for chunk in range(chunks):
                    arm_order = ("go", "revm") if chunk % 2 == 0 else ("revm", "go")
                    for position, arm in enumerate(arm_order):
                        target = args.scratch / f"{mode}-{chunk}-{arm}.json"
                        cmd = go_cmd if arm == "go" else [
                            args.rust_alloc if mode == "allocation" else args.rust, mode, fixture, target
                        ]
                        env = dict(os.environ, LP_EXEC_CASES=" ".join(cases), LP_EXEC_COUNT=str(count),
                                   LP_EXEC_MODE=mode, LP_EXEC_OUT=str(target))
                        ok = command(cmd, args.go_dir, env, log)
                        if not ok:
                            rows.write(json.dumps({
                                "mode": mode, "chunk": chunk, "arm": arm,
                                "position": position, "censored": count, "cases": cases,
                            }) + "\n")
                            continue
                        for case, values in json.loads(target.read_text()).items():
                            for ordinal, sample in enumerate(values):
                                rows.write(json.dumps(dict(
                                    sample, case=case, mode=mode, chunk=chunk, arm=arm,
                                    position=position, ordinal=ordinal,
                                )) + "\n")
                    rows.flush()


def nearest(data, probability):
    ordered = sorted(data)
    return ordered[max(0, math.ceil(len(ordered) * probability) - 1)]


def distribution(values):
    return {"n": len(values), "p50": statistics.median(values),
            "p90": nearest(values, 0.9), "p99": nearest(values, 0.99)}


def interval(by_chunk, case):
    seeds = sorted(by_chunk)
    generator = random.Random(f"{SEED}/{case}")
    simulated = []
    for _ in range(BOOTSTRAPS):
        trial = [ratio for seed in generator.choices(seeds, k=len(seeds)) for ratio in by_chunk[seed]]
        simulated.append(statistics.median(trial))
    return {
        "pairs": sum(map(len, by_chunk.values())),
        "complete_chunks": len(seeds),
        "median": statistics.median(ratio for values in by_chunk.values() for ratio in values),
        "95_percent": [nearest(simulated, 0.025), nearest(simulated, 0.975)],
    }


def analyze(out):
    rows = [json.loads(line) for line in (out / "samples.jsonl").read_text().splitlines()]
    invalid = [row for row in rows if "censored" in row]
    cases = sorted({row["case"] for row in rows if "case" in row})
    result = {"censored": invalid, "cases": {}}
    for case in cases:
        c = {"go": {}, "revm": {}, "paired_go_over_revm": {}}
        for arm in ("go", "revm"):
            for mode, metrics in (
                ("sample", ("preparation_ns", "execution_ns")),
                ("allocation", ("allocations", "allocated_bytes")),
            ):
                sample = [row for row in rows if row.get("case") == case and row["arm"] == arm and row["mode"] == mode]
                for metric in metrics:
                    values = [row[metric] for row in sample if row.get(metric) is not None]
                    if values:
                        c[arm][metric] = distribution(values)
        by_arm = {
            arm: {(row["chunk"], row["ordinal"]): row for row in rows
                  if row.get("case") == case and row["arm"] == arm and row["mode"] == "sample"}
            for arm in ("go", "revm")
        }
        overlap = by_arm["go"].keys() & by_arm["revm"].keys()
        for metric in ("preparation_ns", "execution_ns"):
            by_chunk = {}
            for key in sorted(overlap):
                baseline = by_arm["go"][key][metric]
                candidate = by_arm["revm"][key][metric]
                if baseline and candidate:
                    by_chunk.setdefault(key[0], []).append(baseline / candidate)
            if by_chunk:
                c["paired_go_over_revm"][metric] = interval(by_chunk, f"{case}/{metric}")
        result["cases"][case] = c
    (out / "summary.json").write_text(json.dumps(result, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", type=Path)
    parser.add_argument("--go-dir", type=Path)
    parser.add_argument("--rust", type=Path)
    parser.add_argument("--rust-alloc", type=Path)
    parser.add_argument("--scratch", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--analyze-only", action="store_true")
    args = parser.parse_args()
    if not args.analyze_only:
        if not all((args.go, args.go_dir, args.rust, args.rust_alloc, args.scratch)):
            parser.error("collection requires the two engines, allocation build, and scratch directory")
        collect(args)
    analyze(args.out)


if __name__ == "__main__":
    main()
