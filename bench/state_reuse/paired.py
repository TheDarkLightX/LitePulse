#!/usr/bin/env python3
"""Pair two LitePulse builds on the same deterministic loopback SNAP workload."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from compare_stats import distributions, intervals

TEST = "rpc::reuse_fixture::paired_state_reuse"
ARMS = ("baseline", "candidate")
SCENARIOS = {
    "code-changed-hash", "code-same-hash", "code-shared-across-addresses",
    "storage-changed-commitment", "storage-same-commitment",
    "storage-changed-commitment-warm-account", "storage-same-commitment-warm-account",
}


def collect(args):
    arms = dict(zip(ARMS, (args.baseline.resolve(), args.candidate.resolve()), strict=True))
    with (args.out / "samples.jsonl").open("w") as output:
        for chunk in range(args.chunks):
            order = ARMS if chunk % 2 == 0 else ARMS[::-1]
            for position, arm in enumerate(order):
                with tempfile.TemporaryDirectory() as scratch:
                    env = dict(os.environ, LP_REUSE_PEER=str(args.peer.resolve()),
                               LP_REUSE_SCRATCH=scratch, LP_REUSE_SAMPLES=str(args.samples))
                    observed = subprocess.run(
                        [str(arms[arm]), TEST, "--ignored", "--exact", "--nocapture"],
                        env=env, capture_output=True, text=True,
                    )
                (args.out / f"{chunk}-{arm}.log").write_text(observed.stdout + observed.stderr)
                observed.check_returncode()
                for line in observed.stdout.splitlines():
                    if line.startswith("REUSE "):
                        row = json.loads(line.removeprefix("REUSE "))
                        output.write(json.dumps(dict(row, chunk=chunk, arm=arm, position=position)) + "\n")
                output.flush()


def summarize(path, count):
    samples = [json.loads(line) for line in path.read_text().splitlines()]
    scenarios = {row["scenario"] for row in samples}
    if scenarios != SCENARIOS:
        raise ValueError(f"unexpected loopback scenarios: {sorted(scenarios ^ SCENARIOS)}")
    results = {}
    for scenario in sorted(scenarios):
        by_arm = {arm: {} for arm in ARMS}
        for row in samples:
            if row["scenario"] == scenario:
                key = (row["chunk"], row["sample"])
                selected = by_arm[row["arm"]]
                if key in selected:
                    raise ValueError(f"duplicate sample at {key} for {row['arm']} {scenario}")
                selected[key] = row
        baseline, candidate = (by_arm[arm] for arm in ARMS)
        if baseline.keys() != candidate.keys() or len(baseline) != count:
            raise ValueError(f"missing pairs for {scenario}")
        pairs = [(baseline[key]["ns"], candidate[key]["ns"]) for key in sorted(baseline)]
        result = {}
        for arm, rows in by_arm.items():
            metrics = set(next(iter(rows.values()))) - {"scenario", "sample", "chunk", "arm", "position"}
            result[arm] = {metric: distributions(row[metric] for row in rows.values())
                           for metric in sorted(metrics)}
        result["paired_latency"] = intervals(pairs, ["state_reuse", "head_change", scenario, "rpc"])
        results[scenario] = result
    return results


def positive(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("baseline", "candidate", "peer", "out"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    parser.add_argument("--samples", type=positive, default=75, help="Samples per scenario per chunk")
    parser.add_argument("--chunks", type=positive, default=4)
    args = parser.parse_args()
    args.out.mkdir(parents=True)
    collect(args)
    summary = summarize(args.out / "samples.jsonl", args.samples * args.chunks)
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
