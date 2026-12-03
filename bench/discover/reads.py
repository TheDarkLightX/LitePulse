"""Read dependencies, proof-byte accounting and previous-block coverage."""

import argparse
import itertools
import json
from collections import defaultdict
from graphlib import TopologicalSorter
from pathlib import Path


def earliest_rounds(dependencies):
    """Return the earliest strict predecessor schedule."""
    names = set(dependencies)
    if any(set(parents) - names for parents in dependencies.values()):
        raise ValueError("unknown read dependency")
    rounds = {}
    for name in TopologicalSorter(dependencies).static_order():
        rounds[name] = 1 + max((rounds[parent] for parent in dependencies[name]), default=0)
    return rounds


def profile(rounds, evidence, sizes):
    """Count reads and bytes in each round of a fixed schedule.

    Each evidence ID includes the identity of its packet. Deduplication
    within that packet requires a codec that emits the item only once.
    Unknown evidence is represented by None.
    """
    per_round = defaultdict(list)
    for name, index in rounds.items():
        per_round[index].append(name)
    rows = []
    for index, names in sorted(per_round.items()):
        bytes_in_round = None
        if all(evidence[name] is not None for name in names):
            items = set().union(*(evidence[name] for name in names))
            bytes_in_round = sum(sizes[item] for item in items)
        rows.append({"round": index, "reads": sorted(names), "width": len(names),
                     "accounted_bytes": bytes_in_round})
    return rows


def previous_coverage(samples):
    """Compare the same input at blocks named by verified parent links."""
    by_identity = {}
    for row in samples:
        key = row["call_id"], row["block_hash"]
        if key in by_identity:
            raise ValueError(f"duplicate read-set sample {key}")
        by_identity[key] = row

    output = []
    for current in samples:
        previous = by_identity.get((current["call_id"], current["parent_hash"]))
        row = {field: current[field] for field in ("call_id", "block_hash", "parent_hash")}
        if previous is None:
            row["status"] = "parent_unrecorded"
        elif previous["status"] != "complete" or current["status"] != "complete":
            row["status"] = "incomplete"
            row["parent_status"] = previous["status"]
            row["current_status"] = current["status"]
        else:
            before = set(previous["keys"])
            after = set(current["keys"])
            row.update(status="complete", equal=before == after, covers=after <= before,
                       extra=sorted(before - after), missing=sorted(after - before))
        output.append(row)
    return output


def exhaustive_referee():
    # Four reads are sufficient for a diamond and a level with three peers.
    # Both items may be absent, unique, duplicated, or shared across levels.
    max_reads = 4
    item_sizes = (1, 2)
    graph_count = feasible_count = byte_case_count = 0
    for count in range(max_reads + 1):
        names = tuple(range(count))
        possible_edges = tuple(itertools.combinations(names, 2))
        for flags in itertools.product((False, True), repeat=len(possible_edges)):
            edges = [edge for edge, present in zip(possible_edges, flags) if present]
            dependencies = {name: [a for a, b in edges if b == name] for name in names}
            legal = [
                times for times in itertools.product(range(1, count + 1), repeat=count)
                if all(times[a] < times[b] for a, b in edges)
            ]
            minimum = min((max(times, default=0) for times in legal))
            canonical = tuple(min(times[name] for times in legal) for name in names)
            graph_count += 1
            feasible_count += len(legal)
            rounds = earliest_rounds(dependencies)
            if tuple(rounds[name] for name in names) != canonical:
                raise AssertionError((edges, rounds, canonical))
            if max(rounds.values(), default=0) != minimum:
                raise AssertionError((edges, rounds, minimum))

            items = tuple(range(len(item_sizes)))
            choices = tuple(itertools.chain.from_iterable(
                itertools.combinations(items, size) for size in range(len(items) + 1)
            ))
            for mark_list in itertools.product(choices, repeat=count):
                result = profile(rounds, dict(zip(names, mark_list)), dict(enumerate(item_sizes)))
                for index, row in enumerate(result, start=1):
                    expected_bytes = sum(
                        size for item, size in enumerate(item_sizes)
                        if any(canonical[name] == index and item in mark_list[name] for name in names)
                    )
                    width = canonical.count(index)
                    if row["accounted_bytes"] != expected_bytes or row["width"] != width:
                        raise AssertionError((edges, mark_list, row, expected_bytes, width))
                if len(result) != minimum:
                    raise AssertionError((edges, mark_list, result, minimum))
                byte_case_count += 1
    return {"dags": graph_count, "feasible_schedules": feasible_count,
            "evidence_assignments": byte_case_count, "maximum_reads": max_reads}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest="command")
    commands.add_parser("self-check", help="check the recurrences against a finite referee")
    for command in ("profile", "coverage"):
        commands.add_parser(command).add_argument("input", type=Path)
    args = parser.parse_args()
    if args.command == "self-check":
        result = exhaustive_referee()
    else:
        data = json.loads(args.input.read_text())
        if args.command == "profile":
            result = profile(earliest_rounds(data["dependencies"]), data["evidence"], data["sizes"])
        else:
            result = previous_coverage(data)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
