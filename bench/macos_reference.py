"""Run PR #45's comparison on a named macOS instance and grade the saved replies."""

import argparse
import importlib
import json
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

PR_HEAD = "4586cbfebceab2f75d63c06c828e481c0c5c540c"
CHECKS = ("C3", "C4", "C5", "C6", "C7", "C8", "C9")


def read_rows(path):
    with path.open() as receipts:
        return [json.loads(line) for line in receipts]


def grade(tool, rows):
    grades = {}
    for check in CHECKS:
        items = [row for row in rows if row["check"] == check]
        if check == "C9" and any(row.get("litepulse") is None for row in items):
            grades[check] = "BLOCKED"
            continue
        if any(row["verdict"] == "different" for row in items):
            grades[check] = "FAIL"
            continue
        if check == "C6":
            methods = defaultdict(set)
            for row in items:
                replies = row["litepulse"], row["reference"]
                if row["verdict"] == "same" and tool.succeeded(replies) and all(
                    tool.is_word(reply["result"]) for reply in replies
                ):
                    call = row["params"][0]
                    methods[call["to"]].add(call["data"][:10])
            selectors = {tool.SELECTOR_TOTAL_SUPPLY, tool.SELECTOR_BALANCE_OF}
            complete = any(selectors <= pair for pair in methods.values())
        elif check == "C9":
            complete = bool(items) and all(
                row.get("litepulse") and "error" in row["litepulse"]
                and "result" not in row["litepulse"] for row in items
            )
        else:
            complete = bool(items) and all(
                row["verdict"] == "same" and tool.succeeded((row["litepulse"], row["reference"]))
                for row in items
            )
        if check == "C3" and complete:
            values = {row["method"]: row["litepulse"]["result"] for row in items}
            grades[check] = "PASS" if values == {"eth_chainId": "0x171", "net_version": "369"} else "FAIL"
        else:
            grades[check] = "PASS" if complete else "BLOCKED"
    return grades


def restart_balances(tool, previous, destination):
    addresses = {
        row["params"][0]: row["params"][1]["blockHash"] for row in read_rows(previous)
        if row["check"] == "C4" and row["method"] == "eth_getBalance"
        and row["verdict"] == "same" and tool.succeeded((row["litepulse"], row["reference"]))
    }
    if len(addresses) < 3:
        print("C11 BLOCKED: fewer than three previously verified balance fixtures")
        return 2
    try:
        number, block_hash, problem = tool.shared_block(tool.REFERENCE)
        if problem:
            if number is not None:
                destination.write_text(json.dumps({"problem": problem, "replies": canonical_blocks(tool, number)}) + "\n")
                print(f"C11 FAIL: {problem}")
                return 1
            print(f"C11 BLOCKED: {problem}")
            return 2
        if block_hash in addresses.values():
            print("C11 BLOCKED: the shared canonical block has not advanced")
            return 2
        pin = {"blockHash": block_hash, "requireCanonical": True}
        pre = canonical_blocks(tool, number)
        with destination.open("x") as output:
            output.write(json.dumps({"height": number, "hash": block_hash, "before": pre}) + "\n")
            grades = []
            for address in list(addresses)[:3]:
                params = [address, pin]
                verdict, notes, replies = tool.pair("eth_getBalance", params, tool.REFERENCE)
                output.write(json.dumps({
                    "check": "C11", "method": "eth_getBalance", "params": params,
                    "verdict": verdict, "notes": notes,
                    "litepulse": replies[0], "reference": replies[1],
                }) + "\n")
                grades.append(verdict if tool.succeeded(replies) or verdict == "different" else "unavailable")
            post = canonical_blocks(tool, number)
            output.write(json.dumps({"after": post}) + "\n")
    except tool.NoReply as error:
        print(f"C11 BLOCKED: {error}")
        return 2
    blocks = [reply.get("result") for reply in pre + post]
    if any(not block or block.get("hash") != block_hash for block in blocks):
        grade = "BLOCKED"
    elif not all(block.get("stateRoot") for block in blocks):
        grade = "BLOCKED"
    elif len({block["stateRoot"] for block in blocks}) != 1:
        grade = "FAIL"
    else:
        grade = "FAIL" if "different" in grades else "BLOCKED" if "unavailable" in grades else "PASS"
    print(f"C11 {grade}: balance recheck at {number} ({block_hash})")
    return {"PASS": 0, "FAIL": 1, "BLOCKED": 2}[grade]


def canonical_blocks(tool, number):
    return [
        tool.call(url, "eth_getBlockByNumber", [number, False])
        for url in (tool.LITEPULSE, tool.REFERENCE)
    ]


def round_with_receipt(tool, params, directory):
    """Save the exact before and after block replies used by the pinned referee."""
    original_call, original_shared_block = tool.call, tool.shared_block
    before, after = [], []
    selected = None
    invalid_checked_at = None
    started = time.time()

    def call(url, method, arguments, *args, **kwargs):
        nonlocal invalid_checked_at
        began = time.time()
        reply = problem = None
        try:
            reply = original_call(url, method, arguments, *args, **kwargs)
            return reply
        except tool.NoReply as error:
            problem = str(error)
            raise
        finally:
            finished = time.time()
            if method == "eth_getBlockByNumber" and arguments[1:] == [False]:
                observation = {"url": url, "params": arguments, "started_at": began,
                               "finished_at": finished, "reply": reply, "error": problem}
                if selected is None:
                    before.append(observation)
                if invalid_checked_at is not None:
                    after.append(observation)
            if url == tool.LITEPULSE and method == "eth_sendRawTransaction" and arguments == ["0x00"]:
                invalid_checked_at = finished

    def shared_block(reference):
        nonlocal selected
        number, block_hash, problem = original_shared_block(reference)
        selected = {"number": number, "hash": block_hash, "problem": problem, "chosen_at": time.time()}
        return number, block_hash, problem

    tool.call, tool.shared_block = call, shared_block
    try:
        result, canonical = tool.one_round(params, directory)
    finally:
        tool.call, tool.shared_block = original_call, original_shared_block
        pin = [selected["number"], False] if selected and selected["number"] else None
        chosen_before = [probe for probe in before if pin is not None and probe["params"] == pin]
        chosen_after = [probe for probe in after if pin is not None and probe["params"] == pin]
        proof = "BLOCKED"
        expected = [tool.LITEPULSE, params.reference]
        if ([probe["url"] for probe in chosen_before] == expected
                and [probe["url"] for probe in chosen_after] == expected and selected["hash"]):
            blocks = [(probe["reply"] or {}).get("result") or {} for probe in chosen_before + chosen_after]
            if all(block.get("hash") == selected["hash"] and block.get("stateRoot") for block in blocks):
                roots = {block["stateRoot"] for block in blocks}
                proof = "PASS" if len(roots) == 1 else "FAIL"
        receipt = {"started_at": started, "finished_at": time.time(), "pin": selected,
                   "invalid_checked_at": invalid_checked_at, "before": chosen_before,
                   "after": chosen_after, "proof": proof}
        with (directory / f"{params.round}.canonical.json").open("x") as output:
            json.dump(receipt, output, indent=2)
            output.write("\n")
    return result, canonical, proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pr-checkout", type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--round", choices=("round-1", "round-2"))
    mode.add_argument("--restart-from", type=Path)
    args = parser.parse_args()
    pr = args.pr_checkout.resolve()
    revision = subprocess.check_output(["git", "-C", str(pr), "rev-parse", "HEAD"], text=True).strip()
    if revision != PR_HEAD:
        parser.error(f"the comparison driver needs PR #45 at {PR_HEAD}")
    if not 1 <= args.port <= 65535:
        parser.error("the loopback port must be between 1 and 65535")
    sys.path.insert(0, str(pr / "bench"))
    driver = importlib.import_module("node_test")
    driver.LITEPULSE = f"http://127.0.0.1:{args.port}"

    args.out.mkdir(parents=True, exist_ok=True)
    if args.restart_from:
        return restart_balances(driver, args.restart_from, args.out / "restart.jsonl")
    receipt = args.out / f"{args.round}.jsonl"
    timestamp = args.out / f"{args.round}.started"
    if receipt.exists() or timestamp.exists():
        parser.error("use a clean output directory for a repeat")
    started = time.time()
    if args.round == "round-2":
        first = args.out / "round-1.started"
        if not first.is_file() or started - float(first.read_text()) < 600:
            parser.error("round 2 needs to begin at least ten minutes after round 1 began")
    timestamp.write_text(f"{started:.3f}\n")
    for attempt in (1, 2):
        name = f"{args.round}-attempt-{attempt}"
        params = argparse.Namespace(
            reference=driver.REFERENCE, round=name, senders=10, recipients=10, contracts=5, transactions=5
        )
        try:
            result, canonical, proof = round_with_receipt(driver, params, args.out)
        except driver.NoReply as error:
            print(f"{args.round}: BLOCKED: {error}")
            return 2
        raw = args.out / f"{name}.jsonl"
        if not raw.is_file():
            try:
                number, _, problem = driver.shared_block(driver.REFERENCE)
                if number is not None and problem:
                    raw.write_text(json.dumps({"problem": problem, "replies": canonical_blocks(driver, number)}) + "\n")
                    print(f"{args.round} FAIL: {problem}")
                    return 1
            except driver.NoReply as error:
                print(f"{args.round}: {error}")
            print(f"{args.round} BLOCKED: see the common-block diagnostic above")
            return 2
        if canonical:
            if proof != "PASS":
                print(f"{args.round} {proof}: canonicality sidecar did not confirm the hash and state root")
                return 1 if proof == "FAIL" else 2
            raw.rename(receipt)
            (args.out / f"{name}.canonical.json").rename(args.out / f"{args.round}.canonical.json")
            break
        print(f"{name}: shared block reorganized; kept {raw.name}")
    else:
        return 2
    grades = grade(driver, read_rows(receipt))
    print(json.dumps(grades, sort_keys=True))
    if "FAIL" in grades.values():
        return 1
    if "BLOCKED" in grades.values() or result:
        # Require a canonical round with successful replies for the required checks.
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
