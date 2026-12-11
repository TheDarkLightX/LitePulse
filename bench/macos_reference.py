"""Run PR #45's comparison on a named macOS instance and grade the saved replies."""

import argparse
import importlib
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from collections import defaultdict
from pathlib import Path

PR_HEAD = "4586cbfebceab2f75d63c06c828e481c0c5c540c"
CHECKS = ("C3", "C4", "C5", "C6", "C7", "C8", "C9")
# bench/NODE-TEST-0.2.0.md at PR_HEAD, Step 3: "Repeat step 3 one more time with a new N, at least
# 10 minutes later."
ROUND_SPACING_SECONDS = 10 * 60
# Every C7 request of the pinned driver's plan(). A round passes C7 only when each one answered;
# a block without transactions leaves the two transaction lookups unasked.
C7_METHODS = frozenset({
    "eth_getBlockByNumber", "eth_getBlockByHash", "eth_getBlockReceipts",
    "eth_getTransactionByHash", "eth_getTransactionReceipt", "eth_getLogs",
})
# LitePulse's refusal of the raw transaction 0x00: crates/litepulse/src/transaction.rs
# Transaction::decode reads 0x00 as an EIP-2718 type tag it does not support
# (TxError::UnsupportedType, "unsupported transaction type {tag:#x}"), and submit.rs Error::code
# gives -32000 to every refusal except invalid parameters. Decoding happens before the relay switch
# is consulted, so C9 also reads the relay switch from the loaded RPC job's arguments.
C9_REFUSAL = {"code": -32000, "message": "unsupported transaction type 0x0"}
LAUNCHCTL = "/bin/launchctl"
# The RPC LaunchAgent label of crates/litepulse/src/service/launchd.rs: LABEL, an optional
# "-INSTANCE" suffix, then ".rpc", in the logged-in user's GUI domain.
RPC_TARGET = re.compile(r"gui/[0-9]+/io\.github\.thedarklightx\.litepulse(-[a-z0-9][a-z0-9-]*)?\.rpc")
DISABLE_RELAY = "--no-transaction-relay"
ENABLE_RELAY = "--enable-transaction-relay"


def read_rows(path):
    with path.open() as receipts:
        return [json.loads(line) for line in receipts]


def parse_job(text):
    """The state and arguments of one `launchctl print` service report, or None."""
    lines = text.splitlines()
    state = arguments = None
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.startswith("\tstate = "):
            state = line.removeprefix("\tstate = ")
        elif line == "\targuments = {":
            arguments = []
            index += 1
            while index < len(lines) and lines[index] != "\t}":
                if not lines[index].startswith("\t\t"):
                    return None
                arguments.append(lines[index].removeprefix("\t\t"))
                index += 1
            if index == len(lines):
                return None
        index += 1
    if state is None or arguments is None:
        return None
    return {"state": state, "arguments": arguments}


def relay_disabled(job, port):
    """(True, False or None for unknown, reason) for the loaded RPC job serving `port`."""
    if job is None:
        return None, "launchctl print gave no job state and arguments"
    if job["state"] != "running":
        return None, f"the RPC job is {job['state']}, not running"
    arguments = job["arguments"]
    listens = [arguments[i + 1] for i, value in enumerate(arguments[:-1]) if value == "--listen"]
    if len(listens) != 1 or not listens[0].endswith(f":{port}"):
        return None, f"the RPC job does not listen on the compared port {port}"
    if ENABLE_RELAY in arguments:
        return False, f"the RPC job runs with {ENABLE_RELAY}"
    if DISABLE_RELAY in arguments:
        return True, f"the RPC job runs with {DISABLE_RELAY}"
    # crates/litepulse/src/submit.rs: Relay defaults to On.
    return False, f"the RPC job lacks {DISABLE_RELAY}, so relay is on"


def read_rpc_job(target, destination):
    """Saves `launchctl print TARGET` and returns its parsed job, or None."""
    result = subprocess.run([LAUNCHCTL, "print", target], capture_output=True, text=True)
    destination.write_text(f"exit {result.returncode}\n{result.stdout}{result.stderr}")
    return parse_job(result.stdout) if result.returncode == 0 else None


def refused_as_expected(reply):
    error = (reply or {}).get("error")
    return ("result" not in reply and isinstance(error, dict)
            and {key: error.get(key) for key in C9_REFUSAL} == C9_REFUSAL) if reply else False


def grade(tool, rows, relay=None):
    """PASS, FAIL or BLOCKED per check; `relay` is relay_disabled()'s first value."""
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
            if not items:
                grades[check] = "BLOCKED"
            elif not all(refused_as_expected(row["litepulse"]) for row in items) or relay is False:
                grades[check] = "FAIL"
            else:
                grades[check] = "PASS" if relay is True else "BLOCKED"
            continue
        elif check == "C7":
            complete = {row["method"] for row in items} >= C7_METHODS and all(
                row["verdict"] == "same" and tool.succeeded((row["litepulse"], row["reference"]))
                for row in items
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
        number, block_hash, problem, observed = observed_shared_block(tool)
        if problem:
            if number is not None:
                replies = [probe for probe in observed if probe["params"] == [number, False]]
                destination.write_text(json.dumps({"problem": problem, "replies": replies}) + "\n")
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


def observed_shared_block(tool):
    """The pinned shared_block() result with every block reply it was decided from."""
    original_call = tool.call
    observed = []

    def call(url, method, arguments, *args, **kwargs):
        reply = problem = None
        try:
            reply = original_call(url, method, arguments, *args, **kwargs)
            return reply
        except tool.NoReply as error:
            problem = str(error)
            raise
        finally:
            if method == "eth_getBlockByNumber":
                observed.append({"url": url, "params": arguments, "reply": reply, "error": problem})

    tool.call = call
    try:
        number, block_hash, problem = tool.shared_block(tool.REFERENCE)
    finally:
        tool.call = original_call
    return number, block_hash, problem, observed


def state_root_proof(probes, expected, block_hash):
    """FAIL when both nodes' replies name `block_hash` with different state roots, PASS when every
    reply names it with one state root, otherwise BLOCKED."""
    if [probe["url"] for probe in probes] != expected or not block_hash:
        return "BLOCKED"
    blocks = [(probe["reply"] or {}).get("result") or {} for probe in probes]
    if not all(block.get("hash") == block_hash and block.get("stateRoot") for block in blocks):
        return "BLOCKED"
    return "PASS" if len({block["stateRoot"] for block in blocks}) == 1 else "FAIL"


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
        expected = [tool.LITEPULSE, params.reference]
        block_hash = selected["hash"] if selected else None
        if selected and selected["problem"]:
            # The driver stopped at a block whose hash matched and whose state roots differed:
            # grade the replies it decided from, never a later query of the same block.
            proof = state_root_proof(chosen_before, expected, block_hash)
            proof = "FAIL" if proof == "FAIL" else "BLOCKED"
        elif [probe["url"] for probe in chosen_after] == expected:
            proof = state_root_proof(chosen_before, expected, block_hash)
            if proof == "PASS":
                proof = state_root_proof(chosen_before + chosen_after, expected * 2, block_hash)
        else:
            proof = "BLOCKED"
        receipt = {"started_at": started, "finished_at": time.time(), "pin": selected,
                   "invalid_checked_at": invalid_checked_at, "before": chosen_before,
                   "after": chosen_after, "proof": proof}
        with (directory / f"{params.round}.canonical.json").open("x") as output:
            json.dump(receipt, output, indent=2)
            output.write("\n")
    return result, canonical, proof


def load_driver(checkout, directory):
    """Imports the pinned driver from a clean export of PR_HEAD, never from a working tree."""
    subprocess.run(["git", "-C", str(checkout), "cat-file", "-e", f"{PR_HEAD}^{{commit}}"],
                   check=True, capture_output=True)
    archive = subprocess.run(["git", "-C", str(checkout), "archive", "--format=tar", PR_HEAD, "bench"],
                             check=True, capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(directory, filter="data")
    bench = (directory / "bench").resolve()
    sys.path.insert(0, str(bench))
    driver = importlib.import_module("node_test")
    for module in (driver, sys.modules.get("compare"), sys.modules.get("conformance")):
        if module is None or Path(module.__file__).resolve().parent != bench:
            raise ImportError(f"the driver did not load from the export of {PR_HEAD}")
    return driver


def run_round(driver, round_name, out, port, rpc_target):
    receipt = out / f"{round_name}.jsonl"
    timestamp = out / f"{round_name}.started"
    if receipt.exists() or timestamp.exists():
        raise ValueError("use a clean output directory for a repeat")
    started = time.time()
    if round_name == "round-2":
        first = out / "round-1.started"
        if not first.is_file() or started - float(first.read_text()) < ROUND_SPACING_SECONDS:
            raise ValueError(f"round 2 needs to begin at least {ROUND_SPACING_SECONDS} seconds after round 1 began")
    timestamp.write_text(f"{started:.3f}\n")
    for attempt in (1, 2):
        name = f"{round_name}-attempt-{attempt}"
        params = argparse.Namespace(
            reference=driver.REFERENCE, round=name, senders=10, recipients=10, contracts=5, transactions=5
        )
        try:
            result, canonical, proof = round_with_receipt(driver, params, out)
        except driver.NoReply as error:
            print(f"{round_name}: BLOCKED: {error}")
            return 2
        raw = out / f"{name}.jsonl"
        if not raw.is_file():
            if proof == "FAIL":
                print(f"{round_name} FAIL: same hash, different state roots; the replies are in {name}.canonical.json")
                return 1
            print(f"{round_name} BLOCKED: see the common-block diagnostic above")
            return 2
        if canonical:
            if proof != "PASS":
                print(f"{round_name} {proof}: canonicality sidecar did not confirm the hash and state root")
                return 1 if proof == "FAIL" else 2
            raw.rename(receipt)
            (out / f"{name}.canonical.json").rename(out / f"{round_name}.canonical.json")
            break
        print(f"{name}: shared block reorganized; kept {raw.name}")
    else:
        return 2
    relay, reason = relay_disabled(read_rpc_job(rpc_target, out / f"{round_name}.rpc-job.txt"), port)
    print(f"{round_name}: relay evidence: {reason}")
    grades = grade(driver, read_rows(receipt), relay)
    print(json.dumps(grades, sort_keys=True))
    if "FAIL" in grades.values():
        return 1
    if "BLOCKED" in grades.values() or result:
        # Require a canonical round with successful replies for the required checks.
        return 2
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pr-checkout", type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--rpc-target", help="the RPC LaunchAgent's launchd target, gui/UID/LABEL.rpc")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--round", choices=("round-1", "round-2"))
    mode.add_argument("--restart-from", type=Path)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("the loopback port must be between 1 and 65535")
    if args.round and not (args.rpc_target and RPC_TARGET.fullmatch(args.rpc_target)):
        parser.error("a round needs --rpc-target gui/UID/io.github.thedarklightx.litepulse[-INSTANCE].rpc")
    with tempfile.TemporaryDirectory(prefix="litepulse-pr45-driver-") as export:
        try:
            driver = load_driver(args.pr_checkout.resolve(), Path(export))
        except (subprocess.CalledProcessError, ImportError) as error:
            parser.error(f"the comparison driver needs PR #45's commit {PR_HEAD} in the checkout ({error})")
        driver.LITEPULSE = f"http://127.0.0.1:{args.port}"
        args.out.mkdir(parents=True, exist_ok=True)
        if args.restart_from:
            return restart_balances(driver, args.restart_from, args.out / "restart.jsonl")
        try:
            return run_round(driver, args.round, args.out, args.port, args.rpc_target)
        except ValueError as error:
            parser.error(str(error))


if __name__ == "__main__":
    sys.exit(main())
