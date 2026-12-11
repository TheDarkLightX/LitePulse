"""Run PR #45's comparison on a named macOS instance and grade the saved replies."""

import argparse
import hashlib
import importlib
import io
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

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
# The identities a C7 reply must carry, equal to the reference's, before its other fields are
# compared. The pinned comparator compares only the keys both replies share, so without this a `{}`
# against a populated reply would agree. `pinned` names keys that must also equal the shared block.
C7_IDENTITY = {
    "eth_getBlockByNumber": (("hash", "number", "stateRoot"), ("hash", "number")),
    "eth_getBlockByHash": (("hash", "number", "stateRoot"), ("hash", "number")),
    "eth_getBlockReceipts": (("transactionHash", "blockHash", "blockNumber", "transactionIndex"),
                             ("blockHash", "blockNumber")),
    "eth_getTransactionByHash": (("hash", "blockHash", "blockNumber", "transactionIndex"),
                                 ("blockHash", "blockNumber")),
    "eth_getTransactionReceipt": (("transactionHash", "blockHash", "blockNumber", "transactionIndex"),
                                  ("blockHash", "blockNumber")),
    "eth_getLogs": (("blockHash", "blockNumber", "transactionHash", "logIndex"), ()),
}
# Keys the reference's C7 replies carry that LitePulse's may omit, at any depth, each a known shape
# difference. Any other key the reference returns and LitePulse omits is a FAIL. Keys LitePulse adds
# need no entry: only omissions are graded, and the pinned comparator compares shared keys. Those
# are `blockTimestamp` on logs (receipts.rs) and `yParity` on typed transactions (transaction.rs),
# both where the reference's Erigon returns neither.
C7_SHAPE_OMISSIONS = {
    # Erigon still returns each block's total difficulty. The post-merge block object of the
    # Ethereum execution-apis specification has no such field, and LitePulse does not return it.
    "totalDifficulty",
}
LAUNCHCTL = "/bin/launchctl"
LSOF = "/usr/sbin/lsof"
# The RPC LaunchAgent label of crates/litepulse/src/service/launchd.rs: LABEL, an optional
# "-INSTANCE" suffix, then ".rpc", in the logged-in user's GUI domain.
RPC_TARGET = re.compile(r"gui/[0-9]+/io\.github\.thedarklightx\.litepulse(-[a-z0-9][a-z0-9-]*)?\.rpc")
DISABLE_RELAY = "--no-transaction-relay"
ENABLE_RELAY = "--enable-transaction-relay"


def read_rows(path):
    with path.open() as receipts:
        return [json.loads(line) for line in receipts]


def parse_job(text):
    """The state, pid and arguments of one `launchctl print` service report, or None."""
    lines = text.splitlines()
    state = arguments = pid = None
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.startswith("\tstate = "):
            state = line.removeprefix("\tstate = ")
        elif line.startswith("\tpid = "):
            value = line.removeprefix("\tpid = ")
            pid = int(value) if value.isdigit() and int(value) > 0 else None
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
    return {"state": state, "pid": pid, "arguments": arguments}


def exec_arguments(script):
    """The argument vector of a generated `rpc.sh`: `#!/bin/sh`, then one `exec ARG...` line."""
    lines = [line for line in script.splitlines() if line.strip()]
    if len(lines) != 2 or lines[0] != "#!/bin/sh" or not lines[1].startswith("exec "):
        return None
    try:
        words = shlex.split(lines[1], posix=True)
    except ValueError:
        return None
    return words[1:] or None


def executable_from_lsof(text):
    """The first file name of `lsof -a -p PID -d txt -Fn`: the process's executable."""
    for line in text.splitlines():
        if line.startswith("n"):
            return line[1:]
    return None


def effective_arguments(job, read_text, realpath):
    """The arguments the job's process runs with. A job that runs `/bin/sh ROOT/current/rpc.sh` is
    read through the generation that `current` names now; any other job runs its own arguments."""
    arguments = job["arguments"]
    if len(arguments) == 2 and arguments[0] == "/bin/sh" and arguments[1].endswith("/current/rpc.sh"):
        script = realpath(arguments[1])
        text = read_text(script)
        return exec_arguments(text) if text is not None else None
    return list(arguments)


def socket_address(text):
    """(ip_address, port) of `HOST:PORT` or `[HOST]:PORT`, or None."""
    host, separator, port = text.rpartition(":")
    if not separator or not port.isdigit():
        return None
    host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        return ipaddress.ip_address(host), int(port)
    except ValueError:
        return None


def url_address(url):
    parts = urlsplit(url)
    try:
        return ipaddress.ip_address(parts.hostname), parts.port
    except (TypeError, ValueError):
        return None


def relay_disabled(evidence, url):
    """(True, False or None for unknown, reason) for the RPC process serving `url`. `evidence` is
    rpc_evidence()'s dictionary: the job's state and pid, the process's executable and arguments."""
    if evidence is None or evidence.get("job") is None:
        return None, "launchctl print gave no job state and arguments"
    job = evidence["job"]
    if job["state"] != "running" or job["pid"] is None:
        return None, f"the RPC job is {job['state']}, not running"
    arguments = evidence.get("arguments")
    if not arguments:
        return None, "the RPC job's effective arguments could not be read"
    if evidence.get("executable") is None or os.path.realpath(evidence["executable"]) != os.path.realpath(arguments[0]):
        return None, "the RPC job's pid does not run the program its arguments name"
    listens = [arguments[i + 1] for i, value in enumerate(arguments[:-1]) if value == "--listen"]
    expected = url_address(url)
    if len(listens) != 1 or expected is None or socket_address(listens[0]) != expected:
        return None, f"the RPC job does not listen on the compared address {url}"
    if ENABLE_RELAY in arguments:
        return False, f"the RPC job runs with {ENABLE_RELAY}"
    if DISABLE_RELAY in arguments:
        return True, f"the RPC job runs with {DISABLE_RELAY}"
    # crates/litepulse/src/submit.rs: Relay defaults to On.
    return False, f"the RPC job lacks {DISABLE_RELAY}, so relay is on"


def rpc_evidence(target, destination):
    """Saves `launchctl print TARGET`, the pid's executable and the script it runs, and returns
    {"job", "executable", "arguments"}; unknown parts are None."""
    printed = subprocess.run([LAUNCHCTL, "print", target], capture_output=True, text=True)
    job = parse_job(printed.stdout) if printed.returncode == 0 else None
    record = [f"launchctl print exit {printed.returncode}\n{printed.stdout}{printed.stderr}"]
    evidence = {"job": job, "executable": None, "arguments": None}
    if job is not None and job["pid"] is not None:
        listed = subprocess.run([LSOF, "-a", "-p", str(job["pid"]), "-d", "txt", "-Fn"],
                                capture_output=True, text=True)
        record.append(f"lsof exit {listed.returncode}\n{listed.stdout}{listed.stderr}")
        if listed.returncode == 0:
            evidence["executable"] = executable_from_lsof(listed.stdout)

        def read_text(path):
            try:
                text = Path(path).read_text()
            except OSError as error:
                record.append(f"{path}: {error}")
                return None
            record.append(f"{path}:\n{text}")
            return text

        evidence["arguments"] = effective_arguments(job, read_text, os.path.realpath)
    destination.write_text("\n".join(record))
    return evidence


def c9_relay(before, after, url):
    """Relay evidence across the C9 request: the same running pid serves `url` with relay off."""
    first, why_first = relay_disabled(before, url)
    second, why_second = relay_disabled(after, url)
    if first is False or second is False:
        return False, why_first if first is False else why_second
    if first is None or second is None:
        return None, why_first if first is None else why_second
    if before["job"]["pid"] != after["job"]["pid"] or before["arguments"] != after["arguments"]:
        return None, "a different RPC process answered after the C9 request"
    return True, why_second


def refused_as_expected(reply):
    error = (reply or {}).get("error")
    return ("result" not in reply and isinstance(error, dict)
            and {key: error.get(key) for key in C9_REFUSAL} == C9_REFUSAL) if reply else False


def c7_problem(row, pinned):
    """None when a C7 row's LitePulse reply carries every key the reference's reply carries and the
    identities agree with it and with the pinned block; otherwise (verdict, reason). A missing or
    different identity is a FAIL, and so is any other key LitePulse omits outside
    C7_SHAPE_OMISSIONS."""
    method = row["method"]
    if method not in C7_IDENTITY:
        return "BLOCKED", f"{method} is not a C7 method"
    identities, block_keys = C7_IDENTITY[method]
    ours, theirs = row["litepulse"]["result"], row["reference"]["result"]
    if method in ("eth_getBlockReceipts", "eth_getLogs"):
        if not isinstance(ours, list) or not isinstance(theirs, list) or len(ours) != len(theirs):
            return "FAIL", f"{method}: LitePulse's list does not match the reference's"
        pairs = list(zip(ours, theirs))
    else:
        pairs = [(ours, theirs)]
    for mine, other in pairs:
        if not isinstance(mine, dict) or not isinstance(other, dict):
            return "FAIL", f"{method}: LitePulse's reply is not an object"
        for key in identities:
            if key in other and mine.get(key) != other[key]:
                return "FAIL", f"{method}: {key} {json.dumps(mine.get(key))} against the reference's {json.dumps(other[key])}"
            if key not in other:
                return "BLOCKED", f"{method}: the reference's reply has no {key}"
        for key in block_keys:
            want = pinned.get("hash" if key in ("hash", "blockHash") else "number")
            if want is None or mine.get(key) != want:
                return "FAIL", f"{method}: {key} {json.dumps(mine.get(key))} is not the shared block's {json.dumps(want)}"
        missing = [path for path in omitted(mine, other, "result")
                   if path.rsplit(".", 1)[-1] not in C7_SHAPE_OMISSIONS]
        if missing:
            return "FAIL", f"{method}: LitePulse's reply lacks {', '.join(missing)}"
    return None


def omitted(mine, other, where):
    """Paths of keys the reference's reply has and LitePulse's lacks, at any depth."""
    if isinstance(mine, dict) and isinstance(other, dict):
        paths = [f"{where}.{key}" for key in sorted(set(other) - set(mine))]
        for key in sorted(set(other) & set(mine)):
            paths += omitted(mine[key], other[key], f"{where}.{key}")
        return paths
    if isinstance(mine, list) and isinstance(other, list):
        return [path for i, (x, y) in enumerate(zip(mine, other)) for path in omitted(x, y, f"{where}[{i}]")]
    return []


def c7_pinned(items):
    """The shared block's hash and number, from the C7 requests the driver planned for it."""
    pinned = {}
    for row in items:
        if row["method"] == "eth_getBlockByHash" and row["params"]:
            pinned["hash"] = row["params"][0]
        if row["method"] in ("eth_getBlockByNumber", "eth_getBlockReceipts") and row["params"]:
            pinned.setdefault("number", row["params"][0])
    return pinned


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
            if complete:
                pinned = c7_pinned(items)
                problems = [problem for problem in (c7_problem(row, pinned) for row in items) if problem]
                if any(verdict == "FAIL" for verdict, _ in problems):
                    grades[check] = "FAIL"
                    continue
                complete = not problems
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
        # The pair the selection was decided from is the window's start; a later query of the same
        # block must agree with it, not replace it.
        pre = [probe["reply"] for probe in observed if probe["params"] == [number, False]][:2]
        if [probe["url"] for probe in observed if probe["params"] == [number, False]][:2] != [tool.LITEPULSE, tool.REFERENCE]:
            print("C11 BLOCKED: the selection did not record both nodes' replies for the shared block")
            return 2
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
    blocks = [(reply or {}).get("result") for reply in pre + post]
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


def round_with_receipt(tool, params, directory, evidence=None):
    """Save the exact before and after block replies used by the pinned referee. `evidence(when)`
    reads the RPC process immediately before and after the C9 request; its results are returned."""
    original_call, original_shared_block = tool.call, tool.shared_block
    before, after = [], []
    selected = None
    invalid_checked_at = None
    c9 = {}
    started = time.time()

    def call(url, method, arguments, *args, **kwargs):
        nonlocal invalid_checked_at
        invalid = url == tool.LITEPULSE and method == "eth_sendRawTransaction" and arguments == ["0x00"]
        if invalid and evidence is not None:
            c9["before"] = evidence("before")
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
            if invalid:
                invalid_checked_at = finished
                if evidence is not None:
                    c9["after"] = evidence("after")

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
    return result, canonical, proof, c9


def git_blob_id(data, object_format):
    """Git's object id of a blob with these bytes."""
    digest = {"sha1": hashlib.sha1, "sha256": hashlib.sha256}[object_format]()
    digest.update(b"blob %d\0" % len(data))
    digest.update(data)
    return digest.hexdigest()


def check_export(listing, bench, object_format):
    """Every file `git ls-tree -r -z PR_HEAD bench` lists is in the export with the same bytes, and
    the export holds nothing else; export attributes cannot omit or rewrite a driver input."""
    expected = {}
    for entry in filter(None, listing.split(b"\0")):
        meta, _, path = entry.partition(b"\t")
        mode, kind, object_id = meta.split(b" ")
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ImportError(f"the pinned bench holds {path.decode(errors='replace')}, which is not a regular file")
        expected[path.decode()] = object_id.decode()
    root = bench.parent
    found = {}
    for path in bench.rglob("*"):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ImportError(f"the export holds {path}, which is not a regular file")
        if path.is_file():
            found[path.relative_to(root).as_posix()] = git_blob_id(path.read_bytes(), object_format)
    if found != expected:
        differing = sorted(set(found) ^ set(expected) | {k for k in found if expected.get(k) not in (None, found[k])})
        raise ImportError(f"the export of {PR_HEAD} differs from the commit: {', '.join(differing[:5])}")


def outside_allowed(module, bench, trusted):
    """Whether a module was loaded from neither the export nor the Python installation."""
    origin = getattr(module, "__file__", None)
    if origin is None:
        return False
    path = Path(origin).resolve()
    return not (path.is_relative_to(bench) or any(path.is_relative_to(root) for root in trusted))


def load_driver(checkout, directory):
    """Imports the pinned driver from a verified clean export of PR_HEAD, never from a working tree,
    and refuses when any module it imports comes from anywhere but the export or Python itself."""
    git = ["git", "-C", str(checkout)]
    subprocess.run([*git, "cat-file", "-e", f"{PR_HEAD}^{{commit}}"], check=True, capture_output=True)
    object_format = subprocess.run([*git, "rev-parse", "--show-object-format"], check=True,
                                   capture_output=True, text=True).stdout.strip()
    listing = subprocess.run([*git, "ls-tree", "-r", "-z", PR_HEAD, "bench"], check=True,
                             capture_output=True).stdout
    archive = subprocess.run([*git, "archive", "--format=tar", PR_HEAD, "bench"],
                             check=True, capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(directory, filter="data")
    bench = (directory / "bench").resolve()
    check_export(listing, bench, object_format)
    trusted = [Path(path).resolve() for name, path in sysconfig.get_paths().items()
               if name in ("stdlib", "platstdlib", "purelib", "platlib")]
    before = set(sys.modules)
    # Only the export may supply bench modules: drop this script's own directory, the working tree.
    here = Path(__file__).resolve().parent
    saved_path = sys.path[:]
    sys.path[:] = [str(bench)] + [p for p in sys.path if p and Path(p).resolve() != here]
    try:
        driver = importlib.import_module("node_test")
    finally:
        sys.path[:] = saved_path
    loaded = [sys.modules[name] for name in set(sys.modules) - before] + [driver]
    strays = [module.__name__ for module in loaded if outside_allowed(module, bench, trusted)]
    if strays or Path(driver.__file__).resolve().parent != bench:
        raise ImportError(f"the driver did not load only from the export of {PR_HEAD}: {', '.join(sorted(strays)) or 'node_test'}")
    return driver


def finished_round(out, round_name):
    """The graded outcome a completed round saved, or None."""
    try:
        return json.loads((out / f"{round_name}.grades.json").read_text())
    except (OSError, ValueError):
        return None


def run_round(driver, round_name, out, port, rpc_target, evidence=None):
    receipt = out / f"{round_name}.jsonl"
    timestamp = out / f"{round_name}.started"
    if receipt.exists() or timestamp.exists():
        raise ValueError("use a clean output directory for a repeat")
    started = time.time()
    first = None
    if round_name == "round-2":
        first = finished_round(out, "round-1")
        if first is None or first.get("code") != 0 or not (out / "round-1.jsonl").is_file():
            raise ValueError("round 2 needs a round 1 that passed every check")
        began = out / "round-1.started"
        if not began.is_file() or started - float(began.read_text()) < ROUND_SPACING_SECONDS:
            raise ValueError(f"round 2 needs to begin at least {ROUND_SPACING_SECONDS} seconds after round 1 began")
    timestamp.write_text(f"{started:.3f}\n")
    if evidence is None and rpc_target:
        def evidence(when):
            return rpc_evidence(rpc_target, out / f"{round_name}.c9-{when}.txt")
    for attempt in (1, 2):
        name = f"{round_name}-attempt-{attempt}"
        params = argparse.Namespace(
            reference=driver.REFERENCE, round=name, senders=10, recipients=10, contracts=5, transactions=5
        )
        try:
            result, canonical, proof, c9 = round_with_receipt(driver, params, out, evidence)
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
    pin = json.loads((out / f"{round_name}.canonical.json").read_text())["pin"]
    if first is not None and pin["number"] == first.get("height"):
        print(f"{round_name} BLOCKED: the shared block {pin['number']} is round 1's; repeat at a new height")
        return 2
    relay, reason = c9_relay(c9.get("before"), c9.get("after"), driver.LITEPULSE)
    print(f"{round_name}: relay evidence: {reason}")
    grades = grade(driver, read_rows(receipt), relay)
    print(json.dumps(grades, sort_keys=True))
    if "FAIL" in grades.values():
        code = 1
    elif "BLOCKED" in grades.values() or result:
        # Require a canonical round with successful replies for the required checks.
        code = 2
    else:
        code = 0
    (out / f"{round_name}.grades.json").write_text(
        json.dumps({"code": code, "height": pin["number"], "grades": grades}, sort_keys=True) + "\n")
    return code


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
