"""Run PR #45's comparison against the macOS service and grade the saved replies."""

import sys

if __name__ == "__main__" and not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    import os
    os.execv(sys.executable, [sys.executable, "-I", "-S", "-B", os.path.abspath(__file__), *sys.argv[1:]])

import argparse
import ctypes
import hashlib
import importlib
import io
import ipaddress
import json
import os
import re
import signal
import subprocess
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
# bench/NODE-TEST-0.2.0.md at PR_HEAD, reference comparison fixture counts.
ROUND_SAMPLES = {"senders": 10, "recipients": 10, "contracts": 5, "transactions": 5}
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
# is consulted, so C9 also reads the relay switch from the serving RPC process's arguments.
C9_REFUSAL = {"code": -32000, "message": "unsupported transaction type 0x0"}
TX_IDENTITIES = ("blockHash", "blockNumber", "transactionIndex")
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
LABEL = "io.github.thedarklightx.litepulse"
# Default Engine and Beacon REST ports in crates/litepulse/src/service.rs, Record::default.
ENGINE_PORT = 8551
BEACON_PORT = 5052
# Darwin's libproc contract, bsd/sys/proc_info.h and bsd/sys/sysctl.h.
PROC_PIDPATHINFO_MAXSIZE = 4096
CTL_KERN = 1
KERN_ARGMAX = 8
KERN_PROCARGS2 = 49
DISABLE_RELAY = "--no-transaction-relay"
ENABLE_RELAY = "--enable-transaction-relay"


class DeadlineExpired(Exception):
    """The runner's qualification window ended. Cleanup can now run."""


def seconds_left(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise DeadlineExpired
    return left


def expire(_signal, _frame):
    raise DeadlineExpired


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


def process_arguments(data):
    """Decode Darwin's KERN_PROCARGS2 buffer: argc, exec path, NUL padding, argv."""
    size = ctypes.sizeof(ctypes.c_int)
    if len(data) < size:
        return None
    argc = int.from_bytes(data[:size], sys.byteorder, signed=True)
    _, separator, tail = data[size:].partition(b"\0")
    if not separator or not 0 < argc <= len(tail):
        return None
    fields = tail.lstrip(b"\0").split(b"\0", argc)
    return [os.fsdecode(arg) for arg in fields[:argc]] if len(fields) == argc + 1 else None


def process_identity(pid):
    """Read the running executable and its actual argv, including paths containing spaces."""
    darwin = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    darwin.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    darwin.sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                             ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
    path = ctypes.create_string_buffer(PROC_PIDPATHINFO_MAXSIZE)
    executable = (os.fsdecode(path.value)
                  if darwin.proc_pidpath(pid, path, ctypes.sizeof(path)) > 0 else None)
    mib = (ctypes.c_int * 3)(CTL_KERN, KERN_PROCARGS2, pid)
    maximum = ctypes.c_int()
    length = ctypes.c_size_t(ctypes.sizeof(maximum))
    limit = (ctypes.c_int * 2)(CTL_KERN, KERN_ARGMAX)
    if darwin.sysctl(limit, len(limit), ctypes.byref(maximum), ctypes.byref(length), None, 0) != 0 or maximum.value <= 0:
        return executable, None
    size = ctypes.c_size_t(maximum.value)
    buffer = ctypes.create_string_buffer(size.value)
    if darwin.sysctl(mib, len(mib), buffer, ctypes.byref(size), None, 0) != 0:
        return executable, None
    return executable, process_arguments(buffer.raw[:size.value])


def listener_pid(text):
    """The unique listener PID in lsof's field mode."""
    fields = [line[1:] for line in text.splitlines() if line.startswith("p")]
    if not fields or any(not field.isdecimal() or not int(field) for field in fields):
        return None
    pids = {int(field) for field in fields}
    return pids.pop() if len(pids) == 1 else None


def relay_disabled(evidence, url):
    """Whether exactly one live LitePulse child of this LaunchAgent serves the tested address."""
    if not evidence or evidence.get("pid") is None:
        return None, "no unique listening PID"
    job = evidence.get("job")
    if not job or job["state"] != "running" or job["pid"] is None or job["pid"] != evidence.get("parent"):
        return None, "the listener is not a child of the running LitePulse LaunchAgent"
    launch = job["arguments"]
    if len(launch) != 5 or launch[:2] != ["/bin/sh", "-c"] or launch[3] != LABEL:
        return None, "the job does not run the LitePulse launcher"
    script = Path(launch[4])
    root = script.parent
    if script.name != "launch-agent.sh" or root.parts[-3:] != ("Library", "Application Support", "LitePulse"):
        return None, "the launcher does not use the fixed LitePulse root"
    arguments = evidence.get("arguments")
    executable = evidence.get("executable")
    if not (arguments and executable and arguments[0] == executable):
        return None, "the listener's executable and live argument vector did not agree"
    executable = Path(executable)
    generation = executable.parent.parent
    if (executable.name != "litepulse" or executable.parent.name != "bin"
            or generation.parent != root / "generations" or not re.fullmatch(r"[0-9]+-[0-9]+", generation.name)):
        return None, "the listener does not run an installed LitePulse generation"
    listens = [arguments[i + 1] for i, value in enumerate(arguments[:-1]) if value == "--listen"]
    expected = url_address(url)
    if len(listens) != 1 or expected is None or socket_address(listens[0]) != expected:
        return None, f"the listener's arguments do not name {url}"
    if ENABLE_RELAY in arguments or DISABLE_RELAY not in arguments:
        return False, "transaction relay is enabled in the serving process"
    return True, f"listener PID {evidence['pid']} runs with {DISABLE_RELAY}"


def rpc_evidence(url, destination, timeout):
    """Save listener, parent job and live process evidence at one side of C9."""
    evidence = {}
    record = []
    deadline = time.monotonic() + timeout
    target = f"gui/{os.geteuid()}/{LABEL}"

    def run(*args):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("C9 snapshot deadline expired")
        command = subprocess.run(args, capture_output=True, text=True, timeout=left)
        record.append(f"{' '.join(args)} exit {command.returncode}\n{command.stdout}{command.stderr}")
        return command.stdout if command.returncode == 0 else ""

    try:
        ip, port = url_address(url)
        address = f"[{ip}]" if ip.version == 6 else str(ip)
        def listen():
            return listener_pid(run(LSOF, "-nP", "-a", "-i", f"TCP@{address}:{port}", "-sTCP:LISTEN", "-Fp"))
        pid = listen()
        if pid is not None:
            executable, arguments = process_identity(pid)
            parent = run("/bin/ps", "-o", "ppid=", "-p", str(pid)).strip()
            job = parse_job(run(LAUNCHCTL, "print", target))
            if listen() == pid and time.monotonic() < deadline:
                evidence = {"pid": pid, "parent": int(parent) if parent.isdecimal() else None,
                            "executable": executable, "arguments": arguments, "job": job}
    except (OSError, subprocess.TimeoutExpired) as error:
        record.append(str(error))
    record.append(json.dumps(evidence, sort_keys=True))
    destination.write_text("\n".join(record) + "\n")
    return evidence


def c9_relay(before, after, url):
    """Require the same listener PID, executable, live argv and supervisor across the request."""
    first, why_first = relay_disabled(before, url)
    second, why_second = relay_disabled(after, url)
    if first is False or second is False:
        return False, why_first if first is False else why_second
    if first is None or second is None:
        return None, why_first if first is None else why_second
    for field in ("pid", "parent", "executable", "arguments"):
        if before[field] != after[field]:
            return None, "the listener identity changed across the C9 request"
    return True, why_second


def exact_listener(text, port):
    """Return the unique PID only if all listeners on the port bind to 127.0.0.1."""
    addresses = [line[1:] for line in text.splitlines() if line.startswith("n")]
    return listener_pid(text) if addresses and set(addresses) == {f"127.0.0.1:{port}"} else None


def stack_evidence(ports, destination, deadline):
    """Verify all three loopback sockets, including the launcher between Beacon and the job."""
    commands = []
    target = f"gui/{os.geteuid()}/{LABEL}"

    def run(*args):
        command = subprocess.run(args, capture_output=True, text=True, timeout=seconds_left(deadline))
        commands.append({"args": args, "status": command.returncode, "output": command.stdout})
        return command.stdout if command.returncode == 0 else ""

    def sockets():
        return [exact_listener(run(LSOF, "-nP", "-i", f"TCP:{p}", "-sTCP:LISTEN", "-Fpn"), p)
                for p in ports]

    def parent(pid):
        value = run("/bin/ps", "-o", "ppid=", "-p", str(pid)).strip()
        return int(value) if value.isdecimal() and int(value) else None

    identities = None
    try:
        rpc, engine, lighthouse = sockets()
        if not rpc or rpc != engine or not lighthouse or lighthouse == rpc:
            raise ValueError("expected three loopback listeners belonging to LitePulse and Lighthouse")
        job = parse_job(run(LAUNCHCTL, "print", target))
        rpc_exe, rpc_argv = process_identity(rpc)
        supervisor = parent(rpc)
        relay, reason = relay_disabled({"pid": rpc, "parent": supervisor, "job": job,
                                       "executable": rpc_exe, "arguments": rpc_argv},
                                      f"http://127.0.0.1:{ports[0]}")
        if relay is not True:
            raise ValueError(reason)
        generation = Path(rpc_exe).parent.parent
        beacon_exe, _ = process_identity(lighthouse)
        launcher = parent(lighthouse)
        if (not launcher or parent(launcher) != supervisor
                or beacon_exe != str(generation / "lib/lighthouse")
                or process_identity(supervisor)[0] != rpc_exe):
            raise ValueError("the supervisor and Lighthouse do not run the serving generation")
        launcher_exe, launcher_argv = process_identity(launcher)
        if (not launcher_exe or Path(launcher_exe).parent != Path("/bin")
                or not launcher_argv or launcher_argv[1:] != [str(generation / "lib/lighthouse-run.sh")]):
            raise ValueError("Lighthouse is not a child of the serving generation's launcher")
        if sockets() != [rpc, engine, lighthouse] or parse_job(run(LAUNCHCTL, "print", target)) != job:
            raise ValueError("the listener or supervisor changed during the snapshot")
        identities = {"supervisor": supervisor, "rpc": rpc, "lighthouse": lighthouse, "generation": str(generation)}
        return identities
    finally:
        destination.write_text(json.dumps({"identities": identities, "commands": commands}, indent=2) + "\n")


def different_stack(previous, current):
    return (previous and current and previous["generation"] == current["generation"]
            and all(previous[role] != current[role] for role in ("supervisor", "rpc", "lighthouse")))


def refused_as_expected(reply):
    error = (reply or {}).get("error")
    return ("result" not in reply and isinstance(error, dict)
            and {key: error.get(key) for key in C9_REFUSAL} == C9_REFUSAL) if reply else False


def quantity(text):
    if isinstance(text, str) and re.fullmatch(r"0x(?:0|[1-9a-f][0-9a-f]*)", text):
        return int(text, 16)
    return None


def hash32(text):
    return isinstance(text, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", text) is not None


def c7_expectations(tool, method, params, pin):
    """Bind each planned request to the selection receipt before judging its reply."""
    number, block_hash = pin["number"], pin["hash"]
    block_requests = {
        "eth_getBlockByNumber": [number, False],
        "eth_getBlockByHash": [block_hash, False],
        "eth_getBlockReceipts": [number],
        "eth_getLogs": [{"fromBlock": hex(quantity(number) - tool.LOG_RANGE_BLOCKS), "toBlock": number}],
    }
    if method in block_requests:
        if params != block_requests[method]:
            return f"request does not match the selected block {number} ({block_hash})"
    elif method in ("eth_getTransactionByHash", "eth_getTransactionReceipt"):
        if len(params) != 1 or not hash32(params[0]):
            return "request has no transaction hash"
        if pin["transactions"] is not None and params[0] not in pin["transactions"]:
            return "requested transaction is outside the selected block"
    else:
        return "unexpected C7 request"
    return None


def tx_matches(obj, pin, key, requested=None, index=None):
    if not isinstance(obj, dict):
        return False
    tx = obj.get(key)
    position = quantity(obj.get("transactionIndex"))
    roster = pin["transactions"]
    return (hash32(tx) and obj.get("blockHash") == pin["hash"] and obj.get("blockNumber") == pin["number"]
            and position is not None and (requested is None or tx == requested)
            and (index is None or position == index)
            and (roster is None or position < len(roster) and tx == roster[position]))


def log_matches(log, pin, low, receipt=None):
    if not isinstance(log, dict) or not hash32(log.get("blockHash")) or not hash32(log.get("transactionHash")):
        return False
    height = quantity(log.get("blockNumber"))
    high = quantity(pin["number"])
    if height is None or not low <= height <= high or any(
        quantity(log.get(key)) is None for key in ("logIndex", "transactionIndex")
    ):
        return False
    if height == high and not tx_matches(log, pin, "transactionHash"):
        return False
    return receipt is None or all(log.get(key) == receipt.get(key) for key in (*TX_IDENTITIES, "transactionHash"))


def receipt_logs_match(receipt, pin):
    logs = receipt.get("logs")
    return isinstance(logs, list) and all(log_matches(log, pin, quantity(pin["number"]), receipt) for log in logs)


def c7_matches(tool, method, params, value, pin):
    if method in ("eth_getBlockByNumber", "eth_getBlockByHash"):
        identity = {"hash": pin["hash"], "number": pin["number"], "stateRoot": pin["stateRoot"]}
        return (isinstance(value, dict) and all(value.get(k) == v for k, v in identity.items())
                and (pin["transactions"] is None or value.get("transactions") == pin["transactions"]))
    if method == "eth_getBlockReceipts":
        return (isinstance(value, list) and (pin["transactions"] is None or len(value) == len(pin["transactions"]))
                and all(tx_matches(receipt, pin, "transactionHash", index=i)
                        and receipt_logs_match(receipt, pin) for i, receipt in enumerate(value)))
    if method == "eth_getLogs":
        low = quantity(pin["number"]) - tool.LOG_RANGE_BLOCKS
        return isinstance(value, list) and all(log_matches(log, pin, low) for log in value)
    if method == "eth_getTransactionByHash":
        return tx_matches(value, pin, "hash", requested=params[0])
    return tx_matches(value, pin, "transactionHash", requested=params[0]) and receipt_logs_match(value, pin)


def c7_problem(tool, row, pin):
    """Judge each observed reply before checking whether the full set answered."""
    method, params = row["method"], row["params"]
    ours, theirs = ((row.get(side) or {}).get("result") for side in ("litepulse", "reference"))
    if pin is None:
        return "BLOCKED", "no canonical selection receipt"
    if problem := c7_expectations(tool, method, params, pin):
        return "FAIL", f"{method}: {problem}"
    if ours is None and "result" in (row.get("litepulse") or {}):
        return "FAIL", f"{method}: LitePulse returned null for a selected block or transaction"
    if ours is not None and not c7_matches(tool, method, params, ours, pin):
        return "FAIL", f"{method}: LitePulse result does not match its request and the selected block"
    if theirs is not None and not c7_matches(tool, method, params, theirs, pin):
        return "BLOCKED", f"{method}: reference result does not match its request and the selected block"
    if ours is None or theirs is None:
        return "BLOCKED", f"{method}: missing result"
    missing = [path for path in omitted(ours, theirs, "result")
               if path.rsplit(".", 1)[-1] not in C7_SHAPE_OMISSIONS]
    if missing:
        return "FAIL", f"{method}: LitePulse's reply lacks {', '.join(missing)}"
    return None


def full_block_problem(probes, pin, local):
    """Check the exact LitePulse response the driver uses to select fixtures."""
    if not pin or pin.get("transactions") is None:
        return "BLOCKED", "no ordered transaction roster from the block selection"
    if len(probes) != 1:
        return "BLOCKED", "expected one full-block planning probe"
    probe = probes[0]
    if probe["url"] != local or probe["params"] != [pin["hash"], True]:
        return "FAIL", "full-block probe does not request the selected hash"
    reply = probe["reply"] or {}
    if "result" not in reply:
        return "BLOCKED", "the full-block probe gave no result"
    block = reply["result"]
    if not isinstance(block, dict) or any(block.get(key) != pin[key] for key in ("hash", "number", "stateRoot")):
        return "FAIL", "full-block reply does not name the selected hash, height and state root"
    transactions = block.get("transactions")
    if not isinstance(transactions, list) or len(transactions) != len(pin["transactions"]) or not all(
        tx_matches(tx, pin, "hash", index=index)
        and isinstance(tx.get("from"), str) and re.fullmatch(r"0x[0-9a-fA-F]{40}", tx["from"])
        and (tx.get("to") is None or isinstance(tx["to"], str) and re.fullmatch(r"0x[0-9a-fA-F]{40}", tx["to"]))
        for index, tx in enumerate(transactions)
    ):
        return "FAIL", "full-block reply does not supply the selected transactions in order"
    return None


def complete_transaction_samples(items, sampled):
    methods = defaultdict(set)
    lookups = {"eth_getTransactionByHash", "eth_getTransactionReceipt"}
    for row in items:
        if row["method"] in lookups:
            methods[row["params"][0]].add(row["method"])
    return bool(sampled) and methods == {tx: lookups for tx in sampled}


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


def grade(tool, rows, relay=None, pin=None):
    """PASS, FAIL or BLOCKED per check; `relay` is relay_disabled()'s first value."""
    grades = {}
    for check in CHECKS:
        items = [row for row in rows if row["check"] == check]
        if check == "C9":
            observed = [row for row in items if row.get("litepulse") is not None]
            wrong = any(row["method"] != "eth_sendRawTransaction" or row["params"] != ["0x00"]
                        or not refused_as_expected(row["litepulse"]) for row in observed)
            if wrong or relay is False:
                grades[check] = "FAIL"
            elif len(items) == len(observed) == 1 and relay is True:
                grades[check] = "PASS"
            else:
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
        elif check == "C7":
            problems = [problem for row in items if (problem := c7_problem(tool, row, pin))]
            if any(verdict == "FAIL" for verdict, _ in problems):
                grades[check] = "FAIL"
                continue
            complete = (pin is not None and pin.get("sampled") is not None and not problems
                        and {row["method"] for row in items} == C7_METHODS
                        and complete_transaction_samples(items, pin["sampled"])
                        and all(row["verdict"] == "same" for row in items))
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


def restart_balances(tool, previous, destination, same_stack=None):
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
    if grade == "PASS" and same_stack is not None and not same_stack():
        print("C11 FAIL: the serving pair changed during the balance recheck")
        return 1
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


def state_root_proof(probes, expected, number, block_hash):
    """Check the requested height, selected hash and state root in each observation."""
    if [probe["url"] for probe in probes] != expected or not block_hash:
        return "BLOCKED"
    blocks = [(probe["reply"] or {}).get("result") or {} for probe in probes]
    if not all(isinstance(block, dict) and block.get("hash") == block_hash and block.get("number") == number
               and hash32(block.get("stateRoot")) for block in blocks):
        return "BLOCKED"
    return "PASS" if len({block["stateRoot"] for block in blocks}) == 1 else "FAIL"


def canonical_blocks(tool, number):
    return [
        tool.call(url, "eth_getBlockByNumber", [number, False])
        for url in (tool.LITEPULSE, tool.REFERENCE)
    ]


def round_with_receipt(tool, params, directory, evidence=None, deadline=None):
    """Save the exact before and after block replies used by the pinned referee. `evidence(when)`
    reads the RPC process immediately before and after the C9 request; its results are returned."""
    original_call, original_shared_block = tool.call, tool.shared_block
    before, after, full_blocks = [], [], []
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
        full = None
        if url == tool.LITEPULSE and method == "eth_getBlockByHash" and arguments[1:] == [True]:
            full = {"url": url, "params": arguments, "reply": None, "error": None}
            full_blocks.append(full)
        try:
            reply = original_call(url, method, arguments, *args, **kwargs)
            if full is not None:
                full["reply"] = reply
                if full_block_problem(full_blocks, selected, tool.LITEPULSE):
                    # Keep the actual reply in the receipt. An invalid planning result
                    # stops the pinned driver before it can select incomplete fixtures.
                    return {"result": None}
            return reply
        except tool.NoReply as error:
            problem = str(error)
            if full is not None:
                full["error"] = problem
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
        chosen = [probe for probe in before if probe["params"] == [number, False]]
        if state_root_proof(chosen, [tool.LITEPULSE, reference], number, block_hash) == "PASS":
            blocks = [probe["reply"]["result"] for probe in chosen]
            roster = blocks[0].get("transactions")
            if (isinstance(roster, list) and all(map(hash32, roster)) and len(set(roster)) == len(roster)
                    and roster == blocks[1].get("transactions")):
                selected.update(stateRoot=blocks[0]["stateRoot"], transactions=roster,
                                sampled=roster[:params.transactions])
        return number, block_hash, problem

    tool.call, tool.shared_block = call, shared_block
    try:
        result, canonical = tool.one_round(params, directory)
    finally:
        tool.call, tool.shared_block = original_call, original_shared_block
        if deadline is not None:
            seconds_left(deadline)
        pin = [selected["number"], False] if selected and selected["number"] else None
        chosen_before = [probe for probe in before if pin is not None and probe["params"] == pin]
        chosen_after = [probe for probe in after if pin is not None and probe["params"] == pin]
        expected = [tool.LITEPULSE, params.reference]
        block_hash = selected["hash"] if selected else None
        number = selected["number"] if selected else None
        selection = state_root_proof(chosen_before, expected, number, block_hash)
        if selected and selected["problem"]:
            # The driver stopped at a block whose hash matched and whose state roots differed:
            # grade the replies it decided from, never a later query of the same block.
            proof = "FAIL" if selection == "FAIL" else "BLOCKED"
        elif [probe["url"] for probe in chosen_after] == expected:
            proof = selection
            if proof == "PASS":
                proof = state_root_proof(chosen_before + chosen_after, expected * 2, number, block_hash)
        else:
            proof = "BLOCKED"
        receipt = {"started_at": started, "finished_at": time.time(), "pin": selected,
                   "invalid_checked_at": invalid_checked_at, "before": chosen_before,
                   "full_blocks": full_blocks, "after": chosen_after, "proof": proof}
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
        raise ImportError(f"the export of {PR_HEAD} differs in {len(differing)} files: {', '.join(differing)}")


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
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise ImportError("load the pinned driver in a fresh Python interpreter with -I -S -B")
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
    preloaded = {path.stem for path in bench.glob("*.py")} & sys.modules.keys()
    if preloaded:
        raise ImportError(f"driver modules were preloaded: {', '.join(sorted(preloaded))}")
    trusted = [Path(path).resolve() for name, path in sysconfig.get_paths().items()
               if name in ("stdlib", "platstdlib")]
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


def run_round(driver, round_name, out, evidence=None, wait_for_spacing=False, deadline=None):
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
        if not began.is_file():
            raise ValueError("round 2 needs the recorded start time of round 1")
        earliest = float(began.read_text()) + ROUND_SPACING_SECONDS
        while wait_for_spacing and started < earliest:
            if deadline is not None and earliest - started >= seconds_left(deadline):
                raise DeadlineExpired
            time.sleep(earliest - started)
            started = time.time()
        if started < earliest:
            raise ValueError(f"round 2 needs to begin at least {ROUND_SPACING_SECONDS} seconds after round 1 began")
    timestamp.write_text(f"{started:.3f}\n")
    # The pinned driver's command_compare allows one replay after a reorg.
    for attempt in (1, 2):
        if deadline is not None:
            seconds_left(deadline)
        name = f"{round_name}-attempt-{attempt}"
        params = argparse.Namespace(reference=driver.REFERENCE, round=name, **ROUND_SAMPLES)
        def live_evidence(when):
            timeout = driver.DIAL_TIMEOUT_SECONDS
            if deadline is not None:
                timeout = min(timeout, seconds_left(deadline))
            return rpc_evidence(driver.LITEPULSE, out / f"{name}.c9-{when}.txt",
                                timeout)
        try:
            result, canonical, proof, c9 = round_with_receipt(driver, params, out, evidence or live_evidence, deadline)
        except driver.NoReply as error:
            print(f"{round_name}: BLOCKED: {error}")
            return 2
        raw = out / f"{name}.jsonl"
        recorded = json.loads((out / f"{name}.canonical.json").read_text())
        problem = full_block_problem(recorded["full_blocks"], recorded["pin"], driver.LITEPULSE)
        if (recorded["full_blocks"] or canonical and raw.is_file()) and problem:
            verdict, reason = problem
            print(f"C7 {verdict}: {reason}. See {name}.canonical.json")
            return 1 if verdict == "FAIL" else 2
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
    rows = read_rows(receipt)
    for row in rows:
        if row["check"] == "C7" and (problem := c7_problem(driver, row, pin)):
            verdict, reason = problem
            print(f"C7 {verdict}: {reason}")
    grades = grade(driver, rows, relay, pin)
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


def qualify(args, deadline):
    args.out.mkdir(parents=True, exist_ok=True)
    ports = (args.port, args.engine_port, args.beacon_port)
    if args.stack_snapshot:
        identities = stack_evidence(ports, args.stack_snapshot, deadline)
        print(f"loopback PASS: owned RPC and Engine PID {identities['rpc']}, Beacon REST PID {identities['lighthouse']}")
        return 0
    if args.restart_from:
        previous = json.loads(args.before_restart.read_text())["identities"]
        current = stack_evidence(ports, args.out / "restart-stack.json", deadline)
        if not different_stack(previous, current):
            print("C11 FAIL: the supervisor, RPC and Lighthouse must all have changed PID in the same generation")
            return 1
    with tempfile.TemporaryDirectory(prefix="litepulse-pr45-driver-") as export:
        driver = load_driver(args.pr_checkout.resolve(), Path(export))
        driver.LITEPULSE = f"http://127.0.0.1:{args.port}"
        original_call = driver.call

        def call(url, method, params, timeout=driver.RPC_TIMEOUT_SECONDS):
            return original_call(url, method, params, timeout=min(timeout, seconds_left(deadline)))

        driver.call = call
        if args.restart_from:
            def same_stack():
                return stack_evidence(ports, args.out / "restart-stack-after.json", deadline) == current
            return restart_balances(driver, args.restart_from, args.out / "restart.jsonl", same_stack)
        return run_round(driver, args.round, args.out, wait_for_spacing=args.wait_for_spacing, deadline=deadline)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pr-checkout", type=Path)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--engine-port", type=int, default=ENGINE_PORT)
    parser.add_argument("--beacon-port", type=int, default=BEACON_PORT)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--deadline", type=int, required=True, help="Unix seconds when qualification must stop")
    parser.add_argument("--before-restart", type=Path, help="stack snapshot captured immediately before restart")
    parser.add_argument("--wait-for-spacing", action="store_true", help="wait until round 2 can begin")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--round", choices=("round-1", "round-2"))
    mode.add_argument("--restart-from", type=Path)
    mode.add_argument("--stack-snapshot", type=Path)
    args = parser.parse_args()
    ports = {args.port, args.engine_port, args.beacon_port}
    if len(ports) != 3 or not all(1 <= port <= 65535 for port in ports):
        parser.error("the three listener ports must be distinct and between 1 and 65535")
    if args.wait_for_spacing and args.round != "round-2":
        parser.error("--wait-for-spacing requires --round round-2")
    if (args.round or args.restart_from) and args.pr_checkout is None:
        parser.error("reference grading requires --pr-checkout")
    if bool(args.restart_from) != bool(args.before_restart):
        parser.error("--restart-from and --before-restart are required together")
    deadline = time.monotonic() + (args.deadline - time.time())
    signal.signal(signal.SIGALRM, expire)
    try:
        # The per-call timeouts limit socket waits. The wall-clock timer also
        # interrupts DNS, a trickling response, subprocesses and pinned pacing.
        signal.setitimer(signal.ITIMER_REAL, seconds_left(deadline))
        return qualify(args, deadline)
    except (DeadlineExpired, subprocess.TimeoutExpired):
        print("BLOCKED: qualification deadline reached")
        return 2
    except (subprocess.CalledProcessError, ImportError) as error:
        parser.error(f"the comparison driver needs PR #45's commit {PR_HEAD} in the checkout ({error})")
    except ValueError as error:
        parser.error(str(error))
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


if __name__ == "__main__":
    sys.exit(main())
