"""Final node test: check a running LitePulse against a reference node at a shared block.

Subcommands (run on the machine where LitePulse listens):

  node_test.py preflight                 can this machine open TCP connections to PulseChain bootnodes?
  node_test.py wait-ready --deadline T   poll /ready until 200, or until T (seconds since the epoch)
  node_test.py compare --round NAME      ask LitePulse and the reference the same questions about one block
  node_test.py surface                   the dashboard, /api/status and /metrics answer

Each subcommand prints one line per result and exits non-zero on a failure. `compare` also writes
every pair of replies to --out, so a difference can be read in full. Only public chain data and
counts are printed: no peer address, status body or service log.

Rules for `compare`, as in bench/NODE-TEST-0.2.0.md:
- Both nodes must report the same hash and state root for the pinned block. State reads and calls
  name that block by hash with requireCanonical; methods that take only a number use its number.
  The block's hash is checked again on both nodes after the round.
- same: equal replies. For objects, every key present in both replies has the same value; keys only
  one side returns (such as a field the reference's client version adds) are listed as shape notes.
- different: a shared key, a list or a value differs. This is a failure.
- unavailable: LitePulse gave one of its availability refusals (conformance.AVAILABILITY_REFUSALS), the
  reference refused alone, or a side gave no reply, after one retry. Not a wrong answer.
- Two errors are the same only with equal code, message and revert data.
- eth_feeHistory rewards that differ are recomputed by go-ethereum's percentile rule (the Go
  service's) from the reference's block and receipts; LitePulse must match that rule. The reference
  (Erigon at the time of writing) can compute some percentiles differently.
- C6 passes only when at least one ERC-20 contract answers both calls with a result on both nodes;
  two matching errors are reported but cannot pass it.
"""

import argparse
import errno
import json
import re
import socket
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

from compare import PACE_MS, READY_POLL_SECONDS
from conformance import AVAILABILITY_CODE, AVAILABILITY_REFUSALS

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent

LITEPULSE = "http://127.0.0.1:8545"
# PulseChain's public full-node RPC, used only as a test oracle.
REFERENCE = "https://rpc.pulsechain.com"
CHAIN_ID = "0x171"  # PulseChain mainnet, 369.

# crates/litepulse/src/per_head.rs RPC_DEADLINE (25 s) bounds LitePulse's answer;
# RELIABILITY.md P2 gives reading the request and writing the reply the same budget each.
RPC_TIMEOUT_SECONDS = 3 * 25
# crates/litepulse/src/status.rs MAX_HEAD_LAG: readiness allows LitePulse's head to trail the
# network by this many blocks, so a block this far below LitePulse's head is held by both nodes
# even when a load-balanced reference answers from a node that trails by the same amount. The
# search for a block both nodes agree on steps down at most this many blocks further.
PIN_DEPTH_BLOCKS = 3
# MAX_HEAD_LAG blocks of 10 s each (status.rs BLOCK_INTERVAL): after this the head has moved on
# and every peer slot held then has been released (status.rs: holds total at most 18 s).
RETRY_SECONDS = PIN_DEPTH_BLOCKS * 10
# compare.PACE_MS (the Go service's SNAP hedge interval) paces the requests to both nodes.
PACE_SECONDS = PACE_MS / 1000
# pulselite/vendor/github.com/ethereum/go-ethereum/p2p/server.go defaultDialTimeout: the time
# go-pulse gives one TCP dial.
DIAL_TIMEOUT_SECONDS = 15
# Errors that mean this machine refused the connection itself, not that a peer was offline.
BLOCKED_ERRNOS = {errno.ENETUNREACH, errno.EACCES, errno.EPERM}
BOOTNODES = REPOSITORY / "pulselite/vendor/github.com/ethereum/go-ethereum/params/bootnodes.go"
SELECTOR_TOTAL_SUPPLY = "0x18160ddd"  # totalSupply()
SELECTOR_BALANCE_OF = "0x70a08231"  # balanceOf(address)
ABI_WORD_HEX = 64  # One 32-byte ABI word.
STORAGE_SLOTS = ("0x0", "0x1", "0x2")
FEE_PERCENTILES = [25, 50, 75]
LOG_RANGE_BLOCKS = 5
# keccak256("Transfer(address,address,uint256)"), the ERC-20 Transfer event topic.
TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

# Requests go straight to each URL, never through an environment proxy.
OPENER = build_opener(ProxyHandler({}))


class NoReply(Exception):
    """The endpoint gave no JSON-RPC reply (connection, HTTP or decoding failure)."""


def call(url, method, params, timeout=RPC_TIMEOUT_SECONDS):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = Request(url, body, {"content-type": "application/json"})
    try:
        with OPENER.open(request, timeout=timeout) as reply:
            return json.load(reply)
    except (HTTPError, URLError, OSError, ValueError) as error:
        raise NoReply(f"{type(error).__name__}") from error


def value(url, method, params):
    """The result of one call, or None for an error or no reply."""
    try:
        return call(url, method, params).get("result")
    except NoReply:
        return None
    finally:
        time.sleep(PACE_SECONDS)


def get(path, accept="*/*", timeout=RPC_TIMEOUT_SECONDS):
    request = Request(LITEPULSE + path, headers={"accept": accept})
    with OPENER.open(request, timeout=timeout) as reply:
        return reply.status, reply.headers.get("content-type", ""), reply.read()


def classify(ours, theirs):
    """Returns (verdict, notes) for two JSON-RPC replies (dicts, or None for no reply)."""
    if ours is None or theirs is None:
        return "unavailable", ["no reply from " + ("LitePulse" if ours is None else "the reference")]
    if "error" in ours and availability_refusal(ours["error"]):
        return "unavailable", [f"LitePulse: {ours['error'].get('message', '')}"]
    if "error" in ours or "error" in theirs:
        if "error" in ours and "error" in theirs:
            # Two errors agree only as the same execution failure: code, message and revert data.
            fields = ("code", "message", "data")
            mine, other = ({k: e["error"].get(k) for k in fields} for e in (ours, theirs))
            if mine == other:
                return "same", ["both refused"]
            return "different", [f"LitePulse refused {json.dumps(mine)}; the reference {json.dumps(other)}"]
        refused = ours if "error" in ours else theirs
        who = "LitePulse" if refused is ours else "the reference"
        if refused is theirs:
            return "unavailable", [f"{who}: {refused['error'].get('message', '')}"]
        return "different", [f"only {who} refused: {refused['error']}"]
    notes = []
    return ("same" if agree(ours.get("result"), theirs.get("result"), "result", notes) else "different"), notes


def availability_refusal(error):
    """LitePulse could not answer now (a peer, head or history condition), so it executed nothing."""
    message = error.get("message", "")
    return error.get("code") == AVAILABILITY_CODE and any(message.startswith(m) for m in AVAILABILITY_REFUSALS)


def agree(a, b, where, notes):
    """True when every shared key and every list item agrees; records one-sided keys in notes."""
    if isinstance(a, dict) and isinstance(b, dict):
        for key in sorted(a.keys() ^ b.keys()):
            notes.append(f"shape: {where}.{key} only from {'LitePulse' if key in a else 'the reference'}")
        return all(agree(a[key], b[key], f"{where}.{key}", notes) for key in sorted(a.keys() & b.keys()))
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            notes.append(f"{where}: {len(a)} items against {len(b)}")
            return False
        return all(agree(x, y, f"{where}[{i}]", notes) for i, (x, y) in enumerate(zip(a, b)))
    if a != b:
        notes.append(f"{where}: {json.dumps(a)} against {json.dumps(b)}")
        return False
    return True


def succeeded(replies):
    """Both replies carry a result (not an error and not null)."""
    return all(r is not None and "error" not in r and r.get("result") is not None for r in replies)


def pair(method, params, reference):
    """Asks both nodes; retries once after RETRY_SECONDS when the pair is unavailable."""
    for attempt in (1, 2):
        replies = []
        for url in (LITEPULSE, reference):
            try:
                replies.append(call(url, method, params))
            except NoReply:
                replies.append(None)
            time.sleep(PACE_SECONDS)
        verdict, notes = classify(*replies)
        if verdict != "unavailable" or attempt == 2:
            return verdict, notes, replies
        time.sleep(RETRY_SECONDS)


def is_word(result):
    return isinstance(result, str) and result.startswith("0x") and len(result) == 2 + ABI_WORD_HEX


def padded(address):
    return "0x" + address[2:].lower().rjust(ABI_WORD_HEX, "0")


def geth_rewards(reference, number, percentiles):
    """A block's rewards by go-ethereum's eth/gasprice/feehistory.go rule (the Go service's
    pulselite/internal/rpcapi/eth.go rewards), from the reference's block and receipts."""
    block = value(reference, "eth_getBlockByNumber", [number, True])
    receipts = value(reference, "eth_getBlockReceipts", [number])
    if not block or receipts is None or len(receipts) != len(block["transactions"]):
        return None
    if not block["transactions"]:
        return ["0x0"] * len(percentiles)
    base = int(block["baseFeePerGas"], 16)
    tips = []
    for tx, receipt in zip(block["transactions"], receipts):
        if "maxPriorityFeePerGas" in tx:
            tip = min(int(tx["maxPriorityFeePerGas"], 16), int(tx["maxFeePerGas"], 16) - base)
        else:
            tip = int(tx["gasPrice"], 16) - base
        tips.append((tip, int(receipt["gasUsed"], 16)))
    tips.sort(key=lambda item: item[0])  # Stable, as slices.SortStableFunc.
    rewards, index, total = [], 0, tips[0][1]
    for p in percentiles:
        threshold = int(int(block["gasUsed"], 16) * p / 100)
        while total < threshold and index < len(tips) - 1:
            index += 1
            total += tips[index][1]
        rewards.append(hex(tips[index][0]))
    return rewards


def arbitrate_fees(replies, params, reference):
    """For an eth_feeHistory reward difference: (verdict, notes) by go-ethereum's rule, or None."""
    ours, theirs = (r.get("result") for r in replies)
    if not ours or not theirs or ours.get("reward") == theirs.get("reward"):
        return None
    rest = [{k: v for k, v in r.items() if k != "reward"} for r in (ours, theirs)]
    if not agree(rest[0], rest[1], "result", []):
        return None
    notes = []
    oldest = int(ours["oldestBlock"], 16)
    for row, (mine, other) in enumerate(zip(ours["reward"], theirs["reward"])):
        if mine == other:
            continue
        expected = geth_rewards(reference, hex(oldest + row), params[2])
        if expected != mine:
            return "different", [f"result.reward[{row}]: {mine} against the reference {other}; go-ethereum's rule gives {expected}"]
        notes.append(f"arbitrated: result.reward[{row}] {mine} matches go-ethereum's rule; the reference's {other} does not")
    return "same", notes


def shared_block(reference):
    """(number, hash, failure): a block both nodes hold with the same hash and state root."""
    head = int(call(LITEPULSE, "eth_blockNumber", [])["result"], 16)
    for depth in range(PIN_DEPTH_BLOCKS, 2 * PIN_DEPTH_BLOCKS + 1):
        n = hex(head - depth)
        ours, theirs = value(LITEPULSE, "eth_getBlockByNumber", [n, False]), value(reference, "eth_getBlockByNumber", [n, False])
        if not ours or not theirs or ours.get("hash") != theirs.get("hash"):
            continue
        if ours.get("stateRoot") != theirs.get("stateRoot"):
            return n, ours["hash"], f"C7 block {int(n, 16)}: same hash, state roots differ"
        return n, ours["hash"], None
    return None, None, f"no block from {head - PIN_DEPTH_BLOCKS} down to {head - 2 * PIN_DEPTH_BLOCKS} has the same hash on both nodes"


def plan(block, at, reference, caps):
    """The requests for one round, sampled from the transactions of the shared block."""
    n = block["number"]
    txs = [t for t in block.get("transactions", []) if isinstance(t, dict)]
    senders = list(dict.fromkeys(t["from"] for t in txs))[: caps.senders]
    recipients = list(dict.fromkeys(t["to"] for t in txs if t.get("to")))
    contracts, tokens = [], []
    for address in recipients:
        if len(contracts) >= caps.contracts and tokens:
            break
        if value(reference, "eth_getCode", [address, at]) in ("0x", None):
            continue
        if len(contracts) < caps.contracts:
            contracts.append(address)
        if not tokens and is_word(value(reference, "eth_call", [{"to": address, "data": SELECTOR_TOTAL_SUPPLY}, at])):
            tokens.append(address)
    if not tokens:
        # Few transactions can leave no token among the recipients: take one from the block's Transfer logs.
        logs = value(reference, "eth_getLogs", [{"blockHash": block["hash"], "topics": [TRANSFER_TOPIC]}]) or []
        for emitter in dict.fromkeys(log["address"] for log in logs):
            if is_word(value(reference, "eth_call", [{"to": emitter, "data": SELECTOR_TOTAL_SUPPLY}, at])):
                tokens.append(emitter)
                break
    accounts = list(dict.fromkeys(senders + recipients[: caps.recipients]))
    holder = senders[0] if senders else accounts[0] if accounts else "0x" + "00" * 20
    requests = [("C3", "eth_chainId", []), ("C3", "net_version", [])]
    for a in accounts:
        requests += [("C4", "eth_getBalance", [a, at]), ("C4", "eth_getTransactionCount", [a, at])]
    for c in contracts:
        requests.append(("C5", "eth_getCode", [c, at]))
        requests += [("C5", "eth_getStorageAt", [c, slot, at]) for slot in STORAGE_SLOTS]
    for c in dict.fromkeys(tokens + contracts):
        requests.append(("C6", "eth_call", [{"to": c, "data": SELECTOR_TOTAL_SUPPLY}, at]))
        requests.append(("C6", "eth_call", [{"to": c, "data": SELECTOR_BALANCE_OF + padded(holder)[2:]}, at]))
    requests += [("C7", "eth_getBlockByNumber", [n, False]), ("C7", "eth_getBlockByHash", [block["hash"], False]),
                 ("C7", "eth_getBlockReceipts", [n])]
    for t in txs[: caps.transactions]:
        requests += [("C7", "eth_getTransactionByHash", [t["hash"]]), ("C7", "eth_getTransactionReceipt", [t["hash"]])]
    low = hex(int(n, 16) - LOG_RANGE_BLOCKS)
    requests += [("C7", "eth_getLogs", [{"fromBlock": low, "toBlock": n}]),
                 ("C8", "eth_feeHistory", [hex(LOG_RANGE_BLOCKS), n, FEE_PERCENTILES])]
    sizes = {"accounts": len(accounts), "contracts": len(contracts), "tokens": len(tokens), "transactions": len(txs)}
    return requests, tokens, sizes


def one_round(args, out):
    """Runs one round; returns (exit code, whether the block was still canonical on both nodes after it)."""
    n, h, failure = shared_block(args.reference)
    if failure:
        print(f"{args.round}: FAIL {failure}")
        return 1, True
    block = value(LITEPULSE, "eth_getBlockByHash", [h, True])
    if not block:
        print(f"{args.round}: FAIL LitePulse gave no block {h} with its transactions")
        return 1, True
    at = {"blockHash": h, "requireCanonical": True}
    requests, tokens, sizes = plan(block, at, args.reference, args)
    print(f"{args.round}: shared block {int(n, 16)} ({h}); {sizes['accounts']} accounts, {sizes['contracts']} contracts,"
          f" {sizes['tokens']} ERC-20 fixture, {sizes['transactions']} transactions in the block")
    counts = {"same": 0, "different": 0, "unavailable": 0}
    failed = False
    token_calls = {}
    shapes = set()
    with open(out / f"{args.round}.jsonl", "w") as rows:
        for check, method, params in requests:
            verdict, notes, replies = pair(method, params, args.reference)
            if method == "eth_feeHistory" and verdict == "different" and succeeded(replies):
                verdict, notes = arbitrate_fees(replies, params, args.reference) or (verdict, notes)
            if method == "eth_chainId" and replies[0] is not None and replies[0].get("result") != CHAIN_ID:
                verdict, notes = "different", notes + [f"chain ID is not {CHAIN_ID}"]
            if check == "C6" and params[0]["to"] in tokens:
                token_calls.setdefault(params[0]["to"], []).append(verdict == "same" and succeeded(replies))
            counts[verdict] += 1
            failed |= verdict == "different"
            shapes |= {note for note in notes if note.startswith("shape:")}
            rows.write(json.dumps({"check": check, "method": method, "params": params, "verdict": verdict,
                                   "notes": notes, "litepulse": replies[0], "reference": replies[1]}) + "\n")
            if verdict != "same" or any(not note.startswith("shape:") for note in notes):
                print(f"{args.round}: {check} {method}: {verdict}" + "".join(f"\n    {note}" for note in notes))
        try:
            refusal = call(LITEPULSE, "eth_sendRawTransaction", ["0x00"])
        except NoReply:
            refusal = None
        refused = refusal is not None and "error" in refusal and "result" not in refusal
        failed |= not refused
        rows.write(json.dumps({"check": "C9", "method": "eth_sendRawTransaction", "params": ["0x00"],
                               "verdict": "same" if refused else "different", "litepulse": refusal}) + "\n")
    print(f"{args.round}: C9 invalid transaction {'refused' if refused else 'NOT refused'}")
    c6 = any(all(results) and len(results) == 2 for results in token_calls.values())
    failed |= not c6
    print(f"{args.round}: C6 {'PASS' if c6 else 'FAIL'} an ERC-20 fixture answered both calls with matching results")
    for note in sorted(shapes):
        print(f"{args.round}: note {note}")
    after = [value(url, "eth_getBlockByNumber", [n, False]) for url in (LITEPULSE, args.reference)]
    canonical = all(b and b.get("hash") == h for b in after)
    print(f"{args.round}: {'FAIL' if failed else 'PASS'} same {counts['same']}, different {counts['different']}, "
          f"unavailable {counts['unavailable']}; block {'still canonical' if canonical else 'NO LONGER canonical'} on both")
    return (1 if failed else 0), canonical


def command_compare(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    code, canonical = one_round(args, out)
    if not canonical:
        # The chain reorganised under the round, so its answers describe a block that is gone; the
        # runbook asks for the round again before it is scored.
        print(f"{args.round}: the block left the chain during the round; running the round again")
        code, canonical = one_round(args, out)
        code = code or (0 if canonical else 1)
    return code


def command_preflight(_args):
    text = BOOTNODES.read_text()
    declaration = text.split("var PulseChainBootnodes = []string{", 1)[1].split("}", 1)[0]
    endpoints = re.findall(r'enode://[0-9a-f]+@([0-9.]+):(\d+)', declaration)
    reached = blocked = 0
    for host, port in endpoints:
        try:
            socket.create_connection((host, int(port)), timeout=DIAL_TIMEOUT_SECONDS).close()
            reached += 1
        except OSError as error:
            blocked += error.errno in BLOCKED_ERRNOS
    if reached:
        print(f"preflight: PASS TCP connections to {reached} of {len(endpoints)} PulseChain bootnodes")
        return 0
    if blocked == len(endpoints):
        print(f"preflight: BLOCKED this machine refused all {len(endpoints)} peer connections (network unreachable or"
              " not permitted); stop before installing")
        return 2
    print(f"preflight: INCONCLUSIVE no bootnode answered ({blocked} of {len(endpoints)} refused by this machine);"
          " check the network policy before installing")
    return 1


def command_wait_ready(args):
    start = time.time()
    while time.time() < args.deadline:
        try:
            if get("/ready", timeout=READY_POLL_SECONDS)[0] == 200:
                print(f"ready: PASS after {time.time() - start:.0f} s")
                return 0
        except (HTTPError, URLError, OSError):
            pass
        time.sleep(READY_POLL_SECONDS)
    print(f"ready: TIMEOUT after {time.time() - start:.0f} s")
    return 1


def command_surface(_args):
    status, kind, page = get("/", accept="text/html")
    dashboard = status == 200 and "text/html" in kind and b"<title>LitePulse</title>" in page
    status, _, body = get("/api/status")
    ready = status == 200 and isinstance(json.loads(body), dict)
    status, _, metrics = get("/metrics")
    exported = status == 200 and len(metrics) > 0
    ok = dashboard and ready and exported
    print(f"surface: {'PASS' if ok else 'FAIL'} dashboard {dashboard}, /api/status {ready}, /metrics {exported}")
    return 0 if ok else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("preflight")
    commands.add_parser("surface")
    wait = commands.add_parser("wait-ready")
    wait.add_argument("--deadline", type=float, required=True, help="seconds since the epoch")
    compare = commands.add_parser("compare")
    compare.add_argument("--round", required=True)
    compare.add_argument("--out", default="node-test-results")
    compare.add_argument("--reference", default=REFERENCE)
    # Sample sizes are choices, not measurements: they keep a round to a few hundred paced requests.
    compare.add_argument("--senders", type=int, default=10)
    compare.add_argument("--recipients", type=int, default=10)
    compare.add_argument("--contracts", type=int, default=5)
    compare.add_argument("--transactions", type=int, default=5)
    args = parser.parse_args(argv)
    run = {"preflight": command_preflight, "surface": command_surface,
           "wait-ready": command_wait_ready, "compare": command_compare}[args.command]
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
