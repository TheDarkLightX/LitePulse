#!/usr/bin/env python3
"""Capture recent LitePulse blocks and replay seeded wallet workload selection."""
import argparse
from collections import defaultdict
from dataclasses import dataclass
import hashlib
from http import HTTPStatus
from http.client import IncompleteRead
from itertools import islice
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    ProxyHandler,
    Request,
    build_opener,
)


VERSION = 1
# Match the recent-block lookback used by upstream's fee suggestion.
RECENT_BLOCKS = 20
# A single transient read stopped an otherwise repeatable conformance sample.
# One extra read per sample covers that fault without multiplying the cohort budget.
SAMPLE_READ_RETRIES = 1
# Allow one failed/unsupported quote probe per requested quote.
QUOTE_ATTEMPTS_PER_REPLICATE = 2
# One sampled block keeps fee history within the captured window.
FEE_HISTORY_BLOCKS = "0x1"
MEDIAN_PERCENTILE = 50
# Two pairs give a nested reserve lookup beyond a one-pair quote.
ROUTE_TOKENS = 3
# A native transfer names a sender and a recipient.
TRANSFER_ACCOUNTS = 2
ABI_WORD = 32
ABI_ADDRESS = 20
ABI_SELECTOR_BYTES = 4  # Leading bytes of Keccak-256 of a function signature.
SELECTOR_HEX_LENGTH = len("0x") + 2 * ABI_SELECTOR_BYTES
ZERO_ADDRESS = "0x" + "00" * ABI_ADDRESS
ZERO_SLOT = "0x" + "00" * ABI_WORD
# Upstream's readiness state probe reads this account at each new head.
WPLS = "0xa1077a294dde1b09bb078844df40758a5d0f9a27"

# Keccak-256 of Transfer(address,address,uint256), including all 32 bytes.
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
# The leading four bytes of Keccak-256 of the respective function signatures.
BALANCE_OF = "0x70a08231"  # balanceOf(address)
QUOTE = "0xd06ca61f"  # getAmountsOut(uint256,address[])
# Signature selector -> (ABI path word, amount-in word, number of head words).
# For payable ETH-input methods, the amount-in is the transaction value.
SWAPS = {
    "0x38ed1739": (2, 0, 5),  # swapExactTokensForTokens
    "0x8803dbee": (2, 1, 5),  # swapTokensForExactTokens
    "0x7ff36ab5": (1, None, 4),  # swapExactETHForTokens
    "0x4a25d94a": (2, 1, 5),  # swapTokensForExactETH
    "0x18cbafe5": (2, 0, 5),  # swapExactTokensForETH
    "0xfb3bdb41": (1, None, 4),  # swapETHForExactTokens
    "0x5c11d795": (2, 0, 5),  # swapExactTokensForTokensSupportingFeeOnTransferTokens
    "0xb6f9de95": (1, None, 4),  # swapExactETHForTokensSupportingFeeOnTransferTokens
    "0x791ac947": (2, 0, 5),  # swapExactTokensForETHSupportingFeeOnTransferTokens
}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def rank(seed, role, candidates):
    def key(candidate):
        encoded = canonical(candidate)
        return hashlib.sha256(canonical([seed, role, candidate]).encode()).digest(), encoded

    return sorted(set(candidates), key=key)


def hex_bytes(value, size=None):
    if not isinstance(value, str) or re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*", value) is None:
        return None
    decoded = bytes.fromhex(value[2:])
    return decoded if size is None or len(decoded) == size else None


def normalized(value, size):
    decoded = hex_bytes(value, size)
    return None if decoded is None else "0x" + decoded.hex()


def word(number):
    return number.to_bytes(ABI_WORD, "big")


def uint_at(data, index):
    return int.from_bytes(data[index * ABI_WORD:(index + 1) * ABI_WORD], "big")


def address_word(value):
    return bytes.fromhex(value[2:]).rjust(ABI_WORD, b"\0")


def unpack_address(data):
    if len(data) != ABI_WORD or any(data[:-ABI_ADDRESS]):
        return None
    value = "0x" + data[-ABI_ADDRESS:].hex()
    return None if value == ZERO_ADDRESS else value


def decode_swap(tx):
    router = normalized(tx.get("to"), ABI_ADDRESS)
    calldata = tx.get("input", "")
    if router in (None, ZERO_ADDRESS) or not isinstance(calldata, str):
        return None
    layout = SWAPS.get(calldata[:SELECTOR_HEX_LENGTH].lower())
    if layout is None:
        return None
    path_word, amount_word, static_words = layout
    args = hex_bytes("0x" + calldata[SELECTOR_HEX_LENGTH:])
    if args is None or len(args) % ABI_WORD or len(args) < static_words * ABI_WORD:
        return None
    offset = uint_at(args, path_word)
    if offset != static_words * ABI_WORD or offset + ABI_WORD > len(args):
        return None
    tail = args[offset:]
    count = uint_at(tail, 0)
    if count < 2 or len(tail) != (count + 1) * ABI_WORD:
        return None
    path = tuple(unpack_address(tail[i:i + ABI_WORD]) for i in
                 range(ABI_WORD, len(tail), ABI_WORD))
    if None in path or any(left == right for left, right in zip(path, path[1:])):
        return None
    if amount_word is None:
        try:
            amount = int(tx.get("value", "0x0"), 16)
        except (TypeError, ValueError):
            return None
    else:
        amount = uint_at(args, amount_word)
    if not 0 < amount < 1 << (ABI_WORD * 8):
        return None
    return router, path, amount


def quote_candidates(seed, transactions):
    swaps = {swap for tx in transactions if (swap := decode_swap(tx)) is not None}
    destinations = defaultdict(set)
    for router, path, _ in swaps:
        for left, right in zip(path, path[1:]):
            destinations[router, left].add(right)
            # The canonical pair contract stores reserves for both directions.
            destinations[router, right].add(left)

    candidates = set()
    for router, path, amount in swaps:
        first, middle = path[:2]
        for last in destinations[router, middle]:
            if first != last:
                candidates.add((router, (first, middle, last), amount))

    # Preserve only the first registered amount per seed-ranked router/path.
    selected = set()
    for router, path, amount in rank(seed, "quote-probe", candidates):
        if (router, path) not in selected:
            selected.add((router, path))
            yield router, path, amount


def pairs(router, path):
    return {(router, *sorted((left, right))) for left, right in zip(path, path[1:])}


def quote_args(router, path, amount, block_number):
    # A two-word static head, then the ABI dynamic address array.
    data = word(amount) + word(2 * ABI_WORD) + word(len(path))
    data += b"".join(address_word(token) for token in path)
    return [{"to": router, "data": QUOTE + data.hex()}, block_number]


def quote_input(params):
    data = params[0]["data"]
    if data.startswith(QUOTE):
        payload = hex_bytes("0x" + data[SELECTOR_HEX_LENGTH:])
        if payload is not None and len(payload) >= ABI_WORD:
            return uint_at(payload, 0)
    return None


def valid_quote(answer, amount):
    data = hex_bytes(answer, (2 + ROUTE_TOKENS) * ABI_WORD)
    return (data is not None and uint_at(data, 0) == ABI_WORD
            and uint_at(data, 1) == ROUTE_TOKENS and uint_at(data, 2) == amount
            and all(uint_at(data, index) > 0 for index in range(2, 2 + ROUTE_TOKENS)))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class RPCError(ValueError):
    pass


class TransientRPCError(RPCError):
    pass


def transient_rpc_error(error):
    # The Go RPC service uses application error -32000 for no head and for a
    # failed peer fetch. eth_getLogs can attach the block number to a receipt error.
    return (isinstance(error, dict) and error.get("code") == -32000
            and isinstance(error.get("message"), str) and re.fullmatch(
                r"no head yet: waiting for the consensus client"
                r"|(?:receipts for #[0-9]+: )?(?:no suitable p2p peers connected|context deadline exceeded)",
                error["message"],
            ) is not None)


def transient_read(error):
    if isinstance(error, HTTPError):
        # The sampler uses its regular pacing. A server asking for its own
        # retry delay can stop this sample without exceeding the cohort budget.
        retry_after = error.headers is not None and error.headers.get("Retry-After") is not None
        return not retry_after and error.code in (
            HTTPStatus.REQUEST_TIMEOUT, HTTPStatus.BAD_GATEWAY,
            HTTPStatus.SERVICE_UNAVAILABLE, HTTPStatus.GATEWAY_TIMEOUT,
        )
    if isinstance(error, URLError):
        error = error.reason
    return isinstance(error, (TimeoutError, ConnectionError, IncompleteRead, TransientRPCError))


class Sampler:
    def __init__(self, url, timeout_ms, pace_ms, *, loopback_only=True, retry_transient_read=False):
        parsed = urlsplit(url)
        if loopback_only and (parsed.scheme != "http"
                or parsed.hostname not in ("127.0.0.1", "::1", "localhost")
                or parsed.username is not None or parsed.fragment):
            raise ValueError("sampler URL must be a loopback HTTP endpoint")
        self.url = url
        self.timeout = timeout_ms / 1000
        self.pace = pace_ms / 1000
        self.next_start = 0.0
        self.request_id = 0
        self.read_retries = SAMPLE_READ_RETRIES if retry_transient_read else 0
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def call(self, method, params):
        while True:
            try:
                return self._read(method, params)
            except (OSError, IncompleteRead, TransientRPCError) as error:
                if not self.read_retries or not transient_read(error):
                    raise
                self.read_retries -= 1
                print(f"workload: retrying transient {method} read after sampler pacing", file=sys.stderr)

    def _read(self, method, params):
        time.sleep(max(0.0, self.next_start - time.monotonic()))
        self.request_id += 1
        body = {"jsonrpc": "2.0", "id": self.request_id, "method": method, "params": params}
        request = Request(self.url, canonical(body).encode(),
                          {"Content-Type": "application/json"})
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                raw = json.load(response)
        finally:
            # Give peers a full pacing interval after each sampler request.
            self.next_start = time.monotonic() + self.pace
        if (not isinstance(raw, dict) or raw.get("id") != self.request_id
                or raw.get("jsonrpc") != "2.0"):
            raise RPCError(f"{method}: invalid JSON-RPC response")
        if ("result" in raw) == ("error" in raw):
            raise RPCError(f"{method}: response must carry one result or error")
        if "error" in raw:
            error = raw["error"]
            error_type = TransientRPCError if transient_rpc_error(error) else RPCError
            raise error_type(f"{method}: {error}")
        return raw["result"]


def verify_header(block):
    if not isinstance(block, dict):
        raise ValueError("missing sampled header")
    number = block.get("number")
    digest = normalized(block.get("hash"), ABI_WORD)
    parent = normalized(block.get("parentHash"), ABI_WORD)
    if not isinstance(number, str) or re.fullmatch(r"0x(?:0|[1-9a-f][0-9a-f]*)", number) is None:
        raise ValueError("missing canonical sampled block number")
    if digest is None or parent is None:
        raise ValueError("missing sampled block hash or parent")
    return number, digest, parent


def sample(sampler, seed, replicates, reserved=None):
    reserved = reserved or {}
    latest = sampler.call("eth_getBlockByNumber", ["latest", False])
    number, digest, _ = verify_header(latest)
    anchor = {"number": number, "hash": digest}
    samples = []
    for offset in range(min(RECENT_BLOCKS, int(number, 16) + 1)):
        block = sampler.call("eth_getBlockByHash", [digest, True])
        block_number, block_hash, parent = verify_header(block)
        if block_hash != digest or int(block_number, 16) != int(number, 16) - offset:
            raise ValueError(f"sample block does not link to anchor {anchor}")
        txs = block.get("transactions")
        if not isinstance(txs, list) or any(not isinstance(tx, dict) for tx in txs):
            raise ValueError(f"missing full transactions for {digest}")
        logs = sampler.call("eth_getLogs", [{"blockHash": digest, "topics": [TRANSFER]}])
        if not isinstance(logs, list) or any(not isinstance(log, dict) for log in logs):
            raise ValueError(f"invalid logs result for {digest}")
        if any(normalized(log.get("blockHash"), ABI_WORD) != digest for log in logs):
            raise ValueError(f"log has wrong block hash for {digest}")
        samples.append({"block": block, "transfer_logs": logs})
        digest = parent

    transactions = (tx for row in samples for tx in row["block"]["transactions"])
    probes = []
    used_pairs = {tuple(pair) for pair in reserved.get("route_pairs", ())}
    passed = 0
    for router, path, amount in quote_candidates(seed, transactions):
        if passed == replicates or len(probes) == replicates * QUOTE_ATTEMPTS_PER_REPLICATE:
            break
        route_pairs = pairs(router, path)
        if route_pairs & used_pairs:
            continue
        params = quote_args(router, path, amount, number)
        probe = {"params": params, "path": path}
        try:
            probe["result"] = sampler.call("eth_call", params)
        except (RPCError, URLError, TimeoutError) as error:
            probe["error"] = str(error)
        if valid_quote(probe.get("result"), amount):
            used_pairs.update(route_pairs)
            passed += 1
        probes.append(probe)

    check_number, recheck, _ = verify_header(sampler.call("eth_getBlockByNumber", [number, False]))
    if (check_number, recheck) != (number, anchor["hash"]):
        raise ValueError(f"sampling anchor reorged: {anchor}")
    return {"version": VERSION, "seed": seed, "replicates": replicates,
            "head_anchor": anchor, "blocks": samples, "quote_probes": probes, "reserved": reserved}


@dataclass(frozen=True)
class Inputs:
    senders: set
    recipients: set
    token_holders: set
    slots: set
    blocks: set
    receipts: set
    logs: set


def extract_inputs(samples):
    inputs = Inputs(set(), set(), set(), set(), set(), set(), set())
    for row in samples:
        block = row["block"]
        number, digest, _ = verify_header(block)
        inputs.blocks.add((number, digest))
        for tx in block["transactions"]:
            sender = normalized(tx.get("from"), ABI_ADDRESS)
            recipient = normalized(tx.get("to"), ABI_ADDRESS)
            tx_hash = normalized(tx.get("hash"), ABI_WORD)
            if sender not in (None, ZERO_ADDRESS, WPLS):
                inputs.senders.add(sender)
            if recipient not in (None, ZERO_ADDRESS, WPLS) and hex_bytes(tx.get("input")):
                inputs.recipients.add(recipient)
            if tx_hash is not None:
                inputs.receipts.add((digest, tx_hash))
            for entry in tx.get("accessList") or ():
                address = normalized(entry.get("address"), ABI_ADDRESS)
                if address in (None, ZERO_ADDRESS, WPLS):
                    continue
                for value in entry.get("storageKeys", ()):
                    slot = normalized(value, ABI_WORD)
                    if slot is not None:
                        inputs.slots.add((address, slot))
        for log in row["transfer_logs"]:
            token = normalized(log.get("address"), ABI_ADDRESS)
            topics = log.get("topics", ())
            # Standard ERC-20 Transfer has two indexed addresses and one data word.
            if (token in (None, ZERO_ADDRESS) or log.get("removed")
                    or len(topics) != 3 or normalized(topics[0], ABI_WORD) != TRANSFER
                    or hex_bytes(log.get("data"), ABI_WORD) is None):
                continue
            inputs.logs.add((digest, token))
            for topic in topics[1:]:
                raw = hex_bytes(topic, ABI_WORD)
                holder = None if raw is None else unpack_address(raw)
                if holder is not None:
                    inputs.token_holders.add((token, holder))
    return inputs


SCENARIO_METHODS = {
    "balance": "eth_getBalance", "nonce": "eth_getTransactionCount", "code": "eth_getCode",
    "storage": "eth_getStorageAt", "token_balance": "eth_call", "router_quote": "eth_call",
    "estimate_transfer": "eth_estimateGas", "gas_price": "eth_gasPrice",
    "priority_fee": "eth_maxPriorityFeePerGas", "fee_history": "eth_feeHistory",
    "block": "eth_getBlockByHash", "receipt": "eth_getTransactionReceipt", "logs": "eth_getLogs",
}


def phases(scenario):
    return ["cold", "warm", "head_change"] if scenario == "balance" else ["cold", "warm"]


def planned_slots(count):
    return [{"scenario": scenario, "method": method, "phases": phases(scenario), "count": count}
            for scenario, method in SCENARIO_METHODS.items()]


def freeze(snapshot, snapshot_sha256):
    if snapshot["version"] != VERSION:
        raise ValueError("unsupported snapshot version")
    seed, replicates = snapshot["seed"], snapshot["replicates"]
    anchor = snapshot["head_anchor"]
    at = anchor["number"]
    inputs = extract_inputs(snapshot["blocks"])
    token_addresses = {token for token, _ in inputs.token_holders} - {WPLS}
    reserved = snapshot.get("reserved", {})
    used_accounts = {WPLS, *reserved.get("accounts", ())}
    used_blocks = set(reserved.get("blocks", ()))
    used_pairs = {tuple(pair) for pair in reserved.get("route_pairs", ())}
    cold, hot, unavailable = [], [], []

    def take(candidates, reserved, key):
        for candidate in candidates:
            keys = set(key(candidate))
            if not keys & reserved:
                reserved.update(keys)
                return candidate
        return None

    def add(replicate, scenario, params, compare=True):
        method = SCENARIO_METHODS[scenario]
        if params is None:
            reason = ("validated two-pair route pool exhausted" if scenario == "router_quote"
                      else "eligible sample pool exhausted")
            unavailable.append({"replicate": replicate, "scenario": scenario, "method": method,
                                "phases": phases(scenario), "reason": reason})
            return None
        case = {"case_id": f"cold/{replicate}/{scenario}", "phase": "cold",
                "scenario": scenario, "method": method, "params": params, "compare": compare}
        cold.append(case)
        return case

    get_token = rank(seed, "token_balance", inputs.token_holders)
    get_storage = rank(seed, "storage-actual", inputs.slots)
    get_storage += [(token, ZERO_SLOT) for token in rank(seed, "storage-base", token_addresses)]
    get_code = rank(seed, "code-token", token_addresses)
    get_code += rank(seed, "code-recipient", inputs.recipients - token_addresses)
    get_logs = rank(seed, "logs", inputs.logs)
    get_receipts = rank(seed, "receipt", inputs.receipts)
    get_blocks = rank(seed, "block", inputs.blocks)
    get_fees = rank(seed, "fee_history", inputs.blocks)
    get_balance = rank(seed, "balance", inputs.senders)
    get_nonce = rank(seed, "nonce", inputs.senders)
    estimate = rank(seed, "estimate_transfer", inputs.senders)
    accepted_quotes = []
    for probe in snapshot["quote_probes"]:
        router, path = probe["params"][0]["to"], probe["path"]
        route_pairs = pairs(router, path)
        if route_pairs & used_pairs or not valid_quote(probe.get("result"), quote_input(probe["params"])):
            continue
        accepted_quotes.append(probe)
        used_pairs.update(route_pairs)
        used_accounts.add(router)
        used_accounts.update(path)
        if len(accepted_quotes) == replicates:
            break
    quotes = iter(probe["params"] for probe in accepted_quotes)

    for replicate in range(replicates):
        balance = take(get_balance, used_accounts, lambda addr: (addr,))
        balance_case = add(replicate, "balance",
                           None if balance is None else [balance, at])
        if balance_case:
            hot.append({**balance_case, "case_id": f"head_change/{replicate}/balance",
                        "phase": "head_change", "head_param": 1})
        nonce = take(get_nonce, used_accounts, lambda addr: (addr,))
        add(replicate, "nonce", None if nonce is None else [nonce, at])
        token = take(get_token, used_accounts, lambda pair: pair)
        add(replicate, "token_balance",
            None if token is None else [{"to": token[0], "data": BALANCE_OF + address_word(token[1]).hex()}, at])
        storage = take(get_storage, used_accounts, lambda pair: (pair[0],))
        add(replicate, "storage",
            None if storage is None else [*storage, at])
        code = take(get_code, used_accounts, lambda addr: (addr,))
        add(replicate, "code", None if code is None else [code, at])
        unused_senders = (sender for sender in estimate if sender not in used_accounts)
        estimate_accounts = list(islice(unused_senders, TRANSFER_ACCOUNTS))
        if len(estimate_accounts) == TRANSFER_ACCOUNTS:
            from_address, to_address = estimate_accounts
            used_accounts.update(estimate_accounts)
            add(replicate, "estimate_transfer",
                [{"from": from_address, "to": to_address, "value": "0x0"}, at])
        else:
            add(replicate, "estimate_transfer", None)
        add(replicate, "router_quote", next(quotes, None))
        add(replicate, "gas_price", [], compare=False)
        add(replicate, "priority_fee", [], compare=False)
        log = take(get_logs, used_blocks, lambda item: (item[0],))
        add(replicate, "logs",
            None if log is None else [{"blockHash": log[0], "address": log[1], "topics": [TRANSFER]}])
        receipt = take(get_receipts, used_blocks, lambda item: (item[0],))
        add(replicate, "receipt",
            None if receipt is None else [receipt[1]])
        block = take(get_blocks, used_blocks, lambda item: (item[1],))
        add(replicate, "block", None if block is None else [block[1], True])
        fee = take(get_fees, used_blocks, lambda item: (item[1],))
        add(replicate, "fee_history",
            None if fee is None else [FEE_HISTORY_BLOCKS, fee[0], [MEDIAN_PERCENTILE]])

    warm = [{**case, "case_id": case["case_id"].replace("cold/", "warm/", 1), "phase": "warm"}
            for case in cold]
    return {"version": VERSION, "seed": seed, "snapshot_sha256": snapshot_sha256,
            "replicates": replicates, "head_anchor": anchor, "unavailable": unavailable,
            "requests": cold + warm + hot,
            "reservations": {"accounts": sorted(used_accounts), "blocks": sorted(used_blocks),
                             "route_pairs": sorted(used_pairs)}}


def positive(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="command", required=True)
    sample_parser = modes.add_parser("sample")
    sample_parser.add_argument("--rpc", required=True)
    sample_parser.add_argument("--seed", required=True)
    sample_parser.add_argument("--replicates", type=positive, required=True)
    sample_parser.add_argument("--timeout-ms", type=positive, required=True)
    sample_parser.add_argument("--pace-ms", type=positive, required=True)
    sample_parser.add_argument("--retry-transient-read", action="store_true",
                               help="allow one paced retry for a transient sampling read")
    sample_parser.add_argument("--previous-workload", type=Path,
                               help="carry cold-key reservations from the previous cohort")
    sample_parser.add_argument("--out", type=Path, required=True)
    freeze_parser = modes.add_parser("freeze")
    freeze_parser.add_argument("--snapshot", type=Path, required=True)
    freeze_parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    try:
        if args.command == "sample":
            reserved = (json.loads(args.previous_workload.read_text())["reservations"]
                        if args.previous_workload else None)
            data = sample(Sampler(args.rpc, args.timeout_ms, args.pace_ms,
                                  retry_transient_read=args.retry_transient_read),
                          args.seed, args.replicates, reserved)
        else:
            raw = args.snapshot.read_bytes()
            data = freeze(json.loads(raw), hashlib.sha256(raw).hexdigest())
        with args.out.open("x", encoding="utf-8") as output:
            json.dump(data, output, sort_keys=True, indent=2)
            output.write("\n")
    except (KeyError, TypeError, ValueError, OSError, IncompleteRead) as error:
        print(f"workload: {error}", file=sys.stderr)
        return 1
    if data.get("unavailable"):
        print(f"workload: {len(data['unavailable'])} unavailable replicate/scenarios", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
