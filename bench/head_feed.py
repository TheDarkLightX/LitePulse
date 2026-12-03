#!/usr/bin/env python3.12
"""Relay execution head hashes from loopback Beacon REST to one local Engine API."""

import argparse
import base64
import hmac
from http.client import HTTPException
from ipaddress import ip_address
import json
from pathlib import Path
import re
import time
from urllib.parse import urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


# The Go Beacon follower interval (pulselite/cmd/pulselite/main.go:302).
FOLLOW_SECONDS = 10
# The Go Engine header lookup budget (pulselite/internal/engineapi/api.go:404).
LOCAL_TIMEOUT_SECONDS = 5
HEAD_ROUTE = "/eth/v1/beacon/blinded_blocks/head"
HASH_BYTES = 32  # Engine block hashes are 256 bits.
JWT_BYTES = 32  # The Engine API requires a 256-bit HS256 shared secret.
ZERO_HASH = "0x" + "00" * HASH_BYTES
RPC_ID = "litepulse-head-feed"
PAYLOAD_STATUSES = ("VALID", "INVALID", "SYNCING", "ACCEPTED", "INVALID_BLOCK_HASH")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class FeedError(ValueError):
    """An observation category safe to put in a result folder."""


def local_url(value):
    try:
        parts = urlsplit(value)
        host = "127.0.0.1" if parts.hostname == "localhost" else parts.hostname
        address = ip_address(host)
        port = parts.port
        if (parts.scheme != "http" or not address.is_loopback or parts.username is not None
                or "?" in value or "#" in value or port == 0):
            raise ValueError
    except ValueError:
        raise argparse.ArgumentTypeError("expected a loopback HTTP URL") from None
    authority = f"[{address}]" if address.version == 6 else str(address)
    if port is not None:
        authority = f"{authority}:{port}"
    return urlunsplit(("http", authority, parts.path.rstrip("/"), "", ""))


def load_secret(path):
    try:
        encoded = path.read_text(encoding="ascii").strip().removeprefix("0x")
        if re.fullmatch(rf"[0-9a-fA-F]{{{2 * JWT_BYTES}}}", encoded):
            return bytes.fromhex(encoded)
    except (OSError, UnicodeError):
        pass
    raise FeedError("jwt_unavailable_or_invalid")


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def token(secret, issued_at):
    header = b64(b'{"alg":"HS256","typ":"JWT"}')
    claims = b64(json.dumps({"iat": issued_at}, separators=(",", ":")).encode("ascii"))
    message = header + b"." + claims
    return (message + b"." + b64(hmac.digest(secret, message, "sha256"))).decode("ascii")


def read_json(http, request, endpoint):
    try:
        with http.open(request, timeout=LOCAL_TIMEOUT_SECONDS) as response:
            return json.load(response)
    except (OSError, HTTPException):
        raise FeedError(f"{endpoint}_http_failed") from None
    except (ValueError, RecursionError):
        raise FeedError(f"{endpoint}_invalid_json") from None


def forward(http, beacon, engine, jwt):
    response = read_json(http, Request(beacon + HEAD_ROUTE, headers={"Accept": "application/json"}), "beacon")
    try:
        body = response["data"]["message"]["body"]
        payload = body.get("execution_payload_header") or body.get("execution_payload")
        head = payload["block_hash"]
    except (AttributeError, KeyError, TypeError):
        raise FeedError("beacon_missing_head") from None
    if not isinstance(head, str) or not re.fullmatch(rf"0x[0-9a-fA-F]{{{2 * HASH_BYTES}}}", head) or head == ZERO_HASH:
        raise FeedError("beacon_invalid_head")

    rpc = {
        "jsonrpc": "2.0", "id": RPC_ID, "method": "engine_forkchoiceUpdatedV2",
        "params": [{"headBlockHash": head, "safeBlockHash": ZERO_HASH,
                    "finalizedBlockHash": ZERO_HASH}, None],
    }
    request = Request(engine, json.dumps(rpc).encode("ascii"), {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + token(load_secret(jwt), int(time.time())),
    })
    response = read_json(http, request, "engine")
    try:
        if response["jsonrpc"] != "2.0" or response["id"] != RPC_ID or "error" in response:
            raise FeedError("engine_refused_forkchoice")
        status = response["result"]["payloadStatus"]["status"]
    except (KeyError, TypeError):
        raise FeedError("engine_invalid_response") from None
    if status not in PAYLOAD_STATUSES:
        raise FeedError("engine_invalid_response")
    return {"head": head, "status": status}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--beacon", required=True, type=local_url)
    parser.add_argument("--engine", required=True, type=local_url)
    parser.add_argument("--jwt", required=True, type=Path)
    args = parser.parse_args()
    http = build_opener(ProxyHandler({}), NoRedirect())
    while True:
        started = time.monotonic()
        try:
            observation = forward(http, args.beacon, args.engine, args.jwt)
        except FeedError as error:
            observation = {"error": str(error)}
        print(json.dumps(observation), flush=True)
        time.sleep(max(0, FOLLOW_SECONDS - (time.monotonic() - started)))


if __name__ == "__main__":
    main()
