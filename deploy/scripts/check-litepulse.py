#!/usr/bin/env python3
"""Run the quickstart from a fresh source snapshot or check a running RPC."""

import argparse
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[2]
BEACON = "http://127.0.0.1:3500"
BALANCE_REQUEST = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "eth_getBalance",
    "params": ["0x" + "0" * 40, "latest"],
}
# Use LitePulse's status cadence for readiness retries (status.rs).
POLL_SECONDS = 5
# The state RPC deadline (per_head.rs) plus one polling interval for HTTP overhead.
PROBE_SECONDS = 25 + POLL_SECONDS
# Match the supervisor grace periods in the Compose file and systemd unit.
STOP_SECONDS = 20


def is_balance_reply(reply, block_hash):
    if not isinstance(reply, dict) or block_hash is None:
        return False
    result = reply.get("result")
    return (
        reply.get("jsonrpc") == "2.0"
        and type(reply.get("id")) is int
        and reply["id"] == BALANCE_REQUEST["id"]
        and "error" not in reply
        and isinstance(result, str)
        and re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,63})", result) is not None
        and re.fullmatch(r"0x[0-9a-fA-F]{64}", block_hash) is not None
    )


def wait_for_balance(url, deadline, service=None):
    url = url.rstrip("/")
    balance = Request(
        url + "/",
        data=json.dumps(BALANCE_REQUEST).encode(),
        headers={"Content-Type": "application/json"},
    )
    last_error = "waiting for readiness"
    while (remaining := deadline - time.monotonic()) > 0:
        if service is not None and service.poll() is not None:
            raise RuntimeError(f"LitePulse exited with status {service.returncode}")
        try:
            with urlopen(url + "/ready", timeout=min(remaining, PROBE_SECONDS)) as ready:
                if ready.status != 200:
                    raise ValueError(f"GET /ready returned {ready.status}")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            with urlopen(balance, timeout=min(remaining, PROBE_SECONDS)) as answer:
                block_hash = answer.headers.get("x-litepulse-state-block-hash")
                reply = json.load(answer)
            if is_balance_reply(reply, block_hash) and time.monotonic() <= deadline:
                return {"balance": reply["result"], "blockHash": block_hash}
            last_error = "eth_getBalance did not return a quantity at a pinned state block"
        except (OSError, ValueError) as error:
            last_error = str(error)
        time.sleep(max(0, min(POLL_SECONDS, deadline - time.monotonic())))
    raise RuntimeError(f"timed out waiting for a verified balance: {last_error}")


def snapshot(destination, worktree):
    if worktree:
        paths = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT
        )
        for path in filter(None, paths.split(b"\0")):
            relative = Path(os.fsdecode(path))
            source = ROOT / relative
            if source.is_file() or source.is_symlink():
                target = destination / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target, follow_symlinks=False)
        return
    with subprocess.Popen(["git", "archive", "HEAD"], cwd=ROOT, stdout=subprocess.PIPE) as archive:
        try:
            subprocess.run(["tar", "-xf", "-"], cwd=destination, stdin=archive.stdout, check=True)
        finally:
            archive.stdout.close()
        if archive.wait() != 0:
            raise RuntimeError("git archive HEAD failed")


def bound_address(log_path, service, deadline):
    with log_path.open(encoding="utf-8", errors="replace") as log:
        while time.monotonic() < deadline:
            for line in log:
                match = re.fullmatch(r"LitePulse listening on (127\.0\.0\.1:[0-9]+)\n", line)
                if match:
                    return match[1]
            if service.poll() is not None:
                raise RuntimeError(f"LitePulse exited with status {service.returncode}")
            time.sleep(min(POLL_SECONDS, max(0, deadline - time.monotonic())))
    raise RuntimeError("timed out waiting for the LitePulse listener")


def stop(service):
    if service.poll() is None:
        service.terminate()
        try:
            service.wait(timeout=STOP_SECONDS)
        except subprocess.TimeoutExpired:
            service.kill()
            service.wait()
            raise RuntimeError("LitePulse exceeded the supervisor shutdown deadline") from None


def source_check(args):
    with tempfile.TemporaryDirectory(prefix="litepulse-") as temporary:
        source = Path(temporary)
        started = time.monotonic()
        snapshot(source, args.worktree)
        print(f"Source snapshot seconds: {time.monotonic() - started:.3f}", flush=True)

        target = Path(os.environ.get("CARGO_TARGET_DIR", source / "target")).resolve()
        started = time.monotonic()
        subprocess.run(
            ["cargo", "build", "--locked", "--release", "-p", "litepulse"],
            cwd=source,
            env={**os.environ, "CARGO_TARGET_DIR": str(target)},
            check=True,
        )
        print(f"Build seconds: {time.monotonic() - started:.3f}", flush=True)

        # The Docker stack, with LitePulse built from the snapshot: lighthouse-pulse needs its Engine API.
        compose = [
            "docker", "compose", "--project-name", source.name, "--env-file", "deploy/.env",
            "-f", "deploy/docker-compose.yml", "-f", "deploy/docker-compose.source.yml",
        ]
        try:
            if args.start_beacon:
                started = time.monotonic()
                subprocess.run(compose + ["up", "-d", "--build", "litepulse", "lighthouse"], cwd=source, check=True)
                print(f"Beacon Compose start seconds: {time.monotonic() - started:.3f}", flush=True)
            log_path = source / "litepulse.log"
            command = [
                str(target / "release/litepulse"), "--beacon", args.beacon or BEACON,
                "--listen", "127.0.0.1:0",
            ]
            started = time.monotonic()
            with log_path.open("wb") as log:
                service = subprocess.Popen(command, cwd=source, stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = started + args.wait
                address = bound_address(log_path, service, deadline)
                result = wait_for_balance("http://" + address, deadline, service)
                result["listen"] = address
                result["launchToBalanceSeconds"] = round(time.monotonic() - started, 3)
                print(json.dumps(result), flush=True)
            except Exception:
                sys.stderr.write(log_path.read_text(encoding="utf-8", errors="replace"))
                raise
            finally:
                stop(service)
        finally:
            if args.start_beacon:
                subprocess.run(compose + ["down", "--volumes"], cwd=source, check=True)


def wait_seconds(value):
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("give a positive number of seconds") from None
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("give a positive number of seconds")
    return seconds


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="mode", required=True)
    source = commands.add_parser("source", help="build and run LitePulse in a fresh folder")
    beacon = source.add_mutually_exclusive_group(required=True)
    beacon.add_argument("--beacon", metavar="URL", help="use an existing Beacon endpoint")
    beacon.add_argument("--start-beacon", action="store_true", help="start a temporary copy of the Docker stack")
    source.add_argument("--worktree", action="store_true", help="check working files instead of committed HEAD")
    rpc = commands.add_parser("rpc", help="check readiness and a balance on a running LitePulse")
    rpc.add_argument("url", metavar="URL")
    for command in (source, rpc):
        command.add_argument("--wait", type=wait_seconds, required=True, metavar="SECONDS")
    args = parser.parse_args()
    try:
        if args.mode == "source":
            source_check(args)
        else:
            started = time.monotonic()
            result = wait_for_balance(args.url, started + args.wait)
            result["waitSeconds"] = round(time.monotonic() - started, 3)
            print(json.dumps(result))
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
