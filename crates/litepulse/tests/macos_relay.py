#!/usr/bin/env python3
"""Exercise both macOS relay choices with a temporary RPC-only LaunchAgent.

Run in a disposable Apple Silicon desktop account. The install preview
supplies the production RPC arguments. The fixture substitutes its own
binary path, data, loopback ports and static execution peer.
"""
import argparse
from functools import partial
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import secrets
import shutil
import subprocess
import tempfile
import time
from urllib.request import ProxyHandler, build_opener, install_opener

from loopback_faults import until, verify_relay

LAUNCHCTL = "/bin/launchctl"
PREFIX = "io.github.thedarklightx.litepulse"
def fixture_plist(preview, label, installed, data, log, beacon_url, endpoint, enabled):
    """Validate the preview and give its RPC program only loopback fixtures."""
    _, _, body = preview.decode().partition("\n")
    plist, separator, rest = body.partition("\n# Generation settings\n")
    settings, args_marker, args = rest.partition("\n# RPC arguments\n")
    if not separator or not args_marker:
        raise ValueError("expected one LaunchAgent plist, generation settings and RPC arguments")
    agent = plistlib.loads(plist.encode())
    saved = json.loads(settings)
    script_args = json.loads(args)
    if (agent["Label"] != PREFIX or agent["LimitLoadToSessionType"] != "Aqua"
            or agent["EnvironmentVariables"] != {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
            or saved["transactionRelay"] is not enabled):
        raise ValueError("unexpected LaunchAgent settings or relay choice")
    script = Path(agent["ProgramArguments"][-1])
    if (script.name != "launch-agent.sh" or script.parent.parts[-3:] != ("Library", "Application Support", "LitePulse")):
        raise ValueError("unexpected install preview root")
    root = script.parent
    expected_args = [
        str(root / "generations" / "preview" / "bin" / "litepulse"), "--network", "pulsechain",
        "--listen", "127.0.0.1:8545", "--beacon", beacon_url,
        "--datadir", str(root / "data" / "litepulse"), "--disk.watch", str(root / "data" / "lighthouse"),
        "--authrpc.listen", "127.0.0.1:8551", "--authrpc.jwtsecret", str(root / "data" / "jwt.hex"),
    ]
    relay = [] if enabled else ["--no-transaction-relay"]
    if script_args != expected_args + relay:
        raise ValueError(f"unexpected RPC arguments for {'opted-in' if enabled else 'default'} preview: {script_args!r}")
    args = [str(installed), *script_args[1:]]
    for flag, path in (("--datadir", data / "litepulse"), ("--disk.watch", data / "lighthouse"),
                       ("--authrpc.jwtsecret", data / "jwt.hex")):
        args[args.index(flag) + 1] = str(path)
    if not re.fullmatch(r"enode://[0-9a-fA-F]{128}@127\.0\.0\.1:[1-9][0-9]{0,4}", endpoint):
        raise ValueError("peer fixture is not a loopback enode")

    # Let the kernel allocate free loopback ports; Beacon already has one.
    for flag in ("--listen", "--authrpc.listen"):
        args[args.index(flag) + 1] = "127.0.0.1:0"
    path = data / "fixture-peers"
    path.write_text(endpoint + "\n")
    args.extend(("--peers", str(path), "--no-discovery"))
    return {"Label": label, "ProgramArguments": args, "RunAtLoad": True,
            "LimitLoadToSessionType": "Aqua", "EnvironmentVariables": agent["EnvironmentVariables"],
            "ExitTimeOut": agent["ExitTimeOut"], "Umask": agent["Umask"],
            "StandardOutPath": str(log), "StandardErrorPath": str(log)}


def positive_seconds(text):
    seconds = int(text)
    if seconds < 1:
        raise argparse.ArgumentTypeError("needs a positive whole number of seconds")
    return seconds


def unload_allowance(job):
    """Seconds to wait for launchd to remove the job, as the Rust controller allows: the plist's
    ExitTimeOut until launchd sends SIGKILL, then the same again for the killed job to be reaped.
    A killed job runs no handlers, so its teardown is no longer than the orderly exit that
    ExitTimeOut was sized for."""
    timeout = job["ExitTimeOut"]
    if type(timeout) is not int or timeout < 1:
        raise ValueError("the RPC LaunchAgent needs a positive ExitTimeOut")
    return 2 * timeout


def launchctl(seconds, *args):
    """One launchctl call, bounded by the phase it belongs to: startup or unload."""
    return subprocess.run([LAUNCHCTL, *args], check=True, capture_output=True, text=True, timeout=seconds)


def unload_rpc(target, allowance):
    deadline = time.monotonic() + allowance
    launchctl(allowance, "bootout", target)

    def absent():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("launchd did not unload the RPC fixture")
        result = subprocess.run([LAUNCHCTL, "print", target], capture_output=True, text=True, timeout=left)
        if result.returncode == 0:
            return False
        if result.returncode != 113 and "Could not find service" not in result.stderr:
            result.check_returncode()
        return True

    until(absent, deadline - time.monotonic())


def start_rpc(stack, binary, root, beacon, endpoint, enabled, start_timeout):
    instance = "relay-" + secrets.token_hex(8)
    mode = "on" if enabled else "off"
    home = root / f"home-{mode}"
    home.mkdir(mode=0o700)
    install = home / "fixture"
    installed = install / "bin" / "litepulse"
    data = install / "data"
    logs = install / "logs"
    log = logs / "litepulse.log"
    label = f"{PREFIX}-{instance}"
    options = ["--enable-transaction-relay"] if enabled else []
    # Dry-run only needs a Lighthouse path for the plan. The file deliberately
    # does not exist, so the simulated Beacon cannot be mistaken for a real one.
    preview = subprocess.run(
        [binary, "service", "install", "--dry-run", "--lighthouse", home / "not-installed",
         "--listen", "127.0.0.1:8545", "--engine-port", "8551",
         "--beacon-port", str(beacon.server_port), *options],
        cwd=home, check=True, capture_output=True, timeout=start_timeout,
    ).stdout
    for directory in (installed.parent, data / "litepulse", data / "lighthouse", logs):
        directory.mkdir(parents=True, mode=0o700)
    shutil.copy2(binary, installed)
    with open(data / "jwt.hex", "x", opener=lambda name, flags: os.open(name, flags, 0o600)) as jwt:
        jwt.write(secrets.token_hex(32) + "\n")
    job = fixture_plist(preview, label, installed, data, log, beacon.url, endpoint, enabled)
    allowance = unload_allowance(job)
    # Keep generated plists outside the login's LaunchAgents directory. Only the
    # unique fixture RPC label is ever bootstrapped, then booted out on context exit.
    path = home / (job["Label"] + ".plist")
    with path.open("xb") as plan:
        plistlib.dump(job, plan)
    domain = f"gui/{os.getuid()}"
    deadline = time.monotonic() + start_timeout
    launchctl(start_timeout, "bootstrap", domain, str(path))
    stack.callback(unload_rpc, f"{domain}/{job['Label']}", allowance)
    try:
        match = until(
            lambda: log.exists() and re.search(r"LitePulse listening on (127\.0\.0\.1:\d+)", log.read_text()),
            deadline - time.monotonic(),
        )
    except AssertionError as error:
        raise AssertionError(log.read_text() if log.exists() else "RPC LaunchAgent did not start") from error
    return "http://" + match.group(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--peer", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--tmpdir", type=lambda path: Path(path).resolve(), required=True)
    # No measured startup time exists for this fixture on a hosted Mac, so the caller sets it;
    # a start that takes longer fails the fixture.
    parser.add_argument("--start-timeout", type=positive_seconds, required=True, metavar="SECONDS",
                        help="how long the RPC LaunchAgent may take to listen")
    args = parser.parse_args()
    if platform.system() != "Darwin" or platform.machine() != "arm64" or os.getuid() == 0:
        parser.error("use native Python on macOS as the logged-in Apple Silicon desktop user")
    if not __debug__:
        parser.error("do not disable fixture assertions with Python -O")
    install_opener(build_opener(ProxyHandler({})))
    try:
        launchctl(args.start_timeout, "print", f"gui/{os.getuid()}")
        with tempfile.TemporaryDirectory(dir=args.tmpdir, prefix="litepulse-macos-relay-") as temporary:
            verify_relay(args, Path(temporary).resolve(),
                         run_service=partial(start_rpc, start_timeout=args.start_timeout))
    except subprocess.CalledProcessError as error:
        stderr = error.stderr.decode(errors="replace") if isinstance(error.stderr, bytes) else error.stderr
        parser.exit(1, f"{error}: {stderr}\n")


if __name__ == "__main__":
    main()
