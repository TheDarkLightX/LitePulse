#!/usr/bin/env python3
"""Exercise both relay settings of the generated macOS RPC LaunchAgent.

Run as the logged-in Apple Silicon desktop user. The paired Beacon plist is
never loaded. Both the Beacon HTTP endpoint and the sole static execution peer
are local fixtures. There is no connection to a public RPC or execution peer.
"""
import argparse
import os
from pathlib import Path
import platform
import plistlib
import re
import secrets
import shutil
import subprocess
import tempfile
from urllib.request import ProxyHandler, build_opener, install_opener

from loopback_faults import GRACE, until, verify_relay

LAUNCHCTL = "/bin/launchctl"
PREFIX = "io.github.thedarklightx.litepulse"
START_TIMEOUT = 20  # Generated RPC plist's ExitTimeOut; also bounds startup here.
# Deliberate allowlist: a future plist that can change fixture isolation needs
# manual review before any of its arguments or environment reach launchd.
RPC_KEYS = {
    "Label", "LimitLoadToSessionType", "ProgramArguments", "EnvironmentVariables",
    "KeepAlive", "ThrottleInterval", "ExitTimeOut", "Umask", "StandardOutPath", "StandardErrorPath",
}


def rpc_plist(preview, label):
    documents = re.findall(rb"<\?xml\b.*?</plist>", preview, re.DOTALL)
    plans = [plistlib.loads(document) for document in documents]
    if len(plans) != 2 or any(not isinstance(plan, dict) for plan in plans):
        raise ValueError("expected exactly two LaunchAgent plists in the install preview")
    by_label = {plan.get("Label"): plan for plan in plans}
    if set(by_label) != {f"{label}.rpc", f"{label}.beacon"}:
        raise ValueError("install preview does not match the isolated instance")
    return by_label[f"{label}.rpc"]


def fixture_plist(preview, label, installed, data, log, beacon_url, endpoint, enabled):
    """Change only the listeners' ports and peer roster, never the relay flag."""
    job = rpc_plist(preview, label)
    if set(job) != RPC_KEYS or job["EnvironmentVariables"] != {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}:
        raise ValueError("unrecognized RPC LaunchAgent settings")
    if (job["LimitLoadToSessionType"] != "Aqua" or job["KeepAlive"] is not True or
            job["StandardOutPath"] != str(log) or job["StandardErrorPath"] != str(log)):
        raise ValueError("unexpected RPC launch policy or log destination")

    expected_args = [
        str(installed), "--network", "pulsechain",
        "--listen", "127.0.0.1:8545", "--beacon", beacon_url,
        "--datadir", str(data / "litepulse"), "--disk.watch", str(data / "lighthouse"),
        "--authrpc.listen", "127.0.0.1:8551", "--authrpc.jwtsecret", str(data / "jwt.hex"),
    ]
    relay = [] if enabled else ["--no-transaction-relay"]
    args = job["ProgramArguments"]
    if args != expected_args + relay:
        raise ValueError(f"unexpected RPC arguments for {'opted-in' if enabled else 'default'} preview: {args!r}")
    if not re.fullmatch(r"enode://[0-9a-fA-F]{128}@127\.0\.0\.1:[1-9][0-9]{0,4}", endpoint):
        raise ValueError("peer fixture is not a loopback enode")

    # Let the kernel allocate free loopback ports; Beacon already has one.
    for flag in ("--listen", "--authrpc.listen"):
        args[args.index(flag) + 1] = "127.0.0.1:0"
    path = data / "fixture-peers"
    path.write_text(endpoint + "\n")
    args.extend(("--peers", str(path), "--no-discovery"))
    return job


def launchctl(*args):
    return subprocess.run([LAUNCHCTL, *args], check=True, capture_output=True, text=True,
                          timeout=START_TIMEOUT + GRACE)


def unload_rpc(target):
    launchctl("bootout", target)

    def absent():
        result = subprocess.run([LAUNCHCTL, "print", target], capture_output=True, text=True,
                                timeout=START_TIMEOUT)
        if result.returncode == 0:
            return False
        if result.returncode != 113 and "Could not find service" not in result.stderr:
            result.check_returncode()
        return True

    until(absent, START_TIMEOUT + GRACE)


def start_rpc(stack, binary, root, beacon, endpoint, enabled):
    instance = "relay-" + secrets.token_hex(8)
    mode = "on" if enabled else "off"
    home = root / f"home-{mode}"
    home.mkdir(mode=0o700)
    library = home / "Library"
    install = library / "Application Support" / f"LitePulse-{instance}"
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
        cwd=home, check=True, capture_output=True, timeout=START_TIMEOUT,
        env=dict(os.environ, LITEPULSE_MACOS_INSTANCE=instance, LITEPULSE_MACOS_HOME=str(home)),
    ).stdout
    for directory in (installed.parent, data / "litepulse", data / "lighthouse", logs):
        directory.mkdir(parents=True, mode=0o700)
    shutil.copy2(binary, installed)
    with open(data / "jwt.hex", "x", opener=lambda name, flags: os.open(name, flags, 0o600)) as jwt:
        jwt.write(secrets.token_hex(32) + "\n")
    job = fixture_plist(preview, label, installed, data, log, beacon.url, endpoint, enabled)
    # Keep generated plists outside the login's LaunchAgents directory. Only the
    # unique fixture RPC label is ever bootstrapped, then booted out on context exit.
    path = home / (job["Label"] + ".plist")
    with path.open("xb") as plan:
        plistlib.dump(job, plan)
    domain = f"gui/{os.getuid()}"
    launchctl("bootstrap", domain, str(path))
    stack.callback(unload_rpc, f"{domain}/{job['Label']}")
    try:
        match = until(
            lambda: log.exists() and re.search(r"LitePulse listening on (127\.0\.0\.1:\d+)", log.read_text()),
            START_TIMEOUT,
        )
    except AssertionError as error:
        raise AssertionError(log.read_text() if log.exists() else "RPC LaunchAgent did not start") from error
    return "http://" + match.group(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--peer", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--tmpdir", type=lambda path: Path(path).resolve(), required=True)
    args = parser.parse_args()
    if platform.system() != "Darwin" or platform.machine() != "arm64" or os.getuid() == 0:
        parser.error("use native Python on macOS as the logged-in Apple Silicon desktop user")
    if not __debug__:
        parser.error("do not disable fixture assertions with Python -O")
    install_opener(build_opener(ProxyHandler({})))
    try:
        launchctl("print", f"gui/{os.getuid()}")
        with tempfile.TemporaryDirectory(dir=args.tmpdir, prefix="litepulse-macos-relay-") as temporary:
            verify_relay(args, Path(temporary).resolve(), run_service=start_rpc)
    except subprocess.CalledProcessError as error:
        stderr = error.stderr.decode(errors="replace") if isinstance(error.stderr, bytes) else error.stderr
        parser.exit(1, f"{error}: {stderr}\n")


if __name__ == "__main__":
    main()
