#!/usr/bin/env python3
"""Run and seal a paired LitePulse comparison on Linux."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, build_opener

from freeze_workload import NoRedirect, Sampler, positive, planned_slots
from scan_results import sanitize
from head_feed import FOLLOW_SECONDS, LOCAL_TIMEOUT_SECONDS
from report import write_report

HERE = Path(__file__).resolve().parent
ARMS = ("upstream", "candidate")
SCHEMA = "litepulse-compare-v1"
WORKLOAD_SEED = "litepulse/paired/v1"
# pulselite/internal/p2pnet/node.go:862, the SNAP hedge interval.
PACE_MS = 500
# pulselite/internal/config/config.go:131 plus cmd/pulselite/main.go:344 and
# the comparison's one-second loopback transport allowance.
RPC_TIMEOUT_MS = 26_000
# pulselite/internal/status/status.go:35,42,189.
HEAD_WAIT_MS = 90_000
READY_POLL_SECONDS = 5
# Vendor p2p/server.go:53,857 (30 seconds) and p2p/dial.go:41-43 (35).
DIAL_GAP_SECONDS = 35
# pulselite/cmd/pulselite/main.go:466 and crates/litepulse/src/runtime.rs:24
# give handlers ten seconds, plus the same one-second local exit allowance.
STOP_SECONDS = 11
STAT_BLOCK_BYTES = 512  # Linux stat(2) st_blocks unit.
KIB = 1024  # Linux /proc labels its KiB counters kB.
POLL_SECONDS = PACE_MS / 1000
GO_LISTENER = re.compile(r'HTTP server started.*?server="?(engine|rpc|metrics)"?\s+addr="?(127\.0\.0\.1:[1-9][0-9]*)')
RUST_LISTENER = re.compile(r"^LitePulse listening on (127\.0\.0\.1:[1-9][0-9]*)", re.M)
# Keys controlled by the runner. Extra flags keep their original order and spelling.
GO_RESERVED = {"mode", "beacon", "datadir", "upstream", "p2p.bootnodes", "p2p.fixed-peers",
               "p2p.nat", "rpc.addr", "rpc.port", "authrpc.addr", "authrpc.port",
               "authrpc.jwtsecret", "metrics.addr", "log.level"}
RUST_RESERVED = {"beacon", "listen", "peers", "datadir", "authrpc.listen", "authrpc.jwtsecret", "help",
                 "no-transaction-relay"}
SHARED_LIMITS = {"state.window", "headers.window", "logs.window", "blocks.window", "disk.limit", "disk.total-limit"}


class Stopped(RuntimeError):
    pass


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def json_file(path, data):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(data, sort_keys=True, indent=2, allow_nan=False) + "\n")
    temporary.replace(path)


def append_row(path, row):
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(row, sort_keys=True, allow_nan=False) + "\n")


def cpu_set(value):
    try:
        cpus = set()
        for field in value.split(","):
            ends = field.split("-")
            if len(ends) == 1:
                cpus.add(int(ends[0]))
            elif len(ends) == 2:
                start, end = map(int, ends)
                if not 0 <= start <= end < (os.cpu_count() or 1):
                    raise ValueError
                cpus.update(range(start, end + 1))
            else:
                raise ValueError
        if not cpus or not cpus <= os.sched_getaffinity(0):
            raise ValueError
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected a CPU list within the runner affinity") from error
    return sorted(cpus)


def url(value):
    parsed = urlsplit(value)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username is not None
            or parsed.fragment or parsed.query):
        raise argparse.ArgumentTypeError("expected an HTTP(S) URL without credentials, query or fragment")
    return value.rstrip("/")


def free_bytes(value):
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return number


def beacon_url(value):
    result = url(value)
    parsed = urlsplit(result)
    try:
        valid = (parsed.scheme == "http" and not parsed.path and parsed.port
                 and ipaddress.ip_address(parsed.hostname).is_loopback and "%" not in parsed.hostname)
    except ValueError:
        valid = False
    if not valid:
        raise argparse.ArgumentTypeError("expected a numeric loopback HTTP Beacon origin with a port")
    return result


def machine():
    proc = Path("/proc/cpuinfo").read_text()
    model = next((line.partition(":")[2].strip() for line in proc.splitlines()
                  if line.startswith("model name")), platform.machine())
    mem = proc_fields(Path("/proc/meminfo")).get("MemTotal")
    release = platform.freedesktop_os_release() if Path("/etc/os-release").exists() else {}
    return {"cpu_model": model, "logical_cpus": os.cpu_count(),
            "available_cpus": len(os.sched_getaffinity(0)), "memory_bytes": kib_bytes(mem),
            "os": release.get("PRETTY_NAME", platform.system()), "kernel": platform.release(),
            "architecture": platform.machine()}


def proc_fields(path):
    return dict(line.split(":", 1) for line in path.read_text().splitlines() if ":" in line)


def kib_bytes(value):
    return int(value.split()[0]) * KIB if value else None


def allocated_bytes(root):
    seen = set()
    total = 0
    for parent, directories, files in os.walk(root, followlinks=False):
        for path in (Path(parent), *(Path(parent) / name for name in files + directories)):
            try:
                stat = path.lstat()
            except FileNotFoundError:
                continue  # Service can retire files during sampling.
            key = (stat.st_dev, stat.st_ino)
            if key not in seen:
                seen.add(key)
                total += stat.st_blocks * STAT_BLOCK_BYTES
    return total


def resource(process, directory, binary):
    proc = Path("/proc") / str(process.pid)
    try:
        status = proc_fields(proc / "status")
        # The command name in /proc/PID/stat can contain spaces or ')'.
        stat = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    except (FileNotFoundError, ProcessLookupError):
        return None
    try:
        rollup = proc_fields(proc / "smaps_rollup")
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        rollup = {}
    # /proc/PID/stat fields 14 and 15, after excluding pid and comm.
    cpu_ticks = int(stat[11]) + int(stat[12])
    return {"rss_rollup_bytes": kib_bytes(rollup.get("Rss")), "rss_status_bytes": kib_bytes(status.get("VmRSS")),
            "rss_high_water_bytes": kib_bytes(status.get("VmHWM")), "threads": int(status["Threads"]),
            "cpu_seconds": cpu_ticks / os.sysconf("SC_CLK_TCK"), "allocated_bytes": allocated_bytes(directory),
            "binary_bytes": binary["bytes"]}


def pin(command, cpus):
    return ["taskset", "--cpu-list", ",".join(map(str, cpus)), *command]


def extra_limits(tokens, reserved):
    limits = {}
    for token in tokens:
        if token.startswith("-"):
            flag, _, inline = token.lstrip("-").partition("=")
            if flag in reserved or not flag or flag in {"h", "help"}:
                raise ValueError(f"service argument reserved by runner: {flag}")
    # Go accepts equals and separate values. Rust accepts separate values.
    for i, token in enumerate(tokens):
        flag, eq, inline = token.lstrip("-").partition("=")
        if token.startswith("-") and flag in SHARED_LIMITS:
            if flag in limits or (not eq and (i + 1 == len(tokens) or tokens[i + 1].startswith("-"))):
                raise ValueError(f"missing or duplicate limit: {flag}")
            limits[flag] = inline if eq else tokens[i + 1]
    return limits


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="mode", required=True)
    launch = modes.add_parser("spawn", help="start and supervise both services")
    attach = modes.add_parser("attach", help="compare existing HTTP endpoints")
    for mode in (launch, attach):
        mode.add_argument("--driver", type=Path, required=True)
        mode.add_argument("--out", type=Path, required=True)
        mode.add_argument("--driver-cpus", type=cpu_set, required=True)
        mode.add_argument("--traced", action="store_true", help="retain observations and suppress speed ratios")
        mode.add_argument("--sampler", type=url, help="ready loopback RPC used to sample new cases")
        mode.add_argument("--replicates", type=positive)
        mode.add_argument("--cohorts", type=positive)
        mode.add_argument("--targets", type=Path, help="prior summary.json's per-stratum sample targets")
        mode.add_argument("--startup-seconds", type=positive,
                          help="deadline for listeners and first readiness, per service, from its start")
        mode.add_argument("--min-free-bytes", type=free_bytes, required=True,
                          help="stop when the root or output filesystem has less free space; 0 disables the guard")
        mode.add_argument("--timeout-ms", type=positive,
                          help="shared driver and sampler deadline (default 26000)")
    launch.add_argument("--go", type=Path, required=True)
    launch.add_argument("--rust", type=Path, required=True)
    launch.add_argument("--beacon", type=beacon_url, required=True)
    launch.add_argument("--peers", type=Path, required=True)
    launch.add_argument("--go-cpus", type=cpu_set, required=True)
    launch.add_argument("--rust-cpus", type=cpu_set, required=True)
    launch.add_argument("--go-arg", action="append", default=[])
    launch.add_argument("--rust-arg", action="append", default=[])
    attach.add_argument("--upstream", type=url, required=True)
    attach.add_argument("--candidate", type=url, required=True)
    attach.add_argument("--upstream-ready", type=url)
    attach.add_argument("--candidate-ready", type=url)
    attach.add_argument("--workload", action="append", type=Path, default=[],
                        help="one already frozen workload per cohort, in order")
    return cli


class Comparison:
    def __init__(self, args, out, private, peers):
        self.args = args
        self.out = out
        self.private = private
        self.children = {}
        self.logs = {}
        self.rpc = {}
        self.ready_urls = {}
        self.process_started = {}
        self.live_guard = False
        self.next_ready_check = 0
        self.interrupted = None
        self.http = build_opener(ProxyHandler({}), NoRedirect())
        self.path_aliases = {str(private): "private", str(out): ".", str(HERE): "tools"}
        self.manifest = {"schema": SCHEMA, "mode": args.mode, "traced": args.traced, "started_utc": utc(),
                         "status": "running", "machine": machine(), "commands": [], "steps": [],
                         "binaries": {}, "cohorts": [], "listeners": {}, "ready_seconds": {},
                         "profile": {"pace_ms": PACE_MS, "timeout_ms": args.timeout_ms, "head_wait_ms": HEAD_WAIT_MS,
                                     "startup_seconds": args.startup_seconds, "readiness_poll_seconds": READY_POLL_SECONDS,
                                     "min_free_bytes": args.min_free_bytes, "driver_cpus": args.driver_cpus,
                                     "replicates": args.replicates}}
        source = subprocess.run(["git", "rev-parse", "HEAD"], cwd=HERE, text=True, capture_output=True)
        self.manifest["commit"] = source.stdout.strip() if source.returncode == 0 else None
        status = subprocess.run(["git", "--no-optional-locks", "status", "--porcelain"], cwd=HERE,
                                text=True, capture_output=True)
        self.manifest["dirty"] = bool(status.stdout.strip()) if status.returncode == 0 else None
        self.bin_paths = {"driver": args.driver}
        if args.mode == "spawn":
            self.bin_paths.update(upstream=args.go, candidate=args.rust)
            self.manifest["profile"].update(go_cpus=args.go_cpus, rust_cpus=args.rust_cpus,
                                            peer_count=len(peers), go_args=list(map(self.clean_arg, args.go_arg)),
                                            rust_args=list(map(self.clean_arg, args.rust_arg)),
                                            dial_gap_seconds=DIAL_GAP_SECONDS if peers else 0,
                                            head_feed_interval_seconds=FOLLOW_SECONDS,
                                            head_feed_timeout_seconds=LOCAL_TIMEOUT_SECONDS,
                                            offline_refusal_fixture=not peers)
        for role, binary in self.bin_paths.items():
            self.path_aliases[str(binary)] = f"inputs/{role}"
            self.manifest["binaries"][role] = {"sha256": sha256(binary), "bytes": binary.stat().st_size,
                                               "version": None}
        self.path_aliases[sys.executable] = "python3.12"
        if args.targets:
            target_summary = json.loads(args.targets.read_text())
            self.manifest["targets_sha256"] = sha256(args.targets)
            self.manifest["targets"] = [
                {**{key: item[key] for key in ("endpoint", "phase", "scenario", "method")},
                 "target": item["full_run_target"]}
                for item in target_summary["strata"] if item.get("full_run_target") is not None
            ]
        for index in range(args.cohorts):
            name = f"cohort-{index + 1:04d}"
            item = {"directory": name, "status": "planned", "anchor_before": None, "anchor_after": None}
            if args.replicates:
                item["planned"] = planned_slots(args.replicates)
            self.manifest["cohorts"].append(item)
        self.save()

    def clean_arg(self, value):
        text = str(value)
        for source, alias in sorted(self.path_aliases.items(), key=lambda item: -len(item[0])):
            if text == source or text.startswith(source + "/"):
                return alias + text[len(source):]
            if "=" in text:
                flag, field = text.split("=", 1)
                if field == source or field.startswith(source + "/"):
                    return flag + "=" + alias + field[len(source):]
        # A raw external URL may include a DNS hostname or route credentials.
        if "://" in text and not text.startswith(("http://127.", "http://[::1]", "http://localhost")):
            flag, separator, _ = text.partition("=")
            return flag + separator + "<endpoint>" if separator and flag.startswith("-") else "<endpoint>"
        flag, separator, value = text.partition("=")
        path = value if separator and flag.startswith("-") else text
        if path.startswith("/") and not path.startswith("//"):
            return (flag + "=" if path == value and separator else "") + "inputs/external-path"
        return sanitize(text)

    def save(self):
        json_file(self.out / "manifest.json", self.manifest)

    @contextmanager
    def step(self, name):
        entry = {"step": name, "started_utc": utc()}
        self.manifest["steps"].append(entry)
        started = time.monotonic()
        try:
            yield
        except BaseException:
            entry["status"] = "stopped"
            raise
        else:
            entry["status"] = "complete"
        finally:
            entry.update(ended_utc=utc(), seconds=time.monotonic() - started)
            self.save()

    def start(self, name, command, cpus, *, env=None, output=None):
        self.check_disk()
        entry = {"step": name, "argv": [self.clean_arg(arg) for arg in pin(command, cpus)], "started_utc": utc()}
        if env is not None and "PULSELITE_TRACE" in env:
            entry["environment"] = {"PULSELITE_TRACE": self.clean_arg(env["PULSELITE_TRACE"])}
        self.manifest["commands"].append(entry)
        self.save()
        log = output or self.private / f"{name}.log"
        if output is None:
            self.logs[name] = log
        with log.open("wb") as stream:
            process = subprocess.Popen(pin(command, cpus), cwd=self.out, env=env,
                                       stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
        self.children[name] = (process, entry)
        self.process_started[name] = time.monotonic()
        return process

    def reap(self, name, *, stop=False):
        process, entry = self.children.pop(name)
        if stop and process.poll() is None:
            process.terminate()
        try:
            entry["exit"] = process.wait(timeout=STOP_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            entry["exit"] = process.wait()
            entry["forced_kill"] = True
        entry["ended_utc"] = utc()
        self.save()
        return entry["exit"]

    def check_disk(self):
        if self.interrupted is not None:
            raise Stopped(f"interrupted by {signal.Signals(self.interrupted).name}")
        for path in (Path("/"), self.out):
            if shutil.disk_usage(path).free < self.args.min_free_bytes:
                raise Stopped("disk free-space guard tripped")

    def http_ready(self, endpoint, timeout=LOCAL_TIMEOUT_SECONDS):
        try:
            with self.http.open(endpoint, timeout=timeout) as response:
                return response.status == 200
        except (OSError, ValueError, HTTPException):
            return False

    def readiness(self, endpoints, label, deadline=None):
        results = {}
        for arm, endpoint in endpoints.items():
            timeout = LOCAL_TIMEOUT_SECONDS
            if deadline is not None:
                timeout = min(timeout, deadline - time.monotonic())
            ok = timeout > 0 and self.http_ready(endpoint, timeout)
            results[arm] = ok
            append_row(self.out / "readiness.jsonl", {"sample": label, "role": arm, "utc": utc(), "ready": ok})
        return results

    def guard(self):
        self.check_disk()
        for name in (*ARMS, "head-feed"):
            if name in self.children and self.children[name][0].poll() is not None:
                raise Stopped(f"{name} exited before the schedule ended")
        now = time.monotonic()
        if self.live_guard and now >= self.next_ready_check:
            self.next_ready_check = now + READY_POLL_SECONDS
            if not all(self.readiness(self.ready_urls, "guard").values()):
                raise Stopped("readiness lost during the comparison")

    def wait_process(self, name):
        process = self.children[name][0]
        while process.poll() is None:
            self.guard()
            time.sleep(POLL_SECONDS)
        if self.reap(name):
            raise Stopped(f"{name} returned a failure status")

    def listeners(self, name, parse):
        deadline = self.process_started[name] + self.args.startup_seconds
        while time.monotonic() < deadline:
            self.guard()
            endpoints = parse(self.logs[name].read_text(errors="replace"))
            if endpoints:
                self.manifest["listeners"][name] = endpoints
                self.save()
                return endpoints
            time.sleep(POLL_SECONDS)
        raise Stopped(f"{name} listener deadline expired")

    def wait_ready(self):
        pending = dict(self.ready_urls)
        started = time.monotonic()
        deadlines = {arm: self.process_started.get(arm, started) + self.args.startup_seconds for arm in pending}
        while pending:
            self.guard()
            for arm, endpoint in list(pending.items()):
                if time.monotonic() >= deadlines[arm]:
                    raise Stopped(f"{arm} readiness deadline expired")
                if self.readiness({arm: endpoint}, "startup", deadlines[arm])[arm]:
                    self.manifest["ready_seconds"][arm] = time.monotonic() - self.process_started.get(arm, started)
                    del pending[arm]
            if pending:
                remaining = min(deadlines[arm] for arm in pending) - time.monotonic()
                time.sleep(max(0, min(READY_POLL_SECONDS, remaining)))
        self.live_guard = True
        self.next_ready_check = time.monotonic()

    def resources(self, label):
        row = {"sample": label, "utc": utc()}
        for arm in ARMS:
            child = self.children.get(arm)
            row[arm] = resource(child[0], self.private / arm, self.manifest["binaries"][arm]) if child else None
        append_row(self.out / "resources.jsonl", row)

    def endpoint_versions(self):
        for arm, endpoint in self.rpc.items():
            try:
                client = Sampler(endpoint, LOCAL_TIMEOUT_SECONDS * 1000, PACE_MS,
                                 loopback_only=self.args.mode == "spawn")
                version = client.call("web3_clientVersion", [])
                if isinstance(version, str):
                    version = sanitize(version)
                    if arm in self.manifest["binaries"]:
                        self.manifest["binaries"][arm]["version"] = version
                    else:
                        self.manifest.setdefault("endpoint_versions", {})[arm] = version
            except (OSError, ValueError, HTTPException):
                pass

    def configure_spawn(self, peers, refusal):
        args = self.args
        peer_copy = self.private / "peers.txt"
        peer_copy.write_text("".join(line + "\n" for line in peers))
        jwt = self.private / "jwt.hex"
        for arm in ARMS:
            (self.private / arm).mkdir()
        go = [args.go, "--mode=rpc", "--beacon", args.beacon, "--datadir", self.private / "upstream",
              "--p2p.bootnodes=", "--p2p.nat=none", "--rpc.addr=127.0.0.1", "--rpc.port=0",
              "--authrpc.addr=127.0.0.1", "--authrpc.port=0", "--authrpc.jwtsecret", jwt,
              "--metrics.addr=127.0.0.1:0", "--log.level=info"]
        go += ["--upstream=", "--p2p.fixed-peers", peer_copy] if peers else ["--upstream", refusal]
        # Make the explicit profile independent of PULSELITE_* and Go runtime overrides.
        environment = {k: v for k, v in os.environ.items()
                       if not k.startswith("PULSELITE_") and k not in {"GOMAXPROCS", "GODEBUG"}}
        if args.traced:
            environment["PULSELITE_TRACE"] = str(self.out / "upstream.trace.jsonl")
        self.start("upstream", [*go, *args.go_arg], args.go_cpus, env=environment)
        go_urls = self.listeners("upstream", lambda logs: go_listeners(logs, bool(peers)))
        self.rpc["upstream"] = go_urls["rpc"]
        self.ready_urls["upstream"] = go_urls["metrics"] + "/ready"
        self.start("head-feed", [sys.executable, "-B", HERE / "head_feed.py", "--beacon", args.beacon,
                                 "--engine", go_urls["engine"], "--jwt", jwt], args.driver_cpus,
                   output=self.out / "head-feed.jsonl")
        if peers:
            # The Go devp2p listener initialization precedes its RPC announcements.
            until = time.monotonic() + DIAL_GAP_SECONDS
            while time.monotonic() < until:
                self.guard()
                time.sleep(max(0.0, min(POLL_SECONDS, until - time.monotonic())))
        # A measurement run never sends a transaction to the network.
        rust = [args.rust, "--listen", "127.0.0.1:0", "--no-transaction-relay"]
        # A fresh Rust data directory also refuses an empty peer file.
        if peers:
            rust += ["--beacon", args.beacon, "--peers", peer_copy, "--no-discovery", "--datadir", self.private / "candidate"]
        self.start("candidate", [*rust, *args.rust_arg], args.rust_cpus)
        rust_urls = self.listeners("candidate", lambda logs: {"rpc": "http://" + match[1]}
                                   if (match := RUST_LISTENER.search(logs)) else None)
        self.rpc["candidate"] = rust_urls["rpc"]
        self.ready_urls["candidate"] = rust_urls["rpc"] + "/ready"
        self.manifest["start_gap_seconds"] = self.process_started["candidate"] - self.process_started["upstream"]

    def bind_anchor(self, anchor, cohort, label):
        if anchor is None:
            return None
        ok = True
        for arm in ARMS:
            self.guard()
            # The driver also binds this anchor before dispatch via raw preflight rows.
            response = None
            try:
                sampler = Sampler(self.rpc[arm], self.args.timeout_ms, PACE_MS, loopback_only=self.args.mode == "spawn")
                response = sampler.call("eth_getBlockByNumber", [anchor["number"], False])
                matched = (isinstance(response, dict) and response.get("number") == anchor["number"]
                           and isinstance(response.get("hash"), str)
                           and response["hash"].lower() == anchor["hash"].lower())
            except (OSError, ValueError, HTTPException):
                matched = False
            observed = ({field: response.get(field) for field in ("number", "hash")}
                        if isinstance(response, dict) else None)
            append_row(self.out / "anchors.jsonl", {"cohort": cohort, "sample": label, "expected": anchor,
                                                    "role": arm, "utc": utc(), "matched": matched,
                                                    "observed": observed})
            ok = ok and matched
            time.sleep(POLL_SECONDS)
        return ok

    def cohort(self, position, item, previous):
        name = item["directory"]
        directory = self.out / name
        directory.mkdir()
        workload = directory / "workload.json"
        snapshot = directory / "snapshot.json"
        with self.step(name):
            if self.args.mode == "attach" and self.args.workload:
                shutil.copyfile(self.args.workload[position], workload)
            else:
                item["status"] = "sampling"
                self.save()
                command = [sys.executable, "-B", HERE / "freeze_workload.py", "sample",
                           "--rpc", self.args.sampler, "--seed", f"{WORKLOAD_SEED}/{position + 1}",
                           "--replicates", str(self.args.replicates), "--timeout-ms", str(self.args.timeout_ms),
                           "--pace-ms", str(PACE_MS), "--out", snapshot]
                if previous is not None:
                    command += ["--previous-workload", previous]
                self.start(f"{name}-sample", command, self.args.driver_cpus)
                self.wait_process(f"{name}-sample")
                self.start(f"{name}-freeze", [sys.executable, "-B", HERE / "freeze_workload.py", "freeze",
                                             "--snapshot", snapshot, "--out", workload], self.args.driver_cpus)
                self.wait_process(f"{name}-freeze")
                item["snapshot_sha256"] = sha256(snapshot)
            plan = json.loads(workload.read_text())
            item.pop("planned", None)
            item.update(status="frozen", workload_sha256=sha256(workload), anchor=plan.get("head_anchor"))
            self.save()
            item["anchor_before"] = self.bind_anchor(item["anchor"], name, "before")
            if item["anchor_before"] is False:
                raise Stopped("frozen anchor could not be bound on both arms")
            item["status"] = "running"
            command = [self.args.driver, "--workload", workload, "--upstream", self.rpc["upstream"],
                       "--candidate", self.rpc["candidate"], "--run-id", name,
                       "--out", directory / "rpc.jsonl", "--timeout-ms", str(self.args.timeout_ms),
                       "--pace-ms", str(PACE_MS), "--head-wait-ms", str(HEAD_WAIT_MS)]
            if position % len(ARMS):
                command.append("--candidate-first")
            self.start(f"{name}-driver", command, self.args.driver_cpus)
            self.wait_process(f"{name}-driver")
            self.guard()
            item["anchor_after"] = self.bind_anchor(item["anchor"], name, "after")
            self.resources(name)
            if item["anchor_after"] is False:
                raise Stopped("frozen anchor changed or became unavailable")
            item["status"] = "complete"
        return workload

    def run(self, peers, refusal):
        args = self.args
        try:
            with self.step("startup"):
                # The driver has a version CLI. The service versions come from their RPC listeners.
                self.start("driver-version", [args.driver, "--version"], args.driver_cpus)
                self.wait_process("driver-version")
                self.manifest["binaries"]["driver"]["version"] = sanitize(self.logs["driver-version"].read_text().strip())
                if args.mode == "spawn":
                    self.configure_spawn(peers, refusal)
                else:
                    self.rpc.update(upstream=args.upstream, candidate=args.candidate)
                    self.ready_urls.update({arm: endpoint for arm, endpoint in
                                            zip(ARMS, (args.upstream_ready, args.candidate_ready)) if endpoint})
                self.endpoint_versions()
                self.wait_ready()
                self.guard()
                self.resources("ready")
            previous = None
            for position, item in enumerate(self.manifest["cohorts"]):
                self.guard()
                previous = self.cohort(position, item, previous)
            self.guard()
            self.manifest["status"] = "complete"
        except (OSError, ValueError, KeyError, Stopped) as error:
            self.manifest["status"] = "stopped"
            self.manifest["stop_reason"] = self.clean_arg(str(error))
            for item in self.manifest["cohorts"]:
                if item["status"] not in {"planned", "complete"}:
                    item["status"] = "stopped"
        finally:
            with self.step("shutdown"):
                try:
                    self.resources("final")
                finally:
                    # Reap tools before stopping the relay and the services.
                    pending = list(self.children)
                    order = [name for name in pending if name not in (*ARMS, "head-feed")]
                    order.extend(name for name in ("head-feed", "candidate", "upstream") if name in pending)
                    for name in order:
                        self.reap(name, stop=True)
            self.manifest["sealed_utc"] = utc()
            self.save()
            # Service logs can include enodes, and data folders contain private keys.
            # Save only redacted diagnostics outside those files.
            for name, log in self.logs.items():
                if log.exists():
                    safe = sanitize(log.read_text(errors="replace"), omit=(str(self.private), str(self.out)))
                    (self.out / f"{name}.log").write_text(safe)
        return 0 if self.manifest["status"] == "complete" else 1


def go_listeners(log, fixed):
    endpoints = {role: "http://" + address for role, address in GO_LISTENER.findall(log)}
    if len(set(endpoints.values())) != 3:
        return None
    if fixed and not any("Fixed-peer RPC profile enabled" in line and "transactionRelay=false" in line
                         for line in log.splitlines()):
        return None
    return endpoints


@contextmanager
def refused_upstream(enabled):
    if not enabled:
        yield None
        return

    class Refusal(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()

    # Go rejects an empty fixed-peer file before opening its listeners.
    # Its local RPC backend lets the empty-peer test exercise startup without devp2p.
    with ThreadingHTTPServer(("127.0.0.1", 0), Refusal) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def validate(cli, args):
    # No outside definition fixes how long a service may take to start: the caller states it
    # whenever the runner waits for a listener or for readiness.
    waits = args.mode == "spawn" or args.upstream_ready or args.candidate_ready
    if waits and args.startup_seconds is None:
        cli.error("waiting for listeners or readiness requires --startup-seconds")
    args.out = args.out.resolve()
    args.driver = args.driver.resolve(strict=True)
    peers = []
    if args.mode == "spawn":
        args.go = args.go.resolve(strict=True)
        args.rust = args.rust.resolve(strict=True)
        if len(args.go_cpus) != len(args.rust_cpus):
            cli.error("arms require equal CPU counts")
        if extra_limits(args.go_arg, GO_RESERVED) != extra_limits(args.rust_arg, RUST_RESERVED):
            cli.error("shared window and disk overrides must match across arms")
        if args.timeout_ms is None and any(token.lstrip("-").partition("=")[0] == "rpc.evmtimeout"
                                           for token in args.go_arg if token.startswith("-")):
            cli.error("pass --timeout-ms when changing the Go EVM timeout")
        peers = [line.strip() for line in args.peers.read_text().splitlines()
                 if line.strip() and not line.lstrip().startswith("#")]
    if args.mode == "attach" and args.upstream == args.candidate:
        cli.error("attach endpoints must be distinct")
    if args.mode == "attach" and args.workload:
        if args.sampler or args.replicates or (args.cohorts is not None and args.cohorts != len(args.workload)):
            cli.error("frozen attach workloads determine the cohort count and replace sampling")
        args.workload = [file.resolve(strict=True) for file in args.workload]
        args.cohorts = len(args.workload)
    elif not all((args.sampler, args.replicates, args.cohorts)):
        cli.error("sampling requires --sampler, --replicates and --cohorts")
    args.timeout_ms = args.timeout_ms or RPC_TIMEOUT_MS
    return peers


def main():
    cli = parser()
    args = cli.parse_args()
    try:
        peers = validate(cli, args)
        args.out.mkdir()
        with TemporaryDirectory(prefix=".litepulse-private-", dir=args.out) as scratch:
            with refused_upstream(args.mode == "spawn" and not peers) as refusal:
                run = Comparison(args, args.out, Path(scratch), peers)
                signals = (signal.SIGINT, signal.SIGTERM)
                previous = {signum: signal.signal(signum, lambda caught, _: setattr(run, "interrupted", caught))
                            for signum in signals}
                try:
                    status = run.run(peers, refusal)
                finally:
                    for signum, handler in previous.items():
                        signal.signal(signum, handler)
                if status:
                    print(run.manifest["stop_reason"], file=sys.stderr)
        write_report([args.out], args.out)
        return status
    except (OSError, ValueError, KeyError, TypeError) as error:
        cli.error(sanitize(str(error)))


if __name__ == "__main__":
    sys.exit(main())
