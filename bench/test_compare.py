"""Run the public comparison offline with driver fixtures or real binaries."""

from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
import signal
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest

from compare import RPC_TIMEOUT_MS, POLL_SECONDS, RUST_RESERVED, extra_limits
from scan_results import findings

HERE = Path(__file__).resolve().parent
LOOPBACK = HERE.parent / "crates/litepulse-bench/tests/loopback.py"
spec = importlib.util.spec_from_file_location("driver_loopback", LOOPBACK)
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)

# Allows a real binary to open its ephemeral listener and the relay to deliver
# its first poll, while forcing a readiness timeout before the production grace.
EMPTY_STARTUP_SECONDS = 8
# Accepted by every store at start-up when nothing is admitted (see test_empty_peer_startup_and_reap).
FIXTURE_CACHE_BYTES = str(1 << 30)
# The fixtures write a few kilobytes: the free-space guard is exercised by its own test.
NO_DISK_GUARD = ("--min-free-bytes", "0")
# More than any filesystem holds: a 64-bit byte count's largest value.
UNREACHABLE_FREE_BYTES = (1 << 64) - 1
REQUIRES_LINUX = unittest.skipUnless(sys.platform == "linux", "comparison driver requires Linux process APIs")


def command(*args):
    return [sys.executable, "-B", *args]


def read(file):
    return json.loads(file.read_text())


def run_driver(driver, *args):
    cpu = str(min(os.sched_getaffinity(0)))
    return subprocess.run(command(HERE / "compare.py", *args, "--driver", driver, "--driver-cpus", cpu,
                                  *(() if "--min-free-bytes" in args else NO_DISK_GUARD)),
                          text=True, capture_output=True)


class OfflineBeacon(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/eth/v1/beacon/blinded_blocks/head":
            header = {"block_hash": fixtures.block_hash(fixtures.ANCHOR_HEIGHT)}
            body = json.dumps({"data": {"message": {"body": {"execution_payload_header": header}}}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        else:
            self.send_response(503)
            body = b""
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ComparisonTest(unittest.TestCase):
    def test_measurement_arms_never_relay(self):
        # The runner passes the switch itself; an arm cannot drop or repeat it.
        with self.assertRaisesRegex(ValueError, "reserved by runner: no-transaction-relay"):
            extra_limits(["--no-transaction-relay"], RUST_RESERVED)

    @REQUIRES_LINUX
    def test_limits_are_the_callers_to_state(self):
        cpu = str(min(os.sched_getaffinity(0)))
        base = ("attach", "--out", "unused", "--driver", "unused", "--driver-cpus", cpu, "--workload", "unused",
                "--upstream", "http://127.0.0.1:1", "--candidate", "http://127.0.0.1:2")
        for extra, flag in (((), "--min-free-bytes"),
                            ((*NO_DISK_GUARD, "--upstream-ready", "http://127.0.0.1:1/ready"), "--startup-seconds")):
            result = subprocess.run(command(HERE / "compare.py", *base, *extra), text=True, capture_output=True)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn(flag, result.stderr)

    @unittest.skipUnless(os.environ.get("LITEPULSE_BENCH_BINARY"), "build the driver and set LITEPULSE_BENCH_BINARY")
    @REQUIRES_LINUX
    def test_free_space_guard_stops_before_any_request(self):
        with TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            services = [fixtures.serve(role, stack) for role in ("upstream", "candidate")]
            plan = root / "fixture.json"
            plan.write_text(json.dumps({
                "version": 1, "head_anchor": {"number": hex(fixtures.ANCHOR_HEIGHT),
                                               "hash": fixtures.block_hash(fixtures.ANCHOR_HEIGHT)},
                "requests": [fixtures.request("balance", "cold", "eth_getBalance",
                                              ["0x1", hex(fixtures.ANCHOR_HEIGHT)])],
            }))
            out = root / "results"
            result = run_driver(os.environ["LITEPULSE_BENCH_BINARY"], "attach", "--out", out,
                                "--upstream", f"http://127.0.0.1:{services[0].server_port}",
                                "--candidate", f"http://127.0.0.1:{services[1].server_port}",
                                "--workload", plan, "--min-free-bytes", str(UNREACHABLE_FREE_BYTES))
            self.assertEqual(result.returncode, 1, result.stderr)
            manifest = read(out / "manifest.json")
            self.assertEqual(manifest["status"], "stopped")
            self.assertEqual(manifest["stop_reason"], "disk free-space guard tripped")
            self.assertEqual(manifest["profile"]["min_free_bytes"], UNREACHABLE_FREE_BYTES)
            self.assertFalse((out / "cohort-0001" / "rpc.jsonl").exists())

    @unittest.skipUnless(os.environ.get("LITEPULSE_BENCH_BINARY"), "build the driver and set LITEPULSE_BENCH_BINARY")
    @REQUIRES_LINUX
    def test_attach_and_report_replay(self):
        with TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            services = [fixtures.serve(role, stack) for role in ("upstream", "candidate")]
            plan = root / "fixture.json"
            plan.write_text(json.dumps({
                "version": 1, "head_anchor": {"number": hex(fixtures.ANCHOR_HEIGHT),
                                               "hash": fixtures.block_hash(fixtures.ANCHOR_HEIGHT)},
                "requests": [
                    fixtures.request("balance", "cold", "eth_getBalance", ["0x1", hex(fixtures.ANCHOR_HEIGHT)]),
                    fixtures.request("unequal", "cold", "eth_call", ["unequal", hex(fixtures.ANCHOR_HEIGHT)]),
                ],
            }))
            out = root / "results"
            result = run_driver(os.environ["LITEPULSE_BENCH_BINARY"], "attach", "--out", out,
                                "--upstream", f"http://127.0.0.1:{services[0].server_port}",
                                "--candidate", f"http://127.0.0.1:{services[1].server_port}",
                                "--workload", plan, "--workload", plan)
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = read(out / "manifest.json")
            self.assertEqual(manifest["status"], "complete")
            self.assertTrue(all(c["status"] == "complete" for c in manifest["cohorts"]))
            for cohort, role in zip(manifest["cohorts"], ("upstream", "candidate"), strict=True):
                rows = [json.loads(line) for line in (out / cohort["directory"] / "rpc.jsonl").read_text().splitlines()]
                first = next(row for row in rows if row["row_type"] == "request")
                self.assertEqual(first["endpoint"], role)
            summary = read(out / "summary.json")
            self.assertEqual(summary["conformance"], {"equal": 2, "different": 2, "skipped": 0, "unavailable": 0})
            self.assertEqual(len(summary["differences"]), 2)
            self.assertTrue(all(row["bootstrap_95"] is None for row in summary["strata"]))
            reports = [out / "summary.json", out / "RESULTS.md"]
            prior = [file.read_bytes() for file in reports]
            subprocess.run(command(HERE / "report.py", out), check=True)
            self.assertEqual(prior, [file.read_bytes() for file in reports])
            self.assertEqual(list(findings(out)), [])

    @unittest.skipUnless(os.environ.get("LITEPULSE_BENCH_BINARY"), "build the driver and set LITEPULSE_BENCH_BINARY")
    @REQUIRES_LINUX
    def test_interrupt_keeps_driver_prefix_and_seals(self):
        with TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            left, right = [fixtures.serve(role, stack) for role in ("upstream", "candidate")]
            plan = root / "fixture.json"
            plan.write_text(json.dumps({
                "version": 1, "head_anchor": {"number": hex(fixtures.ANCHOR_HEIGHT),
                                               "hash": fixtures.block_hash(fixtures.ANCHOR_HEIGHT)},
                # Enough pending draws to interrupt reliably after the first raw row.
                "requests": [fixtures.request(f"balance-{i}", "cold", "eth_getBalance",
                                              ["0x1", hex(fixtures.ANCHOR_HEIGHT)]) for i in range(12)],
            }))
            out = root / "results"
            cpu = str(min(os.sched_getaffinity(0)))
            argv = command(HERE / "compare.py", "attach", "--out", out, "--workload", plan,
                           "--driver", os.environ["LITEPULSE_BENCH_BINARY"], "--driver-cpus", cpu,
                           *NO_DISK_GUARD,
                           "--upstream", f"http://127.0.0.1:{left.server_port}",
                           "--candidate", f"http://127.0.0.1:{right.server_port}")
            raw = out / "cohort-0001" / "rpc.jsonl"
            timeout = RPC_TIMEOUT_MS / 1000  # A full production client deadline for fast loopback setup.
            with subprocess.Popen(argv, text=True, stderr=subprocess.PIPE) as process:
                try:
                    deadline = time.monotonic() + timeout
                    while time.monotonic() < deadline and process.poll() is None:
                        if raw.exists() and '"row_type":"request"' in raw.read_text():
                            break
                        time.sleep(POLL_SECONDS)
                    else:
                        self.fail("driver never emitted its first request row")
                    process.send_signal(signal.SIGINT)
                    _, stderr = process.communicate(timeout=timeout)
                    self.assertEqual(process.returncode, 1, stderr)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()

            manifest = read(out / "manifest.json")
            self.assertEqual(manifest["cohorts"][0]["status"], "stopped")
            self.assertIn("SIGINT", manifest["stop_reason"])
            self.assertIn("sealed_utc", manifest)
            rows = [json.loads(row) for row in raw.read_text().splitlines()]
            self.assertGreater(sum(row["row_type"] == "request" for row in rows), 0)
            self.assertLess(sum(row["row_type"] == "request" for row in rows), 24)
            self.assertEqual(sum(row["scheduled"] for row in read(out / "summary.json")["strata"]), 12)

    @unittest.skipUnless(all(os.environ.get(key) for key in
                             ("LITEPULSE_BENCH_BINARY", "LITEPULSE_GO_BINARY", "LITEPULSE_RUST_BINARY")),
                         "build all three binaries and set LITEPULSE_*_BINARY")
    @REQUIRES_LINUX
    def test_empty_peer_startup_and_reap(self):
        with TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            peers = root / "peers.txt"
            peers.touch()
            server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), OfflineBeacon))
            thread = Thread(target=server.serve_forever)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)
            beacon = f"http://127.0.0.1:{server.server_port}"
            go, rust = (os.environ[key] for key in ("LITEPULSE_GO_BINARY", "LITEPULSE_RUST_BINARY"))
            cpu = str(min(os.sched_getaffinity(0)))
            raw_go = subprocess.run([go, "--mode=rpc", "--datadir", root / "go-empty", "--p2p.fixed-peers", peers,
                                     "--authrpc.jwtsecret", root / "go.jwt", "--beacon", beacon, "--upstream=",
                                     "--p2p.bootnodes="], text=True, capture_output=True)
            self.assertNotEqual(raw_go.returncode, 0)
            self.assertIn("fixed peer list is empty", raw_go.stderr + raw_go.stdout)
            # The service refuses to start without its limits. This fixture stops at the empty-peer refusal and
            # stores nothing, so a byte limit only has to cover what a store reserves at start-up (the header
            # index reserves one slot per height of the window); FIXTURE_CACHE_BYTES is far above that.
            raw_rust = subprocess.run([rust, "--listen", "127.0.0.1:0", "--http.max-connections", "1",
                                       "--datadir", root / "rust-empty",
                                       "--peers", peers, "--beacon", beacon, "--beacon.max-response-bytes", "4096",
                                       "--headers.cache-bytes", FIXTURE_CACHE_BYTES,
                                       "--history.body-cache-bytes", FIXTURE_CACHE_BYTES,
                                       "--history.receipt-cache-bytes", FIXTURE_CACHE_BYTES,
                                       "--state.cache-entries", "1", "--state.cache-bytes", FIXTURE_CACHE_BYTES,
                                       "--state.code-cache-bytes", "1", "--exec.read-set-bytes", "1"],
                                      text=True, capture_output=True)
            self.assertNotEqual(raw_rust.returncode, 0)
            self.assertRegex(raw_rust.stderr, "NoPeers|no configured peers")
            out = root / "results"
            result = run_driver(os.environ["LITEPULSE_BENCH_BINARY"], "spawn", "--out", out, "--go", go,
                                "--rust", rust, "--go-cpus", cpu, "--rust-cpus", cpu, "--beacon", beacon,
                                "--peers", peers, "--sampler", beacon, "--cohorts", "1", "--replicates", "2",
                                "--startup-seconds", str(EMPTY_STARTUP_SECONDS),
                                "--rust-arg=--http.max-connections", "--rust-arg=1")
            self.assertEqual(result.returncode, 1, result.stderr)
            manifest = read(out / "manifest.json")
            self.assertEqual(manifest["status"], "stopped")
            self.assertIn("readiness deadline expired", manifest["stop_reason"])
            self.assertIn("sealed_utc", manifest)
            self.assertEqual(set(manifest["listeners"]), {"upstream", "candidate"})
            self.assertTrue(manifest["profile"]["offline_refusal_fixture"])
            self.assertEqual(manifest["profile"]["peer_count"], 0)
            self.assertIn("head", (out / "head-feed.jsonl").read_text())
            self.assertEqual(manifest["cohorts"][0]["status"], "planned")
            exits = {item["step"]: item["exit"] for item in manifest["commands"]}
            candidate = next(item["argv"] for item in manifest["commands"] if item["step"] == "candidate")
            self.assertIn("--no-transaction-relay", candidate)
            self.assertEqual(exits["upstream"], 0)
            self.assertEqual(exits["candidate"], 0)
            self.assertIn("head-feed", exits)
            self.assertEqual(list(findings(out)), [])
