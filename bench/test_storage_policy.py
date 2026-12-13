"""Exercise the actual launchers without a chain, Docker daemon or large writes."""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest


DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
LAUNCHER = DEPLOY / "consensus/lighthouse-run.sh"


class Sandbox(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = {**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}",
                    "TEST_ROOT": str(self.root)}

    def stub(self, name, script):
        exe = self.root / name
        exe.write_text("#!/bin/sh\n" + script + "\n")
        exe.chmod(0o755)
        return str(exe)


class StorageTest(Sandbox):
    def test_drive_detection_uses_the_data_mount_and_backing_disks(self):
        self.stub("uname", "echo Linux")
        self.stub("findmnt", 'echo "$@" > "$TEST_ROOT/mount"; echo "/dev/mapper/home[/subvol]"')
        self.stub("lsblk", 'echo "$@" > "$TEST_ROOT/device"; echo "$DISKS"')
        data = self.root / "my data"
        data.mkdir()
        for disks, kind in [("part 0\ndisk 0", "possible SSD"), ("disk 1", "rotational"),
                            ("disk 1\ndisk 0", "possible SSD"), ("", "unknown")]:
            result = subprocess.check_output(
                ["sh", DEPLOY / "scripts/storage-kind.sh", data / "missing" / "beacon"],
                env={**self.env, "DISKS": disks}, text=True)
            self.assertIn(kind, result)
            self.assertTrue((self.root / "mount").read_text().strip().endswith(str(data)))
            self.assertTrue((self.root / "device").read_text().strip().endswith("/dev/mapper/home"))

    def setup_stack(self, powershell=False):
        root = self.root / "deploy"
        root.mkdir()
        shutil.copytree(DEPLOY / "scripts", root / "scripts")
        shutil.copy(DEPLOY / ".env", root)
        self.stub("docker", '''echo "$LITEPULSE_RESTART $*" >> "$TEST_ROOT/docker.log"
case "$*" in
  *" stop") grep '^COMPOSE_PROFILES=' .env >> "$TEST_ROOT/docker.log"
             if [ "$STOP_FAIL" = yes ]; then exit 1; fi ;;
esac
case "$1 $2" in
  "context inspect") echo unix:///var/run/docker.sock ;;
  "volume inspect") echo "$TEST_ROOT" ;;
esac''')
        self.stub("findmnt", "echo /dev/mock")
        self.stub("lsblk", "echo disk 0")
        self.env.update(LITEPULSE_RESTART="unless-stopped", DATA_DIR="pulselite-data",
                        DOCKER_HOST="")
        for choice, policy, run in [(None, "no", False), ("auto", "unless-stopped", True),
                                    ("manual", "no", False), ("once", "no", True)]:
            with self.subTest(choice=choice):
                if powershell:
                    cmd = ["pwsh", "-NoProfile", "-NonInteractive", "-File",
                           root / "scripts/setup.ps1", "-NoWait"]
                    if choice:
                        cmd += ["-Startup", choice]
                else:
                    cmd = ["bash", root / "scripts/setup.sh", "--no-wait"]
                    if choice:
                        cmd += [{"manual": "--manual", "once": "--start-once", "auto": "--autostart"}[choice]]
                if choice == "auto":
                    cmd.append("-Proxy" if powershell else "--proxy")
                result = subprocess.run(cmd, input="auto\n", text=True, env=self.env,
                                        capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertIn("SSD", result.stderr + result.stdout)
                self.assertIn(f"LITEPULSE_RESTART={policy}\n", (root / ".env").read_text())
                log = self.root / "docker.log"
                operations = log.read_text()
                log.unlink()
                if run:
                    self.assertIn(f"{policy} compose up -d --build", operations)
                else:
                    self.assertIn("docker-compose.litepulse.yml --profile * stop", operations)
                    if choice == "manual":
                        self.assertIn("COMPOSE_PROFILES=lighthouse,proxy", operations)
                        self.assertIn("COMPOSE_PROFILES=lighthouse\n", (root / ".env").read_text())
                    self.assertIn("no compose create --build", operations)
                    self.assertNotIn("compose up", operations)

        # An unsuccessful stop must not discard the old profile or create a new stack.
        before = (root / ".env").read_bytes()
        manual = cmd[:-1] + (["Manual"] if powershell else ["--manual"])
        failed = subprocess.run(manual, env={**self.env, "STOP_FAIL": "yes"},
                                capture_output=True, timeout=30)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual((root / ".env").read_bytes(), before)
        self.assertNotIn("compose create", log.read_text())

    def test_unchanged_peers_are_not_rewritten(self):
        # Run the launcher's actual Perl merge with fixed REST responses.
        function = LAUNCHER.read_text().split("save_peers() {", 1)[1].split("\n}", 1)[0]
        script = 'api() { cat; }\nsave_peers() {' + function + '\n}\nsave_peers'
        peers = self.root / "known-peers.txt"

        def save(address):
            data = '{"data":[{"peer_id":"one","last_seen_p2p_address":"' + address + '"}]}'
            subprocess.run(["sh", "-c", script], input=data, text=True, check=True,
                           env={**self.env, "PEERS": str(peers)})

        peers.write_text("two /ip4/127.0.0.2/tcp/1/p2p/two\nthree /ip4/127.0.0.3/tcp/1/p2p/three\n")
        save("/ip4/127.0.0.1/tcp/1")
        os.utime(peers, (1, 1))
        before = peers.stat()
        save("/ip4/127.0.0.1/tcp/1")
        self.assertEqual((peers.stat().st_ino, peers.stat().st_mtime_ns),
                         (before.st_ino, before.st_mtime_ns))
        save("/ip4/127.0.0.1/tcp/2")
        self.assertEqual(peers.read_text().splitlines(), [
            "one /ip4/127.0.0.1/tcp/2/p2p/one", "two /ip4/127.0.0.2/tcp/1/p2p/two",
            "three /ip4/127.0.0.3/tcp/1/p2p/three"])

    def test_bash_setup(self):
        self.setup_stack()

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell required")
    def test_powershell_setup(self):
        self.setup_stack(powershell=True)


class LauncherTest(Sandbox):
    def setUp(self):
        super().setUp()
        self.data = self.root / "data"
        self.data.mkdir()
        self.stop = self.data / "litepulse-storage-stop"
        self.calls = self.root / "calls"
        self.stub("sleep", "exec /bin/sleep 0.08")
        # No loopback access or peer lookups required.
        self.stub("perl", "exit 0")
        self.stub("du", 'printf "%s\\t%s\\n" "$USED" "$2"')
        fake = self.stub("lighthouse", '''
echo "$@" >> "$TEST_ROOT/calls"
mkdir -p "$LH_DATADIR/beacon"
echo kept > "$LH_DATADIR/beacon/history"
if [ "$WRITE" = yes ]; then
  dd if=/dev/zero of="$LH_DATADIR/beacon/small" bs=1048576 count=2 2>/dev/null
fi
if [ "$CRASH" = yes ] && [ "$(wc -l < "$TEST_ROOT/calls")" = 1 ]; then exit 1; fi
trap 'exit 0' TERM INT
while :; do /bin/sleep 0.05; done''')
        self.env.update(LH_BINARY=fake, LH_DATADIR=str(self.data), LH_CHECK_SECONDS="10",
                        LH_DB_BUDGET_MB="2000", LH_FRESH_START="true", USED="2001",
                        LH_MODE="rpc", LH_RESTART_POLICY="no", LIGHTHOUSE_EXTRA_FLAGS="",
                        LH_WRITE_BUDGET_MB="0", LH_RANGE_SECONDS="0", CRASH="no", WRITE="no")

    def launch(self, **options):
        child = subprocess.Popen(["sh", LAUNCHER], env={**self.env, **options},
                                 start_new_session=True, text=True, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT)

        def cleanup():
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
            child.communicate(timeout=5)
        self.addCleanup(cleanup)
        return child

    def check_stop(self, **options):
        proc = self.launch(**options)
        out, _ = proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 78, out)
        return out

    def test_no_replay_even_after_a_supervisor_restart(self):
        for budget in (1000, 2000):
            with self.subTest(budget=budget):
                self.assertIn("exceeds", self.check_stop(LH_DB_BUDGET_MB=str(budget),
                                                         USED=str(budget + 4)))
                self.assertTrue(self.stop.exists())
                self.assertIn("previous storage stop", self.check_stop(USED="1"))
                self.assertEqual(len(self.calls.read_text().splitlines()), 1)
                self.assertNotIn("--purge-db", self.calls.read_text())
                self.assertEqual((self.data / "beacon/history").read_text(), "kept\n")
                self.stop.unlink()
                shutil.rmtree(self.data / "beacon")
                self.calls.unlink()

    @unittest.skipUnless(Path("/proc/self/io").exists(), "Linux I/O accounting")
    def test_write_budget_stops_a_small_database(self):
        # Linux tmpfs and some containers do not account block writes.
        with open("/proc/self/io") as counters:
            before = int(counters.read().split("write_bytes: ")[1].split()[0])
        (self.root / "probe").write_bytes(bytes(65536))
        with open("/proc/self/io") as counters:
            after = int(counters.read().split("write_bytes: ")[1].split()[0])
        if after == before:
            self.skipTest("filesystem does not account written bytes")
        self.assertIn("LH_WRITE_BUDGET_MB=1", self.check_stop(USED="3", WRITE="yes",
                                                             LH_WRITE_BUDGET_MB="1"))
        self.assertIn("write_bytes=", self.stop.read_text())
        self.assertIn("previous storage stop", self.check_stop(USED="3"))
        self.assertEqual(len(self.calls.read_text().splitlines()), 1)

    def test_oversize_existing_database_and_bad_settings_never_launch(self):
        (self.data / "beacon").mkdir()
        self.assertIn("exceeds", self.check_stop())
        self.stop.unlink()
        for override in [dict(LH_DB_BUDGET_MB="-1"), dict(LH_WRITE_BUDGET_MB="bogus"),
                         dict(LIGHTHOUSE_EXTRA_FLAGS="--purge-db")]:
            self.check_stop(**override)
        self.assertFalse(self.calls.exists())

    def test_under_budget_and_validator_recovery_preserve_history(self):
        for mode in ["rpc", "validator", "full"]:
            with self.subTest(mode=mode):
                proc = self.launch(LH_MODE=mode, USED="2000" if mode == "rpc" else "9999",
                                   CRASH="yes", LH_RANGE_SECONDS="1800")
                for _ in range(200):
                    if self.calls.exists() and len(self.calls.read_text().splitlines()) >= 2:
                        break
                    time.sleep(0.025)
                proc.terminate()
                out, _ = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 0, out)
                calls = self.calls.read_text().splitlines()
                self.assertEqual(len(calls), 2, out)
                for call in calls:
                    self.assertNotIn("--purge-db", call)
                    self.assertEqual("--self-limiter=beacon_blocks_by_range:32/1800" in call,
                                     mode == "rpc")
                self.calls.unlink()
                self.assertFalse(self.stop.exists())
