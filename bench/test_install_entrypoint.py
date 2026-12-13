"""Offline checks for the release installer entry point."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest


INSTALLER = Path(__file__).resolve().parents[1] / "deploy" / "install.sh"


class InstallerTest(unittest.TestCase):
    def run_installer(self, *args, cwd=None):
        return subprocess.run(
            ["sh", str(INSTALLER), *args],
            env={**os.environ, "LITEPULSE_WAIT": ""},
            cwd=cwd, text=True, capture_output=True,
        )

    def test_mistyped_or_missing_option_precedes_platform_and_download_checks(self):
        for args, flag, fix in [
            (("--archive", "--dry-run"), "--archive", "needs a value"),
            (("--lighthouse-archive=",), "--lighthouse-archive", "Supply"),
            (("--engine-port", "--dry-run"), "--engine-port", "needs a value"),
            (("--unknown", "value"), "--unknown", "--help"),
            (("--from-source", "--archive", "local.tgz"), "--from-source", "--archive"),
        ]:
            with self.subTest(args=args):
                result = self.run_installer(*args)
                self.assertEqual(result.returncode, 1)
                self.assertIn(flag, result.stderr)
                self.assertIn(fix, result.stderr)
                self.assertNotIn("Downloading", result.stdout)

    def test_source_build_requires_separate_consent_and_a_pinned_checkout(self):
        # Exercise the real entry point without a service manager or network.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "install.sh"
            script.write_text(INSTALLER.read_text().replace(
                "[ -d /run/systemd/system ]", "[ -d . ]"))
            log = root / "calls"
            for name, body in {
                "id": 'echo "$TEST_UID"',
                "cc": "exit 1",
                "curl": 'echo curl >> "$LOG"; exit 1',
                "git": '''echo "$*" >> "$LOG"
case "$1" in
  init) mkdir "$3" ;;
  fetch) echo "$5" > revision ;;
  rev-parse) if [ "$WRONG" = yes ]; then echo wrong; else cat revision; fi ;;
esac''',
                "cargo": 'echo "$*" >> "$LOG"; exit 1',
            }.items():
                tool = root / name
                tool.write_text("#!/bin/sh\n" + body + "\n")
                tool.chmod(0o755)

            def run(*args, uid="1000", wrong="no"):
                log.write_text("")
                result = subprocess.run(
                    ["sh", str(script), *args], cwd=root, input="build\nauto\n",
                    text=True, capture_output=True, timeout=10,
                    env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}",
                         "LOG": str(log), "TEST_UID": uid, "WRONG": wrong,
                         "LITEPULSE_VERSION": "v0.2.0", "LITEPULSE_WAIT": ""})
                self.assertNotEqual(result.returncode, 0)
                return log.read_text(), result.stderr

            self.assertEqual(run("--autostart")[0], "")
            self.assertEqual(run("--from-source", uid="0")[0], "")
            calls, error = run("--from-source", wrong="yes")
            self.assertIn("Unexpected source revision", error)
            self.assertNotIn("build --release", calls)
            calls, _ = run("--from-source", "--manual")
            self.assertRegex(calls, r"fetch -q --depth=1 \S+ [0-9a-f]{40}\n")
            self.assertIn("build --release --locked -p litepulse", calls)
            self.assertNotIn("curl", calls)

    @unittest.skipUnless(Path("/run/systemd/system").is_dir(), "installer requires systemd")
    def test_checksum_is_bound_to_the_selected_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            wanted = root / "release.tar.gz"
            wanted.write_bytes(b"selected file")
            elsewhere = root / "different.tar.gz"
            elsewhere.write_bytes(b"different bytes")
            digest = hashlib.sha256(elsewhere.read_bytes()).hexdigest()
            wanted.with_suffix(".gz.sha256").write_text(f"{digest}  {elsewhere}\n")
            result = self.run_installer("--archive", str(wanted), cwd=root)
            self.assertEqual(result.returncode, 1)
            self.assertIn("archive checksum mismatch", result.stderr)

    @unittest.skipUnless(Path("/run/systemd/system").is_dir(), "installer requires systemd")
    def test_archive_must_have_a_unique_executable(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "release.tar.gz"
            for entries, message in [
                ((("bundle/readme", 0o644),), "exactly one litepulse"),
                ((("one/litepulse", 0o755), ("two/litepulse", 0o755)), "exactly one litepulse"),
                ((("bundle/litepulse", 0o644),), "not executable"),
                ((("bundle/litepulse", 0o755),), "preflight stopped"),
            ]:
                with self.subTest(entries=entries):
                    payload = b"#!/bin/sh\ncase \" $* \" in *' --dry-run '*) echo 'preflight stopped' >&2;; esac\nexit 1\n"
                    with tarfile.open(archive, "w:gz") as content:
                        for name, mode in entries:
                            info = tarfile.TarInfo(name)
                            info.mode = mode
                            info.size = len(payload)
                            content.addfile(info, io.BytesIO(payload))
                    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                    archive.with_suffix(".gz.sha256").write_text(f"{digest}  {archive.name}\n")
                    result = self.run_installer(
                        "--archive", str(archive), "--lighthouse-archive", "missing-lighthouse",
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(message, result.stderr)
                    self.assertNotIn("Downloading", result.stdout)
