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
        ]:
            with self.subTest(args=args):
                result = self.run_installer(*args)
                self.assertEqual(result.returncode, 1)
                self.assertIn(flag, result.stderr)
                self.assertIn(fix, result.stderr)
                self.assertNotIn("Downloading", result.stdout)

    def test_checksum_is_bound_to_the_selected_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            wanted = root / "release.tar.gz"
            wanted.write_bytes(b"selected file")
            elsewhere = root / "different.tar.gz"
            elsewhere.write_bytes(b"different bytes")
            digest = hashlib.sha256(elsewhere.read_bytes()).hexdigest()
            wanted.with_suffix(".gz.sha256").write_text(f"{digest}  {elsewhere}\n")
            result = self.run_installer("--dry-run", "--archive", str(wanted), cwd=root)
            self.assertEqual(result.returncode, 1)
            self.assertIn("archive checksum mismatch", result.stderr)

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
                        "--dry-run", "--archive", str(archive), "--lighthouse-archive", "missing-lighthouse",
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(message, result.stderr)
                    self.assertNotIn("Downloading", result.stdout)

    @unittest.skipIf(Path("/run/systemd/system").is_dir(), "systemd is running")
    def test_real_install_requires_running_systemd_before_downloading(self):
        result = self.run_installer()
        self.assertEqual(result.returncode, 1)
        self.assertIn("systemd is not running", result.stderr)
        self.assertNotIn("Downloading", result.stdout)
