"""Check the publication scan against local identities and example addresses."""

import gzip
import os
from pathlib import Path
import pwd
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from scan_results import addresses, findings, sanitize


class ResultsScanTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))

    def test_loopback_and_benchmark_fields(self):
        receipt = self.directory / "manifest.json"
        receipt.write_text('{"start":"2026-12-03T13:01:43.904216Z","go":"1.24.4",'
                           '"rpc":"http://127.22.0.9:8545/","beacon":"http://[::1]:3500/",'
                           '"hash":"0x' + "ab" * 32 + '","mapped":"::ffff:127.0.0.1"}\n')
        self.assertEqual(list(findings(self.directory)), [])

    def test_non_loopback_address_spellings(self):
        cases = ("192.0.2.6.", "http://192.0.2.6:8000/path", "[2001:db8::6]:8545", "ip:2001:db8::6",
                 "fd00::6", "fe80::dead%eth0", "::ffff:192.0.2.6", "[2001:db8:0:0:0:0:0:6]", "::", "0.0.0.0")
        for sample in cases:
            with self.subTest(sample=sample):
                self.assertEqual(len(list(addresses(sample))), 1)
                self.assertIn("[IP address]", sanitize(sample))

    def test_detects_current_identity_escaped_addresses_and_gzip(self):
        receipt = self.directory / "withheld.json.gz"
        user = pwd.getpwuid(os.getuid()).pw_name
        host = socket.gethostname()
        with gzip.open(receipt, "wt", encoding="utf-8") as stream:
            print(f'{user}\n{host}\n/home/example/data\nenode://example@127.0.0.1:30303', file=stream)
            print(r'{"encoded":"\u0031%39%32.0.2.6"}', file=stream)
        result = list(findings(self.directory))
        for category in ("user name", "host name", "home path", "enode URL", "non-loopback IP address"):
            self.assertTrue(any(item.endswith(category) for item in result))
        self.assertNotIn(host, "\n".join(result))
        self.assertNotIn(user, "\n".join(result))
        private_path = Path.home() / "service.log"
        sanitized = sanitize(f"{private_path} {host} {user} 192.0.2.6 private.input", omit=("private.input",))
        for private in (str(Path.home()), host, user, "192.0.2.6", "private.input"):
            self.assertNotIn(private, sanitized)

    def test_filename_symlink_binary_and_source_identity(self):
        (self.directory / "fixture-host.example.txt").write_text("sample\n")
        (self.directory / "link").symlink_to("fixture-host.example.txt")
        (self.directory / "state.dat").write_bytes(b"\x00")
        (self.directory / "broken.gz").write_bytes(b"\x1f\x8b\x08")
        result = list(findings(self.directory, names=("fixture-host.example",)))
        self.assertIn("[redacted path]: name contains supplied identity", result)
        self.assertIn("'link': symlink", result)
        self.assertIn("'state.dat': expected readable UTF-8 text", result)
        self.assertIn("'broken.gz': expected readable UTF-8 text", result)
        self.assertEqual(len(result), 4)

    def test_request_trace_refuses_even_loopback_addresses(self):
        trace = self.directory / "request-trace.jsonl"
        for address in ("192.0.2.6", "127.0.0.1:8545", "[::1]:30303", r"\u0031%32%37.0.0.1"):
            with self.subTest(address=address):
                trace.write_text('{"kind":"shadow","peer":"' + address + '"}\n')
                self.assertEqual(
                    list(findings(self.directory)),
                    ["'request-trace.jsonl': contents contain IP address"],
                )

    def test_cli_exit_status(self):
        command = [sys.executable, "-B", str(Path(__file__).with_name("scan_results.py")), str(self.directory)]
        self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)
        (self.directory / "leak.txt").write_text("203.0.113.7\n")
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("non-loopback IP address", result.stderr)
        self.assertNotIn("203.0.113.7", result.stderr)


if __name__ == "__main__":
    unittest.main()
