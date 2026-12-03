"""Verify the loopback Beacon-to-Engine request and its published observations."""

import argparse
import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.request import ProxyHandler, build_opener

from head_feed import FeedError, NoRedirect, forward, local_url


HEAD = "0x" + "ab" * 32
ZERO = "0x" + "00" * 32
SECRET = bytes(range(32))
ISSUED_AT = 1_700_000_000
ROUTE = "/eth/v1/beacon/blinded_blocks/head"


class FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def respond(self, body):
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.server.requests.append((self.command, self.path, dict(self.headers), None))
        if self.server.redirect:
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/redirected")
            self.end_headers()
            return
        self.respond({"data": {"message": {"body": {
            self.server.payload_field: {"block_hash": self.server.head},
        }}}})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        request = json.loads(raw)
        self.server.requests.append((self.command, self.path, dict(self.headers), request))
        envelope = {"jsonrpc": "2.0", "id": request["id"]}
        if self.server.refuse:
            self.respond({**envelope, "error": {"code": -32603, "message": "untrusted response text"}})
        else:
            self.respond({**envelope, "result": {"payloadStatus": {"status": "SYNCING"}}})


class HeadFeedTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.jwt = Path(directory) / "jwt.hex"
        self.jwt.write_text("0x" + SECRET.hex() + "\n", encoding="ascii")
        fixture = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler))
        fixture.requests = []
        fixture.payload_field = "execution_payload_header"
        fixture.head = HEAD
        fixture.redirect = False
        fixture.refuse = False
        self.fixture = fixture
        thread = Thread(target=fixture.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(fixture.shutdown)
        self.base = f"http://127.0.0.1:{fixture.server_port}"
        self.http = build_opener(NoRedirect(), ProxyHandler({}))

    def call(self):
        return forward(self.http, self.base, self.base + "/engine", self.jwt)

    def test_forward_exact_engine_request_and_verify_hs256(self):
        with patch("head_feed.time.time", return_value=ISSUED_AT):
            self.assertEqual(self.call(), {"head": HEAD, "status": "SYNCING"})
        get, post = self.fixture.requests
        self.assertEqual(get[:2], ("GET", ROUTE))
        self.assertNotIn("Authorization", get[2])
        self.assertEqual(post[:2], ("POST", "/engine"))
        self.assertEqual(post[3], {
            "jsonrpc": "2.0", "id": "litepulse-head-feed", "method": "engine_forkchoiceUpdatedV2",
            "params": [{"headBlockHash": HEAD, "safeBlockHash": ZERO, "finalizedBlockHash": ZERO}, None],
        })
        prefix, encoded = post[2]["Authorization"].split(" ", 1)
        self.assertEqual(prefix, "Bearer")
        header, claims, signature = encoded.split(".")

        def decode(segment):
            return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))

        self.assertEqual(json.loads(decode(header)), {"alg": "HS256", "typ": "JWT"})
        self.assertEqual(json.loads(decode(claims)), {"iat": ISSUED_AT})
        expected = hmac.new(SECRET, f"{header}.{claims}".encode("ascii"), hashlib.sha256).digest()
        self.assertEqual(decode(signature), expected)

    def test_full_payload_and_engine_refusal(self):
        self.fixture.payload_field = "execution_payload"
        self.assertEqual(self.call()["head"], HEAD)
        self.fixture.refuse = True
        with self.assertRaisesRegex(FeedError, "^engine_refused_forkchoice$"):
            self.call()

    def test_refuse_redirect_and_do_not_send_zero_head_or_invalid_jwt(self):
        self.fixture.redirect = True
        with self.assertRaisesRegex(FeedError, "^beacon_http_failed$"):
            self.call()
        self.fixture.redirect = False
        self.fixture.head = ZERO
        with self.assertRaisesRegex(FeedError, "^beacon_invalid_head$"):
            self.call()
        self.fixture.head = HEAD
        self.jwt.write_text("00", encoding="ascii")
        with self.assertRaisesRegex(FeedError, "^jwt_unavailable_or_invalid$"):
            self.call()
        self.assertEqual([(req[0], req[1]) for req in self.fixture.requests], [("GET", ROUTE)] * 3)

    def test_url_gate(self):
        self.assertEqual(local_url("http://localhost:4310/"), "http://127.0.0.1:4310")
        self.assertEqual(local_url("http://[::1]:4310/engine"), "http://[::1]:4310/engine")
        for url in ("https://127.0.0.1", "http://192.0.2.1", "http://[2001:db8::1]",
                    "http://person@127.0.0.1", "http://localhost/?", "http://localhost/#",
                    "http://127.0.0.1:0", "http://[::1"):
            with self.subTest(url=url), self.assertRaises(argparse.ArgumentTypeError):
                local_url(url)


if __name__ == "__main__":
    unittest.main()
