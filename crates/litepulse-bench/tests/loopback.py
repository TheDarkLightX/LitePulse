"""Exercise driver dispatch, conformance, deadlines and head changes on loopback."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import sleep


ANCHOR_HEIGHT = 42
PRIME_HEIGHT = ANCHOR_HEIGHT + 1
CHILD_HEIGHT = PRIME_HEIGHT + 1
PACE_MS = 5  # Close spacing exercises ordering without delaying this protocol test.
TIMEOUT_MS = 150  # Distinguish immediate loopback replies from the harness's delayed body.
HEAD_WAIT_MS = 650  # Allow several loopback polling cycles in the bounded stop case.


def block_hash(height):
    return f"0x{height:064x}"


def block(height, parent=None):
    return {
        "number": hex(height),
        "hash": block_hash(height),
        "parentHash": block_hash(height - 1 if parent is None else parent),
    }


class Mock(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_POST(self):
        request_bytes = self.rfile.read(int(self.headers["Content-Length"]))
        request = json.loads(request_bytes)
        self.server.seen.append((request["id"], request_bytes))
        role = self.server.role
        result = 0
        status = 200
        error = None
        delayed_body = False
        number_text = None
        response_id = request["id"]
        match request["method"]:
            case "eth_getBlockByNumber":
                selector = request["params"][0]
                if selector == "latest":
                    self.server.polls += 1
                    # Expose the same head in the two polls bracketing priming.
                    if self.server.polls <= 2:
                        result = block(PRIME_HEIGHT)
                    else:
                        parent = ANCHOR_HEIGHT if self.server.skip_child else PRIME_HEIGHT
                        result = block(CHILD_HEIGHT, parent)
                else:
                    result = block(int(selector, 16))
                    if self.server.bad_anchor:
                        result["hash"] = block_hash(CHILD_HEIGHT)
            case "eth_getBalance":
                result = "0x10"
            case "eth_call":
                style = request["params"][0]
                if style == "equal":
                    result = {"b": [1, "0x0"], "a": None}
                    if role == "candidate":
                        result = {"a": None, "b": [1.0, "0x0"]}
                elif style == "unequal":
                    number_text = (
                        "9007199254740993.0" if role == "candidate" else "9007199254740992.0"
                    )
                elif style == "revert":
                    error = {
                        "code": -32000 if role == "candidate" else 3,
                        "message": f"execution reverted: {role}",
                    }
                elif style == "unavailable":
                    error = {
                        "code": -32000,
                        "message": "insufficient funds"
                        if role == "candidate"
                        else "state for block #42 not available yet",
                    }
                elif style == "timeout" and role == "candidate":
                    delayed_body = True
                elif style == "bad_id" and role == "candidate":
                    response_id = "unexpected"
                elif style == "http_error" and role == "candidate":
                    status = 503
        envelope = {"jsonrpc": "2.0", "id": response_id}
        if number_text is not None:
            response = (json.dumps(envelope)[:-1] + ',"result":' + number_text + "}").encode()
        elif error is not None:
            response = json.dumps({**envelope, "error": error}).encode()
        else:
            response = json.dumps({**envelope, "result": result}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        if delayed_body:
            self.wfile.flush()
            sleep(2 * TIMEOUT_MS / 1000)
        try:
            self.wfile.write(response)
        except (BrokenPipeError, ConnectionResetError):
            pass


def serve(role, stack, *, skip_child=False, bad_anchor=False):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Mock)
    server.role = role
    server.skip_child = skip_child
    server.bad_anchor = bad_anchor
    server.seen = []
    server.polls = 0
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stack.callback(thread.join)
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    return server


def request(case_id, phase, method, params, **options):
    return {
        "case_id": case_id,
        "phase": phase,
        "scenario": case_id,
        "method": method,
        "params": params,
        **options,
    }


def invoke(driver, directory, run_id, cases, servers):
    workload = directory / f"{run_id}-workload.json"
    output = directory / f"{run_id}.ndjson"
    workload.write_text(
        json.dumps({
            "version": 1,
            "head_anchor": {"number": hex(ANCHOR_HEIGHT), "hash": block_hash(ANCHOR_HEIGHT)},
            "requests": cases,
        }),
        encoding="utf-8",
    )
    command = [
        str(driver),
        "--out", str(output),
        "--workload", str(workload),
        "--run-id", run_id,
        "--pace-ms", str(PACE_MS),
        "--timeout-ms", str(TIMEOUT_MS),
        "--head-wait-ms", str(HEAD_WAIT_MS),
    ]
    for server in servers:
        command.extend([f"--{server.role}", f"http://127.0.0.1:{server.server_port}/"])
    subprocess.run(command, check=True)
    rows = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    seen = {request_id: body for server in servers for request_id, body in server.seen}
    dispatched = [row for row in rows if "rpc_id" in row]
    assert len(dispatched) == len(seen)
    assert len({row["rpc_id"] for row in dispatched}) == len(dispatched)
    for row in dispatched:
        wire = seen[row["rpc_id"]]
        params_wire = wire.rsplit(b',"params":', 1)[1][:-1]
        assert row["request_bytes"] == len(wire)
        assert json.loads(params_wire) == row["params"]
        assert row["params_sha256"] == sha256(params_wire).hexdigest()
        assert row["end_ns"] >= row["start_ns"]
    for before, after in zip(dispatched, dispatched[1:]):
        assert after["start_ns"] - before["start_ns"] >= PACE_MS * 1_000_000
        assert after["start_ns"] >= before["end_ns"]
    return rows, output


def requests(rows):
    return [row for row in rows if row["row_type"] == "request"]


def full_case(driver, directory, evidence):
    methods = ["equal", "unequal", "revert", "unavailable", "timeout", "bad_id", "http_error"]
    cases = [request(name, "cold", "eth_call", [name]) for name in methods]
    cases += [
        request("volatile", "warm", "eth_gasPrice", [], compare=False),
        request("head", "head_change", "eth_getBalance", ["0x0", hex(ANCHOR_HEIGHT)], head_param=1),
    ]
    roles = ["upstream", "candidate", "oracle"]
    with ExitStack() as stack:
        servers = [serve(role, stack) for role in roles]
        rows, output = invoke(driver, directory, "driver-loopback", cases, servers)
        for position, case in enumerate(cases):
            group = [row for row in requests(rows) if row["case_id"] == case["case_id"]]
            expected = roles[:] if position % 2 == 0 else ["candidate", "upstream", "oracle"]
            assert [row["endpoint"] for row in group] == expected
            assert [row["order"] for row in group] == list(range(len(roles)))
        by_case = {}
        for row in requests(rows):
            by_case.setdefault(row["case_id"], {})[row["endpoint"]] = row
        for case, expected in {
            "equal": "equal",
            "unequal": "different",
            "revert": "equal",
            "unavailable": "different",
            "timeout": "unavailable",
            "bad_id": "unavailable",
            "http_error": "unavailable",
            "volatile": "skipped",
            "head": "equal",
        }.items():
            primary = sorted(
                (row for role, row in by_case[case].items() if role != "oracle"),
                key=lambda row: row["order"],
            )
            assert primary[1]["comparison"] == {primary[0]["endpoint"]: expected}
        assert by_case["timeout"]["candidate"]["outcome"] == "timeout"
        assert by_case["bad_id"]["candidate"]["outcome"] == "invalid_response"
        assert by_case["http_error"]["candidate"]["outcome"] == "http_error"
        assert by_case["volatile"]["oracle"]["outcome"] == "skipped"
        assert all(row["params"][1]["blockHash"] == block_hash(CHILD_HEIGHT)
                   for row in by_case["head"].values())
        assert all(row["params"][1]["blockHash"] == block_hash(PRIME_HEIGHT)
                   for row in rows if row["row_type"] == "head_prime")
        assert servers[-1].polls == 0
    if evidence is not None:
        with evidence.open("xb") as saved, output.open("rb") as raw:
            shutil.copyfileobj(raw, saved)


def stop_cases(driver, directory):
    head_request = request(
        "missed-head", "head_change", "eth_getBalance", ["0x0", hex(ANCHOR_HEIGHT)], head_param=1,
    )
    with ExitStack() as stack:
        upstream = serve("upstream", stack, skip_child=True)
        rows, _ = invoke(driver, directory, "wrong-successor", [head_request], [upstream])
        only, = requests(rows)
        assert only["outcome"] == "stopped"
        assert "immediate canonical successor was missed" in only["detail"]
        assert "rpc_id" not in only
    with ExitStack() as stack:
        upstream = serve("upstream", stack)
        candidate = serve("candidate", stack, bad_anchor=True)
        cold = request("balance", "cold", "eth_getBalance", ["0x0", hex(ANCHOR_HEIGHT)])
        rows, _ = invoke(driver, directory, "wrong-anchor", [cold], [upstream, candidate])
        assert all(row["outcome"] == "stopped" and "rpc_id" not in row for row in requests(rows))
    with ExitStack() as stack:
        upstream = serve("upstream", stack)
        oracle = serve("oracle", stack, bad_anchor=True)
        rows, _ = invoke(driver, directory, "wrong-oracle", [cold], [upstream, oracle])
        primary, skipped = requests(rows)
        assert primary["outcome"] == "ok"
        assert skipped["outcome"] == "skipped" and "rpc_id" not in skipped


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("driver", type=Path)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        full_case(args.driver, directory, args.evidence)
        stop_cases(args.driver, directory)
    print("loopback driver protocol checks passed")


if __name__ == "__main__":
    main()
