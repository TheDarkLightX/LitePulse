//! The service binary end to end, without a consensus endpoint: the
//! `--network` flag selects the identity it answers with, and it answers
//! exactly the JSON-RPC methods the README lists.

#![forbid(unsafe_code)]

use std::{
    collections::BTreeSet,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

use serde_json::{Value, json};

// The service answers or refuses every request within its request budget
// (per_head.rs RPC_DEADLINE); each step of this test waits at most that long.
const STEP: Duration = Duration::from_secs(25);

struct Service(Child);

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start the service without a consensus endpoint and return its address.
fn start(args: &[&str]) -> (Service, SocketAddr) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_litepulse"))
        .args(["--listen", "127.0.0.1:0"])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the service");
    let stderr = child.stderr.take().expect("service stderr");
    let service = Service(child);
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            if send.send(line).is_err() {
                break;
            }
        }
    });
    loop {
        let line = receive
            .recv_timeout(STEP)
            .expect("service starts listening");
        if let Some(address) = line.strip_prefix("LitePulse listening on ") {
            return (service, address.parse().expect("listening address"));
        }
    }
}

/// Send one HTTP request and return its JSON body.
fn exchange(address: SocketAddr, method: &str, path: &str, body: &str) -> Value {
    let mut stream = TcpStream::connect(address).expect("connect");
    stream.set_read_timeout(Some(STEP)).expect("read timeout");
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n\
         Accept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("send request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    let (_, payload) = response.split_once("\r\n\r\n").expect("HTTP body");
    serde_json::from_str(payload).expect("JSON body")
}

fn call(address: SocketAddr, method: &str) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": []}).to_string();
    exchange(address, "POST", "/", &body)["result"].clone()
}

#[test]
fn each_network_answers_its_own_chain_id() {
    for (args, chain_id, version, name, symbol) in [
        (&[][..], "0x171", "369", "PulseChain", "PLS"),
        (
            &["--network", "pulsechain"][..],
            "0x171",
            "369",
            "PulseChain",
            "PLS",
        ),
        (
            &["--network", "pulsechain-testnet-v4"][..],
            "0x3af",
            "943",
            "PulseChain Testnet-V4",
            "tPLS",
        ),
    ] {
        let (_service, address) = start(args);
        assert_eq!(call(address, "eth_chainId"), json!(chain_id), "{args:?}");
        assert_eq!(call(address, "net_version"), json!(version), "{args:?}");
        let status = exchange(address, "GET", "/api/status", "");
        assert_eq!(status["chainId"].to_string(), version, "{args:?}");
        assert_eq!(status["networkName"], json!(name), "{args:?}");
        assert_eq!(status["currencySymbol"], json!(symbol), "{args:?}");
    }
}

#[test]
fn an_unknown_network_is_refused_before_listening() {
    let output = Command::new(env!("CARGO_BIN_EXE_litepulse"))
        .args(["--listen", "127.0.0.1:0", "--network", "mainnet"])
        .stdin(Stdio::null())
        .output()
        .expect("run the service");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--network"), "{stderr}");
    assert!(!stderr.contains("listening"), "{stderr}");
}

// JSON-RPC 2.0 specification, section 5.1: the method does not exist or is
// not available.
const METHOD_NOT_FOUND: i64 = -32601;

/// A JSON-RPC method name: a namespace the service could serve, `_`, and at
/// least one letter.
fn method_name(text: &str) -> bool {
    ["eth_", "net_", "web3_", "engine_", "debug_", "txpool_"]
        .iter()
        .any(|prefix| {
            text.strip_prefix(prefix).is_some_and(|rest| {
                !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric())
            })
        })
}

/// The methods named in the README's "JSON-RPC methods" table.
fn listed_methods() -> BTreeSet<String> {
    let readme = include_str!("../README.md");
    let section = readme
        .split("\n## JSON-RPC methods\n")
        .nth(1)
        .and_then(|rest| rest.split("\n## ").next())
        .expect("README section JSON-RPC methods");
    section
        .lines()
        .filter(|line| line.starts_with("| `"))
        .filter_map(|line| line.split(" | ").next())
        .flat_map(|cell| cell.split('`'))
        .filter(|word| method_name(word))
        .map(str::to_owned)
        .collect()
}

/// Every quoted method name in the service's source, so that a method added
/// to the dispatch is probed whether or not the README lists it.
fn quoted_methods(directory: &Path, names: &mut BTreeSet<String>) {
    for entry in fs::read_dir(directory).expect("source directory") {
        let path = entry.expect("source entry").path();
        if path.is_dir() {
            quoted_methods(&path, names);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let text = fs::read_to_string(&path).expect("source file");
            names.extend(
                text.split('"')
                    .skip(1)
                    .step_by(2)
                    .filter(|word| method_name(word))
                    .map(str::to_owned),
            );
        }
    }
}

#[test]
fn answers_exactly_the_methods_the_readme_lists() {
    let listed = listed_methods();
    assert!(listed.contains("eth_sendRawTransaction"), "{listed:?}");
    let mut probed = listed.clone();
    quoted_methods(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut probed,
    );
    // Methods other services answer, which this one must refuse.
    probed.extend(
        [
            "eth_getProof",
            "eth_newFilter",
            "eth_subscribe",
            "txpool_status",
        ]
        .map(str::to_owned),
    );
    let (_service, address) = start(&[]);
    let mut wrong = Vec::new();
    for method in &probed {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": []}).to_string();
        let answer = exchange(address, "POST", "/", &body);
        let served = answer["error"]["code"] != json!(METHOD_NOT_FOUND);
        if served != listed.contains(method) {
            wrong.push(format!(
                "{method}: listed {}, answer {answer}",
                listed.contains(method)
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn zero_engine_connection_limit_is_refused_before_listening() {
    let answer = Command::new(env!("CARGO_BIN_EXE_litepulse"))
        .args(["--authrpc.max-connections", "0"])
        .output()
        .unwrap();
    assert!(!answer.status.success());
    let error = String::from_utf8(answer.stderr).unwrap();
    assert!(
        error.contains("--authrpc.max-connections") && error.contains("positive whole number"),
        "{error}"
    );
}

#[test]
fn invalid_startup_options_name_the_flag_and_a_fix_before_listening() {
    // A missing secret must not mask an earlier configuration problem.
    for (args, flag, fix) in [
        (
            &[
                "--authrpc.listen",
                "0.0.0.0:8551",
                "--authrpc.jwtsecret",
                "missing-key",
            ][..],
            "--authrpc.listen",
            "Use loopback",
        ),
        (
            &["--authrpc.allow-nonloopback"],
            "--authrpc.listen",
            "Set both",
        ),
        (
            &[
                "--authrpc.listen",
                "127.0.0.1:8545",
                "--authrpc.jwtsecret",
                "missing-key",
            ],
            "--authrpc.listen",
            "separate Engine port",
        ),
        (
            &["--beacon", "http://localhost:8545"],
            "--beacon",
            "Beacon REST endpoint",
        ),
        (&["--beacon", "bad"], "--beacon", "HTTP URL without a path"),
        (
            &["--http.max-connections", "0"],
            "--http.max-connections",
            "--help",
        ),
        (
            &["--state.window", "--beacon"],
            "--state.window",
            "needs a value",
        ),
        (&["--unknown-flag"], "--unknown-flag", "--help"),
        (
            &["--http.jwtsecret", "missing-key"],
            "--http.jwtsecret",
            "readable file",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_litepulse"))
            .args(args)
            .output()
            .unwrap();
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(!output.status.success());
        assert!(message.contains(flag) && message.contains(fix), "{message}");
        assert_eq!(message.lines().count(), 1, "{message}");
        assert!(!message.contains("listening"), "{message}");
    }
}
