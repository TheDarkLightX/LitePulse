//! The `--network` flag, end to end: the service binary answers identity
//! methods for the network it was started on.

#![forbid(unsafe_code)]

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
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
