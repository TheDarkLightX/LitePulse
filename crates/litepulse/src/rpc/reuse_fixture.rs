//! Paired comparison fixture. An independent SNAP peer serves the same chain to
//! the incumbent and candidate over real, authenticated RLPx sessions.

use std::{
    env, fs,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
};

use litepulse_verify::consensus::HeadAuthority;
use serde_json::json;

use super::*;
use crate::{
    head::{Beacon, WindowConfig, fixture_claim},
    peers::PeerPool,
};

struct Peer(Child);

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn request(rpc: &Rpc, follower: &Follower, method: &str, params: Value) -> (Response, u128) {
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
    }))
    .unwrap();
    let start = Instant::now();
    let response = rpc
        .reply(
            Request {
                method: "POST",
                target: "/",
                body: &body,
                authorization: None,
                accepts_html: false,
            },
            Some(follower),
        )
        .unwrap();
    (response, start.elapsed().as_nanos())
}

fn header<'a>(response: &'a Response, name: &str) -> &'a str {
    &response
        .headers
        .iter()
        .find(|(key, _)| *key == name)
        .unwrap()
        .1
}

fn count(response: &Response, name: &str) -> u64 {
    header(response, name).parse().unwrap()
}

fn assert_result(response: &Response, expected: &Value) {
    let json: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(json.get("result"), Some(expected), "{json}");
}

fn assert_block(response: &Response, claim: &crate::head::HeadClaim) {
    assert_eq!(
        header(response, "x-litepulse-state-block-hash"),
        format!("0x{}", hex::encode(claim.hash())),
    );
}

#[test]
#[ignore = "run with the bench/state_reuse loopback peer and a fresh scratch directory"]
fn paired_state_reuse() {
    let mut peer = Peer(
        Command::new(env::var_os("LP_REUSE_PEER").unwrap())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(peer.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let fixture: Value = serde_json::from_str(&line).unwrap();
    let scratch = std::path::PathBuf::from(env::var_os("LP_REUSE_SCRATCH").unwrap());
    let roster = scratch.join("peers");
    fs::write(&roster, fixture["Peer"].as_str().unwrap()).unwrap();
    let peers = PeerPool::new(&roster, scratch.join("nodekey")).unwrap();
    let headers: Vec<_> = fixture["Headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|raw| {
            let wire = hex::decode(raw.as_str().unwrap()).unwrap();
            (fixture_claim(&wire), wire)
        })
        .collect();
    peers.set_head(headers[0].0.wire_head()).unwrap();
    let limit = |bytes| NonZeroUsize::new(bytes).unwrap();
    let follower = Follower::new(
        Beacon::new("http://127.0.0.1:1", limit(1024)).unwrap(),
        peers,
        HeaderWindow::with_authority(
            WindowConfig::default(),
            HeadAuthority::take(Keccak).unwrap(),
        )
        .unwrap(),
    );
    let samples: usize = env::var("LP_REUSE_SAMPLES").unwrap().parse().unwrap();
    assert!(samples > 0);
    let scenarios = [
        (
            "storage-same-commitment",
            "eth_getStorageAt",
            "Values",
            1,
            false,
        ),
        (
            "storage-changed-commitment",
            "eth_getStorageAt",
            "Values",
            2,
            false,
        ),
        (
            "storage-same-commitment-warm-account",
            "eth_getStorageAt",
            "Values",
            1,
            true,
        ),
        (
            "storage-changed-commitment-warm-account",
            "eth_getStorageAt",
            "Values",
            2,
            true,
        ),
        ("code-same-hash", "eth_getCode", "Code", 1, false),
        ("code-changed-hash", "eth_getCode", "Code", 2, false),
        (
            "code-shared-across-addresses",
            "eth_getCode",
            "Code",
            3,
            false,
        ),
    ];
    let params = |kind, block| {
        let address = &fixture["Addresses"][block];
        if kind == "Values" {
            json!([address, fixture["Slot"], "latest"])
        } else {
            json!([address, "latest"])
        }
    };
    for sample in 0..samples {
        for (scenario, method, kind, destination, warm_account) in scenarios {
            let rpc = Rpc::with_cache_limits(CacheLimits {
                state_entries: limit(128),
                state_bytes: limit(64 * 1024),
                code_bytes: limit(16 * 1024),
                read_set_bytes: limit(64 * 1024),
                body_bytes: limit(64 * 1024),
                receipt_bytes: limit(64 * 1024),
            })
            .unwrap();

            let source = destination - 1;
            let (original, original_wire) = &headers[source];
            follower
                .window()
                .write()
                .unwrap()
                .observe_head(original, original_wire)
                .unwrap();
            let (prime, _) = request(&rpc, &follower, method, params(kind, source));
            assert_result(&prime, &fixture[kind][source]);
            let (claim, wire) = &headers[destination];
            follower
                .window()
                .write()
                .unwrap()
                .observe_head(claim, wire)
                .unwrap();
            if warm_account {
                let (account, _) = request(
                    &rpc,
                    &follower,
                    "eth_getBalance",
                    json!([fixture["Addresses"][destination], "latest"]),
                );
                assert_result(&account, &json!("0x0"));
                assert_block(&account, claim);
            }
            let (response, ns) = request(&rpc, &follower, method, params(kind, destination));
            assert_result(&response, &fixture[kind][destination]);
            assert_block(&response, claim);
            let usage: std::collections::BTreeMap<_, _> = rpc.retention_usage().collect();
            assert!(usage["state"].bytes <= usage["state"].cap);
            assert!(usage["code"].bytes <= usage["code"].cap);
            println!(
                "REUSE {}",
                json!({
                    "scenario": scenario, "sample": sample, "ns": ns,
                    "peer_waves": count(&response, "x-litepulse-round-trips"),
                    "peer_requests": count(&response, "x-litepulse-peer-messages-sent"),
                    "peer_responses": count(&response, "x-litepulse-peer-exchanges"),
                    "snap_bytes_sent": count(&response, "x-litepulse-peer-payload-sent"),
                    "snap_bytes_received": count(&response, "x-litepulse-peer-payload-received"),
                    "state_bytes": usage["state"].bytes, "code_bytes": usage["code"].bytes,
                })
            );
        }
    }
}
