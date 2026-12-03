#![forbid(unsafe_code)]

use std::{fs, path::PathBuf, process::Command};

use serde_json::{Value, json};

struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let path = std::env::temp_dir().join(format!("litepulse-{test}-{}", std::process::id()));
        fs::create_dir(&path).expect("create fixture directory");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wpls() -> Value {
    let recorded: Value = serde_json::from_str(include_str!(
        "../../../pulselite/testdata/mainnet_proofs.json"
    ))
    .expect("parse mainnet fixture");
    let entry = &recorded["entries"][0];
    let mut account = entry["result"].clone();
    account["storageProof"] = json!([]);
    json!({"heads": [{"header": recorded["header"], "entries": [{
        "id": "wpls", "address": entry["address"], "result": account
    }]}]})
}

#[test]
fn forged_claim_and_wrong_root_refuse() {
    let scratch = Scratch::new("proof-refusal");
    let input = scratch.0.join("proofs.json");
    let fixture = wpls();
    for (changed, expected) in [
        (None, true),
        (Some("nonce"), false),
        (Some("stateRoot"), false),
    ] {
        let mut fixture = fixture.clone();
        match changed {
            Some("nonce") => fixture["heads"][0]["entries"][0]["result"]["nonce"] = json!("0xffff"),
            Some("stateRoot") => {
                fixture["heads"][0]["header"]["stateRoot"] = json!(format!("0x{}", "00".repeat(32)))
            }
            _ => {}
        }
        fs::write(&input, fixture.to_string()).expect("write replay");
        let output = Command::new(env!("CARGO_BIN_EXE_litepulse-cache-probe"))
            .arg("oracle")
            .arg(&input)
            .output()
            .expect("run probe");
        assert_eq!(
            output.status.success(),
            expected,
            "{:?}: {:?}",
            changed,
            output
        );
    }
}

#[test]
fn bounded_snapshot_replays_at_exact_size() {
    let scratch = Scratch::new("snapshot-replay");
    let input = scratch.0.join("proofs.json");
    let snapshot = scratch.0.join("arena.snap");
    fs::write(&input, wpls().to_string()).expect("write replay");
    // A single draw runs the entire admission and snapshot replay path.
    let output = Command::new(env!("CARGO_BIN_EXE_litepulse-cache-probe"))
        .arg("bench")
        .arg(&input)
        .args(["arena", "1", "0"])
        .arg(&snapshot)
        .output()
        .expect("run probe");
    assert!(output.status.success(), "{output:?}");
    let rows = String::from_utf8(output.stdout).expect("UTF-8 rows");
    assert!(rows.contains("snapshot_write") && rows.contains("snapshot_restore"));
    assert!(!snapshot.exists());
}
