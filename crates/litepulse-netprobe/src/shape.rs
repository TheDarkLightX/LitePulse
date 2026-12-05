//! Captures paced SNAP exchanges and their exact request and response payloads.

use std::{
    collections::HashSet,
    ffi::OsString,
    io::{self, BufRead, Write},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::probe::{CLIENT, Result, Target, load_peers, ns};
use crate::shape_proof::{self, Lookup, VerifiedAccount, hp_prefix, keccak};
use k256::{SecretKey, elliptic_curve::Generate};
use litepulse_wire::{
    MessageSize,
    messages::{Hash, Snap},
    session::{Error, Exchange, NODE_TIMEOUT, RANGE_TIMEOUT, Session, SnapExchange},
};
use serde_json::{Value, json};

// Incumbent's hedge time and the registered workload pace.
const PACE: Duration = Duration::from_millis(500);
// Largest registered burst in the network measurement.
const BURST_LIMIT: usize = 8;
// go-pulse snap handler response size and lookup ceilings.
const RESPONSE_LIMIT: u64 = 2 << 20;
const LOOKUP_LIMIT: usize = 1024;
// go-pulse's storage-path estimate charges eight account lookups when it
// falls back to the trie, plus one to open the storage trie.
const STORAGE_PATH_OPEN_LOADS: usize = 8 + 1;
// Ethereum's distinguished hash of an empty bytecode blob.
const EMPTY_CODE: [u8; 0] = [];
// Both range endpoints identify a single key. go-pulse includes its proof.
const ONE_KEY_BYTES: u64 = 1;
// The wire session caps TCP, RLPx and Status phases individually.
const CONNECT_BUDGET: Duration = litepulse_wire::session::CONNECT_TIMEOUT
    .saturating_add(litepulse_wire::session::HANDSHAKE_TIMEOUT.saturating_mul(2));
// Normal peer close uses the incumbent's handshake deadline.
const CLOSE_BUDGET: Duration = litepulse_wire::session::HANDSHAKE_TIMEOUT;
const USAGE: &str = "usage: litepulse-netprobe shape session PEER_FILE TARGET | shape check";

pub fn run(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let mode = args.next().ok_or(USAGE)?;
    if mode == "check" && args.next().is_none() {
        return check();
    }
    if mode != "session" {
        return Err(USAGE.into());
    }
    let peers = args.next().ok_or(USAGE)?;
    let target = args.next().ok_or(USAGE)?;
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let peers = load_peers(Path::new(&peers))?;
    let [peer] = peers.as_slice() else {
        return Err("shape session requires exactly one peer".into());
    };
    let target = Target::load(Path::new(&target))?;
    let mut exchange = Exchange::default();
    let mut output = io::stdout().lock();
    let started = Instant::now();
    let result = Session::connect(
        peer.endpoint.tcp_addr(),
        &SecretKey::try_generate()?,
        &peer.key,
        CLIENT,
        target.head,
        started + CONNECT_BUDGET,
        &mut exchange,
    );
    let peer_id = hex::encode(peer.node_id());
    emit(
        &mut output,
        &json!({
            "event": "session", "peer": peer_id,
            "ready": result.as_ref().is_ok_and(Session::supports_snap),
            "elapsed_ns": ns(started.elapsed()),
            "tcp_ns": exchange.tcp.map(ns), "auth_ack_ns": exchange.auth_ack.map(ns),
            "hello_ns": exchange.hello.map(ns), "status_ns": exchange.status.map(ns),
            "client": exchange.client, "eth": exchange.eth, "snap": exchange.snap,
            "hello_rlp": exchange.hello_payload.map(hex::encode),
            "status_rlp": exchange.status_payload.map(hex::encode),
            "fault": result.as_ref().err().map(fault),
        }),
    )?;
    let Ok(mut session) = result else {
        return Ok(());
    };
    if !session.supports_snap() {
        let _ = session.close(Instant::now() + CLOSE_BUDGET);
        return Ok(());
    }

    let mut last_send = None;
    let mut next_id = 0_u64;
    for line in io::stdin().lock().lines() {
        let command: Value = serde_json::from_str(&line?)?;
        match string(&command, "op")? {
            "close" => break,
            "idle" => {
                let seconds = uint(&command, "seconds")?;
                let until = Instant::now()
                    .checked_add(Duration::from_secs(seconds))
                    .ok_or("idle deadline overflow")?;
                let r = idle(&mut session, until);
                emit(
                    &mut output,
                    &json!({"event":"idle","seconds":seconds,"fault":r.as_ref().err().map(fault)}),
                )?;
                if r.is_err() {
                    return Ok(());
                }
            }
            "exchange" => {
                let requests = array(&command, "requests")?;
                let burst = command.get("experiment").and_then(Value::as_u64) == Some(1);
                if requests.is_empty() || requests.len() > if burst { BURST_LIMIT } else { 1 } {
                    return Err("request count exceeds experiment envelope".into());
                }
                let owned = requests
                    .iter()
                    .map(Prepared::parse)
                    .collect::<Result<Vec<_>>>()?;
                let mut entries = owned
                    .iter()
                    .map(|request| {
                        next_id = next_id.checked_add(1).ok_or("request ID exhausted")?;
                        Ok(SnapExchange::new(request.packet(next_id)))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let timeout = owned
                    .iter()
                    .map(Prepared::timeout)
                    .max()
                    .ok_or("empty batch")?;
                if let Some(sent) = last_send
                    && let Err(error) = idle(&mut session, sent + PACE)
                {
                    emit(
                        &mut output,
                        &json!({"event":"exchange","rows":[],"fault":fault(&error)}),
                    )?;
                    return Ok(());
                }
                let start = Instant::now();
                let start_unix = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
                let result = session.exchange_snap_batch(&mut entries, start + timeout);
                let rows = entries
                    .into_iter()
                    .zip(requests)
                    .zip(&owned)
                    .map(|((entry, spec), prepared)| {
                        let response = entry.response;
                        if let Some(send) = entry.send_started {
                            last_send = Some(send);
                        }
                        let send_ns = entry
                            .send_started
                            .map(|i| ns(i.saturating_duration_since(start)));
                        let receive_ns = entry
                            .receive_finished
                            .map(|i| ns(i.saturating_duration_since(start)));
                        json!({
                            "spec": spec,
                            "id": entry.request.request_id(),
                            "request_code": entry.request.code(),
                            "request_rlp": entry.timing.request_payload.map(hex::encode),
                            "response_rlp": response.as_ref().map(|r| hex::encode(&r.payload)),
                            "empty": response.as_ref().map(|r| r.empty),
                            "send_attempted": entry.send_started.is_some(),
                            "sent": sizes(entry.timing.sent),
                            "received": sizes(entry.timing.received),
                            "send_ns": send_ns, "receive_ns": receive_ns,
                            "rtt_ns": response.as_ref().map(|_| ns(entry.timing.elapsed)),
                            "lookups_requested": prepared.lookups(),
                            "go_loads_upper": prepared.load_bound(),
                        })
                    })
                    .collect::<Vec<_>>();
                emit(
                    &mut output,
                    &json!({
                        "event":"exchange", "start_unix_ns": start_unix,
                        "rows": rows, "fault": result.as_ref().err().map(fault)
                    }),
                )?;
                if let Err(error) = result {
                    if !matches!(error, Error::Disconnected(_)) {
                        let _ = session.close(Instant::now() + CLOSE_BUDGET);
                    }
                    return Ok(());
                }
            }
            _ => return Err("unknown shape session operation".into()),
        }
    }
    if let Err(error) = session.close(Instant::now() + CLOSE_BUDGET) {
        emit(&mut output, &json!({"event":"close","fault":fault(&error)}))?;
    }
    Ok(())
}

fn idle(session: &mut Session, until: Instant) -> std::result::Result<(), Error> {
    while Instant::now() < until && session.poll_peer(until)? {}
    Ok(())
}

fn emit(output: &mut impl Write, row: &Value) -> Result<()> {
    serde_json::to_writer(&mut *output, row)?;
    writeln!(output)?;
    output.flush()?;
    Ok(())
}

fn sizes(s: Option<MessageSize>) -> Option<Value> {
    s.map(|s| json!({"raw_bytes": s.raw, "compressed_bytes": s.compressed, "wire_bytes": s.wire}))
}

fn fault(error: &Error) -> Value {
    let (kind, reason) = match error {
        Error::Disconnected(reason) => ("disconnect", *reason),
        _ if error.is_timeout() => ("timeout", None),
        Error::NoEth | Error::NoSnap | Error::WrongStatus => ("refused", None),
        _ => ("transport_or_decode", None),
    };
    json!({"kind":kind,"reason":reason,"detail":error.to_string()})
}

fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    Ok(v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string field {key}"))?)
}

fn uint(v: &Value, key: &str) -> Result<u64> {
    Ok(v.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing unsigned field {key}"))?)
}

fn array<'a>(v: &'a Value, key: &str) -> Result<&'a [Value]> {
    Ok(v.get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing array field {key}"))?)
}

fn bytes(s: &str) -> Result<Vec<u8>> {
    Ok(hex::decode(s.strip_prefix("0x").unwrap_or(s))?)
}

fn hash(s: &str) -> Result<Hash> {
    bytes(s)?
        .try_into()
        .map_err(|_| "expected 32-byte digest".into())
}

fn account_key(s: &str) -> Result<Hash> {
    let data = bytes(s)?;
    if data.len() == litepulse_verify::state::ADDRESS_BYTES {
        return Ok(keccak(&data));
    }
    data.try_into()
        .map_err(|_| "expected 20-byte address or 32-byte account digest".into())
}

fn slot_key(s: &str) -> Result<Hash> {
    Ok(keccak(
        &litepulse_verify::state::parse_storage_key(s)
            .map_err(|e| format!("invalid slot: {e:?}"))?,
    ))
}

enum Prepared {
    Account {
        root: Hash,
        key: Hash,
    },
    Storage {
        root: Hash,
        accounts: Vec<Hash>,
        key: Option<Hash>,
        budget: u64,
    },
    Nodes {
        root: Hash,
        paths: Vec<Vec<Vec<u8>>>,
        targets: Vec<(Hash, Option<Hash>)>,
        budget: u64,
        root_only: bool,
        load_bound: usize,
    },
    Codes {
        hashes: Vec<Hash>,
        budget: u64,
    },
}

impl Prepared {
    fn parse(v: &Value) -> Result<Self> {
        let root = || hash(string(v, "root")?);
        let budget = || -> Result<u64> {
            let b = uint(v, "bytes")?;
            if b == 0 || b > RESPONSE_LIMIT {
                return Err("response budget exceeds serving envelope".into());
            }
            Ok(b)
        };
        match string(v, "kind")? {
            "account" => Ok(Self::Account {
                root: root()?,
                key: account_key(string(v, "account")?)?,
            }),
            kind @ ("storage" | "storage_batch") => {
                let accounts = array(v, "accounts")?
                    .iter()
                    .map(|s| account_key(s.as_str().ok_or("invalid account key")?))
                    .collect::<Result<Vec<_>>>()?;
                checked_lookups(accounts.len())?;
                let key = v
                    .get("slot")
                    .and_then(Value::as_str)
                    .map(slot_key)
                    .transpose()?;
                if (kind == "storage" && (accounts.len() != 1 || key.is_none()))
                    || (kind == "storage_batch" && key.is_some())
                {
                    return Err("storage request shape does not match its kind".into());
                }
                let size = if key.is_some() && accounts.len() == 1 {
                    ONE_KEY_BYTES
                } else {
                    budget()?
                };
                Ok(Self::Storage {
                    root: root()?,
                    accounts,
                    key,
                    budget: size,
                })
            }
            "codes" => {
                let hashes = array(v, "hashes")?
                    .iter()
                    .map(|s| hash(s.as_str().ok_or("invalid code hash")?))
                    .collect::<Result<Vec<_>>>()?;
                checked_lookups(hashes.len())?;
                Ok(Self::Codes {
                    hashes,
                    budget: budget()?,
                })
            }
            "root_node" => Ok(Self::Nodes {
                root: root()?,
                paths: vec![vec![hp_prefix(&Hash::default(), 0)?]],
                targets: Vec::new(),
                budget: budget()?,
                root_only: true,
                load_bound: 1,
            }),
            "trie" => {
                let mut paths = Vec::new();
                let mut targets = Vec::new();
                let mut state_paths = HashSet::new();
                let mut load_bound = 0;
                for target in array(v, "targets")? {
                    let account = account_key(string(target, "account")?)?;
                    let slot = target
                        .get("slot")
                        .and_then(Value::as_str)
                        .map(slot_key)
                        .transpose()?;
                    for (depth, p) in prefixes(&account, target, "start", "depth")? {
                        if state_paths.insert(p.clone()) {
                            paths.push(vec![p]);
                            load_bound += depth + 1;
                        }
                    }
                    if let Some(slot) = slot
                        && target.get("storage_depth").is_some()
                    {
                        let mut set = vec![account.to_vec()];
                        load_bound += STORAGE_PATH_OPEN_LOADS;
                        for (depth, p) in prefixes(&slot, target, "storage_start", "storage_depth")?
                        {
                            set.push(p);
                            load_bound += depth + 1;
                        }
                        paths.push(set);
                    }
                    if load_bound > LOOKUP_LIMIT {
                        return Err("trie traversal load bound exceeds serving envelope".into());
                    }
                    targets.push((account, slot));
                }
                checked_lookups(load_bound)?;
                Ok(Self::Nodes {
                    root: root()?,
                    paths,
                    targets,
                    budget: budget()?,
                    root_only: false,
                    load_bound,
                })
            }
            _ => Err("unknown SNAP request kind".into()),
        }
    }

    fn packet(&self, id: u64) -> Snap<'_> {
        match self {
            Self::Account { root, key } => Snap::GetAccountRange {
                id,
                root: *root,
                origin: *key,
                limit: *key,
                bytes: ONE_KEY_BYTES,
            },
            Self::Storage {
                root,
                accounts,
                key,
                budget,
            } => Snap::GetStorageRanges {
                id,
                root: *root,
                accounts: accounts.clone(),
                origin: key.as_ref().map(Hash::as_slice).unwrap_or_default(),
                limit: key.as_ref().map(Hash::as_slice).unwrap_or_default(),
                bytes: *budget,
            },
            Self::Nodes {
                root,
                paths,
                budget,
                ..
            } => Snap::GetTrieNodes {
                id,
                root: *root,
                paths: paths
                    .iter()
                    .map(|set| set.iter().map(Vec::as_slice).collect())
                    .collect(),
                bytes: *budget,
            },
            Self::Codes { hashes, budget } => Snap::GetByteCodes {
                id,
                hashes: hashes.clone(),
                bytes: *budget,
            },
        }
    }

    fn lookups(&self) -> usize {
        match self {
            Self::Account { .. } => 1,
            Self::Storage { accounts, .. } => accounts.len(),
            // Each storage path set includes its state-account lookup.
            Self::Nodes { paths, .. } => paths.iter().map(Vec::len).sum(),
            Self::Codes { hashes, .. } => hashes.len(),
        }
    }

    fn load_bound(&self) -> Option<usize> {
        match self {
            Self::Nodes { load_bound, .. } => Some(*load_bound),
            Self::Codes { hashes, .. } => Some(hashes.len()),
            _ => None,
        }
    }

    fn timeout(&self) -> Duration {
        match self {
            Self::Account { .. } | Self::Storage { .. } => RANGE_TIMEOUT,
            Self::Nodes { .. } | Self::Codes { .. } => NODE_TIMEOUT,
        }
    }
}

fn checked_lookups(count: usize) -> Result<()> {
    if !(1..=LOOKUP_LIMIT).contains(&count) {
        return Err("lookup count exceeds serving envelope".into());
    }
    Ok(())
}

fn prefixes(key: &Hash, target: &Value, start: &str, end: &str) -> Result<Vec<(usize, Vec<u8>)>> {
    let Some(end) = target.get(end).map(|_| uint(target, end)).transpose()? else {
        return Ok(Vec::new());
    };
    let start = target
        .get(start)
        .and_then(Value::as_u64)
        .unwrap_or_default();
    if start > end || end > (2 * size_of::<Hash>()) as u64 {
        return Err("prefix depth outside secure trie key".into());
    }
    (start as usize..=end as usize)
        .map(|length| Ok((length, hp_prefix(key, length)?)))
        .collect::<Result<_>>()
}

fn check() -> Result<()> {
    let mut output = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let input: Value = serde_json::from_str(&line?)?;
        let mut outcome = match check_capture(&input) {
            Ok(value) => value,
            Err(error) => json!({"status":"refused", "error":error.to_string()}),
        };
        outcome["account_captures"] = references(&input, "accounts");
        outcome["node_captures"] = references(&input, "nodes");
        emit(&mut output, &outcome)?;
    }
    Ok(())
}

fn references(input: &Value, field: &str) -> Value {
    json!(
        input[field]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r.get("seq"))
            .collect::<Vec<_>>()
    )
}

fn check_capture(input: &Value) -> Result<Value> {
    let capture = &input["capture"];
    let spec = &capture["spec"];
    let prepared = Prepared::parse(spec)?;
    let id = uint(capture, "id")?;
    let reply = bytes(string(capture, "response_rlp")?)?;
    let request = prepared.packet(id);
    // The exact bytes bind request ID, root, target and budget to the capture.
    if request.encode() != bytes(string(capture, "request_rlp")?)? {
        return Err("capture request does not match registered target".into());
    }
    let response = Snap::decode(request.code() + 1, &reply)?;
    if response.request_id() != id {
        return Err("capture response has wrong ID".into());
    }
    let mut auth_accounts = Vec::new();
    for witness in array(input, "accounts")? {
        auth_accounts.extend(check_account_capture(witness)?);
    }

    let node_replies = array(input, "nodes")?
        .iter()
        .map(|row| {
            let prior = Prepared::parse(&row["spec"])?;
            let Prepared::Nodes {
                root: prior_root, ..
            } = prior
            else {
                return Err("prior witness is not a node request".into());
            };
            let Prepared::Nodes { root, .. } = prepared else {
                return Err("cannot add node witnesses to a range or code proof".into());
            };
            if root != prior_root {
                return Err("prior witness belongs to a different root".into());
            }
            if let (Some(previous), Some(current)) = (row["seq"].as_u64(), capture["seq"].as_u64())
                && previous >= current
            {
                return Err("retained trie capture must precede its refill".into());
            }
            let id = uint(row, "id")?;
            if prior.packet(id).encode() != bytes(string(row, "request_rlp")?)? {
                return Err("prior witness request does not match target".into());
            }
            Ok((id, bytes(string(row, "response_rlp")?)?))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut prior_nodes = Vec::new();
    for (expected_id, payload) in &node_replies {
        let Snap::TrieNodes { nodes, id } = Snap::decode(Snap::TRIE_NODES, payload)? else {
            return Err("prior witness is not a node response".into());
        };
        if id != *expected_id {
            return Err("prior witness response has wrong ID".into());
        }
        prior_nodes.extend(nodes.iter().flatten().map(|node| node.raw()));
    }

    // Request decoding and reloading previously checked dependencies are
    // outside the verification clock of the current response.
    let started = Instant::now();
    let (mut output, elapsed) = match prepared {
        Prepared::Account { root, key } => {
            let account = shape_proof::verify_account(root, key, &response)?;
            let elapsed = started.elapsed();
            let mut evidence = account.json();
            if account
                .code_hash()
                .is_some_and(|h| h.digest() == keccak(&EMPTY_CODE))
            {
                evidence["code_hash"] = Value::Null;
            }
            (evidence, elapsed)
        }
        Prepared::Storage {
            root,
            accounts,
            key,
            ..
        } => {
            let mut proved = accounts
                .iter()
                .map(|key| {
                    auth_accounts
                        .iter()
                        .find(|account| account.state_root() == root && account.key() == *key)
                        .ok_or("missing authenticated storage-root dependency")
                })
                .collect::<std::result::Result<Vec<_>, _>>()?;
            if let Some(key) = key {
                let [account] = proved.as_slice() else {
                    return Err("singleton range must bind exactly one account".into());
                };
                let verified = shape_proof::verify_storage(account, key, &response)?;
                let elapsed = started.elapsed();
                (verified.json(), elapsed)
            } else {
                let values = proved.drain(..).cloned().collect::<Vec<_>>();
                let verified = shape_proof::verify_storage_batch(&values, &response)?;
                let elapsed = started.elapsed();
                (verified.json(), elapsed)
            }
        }
        Prepared::Nodes {
            root,
            root_only: true,
            ..
        } => {
            shape_proof::verify_root_node(root, &response)?;
            let elapsed = started.elapsed();
            (json!({"outcome":"verified","returned_nodes":1}), elapsed)
        }
        Prepared::Nodes { root, targets, .. } => {
            let verified = shape_proof::verify_trie_nodes(root, &targets, &response, &prior_nodes)?;
            let elapsed = started.elapsed();
            let complete = verified.iter().all(|t| t.complete());
            let mut refill = Vec::new();
            let original = array(spec, "targets")?;
            for (target, known) in original.iter().zip(&verified) {
                let mut follow = json!({"account": target["account"]});
                if let Some(slot) = target.get("slot") {
                    follow["slot"] = slot.clone();
                }
                if let Lookup::Missing(miss) = &known.account {
                    follow["start"] = json!(miss.nibble_depth);
                    follow["depth"] = json!(miss.nibble_depth);
                }
                if let Some(Lookup::Missing(miss)) = &known.storage {
                    follow["storage_start"] = json!(miss.nibble_depth);
                    follow["storage_depth"] = json!(miss.nibble_depth);
                }
                refill.push(follow);
            }
            let Snap::TrieNodes { nodes, .. } = &response else {
                return Err("wrong response for trie request".into());
            };
            let contributed = verified.iter().any(|target| {
                let account = match &target.account {
                    Lookup::Verified(account) => account.proof(),
                    Lookup::Missing(missing) => &missing.proof,
                };
                let storage = target.storage.as_ref().map(|slot| match slot {
                    Lookup::Verified(storage) => &storage.proof,
                    Lookup::Missing(missing) => &missing.proof,
                });
                account.response_path_nodes() > 0
                    || storage.is_some_and(|proof| proof.response_path_nodes() > 0)
            });
            if !prior_nodes.is_empty() && !contributed {
                return Err("refill contributed no authenticated path nodes".into());
            }
            (
                json!({
                    "outcome": if complete {"verified"} else {"incomplete"},
                    "targets":verified.iter().map(|t| t.json()).collect::<Vec<_>>(),
                    "refill": if complete {Vec::new()} else {refill},
                    "returned_nodes":nodes.iter().flatten().count(),
                    "returned_node_bytes": nodes.iter().flatten().map(|item| item.raw().len()).sum::<usize>(),
                }),
                elapsed,
            )
        }
        Prepared::Codes { hashes, .. } => {
            let authorized = hashes
                .iter()
                .map(|hash| {
                    auth_accounts
                        .iter()
                        .filter_map(VerifiedAccount::code_hash)
                        .find(|h| h.digest() == *hash)
                        .ok_or("missing verified code hash")
                })
                .collect::<std::result::Result<Vec<_>, _>>()?;
            shape_proof::verify_bytecodes(&authorized, &response)?;
            let elapsed = started.elapsed();
            let Snap::ByteCodes { codes, .. } = &response else {
                return Err("wrong response for code request".into());
            };
            (
                json!({
                    "outcome":"verified", "hashes":hashes.iter().map(hex::encode).collect::<Vec<_>>(),
                    "code_sizes":codes.iter().map(|c| c.len()).collect::<Vec<_>>(),
                }),
                elapsed,
            )
        }
    };
    output["status"] = json!(if output["outcome"] == "verified" {
        "verified"
    } else {
        "refused"
    });
    output["verification_ns"] = json!(ns(elapsed));
    Ok(output)
}

fn check_account_capture(capture: &Value) -> Result<Vec<VerifiedAccount>> {
    let prepared = Prepared::parse(&capture["spec"])?;
    let id = uint(capture, "id")?;
    let request = prepared.packet(id);
    if request.encode() != bytes(string(capture, "request_rlp")?)? {
        return Err("account witness request does not match target".into());
    }
    let payload = bytes(string(capture, "response_rlp")?)?;
    let response = Snap::decode(request.code() + 1, &payload)?;
    if response.request_id() != id {
        return Err("account witness response has wrong ID".into());
    }
    match prepared {
        Prepared::Account { root, key } => {
            Ok(vec![shape_proof::verify_account(root, key, &response)?])
        }
        Prepared::Nodes {
            root,
            targets,
            root_only: false,
            ..
        } => Ok(
            shape_proof::verify_trie_nodes(root, &targets, &response, &[])?
                .into_iter()
                .filter_map(|target| match target.account {
                    Lookup::Verified(account) => Some(account),
                    Lookup::Missing(_) => None,
                })
                .collect(),
        ),
        _ => Err("expected an account-range or account-trie witness".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use litepulse_wire::rlp::ListItem;

    #[test]
    fn root_capture_requires_matching_request_response_and_node() {
        // One leaf with empty path and a one-byte value.
        let node = [0xc2, 0x20, 0x01];
        let root = keccak(&node);
        let spec = json!({"kind":"root_node","root":hex::encode(root),"bytes":node.len()});
        let id = 1;
        let request = Prepared::parse(&spec).unwrap().packet(id).encode();
        let response = Snap::TrieNodes {
            id,
            nodes: vec![Some(ListItem::decode(&node).unwrap())],
        };
        let capture = json!({
            "id":id, "spec":spec, "request_rlp":hex::encode(&request),
            "response_rlp":hex::encode(response.encode()),
        });
        let mut input = json!({"capture":capture,"accounts":[],"nodes":[]});
        assert_eq!(check_capture(&input).unwrap()["status"], "verified");
        input["capture"]["id"] = json!(id + 1);
        assert!(check_capture(&input).is_err());
        input["capture"]["id"] = json!(id);
        input["capture"]["response_rlp"] =
            json!(hex::encode(Snap::TrieNodes { id, nodes: vec![] }.encode()));
        assert!(check_capture(&input).is_err());
    }

    #[test]
    fn request_guard_checks_storage_shape_and_trie_expansion_bound() {
        let hash = hex::encode(Hash::default());
        assert!(
            Prepared::parse(&json!({
                "kind":"storage","root":hash,"accounts":[hash,hash],"slot":"0x0",
            }))
            .is_err()
        );
        // The root-to-depth traversal bound alone exceeds the serving cap.
        assert!(
            Prepared::parse(&json!({
                "kind":"trie","root":hash,
                "targets":[{"account":hash,"depth":2 * size_of::<Hash>()}],
                "bytes":RESPONSE_LIMIT,
            }))
            .is_err()
        );
    }
}
