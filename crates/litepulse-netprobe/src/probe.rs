use std::{
    error::Error as StdError,
    fs::{self, File},
    io::{self, BufRead, Write},
    net::SocketAddr,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use k256::SecretKey;
use litepulse_verify::{hex_prefix::Nibbles, state, trie};
use litepulse_wire::{
    MessageSize,
    chain::Head,
    discovery::{self, Endpoint, Neighbor},
    messages::{BlockOrigin, Eth, Hash, Snap},
    session::{
        Error, Exchange, HANDSHAKE_TIMEOUT, NODE_TIMEOUT, RANGE_TIMEOUT, RequestTiming, Response,
        Session,
    },
};
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};

pub type Result<T> = std::result::Result<T, Box<dyn StdError + Send + Sync>>;

pub const CLIENT: &str = concat!("LitePulse-probe/", env!("CARGO_PKG_VERSION"));
// A range starts and ends at one secure-trie key. go-pulse permits the complete
// proof even if the byte request is 1 (incumbent p2pnet/node.go).
const ONE_KEY_BUDGET: u64 = 1;
// Go-pulse snap handler caps a response at 2 MiB (MEASURED M4).
const SOFT_RESPONSE_BYTES: u64 = 2 << 20;
// The incumbent requests twice the soft cap for code; the serving side clamps it.
const CODE_BUDGET: u64 = 2 * SOFT_RESPONSE_BYTES;
// Hex-prefix trie encoding, even-length extension path with zero nibbles.
const ROOT_PATH: &[u8] = &[0];

#[derive(Clone, Copy)]
pub enum Mode {
    Account,
    VerifiedAccount,
    All,
    Interactive,
}

pub enum PeerOutcome {
    Finished,
    Disconnected(Option<u8>),
}

pub struct Target {
    pub head: Head,
    root: Hash,
    account: Hash,
    slot: Hash,
    code_hash: Option<Hash>,
}

impl Target {
    pub fn load(path: &Path) -> Result<Self> {
        let target: Value = serde_json::from_reader(File::open(path)?)?;
        let string = |field| {
            target
                .get(field)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing hex field {field}"))
        };
        let uint = |field| {
            target
                .get(field)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("missing unsigned field {field}"))
        };
        let code_hash = match target.get("code_hash") {
            Some(Value::Null) | None => None,
            Some(_) => Some(decode_hex(string("code_hash")?)?),
        };
        Ok(Self {
            head: Head {
                number: uint("block")?,
                timestamp: uint("time")?,
                hash: decode_hex(string("head")?)?,
            },
            root: decode_hex(string("root")?)?,
            account: decode_hex(string("account")?)?,
            slot: decode_hex(string("slot")?)?,
            code_hash,
        })
    }
}

pub fn load_peers(path: &Path) -> Result<Vec<Neighbor>> {
    fs::read_to_string(path)?
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(parse_peer)
        .collect()
}

fn parse_peer(line: &str) -> Result<Neighbor> {
    let (key, address) = line
        .strip_prefix("enode://")
        .and_then(|url| url.split_once('@'))
        .ok_or("expected an enode URL")?;
    let (address, udp) = match address.split_once("?discport=") {
        Some((address, port)) => (address, Some(port.parse()?)),
        None => (address, None),
    };
    let address: SocketAddr = address.parse()?;
    Ok(Neighbor {
        endpoint: Endpoint {
            ip: address.ip(),
            udp: udp.unwrap_or(address.port()),
            tcp: address.port(),
        },
        key: discovery::public_key(decode_hex(key)?)?,
    })
}

fn decode_hex<const N: usize>(value: &str) -> Result<[u8; N]> {
    let mut result = [0; N];
    hex::decode_to_slice(value.strip_prefix("0x").unwrap_or(value), &mut result)?;
    Ok(result)
}

struct Request<'a> {
    name: &'static str,
    message: Payload<'a>,
    timeout: Duration,
}

enum Payload<'a> {
    Eth(Eth<'a>),
    Snap(Snap<'a>),
}

fn sizes(size: Option<MessageSize>) -> Value {
    size.map_or(Value::Null, |size| {
        json!({
            "raw_bytes": size.raw,
            "compressed_bytes": size.compressed,
            "wire_bytes": size.wire,
        })
    })
}

pub fn ns(duration: Duration) -> u64 {
    // The logged instants are bounded pass intervals, not calendar timestamps.
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn outcome(
    result: &std::result::Result<Response, Error>,
    at_pass_deadline: bool,
) -> (&'static str, Option<String>) {
    match result {
        Ok(response) if response.empty => ("empty", None),
        Ok(_) => ("response_unverified", None),
        Err(error) => classify(error, at_pass_deadline),
    }
}

fn classify(error: &Error, at_pass_deadline: bool) -> (&'static str, Option<String>) {
    let class = match error {
        Error::Disconnected(_) => "disconnected",
        Error::NoEth | Error::NoSnap | Error::WrongStatus => "refused",
        _ if at_pass_deadline && error.is_timeout() => "right_censored",
        _ if error.is_timeout() => "no_answer",
        Error::Io(error) if error.kind() == io::ErrorKind::ConnectionRefused => "refused",
        _ => "transport_or_decode_error",
    };
    (class, Some(error.to_string()))
}

fn save(out: &Path, name: &str, data: Option<&[u8]>) -> Result<()> {
    if let Some(data) = data {
        fs::write(out.join(name), data)?;
    }
    Ok(())
}

fn emit<W: Write>(writer: &mut W, row: &Value) -> Result<()> {
    serde_json::to_writer(&mut *writer, row)?;
    writeln!(writer)?;
    writer.flush()?;
    Ok(())
}

pub struct Run<'a> {
    pub out: &'a Path,
    pub target: &'a Target,
    pub key: &'a SecretKey,
    pub start: Instant,
    pub stop: Instant,
    pub referee: Option<&'a Path>,
}

impl Run<'_> {
    pub fn peer(&self, peer: &Neighbor, mode: Mode, ordinal: usize) -> Result<PeerOutcome> {
        let peer_id = hex::encode(peer.node_id());
        let output = self.out.join(format!("{ordinal:03}-{peer_id}"));
        fs::create_dir(&output)?;
        let mut log = File::create(output.join("rows.jsonl"))?;
        let started = Instant::now();
        let mut exchange = Exchange::default();
        let session = Session::connect(
            peer.endpoint.tcp_addr(),
            self.key,
            &peer.key,
            CLIENT,
            self.target.head,
            self.stop,
            &mut exchange,
        );
        let connected = Instant::now();
        let (class, error) = match &session {
            Ok(_) => ("compatible", None),
            Err(error) => classify(error, connected >= self.stop),
        };
        save(&output, "hello.rlp", exchange.hello_payload.as_deref())?;
        save(&output, "status.rlp", exchange.status_payload.as_deref())?;
        let connection = json!({
            "kind": "session",
            "peer": peer_id,
            "endpoint": peer.endpoint.tcp_addr().to_string(),
            "ordinal": ordinal,
            "start_ns": ns(started.saturating_duration_since(self.start)),
            "end_ns": ns(connected.saturating_duration_since(self.start)),
            "tcp_ns": exchange.tcp.map(ns),
            "auth_ack_ns": exchange.auth_ack.map(ns),
            "hello_ns": exchange.hello.map(ns),
            "status_ns": exchange.status.map(ns),
            "client": exchange.client,
            "capabilities": exchange.capabilities,
            "tcp_reachable": exchange.tcp.is_some(),
            "eth": exchange.eth,
            "snap": exchange.snap,
            "outcome": class,
            "error": error,
        });
        emit(&mut log, &connection)?;
        let mut session = match session {
            Ok(session) => session,
            Err(Error::Disconnected(reason)) => return Ok(PeerOutcome::Disconnected(reason)),
            Err(_) => return Ok(PeerOutcome::Finished),
        };
        let result = match mode {
            Mode::Account => self
                .request(&mut session, self.account(1), &output, &mut log)
                .map(|_| ()),
            Mode::VerifiedAccount => {
                let (_, outcome) =
                    self.capture_request(&mut session, self.account(1), &output, &mut log, true)?;
                if let PeerOutcome::Disconnected(_) = outcome {
                    return Ok(outcome);
                }
                Ok(())
            }
            Mode::All => self.all(&mut session, &output, &mut log),
            Mode::Interactive => {
                emit(&mut io::stdout().lock(), &connection)?;
                self.interactive(&mut session, &output, &mut log)
            }
        };
        let close_deadline = deadline(Instant::now(), HANDSHAKE_TIMEOUT, self.stop);
        let result_close = session.close(close_deadline);
        emit(
            &mut log,
            &json!({
                "kind": "close",
                "outcome": if result_close.is_ok() { "disconnect_sent" } else { "disconnect_unavailable" },
                "error": result_close.err().map(|error| error.to_string()),
            }),
        )?;
        result.map(|()| PeerOutcome::Finished)
    }

    fn account(&self, id: u64) -> Request<'static> {
        Request {
            name: "account",
            message: Payload::Snap(Snap::GetAccountRange {
                id,
                root: self.target.root,
                origin: self.target.account,
                limit: self.target.account,
                bytes: ONE_KEY_BUDGET,
            }),
            timeout: RANGE_TIMEOUT,
        }
    }

    fn all(&self, session: &mut Session, out: &Path, log: &mut File) -> Result<()> {
        self.request(session, self.account(1), out, log)?;
        let code_hash = match self.target.code_hash {
            Some(hash) => Some(hash),
            None => self.verified_code_hash(out)?,
        };
        let Target {
            root,
            account,
            slot,
            head,
            ..
        } = *self.target;
        let common = [
            Request {
                name: "storage",
                message: Payload::Snap(Snap::GetStorageRanges {
                    id: 2,
                    root,
                    accounts: vec![account],
                    origin: &slot,
                    limit: &slot,
                    bytes: ONE_KEY_BUDGET,
                }),
                timeout: RANGE_TIMEOUT,
            },
            Request {
                name: "nodes",
                message: Payload::Snap(Snap::GetTrieNodes {
                    id: 4,
                    root,
                    paths: vec![vec![ROOT_PATH]],
                    bytes: SOFT_RESPONSE_BYTES,
                }),
                timeout: NODE_TIMEOUT,
            },
            Request {
                name: "headers",
                message: Payload::Eth(Eth::GetBlockHeaders {
                    id: 5,
                    origin: BlockOrigin::Hash(head.hash),
                    amount: 1,
                    skip: 0,
                    reverse: false,
                }),
                timeout: HANDSHAKE_TIMEOUT,
            },
            Request {
                name: "bodies",
                message: Payload::Eth(Eth::GetBlockBodies {
                    id: 6,
                    hashes: vec![head.hash],
                }),
                timeout: HANDSHAKE_TIMEOUT,
            },
            Request {
                name: "receipts",
                message: Payload::Eth(Eth::GetReceipts {
                    id: 7,
                    hashes: vec![head.hash],
                }),
                timeout: HANDSHAKE_TIMEOUT,
            },
        ];
        if let Some(hash) = code_hash {
            self.request(
                session,
                Request {
                    name: "codes",
                    message: Payload::Snap(Snap::GetByteCodes {
                        id: 3,
                        hashes: vec![hash],
                        bytes: CODE_BUDGET,
                    }),
                    timeout: NODE_TIMEOUT,
                },
                out,
                log,
            )?;
        } else {
            emit(
                log,
                &json!({"kind": "codes", "outcome": "no_verified_code_hash"}),
            )?;
        }
        for request in common {
            self.request(session, request, out, log)?;
        }
        Ok(())
    }

    fn verified_code_hash(&self, out: &Path) -> Result<Option<Hash>> {
        let Some(referee) = self.referee else {
            return Ok(None);
        };
        let request = out.join("account.request.rlp");
        let response = out.join("account.response.rlp");
        if !response.exists() {
            return Ok(None);
        }
        let output = Command::new(referee)
            .args(["verify", "account", "--root"])
            .arg(format!("0x{}", hex::encode(self.target.root)))
            .arg("--request")
            .arg(request)
            .arg("--response")
            .arg(response)
            .output()?;
        fs::write(out.join("account.verify.stderr"), output.stderr)?;
        if !output.status.success() {
            return Ok(None);
        }
        fs::write(out.join("account.verify.json"), &output.stdout)?;
        let verdict: Value = serde_json::from_slice(&output.stdout)?;
        verdict
            .get("code_hash")
            .and_then(Value::as_str)
            .map(decode_hex)
            .transpose()
    }

    fn interactive(&self, session: &mut Session, out: &Path, log: &mut File) -> Result<()> {
        for line in io::stdin().lock().lines() {
            let line = line?;
            if line == "close" {
                break;
            }
            let id = line.parse::<u64>()?;
            let name = format!("account-{id}");
            let req_out = out.join(&name);
            fs::create_dir(&req_out)?;
            let row = self.request(session, self.account(id), &req_out, log)?;
            emit(&mut io::stdout().lock(), &row)?;
        }
        Ok(())
    }

    fn request(
        &self,
        session: &mut Session,
        request: Request<'_>,
        out: &Path,
        log: &mut File,
    ) -> Result<Value> {
        self.capture_request(session, request, out, log, false)
            .map(|(row, _)| row)
    }

    fn capture_request(
        &self,
        session: &mut Session,
        request: Request<'_>,
        out: &Path,
        log: &mut File,
        verify_account: bool,
    ) -> Result<(Value, PeerOutcome)> {
        let mut timing = RequestTiming::default();
        let start = Instant::now();
        let until = deadline(start, request.timeout, self.stop);
        let result = match &request.message {
            Payload::Eth(message) => session.request_eth(message, until, &mut timing),
            Payload::Snap(message) => session.request_snap(message, until, &mut timing),
        };
        let end = Instant::now();
        save(
            out,
            &format!("{}.request.rlp", request.name),
            timing.request_payload.as_deref(),
        )?;
        let (mut class, mut error) = outcome(&result, end >= self.stop);
        let mut verification = None;
        if let Ok(response) = &result {
            save(
                out,
                &format!("{}.response.rlp", request.name),
                Some(response.payload.as_slice()),
            )?;
            if verify_account && !response.empty {
                let verify_start = Instant::now();
                let verdict = verify_single_account(self.target, &response.payload);
                let verify_ns = ns(verify_start.elapsed());
                match verdict {
                    Ok(proof) => {
                        class = "served_verified";
                        verification = Some(json!({
                            "elapsed_ns": verify_ns, "proof_nodes": proof.nodes,
                            "path_order": proof.path_order,
                        }));
                    }
                    Err(detail) => {
                        class = "verification_refused";
                        error = Some(detail);
                        verification = Some(json!({"elapsed_ns": verify_ns}));
                    }
                }
            }
        }
        let latency = (!verify_account || class == "served_verified").then(|| ns(timing.elapsed));
        let mut row = json!({
            "kind": request.name,
            "start_ns": ns(start.saturating_duration_since(self.start)),
            "end_ns": ns(end.saturating_duration_since(self.start)),
            "rtt_ns": latency,
            "sent": sizes(timing.sent),
            "received": sizes(timing.received),
            "outcome": class,
            "error": error,
        });
        let peer_outcome = match result {
            Err(Error::Disconnected(reason)) => PeerOutcome::Disconnected(reason),
            _ => PeerOutcome::Finished,
        };
        if verify_account {
            row["verification"] = json!(verification);
        }
        emit(log, &row)?;
        Ok((row, peer_outcome))
    }
}

struct Keccak;

impl trie::Hasher for Keccak {
    fn hash(&self, bytes: &[u8]) -> Hash {
        Keccak256::digest(bytes).into()
    }
}

#[derive(Debug, PartialEq, Eq)]
struct AccountProof {
    nodes: usize,
    path_order: bool,
}

fn verify_single_account(
    target: &Target,
    payload: &[u8],
) -> std::result::Result<AccountProof, String> {
    use trie::Hasher;

    let Snap::AccountRange {
        accounts, proof, ..
    } = Snap::decode(Snap::ACCOUNT_RANGE, payload).map_err(|error| error.to_string())?
    else {
        return Err("not an account range answer".into());
    };
    let [account] = accounts.as_slice() else {
        return Err(format!("expected one account, received {}", accounts.len()));
    };
    if account.hash != target.account {
        return Err("answer did not name the requested key".into());
    }
    let key = Nibbles::from_bytes(&target.account).map_err(|error| format!("key: {error:?}"))?;
    let proof: Vec<_> = proof.into_iter().map(|node| node.raw()).collect();
    let (value, path_order) = match trie::verify(&Keccak, target.root, key, &proof) {
        Ok(value) => (value, true),
        Err(_) => {
            let mut nodes = trie::NodeStore::new(&Keccak);
            for &node in &proof {
                nodes
                    .admit(Keccak.hash(node), node)
                    .map_err(|error| format!("node: {error:?}"))?;
            }
            let trie::Walk::Found(value) = nodes
                .walk(target.root, key)
                .map_err(|error| format!("proof: {error:?}"))?
            else {
                return Err("proof did not authenticate the requested key".into());
            };
            (Some(value), false)
        }
    };
    let value = value.ok_or("proof did not authenticate the requested key")?;
    let full = state::decode_account(value).map_err(|error| format!("trie account: {error:?}"))?;
    let slim = state::decode_slim_account(&Keccak, account.body.raw())
        .map_err(|error| format!("wire account: {error:?}"))?;
    if full != slim {
        return Err("wire account disagrees with the authenticated account".into());
    }
    Ok(AccountProof {
        nodes: proof.len(),
        path_order,
    })
}

pub fn deadline(start: Instant, duration: Duration, stop: Instant) -> Instant {
    start.checked_add(duration).unwrap_or(stop).min(stop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use litepulse_wire::{
        messages::Account,
        rlp::{ListItem, encode_bytes, encode_list},
    };
    use trie::Hasher;

    fn list(payload: &[u8]) -> Vec<u8> {
        let mut encoded = Vec::new();
        encode_list(&mut encoded, payload);
        encoded
    }

    #[test]
    fn census_verifies_the_account_and_detects_reordered_proof_nodes() {
        let account = [0; 32];
        let mut full = vec![0x80, 0x80];
        encode_bytes(&mut full, &Keccak.hash(trie::EMPTY_TRIE));
        encode_bytes(&mut full, &Keccak.hash(&[]));

        let mut leaf_path = account;
        // The extension consumes the first zero nibble. The leaf's compact
        // prefix marks a leaf with the 63 remaining nibbles.
        leaf_path[0] = 0x30;
        let mut leaf = Vec::new();
        encode_bytes(&mut leaf, &leaf_path);
        encode_bytes(&mut leaf, &list(&full));
        let leaf = list(&leaf);
        let mut root = vec![0x10]; // Extension with one zero nibble.
        encode_bytes(&mut root, &Keccak.hash(&leaf));
        let root = list(&root);
        let target = Target {
            head: Head {
                number: 0,
                timestamp: 0,
                hash: [0; 32],
            },
            root: Keccak.hash(&root),
            account,
            slot: [0; 32],
            code_hash: None,
        };
        let root_node = ListItem::decode(&root).unwrap();
        let leaf_node = ListItem::decode(&leaf).unwrap();
        let response = |nonce, proof| {
            let slim = list(&[nonce, 0x80, 0x80, 0x80]);
            Snap::AccountRange {
                id: 1,
                accounts: vec![Account {
                    hash: account,
                    body: ListItem::decode(&slim).unwrap(),
                }],
                proof,
            }
            .encode()
        };
        let ordered = response(0x80, vec![root_node, leaf_node]);
        assert_eq!(
            verify_single_account(&target, &ordered),
            Ok(AccountProof {
                nodes: 2,
                path_order: true
            })
        );
        let reversed = response(0x80, vec![leaf_node, root_node]);
        assert_eq!(
            verify_single_account(&target, &reversed),
            Ok(AccountProof {
                nodes: 2,
                path_order: false
            })
        );
        let forged = response(1, vec![root_node, leaf_node]);
        assert!(verify_single_account(&target, &forged).is_err());
        let missing = response(0x80, vec![leaf_node]);
        assert!(verify_single_account(&target, &missing).is_err());
    }
}
