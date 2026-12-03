#![forbid(unsafe_code)]

use std::{
    collections::BTreeSet,
    env,
    error::Error,
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::IpAddr,
    num::{NonZeroU32, NonZeroUsize},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use k256::SecretKey;
use litepulse_peers::{
    Attempt, AttemptOutcome, DialPolicy, Limits, Order, PeerId, PeerPool, Probe, ProbeError,
    Remembered, RememberedFile, Widen,
    discovery::{DiscoveryConfig, DiscoveryEvent, DiscoverySource, discover},
    enode, parse_enode,
};
use litepulse_wire::{chain::Head, discovery::Neighbor, session};
use rand_core::OsRng;
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

// Bound the scheduler's wake-up delay to 1% of the shorter 1s probe arm.
const DISPATCH_WAIT: Duration = Duration::from_millis(10);

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if let [mode, url] = args.as_slice()
        && mode == "id"
    {
        println!(
            "{}",
            hex::encode(parse_enode(url.to_str().ok_or("non-UTF8 enode")?)?.node_id())
        );
        return Ok(());
    }
    let [mode, target, seeds, key, output, config, remembered] = args.as_slice() else {
        return Err("usage: litepulse-peer-tool census|start TARGET SEEDS NODE_KEY TRACE POLICY REMEMBERED|-".into());
    };
    let census = match mode.to_str() {
        Some("census") => true,
        Some("start") => false,
        _ => return Err("expected census or start".into()),
    };
    let seeds = read_seeds(Path::new(seeds))?;
    let config = Config::read(Path::new(config), census)?;
    let key = Arc::new(load_key(Path::new(key))?);
    let output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    let remembered = (remembered != "-").then(|| Path::new(remembered));
    run(Path::new(target), seeds, key, output, config, remembered)
}

fn read_seeds(path: &Path) -> Result<Vec<Neighbor>> {
    let mut output = Vec::new();
    for line in BufReader::new(File::open(path)?).lines() {
        let line = line?;
        let line = line.trim();
        if !line.is_empty() && !line.starts_with('#') {
            output.push(parse_enode(line)?);
        }
    }
    Ok(output)
}

fn load_key(path: &Path) -> Result<SecretKey> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            let key = SecretKey::random(&mut OsRng);
            file.write_all(&key.to_bytes())?;
            file.sync_all()?;
            Ok(key)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            // A secp256k1 secret key is exactly 32 bytes. The extra byte
            // distinguishes a malformed oversized key without reading it all.
            let mut buffer = Vec::new();
            File::open(path)?.take(33).read_to_end(&mut buffer)?;
            let fixed: [u8; 32] = buffer
                .try_into()
                .map_err(|_| "node key must contain exactly 32 bytes")?;
            Ok(SecretKey::from_slice(&fixed)?)
        }
        Err(error) => Err(error.into()),
    }
}

fn uint(value: &Value, name: &str) -> Result<u64> {
    value
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing unsigned {name}").into())
}

fn nonzero(value: &Value, name: &str) -> Result<NonZeroUsize> {
    NonZeroUsize::new(usize::try_from(uint(value, name)?)?)
        .ok_or_else(|| format!("{name} must be positive").into())
}

fn hash(value: &Value, name: &str) -> Result<PeerId> {
    let string = value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing hash {name}"))?;
    decode_hash(string)
}

fn decode_hash(string: &str) -> Result<PeerId> {
    let mut result = [0; 32];
    hex::decode_to_slice(string.strip_prefix("0x").unwrap_or(string), &mut result)?;
    Ok(result)
}

fn target(path: &Path) -> Result<Probe> {
    let data: Value = serde_json::from_reader(File::open(path)?)?;
    Ok(Probe {
        head: Head {
            number: uint(&data, "block")?,
            timestamp: uint(&data, "time")?,
            hash: hash(&data, "head")?,
        },
        root: hash(&data, "root")?,
        key: hash(&data, "account")?,
    })
}

struct Config {
    policy: DialPolicy,
    limits: Limits,
    run_for: Duration,
    queries: NonZeroUsize,
    warm_age: Duration,
    exclude: BTreeSet<PeerId>,
    exclude_discovery: BTreeSet<PeerId>,
    exclude_ips: BTreeSet<IpAddr>,
    bootnodes_only: bool,
}

impl Config {
    fn read(path: &Path, census: bool) -> Result<Self> {
        let data: Value = serde_json::from_reader(File::open(path)?)?;
        let widen = match data.get("widen_ms") {
            Some(value) if !value.is_null() => Widen::Idle(Duration::from_millis(
                value
                    .as_u64()
                    .ok_or("widen_ms must be an unsigned duration or null")?,
            )),
            _ => Widen::DiscoveryExhausted,
        };
        let order = match data.get("order").and_then(Value::as_str) {
            Some("any") => Order::Any,
            Some("signed") => Order::SignedFirst(widen),
            Some("signed-only") => Order::SignedOnly,
            Some("fork-only") => Order::CompatibleFork,
            _ => return Err("unknown peer order".into()),
        };
        let hold = usize::try_from(uint(&data, "hold")?)?;
        if census != (hold == 0) {
            return Err("hold must be zero for census or positive for start".into());
        }
        let mut exclude = BTreeSet::new();
        let mut exclude_ips = BTreeSet::new();
        let mut exclude_discovery = BTreeSet::new();
        if let Some(ids) = data.get("exclude_discovery") {
            for id in ids.as_array().ok_or("exclude_discovery must be an array")? {
                exclude_discovery.insert(decode_hash(
                    id.as_str().ok_or("expected discovery exclusion ID")?,
                )?);
            }
        }
        if let Some(addresses) = data.get("exclude_ips") {
            for address in addresses.as_array().ok_or("exclude_ips must be an array")? {
                let address: IpAddr = address
                    .as_str()
                    .ok_or("exclude_ips entries must be addresses")?
                    .parse()?;
                exclude_ips.insert(address.to_canonical());
            }
        }
        if let Some(value) = data.get("exclude") {
            for value in value.as_array().ok_or("exclude must be an array")? {
                let value = value
                    .as_str()
                    .ok_or("exclude entries must be IDs or enodes")?;
                let id = if value.starts_with("enode://") {
                    let peer = parse_enode(value)?;
                    exclude_ips.insert(peer.endpoint.ip.to_canonical());
                    let id = peer.node_id();
                    exclude_discovery.insert(id);
                    id
                } else {
                    decode_hash(value)?
                };
                exclude.insert(id);
            }
        }
        let max_nodes = nonzero(&data, "max_nodes")?;
        Ok(Self {
            policy: DialPolicy {
                order,
                adaptive: data
                    .get("adaptive")
                    .and_then(Value::as_bool)
                    .ok_or("missing boolean adaptive")?,
                probe_timeout: Duration::from_millis(uint(&data, "probe_ms")?),
                hold,
            },
            limits: Limits {
                inflight: nonzero(&data, "fanout")?,
                identities: max_nodes,
                attempts: nonzero(&data, "max_dials")?,
                // A census or start measures each discovered identity once.
                attempts_per_identity: NonZeroU32::MIN,
                connect_timeout: Duration::from_millis(uint(&data, "connect_ms")?),
                retry_delay: Duration::from_secs(uint(&data, "retry_secs")?),
                refusal_delay: Duration::from_secs(uint(&data, "cooldown_secs")?),
            },
            run_for: Duration::from_secs(uint(&data, "seconds")?),
            queries: nonzero(&data, "max_queries")?,
            warm_age: Duration::from_secs(uint(&data, "remember_age_secs")?),
            exclude,
            exclude_discovery,
            exclude_ips,
            bootnodes_only: data
                .get("bootnodes_only")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }
}

fn emit(output: &mut File, row: Value) -> Result<()> {
    serde_json::to_writer(&mut *output, &row)?;
    writeln!(output)?;
    output.flush()?;
    Ok(())
}

fn ns(value: Duration) -> u64 {
    u64::try_from(value.as_nanos()).unwrap_or(u64::MAX)
}

fn unix_time() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn run(
    target_path: &Path,
    seeds: Vec<Neighbor>,
    key: Arc<SecretKey>,
    mut output: File,
    config: Config,
    remembered_path: Option<&Path>,
) -> Result<()> {
    let start = Instant::now();
    let stop = start
        .checked_add(config.run_for)
        .filter(|&until| until > start)
        .ok_or("bad run limit")?;
    let mut probe = target(target_path)?;
    let guard = std::env::var_os("LITEPULSE_DIAL_JOURNAL")
        .map(|path| litepulse_peers::DialGuard::open(Path::new(&path)))
        .transpose()?;
    let mut pool = PeerPool::new_guarded(key.clone(), config.policy, config.limits, start, guard)?;
    let mut remembered = remembered_path
        .map(|path| {
            RememberedFile::load(
                path,
                SystemTime::now(),
                config.warm_age,
                config.limits.identities,
            )
        })
        .transpose()?
        .unwrap_or_default();
    emit(
        &mut output,
        json!({
            "kind":"begin", "utc_unix":unix_time()?, "head":hex::encode(probe.head.hash),
            "root":hex::encode(probe.root), "malformed":remembered.malformed, "stale":remembered.stale,
        }),
    )?;
    for (&id, record) in &remembered.peers {
        if !config.exclude.contains(&id)
            && !config
                .exclude_ips
                .contains(&record.peer.endpoint.ip.to_canonical())
        {
            pool.offer_remembered(record.clone());
        }
    }

    let cancel = AtomicBool::new(false);
    let (tx, rx) = mpsc::channel();
    thread::scope(|scope| -> Result<()> {
        let discovery_key = key.clone();
        let cancel_discovery = &cancel;
        let discovery_exclude = &config.exclude_discovery;
        let excluded_addresses = &config.exclude_ips;
        let discovery = scope.spawn(move || {
            discover(
                &discovery_key,
                probe.head,
                seeds,
                DiscoveryConfig {
                    start,
                    deadline: stop,
                    max_queries: config.queries,
                    max_nodes: config.limits.identities,
                    follow_neighbors: !config.bootnodes_only,
                },
                cancel_discovery,
                |peer| {
                    !discovery_exclude.contains(&peer.node_id())
                        && !excluded_addresses.contains(&peer.endpoint.ip.to_canonical())
                },
                |event| {
                    let _ = tx.send(event);
                },
            )
        });
        let run_result: Result<usize> = (|| {
            let mut first = false;
            loop {
                let discovery_finished = discovery.is_finished();
                for event in rx.try_iter() {
                    show_discovery(&mut output, &event, probe)?;
                    if let DiscoveryEvent::Candidate(candidate) = event
                        && !config
                            .exclude
                            .contains(&candidate.learned.neighbor.node_id())
                        && (!config.bootnodes_only
                            || candidate.learned.source == DiscoverySource::Bootnode)
                    {
                        pool.offer_discovered(&candidate, probe);
                    }
                }
                if discovery_finished {
                    pool.discovery_exhausted();
                }
                if Instant::now() < stop
                    && !(config.policy.hold != 0 && pool.serving().count() >= config.policy.hold)
                {
                    probe = target(target_path)?;
                    pool.launch(probe, stop)?;
                }
                if let Some(attempt) = pool.receive(if pool.inflight() == 0 {
                    Duration::ZERO
                } else {
                    DISPATCH_WAIT
                })? {
                    let verified = matches!(attempt.outcome, AttemptOutcome::Verified);
                    show_attempt(&mut output, start, &attempt)?;
                    if verified {
                        let id = attempt.peer.node_id();
                        let saved = Remembered {
                            peer: attempt.peer,
                            verified_at: SystemTime::now(),
                        };
                        remembered.peers.insert(id, saved);
                        if let Some(path) = remembered_path {
                            remembered.save(path)?;
                        }
                        if !first {
                            first = true;
                            emit(
                                &mut output,
                                json!({
                                    "kind":"ready", "ns":ns(attempt.ended.saturating_duration_since(start)),
                                    "peer":hex::encode(id), "root":hex::encode(attempt.probe.root),
                                }),
                            )?;
                        }
                    }
                }
                let held = pool.serving().count();
                if pool.inflight() == 0 {
                    if (config.policy.hold != 0 && held >= config.policy.hold)
                        || Instant::now() >= stop
                        || discovery_finished
                    {
                        return Ok(held);
                    }
                    thread::sleep(DISPATCH_WAIT);
                }
            }
        })();
        cancel.store(true, Ordering::Relaxed);
        let stats = discovery
            .join()
            .map_err(|_| "discovery worker panicked")??;
        for event in rx.try_iter() {
            show_discovery(&mut output, &event, probe)?;
        }
        let hold = run_result?;
        emit(
            &mut output,
            json!({
                "kind":"end", "ns":ns(start.elapsed()), "utc_unix":unix_time()?, "hold":hold,
                "dials":pool.attempts(), "discovery_stop":format!("{:?}",stats.stop),
                "nodes":stats.nodes, "queries":stats.queries, "udp_sent":stats.udp_sent_bytes,
                "udp_recv":stats.udp_received_bytes, "query_errors":stats.query_errors,
            }),
        )?;
        Ok(())
    })
}

fn show_discovery(output: &mut File, event: &DiscoveryEvent, probe: Probe) -> Result<()> {
    let source_json = |source: DiscoverySource| match source {
        DiscoverySource::Bootnode => ("bootnode", None),
        DiscoverySource::Neighbors(from) => ("neighbors", Some(hex::encode(from))),
    };
    let row = match event {
        DiscoveryEvent::Learned(learned) => {
            let (source, from) = source_json(learned.source);
            json!({
                "kind":"learned", "peer":hex::encode(learned.neighbor.node_id()),
                "source":source,"from":from,"ns":ns(learned.observed),"enode":enode(&learned.neighbor),
                "endpoint":learned.neighbor.endpoint.tcp_addr(),
            })
        }
        DiscoveryEvent::Candidate(candidate) => {
            let advertised = &candidate.learned.neighbor;
            let record = candidate.enr.as_ref();
            let fork = record.and_then(|record| record.fork_id());
            let (source, _) = source_json(candidate.learned.source);
            let signed = candidate.signed_peer();
            let peer = signed.as_ref().unwrap_or(advertised);
            json!({
                "kind":"candidate", "peer":hex::encode(peer.node_id()), "ns":ns(candidate.observed),
                "source":source,"advertised":advertised.endpoint.tcp_addr(),"endpoint":peer.endpoint.tcp_addr(),
                "udp_bonded":candidate.udp_bonded,"enr":record.map(|r|hex::encode(r.bytes())),
                "sequence":record.map(|r|r.sequence()),"snap":record.is_some_and(|r|r.advertises_snap()),
                "fork_hash":fork.map(|f|hex::encode(f.hash)),"fork_next":fork.map(|f|f.next),
                "fork_only":fork.is_some_and(|f|probe.head.accepts_fork(f)), "predicted":candidate.predicted_peer.is_some(),
                "signed_endpoint":signed.is_some(),
            })
        }
        DiscoveryEvent::QueryError {
            node,
            observed,
            stage,
            error,
        } => json!({
            "kind":"discovery_error","peer":hex::encode(node),"ns":ns(*observed),
            "stage":format!("{stage:?}"),"error":error.to_string(),
        }),
    };
    emit(output, row)
}

fn show_attempt(output: &mut File, start: Instant, a: &Attempt) -> Result<()> {
    let disconnected = a.outcome.disconnect();
    let (outcome, error) = match &a.outcome {
        AttemptOutcome::Verified => ("verified", None),
        AttemptOutcome::Censored => ("cutoff", None),
        AttemptOutcome::Connect(error) if error.is_timeout() => {
            ("connect_timeout", Some(error.to_string()))
        }
        AttemptOutcome::Connect(error) => ("connect_error", Some(error.to_string())),
        AttemptOutcome::Probe(ProbeError::Wire(error)) if error.is_timeout() => {
            ("probe_timeout", Some(error.to_string()))
        }
        AttemptOutcome::Probe(error) => ("probe_error", Some(error.to_string())),
    };
    let row_phase = |phase: Option<session::PhaseObservation>| {
        phase.map(|phase| {
            json!({
                "ns":ns(phase.elapsed),"sent":phase.bytes.written,"recv":phase.bytes.read,
            })
        })
    };
    let eq = &a.connection.exchange;
    emit(
        output,
        json!({
            "kind":"attempt", "peer":hex::encode(a.peer.node_id()), "endpoint":a.peer.endpoint.tcp_addr(),
            "enode":enode(&a.peer), "utc_unix":unix_time()?,
            "start_ns":ns(a.started.saturating_duration_since(start)), "end_ns":ns(a.ended.saturating_duration_since(start)),
            "release_ns":ns(a.released.saturating_duration_since(start)),
        "connect_ns":ns(a.connect_elapsed), "probe_ns":a.probe_elapsed.map(ns),
            "sent":a.measured_bytes.written.saturating_add(a.close_bytes.written),
            "recv":a.measured_bytes.read.saturating_add(a.close_bytes.read),
            "connect_sent":a.connection.bytes.written,
            "probe_sent":a.measured_bytes.written.saturating_sub(a.connection.bytes.written),
            "close_sent":a.close_bytes.written,
            "tcp_reachable":eq.tcp.is_some(), "tcp":row_phase(a.connection.tcp),
            "auth":row_phase(a.connection.auth_ack), "hello":row_phase(a.connection.hello), "status":row_phase(a.connection.status),
            "hello_payload":eq.hello_payload.as_ref().map(hex::encode),
            "status_payload":eq.status_payload.as_ref().map(hex::encode),
            "client":eq.client,"eth":eq.eth,"snap":eq.snap,"capabilities":eq.capabilities,
            "failure_phase":a.connection.failure_phase.map(|phase|format!("{phase:?}")),
            "head":hex::encode(a.probe.head.hash),"root":hex::encode(a.probe.root),"account":hex::encode(a.probe.key),
            "outcome":outcome,"error":error,"cutoff":a.cutoff,"verified":matches!(a.outcome,AttemptOutcome::Verified),
            "probe_answer":a.probe_answer.as_ref().map(hex::encode),
            "disconnected":disconnected.is_some(),"disconnect_reason":disconnected.flatten(),
        }),
    )
}
