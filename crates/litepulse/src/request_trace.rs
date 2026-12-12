//! Bounded, best-effort observation of JSON-RPC decisions.
//! Request workers submit complete records without waiting for the file writer.

use std::{
    cell::RefCell,
    fs::{File, OpenOptions},
    io::Write,
    num::{NonZeroU64, NonZeroUsize},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{self, Receiver, SyncSender},
    },
    thread,
    time::Instant,
};

use crate::peers::shadow;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

// Give the observation arena the same per-item memory budget as an HTTP input.
// Crossing it drops the whole record rather than emitting an incomplete path.
pub(crate) const EVENT_BYTES: usize = crate::serve::BODY_LIMIT;

thread_local! {
    static ACTIVE: RefCell<Option<Box<Record>>> = const { RefCell::new(None) };
}

pub struct RequestTrace {
    origin: Instant,
    next_id: AtomicU64,
    sender: SyncSender<Line>,
    shadow: Option<shadow::Worker>,
    dropped: Arc<AtomicU64>,
    done: std::sync::Mutex<Receiver<()>>,
}

impl RequestTrace {
    /// The queue admits one completed item per configured RPC connection.
    pub fn new(path: PathBuf, connections: NonZeroUsize, file_limit: Option<NonZeroU64>) -> Self {
        Self::open(path, connections, file_limit, Instant::now(), None)
    }

    /// Attach the effective peer configuration and use the service entry clock.
    pub fn for_service(
        path: PathBuf,
        connections: NonZeroUsize,
        file_limit: Option<NonZeroU64>,
        service_entry: Instant,
        peers: Option<&crate::managed_peers::Config>,
        recovery: bool,
    ) -> Self {
        let header = peers.map(|peers| peers.trace_header(recovery));
        Self::open(path, connections, file_limit, service_entry, header)
    }

    fn open(
        path: PathBuf,
        connections: NonZeroUsize,
        file_limit: Option<NonZeroU64>,
        origin: Instant,
        header: Option<Measurement>,
    ) -> Self {
        let (sender, receiver) = mpsc::sync_channel(connections.get());
        let (done, completion) = mpsc::channel();
        let dropped = Arc::new(AtomicU64::new(0));
        let writer_drops = Arc::clone(&dropped);
        // Dropping the receiver on a spawn failure has the same effect as a closed sink.
        let _ = thread::Builder::new()
            .name("litepulse-request-trace".into())
            .spawn(move || {
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let file = options.open(path);
                write_records(
                    file.ok(),
                    header.map(Line::Measurement).into_iter().chain(receiver),
                    &writer_drops,
                    file_limit,
                );
                let _ = done.send(());
            });
        Self {
            origin,
            next_id: AtomicU64::new(0),
            sender,
            shadow: None,
            dropped,
            done: std::sync::Mutex::new(completion),
        }
    }

    pub fn measurements(&self) -> TraceMeasurements {
        TraceMeasurements {
            origin: self.origin,
            sender: self.sender.clone(),
            dropped: Arc::clone(&self.dropped),
        }
    }

    pub fn with_shadow(mut self) -> std::io::Result<Self> {
        let sender = self.sender.clone();
        let dropped = Arc::clone(&self.dropped);
        self.shadow = Some(shadow::Worker::start(move |record| {
            if sender.try_send(Line::Shadow(record)).is_err() {
                dropped.fetch_add(1, Relaxed);
            }
        })?);
        Ok(self)
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Relaxed)
    }

    pub fn finish(self, deadline: Instant) {
        if let Some(shadow) = self.shadow {
            shadow.finish(deadline);
        }
        drop(self.sender);
        if let Ok(done) = self.done.into_inner() {
            let _ = done.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        }
    }

    pub(crate) fn begin<'a>(
        &'a self,
        id: Option<&'a str>,
        method: &str,
        params: Option<&'a str>,
    ) -> Pending<'a> {
        let method_name = method_name(method);
        Pending {
            sink: self,
            id,
            params,
            record: Some(Box::new(Record {
                schema: 1,
                request_id: self.next_id.fetch_add(1, Relaxed),
                rpc_id_hash: None,
                method: method_name,
                method_hash: (method_name == "unknown").then(|| hash(method)),
                params_hash: None,
                started_ns: ns(self.origin, Instant::now()),
                completed_ns: 0,
                origin: self.origin,
                events: Vec::new(),
                lost: false,
                cache_verdict: "not_checked",
                outcome: Outcome::Notification,
                shadow_scan: self.shadow.is_some()
                    && matches!(method_name, "eth_getBalance" | "eth_getTransactionCount"),
                shadow_target: None,
                shadow_account: None,
            })),
        }
    }
}

fn write_records(
    mut file: Option<File>,
    records: impl IntoIterator<Item = Line>,
    dropped: &AtomicU64,
    limit: Option<NonZeroU64>,
) {
    let mut written = 0u64;
    for record in records {
        let stored = file.as_mut().is_some_and(|output| {
            let Ok(mut line) = serde_json::to_vec(&record) else {
                return false;
            };
            line.push(b'\n');
            let Some(end) = written.checked_add(line.len() as u64) else {
                return false;
            };
            if limit.is_some_and(|cap| end > cap.get()) {
                return false;
            }
            if output.write_all(&line).is_err() {
                // A partially written line cannot stand for a completed decision.
                let _ = output.set_len(written);
                return false;
            }
            written = end;
            true
        });
        if !stored {
            dropped.fetch_add(1, Relaxed);
            file = None;
        }
    }
}

pub(crate) struct Pending<'a> {
    sink: &'a RequestTrace,
    id: Option<&'a str>,
    params: Option<&'a str>,
    record: Option<Box<Record>>,
}

impl Pending<'_> {
    pub(crate) fn observe<T>(&mut self, dispatch: impl FnOnce() -> T) -> T {
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                ACTIVE.with(|slot| slot.borrow_mut().take());
            }
        }
        // Install only for synchronous per-item dispatch. The live record moves
        // back out before the envelope writes the answer or starts the next item.
        ACTIVE.with(|slot| slot.replace(self.record.take()));
        let clear = Clear;
        let result = dispatch();
        self.record = ACTIVE.with(|slot| slot.borrow_mut().take());
        drop(clear);
        result
    }

    pub(crate) fn finish(mut self, outcome: Outcome) {
        let Some(mut record) = self.record.take() else {
            self.sink.dropped.fetch_add(1, Relaxed);
            return;
        };
        record.completed_ns = ns(record.origin, Instant::now());
        record.outcome = outcome;
        if record.lost {
            self.sink.dropped.fetch_add(1, Relaxed);
            return;
        }
        record.rpc_id_hash = self.id.map(hash);
        record.params_hash = self.params.map(hash);
        let mut hit = false;
        let mut miss = false;
        for event in &record.events {
            if let Event::Cache { verdict, .. } = event {
                hit |= *verdict == "hit";
                miss |= *verdict != "hit";
            }
        }
        record.cache_verdict = match (hit, miss) {
            (true, true) => "mixed",
            (true, false) => "hit",
            (false, true) => "miss",
            (false, false) => "not_checked",
        };
        let job = match (record.shadow_target.take(), record.shadow_account.take()) {
            (Some(target), Some(read)) => Some(shadow::Job {
                request_id: record.request_id,
                origin: record.origin,
                read,
                target,
            }),
            _ => None,
        };
        if self.sink.sender.try_send(Line::Request(record)).is_err() {
            self.sink.dropped.fetch_add(1, Relaxed);
        } else if let (Some(worker), Some(job)) = (&self.sink.shadow, job) {
            worker.submit(job);
        }
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum Line {
    Request(Box<Record>),
    Shadow(ShadowRecord),
    Measurement(Measurement),
}

#[derive(Serialize)]
pub(crate) struct ShadowRecord {
    kind: &'static str,
    schema: u8,
    request_id: u64,
    #[serde(serialize_with = "hex_digest")]
    pin_hash: [u8; 32],
    #[serde(serialize_with = "hex_digest")]
    peer: [u8; 32],
    started_ns: u64,
    finished_ns: u64,
    duration_ns: u64,
    deadline_ns: u64,
    wire_started_ns: Option<u64>,
    wire_deadline_ns: Option<u64>,
    warm: bool,
    checks_freshness: bool,
    outcome: &'static str,
    result_hash: Option<String>,
}

impl ShadowRecord {
    #[allow(
        clippy::too_many_arguments,
        reason = "one measured attempt and its trace identity"
    )]
    pub(crate) fn new(
        request_id: u64,
        pin_hash: [u8; 32],
        peer: [u8; 32],
        origin: Instant,
        started: Instant,
        finished: Instant,
        deadline: Instant,
        wire: Option<(Instant, Instant)>,
        warm: bool,
        checks_freshness: bool,
        result: Result<String, &'static str>,
    ) -> Self {
        Self {
            kind: "shadow",
            schema: 1,
            request_id,
            pin_hash,
            peer,
            started_ns: ns(origin, started),
            finished_ns: ns(origin, finished),
            duration_ns: ns(started, finished),
            deadline_ns: ns(origin, deadline),
            wire_started_ns: wire.map(|(start, _)| ns(origin, start)),
            wire_deadline_ns: wire.map(|(_, end)| ns(origin, end)),
            warm,
            checks_freshness,
            outcome: result
                .as_ref()
                .map_or_else(|reason| *reason, |_| "accepted"),
            result_hash: result.ok(),
        }
    }
}

/// Metadata from the manager uses the same writer, clock and drop counter as RPC records.
pub struct TraceMeasurements {
    origin: Instant,
    sender: SyncSender<Line>,
    dropped: Arc<AtomicU64>,
}

impl TraceMeasurements {
    pub(crate) fn at(&self, at: Instant) -> u64 {
        ns(self.origin, at)
    }

    pub(crate) fn record(&self, entry: Measurement) {
        if self.sender.try_send(Line::Measurement(entry)).is_err() {
            self.dropped.fetch_add(1, Relaxed);
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Measurement {
    Header {
        schema: u8,
        clock: &'static str,
        dial_mode: &'static str,
        discovery: bool,
        recovery: bool,
        hold: usize,
        max_inflight: usize,
        max_launches: usize,
        launch_window_ns: u64,
        retry_ns: u64,
        refusal_ns: u64,
        connect_ns: u64,
        proof_ns: u64,
    },
    Dials {
        at_ns: u64,
        launched: usize,
        total: usize,
        inflight: usize,
        in_window: usize,
    },
    Recovery {
        at_ns: u64,
        outcome: &'static str,
        dropped: usize,
        dials_before: usize,
    },
}

#[derive(Serialize)]
struct Record {
    schema: u8,
    request_id: u64,
    rpc_id_hash: Option<String>,
    method: &'static str,
    method_hash: Option<String>,
    params_hash: Option<String>,
    started_ns: u64,
    completed_ns: u64,
    cache_verdict: &'static str,
    events: Vec<Event>,
    outcome: Outcome,
    #[serde(skip)]
    origin: Instant,
    #[serde(skip)]
    lost: bool,
    #[serde(skip)]
    shadow_scan: bool,
    #[serde(skip)]
    shadow_target: Option<shadow::ProbeTarget>,
    #[serde(skip)]
    shadow_account: Option<shadow::AccountRead>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Outcome {
    Answer {
        result_hash: String,
        is_null: bool,
    },
    Refusal {
        code: i32,
        reason: &'static str,
        message_hash: String,
    },
    Notification,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Event {
    Pin {
        number: u64,
        #[serde(serialize_with = "hex_digest")]
        hash: [u8; 32],
    },
    Cache {
        at_ns: u64,
        store: &'static str,
        verdict: &'static str,
    },
    Scan {
        at_ns: u64,
        deadline_ns: u64,
        reply_ns: u64,
        protocol: &'static str,
        requester: &'static str,
        decision: &'static str,
        generation: Option<u64>,
        ticket: Option<u64>,
        attempt_limit: usize,
        eligible: usize,
        excluded: usize,
    },
    Candidate {
        #[serde(serialize_with = "hex_digest")]
        peer: [u8; 32],
        state: &'static str,
        rank: Option<usize>,
        primary_ns: Option<u64>,
        secondary_ns: Option<u64>,
    },
    Attempt {
        #[serde(serialize_with = "hex_digest")]
        peer: [u8; 32],
        started_ns: u64,
        finished_ns: u64,
        duration_ns: u64,
        deadline_ns: u64,
        outcome: &'static str,
    },
    WireDeadline {
        until_ns: u64,
    },
    ExchangeStart {
        operation: &'static str,
        messages: usize,
        deadline_ns: u64,
    },
    Skip {
        #[serde(serialize_with = "hex_digest")]
        peer: [u8; 32],
        at_ns: u64,
        reason: &'static str,
    },
    SlotRelease {
        at_ns: u64,
        #[serde(serialize_with = "hex_digest")]
        peer: [u8; 32],
    },
    Wait {
        started_ns: u64,
        finished_ns: u64,
        budget_ns: u64,
        seen: u64,
        observed: Option<u64>,
        outcome: &'static str,
    },
    Notification {
        generation: u64,
        at_ns: u64,
        change: &'static str,
        #[serde(serialize_with = "optional_digest")]
        peer: Option<[u8; 32]>,
    },
    ExchangeEnd {
        outcome: &'static str,
    },
}

fn hex_digest<S: serde::Serializer>(digest: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&hex::encode(digest))
}

fn optional_digest<S: serde::Serializer>(
    digest: &Option<[u8; 32]>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    digest.map(hex::encode).serialize(serializer)
}

pub(crate) fn duration_ns(time: std::time::Duration) -> u64 {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)
}

pub(crate) fn ns(origin: Instant, at: Instant) -> u64 {
    duration_ns(at.saturating_duration_since(origin))
}

pub(crate) fn hash(input: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(input))
}

pub(crate) fn active() -> bool {
    ACTIVE.with(|slot| slot.borrow().as_ref().is_some_and(|record| !record.lost))
}

pub(crate) fn lose() {
    ACTIVE.with(|slot| {
        if let Some(record) = slot.borrow_mut().as_mut() {
            record.lost = true;
        }
    });
}

pub(crate) fn event(build: impl FnOnce(Instant) -> Event) {
    ACTIVE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(record) = slot.as_mut().filter(|record| !record.lost) else {
            return;
        };
        let limit = EVENT_BYTES / size_of::<Event>();
        if record.events.len() == limit {
            record.lost = true;
            return;
        }
        if record.events.len() == record.events.capacity() {
            let target = record.events.capacity().saturating_mul(2).clamp(1, limit);
            if record
                .events
                .try_reserve_exact(target - record.events.len())
                .is_err()
            {
                record.lost = true;
                return;
            }
        }
        record.events.push(build(record.origin));
    });
}

pub(crate) fn take_shadow_scan() -> bool {
    ACTIVE.with(|slot| {
        slot.borrow_mut()
            .as_mut()
            .is_some_and(|record| !record.lost && std::mem::take(&mut record.shadow_scan))
    })
}

pub(crate) fn shadow_target(target: shadow::ProbeTarget) {
    ACTIVE.with(|slot| {
        if let Some(record) = slot.borrow_mut().as_mut() {
            record.shadow_target = Some(target);
        }
    });
}

pub(crate) fn shadow_account(read: impl FnOnce() -> shadow::AccountRead) {
    ACTIVE.with(|slot| {
        if let Some(record) = slot.borrow_mut().as_mut()
            && record.shadow_target.is_some()
        {
            record.shadow_account = Some(read());
        }
    });
}

pub(crate) fn pin(number: u64, hash: [u8; 32]) {
    event(|_| Event::Pin { number, hash });
}

pub(crate) fn cache(store: &'static str, verdict: &'static str) {
    event(|origin| Event::Cache {
        at_ns: ns(origin, Instant::now()),
        store,
        verdict,
    });
}

fn method_name(method: &str) -> &'static str {
    // Never copy an arbitrary method name into a publishable trace.
    const METHODS: &[&str] = &[
        "eth_accounts",
        "eth_blockNumber",
        "eth_call",
        "eth_chainId",
        "eth_estimateGas",
        "eth_feeHistory",
        "eth_gasPrice",
        "eth_getBalance",
        "eth_getBlockByHash",
        "eth_getBlockByNumber",
        "eth_getBlockReceipts",
        "eth_getBlockTransactionCountByHash",
        "eth_getBlockTransactionCountByNumber",
        "eth_getCode",
        "eth_getLogs",
        "eth_getStorageAt",
        "eth_getTransactionByBlockHashAndIndex",
        "eth_getTransactionByBlockNumberAndIndex",
        "eth_getTransactionByHash",
        "eth_getTransactionCount",
        "eth_getTransactionReceipt",
        "eth_getUncleCountByBlockHash",
        "eth_getUncleCountByBlockNumber",
        "eth_hashrate",
        "eth_maxPriorityFeePerGas",
        "eth_mining",
        "eth_sendRawTransaction",
        "eth_syncing",
        "litepulse_getAccount",
        "net_listening",
        "net_peerCount",
        "net_version",
        "web3_clientVersion",
        "web3_sha3",
        "engine_exchangeCapabilities",
        "engine_exchangeTransitionConfigurationV1",
        "engine_forkchoiceUpdatedV1",
        "engine_forkchoiceUpdatedV2",
        "engine_forkchoiceUpdatedV3",
        "engine_getClientVersionV1",
        "engine_getPayloadBodiesByHashV1",
        "engine_getPayloadBodiesByRangeV1",
        "engine_getPayloadV1",
        "engine_getPayloadV2",
        "engine_getPayloadV3",
        "engine_newPayloadV1",
        "engine_newPayloadV2",
        "engine_newPayloadV3",
    ];
    METHODS
        .iter()
        .copied()
        .find(|name| *name == method)
        .unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::envelope::{RpcError, encode};

    #[test]
    fn service_header_precedes_measurements_and_requests() {
        let path = std::env::temp_dir().join(format!(
            "litepulse-dial-header-{}.jsonl",
            std::process::id()
        ));
        let origin = Instant::now();
        let reply_ns = duration_ns(litepulse_wire::session::RANGE_TIMEOUT);
        let retry_ns = duration_ns(crate::peers::PEER_REDIAL_DELAY);
        // One measurement and one completed request can await the writer.
        let connections = NonZeroUsize::new(2).unwrap();
        let header = Measurement::Header {
            schema: 1,
            clock: "service_entry",
            dial_mode: "signed",
            discovery: true,
            recovery: false,
            hold: 1,
            max_inflight: 1,
            max_launches: 1,
            launch_window_ns: retry_ns,
            retry_ns,
            refusal_ns: retry_ns,
            connect_ns: reply_ns,
            proof_ns: reply_ns,
        };
        let sink = RequestTrace::open(path.clone(), connections, None, origin, Some(header));
        let measurements = sink.measurements();
        let at_ns = measurements.at(Instant::now());
        measurements.record(Measurement::Dials {
            at_ns,
            launched: 1,
            total: 1,
            inflight: 1,
            in_window: 1,
        });
        let body = br#"{"jsonrpc":"2.0","method":"eth_chainId","id":1}"#;
        encode(Some(&sink), body, |_, _| Ok(serde_json::json!("0x171"))).unwrap();
        drop(measurements);
        sink.finish(Instant::now() + crate::runtime::SHUTDOWN_GRACE);
        let capture = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        let rows: Vec<serde_json::Value> = capture
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["kind"], "header");
        assert_eq!(rows[0]["dial_mode"], "signed");
        assert_eq!(rows[1]["kind"], "dials");
        assert_eq!(rows[1]["at_ns"], at_ns);
        assert_eq!(rows[2]["method"], "eth_chainId");
        assert!(rows[2]["started_ns"].as_u64().unwrap() >= at_ns);
    }

    #[test]
    fn writes_one_sanitized_record_per_batch_item() {
        let path = std::env::temp_dir().join(format!(
            "litepulse-traced-batch-{}.jsonl",
            std::process::id()
        ));
        let sink = RequestTrace::new(path.clone(), NonZeroUsize::new(2).unwrap(), None);
        let body = br#"[{"jsonrpc":"2.0","method":"eth_getBalance","id":"192.0.2.1","params":["203.0.113.7"]},{"jsonrpc":"2.0","method":"http://192.0.2.1/","id":2}]"#;
        let dispatch = |method: &str, _: Option<&serde_json::Value>| {
            if method == "eth_getBalance" {
                pin(42, [0xab; 32]);
                cache("account", "hit");
                Ok(serde_json::json!("203.0.113.9"))
            } else {
                Err(RpcError::method_not_found(method))
            }
        };
        assert_eq!(
            encode(None, body, dispatch).unwrap(),
            encode(Some(&sink), body, dispatch).unwrap()
        );
        sink.finish(Instant::now() + crate::runtime::SHUTDOWN_GRACE);
        let trace = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(!trace.contains("192.0.2.1") && !trace.contains("203.0.113."));
        let records: Vec<serde_json::Value> = trace
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["rpc_id_hash"], hash(b"\"192.0.2.1\""));
        assert_eq!(
            records[0]["outcome"]["result_hash"],
            hash(b"\"203.0.113.9\"")
        );
        assert_eq!(records[0]["cache_verdict"], "hit");
        assert_eq!(records[1]["method"], "unknown");
        assert_eq!(records[1]["outcome"]["reason"], "method_not_found");
        assert!(records[1]["events"].as_array().unwrap().is_empty());
    }

    #[test]
    fn a_full_writer_queue_drops_a_record_without_waiting_for_the_receiver() {
        let (sender, receiver) = mpsc::sync_channel(NonZeroUsize::MIN.get());
        let (_done, completion) = mpsc::channel();
        let sink = RequestTrace {
            origin: Instant::now(),
            next_id: AtomicU64::new(0),
            sender,
            shadow: None,
            dropped: Arc::new(AtomicU64::new(0)),
            done: std::sync::Mutex::new(completion),
        };
        let body = br#"{"jsonrpc":"2.0","method":"eth_chainId","id":1}"#;
        let dispatch = |_: &str, _: Option<&serde_json::Value>| Ok(serde_json::json!("0x171"));
        let expected = encode(None, body, dispatch).unwrap();
        // A live receiver deliberately takes no records until both replies have been formed.
        assert_eq!(encode(Some(&sink), body, dispatch).unwrap(), expected);
        assert_eq!(encode(Some(&sink), body, dispatch).unwrap(), expected);
        assert_eq!(sink.dropped(), 1);
        assert!(
            matches!(receiver.try_recv().unwrap(), Line::Request(record) if record.request_id == 0)
        );
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn trace_open_failure_and_file_cap_drop_without_changing_the_reply() {
        for (name, limit) in [("open", None), ("cap", Some(NonZeroU64::MIN))] {
            let path = std::env::temp_dir().join(format!(
                "litepulse-trace-{name}-{}.jsonl",
                std::process::id()
            ));
            if limit.is_none() {
                std::fs::create_dir(&path).unwrap();
            }
            let sink = RequestTrace::new(path.clone(), NonZeroUsize::MIN, limit);
            let dropped = Arc::clone(&sink.dropped);
            let body = br#"{"jsonrpc":"2.0","method":"eth_chainId","id":1}"#;
            let dispatch = |_: &str, _: Option<&serde_json::Value>| Ok(serde_json::json!("0x171"));
            assert_eq!(
                encode(Some(&sink), body, dispatch).unwrap(),
                encode(None, body, dispatch).unwrap()
            );
            sink.finish(Instant::now() + crate::runtime::SHUTDOWN_GRACE);
            assert_eq!(dropped.load(Relaxed), 1);
            if limit.is_none() {
                std::fs::remove_dir(path).unwrap();
            } else {
                assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
                std::fs::remove_file(path).unwrap();
            }
        }
    }
}
