mod allocations;
pub(crate) mod envelope;
#[cfg(test)]
mod request_path;

use std::{cell::Cell, fmt, num::NonZeroUsize, sync::RwLock, time::Instant};

use litepulse_verify::{
    consensus::Verified,
    state::{Account, Address, Word, parse_storage_key},
    trie::{Digest, Hasher},
};
use serde_json::Value;

use crate::{
    call::{self, DEFAULT_GAS_CAP},
    discover::{self, Stats},
    follow::Follower,
    head::{BlockSelector, Header, HeaderWindow, ResolveError},
    history::data,
    live_call::{Calls, Source},
    peers::{PeerPool, Requester, VerifiedRead, WaveCounts},
    per_head::{Context, Error as HistoryError, History, RPC_DEADLINE},
    read::{self, Keccak, Reader, StateValue},
    serve::{Request, Response},
    status::unix_now,
    submit::{self, Relay},
};
use allocations::Counts;
pub use envelope::BATCH_LIMIT;
pub(crate) use envelope::PARSE_ERROR_RESPONSE;
use envelope::RpcError;

#[derive(Default)]
pub struct Rpc {
    history: History,
    state: Option<StateRpc>,
    relay: Relay,
    request_trace: Option<crate::RequestTrace>,
}

/// Positive caller budgets for the service's verified caches.
pub struct CacheLimits {
    pub state_entries: NonZeroUsize,
    pub state_bytes: NonZeroUsize,
    pub code_bytes: NonZeroUsize,
    pub read_set_bytes: NonZeroUsize,
    pub body_bytes: NonZeroUsize,
    pub receipt_bytes: NonZeroUsize,
}

struct StateRpc {
    reader: Reader,
    calls: Calls,
}

impl Rpc {
    pub fn with_state(
        max_entries: NonZeroUsize,
        code_bytes: NonZeroUsize,
        read_set_bytes: NonZeroUsize,
    ) -> Result<Self, discover::ConfigError> {
        Ok(Self {
            state: Some(StateRpc {
                reader: Reader::with_code_cache(max_entries, code_bytes),
                calls: Calls::new(read_set_bytes)?,
            }),
            ..Self::default()
        })
    }

    pub fn with_cache_limits(limits: CacheLimits) -> Result<Self, discover::ConfigError> {
        Ok(Self {
            history: History::with_byte_caps(limits.body_bytes, limits.receipt_bytes),
            state: Some(StateRpc {
                reader: Reader::with_byte_caps(
                    limits.state_entries,
                    limits.state_bytes,
                    limits.code_bytes,
                ),
                calls: Calls::new(limits.read_set_bytes)?,
            }),
            relay: Relay::default(),
            request_trace: None,
        })
    }

    pub fn with_request_trace(self, request_trace: Option<crate::RequestTrace>) -> Self {
        Self {
            request_trace,
            ..self
        }
    }

    pub fn request_trace(&self) -> Option<&crate::RequestTrace> {
        self.request_trace.as_ref()
    }

    pub fn finish_request_trace(self, deadline: Instant) {
        if let Some(trace) = self.request_trace {
            trace.finish(deadline);
        }
    }

    /// Whether `eth_sendRawTransaction` sends admitted transactions to peers.
    pub fn with_relay(self, relay: Relay) -> Self {
        Self { relay, ..self }
    }

    pub fn retention_usage(&self) -> impl Iterator<Item = (&'static str, crate::retention::Usage)> {
        fn usage(value: crate::CacheUsage) -> Option<crate::retention::Usage> {
            Some(crate::retention::Usage {
                bytes: value.bytes,
                cap: value.cap?.get(),
            })
        }

        let state = self
            .state
            .as_ref()
            .and_then(|state| state.reader.cache_usage().ok());
        let read_sets = self
            .state
            .as_ref()
            .and_then(|state| state.calls.cache_usage());
        let history = self.history.retention_usage();
        [
            ("state", state.and_then(|value| usage(value.arena))),
            ("code", state.and_then(|value| value.code).and_then(usage)),
            ("completedReads", read_sets.and_then(usage)),
            ("bodies", history.map(|(body, _)| body)),
            ("receipts", history.map(|(_, receipt)| receipt)),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
    }

    pub fn prepare(&self, follower: &Follower) {
        self.history.prepare(follower);
    }

    pub fn operational_usage(&self, follower: Option<&Follower>) -> crate::status::Usage {
        self.history.operational_usage(follower)
    }

    pub fn status_usage(&self, follower: Option<&Follower>) -> crate::status::Usage {
        let mut usage = self.operational_usage(follower);
        usage.history_coverage =
            follower.and_then(|follower| self.history.history_coverage(follower));
        usage
    }

    pub fn reply(
        &self,
        request: Request<'_>,
        follower: Option<&Follower>,
    ) -> serde_json::Result<Response> {
        self.respond(
            request,
            follower.map(|follower| Context::from_follower(follower, Requester::Caller)),
        )
    }

    pub(crate) fn dispatch(
        &self,
        follower: Option<&Follower>,
        method: &str,
        params: Option<&Value>,
    ) -> Result<Value, RpcError> {
        self.dispatch_in(
            follower.map(|follower| Context::from_follower(follower, Requester::Caller)),
            method,
            params,
            &mut StateTrace::default(),
        )
    }
}

pub fn reply(request: Request<'_>) -> serde_json::Result<Response> {
    reply_with_head(request, None)
}

pub fn reply_with_head(
    request: Request<'_>,
    head: Option<&RwLock<HeaderWindow>>,
) -> serde_json::Result<Response> {
    Rpc::default().respond(
        request,
        head.map(|window| Context::from_window(window, Requester::Caller)),
    )
}

impl Rpc {
    fn respond(
        &self,
        request: Request<'_>,
        context: Option<Context<'_>>,
    ) -> serde_json::Result<Response> {
        let target = request.target.split('?').next().unwrap_or(request.target);
        if target == "/" && request.method == "OPTIONS" {
            return Ok(Response::json(Vec::new()));
        }
        if !matches!(request.method, "POST" | "GET") || target != "/" {
            return Ok(Response {
                status: "404 Not Found",
                body: Vec::new(),
                headers: Vec::new(),
            });
        }
        let mut trace = StateTrace::default();
        let mut json = Counts::default();
        let mut dispatch = Counts::default();
        let body = json.measure(|| {
            envelope::encode(self.request_trace(), request.body, |method, params| {
                dispatch.measure(|| self.dispatch_in(context, method, params, &mut trace))
            })
        })?;
        let mut response = Response::json(body);
        let mut telemetry = Counts::default();
        telemetry.measure(|| trace.add_headers(&mut response));
        allocations::append(&mut response, json, dispatch, telemetry);
        Ok(response)
    }

    fn dispatch_in(
        &self,
        context: Option<Context<'_>>,
        method: &str,
        params: Option<&Value>,
        trace: &mut StateTrace,
    ) -> Result<Value, RpcError> {
        let error = |cause: StateError| RpcError::new(cause.code(), cause.to_string());
        let latest = Cell::new(None);
        let context = context.map(|ctx| ctx.track_latest(&latest));
        let answer = match method {
            "eth_getBalance"
            | "eth_getTransactionCount"
            | "eth_getCode"
            | "eth_getStorageAt"
            | "litepulse_getAccount" => {
                trace.used = true;
                self.read_state(context, method, params, trace)
                    .map_err(error)
            }
            "eth_call" | "eth_estimateGas" => {
                trace.used = true;
                self.call(context, method, params, trace)
            }
            "eth_sendRawTransaction" => {
                trace.used = true;
                self.submit_raw(context, params, trace)
            }
            _ => {
                let meter = Cell::new(trace.counts);
                let ctx = context.map(|ctx| ctx.measured(&meter, None));
                match self.history.answer(ctx, method, params) {
                    Some(answer) => {
                        trace.used = true;
                        trace.counts = meter.get();
                        answer.map_err(|cause| RpcError::new(cause.code(), cause.to_string()))
                    }
                    None => Err(RpcError::method_not_found(method)),
                }
            }
        }?;
        if let (Some(ctx), Some(timestamp)) = (context, latest.get()) {
            // An exchange can span the age boundary. Recheck the timestamp
            // of the pinned answer, even if the follower has since advanced.
            ctx.check_latest_at(timestamp, ctx.unix_now())
                .map_err(|cause| error(StateError::Resolve(cause)))?;
        }
        Ok(answer)
    }

    fn read_state(
        &self,
        ctx: Option<Context<'_>>,
        method: &str,
        params: Option<&Value>,
        trace: &mut StateTrace,
    ) -> Result<Value, StateError> {
        let (address, query, selector) =
            state_params(method, params).ok_or(StateError::InvalidParams)?;
        let ctx = ctx.ok_or(StateError::Resolve(ResolveError::NoHead))?;
        let (header, root) = ctx.resolve_state(selector).map_err(StateError::selection)?;
        let pinned = root.digest();
        trace.pin(header.number(), header.hash());
        let reader = &self
            .state
            .as_ref()
            .ok_or(StateError::ReaderUnavailable)?
            .reader;
        let peers = ctx.peers.ok_or(StateError::ReaderUnavailable)?;
        let deadline = Instant::now() + RPC_DEADLINE;
        let answer = verified_read(peers, &header, &mut trace.counts, |counts| match query {
            StateRead::Storage(slot) => reader
                .storage(
                    peers,
                    Requester::Caller,
                    &root,
                    address,
                    slot,
                    deadline,
                    counts,
                )
                .and_then(|word| StateValue::Storage(&word).quantity_or_data_at(&pinned))
                .map(Value::String),
            StateRead::Code => reader
                .with_code(
                    peers,
                    Requester::Caller,
                    &root,
                    address,
                    deadline,
                    counts,
                    |code| StateValue::Code(code).quantity_or_data_at(&pinned),
                )
                .flatten()
                .map(Value::String),
            StateRead::Account(field) => reader
                .account(peers, Requester::Caller, &root, address, deadline, counts)
                .and_then(|account| field.render(address, &header, &account)),
        })
        .map_err(StateError::Read);
        crate::request_trace::shadow_account(|| crate::peers::shadow::AccountRead {
            root,
            address,
            pin_hash: header.hash(),
            balance: method == "eth_getBalance",
            checks_freshness: matches!(selector, BlockSelector::Latest | BlockSelector::Pending),
        });
        answer
    }

    fn call(
        &self,
        ctx: Option<Context<'_>>,
        method: &str,
        params: Option<&Value>,
        trace: &mut StateTrace,
    ) -> Result<Value, RpcError> {
        let error = |cause: StateError| RpcError::new(cause.code(), cause.to_string());
        let kind = if method == "eth_call" {
            call::Method::Call
        } else {
            call::Method::Estimate
        };
        let call = call::parse(kind, params, DEFAULT_GAS_CAP)
            .map_err(|cause| error(StateError::Call(cause)))?;
        let ctx = ctx.ok_or_else(|| error(StateError::Resolve(ResolveError::NoHead)))?;
        let (header, root) = ctx
            .resolve_state(call.selector)
            .map_err(|cause| error(StateError::selection(cause)))?;
        trace.pin(header.number(), header.hash());
        let state = self
            .state
            .as_ref()
            .ok_or_else(|| error(StateError::ReaderUnavailable))?;
        let peers = ctx
            .peers
            .ok_or_else(|| error(StateError::ReaderUnavailable))?;
        // The previous read set is a hint across roots. The block selector
        // is excluded from its identity, while the method and arguments remain.
        let identity = serde_json::to_vec(&(method, params.and_then(|p| p.get(0))))
            .map_err(|_| error(StateError::InvalidParams))?;
        let source = Source {
            reader: &state.reader,
            peers,
            window: ctx.window,
            header: &header,
            root: &root,
        };
        let mut stats = Stats::default();
        let answer = verified_read(peers, &header, &mut trace.counts, |counts| {
            state.calls.answer(
                source,
                kind,
                &call,
                Keccak.hash(&identity),
                counts,
                &mut stats,
            )
        });
        trace.add_discovery(stats);
        answer
    }

    fn submit_raw(
        &self,
        ctx: Option<Context<'_>>,
        params: Option<&Value>,
        trace: &mut StateTrace,
    ) -> Result<Value, RpcError> {
        let refusal = |error: submit::Error| RpcError::new(error.code(), error.to_string());
        let state_error = |error: StateError| RpcError::new(error.code(), error.to_string());
        let raw = submit::parse_params(params).map_err(refusal)?;
        let envelope = submit::Envelope::decode(&raw).map_err(refusal)?;
        let ctx = ctx.ok_or_else(|| state_error(StateError::Resolve(ResolveError::NoHead)))?;
        let selection = ctx
            .resolve_state(BlockSelector::Latest)
            .map_err(StateError::selection);
        // Preserve the pre-check order: a missing head precedes recovery,
        // while an available header without an authenticated root does not.
        let selection = match selection {
            Err(StateError::Resolve(ResolveError::RootUnavailable)) => None,
            Err(error) => return Err(state_error(error)),
            Ok(selection) => Some(selection),
        };
        let checked = envelope.check_signature().map_err(refusal)?;
        let (header, root) = selection.ok_or_else(|| refusal(submit::Error::RootUnavailable))?;
        trace.pin(header.number(), header.hash());
        let state = self
            .state
            .as_ref()
            .ok_or_else(|| state_error(StateError::ReaderUnavailable))?;
        let peers = ctx
            .peers
            .ok_or_else(|| state_error(StateError::ReaderUnavailable))?;
        // Admission and relay share one request budget.
        let hash = checked
            .publish(
                &state.reader,
                peers,
                &root,
                Instant::now() + RPC_DEADLINE,
                &mut trace.counts,
                self.relay,
            )
            .map_err(refusal)?;
        Ok(data(hash))
    }
}

#[derive(Default)]
struct StateTrace {
    used: bool,
    counts: WaveCounts,
    block: TraceBlock,
    discovery: Option<Stats>,
}

#[derive(Default)]
enum TraceBlock {
    #[default]
    None,
    One(u64, Digest),
    Multiple,
}

/// Runs READ, a state read or call at HEADER that adds its peer exchanges to COUNTS. When it
/// succeeds after a peer answered during it, it is a verified read the status counts as a state
/// check. One that failed, or that the cache alone served, shows nothing about the peers now.
fn verified_read<T, E>(
    peers: &PeerPool,
    header: &Header,
    counts: &mut WaveCounts,
    read: impl FnOnce(&mut WaveCounts) -> Result<T, E>,
) -> Result<T, E> {
    let exchanges = counts.messages_completed;
    let start = Instant::now();
    let answer = read(counts);
    if answer.is_ok() && counts.messages_completed > exchanges {
        peers.note_verified_read(VerifiedRead {
            block: header.number(),
            hash: header.hash(),
            at: unix_now(),
            completed: Instant::now(),
            latency: start.elapsed(),
        });
    }
    answer
}

impl StateTrace {
    fn pin(&mut self, number: u64, hash: Digest) {
        match self.block {
            TraceBlock::None => self.block = TraceBlock::One(number, hash),
            TraceBlock::One(prior, digest) if prior == number && digest == hash => {}
            _ => self.block = TraceBlock::Multiple,
        }
    }

    fn add_discovery(&mut self, stats: Stats) {
        let total = self.discovery.get_or_insert_with(Stats::default);
        total.passes = total.passes.saturating_add(stats.passes);
        total.waves = total.waves.saturating_add(stats.waves);
        total.prefetch_attempted |= stats.prefetch_attempted;
    }

    fn add_headers(self, response: &mut Response) {
        if !self.used {
            return;
        }
        let counts = self.counts;
        response.headers.extend([
            ("x-litepulse-round-trips", counts.waves.to_string()),
            (
                "x-litepulse-peer-exchanges",
                counts.messages_completed.to_string(),
            ),
            (
                "x-litepulse-peer-messages-sent",
                counts.messages_sent.to_string(),
            ),
            (
                "x-litepulse-peer-payload-sent",
                counts.payload_bytes_sent.to_string(),
            ),
            (
                "x-litepulse-peer-payload-received",
                counts.payload_bytes_received.to_string(),
            ),
            ("x-litepulse-peer-frame-sent", counts.bytes_sent.to_string()),
            (
                "x-litepulse-peer-frame-received",
                counts.bytes_received.to_string(),
            ),
        ]);
        if let Some(discovery) = self.discovery {
            response.headers.extend([
                ("x-litepulse-discovery-passes", discovery.passes.to_string()),
                ("x-litepulse-discovery-waves", discovery.waves.to_string()),
                (
                    "x-litepulse-discovery-prefetch",
                    discovery.prefetch_attempted.to_string(),
                ),
            ]);
        }
        if let TraceBlock::One(number, hash) = self.block {
            response.headers.extend([
                ("x-litepulse-state-block-number", format!("0x{number:x}")),
                (
                    "x-litepulse-state-block-hash",
                    revm::primitives::hex::encode_prefixed(hash),
                ),
            ]);
        }
    }
}

#[derive(Debug)]
enum StateError {
    InvalidParams,
    Call(call::Error),
    Resolve(ResolveError),
    WindowUnavailable,
    ReaderUnavailable,
    Read(read::Error),
}

impl StateError {
    fn selection(error: HistoryError) -> Self {
        match error {
            HistoryError::Header(error) => Self::Resolve(error),
            _ => Self::WindowUnavailable,
        }
    }

    fn code(&self) -> i32 {
        match self {
            Self::InvalidParams => -32602,
            Self::Call(error) => error.code(),
            Self::Resolve(error) => error.code(),
            Self::WindowUnavailable | Self::ReaderUnavailable | Self::Read(_) => -32000,
        }
    }
}

impl fmt::Display for StateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParams => formatter.write_str("invalid state request parameters"),
            Self::Call(error) => error.fmt(formatter),
            Self::Resolve(error) => error.fmt(formatter),
            Self::WindowUnavailable => formatter.write_str("header window unavailable"),
            Self::ReaderUnavailable => formatter.write_str("verified state reader unavailable"),
            Self::Read(error) => error.fmt(formatter),
        }
    }
}

enum StateRead {
    Account(AccountField),
    Storage(Word),
    Code,
}

enum AccountField {
    Balance,
    Nonce,
    Summary,
}

impl AccountField {
    /// The account and its block identity must come from the same pin, even
    /// when the head advances during the exchange. Absence is a checked value.
    fn render(
        self,
        address: Address,
        header: &Header,
        account: &Verified<Option<Account>>,
    ) -> Result<Value, read::Error> {
        let pinned = header.state_root();
        let balance = || {
            StateValue::Balance(account)
                .quantity_or_data_at(&pinned)
                .map(Value::String)
        };
        let nonce = || {
            StateValue::Nonce(account)
                .quantity_or_data_at(&pinned)
                .map(Value::String)
        };
        match self {
            Self::Balance => balance(),
            Self::Nonce => nonce(),
            Self::Summary => {
                let balance = balance()?;
                let nonce = nonce()?;
                let fields = account.value().as_ref();
                Ok(Value::Object(serde_json::Map::from_iter([
                    ("address".into(), data(address)),
                    (
                        "blockNumber".into(),
                        Value::String(format!("0x{:x}", header.number())),
                    ),
                    ("blockHash".into(), data(header.hash())),
                    ("exists".into(), Value::Bool(fields.is_some())),
                    ("balance".into(), balance),
                    ("nonce".into(), nonce),
                    (
                        "codeHash".into(),
                        fields.map_or(Value::Null, |v| data(v.code_hash)),
                    ),
                    (
                        "storageRoot".into(),
                        fields.map_or(Value::Null, |v| data(v.storage_root)),
                    ),
                ])))
            }
        }
    }
}

fn state_params(
    method: &str,
    params: Option<&Value>,
) -> Option<(Address, StateRead, BlockSelector)> {
    let (address, query, selector) = match (method, params?.as_array()?.as_slice()) {
        ("eth_getStorageAt", [address, slot, selector]) => (
            address,
            StateRead::Storage(parse_storage_key(slot.as_str()?).ok()?),
            selector,
        ),
        (method, [address, selector]) => {
            let query = match method {
                "eth_getBalance" => StateRead::Account(AccountField::Balance),
                "eth_getTransactionCount" => StateRead::Account(AccountField::Nonce),
                "litepulse_getAccount" => StateRead::Account(AccountField::Summary),
                "eth_getCode" => StateRead::Code,
                _ => return None,
            };
            (address, query, selector)
        }
        _ => return None,
    };
    Some((
        fixed_hex(address.as_str()?)?,
        query,
        block_selector(selector)?,
    ))
}

pub(crate) fn fixed_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))?;
    let mut output = [0; N];
    hex::decode_to_slice(value, &mut output).ok()?;
    Some(output)
}

pub(crate) fn block_selector(value: &Value) -> Option<BlockSelector> {
    if let Some(token) = value.as_str() {
        return match fixed_hex(token) {
            Some(hash) => Some(BlockSelector::Hash {
                hash,
                require_canonical: false,
            }),
            None => numbered_selector(token),
        };
    }
    let selector = value.as_object()?;
    match (selector.get("blockHash"), selector.get("blockNumber")) {
        (Some(hash), None) => Some(BlockSelector::Hash {
            hash: fixed_hex(hash.as_str()?)?,
            require_canonical: match selector.get("requireCanonical") {
                Some(value) => value.as_bool()?,
                None => false,
            },
        }),
        (None, Some(number)) => numbered_selector(number.as_str()?),
        _ => None,
    }
}

fn numbered_selector(token: &str) -> Option<BlockSelector> {
    Some(match token {
        "latest" => BlockSelector::Latest,
        "pending" => BlockSelector::Pending,
        "safe" => BlockSelector::Safe,
        "finalized" => BlockSelector::Finalized,
        "earliest" => BlockSelector::Earliest,
        _ => BlockSelector::Number(block_number(token)?),
    })
}

pub(crate) fn block_number(token: &str) -> Option<u64> {
    let token = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))?;
    if !token.bytes().all(|digit| digit.is_ascii_hexdigit())
        || (token.len() > 1 && token.starts_with('0'))
    {
        return None;
    }
    let number = i64::from_str_radix(token, 16).ok()?;
    u64::try_from(number).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A state read or a call counts as a state check only when it succeeded after a peer
    /// answered during it: one that failed, or that the cache alone served, shows nothing about
    /// the peers now. `read_state` and `call` both record through this.
    #[test]
    fn only_a_successful_read_a_peer_answered_counts_as_a_state_check() {
        let (claim, _) = crate::head::fixture_state_root([7; 32]);
        let pool = crate::peers::loopback_pool(&claim, [1]);
        let body = crate::history::empty_body_fixture();
        let mut counts = WaveCounts {
            messages_completed: 2,
            ..WaveCounts::default()
        };
        let answered = |counts: &mut WaveCounts| counts.messages_completed += 1;
        let cached = verified_read(&pool, body.header(), &mut counts, |_| Ok::<_, ()>(()));
        assert_eq!(cached, Ok(()));
        assert!(pool.last_verified_read().is_none(), "served from the cache");
        let failed = verified_read(&pool, body.header(), &mut counts, |counts| {
            answered(counts);
            Err::<(), _>("execution reverted")
        });
        assert_eq!(failed, Err("execution reverted"));
        assert!(pool.last_verified_read().is_none(), "the read failed");
        let read = verified_read(&pool, body.header(), &mut counts, |counts| {
            answered(counts);
            Ok::<_, ()>(())
        });
        assert_eq!(read, Ok(()));
        let read = pool.last_verified_read().map(|read| read.hash);
        assert_eq!(read, Some(body.header().hash()));
    }

    #[test]
    fn state_headers_report_a_block_only_when_the_batch_shares_it() {
        let mut trace = StateTrace {
            used: true,
            counts: WaveCounts {
                waves: 1,
                messages_completed: 2,
                ..WaveCounts::default()
            },
            ..StateTrace::default()
        };
        trace.pin(5, [1; 32]);
        trace.pin(5, [1; 32]);
        let mut response = Response::json(Vec::new());
        trace.add_headers(&mut response);
        assert!(
            response
                .headers
                .contains(&("x-litepulse-state-block-number", "0x5".into()))
        );
        assert!(
            response
                .headers
                .contains(&("x-litepulse-round-trips", "1".into()))
        );
        assert!(
            response
                .headers
                .contains(&("x-litepulse-peer-exchanges", "2".into()))
        );

        let mut mixed = StateTrace {
            used: true,
            ..StateTrace::default()
        };
        mixed.pin(5, [1; 32]);
        mixed.pin(5, [2; 32]);
        mixed.pin(5, [1; 32]);
        let mut response = Response::json(Vec::new());
        mixed.add_headers(&mut response);
        assert!(
            response
                .headers
                .iter()
                .all(|(key, _)| !key.starts_with("x-litepulse-state-block-"))
        );
    }

    #[cfg(feature = "alloc-profile")]
    #[test]
    fn allocation_headers_partition_a_batch() {
        let response = reply(Request {
            method: "POST",
            target: "/",
            body: br#"[{"jsonrpc":"2.0","id":1,"method":"eth_chainId"},
                        {"jsonrpc":"2.0","id":2,"method":"net_version"}]"#,
            authorization: None,
            accepts_html: false,
            access: Default::default(),
        })
        .unwrap();
        let counts = |name| {
            let (_, text) = response
                .headers
                .iter()
                .find(|(header, _)| *header == name)
                .unwrap();
            let (allocations, bytes) = text.split_once('/').unwrap();
            (
                allocations.parse::<u64>().unwrap(),
                bytes.parse::<u64>().unwrap(),
            )
        };
        let json = counts("x-litepulse-alloc-json");
        let dispatch = counts("x-litepulse-alloc-dispatch");
        let telemetry = counts("x-litepulse-alloc-telemetry");
        assert_eq!(
            counts("x-litepulse-alloc-rpc"),
            (
                json.0 + dispatch.0 + telemetry.0,
                json.1 + dispatch.1 + telemetry.1
            )
        );
        assert!(json.0 > 0);
    }

    #[test]
    fn transaction_rpc_separates_invalid_params_from_invalid_envelopes() {
        for (params, code) in [
            (json!([]), -32602),
            (json!([null]), -32602),
            (json!(["abcd"]), -32602),
            (json!(["0x1"]), -32602),
            (json!(["0x", "latest"]), -32602),
            (json!(["0x"]), -32000),
            (json!(["0xc0"]), -32000),
        ] {
            let response = reply(Request {
                method: "POST",
                target: "/",
                body: &serde_json::to_vec(&json!({
                    "jsonrpc": "2.0", "id": 1,
                    "method": "eth_sendRawTransaction", "params": params,
                }))
                .unwrap(),
                authorization: None,
                accepts_html: false,
                access: Default::default(),
            })
            .unwrap();
            let body: Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(body["error"]["code"], code, "{params}");
            assert!(body.get("result").is_none());
        }
    }

    #[test]
    fn valid_signed_transaction_refuses_before_broadcast_without_authority() {
        use revm::primitives::U256;

        use crate::{
            exec::chain_id,
            head::fixture_window,
            submit::fixtures::{FixtureDomain, signed_fixture},
        };

        let window = RwLock::new(fixture_window());
        for (domain, chain) in [
            (FixtureDomain::Legacy(None), true),
            (FixtureDomain::AccessList(chain_id()), true),
            (FixtureDomain::Dynamic(1), false),
        ] {
            let raw = signed_fixture(domain, true, 0, 21_000, U256::ONE, U256::ZERO);
            let params = [format!("0x{}", hex::encode(raw))];
            let body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0", "id": 1,
                "method": "eth_sendRawTransaction", "params": params,
            }))
            .unwrap();
            let response = reply_with_head(
                Request {
                    method: "POST",
                    target: "/",
                    body: &body,
                    authorization: None,
                    accepts_html: false,
                    access: Default::default(),
                },
                Some(&window),
            )
            .unwrap();
            let body: Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(body["error"]["code"], -32000);
            let message = body["error"]["message"].as_str().unwrap();
            if chain {
                assert_eq!(message, "verified state root unavailable");
            } else {
                assert!(message.contains("chain id"), "{message}");
            }
        }
    }

    #[test]
    fn state_requests_refuse_without_a_head_or_root() {
        let address = format!("0x{}", "ab".repeat(20));
        for method in [
            "litepulse_getAccount",
            "eth_getBalance",
            "eth_getTransactionCount",
            "eth_getCode",
            "eth_getStorageAt",
        ] {
            let params = if method == "eth_getStorageAt" {
                json!([address, "0x1", "latest"])
            } else {
                json!([address, "latest"])
            };
            let body = serde_json::to_vec(
                &json!({"jsonrpc": "2.0", "id": 9, "method": method, "params": params}),
            )
            .unwrap();
            let response = reply(Request {
                method: "POST",
                target: "/",
                body: &body,
                authorization: None,
                accepts_html: false,
                access: Default::default(),
            })
            .unwrap();
            let response_body: Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(response_body["error"]["code"], -32000);
            assert_eq!(response_body["id"], 9);
            assert!(response_body.get("result").is_none());
            assert!(
                response
                    .headers
                    .iter()
                    .any(|(name, value)| *name == "x-litepulse-round-trips" && value == "0")
            );
        }
        assert_eq!(ResolveError::RootUnavailable.code(), -32000);
    }

    #[test]
    fn parses_state_selectors_with_exact_quantities_and_hashes() {
        assert_eq!(
            block_selector(&json!("0x0")),
            Some(BlockSelector::Number(0))
        );
        assert_eq!(
            block_selector(&json!("0x7fffffffffffffff")),
            Some(BlockSelector::Number(i64::MAX as u64))
        );
        for invalid in [
            json!("0x"),
            json!("0x01"),
            json!("0x+1"),
            json!("0xffffffffffffffff"),
            json!({}),
        ] {
            assert_eq!(block_selector(&invalid), None, "{invalid}");
        }
        let hash = format!("0x{}", "ab".repeat(32));
        assert_eq!(
            block_selector(&json!({"blockHash": hash, "requireCanonical":true})),
            Some(BlockSelector::Hash {
                hash: [0xab; 32],
                require_canonical: true
            })
        );
        assert_eq!(
            block_selector(&json!({"blockHash": hash, "blockNumber":"0x1"})),
            None
        );
    }
}
