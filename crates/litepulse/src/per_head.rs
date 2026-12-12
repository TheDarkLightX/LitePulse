//! Serve local block data kept under checked execution header commitments.

#[cfg(test)]
mod direct_fixture;

use std::{
    cell::{Cell, OnceCell},
    fmt,
    num::NonZeroUsize,
    sync::{Arc, Mutex, RwLock, TryLockError},
    time::{Duration, Instant},
};

use litepulse_proof_core::{
    cache::{BlockKey, RetainedBlock},
    capacity::lowest_held,
};
use litepulse_verify::{
    consensus::TrustedRoot,
    state::Address,
    trie::{Digest, Hasher},
};
use revm::primitives::U256;
use serde_json::{Value, json};

use crate::{
    exec::chain_id,
    fees::{self, FeeBlock, FeeHeader, FeeHistoryBlock, RewardCurve, TxPrice},
    follow::{Follower, POLL_INTERVAL},
    head::{BlockSelector, Header, HeaderWindow, ResolveError},
    history::{self, HeaderFields, VerifiedBody},
    peers::{PeerPool, PoolError, Requester, WaveCounts},
    read::Keccak,
    receipts,
    retention::{Budget, Index, Lease, Usage as RetentionUsage, shared_bytes},
    rpc::{block_number, block_selector, fixed_hex},
    status::{
        Acceptance, HistoryCoverage, HistoryPrefetch, Usage, head_age, head_age_is_fresh,
        unix_now_since,
    },
    transaction::{MinedLocation, Transaction, TxError},
};

// The incumbent adds five seconds to its 20-second RPC EVM deadline for
// public requests (pulselite/cmd/pulselite/main.go:319–320).
pub const RPC_DEADLINE: Duration = Duration::from_secs(25);
// Incumbent GetLogs response cap from internal/rpcapi/eth.go:1047.
const LOG_LIMIT: usize = 10_000;
// The incumbent's follower allows 64 body and receipt fetches per pass
// (pulselite/internal/follow/follower.go:97). Count request writes, including
// failed exchanges, against the same limit on a new head.
const HISTORY_REQUESTS_PER_HEAD: usize = 64;

#[derive(Debug)]
pub(crate) enum Error {
    Parameters,
    Header(ResolveError),
    OutsideBodyWindow,
    Unavailable,
    NotHeld,
    Capacity,
    Body(PoolError<history::Error>),
    Receipt(PoolError<receipts::Error>),
    Block(history::Error),
    Fee(fees::FeeError),
    Transaction(TxError),
    ResultsLimit,
}

impl Error {
    pub(crate) fn code(&self) -> i32 {
        if matches!(self, Self::Parameters) {
            -32602
        } else {
            -32000
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parameters => formatter.write_str("invalid method parameters"),
            Self::Header(error) => error.fmt(formatter),
            Self::OutsideBodyWindow => {
                formatter.write_str("not available in lite node: outside the recent block window")
            }
            Self::Unavailable => formatter.write_str("block data unavailable"),
            Self::NotHeld => formatter.write_str("recent block data is not held"),
            Self::Capacity => formatter.write_str("recent block cache byte limit"),
            Self::Body(error) => error.fmt(formatter),
            Self::Receipt(error) => error.fmt(formatter),
            Self::Block(error) => error.fmt(formatter),
            Self::Fee(error) => error.fmt(formatter),
            Self::Transaction(error) => error.fmt(formatter),
            Self::ResultsLimit => write!(formatter, "query returned more than {LOG_LIMIT} results"),
        }
    }
}

struct Block {
    body: Arc<VerifiedBody>,
    prices: Vec<TxPrice>,
    hashes: Vec<Digest>,
    senders: Vec<Address>,
    receipt_fetch: Mutex<()>,
    lease: Option<Lease>,
}

impl Block {
    fn prepare(body: Arc<VerifiedBody>) -> Result<Self, Error> {
        let mut prices = Vec::with_capacity(body.transactions().len());
        let mut hashes = Vec::with_capacity(body.transactions().len());
        for raw in body.transactions() {
            let transaction = Transaction::decode(raw).map_err(Error::Transaction)?;
            hashes.push(transaction.hash());
            prices.push(transaction.price());
        }
        // Keep the format and sender checks that preparing a full block used to perform.
        HeaderFields::decode(body.header()).map_err(Error::Block)?;
        let mut senders = Vec::with_capacity(hashes.len());
        for (index, raw) in body.transactions().iter().enumerate() {
            let transaction = Transaction::decode(raw)
                .map_err(|error| Error::Block(history::Error::from(error)))?;
            u64::try_from(index).map_err(|_| Error::Block(history::Error::SizeOverflow))?;
            let sender = transaction
                .sender()
                .map_err(|error| Error::Block(history::Error::from(error)))?;
            senders.push(sender);
        }
        Ok(Self {
            body,
            prices,
            hashes,
            senders,
            receipt_fetch: Mutex::new(()),
            lease: None,
        })
    }

    fn prepare_receipts(
        &self,
        receipts: receipts::VerifiedReceipts,
    ) -> Result<PreparedReceipts, Error> {
        let curve = RewardCurve::from_block(FeeBlock {
            header: fee_header(self.body.header())?,
            prices: Some(&self.prices),
            cumulative_gas: Some(&receipts.cumulative_gas()),
        })
        .map_err(Error::Fee)?;
        let records = receipts
            .into_packed(&self.body)
            .map_err(|_| Error::Unavailable)?;
        Ok(PreparedReceipts {
            records,
            curve,
            lease: None,
        })
    }

    fn retained_bytes(&self) -> Option<usize> {
        let arrays = [
            self.prices.capacity() * size_of::<TxPrice>(),
            self.hashes.capacity() * size_of::<Digest>(),
            self.senders.capacity() * size_of::<Address>(),
        ];
        arrays.into_iter().try_fold(
            shared_bytes::<Self>()
                .checked_add(shared_bytes::<VerifiedBody>())?
                .checked_add(self.body.backing_bytes())?,
            usize::checked_add,
        )
    }

    fn transaction_json(
        &self,
        index: usize,
        raw: &[u8],
        base_fee: Option<U256>,
    ) -> Result<Value, history::Error> {
        let header = self.body.header();
        Ok(Transaction::decode(raw)?.mined_json_with_identity(
            MinedLocation {
                block_hash: header.hash(),
                block_number: header.number(),
                transaction_index: u64::try_from(index)
                    .map_err(|_| history::Error::SizeOverflow)?,
                base_fee,
            },
            self.senders[index],
            self.hashes[index],
        )?)
    }

    fn block_json(&self, full: bool) -> Result<Value, history::Error> {
        self.body.render_block(|base_fee| {
            if full {
                self.body
                    .transactions()
                    .iter()
                    .enumerate()
                    .map(|(index, raw)| self.transaction_json(index, raw, base_fee))
                    .collect()
            } else {
                Ok(self.hashes.iter().map(history::data).collect())
            }
        })
    }

    fn transaction(&self, index: usize) -> Result<Value, Error> {
        let Some(raw) = self.body.transactions().get(index) else {
            return Ok(Value::Null);
        };
        let base_fee = HeaderFields::decode(self.body.header())
            .map_err(Error::Block)?
            .base_fee();
        self.transaction_json(index, raw, base_fee)
            .map_err(Error::Block)
    }

    fn receipt(&self, receipts: &PreparedReceipts, index: usize) -> Result<Value, Error> {
        receipts
            .records
            .record(&self.body, index, self.senders[index], self.hashes[index])
            .map_err(|_| Error::Unavailable)
    }
}

struct PreparedReceipts {
    records: receipts::PackedReceipts,
    curve: RewardCurve,
    lease: Option<Lease>,
}

impl PreparedReceipts {
    fn retained_bytes(&self) -> Option<usize> {
        shared_bytes::<Self>()
            .checked_add(self.records.backing_bytes())?
            .checked_add(self.curve.backing_bytes())
    }
}

fn block_key(header: &Header) -> BlockKey {
    (header.number(), header.hash())
}

struct HeldBlock {
    body: Arc<Block>,
    receipts: Option<Arc<PreparedReceipts>>,
}

impl RetainedBlock for HeldBlock {
    fn has_receipts(&self) -> bool {
        self.receipts.is_some()
    }
}

#[derive(Default)]
struct Cache {
    blocks: Index<BlockKey, HeldBlock>,
    // The oldest-first cutoff also covers holes. An unindexed transaction at or below it
    // can be in an evicted body, so a hash-only search must fail closed.
    bodies_evicted_through: Option<u64>,
    receipts_evicted_through: Option<u64>,
    tip: Option<(Digest, U256)>,
    prefetch_head: Option<Digest>,
    prefetch: Option<HistoryPrefetch>,
}

impl Cache {
    fn evict_oldest_body(&mut self, before: u64) -> bool {
        let Some(key) = self.blocks.oldest_before(before, false) else {
            return false;
        };
        let removed = self
            .blocks
            .remove_block(&key)
            .expect("selected a held block");
        self.bodies_evicted_through = self.bodies_evicted_through.max(Some(key.0));
        if removed.receipts.is_some() {
            self.receipts_evicted_through = self.receipts_evicted_through.max(Some(key.0));
        }
        true
    }

    fn evict_oldest_receipts(&mut self, before: u64) -> bool {
        let Some(key) = self.blocks.oldest_before(before, true) else {
            return false;
        };
        self.blocks
            .get_mut(&key)
            .expect("selected a held block")
            .receipts = None;
        self.receipts_evicted_through = self.receipts_evicted_through.max(Some(key.0));
        true
    }
}

#[derive(Default)]
pub(crate) struct History {
    cache: Mutex<Cache>,
    bodies: Option<Arc<Budget>>,
    receipts: Option<Arc<Budget>>,
}

#[derive(Clone, Copy)]
pub(crate) struct Context<'a> {
    pub(crate) window: &'a RwLock<HeaderWindow>,
    pub(crate) peers: Option<&'a PeerPool>,
    meter: Option<Meter<'a>>,
    latest: Option<&'a Cell<Option<u64>>>,
    /// Who waits for the bodies and receipts this context fetches.
    requester: Requester,
}

#[derive(Clone, Copy)]
struct Meter<'a> {
    counts: &'a Cell<WaveCounts>,
    limit: Option<usize>,
}

impl<'a> Context<'a> {
    pub(crate) fn from_follower(follower: &'a Follower, requester: Requester) -> Self {
        Self {
            window: follower.window(),
            peers: Some(follower.peers()),
            meter: None,
            latest: None,
            requester,
        }
    }

    pub(crate) fn from_window(window: &'a RwLock<HeaderWindow>, requester: Requester) -> Self {
        Self {
            window,
            peers: None,
            meter: None,
            latest: None,
            requester,
        }
    }

    pub(crate) fn measured<'b>(
        self,
        counts: &'b Cell<WaveCounts>,
        limit: Option<usize>,
    ) -> Context<'b>
    where
        'a: 'b,
    {
        Context {
            window: self.window,
            peers: self.peers,
            meter: Some(Meter { counts, limit }),
            latest: self.latest,
            requester: self.requester,
        }
    }

    fn fetch<T>(
        self,
        load: impl FnOnce(&PeerPool, usize, &mut WaveCounts) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let peers = self.peers.ok_or(Error::Unavailable)?;
        let mut counts = self
            .meter
            .map_or_else(WaveCounts::default, |meter| meter.counts.get());
        let attempts = self
            .meter
            .and_then(|meter| meter.limit)
            .map_or(usize::MAX, |limit| {
                limit.saturating_sub(counts.messages_sent)
            });
        let result = load(peers, attempts, &mut counts);
        if let Some(meter) = self.meter {
            meter.counts.set(counts);
        }
        result
    }

    /// The same context for fetches that REQUESTER waits for.
    fn for_requester(self, requester: Requester) -> Self {
        Self { requester, ..self }
    }

    pub(crate) fn track_latest<'b>(self, latest: &'b Cell<Option<u64>>) -> Context<'b>
    where
        'a: 'b,
    {
        Context {
            latest: Some(latest),
            ..self
        }
    }

    pub(crate) fn check_latest_at(self, timestamp: u64, now: u64) -> Result<(), ResolveError> {
        if !head_age_is_fresh(head_age(now, timestamp)) {
            return Err(ResolveError::StaleHead);
        }
        if !self
            .peers
            .and_then(|peers| peers.status().ok())
            .is_some_and(|peers| peers.snap > 0)
        {
            return Err(ResolveError::NoServingPeers);
        }
        Ok(())
    }

    /// Unix seconds for head ages: the wall clock, but no earlier than the
    /// latest head's acceptance plus the monotonic time since. A poisoned
    /// window gives the largest time, so `latest` is refused.
    pub(crate) fn unix_now(self) -> u64 {
        self.window
            .read()
            .map_or(u64::MAX, |window| unix_now_since(window.acceptance()))
    }

    fn check_latest(
        self,
        selector: BlockSelector,
        header: &Header,
        acceptance: Option<Acceptance>,
    ) -> Result<(), ResolveError> {
        if matches!(selector, BlockSelector::Latest | BlockSelector::Pending)
            && let Some(latest) = self.latest
            && self.peers.is_some_and(PeerPool::is_managed)
        {
            self.check_latest_at(header.timestamp(), unix_now_since(acceptance))?;
            latest.set(Some(header.timestamp()));
        }
        Ok(())
    }

    pub(crate) fn resolve_state(
        self,
        selector: BlockSelector,
    ) -> Result<(Arc<Header>, TrustedRoot<Keccak>), Error> {
        let window = self.window.read().map_err(|_| Error::Unavailable)?;
        let selection = window.resolve_state(selector).map_err(Error::Header)?;
        crate::request_trace::pin(selection.0.number(), selection.0.hash());
        self.check_latest(selector, &selection.0, window.acceptance())
            .map_err(Error::Header)?;
        Ok(selection)
    }

    fn lookup(self, selector: BlockSelector) -> Result<Arc<Header>, Error> {
        let window = self.window.read().map_err(|_| Error::Unavailable)?;
        let header = window.resolve(selector).map_err(Error::Header)?;
        crate::request_trace::pin(header.number(), header.hash());
        self.check_latest(selector, &header, window.acceptance())
            .map_err(Error::Header)?;
        Ok(header)
    }

    fn body_floor(self) -> Result<u64, Error> {
        let window = self.window.read().map_err(|_| Error::Unavailable)?;
        let head = window
            .resolve(BlockSelector::Latest)
            .map_err(Error::Header)?;
        Ok(head.number().saturating_sub(window.config().logs))
    }

    fn ancestors(self, first: &Arc<Header>, count: u64) -> Result<Vec<Arc<Header>>, Error> {
        let window = self.window.read().map_err(|_| Error::Unavailable)?;
        let mut headers = Vec::new();
        let mut child = Arc::clone(first);
        for _ in 0..count {
            crate::request_trace::pin(child.number(), child.hash());
            headers.push(Arc::clone(&child));
            let Ok(parent) = window.resolve(BlockSelector::Hash {
                hash: child.parent_hash(),
                require_canonical: false,
            }) else {
                break;
            };
            if parent.number().checked_add(1) != Some(child.number()) {
                break;
            }
            child = parent;
        }
        Ok(headers)
    }
}

impl History {
    pub(crate) fn with_byte_caps(bodies: NonZeroUsize, receipts: NonZeroUsize) -> Self {
        Self {
            bodies: Some(Budget::new(bodies.get())),
            receipts: Some(Budget::new(receipts.get())),
            ..Self::default()
        }
    }

    pub(crate) fn retention_usage(&self) -> Option<(RetentionUsage, RetentionUsage)> {
        Some((
            self.bodies.as_ref()?.usage(),
            self.receipts.as_ref()?.usage(),
        ))
    }

    pub(crate) fn operational_usage(&self, follower: Option<&Follower>) -> Usage {
        let head = follower.and_then(|follower| {
            follower
                .window()
                .read()
                .ok()?
                .resolve(BlockSelector::Latest)
                .ok()
        });
        self.usage_at_head(head.as_deref())
    }

    fn usage_at_head(&self, head: Option<&Header>) -> Usage {
        // One gwei is one billion wei.
        const WEI_PER_GWEI: f64 = 1_000_000_000.0;
        let mut usage = Usage::default();
        if let Ok(cache) = self.cache.lock() {
            usage.history_prefetch = cache.prefetch;
            usage.transactions = Some(cache.blocks.values().fold(0_usize, |total, block| {
                total.saturating_add(block.body.hashes.len())
            }));
            if let Some(head) = head {
                usage.head_transactions = cache
                    .blocks
                    .get(&block_key(head))
                    .map(|block| block.body.hashes.len());
                usage.gas_price_gwei = cache.tip.and_then(|(hash, tip)| {
                    if hash != head.hash() {
                        return None;
                    }
                    let price = fees::gas_price(Some(fee_header(head).ok()?), tip).ok()?;
                    Some(u128::try_from(price).ok()? as f64 / WEI_PER_GWEI)
                });
            }
        }
        usage
    }

    pub(crate) fn history_coverage(&self, follower: &Follower) -> Option<HistoryCoverage> {
        let window = follower.window().read().ok()?;
        self.coverage(&window)
    }

    fn coverage(&self, window: &HeaderWindow) -> Option<HistoryCoverage> {
        let head = window.resolve(BlockSelector::Latest).ok()?;
        let floor = head.number().saturating_sub(window.config().logs);
        let cache = self.cache.lock().ok()?;
        let mut coverage = HistoryCoverage {
            head_number: head.number(),
            head_hash: head.hash(),
            expected_blocks: (head.number() - floor).checked_add(1)?,
            canonical_headers: 0,
            canonical_bodies: 0,
            canonical_receipts: 0,
            bodies_from: None,
            bodies_through: None,
            receipts_from: None,
            receipts_through: None,
        };
        for key in window.canonical_blocks_from(floor) {
            coverage.canonical_headers += 1;
            let block = cache.blocks.get(key);
            let body_held = block.is_some();
            let receipts_held = block.is_some_and(|block| block.receipts.is_some());
            coverage.canonical_bodies += u64::from(body_held);
            coverage.canonical_receipts += u64::from(receipts_held);
            coverage.bodies_from = lowest_held(coverage.bodies_from, key.0, body_held);
            coverage.receipts_from = lowest_held(coverage.receipts_from, key.0, receipts_held);
            if body_held {
                coverage.bodies_through = Some(key.0);
            }
            if receipts_held {
                coverage.receipts_through = Some(key.0);
            }
        }
        Some(coverage)
    }

    pub(crate) fn prepare(&self, follower: &Follower) {
        let counts = Cell::new(WaveCounts::default());
        // The prefetch gives way to callers' reads.
        let ctx = Context::from_follower(follower, Requester::Background)
            .measured(&counts, Some(HISTORY_REQUESTS_PER_HEAD));
        let Ok(head) = ctx.lookup(BlockSelector::Latest) else {
            return;
        };
        let Ok(floor) = ctx.body_floor() else { return };
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        if cache.prefetch_head == Some(head.hash()) {
            return;
        }
        cache.prefetch_head = Some(head.hash());
        cache.blocks.retain(|key, _| key.0 >= floor);
        drop(cache);

        // Give the follower back its next head poll even when historical
        // catch-up meets slow peers.
        let deadline = Instant::now() + POLL_INTERVAL;
        let count = head.number().saturating_sub(floor).saturating_add(1);
        if let Ok(headers) = ctx.ancestors(&head, count) {
            for header in headers {
                if Instant::now() >= deadline
                    || counts.get().messages_sent >= HISTORY_REQUESTS_PER_HEAD
                {
                    break;
                }
                let body = match self.body(ctx, &header, deadline) {
                    Ok(body) => body,
                    Err(
                        Error::Capacity
                        | Error::NotHeld
                        | Error::Body(PoolError::Busy | PoolError::InUse | PoolError::Closed),
                    ) => {
                        break;
                    }
                    Err(_) => continue,
                };
                if counts.get().messages_sent >= HISTORY_REQUESTS_PER_HEAD {
                    break;
                }
                if matches!(
                    self.receipts(ctx, &body, deadline),
                    Err(Error::Capacity
                        | Error::NotHeld
                        | Error::Receipt(PoolError::Busy | PoolError::InUse | PoolError::Closed))
                ) {
                    break;
                }
            }
        }
        let _ = self.tip(ctx, &head);
        if let Ok(mut cache) = self.cache.lock()
            && cache.prefetch_head == Some(head.hash())
        {
            cache.prefetch = Some(HistoryPrefetch {
                number: head.number(),
                hash: head.hash(),
                counts: counts.get(),
            });
        }
    }

    pub(crate) fn answer(
        &self,
        ctx: Option<Context<'_>>,
        method: &str,
        params: Option<&Value>,
    ) -> Option<Result<Value, Error>> {
        let params = match params {
            None | Some(Value::Null) => Some(&[][..]),
            Some(value) => value.as_array().map(Vec::as_slice),
        };
        let result = match method {
            "eth_chainId" | "net_version" | "net_listening" | "net_peerCount"
            | "web3_clientVersion" | "eth_accounts" | "eth_mining" | "eth_hashrate"
            | "eth_syncing" | "eth_blockNumber" => self.identity(ctx, method, params),
            "web3_sha3" => sha3(params),
            "eth_getUncleCountByBlockHash" | "eth_getUncleCountByBlockNumber" => {
                uncle_count(ctx, method, params)
            }
            "eth_getBlockByNumber" | "eth_getBlockByHash" => self.block(ctx, method, params),
            "eth_getBlockTransactionCountByNumber"
            | "eth_getBlockTransactionCountByHash"
            | "eth_getTransactionByBlockNumberAndIndex"
            | "eth_getTransactionByBlockHashAndIndex" => {
                self.block_transaction(ctx, method, params)
            }
            "eth_getTransactionByHash" | "eth_getTransactionReceipt" => {
                self.transaction(ctx, method, params)
            }
            "eth_getBlockReceipts" => self.block_receipts(ctx, params),
            "eth_getLogs" => self.logs(ctx, params),
            "eth_gasPrice" | "eth_maxPriorityFeePerGas" => self.fee_quote(ctx, method, params),
            "eth_feeHistory" => self.fee_history(ctx, params),
            _ => return None,
        };
        Some(result)
    }

    fn identity(
        &self,
        ctx: Option<Context<'_>>,
        method: &str,
        params: Option<&[Value]>,
    ) -> Result<Value, Error> {
        require_empty(params)?;
        Ok(match method {
            "eth_chainId" => json!(format!("0x{:x}", chain_id())),
            "net_version" => json!(chain_id().to_string()),
            "net_listening" | "eth_mining" => json!(false),
            "net_peerCount" => {
                let peers = ctx
                    .and_then(|ctx| ctx.peers)
                    .map(PeerPool::status)
                    .transpose()
                    .map_err(|_| Error::Unavailable)?;
                json!(format!("0x{:x}", peers.map_or(0, |status| status.eth)))
            }
            "web3_clientVersion" => {
                json!(concat!("LitePulse/", env!("CARGO_PKG_VERSION"), "/Rust"))
            }
            "eth_accounts" => json!([]),
            "eth_hashrate" => json!("0x0"),
            "eth_syncing" => {
                if ctx.is_some_and(|ctx| ctx.lookup(BlockSelector::Latest).is_ok()) {
                    json!(false)
                } else {
                    json!({"startingBlock":"0x0", "currentBlock":"0x0", "highestBlock":"0x0"})
                }
            }
            "eth_blockNumber" => {
                let header = require_context(ctx)?.lookup(BlockSelector::Latest)?;
                json!(format!("0x{:x}", header.number()))
            }
            _ => return Err(Error::Parameters),
        })
    }

    fn block(
        &self,
        ctx: Option<Context<'_>>,
        method: &str,
        params: Option<&[Value]>,
    ) -> Result<Value, Error> {
        let (selector, extra) = selector_params(method, params, true)?;
        let full = extra.and_then(Value::as_bool).ok_or(Error::Parameters)?;
        let ctx = require_context(ctx)?;
        let Some(header) = nullable_lookup(ctx, selector)? else {
            return Ok(Value::Null);
        };
        if header.number() < ctx.body_floor()? {
            if full {
                return Err(Error::OutsideBodyWindow);
            }
            return history::header_json(&header).map_err(Error::Block);
        }
        // Without full transactions the body is optional: when no peer can send it now, the
        // header-only block comes at once, as the Go service gives it for a body it lacks.
        let fetch = if full {
            ctx
        } else {
            ctx.for_requester(Requester::Background)
        };
        let until = deadline()?;
        let body = self.body(fetch, &header, until);
        if !full && matches!(body, Err(Error::NotHeld)) {
            return self
                .body(ctx, &header, until)?
                .block_json(full)
                .map_err(Error::Block);
        }
        match body {
            Ok(block) => block.block_json(full).map_err(Error::Block),
            Err(error) if full || matches!(error, Error::Capacity) => Err(error),
            Err(_) => history::header_json(&header).map_err(Error::Block),
        }
    }

    fn block_transaction(
        &self,
        ctx: Option<Context<'_>>,
        method: &str,
        params: Option<&[Value]>,
    ) -> Result<Value, Error> {
        let by_index = method.ends_with("AndIndex");
        let (selector, index) = selector_params(method, params, by_index)?;
        let index = index.map(index_param).transpose()?;
        let ctx = require_context(ctx)?;
        let Some(header) = nullable_lookup(ctx, selector)? else {
            return Ok(Value::Null);
        };
        if header.number() < ctx.body_floor()? {
            return Ok(Value::Null);
        }
        let block = self.body(ctx, &header, deadline()?)?;
        match index {
            Some(index) => block.transaction(index),
            None => Ok(json!(format!("0x{:x}", block.hashes.len()))),
        }
    }

    fn transaction(
        &self,
        ctx: Option<Context<'_>>,
        method: &str,
        params: Option<&[Value]>,
    ) -> Result<Value, Error> {
        let [hash] = params.ok_or(Error::Parameters)? else {
            return Err(Error::Parameters);
        };
        let hash: Digest = decode_hash(hash)?;
        let ctx = require_context(ctx)?;
        let found = self.find_transaction(ctx, &hash)?;
        crate::request_trace::cache(
            "transaction_index",
            if found.is_some() { "hit" } else { "miss" },
        );
        let Some((block, index)) = found else {
            return Ok(Value::Null);
        };
        let header = block.body.header();
        crate::request_trace::pin(header.number(), header.hash());
        if method == "eth_getTransactionReceipt" {
            let receipts = self.receipts(ctx, &block, deadline()?)?;
            return block.receipt(&receipts, index);
        }
        block.transaction(index)
    }

    fn block_receipts(
        &self,
        ctx: Option<Context<'_>>,
        params: Option<&[Value]>,
    ) -> Result<Value, Error> {
        let [selector] = params.ok_or(Error::Parameters)? else {
            return Err(Error::Parameters);
        };
        let selector = block_selector(selector).ok_or(Error::Parameters)?;
        let ctx = require_context(ctx)?;
        let header = ctx.lookup(selector)?;
        let until = deadline()?;
        let block = self.body(ctx, &header, until)?;
        let receipts = self.receipts(ctx, &block, until)?;
        (0..block.hashes.len())
            .map(|index| block.receipt(&receipts, index))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array)
    }

    fn logs(&self, ctx: Option<Context<'_>>, params: Option<&[Value]>) -> Result<Value, Error> {
        let [filter] = params.ok_or(Error::Parameters)? else {
            return Err(Error::Parameters);
        };
        let filter = LogFilter::parse(filter)?;
        let ctx = require_context(ctx)?;
        let headers = filter.headers(ctx)?;
        let until = deadline()?;
        let mut output = Vec::new();
        for header in headers {
            let fields = HeaderFields::decode(&header).map_err(Error::Block)?;
            if !filter.matches_bloom(fields.logs_bloom()) {
                continue;
            }
            let block = self.body(ctx, &header, until)?;
            let receipts = self.receipts(ctx, &block, until)?;
            for (index, ordinal, log) in receipts.records.logs() {
                let topics = log.topics();
                if filter.matches_terms(Some(log.address()), topics.len(), |index| {
                    topics.get(index).copied()
                }) {
                    if output.len() == LOG_LIMIT {
                        return Err(Error::ResultsLimit);
                    }
                    output.push(log.json(&header, block.hashes[index], index, ordinal));
                }
            }
        }
        Ok(Value::Array(output))
    }

    fn fee_quote(
        &self,
        ctx: Option<Context<'_>>,
        method: &str,
        params: Option<&[Value]>,
    ) -> Result<Value, Error> {
        require_empty(params)?;
        let head = require_context(ctx).and_then(|ctx| ctx.lookup(BlockSelector::Latest));
        let head = match head {
            Ok(head) => head,
            Err(Error::Header(ResolveError::NoHead)) if method == "eth_maxPriorityFeePerGas" => {
                return Ok(json!("0x0"));
            }
            Err(error) => return Err(error),
        };
        let tip = self.tip(require_context(ctx)?, &head)?;
        let price = if method == "eth_gasPrice" {
            fees::gas_price(Some(fee_header(&head)?), tip).map_err(Error::Fee)?
        } else {
            tip
        };
        Ok(json!(quantity(price)))
    }

    fn tip(&self, ctx: Context<'_>, head: &Arc<Header>) -> Result<U256, Error> {
        if let Some((hash, tip)) = self.cache.lock().map_err(|_| Error::Unavailable)?.tip
            && hash == head.hash()
        {
            crate::request_trace::cache("fee_tip", "hit");
            return Ok(tip);
        }
        crate::request_trace::cache("fee_tip", "miss");
        let expected = head
            .number()
            .saturating_add(1)
            .min(fees::TIP_LOOKBACK as u64);
        let headers = ctx.ancestors(head, expected)?;
        let cache = self.cache.lock().map_err(|_| Error::Unavailable)?;
        let inputs = headers
            .iter()
            .map(|header| {
                let prices = cache
                    .blocks
                    .get(&block_key(header))
                    .map(|block| block.body.prices.as_slice());
                if prices.is_none()
                    && cache
                        .bodies_evicted_through
                        .is_some_and(|n| n >= header.number())
                {
                    return Err(Error::NotHeld);
                }
                Ok(FeeBlock {
                    header: fee_header(header)?,
                    prices,
                    cumulative_gas: None,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let tip = fees::suggest_tip(&inputs);
        if u64::try_from(inputs.len()) == Ok(expected)
            && inputs.iter().all(|block| block.prices.is_some())
        {
            drop(cache);
            self.cache.lock().map_err(|_| Error::Unavailable)?.tip = Some((head.hash(), tip));
        }
        Ok(tip)
    }

    fn fee_history(
        &self,
        ctx: Option<Context<'_>>,
        params: Option<&[Value]>,
    ) -> Result<Value, Error> {
        let [blocks, last, percentiles] = params.ok_or(Error::Parameters)? else {
            return Err(Error::Parameters);
        };
        let blocks = blocks
            .as_u64()
            .or_else(|| {
                blocks
                    .as_str()
                    .and_then(|value| block_number(value).or_else(|| value.parse().ok()))
            })
            .ok_or(Error::Parameters)?;
        let selector = number_selector(last)?;
        let percentiles = percentiles
            .as_array()
            .ok_or(Error::Parameters)?
            .iter()
            .map(|value| value.as_f64().ok_or(Error::Parameters))
            .collect::<Result<Vec<_>, _>>()?;
        let ctx = require_context(ctx)?;
        let last = ctx.lookup(selector)?;
        let headers = ctx.ancestors(&last, blocks.min(fees::HISTORY_BLOCK_LIMIT))?;
        let live = if percentiles.is_empty() || headers.is_empty() {
            vec![None; headers.len()]
        } else {
            fees::validate_percentiles(&percentiles).map_err(Error::Fee)?;
            let until = deadline()?;
            headers
                .iter()
                .map(|header| {
                    let block = self.body(ctx, header, until)?;
                    self.receipts(ctx, &block, until).map(Some)
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        let data = headers
            .iter()
            .zip(&live)
            .map(|(header, block)| {
                Ok(FeeHistoryBlock {
                    header: fee_header(header)?,
                    reward_curve: block.as_deref().map(|block| &block.curve),
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let result = fees::fee_history(fee_header(&last)?, &data, blocks, &percentiles)
            .map_err(Error::Fee)?;
        Ok(fee_history_json(result))
    }

    fn body(
        &self,
        ctx: Context<'_>,
        header: &Arc<Header>,
        deadline: Instant,
    ) -> Result<Arc<Block>, Error> {
        let floor = ctx.body_floor()?;
        let key = block_key(header);
        if key.0 < floor {
            return Err(Error::OutsideBodyWindow);
        }
        let evicted = {
            let cache = self.cache.lock().map_err(|_| Error::Unavailable)?;
            if let Some(block) = cache.blocks.get(&key) {
                crate::request_trace::cache("body", "hit");
                return Ok(Arc::clone(&block.body));
            }
            cache.bodies_evicted_through.is_some_and(|n| n >= key.0)
        };
        crate::request_trace::cache("body", if evicted { "evicted" } else { "miss" });
        let requester = ctx.requester;
        if evicted && (requester == Requester::Background || Instant::now() >= deadline) {
            return Err(Error::NotHeld);
        }
        let body = ctx
            .fetch(|peers, attempts, counts| {
                history::fetch_body_observed(
                    peers,
                    requester,
                    Arc::clone(header),
                    deadline,
                    attempts,
                    counts,
                )
                .map_err(Error::Body)
            })
            .map_err(|error| if evicted { Error::NotHeld } else { error })?;
        // Pin the new reachability and floor while publishing the checked body.
        // History lookups always take the window before the cache.
        let block = Block::prepare(body)?;
        let window = ctx.window.read().map_err(|_| Error::Unavailable)?;
        window
            .resolve(BlockSelector::Hash {
                hash: header.hash(),
                require_canonical: false,
            })
            .map_err(Error::Header)?;
        let head = window
            .resolve(BlockSelector::Latest)
            .map_err(Error::Header)?;
        self.retain_body(block, head.number().saturating_sub(window.config().logs))
    }

    fn retain_body(&self, mut block: Block, floor: u64) -> Result<Arc<Block>, Error> {
        let key = block_key(block.body.header());
        if key.0 < floor {
            return Err(Error::OutsideBodyWindow);
        }
        let mut cache = self.cache.lock().map_err(|_| Error::Unavailable)?;
        if let Some(existing) = cache.blocks.get(&key) {
            return Ok(Arc::clone(&existing.body));
        }
        cache.blocks.retain(|key, _| key.0 >= floor);
        if let Some(budget) = &self.bodies {
            let bytes = block.retained_bytes().ok_or(Error::Capacity)?;
            if bytes
                .checked_add(size_of::<(BlockKey, HeldBlock)>())
                .is_none_or(|minimum| minimum > budget.usage().cap)
            {
                return Err(Error::Capacity);
            }
            loop {
                if let Some(lease) = budget.reserve(bytes)
                    && cache.blocks.reserve(1, Some(budget)).is_some()
                {
                    block.lease = Some(lease);
                    break;
                }
                if !cache.evict_oldest_body(key.0) {
                    return Err(
                        if cache.bodies_evicted_through.is_some_and(|n| n >= key.0)
                            || cache
                                .blocks
                                .last_key_value()
                                .is_some_and(|(other, _)| other.0 > key.0)
                        {
                            Error::NotHeld
                        } else {
                            Error::Capacity
                        },
                    );
                }
            }
        } else {
            cache.blocks.reserve(1, None).ok_or(Error::Capacity)?;
        }
        let block = Arc::new(block);
        cache.blocks.insert_block_reserved(
            key,
            HeldBlock {
                body: Arc::clone(&block),
                receipts: None,
            },
        );
        Ok(block)
    }

    fn receipts(
        &self,
        ctx: Context<'_>,
        block: &Arc<Block>,
        deadline: Instant,
    ) -> Result<Arc<PreparedReceipts>, Error> {
        // A fetch holds this lock while it waits for a peer. Background work gives way to it.
        let _fetch = match ctx.requester {
            Requester::Caller | Requester::Follower => {
                block.receipt_fetch.lock().map_err(|_| Error::Unavailable)?
            }
            Requester::Background => match block.receipt_fetch.try_lock() {
                Ok(lock) => lock,
                Err(TryLockError::WouldBlock) => return Err(Error::Receipt(PoolError::InUse)),
                Err(TryLockError::Poisoned(_)) => return Err(Error::Unavailable),
            },
        };
        let key = block_key(block.body.header());
        let evicted = {
            let cache = self.cache.lock().map_err(|_| Error::Unavailable)?;
            let held = cache
                .blocks
                .get(&key)
                .filter(|held| Arc::ptr_eq(&held.body, block))
                .ok_or_else(|| {
                    crate::request_trace::cache("receipts", "evicted");
                    Error::NotHeld
                })?;
            if let Some(receipts) = &held.receipts {
                crate::request_trace::cache("receipts", "hit");
                return Ok(Arc::clone(receipts));
            }
            cache.receipts_evicted_through.is_some_and(|n| n >= key.0)
        };
        crate::request_trace::cache("receipts", if evicted { "evicted" } else { "miss" });
        let requester = ctx.requester;
        if requester == Requester::Background && evicted {
            return Err(Error::NotHeld);
        }
        let receipts = if block.body.transactions().is_empty() {
            receipts::VerifiedReceipts::check(
                &block.body,
                litepulse_wire::session::EthVersion::V69,
                &[0xc0],
            )
            .map_err(|_| Error::Unavailable)?
        } else {
            if Instant::now() >= deadline {
                return Err(Error::NotHeld);
            }
            ctx.fetch(|peers, attempts, counts| {
                receipts::fetch_observed(peers, requester, &block.body, deadline, attempts, counts)
                    .map_err(Error::Receipt)
            })
            .map_err(|error| if evicted { Error::NotHeld } else { error })?
        };
        self.retain_receipts(block, block.prepare_receipts(receipts)?)
    }

    fn retain_receipts(
        &self,
        block: &Arc<Block>,
        mut receipts: PreparedReceipts,
    ) -> Result<Arc<PreparedReceipts>, Error> {
        let key = block_key(block.body.header());
        let mut cache = self.cache.lock().map_err(|_| Error::Unavailable)?;
        let held = cache
            .blocks
            .get(&key)
            .filter(|held| Arc::ptr_eq(&held.body, block))
            .ok_or(Error::NotHeld)?;
        if let Some(receipts) = &held.receipts {
            return Ok(Arc::clone(receipts));
        }
        if let Some(budget) = &self.receipts {
            let bytes = receipts.retained_bytes().ok_or(Error::Capacity)?;
            if bytes > budget.usage().cap {
                return Err(Error::Capacity);
            }
            loop {
                if let Some(lease) = budget.reserve(bytes) {
                    receipts.lease = Some(lease);
                    break;
                }
                if !cache.evict_oldest_receipts(key.0) {
                    return Err(
                        if cache.receipts_evicted_through.is_some_and(|n| n >= key.0)
                            || cache
                                .blocks
                                .from(&key)
                                .any(|(other, held)| other.0 > key.0 && held.receipts.is_some())
                        {
                            Error::NotHeld
                        } else {
                            Error::Capacity
                        },
                    );
                }
            }
        }
        let result = Arc::new(receipts);
        cache
            .blocks
            .get_mut(&key)
            .expect("body stays held during receipt admission")
            .receipts = Some(Arc::clone(&result));
        Ok(result)
    }

    fn find_transaction(
        &self,
        ctx: Context<'_>,
        hash: &Digest,
    ) -> Result<Option<(Arc<Block>, usize)>, Error> {
        let window = ctx.window.read().map_err(|_| Error::Unavailable)?;
        let floor = window
            .resolve(BlockSelector::Latest)
            .map_err(Error::Header)?
            .number()
            .saturating_sub(window.config().logs);
        let cache = self.cache.lock().map_err(|_| Error::Unavailable)?;
        for held in cache.blocks.from(&(floor, [0; 32])).map(|(_, held)| held) {
            let block = &held.body;
            let Some(index) = block.hashes.iter().position(|candidate| candidate == hash) else {
                continue;
            };
            if window
                .resolve(BlockSelector::Hash {
                    hash: block.body.header().hash(),
                    require_canonical: true,
                })
                .is_ok()
            {
                return Ok(Some((Arc::clone(block), index)));
            }
        }
        // Not found in the bodies held, as the Go service answers a transaction it has not
        // indexed (pulselite/internal/rpcapi/eth.go:627-630): a block not linked yet, or whose
        // body is not fetched yet, may hold it, and it is found once both are done.
        if cache.bodies_evicted_through.is_some_and(|number| {
            window
                .canonical_blocks_from(floor)
                .take_while(|key| key.0 <= number)
                .any(|key| cache.blocks.get(key).is_none())
        }) {
            return Err(Error::NotHeld);
        }
        Ok(None)
    }
}

fn deadline() -> Result<Instant, Error> {
    Instant::now()
        .checked_add(RPC_DEADLINE)
        .ok_or(Error::Unavailable)
}

fn require_context(ctx: Option<Context<'_>>) -> Result<Context<'_>, Error> {
    ctx.ok_or(Error::Header(ResolveError::NoHead))
}

fn require_empty(params: Option<&[Value]>) -> Result<(), Error> {
    if params == Some(&[]) {
        Ok(())
    } else {
        Err(Error::Parameters)
    }
}

fn number_selector(value: &Value) -> Result<BlockSelector, Error> {
    match block_selector(value) {
        Some(selector) if !matches!(selector, BlockSelector::Hash { .. }) => Ok(selector),
        _ => Err(Error::Parameters),
    }
}

fn selector_params<'a>(
    method: &str,
    params: Option<&'a [Value]>,
    has_extra: bool,
) -> Result<(BlockSelector, Option<&'a Value>), Error> {
    let params = params.ok_or(Error::Parameters)?;
    let (value, extra) = match (params, has_extra) {
        ([value], false) => (value, None),
        ([value, extra], true) => (value, Some(extra)),
        _ => return Err(Error::Parameters),
    };
    let selector = if method.contains("ByHash") || method.contains("BlockHash") {
        BlockSelector::Hash {
            hash: decode_hash(value)?,
            require_canonical: false,
        }
    } else {
        number_selector(value)?
    };
    Ok((selector, extra))
}

fn decode_hash(value: &Value) -> Result<Digest, Error> {
    value.as_str().and_then(fixed_hex).ok_or(Error::Parameters)
}

fn index_param(value: &Value) -> Result<usize, Error> {
    let index = value
        .as_str()
        .and_then(block_number)
        .ok_or(Error::Parameters)?;
    usize::try_from(index).map_err(|_| Error::Parameters)
}

/// The header SELECTOR names, or None beyond the head or below the header window, where no block
/// is kept. A number inside the window that is not linked yet is refused, not None.
fn nullable_lookup(
    ctx: Context<'_>,
    selector: BlockSelector,
) -> Result<Option<Arc<Header>>, Error> {
    match ctx.lookup(selector) {
        Ok(header) => Ok(Some(header)),
        Err(Error::Header(ResolveError::OutsideWindow(_))) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Zero for a block the selector names, and null for a block not known to exist, by the same
/// rules as every other block lookup. Every header the window holds comes from a proof-of-stake
/// head or links to one, and EIP-3675 fixes such a block's ommers list as empty.
fn uncle_count(
    ctx: Option<Context<'_>>,
    method: &str,
    params: Option<&[Value]>,
) -> Result<Value, Error> {
    let (selector, _) = selector_params(method, params, false)?;
    Ok(match nullable_lookup(require_context(ctx)?, selector)? {
        Some(_) => json!("0x0"),
        None => Value::Null,
    })
}

fn sha3(params: Option<&[Value]>) -> Result<Value, Error> {
    let [value] = params.ok_or(Error::Parameters)? else {
        return Err(Error::Parameters);
    };
    let value = value
        .as_str()
        .and_then(|value| value.strip_prefix("0x"))
        .ok_or(Error::Parameters)?;
    let value = hex::decode(value).map_err(|_| Error::Parameters)?;
    Ok(history::data(Keccak.hash(&value)))
}

fn fee_header(header: &Header) -> Result<FeeHeader, Error> {
    let fields = HeaderFields::decode(header).map_err(Error::Block)?;
    Ok(FeeHeader {
        number: header.number(),
        base_fee: fields.base_fee(),
        gas_used: fields.gas_used(),
        gas_limit: fields.gas_limit(),
    })
}

fn quantity(value: U256) -> String {
    format!("0x{value:x}")
}

/// A gas-used ratio spelled as the Go service's encoding/json spells it, so that both give the
/// same bytes: a whole ratio (an empty or a full block) has no fraction, where serde_json would
/// write `0.0` and `1.0`. Any other ratio is at least 21,000 (one transaction's intrinsic gas)
/// over the gas limit, so it is at least 1e-5 for every gas limit below 2.1e9. From 1e-5 up,
/// serde_json's shortest decimal and Go's are the same digits.
fn ratio_json(ratio: f64) -> Value {
    if ratio == 0.0 {
        Value::from(0)
    } else if ratio == 1.0 {
        Value::from(1)
    } else {
        Value::from(ratio)
    }
}

fn fee_history_json(result: fees::FeeHistory) -> Value {
    let mut json = json!({
        "oldestBlock": format!("0x{:x}", result.oldest_block),
        "gasUsedRatio": result.gas_used_ratio.into_iter().map(ratio_json).collect::<Vec<_>>(),
    });
    if let Some(fields) = json.as_object_mut() {
        if !result.base_fee_per_gas.is_empty() {
            fields.insert(
                "baseFeePerGas".into(),
                json!(
                    result
                        .base_fee_per_gas
                        .into_iter()
                        .map(quantity)
                        .collect::<Vec<_>>()
                ),
            );
        }
        if let Some(rewards) = result.reward {
            fields.insert(
                "reward".into(),
                json!(
                    rewards
                        .into_iter()
                        .map(|tokens| tokens.into_iter().map(quantity).collect::<Vec<_>>())
                        .collect::<Vec<_>>()
                ),
            );
        }
    }
    json
}

struct LogFilter {
    hash: Option<Digest>,
    from: Option<BlockSelector>,
    to: Option<BlockSelector>,
    addresses: Choices<20>,
    topics: Vec<Choices<32>>,
}

impl LogFilter {
    fn parse(value: &Value) -> Result<Self, Error> {
        value.as_object().ok_or(Error::Parameters)?;
        let parse = |name| {
            value
                .get(name)
                .filter(|value| !value.is_null())
                .map(number_selector)
                .transpose()
        };
        let hash = value
            .get("blockHash")
            .filter(|value| !value.is_null())
            .map(decode_hash)
            .transpose()?;
        let addresses = Choices::parse(value.get("address"))?;
        let topics = match value.get("topics") {
            None | Some(Value::Null) => Vec::new(),
            Some(topics) => topics
                .as_array()
                .ok_or(Error::Parameters)?
                .iter()
                .map(|term| Choices::parse(Some(term)))
                .collect::<Result<Vec<_>, _>>()?,
        };
        Ok(Self {
            hash,
            from: parse("fromBlock")?,
            to: parse("toBlock")?,
            addresses,
            topics,
        })
    }

    fn headers(&self, ctx: Context<'_>) -> Result<Vec<Arc<Header>>, Error> {
        let window = ctx.window.read().map_err(|_| Error::Unavailable)?;
        let head = window
            .resolve(BlockSelector::Latest)
            .map_err(Error::Header)?;
        let floor = head.number().saturating_sub(window.config().logs);
        if let Some(hash) = self.hash {
            let header = window
                .resolve(BlockSelector::Hash {
                    hash,
                    require_canonical: false,
                })
                .map_err(Error::Header)?;
            if header.number() < floor {
                return Err(Error::OutsideBodyWindow);
            }
            return Ok(vec![header]);
        }
        if [self.from, self.to].into_iter().any(|selector| {
            selector.is_none_or(|selector| {
                matches!(selector, BlockSelector::Latest | BlockSelector::Pending)
            })
        }) {
            ctx.check_latest(BlockSelector::Latest, &head, window.acceptance())
                .map_err(Error::Header)?;
        }
        let number = |selector| match selector {
            None => Ok(head.number()),
            Some(BlockSelector::Number(number)) => Ok(number),
            Some(selector) => window
                .resolve(selector)
                .map(|header| header.number())
                .map_err(Error::Header),
        };
        let from = number(self.from)?;
        let to = number(self.to)?.min(head.number());
        if from > to {
            return Ok(Vec::new());
        }
        if from < floor {
            return Err(Error::OutsideBodyWindow);
        }
        (from..=to)
            .map(|number| {
                window
                    .resolve(BlockSelector::Number(number))
                    .map_err(Error::Header)
            })
            .collect()
    }

    fn matches_bloom(&self, bloom: &[u8; 256]) -> bool {
        self.addresses.matches_bloom(bloom)
            && self.topics.iter().all(|term| term.matches_bloom(bloom))
    }

    fn matches_terms(
        &self,
        address: Option<&Address>,
        topic_count: usize,
        topic_at: impl Fn(usize) -> Option<Digest>,
    ) -> bool {
        topic_count >= self.topics.len()
            && self.addresses.matches(address)
            && self.topics.iter().enumerate().all(|(index, options)| {
                options.0.is_empty() || options.matches(topic_at(index).as_ref())
            })
    }

    #[cfg(test)]
    fn matches(&self, log: &Value) -> bool {
        let address: Option<Address> = log
            .get("address")
            .and_then(Value::as_str)
            .and_then(fixed_hex);
        let Some(topics) = log.get("topics").and_then(Value::as_array) else {
            return false;
        };
        self.matches_terms(address.as_ref(), topics.len(), |index| {
            decode_hash(&topics[index]).ok()
        })
    }
}

/// An OR within a single address or topic position. Keep the exact bytes
/// even when the bloom matches. A bloom hit alone never admits a log.
struct Choices<const N: usize>(Vec<Choice<N>>);

struct Choice<const N: usize> {
    value: [u8; N],
    // A request can span many headers. Compute at most once per alternative
    // and retain short-circuiting for positions that are never reached.
    bloom: OnceCell<receipts::BloomKey>,
}

impl<const N: usize> Choices<N> {
    fn parse(value: Option<&Value>) -> Result<Self, Error> {
        let values = match value {
            None | Some(Value::Null) => return Ok(Self(Vec::new())),
            Some(Value::Array(values)) if values.iter().any(Value::is_null) => {
                return Ok(Self(Vec::new()));
            }
            Some(Value::Array(values)) => values.as_slice(),
            Some(value) => std::slice::from_ref(value),
        };
        // Collect only validated values. A long array of invalid short
        // terms must not reserve room for a full set of 32-byte keys.
        let mut choices = values
            .iter()
            .map(|value| {
                let value = value
                    .as_str()
                    .and_then(fixed_hex)
                    .ok_or(Error::Parameters)?;
                Ok(Choice {
                    value,
                    bloom: OnceCell::new(),
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        choices.sort_unstable_by_key(|choice| choice.value);
        choices.dedup_by_key(|choice| choice.value);
        Ok(Self(choices))
    }

    fn matches_bloom(&self, bloom: &[u8; 256]) -> bool {
        self.0.is_empty()
            || self.0.iter().any(|choice| {
                choice
                    .bloom
                    .get_or_init(|| receipts::BloomKey::new(&choice.value))
                    .matches(bloom)
            })
    }

    fn matches(&self, value: Option<&[u8; N]>) -> bool {
        self.0.is_empty()
            || value.is_some_and(|value| {
                self.0
                    .binary_search_by(|choice| choice.value.cmp(value))
                    .is_ok()
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(bytes: usize) -> NonZeroUsize {
        NonZeroUsize::new(bytes).unwrap()
    }

    #[test]
    #[ignore = "requires the recorded block window named in bench/LIMITS.md"]
    fn measure_offline_limits_history() {
        use std::{
            fs::File,
            io::{BufRead, BufReader},
        };

        use litepulse_wire::session::EthVersion;

        use crate::{
            head::{WindowConfig, fixture_authority, fixture_recorded_claim},
            limits::{BODY_BYTES, HEADER_BYTES, RECEIPT_BYTES, evidence},
        };

        let capture = File::open(std::env::var_os("LP_LIMITS_HISTORY").unwrap()).unwrap();
        let mut authority = fixture_authority();
        let mut window =
            HeaderWindow::with_authority(WindowConfig::default(), authority.take().unwrap())
                .unwrap()
                .with_byte_cap(HEADER_BYTES)
                .unwrap();
        let header_index = window.retention_usage().unwrap().bytes;
        let history = History::with_byte_caps(BODY_BYTES, RECEIPT_BYTES);
        let mut previous = None;
        let mut first = None;
        let mut count = 0;
        let mut body_peak = 0;
        let mut receipt_peak = 0;
        for line in BufReader::new(capture).lines() {
            let entry: Value = serde_json::from_str(&line.unwrap()).unwrap();
            let bytes = |key: &str| {
                hex::decode(entry[key].as_str().unwrap().strip_prefix("0x").unwrap()).unwrap()
            };
            let number = entry["number"].as_u64().unwrap();
            first.get_or_insert(number);
            let hash = bytes("hash").try_into().unwrap();
            let wire = bytes("header");
            let claim = fixture_recorded_claim(hash, number, &wire);
            let header = window.observe_head(&claim, &wire).unwrap();
            assert_eq!(header.parent_hash(), bytes("parentHash").as_slice());
            if let Some((parent_number, parent_hash)) = previous {
                assert_eq!(number, parent_number + 1);
                assert_eq!(header.parent_hash(), parent_hash);
            }
            previous = Some((number, hash));
            let body = VerifiedBody::check(header, &bytes("body"))
                .unwrap_or_else(|error| panic!("block {number} body: {error}"));
            let version = match entry["receiptVersion"].as_u64().unwrap() {
                68 => EthVersion::V68,
                69 => EthVersion::V69,
                other => panic!("unsupported recorded receipt version {other}"),
            };
            let checked = receipts::VerifiedReceipts::check(&body, version, &bytes("receipts"))
                .unwrap_or_else(|error| panic!("block {number} receipts: {error}"));
            let body = Block::prepare(Arc::new(body)).unwrap();
            let receipts = body.prepare_receipts(checked).unwrap();
            body_peak = body_peak.max(body.retained_bytes().unwrap());
            receipt_peak = receipt_peak.max(receipts.retained_bytes().unwrap());
            let floor = number.saturating_sub(window.config().logs);
            let body = history.retain_body(body, floor).unwrap();
            history.retain_receipts(&body, receipts).unwrap();
            count += 1;
        }
        *authority = window.take_authority();
        let first = first.expect("block capture is nonempty");
        let last = previous.unwrap().0;
        assert_eq!(window.canonical_blocks_from(first).count(), count);
        let cache = history.cache.lock().unwrap();
        assert_eq!(
            cache.blocks.from(&(first, Digest::default())).count(),
            count
        );
        assert!(
            cache
                .blocks
                .from(&(first, Digest::default()))
                .all(|(_, block)| block.receipts.is_some())
        );
        let (bodies, receipts) = history.retention_usage().unwrap();
        evidence::check(&[
            (
                "--headers.cache-bytes",
                format!(
                    "{count} linked headers from {first} through {last}, {} charged bytes including {header_index} canonical index bytes",
                    window.retention_usage().unwrap().bytes
                ),
            ),
            (
                "--history.body-cache-bytes",
                format!(
                    "{count} verified bodies, {} charged bytes, {body_peak} peak bytes per prepared body",
                    bodies.bytes
                ),
            ),
            (
                "--history.receipt-cache-bytes",
                format!(
                    "{count} verified receipt sets, {} charged bytes, {receipt_peak} peak bytes per prepared set",
                    receipts.bytes
                ),
            ),
        ]);
    }

    #[test]
    fn cache_limit_is_documented_as_a_rpc_refusal() {
        let error = Error::Capacity;
        let prefix = format!("| `{}` |", error.code());
        let row = include_str!("../README.md")
            .lines()
            .find(|line| line.starts_with(&prefix))
            .expect("a README row for the RPC refusal code");
        assert!(row.contains(&format!("`{error}`")));
    }

    #[test]
    fn fee_history_spells_gas_used_ratios_as_the_go_service() {
        let history = fees::FeeHistory {
            oldest_block: 41,
            base_fee_per_gas: Vec::new(),
            gas_used_ratio: vec![
                0.0,
                1.0,
                0.5,
                21_000.0 / 30_000_000.0,
                21_000.0 / 2_000_000_000.0,
            ],
            reward: None,
        };
        // Go's encoding/json output for the same []float64.
        assert_eq!(
            serde_json::to_string(&fee_history_json(history)).unwrap(),
            r#"{"gasUsedRatio":[0,1,0.5,0.0007,0.0000105],"oldestBlock":"0x29"}"#
        );
    }

    // Each block has one verified legacy transaction and one log. The blocks have distinct
    // transaction hashes and equal cache charges, so a budget can hold an exact block count.
    fn logged_chain() -> (RwLock<HeaderWindow>, [(Block, PreparedReceipts); 3]) {
        use crate::head::{
            WindowConfig, fixture_claim_for_wire, fixture_claim_with_body, fixture_header,
        };
        use crate::submit::fixtures::{FixtureDomain, signed_fixture};
        use litepulse_wire::{rlp, session::EthVersion};

        const TRANSFER_GAS: u64 = 21_000;
        let mut window = HeaderWindow::new(WindowConfig::default()).unwrap();
        let mut parent = [0; 32];
        let (receipt_wire, root, bloom) = receipts::log_fixture([4; 20], TRANSFER_GAS);
        let blocks = std::array::from_fn(|index| {
            let number = index as u64 + 1;
            let transaction = signed_fixture(
                FixtureDomain::Legacy(None),
                true,
                number,
                TRANSFER_GAS,
                U256::ONE,
                U256::ZERO,
            );
            let (ommers, transactions, body) = history::legacy_body_fixture(&[&transaction]);
            let (claim, wire) = fixture_claim_with_body(parent, number, ommers, transactions);
            let mut payload = Vec::new();
            // The receipt root, log bloom, gas limit and gas used are header fields 5, 6, 9 and 10.
            let mut fields = rlp::Item::decode(&wire).unwrap().list().unwrap();
            let mut field = 0;
            while let Some(item) = fields.next().unwrap() {
                match field {
                    5 => rlp::encode_bytes(&mut payload, &root),
                    6 => rlp::encode_bytes(&mut payload, &bloom),
                    9 | 10 => rlp::encode_uint(&mut payload, TRANSFER_GAS),
                    _ => payload.extend_from_slice(item.raw()),
                }
                field += 1;
            }
            let mut wire = Vec::new();
            rlp::encode_list(&mut wire, &payload);
            let claim = fixture_claim_for_wire(claim, &wire);
            window.observe_head(&claim, &wire).unwrap();
            parent = claim.hash();
            let header = fixture_header(parent, &wire).unwrap();
            let block =
                Block::prepare(Arc::new(VerifiedBody::check(header, &body).unwrap())).unwrap();
            let receipts =
                receipts::VerifiedReceipts::check(&block.body, EthVersion::V69, &receipt_wire)
                    .unwrap();
            let receipts = block.prepare_receipts(receipts).unwrap();
            (block, receipts)
        });
        (RwLock::new(window), blocks)
    }

    fn fixture_budget(
        blocks: &[(Block, PreparedReceipts)],
        body_count: usize,
        receipt_count: usize,
    ) -> History {
        let body = blocks[0].0.retained_bytes().unwrap() + size_of::<(BlockKey, HeldBlock)>();
        let receipt = blocks[0].1.retained_bytes().unwrap();
        for (block, receipts) in blocks {
            assert_eq!(
                block.retained_bytes().unwrap() + size_of::<(BlockKey, HeldBlock)>(),
                body
            );
            assert_eq!(receipts.retained_bytes(), Some(receipt));
        }
        History::with_byte_caps(limit(body * body_count), limit(receipt * receipt_count))
    }

    #[test]
    fn newest_body_evicts_the_lowest_block() {
        let (_, blocks) = logged_chain();
        let history = fixture_budget(&blocks, 2, 1);
        let keys = blocks
            .each_ref()
            .map(|(block, _)| block_key(block.body.header()));
        let [(oldest, _), (middle, _), (newest, _)] = blocks;
        // Insert the older entries out of height order.
        history.retain_body(middle, 0).unwrap();
        history.retain_body(oldest, 0).unwrap();
        let (body_usage, _) = history.retention_usage().unwrap();
        assert_eq!(body_usage.bytes, body_usage.cap);
        history.retain_body(newest, 0).unwrap();
        let cache = history.cache.lock().unwrap();
        assert!(cache.blocks.get(&keys[0]).is_none());
        assert!(cache.blocks.get(&keys[1]).is_some());
        assert!(cache.blocks.get(&keys[2]).is_some());
    }

    #[test]
    fn newest_receipts_evict_the_lowest_block_and_fee_history_answers_at_head() {
        let (window, blocks) = logged_chain();
        let history = fixture_budget(&blocks, 4, 2);
        let keys = blocks
            .each_ref()
            .map(|(block, _)| block_key(block.body.header()));
        let [oldest, middle, newest] = blocks;
        for (block, receipts) in [middle, oldest] {
            let block = history.retain_body(block, 0).unwrap();
            history.retain_receipts(&block, receipts).unwrap();
        }
        let (_, receipt_usage) = history.retention_usage().unwrap();
        assert_eq!(receipt_usage.bytes, receipt_usage.cap);
        let (head, receipts) = newest;
        let head = history.retain_body(head, 0).unwrap();
        history.retain_receipts(&head, receipts).unwrap();
        {
            let cache = history.cache.lock().unwrap();
            assert!(cache.blocks.get(&keys[0]).unwrap().receipts.is_none());
            assert!(cache.blocks.get(&keys[1]).unwrap().receipts.is_some());
            assert!(cache.blocks.get(&keys[2]).unwrap().receipts.is_some());
        }
        let ctx = Context::from_window(&window, Requester::Caller);
        let coverage = history.coverage(&window.read().unwrap()).unwrap();
        assert_eq!(coverage.bodies_from, Some(1));
        assert_eq!(coverage.bodies_through, Some(3));
        assert_eq!(coverage.receipts_from, Some(2));
        assert_eq!(coverage.receipts_through, Some(3));
        let fees = history
            .answer(
                Some(ctx),
                "eth_feeHistory",
                Some(&json!(["0x1", "latest", [50]])),
            )
            .unwrap()
            .unwrap();
        assert_eq!(fees["oldestBlock"], "0x3");
        assert_eq!(fees["reward"], json!([["0x1"]]));
    }

    #[test]
    fn history_bounds_keep_holes_and_do_not_extend_receipts_to_the_head() {
        let (window, blocks) = logged_chain();
        let history = fixture_budget(&blocks, 2, 1);
        let [(oldest, receipts), _, (head, _)] = blocks;
        let oldest = history.retain_body(oldest, 0).unwrap();
        history.retain_receipts(&oldest, receipts).unwrap();
        history.retain_body(head, 0).unwrap();

        let coverage = history.coverage(&window.read().unwrap()).unwrap();
        assert_eq!(coverage.canonical_bodies, 2);
        assert_eq!(
            (coverage.bodies_from, coverage.bodies_through),
            (Some(1), Some(3))
        );
        assert_eq!(coverage.canonical_receipts, 1);
        assert_eq!(
            (coverage.receipts_from, coverage.receipts_through),
            (Some(1), Some(1))
        );
    }

    #[test]
    fn a_body_reader_keeps_its_charge_after_eviction() {
        let (_, blocks) = logged_chain();
        let history = fixture_budget(&blocks, 1, 1);
        let [(old, _), (new, _), (later, _)] = blocks;
        let reader = history.retain_body(old, 0).unwrap();
        let key = block_key(reader.body.header());
        let usage = || history.retention_usage().unwrap().0;
        assert_eq!(usage().bytes, usage().cap);
        assert!(matches!(history.retain_body(new, 0), Err(Error::Capacity)));
        assert!(history.cache.lock().unwrap().blocks.get(&key).is_none());
        assert_eq!(usage().bytes, usage().cap);
        drop(reader);
        assert_eq!(usage().bytes, size_of::<(BlockKey, HeldBlock)>());
        history.retain_body(later, 0).unwrap();
        assert_eq!(usage().bytes, usage().cap);
    }

    #[test]
    fn a_receipt_reader_keeps_its_charge_after_eviction() {
        let (_, blocks) = logged_chain();
        let history = fixture_budget(&blocks, 4, 1);
        let [
            (old, old_receipts),
            (new, new_receipts),
            (later, later_receipts),
        ] = blocks;
        let old = history.retain_body(old, 0).unwrap();
        let new = history.retain_body(new, 0).unwrap();
        let later = history.retain_body(later, 0).unwrap();
        let reader = history.retain_receipts(&old, old_receipts).unwrap();
        let usage = || history.retention_usage().unwrap().1;
        assert_eq!(usage().bytes, usage().cap);
        assert!(matches!(
            history.retain_receipts(&new, new_receipts),
            Err(Error::Capacity)
        ));
        assert!(
            history
                .cache
                .lock()
                .unwrap()
                .blocks
                .get(&block_key(old.body.header()))
                .unwrap()
                .receipts
                .is_none()
        );
        assert_eq!(usage().bytes, usage().cap);
        drop(reader);
        assert_eq!(usage().bytes, 0);
        history.retain_receipts(&later, later_receipts).unwrap();
        assert_eq!(usage().bytes, usage().cap);
    }

    #[test]
    fn evicted_reads_refuse_when_no_peer_can_refill_them() {
        let (window, blocks) = logged_chain();
        let history = fixture_budget(&blocks, 1, 1);
        let [(old, _), (new, receipts), _] = blocks;
        let hash = format!("0x{}", hex::encode(old.hashes[0]));
        history.retain_body(old, 0).unwrap();
        let new = history.retain_body(new, 0).unwrap();
        history.retain_receipts(&new, receipts).unwrap();
        let ctx = Context::from_window(&window, Requester::Caller);
        for (method, params) in [
            ("eth_getBlockByNumber", json!(["0x1", false])),
            ("eth_getBlockReceipts", json!(["0x1"])),
            ("eth_getTransactionReceipt", json!([hash])),
        ] {
            assert!(
                matches!(
                    history.answer(Some(ctx), method, Some(&params)),
                    Some(Err(Error::NotHeld))
                ),
                "{method}"
            );
        }
    }

    #[test]
    fn logs_refuse_a_range_with_evicted_receipts() {
        let (window, blocks) = logged_chain();
        let history = fixture_budget(&blocks, 4, 1);
        let [first, second, _] = blocks;
        let ctx = Context::from_window(&window, Requester::Caller);
        for (block, receipts) in [first, second] {
            let block = history.retain_body(block, 0).unwrap();
            history.retain_receipts(&block, receipts).unwrap();
        }
        let oldest = ctx.lookup(BlockSelector::Number(1)).unwrap();
        let oldest = history.body(ctx, &oldest, Instant::now()).unwrap();
        let prefetch = ctx.for_requester(Requester::Background);
        assert!(matches!(
            history.receipts(prefetch, &oldest, Instant::now() + POLL_INTERVAL),
            Err(Error::NotHeld)
        ));
        let ctx = Context::from_window(&window, Requester::Caller);
        let logs = |from| {
            history
                .answer(
                    Some(ctx),
                    "eth_getLogs",
                    Some(&json!([{"fromBlock": from, "toBlock": "0x2"}])),
                )
                .unwrap()
        };
        let held = logs("0x2").unwrap();
        assert_eq!(held.as_array().unwrap().len(), 1);
        assert_eq!(held[0]["blockNumber"], "0x2");
        assert!(matches!(logs("0x1"), Err(Error::NotHeld)));
    }

    /// A receipt fetch holds its block's receipt lock while it waits for a peer. The prefetch
    /// gives way to it at once rather than wait on the lock; a caller's read waits its turn.
    #[test]
    fn background_receipts_give_way_to_a_fetch_in_progress() {
        let history = History::default();
        let window = RwLock::new(HeaderWindow::new(crate::head::WindowConfig::default()).unwrap());
        let block = Block::prepare(history::empty_body_fixture()).unwrap();
        let block = history.retain_body(block, 0).unwrap();
        let deadline = Instant::now();
        let (history, window, block) = (&history, &window, &block);
        // In its own thread, so that a fetch that waits on the lock fails the test rather than
        // hang it: the lock is held inside the scope, and a failure there releases it.
        std::thread::scope(|scope| {
            let held = block.receipt_fetch.lock().unwrap();
            let (sent, received) = std::sync::mpsc::channel();
            scope.spawn(move || {
                let background = Context::from_window(window, Requester::Background);
                let result = history.receipts(background, block, deadline);
                sent.send(matches!(result, Err(Error::Receipt(PoolError::InUse))))
                    .unwrap();
            });
            assert_eq!(received.recv_timeout(RPC_DEADLINE), Ok(true));
            drop(held);
        });
        // With the lock free, either computes an empty block's receipts without a peer.
        for requester in [Requester::Background, Requester::Caller] {
            let ctx = Context::from_window(window, requester);
            assert!(history.receipts(ctx, block, deadline).is_ok());
        }
    }

    /// After a head jump, every method that reads a block by number refuses a number inside the
    /// header window that is not linked yet, instead of answering null. Beyond the head and
    /// below the window the answer stays null, and once backfill links a number its block
    /// answers. A block named by a hash answers if its header is held, linked or not, and an
    /// unknown hash answers null.
    #[test]
    fn a_number_in_a_header_gap_is_refused_until_backfill_links_it() {
        let history = History::default();
        let config = crate::head::WindowConfig::default();
        // Far enough from block 0 that the window has a floor above it.
        let first = config.headers * 2;
        let mut parent = [0; 32];
        let chain: Vec<_> = (first..first + 10)
            .map(|number| {
                let (claim, wire) = crate::head::fixture_claim(parent, number, [7; 32]);
                parent = claim.hash();
                (claim, wire)
            })
            .collect();
        let window = RwLock::new(HeaderWindow::new(config).unwrap());
        for (claim, wire) in chain[..3].iter().chain(&chain[9..]) {
            window.write().unwrap().observe_head(claim, wire).unwrap();
        }
        let ctx = Context::from_window(&window, Requester::Caller);
        let answer = |method: &str, params: Value| {
            history
                .answer(Some(ctx), method, Some(&params))
                .unwrap()
                .map_err(|error| (error.code(), error.to_string()))
        };
        let by_number = |method: &str, number: u64| {
            let number = json!(format!("0x{number:x}"));
            let params = match method {
                "eth_getBlockByNumber" => json!([number, false]),
                "eth_getTransactionByBlockNumberAndIndex" => json!([number, "0x0"]),
                _ => json!([number]),
            };
            answer(method, params)
        };
        let head = first + 9;
        let not_linked = Err((-32000, ResolveError::NotLinked.to_string()));
        for method in [
            "eth_getBlockByNumber",
            "eth_getBlockTransactionCountByNumber",
            "eth_getTransactionByBlockNumberAndIndex",
            "eth_getUncleCountByBlockNumber",
        ] {
            // Held below the gap, inside it, and at the window floor.
            for number in [first + 1, first + 5, head - config.headers] {
                assert_eq!(by_number(method, number), not_linked, "{method} {number}");
            }
            for number in [head + 1, head - config.headers - 1] {
                assert_eq!(
                    by_number(method, number),
                    Ok(Value::Null),
                    "{method} {number}"
                );
            }
        }
        let by_hash = |hash: Digest| json!([format!("0x{}", hex::encode(hash))]);
        let uncles = "eth_getUncleCountByBlockHash";
        assert_eq!(answer(uncles, by_hash(chain[1].0.hash())), Ok(json!("0x0")));
        assert_eq!(answer(uncles, by_hash([0xab; 32])), Ok(Value::Null));
        let tip = window.read().unwrap().backfill_tip().unwrap();
        let wires: Vec<&[u8]> = chain[3..9]
            .iter()
            .rev()
            .map(|(_, wire)| &wire[..])
            .collect();
        window.write().unwrap().backfill_from(&tip, &wires).unwrap();
        let block = by_number("eth_getBlockByNumber", first + 5).unwrap();
        assert_eq!(block["number"], json!(format!("0x{:x}", first + 5)));
        assert_eq!(by_number("eth_getBlockByNumber", first + 1), not_linked);
        let linked = "eth_getUncleCountByBlockNumber";
        assert_eq!(by_number(linked, first + 5), Ok(json!("0x0")));
        assert_eq!(answer(uncles, by_hash(chain[5].0.hash())), Ok(json!("0x0")));
    }

    /// By hash, a transaction is searched in the bodies held, as the Go service searches the
    /// bodies it has indexed: a block that is not linked yet, or whose body is not fetched yet,
    /// gives null rather than a refusal. Once its block is linked and its body fetched, the
    /// transaction is found.
    #[test]
    fn a_transaction_by_hash_is_null_until_its_block_is_linked_and_fetched() {
        use crate::submit::fixtures::{FixtureDomain, signed_fixture};

        let history = History::default();
        let config = crate::head::WindowConfig::default();
        let first = config.headers * 2;
        // One transaction below the gap, whose header is held but not linked, and one inside it.
        let (below, inside) = (first + 1, first + 5);
        let bodies: Vec<_> = (0..2)
            .map(|nonce| {
                let raw = signed_fixture(
                    FixtureDomain::Legacy(None),
                    true,
                    nonce,
                    21_000,
                    U256::ONE,
                    U256::ZERO,
                );
                history::legacy_body_fixture(&[&raw])
            })
            .collect();
        let mut parent = [0; 32];
        let chain: Vec<_> = (first..first + 10)
            .map(|number| {
                let body = [below, inside].iter().position(|held| *held == number);
                let (claim, wire) = match body.map(|index| &bodies[index]) {
                    Some((ommers, root, _)) => {
                        crate::head::fixture_claim_with_body(parent, number, *ommers, *root)
                    }
                    None => crate::head::fixture_claim(parent, number, [7; 32]),
                };
                parent = claim.hash();
                (claim, wire)
            })
            .collect();
        let window = RwLock::new(HeaderWindow::new(config).unwrap());
        for (claim, wire) in chain[..3].iter().chain(&chain[9..]) {
            window.write().unwrap().observe_head(claim, wire).unwrap();
        }
        let head = first + 9;
        let floor = head.saturating_sub(config.logs);
        let blocks: Vec<_> = [below, inside]
            .iter()
            .zip(&bodies)
            .map(|(number, (_, _, body))| {
                let (claim, wire) = &chain[usize::try_from(number - first).unwrap()];
                let header = crate::head::fixture_header(claim.hash(), wire).unwrap();
                Block::prepare(Arc::new(VerifiedBody::check(header, body).unwrap())).unwrap()
            })
            .collect();
        let params: Vec<_> = blocks
            .iter()
            .map(|block| json!([format!("0x{}", hex::encode(block.hashes[0]))]))
            .collect();
        let ctx = Context::from_window(&window, Requester::Caller);
        let answer = |method: &str, params: &Value| {
            history
                .answer(Some(ctx), method, Some(params))
                .unwrap()
                .map_err(|error| (error.code(), error.to_string()))
        };
        let null = |params: &Value| {
            for method in ["eth_getTransactionByHash", "eth_getTransactionReceipt"] {
                assert_eq!(answer(method, params), Ok(Value::Null), "{method} {params}");
            }
        };
        let [below_block, inside_block] = <[Block; 2]>::try_from(blocks).ok().unwrap();
        // Neither block is linked; the one whose header is held has its body fetched.
        history.retain_body(below_block, floor).unwrap();
        null(&params[0]);
        null(&params[1]);
        let tip = window.read().unwrap().backfill_tip().unwrap();
        let wires: Vec<&[u8]> = chain[..9].iter().rev().map(|(_, wire)| &wire[..]).collect();
        window.write().unwrap().backfill_from(&tip, &wires).unwrap();
        // Both are linked: the fetched body holds its transaction; the other is not fetched yet.
        let found = |params: &Value, number: u64| {
            let found = answer("eth_getTransactionByHash", params).unwrap();
            assert_eq!(found["hash"], params[0]);
            assert_eq!(found["blockNumber"], json!(format!("0x{number:x}")));
        };
        found(&params[0], below);
        null(&params[1]);
        history.retain_body(inside_block, floor).unwrap();
        found(&params[1], inside);
    }

    #[test]
    fn fee_and_identity_methods_without_a_head() {
        let history = History::default();
        let answer = |method| history.answer(None, method, None).unwrap();
        assert_eq!(answer("eth_chainId").unwrap(), json!("0x171"));
        assert_eq!(answer("eth_accounts").unwrap(), json!([]));
        assert_eq!(answer("eth_maxPriorityFeePerGas").unwrap(), json!("0x0"));
        assert!(matches!(
            answer("eth_gasPrice"),
            Err(Error::Header(ResolveError::NoHead))
        ));
        assert!(matches!(
            answer("eth_blockNumber"),
            Err(Error::Header(ResolveError::NoHead))
        ));
    }

    #[test]
    fn log_filter_reuses_bloom_keys_but_requires_exact_matches() {
        let address = |n| history::data([n; 20]);
        let topic = |n| history::data([n; 32]);
        let filter = LogFilter::parse(&json!({
            "address": [address(3), address(1), address(3)],
            "topics": [[topic(5), topic(2), topic(5)], [topic(3), null]],
        }))
        .unwrap();
        assert_eq!(filter.addresses.0.len(), 2);
        assert_eq!(filter.topics[0].0.len(), 2);
        // Even a long negative scan never needs to hash the topics.
        for _ in 0..1024 {
            assert!(!filter.matches_bloom(&[0; 256]));
        }
        assert!(filter.addresses.0.iter().all(|c| c.bloom.get().is_some()));
        assert!(filter.topics[0].0.iter().all(|c| c.bloom.get().is_none()));
        // Use a saturated bloom to force false positives, then check the
        // exact matcher against the unoptimized positional predicate.
        assert!(filter.matches_bloom(&[0xff; 256]));
        for a in 0..6 {
            for t in 0..6 {
                let log = json!({"address": address(a), "topics": [topic(t), topic(0)]});
                assert_eq!(
                    filter.matches(&log),
                    [1, 3].contains(&a) && [2, 5].contains(&t)
                );
            }
        }
        assert!(!filter.matches(&json!({"address": address(1), "topics": [topic(5)]})));
    }

    #[test]
    fn filtered_log_ranges_keep_receipt_order_and_exact_data() {
        let (window, blocks) = logged_chain();
        let history = fixture_budget(&blocks, 4, 4);
        let ctx = Context::from_window(&window, Requester::Caller);
        for (block, receipts) in blocks {
            let block = history.retain_body(block, 0).unwrap();
            history.retain_receipts(&block, receipts).unwrap();
        }
        let params = json!([{"fromBlock": "0x1", "toBlock": "0x3",
            "address": [history::data([4; 20]), history::data([5; 20]), history::data([4; 20])]}]);
        let rows = history
            .answer(Some(ctx), "eth_getLogs", Some(&params))
            .unwrap()
            .unwrap();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 3);
        for (index, log) in rows.iter().enumerate() {
            assert_eq!(log["blockNumber"], format!("0x{:x}", index + 1));
            assert_eq!(log["address"], format!("0x{}", "04".repeat(20)));
            assert_eq!(log["topics"], json!([]));
            assert_eq!(log["data"], "0x");
            assert_eq!(log["removed"], false);
        }
    }

    #[test]
    fn log_topics_match_by_position_with_alternatives_and_minimum_length() {
        let first = format!("0x{}", "aa".repeat(32));
        let second = format!("0x{}", "bb".repeat(32));
        let third = format!("0x{}", "cc".repeat(32));
        let filter = LogFilter::parse(&json!({"topics": [null, [second, third]]})).unwrap();
        assert!(filter.matches(&json!({"topics": [first, second]})));
        assert!(filter.matches(&json!({"topics": [second, third]})));
        assert!(!filter.matches(&json!({"topics": [second, first]})));
        assert!(!filter.matches(&json!({"topics": [second]})));
    }
}
