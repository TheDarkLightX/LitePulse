//! Serve local block data kept under checked execution header commitments.

#[cfg(test)]
mod direct_fixture;

use std::{
    cell::Cell,
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use litepulse_verify::{
    state::Address,
    trie::{Digest, Hasher},
};
use revm::primitives::U256;
use serde_json::{Value, json};

use crate::{
    exec::PULSE_CHAIN_ID,
    fees::{self, FeeBlock, FeeHeader, FeeHistoryBlock, RewardCurve, TxPrice},
    follow::{Follower, POLL_INTERVAL},
    head::{BlockSelector, Header, HeaderWindow, ResolveError},
    history::{self, HeaderFields, VerifiedBody},
    peers::{PeerPool, PoolError, WaveCounts},
    read::Keccak,
    receipts,
    rpc::{block_number, block_selector, fixed_hex},
    status::{HistoryCoverage, HistoryPrefetch, Usage},
    transaction::{MinedLocation, Transaction, TxError},
};

// The incumbent adds five seconds to its 20-second RPC EVM deadline for
// public requests (pulselite/cmd/pulselite/main.go:319–320).
pub(crate) const RPC_DEADLINE: Duration = Duration::from_secs(25);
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
    receipts: Mutex<Option<Arc<PreparedReceipts>>>,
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
            receipts: Mutex::new(None),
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
        Ok(PreparedReceipts { records, curve })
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
}

#[derive(Default)]
struct Cache {
    blocks: HashMap<Digest, Arc<Block>>,
    tip: Option<(Digest, U256)>,
    prefetch_head: Option<Digest>,
    prefetch: Option<HistoryPrefetch>,
}

#[derive(Default)]
pub(crate) struct History {
    cache: Mutex<Cache>,
}

#[derive(Clone, Copy)]
pub(crate) struct Context<'a> {
    pub(crate) window: &'a RwLock<HeaderWindow>,
    pub(crate) peers: Option<&'a PeerPool>,
    meter: Option<Meter<'a>>,
}

#[derive(Clone, Copy)]
struct Meter<'a> {
    counts: &'a Cell<WaveCounts>,
    limit: Option<usize>,
}

impl<'a> Context<'a> {
    pub(crate) fn from_follower(follower: &'a Follower) -> Self {
        Self {
            window: follower.window(),
            peers: Some(follower.peers()),
            meter: None,
        }
    }

    pub(crate) fn from_window(window: &'a RwLock<HeaderWindow>) -> Self {
        Self {
            window,
            peers: None,
            meter: None,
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

    fn lookup(self, selector: BlockSelector) -> Result<Arc<Header>, Error> {
        self.window
            .read()
            .map_err(|_| Error::Unavailable)?
            .resolve(selector)
            .map_err(Error::Header)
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
                total.saturating_add(block.hashes.len())
            }));
            if let Some(head) = head {
                usage.head_transactions = cache
                    .blocks
                    .get(&head.hash())
                    .map(|block| block.hashes.len());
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
        };
        for hash in window.canonical_hashes_from(floor) {
            coverage.canonical_headers += 1;
            if let Some(block) = cache.blocks.get(hash) {
                coverage.canonical_bodies += 1;
                // A receipt fetch may hold its lock while waiting for a peer.
                if block.receipts.try_lock().ok()?.is_some() {
                    coverage.canonical_receipts += 1;
                }
            }
        }
        Some(coverage)
    }

    pub(crate) fn prepare(&self, follower: &Follower) {
        let counts = Cell::new(WaveCounts::default());
        let ctx =
            Context::from_follower(follower).measured(&counts, Some(HISTORY_REQUESTS_PER_HEAD));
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
        cache
            .blocks
            .retain(|_, block| block.body.header().number() >= floor);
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
                    Err(Error::Body(PoolError::Busy | PoolError::Closed)) => break,
                    Err(_) => continue,
                };
                if counts.get().messages_sent >= HISTORY_REQUESTS_PER_HEAD {
                    break;
                }
                if matches!(
                    self.receipts(ctx, &body, deadline),
                    Err(Error::Receipt(PoolError::Busy | PoolError::Closed))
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
                selector_params(method, params, false).map(|_| json!("0x0"))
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
            "eth_chainId" => json!(format!("0x{PULSE_CHAIN_ID:x}")),
            "net_version" => json!(PULSE_CHAIN_ID.to_string()),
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
        match self.body(ctx, &header, deadline()?) {
            Ok(block) => block.block_json(full).map_err(Error::Block),
            Err(error) if full => Err(error),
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
        let Some((block, index)) = self.find_transaction(ctx, &hash)? else {
            return Ok(Value::Null);
        };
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
            return Ok(tip);
        }
        let expected = head
            .number()
            .saturating_add(1)
            .min(fees::TIP_LOOKBACK as u64);
        let headers = ctx.ancestors(head, expected)?;
        let cache = self.cache.lock().map_err(|_| Error::Unavailable)?;
        let inputs = headers
            .iter()
            .map(|header| {
                Ok(FeeBlock {
                    header: fee_header(header)?,
                    prices: cache
                        .blocks
                        .get(&header.hash())
                        .map(|block| block.prices.as_slice()),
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
        let live: Vec<_> = headers
            .iter()
            .map(|header| {
                let block = self.cached(&header.hash())?;
                let receipt = block
                    .as_ref()
                    .map(|block| block.receipts.lock().map_err(|_| Error::Unavailable))
                    .transpose()?;
                Ok(receipt.as_ref().and_then(|value| value.as_ref()).cloned())
            })
            .collect::<Result<_, Error>>()?;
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

    fn cached(&self, hash: &Digest) -> Result<Option<Arc<Block>>, Error> {
        Ok(self
            .cache
            .lock()
            .map_err(|_| Error::Unavailable)?
            .blocks
            .get(hash)
            .cloned())
    }

    fn body(
        &self,
        ctx: Context<'_>,
        header: &Arc<Header>,
        deadline: Instant,
    ) -> Result<Arc<Block>, Error> {
        let floor = ctx.body_floor()?;
        if header.number() < floor {
            return Err(Error::OutsideBodyWindow);
        }
        if let Some(block) = self.cached(&header.hash())? {
            return Ok(block);
        }
        let body = ctx.fetch(|peers, attempts, counts| {
            history::fetch_body_observed(peers, Arc::clone(header), deadline, attempts, counts)
                .map_err(Error::Body)
        })?;
        let block = Arc::new(Block::prepare(body)?);
        let mut cache = self.cache.lock().map_err(|_| Error::Unavailable)?;
        cache
            .blocks
            .retain(|_, block| block.body.header().number() >= floor);
        Ok(Arc::clone(
            cache.blocks.entry(header.hash()).or_insert(block),
        ))
    }

    fn receipts(
        &self,
        ctx: Context<'_>,
        block: &Block,
        deadline: Instant,
    ) -> Result<Arc<PreparedReceipts>, Error> {
        let mut cache = block.receipts.lock().map_err(|_| Error::Unavailable)?;
        if let Some(receipts) = cache.as_ref() {
            return Ok(Arc::clone(receipts));
        }
        let receipts = if block.body.transactions().is_empty() {
            receipts::VerifiedReceipts::check(
                &block.body,
                litepulse_wire::session::EthVersion::V69,
                &[0xc0],
            )
            .map_err(|_| Error::Unavailable)?
        } else {
            ctx.fetch(|peers, attempts, counts| {
                receipts::fetch_observed(peers, &block.body, deadline, attempts, counts)
                    .map_err(Error::Receipt)
            })?
        };
        let result = Arc::new(block.prepare_receipts(receipts)?);
        *cache = Some(Arc::clone(&result));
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
        for block in cache.blocks.values() {
            if block.body.header().number() < floor {
                continue;
            }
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

fn sha3(params: Option<&[Value]>) -> Result<Value, Error> {
    let [value] = params.ok_or(Error::Parameters)? else {
        return Err(Error::Parameters);
    };
    let value = value
        .as_str()
        .and_then(|value| value.strip_prefix("0x"))
        .ok_or(Error::Parameters)?;
    let value = hex::decode(value).map_err(|_| Error::Parameters)?;
    Ok(json!(format!("0x{}", hex::encode(Keccak.hash(&value)))))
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

fn fee_history_json(result: fees::FeeHistory) -> Value {
    let mut json = json!({
        "oldestBlock": format!("0x{:x}", result.oldest_block),
        "gasUsedRatio": result.gas_used_ratio,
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
    addresses: Vec<Address>,
    topics: Vec<Vec<Digest>>,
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
        let addresses = choices(value.get("address"))?;
        let topics = match value.get("topics") {
            None | Some(Value::Null) => Vec::new(),
            Some(topics) => topics
                .as_array()
                .ok_or(Error::Parameters)?
                .iter()
                .map(|term| choices(Some(term)))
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
        (self.addresses.is_empty()
            || self
                .addresses
                .iter()
                .any(|address| receipts::bloom_has(bloom, address)))
            && self.topics.iter().all(|alternatives| {
                alternatives.is_empty()
                    || alternatives
                        .iter()
                        .any(|topic| receipts::bloom_has(bloom, topic))
            })
    }

    fn matches_terms(
        &self,
        address: Option<&Address>,
        topic_count: usize,
        topic_at: impl Fn(usize) -> Option<Digest>,
    ) -> bool {
        (self.addresses.is_empty() || address.is_some_and(|key| self.addresses.contains(key)))
            && topic_count >= self.topics.len()
            && self.topics.iter().enumerate().all(|(index, options)| {
                options.is_empty() || topic_at(index).is_some_and(|topic| options.contains(&topic))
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

fn choices<const N: usize>(value: Option<&Value>) -> Result<Vec<[u8; N]>, Error> {
    let decode = |value: &Value| value.as_str().and_then(fixed_hex).ok_or(Error::Parameters);
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(values)) if values.iter().any(Value::is_null) => Ok(Vec::new()),
        Some(Value::Array(values)) => values.iter().map(decode).collect(),
        Some(value) => Ok(vec![decode(value)?]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
