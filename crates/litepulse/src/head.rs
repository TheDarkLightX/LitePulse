//! Headers authenticated by the consensus node or by links from those headers.

mod beacon;
#[cfg(test)]
mod captured_history;

pub use beacon::{BEACON_DEADLINE, Beacon, BeaconError, HeadEvents};

use std::{fmt, num::NonZeroUsize, sync::Arc};

use litepulse_verify::{
    consensus::{AuthenticatedHead, HeadAuthority, TrustedHeader, TrustedRoot},
    header, rlp,
    trie::Digest,
};
use litepulse_wire::chain::Head as WireHead;
use sha3::{Digest as _, Keccak256};

use crate::{
    read::Keccak,
    retention::{Budget, Index, Lease, Usage, shared_bytes},
    status::Acceptance,
};

// Go RPC windows in pulselite/internal/config/config.go:116–119.
const HEADERS_WINDOW: u64 = 8192;
const LOGS_WINDOW: u64 = 1024;
const BLOCKS_WINDOW: u64 = 128;
const STATE_WINDOW: u64 = 120;
// pulselite/internal/config/config.go:219–220 leaves space for BLOCKHASH's 256 ancestors.
const MIN_HEADERS_WINDOW: u64 = 300;

// Zero-based execution-header RLP field position from the kernel header codec.
const TIMESTAMP_FIELD: usize = 11;

/// A pointer obtained from the configured consensus endpoint.
///
/// ```compile_fail,E0451
/// use litepulse::head::HeadClaim;
/// let fake = HeadClaim { hash: [0; 32], number: 0, timestamp: 0, state_root: [0; 32] };
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeadClaim {
    hash: Digest,
    number: u64,
    timestamp: u64,
    state_root: Digest,
}

impl HeadClaim {
    pub fn hash(&self) -> Digest {
        self.hash
    }

    pub fn number(&self) -> u64 {
        self.number
    }

    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    pub fn state_root(&self) -> Digest {
        self.state_root
    }

    pub fn wire_head(&self) -> WireHead {
        WireHead {
            hash: self.hash,
            number: self.number,
            timestamp: self.timestamp,
        }
    }

    fn check_metadata(&self, header: &Header) -> Result<(), HeaderError> {
        if header.number != self.number {
            return Err(HeaderError::NumberMismatch);
        }
        if header.timestamp != self.timestamp {
            return Err(HeaderError::TimestampMismatch);
        }
        if header.state_root != self.state_root {
            return Err(HeaderError::StateRootMismatch);
        }
        Ok(())
    }
}

struct TrustedLink {
    nomination: Arc<AuthenticatedHead<Keccak>>,
    header: TrustedHeader<Keccak>,
}

/// A checked execution header. State root access goes through the window.
///
/// ```compile_fail,E0451
/// use litepulse::head::Header;
/// let fake = Header {
///     wire: Box::new([]), hash: [0; 32], number: 0, timestamp: 0,
///     parent_hash: [0; 32], state_root: [0; 32], trust: None,
/// };
/// ```
pub struct Header {
    wire: Box<[u8]>,
    hash: Digest,
    number: u64,
    timestamp: u64,
    parent_hash: Digest,
    state_root: Digest,
    trust: Option<TrustedLink>,
    lease: Option<Lease>,
}

impl fmt::Debug for Header {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Header")
            .field("hash", &self.hash)
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

impl PartialEq for Header {
    fn eq(&self, other: &Self) -> bool {
        self.wire == other.wire
    }
}

impl Eq for Header {}

impl Header {
    fn check(wire: &[u8], hash: Digest, number: u64) -> Result<Self, HeaderError> {
        let computed: Digest = Keccak256::digest(wire).into();
        if computed != hash {
            return Err(HeaderError::HashMismatch);
        }
        let decoded = header::Header::decode(wire).map_err(HeaderError::InvalidHeader)?;
        if decoded.number() != number {
            return Err(HeaderError::NumberMismatch);
        }
        Ok(Self {
            wire: wire.into(),
            hash,
            number,
            timestamp: timestamp(wire)?,
            parent_hash: decoded.parent_hash(),
            state_root: decoded.state_root(),
            trust: None,
            lease: None,
        })
    }

    fn from_trusted(wire: &[u8], trust: TrustedLink) -> Result<Self, HeaderError> {
        Ok(Self {
            wire: wire.into(),
            hash: trust.header.block_hash(),
            number: trust.header.number(),
            timestamp: timestamp(wire)?,
            parent_hash: trust.header.parent_hash(),
            state_root: trust.header.state_root().digest(),
            trust: Some(trust),
            lease: None,
        })
    }

    fn check_parent(&self, wire: &[u8], number: u64) -> Result<Self, HeaderError> {
        let Some(child) = &self.trust else {
            return Self::check(wire, self.parent_hash, number);
        };
        let parent = child
            .nomination
            .verify_parent(&child.header, wire)
            .map_err(kernel_error)?;
        Self::from_trusted(
            wire,
            TrustedLink {
                nomination: Arc::clone(&child.nomination),
                header: parent,
            },
        )
    }

    fn reserve(&mut self, budget: Option<&Arc<Budget>>) -> Result<(), HeaderError> {
        if let Some(budget) = budget {
            // Each ancestor conservatively pays for the shared nomination.
            let nomination = self
                .trust
                .as_ref()
                .map_or(0, |_| shared_bytes::<AuthenticatedHead<Keccak>>());
            let bytes = shared_bytes::<Self>()
                .checked_add(self.wire.len())
                .and_then(|bytes| bytes.checked_add(nomination))
                .ok_or(HeaderError::Capacity)?;
            self.lease = Some(budget.reserve(bytes).ok_or(HeaderError::Capacity)?);
        }
        Ok(())
    }

    pub(crate) fn trusted(&self) -> Option<&TrustedHeader<Keccak>> {
        self.trust.as_ref().map(|trust| &trust.header)
    }

    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    pub fn hash(&self) -> Digest {
        self.hash
    }

    pub fn number(&self) -> u64 {
        self.number
    }

    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    pub fn parent_hash(&self) -> Digest {
        self.parent_hash
    }

    pub fn state_root(&self) -> Digest {
        self.state_root
    }
}

/// The process's one head authority, for tests. A test that moves it into a window returns it
/// before releasing the guard.
#[cfg(test)]
pub(crate) fn fixture_authority() -> std::sync::MutexGuard<'static, Option<HeadAuthority<Keccak>>> {
    static AUTHORITY: std::sync::Mutex<Option<HeadAuthority<Keccak>>> = std::sync::Mutex::new(None);
    let mut authority = AUTHORITY.lock().unwrap();
    authority.get_or_insert_with(|| HeadAuthority::take(Keccak).unwrap());
    authority
}

// A recorded consensus claim is bound to its checked header metadata.
#[cfg(test)]
pub(crate) fn fixture_recorded_claim(hash: Digest, number: u64, wire: &[u8]) -> HeadClaim {
    let header = Header::check(wire, hash, number).unwrap();
    HeadClaim {
        hash,
        number,
        timestamp: header.timestamp,
        state_root: header.state_root,
    }
}

#[cfg(test)]
pub(crate) fn fixture_header(hash: Digest, wire: &[u8]) -> Result<Arc<Header>, HeaderError> {
    let nomination = Arc::new(fixture_authority().as_mut().unwrap().authenticate(hash));
    let header = TrustedHeader::from_head(&nomination, wire).map_err(kernel_error)?;
    Ok(Arc::new(Header::from_trusted(
        wire,
        TrustedLink { nomination, header },
    )?))
}

#[cfg(test)]
pub(crate) fn fixture_window() -> HeaderWindow {
    let (claim, wire) = tests::fixture([0; 32], 1, 0);
    let mut window = HeaderWindow::new(WindowConfig::default()).unwrap();
    window.observe_head(&claim, &wire).unwrap();
    window
}

/// Publish the next head of a fixture chain, with STATE_ROOT, and return its claim. The window's
/// authority checks it, so its state root can be read.
#[cfg(test)]
pub(crate) fn fixture_advance(window: &mut HeaderWindow, state_root: Digest) -> HeadClaim {
    let (parent, number) = window
        .resolve(BlockSelector::Latest)
        .map_or(([0; 32], 1), |head| (head.hash(), head.number() + 1));
    let (claim, wire) = tests::fixture_with_root(parent, number, state_root);
    window.observe_head(&claim, &wire).unwrap();
    claim
}

#[cfg(test)]
pub(crate) fn fixture_claim_for_wire(claim: HeadClaim, wire: &[u8]) -> HeadClaim {
    use litepulse_verify::trie::Hasher;
    HeadClaim {
        hash: Keccak.hash(wire),
        ..claim
    }
}

/// A fixture header numbered NUMBER with PARENT and STATE_ROOT, its claim and its bytes, not yet
/// published.
#[cfg(test)]
pub(crate) fn fixture_claim(
    parent: Digest,
    number: u64,
    state_root: Digest,
) -> (HeadClaim, Vec<u8>) {
    tests::fixture_with_root(parent, number, state_root)
}

/// A fixture header after PARENT that commits to a body through OMMERS_HASH and
/// TRANSACTIONS_ROOT.
#[cfg(test)]
pub(crate) fn fixture_claim_with_body(
    parent: Digest,
    number: u64,
    ommers_hash: Digest,
    transactions_root: Digest,
) -> (HeadClaim, Vec<u8>) {
    tests::fixture_with_roots(parent, number, [7; 32], ommers_hash, transactions_root)
}

#[cfg(test)]
impl HeaderWindow {
    pub(crate) fn take_authority(&mut self) -> Option<HeadAuthority<Keccak>> {
        self.authority.take()
    }
}

#[cfg(test)]
pub(crate) fn fixture_state_root(root: Digest) -> (HeadClaim, TrustedRoot<Keccak>) {
    let (claim, wire) = tests::fixture_with_root([0; 32], 1, root);
    let header = fixture_header(claim.hash(), &wire).unwrap();
    let root = header.trust.as_ref().unwrap().header.state_root();
    (claim, root)
}

fn timestamp(wire: &[u8]) -> Result<u64, HeaderError> {
    let mut fields = rlp::decode(wire)
        .map_err(|error| HeaderError::InvalidHeader(header::Error::Rlp(error)))?
        .items()
        .ok_or(HeaderError::InvalidHeader(header::Error::FieldCount))?;
    let bytes = fields
        .nth(TIMESTAMP_FIELD)
        .and_then(rlp::Item::bytes)
        .ok_or(HeaderError::InvalidHeader(header::Error::FieldCount))?;
    if bytes.len() > size_of::<u64>() {
        return Err(HeaderError::InvalidHeader(header::Error::FieldWidth));
    }
    Ok(bytes
        .iter()
        .fold(0, |value, &byte| (value << u8::BITS) | u64::from(byte)))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowConfig {
    pub headers: u64,
    pub logs: u64,
    pub blocks: u64,
    pub state: u64,
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self {
            headers: HEADERS_WINDOW,
            logs: LOGS_WINDOW,
            blocks: BLOCKS_WINDOW,
            state: STATE_WINDOW,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigError;

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "headers.window must be at least {MIN_HEADERS_WINDOW} (BLOCKHASH needs 256 ancestors)"
        )
    }
}

impl std::error::Error for ConfigError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderError {
    InvalidHeader(header::Error),
    HashMismatch,
    NumberMismatch,
    TimestampMismatch,
    StateRootMismatch,
    EmptyBackfill,
    StaleBackfill,
    OutsideWindow,
    Allocation,
    Capacity,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeader(error) => write!(f, "invalid execution header: {error:?}"),
            Self::HashMismatch => f.write_str("header hash mismatch"),
            Self::NumberMismatch => f.write_str("header number mismatch"),
            Self::TimestampMismatch => f.write_str("header timestamp mismatch"),
            Self::StateRootMismatch => f.write_str("header state root mismatch"),
            Self::EmptyBackfill => f.write_str("peer returned no parent headers"),
            Self::StaleBackfill => {
                f.write_str("backfill child is no longer the lowest canonical header")
            }
            Self::OutsideWindow => f.write_str("backfill extends outside the header window"),
            Self::Allocation => f.write_str("could not allocate header batch"),
            Self::Capacity => f.write_str("header cache byte limit"),
        }
    }
}

impl std::error::Error for HeaderError {}

fn kernel_error(error: header::Error) -> HeaderError {
    match error {
        header::Error::HeaderHashMismatch | header::Error::ParentHashMismatch => {
            HeaderError::HashMismatch
        }
        header::Error::ParentNumberMismatch => HeaderError::NumberMismatch,
        error => HeaderError::InvalidHeader(error),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockSelector {
    Latest,
    Pending,
    Safe,
    Finalized,
    Earliest,
    Number(u64),
    Hash {
        hash: Digest,
        require_canonical: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolveError {
    NoHead,
    StaleHead,
    NoServingPeers,
    SafeUnknown,
    FinalizedUnknown,
    OutsideWindow(BlockSelector),
    /// A number inside the header window, below the lowest header linked to the head: after a
    /// start or a head jump, until backfill links the headers between.
    NotLinked,
    NonCanonical(Digest),
    RootUnavailable,
}

impl ResolveError {
    /// Upstream's ordinary JSON-RPC application error (README, Supported RPC methods).
    pub fn code(self) -> i32 {
        -32000
    }
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const OUTSIDE: &str = "not available in lite node: outside the recent block window";
        match self {
            Self::NoHead => f.write_str("no head yet: waiting for the consensus client"),
            Self::StaleHead => f.write_str("latest verified head is stale"),
            Self::NoServingPeers => f.write_str("no verified serving peers"),
            Self::SafeUnknown => f.write_str("safe block not known yet"),
            Self::FinalizedUnknown => f.write_str("finalized block not known yet"),
            Self::OutsideWindow(BlockSelector::Hash { hash, .. }) => {
                write!(f, "block {}: {OUTSIDE}", hex::encode(hash))
            }
            Self::OutsideWindow(BlockSelector::Number(number)) => {
                write!(f, "block #{number}: {OUTSIDE}")
            }
            Self::OutsideWindow(BlockSelector::Earliest) => write!(f, "block #0: {OUTSIDE}"),
            Self::OutsideWindow(_) => f.write_str(OUTSIDE),
            Self::NotLinked => f.write_str(
                "block not linked to the head yet: older headers are still being fetched",
            ),
            Self::NonCanonical(hash) => {
                write!(f, "hash {} is not currently canonical", hex::encode(hash))
            }
            Self::RootUnavailable => f.write_str("verified state root unavailable"),
        }
    }
}

impl std::error::Error for ResolveError {}

/// The canonical contiguous chain and recently replaced headers, indexed by hash.
pub struct HeaderWindow {
    authority: Option<HeadAuthority<Keccak>>,
    config: WindowConfig,
    canonical: Index<u64, Digest>,
    headers: Index<Digest, Arc<Header>>,
    budget: Option<Arc<Budget>>,
    safe: Option<Digest>,
    finalized: Option<Digest>,
    acceptance: Option<Acceptance>,
}

impl HeaderWindow {
    pub fn new(mut config: WindowConfig) -> Result<Self, ConfigError> {
        config.logs = config.logs.max(config.blocks);
        config.headers = config.headers.max(config.logs);
        if config.headers < MIN_HEADERS_WINDOW {
            return Err(ConfigError);
        }
        Ok(Self {
            authority: None,
            config,
            canonical: Index::default(),
            headers: Index::default(),
            budget: None,
            safe: None,
            finalized: None,
            acceptance: None,
        })
    }

    /// Record when the follower accepted a new latest head.
    pub(crate) fn note_acceptance(&mut self, acceptance: Acceptance) {
        self.acceptance = Some(acceptance);
    }

    /// When the latest head was accepted, for reading its age.
    pub(crate) fn acceptance(&self) -> Option<Acceptance> {
        self.acceptance
    }

    /// Create the window owned by the configured consensus ingress.
    pub fn with_authority(
        config: WindowConfig,
        authority: HeadAuthority<Keccak>,
    ) -> Result<Self, ConfigError> {
        Ok(Self {
            authority: Some(authority),
            ..Self::new(config)?
        })
    }

    /// Set the byte ceiling before admitting any headers.
    pub fn with_byte_cap(mut self, cap: NonZeroUsize) -> Result<Self, HeaderError> {
        if self.budget.is_some() || self.headers.first_key_value().is_some() {
            return Err(HeaderError::Capacity);
        }
        let budget = Budget::new(cap.get());
        let count = usize::try_from(self.config.headers)
            .ok()
            .and_then(|count| count.checked_add(1))
            .ok_or(HeaderError::Capacity)?;
        // The canonical chain has one slot per height including the current head.
        self.canonical = Index::default();
        self.canonical
            .reserve(count, Some(&budget))
            .ok_or(HeaderError::Capacity)?;
        self.budget = Some(budget);
        Ok(self)
    }

    pub fn retention_usage(&self) -> Option<Usage> {
        self.budget.as_ref().map(|budget| budget.usage())
    }

    fn reserve_canonical(&mut self, additional: usize) -> Result<(), HeaderError> {
        if self.budget.is_none() {
            self.canonical
                .reserve(additional, None)
                .ok_or(HeaderError::Allocation)?;
        }
        Ok(())
    }

    fn reserve_index(&mut self, additional: usize) -> Result<(), HeaderError> {
        self.headers
            .reserve(additional, self.budget.as_ref())
            .ok_or(HeaderError::Capacity)
    }

    fn check_claim(&mut self, claim: &HeadClaim, wire: &[u8]) -> Result<Arc<Header>, HeaderError> {
        if let Some(stored) = self.headers.get(&claim.hash)
            && stored.wire() == wire
        {
            claim.check_metadata(stored)?;
            return Ok(Arc::clone(stored));
        }
        let mut header = match &mut self.authority {
            Some(authority) => {
                let nomination = Arc::new(authority.authenticate(claim.hash));
                let header = TrustedHeader::from_head(&nomination, wire).map_err(kernel_error)?;
                Header::from_trusted(wire, TrustedLink { nomination, header })?
            }
            None => Header::check(wire, claim.hash, claim.number)?,
        };
        claim.check_metadata(&header)?;
        header.reserve(self.budget.as_ref())?;
        Ok(Arc::new(header))
    }

    pub fn config(&self) -> WindowConfig {
        self.config
    }

    pub(crate) fn canonical_blocks_from(&self, floor: u64) -> impl Iterator<Item = &(u64, Digest)> {
        self.canonical.from(&floor)
    }

    /// Publish a consensus-named head. Earlier canonical headers beyond a gap
    /// become eligible only by hash until the parent links are verified.
    pub(crate) fn observe_head(
        &mut self,
        claim: &HeadClaim,
        wire: &[u8],
    ) -> Result<Arc<Header>, HeaderError> {
        self.observe_head_with_parents(claim, wire, &[])
    }

    /// Authenticate the head and its supplied parents before publishing the chain.
    pub(crate) fn observe_head_with_parents(
        &mut self,
        claim: &HeadClaim,
        wire: &[u8],
        parents: &[&[u8]],
    ) -> Result<Arc<Header>, HeaderError> {
        let incoming = self.check_claim(claim, wire)?;
        let bottom = incoming.number.saturating_sub(self.config.headers);
        let mut parents = parents.iter();
        let mut path = Vec::new();
        let mut header = Arc::clone(&incoming);
        let shared = loop {
            if self.canonical.get(&header.number) == Some(&header.hash) {
                break Some(header.number);
            }
            path.try_reserve(1).map_err(|_| HeaderError::Allocation)?;
            path.push(Arc::clone(&header));
            if header.number <= bottom {
                break None;
            }
            let number = header.number - 1;
            let wire = parents.next();
            let cached = self
                .headers
                .get(&header.parent_hash)
                .filter(|parent| wire.is_none_or(|wire| parent.wire() == *wire));
            header = if let Some(parent) = cached {
                if parent.number != number {
                    return Err(HeaderError::NumberMismatch);
                }
                Arc::clone(parent)
            } else if let Some(wire) = wire {
                let mut parent = header.check_parent(wire, number)?;
                parent.reserve(self.budget.as_ref())?;
                Arc::new(parent)
            } else {
                break None;
            };
        };
        if parents.next().is_some() {
            return Err(HeaderError::OutsideWindow);
        }
        self.reserve_canonical(path.len())?;
        let additions = path
            .iter()
            .filter(|header| self.headers.get(&header.hash).is_none())
            .count();
        self.reserve_index(additions)?;
        self.canonical.retain(|number, _| {
            *number >= bottom && shared.is_some_and(|shared| *number <= shared)
        });
        for header in path.into_iter().rev() {
            self.canonical.insert_reserved(header.number, header.hash);
            self.headers.insert_reserved(header.hash, header);
        }
        self.prune(incoming.number);
        if self.safe.is_some_and(|hash| {
            self.resolve(BlockSelector::Hash {
                hash,
                require_canonical: true,
            })
            .is_err()
        }) {
            self.safe = None;
        }
        Ok(incoming)
    }

    /// Accept a safe pointer only from an authenticated forkchoice for the
    /// current Beacon head, with the safe block linked locally to that head.
    pub(crate) fn observe_engine_safe(&mut self, update: crate::engine::SafeUpdate) {
        let safe = update.safe();
        if safe == Digest::default()
            || self
                .canonical
                .last_key_value()
                .is_none_or(|(_, hash)| *hash != update.head())
        {
            return;
        }
        if self
            .resolve(BlockSelector::Hash {
                hash: safe,
                require_canonical: true,
            })
            .is_ok()
        {
            self.safe = Some(safe);
        }
    }

    /// Update safe using a claim directly received for the safe pointer.
    #[cfg(test)]
    fn observe_safe(&mut self, claim: &HeadClaim, wire: &[u8]) -> Result<Arc<Header>, HeaderError> {
        let header = self.check_claim(claim, wire)?;
        self.check_ptr_age(&header)?;
        self.reserve_index(usize::from(self.headers.get(&header.hash).is_none()))?;
        self.headers
            .insert_reserved(header.hash, Arc::clone(&header));
        self.safe = Some(header.hash);
        Ok(header)
    }

    /// Update finalized when the consensus endpoint advances its checkpoint.
    pub(crate) fn observe_finalized(
        &mut self,
        claim: &HeadClaim,
        wire: &[u8],
    ) -> Result<Arc<Header>, HeaderError> {
        let header = self.check_claim(claim, wire)?;
        self.check_ptr_age(&header)?;
        if let Some(existing) = self.finalized.and_then(|hash| self.headers.get(&hash))
            && existing.number >= header.number
        {
            return Ok(Arc::clone(existing));
        }
        self.reserve_index(usize::from(self.headers.get(&header.hash).is_none()))?;
        self.headers
            .insert_reserved(header.hash, Arc::clone(&header));
        self.finalized = Some(header.hash);
        Ok(header)
    }

    fn check_ptr_age(&self, header: &Header) -> Result<(), HeaderError> {
        if let Some((head, _)) = self.canonical.last_key_value()
            && head.saturating_sub(header.number) > self.config.headers
        {
            return Err(HeaderError::OutsideWindow);
        }
        Ok(())
    }

    /// The lowest canonical header while its immediate parent fits in the window.
    pub fn backfill_tip(&self) -> Option<Arc<Header>> {
        let (head, _) = self.canonical.last_key_value()?;
        let (low, hash) = self.canonical.first_key_value()?;
        if *low <= head.saturating_sub(self.config.headers) {
            return None;
        }
        self.headers.get(hash).cloned()
    }

    /// Check a reverse batch against the current backfill tip without publishing it.
    pub fn check_backfill(
        &self,
        child: &Header,
        wires: &[&[u8]],
    ) -> Result<Vec<Arc<Header>>, HeaderError> {
        if wires.is_empty() {
            return Err(HeaderError::EmptyBackfill);
        }
        let (head, _) = self
            .canonical
            .last_key_value()
            .ok_or(HeaderError::StaleBackfill)?;
        if self.canonical.first_key_value() != Some((&child.number, &child.hash)) {
            return Err(HeaderError::StaleBackfill);
        }
        let bottom = head.saturating_sub(self.config.headers);
        let available = child.number.saturating_sub(bottom);
        if u64::try_from(wires.len()).map_err(|_| HeaderError::OutsideWindow)? > available {
            return Err(HeaderError::OutsideWindow);
        }
        let mut headers = Vec::new();
        headers
            .try_reserve_exact(wires.len())
            .map_err(|_| HeaderError::Allocation)?;
        let stored = self
            .headers
            .get(&child.hash)
            .ok_or(HeaderError::StaleBackfill)?;
        for wire in wires {
            let child = headers.last().unwrap_or(stored);
            let number = child
                .number
                .checked_sub(1)
                .ok_or(HeaderError::OutsideWindow)?;
            headers.push(Arc::new(child.check_parent(wire, number)?));
        }
        Ok(headers)
    }

    /// Extend the canonical chain with a whole checked batch, or leave it as it was.
    pub fn backfill_from(&mut self, child: &Header, wires: &[&[u8]]) -> Result<usize, HeaderError> {
        let mut headers = self.check_backfill(child, wires)?;
        let count = headers.len();
        self.reserve_canonical(count)?;
        for header in &mut headers {
            Arc::get_mut(header)
                .expect("checked backfill has no published owners")
                .reserve(self.budget.as_ref())?;
        }
        let additions = headers
            .iter()
            .filter(|header| self.headers.get(&header.hash).is_none())
            .count();
        self.reserve_index(additions)?;
        for header in headers.into_iter().rev() {
            self.canonical.insert_reserved(header.number, header.hash);
            self.headers.insert_reserved(header.hash, header);
        }
        Ok(count)
    }

    fn prune(&mut self, head: u64) {
        self.headers.retain(|hash, header| {
            let age = head.saturating_sub(header.number);
            let canonical = self.canonical.get(&header.number) == Some(hash);
            age <= self.config.headers && (canonical || age <= self.config.blocks)
        });
    }

    pub fn resolve(&self, selector: BlockSelector) -> Result<Arc<Header>, ResolveError> {
        let outside = ResolveError::OutsideWindow(selector);
        let hash = match selector {
            BlockSelector::Latest | BlockSelector::Pending => {
                let (_, hash) = self
                    .canonical
                    .last_key_value()
                    .ok_or(ResolveError::NoHead)?;
                *hash
            }
            BlockSelector::Safe => self.safe.ok_or(ResolveError::SafeUnknown)?,
            BlockSelector::Finalized => self.finalized.ok_or(ResolveError::FinalizedUnknown)?,
            BlockSelector::Earliest => *self
                .canonical
                .get(&0)
                .ok_or_else(|| self.missing(0, outside))?,
            BlockSelector::Number(number) => *self
                .canonical
                .get(&number)
                .ok_or_else(|| self.missing(number, outside))?,
            BlockSelector::Hash { hash, .. } => hash,
        };
        let missing = match selector {
            BlockSelector::Latest | BlockSelector::Pending => ResolveError::NoHead,
            BlockSelector::Safe => ResolveError::SafeUnknown,
            BlockSelector::Finalized => ResolveError::FinalizedUnknown,
            _ => outside,
        };
        let header = self.headers.get(&hash).ok_or(missing)?;
        if let BlockSelector::Hash {
            require_canonical: true,
            ..
        } = selector
        {
            self.check_canonical(header)?;
        }
        Ok(Arc::clone(header))
    }

    /// Whether HEADER is the canonical header at its number. NonCanonical when another header
    /// is, or when the lowest linked header names another parent; NotLinked when none is linked
    /// there yet inside the window, since it may be.
    fn check_canonical(&self, header: &Header) -> Result<(), ResolveError> {
        let other = ResolveError::NonCanonical(header.hash);
        match self.canonical.get(&header.number) {
            Some(hash) if *hash == header.hash => Ok(()),
            Some(_) => Err(other),
            None => {
                if let Some((low, hash)) = self.canonical.first_key_value()
                    && header.number.checked_add(1) == Some(*low)
                    && self
                        .headers
                        .get(hash)
                        .is_some_and(|low| low.parent_hash != header.hash)
                {
                    return Err(other);
                }
                Err(self.missing(header.number, other))
            }
        }
    }

    /// Why NUMBER has no canonical header. Inside the header window and below the lowest linked
    /// header, it is not linked yet: a block may exist there, so the answer is a refusal, not
    /// null. Otherwise OUTSIDE: beyond the head, or below the window.
    fn missing(&self, number: u64, outside: ResolveError) -> ResolveError {
        match (
            self.canonical.first_key_value(),
            self.canonical.last_key_value(),
        ) {
            (Some((low, _)), Some((head, _)))
                if number < *low && number >= head.saturating_sub(self.config.headers) =>
            {
                ResolveError::NotLinked
            }
            _ => outside,
        }
    }

    /// Resolve BLOCKHASH relative to the pinned execution block, including
    /// during a concurrent reorg of the current number index.
    pub(crate) fn ancestor_hash(&self, from: &Header, number: u64) -> Result<Digest, ResolveError> {
        let outside = ResolveError::OutsideWindow(BlockSelector::Number(number));
        let mut expected_number = from.number.checked_sub(1).ok_or(outside)?;
        let mut hash = from.parent_hash;
        while expected_number >= number {
            let parent = self
                .headers
                .get(&hash)
                .ok_or_else(|| self.missing(expected_number, outside))?;
            if parent.number != expected_number {
                return Err(outside);
            }
            if expected_number == number {
                return Ok(hash);
            }
            hash = parent.parent_hash;
            expected_number -= 1;
        }
        Err(outside)
    }

    /// Pin a root at the latest named head or at an in-window, linked ancestor.
    pub(crate) fn resolve_state(
        &self,
        selector: BlockSelector,
    ) -> Result<(Arc<Header>, TrustedRoot<Keccak>), ResolveError> {
        let header = self.resolve(selector)?;
        let (head, _) = self
            .canonical
            .last_key_value()
            .ok_or(ResolveError::NoHead)?;
        let age = head.checked_sub(header.number);
        if age.is_none_or(|age| age > self.config.state) {
            return Err(ResolveError::OutsideWindow(selector));
        }
        self.check_canonical(&header)?;
        let trust = header.trust.as_ref().ok_or(ResolveError::RootUnavailable)?;
        let root = trust.header.state_root();
        Ok((header, root))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn fixture(parent_hash: Digest, number: u64, branch: u8) -> (HeadClaim, Vec<u8>) {
        fixture_with_root(parent_hash, number, [branch; 32])
    }

    pub(super) fn fixture_with_root(
        parent_hash: Digest,
        number: u64,
        state_root: Digest,
    ) -> (HeadClaim, Vec<u8>) {
        fixture_with_roots(parent_hash, number, state_root, [0; 32], [0; 32])
    }

    /// A header that commits to a body through OMMERS_HASH and TRANSACTIONS_ROOT.
    pub(super) fn fixture_with_roots(
        parent_hash: Digest,
        number: u64,
        state_root: Digest,
        ommers_hash: Digest,
        transactions_root: Digest,
    ) -> (HeadClaim, Vec<u8>) {
        let number_bytes = number.to_be_bytes();
        let first = number_bytes
            .iter()
            .position(|&byte| byte != 0)
            .unwrap_or(number_bytes.len());
        let number_digits = &number_bytes[first..];
        let timestamp = 1_u8;
        let fields: &[&[u8]] = &[
            &parent_hash,
            &ommers_hash,
            &[0; 20],
            &state_root,
            &transactions_root,
            &[0; 32],
            &[0; 256],
            &[],
            number_digits,
            &[],
            &[],
            &[timestamp],
            &[],
            &[0; 32],
            &[0; 8],
        ];
        let items: Vec<_> = fields
            .iter()
            .map(|bytes| rlp::encode_bytes(bytes).unwrap())
            .collect();
        let children: Vec<_> = items
            .iter()
            .map(|item| rlp::decode(item).unwrap())
            .collect();
        let wire = rlp::encode_list(&children).unwrap();
        let hash = Keccak256::digest(&wire).into();
        (
            HeadClaim {
                hash,
                number,
                state_root,
                timestamp: u64::from(timestamp),
            },
            wire,
        )
    }

    fn hash_selector(hash: Digest, require_canonical: bool) -> BlockSelector {
        BlockSelector::Hash {
            hash,
            require_canonical,
        }
    }

    #[test]
    fn head_and_backfill_refusal_keep_the_previous_chain() {
        let config = WindowConfig::default();
        let canonical = (config.headers as usize + 1) * size_of::<(u64, Digest)>();
        let (parent, parent_wire) = fixture([0; 32], 0, 1);
        let (head, head_wire) = fixture(parent.hash, 1, 1);
        let cap = canonical
            + head_wire.len()
            + shared_bytes::<Header>()
            + size_of::<(Digest, Arc<Header>)>();
        let mut window = HeaderWindow::new(config)
            .unwrap()
            .with_byte_cap(NonZeroUsize::new(cap).unwrap())
            .unwrap();
        let current = window.observe_head(&head, &head_wire).unwrap();
        assert_eq!(window.retention_usage().unwrap().bytes, cap);
        assert_eq!(
            window.backfill_from(&current, &[&parent_wire]),
            Err(HeaderError::Capacity)
        );
        let (next, next_wire) = fixture(head.hash, 2, 1);
        assert_eq!(
            window.observe_head(&next, &next_wire),
            Err(HeaderError::Capacity)
        );
        assert_eq!(
            window.resolve(BlockSelector::Latest).unwrap().hash(),
            head.hash
        );
        assert!(window.resolve(BlockSelector::Number(0)).is_err());
        assert_eq!(window.retention_usage().unwrap().bytes, cap);
    }

    #[test]
    fn a_header_stays_charged_while_a_reader_pins_it() {
        let window = HeaderWindow::new(WindowConfig::default()).unwrap();
        let (claim, wire) = fixture([0; 32], 0, 1);
        let budget = Budget::new(shared_bytes::<Header>() + wire.len());
        let mut header = Header::check(&wire, claim.hash, claim.number).unwrap();
        header.reserve(Some(&budget)).unwrap();
        let reader = Arc::new(header);
        let mut index = window.headers;
        index.reserve(1, None).unwrap();
        index.insert_reserved(claim.hash, Arc::clone(&reader));
        index.retain(|_, _| false);
        assert_eq!(budget.usage().bytes, budget.usage().cap);
        drop(reader);
        assert_eq!(budget.usage().bytes, 0);
    }

    #[test]
    fn named_header_checks_metadata_before_publication() {
        let mut window = HeaderWindow::new(WindowConfig::default()).unwrap();
        let (claim, wire) = fixture([0; 32], 0, 1);
        let (_, wrong_wire) = fixture([0; 32], 0, 2);
        assert_eq!(
            window.observe_head(&claim, &wrong_wire),
            Err(HeaderError::HashMismatch)
        );
        assert_eq!(
            window.observe_head(&HeadClaim { number: 1, ..claim }, &wire),
            Err(HeaderError::NumberMismatch)
        );
        assert_eq!(
            window.observe_head(
                &HeadClaim {
                    timestamp: 2,
                    ..claim
                },
                &wire
            ),
            Err(HeaderError::TimestampMismatch)
        );
        assert_eq!(
            window.observe_head(
                &HeadClaim {
                    state_root: [2; 32],
                    ..claim
                },
                &wire
            ),
            Err(HeaderError::StateRootMismatch)
        );
        let invalid = [0xc0];
        let claim_for_invalid = HeadClaim {
            hash: Keccak256::digest(invalid).into(),
            ..claim
        };
        assert!(matches!(
            window.observe_head(&claim_for_invalid, &invalid),
            Err(HeaderError::InvalidHeader(_))
        ));
        assert_eq!(
            window.resolve(BlockSelector::Latest),
            Err(ResolveError::NoHead)
        );
        assert_eq!(
            window.resolve(BlockSelector::Safe),
            Err(ResolveError::SafeUnknown)
        );
        assert_eq!(
            window.resolve(BlockSelector::Finalized),
            Err(ResolveError::FinalizedUnknown)
        );
        let admitted = window.observe_head(&claim, &wire).unwrap();
        assert_eq!(window.resolve(BlockSelector::Earliest).unwrap(), admitted);
        assert_eq!(window.resolve(BlockSelector::Pending).unwrap(), admitted);
        assert!(window.backfill_tip().is_none());
    }

    #[test]
    fn engine_safe_requires_the_beacon_head_and_a_live_canonical_link() {
        use crate::engine::fixture_safe_update;

        let mut window = HeaderWindow::new(WindowConfig::default()).unwrap();
        let (safe, safe_wire) = fixture([0; 32], 1, 1);
        let (head, head_wire) = fixture(safe.hash, 2, 1);
        let current = window.observe_head(&head, &head_wire).unwrap();
        window.observe_engine_safe(fixture_safe_update(head.hash, safe.hash));
        assert_eq!(
            window.resolve(BlockSelector::Safe),
            Err(ResolveError::SafeUnknown)
        );
        window.backfill_from(&current, &[&safe_wire]).unwrap();
        window.observe_engine_safe(fixture_safe_update(safe.hash, safe.hash));
        assert_eq!(
            window.resolve(BlockSelector::Safe),
            Err(ResolveError::SafeUnknown)
        );
        window.observe_engine_safe(fixture_safe_update(head.hash, safe.hash));
        assert_eq!(
            window.resolve(BlockSelector::Safe).unwrap().hash(),
            safe.hash
        );
        let (orphan_head, orphan_wire) = fixture([9; 32], 2, 2);
        window.observe_head(&orphan_head, &orphan_wire).unwrap();
        assert_eq!(
            window.resolve(BlockSelector::Safe),
            Err(ResolveError::SafeUnknown)
        );
        assert_eq!(
            window.resolve(BlockSelector::Latest).unwrap().hash(),
            orphan_head.hash
        );
    }

    #[test]
    fn backfill_rejects_incomplete_links_without_partial_admission() {
        let mut window = HeaderWindow::new(WindowConfig::default()).unwrap();
        let (genesis, genesis_wire) = fixture([0; 32], 0, 1);
        let (parent, parent_wire) = fixture(genesis.hash, 1, 1);
        let (claim, wire) = fixture(parent.hash, 2, 1);
        let head = window.observe_head(&claim, &wire).unwrap();
        let number = BlockSelector::Number(parent.number);
        assert_eq!(
            window.backfill_from(&head, &[&parent_wire, &parent_wire]),
            Err(HeaderError::HashMismatch)
        );
        assert_eq!(window.resolve(number), Err(ResolveError::NotLinked));
        assert_eq!(
            window
                .backfill_from(&head, &[&parent_wire, &genesis_wire])
                .unwrap(),
            2
        );
        assert_eq!(window.resolve(number).unwrap().hash(), parent.hash);
        assert_eq!(
            window.resolve(BlockSelector::Earliest).unwrap().hash(),
            genesis.hash
        );
        assert_eq!(
            window.backfill_from(&head, &[&parent_wire]),
            Err(HeaderError::StaleBackfill)
        );

        let (invalid_child, invalid_wire) = fixture(parent.hash, 3, 2);
        let mut another = HeaderWindow::new(WindowConfig::default()).unwrap();
        let invalid_head = another.observe_head(&invalid_child, &invalid_wire).unwrap();
        assert_eq!(
            another.backfill_from(&invalid_head, &[&parent_wire]),
            Err(HeaderError::NumberMismatch)
        );
    }

    #[test]
    fn reorg_preserves_recent_side_headers_and_drops_canonical_numbers_at_a_gap() {
        let config = WindowConfig {
            blocks: 1,
            ..WindowConfig::default()
        };
        let mut window = HeaderWindow::new(config).unwrap();
        let (common, common_wire) = fixture([0; 32], 1, 1);
        let (old, old_wire) = fixture(common.hash, 2, 1);
        let (new, new_wire) = fixture(common.hash, 2, 2);
        let old_head = window.observe_head(&old, &old_wire).unwrap();
        window.backfill_from(&old_head, &[&common_wire]).unwrap();
        let new_head = window.observe_head(&new, &new_wire).unwrap();
        assert_eq!(window.resolve(BlockSelector::Number(2)).unwrap(), new_head);
        assert_eq!(
            window.resolve(hash_selector(old.hash, false)).unwrap(),
            old_head
        );
        assert_eq!(
            window.resolve(hash_selector(old.hash, true)),
            Err(ResolveError::NonCanonical(old.hash))
        );
        assert_eq!(
            window
                .observe_finalized(&common, &common_wire)
                .unwrap()
                .hash(),
            common.hash
        );
        window.observe_safe(&new, &new_wire).unwrap();
        assert_eq!(
            window.resolve(BlockSelector::Finalized).unwrap().hash(),
            common.hash
        );
        assert_eq!(window.resolve(BlockSelector::Safe).unwrap(), new_head);

        let (gap, gap_wire) = fixture([9; 32], 3, 3);
        window.observe_head(&gap, &gap_wire).unwrap();
        let number = BlockSelector::Number(2);
        assert_eq!(window.resolve(number), Err(ResolveError::NotLinked));
        assert_eq!(
            window.resolve(hash_selector(old.hash, false)).unwrap(),
            old_head
        );
        let (child, child_wire) = fixture(gap.hash, 4, 3);
        window.observe_head(&child, &child_wire).unwrap();
        let old_hash = hash_selector(old.hash, false);
        assert_eq!(
            window.resolve(old_hash),
            Err(ResolveError::OutsideWindow(old_hash))
        );
        assert_eq!(old_head.hash(), old.hash);
    }

    /// After a head jump, the numbers from the window floor up to the lowest header linked to the
    /// head are not linked yet: a block may exist there. Beyond the head and below the floor they
    /// are outside the window. A header held below the gap answers by hash, but as canonical it
    /// is not linked yet either. Backfill links them.
    #[test]
    fn a_head_jump_leaves_numbers_not_linked_until_backfill_links_them() {
        // The default keeps the side headers of the last blocks, so the held one stays.
        let config = WindowConfig::default();
        let mut window = HeaderWindow::new(config).unwrap();
        // Far enough from block 0 that the window has a floor above it.
        let first = config.headers * 2;
        let mut parent = [0; 32];
        let chain: Vec<_> = (first..first + 10)
            .map(|number| {
                let (claim, wire) = fixture(parent, number, 1);
                parent = claim.hash;
                (claim, wire)
            })
            .collect();
        for (claim, wire) in &chain[..3] {
            window.observe_head(claim, wire).unwrap();
        }
        let head = window.observe_head(&chain[9].0, &chain[9].1).unwrap();
        let floor = head.number - config.headers;
        for number in [floor, first + 1, first + 5, first + 8] {
            let selector = BlockSelector::Number(number);
            assert_eq!(
                window.resolve(selector),
                Err(ResolveError::NotLinked),
                "{number}"
            );
            assert_eq!(
                window.resolve_state(selector).map(|_| ()),
                Err(ResolveError::NotLinked)
            );
        }
        for number in [floor - 1, head.number + 1] {
            let selector = BlockSelector::Number(number);
            assert_eq!(
                window.resolve(selector),
                Err(ResolveError::OutsideWindow(selector))
            );
        }
        let held = chain[1].0.hash;
        assert_eq!(
            window.resolve(hash_selector(held, false)).unwrap().number,
            first + 1
        );
        assert_eq!(
            window.resolve(hash_selector(held, true)),
            Err(ResolveError::NotLinked)
        );
        let wires: Vec<&[u8]> = chain[3..9]
            .iter()
            .rev()
            .map(|(_, wire)| &wire[..])
            .collect();
        window.backfill_from(&head, &wires).unwrap();
        assert_eq!(
            window
                .resolve(BlockSelector::Number(first + 5))
                .unwrap()
                .number,
            first + 5
        );
        assert_eq!(
            window.resolve(BlockSelector::Number(first + 1)),
            Err(ResolveError::NotLinked)
        );
        let tip = window.backfill_tip().unwrap();
        let wires: Vec<&[u8]> = chain[..3].iter().rev().map(|(_, wire)| &wire[..]).collect();
        window.backfill_from(&tip, &wires).unwrap();
        assert_eq!(
            window.resolve(hash_selector(held, true)).unwrap().number,
            first + 1
        );
    }

    #[test]
    fn configuration_uses_upstream_floor_and_nested_windows() {
        let invalid = WindowConfig {
            headers: 299,
            logs: 1,
            blocks: 1,
            state: 0,
        };
        assert!(matches!(HeaderWindow::new(invalid), Err(ConfigError)));
        let widened = WindowConfig {
            blocks: 512,
            ..invalid
        };
        let effective = HeaderWindow::new(widened).unwrap().config();
        assert_eq!(
            effective,
            WindowConfig {
                headers: 512,
                logs: 512,
                ..widened
            }
        );
        assert_eq!(
            WindowConfig::default(),
            WindowConfig {
                headers: 8192,
                logs: 1024,
                blocks: 128,
                state: 120
            }
        );
    }

    #[test]
    fn canonical_retention_includes_the_configured_boundary() {
        let config = WindowConfig {
            headers: MIN_HEADERS_WINDOW,
            logs: 0,
            blocks: 0,
            state: 0,
        };
        let mut window = HeaderWindow::new(config).unwrap();
        let mut parent = [0; 32];
        for number in 0..=config.headers + 1 {
            let (claim, wire) = fixture(parent, number, 1);
            parent = window.observe_head(&claim, &wire).unwrap().hash();
        }
        let floor = BlockSelector::Number(1);
        assert_eq!(window.resolve(floor).unwrap().number(), 1);
        assert_eq!(
            window.resolve(BlockSelector::Earliest),
            Err(ResolveError::OutsideWindow(BlockSelector::Earliest))
        );
        assert!(window.backfill_tip().is_none());
    }

    #[test]
    fn window_without_consensus_authority_cannot_issue_a_root() {
        let window = fixture_window();
        assert!(window.resolve(BlockSelector::Latest).is_ok());
        assert!(matches!(
            window.resolve_state(BlockSelector::Latest),
            Err(ResolveError::RootUnavailable)
        ));
    }

    #[test]
    fn body_refuses_a_hash_checked_header_without_consensus_link() {
        use crate::history::{Error, VerifiedBody, empty_body_fixture};

        let body = empty_body_fixture();
        let header = body.header();
        let untrusted = Header::check(header.wire(), header.hash(), header.number()).unwrap();
        let empty_body = [0xc2, 0xc0, 0xc0]; // RLP list of empty transactions and ommers.
        assert!(matches!(
            VerifiedBody::check(Arc::new(untrusted), &empty_body),
            Err(Error::UntrustedHeader)
        ));
    }

    #[test]
    fn roots_require_a_named_head_and_checked_in_window_ancestors() {
        let mut authority = fixture_authority();
        let mut window = HeaderWindow::with_authority(
            WindowConfig {
                state: 1, // Exercise both sides of the closest historical boundary.
                ..WindowConfig::default()
            },
            authority.take().unwrap(),
        )
        .unwrap();
        let (old, old_wire) = fixture([0; 32], 0, 3);
        let (parent, parent_wire) = fixture(old.hash, 1, 4);
        let (latest, latest_wire) = fixture(parent.hash, 2, 1);
        let (other, other_wire) = fixture(old.hash, 1, 2);
        assert_eq!(
            window.observe_head(&latest, &other_wire),
            Err(HeaderError::HashMismatch)
        );
        assert!(matches!(
            window.resolve_state(BlockSelector::Latest),
            Err(ResolveError::NoHead)
        ));
        let tip = window.observe_head(&latest, &latest_wire).unwrap();
        let root = window.resolve_state(BlockSelector::Latest).unwrap().1;
        assert_eq!(root.digest(), latest.state_root);
        window.observe_safe(&other, &other_wire).unwrap();
        assert!(matches!(
            window.resolve_state(BlockSelector::Safe),
            Err(ResolveError::NonCanonical(hash)) if hash == other.hash
        ));
        assert_eq!(
            window.backfill_from(&tip, &[&parent_wire, &other_wire]),
            Err(HeaderError::HashMismatch)
        );
        let number = BlockSelector::Number(parent.number);
        assert!(matches!(
            window.resolve_state(number),
            Err(ResolveError::NotLinked)
        ));
        window
            .backfill_from(&tip, &[&parent_wire, &old_wire])
            .unwrap();
        let hash = BlockSelector::Hash {
            hash: parent.hash,
            require_canonical: false,
        };
        for selector in [number, hash] {
            let (header, root) = window.resolve_state(selector).unwrap();
            assert_eq!(header.hash(), parent.hash);
            assert_eq!(root.digest(), parent.state_root);
        }
        assert!(matches!(
            window.resolve_state(BlockSelector::Number(old.number)),
            Err(ResolveError::OutsideWindow(_))
        ));
        let (successor, successor_wire) = fixture(latest.hash, 3, 5);
        window.observe_head(&successor, &successor_wire).unwrap();
        assert_eq!(
            window
                .resolve_state(BlockSelector::Latest)
                .unwrap()
                .1
                .digest(),
            successor.state_root
        );
        // The old head is independently trusted and remains on the linked chain.
        assert_eq!(
            window
                .resolve_state(BlockSelector::Number(latest.number))
                .unwrap()
                .1
                .digest(),
            latest.state_root
        );
        *authority = window.authority.take();
    }
}
