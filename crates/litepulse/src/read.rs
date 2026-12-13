//! Root-scoped proof reads. Callers supply a root issued by the kernel.

mod group;
mod proof;
#[cfg(test)]
pub(crate) use proof::fixture_singleton_root;

pub(crate) use group::Witness;
mod store;

use std::{
    fmt,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::Instant,
};

use litepulse_proof_core::path::for_pinned_root;
use litepulse_verify::{
    consensus::{TrustedRoot, Verified},
    state::{Account, Address, Word},
    trie::{Digest, EMPTY_TRIE, Hasher},
};
use litepulse_wire::messages::Snap;
use sha3::{Digest as _, Keccak256};

use crate::peers::{PeerPool, PoolError, Requester, WaveCounts};
use store::Store;

#[derive(Clone)]
pub struct Keccak;

impl Hasher for Keccak {
    fn hash(&self, value: &[u8]) -> Digest {
        Keccak256::digest(value).into()
    }
}

// The incumbent requests one byte for its single-key SNAP ranges. The
// origin and limit name the same key; proofs and leaf encodings can be larger.
// See pulselite/internal/p2pnet/node.go, account and storage range queries.
const ONE_KEY: u64 = 1;
// SNAP's soft response-byte limit, cited by the protocol wire client and
// implemented by the serving side's snap handler.
const CODE_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug)]
pub enum ReplyError {
    Shape,
    MissingCode,
    Verification(proof::Error),
}

impl fmt::Display for ReplyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shape => formatter.write_str("unexpected SNAP response shape"),
            Self::MissingCode => formatter.write_str("peer did not supply requested code"),
            Self::Verification(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for ReplyError {}

impl From<proof::Error> for ReplyError {
    fn from(error: proof::Error) -> Self {
        Self::Verification(error)
    }
}

#[derive(Debug)]
pub enum Error {
    CacheUnavailable,
    Proof(ReplyError),
    Peer(PoolError<ReplyError>),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CacheUnavailable => formatter.write_str("verified cache unavailable"),
            Self::Proof(error) => error.fmt(formatter),
            Self::Peer(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for Error {}

impl From<proof::Error> for Error {
    fn from(error: proof::Error) -> Self {
        Self::Proof(error.into())
    }
}

impl From<PoolError<ReplyError>> for Error {
    fn from(error: PoolError<ReplyError>) -> Self {
        Self::Peer(error)
    }
}

/// A state read from one verified root. Absence is an admitted account proof.
enum CodeValue<'a> {
    Absent(&'a Verified<Option<Account>>),
    Borrowed(Verified<&'a [u8]>),
    Owned(&'a Verified<Vec<u8>>),
}

pub struct Code<'a>(CodeValue<'a>);

impl Code<'_> {
    pub fn root(&self) -> Digest {
        match &self.0 {
            CodeValue::Absent(account) => account.root(),
            CodeValue::Borrowed(code) => code.root(),
            CodeValue::Owned(code) => code.root(),
        }
    }

    pub fn bytes(&self) -> &[u8] {
        match &self.0 {
            CodeValue::Absent(_) => &[],
            CodeValue::Borrowed(code) => code.value(),
            CodeValue::Owned(code) => code.value().as_slice(),
        }
    }
}

/// The digest used by the store is taken from the account used to verify the code.
struct CheckedCode {
    hash: Digest,
    token: Verified<Vec<u8>>,
}

impl CheckedCode {
    fn verify(
        root: &TrustedRoot<Keccak>,
        account: &Verified<Option<Account>>,
        bytes: &[u8],
    ) -> Result<Self, ReplyError> {
        let fields = account.value().as_ref().ok_or(ReplyError::Shape)?;
        let token = proof::code(root, account, bytes)?.into_owned();
        Ok(Self {
            hash: fields.code_hash,
            token,
        })
    }
}

/// RPC state results accept kernel-checked inputs.
///
/// ```compile_fail,E0308
/// use litepulse::read::StateValue;
/// let peer_bytes = [0u8; 32];
/// let result = StateValue::Storage(&peer_bytes);
/// ```
pub enum StateValue<'a> {
    Balance(&'a Verified<Option<Account>>),
    Nonce(&'a Verified<Option<Account>>),
    Storage(&'a Verified<Word>),
    Code(Code<'a>),
}

impl StateValue<'_> {
    /// Only a checked token for the pinned root may reach the RPC renderer.
    pub(crate) fn quantity_or_data_at(&self, pinned: &Digest) -> Result<String, Error> {
        let root = match self {
            Self::Balance(account) | Self::Nonce(account) => account.root(),
            Self::Storage(word) => word.root(),
            Self::Code(code) => code.root(),
        };
        let checked = for_pinned_root(pinned, &root, self).ok_or(proof::Error::Kernel(
            litepulse_verify::consensus::Error::DifferentRoot,
        ))?;
        Ok(checked.quantity_or_data())
    }

    pub fn quantity_or_data(&self) -> String {
        match self {
            Self::Balance(account) => {
                let value = account
                    .value()
                    .as_ref()
                    .map_or(Word::default(), |account| account.balance);
                format!("{:#x}", revm::primitives::U256::from_be_bytes(value))
            }
            Self::Nonce(account) => {
                let nonce = account.value().as_ref().map_or(0, |account| account.nonce);
                format!("0x{nonce:x}")
            }
            Self::Storage(slot) => revm::primitives::hex::encode_prefixed(slot.value()),
            Self::Code(code) => revm::primitives::hex::encode_prefixed(code.bytes()),
        }
    }
}

/// Backing retained by the verified state and bytecode caches.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateCacheUsage {
    pub arena: crate::CacheUsage,
    pub code: Option<crate::CacheUsage>,
}

pub struct Reader {
    cache: Mutex<Store>,
}

impl Reader {
    /// Retain root-scoped account and storage values up to the requested entry count.
    pub fn new(max_values: NonZeroUsize) -> Self {
        Self {
            cache: Mutex::new(Store::new(max_values, None)),
        }
    }

    /// Also retain code by hash under a requested-backing byte cap.
    pub fn with_code_cache(max_values: NonZeroUsize, max_code_bytes: NonZeroUsize) -> Self {
        Self {
            cache: Mutex::new(Store::new(max_values, Some(max_code_bytes))),
        }
    }

    /// Place explicit requested-backing caps on state and retained bytecode.
    pub fn with_byte_caps(
        max_values: NonZeroUsize,
        state_bytes: NonZeroUsize,
        code_bytes: NonZeroUsize,
    ) -> Self {
        Self {
            cache: Mutex::new(Store::with_caps(
                max_values,
                Some(state_bytes),
                Some(code_bytes),
            )),
        }
    }

    pub fn cache_usage(&self) -> Result<StateCacheUsage, Error> {
        Ok(self
            .cache
            .lock()
            .map_err(|_| Error::CacheUnavailable)?
            .usage())
    }

    pub fn new_head(&self, root: &TrustedRoot<Keccak>) -> Result<(), Error> {
        self.cache
            .lock()
            .map_err(|_| Error::CacheUnavailable)?
            .new_head(root.digest());
        Ok(())
    }

    pub fn cached_head(&self) -> Result<Option<Digest>, Error> {
        Ok(self
            .cache
            .lock()
            .map_err(|_| Error::CacheUnavailable)?
            .head())
    }

    pub fn evict(&self, root: Digest) -> Result<usize, Error> {
        Ok(self
            .cache
            .lock()
            .map_err(|_| Error::CacheUnavailable)?
            .evict(root))
    }

    pub fn account(
        &self,
        peers: &PeerPool,
        requester: Requester,
        root: &TrustedRoot<Keccak>,
        address: Address,
        deadline: Instant,
        counts: &mut WaveCounts,
    ) -> Result<Arc<Verified<Option<Account>>>, Error> {
        if let Some(account) = self.cached_account(root, address)? {
            return Ok(account);
        }
        let account = if let Some(seed) = peers
            .cover_seed()
            .filter(|_| requester == Requester::Caller)
        {
            let plan = AccountBatch::new(address, seed);
            let requests = plan.requests(root);
            peers.snap_verified(&requests, requester, deadline, counts, |replies| {
                plan.check(root, replies)
            })?
        } else {
            peers.snap_verified(
                &[account_request(root, address)],
                requester,
                deadline,
                counts,
                |replies| checked_account(root, &address, replies),
            )?
        };
        self.remember_account(address, account)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "who waits for the read goes beside the pool it is read from"
    )]
    pub fn storage(
        &self,
        peers: &PeerPool,
        requester: Requester,
        root: &TrustedRoot<Keccak>,
        address: Address,
        slot: Word,
        deadline: Instant,
        counts: &mut WaveCounts,
    ) -> Result<Arc<Verified<Word>>, Error> {
        // A verified slot is self-contained. Only a miss needs the account,
        // and only a peer request needs the secure address and slot keys.
        let account = {
            let cache = self.cache.lock().map_err(|_| Error::CacheUnavailable)?;
            if let Some(cached) = cache.storage(root.digest(), address, slot) {
                drop(cache);
                crate::request_trace::cache("storage", "hit");
                return Ok(cached);
            }
            cache.account(root.digest(), address)
        };
        crate::request_trace::cache("storage", "miss");
        crate::request_trace::cache("account", if account.is_some() { "hit" } else { "miss" });
        let value = if let Some(account) = account {
            if account
                .value()
                .is_none_or(|value| value.storage_root == Keccak.hash(EMPTY_TRIE))
            {
                proof::storage(root, &account, &slot, None)?
            } else {
                let key = Keccak.hash(&slot);
                let request = storage_request(root, address, &key);
                peers.snap(&[request], requester, deadline, counts, |replies| {
                    let [reply] = replies else {
                        return Err(ReplyError::Shape);
                    };
                    Ok(proof::storage(root, &account, &slot, Some(reply))?)
                })?
            }
        } else {
            let key = Keccak.hash(&slot);
            let account_key = Keccak.hash(&address);
            let (account, storage) = peers.snap(
                &[
                    account_range(root, account_key),
                    storage_range(root, account_key, &key),
                ],
                requester,
                deadline,
                counts,
                |replies| {
                    let [account, storage] = replies else {
                        return Err(ReplyError::Shape);
                    };
                    let account = proof::account(root, &address, account)?;
                    let storage = proof::storage(root, &account, &slot, Some(storage))?;
                    Ok((account, storage))
                },
            )?;
            self.remember_account(address, account)?;
            storage
        };
        let value = Arc::new(value);
        // A full cache refuses retention while a checked response can still be served.
        let _ = self
            .cache
            .lock()
            .map_err(|_| Error::CacheUnavailable)?
            .admit_storage(address, slot, Arc::clone(&value));
        Ok(value)
    }

    /// Borrow a checked code value for immediate use. Reuse an owned token at
    /// its root, or recheck its bytecode against the requested root's account.
    #[allow(
        clippy::too_many_arguments,
        reason = "who waits for the read goes beside the pool it is read from"
    )]
    pub fn with_code<T>(
        &self,
        peers: &PeerPool,
        requester: Requester,
        root: &TrustedRoot<Keccak>,
        address: Address,
        deadline: Instant,
        counts: &mut WaveCounts,
        consume: impl FnOnce(Code<'_>) -> T,
    ) -> Result<T, Error> {
        let (account, predicted_code) = if let Some(account) = self.cached_account(root, address)? {
            (account, None)
        } else {
            let prediction = self
                .cache
                .lock()
                .map_err(|_| Error::CacheUnavailable)?
                .uncached_prior_code_hash(root.digest(), address)
                .filter(|hash| *hash != Keccak.hash(&[]));
            let mut requests = vec![account_request(root, address)];
            if let Some(hash) = prediction {
                // Wave-local IDs distinguish these two concurrently sent messages.
                requests.push(code_request(hash, 1));
            }
            let (account, code) =
                peers.snap(&requests, requester, deadline, counts, |replies| {
                    let (reply, code) = match (prediction, replies) {
                        (None, [account]) => (account, None),
                        (Some(_), [account, code]) => (account, Some(code)),
                        _ => return Err(ReplyError::Shape),
                    };
                    let account = proof::account(root, &address, reply)?;
                    let code = predicted_code_bytes(account.value().as_ref(), prediction, code)?
                        .map(|bytes| CheckedCode::verify(root, &account, bytes))
                        .transpose()?;
                    Ok((account, code))
                })?;
            (self.remember_account(address, account)?, code)
        };
        let Some(fields) = account.value() else {
            return Ok(consume(Code(CodeValue::Absent(&account))));
        };
        let hash = fields.code_hash;
        let code = if let Some(code) = predicted_code {
            crate::request_trace::cache("code", "miss");
            code
        } else {
            let cached = self
                .cache
                .lock()
                .map_err(|_| Error::CacheUnavailable)?
                .code(hash);
            crate::request_trace::cache("code", if cached.is_some() { "hit" } else { "miss" });
            if let Some(code) = cached.as_deref() {
                let code = if code.root() == root.digest() && code.root() == account.root() {
                    CodeValue::Owned(code)
                } else {
                    CodeValue::Borrowed(proof::code(root, &account, code.value())?)
                };
                return Ok(consume(Code(code)));
            }
            if hash == Keccak.hash(&[]) {
                let code = proof::code(root, &account, &[])?;
                return Ok(consume(Code(CodeValue::Borrowed(code))));
            }
            peers.snap(
                &[code_request(hash, 0)],
                requester,
                deadline,
                counts,
                |replies| {
                    let [reply] = replies else {
                        return Err(ReplyError::Shape);
                    };
                    let bytes = code_bytes(reply)?.ok_or(ReplyError::MissingCode)?;
                    CheckedCode::verify(root, &account, bytes)
                },
            )?
        };
        let code = self
            .cache
            .lock()
            .map_err(|_| Error::CacheUnavailable)?
            .retain_code(code);
        Ok(consume(Code(CodeValue::Owned(&code))))
    }

    fn cached_account(
        &self,
        root: &TrustedRoot<Keccak>,
        address: Address,
    ) -> Result<Option<Arc<Verified<Option<Account>>>>, Error> {
        let account = self
            .cache
            .lock()
            .map_err(|_| Error::CacheUnavailable)?
            .account(root.digest(), address);
        crate::request_trace::cache("account", if account.is_some() { "hit" } else { "miss" });
        Ok(account)
    }

    fn remember_account(
        &self,
        address: Address,
        account: Verified<Option<Account>>,
    ) -> Result<Arc<Verified<Option<Account>>>, Error> {
        let account = Arc::new(account);
        let _ = self
            .cache
            .lock()
            .map_err(|_| Error::CacheUnavailable)?
            .admit_account(address, Arc::clone(&account));
        Ok(account)
    }
}

// Randomness is supplied by the caller. Retries keep the same group and
// position. Check every reply under the one root and retain only the real one.
struct AccountBatch {
    addresses: [Address; crate::privacy::ACCOUNT_BATCH],
    real: usize,
}

impl AccountBatch {
    // Per-start secret, independent of the node key. Keep cover addresses
    // stable across blocks so intersection does not immediately reveal the
    // sole repeated address. All fields of the hash input have fixed width.
    fn new(address: Address, seed: &[u8; 32]) -> Self {
        let mut hash = Keccak256::new();
        hash.update(b"litepulse/account-cover/v1");
        hash.update(seed);
        hash.update(address);
        let mut addresses = [address; crate::privacy::ACCOUNT_BATCH];
        let mut real = 0;
        for (i, slot) in addresses[..3].iter_mut().enumerate() {
            let digest = hash.clone().chain_update([i as u8]).finalize();
            slot.copy_from_slice(&digest[..20]);
            if i == 0 {
                real = usize::from(digest[20] & 3);
            }
        }
        addresses.swap(3, real);
        Self { addresses, real }
    }

    fn requests(&self, root: &TrustedRoot<Keccak>) -> [Snap<'static>; 4] {
        std::array::from_fn(|i| {
            let mut request = account_request(root, self.addresses[i]);
            if let Snap::GetAccountRange { id, .. } = &mut request {
                *id = i as u64;
            }
            request
        })
    }

    fn check(
        &self,
        root: &TrustedRoot<Keccak>,
        replies: &[Snap<'_>],
    ) -> Result<Verified<Option<Account>>, ReplyError> {
        if replies.len() != self.addresses.len() {
            return Err(ReplyError::Shape);
        }
        let mut result = None;
        for (i, (address, reply)) in self.addresses.iter().zip(replies).enumerate() {
            if reply.request_id() != i as u64 {
                return Err(ReplyError::Shape);
            }
            let checked = proof::account(root, address, reply)?;
            if i == self.real {
                result = Some(checked);
            }
        }
        result.ok_or(ReplyError::Shape)
    }
}

pub(crate) fn checked_account(
    root: &TrustedRoot<Keccak>,
    address: &Address,
    replies: &[Snap<'_>],
) -> Result<Verified<Option<Account>>, ReplyError> {
    let [reply] = replies else {
        return Err(ReplyError::Shape);
    };
    Ok(proof::account(root, address, reply)?)
}

pub(crate) fn account_request(root: &TrustedRoot<Keccak>, address: Address) -> Snap<'static> {
    account_range(root, Keccak.hash(&address))
}

fn account_range(root: &TrustedRoot<Keccak>, key: Digest) -> Snap<'static> {
    Snap::GetAccountRange {
        id: 0,
        root: root.digest(),
        origin: key,
        limit: key,
        bytes: ONE_KEY,
    }
}

fn storage_request<'a>(root: &TrustedRoot<Keccak>, address: Address, key: &'a Digest) -> Snap<'a> {
    storage_range(root, Keccak.hash(&address), key)
}

fn storage_range<'a>(root: &TrustedRoot<Keccak>, account_key: Digest, key: &'a Digest) -> Snap<'a> {
    Snap::GetStorageRanges {
        id: 1,
        root: root.digest(),
        accounts: vec![account_key],
        origin: key,
        limit: key,
        bytes: ONE_KEY,
    }
}

fn code_request(hash: Digest, id: u64) -> Snap<'static> {
    Snap::GetByteCodes {
        id,
        hashes: vec![hash],
        bytes: CODE_RESPONSE_BYTES,
    }
}

fn predicted_code_bytes<'a>(
    current: Option<&Account>,
    prediction: Option<Digest>,
    reply: Option<&Snap<'a>>,
) -> Result<Option<&'a [u8]>, ReplyError> {
    match (current, prediction, reply) {
        (Some(account), Some(hash), Some(reply)) if account.code_hash == hash => code_bytes(reply),
        _ => Ok(None),
    }
}

fn code_bytes<'a>(reply: &Snap<'a>) -> Result<Option<&'a [u8]>, ReplyError> {
    match reply {
        Snap::ByteCodes { codes, .. } => match codes.as_slice() {
            [] => Ok(None),
            [code] => Ok(Some(*code)),
            _ => Err(ReplyError::Shape),
        },
        _ => Err(ReplyError::Shape),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_cover_is_stable_and_checks_every_reply() {
        let address = [9; 20];
        let group = AccountBatch::new(address, &[1; 32]);
        assert_eq!(
            group.addresses,
            AccountBatch::new(address, &[1; 32]).addresses
        );
        assert_ne!(
            group.addresses,
            AccountBatch::new(address, &[2; 32]).addresses
        );
        assert_eq!(group.addresses[group.real], address);
        let (_, root) = crate::head::fixture_state_root(Keccak.hash(EMPTY_TRIE));
        let requests = group.requests(&root);
        for (i, request) in requests.iter().enumerate() {
            assert_eq!(request.request_id(), i as u64);
            let Snap::GetAccountRange { origin, limit, .. } = request else {
                panic!()
            };
            assert_eq!(origin, limit);
            assert_eq!(*origin, Keccak.hash(&group.addresses[i]));
        }
        let mut replies: Vec<_> = (0..4)
            .map(|id| Snap::AccountRange {
                id,
                accounts: vec![],
                proof: vec![],
            })
            .collect();
        assert!(group.check(&root, &replies).unwrap().value().is_none());
        assert!(group.check(&root, &replies[..3]).is_err());
        replies.swap(0, 1);
        assert!(group.check(&root, &replies).is_err());
        replies.swap(0, 1);
        let decoy = (group.real + 1) % 4;
        replies[decoy] = Snap::ByteCodes {
            id: decoy as u64,
            codes: vec![],
        };
        assert!(group.check(&root, &replies).is_err());
    }

    #[test]
    fn rpc_renderer_refuses_a_checked_value_for_a_different_pinned_root() {
        let (_, root) = crate::head::fixture_state_root(Keccak.hash(EMPTY_TRIE));
        let token = root.verify_account(&[0; 20], &[]).unwrap();
        let value = StateValue::Balance(&token);
        let pinned = root.digest();
        assert_eq!(value.quantity_or_data_at(&pinned).unwrap(), "0x0");

        let mut foreign = pinned;
        *foreign.last_mut().unwrap() ^= 1;
        assert!(matches!(
            value.quantity_or_data_at(&foreign),
            Err(Error::Proof(ReplyError::Verification(
                proof::Error::Kernel(litepulse_verify::consensus::Error::DifferentRoot)
            )))
        ));
    }

    #[test]
    fn predicted_code_is_used_only_for_the_current_accounts_hash() {
        let previous = [0x60, 0x00];
        let predicted_hash = Keccak.hash(&previous);
        let prediction = Some(predicted_hash);
        let changed = Account {
            nonce: 0,
            balance: Word::default(),
            storage_root: Keccak.hash(EMPTY_TRIE),
            code_hash: Keccak.hash(&[0x60, 0x01]),
        };
        let unchanged = Account {
            code_hash: predicted_hash,
            ..changed
        };
        let reply = Snap::ByteCodes {
            id: 1,
            codes: vec![previous.as_slice()],
        };
        assert_eq!(
            predicted_code_bytes(Some(&changed), prediction, Some(&reply)).unwrap(),
            None
        );
        assert_eq!(
            predicted_code_bytes(None, prediction, Some(&reply)).unwrap(),
            None
        );
        assert_eq!(
            predicted_code_bytes(Some(&unchanged), prediction, Some(&reply)).unwrap(),
            Some(previous.as_slice())
        );
    }
}
