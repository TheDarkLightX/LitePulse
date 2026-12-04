//! Root-scoped proof reads. Callers supply a root issued by the kernel.

mod group;
mod proof;
#[cfg(test)]
mod reuse_tests;

pub(crate) use group::Witness;
mod store;

use std::{
    fmt,
    num::NonZeroUsize,
    sync::{Arc, LazyLock, Mutex},
    time::Instant,
};

use litepulse_verify::{
    consensus::{TrustedRoot, Verified, VerifiedAccount, VerifiedStorage},
    state::{Account, Address, Word},
    trie::{Digest, EMPTY_TRIE, Hasher},
};
use litepulse_wire::messages::Snap;
use sha3::{Digest as _, Keccak256};

use crate::peers::{PeerPool, PoolError, WaveCounts};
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

static EMPTY_STORAGE_ROOT: LazyLock<Digest> = LazyLock::new(|| Keccak.hash(EMPTY_TRIE));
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
    Absent(&'a VerifiedAccount),
    Borrowed(Verified<&'a [u8]>),
}

pub struct Code<'a>(CodeValue<'a>);

impl Code<'_> {
    pub fn root(&self) -> Digest {
        match &self.0 {
            CodeValue::Absent(account) => account.root(),
            CodeValue::Borrowed(code) => code.root(),
        }
    }

    pub fn bytes(&self) -> &[u8] {
        match &self.0 {
            CodeValue::Absent(_) => &[],
            CodeValue::Borrowed(code) => code.value(),
        }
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
    Balance(&'a VerifiedAccount),
    Nonce(&'a VerifiedAccount),
    Storage(&'a VerifiedStorage),
    Code(Code<'a>),
}

impl StateValue<'_> {
    pub fn quantity_or_data(&self) -> String {
        match self {
            Self::Balance(account) => {
                let value = account
                    .value()
                    .as_ref()
                    .map_or(Word::default(), |account| account.balance);
                let hex = hex::encode(value);
                let significant = hex.trim_start_matches('0');
                if significant.is_empty() {
                    "0x0".to_owned()
                } else {
                    format!("0x{significant}")
                }
            }
            Self::Nonce(account) => {
                let nonce = account.value().as_ref().map_or(0, |account| account.nonce);
                format!("0x{nonce:x}")
            }
            Self::Storage(slot) => format!("0x{}", hex::encode(slot.value())),
            Self::Code(code) => format!("0x{}", hex::encode(code.bytes())),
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
    /// Retain checked accounts and storage commitments up to the requested entry count.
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
        root: &TrustedRoot<Keccak>,
        address: Address,
        deadline: Instant,
        counts: &mut WaveCounts,
    ) -> Result<Arc<VerifiedAccount>, Error> {
        if let Some(account) = self.cached_account(root, address)? {
            return Ok(account);
        }
        let account = peers.snap_verified_account(
            &[account_request(root, address)],
            deadline,
            counts,
            |replies| {
                let [reply] = replies else {
                    return Err(ReplyError::Shape);
                };
                Ok(proof::account(root, &address, reply)?)
            },
        )?;
        self.remember_account(account)
    }

    pub fn storage(
        &self,
        peers: &PeerPool,
        root: &TrustedRoot<Keccak>,
        address: Address,
        slot: Word,
        deadline: Instant,
        counts: &mut WaveCounts,
    ) -> Result<Arc<VerifiedStorage>, Error> {
        let (account, held, prior_storage) = {
            let cache = self.cache.lock().map_err(|_| Error::CacheUnavailable)?;
            let account = cache.account(root.digest(), address);
            let held = account
                .as_ref()
                .and_then(|account| cache.storage_for(account, slot));
            let prior_storage = account.is_none() && cache.has_prior_storage(address, slot);
            (account, held, prior_storage)
        };

        let value = if account.is_some() || prior_storage {
            let (account, held) = match account {
                Some(account) => (account, held),
                None => {
                    let account = peers.snap(
                        &[account_request(root, address)],
                        deadline,
                        counts,
                        |replies| {
                            let [reply] = replies else {
                                return Err(ReplyError::Shape);
                            };
                            Ok(proof::account(root, &address, reply)?)
                        },
                    )?;
                    let account = self.remember_account(account)?;
                    let held = self
                        .cache
                        .lock()
                        .map_err(|_| Error::CacheUnavailable)?
                        .storage_for(&account, slot);
                    (account, held)
                }
            };
            if let Some(value) = local_storage(root, &address, &account, &slot, held)? {
                return Ok(value);
            }

            let key = Keccak.hash(&slot);
            peers.snap(
                &[storage_request(root, address, &key)],
                deadline,
                counts,
                |replies| {
                    let [reply] = replies else {
                        return Err(ReplyError::Shape);
                    };
                    Ok(proof::storage(
                        root,
                        &address,
                        &account,
                        &slot,
                        Some(reply),
                    )?)
                },
            )?
        } else {
            // Keep cold reads in a single wave when there is nothing to reuse.
            let key = Keccak.hash(&slot);
            let (account, storage) = peers.snap(
                &[
                    account_request(root, address),
                    storage_request(root, address, &key),
                ],
                deadline,
                counts,
                |replies| {
                    let [account, storage] = replies else {
                        return Err(ReplyError::Shape);
                    };
                    let account = proof::account(root, &address, account)?;
                    let storage = proof::storage(root, &address, &account, &slot, Some(storage))?;
                    Ok((account, storage))
                },
            )?;
            self.remember_account(account)?;
            storage
        };
        let value = Arc::new(value);
        // A full cache refuses retention while a checked response can still be served.
        let _ = self
            .cache
            .lock()
            .map_err(|_| Error::CacheUnavailable)?
            .admit_storage(Arc::clone(&value));
        Ok(value)
    }

    /// Borrow bytecode after checking that the destination account commits to it.
    pub fn with_code<T>(
        &self,
        peers: &PeerPool,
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
            let (account, code) = peers.snap(&requests, deadline, counts, |replies| {
                let (reply, code) = match (prediction, replies) {
                    (None, [account]) => (account, None),
                    (Some(_), [account, code]) => (account, Some(code)),
                    _ => return Err(ReplyError::Shape),
                };
                let account = proof::account(root, &address, reply)?;
                let code = predicted_code_bytes(account.value().as_ref(), prediction, code)?
                    .map(|bytes| {
                        proof::code(root, &address, &account, bytes).map(|code| code.into_owned())
                    })
                    .transpose()?;
                Ok((account, code))
            })?;
            (self.remember_account(account)?, code)
        };
        let Some(fields) = account.value() else {
            return Ok(consume(Code(CodeValue::Absent(&account))));
        };
        let hash = fields.code_hash;
        let code = if let Some(code) = predicted_code {
            code
        } else {
            let cached = self
                .cache
                .lock()
                .map_err(|_| Error::CacheUnavailable)?
                .code(hash);
            if let Some(code) = cached.as_deref() {
                let bound = root
                    .reuse_code(&address, &account, code)
                    .map_err(proof::Error::Kernel)?;
                return Ok(consume(Code(CodeValue::Borrowed(bound))));
            }
            if hash == Keccak.hash(&[]) {
                let code = proof::code(root, &address, &account, &[])?;
                let bound = root
                    .reuse_code(&address, &account, &code)
                    .map_err(proof::Error::Kernel)?;
                return Ok(consume(Code(CodeValue::Borrowed(bound))));
            }
            peers.snap(&[code_request(hash, 0)], deadline, counts, |replies| {
                let [reply] = replies else {
                    return Err(ReplyError::Shape);
                };
                let bytes = code_bytes(reply)?.ok_or(ReplyError::MissingCode)?;
                Ok(proof::code(root, &address, &account, bytes)?.into_owned())
            })?
        };
        let code = self
            .cache
            .lock()
            .map_err(|_| Error::CacheUnavailable)?
            .retain_code(code);
        let bound = root
            .reuse_code(&address, &account, &*code)
            .map_err(proof::Error::Kernel)?;
        Ok(consume(Code(CodeValue::Borrowed(bound))))
    }

    fn cached_account(
        &self,
        root: &TrustedRoot<Keccak>,
        address: Address,
    ) -> Result<Option<Arc<VerifiedAccount>>, Error> {
        Ok(self
            .cache
            .lock()
            .map_err(|_| Error::CacheUnavailable)?
            .account(root.digest(), address))
    }

    fn remember_account(&self, account: VerifiedAccount) -> Result<Arc<VerifiedAccount>, Error> {
        let account = Arc::new(account);
        let _ = self
            .cache
            .lock()
            .map_err(|_| Error::CacheUnavailable)?
            .admit_account(Arc::clone(&account));
        Ok(account)
    }
}

fn local_storage(
    root: &TrustedRoot<Keccak>,
    address: &Address,
    account: &VerifiedAccount,
    slot: &Word,
    held: Option<Arc<VerifiedStorage>>,
) -> Result<Option<Arc<VerifiedStorage>>, proof::Error> {
    if let Some(held) = held {
        let value = root
            .reuse_storage(address, account, slot, &held)
            .map_err(proof::Error::Kernel)?;
        return Ok(Some(if held.root() == root.digest() {
            held
        } else {
            Arc::new(value)
        }));
    }
    if account
        .value()
        .is_none_or(|fields| fields.storage_root == *EMPTY_STORAGE_ROOT)
    {
        return Ok(Some(Arc::new(proof::storage(
            root, address, account, slot, None,
        )?)));
    }
    Ok(None)
}

fn account_request(root: &TrustedRoot<Keccak>, address: Address) -> Snap<'static> {
    let key = Keccak.hash(&address);
    Snap::GetAccountRange {
        id: 0,
        root: root.digest(),
        origin: key,
        limit: key,
        bytes: ONE_KEY,
    }
}

fn storage_request<'a>(root: &TrustedRoot<Keccak>, address: Address, key: &'a Digest) -> Snap<'a> {
    Snap::GetStorageRanges {
        id: 1,
        root: root.digest(),
        accounts: vec![Keccak.hash(&address)],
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
