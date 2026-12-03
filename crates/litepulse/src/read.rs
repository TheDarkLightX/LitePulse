//! Root-scoped proof reads. Callers supply a root issued by the kernel.

mod proof;
mod store;

use std::{
    fmt,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::Instant,
};

use litepulse_verify::{
    consensus::{TrustedRoot, Verified},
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
    Present(Verified<&'a [u8]>),
}

pub struct Code<'a>(CodeValue<'a>);

impl Code<'_> {
    pub fn root(&self) -> Digest {
        match &self.0 {
            CodeValue::Absent(account) => account.root(),
            CodeValue::Present(code) => code.root(),
        }
    }

    pub fn bytes(&self) -> &[u8] {
        match &self.0 {
            CodeValue::Absent(_) => &[],
            CodeValue::Present(code) => code.value(),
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
    Balance(&'a Verified<Option<Account>>),
    Nonce(&'a Verified<Option<Account>>),
    Storage(&'a Verified<Word>),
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

pub struct Reader {
    cache: Mutex<Store>,
}

impl Reader {
    pub fn new(max_values: NonZeroUsize) -> Self {
        Self {
            cache: Mutex::new(Store::new(max_values)),
        }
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
    ) -> Result<Arc<Verified<Option<Account>>>, Error> {
        if let Some(account) = self.cached_account(root, address)? {
            return Ok(account);
        }
        let account = peers.snap_verified(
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
        self.remember_account(address, account)
    }

    pub fn storage(
        &self,
        peers: &PeerPool,
        root: &TrustedRoot<Keccak>,
        address: Address,
        slot: Word,
        deadline: Instant,
        counts: &mut WaveCounts,
    ) -> Result<Arc<Verified<Word>>, Error> {
        let (cached, account) = {
            let cache = self.cache.lock().map_err(|_| Error::CacheUnavailable)?;
            (
                cache.storage(root.digest(), address, slot),
                cache.account(root.digest(), address),
            )
        };
        if let Some(cached) = cached {
            return Ok(cached);
        }
        let key = Keccak.hash(&slot);
        let request = storage_request(root, address, &key);
        let value = if let Some(account) = account {
            if account
                .value()
                .is_none_or(|value| value.storage_root == Keccak.hash(EMPTY_TRIE))
            {
                proof::storage(root, &account, &slot, None)?
            } else {
                peers.snap(&[request], deadline, counts, |replies| {
                    let [reply] = replies else {
                        return Err(ReplyError::Shape);
                    };
                    Ok(proof::storage(root, &account, &slot, Some(reply))?)
                })?
            }
        } else {
            let (account, storage) = peers.snap(
                &[account_request(root, address), request],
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

    /// Borrow a checked code value for immediate use. The kernel currently
    /// issues borrowed code and the other checked values can live in the cache.
    pub fn with_code<T>(
        &self,
        peers: &PeerPool,
        root: &TrustedRoot<Keccak>,
        address: Address,
        deadline: Instant,
        counts: &mut WaveCounts,
        consume: impl FnOnce(Code<'_>) -> T,
    ) -> Result<T, Error> {
        let empty = Keccak.hash(&[]);
        let (account, predicted_bytes) =
            if let Some(account) = self.cached_account(root, address)? {
                (account, None)
            } else {
                let prediction = self
                    .cache
                    .lock()
                    .map_err(|_| Error::CacheUnavailable)?
                    .prior_code_hash(root.digest(), address)
                    .filter(|hash| *hash != empty);
                let mut requests = vec![account_request(root, address)];
                if let Some(hash) = prediction {
                    // Wave-local IDs distinguish these two concurrently sent messages.
                    requests.push(code_request(hash, 1));
                }
                let (account, bytes) = peers.snap(&requests, deadline, counts, |replies| {
                    let (reply, code) = match (prediction, replies) {
                        (None, [account]) => (account, None),
                        (Some(_), [account, code]) => (account, Some(code)),
                        _ => return Err(ReplyError::Shape),
                    };
                    let account = proof::account(root, &address, reply)?;
                    let bytes = match (account.value(), prediction, code) {
                        (Some(value), Some(hash), Some(code)) if value.code_hash == hash => {
                            code_bytes(code)?
                                .map(|bytes| {
                                    proof::code(root, &account, bytes)?;
                                    Ok::<_, ReplyError>(bytes.to_vec())
                                })
                                .transpose()?
                        }
                        _ => None,
                    };
                    Ok((account, bytes))
                })?;
                (self.remember_account(address, account)?, bytes)
            };
        let Some(fields) = account.value() else {
            return Ok(consume(Code(CodeValue::Absent(&account))));
        };
        let bytes = match predicted_bytes {
            Some(bytes) => bytes,
            None if fields.code_hash == empty => Vec::new(),
            None => peers.snap(
                &[code_request(fields.code_hash, 0)],
                deadline,
                counts,
                |replies| {
                    let [reply] = replies else {
                        return Err(ReplyError::Shape);
                    };
                    let bytes = code_bytes(reply)?.ok_or(ReplyError::MissingCode)?;
                    proof::code(root, &account, bytes)?;
                    Ok(bytes.to_vec())
                },
            )?,
        };
        let code = proof::code(root, &account, &bytes)?;
        Ok(consume(Code(CodeValue::Present(code))))
    }

    fn cached_account(
        &self,
        root: &TrustedRoot<Keccak>,
        address: Address,
    ) -> Result<Option<Arc<Verified<Option<Account>>>>, Error> {
        Ok(self
            .cache
            .lock()
            .map_err(|_| Error::CacheUnavailable)?
            .account(root.digest(), address))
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
