//! Hydrate the verified inputs of one execution from grouped SNAP reads.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
    time::Instant,
};

use super::{
    CheckedCode, Error, Keccak, Reader, ReplyError, account_request, code_bytes, code_request,
    proof, storage_request, store::Store,
};
use crate::{
    discover::ReadKey,
    peers::{PeerPool, Requester, WaveCounts},
};
use litepulse_verify::{
    consensus::{TrustedRoot, Verified},
    state::{Account, Address, Word},
    trie::{Digest, EMPTY_TRIE, Hasher},
};
use litepulse_wire::messages::Snap;

/// The execution retains these tokens even if the shared store is full.
#[derive(Default)]
pub(crate) struct Witness {
    pub(crate) accounts: HashMap<Address, Arc<Verified<Option<Account>>>>,
    pub(crate) slots: HashMap<(Address, Word), Arc<Verified<Word>>>,
    pub(crate) codes: HashMap<Digest, Arc<Verified<Vec<u8>>>>,
}

impl Witness {
    fn keep_root(&mut self, root: Digest) {
        self.accounts.retain(|_, value| value.root() == root);
        self.slots.retain(|_, value| value.root() == root);
        self.codes.retain(|_, value| value.root() == root);
    }
}

struct SlotRead {
    address: Address,
    slot: Word,
    secure_key: Option<Digest>,
}

enum CodeSource {
    Held(Arc<Verified<Vec<u8>>>),
    Empty,
    Peer,
}

struct CodeRead {
    hash: Digest,
    source: CodeSource,
}

struct Plan {
    accounts: BTreeSet<Address>,
    slots: Vec<SlotRead>,
    codes: Vec<CodeRead>,
}

enum CodeResult {
    Held(Digest, Arc<Verified<Vec<u8>>>),
    Checked(CheckedCode),
}

#[derive(Default)]
struct Group {
    accounts: BTreeMap<Address, Verified<Option<Account>>>,
    slots: Vec<((Address, Word), Verified<Word>)>,
    codes: Vec<CodeResult>,
}

impl Reader {
    #[allow(
        clippy::too_many_arguments,
        reason = "who waits for the read goes beside the pool it is read from"
    )]
    pub(crate) fn hydrate(
        &self,
        peers: &PeerPool,
        requester: Requester,
        root: &TrustedRoot<Keccak>,
        keys: &[ReadKey],
        witness: &mut Witness,
        deadline: Instant,
        counts: &mut WaveCounts,
    ) -> Result<(), Error> {
        let digest = root.digest();
        witness.keep_root(digest);
        let plan = {
            let cache = self.cache.lock().map_err(|_| Error::CacheUnavailable)?;
            Plan::prepare(digest, keys, witness, &cache)
        };
        if plan.accounts.is_empty() && plan.slots.is_empty() && plan.codes.is_empty() {
            return Ok(());
        }
        let requests = plan.requests(root).map_err(Error::Proof)?;
        let group = if requests.is_empty() {
            plan.verify(root, witness, &[]).map_err(Error::Proof)?
        } else {
            peers.snap(&requests, requester, deadline, counts, |replies| {
                plan.verify(root, witness, replies)
            })?
        };
        let mut cache = self.cache.lock().map_err(|_| Error::CacheUnavailable)?;
        group.admit(witness, &mut cache);
        Ok(())
    }
}

impl Plan {
    fn prepare(root: Digest, keys: &[ReadKey], witness: &mut Witness, cache: &Store) -> Self {
        let mut accounts = BTreeSet::new();
        let mut slots = BTreeSet::new();
        let mut codes = BTreeSet::new();
        for &key in keys {
            match key {
                ReadKey::Account(address) => {
                    accounts.insert(address);
                }
                ReadKey::Storage(address, slot) => {
                    slots.insert((address, slot));
                }
                ReadKey::Code(hash) => {
                    codes.insert(hash);
                }
                ReadKey::BlockHash(_) => {}
            }
        }

        slots.retain(|&(address, slot)| {
            if witness.slots.contains_key(&(address, slot)) {
                crate::request_trace::cache("storage", "hit");
                return false;
            }
            if let Some(value) = cache.storage(root, address, slot) {
                crate::request_trace::cache("storage", "hit");
                witness.slots.insert((address, slot), value);
                return false;
            }
            crate::request_trace::cache("storage", "miss");
            accounts.insert(address);
            true
        });
        accounts.retain(|&address| {
            if witness.accounts.contains_key(&address) {
                crate::request_trace::cache("account", "hit");
                return false;
            }
            if let Some(account) = cache.account(root, address) {
                crate::request_trace::cache("account", "hit");
                witness.accounts.insert(address, account);
                return false;
            }
            crate::request_trace::cache("account", "miss");
            true
        });
        let slots = if slots.is_empty() {
            Vec::new()
        } else {
            let empty_storage = Keccak.hash(EMPTY_TRIE);
            slots
                .into_iter()
                .map(|(address, slot)| {
                    let needs_reply = witness.accounts.get(&address).is_none_or(|account| {
                        account
                            .value()
                            .is_some_and(|fields| fields.storage_root != empty_storage)
                    });
                    SlotRead {
                        address,
                        slot,
                        secure_key: needs_reply.then(|| Keccak.hash(&slot)),
                    }
                })
                .collect()
        };

        codes.retain(|hash| !witness.codes.contains_key(hash));
        if accounts.is_empty() && !codes.is_empty() {
            let current: HashSet<_> = witness
                .accounts
                .values()
                .filter_map(|account| account.value().as_ref().map(|fields| fields.code_hash))
                .collect();
            codes.retain(|hash| current.contains(hash));
        }
        let codes = if codes.is_empty() {
            Vec::new()
        } else {
            let empty_code = Keccak.hash(&[]);
            codes
                .into_iter()
                .map(|hash| CodeRead {
                    hash,
                    source: match cache.code(hash) {
                        Some(code) => {
                            crate::request_trace::cache("code", "hit");
                            CodeSource::Held(code)
                        }
                        None if hash == empty_code => CodeSource::Empty,
                        None => {
                            crate::request_trace::cache("code", "miss");
                            CodeSource::Peer
                        }
                    },
                })
                .collect()
        };
        Self {
            accounts,
            slots,
            codes,
        }
    }

    fn requests<'a>(&'a self, root: &TrustedRoot<Keccak>) -> Result<Vec<Snap<'a>>, ReplyError> {
        let accounts = self
            .accounts
            .iter()
            .map(|&address| -> Snap<'a> { account_request(root, address) });
        let slots = self.slots.iter().filter_map(|read| {
            Some(storage_request(
                root,
                read.address,
                read.secure_key.as_ref()?,
            ))
        });
        // A singleton response identifies the requested digest even if a peer omits blobs.
        let codes = self
            .codes
            .iter()
            .filter(|read| matches!(&read.source, CodeSource::Peer))
            .map(|read| -> Snap<'a> { code_request(read.hash, 0) });
        accounts
            .chain(slots)
            .chain(codes)
            .enumerate()
            .map(|(index, mut request)| {
                let id = match &mut request {
                    Snap::GetAccountRange { id, .. }
                    | Snap::GetStorageRanges { id, .. }
                    | Snap::GetByteCodes { id, .. } => id,
                    _ => return Err(ReplyError::Shape),
                };
                *id = u64::try_from(index).map_err(|_| ReplyError::Shape)?;
                Ok(request)
            })
            .collect()
    }

    fn verify(
        &self,
        root: &TrustedRoot<Keccak>,
        witness: &Witness,
        replies: &[Snap<'_>],
    ) -> Result<Group, ReplyError> {
        let mut replies = replies.iter();
        let mut group = Group::default();
        for &address in &self.accounts {
            let reply = replies.next().ok_or(ReplyError::Shape)?;
            group
                .accounts
                .insert(address, proof::account(root, &address, reply)?);
        }
        for read in &self.slots {
            let account = group
                .accounts
                .get(&read.address)
                .or_else(|| witness.accounts.get(&read.address).map(Arc::as_ref))
                .ok_or(ReplyError::Shape)?;
            let reply = if read.secure_key.is_some() {
                Some(replies.next().ok_or(ReplyError::Shape)?)
            } else {
                None
            };
            let value = proof::storage(root, account, &read.slot, reply)?;
            group.slots.push(((read.address, read.slot), value));
        }

        if !self.codes.is_empty() {
            let accounts_by_code: HashMap<_, _> = witness
                .accounts
                .values()
                .map(Arc::as_ref)
                .chain(group.accounts.values())
                .filter_map(|account| {
                    account
                        .value()
                        .as_ref()
                        .map(|fields| (fields.code_hash, account))
                })
                .collect();
            for read in &self.codes {
                let reply = if matches!(&read.source, CodeSource::Peer) {
                    Some(replies.next().ok_or(ReplyError::Shape)?)
                } else {
                    None
                };
                let Some(&account) = accounts_by_code.get(&read.hash) else {
                    // A remembered hash refers to whichever code the account had at the old root.
                    continue;
                };
                let code = match &read.source {
                    CodeSource::Held(token)
                        if token.root() == root.digest() && token.root() == account.root() =>
                    {
                        CodeResult::Held(read.hash, Arc::clone(token))
                    }
                    CodeSource::Held(token) => {
                        CodeResult::Checked(CheckedCode::verify(root, account, token.value())?)
                    }
                    CodeSource::Empty => {
                        CodeResult::Checked(CheckedCode::verify(root, account, &[])?)
                    }
                    CodeSource::Peer => {
                        let bytes = code_bytes(reply.ok_or(ReplyError::Shape)?)?
                            .ok_or(ReplyError::MissingCode)?;
                        CodeResult::Checked(CheckedCode::verify(root, account, bytes)?)
                    }
                };
                group.codes.push(code);
            }
        }
        if replies.next().is_some() {
            return Err(ReplyError::Shape);
        }
        Ok(group)
    }
}

impl Group {
    fn admit(self, witness: &mut Witness, cache: &mut Store) {
        for (address, value) in self.accounts {
            let value = Arc::new(value);
            let _ = cache.admit_account(address, Arc::clone(&value));
            witness.accounts.insert(address, value);
        }
        for ((address, slot), value) in self.slots {
            let value = Arc::new(value);
            let _ = cache.admit_storage(address, slot, Arc::clone(&value));
            witness.slots.insert((address, slot), value);
        }
        for code in self.codes {
            let (hash, token) = match code {
                CodeResult::Held(hash, token) => (hash, token),
                CodeResult::Checked(code) => (code.hash, cache.retain_code(code)),
            };
            witness.codes.insert(hash, token);
        }
    }
}
