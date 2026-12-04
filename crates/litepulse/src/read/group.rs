//! Hydrate the verified inputs of one execution from grouped SNAP reads.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Instant,
};

use super::{
    Error, Keccak, Reader, ReplyError, account_request, code_bytes, code_request, local_storage,
    proof, storage_from_reply, storage_request, store::Store,
};
use crate::{
    discover::ReadKey,
    peers::{PeerPool, WaveCounts},
};
use litepulse_verify::{
    consensus::{TrustedRoot, VerifiedAccount, VerifiedCode, VerifiedStorage},
    state::{Address, Word},
    trie::{Digest, Hasher},
};
use litepulse_wire::messages::Snap;

/// The execution retains these tokens even if the shared store is full.
#[derive(Default)]
pub(crate) struct Witness {
    pub(crate) accounts: HashMap<Address, Arc<VerifiedAccount>>,
    pub(crate) slots: HashMap<(Address, Word), Arc<VerifiedStorage>>,
    codes: HashMap<Digest, WitnessCode>,
}

struct WitnessCode {
    root: Digest,
    content: Arc<VerifiedCode<Vec<u8>>>,
}

impl Witness {
    fn keep_root(&mut self, root: Digest) {
        self.accounts.retain(|_, value| value.root() == root);
        self.slots.retain(|_, value| value.root() == root);
        self.codes.retain(|_, value| value.root == root);
    }

    pub(crate) fn code(&self, hash: &Digest) -> Option<&[u8]> {
        self.codes.get(hash).map(|value| value.content.bytes())
    }
}

struct SlotRead {
    address: Address,
    slot: Word,
    secure_key: Digest,
}

enum CodeSource {
    Held(Arc<VerifiedCode<Vec<u8>>>),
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
    Held(Arc<VerifiedCode<Vec<u8>>>),
    Checked(VerifiedCode<Vec<u8>>),
}

struct Group {
    root: Digest,
    accounts: BTreeMap<Address, VerifiedAccount>,
    slots: Vec<Arc<VerifiedStorage>>,
    codes: Vec<CodeResult>,
}

impl Reader {
    pub(crate) fn hydrate(
        &self,
        peers: &PeerPool,
        root: &TrustedRoot<Keccak>,
        keys: &[ReadKey],
        witness: &mut Witness,
        deadline: Instant,
        counts: &mut WaveCounts,
    ) -> Result<(), Error> {
        witness.keep_root(root.digest());
        let plan = {
            let cache = self.cache.lock().map_err(|_| Error::CacheUnavailable)?;
            Plan::prepare(root, keys, witness, &cache).map_err(Error::Proof)?
        };
        if plan.accounts.is_empty() && plan.slots.is_empty() && plan.codes.is_empty() {
            return Ok(());
        }
        let requests = plan.requests(root).map_err(Error::Proof)?;
        let group = if requests.is_empty() {
            plan.verify(root, witness, &[], &self.cache)
                .map_err(Error::Proof)?
        } else {
            peers.snap(&requests, deadline, counts, |replies| {
                plan.verify(root, witness, replies, &self.cache)
            })?
        };
        let mut cache = self.cache.lock().map_err(|_| Error::CacheUnavailable)?;
        group.admit(witness, &mut cache);
        Ok(())
    }
}

impl Plan {
    fn prepare(
        root: &TrustedRoot<Keccak>,
        keys: &[ReadKey],
        witness: &mut Witness,
        cache: &Store,
    ) -> Result<Self, ReplyError> {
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
                return false;
            }
            accounts.insert(address);
            true
        });
        accounts.retain(|&address| {
            if witness.accounts.contains_key(&address) {
                return false;
            }
            if let Some(account) = cache.account(root.digest(), address) {
                witness.accounts.insert(address, account);
                return false;
            }
            true
        });
        let mut requested_slots = Vec::new();
        for (address, slot) in slots {
            if let Some(account) = witness.accounts.get(&address) {
                let held = cache.storage_for(account, slot);
                if let Some(value) = local_storage(root, &address, account, &slot, held)? {
                    witness.slots.insert((address, slot), value);
                    continue;
                }
            }
            requested_slots.push(SlotRead {
                address,
                slot,
                secure_key: Keccak.hash(&slot),
            });
        }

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
                        Some(code) => CodeSource::Held(code),
                        None if hash == empty_code => CodeSource::Empty,
                        None => CodeSource::Peer,
                    },
                })
                .collect()
        };
        Ok(Self {
            accounts,
            slots: requested_slots,
            codes,
        })
    }

    fn requests<'a>(&'a self, root: &TrustedRoot<Keccak>) -> Result<Vec<Snap<'a>>, ReplyError> {
        let accounts = self
            .accounts
            .iter()
            .map(|&address| -> Snap<'a> { account_request(root, address) });
        let slots = self
            .slots
            .iter()
            .map(|read| storage_request(root, read.address, &read.secure_key));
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
        cache: &Mutex<Store>,
    ) -> Result<Group, ReplyError> {
        let mut replies = replies.iter();
        let mut group = Group {
            root: root.digest(),
            accounts: BTreeMap::new(),
            slots: Vec::new(),
            codes: Vec::new(),
        };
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
            let reply = replies.next().ok_or(ReplyError::Shape)?;
            let value = storage_from_reply(root, &read.address, account, &read.slot, reply, cache)?;
            group.slots.push(value);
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
                    CodeSource::Held(token) => {
                        root.reuse_code(account.address(), account, token)
                            .map_err(proof::Error::Kernel)?;
                        CodeResult::Held(Arc::clone(token))
                    }
                    CodeSource::Empty => CodeResult::Checked(
                        proof::code(root, account.address(), account, &[])?.into_owned(),
                    ),
                    CodeSource::Peer => {
                        let bytes = code_bytes(reply.ok_or(ReplyError::Shape)?)?
                            .ok_or(ReplyError::MissingCode)?;
                        CodeResult::Checked(
                            proof::code(root, account.address(), account, bytes)?.into_owned(),
                        )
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
            let _ = cache.admit_account(Arc::clone(&value));
            witness.accounts.insert(address, value);
        }
        for value in self.slots {
            let key = (*value.address(), *value.slot());
            let _ = cache.admit_storage(Arc::clone(&value));
            witness.slots.insert(key, value);
        }
        for code in self.codes {
            let content = match code {
                CodeResult::Held(token) => token,
                CodeResult::Checked(code) => cache.retain_code(code),
            };
            witness.codes.insert(
                content.code_hash(),
                WitnessCode {
                    root: self.root,
                    content,
                },
            );
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::head::fixture_header;
    use litepulse_verify::{rlp, trie::EMPTY_TRIE};
    use litepulse_wire::{
        messages::{Account as AccountRow, Slot},
        rlp::ListItem,
    };
    use std::num::NonZeroUsize;

    pub(in crate::read) const ADDRESS: Address = [0x41; 20];
    pub(in crate::read) const OTHER: Address = [0x42; 20];
    pub(in crate::read) const SLOT: Word = [0x43; 32];
    pub(in crate::read) const CODE: &[u8] = &[0x60, 0x00];
    pub(in crate::read) const REPLACEMENT: &[u8] = &[0x60, 0x01];

    fn bytes_list(fields: &[&[u8]]) -> Vec<u8> {
        let encoded: Vec<_> = fields
            .iter()
            .map(|bytes| rlp::encode_bytes(bytes).unwrap())
            .collect();
        let items: Vec<_> = encoded
            .iter()
            .map(|value| rlp::decode(value).unwrap())
            .collect();
        rlp::encode_list(&items).unwrap()
    }

    fn singleton(key: Digest, value: &[u8]) -> Digest {
        let path: Vec<_> = std::iter::once(0x20).chain(key).collect();
        Keccak.hash(&bytes_list(&[&path, value]))
    }

    pub(in crate::read) fn root(state: Digest) -> TrustedRoot<Keccak> {
        let wire = bytes_list(&[
            &[0; 32],
            &[0; 32],
            &[0; 20],
            &state,
            &[0; 32],
            &[0; 32],
            &[0; 256],
            &[],
            &[1],
            &[],
            &[],
            &[1],
            &[],
            &[0; 32],
            &[0; 8],
        ]);
        fixture_header(Keccak.hash(&wire), &wire)
            .unwrap()
            .trusted()
            .unwrap()
            .state_root()
    }

    pub(in crate::read) fn present(
        address: Address,
        nonce: u8,
        storage: &[u8],
        code: &[u8],
    ) -> (TrustedRoot<Keccak>, Vec<u8>) {
        let storage_root = singleton(Keccak.hash(&SLOT), storage);
        let account = bytes_list(&[&[nonce], &[], &storage_root, &Keccak.hash(code)]);
        let state = singleton(Keccak.hash(&address), &account);
        (root(state), account)
    }

    pub(in crate::read) fn account_reply(address: Address, account: Option<&[u8]>) -> Snap<'_> {
        Snap::AccountRange {
            id: 0,
            accounts: account
                .map(|value| AccountRow {
                    hash: Keccak.hash(&address),
                    body: ListItem::decode(value).unwrap(),
                })
                .into_iter()
                .collect(),
            proof: Vec::new(),
        }
    }

    pub(in crate::read) fn storage_reply(id: u64, value: &[u8]) -> Snap<'_> {
        Snap::StorageRanges {
            id,
            slots: vec![vec![Slot {
                hash: Keccak.hash(&SLOT),
                body: value,
            }]],
            proof: Vec::new(),
        }
    }

    fn seed(cache: &Mutex<Store>, witness: &mut Witness) -> TrustedRoot<Keccak> {
        let (root, account) = present(ADDRESS, 1, &[7], CODE);
        let keys = [
            ReadKey::Storage(ADDRESS, SLOT),
            ReadKey::Code(Keccak.hash(CODE)),
        ];
        let plan = Plan::prepare(&root, &keys, witness, &cache.lock().unwrap()).unwrap();
        assert!(matches!(
            plan.requests(&root).unwrap().as_slice(),
            [
                Snap::GetAccountRange { id: 0, .. },
                Snap::GetStorageRanges { id: 1, .. },
                Snap::GetByteCodes { id: 2, .. },
            ]
        ));
        let replies = [
            account_reply(ADDRESS, Some(&account)),
            storage_reply(1, &[7]),
            Snap::ByteCodes {
                id: 2,
                codes: vec![CODE],
            },
        ];
        plan.verify(&root, witness, &replies, cache)
            .unwrap()
            .admit(witness, &mut cache.lock().unwrap());
        root
    }

    #[test]
    fn grouped_reads_rebind_storage_and_share_code_with_checked_accounts() {
        let cache = Mutex::new(Store::new(
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(4096),
        ));
        let mut witness = Witness::default();
        let prior = seed(&cache, &mut witness);
        let hash = Keccak.hash(CODE);
        let held = Arc::clone(&witness.codes[&hash].content);
        let (next, account) = present(ADDRESS, 2, &[7], CODE);
        assert_ne!(prior.digest(), next.digest());

        witness.keep_root(next.digest());
        assert!(witness.code(&hash).is_none());
        let keys = [ReadKey::Storage(ADDRESS, SLOT), ReadKey::Code(hash)];
        let plan = Plan::prepare(&next, &keys, &mut witness, &cache.lock().unwrap()).unwrap();
        assert!(matches!(
            plan.requests(&next).unwrap().as_slice(),
            [
                Snap::GetAccountRange { id: 0, .. },
                Snap::GetStorageRanges { id: 1, .. }
            ]
        ));

        // The retained slot can replace a redundant reply only after the
        // new account has been verified against the destination root.
        let (_, prior_account) = present(ADDRESS, 1, &[7], CODE);
        let stale = [
            account_reply(ADDRESS, Some(&prior_account)),
            storage_reply(1, &[7]),
        ];
        assert!(plan.verify(&next, &witness, &stale, &cache).is_err());
        let replies = [
            account_reply(ADDRESS, Some(&account)),
            storage_reply(1, &[9]),
        ];
        {
            let _busy_cache = cache.lock().unwrap();
            // A busy cache needs a valid storage proof from the same wave.
            assert!(plan.verify(&next, &witness, &replies, &cache).is_err());
        }
        plan.verify(&next, &witness, &replies, &cache)
            .unwrap()
            .admit(&mut witness, &mut cache.lock().unwrap());
        let value = &witness.slots[&(ADDRESS, SLOT)];
        assert_eq!(value.root(), next.digest());
        assert_eq!(value.value()[31], 7);
        assert!(Arc::ptr_eq(&held, &witness.codes[&hash].content));

        // Keep the verified destination account but require a new slot read.
        witness.slots.clear();
        let warm = Plan::prepare(&next, &keys, &mut witness, &cache.lock().unwrap()).unwrap();
        assert!(warm.requests(&next).unwrap().is_empty());
        assert_eq!(witness.slots[&(ADDRESS, SLOT)].value()[31], 7);

        let (other, account) = present(OTHER, 2, &[7], CODE);
        witness.keep_root(other.digest());
        let plan = Plan::prepare(
            &other,
            &[ReadKey::Account(OTHER), ReadKey::Code(hash)],
            &mut witness,
            &cache.lock().unwrap(),
        )
        .unwrap();
        assert!(matches!(
            plan.requests(&other).unwrap().as_slice(),
            [Snap::GetAccountRange { id: 0, .. }]
        ));
        plan.verify(
            &other,
            &witness,
            &[account_reply(OTHER, Some(&account))],
            &cache,
        )
        .unwrap()
        .admit(&mut witness, &mut cache.lock().unwrap());
        assert_eq!(witness.code(&hash), Some(CODE));
        assert!(Arc::ptr_eq(&held, &witness.codes[&hash].content));

        let storage = Plan::prepare(
            &other,
            &[ReadKey::Storage(OTHER, SLOT)],
            &mut witness,
            &cache.lock().unwrap(),
        )
        .unwrap();
        assert!(matches!(
            storage.requests(&other).unwrap().as_slice(),
            [Snap::GetStorageRanges { id: 0, .. }]
        ));
    }

    #[test]
    fn grouped_reads_fetch_changed_storage_and_do_not_resurrect_deleted_state() {
        let cache = Mutex::new(Store::new(
            NonZeroUsize::new(8).unwrap(),
            NonZeroUsize::new(4096),
        ));
        let mut witness = Witness::default();
        seed(&cache, &mut witness);
        let keys = [
            ReadKey::Storage(ADDRESS, SLOT),
            ReadKey::Code(Keccak.hash(CODE)),
        ];

        let (changed, account) = present(ADDRESS, 2, &[9], REPLACEMENT);
        witness.keep_root(changed.digest());
        let plan = Plan::prepare(&changed, &keys, &mut witness, &cache.lock().unwrap()).unwrap();
        assert!(matches!(
            plan.requests(&changed).unwrap().as_slice(),
            [
                Snap::GetAccountRange { id: 0, .. },
                Snap::GetStorageRanges { id: 1, .. }
            ]
        ));
        let stale = [
            account_reply(ADDRESS, Some(&account)),
            storage_reply(1, &[7]),
        ];
        assert!(plan.verify(&changed, &witness, &stale, &cache).is_err());
        let replies = [
            account_reply(ADDRESS, Some(&account)),
            storage_reply(1, &[9]),
        ];
        plan.verify(&changed, &witness, &replies, &cache)
            .unwrap()
            .admit(&mut witness, &mut cache.lock().unwrap());
        assert_eq!(witness.slots[&(ADDRESS, SLOT)].value()[31], 9);
        assert!(witness.code(&Keccak.hash(CODE)).is_none());

        let deleted = root(Keccak.hash(EMPTY_TRIE));
        witness.keep_root(deleted.digest());
        let plan = Plan::prepare(&deleted, &keys, &mut witness, &cache.lock().unwrap()).unwrap();
        assert!(matches!(
            plan.requests(&deleted).unwrap().as_slice(),
            [
                Snap::GetAccountRange { id: 0, .. },
                Snap::GetStorageRanges { id: 1, .. }
            ]
        ));
        let replies = [
            account_reply(ADDRESS, None),
            Snap::StorageRanges {
                id: 1,
                slots: Vec::new(),
                proof: Vec::new(),
            },
        ];
        plan.verify(&deleted, &witness, &replies, &cache)
            .unwrap()
            .admit(&mut witness, &mut cache.lock().unwrap());
        let value = &witness.slots[&(ADDRESS, SLOT)];
        assert_eq!(value.root(), deleted.digest());
        assert_eq!(value.value(), &Word::default());
        assert!(witness.code(&Keccak.hash(CODE)).is_none());
    }
}
