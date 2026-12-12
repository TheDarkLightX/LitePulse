//! Root snapshots of verified accounts and storage words, plus retained bytecode.
//!
//! A handler cannot turn a peer reply into a token that the store will admit.
//!
//! ```compile_fail,E0451
//! use litepulse_verify::{consensus::Verified, state::Account, trie::Digest};
//! fn from_peer_reply(root: Digest, account: Option<Account>) -> Verified<Option<Account>> {
//!     Verified { root, value: account }
//! }
//! ```

#[cfg(test)]
mod moving_head;

use std::{fmt, num::NonZeroUsize, sync::Arc};

use litepulse_verify::{
    consensus::Verified,
    state::{Account, Address, Word},
    trie::Digest,
};

use super::{CheckedCode, StateCacheUsage};
use crate::{
    CacheUsage,
    retained_index::{
        Index, ReserveError, Retained, arc_backing, commit_growth, stage_growth, vec_backing,
    },
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Key {
    Account(Address),
    Storage(Address, Word),
}

enum Value {
    Account(Arc<Verified<Option<Account>>>),
    Storage(Arc<Verified<Word>>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StoreError {
    ByteCapacity { limit: usize },
    Capacity { limit: usize },
    Allocation,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capacity { limit } => write!(f, "verified state store is full ({limit} entries)"),
            Self::ByteCapacity { limit } => {
                write!(f, "verified state store is full ({limit} backing bytes)")
            }
            Self::Allocation => f.write_str("could not allocate a verified state store entry"),
        }
    }
}

impl std::error::Error for StoreError {}

impl StoreError {
    fn reserve(error: ReserveError, limit: usize) -> Self {
        match error {
            ReserveError::Limit => Self::ByteCapacity { limit },
            ReserveError::Allocation => Self::Allocation,
        }
    }
}

impl Retained for Value {
    fn bytes(&self) -> usize {
        match self {
            Self::Account(_) => arc_backing::<Verified<Option<Account>>>(),
            Self::Storage(_) => arc_backing::<Verified<Word>>(),
        }
    }

    fn uniquely_owned(&mut self) -> bool {
        match self {
            Self::Account(value) => Arc::get_mut(value).is_some(),
            Self::Storage(value) => Arc::get_mut(value).is_some(),
        }
    }
}

impl Retained for Arc<Verified<Vec<u8>>> {
    fn bytes(&self) -> usize {
        arc_backing::<Verified<Vec<u8>>>() + self.value().capacity()
    }

    fn uniquely_owned(&mut self) -> bool {
        Arc::get_mut(self).is_some()
    }
}

/// The reader supplies the address or slot from its proof request. Each value's
/// snapshot is selected by the kernel-issued token's root. Lookup takes the
/// independently resolved request root, including for a request for the latest head.
pub(super) struct Store {
    arena: Arena<Key, Value>,
    code: Option<CodeCache<Arc<Verified<Vec<u8>>>>>,
}

struct CodeCache<T> {
    values: Index<Digest, T>,
    limit: NonZeroUsize,
}

impl<T: Clone + Retained> CodeCache<T> {
    fn new(limit: NonZeroUsize) -> Self {
        Self {
            values: Index::new(),
            limit,
        }
    }

    fn retain(&mut self, hash: Digest, value: &T) {
        let _ = self.values.insert(hash, value.clone(), self.limit.get());
    }
}

impl Store {
    /// The caller chooses a limit on live cached values. A request that holds an
    /// `Arc` keeps its value alive across eviction until the request releases it.
    pub(super) fn new(max_entries: NonZeroUsize, code_bytes: Option<NonZeroUsize>) -> Self {
        Self::with_caps(max_entries, None, code_bytes)
    }

    pub(super) fn with_caps(
        max_entries: NonZeroUsize,
        arena_bytes: Option<NonZeroUsize>,
        code_bytes: Option<NonZeroUsize>,
    ) -> Self {
        Self {
            arena: Arena::with_cap(max_entries, arena_bytes),
            code: code_bytes.map(CodeCache::new),
        }
    }

    pub(super) fn usage(&mut self) -> StateCacheUsage {
        self.arena.reap();
        StateCacheUsage {
            arena: CacheUsage {
                bytes: self.arena.bytes,
                cap: self.arena.max_bytes,
            },
            code: self.code.as_ref().map(|code| CacheUsage {
                bytes: code.values.bytes(),
                cap: Some(code.limit),
            }),
        }
    }

    pub(super) fn new_head(&mut self, root: Digest) {
        self.arena.new_head(root);
    }

    pub(super) fn head(&self) -> Option<Digest> {
        self.arena.head()
    }

    pub(super) fn admit_account(
        &mut self,
        address: Address,
        account: Arc<Verified<Option<Account>>>,
    ) -> Result<(), StoreError> {
        self.arena.admit(
            account.root(),
            Key::Account(address),
            Value::Account(account),
        )
    }

    pub(super) fn admit_storage(
        &mut self,
        address: Address,
        slot: Word,
        value: Arc<Verified<Word>>,
    ) -> Result<(), StoreError> {
        self.arena.admit(
            value.root(),
            Key::Storage(address, slot),
            Value::Storage(value),
        )
    }

    pub(super) fn account(
        &self,
        root: Digest,
        address: Address,
    ) -> Option<Arc<Verified<Option<Account>>>> {
        let Value::Account(account) = self.arena.get(root, &Key::Account(address))? else {
            return None;
        };
        Some(Arc::clone(account))
    }

    pub(super) fn storage(
        &self,
        root: Digest,
        address: Address,
        slot: Word,
    ) -> Option<Arc<Verified<Word>>> {
        let Value::Storage(value) = self.arena.get(root, &Key::Storage(address, slot))? else {
            return None;
        };
        Some(Arc::clone(value))
    }

    /// Retrieve a token by the code hash of the current verified account.
    /// The reader checks whether the token carries the requested state root.
    pub(super) fn code(&self, hash: Digest) -> Option<Arc<Verified<Vec<u8>>>> {
        self.code.as_ref()?.values.get(&hash).cloned()
    }

    /// Share the checked token with the store when its budget admits it.
    pub(super) fn retain_code(&mut self, code: CheckedCode) -> Arc<Verified<Vec<u8>>> {
        let CheckedCode { hash, token } = code;
        let token = Arc::new(token);
        if let Some(cache) = &mut self.code {
            cache.retain(hash, &token);
        }
        token
    }

    /// Choose a stable prediction from another retained root. Skip the wire
    /// request when the predicted bytes are already held by content hash.
    pub(super) fn uncached_prior_code_hash(
        &self,
        root: Digest,
        address: Address,
    ) -> Option<Digest> {
        // The arena inserts snapshots in digest order. Pick the first
        // eligible account before checking the content cache, so a cached
        // prediction never causes a second, different speculative request.
        self.arena
            .snapshots
            .iter()
            .find_map(|(prior, snapshot)| {
                if *prior == root {
                    return None;
                }
                let Value::Account(account) = snapshot.get(&Key::Account(address))? else {
                    return None;
                };
                Some(account.value().as_ref()?.code_hash)
            })
            .filter(|hash| {
                self.code
                    .as_ref()
                    .is_none_or(|cache| cache.values.get(hash).is_none())
            })
    }

    pub(super) fn evict(&mut self, root: Digest) -> usize {
        self.arena.evict(root)
    }
}

struct Arena<K, V> {
    snapshots: Vec<(Digest, Index<K, V>)>,
    max_entries: NonZeroUsize,
    max_bytes: Option<NonZeroUsize>,
    entries: usize,
    bytes: usize,
    retired: bool,
    head: Option<Digest>,
}

impl<K: Ord, V: Retained> Arena<K, V> {
    #[cfg(test)]
    fn new(max_entries: NonZeroUsize) -> Self {
        Self::with_cap(max_entries, None)
    }

    fn with_cap(max_entries: NonZeroUsize, max_bytes: Option<NonZeroUsize>) -> Self {
        Self {
            snapshots: Vec::new(),
            max_entries,
            max_bytes,
            entries: 0,
            bytes: 0,
            retired: false,
            head: None,
        }
    }

    fn new_head(&mut self, root: Digest) {
        self.head = Some(root);
    }

    fn head(&self) -> Option<Digest> {
        self.head
    }

    fn root_index(&self, root: Digest) -> Result<usize, usize> {
        self.snapshots
            .binary_search_by_key(&root, |(known, _)| *known)
    }

    fn admit(&mut self, root: Digest, key: K, value: V) -> Result<(), StoreError> {
        self.reap();
        let root_index = self.root_index(root);
        if let Ok(index) = root_index {
            let snapshot = &mut self.snapshots[index].1;
            if snapshot.get(&key).is_some() {
                // The checked pair (root, key) determines one value. Keeping its
                // incumbent allocation avoids retiring a duplicate proof token.
                if self.max_bytes.is_none() {
                    let before = snapshot.bytes();
                    let _ = snapshot.replace_unbounded(&key, value);
                    self.bytes = self.bytes - before + snapshot.bytes();
                }
                return Ok(());
            }
        }
        if self.entries == self.max_entries.get() {
            return Err(StoreError::Capacity {
                limit: self.max_entries.get(),
            });
        }
        let limit = self.max_bytes.map_or(usize::MAX, NonZeroUsize::get);
        let remaining = limit - self.bytes;
        match root_index {
            Ok(index) => {
                let snapshot = &mut self.snapshots[index].1;
                let before = snapshot.bytes();
                snapshot
                    .insert(key, value, before + remaining)
                    .map_err(|error| StoreError::reserve(error, limit))?;
                self.bytes += snapshot.bytes() - before;
            }
            Err(index) => {
                let mut snapshot = Index::new();
                snapshot
                    .insert(key, value, remaining)
                    .map_err(|error| StoreError::reserve(error, limit))?;
                let snapshot_bytes = snapshot.bytes();
                let prior_root_backing = vec_backing(&self.snapshots);
                let staged = stage_growth(&self.snapshots, remaining - snapshot_bytes)
                    .map_err(|error| StoreError::reserve(error, limit))?;
                commit_growth(&mut self.snapshots, staged);
                self.snapshots.insert(index, (root, snapshot));
                self.bytes += snapshot_bytes + vec_backing(&self.snapshots) - prior_root_backing;
            }
        }
        self.entries += 1;
        Ok(())
    }

    fn get(&self, root: Digest, key: &K) -> Option<&V> {
        self.snapshots.get(self.root_index(root).ok()?)?.1.get(key)
    }

    fn evict(&mut self, root: Digest) -> usize {
        let Ok(index) = self.root_index(root) else {
            return 0;
        };
        let snapshot = &mut self.snapshots[index].1;
        let removed = snapshot.len();
        if self.max_bytes.is_some() {
            let before = snapshot.bytes();
            snapshot.retire_all();
            self.bytes -= before - snapshot.bytes();
            self.retired |= snapshot.has_retired();
        } else {
            self.bytes -= snapshot.bytes();
        }
        if !snapshot.has_retired() {
            self.snapshots.remove(index);
        }
        self.entries -= removed;
        self.release_empty_root_index();
        removed
    }

    fn reap(&mut self) {
        if !self.retired {
            return;
        }
        let bytes = &mut self.bytes;
        let mut retired = false;
        self.snapshots.retain_mut(|(_, snapshot)| {
            let before = snapshot.bytes();
            snapshot.reap();
            *bytes -= before - snapshot.bytes();
            retired |= snapshot.has_retired();
            snapshot.has_retired() || snapshot.len() > 0
        });
        self.retired = retired;
        self.release_empty_root_index();
    }

    fn release_empty_root_index(&mut self) {
        if self.snapshots.is_empty() {
            self.bytes -= vec_backing(&self.snapshots);
            self.snapshots = Vec::new();
        }
    }
}

#[cfg(test)]
impl<K: Clone + Ord, V: Clone + Retained> Clone for Arena<K, V> {
    fn clone(&self) -> Self {
        let snapshots = self.snapshots.clone();
        let bytes =
            vec_backing(&snapshots) + snapshots.iter().map(|(_, row)| row.bytes()).sum::<usize>();
        Self {
            snapshots,
            max_entries: self.max_entries,
            max_bytes: self.max_bytes,
            entries: self.entries,
            bytes,
            retired: self.retired,
            head: self.head,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const ROOTS: [Digest; 2] = [[0; 32], [1; 32]];
    const KEYS: [u8; 2] = [0, 1];
    // One fewer than the four root/key pairs, so the histories reach both a
    // nonempty cache and a capacity refusal.
    const LIMIT: usize = 3;
    const MAX_LENGTH: usize = 5;

    impl Retained for Arc<Vec<u8>> {
        fn bytes(&self) -> usize {
            arc_backing::<Vec<u8>>() + self.capacity()
        }

        fn uniquely_owned(&mut self) -> bool {
            Arc::get_mut(self).is_some()
        }
    }

    #[test]
    fn prediction_uses_the_first_other_root_even_when_its_code_is_cached() {
        use crate::read::{Keccak, proof::fixture_singleton_leaf};
        use litepulse_verify::trie::{EMPTY_TRIE, Hasher};

        let address = [4; 20];
        let mut store = Store::new(
            NonZeroUsize::new(8).unwrap(),
            Some(crate::limits::CODE_BYTES),
        );
        let (_, empty) = crate::head::fixture_state_root(Keccak.hash(EMPTY_TRIE));
        let absent = empty.verify_account(&address, &[]).unwrap();
        store.admit_account(address, Arc::new(absent)).unwrap();
        assert_eq!(store.uncached_prior_code_hash([0; 32], address), None);

        let mut candidates = [[0x60, 0x01], [0x60, 0x02]].map(|bytes| {
            let hash = Keccak.hash(&bytes);
            let mut slim = vec![0xe4, 0x80, 0x80, 0x80, 0xa0];
            slim.extend_from_slice(&hash);
            let leaf = fixture_singleton_leaf(address, &slim);
            let (_, root) = crate::head::fixture_state_root(Keccak.hash(&leaf));
            let account = root.verify_account(&address, &[&leaf]).unwrap();
            let code = CheckedCode::verify(&root, &account, &bytes).unwrap();
            (root.digest(), hash, Arc::new(account), code)
        });
        candidates.sort_by_key(|(root, ..)| *root);
        let [(first, hash, one, code), (second, other, two, _)] = candidates;
        store.admit_account(address, two).unwrap();
        store.admit_account(address, one).unwrap();

        assert_eq!(store.uncached_prior_code_hash(first, address), Some(other));
        assert_eq!(store.uncached_prior_code_hash(second, address), Some(hash));
        assert_eq!(
            store.uncached_prior_code_hash(empty.digest(), address),
            Some(hash)
        );
        store.retain_code(code);
        assert_eq!(
            store.uncached_prior_code_hash(empty.digest(), address),
            None
        );
        assert_eq!(store.uncached_prior_code_hash(first, address), Some(other));
    }

    #[test]
    fn measure_offline_limits_state() {
        use litepulse_verify::state::parse_storage_key;
        use serde_json::Value;

        use crate::limits::{CODE_BYTES, STATE_BYTES, STATE_ENTRIES, evidence};

        let capture: Value = serde_json::from_str(include_str!(
            "../../../../pulselite/testdata/mainnet_block.json"
        ))
        .unwrap();
        let parent = &capture["parent"];
        let root_bytes = fixture_bytes(parent["stateRoot"].as_str().unwrap());
        let (_, root) = crate::head::fixture_state_root(root_bytes.try_into().unwrap());
        let height = u64::from_str_radix(
            parent["number"]
                .as_str()
                .unwrap()
                .strip_prefix("0x")
                .unwrap(),
            16,
        )
        .unwrap();
        let prefix = format!("{height}:");
        let witness = &capture["witness"];
        let accounts = witness["accounts"].as_object().unwrap();
        let slots = witness["slots"].as_object().unwrap();
        let codes = witness["codes"].as_object().unwrap();
        let mut store = Store::with_caps(STATE_ENTRIES, Some(STATE_BYTES), Some(CODE_BYTES));
        store.new_head(root.digest());
        let mut max_code = 0;
        for (key, captured) in accounts {
            let address: Address = fixture_bytes(key.strip_prefix(&prefix).unwrap())
                .try_into()
                .unwrap();
            let nodes = fixture_proof(&captured["accountProof"]);
            let nodes: Vec<_> = nodes.iter().map(Vec::as_slice).collect();
            let account = Arc::new(root.verify_account(&address, &nodes).unwrap());
            if let Some(code) = codes.get(key) {
                let code = fixture_bytes(code.as_str().unwrap());
                max_code = max_code.max(code.len());
                store.retain_code(CheckedCode::verify(&root, &account, &code).unwrap());
            }
            store.admit_account(address, account).unwrap();
        }
        for (key, captured) in slots {
            let (address, slot) = key.strip_prefix(&prefix).unwrap().split_once(':').unwrap();
            let address: Address = fixture_bytes(address).try_into().unwrap();
            let slot = parse_storage_key(slot).unwrap();
            let nodes = fixture_proof(&captured["proof"]);
            let nodes: Vec<_> = nodes.iter().map(Vec::as_slice).collect();
            let account = store.account(root.digest(), address).unwrap();
            let value = root.verify_storage(&account, &slot, &nodes).unwrap();
            store.admit_storage(address, slot, Arc::new(value)).unwrap();
        }
        assert_eq!(store.arena.entries, accounts.len() + slots.len());
        let code_entries = store.code.as_ref().unwrap().values.len();
        let usage = store.usage();
        evidence::check(&[
            (
                "--state.cache-entries",
                format!(
                    "block {height}, {} checked accounts, {} checked slots, {} retained entries",
                    accounts.len(),
                    slots.len(),
                    store.arena.entries
                ),
            ),
            (
                "--state.cache-bytes",
                format!("{} charged bytes including indexes", usage.arena.bytes),
            ),
            (
                "--state.code-cache-bytes",
                format!(
                    "{} verified code records, {code_entries} distinct hashes, {} charged bytes including index, {max_code} bytes in largest code",
                    codes.len(),
                    usage.code.unwrap().bytes
                ),
            ),
        ]);
    }

    fn fixture_bytes(hex: &str) -> Vec<u8> {
        hex::decode(hex.strip_prefix("0x").unwrap()).unwrap()
    }

    fn fixture_proof(nodes: &serde_json::Value) -> Vec<Vec<u8>> {
        nodes
            .as_array()
            .unwrap()
            .iter()
            .map(|node| fixture_bytes(node.as_str().unwrap()))
            .collect()
    }

    #[test]
    fn code_retention_charges_spare_capacity_and_preserves_exact_fit() {
        let mut payload = Vec::with_capacity(16);
        payload.push(0x60_u8);
        let bytes = Arc::new(payload);
        let hash = [1; 32];
        let charge = Index::<Digest, Arc<Vec<u8>>>::entry_bytes(bytes.bytes());
        let mut undersized = CodeCache::new(NonZeroUsize::new(charge - 1).unwrap());
        undersized.retain(hash, &bytes);
        assert_eq!(undersized.values.bytes(), 0);
        assert!(undersized.values.get(&hash).is_none());

        let mut cache = CodeCache::new(NonZeroUsize::new(charge).unwrap());
        cache.retain(hash, &bytes);
        cache.retain(hash, &Arc::new(bytes.as_ref().clone()));
        cache.retain([2; 32], &bytes);
        assert!(Arc::ptr_eq(cache.values.get(&hash).unwrap(), &bytes));
        assert!(cache.values.get(&[2; 32]).is_none());
        assert_eq!(cache.values.bytes(), charge);
    }

    // A synthetic token for the private arena. The production adapter derives the
    // same root argument from Verified::root() and stores the whole kernel token.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Tagged {
        root: Digest,
        key: u8,
        second_value: bool,
    }

    impl Retained for Tagged {
        fn bytes(&self) -> usize {
            0
        }
        fn uniquely_owned(&mut self) -> bool {
            true
        }
    }

    impl Retained for Arc<Tagged> {
        fn bytes(&self) -> usize {
            arc_backing::<Tagged>()
        }
        fn uniquely_owned(&mut self) -> bool {
            Arc::get_mut(self).is_some()
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Action {
        Admit(Tagged),
        NewHead(Digest),
        Read(Option<Digest>, u8),
        Evict(Digest),
    }

    #[derive(Debug, Eq, PartialEq)]
    enum Outcome {
        Admit(Result<(), StoreError>),
        NewHead,
        Read(Option<Tagged>),
        Evict(usize),
    }

    #[derive(Clone, Default)]
    struct Model {
        values: BTreeMap<(Digest, u8), Tagged>,
        head: Option<Digest>,
    }

    impl Model {
        fn step(&mut self, action: Action) -> Outcome {
            match action {
                Action::Admit(tag) => {
                    let key = (tag.root, tag.key);
                    if self.values.len() == LIMIT && !self.values.contains_key(&key) {
                        return Outcome::Admit(Err(StoreError::Capacity { limit: LIMIT }));
                    }
                    self.values.insert(key, tag);
                    Outcome::Admit(Ok(()))
                }
                Action::NewHead(root) => {
                    self.head = Some(root);
                    Outcome::NewHead
                }
                Action::Read(root, key) => Outcome::Read(
                    root.or(self.head)
                        .and_then(|root| self.values.get(&(root, key)).copied()),
                ),
                Action::Evict(root) => {
                    let before = self.values.len();
                    self.values.retain(|(candidate, _), _| *candidate != root);
                    Outcome::Evict(before - self.values.len())
                }
            }
        }
    }

    fn step(arena: &mut Arena<u8, Tagged>, action: Action) -> Outcome {
        match action {
            Action::Admit(tag) => Outcome::Admit(arena.admit(tag.root, tag.key, tag)),
            Action::NewHead(root) => {
                arena.new_head(root);
                Outcome::NewHead
            }
            Action::Read(root, key) => Outcome::Read(
                root.or_else(|| arena.head())
                    .and_then(|root| arena.get(root, &key).copied()),
            ),
            Action::Evict(root) => Outcome::Evict(arena.evict(root)),
        }
    }

    fn alphabet() -> Vec<Action> {
        let mut actions = Vec::new();
        for root in ROOTS {
            actions.push(Action::NewHead(root));
            actions.push(Action::Evict(root));
            for key in KEYS {
                actions.push(Action::Read(Some(root), key));
                for second_value in [false, true] {
                    actions.push(Action::Admit(Tagged {
                        root,
                        key,
                        second_value,
                    }));
                }
            }
        }
        actions.extend(KEYS.map(|key| Action::Read(None, key)));
        actions
    }

    fn compare_histories(
        arena: &Arena<u8, Tagged>,
        model: &Model,
        actions: &[Action],
        history: &mut Vec<Action>,
    ) -> usize {
        assert_eq!(arena.head(), model.head, "{history:?}");
        assert_eq!(arena.entries, model.values.len(), "{history:?}");
        for root in ROOTS {
            for key in KEYS {
                assert_eq!(
                    arena.get(root, &key),
                    model.values.get(&(root, key)),
                    "{history:?}"
                );
            }
        }
        if history.len() == MAX_LENGTH {
            return 1;
        }
        let mut histories = 1;
        for &action in actions {
            let mut actual = arena.clone();
            let mut expected = model.clone();
            history.push(action);
            assert_eq!(
                step(&mut actual, action),
                expected.step(action),
                "{history:?}"
            );
            histories += compare_histories(&actual, &expected, actions, history);
            history.pop();
        }
        histories
    }

    #[test]
    fn arena_matches_map_for_every_history_through_length_five() {
        let arena = Arena::new(NonZeroUsize::new(LIMIT).unwrap());
        let actions = alphabet();
        assert_eq!(actions.len(), 18);
        assert_eq!(
            compare_histories(&arena, &Model::default(), &actions, &mut Vec::new()),
            2_000_719
        );
    }

    #[test]
    fn exact_fit_eviction_hides_the_key_but_charges_pins_until_retry() {
        let [first, second] = ROOTS;
        let key = KEYS[0];
        let value = |root| {
            Arc::new(Tagged {
                root,
                key,
                second_value: false,
            })
        };
        let cap = size_of::<(Digest, Index<u8, Arc<Tagged>>)>()
            + Index::<u8, Arc<Tagged>>::entry_bytes(arc_backing::<Tagged>());
        let mut undersized = Arena::with_cap(NonZeroUsize::MAX, NonZeroUsize::new(cap - 1));
        assert_eq!(
            undersized.admit(first, key, value(first)),
            Err(StoreError::ByteCapacity { limit: cap - 1 })
        );
        assert_eq!(undersized.bytes, 0);
        assert_eq!(undersized.entries, 0);

        let mut arena = Arena::with_cap(NonZeroUsize::MAX, NonZeroUsize::new(cap));
        let first_value = value(first);
        let weak = Arc::downgrade(&first_value);
        arena.admit(first, key, Arc::clone(&first_value)).unwrap();
        arena.admit(first, key, value(first)).unwrap();
        assert!(Arc::ptr_eq(arena.get(first, &key).unwrap(), &first_value));
        assert_eq!(arena.bytes, cap);
        assert_eq!(arena.evict(first), 1);
        assert!(arena.get(first, &key).is_none());
        assert_eq!(
            arena.admit(second, key, value(second)),
            Err(StoreError::ByteCapacity { limit: cap })
        );
        drop(first_value);
        assert_eq!(
            arena.admit(second, key, value(second)),
            Err(StoreError::ByteCapacity { limit: cap })
        );
        drop(weak);
        arena.admit(second, key, value(second)).unwrap();
        assert_eq!(arena.bytes, cap);
        assert_eq!(arena.get(second, &key).unwrap().root, second);
    }

    #[test]
    fn old_snapshot_cannot_answer_a_new_root_or_alias_an_evicted_slot() {
        let [first, second] = ROOTS;
        let [key, _] = KEYS;
        let old_value = Tagged {
            root: first,
            key,
            second_value: false,
        };
        let new_value = Tagged {
            root: second,
            key,
            second_value: true,
        };
        let mut arena = Arena::new(NonZeroUsize::MIN);
        arena.admit(first, key, Arc::new(old_value)).unwrap();
        let pinned = Arc::clone(arena.get(first, &key).unwrap());
        arena.new_head(second);
        assert_eq!(arena.get(arena.head().unwrap(), &key), None);
        assert_eq!(
            arena.admit(second, key, Arc::new(new_value)),
            Err(StoreError::Capacity { limit: 1 })
        );
        assert_eq!(arena.evict(first), 1);
        arena.admit(second, key, Arc::new(new_value)).unwrap();
        assert_eq!(arena.get(first, &key), None);
        assert_eq!(arena.get(second, &key).map(Arc::as_ref), Some(&new_value));
        assert_eq!(*pinned, old_value);
    }
}
