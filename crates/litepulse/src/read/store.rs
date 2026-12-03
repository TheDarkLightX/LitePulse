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

use std::{collections::HashMap, fmt, hash::Hash, num::NonZeroUsize, sync::Arc};

use litepulse_verify::{
    consensus::Verified,
    state::{Account, Address, Word},
    trie::Digest,
};

use super::CheckedCode;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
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
    Capacity { limit: usize },
    Allocation,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capacity { limit } => write!(f, "verified state store is full ({limit} entries)"),
            Self::Allocation => f.write_str("could not allocate a verified state store entry"),
        }
    }
}

impl std::error::Error for StoreError {}

/// The reader supplies the address or slot from its proof request. Each value's
/// snapshot is selected by the kernel-issued token's root. Lookup takes the
/// independently resolved request root, including for a request for the latest head.
pub(super) struct Store {
    arena: Arena<Key, Value>,
    code: Option<CodeCache<Verified<Vec<u8>>>>,
}

struct CodeCache<T> {
    values: HashMap<Digest, Arc<T>>,
    limit: NonZeroUsize,
    bytes: usize,
}

impl<T> CodeCache<T> {
    fn new(limit: NonZeroUsize) -> Self {
        Self {
            values: HashMap::new(),
            limit,
            bytes: 0,
        }
    }

    fn retain(&mut self, hash: Digest, payload: usize, value: &Arc<T>) {
        if self.values.contains_key(&hash) {
            return;
        }
        // Charge one map key, shared handle, and owned token alongside the payload.
        let Some(total) = self
            .bytes
            .checked_add(size_of::<(Digest, Arc<T>)>())
            .and_then(|total| total.checked_add(size_of::<T>()))
            .and_then(|total| total.checked_add(payload))
        else {
            return;
        };
        if total > self.limit.get() || self.values.try_reserve(1).is_err() {
            return;
        }
        self.values.insert(hash, Arc::clone(value));
        self.bytes = total;
    }
}

impl Store {
    /// The caller chooses a limit on live cached values. A request that holds an
    /// `Arc` keeps its value alive across eviction until the request releases it.
    pub(super) fn new(max_entries: NonZeroUsize, code_bytes: Option<NonZeroUsize>) -> Self {
        Self {
            arena: Arena::new(max_entries),
            code: code_bytes.map(CodeCache::new),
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
            cache.retain(hash, token.value().len(), &token);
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
        self.arena
            .snapshots
            .iter()
            .filter(|(prior, _)| **prior != root)
            .filter_map(|(prior, snapshot)| {
                let Value::Account(account) = snapshot.get(&Key::Account(address))? else {
                    return None;
                };
                Some((*prior, account.value().as_ref()?.code_hash))
            })
            .min_by_key(|(prior, _)| *prior)
            .map(|(_, code_hash)| code_hash)
            .filter(|hash| {
                self.code
                    .as_ref()
                    .is_none_or(|cache| !cache.values.contains_key(hash))
            })
    }

    pub(super) fn evict(&mut self, root: Digest) -> usize {
        self.arena.evict(root)
    }
}

#[cfg_attr(test, derive(Clone))]
struct Snapshot<K, V> {
    index: HashMap<K, usize>,
    values: Vec<V>,
}

impl<K: Eq + Hash, V> Snapshot<K, V> {
    fn new() -> Self {
        Self {
            index: HashMap::new(),
            values: Vec::new(),
        }
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.values.get(*self.index.get(key)?)
    }

    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.values.get_mut(*self.index.get(key)?)
    }

    fn append(&mut self, key: K, value: V) -> Result<(), StoreError> {
        self.index
            .try_reserve(1)
            .map_err(|_| StoreError::Allocation)?;
        self.values
            .try_reserve(1)
            .map_err(|_| StoreError::Allocation)?;
        let offset = self.values.len();
        self.values.push(value);
        self.index.insert(key, offset);
        Ok(())
    }
}

#[cfg_attr(test, derive(Clone))]
struct Arena<K, V> {
    snapshots: HashMap<Digest, Snapshot<K, V>>,
    max_entries: NonZeroUsize,
    entries: usize,
    head: Option<Digest>,
}

impl<K: Eq + Hash, V> Arena<K, V> {
    fn new(max_entries: NonZeroUsize) -> Self {
        Self {
            snapshots: HashMap::new(),
            max_entries,
            entries: 0,
            head: None,
        }
    }

    fn new_head(&mut self, root: Digest) {
        self.head = Some(root);
    }

    fn head(&self) -> Option<Digest> {
        self.head
    }

    fn admit(&mut self, root: Digest, key: K, value: V) -> Result<(), StoreError> {
        if let Some(old) = self
            .snapshots
            .get_mut(&root)
            .and_then(|snapshot| snapshot.get_mut(&key))
        {
            *old = value;
            return Ok(());
        }
        if self.entries == self.max_entries.get() {
            return Err(StoreError::Capacity {
                limit: self.max_entries.get(),
            });
        }
        if let Some(snapshot) = self.snapshots.get_mut(&root) {
            snapshot.append(key, value)?;
        } else {
            self.snapshots
                .try_reserve(1)
                .map_err(|_| StoreError::Allocation)?;
            let mut snapshot = Snapshot::new();
            snapshot.append(key, value)?;
            self.snapshots.insert(root, snapshot);
        }
        // Replacements do not increase the count, and the capacity check leaves room for one.
        self.entries += 1;
        Ok(())
    }

    fn get(&self, root: Digest, key: &K) -> Option<&V> {
        self.snapshots.get(&root)?.get(key)
    }

    fn evict(&mut self, root: Digest) -> usize {
        let Some(snapshot) = self.snapshots.remove(&root) else {
            return 0;
        };
        let removed = snapshot.values.len();
        // The global count is the sum of all snapshot lengths before removal.
        self.entries -= removed;
        removed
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

    #[test]
    fn code_retention_charges_the_key_handle_token_and_bytes_once() {
        let bytes = Arc::new(vec![0x60_u8, 0x00]);
        let hash = [1; 32];
        let charge =
            size_of::<Digest>() + size_of::<Arc<Vec<u8>>>() + size_of::<Vec<u8>>() + bytes.len();
        let mut undersized = CodeCache::new(NonZeroUsize::new(charge - 1).unwrap());
        undersized.retain(hash, bytes.len(), &bytes);
        assert!(undersized.values.is_empty());

        let mut cache = CodeCache::new(NonZeroUsize::new(charge).unwrap());
        cache.retain(hash, bytes.len(), &bytes);
        cache.retain(hash, bytes.len(), &Arc::new(bytes.as_ref().clone()));
        cache.retain([2; 32], bytes.len(), &bytes);
        assert!(Arc::ptr_eq(cache.values.get(&hash).unwrap(), &bytes));
        assert!(!cache.values.contains_key(&[2; 32]));
        assert_eq!(cache.bytes, charge);

        let mut overflow = CodeCache::new(NonZeroUsize::MAX);
        overflow.retain(hash, usize::MAX, &bytes);
        assert!(overflow.values.is_empty());
        assert_eq!(overflow.bytes, 0);
    }

    // A synthetic token for the private arena. The production adapter derives the
    // same root argument from Verified::root() and stores the whole kernel token.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Tagged {
        root: Digest,
        key: u8,
        second_value: bool,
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
