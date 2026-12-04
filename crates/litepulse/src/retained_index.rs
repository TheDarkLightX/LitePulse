//! Bounded sorted indexes with visible backing capacity and retired shared owners.

use std::{alloc::Layout, num::NonZeroUsize};

/// Requested heap backing retained by a cache and its configured byte cap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheUsage {
    pub bytes: usize,
    pub cap: Option<NonZeroUsize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReserveError {
    Limit,
    Allocation,
}

/// The pinned standard library's `ArcInner` has two pointer-width counters and
/// the inline value, in C layout order. Allocator rounding is external.
pub(crate) fn arc_backing<T>() -> usize {
    Layout::new::<[usize; 2]>()
        .extend(Layout::new::<T>())
        .expect("allocated Arc layout fits")
        .0
        .pad_to_align()
        .size()
}

pub(crate) fn vec_backing<T>(slots: &Vec<T>) -> usize {
    slots.capacity() * size_of::<T>()
}

/// Build replacement capacity independently. Once checked, moving the old
/// elements into it and inserting one more cannot allocate.
pub(crate) fn stage_growth<T>(
    slots: &Vec<T>,
    extra_budget: usize,
) -> Result<Option<Vec<T>>, ReserveError> {
    let old = slots.capacity();
    if slots.len() < old {
        return Ok(None);
    }
    let steps = extra_budget / size_of::<T>();
    if steps == 0 {
        return Err(ReserveError::Limit);
    }
    // Geometric growth gives amortized linear moves. Use only the available
    // increments when the full next tier would cross the caller's cap.
    let next = old
        .checked_add(old.max(1).min(steps))
        .ok_or(ReserveError::Limit)?;
    let mut grown = Vec::new();
    grown
        .try_reserve_exact(next)
        .map_err(|_| ReserveError::Allocation)?;
    if vec_backing(&grown) - vec_backing(slots) > extra_budget {
        return Err(ReserveError::Limit);
    }
    Ok(Some(grown))
}

pub(crate) fn commit_growth<T>(slots: &mut Vec<T>, staged: Option<Vec<T>>) {
    if let Some(mut staging) = staged {
        staging.append(slots);
        *slots = staging;
    }
}

pub(crate) trait Retained {
    fn bytes(&self) -> usize;
    fn uniquely_owned(&mut self) -> bool;
}

#[cfg_attr(test, derive(Clone))]
struct Entry<K, V> {
    key: Option<K>,
    value: V,
}

#[cfg_attr(test, derive(Clone))]
pub(crate) struct Index<K, V> {
    slots: Vec<Entry<K, V>>,
    active: usize,
    payload: usize,
}

impl<K: Ord, V: Retained> Index<K, V> {
    pub(crate) fn new() -> Self {
        Self {
            slots: Vec::new(),
            active: 0,
            payload: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.active
    }

    pub(crate) fn has_retired(&self) -> bool {
        self.active != self.slots.len()
    }

    pub(crate) fn bytes(&self) -> usize {
        vec_backing(&self.slots) + self.payload
    }

    fn search(&self, key: &K) -> Result<usize, usize> {
        self.slots[..self.active].binary_search_by(|entry| entry.key.as_ref().unwrap().cmp(key))
    }

    /// Test for a key or an ordered prefix without storing a second index.
    pub(crate) fn contains_by(&self, compare: impl Fn(&K) -> std::cmp::Ordering) -> bool {
        self.slots[..self.active]
            .binary_search_by(|entry| compare(entry.key.as_ref().unwrap()))
            .is_ok()
    }

    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        self.search(key)
            .ok()
            .map(|position| &self.slots[position].value)
    }

    pub(crate) fn insert(&mut self, key: K, value: V, cap: usize) -> Result<(), ReserveError> {
        let Err(position) = self.search(&key) else {
            return Ok(());
        };
        let payload = value.bytes();
        let left = cap
            .checked_sub(self.bytes())
            .and_then(|left| left.checked_sub(payload))
            .ok_or(ReserveError::Limit)?;
        let staged = stage_growth(&self.slots, left)?;
        commit_growth(&mut self.slots, staged);
        self.slots.insert(
            position,
            Entry {
                key: Some(key),
                value,
            },
        );
        self.active += 1;
        self.payload += payload;
        Ok(())
    }

    /// Compatibility for entry-only stores, whose bindings may be replaced.
    pub(crate) fn replace_unbounded(&mut self, key: &K, value: V) -> Result<(), V> {
        let Ok(position) = self.search(key) else {
            return Err(value);
        };
        let old = &mut self.slots[position].value;
        self.payload = self.payload - old.bytes() + value.bytes();
        *old = value;
        Ok(())
    }

    pub(crate) fn retire(&mut self, key: &K) {
        if let Ok(position) = self.search(key) {
            self.slots[position].key = None;
            self.slots[position..self.active].rotate_left(1);
            self.active -= 1;
            self.reap();
        }
    }

    pub(crate) fn retire_all(&mut self) {
        for entry in &mut self.slots[..self.active] {
            entry.key = None;
        }
        self.active = 0;
        self.reap();
    }

    pub(crate) fn reap(&mut self) {
        if !self.has_retired() {
            return;
        }
        let payload = &mut self.payload;
        self.slots.retain_mut(|entry| {
            if entry.key.is_some() || !entry.value.uniquely_owned() {
                return true;
            }
            *payload -= entry.value.bytes();
            false
        });
        if self.slots.is_empty() {
            self.slots = Vec::new();
        }
    }

    pub(crate) fn entry_bytes(payload: usize) -> usize {
        size_of::<Entry<K, V>>() + payload
    }
}
