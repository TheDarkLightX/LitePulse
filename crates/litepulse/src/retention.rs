//! Account for backing held by published caches, including outstanding readers.

use std::{
    alloc::Layout,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use litepulse_proof_core::capacity::{charge, release};

#[derive(Clone, Copy, Debug)]
pub struct Usage {
    pub bytes: usize,
    pub cap: usize,
}

pub(crate) use crate::retained_index::arc_backing as shared_bytes;

#[derive(Debug)]
pub(crate) struct Budget {
    cap: usize,
    used: AtomicUsize,
}

impl Budget {
    pub(crate) fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            cap,
            used: AtomicUsize::new(0),
        })
    }

    pub(crate) fn usage(&self) -> Usage {
        Usage {
            cap: self.cap,
            bytes: self.used.load(Ordering::Relaxed),
        }
    }

    fn add(&self, bytes: usize) -> Option<()> {
        self.used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                charge(used, bytes, self.cap)
            })
            .ok()
            .map(|_| ())
    }

    pub(crate) fn reserve(self: &Arc<Self>, bytes: usize) -> Option<Lease> {
        self.add(bytes)?;
        Some(Lease {
            budget: Arc::clone(self),
            bytes,
        })
    }
}

#[derive(Debug)]
pub(crate) struct Lease {
    budget: Arc<Budget>,
    bytes: usize,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.budget
            .used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                release(used, self.bytes)
            })
            .expect("a retained lease owns its charged bytes");
    }
}

// A sorted vector gives an observable backing length and reuses its spare
// entries during pruning. Index payloads hold their own leases.
pub(crate) struct Index<K, V> {
    entries: Vec<(K, V)>,
    backing: Option<Lease>,
}

impl<K, V> Default for Index<K, V> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            backing: None,
        }
    }
}

impl<K: Ord, V> Index<K, V> {
    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        self.position(key).ok().map(|index| &self.entries[index].1)
    }

    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.position(key)
            .ok()
            .map(|index| &mut self.entries[index].1)
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        self.position(key)
            .ok()
            .map(|index| self.entries.remove(index).1)
    }

    fn position(&self, key: &K) -> Result<usize, usize> {
        self.entries.binary_search_by(|(other, _)| other.cmp(key))
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.iter().map(|(_, value)| value)
    }

    pub(crate) fn first_key_value(&self) -> Option<(&K, &V)> {
        self.entries.first().map(|(key, value)| (key, value))
    }

    pub(crate) fn last_key_value(&self) -> Option<(&K, &V)> {
        self.entries.last().map(|(key, value)| (key, value))
    }

    pub(crate) fn from(&self, start: &K) -> std::slice::Iter<'_, (K, V)> {
        let index = self.position(start).unwrap_or_else(|index| index);
        self.entries[index..].iter()
    }

    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&K, &V) -> bool) {
        self.entries.retain(|(key, value)| keep(key, value));
    }

    pub(crate) fn reserve(
        &mut self,
        additional: usize,
        budget: Option<&Arc<Budget>>,
    ) -> Option<()> {
        let needed = self.entries.len().checked_add(additional)?;
        let current = self.entries.capacity();
        if needed <= current {
            return Some(());
        }
        if let Some(budget) = budget {
            let preferred = current.saturating_mul(2).max(needed);
            let allocated = |capacity| Layout::array::<(K, V)>(capacity).ok().map(|l| l.size());
            let (capacity, mut lease) = [preferred, needed].into_iter().find_map(|capacity| {
                let delta = allocated(capacity)?.checked_sub(allocated(current)?)?;
                Some((capacity, budget.reserve(delta)?))
            })?;
            let mut entries = Vec::new();
            entries.try_reserve_exact(capacity).ok()?;
            let delta = allocated(entries.capacity())?.checked_sub(allocated(current)?)?;
            let extra = delta.checked_sub(lease.bytes)?;
            budget.add(extra)?;
            lease.bytes = delta;
            entries.append(&mut self.entries);
            self.entries = entries;
            match &mut self.backing {
                Some(backing) => {
                    backing.bytes += lease.bytes;
                    lease.bytes = 0;
                }
                None => self.backing = Some(lease),
            }
        } else {
            self.entries.try_reserve(additional).ok()?;
        }
        Some(())
    }

    pub(crate) fn insert_reserved(&mut self, key: K, value: V) {
        match self.position(&key) {
            Ok(index) => self.entries[index].1 = value,
            Err(index) => {
                assert!(self.entries.len() < self.entries.capacity());
                self.entries.insert(index, (key, value));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_charges_spare_capacity_and_preserves_entries_on_refusal() {
        let width = size_of::<(u64, u64)>();
        let budget = Budget::new(2 * width);
        let mut index = Index::default();
        index.reserve(2, Some(&budget)).unwrap();
        index.insert_reserved(7_u64, 70_u64);
        index.insert_reserved(4, 40);
        assert_eq!(budget.usage().bytes, 2 * width);
        assert_eq!(index.reserve(1, Some(&budget)), None);
        assert_eq!(index.get(&7), Some(&70));
        assert_eq!(index.get(&4), Some(&40));
        index.retain(|key, _| *key == 7);
        index.reserve(1, Some(&budget)).unwrap();
        index.insert_reserved(8, 80);
        assert_eq!(budget.usage().bytes, 2 * width);
        drop(index);
        assert_eq!(budget.usage().bytes, 0);
    }

    #[test]
    fn two_concurrent_requests_that_fit_singly_hold_one_reservation() {
        use std::sync::Barrier;

        let budget = Budget::new(13);
        let gate = Barrier::new(3);
        std::thread::scope(|threads| {
            for _ in 0..2 {
                threads.spawn(|| {
                    let lease = budget.reserve(13);
                    gate.wait();
                    gate.wait();
                    drop(lease);
                });
            }
            gate.wait();
            assert_eq!(budget.usage().bytes, 13);
            assert!(budget.reserve(1).is_none());
            gate.wait();
        });
        assert_eq!(budget.usage().bytes, 0);
    }
}
