use std::{
    collections::{HashMap, hash_map::Entry},
    fs::{self, File},
    io::{BufWriter, Read, Write},
    ops::Range,
    path::Path,
};

use litepulse_verify::trie::{Digest, NodeStore};

use crate::fixture::{Key, Observation, Prefix, Prepared, PulseHash, Result, Trie, error, observe};

#[derive(Default)]
pub struct PathCache(HashMap<Digest, RootPaths>);

#[derive(Default)]
struct RootPaths {
    paths: HashMap<(Trie, Prefix), Box<[u8]>>,
    values: HashMap<Key, Observation>,
}

#[derive(Default)]
pub struct ArenaCache {
    bytes: Vec<u8>,
    nodes: HashMap<Digest, Range<usize>>,
    values: HashMap<(Digest, Key), Observation>,
}

#[derive(Default)]
pub struct Added {
    pub nodes: usize,
    pub node_bytes: usize,
    pub node_index_bytes: usize,
    pub value_index_bytes: usize,
}

pub enum Cache {
    Paths(PathCache),
    Arena(ArenaCache),
}

impl Cache {
    pub fn create(arm: &str) -> Result<Self> {
        match arm {
            "path" => Ok(Self::Paths(PathCache::default())),
            "arena" => Ok(Self::Arena(ArenaCache::default())),
            _ => Err(format!("unknown cache arm {arm}")),
        }
    }

    pub fn lookup(&self, root: Digest, key: Key) -> Option<Observation> {
        match self {
            Self::Paths(paths) => paths.0.get(&root)?.values.get(&key).copied(),
            Self::Arena(arena) => arena.values.get(&(root, key)).copied(),
        }
    }

    // Count newly retained node RLP bytes and logical index entry widths. Heap
    // capacity, alignment and allocator overhead are measured separately.
    pub fn insert(&mut self, proof: &Prepared<'_>) -> Added {
        let mut added = Added::default();
        match self {
            Self::Paths(cache) => {
                let root = cache.0.entry(proof.root).or_insert_with(|| {
                    added.value_index_bytes += size_of::<(Digest, RootPaths)>();
                    RootPaths::default()
                });
                for node in &proof.nodes {
                    if let Entry::Vacant(entry) = root.paths.entry((node.trie, node.prefix)) {
                        entry.insert(node.bytes.into());
                        added.nodes += 1;
                        added.node_bytes += node.bytes.len();
                        added.node_index_bytes += size_of::<((Trie, Prefix), Box<[u8]>)>();
                    }
                }
                if root.values.insert(proof.key, proof.observation).is_none() {
                    added.value_index_bytes += size_of::<(Key, Observation)>();
                }
            }
            Self::Arena(cache) => {
                for node in &proof.nodes {
                    if let Entry::Vacant(entry) = cache.nodes.entry(node.digest) {
                        let start = cache.bytes.len();
                        cache.bytes.extend_from_slice(node.bytes);
                        entry.insert(start..cache.bytes.len());
                        added.nodes += 1;
                        added.node_bytes += node.bytes.len();
                        added.node_index_bytes += size_of::<(Digest, Range<usize>)>();
                    }
                }
                if cache
                    .values
                    .insert((proof.root, proof.key), proof.observation)
                    .is_none()
                {
                    added.value_index_bytes += size_of::<((Digest, Key), Observation)>();
                }
            }
        }
        added
    }
}

// The arena snapshot is a version marker followed by a sequence of
// (Keccak digest, u64 big-endian byte length, complete RLP node) records.
// The caller supplies the roots and key roster on restore.
const SNAPSHOT_VERSION: &[u8] = b"litepulse-cache/1\n";

impl ArenaCache {
    pub fn snapshot(&self, path: &Path, limit: u64) -> Result<u64> {
        let length = self
            .nodes
            .len()
            .checked_mul(size_of::<Digest>() + size_of::<u64>())
            .and_then(|records| records.checked_add(self.bytes.len()))
            .and_then(|records| records.checked_add(SNAPSHOT_VERSION.len()))
            .and_then(|length| u64::try_from(length).ok())
            .ok_or_else(|| "snapshot length overflow".to_owned())?;
        if length > limit {
            return Err(format!("snapshot is {length} bytes and the cap is {limit}"));
        }
        let staging = path.with_extension("partial");
        let file = File::create_new(&staging).map_err(error)?;
        let result = (|| {
            let mut writer = BufWriter::new(file);
            writer.write_all(SNAPSHOT_VERSION).map_err(error)?;
            let mut records = self.nodes.iter().collect::<Vec<_>>();
            records.sort_unstable_by_key(|entry| *entry.0);
            for (digest, range) in records {
                writer.write_all(digest).map_err(error)?;
                writer
                    .write_all(&(range.len() as u64).to_be_bytes())
                    .map_err(error)?;
                writer
                    .write_all(&self.bytes[range.clone()])
                    .map_err(error)?;
            }
            writer.flush().map_err(error)?;
            writer.get_ref().sync_all().map_err(error)?;
            fs::rename(&staging, path).map_err(error)?;
            Ok(length)
        })();
        if result.is_err() {
            let _ = fs::remove_file(staging);
        }
        result
    }

    pub fn restore(path: &Path, limit: u64, roster: &[(Digest, Key)]) -> Result<Self> {
        let file = File::open(path).map_err(error)?;
        if file.metadata().map_err(error)?.len() > limit {
            return Err("snapshot exceeds byte cap".to_owned());
        }
        let mut bytes = Vec::new();
        let allowance = limit
            .checked_add(1)
            .ok_or_else(|| "snapshot cap overflow".to_owned())?;
        file.take(allowance)
            .read_to_end(&mut bytes)
            .map_err(error)?;
        if bytes.len() as u64 > limit {
            return Err("snapshot exceeds byte cap".to_owned());
        }
        let mut records = bytes
            .strip_prefix(SNAPSHOT_VERSION)
            .ok_or_else(|| "unknown snapshot header".to_owned())?;
        let mut store = NodeStore::new(&PulseHash);
        let mut arena = Self::default();
        while !records.is_empty() {
            let (digest, tail) = records
                .split_first_chunk::<{ size_of::<Digest>() }>()
                .ok_or_else(|| "truncated snapshot digest".to_owned())?;
            let (len, tail) = tail
                .split_first_chunk::<{ size_of::<u64>() }>()
                .ok_or_else(|| "truncated snapshot length".to_owned())?;
            let length = usize::try_from(u64::from_be_bytes(*len)).map_err(error)?;
            let (node, tail) = tail
                .split_at_checked(length)
                .ok_or_else(|| "truncated snapshot node".to_owned())?;
            if arena.nodes.contains_key(digest) {
                return Err("duplicate snapshot digest".to_owned());
            }
            store.admit(*digest, node).map_err(error)?;
            let start = arena.bytes.len();
            arena.bytes.extend_from_slice(node);
            arena.nodes.insert(*digest, start..arena.bytes.len());
            records = tail;
        }
        for &(root, key) in roster {
            arena
                .values
                .insert((root, key), observe(root, key, &store)?);
        }
        Ok(arena)
    }
}
