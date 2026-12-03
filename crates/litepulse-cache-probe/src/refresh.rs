use std::{collections::BTreeMap, time::Instant};

use litepulse_verify::trie::{Digest, NodeStore};
use serde_json::{Value, json};

use crate::fixture::{Head, Node, Prepared, PulseHash, Result, Trie, error, hex, observe};

// Powers of two show sharing as the cohort grows. Sixteen serial requests at
// the frozen pace start within one nominal 10-second head interval if the
// upstream is responsive. Numeric block selectors keep the inputs anchored.
const COHORT_SIZES: [usize; 5] = [1, 2, 4, 8, 16];

type ByDigest<'a> = BTreeMap<Digest, &'a [u8]>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Live,
    Generated,
}

impl Scope {
    fn label(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Generated => "generated",
        }
    }
}

pub fn check_pair(old: &Head, new: &Head) -> Result<()> {
    let next_number = old.number.and_then(|number| number.checked_add(1));
    if next_number.is_none()
        || next_number != new.number
        || old.hash.is_none()
        || old.hash != new.parent
        || old.entries.len() != new.entries.len()
        || old
            .entries
            .iter()
            .zip(&new.entries)
            .any(|(prior, next)| prior.key != next.key || prior.id != next.id)
    {
        return Err("refresh pair has nonconsecutive headers or mismatched held keys".to_owned());
    }
    Ok(())
}

fn prepared(head: &Head) -> Result<Vec<Prepared<'_>>> {
    head.entries
        .iter()
        .map(|entry| entry.prepare(entry.check()?))
        .collect()
}

fn union<'a>(paths: &[Prepared<'a>]) -> Result<ByDigest<'a>> {
    let mut output = BTreeMap::new();
    for node in paths.iter().flat_map(|path| &path.nodes) {
        if output
            .insert(node.digest, node.bytes)
            .is_some_and(|prior| prior != node.bytes)
        {
            return Err(format!("node digest collision at {}", hex(&node.digest)));
        }
    }
    Ok(output)
}

fn changed_path(prior: &Prepared<'_>, next: &Prepared<'_>) -> Result<Value> {
    let mut same = 0;
    let mut changed = Vec::new();
    for node in &next.nodes {
        let unchanged = prior.nodes.iter().any(|old| {
            (old.trie, old.prefix, old.digest, old.bytes)
                == (node.trie, node.prefix, node.digest, node.bytes)
        });
        if unchanged {
            same += 1;
        } else {
            changed.push(node_json(node));
        }
    }
    let removed = prior
        .nodes
        .iter()
        .filter(|old| {
            !next
                .nodes
                .iter()
                .any(|node| (old.trie, old.prefix) == (node.trie, node.prefix))
        })
        .map(node_json)
        .collect::<Vec<_>>();
    Ok(
        json!({"prior_nodes": prior.nodes.len(), "next_nodes": next.nodes.len(),
        "changed_nodes": changed, "unchanged_nodes": same, "retired_prefixes": removed,
        "value_changed": prior.observation != next.observation}),
    )
}

fn node_json(node: &Node<'_>) -> Value {
    json!({"trie": match node.trie { Trie::Accounts => "account".to_owned(), Trie::Storage(address) => hex(&address) },
        "prefix": node.prefix.hex(), "depth": node.prefix.depth(), "digest": hex(&node.digest), "rlp_bytes": node.bytes.len()})
}

pub fn analyse(heads: &[Head], scope: Scope) -> Result<()> {
    for pair in heads.windows(2) {
        let [old, new] = pair else { unreachable!() };
        check_pair(old, new)?;
        let prior = prepared(old)?;
        let next = prepared(new)?;
        for ((prior, next), entry) in prior.iter().zip(&next).zip(&new.entries) {
            let changes = changed_path(prior, next)?;
            println!(
                "{}",
                json!({"op": "path", "scope": scope.label(), "head": new.number, "root": hex(&new.root),
                "id": entry.id, "kind": entry.key.kind(), "change": changes})
            );
        }
        for k in COHORT_SIZES.into_iter().filter(|&k| k <= next.len()) {
            let prior_nodes = union(&prior[..k])?;
            let new_nodes = union(&next[..k])?;
            let new_only = new_nodes
                .into_iter()
                .filter(|(digest, _)| !prior_nodes.contains_key(digest))
                .collect::<ByDigest<'_>>();
            let start = (scope == Scope::Live).then(Instant::now);
            let mut store = NodeStore::new(&PulseHash);
            for (&digest, &node) in prior_nodes.iter().chain(&new_only) {
                store.admit(digest, node).map_err(error)?;
            }
            for path in &next[..k] {
                if observe(path.root, path.key, &store)? != path.observation {
                    return Err(format!(
                        "delta replay mismatch for head {:?}, K {k}",
                        new.number
                    ));
                }
            }
            let delta_verify_ns = start.map(|start| start.elapsed().as_nanos());
            let new_only_rlp = new_only.values().map(|node| node.len()).sum::<usize>();
            let full_paths_rlp = next[..k]
                .iter()
                .flat_map(|path| &path.nodes)
                .map(|node| node.bytes.len())
                .sum::<usize>();
            let body_sizes = if scope == Scope::Live {
                Some((
                    sum_rpc(&new.entries[..k], "request_body_bytes")?,
                    sum_rpc(&new.entries[..k], "response_body_bytes")?,
                ))
            } else {
                None
            };
            let full_paths_nodes = next[..k].iter().map(|path| path.nodes.len()).sum::<usize>();
            println!(
                "{}",
                json!({"op": "union", "scope": scope.label(), "head": new.number, "root": hex(&new.root), "k": k,
                "prior_unique_nodes": prior_nodes.len(), "new_only_nodes": new_only.len(),
                "new_only_rlp_bytes": new_only_rlp, "full_paths_rlp_bytes": full_paths_rlp, "full_paths_nodes": full_paths_nodes,
                "request_body_bytes": body_sizes.map(|sizes| sizes.0), "response_body_bytes": body_sizes.map(|sizes| sizes.1),
                "one_proof_each_requests": body_sizes.map(|_| k),
                "hypothetical_union_requests": body_sizes.map(|_| 1),
                "delta_verify_ns_reindex_prior_and_new": delta_verify_ns})
            );
        }
    }
    Ok(())
}

fn sum_rpc(entries: &[crate::fixture::Witness], field: &str) -> Result<u64> {
    entries
        .iter()
        .map(|entry| {
            entry.rpc[field]
                .as_u64()
                .ok_or_else(|| format!("{} missing raw RPC byte count {field}", entry.id))
        })
        .sum()
}
