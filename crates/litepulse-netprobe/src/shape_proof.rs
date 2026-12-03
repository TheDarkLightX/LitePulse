//! Authenticate SNAP response data before a request contributes latency evidence.

use std::{collections::HashMap, fmt};

use litepulse_verify::{
    hex_prefix::{self, Nibbles},
    ordered, state,
    trie::{self, Hasher, NodeStore, Walk},
};
use litepulse_wire::messages::{Hash, Slot, Snap};
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};

struct Keccak;

impl Hasher for Keccak {
    fn hash(&self, bytes: &[u8]) -> Hash {
        keccak(bytes)
    }
}

pub fn keccak(bytes: &[u8]) -> Hash {
    Keccak256::digest(bytes).into()
}

/// Authenticate the one consensus node named by the empty trie path.
pub fn verify_root_node(root: Hash, response: &Snap<'_>) -> Result<(), Error> {
    let Snap::TrieNodes { nodes, .. } = response else {
        return Err(Error::WrongResponse);
    };
    let [Some(node)] = nodes.as_slice() else {
        return Err(Error::RangeShape);
    };
    Ok(NodeStore::new(&Keccak).admit(root, node.raw())?)
}

#[derive(Debug)]
pub enum Error {
    WrongResponse,
    HexPrefix(hex_prefix::Error),
    PrefixDepth(usize),
    Trie(trie::Error),
    StorageRoot(ordered::Error),
    State(state::Error),
    Incomplete(Missing),
    RangeShape,
    ValueMismatch,
    MissingAccount,
    BatchAccounts,
    BatchGroups,
    CodeCount,
    CodeHashMismatch { index: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongResponse => f.write_str("unexpected SNAP response"),
            Self::HexPrefix(error) => write!(f, "hex-prefix encoding failed ({error:?})"),
            Self::PrefixDepth(depth) => write!(f, "depth {depth} is outside the secure trie key"),
            Self::Trie(error) => write!(f, "trie proof refused ({error:?})"),
            Self::StorageRoot(error) => write!(f, "storage commitment failed ({error:?})"),
            Self::State(error) => write!(f, "state value refused ({error:?})"),
            Self::Incomplete(missing) => write!(
                f,
                "missing trie node {} at nibble {} after {} authenticated nodes",
                hex::encode(missing.hash),
                missing.nibble_depth,
                missing.proof.path_nodes,
            ),
            Self::RangeShape => f.write_str("unexpected keys in singleton range"),
            Self::ValueMismatch => f.write_str("range data disagrees with its commitment"),
            Self::MissingAccount => f.write_str("storage range requires an authenticated account"),
            Self::BatchAccounts => {
                f.write_str("expected batch accounts at one verified state root")
            }
            Self::BatchGroups => {
                f.write_str("storage batch has a different number of nonempty groups")
            }
            Self::CodeCount => f.write_str("bytecode count differs from request"),
            Self::CodeHashMismatch { index } => write!(f, "bytecode hash differs at index {index}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<trie::Error> for Error {
    fn from(error: trie::Error) -> Self {
        Self::Trie(error)
    }
}

impl From<hex_prefix::Error> for Error {
    fn from(error: hex_prefix::Error) -> Self {
        Self::HexPrefix(error)
    }
}

impl From<state::Error> for Error {
    fn from(error: state::Error) -> Self {
        Self::State(error)
    }
}

impl From<ordered::Error> for Error {
    fn from(error: ordered::Error) -> Self {
        Self::StorageRoot(error)
    }
}

/// SNAP names trie nodes with hex-prefix extensions, including the empty root path.
pub fn hp_prefix(key: &Hash, depth: usize) -> Result<Vec<u8>, Error> {
    let path = Nibbles::from_bytes(key)?
        .prefix(depth)
        .ok_or(Error::PrefixDepth(depth))?;
    Ok(hex_prefix::encode(path, false)?)
}

#[derive(Clone, Debug, Default)]
pub struct Proof {
    /// Number of reached nodes, including embedded children.
    pub path_nodes: usize,
    /// Starting nibble of the matching leaf in the full secure key.
    pub leaf_nibbles: Option<usize>,
    /// Position of each hashed path node in the response. A missing position can
    /// represent a retained node or a repeated digest represented once on the wire.
    pub response_indices: Vec<Option<usize>>,
    /// Number of nonempty node blobs, including those outside this path.
    pub response_nodes: usize,
    pub reconstructed: bool,
}

impl Proof {
    pub fn response_path_nodes(&self) -> usize {
        self.response_indices.iter().flatten().count()
    }

    pub fn json(&self) -> Value {
        let mut indices = self.response_indices.iter().flatten();
        let in_path_order = indices.next().map(|&first| {
            let mut previous = first;
            indices.all(|&index| {
                let increases = previous < index;
                previous = index;
                increases
            })
        });
        let ordered_proof_usable = in_path_order.map(|_| {
            self.response_indices
                .iter()
                .enumerate()
                .all(|(index, position)| *position == Some(index))
        });
        json!({
            "path_nodes": self.path_nodes,
            "hashed_path_nodes": self.response_indices.len(),
            "response_path_nodes": self.response_path_nodes(),
            "response_nodes": self.response_nodes,
            "leaf_nibbles": self.leaf_nibbles,
            "response_indices": self.response_indices,
            "in_path_order": in_path_order,
            "ordered_proof_usable": ordered_proof_usable,
            "root_first": self.response_indices.first().copied().flatten().map(|index| index == 0),
            "reconstructed": self.reconstructed,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Missing {
    pub nibble_depth: usize,
    pub hash: Hash,
    pub proof: Proof,
}

impl Missing {
    pub fn json(&self) -> Value {
        json!({
            "outcome": "missing_node",
            "nibble_depth": self.nibble_depth,
            "hash": hex::encode(self.hash),
            "proof": self.proof.json(),
        })
    }
}

#[derive(Clone, Debug)]
pub enum Lookup<T> {
    Verified(T),
    Missing(Missing),
}

impl<T> Lookup<T> {
    fn try_map<U>(self, convert: impl FnOnce(T) -> Result<U, Error>) -> Result<Lookup<U>, Error> {
        Ok(match self {
            Self::Verified(value) => Lookup::Verified(convert(value)?),
            Self::Missing(missing) => Lookup::Missing(missing),
        })
    }

    fn verified(self) -> Result<T, Error> {
        match self {
            Self::Verified(value) => Ok(value),
            Self::Missing(missing) => Err(Error::Incomplete(missing)),
        }
    }
}

type TrieValue<'a> = (Option<&'a [u8]>, Proof);

struct Witness<'a> {
    store: NodeStore<'a, 'static, Keccak>,
    positions: HashMap<Hash, Vec<usize>>,
    response_nodes: usize,
}

impl<'a> Witness<'a> {
    fn new(
        nodes: impl IntoIterator<Item = Option<&'a [u8]>>,
        prior: &[&'a [u8]],
    ) -> Result<Self, Error> {
        let mut store = NodeStore::new(&Keccak);
        let mut positions = HashMap::<_, Vec<_>>::new();
        let mut response_nodes = 0;
        for (index, blob) in nodes.into_iter().enumerate() {
            if let Some(blob) = blob {
                let digest = store.admit_unaddressed(blob)?;
                positions.entry(digest).or_default().push(index);
                response_nodes += 1;
            }
        }
        for bytes in prior {
            store.admit_unaddressed(bytes)?;
        }
        Ok(Self {
            store,
            positions,
            response_nodes,
        })
    }

    fn lookup(&self, root: Hash, key: &Hash) -> Result<Lookup<TrieValue<'a>>, Error> {
        let path = Nibbles::from_bytes(key)?;
        let mut proof = Proof {
            response_nodes: self.response_nodes,
            ..Proof::default()
        };
        let mut reached_hashes = Vec::new();
        let mut leaf_depth = None;
        let walk = self
            .store
            .walk_observed(root, path, |depth, digest, is_leaf| {
                proof.path_nodes += 1;
                if is_leaf {
                    leaf_depth = Some(depth);
                }
                if let Some(digest) = digest {
                    let occurrence = reached_hashes
                        .iter()
                        .filter(|&&hash| hash == digest)
                        .count();
                    reached_hashes.push(digest);
                    let position = self
                        .positions
                        .get(&digest)
                        .and_then(|positions| positions.get(occurrence))
                        .copied();
                    proof.response_indices.push(position);
                }
            })?;
        Ok(match walk {
            Walk::Found(value) => {
                proof.leaf_nibbles = leaf_depth;
                Lookup::Verified((Some(value), proof))
            }
            Walk::Absent => Lookup::Verified((None, proof)),
            Walk::Missing { path, hash } => Lookup::Missing(Missing {
                nibble_depth: path.len(),
                hash,
                proof,
            }),
        })
    }
}

/// An account observation tied to the trusted state root and secure account key.
#[derive(Clone, Debug)]
pub struct VerifiedAccount {
    root: Hash,
    key: Hash,
    account: Option<state::Account>,
    proof: Proof,
    boundary_proof: Option<Proof>,
}

impl VerifiedAccount {
    pub fn account(&self) -> Option<state::Account> {
        self.account
    }

    pub fn state_root(&self) -> Hash {
        self.root
    }

    pub fn key(&self) -> Hash {
        self.key
    }

    pub fn proof(&self) -> &Proof {
        &self.proof
    }

    pub fn code_hash(&self) -> Option<CodeHash> {
        self.account.map(|account| CodeHash(account.code_hash))
    }

    pub fn json(&self) -> Value {
        json!({
            "outcome": "verified",
            "account_key": hex::encode(self.key()),
            "exists": self.account().is_some(),
            "storage_root": self.account().map(|account| hex::encode(account.storage_root)),
            "code_hash": self.code_hash().map(|hash| hex::encode(hash.digest())),
            "proof": self.proof().json(),
            "boundary_proof": self.boundary_proof.as_ref().map(Proof::json),
        })
    }
}

fn decode_account(
    root: Hash,
    key: Hash,
    (value, proof): TrieValue<'_>,
) -> Result<VerifiedAccount, Error> {
    Ok(VerifiedAccount {
        root,
        key,
        account: value.map(state::decode_account).transpose()?,
        proof,
        boundary_proof: None,
    })
}

/// Check a range requested with identical origin and limit. The peer can send
/// a higher boundary key when the exact key is absent. Authenticate both paths.
pub fn verify_account(
    root: Hash,
    key: Hash,
    response: &Snap<'_>,
) -> Result<VerifiedAccount, Error> {
    let Snap::AccountRange {
        accounts, proof, ..
    } = response
    else {
        return Err(Error::WrongResponse);
    };
    let witness = Witness::new(proof.iter().map(|item| Some(item.raw())), &[])?;
    let mut account = decode_account(root, key, witness.lookup(root, &key)?.verified()?)?;
    match accounts.as_slice() {
        [] if account.account.is_none() => {}
        [entry] if entry.hash == key => {
            let slim = state::decode_slim_account(&Keccak, entry.body.raw())?;
            if Some(slim) != account.account {
                return Err(Error::ValueMismatch);
            }
        }
        [entry] if entry.hash > key && account.account.is_none() => {
            let slim = state::decode_slim_account(&Keccak, entry.body.raw())?;
            let boundary = decode_account(
                root,
                entry.hash,
                witness.lookup(root, &entry.hash)?.verified()?,
            )?;
            if Some(slim) != boundary.account {
                return Err(Error::ValueMismatch);
            }
            account.boundary_proof = Some(boundary.proof);
        }
        _ => return Err(Error::RangeShape),
    }
    Ok(account)
}

#[derive(Clone, Debug)]
pub struct VerifiedStorage {
    pub value: state::Word,
    pub proof: Proof,
    boundary_proof: Option<Proof>,
}

impl VerifiedStorage {
    pub fn json(&self) -> Value {
        json!({
            "outcome": "verified",
            "value": hex::encode(self.value),
            "proof": self.proof.json(),
            "boundary_proof": self.boundary_proof.as_ref().map(Proof::json),
        })
    }
}

fn decode_storage((value, proof): TrieValue<'_>) -> Result<VerifiedStorage, Error> {
    Ok(VerifiedStorage {
        value: value
            .map(state::decode_storage)
            .transpose()?
            .unwrap_or_default(),
        proof,
        boundary_proof: None,
    })
}

/// Check a singleton slot range under the storage root of a verified account.
pub fn verify_storage(
    account: &VerifiedAccount,
    key: Hash,
    response: &Snap<'_>,
) -> Result<VerifiedStorage, Error> {
    let Snap::StorageRanges { slots, proof, .. } = response else {
        return Err(Error::WrongResponse);
    };
    let storage_root = account.account.ok_or(Error::MissingAccount)?.storage_root;
    let entry = match slots.as_slice() {
        [] => None,
        [entries] => match entries.as_slice() {
            [] => None,
            [entry] if entry.hash >= key => Some(entry),
            _ => return Err(Error::RangeShape),
        },
        _ => return Err(Error::RangeShape),
    };
    if let Some(entry) = entry
        && proof.is_empty()
        && storage_commitment(std::slice::from_ref(entry))? == storage_root
    {
        // An unproved complete singleton commits to one root leaf. If that leaf
        // has a different key, its commitment establishes the target's absence.
        let exists = entry.hash == key;
        let path = Proof {
            path_nodes: 1,
            leaf_nibbles: exists.then_some(0),
            reconstructed: true,
            ..Proof::default()
        };
        let value = exists.then_some(entry.body);
        return decode_storage((value, path));
    }

    let witness = Witness::new(proof.iter().map(|item| Some(item.raw())), &[])?;
    let (value, path) = witness.lookup(storage_root, &key)?.verified()?;
    let mut storage = decode_storage((value, path))?;
    match entry {
        None if value.is_none() => {}
        Some(entry) if entry.hash == key && value == Some(entry.body) => {}
        Some(entry) if entry.hash > key && value.is_none() => {
            let path = verify_slot_entry(&witness, storage_root, entry)?;
            storage.boundary_proof = Some(path);
        }
        _ => return Err(Error::ValueMismatch),
    }
    Ok(storage)
}

fn storage_commitment(entries: &[Slot<'_>]) -> Result<Hash, Error> {
    let entries = entries
        .iter()
        .map(|entry| {
            state::decode_storage(entry.body)?;
            Ok((entry.hash, entry.body))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(ordered::secure_root(&Keccak, &entries)?)
}

fn verify_slot_entry(witness: &Witness<'_>, root: Hash, entry: &Slot<'_>) -> Result<Proof, Error> {
    let (value, proof) = witness.lookup(root, &entry.hash)?.verified()?;
    if value != Some(entry.body) {
        return Err(Error::ValueMismatch);
    }
    state::decode_storage(entry.body)?;
    Ok(proof)
}

/// Completeness is required for a batch timing sample. Endpoint proofs of a
/// truncated trie can authenticate its endpoint values without proving a full trie.
#[derive(Debug)]
pub struct StorageBatch {
    pub complete: bool,
    pub verified_accounts: usize,
    pub verified_slots: usize,
    pub returned_groups: usize,
    pub returned_proof_nodes: usize,
    pub boundary_proofs: Vec<Proof>,
    pub refusal: Option<Error>,
}

impl StorageBatch {
    pub fn json(&self) -> Value {
        json!({
            "outcome": if self.complete { "verified" } else { "incomplete" },
            "verified_accounts": self.verified_accounts,
            "verified_slots": self.verified_slots,
            "returned_groups": self.returned_groups,
            "returned_proof_nodes": self.returned_proof_nodes,
            "boundary_proofs": self.boundary_proofs.iter().map(Proof::json).collect::<Vec<_>>(),
            "refusal": self.refusal.as_ref().map(ToString::to_string),
        })
    }
}

/// Verify the full-range batch form with unbounded origin and limit. A peer
/// can omit empty groups because the verified accounts already commit to them.
pub fn verify_storage_batch(
    accounts: &[VerifiedAccount],
    response: &Snap<'_>,
) -> Result<StorageBatch, Error> {
    let Snap::StorageRanges { slots, proof, .. } = response else {
        return Err(Error::WrongResponse);
    };
    let first = accounts.first().ok_or(Error::BatchAccounts)?;
    if accounts
        .iter()
        .any(|account| account.state_root() != first.state_root())
    {
        return Err(Error::BatchAccounts);
    }
    let empty = keccak(trie::EMPTY_TRIE);
    let roots = accounts.iter().filter_map(|account| {
        account
            .account()
            .map(|account| account.storage_root)
            .filter(|&root| root != empty)
    });
    let roots = roots.collect::<Vec<_>>();
    let groups = slots.iter().filter(|group| !group.is_empty());
    let group_count = groups.clone().count();
    if group_count > roots.len() {
        return Err(Error::BatchGroups);
    }
    let mut batch = StorageBatch {
        complete: group_count == roots.len(),
        verified_accounts: accounts.len() - roots.len(),
        verified_slots: 0,
        returned_groups: slots.len(),
        returned_proof_nodes: proof.len(),
        boundary_proofs: Vec::new(),
        refusal: None,
    };
    for (index, (root, group)) in roots.into_iter().zip(groups).enumerate() {
        if storage_commitment(group)? == root {
            batch.verified_accounts += 1;
            batch.verified_slots += group.len();
            continue;
        }
        batch.complete = false;
        batch.refusal = Some(Error::ValueMismatch);
        if index + 1 == group_count && !proof.is_empty() {
            let witness = Witness::new(proof.iter().map(|item| Some(item.raw())), &[])?;
            let mut entries = group.iter();
            let boundaries = entries.next().into_iter().chain(entries.next_back());
            for entry in boundaries {
                match verify_slot_entry(&witness, root, entry) {
                    Ok(path) => {
                        batch.verified_slots += 1;
                        batch.boundary_proofs.push(path);
                    }
                    Err(error) => batch.refusal = Some(error),
                }
            }
        }
        break;
    }
    if !batch.complete && batch.refusal.is_none() {
        batch.refusal = Some(Error::BatchGroups);
    }
    Ok(batch)
}

#[derive(Debug)]
pub struct TrieTarget {
    pub account: Lookup<VerifiedAccount>,
    pub storage: Option<Lookup<VerifiedStorage>>,
}

impl TrieTarget {
    pub fn complete(&self) -> bool {
        matches!(self.account, Lookup::Verified(_))
            && !matches!(self.storage, Some(Lookup::Missing(_)))
    }

    pub fn json(&self) -> Value {
        let account = match &self.account {
            Lookup::Verified(value) => value.json(),
            Lookup::Missing(missing) => missing.json(),
        };
        let storage = self.storage.as_ref().map(|lookup| match lookup {
            Lookup::Verified(value) => value.json(),
            Lookup::Missing(missing) => missing.json(),
        });
        json!({ "account": account, "storage": storage, "complete": self.complete() })
    }
}

/// Verify each target using a digest-indexed witness. Missing paths are rooted
/// in the admitted prefix and can name the next lookup. Earlier replies may
/// be supplied to finish a prefix request without trusting response position.
pub fn verify_trie_nodes<'a>(
    root: Hash,
    targets: &[(Hash, Option<Hash>)],
    response: &Snap<'a>,
    prior_nodes: &[&'a [u8]],
) -> Result<Vec<TrieTarget>, Error> {
    let Snap::TrieNodes { nodes, .. } = response else {
        return Err(Error::WrongResponse);
    };
    let witness = Witness::new(
        nodes.iter().map(|item| item.map(|item| item.raw())),
        prior_nodes,
    )?;
    targets
        .iter()
        .map(|&(key, slot)| {
            let account = witness
                .lookup(root, &key)?
                .try_map(|found| decode_account(root, key, found))?;
            let storage = match (slot, &account) {
                (Some(slot), Lookup::Verified(account)) => {
                    let result = match account.account() {
                        Some(account) => witness
                            .lookup(account.storage_root, &slot)?
                            .try_map(decode_storage)?,
                        None => Lookup::Verified(decode_storage((None, Proof::default()))?),
                    };
                    Some(result)
                }
                _ => None,
            };
            Ok(TrieTarget { account, storage })
        })
        .collect()
}

/// A bytecode commitment obtained from a verified account at a trusted root.
/// A prior-head commitment authenticates these bytes. Using them at the current
/// head also requires the current account to commit to the same digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CodeHash(Hash);

impl CodeHash {
    pub fn digest(self) -> Hash {
        self.0
    }
}

pub fn verify_bytecodes(hashes: &[CodeHash], response: &Snap<'_>) -> Result<(), Error> {
    let Snap::ByteCodes { codes, .. } = response else {
        return Err(Error::WrongResponse);
    };
    if hashes.len() != codes.len() {
        return Err(Error::CodeCount);
    }
    for (index, (hash, code)) in hashes.iter().zip(codes).enumerate() {
        state::check_code(&Keccak, hash.digest(), code)
            .map_err(|_| Error::CodeHashMismatch { index })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use litepulse_verify::rlp;
    use litepulse_wire::{messages, rlp::ListItem};

    fn list(fields: &[&[u8]]) -> Vec<u8> {
        let items = fields
            .iter()
            .map(|raw| rlp::decode(raw).unwrap())
            .collect::<Vec<_>>();
        rlp::encode_list(&items).unwrap()
    }

    fn bytes(bytes: &[u8]) -> Vec<u8> {
        rlp::encode_bytes(bytes).unwrap()
    }

    fn item(raw: &[u8]) -> ListItem<'_> {
        ListItem::decode(raw).unwrap()
    }

    fn short(path: Nibbles<'_>, leaf: bool, second: &[u8]) -> Vec<u8> {
        let compact = hex_prefix::encode(path, leaf).unwrap();
        list(&[&bytes(&compact), second])
    }

    fn leaf(key: &Hash, depth: usize, value: &[u8]) -> Vec<u8> {
        let suffix = Nibbles::from_bytes(key).unwrap().advance(depth).unwrap();
        short(suffix, true, &bytes(value))
    }

    fn branch(children: &[(usize, &[u8])]) -> Vec<u8> {
        // Sixteen indexed child fields and the terminal value field.
        let mut fields = [trie::EMPTY_TRIE; 17];
        for &(index, value) in children {
            fields[index] = value;
        }
        list(&fields)
    }

    fn account_value(storage_root: &[u8], code_hash: &[u8]) -> Vec<u8> {
        list(&[
            trie::EMPTY_TRIE,
            &[7],
            &bytes(storage_root),
            &bytes(code_hash),
        ])
    }

    fn account_response<'a>(key: Hash, slim: &'a [u8], nodes: &[&'a [u8]]) -> Snap<'a> {
        Snap::AccountRange {
            id: 1,
            accounts: vec![messages::Account {
                hash: key,
                body: item(slim),
            }],
            proof: nodes.iter().map(|raw| item(raw)).collect(),
        }
    }

    #[test]
    fn authenticates_exact_account_absence_and_locks_bytecode_to_its_hash() {
        let mut key = Hash::default();
        key[0] = 0x10;
        let absent_key = Hash::default();
        let code = [0x60, 1, 0x00];
        let digest = keccak(&code);
        let empty_root = keccak(trie::EMPTY_TRIE);
        let full = account_value(&empty_root, &digest);
        let slim = account_value(&[], &digest);
        let leaf = leaf(&key, 1, &full);
        let root_wire = branch(&[(1, &bytes(&keccak(&leaf)))]);
        let root = keccak(&root_wire);

        let payload = account_response(key, &slim, &[&leaf, &root_wire]).encode();
        let reply = Snap::decode(Snap::ACCOUNT_RANGE, &payload).unwrap();
        let verified = verify_account(root, key, &reply).unwrap();
        assert_eq!(verified.account().unwrap().balance[31], 7);
        assert_eq!(verified.proof().path_nodes, 2);
        assert_eq!(verified.proof().leaf_nibbles, Some(1));
        assert_eq!(verified.proof().json()["in_path_order"], false);
        assert_eq!(verified.proof().response_indices, [Some(1), Some(0)]);

        let absence = verify_account(root, absent_key, &reply).unwrap();
        assert!(absence.account().is_none());
        assert_eq!(absence.proof().path_nodes, 1);
        assert_eq!(absence.boundary_proof.unwrap().leaf_nibbles, Some(1));

        let forged = account_value(&[], &empty_root);
        let bad_reply = account_response(key, &forged, &[&root_wire, &leaf]);
        assert!(matches!(
            verify_account(root, key, &bad_reply),
            Err(Error::ValueMismatch)
        ));
        assert!(verify_account(root, absent_key, &bad_reply).is_err());
        assert!(verify_account(keccak(b"other root"), key, &reply).is_err());

        let code_hash = verified.code_hash().unwrap();
        let good_payload = Snap::ByteCodes {
            id: 1,
            codes: vec![&code],
        }
        .encode();
        let good = Snap::decode(Snap::BYTE_CODES, &good_payload).unwrap();
        let bad = Snap::ByteCodes {
            id: 1,
            codes: vec![&code[..2]],
        };
        assert!(verify_bytecodes(&[code_hash], &good).is_ok());
        assert!(matches!(
            verify_bytecodes(&[code_hash], &bad),
            Err(Error::CodeHashMismatch { index: 0 })
        ));
        assert!(matches!(
            verify_bytecodes(&[], &good),
            Err(Error::CodeCount)
        ));
    }

    #[test]
    fn missing_node_is_bound_to_prefix_and_refill_observes_inline_leaf_depth() {
        let mut account_key = Hash::default();
        account_key[0] = 0x10;
        let mut slot_a = Hash::default();
        let mut slot_b = Hash::default();
        slot_a[31] = 1;
        slot_b[31] = 2;
        let prefix = Nibbles::from_bytes(&slot_a).unwrap().prefix(63).unwrap();
        let leaves = branch(&[(1, &[0xc2, 0x20, 0x01]), (2, &[0xc2, 0x20, 0x02])]);
        let storage_wire = short(prefix, false, &leaves);
        let storage_root = keccak(&storage_wire);
        let empty_code = keccak(&[]);
        let account_wire = leaf(&account_key, 1, &account_value(&storage_root, &empty_code));
        let root_wire = branch(&[(1, &bytes(&keccak(&account_wire)))]);
        let root = keccak(&root_wire);
        let target = [(account_key, Some(slot_a))];

        let ahead = Snap::TrieNodes {
            id: 1,
            nodes: vec![Some(item(&root_wire)), None],
        };
        let first = verify_trie_nodes(root, &target, &ahead, &[]).unwrap();
        let Lookup::Missing(missing) = &first[0].account else {
            panic!("account should be missing")
        };
        assert_eq!(missing.hash, keccak(&account_wire));
        assert_eq!(missing.nibble_depth, 1);
        assert_eq!(missing.proof.response_path_nodes(), 1);
        assert!(!first[0].complete());
        assert_eq!(
            hp_prefix(&account_key, missing.nibble_depth).unwrap(),
            [0x11]
        );

        let refill_payload = Snap::TrieNodes {
            id: 2,
            nodes: vec![Some(item(&account_wire)), Some(item(&storage_wire))],
        }
        .encode();
        let refill = Snap::decode(Snap::TRIE_NODES, &refill_payload).unwrap();
        let filled = verify_trie_nodes(root, &target, &refill, &[&root_wire]).unwrap();
        assert!(filled[0].complete());
        let Some(Lookup::Verified(slot)) = &filled[0].storage else {
            panic!("slot should verify")
        };
        assert_eq!(slot.value[31], 1);
        assert_eq!(slot.proof.path_nodes, 3);
        assert_eq!(slot.proof.leaf_nibbles, Some(64));
        assert_eq!(slot.proof.response_indices, [Some(1)]);
        assert_eq!(hp_prefix(&slot_b, 0).unwrap(), [0]);
        assert_eq!(hp_prefix(&slot_b, 2).unwrap(), [0, 0]);
        assert!(matches!(
            hp_prefix(&slot_b, 65),
            Err(Error::PrefixDepth(65))
        ));

        let reply_payload = Snap::StorageRanges {
            id: 3,
            slots: vec![vec![Slot {
                hash: slot_a,
                body: &[1],
            }]],
            proof: vec![item(&storage_wire)],
        }
        .encode();
        let reply = Snap::decode(Snap::STORAGE_RANGES, &reply_payload).unwrap();
        let Lookup::Verified(account) = &filled[0].account else {
            panic!("account should verify")
        };
        assert_eq!(
            verify_storage(account, slot_a, &reply).unwrap().value,
            slot.value
        );
        assert!(verify_storage(account, slot_b, &reply).is_err());

        // The hand-encoded compressed branch and its inline leaves are an
        // independent fixture for the full-trie storage commitment.
        let reply = Snap::StorageRanges {
            id: 4,
            slots: vec![vec![
                Slot {
                    hash: slot_a,
                    body: &[1],
                },
                Slot {
                    hash: slot_b,
                    body: &[2],
                },
            ]],
            proof: Vec::new(),
        };
        let complete = verify_storage_batch(std::slice::from_ref(account), &reply).unwrap();
        assert!(complete.complete);
        assert_eq!(complete.verified_slots, 2);

        let reply = Snap::StorageRanges {
            id: 5,
            slots: vec![vec![Slot {
                hash: slot_a,
                body: &[1],
            }]],
            proof: vec![item(&storage_wire)],
        };
        let partial = verify_storage_batch(std::slice::from_ref(account), &reply).unwrap();
        assert!(!partial.complete);
        assert_eq!(partial.verified_slots, 1);
        assert_eq!(partial.verified_accounts, 0);
    }

    #[test]
    fn rejects_missing_or_relabelled_slot_without_commitment_and_rebuilds_full_singleton() {
        let account_key = [1; 32];
        let slot_a = [2; 32];
        let slot_b = [3; 32];
        let storage_wire = leaf(&slot_b, 0, &[1]);
        let storage_root = keccak(&storage_wire);
        let empty_code = keccak(&[]);
        let full = account_value(&storage_root, &empty_code);
        let slim = account_value(&storage_root, &[]);
        let account_wire = leaf(&account_key, 0, &full);
        let root = keccak(&account_wire);
        let response = account_response(account_key, &slim, &[&account_wire]);
        let account = verify_account(root, account_key, &response).unwrap();

        let good = Snap::StorageRanges {
            id: 1,
            slots: vec![vec![Slot {
                hash: slot_b,
                body: &[1],
            }]],
            proof: vec![],
        };
        let found = verify_storage(&account, slot_b, &good).unwrap();
        assert!(found.proof.reconstructed);
        assert_eq!(found.value[31], 1);
        let absent = verify_storage(&account, slot_a, &good).unwrap();
        assert_eq!(absent.value, state::Word::default());

        let bad = Snap::StorageRanges {
            id: 2,
            slots: vec![vec![Slot {
                hash: slot_a,
                body: &[1],
            }]],
            proof: vec![item(&storage_wire)],
        };
        assert!(matches!(
            verify_storage(&account, slot_a, &bad),
            Err(Error::ValueMismatch)
        ));
        let empty = Snap::StorageRanges {
            id: 3,
            slots: vec![],
            proof: vec![],
        };
        assert!(matches!(
            verify_storage(&account, slot_a, &empty),
            Err(Error::Incomplete(_))
        ));
        assert!(!verify_storage_batch(&[account], &empty).unwrap().complete);
    }

    #[test]
    fn batch_binds_each_returned_group_to_its_requested_account_root() {
        let account_keys = [[0x11; 32], [0x22; 32], [0x33; 32]];
        let groups = [
            vec![Slot {
                hash: [0xa1; 32],
                body: &[1],
            }],
            vec![Slot {
                hash: [0xa3; 32],
                body: &[3],
            }],
        ];
        let storage_roots = [
            keccak(&leaf(&groups[0][0].hash, 0, groups[0][0].body)),
            keccak(trie::EMPTY_TRIE),
            keccak(&leaf(&groups[1][0].hash, 0, groups[1][0].body)),
        ];
        let empty_code = keccak(&[]);
        let leaves = std::array::from_fn::<_, 3, _>(|index| {
            leaf(
                &account_keys[index],
                1,
                &account_value(&storage_roots[index], &empty_code),
            )
        });
        let references = leaves.each_ref().map(|leaf| bytes(&keccak(leaf)));
        let root_wire = branch(&[
            (1, &references[0]),
            (2, &references[1]),
            (3, &references[2]),
        ]);
        let root = keccak(&root_wire);
        let accounts = account_keys
            .into_iter()
            .zip(storage_roots)
            .zip(&leaves)
            .map(|((key, storage_root), leaf)| {
                let slim = account_value(&storage_root, &[]);
                verify_account(
                    root,
                    key,
                    &account_response(key, &slim, &[&root_wire, leaf]),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();

        let correct = Snap::StorageRanges {
            id: 1,
            slots: groups.to_vec(),
            proof: vec![],
        };
        let verified = verify_storage_batch(&accounts, &correct).unwrap();
        assert!(verified.complete);
        assert_eq!(verified.verified_accounts, 3);
        assert_eq!(verified.verified_slots, 2);

        let swapped = Snap::StorageRanges {
            id: 2,
            slots: vec![groups[1].clone(), groups[0].clone()],
            proof: vec![],
        };
        let refused = verify_storage_batch(&accounts, &swapped).unwrap();
        assert!(!refused.complete);
        assert_eq!(refused.verified_accounts, 1);
        assert_eq!(refused.verified_slots, 0);
    }
}
