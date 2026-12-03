use std::{fmt::Write as _, fs, path::Path};

use litepulse_verify::{
    hex_prefix::Nibbles,
    state::{self, Account, Address, Word},
    trie::{self, Digest, Hasher, NodeStore, Walk},
};
use serde_json::{Value, json};
use sha3::{Digest as _, Keccak256};

pub type Result<T> = std::result::Result<T, String>;

pub struct PulseHash;

impl Hasher for PulseHash {
    fn hash(&self, bytes: &[u8]) -> Digest {
        Keccak256::digest(bytes).into()
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Key {
    pub address: Address,
    pub slot: Option<Word>,
}

impl Key {
    pub fn kind(self) -> &'static str {
        if self.slot.is_some() {
            "storage"
        } else {
            "account"
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    Account(Option<Account>),
    Slot(Word),
}

impl Observation {
    pub fn json(self) -> Value {
        match self {
            Self::Account(None) => Value::Null,
            Self::Account(Some(account)) => json!({
                "nonce": format!("0x{:x}", account.nonce),
                "balance": hex(&account.balance),
                "storageHash": hex(&account.storage_root),
                "codeHash": hex(&account.code_hash),
            }),
            Self::Slot(slot) => json!(hex(&slot)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Trie {
    Accounts,
    Storage(Address),
}

// The secure key along with a consumed prefix length identifies a node. Clear
// the unused suffix so accounts sharing a prefix share an index entry.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Prefix {
    packed: Digest,
    depth: u8,
}

impl Prefix {
    fn new(key: &Digest, path: Nibbles<'_>) -> Self {
        let mut packed = *key;
        for (index, byte) in packed.iter_mut().enumerate() {
            *byte = match (path.get(index * 2), path.get(index * 2 + 1)) {
                (Some(high), Some(low)) => high << 4 | low,
                (Some(high), None) => high << 4,
                _ => 0,
            };
        }
        Self {
            packed,
            depth: u8::try_from(path.len()).expect("a digest has 64 nibbles"),
        }
    }

    pub fn depth(self) -> u8 {
        self.depth
    }

    pub fn hex(self) -> String {
        let digits = hex(&self.packed);
        digits[.."0x".len() + usize::from(self.depth)].to_owned()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Node<'a> {
    pub trie: Trie,
    pub prefix: Prefix,
    pub digest: Digest,
    pub bytes: &'a [u8],
}

pub struct Checked {
    account: Option<Account>,
    observation: Observation,
}

#[derive(Debug)]
pub struct Witness {
    pub id: String,
    pub root: Digest,
    pub key: Key,
    pub rpc: Value,
    account: Option<Account>,
    empty_claims: bool,
    account_nodes: Vec<Vec<u8>>,
    slot_value: Option<Word>,
    slot_nodes: Vec<Vec<u8>>,
}

pub struct Prepared<'a> {
    pub root: Digest,
    pub key: Key,
    pub observation: Observation,
    pub nodes: Vec<Node<'a>>,
}

pub struct Head {
    pub root: Digest,
    pub number: Option<u64>,
    pub hash: Option<Digest>,
    pub parent: Option<Digest>,
    pub entries: Vec<Witness>,
}

pub fn load(file: &Path) -> Result<Vec<Head>> {
    let document: Value = serde_json::from_slice(&fs::read(file).map_err(error)?).map_err(error)?;
    let mut heads = Vec::new();
    for raw in array(&document["heads"], "heads")? {
        let header = &raw["header"];
        let root = fixed(&header["stateRoot"])?;
        let number = header["number"].as_str().map(quantity_u64).transpose()?;
        let hash = optional_fixed(&header["hash"])?;
        let parent = optional_fixed(&header["parentHash"])?;
        let entries = array(&raw["entries"], "entries")?
            .iter()
            .map(|entry| Witness::parse(root, entry))
            .collect::<Result<_>>()?;
        heads.push(Head {
            root,
            number,
            hash,
            parent,
            entries,
        });
    }
    Ok(heads)
}

impl Witness {
    fn parse(root: Digest, entry: &Value) -> Result<Self> {
        let id = string(&entry["id"], "id")?.to_owned();
        let address = fixed(&entry["address"])?;
        let slot = entry["slot"].as_str().map(storage_key).transpose()?;
        let result = &entry["result"];
        if fixed(&result["address"])? != address {
            return Err(format!("{id}: proof address mismatch"));
        }
        let account = Account {
            nonce: quantity_u64(string(&result["nonce"], "nonce")?)?,
            balance: word(&result["balance"])?,
            storage_root: fixed(&result["storageHash"])?,
            code_hash: fixed(&result["codeHash"])?,
        };
        let empty_claims = account.nonce == 0
            && account.balance == Word::default()
            && (account.code_hash == Digest::default() || account.code_hash == PulseHash.hash(&[]))
            && (account.storage_root == Digest::default()
                || account.storage_root == PulseHash.hash(trie::EMPTY_TRIE));
        let account_nodes = nodes(&result["accountProof"])?;
        let (slot_value, slot_nodes) = match (slot, array(&result["storageProof"], "storageProof")?)
        {
            (None, []) => (None, Vec::new()),
            (Some(slot), [item]) if storage_key(string(&item["key"], "storage key")?)? == slot => {
                (Some(word(&item["value"])?), nodes(&item["proof"])?)
            }
            _ => return Err(format!("{id}: storage proof roster mismatch")),
        };
        Ok(Self {
            id,
            root,
            key: Key { address, slot },
            rpc: entry["rpc"].clone(),
            account: Some(account),
            empty_claims,
            account_nodes,
            slot_value,
            slot_nodes,
        })
    }

    pub fn check(&self) -> Result<Checked> {
        let account_nodes = self
            .account_nodes
            .iter()
            .map(Vec::as_slice)
            .collect::<Vec<_>>();
        let account =
            state::verify_account(&PulseHash, self.root, &self.key.address, &account_nodes)
                .map_err(error)?;
        if match account {
            Some(_) => self.account != account,
            None => !self.empty_claims,
        } {
            return Err(format!("{}: account proof contradicts response", self.id));
        }
        let observation = if let Some(slot) = self.key.slot {
            let root = storage_root(account);
            let proof = self
                .slot_nodes
                .iter()
                .map(Vec::as_slice)
                .collect::<Vec<_>>();
            let value = state::verify_storage(&PulseHash, root, &slot, &proof).map_err(error)?;
            if Some(value) != self.slot_value {
                return Err(format!("{}: storage proof contradicts response", self.id));
            }
            Observation::Slot(value)
        } else {
            Observation::Account(account)
        };
        Ok(Checked {
            account,
            observation,
        })
    }

    pub fn prepare(&self, checked: Checked) -> Result<Prepared<'_>> {
        let mut nodes = Vec::new();
        // NodeStore identifies every consumed hash-addressed node and its
        // prefix. Unused response items and inlined children are never stored.
        let account = record_path(
            self.root,
            PulseHash.hash(&self.key.address),
            Trie::Accounts,
            &self.account_nodes,
            &mut nodes,
        )?
        .map(state::decode_account)
        .transpose()
        .map_err(error)?;
        if account != checked.account {
            return Err(format!("{}: account walkers disagree", self.id));
        }
        if let Some(slot) = self.key.slot {
            let root = storage_root(account);
            let actual = record_path(
                root,
                PulseHash.hash(&slot),
                Trie::Storage(self.key.address),
                &self.slot_nodes,
                &mut nodes,
            )?;
            let word = actual
                .map(state::decode_storage)
                .transpose()
                .map_err(error)?
                .unwrap_or_default();
            if Observation::Slot(word) != checked.observation {
                return Err(format!("{}: storage walkers disagree", self.id));
            }
        }
        Ok(Prepared {
            root: self.root,
            key: self.key,
            observation: checked.observation,
            nodes,
        })
    }
}

fn record_path<'a>(
    root: Digest,
    key: Digest,
    trie: Trie,
    proof: &'a [Vec<u8>],
    output: &mut Vec<Node<'a>>,
) -> Result<Option<&'a [u8]>> {
    let mut store = NodeStore::new(&PulseHash);
    let nibbles = Nibbles::from_bytes(&key).map_err(error)?;
    let mut remaining = proof.iter();
    loop {
        match store.walk(root, nibbles).map_err(error)? {
            Walk::Found(value) => return Ok(Some(value)),
            Walk::Absent => return Ok(None),
            Walk::Missing { path, hash } => {
                let bytes = remaining
                    .next()
                    .ok_or_else(|| format!("missing trie node {}", hex(&hash)))?;
                store.admit(hash, bytes).map_err(error)?;
                output.push(Node {
                    trie,
                    prefix: Prefix::new(&key, path),
                    digest: hash,
                    bytes,
                });
            }
        }
    }
}

pub fn observe<'a>(
    root: Digest,
    key: Key,
    store: &NodeStore<'a, '_, PulseHash>,
) -> Result<Observation> {
    let account_key = PulseHash.hash(&key.address);
    let account = walk(root, &account_key, store)?
        .map(state::decode_account)
        .transpose()
        .map_err(error)?;
    let Some(slot) = key.slot else {
        return Ok(Observation::Account(account));
    };
    let slot = PulseHash.hash(&slot);
    let value = walk(storage_root(account), &slot, store)?;
    let word = value
        .map(state::decode_storage)
        .transpose()
        .map_err(error)?
        .unwrap_or_default();
    Ok(Observation::Slot(word))
}

fn walk<'a>(
    root: Digest,
    key: &Digest,
    store: &NodeStore<'a, '_, PulseHash>,
) -> Result<Option<&'a [u8]>> {
    match store
        .walk(root, Nibbles::from_bytes(key).map_err(error)?)
        .map_err(error)?
    {
        Walk::Found(value) => Ok(Some(value)),
        Walk::Absent => Ok(None),
        Walk::Missing { hash, .. } => Err(format!("replay is missing {}", hex(&hash))),
    }
}

fn storage_root(account: Option<Account>) -> Digest {
    account
        .map(|account| account.storage_root)
        .unwrap_or_else(|| PulseHash.hash(trie::EMPTY_TRIE))
}

fn word(raw: &Value) -> Result<Word> {
    storage_key(string(raw, "word")?)
}

fn storage_key(raw: &str) -> Result<Word> {
    state::parse_storage_key(raw).map_err(error)
}

fn quantity_u64(raw: &str) -> Result<u64> {
    let digits = raw
        .strip_prefix("0x")
        .ok_or_else(|| format!("missing quantity prefix: {raw}"))?;
    u64::from_str_radix(digits, 16).map_err(error)
}

fn nodes(raw: &Value) -> Result<Vec<Vec<u8>>> {
    array(raw, "proof nodes")?.iter().map(bytes).collect()
}

fn optional_fixed<const N: usize>(raw: &Value) -> Result<Option<[u8; N]>> {
    if raw.is_null() {
        Ok(None)
    } else {
        fixed(raw).map(Some)
    }
}

fn fixed<const N: usize>(raw: &Value) -> Result<[u8; N]> {
    bytes(raw)?
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("expected {N} bytes, got {}", bytes.len()))
}

fn bytes(raw: &Value) -> Result<Vec<u8>> {
    let value = string(raw, "hex bytes")?;
    let digits = value
        .strip_prefix("0x")
        .ok_or_else(|| "missing hex prefix".to_owned())?;
    let pairs = digits.as_bytes().chunks_exact(2);
    if !pairs.remainder().is_empty() {
        return Err("hex bytes have an odd nibble".to_owned());
    }
    pairs
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).map_err(error)?, 16).map_err(error)
        })
        .collect()
}

fn array<'a>(value: &'a Value, name: &str) -> Result<&'a [Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| format!("missing array {name}"))
}

fn string<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value
        .as_str()
        .ok_or_else(|| format!("missing string {name}"))
}

pub fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity("0x".len() + bytes.len() * 2);
    output.push_str("0x");
    for byte in bytes {
        write!(output, "{byte:02x}").expect("write hex to string");
    }
    output
}

pub fn error(error: impl std::fmt::Debug) -> String {
    format!("{error:?}")
}
