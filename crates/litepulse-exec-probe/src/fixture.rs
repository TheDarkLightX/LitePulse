use std::collections::{BTreeMap, HashMap};
use std::fmt;

use litepulse_verify::{
    hex_prefix::Nibbles,
    state,
    trie::{self, Digest, Hasher, NodeStore},
};
use revm::bytecode::Bytecode;
use revm::primitives::{Address, B256, U256, hex};
use revm::state::AccountInfo;
use serde::{Deserialize, Serialize};
use sha3::{Digest as _, Keccak256};

use crate::ReadKey;

#[derive(Clone, Copy)]
struct Keccak;
impl Hasher for Keccak {
    fn hash(&self, bytes: &[u8]) -> Digest {
        Keccak256::digest(bytes).into()
    }
}

pub type Failure = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, Failure>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Header {
    pub number: String,
    pub timestamp: String,
    pub gas_limit: String,
    pub base_fee_per_gas: String,
    pub miner: String,
    pub mix_hash: String,
    pub state_root: String,
    pub hash: String,
}

impl Header {
    pub fn number(&self) -> Result<u64> {
        Ok(u64::from_str_radix(
            self.number.trim_start_matches("0x"),
            16,
        )?)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountProof {
    address: String,
    account_proof: Option<Vec<String>>,
    nonce: String,
    balance: String,
    storage_hash: String,
    code_hash: String,
}

#[derive(Deserialize)]
struct SlotProof {
    key: String,
    proof: Option<Vec<String>>,
    value: String,
}

#[derive(Deserialize)]
pub struct Witness {
    accounts: BTreeMap<String, AccountProof>,
    slots: BTreeMap<String, SlotProof>,
    codes: BTreeMap<String, String>,
    headers: BTreeMap<String, Header>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Access {
    pub address: String,
    pub storage_keys: Vec<String>,
}

#[derive(Deserialize)]
pub struct Input {
    pub from: String,
    pub to: Option<String>,
    pub nonce: u64,
    pub value: String,
    pub gas: u64,
    pub fee: String,
    pub tip: String,
    pub typed: bool,
    pub data: String,
    pub access_list: Option<Vec<Access>>,
    pub coinbase_override: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Outcome {
    pub gas: u64,
    pub status: String,
    pub output: String,
    pub logs: Vec<Log>,
    pub estimate: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Log {
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
}

#[derive(Deserialize)]
pub struct Case {
    pub name: String,
    pub input: Input,
    pub result: Outcome,
}

#[derive(Deserialize)]
pub struct Dataset {
    pub head: Header,
    pub parent: Option<Header>,
    pub witness: Witness,
    pub cases: Option<Vec<Case>>,
    pub transactions: Option<Vec<Case>>,
    pub precompiles: Vec<String>,
}

pub fn bytes(value: &str) -> Result<Vec<u8>> {
    hex::decode(value.trim_start_matches("0x"))
        .map_err(|error| format!("hex bytes: {error:?}").into())
}

pub fn word(value: &str) -> Result<U256> {
    U256::from_str_radix(value.trim_start_matches("0x"), 16)
        .map_err(|error| format!("hex quantity: {error:?}").into())
}

pub fn fixed<const N: usize>(value: &str) -> Result<[u8; N]> {
    bytes(value)?
        .try_into()
        .map_err(|_| format!("wrong width for {value}").into())
}

pub fn encode(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn proof(proof: Option<&Vec<String>>) -> Result<Vec<Vec<u8>>> {
    proof
        .into_iter()
        .flatten()
        .map(|value| bytes(value))
        .collect()
}

fn check<T, E: fmt::Debug>(value: std::result::Result<T, E>) -> Result<T> {
    value.map_err(|error| format!("proof: {error:?}").into())
}

fn verified_value<'a>(
    nodes: &NodeStore<'a, '_, Keccak>,
    root: Digest,
    digest: &Digest,
) -> Result<Option<&'a [u8]>> {
    let key = check(Nibbles::from_bytes(digest))?;
    match check(nodes.walk(root, key))? {
        trie::Walk::Found(bytes) => Ok(Some(bytes)),
        trie::Walk::Absent => Ok(None),
        trie::Walk::Missing { hash, .. } => {
            Err(format!("missing proof node {}", encode(&hash)).into())
        }
    }
}

#[derive(Default)]
pub struct Memory {
    pub accounts: HashMap<Address, Option<state::Account>>,
    pub storage: HashMap<(Address, U256), U256>,
    pub codes: HashMap<B256, Bytecode>,
    pub headers: HashMap<u64, B256>,
    pub proof_checks: usize,
}

impl Memory {
    pub fn verify(data: &Dataset) -> Result<Self> {
        let head = data.parent.as_ref().unwrap_or(&data.head);
        let root = fixed(&head.state_root)?;
        let prefix = format!("{}:", head.number()?);
        let witness = &data.witness;
        let mut memory = Self::default();
        let available_paths: Vec<_> = witness
            .accounts
            .iter()
            .filter(|(key, _)| key.starts_with(&prefix))
            .map(|(_, account)| proof(account.account_proof.as_ref()))
            .collect::<Result<_>>()?;
        let mut nodes = NodeStore::new(&Keccak);
        for raw in available_paths.iter().flatten() {
            check(nodes.admit(Keccak.hash(raw), raw))?;
        }
        for (key, claims) in &witness.accounts {
            let Some(value) = key.strip_prefix(&prefix) else {
                continue;
            };
            let address = fixed(value)?;
            if address != fixed(&claims.address)? {
                return Err(format!("account witness address mismatch {key}").into());
            }
            let digest = state::secure_account_key(&Keccak, &address);
            let account = verified_value(&nodes, root, &digest)?
                .map(|bytes| check(state::decode_account(bytes)))
                .transpose()?;
            memory.proof_checks += 1;
            if let Some(account) = account {
                if U256::from(account.nonce) != word(&claims.nonce)?
                    || U256::from_be_bytes(account.balance) != word(&claims.balance)?
                    || account.storage_root != fixed(&claims.storage_hash)?
                    || account.code_hash != fixed(&claims.code_hash)?
                {
                    return Err(format!("decoded account differs from Go claims {key}").into());
                }
                if let Some(code) = witness.codes.get(key) {
                    let code = bytes(code)?;
                    if Keccak.hash(&code) != account.code_hash {
                        return Err(format!("code hash mismatch {key}").into());
                    }
                    memory
                        .codes
                        .insert(account.code_hash.into(), Bytecode::new_legacy(code.into()));
                }
            }
            memory.accounts.insert(address.into(), account);
        }
        for (key, claim) in &witness.slots {
            let Some(value) = key.strip_prefix(&prefix) else {
                continue;
            };
            let (address, slot) = value.split_once(':').ok_or("unqualified slot")?;
            let address: Address = fixed::<{ state::ADDRESS_BYTES }>(address)?.into();
            let slot = check(state::parse_storage_key(slot))?;
            if slot != check(state::parse_storage_key(&claim.key))? {
                return Err(format!("slot witness key mismatch {key}").into());
            }
            let storage_root = memory
                .accounts
                .get(&address)
                .ok_or("slot without account proof")?
                .as_ref()
                .map_or_else(|| Keccak.hash(trie::EMPTY_TRIE), |a| a.storage_root);
            let parts = proof(claim.proof.as_ref())?;
            let mut slot_nodes = NodeStore::new(&Keccak);
            for raw in &parts {
                check(slot_nodes.admit(Keccak.hash(raw), raw))?;
            }
            let digest = state::secure_storage_key(&Keccak, &slot);
            let actual = match verified_value(&slot_nodes, storage_root, &digest)? {
                Some(bytes) => U256::from_be_bytes(check(state::decode_storage(bytes))?),
                None => U256::ZERO,
            };
            memory.proof_checks += 1;
            if actual != word(&claim.value)? {
                return Err(format!("decoded slot differs from Go claim {key}").into());
            }
            memory
                .storage
                .insert((address, U256::from_be_bytes(slot)), actual);
        }
        // Shanghai warms coinbase. If its account was never read by the
        // referee, accept the result only if the paths already prove it.
        for header in [&data.head, head] {
            let address: [u8; state::ADDRESS_BYTES] = fixed(&header.miner)?;
            if !memory.accounts.contains_key(&Address::from(address)) {
                let digest = state::secure_account_key(&Keccak, &address);
                let key = check(Nibbles::from_bytes(&digest))?;
                match check(nodes.walk(root, key))? {
                    trie::Walk::Found(bytes) => {
                        let account = check(state::decode_account(bytes))?;
                        memory.accounts.insert(address.into(), Some(account));
                    }
                    trie::Walk::Absent => {
                        memory.accounts.insert(address.into(), None);
                    }
                    trie::Walk::Missing { .. } => {}
                }
            }
        }
        // These hashes are supplied by the Go referee from the block fixture.
        // The recorded probe only observes BLOCKHASH if it is in this window.
        for header in witness.headers.values().chain(data.parent.iter()) {
            memory.headers.insert(
                header.number()?,
                fixed::<{ trie::HASH_BYTES }>(&header.hash)?.into(),
            );
        }
        Ok(memory)
    }

    pub fn account(&self, address: Address) -> Option<Option<AccountInfo>> {
        self.accounts.get(&address).map(|value| {
            value.map(|account| AccountInfo {
                balance: U256::from_be_bytes(account.balance),
                nonce: account.nonce,
                code_hash: account.code_hash.into(),
                code: None,
                ..AccountInfo::default()
            })
        })
    }

    pub fn slot(&self, address: Address, slot: U256) -> Option<U256> {
        self.storage.get(&(address, slot)).copied().or_else(|| {
            self.accounts.get(&address).and_then(|account| {
                account
                    .is_none_or(|account| account.storage_root == Keccak.hash(trie::EMPTY_TRIE))
                    .then_some(U256::ZERO)
            })
        })
    }

    pub fn code(&self, hash: B256) -> Option<Bytecode> {
        if hash == revm::primitives::KECCAK_EMPTY {
            return Some(Bytecode::default());
        }
        self.codes.get(&hash).cloned()
    }

    pub fn has(&self, key: ReadKey) -> bool {
        match key {
            ReadKey::Account(addr) => self.accounts.contains_key(&addr),
            ReadKey::Code(hash) => self.code(hash).is_some(),
            ReadKey::Storage(addr, slot) => self.slot(addr, slot).is_some(),
            ReadKey::BlockHash(number) => self.headers.contains_key(&number),
        }
    }
}
