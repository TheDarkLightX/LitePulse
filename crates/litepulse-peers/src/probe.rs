use std::time::{Duration, Instant};

use litepulse_verify::{hex_prefix::Nibbles, state, trie};
use litepulse_wire::{
    chain::Head,
    messages::{Hash, Snap},
    session::{self, RequestTiming, Session},
};
use sha3::{Digest, Keccak256};

/// An execution head and secure account key supplied by the caller.
/// The caller is responsible for getting the head and root from consensus.
#[derive(Clone, Copy, Debug)]
pub struct Probe {
    pub head: Head,
    pub root: Hash,
    pub key: Hash,
}

#[derive(Debug)]
pub enum ProbeError {
    Wire(session::Error),
    Codec(litepulse_wire::messages::Error),
    Answer,
    AnswerSize(usize),
    Trie(trie::Error),
    Account(state::Error),
    Mismatch,
    Clock,
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "state probe: {self:?}")
    }
}

impl std::error::Error for ProbeError {}

/// Evidence for a single account at the root of the probe that obtained it.
#[derive(Debug)]
pub struct VerifiedAccount {
    root: Hash,
    key: Hash,
    account: state::Account,
}

impl VerifiedAccount {
    pub fn root(&self) -> Hash {
        self.root
    }

    pub fn key(&self) -> Hash {
        self.key
    }

    pub fn account(&self) -> state::Account {
        self.account
    }
}

struct Keccak;

impl trie::Hasher for Keccak {
    fn hash(&self, bytes: &[u8]) -> Hash {
        Keccak256::digest(bytes).into()
    }
}

// A one-key SNAP range may carry its complete proof even when the soft data
// allowance is one byte. See the vendored snap handler's account range proof.
const ONE_KEY_BYTES: u64 = 1;
// The probe is the first subprotocol request on the fresh connection.
const PROBE_ID: u64 = 1;
// A 32-byte secure key has 64 nibbles. Every nonterminal MPT hop consumes
// at least one nibble. The largest path node is a branch with 17 short
// fields; 33 bytes each is enough for a 32-byte hash or inline reference.
// The RLP list prefix and SNAP byte-string prefix each need at most 3 more
// bytes at that size. An account leaf is smaller than a branch.
const MAX_PATH_NODES: usize = size_of::<Hash>() * 2 + 1;
const MAX_ENCODED_PATH_NODE: usize = 17 * (size_of::<Hash>() + 1) + 2 * 3;
// Reserve one path node's allowance for the account row and outer envelopes.
const MAX_ACCOUNT_ANSWER: usize = (MAX_PATH_NODES + 1) * MAX_ENCODED_PATH_NODE;

pub(crate) struct Probing {
    session: Session,
}

pub(crate) enum Negotiated {
    Snap(Probing),
    EthOnly(Session),
}

pub(crate) struct ProbeResult {
    pub session: Session,
    pub verified: Result<VerifiedAccount, ProbeError>,
    pub elapsed: Option<Duration>,
    pub answer: Option<Vec<u8>>,
}

impl Probing {
    pub(crate) fn begin(session: Session) -> Negotiated {
        if session.supports_snap() {
            Negotiated::Snap(Self { session })
        } else {
            Negotiated::EthOnly(session)
        }
    }

    pub(crate) fn answer(mut self, probe: Probe, wait: Duration, stop: Instant) -> ProbeResult {
        let started = Instant::now();
        let Some(until) = started.checked_add(wait).map(|until| until.min(stop)) else {
            return ProbeResult {
                session: self.session,
                verified: Err(ProbeError::Clock),
                elapsed: None,
                answer: None,
            };
        };
        let request = Snap::GetAccountRange {
            id: PROBE_ID,
            root: probe.root,
            origin: probe.key,
            limit: probe.key,
            bytes: ONE_KEY_BYTES,
        };
        let mut timing = RequestTiming::default();
        let response = self.session.request_snap(&request, until, &mut timing);
        let round_trip = started.elapsed();
        let (checked, answer) = match response {
            Ok(response) if response.payload.len() > MAX_ACCOUNT_ANSWER => {
                (Err(ProbeError::AnswerSize(response.payload.len())), None)
            }
            Ok(response) => (verify(probe, &response.payload), Some(response.payload)),
            Err(error) => (Err(ProbeError::Wire(error)), None),
        };
        ProbeResult {
            session: self.session,
            verified: checked,
            elapsed: Some(round_trip),
            answer,
        }
    }
}

fn verify(probe: Probe, response: &[u8]) -> Result<VerifiedAccount, ProbeError> {
    let Snap::AccountRange {
        accounts, proof, ..
    } = Snap::decode(Snap::ACCOUNT_RANGE, response).map_err(ProbeError::Codec)?
    else {
        return Err(ProbeError::Answer);
    };
    let [account] = accounts.as_slice() else {
        return Err(ProbeError::Answer);
    };
    if proof.len() > MAX_PATH_NODES {
        return Err(ProbeError::Answer);
    }
    if account.hash != probe.key {
        return Err(ProbeError::Mismatch);
    }
    let key = Nibbles::from_bytes(&probe.key).map_err(|_| ProbeError::Answer)?;
    let mut nodes = trie::NodeStore::new(&Keccak);
    for node in proof {
        nodes
            .admit_unaddressed(node.raw())
            .map_err(ProbeError::Trie)?;
    }
    let trie::Walk::Found(value) = nodes.walk(probe.root, key).map_err(ProbeError::Trie)? else {
        return Err(ProbeError::Answer);
    };
    let full = state::decode_account(value).map_err(ProbeError::Account)?;
    let slim =
        state::decode_slim_account(&Keccak, account.body.raw()).map_err(ProbeError::Account)?;
    if full != slim {
        return Err(ProbeError::Mismatch);
    }
    Ok(VerifiedAccount {
        root: probe.root,
        key: probe.key,
        account: full,
    })
}

#[cfg(test)]
pub(crate) fn fixture_proof() -> VerifiedAccount {
    use litepulse_wire::rlp;
    use trie::Hasher;

    fn bytes(value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        rlp::encode_bytes(&mut out, value);
        out
    }

    fn list(fields: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        rlp::encode_list(&mut out, &fields.concat());
        out
    }

    let key = [0; 32];
    let account = list(&[bytes(&[]), bytes(&[]), bytes(&[7; 32]), bytes(&[8; 32])]);
    let mut path = [0; 33];
    path[0] = 0x20; // even leaf path with 64 zero nibbles
    let leaf = list(&[bytes(&path), bytes(&account)]);
    let probe = Probe {
        head: Head {
            number: 0,
            timestamp: 0,
            hash: [0; 32],
        },
        root: Keccak.hash(&leaf),
        key,
    };
    let answer = list(&[
        bytes(&[1]),
        list(&[list(&[bytes(&key), account])]),
        list(&[bytes(&leaf)]),
    ]);
    let proof = verify(probe, &answer).expect("valid fixture");
    assert!(
        verify(
            Probe {
                root: [1; 32],
                ..probe
            },
            &answer
        )
        .is_err()
    );
    proof
}
