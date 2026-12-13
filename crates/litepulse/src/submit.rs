//! Check a submitted transaction against the recovered sender's verified
//! state, then relay it to peers unless relay is switched off.

use std::{fmt, time::Instant};

use litepulse_verify::{consensus::TrustedRoot, state::Address, trie::Digest};
use revm::primitives::U256;
use serde_json::Value;

use crate::{
    exec::chain_id,
    fees::TxPrice,
    peers::{BroadcastError, PeerPool, Requester, WaveCounts},
    read::{self, Keccak, Reader},
    transaction::{Transaction, TxError},
};

#[derive(Debug)]
pub enum Error {
    InvalidParams,
    Allocation,
    Decode(TxError),
    ChainId(U256),
    Signature(TxError),
    RootUnavailable,
    WrongRoot,
    SenderState(read::Error),
    NonceTooLow {
        state_nonce: u64,
        transaction_nonce: u64,
    },
    InsufficientFunds {
        balance: U256,
        cost: Option<U256>,
    },
    RelayOff,
    Broadcast(BroadcastError),
}

/// Whether admitted transactions go to peers. Relay is on unless the
/// operator turns it off; the speed comparison's measurement arms turn it
/// off so no run sends anything to the network.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Relay {
    #[default]
    On,
    Off,
}

impl Error {
    pub fn code(&self) -> i32 {
        if matches!(self, Self::InvalidParams) {
            -32602
        } else {
            -32000
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParams => {
                formatter.write_str("expected one 0x-prefixed transaction byte string")
            }
            Self::Allocation => formatter.write_str("transaction input allocation failed"),
            Self::Decode(error) | Self::Signature(error) => error.fmt(formatter),
            Self::ChainId(id) => write!(formatter, "invalid chain id {id} (want {})", chain_id()),
            Self::RootUnavailable => formatter.write_str("verified state root unavailable"),
            Self::WrongRoot => formatter.write_str("verified sender state is for a different root"),
            Self::SenderState(error) => {
                write!(formatter, "verified sender state unavailable: {error}")
            }
            Self::NonceTooLow {
                state_nonce,
                transaction_nonce,
            } => write!(
                formatter,
                "nonce too low: next nonce {state_nonce}, tx nonce {transaction_nonce}",
            ),
            Self::InsufficientFunds {
                balance,
                cost: Some(cost),
            } => write!(
                formatter,
                "insufficient funds for gas * price + value: balance {balance}, tx cost {cost}",
            ),
            Self::InsufficientFunds {
                balance,
                cost: None,
            } => write!(
                formatter,
                "insufficient funds for gas * price + value: balance {balance}, tx cost exceeds 256 bits",
            ),
            // The Go service's wording when it has no way to send
            // (pulselite/internal/rpcapi/eth.go SendRawTransaction).
            Self::RelayOff => formatter.write_str("transaction propagation not available"),
            Self::Broadcast(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for Error {}

pub fn parse_params(params: Option<&Value>) -> Result<Vec<u8>, Error> {
    let [argument] = params
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or(Error::InvalidParams)?
    else {
        return Err(Error::InvalidParams);
    };
    let hex = argument
        .as_str()
        .and_then(|text| text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")))
        .ok_or(Error::InvalidParams)?;
    if !hex.len().is_multiple_of(2) {
        return Err(Error::InvalidParams);
    }
    let mut raw = Vec::new();
    raw.try_reserve_exact(hex.len() / 2)
        .map_err(|_| Error::Allocation)?;
    raw.resize(hex.len() / 2, 0);
    hex::decode_to_slice(hex, &mut raw).map_err(|_| Error::InvalidParams)?;
    Ok(raw)
}

/// A canonical transaction whose protected chain ID matches PulseChain.
#[derive(Debug)]
pub struct Envelope<'a>(Transaction<'a>);

impl<'a> Envelope<'a> {
    pub fn decode(raw: &'a [u8]) -> Result<Self, Error> {
        let transaction = Transaction::decode(raw).map_err(Error::Decode)?;
        // Preserve the incumbent's acceptance of unprotected legacy transactions.
        if let Some(id) = transaction.chain_id()
            && id != U256::from(chain_id())
        {
            return Err(Error::ChainId(id));
        }
        Ok(Self(transaction))
    }

    /// The RPC entry point resolves the head between decode and signature recovery.
    pub fn check_signature(self) -> Result<CheckedEnvelope<'a>, Error> {
        let sender = self.0.sender().map_err(Error::Signature)?;
        Ok(CheckedEnvelope {
            transaction: self.0,
            sender,
        })
    }
}

/// The transaction has an authenticated sender, whose nonce and funds remain to check.
#[derive(Debug)]
pub struct CheckedEnvelope<'a> {
    transaction: Transaction<'a>,
    sender: Address,
}

impl<'a> CheckedEnvelope<'a> {
    fn check_state(&self, state_nonce: u64, balance: U256) -> Result<(), Error> {
        let transaction_nonce = self.transaction.nonce();
        if transaction_nonce < state_nonce {
            return Err(Error::NonceTooLow {
                state_nonce,
                transaction_nonce,
            });
        }
        let fee_cap = match self.transaction.price() {
            TxPrice::Fixed(price) => price,
            TxPrice::Dynamic { max_fee, .. } => max_fee,
        };
        let cost = fee_cap
            .checked_mul(U256::from(self.transaction.gas_limit()))
            .and_then(|fee| fee.checked_add(self.transaction.value()));
        // A cost above U256::MAX cannot be covered by any account balance.
        if cost.is_none_or(|cost| cost > balance) {
            return Err(Error::InsufficientFunds { balance, cost });
        }
        Ok(())
    }

    pub fn admit(
        self,
        reader: &Reader,
        peers: &PeerPool,
        root: &TrustedRoot<Keccak>,
        deadline: Instant,
        counts: &mut WaveCounts,
    ) -> Result<AdmittedTransaction<'a>, Error> {
        // Read the recovered sender here. A Verified account alone carries a
        // root but does not identify its key.
        let account = reader
            .account(
                peers,
                Requester::Caller,
                root,
                self.sender,
                deadline,
                counts,
            )
            .map_err(Error::SenderState)?;
        if account.root() != root.digest() {
            return Err(Error::WrongRoot);
        }
        let (nonce, balance) = account.value().as_ref().map_or((0, U256::ZERO), |account| {
            (account.nonce, U256::from_be_bytes(account.balance))
        });
        self.check_state(nonce, balance)?;
        Ok(AdmittedTransaction {
            raw: self.transaction.raw(),
            hash: self.transaction.hash(),
            sender: self.sender,
            root: account.root(),
        })
    }

    /// Admit the transaction under `root`, then relay it within the same
    /// deadline. Returns the transaction hash once a peer took it.
    pub fn publish(
        self,
        reader: &Reader,
        peers: &PeerPool,
        root: &TrustedRoot<Keccak>,
        deadline: Instant,
        counts: &mut WaveCounts,
        relay: Relay,
    ) -> Result<Digest, Error> {
        if peers.cover_seed().is_some() {
            return Err(Error::RelayOff);
        }
        self.admit(reader, peers, root, deadline, counts)?
            .relay(relay, |admitted| peers.broadcast(admitted, deadline))
    }
}

/// The original transaction bytes admitted under the recovered sender's verified root.
///
/// ```compile_fail,E0451
/// use litepulse::submit::AdmittedTransaction;
/// let forged = AdmittedTransaction { raw: &[0], hash: [0; 32], sender: [0; 20], root: [0; 32] };
/// ```
#[derive(Debug)]
pub struct AdmittedTransaction<'a> {
    raw: &'a [u8],
    hash: Digest,
    sender: Address,
    root: Digest,
}

impl<'a> AdmittedTransaction<'a> {
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    pub fn hash(&self) -> Digest {
        self.hash
    }

    pub fn sender(&self) -> Address {
        self.sender
    }

    pub fn root(&self) -> Digest {
        self.root
    }

    /// Hand the transaction to `broadcast` unless relay is off. It succeeds
    /// once at least one peer took a complete frame.
    pub fn relay(
        self,
        relay: Relay,
        broadcast: impl FnOnce(&Self) -> Result<usize, BroadcastError>,
    ) -> Result<Digest, Error> {
        if relay == Relay::Off {
            return Err(Error::RelayOff);
        }
        broadcast(&self).map_err(Error::Broadcast)?;
        Ok(self.hash)
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    use k256::ecdsa::SigningKey;
    use litepulse_verify::{
        state::{ADDRESS_BYTES, WORD_BYTES},
        trie::Hasher,
    };
    use litepulse_wire::rlp;

    use super::{Keccak, U256};

    #[derive(Clone, Copy, Debug)]
    pub(crate) enum FixtureDomain {
        Legacy(Option<u64>),
        AccessList(u64),
        Dynamic(u64),
    }

    fn encode_word(output: &mut Vec<u8>, bytes: &[u8]) {
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len());
        rlp::encode_bytes(output, &bytes[first..]);
    }

    pub(crate) fn signed_fixture(
        domain: FixtureDomain,
        valid_signature: bool,
        nonce: u64,
        gas_limit: u64,
        max_fee: U256,
        value: U256,
    ) -> Vec<u8> {
        let mut fields = Vec::new();
        // EIP-2718 type bytes for EIP-2930 and EIP-1559.
        let tag = match domain {
            FixtureDomain::Legacy(_) => None,
            FixtureDomain::AccessList(chain) => {
                rlp::encode_uint(&mut fields, chain);
                Some(1)
            }
            FixtureDomain::Dynamic(chain) => {
                rlp::encode_uint(&mut fields, chain);
                Some(2)
            }
        };
        rlp::encode_uint(&mut fields, nonce);
        if matches!(domain, FixtureDomain::Dynamic(_)) {
            // Keep the tip small so the balance cases distinguish it from the fee cap.
            rlp::encode_uint(&mut fields, 0);
        }
        encode_word(&mut fields, &max_fee.to_be_bytes::<WORD_BYTES>());
        rlp::encode_uint(&mut fields, gas_limit);
        rlp::encode_bytes(&mut fields, &[0x35; ADDRESS_BYTES]);
        encode_word(&mut fields, &value.to_be_bytes::<WORD_BYTES>());
        rlp::encode_bytes(&mut fields, &[]);
        if tag.is_some() {
            rlp::encode_list(&mut fields, &[]);
        }

        let mut unsigned = fields.clone();
        if let FixtureDomain::Legacy(Some(chain)) = domain {
            rlp::encode_uint(&mut unsigned, chain);
            rlp::encode_uint(&mut unsigned, 0);
            rlp::encode_uint(&mut unsigned, 0);
        }
        let mut signing: Vec<_> = tag.into_iter().collect();
        rlp::encode_list(&mut signing, &unsigned);
        // The scalar one is the public deterministic fixture key.
        let key = SigningKey::from_slice(&U256::ONE.to_be_bytes::<WORD_BYTES>()).unwrap();
        let (signature, recovery) = key.sign_prehash_recoverable(&Keccak.hash(&signing));
        assert!(!recovery.is_x_reduced());
        let parity = u64::from(recovery.is_y_odd());
        let v = match domain {
            FixtureDomain::Legacy(None) => 27 + parity,
            FixtureDomain::Legacy(Some(chain)) => 35 + 2 * chain + parity,
            _ => parity,
        };
        rlp::encode_uint(&mut fields, v);
        let (r, s) = signature.split_bytes();
        if valid_signature {
            encode_word(&mut fields, &r);
        } else {
            rlp::encode_uint(&mut fields, 0);
        }
        encode_word(&mut fields, &s);
        let mut raw = tag.into_iter().collect();
        rlp::encode_list(&mut raw, &fields);
        raw
    }
}

#[cfg(test)]
mod tests {
    use litepulse_verify::trie::Hasher;
    use serde_json::json;

    use super::*;
    use fixtures::{FixtureDomain, signed_fixture};

    #[derive(Debug, Eq, PartialEq)]
    enum Decision {
        Chain,
        Signature,
        Nonce,
        Funds,
        Admit,
    }

    #[test]
    fn submission_decisions_match_the_exhaustive_fixture_table() {
        let other = chain_id() + 1;
        let domains = [
            (FixtureDomain::Legacy(None), true),
            (FixtureDomain::Legacy(Some(chain_id())), true),
            (FixtureDomain::Legacy(Some(other)), false),
            (FixtureDomain::AccessList(chain_id()), true),
            (FixtureDomain::AccessList(other), false),
            (FixtureDomain::Dynamic(chain_id()), true),
            (FixtureDomain::Dynamic(other), false),
        ];
        // Independently declared costs test zero, exact bounds, and both overflow steps.
        let costs = [
            (0, U256::MAX, U256::ZERO, Some(U256::ZERO)),
            (2, U256::ONE, U256::ONE, Some(U256::from(3))),
            (1, U256::MAX, U256::ZERO, Some(U256::MAX)),
            (2, U256::MAX, U256::ZERO, None),
            (1, U256::MAX, U256::ONE, None),
        ];
        let balances = [
            U256::ZERO,
            U256::ONE,
            U256::from(2),
            U256::from(3),
            U256::from(4),
            U256::MAX,
        ];
        let nonces = [0, 1, 2, u64::MAX];
        let mut checked = 0;
        for (domain, correct_chain) in domains {
            for valid_signature in [true, false] {
                for transaction_nonce in nonces {
                    for (gas_limit, max_fee, value, expected_cost) in costs {
                        let raw = signed_fixture(
                            domain,
                            valid_signature,
                            transaction_nonce,
                            gas_limit,
                            max_fee,
                            value,
                        );
                        let envelope = Envelope::decode(&raw).and_then(Envelope::check_signature);
                        for state_nonce in nonces {
                            for balance in balances {
                                let expected = match (
                                    correct_chain,
                                    valid_signature,
                                    transaction_nonce >= state_nonce,
                                    expected_cost.is_some_and(|cost| balance >= cost),
                                ) {
                                    (false, _, _, _) => Decision::Chain,
                                    (true, false, _, _) => Decision::Signature,
                                    (true, true, false, _) => Decision::Nonce,
                                    (true, true, true, false) => Decision::Funds,
                                    (true, true, true, true) => Decision::Admit,
                                };
                                let actual = match &envelope {
                                    Err(Error::ChainId(_)) => Decision::Chain,
                                    Err(Error::Signature(_)) => Decision::Signature,
                                    Err(error) => {
                                        panic!("fixture envelope failed before pre-check: {error}")
                                    }
                                    Ok(envelope) => {
                                        match envelope.check_state(state_nonce, balance) {
                                            Ok(()) => Decision::Admit,
                                            Err(Error::NonceTooLow { .. }) => Decision::Nonce,
                                            Err(Error::InsufficientFunds { cost, .. }) => {
                                                assert_eq!(cost, expected_cost);
                                                Decision::Funds
                                            }
                                            Err(error) => {
                                                panic!("unexpected fixture refusal: {error}")
                                            }
                                        }
                                    }
                                };
                                assert_eq!(
                                    actual, expected,
                                    "{domain:?}, signature {valid_signature}, tx nonce {transaction_nonce}, state nonce {state_nonce}, expected cost {expected_cost:?}, balance {balance}"
                                );
                                checked += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(checked, 6_720);
    }

    #[test]
    fn rpc_parameter_errors_are_distinct_from_transaction_decode_errors() {
        for params in [
            json!([]),
            json!([1]),
            json!(["01"]),
            json!(["0x1"]),
            json!(["0xzz"]),
            json!(["0x01", "0x02"]),
        ] {
            let error = parse_params(Some(&params)).unwrap_err();
            assert!(matches!(error, Error::InvalidParams));
            assert_eq!(error.code(), -32602);
        }
        assert_eq!(
            parse_params(Some(&json!(["0X0180"]))).unwrap(),
            [0x01, 0x80]
        );
        let bytes = parse_params(Some(&json!(["0x"]))).unwrap();
        let error = Envelope::decode(&bytes).unwrap_err();
        assert!(matches!(error, Error::Decode(_)));
        assert_eq!(error.code(), -32000);
    }

    fn admitted(raw: &[u8]) -> AdmittedTransaction<'_> {
        AdmittedTransaction {
            raw,
            hash: Keccak.hash(raw),
            sender: [0x11; 20],
            root: [0x22; 32],
        }
    }

    /// With relay off the broadcast is never called, and the refusal uses
    /// the Go service's wording for a service that cannot send.
    #[test]
    fn relay_off_refuses_without_offering_the_transaction() {
        let raw = signed_fixture(
            FixtureDomain::Dynamic(chain_id()),
            true,
            0,
            21_000,
            U256::ZERO,
            U256::ZERO,
        );
        let mut offered = 0;
        let error = admitted(&raw)
            .relay(Relay::Off, |_| {
                offered += 1;
                Ok(1)
            })
            .unwrap_err();
        assert_eq!(offered, 0);
        assert!(matches!(error, Error::RelayOff));
        assert_eq!(error.code(), -32000);
        assert_eq!(error.to_string(), "transaction propagation not available");
        assert_eq!(Relay::default(), Relay::On);
    }

    /// Relay on offers exactly the admitted bytes once; any write returns the
    /// transaction hash, and every broadcast failure keeps its own refusal.
    #[test]
    fn relay_on_returns_the_hash_or_the_broadcast_refusal() {
        use litepulse_wire::{messages, session};

        let raw = signed_fixture(
            FixtureDomain::Dynamic(chain_id()),
            true,
            0,
            21_000,
            U256::ZERO,
            U256::ZERO,
        );
        let expected_hash = Keccak.hash(&raw);
        for written in [1, crate::peers::MAX_TRANSACTION_RECIPIENTS] {
            let mut offered = Vec::new();
            let hash = admitted(&raw)
                .relay(Relay::On, |transaction| {
                    offered.push(transaction.raw().to_vec());
                    Ok(written)
                })
                .unwrap();
            assert_eq!(hash, expected_hash);
            assert_eq!(offered, std::slice::from_ref(&raw));
        }
        type Refusal = (fn() -> BroadcastError, &'static str);
        let refusals: [Refusal; 7] = [
            (|| BroadcastError::NoPeers, "no p2p peers to broadcast to"),
            (
                || BroadcastError::Busy,
                "every p2p peer is busy; transaction not sent",
            ),
            (
                || BroadcastError::WriteFailed,
                "transaction write failed on every p2p peer",
            ),
            (
                || BroadcastError::Deadline,
                "transaction broadcast deadline elapsed",
            ),
            (|| BroadcastError::Closed, "peer pool closed"),
            (
                || BroadcastError::Unavailable,
                "peer pool state unavailable",
            ),
            (
                || BroadcastError::Packet(session::Error::from(messages::Error::MessageTooLarge)),
                "transaction does not fit one ETH message: ",
            ),
        ];
        for (refusal, message) in refusals {
            let error = admitted(&raw)
                .relay(Relay::On, |_| Err(refusal()))
                .unwrap_err();
            assert!(matches!(error, Error::Broadcast(_)));
            assert_eq!(error.code(), -32000);
            assert!(error.to_string().starts_with(message), "{error}");
        }
    }
}
