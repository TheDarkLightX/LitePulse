//! Canonical legacy, EIP-2930 and EIP-1559 transaction envelopes.

use std::{borrow::Cow, fmt};

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use k256::elliptic_curve::scalar::IsHigh;
use litepulse_verify::{
    state::{ADDRESS_BYTES, WORD_BYTES},
    trie::{Digest, Hasher},
};
use litepulse_wire::rlp::{self, Item};
use revm::primitives::U256;
use serde_json::{Value, json};

use crate::{fees::TxPrice, read::Keccak};

type Address = [u8; ADDRESS_BYTES];

const LEGACY: u8 = 0;
const ACCESS_LIST: u8 = 1;
const DYNAMIC_FEE: u8 = 2;
// EIP-2718 reserves one-byte identifiers in this range for typed envelopes.
const LAST_ENVELOPE_TAG: u8 = 0x7f;
const FIRST_RLP_LIST: u8 = 0xc0;
// EIP-155 distinguishes old recovery values from chain-ID-protected ones.
const LEGACY_EVEN_V: u64 = 27;
const LEGACY_ODD_V: u64 = 28;
const FIRST_PROTECTED_V: u64 = 35;
// RLP's tag and native-width length field bound a list prefix on this host.
const MAX_RLP_PREFIX: usize = 1 + size_of::<usize>();
// EIP-155 appends one RLP word and two RLP zeroes to the unsigned fields.
const MAX_PROTECTED_SUFFIX: usize = WORD_BYTES + 3;

#[derive(Debug, PartialEq, Eq)]
pub enum TxError {
    Rlp(rlp::Error),
    Envelope,
    UnsupportedType(u8),
    Magnitude,
    Parity,
    Signature,
    Allocation,
}

impl fmt::Display for TxError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rlp(error) => error.fmt(out),
            Self::Envelope => out.write_str("invalid transaction envelope"),
            Self::UnsupportedType(tag) => write!(out, "unsupported transaction type {tag:#x}"),
            Self::Magnitude => out.write_str("transaction magnitude exceeds 256 bits"),
            Self::Parity => out.write_str("invalid transaction signature parity"),
            Self::Signature => out.write_str("invalid transaction signature"),
            Self::Allocation => out.write_str("transaction allocation failed"),
        }
    }
}

impl std::error::Error for TxError {}

impl From<rlp::Error> for TxError {
    fn from(error: rlp::Error) -> Self {
        Self::Rlp(error)
    }
}

/// Extract the exact transaction trie value from one child of an ETH block
/// body's transactions list. EIP-2718 typed bytes are wrapped as an RLP
/// string there. The wrapper is outside both the trie value and tx hash.
pub(crate) fn body_envelope(item: Item<'_>) -> Result<&[u8], TxError> {
    if let Ok(list) = item.as_list() {
        return Ok(list.raw());
    }
    let bytes = item.bytes()?;
    match bytes.first().copied() {
        Some(0..=LAST_ENVELOPE_TAG) => Ok(bytes),
        _ => Err(TxError::Envelope),
    }
}

#[derive(Clone, Copy)]
pub(crate) struct MinedLocation {
    pub block_hash: Digest,
    pub block_number: u64,
    pub transaction_index: u64,
    pub base_fee: Option<U256>,
}

#[derive(Debug)]
struct Access {
    address: Address,
    storage_keys: Vec<Digest>,
}

#[derive(Debug)]
pub(crate) struct Transaction<'a> {
    raw: &'a [u8],
    unsigned: &'a [u8],
    tx_type: u8,
    chain_id: Option<U256>,
    nonce: u64,
    gas_limit: u64,
    to: Option<Address>,
    value: U256,
    input: &'a [u8],
    price: TxPrice,
    access_list: Vec<Access>,
    parity: bool,
    v: U256,
    r: U256,
    s: U256,
}

impl<'a> Transaction<'a> {
    pub(crate) fn decode(raw: &'a [u8]) -> Result<Self, TxError> {
        let (&first, tail) = raw.split_first().ok_or(TxError::Envelope)?;
        let (tx_type, list) = match first {
            ACCESS_LIST | DYNAMIC_FEE => (first, tail),
            FIRST_RLP_LIST..=u8::MAX => (LEGACY, raw),
            0..=LAST_ENVELOPE_TAG => return Err(TxError::UnsupportedType(first)),
            _ => return Err(TxError::Envelope),
        };
        let mut fields = Item::decode(list)?.list()?;
        let mut unsigned_len = 0_usize;
        let mut next = || -> Result<Item<'a>, TxError> {
            let item = fields.required()?;
            unsigned_len = unsigned_len
                .checked_add(item.raw().len())
                .ok_or(TxError::Envelope)?;
            Ok(item)
        };
        let mut chain_id = if tx_type == LEGACY {
            None
        } else {
            Some(word(next()?)?)
        };
        let nonce = next()?.uint()?;
        let price = if tx_type == DYNAMIC_FEE {
            let max_priority_fee = word(next()?)?;
            let max_fee = word(next()?)?;
            TxPrice::Dynamic {
                max_fee,
                max_priority_fee,
            }
        } else {
            TxPrice::Fixed(word(next()?)?)
        };
        let gas_limit = next()?.uint()?;
        let to = match next()?.bytes()? {
            [] => None,
            address => Some(address.try_into().map_err(|_| rlp::Error::WrongLength)?),
        };
        let value = word(next()?)?;
        let input = next()?.bytes()?;
        let access_list = if tx_type == LEGACY {
            Vec::new()
        } else {
            read_access_list(next()?)?
        };
        let v_item = fields.required()?;
        let r_item = fields.required()?;
        let s_item = fields.required()?;
        fields.finish()?;
        let v = word(v_item)?;
        let r = word(r_item)?;
        let s = word(s_item)?;
        let parity = if tx_type == LEGACY {
            let (legacy_chain, parity) = legacy_domain(v)?;
            chain_id = legacy_chain;
            parity
        } else if v == U256::ZERO || v == U256::ONE {
            v == U256::ONE
        } else {
            return Err(TxError::Parity);
        };
        // The unsigned fields are the contiguous validated child encodings
        // immediately before the three signature fields.
        let unsigned_end = list
            .len()
            .checked_sub(v_item.raw().len())
            .and_then(|end| end.checked_sub(r_item.raw().len()))
            .and_then(|end| end.checked_sub(s_item.raw().len()))
            .ok_or(TxError::Envelope)?;
        let unsigned_start = unsigned_end
            .checked_sub(unsigned_len)
            .ok_or(TxError::Envelope)?;
        let unsigned = list
            .get(unsigned_start..unsigned_end)
            .ok_or(TxError::Envelope)?;
        Ok(Self {
            raw,
            unsigned,
            tx_type,
            chain_id,
            nonce,
            gas_limit,
            to,
            value,
            input,
            price,
            access_list,
            parity,
            v,
            r,
            s,
        })
    }

    pub(crate) fn raw(&self) -> &'a [u8] {
        self.raw
    }

    pub(crate) fn hash(&self) -> Digest {
        Keccak.hash(self.raw())
    }

    pub(crate) fn tx_type(&self) -> u8 {
        self.tx_type
    }

    pub(crate) fn chain_id(&self) -> Option<U256> {
        self.chain_id
    }

    pub(crate) fn nonce(&self) -> u64 {
        self.nonce
    }

    pub(crate) fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    pub(crate) fn to(&self) -> Option<Address> {
        self.to
    }

    pub(crate) fn value(&self) -> U256 {
        self.value
    }

    pub(crate) fn price(&self) -> TxPrice {
        self.price
    }

    pub(crate) fn effective_gas_price(&self, base_fee: Option<U256>) -> U256 {
        self.price().effective_gas_price(base_fee)
    }

    fn signing_hash(&self) -> Result<Digest, TxError> {
        let payload = match (self.tx_type(), self.chain_id()) {
            (LEGACY, Some(chain)) => {
                let capacity = self
                    .unsigned
                    .len()
                    .checked_add(MAX_PROTECTED_SUFFIX)
                    .ok_or(TxError::Allocation)?;
                let mut extended = Vec::new();
                extended
                    .try_reserve_exact(capacity)
                    .map_err(|_| TxError::Allocation)?;
                extended.extend_from_slice(self.unsigned);
                let bytes = chain.to_be_bytes::<WORD_BYTES>();
                let start = bytes
                    .iter()
                    .position(|byte| *byte != 0)
                    .unwrap_or(bytes.len());
                rlp::encode_bytes(&mut extended, bytes.get(start..).ok_or(TxError::Envelope)?);
                rlp::encode_uint(&mut extended, 0);
                rlp::encode_uint(&mut extended, 0);
                Cow::Owned(extended)
            }
            _ => Cow::Borrowed(self.unsigned),
        };
        let mut signing = Vec::new();
        let capacity = payload
            .len()
            .checked_add(MAX_RLP_PREFIX + 1)
            .ok_or(TxError::Allocation)?;
        signing
            .try_reserve_exact(capacity)
            .map_err(|_| TxError::Allocation)?;
        if self.tx_type() != LEGACY {
            signing.push(self.tx_type());
        }
        rlp::encode_list(&mut signing, &payload);
        Ok(Keccak.hash(&signing))
    }

    /// Recover the author for the transaction's signed domain. The broadcast
    /// pre-check separately requires any embedded chain ID to match the node.
    pub(crate) fn sender(&self) -> Result<Address, TxError> {
        let signature = Signature::from_scalars(
            self.r.to_be_bytes::<WORD_BYTES>(),
            self.s.to_be_bytes::<WORD_BYTES>(),
        )
        .map_err(|_| TxError::Signature)?;
        // High-S signatures are invalid after Homestead (EIP-2).
        if bool::from(signature.s().is_high()) {
            return Err(TxError::Signature);
        }
        let key = VerifyingKey::recover_from_prehash(
            &self.signing_hash()?,
            &signature,
            RecoveryId::new(self.parity, false),
        )
        .map_err(|_| TxError::Signature)?;
        let point = key.to_sec1_point(false);
        let coordinates = point.as_bytes().get(1..).ok_or(TxError::Signature)?;
        let hash = Keccak.hash(coordinates);
        hash.get(hash.len() - ADDRESS_BYTES..)
            .ok_or(TxError::Signature)?
            .try_into()
            .map_err(|_| TxError::Signature)
    }

    pub(crate) fn mined_json(&self, location: MinedLocation) -> Result<Value, TxError> {
        self.mined_json_with_identity(location, self.sender()?, self.hash())
    }

    pub(crate) fn mined_json_with_identity(
        &self,
        location: MinedLocation,
        sender: Address,
        hash: Digest,
    ) -> Result<Value, TxError> {
        let mut value = json!({
            "blockHash": data_hex(location.block_hash),
            "blockNumber": format!("{:#x}", location.block_number),
            "from": data_hex(sender),
            "gas": format!("{:#x}", self.gas_limit()),
            "gasPrice": format!("{:#x}", self.effective_gas_price(location.base_fee)),
            "hash": data_hex(hash),
            "input": data_hex(self.input),
            "nonce": format!("{:#x}", self.nonce()),
            "to": self.to().map(data_hex),
            "transactionIndex": format!("{:#x}", location.transaction_index),
            "value": format!("{:#x}", self.value()),
            "type": format!("{:#x}", self.tx_type()),
            "v": format!("{:#x}", self.v),
            "r": format!("{:#x}", self.r),
            "s": format!("{:#x}", self.s),
        });
        let fields = value.as_object_mut().ok_or(TxError::Envelope)?;
        if let Some(chain_id) = self.chain_id()
            && (self.tx_type() != LEGACY || chain_id != U256::ZERO)
        {
            fields.insert("chainId".into(), json!(format!("{chain_id:#x}")));
        }
        if self.tx_type() != LEGACY {
            let access = self
                .access_list
                .iter()
                .map(|entry| {
                    json!({
                        "address": data_hex(entry.address),
                        "storageKeys": entry.storage_keys.iter().map(data_hex).collect::<Vec<_>>(),
                    })
                })
                .collect::<Vec<_>>();
            fields.insert("accessList".into(), Value::Array(access));
            fields.insert(
                "yParity".into(),
                json!(if self.parity { "0x1" } else { "0x0" }),
            );
        }
        if let TxPrice::Dynamic {
            max_fee,
            max_priority_fee,
        } = self.price()
        {
            fields.insert("maxFeePerGas".into(), json!(format!("{max_fee:#x}")));
            fields.insert(
                "maxPriorityFeePerGas".into(),
                json!(format!("{max_priority_fee:#x}")),
            );
        }
        Ok(value)
    }
}

fn legacy_domain(v: U256) -> Result<(Option<U256>, bool), TxError> {
    if v == U256::from(LEGACY_EVEN_V) {
        return Ok((None, false));
    }
    if v == U256::from(LEGACY_ODD_V) {
        return Ok((None, true));
    }
    let domain = v
        .checked_sub(U256::from(FIRST_PROTECTED_V))
        .ok_or(TxError::Parity)?;
    Ok((Some(domain >> 1_usize), domain.bit(0)))
}

fn word(item: Item<'_>) -> Result<U256, TxError> {
    U256::try_from_be_slice(item.magnitude()?.bytes()).ok_or(TxError::Magnitude)
}

fn read_access_list(item: Item<'_>) -> Result<Vec<Access>, TxError> {
    let mut list = item.list()?;
    let mut access = Vec::new();
    while let Some(entry) = list.next()? {
        let mut pair = entry.list()?;
        let address = pair.required()?.fixed()?;
        let mut keys = pair.required()?.list()?;
        pair.finish()?;
        let mut storage_keys = Vec::new();
        while let Some(key) = keys.next()? {
            storage_keys
                .try_reserve(1)
                .map_err(|_| TxError::Allocation)?;
            storage_keys.push(key.fixed()?);
        }
        access.try_reserve(1).map_err(|_| TxError::Allocation)?;
        access.push(Access {
            address,
            storage_keys,
        });
    }
    Ok(access)
}

fn data_hex(bytes: impl AsRef<[u8]>) -> String {
    revm::primitives::hex::encode_prefixed(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::SigningKey;

    fn eip_155() -> Vec<u8> {
        // EIP-155's published signed example, independent of this encoder.
        hex::decode(concat!(
            "f86c098504a817c80082520894",
            "35353535353535353535",
            "35353535353535353535",
            "880de0b6b3a76400008025a0",
            "28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a0",
            "67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        ))
        .unwrap()
    }

    fn location(base_fee: Option<U256>) -> MinedLocation {
        MinedLocation {
            block_hash: [0xab; 32],
            block_number: 16,
            transaction_index: 1,
            base_fee,
        }
    }

    #[test]
    fn eip_155_example_matches_published_signing_hash_and_recovers_signer() {
        let raw = eip_155();
        let tx = Transaction::decode(&raw).unwrap();
        assert_eq!(body_envelope(Item::decode(&raw).unwrap()).unwrap(), raw);
        assert_eq!(
            data_hex(tx.signing_hash().unwrap()),
            "0xdaf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53"
        );
        assert_eq!(
            data_hex(tx.sender().unwrap()),
            "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"
        );
        let result = tx.mined_json(location(None)).unwrap();
        assert_eq!(result["chainId"], "0x1");
        assert_eq!(result["v"], "0x25");
        assert_eq!(result["gasPrice"], "0x4a817c800");
        assert_eq!(result["to"], "0x3535353535353535353535353535353535353535");
        assert!(result.get("accessList").is_none());
        assert!(result.get("yParity").is_none());
        assert_ne!(tx.hash(), tx.signing_hash().unwrap());
    }

    fn test_access_list() -> Vec<u8> {
        let mut keys = Vec::new();
        rlp::encode_bytes(&mut keys, &[0x0a; 32]);
        rlp::encode_bytes(&mut keys, &[0x0a; 32]);
        let mut entry = Vec::new();
        rlp::encode_bytes(&mut entry, &[0x0b; 20]);
        rlp::encode_list(&mut entry, &keys);
        let mut entries = Vec::new();
        rlp::encode_list(&mut entries, &entry);
        let mut access = Vec::new();
        rlp::encode_list(&mut access, &entries);
        access
    }

    fn sign_fields(kind: u8, mut unsigned: Vec<u8>, parity_override: Option<u64>) -> Vec<u8> {
        let mut message = (kind != LEGACY).then_some(kind).into_iter().collect();
        rlp::encode_list(&mut message, &unsigned);
        let mut secret = [0; WORD_BYTES];
        secret[WORD_BYTES - 1] = 1;
        let signer = SigningKey::from_slice(&secret).unwrap();
        let (signature, recovery) = signer.sign_prehash_recoverable(&Keccak.hash(&message));
        assert!(!recovery.is_x_reduced());
        let parity = parity_override.unwrap_or(u64::from(recovery.is_y_odd()));
        rlp::encode_uint(
            &mut unsigned,
            if kind == LEGACY {
                LEGACY_EVEN_V + parity
            } else {
                parity
            },
        );
        let (r, s) = signature.split_bytes();
        for scalar in [r, s] {
            let first = scalar.iter().position(|byte| *byte != 0).unwrap();
            rlp::encode_bytes(&mut unsigned, &scalar[first..]);
        }
        let mut raw = (kind != LEGACY).then_some(kind).into_iter().collect();
        rlp::encode_list(&mut raw, &unsigned);
        raw
    }

    fn typed_fields(kind: u8) -> Vec<u8> {
        // chain=369, nonce=8, priority=3 for type 2, fee=10, gas=21000,
        // create (empty to), value=1, empty input, one access-list entry.
        let mut fields = vec![0x82, 0x01, 0x71, 0x08];
        if kind == DYNAMIC_FEE {
            fields.push(3);
        }
        fields.extend([0x0a, 0x82, 0x52, 0x08, 0x80, 0x01, 0x80]);
        fields.extend(test_access_list());
        fields
    }

    #[test]
    fn typed_hash_excludes_body_wrapper_and_mined_json_preserves_fields() {
        for kind in [ACCESS_LIST, DYNAMIC_FEE] {
            let raw = sign_fields(kind, typed_fields(kind), None);
            let (mut wrapper, base) = (Vec::new(), U256::from(5));
            rlp::encode_bytes(&mut wrapper, &raw);
            let envelope = body_envelope(Item::decode(&wrapper).unwrap()).unwrap();
            assert_eq!(envelope, raw.as_slice());
            let tx = Transaction::decode(envelope).unwrap();
            assert_eq!(tx.hash(), Keccak.hash(&raw));
            assert_ne!(tx.hash(), Keccak.hash(&wrapper));
            assert_eq!(
                data_hex(tx.sender().unwrap()),
                "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
            );
            assert_eq!(
                match tx.price() {
                    TxPrice::Fixed(price) => price,
                    TxPrice::Dynamic { max_fee, .. } => max_fee,
                },
                U256::from(10)
            );
            let json = tx.mined_json(location(Some(base))).unwrap();
            assert_eq!(json["chainId"], "0x171");
            assert_eq!(json["type"], format!("{kind:#x}"));
            assert!(json["to"].is_null());
            assert_eq!(json["yParity"], json["v"]);
            assert_eq!(
                json["accessList"][0]["storageKeys"],
                json!([data_hex([0x0a; 32]), data_hex([0x0a; 32])])
            );
            if kind == DYNAMIC_FEE {
                assert_eq!(json["gasPrice"], "0x8");
                assert_eq!(json["maxFeePerGas"], "0xa");
                assert_eq!(json["maxPriorityFeePerGas"], "0x3");
                assert_eq!(tx.effective_gas_price(Some(U256::MAX)), U256::from(10));
            } else {
                assert_eq!(json["gasPrice"], "0xa");
                assert!(json.get("maxPriorityFeePerGas").is_none());
            }
        }
    }

    #[test]
    fn unsupported_and_noncanonical_envelopes_and_invalid_signatures_are_typed() {
        assert!(matches!(
            Transaction::decode(&[3, 0xc0]),
            Err(TxError::UnsupportedType(3))
        ));
        let bad_parity = sign_fields(DYNAMIC_FEE, typed_fields(DYNAMIC_FEE), Some(2));
        assert!(matches!(
            Transaction::decode(&bad_parity),
            Err(TxError::Parity)
        ));
        let mut trailing = eip_155();
        trailing.push(0xc0);
        assert!(matches!(
            Transaction::decode(&trailing),
            Err(TxError::Rlp(rlp::Error::TrailingBytes))
        ));
        let raw = eip_155();
        let mut tx = Transaction::decode(&raw).unwrap();
        // The curve order minus the valid low S is its invalid high-S twin.
        let order = hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
            .unwrap();
        tx.s = U256::try_from_be_slice(&order).unwrap() - tx.s;
        assert_eq!(tx.sender(), Err(TxError::Signature));
        tx.s = U256::ZERO;
        assert_eq!(tx.sender(), Err(TxError::Signature));
    }

    #[test]
    fn old_legacy_signature_uses_no_chain_id() {
        // nonce=0, price=10, gas=21000, create, value=1, empty input.
        let raw = sign_fields(
            LEGACY,
            vec![0x80, 0x0a, 0x82, 0x52, 0x08, 0x80, 1, 0x80],
            None,
        );
        let tx = Transaction::decode(&raw).unwrap();
        assert_eq!(tx.chain_id(), None);
        assert_eq!(
            data_hex(tx.sender().unwrap()),
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
        let json = tx.mined_json(location(None)).unwrap();
        assert!(json.get("chainId").is_none());
        assert!(json.get("maxFeePerGas").is_none());
    }
}
