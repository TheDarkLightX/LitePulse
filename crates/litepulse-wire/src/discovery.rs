//! Signed discovery v4 datagrams and v4-identity node records.
//!
//! EIP-8 allows extensions and datagram suffixes. An accepted signed value
//! retains its exact bytes because its outer hash and signature commit to them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::{
    messages::{ForkId, Hash},
    rlp::{self, Item, List, encode_bytes, encode_list, encode_uint},
};
use k256::{
    PublicKey, SecretKey,
    ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey, signature::hazmat::PrehashVerifier},
    elliptic_curve::sec1::ToEncodedPoint,
};
use sha3::{Digest, Keccak256};

/// Discovery v4 datagram limit from EIP-8.
pub const MAX_DATAGRAM: usize = 1280;
/// EIP-778 maximum serialized ENR size.
const MAX_ENR: usize = 300;
const HASH_LEN: usize = 32;
const SIG_LEN: usize = 64;
const RECOVERY_OFFSET: usize = HASH_LEN + SIG_LEN;
const KIND_OFFSET: usize = RECOVERY_OFFSET + 1;
const HEAD_LEN: usize = KIND_OFFSET + 1;

#[derive(Debug)]
pub enum Error {
    Size,
    Hash,
    Signature,
    PublicKey,
    Kind(u8),
    Endpoint,
    Record,
    Rlp(rlp::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rlp(error) => write!(f, "discovery RLP: {error}"),
            reason => write!(f, "discovery {reason:?}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rlp(error) => Some(error),
            _ => None,
        }
    }
}

impl From<rlp::Error> for Error {
    fn from(error: rlp::Error) -> Self {
        Self::Rlp(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub udp: u16,
    pub tcp: u16,
}

impl Endpoint {
    pub fn udp_addr(self) -> SocketAddr {
        SocketAddr::new(self.ip, self.udp)
    }

    pub fn tcp_addr(self) -> SocketAddr {
        SocketAddr::new(self.ip, self.tcp)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub endpoint: Endpoint,
    pub key: PublicKey,
}

impl Neighbor {
    pub fn node_id(&self) -> Hash {
        node_id(&self.key)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload<'a> {
    Ping {
        version: u64,
        from: Endpoint,
        to: Endpoint,
        expires: u64,
        sequence: Option<u64>,
    },
    Pong {
        to: Endpoint,
        reply: Hash,
        expires: u64,
        sequence: Option<u64>,
    },
    FindNode {
        target: PublicKey,
        expires: u64,
    },
    Neighbors {
        nodes: Vec<Neighbor>,
        expires: u64,
    },
    EnrRequest {
        expires: u64,
    },
    EnrResponse {
        reply: Hash,
        record: Record<'a>,
    },
}

impl Payload<'_> {
    fn code(&self) -> u8 {
        match self {
            Self::Ping { .. } => 1,
            Self::Pong { .. } => 2,
            Self::FindNode { .. } => 3,
            Self::Neighbors { .. } => 4,
            Self::EnrRequest { .. } => 5,
            Self::EnrResponse { .. } => 6,
        }
    }

    pub fn expiry(&self) -> Option<u64> {
        match self {
            Self::Ping { expires, .. }
            | Self::Pong { expires, .. }
            | Self::FindNode { expires, .. }
            | Self::Neighbors { expires, .. }
            | Self::EnrRequest { expires } => Some(*expires),
            Self::EnrResponse { .. } => None,
        }
    }

    /// Sign a canonical datagram using the given node identity.
    pub fn sign(&self, secret: &SecretKey) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        match self {
            Self::Ping {
                version,
                from,
                to,
                expires,
                sequence,
            } => {
                encode_uint(&mut body, *version);
                encode_endpoint(&mut body, *from);
                encode_endpoint(&mut body, *to);
                encode_expiry(&mut body, *expires, *sequence);
            }
            Self::Pong {
                to,
                reply,
                expires,
                sequence,
            } => {
                encode_endpoint(&mut body, *to);
                encode_bytes(&mut body, reply);
                encode_expiry(&mut body, *expires, *sequence);
            }
            Self::FindNode { target, expires } => {
                encode_key(&mut body, target)?;
                encode_uint(&mut body, *expires);
            }
            Self::Neighbors { nodes, expires } => {
                let mut entries = Vec::new();
                for node in nodes {
                    let mut entry = Vec::new();
                    encode_endpoint_fields(&mut entry, node.endpoint);
                    encode_key(&mut entry, &node.key)?;
                    encode_list(&mut entries, &entry);
                }
                encode_list(&mut body, &entries);
                encode_uint(&mut body, *expires);
            }
            Self::EnrRequest { expires } => encode_uint(&mut body, *expires),
            Self::EnrResponse { reply, record } => {
                encode_bytes(&mut body, reply);
                body.extend_from_slice(record.encode());
            }
        }
        let mut canonical = Vec::new();
        encode_list(&mut canonical, &body);
        sign_datagram(self.code(), &canonical, secret)
    }
}

fn sign_datagram(code: u8, body: &[u8], secret: &SecretKey) -> Result<Vec<u8>, Error> {
    let mut signed = vec![code];
    signed.extend_from_slice(body);
    if signed.len() > MAX_DATAGRAM - KIND_OFFSET {
        return Err(Error::Size);
    }
    let signing = SigningKey::from(secret);
    let hash = Keccak256::digest(&signed);
    let (signature, recovery) = signing
        .sign_prehash_recoverable(&hash)
        .map_err(|_| Error::Signature)?;
    let mut packet = vec![0; HASH_LEN];
    packet.extend_from_slice(&signature.to_bytes());
    packet.push(recovery.to_byte());
    packet.extend_from_slice(&signed);
    let hash = Keccak256::digest(packet.get(HASH_LEN..).ok_or(Error::Size)?);
    packet
        .get_mut(..HASH_LEN)
        .ok_or(Error::Size)?
        .copy_from_slice(&hash);
    Ok(packet)
}

#[derive(Debug)]
pub struct Packet<'a> {
    hash: Hash,
    signer: PublicKey,
    payload: Payload<'a>,
    bytes: &'a [u8],
}

impl<'a> Packet<'a> {
    /// Verify the packet hash, recover its signer, and decode its typed payload.
    /// The receiver binds the signer, address and reply token to an outstanding request.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        if !(HEAD_LEN..=MAX_DATAGRAM).contains(&bytes.len()) {
            return Err(Error::Size);
        }
        let (hash, hashed) = bytes.split_at_checked(HASH_LEN).ok_or(Error::Size)?;
        let computed: Hash = Keccak256::digest(hashed).into();
        if hash != computed {
            return Err(Error::Hash);
        }
        let signature =
            Signature::from_slice(bytes.get(HASH_LEN..RECOVERY_OFFSET).ok_or(Error::Size)?)
                .map_err(|_| Error::Signature)?;
        let recovery = bytes
            .get(RECOVERY_OFFSET)
            .copied()
            .and_then(RecoveryId::from_byte)
            .ok_or(Error::Signature)?;
        let signed = bytes.get(KIND_OFFSET..).ok_or(Error::Size)?;
        let signer =
            VerifyingKey::recover_from_prehash(&Keccak256::digest(signed), &signature, recovery)
                .map_err(|_| Error::Signature)?;
        let (&code, body) = signed.split_first().ok_or(Error::Size)?;
        let (item, _) = Item::prefix(body)?;
        let mut fields = item.list()?;
        let payload = match code {
            1 => Payload::Ping {
                version: fields.required()?.uint()?,
                from: decode_endpoint(fields.required()?)?,
                to: decode_endpoint(fields.required()?)?,
                expires: fields.required()?.uint()?,
                sequence: fields.next()?.map(Item::uint).transpose()?,
            },
            2 => Payload::Pong {
                to: decode_endpoint(fields.required()?)?,
                reply: fields.required()?.fixed()?,
                expires: fields.required()?.uint()?,
                sequence: fields.next()?.map(Item::uint).transpose()?,
            },
            3 => Payload::FindNode {
                target: decode_key(fields.required()?)?,
                expires: fields.required()?.uint()?,
            },
            4 => {
                let mut entries = fields.required()?.list()?;
                let mut nodes = Vec::new();
                while let Some(entry) = entries.next()? {
                    let mut entry = entry.list()?;
                    let endpoint = decode_endpoint_fields(&mut entry)?;
                    let key = decode_key(entry.required()?)?;
                    entry.finish()?;
                    rlp::push(&mut nodes, Neighbor { endpoint, key })?;
                }
                Payload::Neighbors {
                    nodes,
                    expires: fields.required()?.uint()?,
                }
            }
            5 => Payload::EnrRequest {
                expires: fields.required()?.uint()?,
            },
            6 => Payload::EnrResponse {
                reply: fields.required()?.fixed()?,
                record: Record::decode(fields.required()?.raw())?,
            },
            code => return Err(Error::Kind(code)),
        };
        Ok(Self {
            hash: computed,
            signer: PublicKey::from(signer),
            payload,
            bytes,
        })
    }

    pub fn hash(&self) -> Hash {
        self.hash
    }

    pub fn signer(&self) -> &PublicKey {
        &self.signer
    }

    pub fn payload(&self) -> &Payload<'a> {
        &self.payload
    }

    pub fn into_payload(self) -> Payload<'a> {
        self.payload
    }

    pub fn encode(&self) -> &'a [u8] {
        self.bytes
    }
}

/// A checked v4-identity EIP-778 node record. Unknown fields are retained as
/// canonical wire bytes for replay and are never used to choose an endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    sequence: u64,
    key: PublicKey,
    eth: Option<ForkId>,
    snap: bool,
    v4: Option<Endpoint>,
    v6: Option<Endpoint>,
    bytes: &'a [u8],
}

impl<'a> Record<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_ENR {
            return Err(Error::Size);
        }
        let mut fields = Item::decode(bytes)?.list()?;
        let signature =
            Signature::from_slice(fields.required()?.bytes()?).map_err(|_| Error::Signature)?;
        let seq = fields.required()?;
        let sequence = seq.uint()?;
        let mut signed = Vec::new();
        signed
            .try_reserve_exact(MAX_ENR)
            .map_err(|_| rlp::Error::Allocation)?;
        signed.extend_from_slice(seq.raw());

        let mut previous = None;
        let mut identity = false;
        let mut key = None;
        let mut eth = None;
        let mut snap = false;
        let (mut ip4, mut ip6) = (None, None);
        let (mut udp4, mut tcp4, mut udp6, mut tcp6) = (0, 0, None, None);
        while let Some(label) = fields.next()? {
            let name = label.bytes()?;
            if previous.is_some_and(|previous| previous >= name) {
                return Err(Error::Record);
            }
            previous = Some(name);
            let value = fields.required()?;
            match name {
                b"id" => identity = value.bytes()? == b"v4",
                b"secp256k1" => {
                    // EIP-778 v4 identity uses compressed SEC1 secp256k1.
                    let compressed = value.fixed::<33>()?;
                    key = Some(
                        PublicKey::from_sec1_bytes(&compressed).map_err(|_| Error::PublicKey)?,
                    );
                }
                b"eth" => {
                    let mut attributes = value.list()?;
                    let mut pair = attributes.required()?.list()?;
                    eth = Some(ForkId {
                        hash: pair.required()?.fixed()?,
                        next: pair.required()?.uint()?,
                    });
                    pair.finish()?;
                }
                b"snap" => snap = true,
                b"ip" => ip4 = Some(IpAddr::V4(Ipv4Addr::from(value.fixed::<4>()?))),
                b"ip6" => ip6 = Some(IpAddr::V6(Ipv6Addr::from(value.fixed::<16>()?))),
                b"udp" => udp4 = decode_port(value)?,
                b"tcp" => tcp4 = decode_port(value)?,
                b"udp6" => udp6 = Some(decode_port(value)?),
                b"tcp6" => tcp6 = Some(decode_port(value)?),
                _ => {}
            }
            signed.extend_from_slice(label.raw());
            signed.extend_from_slice(value.raw());
        }
        let key = key.filter(|_| identity).ok_or(Error::Record)?;
        let mut canonical = Vec::new();
        canonical
            .try_reserve_exact(MAX_ENR)
            .map_err(|_| rlp::Error::Allocation)?;
        encode_list(&mut canonical, &signed);
        VerifyingKey::from(key)
            .verify_prehash(&Keccak256::digest(&canonical), &signature)
            .map_err(|_| Error::Signature)?;
        Ok(Self {
            sequence,
            key,
            eth,
            snap,
            v4: ip4.map(|ip| Endpoint {
                ip,
                udp: udp4,
                tcp: tcp4,
            }),
            v6: ip6.map(|ip| Endpoint {
                ip,
                udp: udp6.unwrap_or(udp4),
                tcp: tcp6.unwrap_or(tcp4),
            }),
            bytes,
        })
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    pub fn fork_id(&self) -> Option<ForkId> {
        self.eth
    }

    pub fn advertises_snap(&self) -> bool {
        self.snap
    }

    pub fn ipv4_endpoint(&self) -> Option<Endpoint> {
        self.v4
    }

    pub fn ipv6_endpoint(&self) -> Option<Endpoint> {
        self.v6
    }

    pub fn encode(&self) -> &'a [u8] {
        self.bytes
    }
}

pub fn node_id(key: &PublicKey) -> Hash {
    let point = key.to_encoded_point(false);
    // SEC1 uncompressed point: 0x04 followed by the two 32-byte coordinates.
    let mut bytes = point.as_bytes().iter();
    bytes.next();
    let mut digest = Keccak256::new();
    digest.update(bytes.as_slice());
    digest.finalize().into()
}

pub fn public_key(coordinates: [u8; 64]) -> Result<PublicKey, Error> {
    let mut uncompressed = [4; 65];
    uncompressed
        .get_mut(1..)
        .ok_or(Error::PublicKey)?
        .copy_from_slice(&coordinates);
    PublicKey::from_sec1_bytes(&uncompressed).map_err(|_| Error::PublicKey)
}

fn decode_key(item: Item<'_>) -> Result<PublicKey, Error> {
    public_key(item.fixed()?)
}

fn decode_port(item: Item<'_>) -> Result<u16, Error> {
    u16::try_from(item.uint()?).map_err(|_| Error::Endpoint)
}

fn decode_endpoint(item: Item<'_>) -> Result<Endpoint, Error> {
    let mut fields = item.list()?;
    let endpoint = decode_endpoint_fields(&mut fields)?;
    fields.finish()?;
    Ok(endpoint)
}

fn decode_endpoint_fields(fields: &mut List<'_>) -> Result<Endpoint, Error> {
    let bytes = fields.required()?.bytes()?;
    let ip = if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        IpAddr::V4(Ipv4Addr::from(v4))
    } else if let Ok(v6) = <[u8; 16]>::try_from(bytes) {
        IpAddr::V6(Ipv6Addr::from(v6))
    } else if bytes.is_empty() {
        // An outbound node can use an unspecified endpoint before learning its external IP.
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        return Err(Error::Endpoint);
    };
    Ok(Endpoint {
        ip,
        udp: decode_port(fields.required()?)?,
        tcp: decode_port(fields.required()?)?,
    })
}

fn encode_key(out: &mut Vec<u8>, key: &PublicKey) -> Result<(), Error> {
    let point = key.to_encoded_point(false);
    encode_bytes(out, point.as_bytes().get(1..).ok_or(Error::PublicKey)?);
    Ok(())
}

fn encode_endpoint_fields(out: &mut Vec<u8>, endpoint: Endpoint) {
    match endpoint.ip {
        IpAddr::V4(ip) => encode_bytes(out, &ip.octets()),
        IpAddr::V6(ip) => encode_bytes(out, &ip.octets()),
    }
    encode_uint(out, u64::from(endpoint.udp));
    encode_uint(out, u64::from(endpoint.tcp));
}

fn encode_endpoint(out: &mut Vec<u8>, endpoint: Endpoint) {
    let mut fields = Vec::new();
    encode_endpoint_fields(&mut fields, endpoint);
    encode_list(out, &fields);
}

fn encode_expiry(out: &mut Vec<u8>, expires: u64, sequence: Option<u64>) {
    encode_uint(out, expires);
    if let Some(sequence) = sequence {
        encode_uint(out, sequence);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SecretKey {
        // Deterministic test key only. Encodes field element one.
        let mut bytes = [0; HASH_LEN];
        *bytes.last_mut().unwrap() = 1;
        SecretKey::from_slice(&bytes).unwrap()
    }

    #[test]
    fn exhaustive_low_width_datagrams() {
        // Complete byte domain of length 0, 1 and 2 falls below the signed envelope.
        assert!(matches!(Packet::decode(&[]), Err(Error::Size)));
        for high in u8::MIN..=u8::MAX {
            assert!(matches!(Packet::decode(&[high]), Err(Error::Size)));
            for low in u8::MIN..=u8::MAX {
                assert!(matches!(Packet::decode(&[high, low]), Err(Error::Size)));
            }
        }
    }

    #[test]
    fn signed_discovery_laws() {
        let key = key();
        // Fixed seed and 256 draws give a reproducible sample across IPv4 octets.
        let mut sample = 0x6469_7363_7634;
        for expires in 0..=u8::MAX {
            sample = lcg(sample);
            let [a, b, c, d, ..] = sample.to_be_bytes();
            let endpoint = Endpoint {
                ip: IpAddr::from([a, b, c, d]),
                udp: u16::from_be_bytes([a, b]),
                tcp: u16::from_be_bytes([c, d]),
            };
            let expires = u64::from(expires);
            let reply = Keccak256::digest(sample.to_be_bytes()).into();
            let record_bytes = test_record(&key, sample);
            let record = Record::decode(&record_bytes).unwrap();
            assert_eq!(record.sequence(), sample);
            assert_eq!(record.key(), &key.public_key());
            assert!(record.advertises_snap());
            let cases = [
                Payload::Ping {
                    version: 4,
                    from: endpoint,
                    to: endpoint,
                    expires,
                    sequence: Some(sample),
                },
                Payload::Pong {
                    to: endpoint,
                    reply,
                    expires,
                    sequence: None,
                },
                Payload::FindNode {
                    target: key.public_key(),
                    expires,
                },
                Payload::Neighbors {
                    nodes: vec![Neighbor {
                        endpoint,
                        key: key.public_key(),
                    }],
                    expires,
                },
                Payload::EnrRequest { expires },
                Payload::EnrResponse { reply, record },
            ];
            for payload in cases {
                let bytes = payload.sign(&key).unwrap();
                let decoded = Packet::decode(&bytes).unwrap();
                assert_eq!(decoded.payload(), &payload);
                assert_eq!(decoded.signer(), &key.public_key());
                assert_eq!(decoded.encode(), bytes);
                let mut corrupted = bytes;
                *corrupted.last_mut().unwrap() ^= 1;
                assert!(matches!(Packet::decode(&corrupted), Err(Error::Hash)));
            }
        }
    }

    fn test_record(key: &SecretKey, sequence: u64) -> Vec<u8> {
        // EIP-778 signed content excludes the signature. The unknown last
        // attribute exercises preserving extensions covered by the signature.
        let mut values = Vec::new();
        encode_uint(&mut values, sequence);
        encode_bytes(&mut values, b"id");
        encode_bytes(&mut values, b"v4");
        encode_bytes(&mut values, b"secp256k1");
        encode_bytes(
            &mut values,
            key.public_key().to_encoded_point(true).as_bytes(),
        );
        encode_bytes(&mut values, b"snap");
        encode_list(&mut values, &[]);
        encode_bytes(&mut values, b"test-field");
        encode_bytes(&mut values, b"extension");
        let mut signed = Vec::new();
        encode_list(&mut signed, &values);
        let (signature, _) = SigningKey::from(key)
            .sign_prehash_recoverable(&Keccak256::digest(signed))
            .unwrap();
        let mut body = Vec::new();
        encode_bytes(&mut body, &signature.to_bytes());
        body.extend(values);
        let mut record = Vec::new();
        encode_list(&mut record, &body);
        record
    }

    #[test]
    fn authenticated_malformed_datagrams_are_rejected() {
        let key = key();
        // The authenticated ENR request is missing its expiry. The second
        // body is canonical RLP but belongs to no supported message kind.
        let empty_list = [0xc0];
        let missing = sign_datagram(5, &empty_list, &key).unwrap();
        let unknown = sign_datagram(0, &empty_list, &key).unwrap();
        assert!(matches!(
            Packet::decode(&missing),
            Err(Error::Rlp(rlp::Error::MissingField))
        ));
        assert!(matches!(Packet::decode(&unknown), Err(Error::Kind(0))));
    }

    fn lcg(sample: u64) -> u64 {
        // Numerical Recipes 64-bit LCG parameters, used only for test data.
        sample
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407)
    }

    #[test]
    #[ignore = "requires the vendored Go referee fixture TSV"]
    fn go_discovery_vectors() {
        let input = std::env::var_os("LITEPULSE_GO_FIXTURES").unwrap();
        let rows = std::fs::read_to_string(input).unwrap();
        let key = key();
        let mut codes = Vec::new();
        for line in rows.lines() {
            let mut fields = line.split('\t');
            if fields.next() != Some("discv4") {
                continue;
            }
            let code: u8 = fields.next().unwrap().parse().unwrap();
            let bytes = hex::decode(fields.next().unwrap()).unwrap();
            let packet = Packet::decode(&bytes).unwrap();
            assert_eq!(packet.payload.code(), code);
            assert_eq!(packet.signer, key.public_key());
            assert_eq!(packet.encode(), bytes);
            assert_eq!(packet.payload.sign(&key).unwrap(), bytes);
            codes.push(code);
        }
        assert_eq!(codes, [1, 2, 3, 4, 5, 6]);
    }
}
