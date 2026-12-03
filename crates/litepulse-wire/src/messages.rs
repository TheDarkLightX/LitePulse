//! Payload codecs for the RLPx base protocol, eth/68, eth/69 and snap/1.
//!
//! The negotiated capability selects the decoder; codes here are relative to
//! that capability. For a typed payload `m` within the protocol size limit,
//! `decode(m.code(), m.encode()) == m` at its negotiated version. For accepted
//! canonical bytes, encoding the decoded payload reproduces the original
//! bytes, including Hello extensions.
//!
//! Block data and trie values remain borrowed wire items. These codecs check
//! the envelope and RLP, while chain and state verification belong to callers.

use core::fmt;

use crate::rlp::{self, Item, List, ListItem, Uint, encode_bytes, encode_list, encode_uint};

pub type Hash = [u8; 32];

/// The serving limit in go-pulse eth/protocols/{eth,snap}/protocol.go.
pub const MAX_SUBPROTOCOL_MESSAGE_SIZE: usize = 10 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Rlp(rlp::Error),
    MessageTooLarge,
    UnknownCode(u64),
    UnsupportedEthVersion(u64),
    StatusVersion { expected: u64, received: u64 },
    InvalidBoolean,
}

impl From<rlp::Error> for Error {
    fn from(error: rlp::Error) -> Self {
        Self::Rlp(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rlp(error) => error.fmt(f),
            _ => write!(f, "wire message {self:?}"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capability<'a> {
    pub name: &'a [u8],
    pub version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello<'a> {
    pub version: u64,
    pub client_id: &'a [u8],
    pub capabilities: Vec<Capability<'a>>,
    pub listen_port: u64,
    pub node_id: [u8; 64],
    /// EIP-8 recipients ignore these fields. Keep them for canonical replay.
    pub extension: Vec<Item<'a>>,
}

/// <https://github.com/ethereum/devp2p/blob/master/rlpx.md#p2p-capability>
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2p<'a> {
    Hello(Hello<'a>),
    Disconnect(Option<u8>),
    /// Older peers sent the reason as a standalone integer.
    LegacyDisconnect(u8),
    Ping,
    Pong,
}

impl<'a> P2p<'a> {
    pub const HELLO: u64 = 0x00;
    pub const DISCONNECT: u64 = 0x01;
    pub const PING: u64 = 0x02;
    pub const PONG: u64 = 0x03;

    pub fn code(&self) -> u64 {
        match self {
            Self::Hello(_) => Self::HELLO,
            Self::Disconnect(_) | Self::LegacyDisconnect(_) => Self::DISCONNECT,
            Self::Ping => Self::PING,
            Self::Pong => Self::PONG,
        }
    }

    pub fn decode(code: u64, input: &'a [u8]) -> Result<Self, Error> {
        let item = Item::decode(input)?;
        if code == Self::DISCONNECT && item.bytes().is_ok() {
            return Ok(Self::LegacyDisconnect(disconnect_reason(item)?));
        }
        let mut fields = item.list()?;
        let message = match code {
            Self::HELLO => Self::Hello(Hello {
                version: fields.required()?.uint()?,
                client_id: fields.required()?.bytes()?,
                capabilities: collect(fields.required()?.list()?, |item| {
                    let mut fields = item.list()?;
                    let capability = Capability {
                        name: fields.required()?.bytes()?,
                        version: fields.required()?.uint()?,
                    };
                    fields.finish()?;
                    Ok(capability)
                })?,
                listen_port: fields.required()?.uint()?,
                node_id: fields.required()?.fixed()?,
                extension: collect_remaining(&mut fields, Ok)?,
            }),
            Self::DISCONNECT => {
                let reason = fields.next()?.map(disconnect_reason).transpose()?;
                Self::Disconnect(reason)
            }
            Self::PING => Self::Ping,
            Self::PONG => Self::Pong,
            _ => return Err(Error::UnknownCode(code)),
        };
        fields.finish()?;
        Ok(message)
    }

    pub fn encode(&self) -> Vec<u8> {
        if let Self::LegacyDisconnect(reason) = self {
            let mut out = Vec::new();
            encode_uint(&mut out, u64::from(*reason));
            return out;
        }
        message_list(|out| match self {
            Self::Hello(hello) => {
                encode_uint(out, hello.version);
                encode_bytes(out, hello.client_id);
                encode_sequence(out, &hello.capabilities, |out, cap| {
                    list(out, |out| {
                        encode_bytes(out, cap.name);
                        encode_uint(out, cap.version);
                    });
                });
                encode_uint(out, hello.listen_port);
                encode_bytes(out, &hello.node_id);
                for item in &hello.extension {
                    out.extend_from_slice(item.raw());
                }
            }
            Self::Disconnect(Some(reason)) => encode_uint(out, u64::from(*reason)),
            Self::LegacyDisconnect(_) | Self::Disconnect(None) | Self::Ping | Self::Pong => {}
        })
    }
}

fn disconnect_reason(item: Item<'_>) -> Result<u8, rlp::Error> {
    u8::try_from(item.uint()?).map_err(|_| rlp::Error::InvalidInteger)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForkId {
    pub hash: [u8; 4],
    pub next: u64,
}

impl ForkId {
    fn decode(item: Item<'_>) -> Result<Self, Error> {
        let mut fields = item.list()?;
        let id = Self {
            hash: fields.required()?.fixed()?,
            next: fields.required()?.uint()?,
        };
        fields.finish()?;
        Ok(id)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        list(out, |out| {
            encode_bytes(out, &self.hash);
            encode_uint(out, self.next);
        });
    }
}

/// Status before and after EIP-7642. The session checks chain compatibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status<'a> {
    V68 {
        network_id: u64,
        total_difficulty: Uint<'a>,
        head: Hash,
        genesis: Hash,
        fork_id: ForkId,
    },
    V69 {
        network_id: u64,
        genesis: Hash,
        fork_id: ForkId,
        earliest_block: u64,
        latest_block: u64,
        latest_block_hash: Hash,
    },
}

impl<'a> Status<'a> {
    pub fn version(&self) -> u64 {
        match self {
            Self::V68 { .. } => Eth::V68,
            Self::V69 { .. } => Eth::V69,
        }
    }

    fn decode(expected: u64, fields: &mut List<'a>) -> Result<Self, Error> {
        let received = fields.required()?.uint()?;
        if received != expected {
            return Err(Error::StatusVersion { expected, received });
        }
        let network_id = fields.required()?.uint()?;
        match expected {
            Eth::V68 => Ok(Self::V68 {
                network_id,
                total_difficulty: fields.required()?.magnitude()?,
                head: fields.required()?.fixed()?,
                genesis: fields.required()?.fixed()?,
                fork_id: ForkId::decode(fields.required()?)?,
            }),
            Eth::V69 => Ok(Self::V69 {
                network_id,
                genesis: fields.required()?.fixed()?,
                fork_id: ForkId::decode(fields.required()?)?,
                earliest_block: fields.required()?.uint()?,
                latest_block: fields.required()?.uint()?,
                latest_block_hash: fields.required()?.fixed()?,
            }),
            _ => Err(Error::UnsupportedEthVersion(expected)),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        encode_uint(out, self.version());
        match self {
            Self::V68 {
                network_id,
                total_difficulty,
                head,
                genesis,
                fork_id,
            } => {
                encode_uint(out, *network_id);
                encode_bytes(out, total_difficulty.bytes());
                encode_bytes(out, head);
                encode_bytes(out, genesis);
                fork_id.encode(out);
            }
            Self::V69 {
                network_id,
                genesis,
                fork_id,
                earliest_block,
                latest_block,
                latest_block_hash,
            } => {
                encode_uint(out, *network_id);
                encode_bytes(out, genesis);
                fork_id.encode(out);
                encode_uint(out, *earliest_block);
                encode_uint(out, *latest_block);
                encode_bytes(out, latest_block_hash);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockOrigin {
    Hash(Hash),
    Number(u64),
}

impl BlockOrigin {
    fn decode(item: Item<'_>) -> Result<Self, Error> {
        if let Ok(hash) = item.fixed() {
            Ok(Self::Hash(hash))
        } else {
            Ok(Self::Number(item.uint()?))
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Hash(hash) => encode_bytes(out, hash),
            Self::Number(number) => encode_uint(out, *number),
        }
    }
}

/// <https://github.com/ethereum/devp2p/blob/master/caps/eth.md>
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Eth<'a> {
    Status(Status<'a>),
    GetBlockHeaders {
        id: u64,
        origin: BlockOrigin,
        amount: u64,
        skip: u64,
        reverse: bool,
    },
    BlockHeaders {
        id: u64,
        headers: Vec<ListItem<'a>>,
    },
    GetBlockBodies {
        id: u64,
        hashes: Vec<Hash>,
    },
    BlockBodies {
        id: u64,
        bodies: Vec<ListItem<'a>>,
    },
    GetPooledTransactions {
        id: u64,
        hashes: Vec<Hash>,
    },
    PooledTransactions {
        id: u64,
        transactions: Vec<Item<'a>>,
    },
    GetReceipts {
        id: u64,
        hashes: Vec<Hash>,
    },
    /// Each item is the receipt list for one block in the negotiated version.
    Receipts {
        id: u64,
        receipts: Vec<ListItem<'a>>,
    },
    BlockRangeUpdate {
        earliest_block: u64,
        latest_block: u64,
        latest_block_hash: Hash,
    },
}

impl<'a> Eth<'a> {
    pub const V68: u64 = 68;
    pub const V69: u64 = 69;

    pub const STATUS: u64 = 0x00;
    pub const GET_BLOCK_HEADERS: u64 = 0x03;
    pub const BLOCK_HEADERS: u64 = 0x04;
    pub const GET_BLOCK_BODIES: u64 = 0x05;
    pub const BLOCK_BODIES: u64 = 0x06;
    pub const GET_POOLED_TRANSACTIONS: u64 = 0x09;
    pub const POOLED_TRANSACTIONS: u64 = 0x0a;
    pub const GET_RECEIPTS: u64 = 0x0f;
    pub const RECEIPTS: u64 = 0x10;
    pub const BLOCK_RANGE_UPDATE: u64 = 0x11;

    pub fn code(&self) -> u64 {
        match self {
            Self::Status(_) => Self::STATUS,
            Self::GetBlockHeaders { .. } => Self::GET_BLOCK_HEADERS,
            Self::BlockHeaders { .. } => Self::BLOCK_HEADERS,
            Self::GetBlockBodies { .. } => Self::GET_BLOCK_BODIES,
            Self::BlockBodies { .. } => Self::BLOCK_BODIES,
            Self::GetPooledTransactions { .. } => Self::GET_POOLED_TRANSACTIONS,
            Self::PooledTransactions { .. } => Self::POOLED_TRANSACTIONS,
            Self::GetReceipts { .. } => Self::GET_RECEIPTS,
            Self::Receipts { .. } => Self::RECEIPTS,
            Self::BlockRangeUpdate { .. } => Self::BLOCK_RANGE_UPDATE,
        }
    }

    pub fn request_id(&self) -> Option<u64> {
        match self {
            Self::Status(_) | Self::BlockRangeUpdate { .. } => None,
            Self::GetBlockHeaders { id, .. }
            | Self::BlockHeaders { id, .. }
            | Self::GetBlockBodies { id, .. }
            | Self::BlockBodies { id, .. }
            | Self::GetPooledTransactions { id, .. }
            | Self::PooledTransactions { id, .. }
            | Self::GetReceipts { id, .. }
            | Self::Receipts { id, .. } => Some(*id),
        }
    }

    pub fn decode(version: u64, code: u64, input: &'a [u8]) -> Result<Self, Error> {
        if !matches!(version, Self::V68 | Self::V69) {
            return Err(Error::UnsupportedEthVersion(version));
        }
        let mut fields = subprotocol_fields(input)?;
        let message = if code == Self::STATUS {
            Self::Status(Status::decode(version, &mut fields)?)
        } else if code == Self::BLOCK_RANGE_UPDATE {
            if version != Self::V69 {
                return Err(Error::UnknownCode(code));
            }
            Self::BlockRangeUpdate {
                earliest_block: fields.required()?.uint()?,
                latest_block: fields.required()?.uint()?,
                latest_block_hash: fields.required()?.fixed()?,
            }
        } else {
            let id = fields.required()?.uint()?;
            let body = fields.required()?;
            match code {
                Self::GET_BLOCK_HEADERS => {
                    let mut query = body.list()?;
                    let origin = BlockOrigin::decode(query.required()?)?;
                    let amount = query.required()?.uint()?;
                    let skip = query.required()?.uint()?;
                    let reverse = match query.required()?.uint()? {
                        0 => false,
                        1 => true,
                        _ => return Err(Error::InvalidBoolean),
                    };
                    query.finish()?;
                    Self::GetBlockHeaders {
                        id,
                        origin,
                        amount,
                        skip,
                        reverse,
                    }
                }
                Self::BLOCK_HEADERS => Self::BlockHeaders {
                    id,
                    headers: decode_lists(body)?,
                },
                Self::GET_BLOCK_BODIES => Self::GetBlockBodies {
                    id,
                    hashes: decode_hashes(body)?,
                },
                Self::BLOCK_BODIES => Self::BlockBodies {
                    id,
                    bodies: decode_lists(body)?,
                },
                Self::GET_POOLED_TRANSACTIONS => Self::GetPooledTransactions {
                    id,
                    hashes: decode_hashes(body)?,
                },
                Self::POOLED_TRANSACTIONS => Self::PooledTransactions {
                    id,
                    transactions: collect(body.list()?, Ok)?,
                },
                Self::GET_RECEIPTS => Self::GetReceipts {
                    id,
                    hashes: decode_hashes(body)?,
                },
                Self::RECEIPTS => Self::Receipts {
                    id,
                    receipts: decode_lists(body)?,
                },
                _ => return Err(Error::UnknownCode(code)),
            }
        };
        fields.finish()?;
        Ok(message)
    }

    pub fn encode(&self) -> Vec<u8> {
        message_list(|out| {
            if let Some(id) = self.request_id() {
                encode_uint(out, id);
            }
            match self {
                Self::Status(status) => status.encode(out),
                Self::GetBlockHeaders {
                    origin,
                    amount,
                    skip,
                    reverse,
                    ..
                } => list(out, |out| {
                    origin.encode(out);
                    encode_uint(out, *amount);
                    encode_uint(out, *skip);
                    encode_uint(out, u64::from(*reverse));
                }),
                Self::BlockHeaders { headers, .. } => encode_lists(out, headers),
                Self::GetBlockBodies { hashes, .. }
                | Self::GetReceipts { hashes, .. }
                | Self::GetPooledTransactions { hashes, .. } => {
                    encode_hashes(out, hashes);
                }
                Self::BlockBodies { bodies, .. } => encode_lists(out, bodies),
                Self::PooledTransactions { transactions, .. } => {
                    encode_sequence(out, transactions, |out, item| {
                        out.extend_from_slice(item.raw())
                    });
                }
                Self::Receipts { receipts, .. } => encode_lists(out, receipts),
                Self::BlockRangeUpdate {
                    earliest_block,
                    latest_block,
                    latest_block_hash,
                } => {
                    encode_uint(out, *earliest_block);
                    encode_uint(out, *latest_block);
                    encode_bytes(out, latest_block_hash);
                }
            }
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Account<'a> {
    pub hash: Hash,
    /// The directly embedded slim account list.
    pub body: ListItem<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot<'a> {
    pub hash: Hash,
    pub body: &'a [u8],
}

/// <https://github.com/ethereum/devp2p/blob/master/caps/snap.md>
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Snap<'a> {
    GetAccountRange {
        id: u64,
        root: Hash,
        origin: Hash,
        limit: Hash,
        bytes: u64,
    },
    AccountRange {
        id: u64,
        accounts: Vec<Account<'a>>,
        proof: Vec<ListItem<'a>>,
    },
    GetStorageRanges {
        id: u64,
        root: Hash,
        accounts: Vec<Hash>,
        origin: &'a [u8],
        limit: &'a [u8],
        bytes: u64,
    },
    StorageRanges {
        id: u64,
        slots: Vec<Vec<Slot<'a>>>,
        proof: Vec<ListItem<'a>>,
    },
    GetByteCodes {
        id: u64,
        hashes: Vec<Hash>,
        bytes: u64,
    },
    ByteCodes {
        id: u64,
        codes: Vec<&'a [u8]>,
    },
    GetTrieNodes {
        id: u64,
        root: Hash,
        paths: Vec<Vec<&'a [u8]>>,
        bytes: u64,
    },
    TrieNodes {
        id: u64,
        /// go-pulse can return an empty blob for a missing path.
        nodes: Vec<Option<ListItem<'a>>>,
    },
}

impl<'a> Snap<'a> {
    pub const GET_ACCOUNT_RANGE: u64 = 0x00;
    pub const ACCOUNT_RANGE: u64 = 0x01;
    pub const GET_STORAGE_RANGES: u64 = 0x02;
    pub const STORAGE_RANGES: u64 = 0x03;
    pub const GET_BYTE_CODES: u64 = 0x04;
    pub const BYTE_CODES: u64 = 0x05;
    pub const GET_TRIE_NODES: u64 = 0x06;
    pub const TRIE_NODES: u64 = 0x07;

    pub fn code(&self) -> u64 {
        match self {
            Self::GetAccountRange { .. } => Self::GET_ACCOUNT_RANGE,
            Self::AccountRange { .. } => Self::ACCOUNT_RANGE,
            Self::GetStorageRanges { .. } => Self::GET_STORAGE_RANGES,
            Self::StorageRanges { .. } => Self::STORAGE_RANGES,
            Self::GetByteCodes { .. } => Self::GET_BYTE_CODES,
            Self::ByteCodes { .. } => Self::BYTE_CODES,
            Self::GetTrieNodes { .. } => Self::GET_TRIE_NODES,
            Self::TrieNodes { .. } => Self::TRIE_NODES,
        }
    }

    pub fn request_id(&self) -> u64 {
        match self {
            Self::GetAccountRange { id, .. }
            | Self::AccountRange { id, .. }
            | Self::GetStorageRanges { id, .. }
            | Self::StorageRanges { id, .. }
            | Self::GetByteCodes { id, .. }
            | Self::ByteCodes { id, .. }
            | Self::GetTrieNodes { id, .. }
            | Self::TrieNodes { id, .. } => *id,
        }
    }

    pub fn decode(code: u64, input: &'a [u8]) -> Result<Self, Error> {
        let mut fields = subprotocol_fields(input)?;
        let id = fields.required()?.uint()?;
        let message = match code {
            Self::GET_ACCOUNT_RANGE => Self::GetAccountRange {
                id,
                root: fields.required()?.fixed()?,
                origin: fields.required()?.fixed()?,
                limit: fields.required()?.fixed()?,
                bytes: fields.required()?.uint()?,
            },
            Self::ACCOUNT_RANGE => Self::AccountRange {
                id,
                accounts: collect(fields.required()?.list()?, |item| {
                    let mut account = item.list()?;
                    let data = Account {
                        hash: account.required()?.fixed()?,
                        body: account.required()?.as_list()?,
                    };
                    account.finish()?;
                    Ok(data)
                })?,
                proof: decode_wrapped_lists(fields.required()?)?,
            },
            Self::GET_STORAGE_RANGES => Self::GetStorageRanges {
                id,
                root: fields.required()?.fixed()?,
                accounts: decode_hashes(fields.required()?)?,
                origin: fields.required()?.bytes()?,
                limit: fields.required()?.bytes()?,
                bytes: fields.required()?.uint()?,
            },
            Self::STORAGE_RANGES => Self::StorageRanges {
                id,
                slots: collect(fields.required()?.list()?, |item| {
                    collect(item.list()?, |item| {
                        let mut slot = item.list()?;
                        let data = Slot {
                            hash: slot.required()?.fixed()?,
                            body: slot.required()?.bytes()?,
                        };
                        slot.finish()?;
                        Ok(data)
                    })
                })?,
                proof: decode_wrapped_lists(fields.required()?)?,
            },
            Self::GET_BYTE_CODES => Self::GetByteCodes {
                id,
                hashes: decode_hashes(fields.required()?)?,
                bytes: fields.required()?.uint()?,
            },
            Self::BYTE_CODES => Self::ByteCodes {
                id,
                codes: decode_blobs(fields.required()?)?,
            },
            Self::GET_TRIE_NODES => Self::GetTrieNodes {
                id,
                root: fields.required()?.fixed()?,
                paths: collect(fields.required()?.list()?, decode_blobs)?,
                bytes: fields.required()?.uint()?,
            },
            Self::TRIE_NODES => Self::TrieNodes {
                id,
                nodes: collect(fields.required()?.list()?, |item| {
                    let bytes = item.bytes()?;
                    if bytes.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(ListItem::decode(bytes)?))
                    }
                })?,
            },
            _ => return Err(Error::UnknownCode(code)),
        };
        fields.finish()?;
        Ok(message)
    }

    pub fn encode(&self) -> Vec<u8> {
        message_list(|out| {
            encode_uint(out, self.request_id());
            match self {
                Self::GetAccountRange {
                    root,
                    origin,
                    limit,
                    bytes,
                    ..
                } => {
                    encode_bytes(out, root);
                    encode_bytes(out, origin);
                    encode_bytes(out, limit);
                    encode_uint(out, *bytes);
                }
                Self::AccountRange {
                    accounts, proof, ..
                } => {
                    encode_sequence(out, accounts, |out, account| {
                        list(out, |out| {
                            encode_bytes(out, &account.hash);
                            out.extend_from_slice(account.body.raw());
                        });
                    });
                    encode_wrapped_lists(out, proof);
                }
                Self::GetStorageRanges {
                    root,
                    accounts,
                    origin,
                    limit,
                    bytes,
                    ..
                } => {
                    encode_bytes(out, root);
                    encode_hashes(out, accounts);
                    encode_bytes(out, origin);
                    encode_bytes(out, limit);
                    encode_uint(out, *bytes);
                }
                Self::StorageRanges { slots, proof, .. } => {
                    encode_sequence(out, slots, |out, slots| {
                        encode_sequence(out, slots, |out, slot| {
                            list(out, |out| {
                                encode_bytes(out, &slot.hash);
                                encode_bytes(out, slot.body);
                            });
                        });
                    });
                    encode_wrapped_lists(out, proof);
                }
                Self::GetByteCodes { hashes, bytes, .. } => {
                    encode_hashes(out, hashes);
                    encode_uint(out, *bytes);
                }
                Self::ByteCodes { codes, .. } => encode_blobs(out, codes),
                Self::GetTrieNodes {
                    root, paths, bytes, ..
                } => {
                    encode_bytes(out, root);
                    encode_sequence(out, paths, |out, paths| encode_blobs(out, paths));
                    encode_uint(out, *bytes);
                }
                Self::TrieNodes { nodes, .. } => {
                    encode_sequence(out, nodes, |out, node| {
                        encode_bytes(out, node.map_or(&[], ListItem::raw));
                    });
                }
            }
        })
    }
}

fn subprotocol_fields(input: &[u8]) -> Result<List<'_>, Error> {
    if input.len() > MAX_SUBPROTOCOL_MESSAGE_SIZE {
        return Err(Error::MessageTooLarge);
    }
    Ok(Item::decode(input)?.list()?)
}

fn collect<'a, T>(
    mut fields: List<'a>,
    decode: impl FnMut(Item<'a>) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    collect_remaining(&mut fields, decode)
}

fn collect_remaining<'a, T>(
    fields: &mut List<'a>,
    mut decode: impl FnMut(Item<'a>) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let mut values = Vec::new();
    while let Some(item) = fields.next()? {
        rlp::push(&mut values, decode(item)?)?;
    }
    Ok(values)
}

fn decode_hashes(item: Item<'_>) -> Result<Vec<Hash>, Error> {
    collect(item.list()?, |item| Ok(item.fixed()?))
}

fn decode_lists(item: Item<'_>) -> Result<Vec<ListItem<'_>>, Error> {
    collect(item.list()?, |item| Ok(item.as_list()?))
}

fn decode_blobs(item: Item<'_>) -> Result<Vec<&[u8]>, Error> {
    collect(item.list()?, |item| Ok(item.bytes()?))
}

fn decode_wrapped_lists(item: Item<'_>) -> Result<Vec<ListItem<'_>>, Error> {
    collect(item.list()?, |item| Ok(ListItem::decode(item.bytes()?)?))
}

fn message_list(encode: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::new();
    list(&mut out, encode);
    out
}

fn list(out: &mut Vec<u8>, encode: impl FnOnce(&mut Vec<u8>)) {
    let mut payload = Vec::new();
    encode(&mut payload);
    encode_list(out, &payload);
}

fn encode_sequence<T>(out: &mut Vec<u8>, items: &[T], mut encode: impl FnMut(&mut Vec<u8>, &T)) {
    list(out, |out| {
        for item in items {
            encode(out, item);
        }
    });
}

fn encode_hashes(out: &mut Vec<u8>, hashes: &[Hash]) {
    encode_sequence(out, hashes, |out, hash| encode_bytes(out, hash));
}

fn encode_lists(out: &mut Vec<u8>, items: &[ListItem<'_>]) {
    encode_sequence(out, items, |out, item| out.extend_from_slice(item.raw()));
}

fn encode_blobs(out: &mut Vec<u8>, blobs: &[&[u8]]) {
    encode_sequence(out, blobs, |out, bytes| encode_bytes(out, bytes));
}

fn encode_wrapped_lists(out: &mut Vec<u8>, items: &[ListItem<'_>]) {
    encode_sequence(out, items, |out, item| encode_bytes(out, item.raw()));
}
