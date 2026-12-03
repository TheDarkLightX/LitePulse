use litepulse_wire::{
    messages::{Account, BlockOrigin, Capability, Eth, ForkId, Hello, P2p, Slot, Snap, Status},
    rlp::{self, Item, ListItem, Uint},
};

fn reencode_rlp(item: Item<'_>, out: &mut Vec<u8>) {
    if let Ok(bytes) = item.bytes() {
        rlp::encode_bytes(out, bytes);
    } else {
        let mut list = item.list().unwrap();
        let mut children = Vec::new();
        while let Some(child) = list.next().unwrap() {
            reencode_rlp(child, &mut children);
        }
        rlp::encode_list(out, &children);
    }
}

fn assert_canonical_replay(bytes: &[u8]) -> bool {
    let item = Item::decode(bytes);
    if let Ok(item) = item {
        let mut replay = Vec::new();
        reencode_rlp(item, &mut replay);
        assert_eq!(replay, bytes);
    }

    for code in [P2p::HELLO, P2p::DISCONNECT, P2p::PING, P2p::PONG] {
        if let Ok(message) = P2p::decode(code, bytes) {
            assert_eq!(message.code(), code);
            assert_eq!(message.encode(), bytes);
        }
    }
    for version in [Eth::V68, Eth::V69] {
        for code in [
            Eth::STATUS,
            Eth::GET_BLOCK_HEADERS,
            Eth::BLOCK_HEADERS,
            Eth::GET_BLOCK_BODIES,
            Eth::BLOCK_BODIES,
            Eth::GET_POOLED_TRANSACTIONS,
            Eth::POOLED_TRANSACTIONS,
            Eth::GET_RECEIPTS,
            Eth::RECEIPTS,
            Eth::BLOCK_RANGE_UPDATE,
        ] {
            if let Ok(message) = Eth::decode(version, code, bytes) {
                assert_eq!(message.code(), code);
                assert_eq!(message.encode(), bytes);
            }
        }
    }
    for code in Snap::GET_ACCOUNT_RANGE..=Snap::TRIE_NODES {
        if let Ok(message) = Snap::decode(code, bytes) {
            assert_eq!(message.code(), code);
            assert_eq!(message.encode(), bytes);
        }
    }
    item.is_ok()
}

#[test]
fn canonical_replay_for_every_input_of_at_most_two_bytes() {
    assert!(!assert_canonical_replay(&[]));
    let mut accepted = 0;
    for first in 0..=u8::MAX {
        accepted += usize::from(assert_canonical_replay(&[first]));
        for second in 0..=u8::MAX {
            accepted += usize::from(assert_canonical_replay(&[first, second]));
        }
    }
    // One-byte items are the 128 single bytes and two empty values. Two-byte
    // items are the 128 high-octet strings and a list of any one-byte item.
    assert_eq!(accepted, 128 + 2 + 128 + 130);
}

#[test]
fn typed_roundtrip_for_every_u16_and_disconnect_reason() {
    for value in 0..=u16::MAX {
        let mut bytes = Vec::new();
        rlp::encode_uint(&mut bytes, value.into());
        assert_eq!(
            Item::decode(&bytes).unwrap().uint().unwrap(),
            u64::from(value)
        );
    }
    for reason in std::iter::once(None).chain((0..=u8::MAX).map(Some)) {
        let message = P2p::Disconnect(reason);
        assert_eq!(
            P2p::decode(message.code(), &message.encode()).unwrap(),
            message
        );
    }
    for reason in 0..=u8::MAX {
        let message = P2p::LegacyDisconnect(reason);
        assert_eq!(
            P2p::decode(message.code(), &message.encode()).unwrap(),
            message
        );
    }
}

#[test]
fn noncanonical_or_truncated_items_return_typed_errors() {
    use rlp::Error::*;

    for (bytes, error) in [
        (&[][..], Truncated),
        (&[0x81, 0x00][..], NonCanonical),
        (&[0xc2, 0x81, 0x00][..], NonCanonical),
        (&[0xc1, 0x82, 0x00][..], Truncated),
        (&[0xc0, 0x00][..], TrailingBytes),
        (&[0xb8, 0x37][..], NonCanonical),
        (&[0xf8, 0x37][..], NonCanonical),
        (&[0xf9, 0x00, 0x38][..], NonCanonical),
        (&[0xb8, 0x38][..], Truncated),
        (
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
            LengthOverflow,
        ),
    ] {
        assert_eq!(Item::decode(bytes), Err(error), "{bytes:02x?}");
    }
    assert_eq!(Item::decode(&[0]).unwrap().uint(), Err(InvalidInteger));
    assert_eq!(
        Item::decode(&[0x82, 0, 1]).unwrap().uint(),
        Err(InvalidInteger)
    );
    assert_eq!(Item::decode(&[0xc0]).unwrap().uint(), Err(ExpectedBytes));
    assert_eq!(Item::prefix(&[0xc0, 0xff]).unwrap().1, &[0xff]);
    assert_eq!(
        P2p::decode(P2p::PING, &[0xc1, 0x80]),
        Err(litepulse_wire::messages::Error::Rlp(ExtraFields))
    );
    assert_eq!(
        Snap::decode(Snap::TRIE_NODES, &[0xc3, 0x01, 0xc1, 0x01]),
        Err(litepulse_wire::messages::Error::Rlp(ExpectedList))
    );
    let missing = [0xc3, 0x01, 0xc1, 0x80];
    assert_eq!(
        Snap::decode(Snap::TRIE_NODES, &missing).unwrap(),
        Snap::TrieNodes {
            id: 1,
            nodes: vec![None]
        }
    );
}

#[test]
fn deep_lists_are_validated_without_recursive_calls() {
    // Each list contains the previous list and a sibling, so the traversal
    // must remember the pending sibling at every level.
    const DEPTH: usize = 16_384;
    // Each level adds at most nine RLP header bytes and one sibling byte.
    let filler = vec![0x80; 1 + 10 * DEPTH];
    let mut buffer = Vec::new();
    let mut headers = Vec::new();
    let mut payload_len = 1;
    for _ in 0..DEPTH {
        let old_payload = &filler[..payload_len + 1];
        buffer.clear();
        rlp::encode_list(&mut buffer, old_payload);
        let header_len = buffer.len() - old_payload.len();
        payload_len += header_len + 1;
        headers.push(buffer[..header_len].to_vec());
    }
    let mut bytes = Vec::new();
    for header in headers.iter().rev() {
        bytes.extend_from_slice(header);
    }
    bytes.push(0xc0);
    bytes.resize(payload_len, 0x80);
    assert_eq!(ListItem::decode(&bytes).unwrap().raw(), bytes);
    *bytes.last_mut().unwrap() = 0x81;
    assert_eq!(Item::decode(&bytes), Err(rlp::Error::Truncated));
}

struct Random(u64);

impl Random {
    fn uint(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.uint() as u8)
    }
}

fn samples<'a>(
    id: u64,
    hash: [u8; 32],
    bytes: &'a [u8],
    opaque: ListItem<'a>,
) -> (Vec<P2p<'a>>, Vec<Eth<'a>>, Vec<Snap<'a>>) {
    let network_id = 369;
    let fork_id = ForkId {
        hash: [0x91, 0xa2, 0xb3, 0xc4],
        next: id,
    };
    let hello = Hello {
        version: 5,
        client_id: bytes,
        capabilities: vec![
            Capability {
                name: b"eth",
                version: 68,
            },
            Capability {
                name: b"eth",
                version: 69,
            },
            Capability {
                name: b"snap",
                version: 1,
            },
        ],
        listen_port: 30_303,
        node_id: [0xaa; 64],
        extension: vec![opaque.item(), Item::decode(&[0x80]).unwrap()],
    };
    let p2p = vec![
        P2p::Hello(hello),
        P2p::Disconnect(Some(8)),
        P2p::Ping,
        P2p::Pong,
    ];
    let eth = vec![
        Eth::Status(Status::V68 {
            network_id,
            total_difficulty: Uint::new(&[1; 32]).unwrap(),
            head: [0x77; 32],
            genesis: hash,
            fork_id,
        }),
        Eth::Status(Status::V69 {
            network_id,
            genesis: hash,
            fork_id,
            earliest_block: 0,
            latest_block: id,
            latest_block_hash: [0x77; 32],
        }),
        Eth::GetBlockHeaders {
            id,
            origin: BlockOrigin::Hash(hash),
            amount: 3,
            skip: 1,
            reverse: true,
        },
        Eth::GetBlockHeaders {
            id,
            origin: BlockOrigin::Number(id),
            amount: 1,
            skip: 0,
            reverse: false,
        },
        Eth::BlockHeaders {
            id,
            headers: vec![],
        },
        Eth::GetBlockBodies {
            id,
            hashes: vec![hash, [0x89; 32]],
        },
        Eth::BlockBodies { id, bodies: vec![] },
        Eth::GetReceipts {
            id,
            hashes: vec![hash],
        },
        Eth::Receipts {
            id,
            receipts: vec![],
        },
        Eth::GetPooledTransactions {
            id,
            hashes: vec![hash],
        },
        Eth::PooledTransactions {
            id,
            transactions: vec![],
        },
        Eth::BlockRangeUpdate {
            earliest_block: 0,
            latest_block: id,
            latest_block_hash: hash,
        },
    ];
    let snap = vec![
        Snap::GetAccountRange {
            id,
            root: hash,
            origin: hash,
            limit: [0xff; 32],
            bytes: 1,
        },
        Snap::AccountRange {
            id,
            accounts: vec![Account { hash, body: opaque }],
            proof: vec![opaque],
        },
        Snap::GetStorageRanges {
            id,
            root: hash,
            accounts: vec![[0x12; 32], [0x34; 32]],
            origin: &[],
            limit: &[],
            bytes: 2,
        },
        Snap::StorageRanges {
            id,
            slots: vec![vec![Slot { hash, body: bytes }], vec![]],
            proof: vec![opaque],
        },
        Snap::GetByteCodes {
            id,
            hashes: vec![hash],
            bytes: 5,
        },
        Snap::ByteCodes {
            id,
            codes: vec![bytes, &[]],
        },
        Snap::GetTrieNodes {
            id,
            root: hash,
            paths: vec![vec![&[0x00]], vec![&[0; 32], &[0x12, 0x34]]],
            bytes: 6,
        },
        Snap::TrieNodes {
            id,
            nodes: vec![Some(opaque), None],
        },
    ];
    (p2p, eth, snap)
}

fn assert_typed_replay(id: u64, hash: [u8; 32], bytes: &[u8]) {
    let mut encoded = Vec::new();
    rlp::encode_bytes(&mut encoded, bytes);
    assert_eq!(Item::decode(&encoded).unwrap().bytes().unwrap(), bytes);
    let mut wrapped = Vec::new();
    rlp::encode_list(&mut wrapped, &encoded);
    let opaque = ListItem::decode(&wrapped).unwrap();
    let (p2p, eth, snap) = samples(id, hash, bytes, opaque);
    for message in p2p {
        let payload = message.encode();
        assert_eq!(P2p::decode(message.code(), &payload).unwrap(), message);
    }
    for message in eth {
        let payload = message.encode();
        match &message {
            Eth::Status(status) => {
                assert_eq!(
                    Eth::decode(status.version(), message.code(), &payload).unwrap(),
                    message
                );
            }
            Eth::BlockRangeUpdate { .. } => {
                assert_eq!(
                    Eth::decode(Eth::V69, message.code(), &payload).unwrap(),
                    message
                );
                assert!(Eth::decode(Eth::V68, message.code(), &payload).is_err());
            }
            _ => {
                for version in [Eth::V68, Eth::V69] {
                    assert_eq!(
                        Eth::decode(version, message.code(), &payload).unwrap(),
                        message
                    );
                }
            }
        }
    }
    for message in snap {
        let payload = message.encode();
        assert_eq!(Snap::decode(message.code(), &payload).unwrap(), message);
    }
}

#[test]
fn typed_roundtrip_over_small_packet_fields() {
    for id in [0, 1] {
        for hash in [[0; 32], [0xff; 32]] {
            for bytes in [&[][..], &[0x80][..]] {
                assert_typed_replay(id, hash, bytes);
            }
        }
    }
}

#[test]
fn randomized_wire_laws() {
    // Fixed seed for replay. Random byte payloads up to 255 bytes cover short
    // and long RLP. The separately generated typed messages reach each opcode.
    let mut rng = Random(0x7a2e_f131_65e9_c453);
    for _ in 0..4096 {
        let bytes = rng.bytes::<256>();
        let bytes = &bytes[..usize::from(bytes[0])];
        assert_canonical_replay(bytes);
        assert_typed_replay(rng.uint(), rng.bytes(), bytes);
    }
}

fn from_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn record(out: &mut String, group: &str, code: u64, payload: &[u8], label: &str) {
    use std::fmt::Write;
    write!(out, "{group}\t{code}\t").unwrap();
    for byte in payload {
        write!(out, "{byte:02x}").unwrap();
    }
    writeln!(out, "\t{label}").unwrap();
}

#[test]
#[ignore = "supply LITEPULSE_GO_FIXTURES and LITEPULSE_RUST_FIXTURES with the loopback referee"]
fn go_fixtures_roundtrip_and_rust_fixtures_for_go() {
    use std::collections::BTreeSet;

    let fixtures =
        std::fs::read_to_string(std::env::var_os("LITEPULSE_GO_FIXTURES").unwrap()).unwrap();
    let mut observed = BTreeSet::new();
    let mut rust_output = String::new();
    for line in fixtures.lines() {
        let mut columns = line.split('\t');
        let group = columns.next().unwrap();
        let code: u64 = columns.next().unwrap().parse().unwrap();
        let payload = from_hex(columns.next().unwrap());
        let label = columns.next().unwrap_or("");
        let encoded = match group {
            "p2p" => P2p::decode(code, &payload)
                .unwrap_or_else(|err| panic!("{label}: {err}"))
                .encode(),
            "eth68" | "eth69" => {
                let version = if group == "eth68" { Eth::V68 } else { Eth::V69 };
                Eth::decode(version, code, &payload)
                    .unwrap_or_else(|err| panic!("{label}: {err}"))
                    .encode()
            }
            "snap" => Snap::decode(code, &payload)
                .unwrap_or_else(|err| panic!("{label}: {err}"))
                .encode(),
            "discv4" => continue,
            other => panic!("Unexpected fixture group {other}"),
        };
        assert_eq!(encoded, payload, "{group} {code} {label}");
        observed.insert((group, code));
        record(&mut rust_output, group, code, &encoded, label);
    }
    for code in [P2p::HELLO, P2p::DISCONNECT, P2p::PING, P2p::PONG] {
        assert!(observed.contains(&("p2p", code)), "p2p {code}");
    }
    for group in ["eth68", "eth69"] {
        for code in [
            Eth::STATUS,
            Eth::GET_BLOCK_HEADERS,
            Eth::BLOCK_HEADERS,
            Eth::GET_BLOCK_BODIES,
            Eth::BLOCK_BODIES,
            Eth::GET_RECEIPTS,
            Eth::RECEIPTS,
        ] {
            assert!(observed.contains(&(group, code)), "{group} {code}");
        }
    }
    for code in Snap::GET_ACCOUNT_RANGE..=Snap::TRIE_NODES {
        assert!(observed.contains(&("snap", code)), "snap {code}");
    }

    let proof = ListItem::decode(&[0xc2, 0x20, 0x80]).unwrap();
    let (p2p, eth, snap) = samples(257, [0x55; 32], b"fixture", proof);
    for message in p2p {
        record(
            &mut rust_output,
            "p2p",
            message.code(),
            &message.encode(),
            "rust",
        );
    }
    for message in eth {
        for (group, version) in [("eth68", Eth::V68), ("eth69", Eth::V69)] {
            if matches!(&message, Eth::Status(status) if status.version() != version) {
                continue;
            }
            if version == Eth::V68 && matches!(&message, Eth::BlockRangeUpdate { .. }) {
                continue;
            }
            if matches!(
                message.code(),
                Eth::GET_POOLED_TRANSACTIONS | Eth::POOLED_TRANSACTIONS
            ) && !observed.contains(&(group, message.code()))
            {
                continue;
            }
            record(
                &mut rust_output,
                group,
                message.code(),
                &message.encode(),
                "rust",
            );
        }
    }
    for message in snap {
        record(
            &mut rust_output,
            "snap",
            message.code(),
            &message.encode(),
            "rust",
        );
    }
    std::fs::write(
        std::env::var_os("LITEPULSE_RUST_FIXTURES").unwrap(),
        rust_output,
    )
    .unwrap();
}
