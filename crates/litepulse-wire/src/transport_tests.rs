use super::*;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use std::io::Cursor;

// EIP-8 publishes these interoperability fixtures under CC0.
// https://eips.ethereum.org/EIPS/eip-8#rlpx-handshake
const AUTH_2: &str = "
    01b304ab7578555167be8154d5cc456f567d5ba302662433674222360f08d5f1534499d3678b513b
    0fca474f3a514b18e75683032eb63fccb16c156dc6eb2c0b1593f0d84ac74f6e475f1b8d56116b84
    9634a8c458705bf83a626ea0384d4d7341aae591fae42ce6bd5c850bfe0b999a694a49bbbaf3ef6c
    da61110601d3b4c02ab6c30437257a6e0117792631a4b47c1d52fc0f8f89caadeb7d02770bf999cc
    147d2df3b62e1ffb2c9d8c125a3984865356266bca11ce7d3a688663a51d82defaa8aad69da39ab6
    d5470e81ec5f2a7a47fb865ff7cca21516f9299a07b1bc63ba56c7a1a892112841ca44b6e0034dee
    70c9adabc15d76a54f443593fafdc3b27af8059703f88928e199cb122362a4b35f62386da7caad09
    c001edaeb5f8a06d2b26fb6cb93c52a9fca51853b68193916982358fe1e5369e249875bb8d0d0ec3
    6f917bc5e1eafd5896d46bd61ff23f1a863a8a8dcd54c7b109b771c8e61ec9c8908c733c0263440e
    2aa067241aaa433f0bb053c7b31a838504b148f570c0ad62837129e547678c5190341e4f1693956c
    3bf7678318e2d5b5340c9e488eefea198576344afbdf66db5f51204a6961a63ce072c8926c";
const ACK_2: &str = "
    01ea0451958701280a56482929d3b0757da8f7fbe5286784beead59d95089c217c9b917788989470
    b0e330cc6e4fb383c0340ed85fab836ec9fb8a49672712aeabbdfd1e837c1ff4cace34311cd7f4de
    05d59279e3524ab26ef753a0095637ac88f2b499b9914b5f64e143eae548a1066e14cd2f4bd7f814
    c4652f11b254f8a2d0191e2f5546fae6055694aed14d906df79ad3b407d94692694e259191cde171
    ad542fc588fa2b7333313d82a9f887332f1dfc36cea03f831cb9a23fea05b33deb999e85489e645f
    6aab1872475d488d7bd6c7c120caf28dbfc5d6833888155ed69d34dbdc39c1f299be1057810f34fb
    e754d021bfca14dc989753d61c413d261934e1a9c67ee060a25eefb54e81a4d14baff922180c395d
    3f998d70f46f6b58306f969627ae364497e73fc27f6d17ae45a413d322cb8814276be6ddd13b885b
    201b943213656cde498fa0e9ddc8e0b8f8a53824fbd82254f3e2c17e8eaea009c38b4aa0a3f306e8
    797db43c25d68e86f262e564086f59a2fc60511c42abfb3057c247a8a8fe4fb3ccbadde17514b7ac
    8000cdb6a912778426260c47f38919a91f25f4b5ffb455d6aaaf150f7e5529c100ce62d6d92826a7
    1778d809bdf60232ae21ce8a437eca8223f45ac37f6487452ce626f549b3b5fdee26afd2072e4bc7
    5833c2464c805246155289f4";
const ACK_3: &str = "
    01f004076e58aae772bb101ab1a8e64e01ee96e64857ce82b1113817c6cdd52c09d26f7b90981cd7
    ae835aeac72e1573b8a0225dd56d157a010846d888dac7464baf53f2ad4e3d584531fa203658fab0
    3a06c9fd5e35737e417bc28c1cbf5e5dfc666de7090f69c3b29754725f84f75382891c561040ea1d
    dc0d8f381ed1b9d0d4ad2a0ec021421d847820d6fa0ba66eaf58175f1b235e851c7e2124069fbc20
    2888ddb3ac4d56bcbd1b9b7eab59e78f2e2d400905050f4a92dec1c4bdf797b3fc9b2f8e84a482f3
    d800386186712dae00d5c386ec9387a5e9c9a1aca5a573ca91082c7d68421f388e79127a5177d4f8
    590237364fd348c9611fa39f78dcdceee3f390f07991b7b47e1daa3ebcb6ccc9607811cb17ce51f1
    c8c2c5098dbdd28fca547b3f58c01a424ac05f869f49c6a34672ea2cbbc558428aa1fe48bbfd6115
    8b1b735a65d99f21e70dbc020bfdface9f724a0d1fb5895db971cc81aa7608baa0920abb0a565c9c
    436e2fd13323428296c86385f2384e408a31e104670df0791d93e743a3a5194ee6b076fb6323ca59
    3011b7348c16cf58f66b9633906ba54a2ee803187344b394f75dd2e663a57b956cb830dd7a908d4f
    39a2336a61ef9fda549180d4ccde21514d117b6c6fd07a9102b5efe710a32af4eeacae2cb3b1dec0
    35b9593b48b9d3ca4c13d245d5f04169b0b1";
const STATIC_A: &str = "49a7b37aa6f6645917e7b807e9d1c00d4fa71f18343b0d4122a4d2df64dd6fee";
const EPHEMERAL_A: &str = "869d6ecf5211f1cc60418a13b9d870b22959d0c16f02bec714c960dd2298a32d";
const EPHEMERAL_B: &str = "e238eb8e04fee6511ab04c6dd3c89ce097b11f25d584863ac2b6d5b35b1847e4";
const NONCE_A: &str = "7e968bba13b6c50e2c4cd7f241cc0d64d1ac25c7f5952df231ac6a2bda8ee5d6";
const NONCE_B: &str = "559aead08264d5795d3909718cdd05abd49572e84fe55590eef31a88a08fdffd";

fn hex(encoded: &str) -> Vec<u8> {
    let hex: String = encoded.split_ascii_whitespace().collect();
    (0..hex.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
        .collect()
}

#[test]
fn eip8_ack_and_initiator_secrets_match_reference() {
    let local = SecretKey::from_slice(&hex(STATIC_A)).unwrap();
    let ephemeral_a = SecretKey::from_slice(&hex(EPHEMERAL_A)).unwrap();
    let ephemeral_b = SecretKey::from_slice(&hex(EPHEMERAL_B))
        .unwrap()
        .public_key();
    let nonce_a: [u8; 32] = hex(NONCE_A).try_into().unwrap();
    let nonce_b: [u8; 32] = hex(NONCE_B).try_into().unwrap();
    for encoded in [ACK_2, ACK_3] {
        let packet = hex(encoded);
        let read = read_handshake_packet(&mut Cursor::new(&packet)).unwrap();
        assert_eq!(read, packet);
        assert_eq!(decode_ack(&local, &read).unwrap(), (ephemeral_b, nonce_b));
        let mut corrupted = packet;
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(matches!(
            decode_ack(&local, &corrupted),
            Err(Error::HandshakeMac)
        ));
    }

    let shared = shared_secret(&ephemeral_a, &ephemeral_b);
    let secrets = Secrets::derive(&shared, &nonce_a, &nonce_b);
    assert_eq!(
        secrets.aes.as_ref(),
        hex("80e8632c05fed6fc2a13b0f8d31a3cf645366239170ea067065aba8e28bac487")
    );
    assert_eq!(
        secrets.mac.as_ref(),
        hex("2ea74ec5dae199227dff1af715362700e989d889d7a493cb0639691efb8e5f98")
    );
    let mut a_egress = Direction::new(&secrets, &nonce_b, &hex(AUTH_2));
    a_egress.mac.update(b"foo");
    assert_eq!(
        a_egress.mac.finalize().as_slice(),
        hex("0c7ec6340062cc46f5e9f1e3cf86f8c8c403c5a0964f5df0ebd34a75ddc86db5")
    );
}

#[test]
fn generated_auth_recovers_ephemeral_signer() {
    let local = SecretKey::from_slice(&hex(STATIC_A)).unwrap();
    let recipient = SecretKey::from_slice(&[0x43; 32]).unwrap();
    let ephemeral = SecretKey::from_slice(&hex(EPHEMERAL_A)).unwrap();
    let nonce: [u8; 32] = hex(NONCE_A).try_into().unwrap();
    let packet = encode_auth(&local, &recipient.public_key(), &ephemeral, &nonce).unwrap();
    let plaintext = open_ecies(&recipient, &packet).unwrap();
    let (body, padding) = Item::prefix(&plaintext).unwrap();
    assert!(
        (usize::from(MIN_AUTH_PADDING)..=usize::from(MAX_AUTH_PADDING)).contains(&padding.len())
    );
    let mut fields = body.list().unwrap();
    let signature = fields.required().unwrap().fixed::<65>().unwrap();
    assert_eq!(
        fields.required().unwrap().bytes().unwrap(),
        &local.public_key().to_encoded_point(false).as_bytes()[1..]
    );
    assert_eq!(fields.required().unwrap().fixed::<32>().unwrap(), nonce);
    assert_eq!(
        fields.required().unwrap().uint().unwrap(),
        HANDSHAKE_VERSION
    );
    fields.finish().unwrap();

    let shared = shared_secret(&recipient, &local.public_key());
    let mut challenge = nonce;
    for (byte, secret) in challenge.iter_mut().zip(shared.raw_secret_bytes()) {
        *byte ^= secret;
    }
    let signing_id = RecoveryId::try_from(signature[64]).unwrap();
    let signature = Signature::from_slice(&signature[..64]).unwrap();
    let signer = VerifyingKey::recover_from_prehash(&challenge, &signature, signing_id).unwrap();
    assert_eq!(signer, VerifyingKey::from(ephemeral.public_key()));
}

fn fixture_direction() -> Direction {
    let secrets = Secrets {
        aes: Zeroizing::new([0x82; 32]),
        mac: Zeroizing::new([0x15; 32]),
    };
    Direction::new(&secrets, &[0x5b; 32], b"frame test transcript")
}

fn fixture_transport(data: Vec<u8>, snappy: bool) -> Transport<Cursor<Vec<u8>>> {
    let mut transport = Transport {
        stream: Cursor::new(data),
        ingress: fixture_direction(),
        egress: fixture_direction(),
        snappy: None,
        state: StreamState::Open,
    };
    transport.set_snappy(snappy);
    transport
}

fn roundtrip(cases: &[(u64, Vec<u8>)], compressed: bool) {
    let mut sender = fixture_transport(Vec::new(), compressed);
    let mut sizes = Vec::new();
    for (code, payload) in cases {
        sizes.push(sender.write_message(*code, payload).unwrap());
    }
    let original_frame_bytes = sender.stream.into_inner();
    let mut receiver = fixture_transport(original_frame_bytes.clone(), compressed);
    let mut reencoded = fixture_transport(Vec::new(), compressed);
    for ((code, payload), size) in cases.iter().zip(sizes) {
        let parsed = receiver.read_message_limited(MAX_MESSAGE_PAYLOAD).unwrap();
        assert_eq!(
            (parsed.code, &parsed.payload, parsed.size),
            (*code, payload, size)
        );
        assert_eq!(parsed.size.raw, payload.len());
        assert!(parsed.size.wire >= FRAME_OVERHEAD + parsed.size.compressed);
        reencoded
            .write_message(parsed.code, &parsed.payload)
            .unwrap();
    }
    assert_eq!(
        receiver.stream.position() as usize,
        original_frame_bytes.len()
    );
    assert_eq!(reencoded.stream.into_inner(), original_frame_bytes);
}

#[test]
fn frame_roundtrip_and_canonical_reencoding_on_small_domain() {
    // Enumerate all payloads up to length two over this three-byte alphabet.
    // The codes cover the RLP single-byte transition and the u64 boundary.
    let alphabet = [0, 0x80, 0xff];
    let mut cases = Vec::new();
    for code in [0, 1, 127, 128, 255, 256, u64::MAX] {
        cases.push((code, vec![]));
        for first in alphabet {
            cases.push((code, vec![first]));
            for second in alphabet {
                cases.push((code, vec![first, second]));
            }
        }
    }
    roundtrip(&cases, false);
    roundtrip(&cases, true);
}

#[test]
fn frame_roundtrip_for_seeded_codes_and_payloads() {
    // A deterministic LCG for replayable test data. No security use.
    let mut state = 221;
    let mut draw = || {
        state = u64::wrapping_add(u64::wrapping_mul(state, 6_364_136_223_846_793_005), 1);
        state
    };
    let cases: Vec<_> = (0..128)
        .map(|_| {
            let code = draw();
            let len = (draw() >> 32) as usize % 4097;
            let payload = (0..len).map(|_| (draw() >> 32) as u8).collect();
            (code, payload)
        })
        .collect();
    roundtrip(&cases, false);
    roundtrip(&cases, true);
}

#[test]
fn bad_mac_and_truncated_frames_are_terminal() {
    let mut sender = fixture_transport(Vec::new(), false);
    sender.write_message(0x10, b"payload").unwrap();
    let wire = sender.stream.into_inner();
    for length in 0..wire.len() {
        let mut receiver = fixture_transport(wire[..length].to_vec(), false);
        assert!(matches!(
            receiver.read_message_limited(MAX_MESSAGE_PAYLOAD),
            Err(Error::Io(_))
        ));
        assert!(matches!(
            receiver.read_message_limited(MAX_MESSAGE_PAYLOAD),
            Err(Error::Failed)
        ));
    }

    for (offset, header) in [
        (0, true),
        (FRAME_HEADER_LEN, true),
        (32, false),
        (wire.len() - 1, false),
    ] {
        let mut invalid = wire.clone();
        invalid[offset] ^= 1;
        let mut receiver = fixture_transport(invalid, false);
        let error = receiver
            .read_message_limited(MAX_MESSAGE_PAYLOAD)
            .unwrap_err();
        assert!(matches!(
            (header, error),
            (true, Error::HeaderMac) | (false, Error::FrameMac)
        ));
        assert!(matches!(receiver.write_message(0, &[]), Err(Error::Failed)));
    }
}

#[test]
fn limits_check_plain_and_snappy_payloads() {
    let plain = [0x55; 4096];
    for snappy in [false, true] {
        let mut sender = fixture_transport(Vec::new(), snappy);
        sender.write_message(0x10, &plain).unwrap();
        let mut receiver = fixture_transport(sender.stream.into_inner(), snappy);
        // The 9-byte code allowance keeps this at the plain frame size cap as well.
        assert!(matches!(
            receiver.read_message_limited(plain.len() - 1),
            Err(Error::PayloadTooLarge {
                size: 4096,
                limit: 4095
            })
        ));
    }
    let too_long = [0x81, 0x80, 0x80, 0x08]; // Snappy length prefix for 16 MiB + 1.
    assert!(matches!(
        decompress_payload(&too_long, MAX_MESSAGE_PAYLOAD),
        Err(Error::PayloadTooLarge { .. })
    ));
    assert!(matches!(decompress_payload(&[1], 1), Err(Error::Snappy(_))));
}

#[test]
fn authenticated_frame_size_cap_is_checked_before_body_read() {
    let payload = [0x71; 32];
    let mut sender = fixture_transport(Vec::new(), false);
    sender.write_message(0x10, &payload).unwrap();
    let mut bytes = sender.stream.into_inner();
    bytes.truncate(FRAME_HEADER_LEN + FRAME_MAC_LEN);
    let mut receiver = fixture_transport(bytes, false);
    assert!(matches!(
        receiver.read_message_limited(1),
        Err(Error::FrameSize(33))
    ));
}

#[test]
fn read_timeout_allows_only_one_egress_disconnect() {
    struct TimedOut(Vec<u8>);

    impl Read for TimedOut {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }

    impl Write for TimedOut {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut transport = Transport {
        stream: TimedOut(Vec::new()),
        ingress: fixture_direction(),
        egress: fixture_direction(),
        snappy: Some(Encoder::new()),
        state: StreamState::Open,
    };
    assert!(matches!(
        transport.read_message_limited(MAX_MESSAGE_PAYLOAD),
        Err(Error::Io(_))
    ));
    assert!(matches!(
        transport.read_message_limited(MAX_MESSAGE_PAYLOAD),
        Err(Error::Failed)
    ));
    assert!(matches!(
        transport.write_message(0x02, &[]),
        Err(Error::Failed)
    ));
    let payload = P2p::Disconnect(Some(0)).encode();
    transport.write_disconnect(&payload).unwrap();
    assert!(matches!(
        transport.write_disconnect(&payload),
        Err(Error::Failed)
    ));

    let mut receiver = fixture_transport(transport.stream.0, true);
    let message = receiver.read_message_limited(MAX_MESSAGE_PAYLOAD).unwrap();
    assert_eq!((message.code, message.payload), (P2p::DISCONNECT, payload));
}

#[test]
fn partial_write_invalidates_egress_and_ingress() {
    struct PartialWrite(bool);

    impl Read for PartialWrite {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("a failed write must prevent further reads")
        }
    }

    impl Write for PartialWrite {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            if self.0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.0 = true;
            Ok(1)
        }

        fn flush(&mut self) -> io::Result<()> {
            panic!("a failed write must not flush")
        }
    }

    let mut transport = Transport {
        stream: PartialWrite(false),
        ingress: fixture_direction(),
        egress: fixture_direction(),
        snappy: None,
        state: StreamState::Open,
    };
    assert!(matches!(
        transport.write_message(0x02, &[]),
        Err(Error::Io(_))
    ));
    assert!(matches!(
        transport.write_disconnect(&[]),
        Err(Error::Failed)
    ));
    assert!(matches!(
        transport.read_message_limited(MAX_MESSAGE_PAYLOAD),
        Err(Error::Failed)
    ));
}

#[test]
#[ignore = "requires raw payload paths and a sample count from the measurement driver"]
fn measure_transport_stages() {
    use crate::messages::{Eth, Snap};
    use cpu_time::ThreadTime;
    use std::{env, fs, hint::black_box, time::Instant};

    enum PayloadKind {
        Eth(u64),
        Snap(u64),
    }

    fn time_batch<T>(batch: usize, mut operation: impl FnMut(usize) -> T) -> (u128, u128) {
        let wall = Instant::now();
        let cpu = ThreadTime::now();
        for index in 0..batch {
            black_box(operation(index));
        }
        let cpu = cpu.elapsed().as_nanos();
        (cpu, wall.elapsed().as_nanos())
    }

    let paths = env::var_os("LITEPULSE_FRAME_BENCH_INPUTS").unwrap();
    let samples: usize = env::var("LITEPULSE_FRAME_BENCH_SAMPLES")
        .unwrap()
        .parse()
        .unwrap();
    let batch: usize = env::var("LITEPULSE_FRAME_BENCH_BATCH")
        .unwrap()
        .parse()
        .unwrap();
    assert!(batch > 0 && samples > 0);
    println!("\npath,sample,stage,ops,raw,compressed,wire,cpu_ns,elapsed_ns");
    for path in env::split_paths(&paths) {
        let kind = match path.file_name().and_then(|name| name.to_str()) {
            Some("account.response.rlp") => Some(PayloadKind::Snap(Snap::ACCOUNT_RANGE)),
            Some("storage.response.rlp") => Some(PayloadKind::Snap(Snap::STORAGE_RANGES)),
            Some("codes.response.rlp") => Some(PayloadKind::Snap(Snap::BYTE_CODES)),
            Some("nodes.response.rlp") => Some(PayloadKind::Snap(Snap::TRIE_NODES)),
            Some("headers.response.rlp") => Some(PayloadKind::Eth(Eth::BLOCK_HEADERS)),
            Some("bodies.response.rlp") => Some(PayloadKind::Eth(Eth::BLOCK_BODIES)),
            Some("receipts.response.rlp") => Some(PayloadKind::Eth(Eth::RECEIPTS)),
            _ => None,
        };
        let payload = fs::read(&path).unwrap();
        check_payload_len(payload.len(), MAX_MESSAGE_PAYLOAD).unwrap();
        let mut encoder = Encoder::new();
        let compressed = compress_payload(&mut encoder, &payload).unwrap();
        // RLPx snap/1 AccountRange code when eth/68 is the sole preceding capability.
        let code = [0x22];
        let data_len = code.len() + compressed.len();
        let mut preparation = fixture_direction();
        let frames: Vec<_> = (0..batch)
            .map(|_| {
                let mut frame = prepare_frame(&code, &compressed).unwrap();
                preparation.seal_frame(&mut frame, data_len).unwrap();
                frame
            })
            .collect();
        let first = fixture_direction()
            .read_frame(&mut Cursor::new(&frames[0]), MAX_FRAME_DATA)
            .unwrap();
        assert_eq!(first[..code.len()], code);
        assert_eq!(&first[code.len()..], compressed);
        assert_eq!(
            decompress_payload(&compressed, MAX_MESSAGE_PAYLOAD).unwrap(),
            payload
        );
        assert_eq!(Item::decode(&payload).unwrap().raw(), payload);

        for sample in 0..samples {
            let mut sealing = fixture_direction();
            let mut opening = fixture_direction();
            let timings = [
                (
                    "compress",
                    time_batch(batch, |_| {
                        compress_payload(&mut encoder, black_box(&payload)).unwrap()
                    }),
                ),
                (
                    "seal",
                    time_batch(batch, |_| {
                        let mut frame = prepare_frame(&code, black_box(&compressed)).unwrap();
                        sealing.seal_frame(&mut frame, data_len).unwrap();
                        frame
                    }),
                ),
                (
                    "open",
                    time_batch(batch, |index| {
                        opening
                            .read_frame(&mut Cursor::new(black_box(&frames[index])), MAX_FRAME_DATA)
                            .unwrap()
                    }),
                ),
                (
                    "decompress",
                    time_batch(batch, |_| {
                        decompress_payload(black_box(&compressed), MAX_MESSAGE_PAYLOAD).unwrap()
                    }),
                ),
                (
                    "rlp",
                    time_batch(batch, |_| Item::decode(black_box(&payload)).unwrap()),
                ),
            ];
            let typed = match kind {
                Some(PayloadKind::Eth(code)) => Some(time_batch(batch, |_| {
                    Eth::decode(Eth::V69, code, black_box(&payload)).unwrap()
                })),
                Some(PayloadKind::Snap(code)) => Some(time_batch(batch, |_| {
                    Snap::decode(code, black_box(&payload)).unwrap()
                })),
                None => None,
            };
            for (stage, (cpu, wall)) in timings.into_iter().chain(typed.map(|time| ("typed", time)))
            {
                println!(
                    "{},{},{},{},{},{},{},{},{}",
                    path.display(),
                    sample,
                    stage,
                    batch,
                    payload.len(),
                    compressed.len(),
                    frames[0].len(),
                    cpu,
                    wall
                );
            }
        }
    }
}
