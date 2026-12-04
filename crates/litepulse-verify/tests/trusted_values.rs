mod common;

use common::Keccak;
use litepulse_verify::{
    consensus::{AuthenticatedHead, Body, HeadAuthority, TrustedHeader, TrustedRoot},
    header::Error,
    rlp,
    state::{self, Address},
    trie::{Digest, EMPTY_TRIE, Hasher},
};
use std::sync::{Mutex, OnceLock};

fn name(wire: &[u8]) -> AuthenticatedHead<Keccak> {
    static CONSENSUS: OnceLock<Mutex<HeadAuthority<Keccak>>> = OnceLock::new();
    CONSENSUS
        .get_or_init(|| Mutex::new(HeadAuthority::take(Keccak).expect("test consensus authority")))
        .lock()
        .expect("test consensus authority lock")
        .authenticate(Keccak.hash(wire))
}

fn encoded_list(items: &[&[u8]]) -> Vec<u8> {
    let items: Vec<_> = items
        .iter()
        .map(|item| rlp::decode(item).expect("canonical item"))
        .collect();
    rlp::encode_list(&items).expect("encoded list")
}

fn byte_fields(fields: &[&[u8]]) -> Vec<u8> {
    let items: Vec<_> = fields
        .iter()
        .map(|item| rlp::encode_bytes(item).expect("encoded field"))
        .collect();
    encoded_list(&items.iter().map(Vec::as_slice).collect::<Vec<_>>())
}

fn quantity(value: u64) -> Vec<u8> {
    value
        .to_be_bytes()
        .into_iter()
        .skip_while(|&b| b == 0)
        .collect()
}

struct HeaderFields {
    parent: Digest,
    ommers: Digest,
    state: Digest,
    tx: Digest,
    receipts: Digest,
    number: u64,
    withdrawals: Option<Digest>,
}

impl HeaderFields {
    fn wire(&self) -> Vec<u8> {
        // The fixed header fields below follow their wire widths and order.
        let bloom = [0; 2048 / u8::BITS as usize];
        let nonce = [0; size_of::<u64>()];
        let author = Address::default();
        let mix = Digest::default();
        let number = quantity(self.number);
        // PulseChain's Shanghai activation timestamp for post-fork fixtures.
        const SHANGHAI_TIMESTAMP: u64 = 1_683_786_515;
        let timestamp = quantity(SHANGHAI_TIMESTAMP);
        let mut fields: Vec<&[u8]> = vec![
            &self.parent,
            &self.ommers,
            &author,
            &self.state,
            &self.tx,
            &self.receipts,
            &bloom,
            &[],
            &number,
            &[],
            &[],
            if self.withdrawals.is_some() {
                &timestamp
            } else {
                &[]
            },
            &[],
            &mix,
            &nonce,
        ];
        if let Some(withdrawals) = &self.withdrawals {
            fields.extend([&[][..], withdrawals.as_slice()]);
        }
        byte_fields(&fields)
    }
}

fn make_header(parent: Digest, number: u64, state: Digest) -> Vec<u8> {
    HeaderFields {
        parent,
        ommers: Keccak.hash(&[0xc0]),
        state,
        tx: Keccak.hash(EMPTY_TRIE),
        receipts: Keccak.hash(EMPTY_TRIE),
        number,
        withdrawals: None,
    }
    .wire()
}

#[test]
fn trusted_header_matrix() {
    #[derive(Clone, Copy)]
    struct Block {
        parent: Option<usize>,
        number: u64,
    }

    // Parent indices refer to earlier rows. The graph includes a fork, a
    // zero-number child, and a gap, so hash and height distinguish separate cases.
    let graph = [
        Block {
            parent: None,
            number: 0,
        },
        Block {
            parent: Some(0),
            number: 0,
        },
        Block {
            parent: Some(0),
            number: 1,
        },
        Block {
            parent: Some(0),
            number: 1,
        },
        Block {
            parent: Some(2),
            number: 2,
        },
        Block {
            parent: Some(3),
            number: 2,
        },
        Block {
            parent: Some(0),
            number: 3,
        },
    ];
    let roots: Vec<_> = (1..=graph.len())
        .map(|tag| [u8::try_from(tag).expect("graph tag"); size_of::<Digest>()])
        .collect();
    let mut wires: Vec<Vec<u8>> = Vec::new();
    for (block, &state) in graph.iter().zip(&roots) {
        let parent = block
            .parent
            .map(|i| Keccak.hash(&wires[i]))
            .unwrap_or_default();
        wires.push(make_header(parent, block.number, state));
    }
    let malformed = wires.len();
    wires.push(vec![0xc0]);
    let heads: Vec<_> = wires.iter().map(|wire| name(wire)).collect();

    let mut issues = 0;
    let mut steps = 0;
    for (anchor, head) in heads.iter().enumerate() {
        for (input, wire) in wires.iter().enumerate() {
            let initial = TrustedHeader::from_head(head, wire);
            let expected = if input == malformed {
                Err(Error::FieldCount)
            } else if input != anchor {
                Err(Error::HeaderHashMismatch)
            } else {
                Ok(roots[input])
            };
            assert_eq!(
                initial
                    .as_ref()
                    .map(|h| h.state_root().digest())
                    .map_err(|e| *e),
                expected
            );
            assert_eq!(
                TrustedRoot::from_header(head, wire).map(|r| r.digest()),
                expected
            );
            issues += 1;
            let Ok(mut child) = initial else {
                continue;
            };
            let mut index = input;
            loop {
                let block = graph[index];
                assert_eq!(child.number(), block.number);
                assert_eq!(child.block_hash(), Keccak.hash(&wires[index]));
                assert_eq!(child.state_root().digest(), roots[index]);
                assert_eq!(
                    child.parent_hash(),
                    block
                        .parent
                        .map(|i| Keccak.hash(&wires[i]))
                        .unwrap_or_default(),
                );
                let mut successor = None;
                for (owner, nominated) in heads.iter().enumerate() {
                    for (next, parent_wire) in wires.iter().enumerate() {
                        let result = nominated.verify_parent(&child, parent_wire);
                        let expected = if owner != anchor {
                            Err(Error::DifferentHead)
                        } else if next == malformed {
                            Err(Error::FieldCount)
                        } else if block.parent != Some(next) {
                            Err(Error::ParentHashMismatch)
                        } else if graph[next].number + 1 != block.number {
                            Err(Error::ParentNumberMismatch)
                        } else {
                            Ok(roots[next])
                        };
                        assert_eq!(
                            result
                                .as_ref()
                                .map(|h| h.state_root().digest())
                                .map_err(|e| *e),
                            expected
                        );
                        if let Ok(parent) = result {
                            assert!(successor.replace((next, parent)).is_none());
                        }
                        steps += 1;
                    }
                }
                let Some((next, parent)) = successor else {
                    break;
                };
                index = next;
                child = parent;
            }
        }
    }
    // The seven issued headers plus six successful ancestors, each with all
    // eight nominations and eight candidate parent bytes.
    assert_eq!((issues, steps), (64, 832));
    println!("issues={issues} steps={steps}");
}

fn small_ordered_commitment(values: &[&[u8]]) -> Digest {
    let wire = match values {
        [] => return Keccak.hash(EMPTY_TRIE),
        [only] => byte_fields(&[&[0x20, 0x80], only]),
        [zero, one] => {
            // RLP index zero takes branch edge 8 then path 0. Index one takes
            // edge 0 then path 1. These one-byte leaves fit inline.
            let mut fields = [EMPTY_TRIE; 17];
            let one = byte_fields(&[&[0x31], one]);
            let zero = byte_fields(&[&[0x30], zero]);
            fields[0] = &one;
            fields[8] = &zero;
            encoded_list(&fields)
        }
        _ => panic!("test cases contain at most two entries"),
    };
    Keccak.hash(&wire)
}

#[test]
fn trusted_block_values_matrix() {
    const PRIMORDIAL_PULSE_BLOCK: u64 = 17_233_000;
    let lists: &[&[&[u8]]] = &[&[], &[&[1]], &[&[2]], &[&[1], &[2]], &[&[2], &[1]]];
    let withdrawals = std::iter::once(None)
        .chain(lists.iter().copied().map(Some))
        .collect::<Vec<_>>();
    let ommers_lists: &[&[u8]] = &[&[0xc0], &[0xc1, 0xc0]];
    let mut bodies = 0;
    let mut receipt_lists = 0;
    let mut owned_bodies = 0;
    let mut owned_receipts = 0;
    for &committed in lists {
        for &committed_withdrawals in &withdrawals {
            for &committed_ommers in ommers_lists {
                let wire = HeaderFields {
                    parent: Digest::default(),
                    state: Digest::default(),
                    ommers: Keccak.hash(committed_ommers),
                    tx: small_ordered_commitment(committed),
                    receipts: small_ordered_commitment(committed),
                    number: if committed_withdrawals.is_some() {
                        PRIMORDIAL_PULSE_BLOCK
                    } else {
                        0
                    },
                    withdrawals: committed_withdrawals.map(small_ordered_commitment),
                }
                .wire();
                let header = TrustedHeader::from_head(&name(&wire), &wire).expect("named block");
                assert_eq!(header.has_withdrawals(), committed_withdrawals.is_some());
                for &values in lists {
                    let receipts = header.verify_receipts(values);
                    if values == committed {
                        let receipts = receipts.expect("exact receipt list");
                        assert_eq!(receipts.root(), Keccak.hash(&wire));
                        assert_eq!(*receipts.value(), committed);
                        let owned = {
                            // Keep the token after the peer's receipt buffers are dropped.
                            let submitted: Vec<_> =
                                values.iter().map(|value| value.to_vec()).collect();
                            let refs: Vec<_> = submitted.iter().map(Vec::as_slice).collect();
                            header.verify_receipts(&refs).unwrap().into_owned()
                        };
                        assert_eq!(owned.root(), Keccak.hash(&wire));
                        assert!(
                            owned
                                .value()
                                .receipts
                                .iter()
                                .map(Box::as_ref)
                                .eq(committed.iter().copied())
                        );
                        owned_receipts += 1;
                    } else {
                        assert_eq!(receipts.unwrap_err(), Error::ReceiptsRootMismatch);
                    }
                    receipt_lists += 1;
                    for &ommers in ommers_lists {
                        for &withdrawals in &withdrawals {
                            let body = header.verify_body(Body {
                                transactions: values,
                                ommers,
                                withdrawals,
                            });
                            if values != committed {
                                assert!(matches!(body, Err(Error::TransactionsRootMismatch)));
                            } else if ommers != committed_ommers {
                                assert!(matches!(body, Err(Error::OmmersHashMismatch)));
                            } else if withdrawals.is_some() != committed_withdrawals.is_some() {
                                assert!(matches!(body, Err(Error::WithdrawalsPresence)));
                            } else if withdrawals != committed_withdrawals {
                                assert!(matches!(body, Err(Error::WithdrawalsRootMismatch)));
                            } else {
                                let body = body.expect("exact body");
                                assert_eq!(body.root(), Keccak.hash(&wire));
                                let value = body.into_value();
                                assert_eq!(value.transactions, committed);
                                assert_eq!(value.ommers, committed_ommers);
                                assert_eq!(value.withdrawals, committed_withdrawals);

                                let (owned, transactions) = {
                                    // Drop the wire buffers, including all nested borrows.
                                    let tx: Vec<_> =
                                        values.iter().map(|value| value.to_vec()).collect();
                                    let ommers = ommers.to_vec();
                                    let withdrawals = withdrawals.map(|list| {
                                        list.iter().map(|value| value.to_vec()).collect::<Vec<_>>()
                                    });
                                    let tx_refs: Vec<_> = tx.iter().map(Vec::as_slice).collect();
                                    let wd_refs = withdrawals.as_ref().map(|values| {
                                        values.iter().map(Vec::as_slice).collect::<Vec<_>>()
                                    });
                                    let body = || Body {
                                        transactions: &tx_refs,
                                        ommers: &ommers,
                                        withdrawals: wd_refs.as_deref(),
                                    };
                                    (
                                        header.verify_body(body()).unwrap().into_owned(),
                                        header
                                            .verify_body(body())
                                            .unwrap()
                                            .into_owned_transactions(),
                                    )
                                };
                                assert_eq!(owned.root(), Keccak.hash(&wire));
                                assert_eq!(transactions.root(), Keccak.hash(&wire));
                                let owned = owned.into_value();
                                assert!(
                                    owned
                                        .transactions
                                        .iter()
                                        .map(Box::as_ref)
                                        .eq(committed.iter().copied())
                                );
                                assert_eq!(owned.ommers.as_ref(), committed_ommers);
                                let owned_withdrawals = owned.withdrawals.as_ref().map(|values| {
                                    values.iter().map(Box::as_ref).collect::<Vec<_>>()
                                });
                                assert_eq!(owned_withdrawals.as_deref(), committed_withdrawals);
                                assert_eq!(transactions.into_value(), owned.transactions);
                                owned_bodies += 1;
                            }
                            bodies += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(bodies, 3_600);
    assert_eq!(receipt_lists, 300);
    assert_eq!((owned_bodies, owned_receipts), (60, 60));
    println!(
        "bodies={bodies} receipt_lists={receipt_lists} owned_bodies={owned_bodies} owned_receipts={owned_receipts}"
    );
}

#[test]
fn verified_code_ownership_matrix() {
    let address = Address::default();
    // An even-length secure trie leaf starts with the compact marker 0x20.
    let path: Vec<_> = [0x20].into_iter().chain(Keccak.hash(&address)).collect();
    let codes: Vec<_> = std::iter::once(Vec::new())
        .chain((u8::MIN..=u8::MAX).map(|b| vec![b]))
        .collect();
    let mut checked = 0;
    for code in &codes {
        for nonce in [&[][..], &[1][..]] {
            let account_wire =
                byte_fields(&[nonce, &[], &Keccak.hash(EMPTY_TRIE), &Keccak.hash(code)]);
            let leaf = byte_fields(&[&path, &account_wire]);
            let root_digest = Keccak.hash(&leaf);
            let wire = make_header(Digest::default(), 0, root_digest);
            let root = TrustedRoot::from_header(&name(&wire), &wire).expect("named state root");
            let account = root
                .verify_account(&address, &[&leaf])
                .expect("checked account");
            for supplied in &codes {
                // Keep the returned token outside the lifetime of the peer buffer.
                let result = {
                    let buffer = supplied.clone();
                    root.verify_code(&account, &buffer).map(|checked| {
                        assert_eq!(checked.root(), root_digest);
                        assert_eq!(*checked.value(), &buffer[..]);
                        checked.into_owned()
                    })
                };
                if supplied == code {
                    let held = result.expect("exact bytecode");
                    assert_eq!(held.root(), root_digest);
                    assert_eq!(held.into_value(), *code);
                } else {
                    assert_eq!(
                        result.unwrap_err(),
                        litepulse_verify::consensus::Error::State(state::Error::CodeHashMismatch)
                    );
                }
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 2 * codes.len() * codes.len());
    println!("code_cases={checked}");
}
