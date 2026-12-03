mod common;

use std::cell::Cell;

use common::{Keccak, block_fixture, header_wire};
use litepulse_verify::{
    consensus::{
        HeadAuthority, StateValueError, TrustedRoot, Verified, VerifiedAccount, VerifiedCode,
        VerifiedStorage,
    },
    rlp,
    state::{self, Account, Address, Word},
    trie::{Digest, EMPTY_TRIE, Hasher},
};

thread_local! {
    static HASH_CALLS: Cell<usize> = const { Cell::new(0) };
}

#[derive(Clone, Copy)]
struct CountingKeccak;

impl Hasher for CountingKeccak {
    fn hash(&self, bytes: &[u8]) -> Digest {
        HASH_CALLS.set(HASH_CALLS.get() + 1);
        Keccak.hash(bytes)
    }
}

fn bytes_list(items: &[&[u8]]) -> Vec<u8> {
    let encodings: Vec<_> = items
        .iter()
        .map(|b| rlp::encode_bytes(b).unwrap())
        .collect();
    let views: Vec<_> = encodings.iter().map(|b| rlp::decode(b).unwrap()).collect();
    rlp::encode_list(&views).unwrap()
}

fn leaf(key: Digest, payload: &[u8]) -> Vec<u8> {
    // Compact marker for an even-length leaf path, followed by the secure key.
    let path: Vec<_> = [0x20].into_iter().chain(key).collect();
    bytes_list(&[&path, payload])
}

fn proof(wire: &Option<Vec<u8>>) -> Vec<&[u8]> {
    wire.iter().map(Vec::as_slice).collect()
}

fn digest(wire: &Option<Vec<u8>>) -> Digest {
    Keccak.hash(wire.as_deref().unwrap_or(EMPTY_TRIE))
}

fn no_hash<T>(run: impl FnOnce() -> T) -> T {
    let before = HASH_CALLS.get();
    let result = run();
    assert_eq!(HASH_CALLS.get(), before, "reuse must not hash");
    result
}

fn assert_outcome<T: std::fmt::Debug>(
    actual: Result<T, StateValueError>,
    predicted: Option<StateValueError>,
) -> Option<T> {
    match predicted {
        Some(error) => {
            assert_eq!(actual.unwrap_err(), error);
            None
        }
        None => Some(actual.unwrap()),
    }
}

#[derive(Clone, Copy)]
struct Inclusion {
    address: Address,
    storage: usize,
    code: &'static [u8],
}

struct Fixture {
    root: TrustedRoot<CountingKeccak>,
    inclusion: Option<Inclusion>,
    account_wire: Option<Vec<u8>>,
}

impl Fixture {
    fn at(&self, address: Address) -> Option<Inclusion> {
        self.inclusion.filter(|fields| fields.address == address)
    }
}

#[test]
fn verified_state_reuses_only_matching_scope_and_commitment() {
    // Two raw keys exercise equality and distinct-address/slot rejection.
    let addresses = [Address::default(), [1; size_of::<Address>()]];
    let slots = [Word::default(), [1; size_of::<Word>()]];
    let code: [&[u8]; 3] = [b"", b"a", b"b"];
    // The three storage roots encode empty, nonzero at the first slot, and
    // a different nonzero word at the second slot.
    let storage = [
        None,
        Some(leaf(Keccak.hash(&slots[0]), &[7])),
        Some(leaf(Keccak.hash(&slots[1]), &[9])),
    ];
    let mut authority = HeadAuthority::take(CountingKeccak).unwrap();
    let mut header = block_fixture()["parent"].clone();
    let mut fixtures = Vec::new();
    let mut mount = |inclusion: Option<Inclusion>, nonce: &[u8]| {
        let account_wire = inclusion.map(|fields| {
            let account = bytes_list(&[
                nonce,
                &[],
                &digest(&storage[fields.storage]),
                &Keccak.hash(fields.code),
            ]);
            leaf(Keccak.hash(&fields.address), &account)
        });
        let root = digest(&account_wire);
        let encoded = root.iter().fold(String::from("0x"), |mut s, byte| {
            use std::fmt::Write;
            write!(s, "{byte:02x}").unwrap();
            s
        });
        header["stateRoot"] = encoded.into();
        let wire = header_wire(&header);
        let root =
            TrustedRoot::from_header(&authority.authenticate(Keccak.hash(&wire)), &wire).unwrap();
        fixtures.push(Fixture {
            root,
            inclusion,
            account_wire,
        });
    };
    // Distinct nonces give distinct state roots with the same commitments.
    mount(None, &[]);
    for address in addresses {
        for storage in 0..storage.len() {
            for code in code {
                for nonce in [&[][..], &[1][..]] {
                    mount(
                        Some(Inclusion {
                            address,
                            storage,
                            code,
                        }),
                        nonce,
                    );
                }
            }
        }
    }
    let scoped: Vec<_> = fixtures
        .iter()
        .flat_map(|fixture| {
            addresses.map(|addr| {
                let account = fixture
                    .root
                    .verify_bound_account(&addr, &proof(&fixture.account_wire))
                    .unwrap();
                let expected = fixture.at(addr);
                assert_eq!(account.root(), fixture.root.digest());
                assert_eq!(account.address(), &addr);
                assert_eq!(account.value().is_some(), expected.is_some());
                (fixture, addr, account, expected)
            })
        })
        .collect();

    let mut storage_counts = [0; 2];
    let mut code_counts = [0; 2];
    for (source, source_address, account, original) in &scoped {
        // The buffer is dropped before any code reuse, including the empty program.
        let held_code = original.map(|fields| {
            let bytes = fields.code.to_vec();
            let held = source
                .root
                .verify_bound_code(source_address, account, &bytes)
                .unwrap()
                .into_owned();
            assert_eq!(held.code_hash(), Keccak.hash(fields.code));
            assert!(held.capacity() >= fields.code.len());
            held
        });
        if original.is_none() {
            assert_eq!(
                source
                    .root
                    .verify_bound_code(source_address, account, &[])
                    .unwrap_err(),
                StateValueError::State(state::Error::AbsentAccount)
            );
        }
        for (source_slot, slot) in slots.iter().enumerate() {
            let nodes = original.map_or_else(Vec::new, |fields| proof(&storage[fields.storage]));
            let held = source
                .root
                .verify_bound_storage(source_address, account, slot, &nodes)
                .unwrap();
            assert_eq!(held.root(), source.root.digest());
            assert_eq!(held.address(), source_address);
            assert_eq!(held.slot(), slot);
            assert_eq!(
                held.storage_root(),
                original.map(|f| digest(&storage[f.storage]))
            );
            let mut word = Word::default();
            if let Some(fields) = original {
                match (fields.storage, source_slot) {
                    (1, 0) => *word.last_mut().unwrap() = 7,
                    (2, 1) => *word.last_mut().unwrap() = 9,
                    _ => (),
                }
            }
            assert_eq!(held.value(), &word);
            for (target, checked_addr, checked_account, destination) in &scoped {
                // This is the full root-equal/foreign partition for every destination.
                let wrong_root = fixtures
                    .iter()
                    .find(|f| f.root.digest() != target.root.digest())
                    .unwrap();
                for receiver in [*target, wrong_root] {
                    for expected_addr in addresses {
                        let scope = if receiver.root.digest() != target.root.digest() {
                            Some(StateValueError::DifferentRoot)
                        } else if expected_addr != *checked_addr {
                            Some(StateValueError::DifferentAddress)
                        } else {
                            None
                        };
                        for requested_slot in &slots {
                            let expected = scope.or_else(|| {
                                if expected_addr != *source_address {
                                    Some(StateValueError::DifferentAddress)
                                } else if requested_slot != slot {
                                    Some(StateValueError::DifferentSlot)
                                } else if original.map(|x| x.storage)
                                    != destination.map(|x| x.storage)
                                {
                                    Some(StateValueError::DifferentStorageCommitment)
                                } else {
                                    None
                                }
                            });
                            let actual = no_hash(|| {
                                receiver.root.reuse_storage(
                                    &expected_addr,
                                    checked_account,
                                    requested_slot,
                                    &held,
                                )
                            });
                            storage_counts[0] += 1;
                            if let Some(actual) = assert_outcome(actual, expected) {
                                storage_counts[1] += 1;
                                let fresh_nodes = destination
                                    .map_or_else(Vec::new, |f| proof(&storage[f.storage]));
                                let fresh = target
                                    .root
                                    .verify_bound_storage(
                                        &expected_addr,
                                        checked_account,
                                        requested_slot,
                                        &fresh_nodes,
                                    )
                                    .unwrap();
                                assert_eq!(actual.root(), target.root.digest());
                                assert_eq!(actual.address(), &expected_addr);
                                assert_eq!(actual.slot(), requested_slot);
                                assert_eq!(actual.storage_root(), fresh.storage_root());
                                assert_eq!(actual.value(), fresh.value());
                                assert_eq!(actual.value(), &word);
                            }
                        }
                        if let (0, Some(held_code)) = (source_slot, &held_code) {
                            let original = original.unwrap();
                            let expected = scope.or_else(|| match destination {
                                None => Some(StateValueError::State(state::Error::AbsentAccount)),
                                Some(f) if f.code != original.code => {
                                    Some(StateValueError::State(state::Error::CodeHashMismatch))
                                }
                                Some(_) => None,
                            });
                            let actual = no_hash(|| {
                                receiver
                                    .root
                                    .reuse_code(&expected_addr, checked_account, held_code)
                            });
                            code_counts[0] += 1;
                            if let Some(actual) = assert_outcome(actual, expected) {
                                code_counts[1] += 1;
                                let fresh_account = target
                                    .root
                                    .verify_account(&expected_addr, &proof(&target.account_wire))
                                    .unwrap();
                                let fresh = target
                                    .root
                                    .verify_code(&fresh_account, original.code)
                                    .unwrap();
                                assert_eq!(actual.root(), fresh.root());
                                assert_eq!(actual.value(), fresh.value());
                                let again = receiver
                                    .root
                                    .reuse_code(&expected_addr, checked_account, held_code)
                                    .unwrap();
                                assert!(std::ptr::eq(*actual.value(), *again.value()));
                            }
                            let supplied: &[u8] = b"";
                            let expected_issue = scope.or_else(|| match destination {
                                None => Some(StateValueError::State(state::Error::AbsentAccount)),
                                Some(f) if f.code != supplied => {
                                    Some(StateValueError::State(state::Error::CodeHashMismatch))
                                }
                                Some(_) => None,
                            });
                            assert_outcome(
                                receiver.root.verify_bound_code(
                                    &expected_addr,
                                    checked_account,
                                    supplied,
                                ),
                                expected_issue,
                            );
                        }
                    }
                }
            }
        }
    }
    assert_eq!(
        storage_counts[0],
        scoped.len() * slots.len() * scoped.len() * 2 * addresses.len() * slots.len()
    );
    assert_eq!(
        code_counts[0],
        fixtures.iter().filter(|f| f.inclusion.is_some()).count()
            * scoped.len()
            * 2
            * addresses.len()
    );
    println!(
        "state reuse rows: storage={} accepted={} code={} accepted={}",
        storage_counts[0], storage_counts[1], code_counts[0], code_counts[1]
    );
    println!(
        "state token payload bytes: account={}/{} storage={}/{} code={}/{}",
        size_of::<Verified<Option<Account>>>(),
        size_of::<VerifiedAccount>(),
        size_of::<Verified<Word>>(),
        size_of::<VerifiedStorage>(),
        size_of::<Verified<Vec<u8>>>(),
        size_of::<VerifiedCode<Vec<u8>>>(),
    );
}

#[test]
fn legacy_error_variants_remain_exhaustive() {
    use litepulse_verify::consensus::Error;

    fn classify(error: Error) -> bool {
        match error {
            Error::DifferentRoot => true,
            Error::State(_) => false,
        }
    }

    assert!(classify(Error::DifferentRoot));
    assert!(!classify(Error::State(state::Error::CodeHashMismatch)));
}
