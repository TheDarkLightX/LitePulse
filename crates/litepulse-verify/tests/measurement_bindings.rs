mod common;

use common::Keccak;
use litepulse_verify::{
    consensus::{self, HeadAuthority, TrustedRoot, Verified},
    hex_prefix::Nibbles,
    ordered, rlp,
    state::{self, Account, Address, Word},
    trie::{self, Digest, Hasher, NodeStore, Walk},
};
use std::{cell::Cell, collections::BTreeMap, rc::Rc};

// Ethereum RLP's one-byte payload limit and its two item tag bases.
const SHORT_RLP: usize = 55;
const STRING: u8 = 0x80;
const LIST: u8 = 0xc0;
const RADIX: usize = 16;
const DIGEST_NIBBLES: usize = 2 * size_of::<Digest>();
const UNKNOWN_DIGEST: Digest = [0xff; size_of::<Digest>()];
const EMPTY_TRIE: &[u8] = &[STRING];
const VALUES: &[&[u8]] = &[&[], &[0], &[7], &[0x5a; 2 * size_of::<Digest>()]];
const CODE: &[&[u8]] = &[&[], &[0], &[0x60, 1]];

// This encoder works directly on byte fields, independently of the crate's RLP
// and hex-prefix codecs. Every fixture payload fits the host's usize.
fn frame(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    if payload.len() <= SHORT_RLP {
        wire.push(tag + u8::try_from(payload.len()).unwrap());
    } else {
        let width = payload.len().to_be_bytes();
        let significant = &width[width.iter().position(|&byte| byte != 0).unwrap()..];
        wire.push(tag + u8::try_from(SHORT_RLP + significant.len()).unwrap());
        wire.extend(significant);
    }
    wire.extend(payload);
    wire
}

fn bytes(content: &[u8]) -> Vec<u8> {
    match content {
        [byte] if *byte < STRING => content.to_vec(),
        _ => frame(STRING, content),
    }
}

fn list(fields: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    frame(LIST, &fields.into_iter().flatten().collect::<Vec<_>>())
}

fn digits(digest: &Digest) -> Vec<u8> {
    digest
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .collect()
}

fn short(path: &[u8], leaf: bool, item: Vec<u8>) -> Vec<u8> {
    let flag = u8::from(leaf) * 2;
    let mut compact = Vec::new();
    let rest = if path.len().is_multiple_of(2) {
        compact.push(flag << 4);
        path
    } else {
        compact.push(((flag + 1) << 4) | path[0]);
        &path[1..]
    };
    compact.extend(rest.chunks_exact(2).map(|pair| (pair[0] << 4) | pair[1]));
    list([bytes(&compact), item])
}

#[derive(Debug)]
struct Node<'a> {
    wire: Vec<u8>,
    kind: Kind<'a>,
}

#[derive(Debug)]
enum Kind<'a> {
    Leaf(Vec<u8>, &'a [u8]),
    Extension(Vec<u8>, Box<Node<'a>>),
    Branch(Vec<(u8, Node<'a>)>, &'a [u8]),
}

impl<'a> Node<'a> {
    fn leaf(path: Vec<u8>, value: &'a [u8]) -> Self {
        Self {
            wire: short(&path, true, bytes(value)),
            kind: Kind::Leaf(path, value),
        }
    }

    fn extension(path: Vec<u8>, child: Self) -> Self {
        Self {
            wire: short(&path, false, child.reference()),
            kind: Kind::Extension(path, Box::new(child)),
        }
    }

    fn branch(arms: Vec<(u8, Self)>, value: &'a [u8]) -> Self {
        let fields = (0..u8::try_from(RADIX).unwrap()).map(|nibble| {
            arms.iter()
                .find(|(arm, _)| *arm == nibble)
                .map_or_else(|| bytes(&[]), |(_, child)| child.reference())
        });
        Self {
            wire: list(fields.chain([bytes(value)])),
            kind: Kind::Branch(arms, value),
        }
    }

    fn reference(&self) -> Vec<u8> {
        if self.is_hashed_child() {
            bytes(&Keccak.hash(&self.wire))
        } else {
            self.wire.clone()
        }
    }

    fn is_hashed_child(&self) -> bool {
        self.wire.len() >= size_of::<Digest>()
    }

    fn prepend(self, nibble: u8) -> Self {
        match self.kind {
            Kind::Leaf(path, value) => Self::leaf([vec![nibble], path].concat(), value),
            Kind::Extension(path, child) => Self::extension([vec![nibble], path].concat(), *child),
            Kind::Branch(_, _) => Self::extension(vec![nibble], self),
        }
    }

    fn hashed_wires<'node>(&'node self, root: bool, out: &mut Vec<&'node [u8]>) {
        if root || self.is_hashed_child() {
            out.push(&self.wire);
        }
        match &self.kind {
            Kind::Leaf(..) => {}
            Kind::Extension(_, child) => child.hashed_wires(false, out),
            Kind::Branch(children, _) => {
                for (_, child) in children {
                    child.hashed_wires(false, out);
                }
            }
        }
    }
}

// Prefix-free keys permit partitioning one digit at a time, then contracting
// every unary path. Source key order plays no part in this construction.
fn reference_tree<'a>(entries: &[(Vec<u8>, &'a [u8])], depth: usize) -> Node<'a> {
    if let [(key, value)] = entries {
        return Node::leaf(key[depth..].to_vec(), value);
    }
    let mut buckets = BTreeMap::<_, Vec<_>>::new();
    for (key, value) in entries {
        buckets
            .entry(key[depth])
            .or_default()
            .push((key.clone(), *value));
    }
    let arms: Vec<_> = buckets
        .into_iter()
        .map(|(digit, child)| (digit, reference_tree(&child, depth + 1)))
        .collect();
    let mut arms = arms;
    if arms.len() == 1 {
        let (digit, child) = arms.pop().unwrap();
        child.prepend(digit)
    } else {
        Node::branch(arms, &[])
    }
}

fn words<T: Copy>(alphabet: &[T], max: usize) -> Vec<Vec<T>> {
    let mut layer = vec![Vec::new()];
    let mut result = layer.clone();
    for _ in 0..max {
        layer = layer
            .iter()
            .flat_map(|prefix| {
                alphabet.iter().map(move |&letter| {
                    let mut next = prefix.clone();
                    next.push(letter);
                    next
                })
            })
            .collect();
        result.extend(layer.iter().cloned());
    }
    result
}

#[test]
fn secure_root_matches_complete_nibble_tree() {
    // Three entries permit a nested branch. These four keys split at the
    // first, second and last nibble of the same fixed-width key domain.
    const ENTRIES_TO_BRANCH_TWICE: usize = 3;
    let zero = Digest::default();
    let mut end = zero;
    end[size_of::<Digest>() - 1] = 1;
    let mut second = zero;
    second[0] = 1;
    let mut first = zero;
    first[0] = 0x10;
    let alphabet: Vec<_> = [zero, end, second, first]
        .into_iter()
        .flat_map(|key| VALUES.iter().map(move |&value| (key, value)))
        .collect();
    let mut seen = 0;
    for entries in words(&alphabet, ENTRIES_TO_BRANCH_TWICE) {
        let indexed: BTreeMap<_, _> = entries.iter().copied().collect();
        let sorted: Vec<_> = indexed.into_iter().collect();
        let expected = if entries != sorted {
            Err(ordered::Error::KeyOrder)
        } else if sorted.is_empty() {
            Ok(Keccak.hash(EMPTY_TRIE))
        } else {
            let digit_keys: Vec<_> = sorted
                .iter()
                .map(|(digest, value)| (digits(digest), *value))
                .collect();
            Ok(Keccak.hash(&reference_tree(&digit_keys, 0).wire))
        };
        assert_eq!(
            ordered::secure_root(&Keccak, &entries),
            expected,
            "{entries:?}"
        );
        seen += 1;
    }
    println!("secure_root={seen}");
}

#[derive(Clone, Copy, Debug)]
enum Admission {
    OwnDigest,
    CorrectLabel,
    WrongLabel,
}

// The recorder checks one hash per admission. Aliasing two leaves exercises
// conflict refusal with exactly the same public call sequence.
struct AdmissionHash {
    alias: bool,
    count: Cell<usize>,
}

impl Hasher for AdmissionHash {
    fn hash(&self, wire: &[u8]) -> Digest {
        self.count.set(self.count.get() + 1);
        Keccak.hash(if self.alias && wire == LEAVES[1] {
            LEAVES[0]
        } else {
            wire
        })
    }
}

const LEAVES: [&[u8]; 3] = [&[0xc2, 0x20, 1], &[0xc2, 0x20, 2], &[0xc2, 0x20, 3]];

#[test]
fn unaddressed_admission_matches_digest_map() {
    // Insert, attempt replacement, then apply a continuation to the same map.
    const STEPS_TO_OBSERVE_CONFLICT: usize = 3;
    let alphabet: Vec<_> = [
        Admission::OwnDigest,
        Admission::CorrectLabel,
        Admission::WrongLabel,
    ]
    .into_iter()
    .flat_map(|mode| (0..LEAVES.len()).map(move |which| (mode, which)))
    .collect();
    let histories = words(&alphabet, STEPS_TO_OBSERVE_CONFLICT);
    let mut seen = 0;
    let mut operations = 0;
    let mut reads = 0;
    for alias in [false, true] {
        let adapter = AdmissionHash {
            alias,
            count: Cell::new(0),
        };
        let digests = LEAVES.map(|wire| adapter.hash(wire));
        let key = Nibbles::from_nibbles(&[]).unwrap();
        for history in &histories {
            let mut store = NodeStore::new(&adapter);
            let mut allowed = BTreeMap::new();
            for &(mode, which) in history {
                let wire = LEAVES[which];
                let digest = digests[which];
                let expected = if matches!(mode, Admission::WrongLabel) {
                    Err(trie::Error::HashMismatch {
                        expected: UNKNOWN_DIGEST,
                    })
                } else if let Some(&old) = allowed.get(&digest) {
                    if old == wire {
                        Ok(digest)
                    } else {
                        Err(trie::Error::ConflictingNode { hash: digest })
                    }
                } else {
                    allowed.insert(digest, wire);
                    Ok(digest)
                };
                adapter.count.set(0);
                let actual = match mode {
                    Admission::OwnDigest => store.admit_unaddressed(wire),
                    Admission::CorrectLabel => store.admit(digest, wire).map(|()| digest),
                    Admission::WrongLabel => {
                        store.admit(UNKNOWN_DIGEST, wire).map(|()| UNKNOWN_DIGEST)
                    }
                };
                assert_eq!(actual, expected, "{alias} {history:?} {mode:?} {which}");
                assert_eq!(adapter.count.get(), 1);
                operations += 1;
                for digest in digests.into_iter().chain([UNKNOWN_DIGEST]) {
                    let expected = allowed.get(&digest).map_or(
                        Walk::Missing {
                            path: key,
                            hash: digest,
                        },
                        |wire| Walk::Found(&wire[2..]),
                    );
                    assert_eq!(
                        store.walk(digest, key),
                        Ok(expected),
                        "{alias} {history:?} {mode:?} {which}"
                    );
                    reads += 1;
                }
            }
            seen += 1;
        }
    }
    println!(
        "admission_histories={seen} admission_operations={operations} admission_walks={reads}"
    );
}

type Visit = (usize, Option<Digest>, bool);

fn model_walk<'a, 'k>(
    mut node: &'a Node<'a>,
    key: &'k [u8],
    held: &[&[u8]],
    visits: &mut Vec<Visit>,
) -> Walk<'a, 'k> {
    let mut suffix = key;
    let mut hashed = true;
    loop {
        let depth = key.len() - suffix.len();
        let digest = hashed.then(|| Keccak.hash(&node.wire));
        if let Some(hash) = digest
            && !held.contains(&node.wire.as_slice())
        {
            return Walk::Missing {
                path: Nibbles::from_nibbles(&key[..depth]).unwrap(),
                hash,
            };
        }
        visits.push((depth, digest, matches!(node.kind, Kind::Leaf(..))));
        match &node.kind {
            Kind::Leaf(path, value) => {
                return if path == suffix {
                    Walk::Found(value)
                } else {
                    Walk::Absent
                };
            }
            Kind::Extension(path, child) => {
                let Some(tail) = suffix.strip_prefix(path.as_slice()) else {
                    return Walk::Absent;
                };
                suffix = tail;
                node = child;
            }
            Kind::Branch(children, value) => match suffix.split_first() {
                Some((&digit, tail)) => {
                    let Some((_, child)) = children.iter().find(|(arm, _)| *arm == digit) else {
                        return Walk::Absent;
                    };
                    suffix = tail;
                    node = child;
                }
                None => {
                    return if value.is_empty() {
                        Walk::Absent
                    } else {
                        Walk::Found(value)
                    };
                }
            },
        }
        hashed = node.is_hashed_child();
    }
}

fn assert_observed<'a>(
    store: &NodeStore<'a, '_, Keccak>,
    root: Digest,
    key: &[u8],
    expected: Result<Walk<'a, '_>, trie::Error>,
    visits: &[Visit],
) {
    let key = Nibbles::from_nibbles(key).unwrap();
    let mut observed = Vec::new();
    let actual = store.walk_observed(root, key, |depth, digest, leaf| {
        observed.push((depth, digest, leaf))
    });
    assert_eq!(actual, expected, "{root:?} {key:?}");
    assert_eq!(store.walk(root, key), expected, "{root:?} {key:?}");
    assert_eq!(observed, visits, "{root:?} {key:?}");
}

#[test]
fn observed_walk_preserves_lookup_and_reports_decoded_steps() {
    // Having an extension, a branch and a one-digit suffix requires three
    // key digits. The alphabet distinguishes every child and prefix in the tree.
    const QUERY_DEPTH: usize = 3;
    let keys = words(&[0, 1, 2, 3, 4], QUERY_DEPTH);
    let mut regular = 0;
    for extension in [false, true] {
        for branch_value in [&[][..], &[7][..]] {
            for leaf_path in [vec![], vec![4]] {
                // The short list, one-byte compact path, and string each add
                // one byte over the value payload at the inline cutoff.
                const LEAF_FRAMING: usize = 3;
                for wire_length in [size_of::<Digest>() - 1, size_of::<Digest>()] {
                    let payload = vec![8; wire_length - LEAF_FRAMING];
                    let long = Node::leaf(leaf_path.clone(), &payload);
                    assert_eq!(long.wire.len(), wire_length);
                    let inline = Node::leaf(vec![], &[5]);
                    let mut root = Node::branch(vec![(1, long), (2, inline)], branch_value);
                    if extension {
                        root = Node::extension(vec![3], root);
                    }
                    let digest = Keccak.hash(&root.wire);
                    let mut hashed = Vec::new();
                    root.hashed_wires(true, &mut hashed);
                    for subset in 0..(1 << hashed.len()) {
                        let held: Vec<_> = hashed
                            .iter()
                            .enumerate()
                            .filter_map(|(index, &wire)| {
                                (subset & (1 << index) != 0).then_some(wire)
                            })
                            .collect();
                        let mut store = NodeStore::new(&Keccak);
                        for wire in &held {
                            store.admit_unaddressed(wire).unwrap();
                        }
                        for key in &keys {
                            let mut trace = Vec::new();
                            let expected = model_walk(&root, key, &held, &mut trace);
                            assert_observed(&store, digest, key, Ok(expected), &trace);
                            regular += 1;
                        }
                    }
                }
            }
        }
    }

    let mut empty = 0;
    for held in [false, true] {
        let mut store = NodeStore::new(&Keccak);
        if held {
            store.admit_unaddressed(EMPTY_TRIE).unwrap();
        }
        for key in &keys {
            assert_observed(&store, Keccak.hash(EMPTY_TRIE), key, Ok(Walk::Absent), &[]);
            empty += 1;
        }
    }

    let mut boundaries = 0;
    let malformed_leaf = short(&[], true, list([]));
    let bad_inline = short(&[3], false, list([]));
    let missing = short(&[3], false, bytes(&UNKNOWN_DIGEST));
    let short_digest = Keccak.hash(LEAVES[0]);
    let misaddressed_short = short(&[3], false, bytes(&short_digest));
    for (wire, key, extra, expected, parent_visit) in [
        (
            &[0xc1][..],
            &[][..],
            None,
            Err(trie::Error::Rlp(rlp::Error::Truncated)),
            false,
        ),
        (&[0xc0][..], &[][..], None, Err(trie::Error::Arity), false),
        (
            &malformed_leaf,
            &[][..],
            None,
            Err(trie::Error::ExpectedBytes),
            false,
        ),
        (&bad_inline, &[3][..], None, Err(trie::Error::Arity), true),
        (
            &missing,
            &[3][..],
            None,
            Ok(Walk::Missing {
                path: Nibbles::from_nibbles(&[3]).unwrap(),
                hash: UNKNOWN_DIGEST,
            }),
            true,
        ),
        (
            &misaddressed_short,
            &[3][..],
            Some(LEAVES[0]),
            Err(trie::Error::InvalidReference),
            true,
        ),
    ] {
        let digest = Keccak.hash(wire);
        let mut store = NodeStore::new(&Keccak);
        store.admit_unaddressed(wire).unwrap();
        if let Some(extra) = extra {
            store.admit_unaddressed(extra).unwrap();
        }
        let trace: Vec<_> = parent_visit
            .then_some((0, Some(digest), false))
            .into_iter()
            .collect();
        assert_observed(&store, digest, key, expected, &trace);
        boundaries += 1;
    }
    println!("observed_walks={regular} empty_walks={empty} walk_boundaries={boundaries}");
}

struct CodeAdapter(bool);

impl Hasher for CodeAdapter {
    fn hash(&self, code: &[u8]) -> Digest {
        Keccak.hash(if self.0 && code == CODE[1] {
            CODE[0]
        } else {
            code
        })
    }
}

#[test]
fn code_check_compares_digest_and_retains_borrow() {
    let commitments: Vec<_> = CODE.iter().map(|code| Keccak.hash(code)).collect();
    let mut cases = 0;
    for alias in [false, true] {
        let mut commitments = commitments.clone();
        if alias {
            commitments[1] = commitments[0];
        }
        for expected in commitments.iter().copied().chain([UNKNOWN_DIGEST]) {
            for (index, &wire) in CODE.iter().enumerate() {
                let expected_result = if commitments[index] == expected {
                    Ok(wire)
                } else {
                    Err(state::Error::CodeHashMismatch)
                };
                let actual = state::check_code(&CodeAdapter(alias), expected, wire);
                assert_eq!(actual, expected_result, "{alias} {expected:?} {wire:?}");
                if let Ok(accepted) = actual {
                    assert!(std::ptr::eq(accepted, wire));
                }
                cases += 1;
            }
        }
    }
    println!("code_checks={cases}");
}

#[derive(Clone)]
struct CountingKeccak(Rc<Cell<usize>>);

impl Hasher for CountingKeccak {
    fn hash(&self, wire: &[u8]) -> Digest {
        self.0.set(self.0.get() + 1);
        Keccak.hash(wire)
    }
}

#[derive(Debug)]
struct Entry<Key, Value> {
    key: Key,
    wire: Vec<u8>,
    value: Result<Value, state::Error>,
}

#[derive(Debug)]
struct Table<Key, Value>(Option<Entry<Key, Value>>);

impl<Key: Copy + Eq + AsRef<[u8]>, Value: Copy> Table<Key, Value> {
    fn with_entry(key: Key, wire_value: &[u8], value: Result<Value, state::Error>) -> Self {
        let path = digits(&Keccak.hash(key.as_ref()));
        assert_eq!(path.len(), DIGEST_NIBBLES);
        Self(Some(Entry {
            key,
            wire: Node::leaf(path, wire_value).wire,
            value,
        }))
    }

    fn root_wire(&self) -> &[u8] {
        self.0
            .as_ref()
            .map_or(EMPTY_TRIE, |entry| entry.wire.as_slice())
    }

    fn root(&self) -> Digest {
        Keccak.hash(self.root_wire())
    }

    fn expected(&self, key: &Key, proof: Option<&[u8]>) -> Result<Option<Value>, state::Error> {
        match proof {
            None if self.0.is_some() => Err(state::Error::Trie(trie::Error::MissingProofNode {
                hash: self.root(),
            })),
            Some(wire) if wire != self.root_wire() => {
                Err(state::Error::Trie(trie::Error::HashMismatch {
                    expected: self.root(),
                }))
            }
            _ => self
                .0
                .as_ref()
                .filter(|entry| entry.key == *key)
                .map(|entry| entry.value)
                .transpose(),
        }
    }
}

fn header_wire(root: &Digest, alias: bool) -> Vec<u8> {
    // Two legal pre-London headers have the same state commitment and a
    // different parent field. The fork selection fields are zero.
    let zero = Digest::default();
    let author = Address::default();
    let parent = [u8::from(alias); size_of::<Digest>()];
    let bloom = [0; 2048 / u8::BITS as usize];
    let nonce = [0; size_of::<u64>()];
    let fields: &[&[u8]] = &[
        &parent,
        &zero,
        &author,
        root,
        &zero,
        &zero,
        &bloom,
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
        &zero,
        &nonce,
    ];
    list(fields.iter().map(|field| bytes(field)))
}

fn state_proof<T>(proof: Option<T>) -> Vec<T> {
    proof.into_iter().collect()
}

fn rooted_value<T>(value: Verified<T>) -> (Digest, T) {
    (value.root(), value.into_value())
}

#[test]
fn rooted_wrappers_require_the_account_state_digest() {
    let addresses = [Address::default(), [1; size_of::<Address>()]];
    let slots = [Word::default(), [1; size_of::<Word>()]];
    let mut positive = Word::default();
    *positive.last_mut().unwrap() = 7;
    let storage = [
        Table(None),
        Table::with_entry(slots[0], &[7], Ok(positive)),
        Table::with_entry(slots[0], &[0], Err(state::Error::IntegerLeadingZero)),
    ];
    let mut states = vec![Table(None)];
    for address in addresses {
        for (table, code) in storage.iter().zip(CODE) {
            let storage_root = table.root();
            let code_hash = Keccak.hash(code);
            let nonce = 1;
            let balance = positive;
            let account = Account {
                nonce,
                balance,
                storage_root,
                code_hash,
            };
            let account_wire = list([
                bytes(&[1]),
                bytes(&[7]),
                bytes(&storage_root),
                bytes(&code_hash),
            ]);
            states.push(Table::with_entry(address, &account_wire, Ok(account)));
        }
    }
    states.push(Table::with_entry(
        addresses[0],
        &[0xc0],
        Err(state::Error::FieldCount),
    ));
    let account_proofs: Vec<_> = [None]
        .into_iter()
        .chain(states.iter().map(|table| Some(table.root_wire())))
        .collect();
    let slot_proofs: Vec<_> = [None]
        .into_iter()
        .chain(storage.iter().map(|table| Some(table.root_wire())))
        .collect();

    let calls = Rc::new(Cell::new(0));
    let mut authority = HeadAuthority::take(CountingKeccak(Rc::clone(&calls))).unwrap();
    let mut roots = Vec::new();
    for table in &states {
        for alias in [false, true] {
            let wire = header_wire(&table.root(), alias);
            let head = authority.authenticate(Keccak.hash(&wire));
            let root = TrustedRoot::from_header(&head, &wire).unwrap();
            assert_eq!(root.digest(), table.root());
            roots.push((root, table));
        }
    }
    let mut accounts = 0;
    let mut tokens = 0;
    let mut slots_checked = 0;
    let mut code_checked = 0;
    for (issuer, table) in &roots {
        for address in &addresses {
            for &proof in &account_proofs {
                let digest = issuer.digest();
                let account = table
                    .expected(address, proof)
                    .map_err(consensus::Error::State);
                let token = issuer.verify_account(address, &state_proof(proof));
                let debug_row = (digest, address, proof);
                assert_eq!(
                    token
                        .as_ref()
                        .map(|checked| (checked.root(), *checked.value())),
                    account.as_ref().map(|&value| (digest, value)),
                    "{debug_row:?}"
                );
                accounts += 1;
                let (Ok(token), Ok(account)) = (token, account) else {
                    continue;
                };
                tokens += 1;
                for (receiver, _) in &roots {
                    let target = receiver.digest();
                    let same = target == digest;
                    for slot in &slots {
                        for &proof in &slot_proofs {
                            let expected = match (same, account) {
                                (false, _) => Err(consensus::Error::DifferentRoot),
                                (true, None) => Ok(Word::default()),
                                (true, Some(account)) => storage
                                    .iter()
                                    .find(|table| table.root() == account.storage_root)
                                    .unwrap()
                                    .expected(slot, proof)
                                    .map(|value| value.unwrap_or_default())
                                    .map_err(consensus::Error::State),
                            };
                            calls.set(0);
                            let actual = receiver.verify_storage(&token, slot, &state_proof(proof));
                            assert_eq!(
                                actual.map(rooted_value),
                                expected.map(|word| (target, word)),
                                "{debug_row:?} {target:?} {slot:?} {proof:?}"
                            );
                            if !same || account.is_none() {
                                assert_eq!(calls.get(), 0);
                            }
                            slots_checked += 1;
                        }
                    }
                    for &code in CODE {
                        let expected = match (same, account) {
                            (false, _) => Err(consensus::Error::DifferentRoot),
                            (true, None) => {
                                Err(consensus::Error::State(state::Error::AbsentAccount))
                            }
                            (true, Some(account)) if Keccak.hash(code) == account.code_hash => {
                                Ok(code)
                            }
                            (true, Some(_)) => {
                                Err(consensus::Error::State(state::Error::CodeHashMismatch))
                            }
                        };
                        calls.set(0);
                        let actual = receiver.verify_code(&token, code).map(rooted_value);
                        assert_eq!(
                            actual,
                            expected.map(|wire| (target, wire)),
                            "{debug_row:?} {target:?} {code:?}"
                        );
                        if let Ok((_, accepted)) = actual {
                            assert!(std::ptr::eq(accepted, code));
                        }
                        if !same || account.is_none() {
                            assert_eq!(calls.get(), 0);
                        }
                        code_checked += 1;
                    }
                }
            }
        }
    }
    println!(
        "rooted_accounts={accounts} rooted_tokens={tokens} rooted_slots={slots_checked} rooted_code={code_checked}"
    );
}
