use litepulse_verify::{
    rlp,
    state::{self, Account, Error, Word},
    trie::{self, Digest, Hasher},
};

struct TestHash;
impl Hasher for TestHash {
    fn hash(&self, bytes: &[u8]) -> Digest {
        let mut digest = Digest::default();
        // A test adapter makes empty code and empty trie preimages distinct.
        for (slot, byte) in digest.iter_mut().zip(bytes.iter().copied()) {
            *slot = byte;
        }
        digest
    }
}

fn account_fields(fields: &[&[u8]]) -> Vec<u8> {
    let encoded: Vec<_> = fields
        .iter()
        .map(|field| rlp::encode_bytes(field).expect("field"))
        .collect();
    let items: Vec<_> = encoded
        .iter()
        .map(|field| rlp::decode(field).expect("valid field"))
        .collect();
    rlp::encode_list(&items).expect("account list")
}

#[test]
fn full_and_slim_forms_and_integer_boundaries() {
    let storage_root = TestHash.hash(trie::EMPTY_TRIE);
    let code_hash = TestHash.hash(&[]);
    let wanted = Account {
        nonce: 0,
        balance: Word::default(),
        storage_root,
        code_hash,
    };
    let full = account_fields(&[&[], &[], &storage_root, &code_hash]);
    let slim = account_fields(&[&[], &[], &[], &[]]);
    assert_eq!(state::decode_account(&full), Ok(wanted));
    assert_eq!(state::decode_slim_account(&TestHash, &slim), Ok(wanted));
    assert_eq!(state::decode_account(&slim), Err(Error::DigestWidth));
    assert_eq!(state::decode_slim_account(&TestHash, &full), Ok(wanted));
    let partial_slim = account_fields(&[&[], &[], &storage_root, &[]]);
    assert_eq!(
        state::decode_slim_account(&TestHash, &partial_slim),
        Ok(wanted)
    );
    let nonce = u64::MAX.to_be_bytes();
    let balance = [0xff; state::WORD_BYTES];
    let full = account_fields(&[&nonce, &balance, &storage_root, &code_hash]);
    assert_eq!(
        state::decode_account(&full),
        Ok(Account {
            nonce: u64::MAX,
            balance,
            ..wanted
        })
    );
    assert_eq!(
        state::decode_account(&account_fields(&[&[0], &[], &storage_root, &code_hash])),
        Err(Error::IntegerLeadingZero)
    );
    let wide_nonce = [1; size_of::<u64>() + 1];
    assert_eq!(
        state::decode_account(&account_fields(&[
            &wide_nonce,
            &[],
            &storage_root,
            &code_hash
        ])),
        Err(Error::IntegerWidth)
    );
    assert_eq!(
        state::decode_slim_account(&TestHash, &account_fields(&[&[], &[], &[1], &[]])),
        Err(Error::DigestWidth)
    );
    assert_eq!(
        state::decode_account(&account_fields(&[&[], &[], &storage_root, &code_hash, &[]])),
        Err(Error::FieldCount)
    );
    assert_eq!(state::decode_storage(&[0x80]), Ok(Word::default()));
    assert_eq!(
        state::decode_storage(&[0x00]),
        Err(Error::IntegerLeadingZero)
    );
    assert_eq!(state::decode_storage(&[0xc0]), Err(Error::ExpectedBytes));
    let wide = rlp::encode_bytes(&[1; state::WORD_BYTES + 1]).expect("string");
    assert_eq!(state::decode_storage(&wide), Err(Error::IntegerWidth));
}

#[test]
fn upstream_storage_key_formats() {
    let empty = Word::default();
    assert_eq!(state::parse_storage_key("0x0"), Ok(empty));
    let mut one = empty;
    *one.last_mut().expect("word") = 1;
    assert_eq!(state::parse_storage_key("0x1"), Ok(one));
    assert_eq!(state::parse_storage_key("0x01"), Ok(one));
    let mut ff = empty;
    *ff.last_mut().expect("word") = 255;
    assert_eq!(state::parse_storage_key(&format!("0x{:064x}", 255)), Ok(ff));
    assert_eq!(state::parse_storage_key("0XfF"), Ok(ff));
    // Use a one-digit excess over the protocol's storage key width.
    let overlong = format!("0x{}", "0".repeat(state::WORD_BYTES * 2 + 1));
    assert_eq!(state::parse_storage_key(&overlong), Err(Error::SlotWidth));
    // The upstream test's overlong key has 70 NUL bytes after its prefix.
    const UPSTREAM_OVERLONG_DIGITS: usize = 70;
    let exact_upstream = format!("0x{}", "\0".repeat(UPSTREAM_OVERLONG_DIGITS));
    assert_eq!(
        state::parse_storage_key(&exact_upstream),
        Err(Error::SlotWidth)
    );
    assert_eq!(state::parse_storage_key("0xg"), Err(Error::SlotDigit));
}
