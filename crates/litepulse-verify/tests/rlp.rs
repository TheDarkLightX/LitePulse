use litepulse_verify::rlp::{Error, Item, decode, encode_bytes, encode_list};

fn reencode(item: Item<'_>) -> Vec<u8> {
    if let Some(bytes) = item.bytes() {
        return encode_bytes(bytes).expect("encoded string");
    }
    let children: Vec<_> = item.items().expect("list").map(reencode).collect();
    let views: Vec<_> = children
        .iter()
        .map(|child| decode(child).expect("child"))
        .collect();
    encode_list(&views).expect("encoded list")
}

#[test]
fn exhaustive_zero_one_and_two_byte_encodings() {
    assert_eq!(decode(&[]), Err(Error::Truncated));
    for a in u8::MIN..=u8::MAX {
        let single = [a];
        let is_single_item = matches!(a, 0x00..=0x80 | 0xc0);
        let got = decode(&single);
        assert_eq!(got.is_ok(), is_single_item, "{single:02x?}");
        if let Ok(item) = got {
            assert_eq!(reencode(item), single);
        }
        for b in u8::MIN..=u8::MAX {
            let double = [a, b];
            let expected = match a {
                0x81 => b >= 0x80,
                0xc1 => matches!(b, 0x00..=0x80 | 0xc0),
                _ => false,
            };
            let got = decode(&double);
            assert_eq!(got.is_ok(), expected, "{double:02x?}");
            if let Ok(item) = got {
                assert_eq!(reencode(item), double);
            }
        }
    }
}

#[test]
fn length_and_canonicality_boundaries() {
    // 55/56 separate short and long; 255/256 cross two length-of-length values.
    for len in [0, 1, 55, 56, 255, 256] {
        let bytes = vec![0xa5; len];
        let encoded = encode_bytes(&bytes).expect("encode");
        let item = decode(&encoded).expect("decode");
        let payload = item.bytes().expect("bytes");
        assert_eq!(payload, bytes);
        assert_eq!(item.encoded().as_ptr(), encoded.as_ptr());
        if len > 1 {
            assert_eq!(decode(&encoded[..encoded.len() - 1]), Err(Error::Truncated));
        }
        let atom = decode(&[0x01]).expect("literal");
        let list = encode_list(&vec![atom; len]).expect("encode list");
        assert_eq!(
            decode(&list)
                .expect("decode list")
                .items()
                .expect("children")
                .count(),
            len
        );
    }
    assert_eq!(decode(&[0xb8, 0x01, 0x80]), Err(Error::NonCanonical));
    assert_eq!(decode(&[0xb9, 0x00, 0x38]), Err(Error::NonCanonical));
    assert_eq!(decode(&[0xf8, 0x00]), Err(Error::NonCanonical));
    assert_eq!(decode(&[0xc2, 0x81, 0x01]), Err(Error::NonCanonical));
    assert_eq!(decode(&[0xc1, 0x81, 0x80]), Err(Error::TrailingBytes));
    assert_eq!(decode(&[0xc2, 0xc1, 0x81]), Err(Error::Truncated));
}

#[test]
fn deep_nesting_with_siblings_uses_no_recursion() {
    // The exponent makes depth far larger than the width of a length field.
    const DEPTH: usize = 1 << 12;
    // Build prefixes from the inside out while retaining only one copy of the bytes.
    let mut headers = Vec::new();
    let mut size = 1_usize;
    for _ in 0..DEPTH {
        let content_len = size + 1; // Each list has the previous item plus a literal sibling.
        let digits = content_len.to_be_bytes();
        let first = digits
            .iter()
            .position(|&b| b != 0)
            .expect("length is positive");
        let header = if content_len <= 55 {
            vec![0xc0 + content_len as u8]
        } else {
            let mut buf = vec![0xf7 + (digits.len() - first) as u8];
            buf.extend_from_slice(&digits[first..]);
            buf
        };
        size = content_len + header.len();
        headers.push(header);
    }
    let mut encoded: Vec<_> = headers.into_iter().rev().flatten().collect();
    encoded.resize(size, 0x01);
    let mut item = decode(&encoded).expect("deep list");
    for _ in 0..DEPTH {
        let mut items = item.items().expect("list");
        item = items.next().expect("nested item");
        assert_eq!(
            items.next().expect("literal sibling").bytes(),
            Some(&[1][..])
        );
        assert_eq!(items.next(), None);
    }
    assert_eq!(item.bytes(), Some(&[1][..]));
}
