use litepulse_verify::hex_prefix::{Error, Nibbles, decode, encode};

#[test]
fn all_compact_strings_through_two_bytes() {
    assert_eq!(decode(&[]), Err(Error::Empty));
    for a in u8::MIN..=u8::MAX {
        // Accepted tags are the two odd cases and the two zero-padded even cases.
        let accepted = matches!(a, 0x00 | 0x10..=0x1f | 0x20 | 0x30..=0x3f);
        let certificate = |bytes: &[u8]| {
            let result = decode(bytes);
            assert_eq!(result.is_ok(), accepted, "{bytes:02x?}");
            if let Ok(item) = result {
                assert_eq!(item.leaf, (0x20..=0x3f).contains(&a));
                assert_eq!(encode(item.path, item.leaf).expect("encode"), bytes);
            }
        };
        certificate(&[a]);
        for b in u8::MIN..=u8::MAX {
            certificate(&[a, b]);
        }
    }
}

#[test]
fn nibble_views_cross_byte_boundaries() {
    let packed = Nibbles::from_bytes(&[0x01, 0x23, 0x45]).expect("packed key");
    let expanded = Nibbles::from_nibbles(&[0, 1, 2, 3, 4, 5]).expect("nibbles");
    assert_eq!(packed, expanded);
    let first_three = packed.prefix(3).expect("prefix");
    let rest = packed.strip_prefix(first_three).expect("matching prefix");
    assert_eq!(rest.iter().collect::<Vec<_>>(), [3, 4, 5]);
    assert_eq!(encode(rest, true), Ok(vec![0x33, 0x45]));
    assert_eq!(encode(expanded, false), Ok(vec![0, 0x01, 0x23, 0x45]));
    assert_eq!(Nibbles::from_nibbles(&[16]), Err(Error::InvalidNibble));
    assert_eq!(packed.get(packed.len()), None);
    assert_eq!(packed.advance(packed.len()).expect("empty suffix").len(), 0);
}
