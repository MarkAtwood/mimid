//! `mfe_ulid` makes the keys the store makes (`Store::new_key`, the ulid
//! crate): the same time and randomness give the same 26 characters.

use mimid_frontend_ctest::{hex, tool};

#[test]
fn c_keys_are_the_ulid_crates() {
    let cases: [(u64, [u8; 10]); 4] = [
        (0, [0; 10]),
        ((1 << 48) - 1, [0xff; 10]),
        (1_733_300_000_000, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
        (0x0123_4567_89ab, [0xa5; 10]),
    ];
    for (ms, random) in cases {
        let mut bits = u128::from(ms) << 80;
        for (i, b) in random.iter().enumerate() {
            bits |= u128::from(*b) << (8 * (9 - i));
        }
        let expected = ulid::Ulid(bits).to_string();
        let c = tool(&["ulid", &ms.to_string(), &hex(&random)], &[]);
        assert_eq!(c, format!("{expected}\n"), "{ms} {random:?}");
    }
}
