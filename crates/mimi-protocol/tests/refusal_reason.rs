//! The refusal reason entry of `update_response_extensions` (bead
//! mimid-1wgh.55.6; decision mimid-1wgh.354, INVENTED, NOT FROM SPEC),
//! against the hand-encoded fixture
//! `fixtures/extensions190/update_room_response_refusal_reason.hex` (see
//! its PROVENANCE): decode, compare, re-encode byte for byte; then the
//! protocol-07 twin, and hostile entries.

#![forbid(unsafe_code)]

use mimi_mls::wire::AppDataDictionary;
use mimi_protocol::{
    MAX_REFUSAL_REASON_LEN, REFUSAL_REASON, RefusalReason, UpdateResult, UpdateRoomResponse,
    Utf8String, WireProfile,
};

/// Bytes from a `.hex` fixture: hex pairs, whitespace, and `;` comments to
/// the end of the line.
fn hex(text: &str) -> Vec<u8> {
    let digits: String = text
        .lines()
        .map(|line| line.split(';').next().unwrap_or(""))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    assert_eq!(digits.len() % 2, 0, "odd number of hex digits");
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).expect("hex digit"))
        .collect()
}

const FIXTURE: &str =
    include_str!("fixtures/extensions190/update_room_response_refusal_reason.hex");
const URI: &str = "tag:reviewcommit.com,2026:mimid:reason:wrong-group";
/// responseCode and errorDescription: the first 34 bytes of the fixture.
const HEAD_LEN: usize = 1 + 1 + 32;

#[test]
fn refusal_reason_fixture() {
    let wire = hex(FIXTURE);
    let (response, extensions) =
        UpdateRoomResponse::decode(WireProfile::Extensions190, &wire).unwrap();
    assert_eq!(
        response,
        UpdateRoomResponse {
            error_description: Utf8String::new("group_id is not the room's group").unwrap(),
            result: UpdateResult::NotAllowed,
        }
    );
    assert_eq!(extensions.dropped(), None);
    let ids: Vec<u16> = extensions
        .dictionary()
        .entries()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(ids, [0xf024]);
    assert_eq!(REFUSAL_REASON, 0xf024);
    let reason = RefusalReason::from_dictionary(extensions.dictionary())
        .unwrap()
        .unwrap();
    assert_eq!(reason.as_str(), URI);

    // Re-encoded from the decoded values, and from a reason built anew.
    assert_eq!(
        response
            .encode(WireProfile::Extensions190, extensions.dictionary())
            .unwrap(),
        wire
    );
    let built = RefusalReason::new(URI).unwrap();
    assert_eq!(built, reason);
    assert_eq!(
        response
            .encode(WireProfile::Extensions190, &built.to_dictionary().unwrap())
            .unwrap(),
        wire
    );

    // protocol-07: the same response without the field, which is the
    // fixture's head and nothing more (notAllowed has no arm).
    let draft07 = response
        .encode(WireProfile::Draft07, &AppDataDictionary::default())
        .unwrap();
    assert_eq!(draft07, wire[..HEAD_LEN]);
    assert!(
        response
            .encode(WireProfile::Draft07, &built.to_dictionary().unwrap())
            .is_err()
    );
}

#[test]
fn a_dictionary_without_the_entry_has_no_reason() {
    assert!(RefusalReason::from_dictionary(&AppDataDictionary::default()).is_none());
    let other = AppDataDictionary::new(&[(0xf023, b"\x01x"), (0xf025, b"\x01x")]).unwrap();
    assert!(RefusalReason::from_dictionary(&other).is_none());
}

#[test]
fn building_a_reason_is_strict() {
    let prefix = "tag:a,2026:";
    let at_cap = format!(
        "{prefix}{}",
        "x".repeat(MAX_REFUSAL_REASON_LEN - prefix.len())
    );
    assert_eq!(RefusalReason::new(&at_cap).unwrap().as_str(), at_cap);
    let past_cap = format!("{at_cap}x");
    for bad in [
        "",
        past_cap.as_str(),
        "no scheme",
        "tag:a b",
        "tag:a\u{0}b",
        "tag:a\u{202e}b",
        "tag:a\u{200b}b",
        "tag:caf\u{e9}",
    ] {
        assert!(RefusalReason::new(bad).is_err(), "{bad:?}");
    }
}

/// The REFUSAL_REASON entry with `data` as its data.
fn entry(data: &[u8]) -> AppDataDictionary {
    AppDataDictionary::new(&[(REFUSAL_REASON, data)]).unwrap()
}

#[test]
fn a_malformed_entry_is_an_error_not_a_reason() {
    let at_cap = format!("tag:a,2026:{}", "x".repeat(MAX_REFUSAL_REASON_LEN - 11));
    let mut good = vec![0x40, 0xff]; // uri<V>, length 255 (two-byte varint)
    good.extend(at_cap.as_bytes());
    assert_eq!(
        RefusalReason::from_dictionary(&entry(&good))
            .unwrap()
            .unwrap()
            .as_str(),
        at_cap
    );

    let mut past_cap = vec![0x41, 0x00]; // length 256
    past_cap.extend(format!("{at_cap}x").as_bytes());
    let cases: [(&str, Vec<u8>); 9] = [
        ("empty data", vec![]),
        ("empty URI", vec![0x00]),
        ("past the cap", past_cap),
        ("trailing byte", [&[0x05][..], b"tag:a", &[0x00]].concat()),
        ("length past the end", [&[0x06][..], b"tag:a"].concat()),
        ("non-minimal length", [&[0x40, 0x05][..], b"tag:a"].concat()),
        ("invalid UTF-8", [&[0x05][..], b"tag:\xff"].concat()),
        ("NUL", [&[0x05][..], b"tag:\x00"].concat()),
        (
            "bidi override",
            [&[0x07][..], "tag:\u{202e}".as_bytes()].concat(),
        ),
    ];
    for (name, data) in cases {
        assert!(
            RefusalReason::from_dictionary(&entry(&data))
                .unwrap()
                .is_err(),
            "{name}"
        );
    }
}
