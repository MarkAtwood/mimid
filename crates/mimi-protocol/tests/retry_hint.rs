//! The retry hint entry of `client_key_material_extensions` (bead
//! mimid-1wgh.55.7; decision mimid-1wgh.356, INVENTED, NOT FROM SPEC),
//! against the hand-encoded fixtures
//! `fixtures/extensions190/key_material_response_retry_hint.hex` and its
//! protocol-07 twin (see their PROVENANCE): decode, compare, re-encode
//! byte for byte; then hostile entries (zero, past the cap, malformed).

#![forbid(unsafe_code)]

use mimi_mls::wire::AppDataDictionary;
use mimi_protocol::tls_codec::Serialize;
use mimi_protocol::{
    ClientKeyMaterial, Error, IdentifierUri, KeyMaterialResponse, KeyMaterialUserCode,
    MAX_RETRY_AFTER, Protocol, RETRY_HINT, ReceivedExtensions, RetryHint, WireProfile,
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

const FIXTURE: &str = include_str!("fixtures/extensions190/key_material_response_retry_hint.hex");
const DRAFT07: &str =
    include_str!("fixtures/extensions190/key_material_response_retry_hint_draft07.hex");

fn uri(text: &str) -> IdentifierUri {
    IdentifierUri::new(text).expect("valid URI")
}

fn response() -> KeyMaterialResponse {
    KeyMaterialResponse {
        protocol: Protocol::Mls10,
        user_status: KeyMaterialUserCode::NoCompatibleMaterial,
        user_uri: uri("mimi://c.example/u/cathy"),
        clients: vec![
            ClientKeyMaterial::KeyMaterialExhausted {
                client_uri: uri("mimi://c.example/u/cathy/1"),
            },
            ClientKeyMaterial::KeyMaterialExhausted {
                client_uri: uri("mimi://c.example/u/cathy/2"),
            },
        ],
    }
}

#[test]
fn retry_hint_fixture() {
    let wire = hex(FIXTURE);
    let draft07 = hex(DRAFT07);

    // Decode and compare.
    let (decoded, extensions) =
        KeyMaterialResponse::decode(WireProfile::Extensions190, &wire).unwrap();
    assert_eq!(decoded, response());
    assert_eq!(RETRY_HINT, 0xf026);
    let hints: Vec<u32> = extensions
        .iter()
        .map(|e| {
            assert_eq!(e.dropped(), None);
            let ids: Vec<u16> = e.dictionary().entries().map(|(id, _)| id).collect();
            assert_eq!(ids, [RETRY_HINT]);
            RetryHint::from_dictionary(e.dictionary())
                .unwrap()
                .unwrap()
                .retry_after()
        })
        .collect();
    assert_eq!(hints, [60, 3600]);

    // Re-encode from the decoded dictionaries, and from hints built anew.
    let dictionaries: Vec<AppDataDictionary> =
        extensions.iter().map(|e| e.dictionary().clone()).collect();
    assert_eq!(
        decoded
            .encode(WireProfile::Extensions190, &dictionaries)
            .unwrap(),
        wire
    );
    let built = [
        RetryHint::new(60).unwrap().to_dictionary().unwrap(),
        RetryHint::new(3600).unwrap().to_dictionary().unwrap(),
    ];
    assert_eq!(
        decoded.encode(WireProfile::Extensions190, &built).unwrap(),
        wire
    );

    // A draft07 peer: the protocol-07 bytes exactly, and no room for the
    // hint.
    assert_eq!(decoded.encode(WireProfile::Draft07, &[]).unwrap(), draft07);
    assert_eq!(decoded.tls_serialize_detached().unwrap(), draft07);
    assert!(decoded.encode(WireProfile::Draft07, &built).is_err());
    let (to_draft07, carried) =
        KeyMaterialResponse::transcode(WireProfile::Extensions190, WireProfile::Draft07, &wire)
            .unwrap();
    assert_eq!(to_draft07, draft07);
    assert_eq!(carried, extensions);
    assert_eq!(
        KeyMaterialResponse::decode(WireProfile::Draft07, &draft07).unwrap(),
        (response(), vec![ReceivedExtensions::default(); 2])
    );
    assert!(KeyMaterialResponse::decode(WireProfile::Draft07, &wire).is_err());
}

#[test]
fn a_dictionary_without_the_entry_has_no_hint() {
    assert!(RetryHint::from_dictionary(&AppDataDictionary::default()).is_none());
    let other = AppDataDictionary::new(&[(0xf025, b"\x02\x00\x03"), (0xf027, b"")]).unwrap();
    assert!(RetryHint::from_dictionary(&other).is_none());
}

#[test]
fn building_a_hint_at_and_past_the_bounds() {
    assert_eq!(MAX_RETRY_AFTER, 86_400);
    assert_eq!(RetryHint::new(1).unwrap().retry_after(), 1);
    assert_eq!(
        RetryHint::new(MAX_RETRY_AFTER).unwrap().retry_after(),
        MAX_RETRY_AFTER
    );
    for seconds in [0, MAX_RETRY_AFTER + 1, u32::MAX] {
        assert!(
            matches!(RetryHint::new(seconds), Err(Error::InvalidRetryHint)),
            "{seconds}"
        );
    }
}

fn decode(data: &[u8]) -> Result<RetryHint, mimi_protocol::tls_codec::Error> {
    let dictionary = AppDataDictionary::new(&[(RETRY_HINT, data)]).unwrap();
    RetryHint::from_dictionary(&dictionary).expect("the entry is there")
}

#[test]
fn the_bounds_on_the_wire() {
    assert_eq!(decode(&[0x00, 0x00, 0x00, 0x01]).unwrap().retry_after(), 1);
    // 86400 = 0x00015180.
    assert_eq!(
        decode(&[0x00, 0x01, 0x51, 0x80]).unwrap().retry_after(),
        MAX_RETRY_AFTER
    );
    assert!(
        decode(&[0x00, 0x01, 0x51, 0x81]).is_err(),
        "one past the cap"
    );
}

#[test]
fn a_malformed_hint_is_an_error_not_a_hint() {
    let cases: [(&str, &[u8]); 8] = [
        ("empty data", &[]),
        ("zero", &[0x00, 0x00, 0x00, 0x00]),
        ("one past the cap", &[0x00, 0x01, 0x51, 0x81]),
        ("u32::MAX", &[0xff, 0xff, 0xff, 0xff]),
        ("three bytes", &[0x00, 0x00, 0x3c]),
        ("trailing byte", &[0x00, 0x00, 0x00, 0x3c, 0x00]),
        (
            "a uint64",
            &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3c],
        ),
        ("a varint", &[0x3c]),
    ];
    for (name, bytes) in cases {
        assert!(decode(bytes).is_err(), "{name}");
    }
}

/// A malformed hint is the entry's problem, not the response's: the
/// response decodes, its dictionary kept as sent, and only reading the
/// hint fails.
#[test]
fn a_malformed_hint_does_not_fail_the_response() {
    let mut wire = hex(FIXTURE);
    // Zero the first client's retry_after (bytes 59 to 62 of the fixture:
    // 3 + 24 + 2 header bytes, then 1 + 1 + 26 + 4 into client 1).
    let at = 3 + 24 + 2 + 1 + 1 + 26 + 4;
    assert_eq!(wire[at..at + 4], [0x00, 0x00, 0x00, 0x3c]);
    wire[at + 3] = 0x00;
    let (decoded, extensions) =
        KeyMaterialResponse::decode(WireProfile::Extensions190, &wire).unwrap();
    assert_eq!(decoded, response());
    assert!(
        RetryHint::from_dictionary(extensions[0].dictionary())
            .unwrap()
            .is_err()
    );
    assert_eq!(
        RetryHint::from_dictionary(extensions[1].dictionary())
            .unwrap()
            .unwrap()
            .retry_after(),
        3600
    );
}
