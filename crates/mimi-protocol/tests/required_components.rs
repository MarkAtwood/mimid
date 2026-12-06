//! The required components entry of `key_material_request_extensions`
//! (bead mimid-1wgh.46.20.11; decision mimid-1wgh.355, INVENTED, NOT FROM
//! SPEC), against the hand-encoded fixture
//! `fixtures/extensions190/key_material_request_required_components.hex`
//! (see its PROVENANCE) appended to Haven's protocol-07 KeyMaterialRequest:
//! decode, compare, re-encode byte for byte; then the protocol-07 bytes,
//! and hostile entries at and past the cap.

#![forbid(unsafe_code)]

use mimi_mls::wire::AppDataDictionary;
use mimi_protocol::tls_codec::Deserialize;
use mimi_protocol::{
    Error, KeyMaterialRequest, MAX_REQUIRED_COMPONENTS, REQUIRED_COMPONENTS, ReceivedExtensions,
    RequiredComponents, WireProfile,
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
    include_str!("fixtures/extensions190/key_material_request_required_components.hex");
const HAVEN: &[u8] = include_bytes!("fixtures/haven/key_material_request.bin");

#[test]
fn required_components_fixture_over_haven_bytes() {
    let suffix = hex(FIXTURE);
    let wire = [HAVEN, &suffix].concat();
    let request = KeyMaterialRequest::tls_deserialize_exact(HAVEN).unwrap();

    let (decoded, extensions) =
        KeyMaterialRequest::decode(WireProfile::Extensions190, &wire).unwrap();
    assert_eq!(decoded, request);
    assert_eq!(extensions.dropped(), None);
    let ids: Vec<u16> = extensions
        .dictionary()
        .entries()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(ids, [0xf025]);
    assert_eq!(REQUIRED_COMPONENTS, 0xf025);
    let required = RequiredComponents::from_dictionary(extensions.dictionary())
        .unwrap()
        .unwrap();
    assert_eq!(required.components(), [0x0003, 0xf021]);

    // Re-encoded from the decoded values, and from a list built anew in
    // another order.
    assert_eq!(
        decoded
            .encode(WireProfile::Extensions190, extensions.dictionary())
            .unwrap(),
        wire
    );
    let built = RequiredComponents::new([0xf021, 0x0003, 0xf021]).unwrap();
    assert_eq!(built, required);
    assert_eq!(
        decoded
            .encode(WireProfile::Extensions190, &built.to_dictionary().unwrap())
            .unwrap(),
        wire
    );

    // protocol-07: Haven's bytes, unchanged, and no room for the entry.
    assert_eq!(
        decoded
            .encode(WireProfile::Draft07, &AppDataDictionary::default())
            .unwrap(),
        HAVEN
    );
    assert!(
        decoded
            .encode(WireProfile::Draft07, &built.to_dictionary().unwrap())
            .is_err()
    );
    assert_eq!(
        KeyMaterialRequest::decode(WireProfile::Draft07, HAVEN).unwrap(),
        (request, ReceivedExtensions::default())
    );
    assert!(KeyMaterialRequest::decode(WireProfile::Draft07, &wire).is_err());
}

#[test]
fn a_dictionary_without_the_entry_requires_nothing() {
    assert!(RequiredComponents::from_dictionary(&AppDataDictionary::default()).is_none());
    let other = AppDataDictionary::new(&[(0xf024, b"\x02\x00\x03"), (0xf026, b"")]).unwrap();
    assert!(RequiredComponents::from_dictionary(&other).is_none());
}

/// `count` distinct component IDs.
fn ids(count: usize) -> Vec<u16> {
    (0..count)
        .map(|i| 0x8000 + u16::try_from(i).unwrap())
        .collect()
}

#[test]
fn building_a_list_at_and_past_the_cap() {
    assert_eq!(MAX_REQUIRED_COMPONENTS, 64);
    let at_cap = RequiredComponents::new(ids(MAX_REQUIRED_COMPONENTS)).unwrap();
    assert_eq!(at_cap.components(), ids(MAX_REQUIRED_COMPONENTS));
    assert!(matches!(
        RequiredComponents::new(ids(MAX_REQUIRED_COMPONENTS + 1)),
        Err(Error::InvalidRequiredComponents)
    ));
    assert!(matches!(
        RequiredComponents::new([]),
        Err(Error::InvalidRequiredComponents)
    ));
    // Repeats count once: 65 values naming 64 IDs are within the cap.
    let mut repeated = ids(MAX_REQUIRED_COMPONENTS);
    repeated.push(0x8000);
    assert_eq!(RequiredComponents::new(repeated).unwrap(), at_cap);
}

/// The entry's data for `ids` as written, with a two-byte varint length
/// when it needs one.
fn data(ids: &[u16]) -> Vec<u8> {
    let len = 2 * ids.len();
    let mut out = if len <= 0x3f {
        vec![u8::try_from(len).unwrap()]
    } else {
        vec![
            0x40 | u8::try_from(len >> 8).unwrap(),
            u8::try_from(len & 0xff).unwrap(),
        ]
    };
    for id in ids {
        out.extend(id.to_be_bytes());
    }
    out
}

/// The REQUIRED_COMPONENTS entry with `data` as its data.
fn entry(data: &[u8]) -> AppDataDictionary {
    AppDataDictionary::new(&[(REQUIRED_COMPONENTS, data)]).unwrap()
}

fn decode(data: &[u8]) -> Result<RequiredComponents, mimi_protocol::tls_codec::Error> {
    RequiredComponents::from_dictionary(&entry(data)).expect("the entry is there")
}

#[test]
fn the_cap_on_the_wire() {
    let at_cap = ids(MAX_REQUIRED_COMPONENTS);
    // 128 bytes: the two-byte varint 0x40 0x80.
    assert_eq!(data(&at_cap)[..2], [0x40, 0x80]);
    let decoded = decode(&data(&at_cap)).unwrap();
    assert_eq!(decoded.components(), at_cap);
    // What new builds encodes the same.
    assert_eq!(
        RequiredComponents::new(at_cap.clone())
            .unwrap()
            .to_dictionary()
            .unwrap(),
        entry(&data(&at_cap))
    );
    assert!(decode(&data(&ids(MAX_REQUIRED_COMPONENTS + 1))).is_err());
}

#[test]
fn a_malformed_entry_is_an_error_not_a_list() {
    let huge = {
        // A claimed 2^29 bytes with 2 present: refused before allocating.
        let mut out = vec![0x80 | 0x20, 0x00, 0x00, 0x00];
        out.extend([0x00, 0x03]);
        out
    };
    let cases: [(&str, Vec<u8>); 11] = [
        ("empty data", vec![]),
        ("empty list", vec![0x00]),
        ("odd length", vec![0x03, 0x00, 0x03, 0x00]),
        ("descending", data(&[0xf021, 0x0003])),
        ("repeated", data(&[0x0003, 0x0003])),
        ("trailing byte", [data(&[0x0003]), vec![0x00]].concat()),
        ("length past the end", vec![0x04, 0x00, 0x03]),
        ("non-minimal length", vec![0x40, 0x02, 0x00, 0x03]),
        ("0b11 length prefix", vec![0xc0, 0x00, 0x00, 0x00]),
        ("one past the cap", data(&ids(MAX_REQUIRED_COMPONENTS + 1))),
        ("huge claimed length", huge),
    ];
    for (name, bytes) in cases {
        assert!(decode(&bytes).is_err(), "{name}");
    }
}

#[test]
fn hostile_ids_are_carried_as_numbers() {
    // GREASE, the implied 0x0001 and 0x0002, reserved 0x0000 and 0xffff:
    // the list carries them; the target provider decides what counts.
    let ids = [0x0000, 0x0001, 0x0002, 0x0a0a, 0xffff];
    let decoded = decode(&data(&ids)).unwrap();
    assert_eq!(decoded.components(), ids);
}
