//! The #190 extension points (draft PR ietf-wg-mimi/mimi-protocol#220;
//! bead mimid-1wgh.55.5; decision mimid-1wgh.353), against hand-encoded
//! fixtures in `fixtures/extensions190` (see its PROVENANCE) and Haven's
//! protocol-07 fixtures: decode, compare, re-encode byte for byte; then
//! hostile dictionaries at and past the caps.

#![forbid(unsafe_code)]

use mimi_mls::wire::AppDataDictionary;
use mimi_protocol::tls_codec::{self, Deserialize, Serialize};
use mimi_protocol::{
    ClientKeyMaterial, DroppedExtensions, IdentifierUri, KeyMaterialRequest, KeyMaterialResponse,
    KeyMaterialUserCode, MAX_EXTENSION_ENTRIES, MAX_EXTENSIONS_LEN, Protocol, ReceivedExtensions,
    UpdateRequest, UpdateResult, UpdateRoomResponse, Utf8String, WireProfile,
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

macro_rules! fixture {
    ($name:literal) => {
        hex(include_str!(concat!(
            "fixtures/extensions190/",
            $name,
            ".hex"
        )))
    };
}

macro_rules! haven {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/haven/", $name, ".bin")).as_slice()
    };
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn uri(text: &str) -> IdentifierUri {
    IdentifierUri::new(text).expect("valid URI")
}

fn dictionary(entries: &[(u16, &[u8])]) -> AppDataDictionary {
    AppDataDictionary::new(entries).expect("sorted entries")
}

fn received(entries: &[(u16, &[u8])]) -> ReceivedExtensions {
    dictionary(entries).into()
}

const EXT: WireProfile = WireProfile::Extensions190;
const D07: WireProfile = WireProfile::Draft07;

// --- Fixtures: decode, compare, re-encode ---

#[test]
fn update_room_response_wrong_epoch_fixture() {
    let wire = fixture!("update_room_response_wrong_epoch");
    let expected = (
        UpdateRoomResponse {
            error_description: Utf8String::new("").unwrap(),
            result: UpdateResult::WrongEpoch { current_epoch: 7 },
        },
        received(&[(0x8001, b"r1"), (0xfffe, &[0x00, 0x01, 0x02])]),
    );
    let decoded = UpdateRoomResponse::decode(EXT, &wire).unwrap();
    assert_eq!(decoded, expected);
    assert_eq!(decoded.1.dropped(), None);
    assert_eq!(decoded.0.encode(EXT, decoded.1.dictionary()).unwrap(), wire);
    // protocol-07 reads the dictionary as currentEpoch and then finds
    // trailing bytes.
    assert!(UpdateRoomResponse::decode(D07, &wire).is_err());
}

#[test]
fn update_room_response_success_fixture() {
    let wire = fixture!("update_room_response_success");
    let decoded = UpdateRoomResponse::decode(EXT, &wire).unwrap();
    assert_eq!(
        decoded,
        (
            UpdateRoomResponse {
                error_description: Utf8String::new("").unwrap(),
                result: UpdateResult::Success {
                    accepted_timestamp: 1_700_000_000_000,
                },
            },
            ReceivedExtensions::default(),
        )
    );
    assert!(decoded.1.is_empty());
    assert_eq!(decoded.0.encode(EXT, decoded.1.dictionary()).unwrap(), wire);
}

#[test]
fn key_material_response_fixture() {
    let wire = fixture!("key_material_response_no_compatible");
    let draft07 = fixture!("key_material_response_no_compatible_draft07");
    let response = KeyMaterialResponse {
        protocol: Protocol::Mls10,
        user_status: KeyMaterialUserCode::NoCompatibleMaterial,
        user_uri: uri("mimi://b.example/u/bob"),
        clients: vec![
            ClientKeyMaterial::KeyMaterialExhausted {
                client_uri: uri("mimi://b.example/u/bob/1"),
            },
            ClientKeyMaterial::NothingCompatible {
                client_uri: uri("mimi://b.example/u/bob/2"),
                client_capabilities: None,
            },
        ],
    };
    let extensions = vec![
        received(&[(0x8002, &[0x00, 0x00, 0x0e, 0x10])]),
        ReceivedExtensions::default(),
    ];

    let (decoded, got) = KeyMaterialResponse::decode(EXT, &wire).unwrap();
    assert_eq!((&decoded, &got), (&response, &extensions));
    let dictionaries: Vec<AppDataDictionary> = got.iter().map(|e| e.dictionary().clone()).collect();
    assert_eq!(decoded.encode(EXT, &dictionaries).unwrap(), wire);

    let (lenient, divergence, got) =
        KeyMaterialResponse::decode_for_requester_with(EXT, &wire).unwrap();
    assert_eq!(
        (lenient, divergence, got),
        (response.clone(), None, extensions.clone())
    );

    // To a peer that has not opted in: the protocol-07 bytes, exactly.
    let (to_draft07, got) = KeyMaterialResponse::transcode(EXT, D07, &wire).unwrap();
    assert_eq!((to_draft07, got), (draft07.clone(), extensions));
    let (plain, none) = KeyMaterialResponse::decode(D07, &draft07).unwrap();
    assert_eq!(plain, response);
    assert_eq!(none, vec![ReceivedExtensions::default(); 2]);
    assert_eq!(plain.tls_serialize_detached().unwrap(), draft07);
    assert_eq!(plain.encode(D07, &[]).unwrap(), draft07);
}

#[test]
fn update_request_fixture_over_haven_bytes() {
    let draft07 = haven!("handshake_bundle_proposal");
    let suffix = fixture!("update_request_extensions");
    let wire = cat(&[draft07, &suffix]);
    let request = UpdateRequest::tls_deserialize_exact(draft07).unwrap();

    let decoded = UpdateRequest::decode(EXT, &wire).unwrap();
    assert_eq!(decoded, (request.clone(), received(&[(0x8001, b"abc")])));
    assert_eq!(decoded.0.encode(EXT, decoded.1.dictionary()).unwrap(), wire);
    // Haven's protocol-07 bytes are unchanged under protocol-07.
    assert_eq!(
        UpdateRequest::decode(D07, draft07).unwrap(),
        (request.clone(), ReceivedExtensions::default())
    );
    assert_eq!(
        request.encode(D07, &AppDataDictionary::default()).unwrap(),
        draft07
    );
    // The two encodings cannot be told apart from the bytes: protocol-07
    // followed by 0x00 is the #190 form with no extensions (decision
    // mimid-1wgh.353: the profile is per peer).
    assert_eq!(
        UpdateRequest::decode(EXT, &cat(&[draft07, &[0x00]])).unwrap(),
        (request, ReceivedExtensions::default())
    );
    assert!(UpdateRequest::decode(D07, &wire).is_err());
    assert!(UpdateRequest::decode(EXT, draft07).is_err());
}

#[test]
fn key_material_request_fixture_over_haven_bytes() {
    let draft07 = haven!("key_material_request");
    let suffix = fixture!("key_material_request_extensions");
    let wire = cat(&[draft07, &suffix]);
    let request = KeyMaterialRequest::tls_deserialize_exact(draft07).unwrap();

    let decoded = KeyMaterialRequest::decode(EXT, &wire).unwrap();
    assert_eq!(
        decoded,
        (
            request.clone(),
            received(&[(0x8000, &[]), (0xffff, &[0xff])])
        )
    );
    // Outside the TBS: the signed fields and the signature are as Haven
    // sent them.
    assert_eq!(decoded.0.tbs(), request.tbs());
    assert_eq!(decoded.0.signature(), request.signature());
    assert_eq!(decoded.0.encode(EXT, decoded.1.dictionary()).unwrap(), wire);
    assert_eq!(
        KeyMaterialRequest::decode(D07, draft07).unwrap(),
        (request, ReceivedExtensions::default())
    );
    assert!(KeyMaterialRequest::decode(D07, &wire).is_err());
}

// --- Hostile dictionaries ---

/// A wrongEpoch UpdateRoomResponse under the #190 profile whose
/// extensions field is `field` (length prefix included), currentEpoch 7:
/// the arm after the field shows whether the framing survived.
fn response_with(field: &[u8]) -> Vec<u8> {
    cat(&[&[0x01, 0x00], field, &7u64.to_be_bytes()])
}

/// An RFC 9420 §2.1.2 varint, minimum size.
fn varint(value: usize) -> Vec<u8> {
    match value {
        0..=0x3f => vec![u8::try_from(value).unwrap()],
        0x40..=0x3fff => (u16::try_from(value).unwrap() | 0x4000)
            .to_be_bytes()
            .to_vec(),
        _ => (u32::try_from(value).unwrap() | 0x8000_0000)
            .to_be_bytes()
            .to_vec(),
    }
}

/// A dictionary field (length prefix and content) of `entries`, encoded
/// by hand.
fn field(entries: &[(u16, &[u8])]) -> Vec<u8> {
    let content: Vec<u8> = entries
        .iter()
        .flat_map(|(id, data)| cat(&[&id.to_be_bytes(), &varint(data.len()), data]))
        .collect();
    cat(&[&varint(content.len()), &content])
}

/// Decodes [`response_with`]`(field)`; the arm must have survived.
fn received_from(field: &[u8]) -> ReceivedExtensions {
    let (response, extensions) = UpdateRoomResponse::decode(EXT, &response_with(field)).unwrap();
    assert_eq!(
        response.result,
        UpdateResult::WrongEpoch { current_epoch: 7 }
    );
    extensions
}

fn ids(count: usize) -> Vec<(u16, &'static [u8])> {
    (0..count)
        .map(|i| (0x8000 + u16::try_from(i).unwrap(), &[][..]))
        .collect()
}

#[test]
fn entry_count_at_and_past_the_cap() {
    let at = ids(MAX_EXTENSION_ENTRIES);
    let got = received_from(&field(&at));
    assert_eq!(got, received(&at));

    let past = ids(MAX_EXTENSION_ENTRIES + 1);
    let got = received_from(&field(&past));
    assert_eq!(
        got.dropped(),
        Some(DroppedExtensions::TooManyEntries {
            entries: MAX_EXTENSION_ENTRIES + 1
        })
    );
    assert!(got.dictionary().is_empty());
    assert!(!got.is_empty());

    // The sender refuses what the receiver would drop.
    let response = UpdateRoomResponse {
        error_description: Utf8String::new("").unwrap(),
        result: UpdateResult::NotAllowed,
    };
    assert!(response.encode(EXT, &dictionary(&at)).is_ok());
    assert!(response.encode(EXT, &dictionary(&past)).is_err());
}

#[test]
fn length_at_and_past_the_cap() {
    // One entry: id (2) + a two-byte varint (data is over 63 bytes) + data.
    let data_at = vec![0xa5; MAX_EXTENSIONS_LEN - 4];
    let at = field(&[(0x8001, &data_at)]);
    assert_eq!(&at[..2], &varint(MAX_EXTENSIONS_LEN)[..]);
    assert_eq!(received_from(&at), received(&[(0x8001, &data_at)]));

    let data_past = vec![0xa5; MAX_EXTENSIONS_LEN - 3];
    let past = field(&[(0x8001, &data_past)]);
    let got = received_from(&past);
    assert_eq!(
        got.dropped(),
        Some(DroppedExtensions::TooLong {
            len: MAX_EXTENSIONS_LEN + 1
        })
    );
    assert!(got.dictionary().is_empty());

    let response = UpdateRoomResponse {
        error_description: Utf8String::new("").unwrap(),
        result: UpdateResult::NotAllowed,
    };
    assert!(
        response
            .encode(EXT, &dictionary(&[(0x8001, &data_at)]))
            .is_ok()
    );
    assert!(
        response
            .encode(EXT, &dictionary(&[(0x8001, &data_past)]))
            .is_err()
    );
}

#[test]
fn malformed_dictionaries_are_dropped_and_the_message_kept() {
    let malformed = Some(DroppedExtensions::Malformed);
    // Out of order, and a repeated component_id (mls-extensions-11 §4.6).
    let unsorted = cat(&[&[0x06], &[0x80, 0x02, 0x00], &[0x80, 0x01, 0x00]]);
    let repeated = cat(&[&[0x06], &[0x80, 0x01, 0x00], &[0x80, 0x01, 0x00]]);
    // An entry claiming more data than the dictionary holds.
    let overrun = [0x04, 0x80, 0x01, 0x05, 0x61];
    // A truncated component_id.
    let short_id = [0x01, 0x80];
    // An entry whose data length is not minimum size (RFC 9420 §2.1.2).
    let non_minimal = [0x05, 0x80, 0x01, 0x40, 0x01, 0x61];
    // An entry whose data length has the invalid 0b11 prefix.
    let bad_prefix = [0x04, 0x80, 0x01, 0xc0, 0x00];
    // An entry claiming 2^30 - 1 bytes: refused without allocating it.
    let huge_entry = [0x07, 0x80, 0x01, 0xbf, 0xff, 0xff, 0xff, 0x61];
    for bytes in [
        &unsorted[..],
        &repeated,
        &overrun,
        &short_id,
        &non_minimal,
        &bad_prefix,
        &huge_entry,
    ] {
        let got = received_from(bytes);
        assert_eq!(got.dropped(), malformed, "{bytes:02x?}");
        assert!(got.dictionary().is_empty());
    }
}

#[test]
fn hostile_data_is_carried_unchanged() {
    // NUL, invalid UTF-8, bidi override and zero-width characters: data is
    // opaque to the codec.
    let bidi = "\u{202e}\u{200b}".as_bytes();
    let entries: [(u16, &[u8]); 3] = [
        (0x8001, &[0x00, 0x00]),
        (0x8002, &[0xff, 0xfe, 0xc0]),
        (0x8003, bidi),
    ];
    let bytes = field(&entries);
    assert_eq!(received_from(&bytes), received(&entries));
}

#[test]
fn a_broken_dictionary_length_fails_the_message() {
    // The framing of the rest is unknown, so these are refused.
    // Not minimum size: 0x4005 for 5.
    let non_minimal = cat(&[&[0x40, 0x05], &field(&[(0x8001, b"r1")])[1..]]);
    // The invalid 0b11 prefix.
    let bad_prefix = [0xc0, 0x00];
    for bytes in [&non_minimal[..], &bad_prefix] {
        assert!(UpdateRoomResponse::decode(EXT, &response_with(bytes)).is_err());
    }
    // Longer than the message, under and over the cap; the 2^30 - 1 claim
    // is skipped as a stream, not allocated.
    for claim in [vec![0x3f], vec![0xbf, 0xff, 0xff, 0xff]] {
        let wire = cat(&[&[0x01, 0x00], &claim, &[0x61; 8]]);
        assert!(matches!(
            UpdateRoomResponse::decode(EXT, &wire),
            Err(tls_codec::Error::EndOfStream)
        ));
    }
    // Missing altogether.
    assert!(matches!(
        UpdateRoomResponse::decode(EXT, &[0x02, 0x00]),
        Err(tls_codec::Error::EndOfStream)
    ));
}

#[test]
fn one_clients_dropped_dictionary_leaves_the_others() {
    let wire = fixture!("key_material_response_no_compatible");
    // Client 1's dictionary is at offset 1 + 1 + 23 + 1 + 1 + 25 = 52
    // (protocol, userStatus, userUri, clients length, clientStatus,
    // clientUri): 07 80 02 04 00 00 0e 10. Swap in a malformed dictionary
    // of the same length, an entry running past its end.
    let mut hostile = wire.clone();
    assert_eq!(
        &hostile[52..60],
        &[0x07, 0x80, 0x02, 0x04, 0x00, 0x00, 0x0e, 0x10]
    );
    hostile[52..60].copy_from_slice(&[0x07, 0x80, 0x02, 0x3f, 0x00, 0x00, 0x0e, 0x10]);
    let (decoded, got) = KeyMaterialResponse::decode(EXT, &hostile).unwrap();
    assert_eq!(decoded.clients.len(), 2);
    assert_eq!(got[0].dropped(), Some(DroppedExtensions::Malformed));
    assert_eq!(got[1], ReceivedExtensions::default());
}

#[test]
fn protocol_07_cannot_carry_extensions() {
    let response = UpdateRoomResponse {
        error_description: Utf8String::new("").unwrap(),
        result: UpdateResult::NotAllowed,
    };
    assert!(
        response
            .encode(D07, &dictionary(&[(0x8001, b"r1")]))
            .is_err()
    );
    assert_eq!(
        response.encode(D07, &AppDataDictionary::default()).unwrap(),
        response.tls_serialize_detached().unwrap()
    );
}
