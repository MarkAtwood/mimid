//! AV metadata (draft-mahy-mimi-av-metadata-02) typed codec: an external
//! fixture, strict decode/validate, unknown fields, canonical encoding.

#[allow(dead_code, reason = "each test crate uses a different subset")]
mod common;

use std::collections::BTreeMap;

use common::hex;
use mimi_content::{
    AV_METADATA_KEY, AvMediaType, AvMetadata, AvMetadataEntry, AvMetadataError, AvMetadataKey,
    DecodeError, Disposition, ExtensionKey, Extensions, ExternalPart, MAX_AV_ENTRIES, MimiContent,
    NestedPart, Part, PartSemantics, RawValue, Rotation,
};
use sha2::{Digest, Sha256};

const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/av-metadata");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURE_DIR}/{name}")).expect("read fixture")
}

fn external(content_type: &str, url: &str, filename: &str, size: u64) -> ExternalPart {
    ExternalPart {
        content_type: content_type.to_owned(),
        url: url.to_owned(),
        expires: 0,
        size,
        enc_alg: 0,
        key: Vec::new(),
        nonce: Vec::new(),
        aad: Vec::new(),
        hash_alg: 0,
        content_hash: Vec::new(),
        description: String::new(),
        filename: filename.to_owned(),
    }
}

fn single(content_type: &str, content: &[u8]) -> NestedPart {
    NestedPart {
        disposition: Disposition::RENDER,
        language: String::new(),
        part: Part::Single {
            content_type: content_type.to_owned(),
            content: content.to_vec(),
        },
    }
}

fn external_part(disposition: Disposition, part: ExternalPart) -> NestedPart {
    NestedPart {
        disposition,
        language: String::new(),
        part: Part::External(part),
    }
}

/// The body of the draft's example as the fixture builds it: a
/// processAll root (index 0) and children 1 to 7, with the video at 2,
/// the preview at 4 and the audio at 7.
fn example_body() -> NestedPart {
    let child = |disposition, part| NestedPart {
        disposition,
        language: String::new(),
        part,
    };
    NestedPart {
        disposition: Disposition::RENDER,
        language: String::new(),
        part: Part::Multi {
            part_semantics: PartSemantics::ProcessAll,
            parts: vec![
                single("text/plain;charset=utf-8", b"puppies"),
                external_part(
                    Disposition::ATTACHMENT,
                    external(
                        "video/mp4",
                        "https://example.com/puppies.mp4",
                        "puppies.mp4",
                        12345,
                    ),
                ),
                single("text/plain;charset=utf-8", b"preview follows"),
                external_part(
                    Disposition::PREVIEW,
                    external(
                        "image/jpeg",
                        "https://example.com/preview.jpg",
                        "preview.jpg",
                        4567,
                    ),
                ),
                single("text/plain;charset=utf-8", b"audio follows"),
                child(
                    Disposition::RENDER,
                    Part::Single {
                        content_type: "text/plain;charset=utf-8".to_owned(),
                        content: b"laugh".to_vec(),
                    },
                ),
                external_part(
                    Disposition::ATTACHMENT,
                    external(
                        "audio/mpeg",
                        "https://example.com/laugh.mp3",
                        "laugh.mp3",
                        2345,
                    ),
                ),
            ],
        },
    }
}

const ALT: &str = "two golden retriever puppies playing in overgrown grass lit with low sunlight";

fn example_metadata() -> AvMetadata {
    let entry =
        |part_index, media_type, width, height, duration, preview_index, alt| AvMetadataEntry {
            part_index,
            media_type,
            width,
            height,
            duration,
            preview_index,
            accessibility_text: alt,
            rotation: None,
            other: BTreeMap::new(),
        };
    AvMetadata {
        entries: vec![
            entry(
                2,
                AvMediaType::Video,
                Some(1920),
                Some(1080),
                Some(37000),
                Some(4),
                Some(ALT.to_owned()),
            ),
            entry(
                4,
                AvMediaType::Image,
                Some(1920),
                Some(1080),
                None,
                None,
                None,
            ),
            entry(
                7,
                AvMediaType::Audio,
                None,
                None,
                Some(9450),
                None,
                Some("uproarious laughter".to_owned()),
            ),
        ],
    }
}

fn example_content() -> MimiContent {
    MimiContent {
        salt: [0; 16],
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: Extensions {
            sender_uri: None,
            room_uri: None,
            other: BTreeMap::from([(
                ExtensionKey::Uint(AV_METADATA_KEY),
                example_metadata().encode().expect("encode AV metadata"),
            )]),
        },
        nested_part: example_body(),
    }
}

/// The fixture is the draft's §4 example, hand-built with comments in
/// draft-example.hex. Decode, compare, re-encode byte-identical.
#[test]
fn the_draft_example_decodes_and_re_encodes_byte_identical() {
    let bytes = fixture("draft-example.cbor");
    assert_eq!(
        bytes,
        hex(
            &std::fs::read_to_string(format!("{FIXTURE_DIR}/draft-example.hex"))
                .expect("hex")
                .lines()
                .filter(|line| !line.starts_with('#'))
                .map(|line| line.split('#').next().expect("hex before comment"))
                .collect::<String>()
                .split_whitespace()
                .collect::<String>()
        ),
        "the .hex source and the .cbor fixture differ"
    );
    let decoded = MimiContent::decode(&bytes).expect("decode fixture");
    assert_eq!(decoded, example_content());
    assert_eq!(
        decoded
            .mimi_extensions
            .other
            .get(&ExtensionKey::Uint(AV_METADATA_KEY))
            .expect("key 6 kept in other")
            .as_bytes(),
        example_metadata().encode().unwrap().as_bytes()
    );
    let metadata = decoded
        .av_metadata()
        .expect("valid AV metadata")
        .expect("present");
    assert_eq!(metadata, example_metadata());
    assert_eq!(decoded.encode().expect("re-encode"), bytes);
}

#[test]
fn an_ordinary_message_has_no_av_metadata() {
    let mut content = example_content();
    content.mimi_extensions.other.clear();
    assert_eq!(content.av_metadata(), Ok(None));
}

#[test]
fn unknown_media_types_and_entry_keys_round_trip() {
    let mut entry = AvMetadataEntry {
        part_index: 0,
        media_type: AvMediaType::Other(99),
        width: None,
        height: None,
        duration: None,
        preview_index: None,
        accessibility_text: None,
        rotation: Some(Rotation::Deg270),
        other: BTreeMap::new(),
    };
    entry.other.insert(
        AvMetadataKey::Uint(9),
        RawValue::new(&hex("1904d2")).unwrap(),
    );
    entry.other.insert(
        AvMetadataKey::Nint(0),
        RawValue::new(&hex("4200ff")).unwrap(),
    );
    entry.other.insert(
        AvMetadataKey::Text("vendor".to_owned()),
        RawValue::new(&hex("6178")).unwrap(),
    );
    entry.other.insert(
        AvMetadataKey::Bytes(vec![0, 1]),
        RawValue::new(&hex("f5")).unwrap(),
    );
    let metadata = AvMetadata {
        entries: vec![entry],
    };
    let value = metadata.encode().expect("encode");
    assert_eq!(
        AvMetadata::decode(&value).expect("decode"),
        metadata,
        "unknown media type and keys survive"
    );

    // The keys sort in RFC 8949 §4.2.1 order: 1, 2, 9, -1, h'0001',
    // "vendor"; the values are exactly the bytes put in.
    let expected = hex(concat!(
        "81", // array(1)
        "a7", // map(7)
        "01",
        "00", // part_index: 0
        "02",
        "1863", // type: 99
        "08",
        "19010e", // rotation: 270
        "09",
        "1904d2", // key 9: 1234
        "20",
        "4200ff", // key -1: h'00ff'
        "420001",
        "f5", // key h'0001': true
        "6676656e646f72",
        "6178", // key "vendor": "x"
    ));
    assert_eq!(value.as_bytes(), expected);
    assert_eq!(
        AvMetadata::decode(&RawValue::new(&expected).unwrap())
            .unwrap()
            .encode()
            .unwrap()
            .as_bytes(),
        expected,
        "the canonical order and the unknown bytes are unchanged"
    );
}

#[test]
fn a_known_key_in_the_unknown_map_is_refused_by_the_encoder() {
    let mut metadata = example_metadata();
    metadata.entries[0]
        .other
        .insert(AvMetadataKey::Uint(3), RawValue::new(&hex("01")).unwrap());
    assert_eq!(
        metadata.encode(),
        Err(AvMetadataError::DefinedKeyInOther { entry: 0, key: 3 })
    );
}

fn av_value(entry_hex: &str) -> RawValue {
    RawValue::new(&hex(entry_hex)).expect("valid raw AV value")
}

#[test]
fn hostile_shapes_and_values_are_rejected() {
    // A map, not an array.
    assert!(matches!(
        AvMetadata::decode(&av_value("a10102")),
        Err(AvMetadataError::Cbor(DecodeError::UnexpectedType { .. }))
    ));
    // Missing type.
    assert!(matches!(
        AvMetadata::decode(&av_value("81a10102")),
        Err(AvMetadataError::MissingField {
            entry: 0,
            field: "type"
        })
    ));
    // Missing part_index.
    assert!(matches!(
        AvMetadata::decode(&av_value("81a10201")),
        Err(AvMetadataError::MissingField {
            entry: 0,
            field: "part_index"
        })
    ));
    // part_index past u16.
    assert!(matches!(
        AvMetadata::decode(&av_value("81a2011a000100000201")),
        Err(AvMetadataError::Cbor(DecodeError::IntegerOutOfRange {
            field: "part_index",
            ..
        }))
    ));
    // rotation 45.
    assert!(matches!(
        AvMetadata::decode(&av_value("81a30102020108182d")),
        Err(AvMetadataError::InvalidRotation {
            entry: 0,
            value: 45
        })
    ));
    // Duplicate part_index: the strict raw check refuses it first.
    assert!(matches!(
        RawValue::new(&hex("81a2010101020201")),
        Err(DecodeError::DuplicateMapKey { .. })
    ));
    // Trailing bytes after the value.
    assert!(matches!(
        RawValue::new(&hex("8000")),
        Err(DecodeError::TrailingBytes { count: 1 })
    ));
    // An unknown value nested too deeply (the entry map is level 3, so
    // a map inside its value is level 4 and may hold no container).
    assert!(matches!(
        RawValue::new(&hex("81a30102020109a10181a10201")),
        Err(DecodeError::ExtensionTooDeep { .. })
    ));
}

fn content_with_av(metadata: AvMetadata, body: NestedPart) -> MimiContent {
    let mut content = example_content();
    content.nested_part = body;
    content.mimi_extensions.other.insert(
        ExtensionKey::Uint(AV_METADATA_KEY),
        metadata.encode().unwrap(),
    );
    content
}

#[test]
fn part_indices_must_name_single_or_external_parts() {
    for bad in [0, 8, u16::MAX] {
        let metadata = AvMetadata {
            entries: vec![AvMetadataEntry {
                part_index: bad,
                media_type: AvMediaType::Video,
                width: None,
                height: None,
                duration: None,
                preview_index: None,
                accessibility_text: None,
                rotation: None,
                other: BTreeMap::new(),
            }],
        };
        assert_eq!(
            content_with_av(metadata, example_body()).av_metadata(),
            Err(AvMetadataError::InvalidPartIndex {
                entry: 0,
                part_index: bad
            }),
            "part_index {bad}"
        );
    }
}

/// A direct preview_index names an image SinglePart or ExternalPart
/// with disposition `preview`: a video, or an image merely rendered, is
/// not one (draft-mahy-mimi-av-metadata-02 §3).
#[test]
fn a_direct_preview_must_be_an_image_with_preview_disposition() {
    let image = |name: &str| external("image/png", &format!("https://example.com/{name}"), name, 1);
    let body = NestedPart {
        disposition: Disposition::RENDER,
        language: String::new(),
        part: Part::Multi {
            part_semantics: PartSemantics::ProcessAll,
            parts: vec![
                external_part(
                    Disposition::ATTACHMENT,
                    external(
                        "video/mp4",
                        "https://example.com/puppies.mp4",
                        "puppies.mp4",
                        2,
                    ),
                ),
                external_part(Disposition::RENDER, image("rendered.png")),
                external_part(Disposition::PREVIEW, image("preview.png")),
                single("text/plain", b"video"),
                NestedPart {
                    disposition: Disposition::PREVIEW,
                    language: String::new(),
                    part: Part::Single {
                        content_type: "image/jpeg".to_owned(),
                        content: vec![0],
                    },
                },
            ],
        },
    };
    let metadata = |preview_index| AvMetadata {
        entries: vec![AvMetadataEntry {
            part_index: 4,
            media_type: AvMediaType::Video,
            width: None,
            height: None,
            duration: None,
            preview_index: Some(preview_index),
            accessibility_text: None,
            rotation: None,
            other: BTreeMap::new(),
        }],
    };
    for bad in [1, 2] {
        assert_eq!(
            content_with_av(metadata(bad), body.clone()).av_metadata(),
            Err(AvMetadataError::InvalidPreviewIndex {
                entry: 0,
                preview_index: bad
            }),
            "preview_index {bad}"
        );
    }
    for good in [3, 5] {
        let metadata = metadata(good);
        assert_eq!(
            content_with_av(metadata.clone(), body.clone()).av_metadata(),
            Ok(Some(metadata)),
            "preview_index {good}"
        );
    }
}

/// The encoder applies the same entry cap as the decoder, and a value at
/// the cap still decodes (the decoder's cap is also bounded by the
/// input, which an encoded value of this size exceeds).
#[test]
fn the_encoder_refuses_more_entries_than_the_decoder_accepts() {
    let entry = AvMetadataEntry {
        part_index: 0,
        media_type: AvMediaType::Video,
        width: None,
        height: None,
        duration: None,
        preview_index: None,
        accessibility_text: None,
        rotation: None,
        other: BTreeMap::new(),
    };
    let at_limit = AvMetadata {
        entries: vec![entry.clone(); MAX_AV_ENTRIES],
    };
    let encoded = at_limit.encode().expect("the cap itself encodes");
    assert_eq!(
        AvMetadata::decode(&encoded)
            .expect("the cap itself decodes")
            .entries
            .len(),
        MAX_AV_ENTRIES
    );

    let over = AvMetadata {
        entries: vec![entry; MAX_AV_ENTRIES + 1],
    };
    assert_eq!(
        over.encode(),
        Err(AvMetadataError::TooManyEntries {
            count: (MAX_AV_ENTRIES + 1) as u64,
            max: MAX_AV_ENTRIES,
        })
    );
}

#[test]
fn a_preview_may_be_a_choose_one_multi_of_image_previews() {
    let preview_child = |disposition, content_type: &str| NestedPart {
        disposition,
        language: String::new(),
        part: Part::Single {
            content_type: content_type.to_owned(),
            content: vec![0],
        },
    };
    let body = NestedPart {
        disposition: Disposition::RENDER,
        language: String::new(),
        part: Part::Multi {
            part_semantics: PartSemantics::ProcessAll,
            parts: vec![
                NestedPart {
                    disposition: Disposition::PREVIEW,
                    language: String::new(),
                    part: Part::Multi {
                        part_semantics: PartSemantics::ChooseOne,
                        parts: vec![
                            preview_child(Disposition::PREVIEW, "image/png"),
                            preview_child(Disposition::PREVIEW, "image/jpeg;q=1"),
                        ],
                    },
                },
                single("text/plain", b"video"),
            ],
        },
    };
    let metadata = AvMetadata {
        entries: vec![AvMetadataEntry {
            part_index: 4,
            media_type: AvMediaType::Video,
            width: None,
            height: None,
            duration: None,
            preview_index: Some(1),
            accessibility_text: None,
            rotation: None,
            other: BTreeMap::new(),
        }],
    };
    let content = content_with_av(metadata.clone(), body.clone());
    assert_eq!(content.av_metadata(), Ok(Some(metadata.clone())));

    // One child is not a preview.
    let mut bad_disposition = body.clone();
    let Part::Multi { parts, .. } = &mut bad_disposition.part else {
        unreachable!()
    };
    let Part::Multi {
        parts: previews, ..
    } = &mut parts[0].part
    else {
        unreachable!()
    };
    previews[1].disposition = Disposition::RENDER;
    assert_eq!(
        content_with_av(metadata.clone(), bad_disposition).av_metadata(),
        Err(AvMetadataError::InvalidPreviewIndex {
            entry: 0,
            preview_index: 1
        })
    );

    // One child is not an image.
    let mut bad_type = body;
    let Part::Multi { parts, .. } = &mut bad_type.part else {
        unreachable!()
    };
    let Part::Multi {
        parts: previews, ..
    } = &mut parts[0].part
    else {
        unreachable!()
    };
    previews[0] = single("video/mp4", b"not an image");
    previews[0].disposition = Disposition::PREVIEW;
    assert_eq!(
        content_with_av(metadata, bad_type).av_metadata(),
        Err(AvMetadataError::InvalidPreviewIndex {
            entry: 0,
            preview_index: 1
        })
    );
}

/// The fixture's provenance file names every file's source and hash.
#[test]
fn the_fixture_matches_its_provenance() {
    let record = std::fs::read_to_string(format!("{FIXTURE_DIR}/PROVENANCE")).unwrap();
    let mut recorded = std::collections::BTreeSet::new();
    for line in record
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [expected, name, _source] = fields[..] else {
            panic!("PROVENANCE row does not have 3 fields: {line:?}");
        };
        let digest = Sha256::digest(fixture(name));
        let actual = digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_eq!(actual, expected, "SHA-256 mismatch for {name}");
        assert!(recorded.insert(name.to_owned()), "{name} listed twice");
    }
    let present: std::collections::BTreeSet<String> = std::fs::read_dir(FIXTURE_DIR)
        .unwrap()
        .map(|entry| {
            entry
                .unwrap()
                .file_name()
                .into_string()
                .expect("fixture names are UTF-8")
        })
        .filter(|name| name != "PROVENANCE")
        .collect();
    assert_eq!(
        present, recorded,
        "fixture files and PROVENANCE rows differ"
    );
}
