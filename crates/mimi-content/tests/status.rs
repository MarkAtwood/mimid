//! The `application/mimi-message-status` codec
//! (draft-mahy-mimi-message-status-02 §3-§5; bead mimid-1wgh.11.11.2).
//!
//! Fixture direction (AGENTS.md): decode, compare with the expected
//! value, re-encode, require byte-identical output. The draft's §5
//! example is hand-encoded by tests/fixtures/status/generate.py from
//! the specification, and the Phoenix receipt is an independent
//! implementation's complete mimiContent message, whose SinglePart is
//! the report.

use mimi_content::{
    MESSAGE_STATUS_CONTENT_TYPE, MessageId, MessageStatus, MessageStatusError, MessageStatusReport,
    MimiContent, Part, PerMessageStatus, UnknownStatus, is_message_status_content_type,
};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/status/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn phoenix(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/phoenix/{name}.cbor",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn id(bytes: &[u8; 32]) -> MessageId {
    MessageId(*bytes)
}

fn original() -> MessageId {
    id(&[
        0x01, 0x7c, 0xe5, 0x48, 0x37, 0x40, 0x4c, 0x36, 0x96, 0xe0, 0xc7, 0x47, 0xb9, 0x85, 0xcb,
        0x17, 0x27, 0x16, 0xd0, 0xed, 0x0a, 0x3d, 0x24, 0x9c, 0xa6, 0x3a, 0xce, 0x7d, 0x82, 0xa0,
        0x96, 0xf4,
    ])
}

fn reply() -> MessageId {
    id(&[
        0x01, 0x53, 0x54, 0x97, 0x3c, 0x2b, 0x65, 0xca, 0x93, 0x7b, 0xf1, 0xe0, 0x35, 0xae, 0x53,
        0xa5, 0xab, 0x80, 0xe9, 0x47, 0xaf, 0xa4, 0x3d, 0x46, 0x92, 0x0d, 0x42, 0x02, 0xe5, 0xcc,
        0x0b, 0x27,
    ])
}

fn mention() -> MessageId {
    id(&[
        0x01, 0x8d, 0x82, 0x5a, 0xdf, 0x9f, 0x6b, 0xe0, 0x0d, 0xca, 0xfc, 0x57, 0x04, 0xc4, 0x10,
        0x2f, 0x50, 0x22, 0xe7, 0x42, 0x19, 0xd0, 0xb6, 0x03, 0xe4, 0xba, 0x76, 0x22, 0x65, 0x40,
        0x42, 0xaf,
    ])
}

fn expiring() -> MessageId {
    id(&[
        0x01, 0xe5, 0x9d, 0xb8, 0x17, 0x39, 0x39, 0xfa, 0xcc, 0x2c, 0x8a, 0x4a, 0x0f, 0x0a, 0xe8,
        0xd0, 0xc7, 0xa1, 0x1a, 0x81, 0x23, 0x96, 0x26, 0x63, 0x0c, 0x94, 0x64, 0xa8, 0xd6, 0x71,
        0x7a, 0x03,
    ])
}

fn draft_example() -> MessageStatusReport {
    MessageStatusReport::new(vec![
        PerMessageStatus {
            message_id: original(),
            status: MessageStatus::Read,
        },
        PerMessageStatus {
            message_id: reply(),
            status: MessageStatus::Read,
        },
        PerMessageStatus {
            message_id: mention(),
            status: MessageStatus::Unread,
        },
        PerMessageStatus {
            message_id: expiring(),
            status: MessageStatus::Expired,
        },
    ])
}

#[test]
fn the_draft_section_5_example_decodes_and_re_encodes() {
    let bytes = fixture("draft-02-example.cbor");
    let decoded = MessageStatusReport::decode(&bytes).expect("draft example decodes");
    assert_eq!(decoded, draft_example());
    assert_eq!(decoded.encode(), bytes);
}

#[test]
fn the_phoenix_receipt_decodes_and_re_encodes() {
    // Phoenix's complete mimiContent message, then its SinglePart's
    // content: one status pair, read, for message 01 aa..aa (VALUES).
    let message = phoenix("receipt");
    let content = MimiContent::decode(&message).expect("mimi-content decodes");
    let Part::Single {
        content_type,
        content: report,
    } = &content.nested_part.part
    else {
        panic!("a SinglePart");
    };
    assert_eq!(content_type, MESSAGE_STATUS_CONTENT_TYPE);
    let decoded = MessageStatusReport::decode(report).expect("status decodes");
    let mut expected_id = [0xaa; 32];
    expected_id[0] = 0x01;
    assert_eq!(
        decoded,
        MessageStatusReport::new(vec![PerMessageStatus {
            message_id: MessageId(expected_id),
            status: MessageStatus::Read,
        }])
    );
    assert_eq!(decoded.encode(), report.clone());
    assert_eq!(content.encode().expect("re-encode"), message);
}

#[test]
fn unknown_statuses_7_through_255_are_kept() {
    let report = MessageStatusReport::new(vec![
        PerMessageStatus {
            message_id: original(),
            status: MessageStatus::Unknown(UnknownStatus::new(7).unwrap()),
        },
        PerMessageStatus {
            message_id: reply(),
            status: MessageStatus::Unknown(UnknownStatus::new(255).unwrap()),
        },
    ]);
    let encoded = report.encode();
    let decoded = MessageStatusReport::decode(&encoded).expect("unknown statuses decode");
    assert_eq!(decoded, report);
    assert_eq!(decoded.encode(), encoded);
}

#[test]
fn hostile_shapes_are_refused() {
    let one = |body: Vec<u8>| {
        let mut bytes = vec![0x81, 0x82, 0x58, 0x20];
        bytes.extend([0x11; 32]);
        bytes.extend(body);
        bytes
    };
    // trailing bytes
    let mut bytes = fixture("draft-02-example.cbor");
    bytes.push(0x00);
    assert!(matches!(
        MessageStatusReport::decode(&bytes),
        Err(MessageStatusError::TrailingBytes { count: 1 })
    ));
    // status 256, not a u8
    let bytes = one(vec![0x19, 0x01, 0x00]);
    assert!(matches!(
        MessageStatusReport::decode(&bytes),
        Err(MessageStatusError::StatusOutOfRange { value: 256, .. })
    ));
    // a negative status
    assert!(matches!(
        MessageStatusReport::decode(&one(vec![0x20])),
        Err(MessageStatusError::Cbor(
            mimi_content::DecodeError::UnexpectedType { .. }
        ))
    ));
    // messageId of 31 octets
    let mut bytes = vec![0x81, 0x82, 0x58, 0x1f];
    bytes.extend([0x11; 31]);
    bytes.push(0x02);
    assert!(matches!(
        MessageStatusReport::decode(&bytes),
        Err(MessageStatusError::Cbor(
            mimi_content::DecodeError::WrongLength { .. }
        ))
    ));
    // a PerMessageStatus with three elements
    let mut bytes = vec![0x81, 0x83, 0x58, 0x20];
    bytes.extend([0x11; 32]);
    bytes.extend([0x02, 0x00]);
    assert!(matches!(
        MessageStatusReport::decode(&bytes),
        Err(MessageStatusError::Cbor(
            mimi_content::DecodeError::WrongLength { .. }
        ))
    ));
    // an indefinite-length report
    let mut bytes = vec![0x9f, 0x82, 0x58, 0x20];
    bytes.extend([0x11; 32]);
    bytes.extend([0x02, 0xff]);
    assert!(matches!(
        MessageStatusReport::decode(&bytes),
        Err(MessageStatusError::Cbor(
            mimi_content::DecodeError::IndefiniteLength { .. }
        ))
    ));
    // a status not in shortest form
    assert!(matches!(
        MessageStatusReport::decode(&one(vec![0x18, 0x02])),
        Err(MessageStatusError::Cbor(
            mimi_content::DecodeError::NotShortestForm { .. }
        ))
    ));
    // a count the input cannot hold
    assert!(matches!(
        MessageStatusReport::decode(&[0x99, 0xff, 0xff]),
        Err(MessageStatusError::TooManyEntries { .. })
    ));
    // truncated in the status after a complete-looking message ID
    let mut bytes = vec![0x81, 0x82, 0x58, 0x20];
    bytes.extend([0x11; 31]);
    bytes.push(0x02);
    assert!(matches!(
        MessageStatusReport::decode(&bytes),
        Err(MessageStatusError::Cbor(
            mimi_content::DecodeError::Truncated
        ))
    ));
}

#[test]
fn the_media_type_essence_ignores_parameters_and_case() {
    assert!(is_message_status_content_type(MESSAGE_STATUS_CONTENT_TYPE));
    assert!(is_message_status_content_type(
        "Application/MIMI-Message-Status; charset=binary"
    ));
    assert!(!is_message_status_content_type("application/mimi-content"));
    assert!(!is_message_status_content_type("text/plain"));
}

#[test]
fn every_status_value_round_trips_and_unknown_starts_at_seven() {
    for value in 0..=6 {
        assert_eq!(UnknownStatus::new(value), None);
    }
    for value in 7..=u8::MAX {
        assert_eq!(UnknownStatus::new(value).unwrap().as_u8(), value);
    }
    for value in 0..=u8::MAX {
        let status = MessageStatus::from_u8(value);
        assert_eq!(status.as_u8(), value);
        let report = MessageStatusReport::new(vec![PerMessageStatus {
            message_id: original(),
            status,
        }]);
        let encoded = report.encode();
        assert_eq!(
            MessageStatusReport::decode(&encoded).unwrap(),
            report,
            "status {value}"
        );
    }
}
