//! The hand-encoded fixtures (tests/fixtures/PROVENANCE): decode, compare
//! with the value written out here, encode again, require the same bytes.
//! A fixture to be refused is required to be refused, with its reason.

use mimid_frontend::cbor::Value;
use mimid_frontend::result::{
    ActionResult, AnswerResult, ConsentRequest, HistoryEntry, HistoryPage, Outcome, ScramChallenge,
};
use mimid_frontend::{
    AgentHello, AgentMessage, Answer, Change, Changed, CredentialRevoked, DecodeError, Direction,
    ErrorCode, ErrorMessage, FrontEndHello, FrontEndMessage, Loaded, MessageExpiry, Op,
    OutgoingFile, Payload, Record, RecordEntry, RecordImage, RecordStub, RecordType, Records,
    Request, Role, RoleChange, Secret, SignalKind, TooOld, Topic,
};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let digits: String = text
        .lines()
        .map(|line| line.split(';').next().unwrap_or(""))
        .collect::<String>()
        .split_whitespace()
        .collect();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

fn front_end(name: &str, expected: FrontEndMessage) {
    let bytes = fixture(name);
    let decoded = FrontEndMessage::decode(&bytes).unwrap();
    assert_eq!(decoded, expected, "{name}");
    assert_eq!(decoded.encode(), bytes, "{name} re-encoded");
}

fn agent(name: &str, expected: AgentMessage) {
    let bytes = fixture(name);
    let decoded = AgentMessage::decode(&bytes).unwrap();
    assert_eq!(decoded, expected, "{name}");
    assert_eq!(decoded.encode(), bytes, "{name} re-encoded");
}

fn request(id: u64, op: Op) -> FrontEndMessage {
    FrontEndMessage::Request(Request {
        id,
        op,
        extra: Vec::new(),
    })
}

fn text(t: &str) -> Value {
    Value::Text(t.to_owned())
}

fn image(pairs: &[(&str, Value)]) -> RecordImage {
    RecordImage::new(Value::Map(
        pairs.iter().map(|(k, v)| (text(k), v.clone())).collect(),
    ))
    .unwrap()
}

#[test]
fn front_end_hello() {
    front_end(
        "front-end-hello.hex",
        FrontEndMessage::Hello(FrontEndHello {
            v: 1,
            front_end: "irc".to_owned(),
            instance: "irc-1".to_owned(),
            credential: Secret::new(b"token".to_vec()),
            extra: Vec::new(),
        }),
    );
}

/// Version 2 (decision mimid-1wgh.382): both hellos at v 2, the request
/// it added and its answer. Version 3 (decision mimid-1wgh.369) reads
/// its hellos; a hello of v 4 is refused.
#[test]
fn version_2_and_credential_active() {
    front_end(
        "front-end-hello-v2.hex",
        FrontEndMessage::Hello(FrontEndHello {
            v: 2,
            front_end: "irc".to_owned(),
            instance: "irc-1".to_owned(),
            credential: Secret::new(b"token".to_vec()),
            extra: Vec::new(),
        }),
    );
    agent(
        "agent-hello-v2.hex",
        AgentMessage::Hello(AgentHello {
            v: 2,
            boot: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            user: "mimi://a.example/u/alice".to_owned(),
            extra: Vec::new(),
        }),
    );
    front_end(
        "credential-active.hex",
        request(9, Op::CredentialActive { credential: -2 }),
    );
    agent(
        "answer-credential-active.hex",
        AgentMessage::Answer(Answer {
            id: 9,
            result: Some(Payload::new(Value::Bool(false)).unwrap()),
            extra: Vec::new(),
        }),
    );
    front_end(
        "front-end-hello-v3.hex",
        FrontEndMessage::Hello(FrontEndHello {
            v: 3,
            front_end: "irc".to_owned(),
            instance: "irc-1".to_owned(),
            credential: Secret::new(b"token".to_vec()),
            extra: Vec::new(),
        }),
    );
    agent(
        "agent-hello-v3.hex",
        AgentMessage::Hello(AgentHello {
            v: 3,
            boot: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            user: "mimi://a.example/u/alice".to_owned(),
            extra: Vec::new(),
        }),
    );
    let refused = FrontEndMessage::decode(&fixture("front-end-hello-v4.hex")).unwrap_err();
    assert_eq!(refused.id, None);
    assert_eq!(refused.error, DecodeError::UnknownVersion(4));
}

#[test]
fn load_and_subscribe() {
    front_end("load.hex", request(1, Op::Load));
    front_end("subscribe.hex", request(2, Op::Subscribe { from: 300 }));
    front_end("ping.hex", request(14, Op::Ping));
}

#[test]
fn send_with_a_file_an_expiry_and_no_topic() {
    front_end(
        "send.hex",
        request(
            7,
            Op::Send {
                key: "K1".to_owned(),
                room: "R1".to_owned(),
                text: "hi".to_owned(),
                body_type: None,
                files: Some(vec![OutgoingFile {
                    blob_id: "B1".to_owned(),
                    media_type: "text/plain".to_owned(),
                    file_name: String::new(),
                    extra: Vec::new(),
                }]),
                expiry: Some(MessageExpiry {
                    sender_expires_at: None,
                    burn_on_read: Some(true),
                    expires_after_read_seconds: None,
                    extra: Vec::new(),
                }),
                in_reply_to: None,
                in_reply_to_version: None,
                topic: Topic::Absent,
            },
        ),
    );
}

#[test]
fn change_members() {
    front_end(
        "change-members.hex",
        request(
            8,
            Op::ChangeMembers {
                room: "R1".to_owned(),
                invite: Some(vec!["mimi://a/u/b".to_owned()]),
                remove: None,
                roles: Some(vec![RoleChange {
                    user: "mimi://a/u/c".to_owned(),
                    role: Role::Admin,
                    extra: Vec::new(),
                }]),
                leave: Some(false),
            },
        ),
    );
}

#[test]
fn history() {
    front_end(
        "history.hex",
        request(
            9,
            Op::History {
                room: "R1".to_owned(),
                message: Some("M1".to_owned()),
                time: None,
                direction: Direction::Before,
                limit: 50,
            },
        ),
    );
}

#[test]
fn blob_put() {
    front_end(
        "blob-put.hex",
        request(
            10,
            Op::BlobPut {
                upload: None,
                size: None,
                data: vec![0, 1, 2],
                last: true,
            },
        ),
    );
}

#[test]
fn login_and_scram_start() {
    front_end(
        "login.hex",
        request(
            11,
            Op::Login {
                secret: Secret::new(b"abcd-efgh".to_vec()),
                source: Some("127.0.0.1:6667".to_owned()),
            },
        ),
    );
    front_end(
        "scram-start.hex",
        request(
            12,
            Op::ScramStart {
                client_first: b"n,,n=u,r=abc".to_vec(),
                source: None,
            },
        ),
    );
}

#[test]
fn report() {
    front_end(
        "report.hex",
        request(
            13,
            Op::Report {
                messages: vec!["M1".to_owned()],
                reason: 2,
                note: String::new(),
            },
        ),
    );
}

/// Text is data: NUL, a bidi override and a zero-width space are carried
/// as they are, and written back.
#[test]
fn service_text_with_nul_bidi_and_zero_width_is_kept() {
    front_end(
        "service-hostile-text.hex",
        request(
            15,
            Op::Service {
                text: "a\u{0}\u{202e}\u{200b}".to_owned(),
            },
        ),
    );
}

#[test]
fn agent_hello() {
    agent(
        "agent-hello.hex",
        AgentMessage::Hello(AgentHello {
            v: 1,
            boot: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            user: "mimi://a.example/u/alice".to_owned(),
            extra: Vec::new(),
        }),
    );
}

#[test]
fn records_and_loaded() {
    agent(
        "records.hex",
        AgentMessage::Records(Records {
            id: 1,
            records: vec![RecordEntry::Record(Record {
                record_type: RecordType::Room,
                record: image(&[
                    ("n", Value::Nint(1)),
                    ("key", text("R1")),
                    ("name", text("x")),
                ]),
                extra: Vec::new(),
            })],
            extra: Vec::new(),
        }),
    );
    agent(
        "records-stub.hex",
        AgentMessage::Records(Records {
            id: 1,
            records: vec![RecordEntry::Stub(RecordStub {
                record_type: RecordType::Message,
                key: "M1".to_owned(),
                size: 1_048_577,
                room: Some("R1".to_owned()),
                extra: Vec::new(),
            })],
            extra: Vec::new(),
        }),
    );
    agent(
        "loaded.hex",
        AgentMessage::Loaded(Loaded {
            id: 1,
            seq: 300,
            extra: Vec::new(),
        }),
    );
}

#[test]
fn changed() {
    agent(
        "changed-message-added.hex",
        AgentMessage::Changed(Changed {
            seq: 301,
            change: Change::MessageAdded("M1".to_owned()),
            record: Some(image(&[
                ("key", text("M1")),
                ("room", text("R1")),
                ("text", text("hi")),
            ])),
            stub: None,
            extra: Vec::new(),
        }),
    );
    agent(
        "changed-room-forgotten.hex",
        AgentMessage::Changed(Changed {
            seq: 302,
            change: Change::RoomForgotten {
                key: "R1".to_owned(),
                messages: vec!["M1".to_owned()],
                bans: Vec::new(),
            },
            record: None,
            stub: None,
            extra: Vec::new(),
        }),
    );
    agent(
        "changed-stub.hex",
        AgentMessage::Changed(Changed {
            seq: 304,
            change: Change::PersonChanged("P1".to_owned()),
            record: None,
            stub: Some(RecordStub {
                record_type: RecordType::Person,
                key: "P1".to_owned(),
                size: 1_048_600,
                room: None,
                extra: Vec::new(),
            }),
            extra: Vec::new(),
        }),
    );
    agent(
        "changed-call-signal.hex",
        AgentMessage::Changed(Changed {
            seq: 303,
            change: Change::CallSignal {
                room: "R2".to_owned(),
                sender: "mimi://a/u/b".to_owned(),
                kind: SignalKind::Offer,
                sdp: "v=0".to_owned(),
            },
            record: None,
            stub: None,
            extra: Vec::new(),
        }),
    );
    agent(
        "too-old.hex",
        AgentMessage::TooOld(TooOld {
            id: 2,
            extra: Vec::new(),
        }),
    );
}

#[test]
fn answers() {
    let challenge = ScramChallenge {
        session: 1,
        server_first: b"r=abcxyz,s=AAAA,i=4096".to_vec(),
        extra: Vec::new(),
    };
    agent(
        "answer-scram-challenge.hex",
        AgentMessage::Answer(Answer {
            id: 12,
            result: Some(challenge.to_payload()),
            extra: Vec::new(),
        }),
    );
    let bytes = fixture("answer-scram-challenge.hex");
    let AgentMessage::Answer(answer) = AgentMessage::decode(&bytes).unwrap() else {
        panic!("not an Answer");
    };
    assert_eq!(
        ScramChallenge::from_payload(answer.result.unwrap()),
        Ok(challenge)
    );

    let queued = ActionResult {
        outcome: Some(Outcome::Queued),
        ..ActionResult::default()
    };
    agent(
        "answer-action-queued.hex",
        AgentMessage::Answer(Answer {
            id: 8,
            result: Some(queued.to_payload()),
            extra: Vec::new(),
        }),
    );
}

/// An ActionResult whose outcome is consentRequested carries the
/// pending request, one or a batch, in its value (decision
/// mimid-1wgh.369).
#[test]
fn consent_requested_action_results() {
    let one = ConsentRequest {
        user: "mimi://a/u/b".to_owned(),
        room: "mimi://a/r/one".to_owned(),
        already_pending: false,
    };
    let single = ActionResult {
        outcome: Some(Outcome::ConsentRequested),
        value: Some(Payload::new(one.to_value()).unwrap()),
        ..ActionResult::default()
    };
    // The result map's members in their wire order: the encoder's
    // canonical order is value (5) before outcome (7).
    let wire = |value: Value| {
        Payload::new(Value::Map(vec![
            (text("value"), value),
            (text("outcome"), text("consentRequested")),
        ]))
        .unwrap()
    };
    let bytes = fixture("answer-action-consent-requested.hex");
    let decoded = AgentMessage::decode(&bytes).unwrap();
    let expected = AgentMessage::Answer(Answer {
        id: 8,
        result: Some(wire(one.to_value())),
        extra: Vec::new(),
    });
    assert_eq!(decoded, expected);
    assert_eq!(decoded.encode(), bytes);
    let AgentMessage::Answer(decoded) = decoded else {
        panic!("not an Answer");
    };
    assert_eq!(
        ActionResult::from_payload(decoded.result.unwrap()),
        Ok(single)
    );

    let two = ConsentRequest {
        user: "mimi://a/u/c".to_owned(),
        room: "mimi://a/r/two".to_owned(),
        already_pending: true,
    };
    let batch = ActionResult {
        outcome: Some(Outcome::ConsentRequested),
        value: Some(
            Payload::new(Value::Map(vec![(
                text("pendingConsents"),
                Value::Array(vec![one.to_value(), two.to_value()]),
            )]))
            .unwrap(),
        ),
        ..ActionResult::default()
    };
    let bytes = fixture("answer-action-consent-batch.hex");
    let decoded = AgentMessage::decode(&bytes).unwrap();
    let expected = AgentMessage::Answer(Answer {
        id: 9,
        result: Some(wire(Value::Map(vec![(
            text("pendingConsents"),
            Value::Array(vec![one.to_value(), two.to_value()]),
        )]))),
        extra: Vec::new(),
    });
    assert_eq!(decoded, expected);
    assert_eq!(decoded.encode(), bytes);
    let AgentMessage::Answer(decoded) = decoded else {
        panic!("not an Answer");
    };
    assert_eq!(
        ActionResult::from_payload(decoded.result.unwrap()),
        Ok(batch)
    );
}

/// A History page holding an image and the stub of a message too large
/// for a frame (decision mimid-1wgh.346): read as the page written out
/// here, and written back byte for byte.
#[test]
fn a_history_page_with_a_stub() {
    let page = HistoryPage {
        messages: vec![
            HistoryEntry::Message(image(&[
                ("key", text("M1")),
                ("room", text("R1")),
                ("text", text("hi")),
            ])),
            HistoryEntry::Stub(RecordStub {
                record_type: RecordType::Message,
                key: "M2".to_owned(),
                size: 1_048_577,
                room: Some("R1".to_owned()),
                extra: Vec::new(),
            }),
        ],
        more: true,
        extra: Vec::new(),
    };
    let bytes = fixture("answer-history-stub.hex");
    let message = AgentMessage::decode(&bytes).unwrap();
    assert_eq!(message.encode(), bytes, "the Answer re-encoded");
    let AgentMessage::Answer(answer) = message else {
        panic!("not an Answer");
    };
    assert_eq!((answer.id, answer.extra.len()), (9, 0));
    let decoded = HistoryPage::from_payload(answer.result.unwrap()).unwrap();
    assert_eq!(decoded, page);
    let again = AgentMessage::Answer(Answer {
        id: 9,
        result: Some(decoded.to_payload()),
        extra: Vec::new(),
    });
    assert_eq!(again.encode(), bytes, "the page re-encoded");
}

/// A member version 1 does not name is kept and written back.
#[test]
fn an_unknown_member_round_trips() {
    agent(
        "answer-unknown-member.hex",
        AgentMessage::Answer(Answer {
            id: 5,
            result: None,
            extra: vec![(text("zz"), Value::Array(vec![Value::Uint(1), text("x")]))],
        }),
    );
}

#[test]
fn error_and_credential_revoked() {
    agent(
        "error-busy.hex",
        AgentMessage::Error(ErrorMessage {
            id: None,
            code: ErrorCode::Busy,
            text: Some("irc-1 is connected".to_owned()),
            capability: None,
            hub: false,
            extra: Vec::new(),
        }),
    );
    agent(
        "error-not-allowed-capability.hex",
        AgentMessage::Error(ErrorMessage {
            id: Some(7),
            code: ErrorCode::NotAllowed,
            text: Some("not permitted".to_owned()),
            capability: Some("canChangeRoomMembershipStyle".to_owned()),
            hub: false,
            extra: Vec::new(),
        }),
    );
    agent(
        "error-refused-hub.hex",
        AgentMessage::Error(ErrorMessage {
            id: Some(8),
            code: ErrorCode::Refused,
            text: Some("Commit was refused: notAllowed".to_owned()),
            capability: None,
            hub: true,
            extra: Vec::new(),
        }),
    );
    agent(
        "credential-revoked.hex",
        AgentMessage::CredentialRevoked(CredentialRevoked {
            credential: 3,
            extra: Vec::new(),
        }),
    );
}

#[test]
fn a_capability_with_another_code_is_refused() {
    let error = AgentMessage::decode(&fixture("error-capability-refused.hex")).unwrap_err();
    assert_eq!(error.id, None);
    assert_eq!(error.error, DecodeError::Invalid("capability"));
}

#[test]
fn a_record_image_with_ext_is_refused() {
    let error = AgentMessage::decode(&fixture("records-ext.hex")).unwrap_err();
    assert_eq!(error.id, Some(1));
    assert_eq!(error.error, DecodeError::NotARecordImage("has ext"));
}

#[test]
fn keys_out_of_order_are_refused() {
    let error = FrontEndMessage::decode(&fixture("noncanonical-ping.hex")).unwrap_err();
    assert_eq!(error.error, DecodeError::NotCanonical);
}

#[test]
fn an_unknown_type_is_refused_with_its_id() {
    let error = FrontEndMessage::decode(&fixture("unknown-type.hex")).unwrap_err();
    assert_eq!(error.id, Some(1));
    assert_eq!(
        error.error,
        DecodeError::UnknownType("Frobnicate".to_owned())
    );
    assert!(matches!(
        AgentMessage::decode(&fixture("unknown-type.hex"))
            .unwrap_err()
            .error,
        DecodeError::UnknownType(_)
    ));
}

/// A frame sent the wrong way is no message of that end.
#[test]
fn each_end_refuses_the_other_ends_messages() {
    assert!(matches!(
        AgentMessage::decode(&fixture("ping.hex"))
            .unwrap_err()
            .error,
        DecodeError::UnknownType(_)
    ));
    assert!(matches!(
        FrontEndMessage::decode(&fixture("loaded.hex"))
            .unwrap_err()
            .error,
        DecodeError::UnknownType(_)
    ));
    assert!(matches!(
        FrontEndMessage::decode(&fixture("agent-hello.hex"))
            .unwrap_err()
            .error,
        DecodeError::UnknownType(_)
    ));
}

/// Every fixture is a whole frame body: framed, it is cut back out whole.
#[test]
fn fixtures_survive_framing() {
    let mut reader = mimid_frontend::frame::Reader::new();
    let bytes = fixture("send.hex");
    let framed = mimid_frontend::frame::encode(&bytes).unwrap();
    assert_eq!(&framed[..4], &(bytes.len() as u32).to_be_bytes());
    reader.push(&framed);
    assert_eq!(reader.next_frame(), Ok(Some(bytes)));
}

#[test]
fn a_payload_built_by_hand_checks_its_keys() {
    assert!(Payload::new(Value::Map(vec![(Value::Uint(1), Value::Null)])).is_err());
}

// ---- The catalogue and room access (bead mimid-7n7n.41.12; decision
// mimid-1wgh.345) ----

const CLUB: &str = "mimi://b.example/r/club";

#[test]
fn catalogue_requests() {
    front_end(
        "create-room-access.hex",
        request(
            20,
            Op::CreateRoom {
                key: "R5".to_owned(),
                name: "club".to_owned(),
                invite: Vec::new(),
                discoverable: Some(true),
                open_join: Some(true),
            },
        ),
    );
    front_end(
        "lookup-room.hex",
        request(
            21,
            Op::LookupRoom {
                uri: CLUB.to_owned(),
                again: Some(true),
            },
        ),
    );
    front_end(
        "join-catalogue-room.hex",
        request(
            22,
            Op::JoinCatalogueRoom {
                uri: CLUB.to_owned(),
            },
        ),
    );
    front_end(
        "forget-catalogue-room.hex",
        request(
            23,
            Op::ForgetCatalogueRoom {
                uri: CLUB.to_owned(),
            },
        ),
    );
    front_end(
        "set-room-access.hex",
        request(
            24,
            Op::SetRoomAccess {
                room: "R5".to_owned(),
                discoverable: Some(false),
                open_join: None,
            },
        ),
    );
}

fn map(pairs: &[(&str, Value)]) -> Value {
    Value::Map(pairs.iter().map(|(k, v)| (text(k), v.clone())).collect())
}

/// The room row of the catalogue fixtures, met once at 1700000000.
fn club_room() -> Value {
    map(&[
        ("uri", text(CLUB)),
        ("lastMet", Value::Uint(1_700_000_000)),
        ("firstMet", Value::Uint(1_700_000_000)),
    ])
}

#[test]
fn catalogue_records_and_changes() {
    agent(
        "records-catalogue.hex",
        AgentMessage::Records(Records {
            id: 2,
            records: vec![RecordEntry::Record(Record {
                record_type: RecordType::Catalogue,
                record: image(&[
                    ("room", club_room()),
                    (
                        "sightings",
                        Value::Array(vec![map(&[
                            ("at", Value::Uint(1_700_000_000)),
                            ("id", Value::Uint(3)),
                            ("uri", text(CLUB)),
                            ("kind", text("member")),
                        ])]),
                    ),
                ]),
                extra: Vec::new(),
            })],
            extra: Vec::new(),
        }),
    );
    let details = map(&[
        ("uri", text(CLUB)),
        ("epoch", Value::Uint(7)),
        (
            "record",
            map(&[
                ("users", Value::Uint(3)),
                ("leaves", Value::Uint(4)),
                ("outcome", text("room")),
                ("openJoin", Value::Bool(true)),
                ("roomName", text("Club")),
                ("roomPolicy", Value::Bool(true)),
                ("discoverable", Value::Bool(true)),
            ]),
        ),
        ("source", text("fetched")),
        ("fetchedAt", Value::Uint(1_700_000_200)),
    ]);
    let sighting = map(&[
        ("at", Value::Uint(1_700_000_000)),
        ("by", text("mimi://b.example/u/bob")),
        ("id", Value::Uint(0)),
        ("uri", text(CLUB)),
        ("kind", text("message")),
        ("name", text("Club")),
        ("message", text("M1")),
    ]);
    agent(
        "changed-catalogue.hex",
        AgentMessage::Changed(Changed {
            seq: 302,
            change: Change::CatalogueChanged(CLUB.to_owned()),
            record: Some(image(&[
                ("room", club_room()),
                ("details", details),
                ("sightings", Value::Array(vec![sighting])),
            ])),
            stub: None,
            extra: Vec::new(),
        }),
    );
    agent(
        "changed-catalogue-gone.hex",
        AgentMessage::Changed(Changed {
            seq: 303,
            change: Change::CatalogueChanged(CLUB.to_owned()),
            record: None,
            stub: None,
            extra: Vec::new(),
        }),
    );
}
