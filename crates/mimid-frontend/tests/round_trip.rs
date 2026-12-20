//! Every request, every agent message, every change and every result
//! decodes back to itself. This only shows the two directions agree;
//! fixtures.rs ties them to bytes made outside the code.

use mimid_frontend::cbor::Value;
use mimid_frontend::result::{
    ActionResult, AnswerResult, BlobChunk, BlobInfo, BlobUpload, ConsentRequest, Credential,
    HistoryEntry, HistoryPage, Link, Outcome, RecordCounts, ScramChallenge, ScramFinal,
    ServiceReply,
};
use mimid_frontend::{
    AgentHello, AgentMessage, Answer, BodyType, Change, Changed, CredentialRevoked, Direction,
    ErrorCode, ErrorMessage, FrontEndHello, FrontEndMessage, Loaded, MessageExpiry, Op,
    OutgoingFile, Payload, Record, RecordEntry, RecordImage, RecordStub, RecordType, Records,
    Request, Role, RoleChange, Secret, SignalKind, TooOld, Topic,
};

fn stub(key: &str, room: Option<&str>) -> RecordStub {
    RecordStub {
        record_type: RecordType::Message,
        key: s(key),
        size: u64::MAX,
        room: room.map(s),
        extra: Vec::new(),
    }
}

fn s(t: &str) -> String {
    t.to_owned()
}

fn image(key: &str) -> RecordImage {
    RecordImage::new(Value::Map(vec![(
        Value::Text(s("key")),
        Value::Text(s(key)),
    )]))
    .unwrap()
}

#[allow(clippy::too_many_lines, reason = "one value per message type")]
fn ops() -> Vec<Op> {
    let users = || vec![s("mimi://a/u/b"), s("mimi://a/u/c")];
    vec![
        Op::Load,
        Op::Subscribe { from: 0 },
        Op::History {
            room: s("R"),
            message: None,
            time: Some(1_700_000_000_000),
            direction: Direction::After,
            limit: 1000,
        },
        Op::History {
            room: s("R"),
            message: None,
            time: None,
            direction: Direction::Before,
            limit: 0,
        },
        Op::AttachmentLink {
            message: s("M"),
            blob_id: s("B"),
            lifetime: 3600,
        },
        Op::BlobPut {
            upload: Some(4),
            size: Some(10),
            data: vec![9; 10],
            last: false,
        },
        Op::BlobGet {
            blob_id: s("B"),
            offset: 262_144,
        },
        Op::BlobInfo { blob_id: s("B") },
        Op::Service { text: s("help") },
        Op::Login {
            secret: Secret::new(b"x".to_vec()),
            source: None,
        },
        Op::ScramStart {
            client_first: b"n,,n=u,r=a".to_vec(),
            source: Some(s("[::1]:1")),
        },
        Op::ScramFinish {
            session: 2,
            client_final: Secret::new(b"c=biws,r=a,p=x".to_vec()),
        },
        Op::Ping,
        Op::RecordCounts,
        Op::CreateRoom {
            key: s("K"),
            name: s("n"),
            invite: users(),
            discoverable: None,
            open_join: None,
        },
        Op::CreateRoom {
            key: s("K"),
            name: s("n"),
            invite: Vec::new(),
            discoverable: Some(false),
            open_join: Some(true),
        },
        Op::OpenDirect {
            key: s("K"),
            user: s("mimi://a/u/b"),
        },
        Op::ChangeMembers {
            room: s("R"),
            invite: None,
            remove: Some(users()),
            roles: Some(vec![RoleChange {
                user: s("mimi://a/u/b"),
                role: Role::Member,
                extra: Vec::new(),
            }]),
            leave: Some(true),
        },
        Op::SetSubject {
            room: s("R"),
            subject: s("s"),
        },
        Op::Leave { room: s("R") },
        Op::ForgetRoom { room: s("R") },
        Op::HideRoom { room: s("R") },
        Op::Send {
            key: s("K"),
            room: s("R"),
            text: s("t"),
            body_type: None,
            files: None,
            expiry: Some(MessageExpiry {
                sender_expires_at: Some(1),
                burn_on_read: None,
                expires_after_read_seconds: Some(u64::from(u32::MAX)),
                extra: Vec::new(),
            }),
            in_reply_to: Some(s("M")),
            in_reply_to_version: Some(vec![1; 32]),
            topic: Topic::Id(s("topic")),
        },
        Op::Send {
            key: s("K"),
            room: s("R"),
            text: s(""),
            body_type: Some(BodyType::Markdown),
            files: Some(vec![OutgoingFile {
                blob_id: s("B"),
                media_type: s("image/png"),
                file_name: s("a.png"),
                extra: Vec::new(),
            }]),
            expiry: None,
            in_reply_to: None,
            in_reply_to_version: None,
            topic: Topic::OfReply,
        },
        Op::Edit {
            message: s("M"),
            text: s("t"),
            body_type: BodyType::Markdown,
        },
        Op::Retract { message: s("M") },
        Op::React {
            key: s("K"),
            message: s("M"),
            version: None,
            reaction: s("+1"),
        },
        Op::Unreact {
            message: s("M"),
            reaction: s("+1"),
        },
        Op::DeleteMessage { message: s("M") },
        Op::Ban {
            key: s("K"),
            room: s("R"),
            user: s("mimi://a/u/b"),
            reason: Some(s("spam")),
            expires_at: Some(5),
        },
        Op::SetBanTerms {
            ban: s("B"),
            reason: None,
            expires_at: None,
        },
        Op::Unban { ban: s("B") },
        Op::Kick {
            room: s("R"),
            users: users(),
        },
        Op::Report {
            messages: vec![s("M"), s("N")],
            reason: 255,
            note: s("n"),
        },
        Op::AddPerson {
            key: s("K"),
            user: s("mimi://a/u/b"),
            display_name: Some(s("Bob")),
        },
        Op::RenamePerson {
            person: s("P"),
            display_name: None,
        },
        Op::BlockPerson {
            person: s("P"),
            blocked: true,
        },
        Op::ForgetPerson { person: s("P") },
        Op::SetReadPosition {
            key: s("K"),
            room: s("R"),
            message: Some(s("M")),
            at: Some(7),
        },
        Op::ForgetReadPosition { key: s("K") },
        Op::SetMessageExpiry {
            room: s("R"),
            seconds: Some(60),
        },
        Op::MarkRead {
            message: s("M"),
            at: 8,
        },
        Op::Allow {
            user: s("mimi://a/u/b"),
        },
        Op::Deny {
            user: s("mimi://a/u/b"),
        },
        Op::Consents,
        Op::Devices,
        Op::ForgetDevice { device: s("D") },
        Op::AcceptInvite { number: 3 },
        Op::DeclineInvite { number: 4 },
        Op::StartCall {
            key: s("K"),
            parent: s("R"),
            among: Some(users()),
        },
        Op::SendCallSignal {
            room: s("R"),
            kind: SignalKind::Candidate,
            sdp: s("a=candidate"),
        },
        Op::LookupRoom {
            uri: s("mimi://b.example/r/club"),
            again: None,
        },
        Op::LookupRoom {
            uri: s("MIMI://B.Example/r/club"),
            again: Some(false),
        },
        Op::JoinCatalogueRoom {
            uri: s("mimi://b.example/r/club"),
        },
        Op::ForgetCatalogueRoom {
            uri: s("mimi://b.example/r/club"),
        },
        Op::SetRoomAccess {
            room: s("R"),
            discoverable: Some(true),
            open_join: None,
        },
        Op::SetRoomAccess {
            room: s("R"),
            discoverable: None,
            open_join: None,
        },
        Op::CredentialActive { credential: 7 },
        Op::CredentialActive { credential: -1 },
    ]
}

#[test]
fn every_request_round_trips() {
    let ops = ops();
    let mut named: Vec<&str> = ops.iter().map(Op::name).collect();
    named.sort_unstable();
    named.dedup();
    let mut all = Op::names().to_vec();
    all.sort_unstable();
    assert_eq!(named, all, "one op of every message type");
    for (id, op) in ops.into_iter().enumerate() {
        let message = FrontEndMessage::Request(Request {
            id: id as u64,
            op,
            extra: Vec::new(),
        });
        let bytes = message.encode();
        assert_eq!(FrontEndMessage::decode(&bytes), Ok(message));
    }
    let hello = FrontEndMessage::Hello(FrontEndHello {
        v: 1,
        front_end: s("xmpp"),
        instance: s("a"),
        credential: Secret::new(vec![0xff; 3]),
        extra: vec![(Value::Text(s("later")), Value::Bool(true))],
    });
    assert_eq!(FrontEndMessage::decode(&hello.encode()), Ok(hello));
}

fn changes() -> Vec<Change> {
    let k = || s("K");
    vec![
        Change::PersonAdded(k()),
        Change::PersonChanged(k()),
        Change::PersonForgotten(k()),
        Change::ClientAdded(k()),
        Change::ClientChanged(k()),
        Change::ClientForgotten(k()),
        Change::RoomAdded(k()),
        Change::RoomChanged(k()),
        Change::RoomLeft(k()),
        Change::RoomForgotten {
            key: k(),
            messages: vec![s("M")],
            bans: vec![s("B")],
        },
        Change::SystemChatAdded(k()),
        Change::SystemChatForgotten {
            key: k(),
            contact: s("C"),
            messages: Vec::new(),
        },
        Change::CallSignal {
            room: k(),
            sender: s("mimi://a/u/b"),
            kind: SignalKind::Answer,
            sdp: s("v=0"),
        },
        Change::MessageAdded(k()),
        Change::MessageChanged(k()),
        Change::MessageDeleted(k()),
        Change::MessageExpired(k()),
        Change::BanAdded(k()),
        Change::BanChanged(k()),
        Change::BanLifted(k()),
        Change::InvitePending(1),
        Change::InviteGone(u64::MAX),
        Change::ReadPositionMoved(k()),
        Change::ReadPositionForgotten(k()),
        // A room URI of 512 octets: the longest the catalogue keeps, past
        // any key (decision mimid-1wgh.345 item 3).
        Change::CatalogueChanged(format!("mimi://b.example/r/{}", "x".repeat(494))),
    ]
}

#[test]
fn every_agent_message_and_change_round_trips() {
    let changes = changes();
    assert_eq!(changes.len(), 25, "mimid-agent-store's Change has 25");
    let mut messages: Vec<AgentMessage> = changes
        .into_iter()
        .enumerate()
        .map(|(seq, change)| {
            AgentMessage::Changed(Changed {
                seq: seq as u64,
                change,
                record: (seq % 3 == 0).then(|| image("K")),
                stub: (seq % 3 == 1).then(|| stub("K", (seq % 2 == 0).then_some("R"))),
                extra: Vec::new(),
            })
        })
        .collect();
    messages.extend([
        AgentMessage::Hello(AgentHello {
            v: 1,
            boot: [0xff; 16],
            user: s("mimi://a/u/a"),
            extra: Vec::new(),
        }),
        AgentMessage::Records(Records {
            id: 1,
            records: vec![
                RecordEntry::Record(Record {
                    record_type: RecordType::Account,
                    record: image("A"),
                    extra: Vec::new(),
                }),
                RecordEntry::Stub(stub("M", Some("R"))),
                RecordEntry::Record(Record {
                    record_type: RecordType::Invite,
                    record: image("I"),
                    extra: Vec::new(),
                }),
                RecordEntry::Record(Record {
                    record_type: RecordType::Catalogue,
                    record: image("mimi://b.example/r/club"),
                    extra: Vec::new(),
                }),
                RecordEntry::Stub(RecordStub {
                    extra: vec![(Value::Text(s("zz")), Value::Null)],
                    ..stub("N", None)
                }),
            ],
            extra: Vec::new(),
        }),
        AgentMessage::Records(Records {
            id: 1,
            records: Vec::new(),
            extra: Vec::new(),
        }),
        AgentMessage::Loaded(Loaded {
            id: 1,
            seq: 0,
            extra: Vec::new(),
        }),
        AgentMessage::TooOld(TooOld {
            id: 2,
            extra: Vec::new(),
        }),
        AgentMessage::Answer(Answer {
            id: 3,
            result: Some(Payload::new(Value::Text(s("mimi://a/r/x"))).unwrap()),
            extra: Vec::new(),
        }),
        AgentMessage::Error(ErrorMessage {
            id: Some(4),
            code: ErrorCode::NotAllowed,
            text: Some(s("canBan")),
            capability: None,
            hub: false,
            extra: Vec::new(),
        }),
        AgentMessage::Error(ErrorMessage {
            id: Some(5),
            code: ErrorCode::NotAllowed,
            text: None,
            capability: Some("c".repeat(mimid_frontend::MAX_CAPABILITY_LEN)),
            hub: false,
            extra: Vec::new(),
        }),
        AgentMessage::Error(ErrorMessage {
            id: None,
            code: ErrorCode::Refused,
            text: None,
            capability: None,
            hub: true,
            extra: Vec::new(),
        }),
        AgentMessage::CredentialRevoked(CredentialRevoked {
            credential: i64::MIN,
            extra: Vec::new(),
        }),
        AgentMessage::CredentialRevoked(CredentialRevoked {
            credential: i64::MAX,
            extra: Vec::new(),
        }),
    ]);
    for message in messages {
        let bytes = message.encode();
        assert_eq!(AgentMessage::decode(&bytes), Ok(message));
    }
}

fn round<T: AnswerResult + PartialEq + std::fmt::Debug>(value: T) {
    let answer = AgentMessage::Answer(Answer {
        id: 1,
        result: Some(value.to_payload()),
        extra: Vec::new(),
    });
    let AgentMessage::Answer(decoded) = AgentMessage::decode(&answer.encode()).unwrap() else {
        panic!("not an Answer");
    };
    assert_eq!(T::from_payload(decoded.result.unwrap()), Ok(value));
}

#[test]
fn every_result_round_trips() {
    round(HistoryPage {
        messages: vec![
            HistoryEntry::Message(image("M")),
            HistoryEntry::Stub(stub("M2", Some("R"))),
            HistoryEntry::Stub(stub("M3", None)),
        ],
        more: true,
        extra: Vec::new(),
    });
    round(Link {
        url: s("http://127.0.0.1/attachment/x"),
        extra: Vec::new(),
    });
    round(BlobUpload {
        upload: 9,
        extra: Vec::new(),
    });
    round(BlobInfo {
        blob_id: s("B"),
        size: 3,
        sha256: [7; 32],
        extra: Vec::new(),
    });
    round(BlobChunk {
        data: vec![1, 2],
        size: 2,
        extra: Vec::new(),
    });
    round(ServiceReply {
        lines: vec![s("a"), s("")],
        extra: Vec::new(),
    });
    round(Credential {
        id: -5,
        name: s("phone"),
        extra: Vec::new(),
    });
    round(ScramChallenge {
        session: 1,
        server_first: b"r=a,s=b,i=4096".to_vec(),
        extra: Vec::new(),
    });
    round(ScramFinal {
        credential: Credential {
            id: 1,
            name: s("agent"),
            extra: Vec::new(),
        },
        server_final: b"v=x".to_vec(),
        extra: Vec::new(),
    });
    round(RecordCounts {
        rooms_active: 1,
        rooms_leaving: 2,
        rooms_left: 3,
        messages: 4,
        people: 5,
        invites_pending: 6,
        change_feed_at: 7,
        extra: Vec::new(),
    });
    round(ActionResult::default());
    round(ActionResult {
        outcome: Some(Outcome::Accepted),
        record: Some(image("M")),
        changed: Some(false),
        value: Some(Payload::new(Value::Array(vec![Value::Null])).unwrap()),
        extra: Vec::new(),
    });
    round(ActionResult {
        outcome: Some(Outcome::ConsentRequested),
        value: Some(
            Payload::new(
                ConsentRequest {
                    user: s("mimi://a/u/b"),
                    room: s("mimi://a/r/one"),
                    already_pending: false,
                }
                .to_value(),
            )
            .unwrap(),
        ),
        ..ActionResult::default()
    });
}
