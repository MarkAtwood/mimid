//! Hostile frames: each limit at and one past its value, and every kind
//! of input the strict decoder refuses, each refused with its reason and
//! none panicking.

use mimid_frontend::cbor::{self, CborError, MAX_DEPTH, Value};
use mimid_frontend::frame::{self, FrameError, Reader};
use mimid_frontend::result::{
    ActionResult, AnswerResult, BlobChunk, HistoryEntry, HistoryPage, ServiceReply,
};
use mimid_frontend::{
    AgentMessage, Answer, BLOB_CHUNK_LEN, DecodeError, ErrorCode, FRAME_PREFIX_LEN,
    FrontEndMessage, MAX_CAPABILITY_LEN, MAX_FRAME_LEN, MAX_FRONT_END_LEN, MAX_INSTANCE_LEN,
    MAX_KEY_LEN, MAX_LIST_LEN, MAX_RECORD_DEPTH, MAX_SCRAM_LEN, MAX_SECRET_LEN, OLDEST_VERSION, Op,
    Payload, RecordEntry, Request, VERSION,
};

fn text(t: &str) -> Value {
    Value::Text(t.to_owned())
}

/// A frame body of `pairs`, keys sorted by [`cbor::encode`].
fn body(pairs: &[(&str, Value)]) -> Vec<u8> {
    cbor::encode(&Value::Map(
        pairs.iter().map(|(k, v)| (text(k), v.clone())).collect(),
    ))
}

/// A request of type `t`, id 1, with `pairs`.
fn request(t: &str, pairs: &[(&str, Value)]) -> Vec<u8> {
    let mut all = vec![("t", text(t)), ("id", Value::Uint(1))];
    all.extend(pairs.iter().cloned());
    body(&all)
}

fn front_end_error(bytes: &[u8]) -> DecodeError {
    FrontEndMessage::decode(bytes).unwrap_err().error
}

fn agent_error(bytes: &[u8]) -> DecodeError {
    AgentMessage::decode(bytes).unwrap_err().error
}

fn hello(pairs: &[(&str, Value)]) -> Vec<u8> {
    let mut all = vec![
        ("t", text("FrontEndHello")),
        ("v", Value::Uint(1)),
        ("frontEnd", text("irc")),
        ("instance", text("irc-1")),
        ("credential", Value::Bytes(b"token".to_vec())),
    ];
    for (k, v) in pairs {
        all.retain(|(key, _)| key != k);
        all.push((k, v.clone()));
    }
    body(&all)
}

// --- Framing --------------------------------------------------------------

#[test]
fn a_frame_at_the_limit_is_read_and_one_past_it_is_refused_unread() {
    let mut reader = Reader::new();
    reader.push(&(MAX_FRAME_LEN as u32).to_be_bytes());
    assert_eq!(reader.next_frame(), Ok(None));
    assert_eq!(reader.wanted(), MAX_FRAME_LEN);

    let mut reader = Reader::new();
    reader.push(&(MAX_FRAME_LEN as u32 + 1).to_be_bytes());
    assert_eq!(
        reader.next_frame(),
        Err(FrameError::TooLarge(MAX_FRAME_LEN as u32 + 1))
    );
    // Refused on its four octets, holding none of the body, and failed
    // for good: what follows is not read.
    assert_eq!(reader.buffered(), 0);
    reader.push(&[0; 64]);
    assert_eq!(reader.buffered(), 0);
    assert!(reader.next_frame().is_err());
}

#[test]
fn a_huge_declared_frame_length_is_refused_at_its_prefix() {
    let mut reader = Reader::new();
    reader.push(&[0xff, 0xff, 0xff, 0xff, 0xa0]);
    assert_eq!(reader.next_frame(), Err(FrameError::TooLarge(u32::MAX)));
    assert_eq!(reader.buffered(), 0);
}

#[test]
fn an_empty_frame_and_a_truncated_prefix() {
    let mut reader = Reader::new();
    reader.push(&[0, 0, 0, 0]);
    assert_eq!(reader.next_frame(), Err(FrameError::Empty));

    let mut reader = Reader::new();
    reader.push(&[0, 0, 1]);
    assert_eq!(reader.next_frame(), Ok(None));
    assert_eq!(reader.wanted(), FRAME_PREFIX_LEN - 3);

    assert_eq!(frame::encode(&[]), Err(FrameError::Empty));
    assert_eq!(
        frame::encode(&vec![0; MAX_FRAME_LEN + 1]),
        Err(FrameError::TooLarge(MAX_FRAME_LEN as u32 + 1))
    );
}

/// A `Service` frame body of exactly `len` octets.
fn service_of_len(len: usize) -> Vec<u8> {
    let base = request("Service", &[("text", text(""))]).len();
    // A text of n octets has a head of 1, 2, 3 or 5 octets.
    let head = |n: usize| match n {
        0..24 => 1,
        24..256 => 2,
        256..65_536 => 3,
        _ => 5,
    };
    let mut n = len - base;
    while base - 1 + head(n) + n > len {
        n -= 1;
    }
    let bytes = request("Service", &[("text", text(&"a".repeat(n)))]);
    assert_eq!(bytes.len(), len);
    bytes
}

#[test]
fn a_body_at_the_limit_decodes_and_one_past_it_is_refused() {
    let at = service_of_len(MAX_FRAME_LEN);
    let message = FrontEndMessage::decode(&at).unwrap();
    assert!(message.to_frame().is_ok());

    let past = service_of_len(MAX_FRAME_LEN + 1);
    assert_eq!(
        front_end_error(&past),
        DecodeError::TooLarge(MAX_FRAME_LEN + 1)
    );
    assert_eq!(agent_error(&past), DecodeError::TooLarge(MAX_FRAME_LEN + 1));
    // The sender cannot frame it either.
    let FrontEndMessage::Request(Request {
        op: Op::Service { text },
        ..
    }) = message
    else {
        panic!("not a Service");
    };
    let over = FrontEndMessage::Request(Request {
        id: 1,
        op: Op::Service {
            text: format!("{text}a"),
        },
        extra: Vec::new(),
    });
    assert!(matches!(over.to_frame(), Err(FrameError::TooLarge(_))));
}

// --- CBOR the profile refuses ----------------------------------------------

#[test]
fn trailing_bytes_are_refused() {
    let mut bytes = request("Ping", &[]);
    bytes.push(0x00);
    assert_eq!(
        front_end_error(&bytes),
        DecodeError::Cbor(CborError::TrailingBytes(1))
    );
}

#[test]
fn indefinite_lengths_are_refused() {
    // {_ "t": "Ping", "id": 1}
    let map = [
        0xbf, 0x61, b't', 0x64, b'P', b'i', b'n', b'g', 0x62, b'i', b'd', 0x01, 0xff,
    ];
    assert_eq!(
        front_end_error(&map),
        DecodeError::Cbor(CborError::Indefinite)
    );
    // {"t": (_ "Pi", "ng"), "id": 1}
    let text = [
        0xa2, 0x61, b't', 0x7f, 0x62, b'P', b'i', 0x62, b'n', b'g', 0xff, 0x62, b'i', b'd', 0x01,
    ];
    assert_eq!(
        front_end_error(&text),
        DecodeError::Cbor(CborError::Indefinite)
    );
    // {"t": "Kick", "id": 1, "room": "R", "users": [_ "a"]}
    let mut array = body(&[
        ("t", Value::Text("Kick".into())),
        ("id", Value::Uint(1)),
        ("room", Value::Text("R".into())),
    ]);
    array[0] += 1;
    array.extend([0x65, b'u', b's', b'e', b'r', b's', 0x9f, 0x61, b'a', 0xff]);
    assert_eq!(
        front_end_error(&array),
        DecodeError::Cbor(CborError::Indefinite)
    );
}

#[test]
fn floats_are_refused_wherever_they_are() {
    for float in [
        vec![0xf9, 0x3c, 0x00],
        vec![0xfa, 0x3f, 0x80, 0x00, 0x00],
        vec![0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0],
    ] {
        let mut bytes = vec![0xa3, 0x61, b't', 0x64, b'P', b'i', b'n', b'g'];
        bytes.extend([0x62, b'i', b'd', 0x01, 0x62, b'z', b'z']);
        bytes.extend(&float);
        assert!(
            matches!(
                front_end_error(&bytes),
                DecodeError::Cbor(CborError::Unsupported { major: 7, .. })
            ),
            "{float:02x?}"
        );
    }
}

#[test]
fn a_float_inside_a_record_image_is_refused() {
    // Changed {t, key: "K", seq: 1, change: "RoomAdded", record: {n: 1.0}}
    let mut bytes = body(&[
        ("t", text("Changed")),
        ("key", text("K")),
        ("seq", Value::Uint(1)),
        ("change", text("RoomAdded")),
    ]);
    bytes[0] += 1;
    bytes.extend([0x66, b'r', b'e', b'c', b'o', b'r', b'd']);
    bytes.extend([0xa1, 0x61, b'n', 0xf9, 0x3c, 0x00]);
    assert!(matches!(
        agent_error(&bytes),
        DecodeError::Cbor(CborError::Unsupported { major: 7, .. })
    ));
}

#[test]
fn tags_and_undefined_are_refused() {
    // {"t": 0(...)}: a tag on the type.
    let tagged = [0xa1, 0x61, b't', 0xc0, 0x64, b'P', b'i', b'n', b'g'];
    assert!(matches!(
        front_end_error(&tagged),
        DecodeError::Cbor(CborError::Unsupported { major: 6, .. })
    ));
    let undefined = [0xa1, 0x61, b't', 0xf7];
    assert!(matches!(
        front_end_error(&undefined),
        DecodeError::Cbor(CborError::Unsupported { major: 7, .. })
    ));
}

#[test]
fn non_shortest_integers_and_lengths_are_refused() {
    // id 1 written in two octets.
    let id = [
        0xa2, 0x61, b't', 0x64, b'P', b'i', b'n', b'g', 0x62, b'i', b'd', 0x18, 0x01,
    ];
    assert_eq!(
        front_end_error(&id),
        DecodeError::Cbor(CborError::NotShortest)
    );
    // "t" with a one-octet length.
    let len = [
        0xa2, 0x78, 0x01, b't', 0x64, b'P', b'i', b'n', b'g', 0x62, b'i', b'd', 0x01,
    ];
    assert_eq!(
        front_end_error(&len),
        DecodeError::Cbor(CborError::NotShortest)
    );
}

#[test]
fn duplicate_and_integer_keys_are_refused() {
    let duplicate = [
        0xa3, 0x61, b't', 0x64, b'P', b'i', b'n', b'g', 0x62, b'i', b'd', 0x01, 0x62, b'i', b'd',
        0x02,
    ];
    assert_eq!(
        front_end_error(&duplicate),
        DecodeError::Cbor(CborError::DuplicateKey)
    );
    let integer = [
        0xa3, 0x01, 0x00, 0x61, b't', 0x64, b'P', b'i', b'n', b'g', 0x62, b'i', b'd', 0x01,
    ];
    assert_eq!(
        front_end_error(&integer),
        DecodeError::Cbor(CborError::NonTextKey)
    );
}

#[test]
fn invalid_utf8_is_refused() {
    // "text" of 0xff 0xfe.
    let mut bytes = request("Service", &[("text", text("ab"))]);
    let at = bytes.len() - 2;
    bytes[at..].copy_from_slice(&[0xff, 0xfe]);
    assert_eq!(
        front_end_error(&bytes),
        DecodeError::Cbor(CborError::InvalidUtf8)
    );
    // An overlong encoding of '/' and a lone surrogate are not UTF-8 either.
    for bad in [[0xc0u8, 0xaf, 0x61], [0xed, 0xa0, 0x80]] {
        let mut bytes = request("Service", &[("text", text("abc"))]);
        let at = bytes.len() - 3;
        bytes[at..].copy_from_slice(&bad);
        assert_eq!(
            front_end_error(&bytes),
            DecodeError::Cbor(CborError::InvalidUtf8)
        );
    }
}

#[test]
fn huge_declared_lengths_fail_without_allocating() {
    // A text, a byte string, an array and a map each declaring 2^32 - 1
    // items or octets in a frame of a dozen octets: refused as truncated
    // before any buffer of that size is made.
    for head in [0x7a, 0x5a, 0x9a, 0xba] {
        let bytes = [0xa1, 0x61, b't', head, 0xff, 0xff, 0xff, 0xff, 0x00];
        assert_eq!(
            front_end_error(&bytes),
            DecodeError::Cbor(CborError::Truncated),
            "{head:02x}"
        );
    }
    let bytes = [
        0xa1, 0x61, b't', 0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];
    assert_eq!(
        front_end_error(&bytes),
        DecodeError::Cbor(CborError::Truncated)
    );
}

/// `n` arrays nested in one another.
fn nested(n: usize) -> Value {
    let mut value = Value::Uint(0);
    for _ in 0..n {
        value = Value::Array(vec![value]);
    }
    value
}

#[test]
fn nesting_at_the_limit_is_read_and_one_deeper_is_refused() {
    // The frame's map is one level; an unknown member holds the rest.
    let at = request("Ping", &[("zz", nested(MAX_DEPTH - 1))]);
    assert!(FrontEndMessage::decode(&at).is_ok());
    let past = request("Ping", &[("zz", nested(MAX_DEPTH))]);
    assert_eq!(
        front_end_error(&past),
        DecodeError::Cbor(CborError::TooDeep)
    );
}

/// A Records frame whose one record image nests `depth` maps deep.
fn records_of_depth(depth: usize) -> Vec<u8> {
    let mut image = Value::Map(vec![(text("key"), text("R"))]);
    for _ in 1..depth {
        image = Value::Map(vec![(text("a"), image)]);
    }
    let entry = Value::Map(vec![(text("type"), text("Room")), (text("record"), image)]);
    body(&[
        ("t", text("Records")),
        ("id", Value::Uint(1)),
        ("records", Value::Array(vec![entry])),
    ])
}

#[test]
fn a_record_image_at_its_depth_is_read_and_one_deeper_is_refused() {
    assert!(AgentMessage::decode(&records_of_depth(MAX_RECORD_DEPTH)).is_ok());
    // One deeper still fits the CBOR limit, so the image rule refuses it.
    assert_eq!(MAX_RECORD_DEPTH + 3, MAX_DEPTH);
    assert_eq!(
        agent_error(&records_of_depth(MAX_RECORD_DEPTH + 1)),
        DecodeError::Cbor(CborError::TooDeep)
    );
    // In Changed the image sits higher, where the CBOR limit leaves room
    // for it, so the image's own limit is what refuses it.
    let mut image = Value::Map(vec![(text("key"), text("R"))]);
    for _ in 0..MAX_RECORD_DEPTH {
        image = Value::Map(vec![(text("a"), image)]);
    }
    let changed = body(&[
        ("t", text("Changed")),
        ("seq", Value::Uint(1)),
        ("change", text("RoomAdded")),
        ("key", text("R")),
        ("record", image),
    ]);
    assert_eq!(
        agent_error(&changed),
        DecodeError::NotARecordImage("nests too deep")
    );
}

#[test]
fn a_record_image_holding_bytes_or_not_a_map_is_refused() {
    let changed = |record: Value| {
        body(&[
            ("t", text("Changed")),
            ("seq", Value::Uint(1)),
            ("change", text("RoomAdded")),
            ("key", text("R")),
            ("record", record),
        ])
    };
    assert_eq!(
        agent_error(&changed(Value::Map(vec![(
            text("k"),
            Value::Bytes(vec![1])
        )]))),
        DecodeError::NotARecordImage("holds a byte string")
    );
    assert_eq!(
        agent_error(&changed(text("R"))),
        DecodeError::NotARecordImage("not a map")
    );
}

// --- The named limits, at and past -----------------------------------------

#[test]
fn hello_text_and_secret_limits() {
    assert!(FrontEndMessage::decode(&hello(&[])).is_ok());
    for (member, max) in [
        ("frontEnd", MAX_FRONT_END_LEN),
        ("instance", MAX_INSTANCE_LEN),
    ] {
        assert!(FrontEndMessage::decode(&hello(&[(member, text(&"a".repeat(max)))])).is_ok());
        assert_eq!(
            front_end_error(&hello(&[(member, text(&"a".repeat(max + 1)))])),
            DecodeError::BadLength { member, max }
        );
        assert_eq!(
            front_end_error(&hello(&[(member, text(""))])),
            DecodeError::BadLength { member, max }
        );
    }
    let credential = |n: usize| hello(&[("credential", Value::Bytes(vec![b'x'; n]))]);
    assert!(FrontEndMessage::decode(&credential(MAX_SECRET_LEN)).is_ok());
    for n in [0, MAX_SECRET_LEN + 1] {
        assert_eq!(
            front_end_error(&credential(n)),
            DecodeError::BadLength {
                member: "credential",
                max: MAX_SECRET_LEN
            }
        );
    }
    // Missing: no hello without a credential (decision mimid-1wgh.264).
    let mut pairs = vec![
        ("t", text("FrontEndHello")),
        ("v", Value::Uint(1)),
        ("frontEnd", text("irc")),
        ("instance", text("irc-1")),
    ];
    assert_eq!(
        front_end_error(&body(&pairs)),
        DecodeError::MissingMember("credential")
    );
    pairs.push(("credential", text("token")));
    assert_eq!(
        front_end_error(&body(&pairs)),
        DecodeError::WrongType("credential")
    );
}

#[test]
fn a_hello_of_another_version_is_refused() {
    // Versions 1 to 3 are read; 0, 4 and the largest are not.
    for v in [OLDEST_VERSION, VERSION] {
        assert!(FrontEndMessage::decode(&hello(&[("v", Value::Uint(v))])).is_ok());
    }
    for v in [0, VERSION + 1, u64::MAX] {
        assert_eq!(
            front_end_error(&hello(&[("v", Value::Uint(v))])),
            DecodeError::UnknownVersion(v)
        );
    }
    assert_eq!(
        front_end_error(&hello(&[("v", Value::Nint(0))])),
        DecodeError::WrongType("v")
    );
    let agent = |boot: Vec<u8>, v: u64| {
        body(&[
            ("t", text("AgentHello")),
            ("v", Value::Uint(v)),
            ("boot", Value::Bytes(boot)),
            ("user", text("mimi://a/u/a")),
        ])
    };
    assert!(AgentMessage::decode(&agent(vec![0; 16], 1)).is_ok());
    assert!(AgentMessage::decode(&agent(vec![0; 16], 2)).is_ok());
    assert!(AgentMessage::decode(&agent(vec![0; 16], 3)).is_ok());
    for v in [0, VERSION + 1] {
        assert_eq!(
            agent_error(&agent(vec![0; 16], v)),
            DecodeError::UnknownVersion(v)
        );
    }
    for n in [15, 17] {
        assert_eq!(
            agent_error(&agent(vec![0; n], 1)),
            DecodeError::BadLength {
                member: "boot",
                max: 16
            }
        );
    }
}

/// `CredentialActive`'s `credential` is an `int` within `i64`, at both
/// ends of which it is read; anything else is refused with the request's
/// id (decision mimid-1wgh.382).
#[test]
fn credential_active_reads_an_int_and_nothing_else() {
    let active = |credential: Value| request("CredentialActive", &[("credential", credential)]);
    for (value, id) in [
        (Value::Uint(0), 0),
        (Value::Uint(i64::MAX as u64), i64::MAX),
        (Value::Nint(0), -1),
        (Value::Nint(i64::MAX as u64), i64::MIN),
    ] {
        let decoded = FrontEndMessage::decode(&active(value)).unwrap();
        let FrontEndMessage::Request(request) = &decoded else {
            panic!("{decoded:?}");
        };
        assert_eq!(request.op, Op::CredentialActive { credential: id });
        assert_eq!(request.op.since(), 2);
    }
    for (value, error) in [
        (
            Value::Uint(i64::MAX as u64 + 1),
            DecodeError::Invalid("credential"),
        ),
        (
            Value::Nint(i64::MAX as u64 + 1),
            DecodeError::Invalid("credential"),
        ),
        (Value::Nint(u64::MAX), DecodeError::Invalid("credential")),
        (text("3"), DecodeError::WrongType("credential")),
        (Value::Bytes(vec![3]), DecodeError::WrongType("credential")),
        (Value::Null, DecodeError::WrongType("credential")),
        (Value::Bool(true), DecodeError::WrongType("credential")),
    ] {
        let refused = FrontEndMessage::decode(&active(value)).unwrap_err();
        assert_eq!(refused.id, Some(1));
        assert_eq!(refused.error, error);
    }
    let missing = FrontEndMessage::decode(&request("CredentialActive", &[])).unwrap_err();
    assert_eq!(missing.error, DecodeError::MissingMember("credential"));
    // A name in its place, even one that looks like a secret, is no id.
    let named = FrontEndMessage::decode(&active(text("alice.s3cret"))).unwrap_err();
    assert_eq!(named.error, DecodeError::WrongType("credential"));
}

#[test]
fn the_secret_never_reaches_debug_output() {
    let FrontEndMessage::Hello(h) = FrontEndMessage::decode(&hello(&[(
        "credential",
        Value::Bytes(b"canary-7f3a".to_vec()),
    )]))
    .unwrap() else {
        panic!("not a hello");
    };
    assert!(!format!("{h:?}").contains("canary"));
    let login = FrontEndMessage::decode(&request(
        "Login",
        &[("secret", Value::Bytes(b"canary-7f3a".to_vec()))],
    ))
    .unwrap();
    let finish = FrontEndMessage::decode(&request(
        "ScramFinish",
        &[
            ("session", Value::Uint(1)),
            ("clientFinal", Value::Bytes(b"canary-7f3a".to_vec())),
        ],
    ))
    .unwrap();
    for shown in [format!("{login:?}"), format!("{finish:?}")] {
        assert!(!shown.contains("canary"), "{shown}");
        assert!(!shown.contains("99, 97, 110"), "{shown}");
    }
}

#[test]
fn the_new_app_password_never_reaches_debug_output() {
    let secret = "canary-app-password-0f7a";
    let line = format!("app password canary made; it is shown once: {secret}");
    let reply = ServiceReply {
        lines: vec![line.clone()],
        extra: Vec::new(),
    };
    let payload = reply.to_payload();
    let answer = Answer {
        id: 41,
        result: Some(payload.clone()),
        extra: Vec::new(),
    };
    let message = AgentMessage::Answer(answer.clone());

    let shown = format!("{reply:?}");
    assert!(!shown.contains(secret), "{shown}");
    assert!(shown.contains("ServiceReply {"), "{shown}");
    assert!(shown.contains("lines: 1"), "{shown}");
    assert!(shown.contains(&format!("bytes: {}", line.len())), "{shown}");

    let shown = format!("{payload:?}");
    assert!(!shown.contains(secret), "{shown}");
    assert!(shown.contains("Payload {"), "{shown}");
    assert!(shown.contains("kind: \"map\""), "{shown}");
    assert!(shown.contains("members: 1"), "{shown}");
    assert!(shown.contains("bytes: "), "{shown}");

    let shown = format!("{answer:?}");
    assert!(!shown.contains(secret), "{shown}");
    assert!(shown.contains("Answer {"), "{shown}");
    assert!(shown.contains("id: 41"), "{shown}");
    assert!(shown.contains("result: Some("), "{shown}");

    let shown = format!("{message:?}");
    assert!(!shown.contains(secret), "{shown}");
    assert!(shown.contains("Answer("), "{shown}");

    // Every payload shape may carry a credential: none of their content
    // is printed, only the shape around it.
    let hex: String = secret
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    for value in [
        Value::Text(secret.to_owned()),
        Value::Bytes(secret.as_bytes().to_vec()),
        Value::Array(vec![Value::Text(secret.to_owned())]),
        Value::Map(vec![(
            text("credential"),
            Value::Bytes(secret.as_bytes().to_vec()),
        )]),
    ] {
        let shown = format!("{:?}", Payload::new(value).unwrap());
        assert!(!shown.contains(secret), "{shown}");
        assert!(!shown.contains(&hex), "{shown}");
    }
}

#[test]
fn blob_chunk_limit() {
    let put = |n: usize| {
        request(
            "BlobPut",
            &[
                ("data", Value::Bytes(vec![0; n])),
                ("last", Value::Bool(true)),
            ],
        )
    };
    assert!(FrontEndMessage::decode(&put(0)).is_ok());
    assert!(FrontEndMessage::decode(&put(BLOB_CHUNK_LEN)).is_ok());
    assert_eq!(
        front_end_error(&put(BLOB_CHUNK_LEN + 1)),
        DecodeError::BadLength {
            member: "data",
            max: BLOB_CHUNK_LEN
        }
    );
    let chunk = |n: usize| {
        Payload::new(Value::Map(vec![
            (text("data"), Value::Bytes(vec![0; n])),
            (text("size"), Value::Uint(n as u64)),
        ]))
        .unwrap()
    };
    assert!(BlobChunk::from_payload(chunk(BLOB_CHUNK_LEN)).is_ok());
    assert_eq!(
        BlobChunk::from_payload(chunk(BLOB_CHUNK_LEN + 1)),
        Err(DecodeError::BadLength {
            member: "data",
            max: BLOB_CHUNK_LEN
        })
    );
}

#[test]
fn scram_message_limit() {
    let start = |n: usize| {
        request(
            "ScramStart",
            &[("clientFirst", Value::Bytes(vec![b'n'; n]))],
        )
    };
    assert!(FrontEndMessage::decode(&start(MAX_SCRAM_LEN)).is_ok());
    assert_eq!(
        front_end_error(&start(MAX_SCRAM_LEN + 1)),
        DecodeError::BadLength {
            member: "clientFirst",
            max: MAX_SCRAM_LEN
        }
    );
}

#[test]
fn key_limit() {
    let leave = |key: &str| request("Leave", &[("room", text(key))]);
    assert!(FrontEndMessage::decode(&leave(&"k".repeat(MAX_KEY_LEN))).is_ok());
    for key in [String::new(), "k".repeat(MAX_KEY_LEN + 1)] {
        assert_eq!(
            front_end_error(&leave(&key)),
            DecodeError::BadLength {
                member: "room",
                max: MAX_KEY_LEN
            }
        );
    }
}

/// An `Error` with `code` and `pairs` (decision mimid-1wgh.348).
fn error_frame(code: &str, pairs: &[(&str, Value)]) -> Vec<u8> {
    let mut all = vec![
        ("t", text("Error")),
        ("id", Value::Uint(1)),
        ("code", text(code)),
    ];
    all.extend(pairs.iter().cloned());
    body(&all)
}

/// `capability` at and past its limit, empty, of the wrong type or with
/// a code other than notAllowed; `hub` false, not a bool, or with a code
/// other than refused: each refused, naming the member.
#[test]
fn an_errors_capability_and_hub_are_read_strictly() {
    let at = "c".repeat(MAX_CAPABILITY_LEN);
    match AgentMessage::decode(&error_frame("notAllowed", &[("capability", text(&at))])) {
        Ok(AgentMessage::Error(e)) => {
            assert_eq!(e.code, ErrorCode::NotAllowed);
            assert_eq!(e.capability.as_deref(), Some(at.as_str()));
            assert!(!e.hub);
        }
        other => panic!("{other:?}"),
    }
    for capability in [String::new(), "c".repeat(MAX_CAPABILITY_LEN + 1)] {
        assert_eq!(
            agent_error(&error_frame(
                "notAllowed",
                &[("capability", text(&capability))]
            )),
            DecodeError::BadLength {
                member: "capability",
                max: MAX_CAPABILITY_LEN
            }
        );
    }
    assert_eq!(
        agent_error(&error_frame(
            "notAllowed",
            &[("capability", Value::Bytes(b"canBan".to_vec()))]
        )),
        DecodeError::WrongType("capability")
    );
    for code in ["refused", "forbidden", "badMessage"] {
        assert_eq!(
            agent_error(&error_frame(code, &[("capability", text("canBan"))])),
            DecodeError::Invalid("capability"),
            "{code}"
        );
    }
    match AgentMessage::decode(&error_frame("refused", &[("hub", Value::Bool(true))])) {
        Ok(AgentMessage::Error(e)) => assert!(e.hub && e.capability.is_none()),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        agent_error(&error_frame("refused", &[("hub", Value::Bool(false))])),
        DecodeError::Invalid("hub")
    );
    assert_eq!(
        agent_error(&error_frame("refused", &[("hub", Value::Uint(1))])),
        DecodeError::WrongType("hub")
    );
    for code in ["notAllowed", "serverFail"] {
        assert_eq!(
            agent_error(&error_frame(code, &[("hub", Value::Bool(true))])),
            DecodeError::Invalid("hub"),
            "{code}"
        );
    }
    // Both at once is no Error: capability is notAllowed's, hub refused's.
    assert_eq!(
        agent_error(&error_frame(
            "refused",
            &[("capability", text("canBan")), ("hub", Value::Bool(true))]
        )),
        DecodeError::Invalid("capability")
    );
}

#[test]
fn list_limit_and_empty_lists() {
    let kick = |n: usize| {
        request(
            "Kick",
            &[
                ("room", text("R")),
                ("users", Value::Array(vec![text("u"); n])),
            ],
        )
    };
    assert!(FrontEndMessage::decode(&kick(MAX_LIST_LEN)).is_ok());
    assert_eq!(
        front_end_error(&kick(MAX_LIST_LEN + 1)),
        DecodeError::TooMany {
            member: "users",
            max: MAX_LIST_LEN
        }
    );
    assert_eq!(front_end_error(&kick(0)), DecodeError::Invalid("users"));
}

// --- Closed sets, types and rules -------------------------------------------

#[test]
fn unknown_enum_values_are_refused() {
    let cases: [(Vec<u8>, &str, &str); 4] = [
        (
            request(
                "History",
                &[
                    ("room", text("R")),
                    ("direction", text("sideways")),
                    ("limit", Value::Uint(1)),
                ],
            ),
            "direction",
            "sideways",
        ),
        (
            request(
                "Edit",
                &[
                    ("message", text("M")),
                    ("text", text("t")),
                    ("bodyType", text("text/html")),
                ],
            ),
            "bodyType",
            "text/html",
        ),
        (
            request(
                "SendCallSignal",
                &[
                    ("room", text("R")),
                    ("kind", text("hangup")),
                    ("sdp", text("")),
                ],
            ),
            "kind",
            "hangup",
        ),
        (
            request(
                "ChangeMembers",
                &[
                    ("room", text("R")),
                    (
                        "roles",
                        Value::Array(vec![Value::Map(vec![
                            (text("user"), text("u")),
                            (text("role"), text("owner")),
                        ])]),
                    ),
                ],
            ),
            "role",
            "owner",
        ),
    ];
    for (bytes, member, value) in cases {
        assert_eq!(
            front_end_error(&bytes),
            DecodeError::UnknownValue {
                member,
                value: value.to_owned()
            }
        );
    }
    let agent_cases: [(Vec<u8>, &str, &str); 3] = [
        (
            body(&[
                ("t", text("Changed")),
                ("seq", Value::Uint(1)),
                ("change", text("RoomExploded")),
                ("key", text("R")),
            ]),
            "change",
            "RoomExploded",
        ),
        (
            body(&[
                ("t", text("Records")),
                ("id", Value::Uint(1)),
                (
                    "records",
                    Value::Array(vec![Value::Map(vec![
                        (text("type"), text("Widget")),
                        (text("record"), Value::Map(vec![])),
                    ])]),
                ),
            ]),
            "type",
            "Widget",
        ),
        (
            body(&[("t", text("Error")), ("code", text("teapot"))]),
            "code",
            "teapot",
        ),
    ];
    for (bytes, member, value) in agent_cases {
        assert_eq!(
            agent_error(&bytes),
            DecodeError::UnknownValue {
                member,
                value: value.to_owned()
            }
        );
    }
    let outcome = Payload::new(Value::Map(vec![(text("outcome"), text("maybe"))])).unwrap();
    assert_eq!(
        ActionResult::from_payload(outcome),
        Err(DecodeError::UnknownValue {
            member: "outcome",
            value: "maybe".to_owned()
        })
    );
}

#[test]
fn wrong_types_and_missing_members_are_refused() {
    let id_text = body(&[("t", text("Ping")), ("id", text("1"))]);
    assert_eq!(front_end_error(&id_text), DecodeError::WrongType("id"));
    assert_eq!(
        front_end_error(&body(&[("t", text("Ping"))])),
        DecodeError::MissingMember("id")
    );
    assert_eq!(
        front_end_error(&body(&[("id", Value::Uint(1))])),
        DecodeError::MissingMember("t")
    );
    assert_eq!(
        front_end_error(&cbor::encode(&Value::Array(vec![]))),
        DecodeError::NotAMap("the frame")
    );
    let error = FrontEndMessage::decode(&request("Subscribe", &[])).unwrap_err();
    assert_eq!(error.id, Some(1));
    assert_eq!(error.error, DecodeError::MissingMember("from"));
}

#[test]
fn member_rules() {
    assert_eq!(
        front_end_error(&request(
            "History",
            &[
                ("room", text("R")),
                ("message", text("M")),
                ("time", Value::Uint(1)),
                ("direction", text("after")),
                ("limit", Value::Uint(1)),
            ],
        )),
        DecodeError::Invalid("History names a message and a time")
    );
    let report = |reason: u64| {
        request(
            "Report",
            &[
                ("messages", Value::Array(vec![text("M")])),
                ("reason", Value::Uint(reason)),
                ("note", text("")),
            ],
        )
    };
    assert!(FrontEndMessage::decode(&report(255)).is_ok());
    assert_eq!(
        front_end_error(&report(256)),
        DecodeError::Invalid("reason")
    );
    let send = |seconds: u64| {
        request(
            "Send",
            &[
                ("key", text("K")),
                ("room", text("R")),
                ("text", text("")),
                (
                    "expiry",
                    Value::Map(vec![(
                        text("expiresAfterReadSeconds"),
                        Value::Uint(seconds),
                    )]),
                ),
            ],
        )
    };
    assert!(FrontEndMessage::decode(&send(u64::from(u32::MAX))).is_ok());
    assert_eq!(
        front_end_error(&send(u64::from(u32::MAX) + 1)),
        DecodeError::Invalid("expiresAfterReadSeconds")
    );
    let revoked =
        |credential: Value| body(&[("t", text("CredentialRevoked")), ("credential", credential)]);
    assert_eq!(
        agent_error(&revoked(Value::Uint(i64::MAX as u64 + 1))),
        DecodeError::Invalid("credential")
    );
    assert_eq!(
        agent_error(&revoked(Value::Nint(i64::MAX as u64 + 1))),
        DecodeError::Invalid("credential")
    );
}

#[test]
fn unknown_members_are_kept_in_requests() {
    let bytes = request("Ping", &[("later", Value::Array(vec![Value::Null]))]);
    let message = FrontEndMessage::decode(&bytes).unwrap();
    let FrontEndMessage::Request(Request { extra, .. }) = &message else {
        panic!("not a request");
    };
    assert_eq!(extra.len(), 1);
    assert_eq!(message.encode(), bytes);
}

// --- Stubs (decision mimid-1wgh.275 item 4) --------------------------------

/// A stub map of a Message `M1` in room `R1`, `pairs` put over it.
fn stub_with(pairs: &[(&str, Value)]) -> Value {
    let mut all = vec![
        ("type", text("Message")),
        ("key", text("M1")),
        ("tooLarge", Value::Bool(true)),
        ("size", Value::Uint(2_000_000)),
        ("room", text("R1")),
    ];
    for (k, v) in pairs {
        all.retain(|(key, _)| key != k);
        all.push((k, v.clone()));
    }
    Value::Map(all.into_iter().map(|(k, v)| (text(k), v)).collect())
}

/// Map `value` without its member `name`.
fn without(value: Value, name: &str) -> Value {
    match value {
        Value::Map(entries) => Value::Map(
            entries
                .into_iter()
                .filter(|(k, _)| *k != text(name))
                .collect(),
        ),
        other => other,
    }
}

fn records_of(entry: Value) -> Vec<u8> {
    body(&[
        ("t", text("Records")),
        ("id", Value::Uint(1)),
        ("records", Value::Array(vec![entry])),
    ])
}

fn changed_of(pairs: &[(&str, Value)]) -> Vec<u8> {
    let mut all = vec![
        ("t", text("Changed")),
        ("seq", Value::Uint(1)),
        ("change", text("MessageChanged")),
        ("key", text("M1")),
    ];
    all.extend(pairs.iter().cloned());
    body(&all)
}

#[test]
fn a_stub_is_read_in_records_and_in_changed() {
    let AgentMessage::Records(r) = AgentMessage::decode(&records_of(stub_with(&[]))).unwrap()
    else {
        panic!("not Records");
    };
    let [RecordEntry::Stub(stub)] = r.records.as_slice() else {
        panic!("{r:?}");
    };
    assert_eq!(
        (stub.key.as_str(), stub.size, stub.room.as_deref()),
        ("M1", 2_000_000, Some("R1"))
    );
    let AgentMessage::Changed(c) =
        AgentMessage::decode(&changed_of(&[("stub", stub_with(&[]))])).unwrap()
    else {
        panic!("not Changed");
    };
    assert!(c.record.is_none());
    assert_eq!(c.stub.as_ref().map(|s| s.size), Some(2_000_000));
    // At its limits: a key and a room of MAX_KEY_LEN, the largest size.
    let long = "k".repeat(MAX_KEY_LEN);
    let at = stub_with(&[
        ("key", text(&long)),
        ("room", text(&long)),
        ("size", Value::Uint(u64::MAX)),
    ]);
    assert!(AgentMessage::decode(&records_of(at)).is_ok());
}

#[test]
fn a_stub_breaking_a_rule_is_refused_with_its_reason() {
    let past = "k".repeat(MAX_KEY_LEN + 1);
    let bad_length = |member| DecodeError::BadLength {
        member,
        max: MAX_KEY_LEN,
    };
    let cases: Vec<(Value, DecodeError)> = vec![
        (
            stub_with(&[("tooLarge", Value::Bool(false))]),
            DecodeError::Invalid("tooLarge"),
        ),
        (
            stub_with(&[("tooLarge", Value::Uint(1))]),
            DecodeError::WrongType("tooLarge"),
        ),
        (
            stub_with(&[("tooLarge", Value::Null)]),
            DecodeError::WrongType("tooLarge"),
        ),
        (
            stub_with(&[("record", Value::Map(Vec::new()))]),
            DecodeError::Invalid("record"),
        ),
        (
            without(stub_with(&[]), "key"),
            DecodeError::MissingMember("key"),
        ),
        (stub_with(&[("key", text(""))]), bad_length("key")),
        (stub_with(&[("key", text(&past))]), bad_length("key")),
        (stub_with(&[("room", text(&past))]), bad_length("room")),
        (
            stub_with(&[("room", Value::Null)]),
            DecodeError::WrongType("room"),
        ),
        (
            without(stub_with(&[]), "size"),
            DecodeError::MissingMember("size"),
        ),
        (
            stub_with(&[("size", Value::Nint(0))]),
            DecodeError::WrongType("size"),
        ),
        (
            stub_with(&[("type", text("Frob"))]),
            DecodeError::UnknownValue {
                member: "type",
                value: "Frob".to_owned(),
            },
        ),
    ];
    for (stub, expected) in cases {
        assert_eq!(
            agent_error(&records_of(stub.clone())),
            expected,
            "in Records: {stub:?}"
        );
        assert_eq!(
            agent_error(&changed_of(&[("stub", stub.clone())])),
            expected,
            "in Changed: {stub:?}"
        );
        assert_eq!(
            history_of(vec![image_m0(), stub.clone()]),
            Err(expected),
            "in a History page: {stub:?}"
        );
    }
    // Changed's stub must say tooLarge; a Records entry without it is a
    // record, and needs one.
    assert_eq!(
        agent_error(&changed_of(&[(
            "stub",
            without(stub_with(&[]), "tooLarge")
        )])),
        DecodeError::MissingMember("tooLarge")
    );
    assert_eq!(
        agent_error(&records_of(without(stub_with(&[]), "tooLarge"))),
        DecodeError::MissingMember("record")
    );
    assert_eq!(
        agent_error(&changed_of(&[("stub", text("M1"))])),
        DecodeError::NotAMap("stub")
    );
}

/// A History page's result holding `messages`, read as a
/// [`HistoryPage`] (decision mimid-1wgh.346).
fn history_of(messages: Vec<Value>) -> Result<HistoryPage, DecodeError> {
    let result = Value::Map(vec![
        (text("messages"), Value::Array(messages)),
        (text("more"), Value::Bool(false)),
    ]);
    HistoryPage::from_payload(Payload::new(result)?)
}

/// A message image that is no stub.
fn image_m0() -> Value {
    Value::Map(vec![(text("key"), text("M0")), (text("room"), text("R1"))])
}

/// A History page reads a stub beside an image, at its limits; an entry
/// without `tooLarge` is an image, so a stub's members there are data,
/// and an entry that is no map is refused as no image.
#[test]
fn a_history_page_reads_a_stub_and_refuses_one_breaking_a_rule() {
    let long = "k".repeat(MAX_KEY_LEN);
    let at = stub_with(&[
        ("key", text(&long)),
        ("room", text(&long)),
        ("size", Value::Uint(u64::MAX)),
    ]);
    let page = history_of(vec![image_m0(), at, image_m0()]).unwrap();
    let [
        HistoryEntry::Message(first),
        HistoryEntry::Stub(stub),
        HistoryEntry::Message(_),
    ] = page.messages.as_slice()
    else {
        panic!("{page:?}");
    };
    assert_eq!(first.key(), Some("M0"));
    assert_eq!((stub.key.len(), stub.size), (MAX_KEY_LEN, u64::MAX));
    assert_eq!(page.messages[1].key(), Some(long.as_str()));

    let plain = without(stub_with(&[]), "tooLarge");
    let page = history_of(vec![plain]).unwrap();
    assert!(
        matches!(page.messages.as_slice(), [HistoryEntry::Message(m)] if m.key() == Some("M1")),
        "{page:?}"
    );
    assert_eq!(
        history_of(vec![text("M1")]),
        Err(DecodeError::NotARecordImage("not a map"))
    );
    assert_eq!(
        history_of(vec![stub_with(&[("record", image_m0())])]),
        Err(DecodeError::Invalid("record"))
    );
    assert_eq!(
        history_of(vec![without(stub_with(&[]), "type")]),
        Err(DecodeError::MissingMember("type"))
    );
}

/// A History page holds only messages, so a stub there of any other
/// known type is refused, and its type is read before its other members
/// (decision mimid-1wgh.346 item 2).
#[test]
fn a_history_page_refuses_a_stub_not_of_a_message() {
    for name in [
        "Account",
        "Room",
        "Person",
        "Client",
        "Ban",
        "SystemChat",
        "ReadPosition",
        "Invite",
        "Catalogue",
    ] {
        assert_eq!(
            history_of(vec![image_m0(), stub_with(&[("type", text(name))])]),
            Err(DecodeError::Invalid("type")),
            "{name}"
        );
    }
    assert_eq!(
        history_of(vec![stub_with(&[
            ("type", text("Room")),
            ("tooLarge", Value::Bool(false)),
        ])]),
        Err(DecodeError::Invalid("type"))
    );
    // The same stub is read in Records and in Changed.
    let room = stub_with(&[("type", text("Room"))]);
    assert!(AgentMessage::decode(&records_of(room.clone())).is_ok());
    assert!(AgentMessage::decode(&changed_of(&[("stub", room)])).is_ok());
}

#[test]
fn a_changed_with_a_record_and_a_stub_is_refused() {
    let image = Value::Map(vec![(text("key"), text("M1"))]);
    assert_eq!(
        agent_error(&changed_of(&[("record", image), ("stub", stub_with(&[]))])),
        DecodeError::Invalid("stub")
    );
}

/// Text in a stub is data: NUL, bidi and zero-width characters are
/// carried as they are, and an unknown member is kept and written back.
#[test]
fn a_stubs_hostile_text_and_unknown_members_are_carried() {
    let hostile = "a\u{0}\u{202e}\u{200b}";
    let stub = stub_with(&[
        ("key", text(hostile)),
        ("room", text(hostile)),
        ("zz", Value::Array(vec![Value::Null])),
    ]);
    let bytes = records_of(stub);
    let message = AgentMessage::decode(&bytes).unwrap();
    assert_eq!(message.encode(), bytes);
    let AgentMessage::Records(r) = message else {
        panic!("not Records");
    };
    let [RecordEntry::Stub(stub)] = r.records.as_slice() else {
        panic!("{r:?}");
    };
    assert_eq!(stub.key, hostile);
    assert_eq!(stub.extra.len(), 1);
}

// --- The catalogue and room access (decision mimid-1wgh.345) --------------

/// SetRoomAccess names a room by key, so its key limit holds; its flags
/// are booleans or absent; the catalogue requests need their `uri`.
#[test]
fn catalogue_requests_keep_their_rules() {
    let at = "k".repeat(MAX_KEY_LEN);
    let past = "k".repeat(MAX_KEY_LEN + 1);
    assert!(FrontEndMessage::decode(&request("SetRoomAccess", &[("room", text(&at))])).is_ok());
    assert_eq!(
        front_end_error(&request("SetRoomAccess", &[("room", text(&past))])),
        DecodeError::BadLength {
            member: "room",
            max: MAX_KEY_LEN
        }
    );
    for (t, flag) in [
        ("SetRoomAccess", "openJoin"),
        ("SetRoomAccess", "discoverable"),
        ("CreateRoom", "openJoin"),
        ("CreateRoom", "discoverable"),
    ] {
        let bytes = request(
            t,
            &[
                ("room", text("R")),
                ("key", text("K")),
                ("name", text("n")),
                ("invite", Value::Array(Vec::new())),
                (flag, Value::Uint(1)),
            ],
        );
        assert_eq!(front_end_error(&bytes), DecodeError::WrongType(flag), "{t}");
    }
    assert_eq!(
        front_end_error(&request("LookupRoom", &[("again", Value::Null)])),
        DecodeError::MissingMember("uri")
    );
    assert_eq!(
        front_end_error(&request(
            "LookupRoom",
            &[("uri", text("mimi://b/r/x")), ("again", Value::Null)]
        )),
        DecodeError::WrongType("again")
    );
    for t in ["JoinCatalogueRoom", "ForgetCatalogueRoom"] {
        assert_eq!(
            front_end_error(&request(t, &[("uri", Value::Bytes(b"x".to_vec()))])),
            DecodeError::WrongType("uri"),
            "{t}"
        );
    }
}

/// A room URI is text bounded by the frame only, as every URI member is,
/// and its hostile characters are carried: what is a room URI is the
/// agent's to say (`scan::room_uri`), not the codec's. An unknown member
/// of a catalogue request round-trips.
#[test]
fn catalogue_uris_are_data_and_unknown_members_are_kept() {
    let hostile = format!(
        "mimi://b.example/r/\u{0}\u{202e}\u{200b}{}",
        "x".repeat(4096)
    );
    for t in ["LookupRoom", "JoinCatalogueRoom", "ForgetCatalogueRoom"] {
        let bytes = request(
            t,
            &[
                ("uri", text(&hostile)),
                ("later", Value::Map(vec![(text("a"), Value::Null)])),
            ],
        );
        let message = FrontEndMessage::decode(&bytes).unwrap();
        assert_eq!(message.encode(), bytes, "{t}");
        let FrontEndMessage::Request(Request { op, extra, .. }) = message else {
            panic!("not a request");
        };
        assert_eq!(extra.len(), 1, "{t}");
        let uri = match op {
            Op::LookupRoom { uri, .. }
            | Op::JoinCatalogueRoom { uri }
            | Op::ForgetCatalogueRoom { uri } => uri,
            other => panic!("{other:?}"),
        };
        assert_eq!(uri, hostile);
    }
    let changed = body(&[
        ("t", text("Changed")),
        ("seq", Value::Uint(1)),
        ("change", text("CatalogueChanged")),
        ("uri", text(&hostile)),
        ("zz", Value::Uint(7)),
    ]);
    let message = AgentMessage::decode(&changed).unwrap();
    assert_eq!(message.encode(), changed);
}

/// CatalogueChanged names its room by `uri`, not `key`: a `key` alone is
/// no CatalogueChanged, and a `uri` that is not text is refused.
#[test]
fn catalogue_changed_needs_its_uri() {
    let with = |pairs: &[(&str, Value)]| {
        let mut all = vec![
            ("t", text("Changed")),
            ("seq", Value::Uint(1)),
            ("change", text("CatalogueChanged")),
        ];
        all.extend(pairs.iter().cloned());
        body(&all)
    };
    assert_eq!(
        agent_error(&with(&[("key", text("mimi://b/r/x"))])),
        DecodeError::MissingMember("uri")
    );
    assert_eq!(
        agent_error(&with(&[("uri", Value::Uint(1))])),
        DecodeError::WrongType("uri")
    );
    // A stub of a Catalogue record keeps a stub's key limit.
    let stub = stub_with(&[
        ("type", text("Catalogue")),
        ("key", text(&"k".repeat(MAX_KEY_LEN + 1))),
    ]);
    assert_eq!(
        agent_error(&records_of(without(stub, "room"))),
        DecodeError::BadLength {
            member: "key",
            max: MAX_KEY_LEN
        }
    );
}
