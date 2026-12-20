//! Hostile frames: the C decoder refuses what the Rust decoder refuses,
//! for the same reason (the Rust `DecodeError`'s Debug form) and with the
//! same request id, and reads alike what both accept.
//!
//! - Step 1's hostile cases (crates/mimid-frontend/tests/hostile.rs),
//!   each built here the same way: every limit at and one past its value,
//!   and every kind of CBOR the profile refuses.
//! - Sweeps: every request type and every agent message, valid, then
//!   with each member anywhere in it removed or replaced by a value of
//!   each other kind; and every fixture cut short at each length and with
//!   each octet replaced.
//! - Frames: the length prefix at and past its limit, empty, huge,
//!   truncated, and streams fed an octet at a time.

use mimid_frontend::cbor::{self, MAX_DEPTH, Value};
use mimid_frontend::frame::{self, Reader};
use mimid_frontend::result::{ActionResult, AnswerResult as _, Outcome};
use mimid_frontend::{
    AgentHello, AgentMessage, Answer, BLOB_CHUNK_LEN, BodyType, Change, Changed, CredentialRevoked,
    Direction, ErrorCode, ErrorMessage, FRAME_PREFIX_LEN, FrontEndHello, FrontEndMessage, Loaded,
    MAX_FRAME_LEN, MAX_FRONT_END_LEN, MAX_INSTANCE_LEN, MAX_KEY_LEN, MAX_LIST_LEN,
    MAX_RECORD_DEPTH, MAX_SCRAM_LEN, MAX_SECRET_LEN, MessageExpiry, Op, OutgoingFile, Payload,
    Record, RecordEntry, RecordImage, RecordStub, RecordType, Records, Request, Role, RoleChange,
    Secret, SignalKind, TooOld, Topic,
};
use mimid_frontend_ctest::{End, agree, hex, hex_fixture, tool};

fn text(t: &str) -> Value {
    Value::Text(t.to_owned())
}

fn body(pairs: &[(&str, Value)]) -> Vec<u8> {
    cbor::encode(&Value::Map(
        pairs.iter().map(|(k, v)| (text(k), v.clone())).collect(),
    ))
}

fn request(t: &str, pairs: &[(&str, Value)]) -> Vec<u8> {
    let mut all = vec![("t", text(t)), ("id", Value::Uint(1))];
    all.extend(pairs.iter().cloned());
    body(&all)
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

fn service_of_len(len: usize) -> Vec<u8> {
    let base = request("Service", &[("text", text(""))]).len();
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

fn nested(n: usize) -> Value {
    let mut value = Value::Uint(0);
    for _ in 0..n {
        value = Value::Array(vec![value]);
    }
    value
}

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

fn changed_with(record: Value) -> Vec<u8> {
    body(&[
        ("t", text("Changed")),
        ("seq", Value::Uint(1)),
        ("change", text("RoomAdded")),
        ("key", text("R")),
        ("record", record),
    ])
}

type Case = (&'static str, End, Vec<u8>);

/// Step 1's hostile cases, in the order of its hostile.rs.
#[allow(clippy::too_many_lines, reason = "one case after another")]
fn step1_cases() -> Vec<Case> {
    use End::{Agent, FrontEnd};
    let mut cases: Vec<Case> = Vec::new();
    let mut add = |name: &'static str, end: End, bytes: Vec<u8>| cases.push((name, end, bytes));

    add("body at the limit", FrontEnd, service_of_len(MAX_FRAME_LEN));
    add(
        "body past the limit",
        FrontEnd,
        service_of_len(MAX_FRAME_LEN + 1),
    );
    add(
        "body past the limit (agent)",
        Agent,
        service_of_len(MAX_FRAME_LEN + 1),
    );

    let mut trailing = request("Ping", &[]);
    trailing.push(0x00);
    add("trailing bytes", FrontEnd, trailing);

    add(
        "indefinite map",
        FrontEnd,
        vec![
            0xbf, 0x61, b't', 0x64, b'P', b'i', b'n', b'g', 0x62, b'i', b'd', 0x01, 0xff,
        ],
    );
    add(
        "indefinite text",
        FrontEnd,
        vec![
            0xa2, 0x61, b't', 0x7f, 0x62, b'P', b'i', 0x62, b'n', b'g', 0xff, 0x62, b'i', b'd',
            0x01,
        ],
    );
    let mut array = body(&[
        ("t", text("Kick")),
        ("id", Value::Uint(1)),
        ("room", text("R")),
    ]);
    array[0] += 1;
    array.extend([0x65, b'u', b's', b'e', b'r', b's', 0x9f, 0x61, b'a', 0xff]);
    add("indefinite array", FrontEnd, array);

    for (name, float) in [
        ("half float", vec![0xf9, 0x3c, 0x00]),
        ("single float", vec![0xfa, 0x3f, 0x80, 0x00, 0x00]),
        ("double float", vec![0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0]),
    ] {
        let mut bytes = vec![0xa3, 0x61, b't', 0x64, b'P', b'i', b'n', b'g'];
        bytes.extend([0x62, b'i', b'd', 0x01, 0x62, b'z', b'z']);
        bytes.extend(&float);
        add(name, FrontEnd, bytes);
    }

    let mut bytes = body(&[
        ("t", text("Changed")),
        ("key", text("K")),
        ("seq", Value::Uint(1)),
        ("change", text("RoomAdded")),
    ]);
    bytes[0] += 1;
    bytes.extend([0x66, b'r', b'e', b'c', b'o', b'r', b'd']);
    bytes.extend([0xa1, 0x61, b'n', 0xf9, 0x3c, 0x00]);
    add("float inside a record image", Agent, bytes);

    add(
        "tag",
        FrontEnd,
        vec![0xa1, 0x61, b't', 0xc0, 0x64, b'P', b'i', b'n', b'g'],
    );
    add("undefined", FrontEnd, vec![0xa1, 0x61, b't', 0xf7]);
    add(
        "id not shortest",
        FrontEnd,
        vec![
            0xa2, 0x61, b't', 0x64, b'P', b'i', b'n', b'g', 0x62, b'i', b'd', 0x18, 0x01,
        ],
    );
    add(
        "length not shortest",
        FrontEnd,
        vec![
            0xa2, 0x78, 0x01, b't', 0x64, b'P', b'i', b'n', b'g', 0x62, b'i', b'd', 0x01,
        ],
    );
    add(
        "duplicate key",
        FrontEnd,
        vec![
            0xa3, 0x61, b't', 0x64, b'P', b'i', b'n', b'g', 0x62, b'i', b'd', 0x01, 0x62, b'i',
            b'd', 0x02,
        ],
    );
    add(
        "integer key",
        FrontEnd,
        vec![
            0xa3, 0x01, 0x00, 0x61, b't', 0x64, b'P', b'i', b'n', b'g', 0x62, b'i', b'd', 0x01,
        ],
    );

    let mut bytes = request("Service", &[("text", text("ab"))]);
    let at = bytes.len() - 2;
    bytes[at..].copy_from_slice(&[0xff, 0xfe]);
    add("invalid UTF-8", FrontEnd, bytes);
    for (name, bad) in [
        ("overlong UTF-8", [0xc0u8, 0xaf, 0x61]),
        ("surrogate", [0xed, 0xa0, 0x80]),
    ] {
        let mut bytes = request("Service", &[("text", text("abc"))]);
        let at = bytes.len() - 3;
        bytes[at..].copy_from_slice(&bad);
        add(name, FrontEnd, bytes);
    }

    for (name, head) in [
        ("huge text", 0x7a),
        ("huge bytes", 0x5a),
        ("huge array", 0x9a),
        ("huge map", 0xba),
    ] {
        add(
            name,
            FrontEnd,
            vec![0xa1, 0x61, b't', head, 0xff, 0xff, 0xff, 0xff, 0x00],
        );
    }
    add(
        "huge 64-bit array",
        FrontEnd,
        vec![
            0xa1, 0x61, b't', 0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ],
    );

    add(
        "nesting at the limit",
        FrontEnd,
        request("Ping", &[("zz", nested(MAX_DEPTH - 1))]),
    );
    add(
        "nesting past the limit",
        FrontEnd,
        request("Ping", &[("zz", nested(MAX_DEPTH))]),
    );
    add(
        "image at its depth",
        Agent,
        records_of_depth(MAX_RECORD_DEPTH),
    );
    add(
        "image past its depth in Records",
        Agent,
        records_of_depth(MAX_RECORD_DEPTH + 1),
    );
    let mut image = Value::Map(vec![(text("key"), text("R"))]);
    for _ in 0..MAX_RECORD_DEPTH {
        image = Value::Map(vec![(text("a"), image)]);
    }
    add(
        "image past its depth in Changed",
        Agent,
        changed_with(image),
    );
    add(
        "image holding bytes",
        Agent,
        changed_with(Value::Map(vec![(text("k"), Value::Bytes(vec![1]))])),
    );
    add("image not a map", Agent, changed_with(text("R")));

    add("hello", FrontEnd, hello(&[]));
    for (member, max) in [
        ("frontEnd", MAX_FRONT_END_LEN),
        ("instance", MAX_INSTANCE_LEN),
    ] {
        add(
            "hello text at max",
            FrontEnd,
            hello(&[(member, text(&"a".repeat(max)))]),
        );
        add(
            "hello text past max",
            FrontEnd,
            hello(&[(member, text(&"a".repeat(max + 1)))]),
        );
        add("hello text empty", FrontEnd, hello(&[(member, text(""))]));
    }
    for (name, n) in [
        ("hello credential empty", 0),
        ("hello credential at max", MAX_SECRET_LEN),
        ("hello credential past max", MAX_SECRET_LEN + 1),
    ] {
        add(
            name,
            FrontEnd,
            hello(&[("credential", Value::Bytes(vec![b'x'; n]))]),
        );
    }
    let mut pairs = vec![
        ("t", text("FrontEndHello")),
        ("v", Value::Uint(1)),
        ("frontEnd", text("irc")),
        ("instance", text("irc-1")),
    ];
    add("hello without credential", FrontEnd, body(&pairs));
    pairs.push(("credential", text("token")));
    add("hello credential as text", FrontEnd, body(&pairs));
    add("hello v 3", FrontEnd, hello(&[("v", Value::Uint(3))]));
    let agent_hello = |boot: Vec<u8>, v: u64| {
        body(&[
            ("t", text("AgentHello")),
            ("v", Value::Uint(v)),
            ("boot", Value::Bytes(boot)),
            ("user", text("mimi://a/u/a")),
        ])
    };
    add("agent hello", Agent, agent_hello(vec![0; 16], 1));
    add("agent hello v 0", Agent, agent_hello(vec![0; 16], 0));
    add("agent hello boot 15", Agent, agent_hello(vec![0; 15], 1));
    add("agent hello boot 17", Agent, agent_hello(vec![0; 17], 1));

    let put = |n: usize| {
        request(
            "BlobPut",
            &[
                ("data", Value::Bytes(vec![0; n])),
                ("last", Value::Bool(true)),
            ],
        )
    };
    add("blob chunk 0", FrontEnd, put(0));
    add("blob chunk at max", FrontEnd, put(BLOB_CHUNK_LEN));
    add("blob chunk past max", FrontEnd, put(BLOB_CHUNK_LEN + 1));

    let start = |n: usize| {
        request(
            "ScramStart",
            &[("clientFirst", Value::Bytes(vec![b'n'; n]))],
        )
    };
    add("scram at max", FrontEnd, start(MAX_SCRAM_LEN));
    add("scram past max", FrontEnd, start(MAX_SCRAM_LEN + 1));

    let leave = |key: &str| request("Leave", &[("room", text(key))]);
    add("key at max", FrontEnd, leave(&"k".repeat(MAX_KEY_LEN)));
    add("key empty", FrontEnd, leave(""));
    add(
        "key past max",
        FrontEnd,
        leave(&"k".repeat(MAX_KEY_LEN + 1)),
    );

    let kick = |n: usize| {
        request(
            "Kick",
            &[
                ("room", text("R")),
                ("users", Value::Array(vec![text("u"); n])),
            ],
        )
    };
    add("list at max", FrontEnd, kick(MAX_LIST_LEN));
    add("list past max", FrontEnd, kick(MAX_LIST_LEN + 1));
    add("list empty", FrontEnd, kick(0));

    add(
        "direction sideways",
        FrontEnd,
        request(
            "History",
            &[
                ("room", text("R")),
                ("direction", text("sideways")),
                ("limit", Value::Uint(1)),
            ],
        ),
    );
    add(
        "bodyType html",
        FrontEnd,
        request(
            "Edit",
            &[
                ("message", text("M")),
                ("text", text("t")),
                ("bodyType", text("text/html")),
            ],
        ),
    );
    add(
        "kind hangup",
        FrontEnd,
        request(
            "SendCallSignal",
            &[
                ("room", text("R")),
                ("kind", text("hangup")),
                ("sdp", text("")),
            ],
        ),
    );
    add(
        "role owner",
        FrontEnd,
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
    );
    add(
        "change RoomExploded",
        Agent,
        body(&[
            ("t", text("Changed")),
            ("seq", Value::Uint(1)),
            ("change", text("RoomExploded")),
            ("key", text("R")),
        ]),
    );
    add(
        "record type Widget",
        Agent,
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
    );
    add(
        "code teapot",
        Agent,
        body(&[("t", text("Error")), ("code", text("teapot"))]),
    );

    add(
        "id as text",
        FrontEnd,
        body(&[("t", text("Ping")), ("id", text("1"))]),
    );
    add("id missing", FrontEnd, body(&[("t", text("Ping"))]));
    add("t missing", FrontEnd, body(&[("id", Value::Uint(1))]));
    add(
        "frame an array",
        FrontEnd,
        cbor::encode(&Value::Array(vec![])),
    );
    add(
        "Subscribe without from",
        FrontEnd,
        request("Subscribe", &[]),
    );

    add(
        "History message and time",
        FrontEnd,
        request(
            "History",
            &[
                ("room", text("R")),
                ("message", text("M")),
                ("time", Value::Uint(1)),
                ("direction", text("after")),
                ("limit", Value::Uint(1)),
            ],
        ),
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
    add("report reason 255", FrontEnd, report(255));
    add("report reason 256", FrontEnd, report(256));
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
    add("expiry at u32", FrontEnd, send(u64::from(u32::MAX)));
    add("expiry past u32", FrontEnd, send(u64::from(u32::MAX) + 1));
    let revoked =
        |credential: Value| body(&[("t", text("CredentialRevoked")), ("credential", credential)]);
    add(
        "credential past i64",
        Agent,
        revoked(Value::Uint(i64::MAX as u64 + 1)),
    );
    add(
        "credential below i64",
        Agent,
        revoked(Value::Nint(i64::MAX as u64 + 1)),
    );
    add(
        "credential at i64::MIN",
        Agent,
        revoked(Value::Nint(i64::MAX as u64)),
    );
    // CredentialActive's credential, as CredentialRevoked's (decision
    // mimid-1wgh.382), and the hellos of each version.
    let active = |credential: Value| request("CredentialActive", &[("credential", credential)]);
    add(
        "active at i64::MAX",
        FrontEnd,
        active(Value::Uint(i64::MAX as u64)),
    );
    add(
        "active past i64",
        FrontEnd,
        active(Value::Uint(i64::MAX as u64 + 1)),
    );
    add(
        "active at i64::MIN",
        FrontEnd,
        active(Value::Nint(i64::MAX as u64)),
    );
    add(
        "active below i64",
        FrontEnd,
        active(Value::Nint(i64::MAX as u64 + 1)),
    );
    add("active as text", FrontEnd, active(text("3")));
    add("active as null", FrontEnd, active(Value::Null));
    add("active missing", FrontEnd, request("CredentialActive", &[]));
    for (v, front_end, agent) in [
        (0, "front-end hello v 0", "agent hello v 0"),
        (1, "front-end hello v 1", "agent hello v 1"),
        (2, "front-end hello v 2", "agent hello v 2"),
        (3, "front-end hello v 3", "agent hello v 3"),
        (u64::MAX, "front-end hello v max", "agent hello v max"),
    ] {
        let hello = |t: &str, pairs: &[(&str, Value)]| {
            let mut all = vec![("t", text(t)), ("v", Value::Uint(v))];
            all.extend(pairs.iter().cloned());
            body(&all)
        };
        add(
            front_end,
            FrontEnd,
            hello(
                "FrontEndHello",
                &[
                    ("frontEnd", text("irc")),
                    ("instance", text("i")),
                    ("credential", Value::Bytes(b"t".to_vec())),
                ],
            ),
        );
        add(
            agent,
            Agent,
            hello(
                "AgentHello",
                &[
                    ("boot", Value::Bytes(vec![0; 16])),
                    ("user", text("mimi://a/u/a")),
                ],
            ),
        );
    }
    add(
        "unknown member kept",
        FrontEnd,
        request("Ping", &[("later", Value::Array(vec![Value::Null]))]),
    );
    stub_cases(&mut add);
    cases
}

/// A stub map of a Message `M1` in room `R1`, `pairs` put over it, and
/// `drop` left out (decision mimid-1wgh.275 item 4).
fn stub_map(pairs: &[(&str, Value)], drop: &str) -> Value {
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
    all.retain(|(k, _)| *k != drop);
    Value::Map(all.into_iter().map(|(k, v)| (text(k), v)).collect())
}

fn records_with(entry: Value) -> Vec<u8> {
    body(&[
        ("t", text("Records")),
        ("id", Value::Uint(1)),
        ("records", Value::Array(vec![entry])),
    ])
}

fn changed_stub(pairs: &[(&str, Value)]) -> Vec<u8> {
    let mut all = vec![
        ("t", text("Changed")),
        ("seq", Value::Uint(1)),
        ("change", text("MessageChanged")),
        ("key", text("M1")),
    ];
    all.extend(pairs.iter().cloned());
    body(&all)
}

/// Stubs at and past their rules, each named as a Records entry and as
/// Changed's `stub`: the cases of mimid-frontend's hostile.rs for stubs.
fn stub_variants() -> [(&'static str, &'static str, Value); 12] {
    let past = "k".repeat(MAX_KEY_LEN + 1);
    let at = "k".repeat(MAX_KEY_LEN);
    [
        ("stub", "stub in Changed", stub_map(&[], "")),
        (
            "stub at its limits",
            "stub at its limits in Changed",
            stub_map(
                &[
                    ("key", text(&at)),
                    ("room", text(&at)),
                    ("size", Value::Uint(u64::MAX)),
                ],
                "",
            ),
        ),
        (
            "stub tooLarge false",
            "stub tooLarge false in Changed",
            stub_map(&[("tooLarge", Value::Bool(false))], ""),
        ),
        (
            "stub tooLarge not a bool",
            "stub tooLarge not a bool in Changed",
            stub_map(&[("tooLarge", Value::Uint(1))], ""),
        ),
        (
            "stub with a record",
            "stub with a record in Changed",
            stub_map(&[("record", Value::Map(Vec::new()))], ""),
        ),
        (
            "stub without key",
            "stub without key in Changed",
            stub_map(&[], "key"),
        ),
        (
            "stub key past its limit",
            "stub key past its limit in Changed",
            stub_map(&[("key", text(&past))], ""),
        ),
        (
            "stub room past its limit",
            "stub room past its limit in Changed",
            stub_map(&[("room", text(&past))], ""),
        ),
        (
            "stub room empty",
            "stub room empty in Changed",
            stub_map(&[("room", text(""))], ""),
        ),
        (
            "stub without size",
            "stub without size in Changed",
            stub_map(&[], "size"),
        ),
        (
            "stub size negative",
            "stub size negative in Changed",
            stub_map(&[("size", Value::Nint(0))], ""),
        ),
        (
            "stub without tooLarge",
            "stub without tooLarge in Changed",
            stub_map(&[], "tooLarge"),
        ),
    ]
}

/// Stubs at and past their rules, in a Records entry and in Changed.
fn stub_cases(add: &mut impl FnMut(&'static str, End, Vec<u8>)) {
    for (in_records, in_changed, stub) in stub_variants() {
        add(in_records, End::Agent, records_with(stub.clone()));
        add(in_changed, End::Agent, changed_stub(&[("stub", stub)]));
    }
    add(
        "stub and record in Changed",
        End::Agent,
        changed_stub(&[
            ("record", Value::Map(vec![(text("key"), text("M1"))])),
            ("stub", stub_map(&[], "")),
        ]),
    );
    add(
        "stub not a map in Changed",
        End::Agent,
        changed_stub(&[("stub", text("M1"))]),
    );
}

/// An `Answer` whose result is `result`.
fn answer_with(result: Value) -> Vec<u8> {
    body(&[
        ("t", text("Answer")),
        ("id", Value::Uint(4)),
        ("result", result),
    ])
}

/// A History page's result: `messages`, and `more` false.
fn page_of(messages: Vec<Value>) -> Value {
    Value::Map(vec![
        (text("messages"), Value::Array(messages)),
        (text("more"), Value::Bool(false)),
    ])
}

/// A message image that is no stub.
fn image_m0() -> Value {
    Value::Map(vec![(text("key"), text("M0")), (text("room"), text("R1"))])
}

/// A History page read by the C library's `mfe_history_page` as the Rust
/// `HistoryPage` reads it (decision mimid-1wgh.346): every stub case of
/// Records and Changed after an image, and the page's own rules.
#[test]
fn history_pages_are_read_and_refused_alike() {
    let mut cases: Vec<(&str, Vec<u8>)> = stub_variants()
        .into_iter()
        .map(|(name, _, stub)| (name, answer_with(page_of(vec![image_m0(), stub]))))
        .collect();
    let with_ext = Value::Map(vec![
        (text("ext"), Value::Map(Vec::new())),
        (text("key"), text("M0")),
    ]);
    let with_bytes = Value::Map(vec![(text("key"), Value::Bytes(vec![1]))]);
    cases.extend([
        ("empty page", answer_with(page_of(Vec::new()))),
        (
            "stub with an unknown member",
            answer_with(page_of(vec![stub_map(&[("zz", Value::Null)], "")])),
        ),
        (
            "stub of no known type",
            answer_with(page_of(vec![stub_map(&[("type", text("Frob"))], "")])),
        ),
        (
            "stub without type",
            answer_with(page_of(vec![stub_map(&[], "type")])),
        ),
        (
            "stub of a Room",
            answer_with(page_of(vec![
                image_m0(),
                stub_map(&[("type", text("Room"))], ""),
            ])),
        ),
        (
            "stub of a Catalogue",
            answer_with(page_of(vec![stub_map(&[("type", text("Catalogue"))], "")])),
        ),
        (
            "stub of a Room tooLarge false",
            answer_with(page_of(vec![stub_map(
                &[("type", text("Room")), ("tooLarge", Value::Bool(false))],
                "",
            )])),
        ),
        ("entry not a map", answer_with(page_of(vec![text("M1")]))),
        ("image with ext", answer_with(page_of(vec![with_ext]))),
        ("image with bytes", answer_with(page_of(vec![with_bytes]))),
        ("result not a map", answer_with(text("page"))),
        (
            "without messages",
            answer_with(Value::Map(vec![(text("more"), Value::Bool(true))])),
        ),
        (
            "messages not an array",
            answer_with(Value::Map(vec![
                (text("messages"), Value::Map(Vec::new())),
                (text("more"), Value::Bool(true)),
            ])),
        ),
        (
            "without more",
            answer_with(Value::Map(vec![(
                text("messages"),
                Value::Array(vec![image_m0()]),
            )])),
        ),
        (
            "more not a bool",
            answer_with(Value::Map(vec![
                (text("messages"), Value::Array(Vec::new())),
                (text("more"), Value::Uint(1)),
            ])),
        ),
    ]);
    // Each case is what it says: these the Rust decoder reads, the rest
    // it refuses. A map without `tooLarge` is an image, so a stub's
    // members there are data.
    let accepted = [
        "stub",
        "stub at its limits",
        "stub without tooLarge",
        "empty page",
        "stub with an unknown member",
    ];
    for (name, bytes) in &cases {
        let said = mimid_frontend_ctest::rust_history_says(bytes);
        assert_eq!(
            !said.starts_with("error "),
            accepted.contains(name),
            "{name}: {said}"
        );
    }
    mimid_frontend_ctest::agree_history(&cases);
}

#[test]
fn step1_hostile_cases_are_refused_alike() {
    let cases = step1_cases();
    // Each case is what it says: these Rust refuses, the rest it reads.
    let accepted = [
        "body at the limit",
        "nesting at the limit",
        "image at its depth",
        "hello",
        "hello text at max",
        "hello credential at max",
        "agent hello",
        "blob chunk 0",
        "blob chunk at max",
        "scram at max",
        "key at max",
        "list at max",
        "report reason 255",
        "expiry at u32",
        "credential at i64::MIN",
        "active at i64::MAX",
        "active at i64::MIN",
        "front-end hello v 1",
        "hello v 3",
        "front-end hello v 2",
        "front-end hello v 3",
        "agent hello v 1",
        "agent hello v 2",
        "agent hello v 3",
        "unknown member kept",
        "stub",
        "stub in Changed",
        "stub at its limits",
        "stub at its limits in Changed",
    ];
    for (name, end, bytes) in &cases {
        let refused = match end {
            End::Agent => AgentMessage::decode(bytes).is_err(),
            End::FrontEnd => FrontEndMessage::decode(bytes).is_err(),
        };
        assert_eq!(refused, !accepted.contains(name), "{name}");
    }
    agree(&cases);
}

/// A map of `n` distinct 4-octet text keys with null values, then the
/// first key again when `twice`.
fn wide_map(n: u32, twice: bool) -> Vec<u8> {
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut out = vec![0xba];
    out.extend((n + u32::from(twice)).to_be_bytes());
    for i in 0..n {
        let mut key = [0x64, 0, 0, 0, 0, 0xf6];
        let mut rest = i as usize;
        for at in (1..=4).rev() {
            key[at] = DIGITS[rest % DIGITS.len()];
            rest /= DIGITS.len();
        }
        out.extend(key);
    }
    if twice {
        out.extend([0x64, b'0', b'0', b'0', b'0', 0xf6]);
    }
    out
}

/// A frame of one map with as many keys as fit is read alike, and its
/// last key repeating the first is refused alike, in time linear in the
/// map (bead mimid-hehk.10): the C reader once compared each key with
/// every key before it, 1.4 * 10^10 comparisons here.
///
/// Oracle: the Rust decoder, as for every case here; MAX_FRAME_LEN bounds
/// the size.
#[test]
fn a_map_of_as_many_keys_as_a_frame_holds_is_read_alike() {
    const KEYS: u32 = 170_000;
    let distinct = wide_map(KEYS, false);
    let again = wide_map(KEYS, true);
    assert!(again.len() <= MAX_FRAME_LEN, "{} octets", again.len());
    assert!(FrontEndMessage::decode(&again).is_err());
    agree(&[
        ("wide map", End::FrontEnd, distinct),
        ("wide map with a key twice", End::FrontEnd, again),
    ]);
}

/// A key twice and a later error in the same map is refused for the key,
/// and an error before the second key for the error, as Rust meets them
/// in order: the C reader looks for a repeated key only once the map has
/// stopped, so it must look when an error stops it too.
#[test]
fn a_key_twice_and_another_error_are_met_in_order() {
    // {"a": null, "a": null, "b": tag 0}
    let twice_then_tag = vec![
        0xa3, 0x61, b'a', 0xf6, 0x61, b'a', 0xf6, 0x61, b'b', 0xc0, 0x00,
    ];
    // {"a": tag 0, "a": null}
    let tag_then_twice = vec![0xa2, 0x61, b'a', 0xc0, 0x00, 0x61, b'a', 0xf6];
    // {"a": null, "a": {"x": tag 0}}: the outer key repeats before the
    // inner map's error.
    let twice_then_inner = vec![
        0xa2, 0x61, b'a', 0xf6, 0x61, b'a', 0xa1, 0x61, b'x', 0xc0, 0x00,
    ];
    let cbor_error = |bytes: &[u8]| cbor::decode(bytes).unwrap_err();
    assert_eq!(cbor_error(&twice_then_tag), cbor::CborError::DuplicateKey);
    assert_ne!(cbor_error(&tag_then_twice), cbor::CborError::DuplicateKey);
    assert_eq!(cbor_error(&twice_then_inner), cbor::CborError::DuplicateKey);
    agree(&[
        ("a key twice, then a tag", End::FrontEnd, twice_then_tag),
        ("a tag, then a key twice", End::FrontEnd, tag_then_twice),
        (
            "a key twice, then a map with a tag",
            End::FrontEnd,
            twice_then_inner,
        ),
    ]);
}

// --- Sweeps ----------------------------------------------------------------

fn s(t: &str) -> String {
    t.to_owned()
}

/// One of each request, every optional member present.
#[allow(clippy::too_many_lines, reason = "one per request type")]
fn every_op() -> Vec<Op> {
    let users = vec![s("mimi://a/u/b"), s("mimi://a/u/c")];
    vec![
        Op::Load,
        Op::Subscribe { from: 300 },
        Op::History {
            room: s("R1"),
            message: Some(s("M1")),
            time: None,
            direction: Direction::Before,
            limit: 50,
        },
        Op::History {
            room: s("R1"),
            message: None,
            time: Some(5),
            direction: Direction::After,
            limit: 50,
        },
        Op::AttachmentLink {
            message: s("M1"),
            blob_id: s("B1"),
            lifetime: 60,
        },
        Op::BlobPut {
            upload: Some(3),
            size: None,
            data: vec![1, 2, 3],
            last: false,
        },
        Op::BlobGet {
            blob_id: s("B1"),
            offset: 0,
        },
        Op::BlobInfo { blob_id: s("B1") },
        Op::Service { text: s("help") },
        Op::Login {
            secret: Secret::new(b"pw".to_vec()),
            source: Some(s("127.0.0.1:1")),
        },
        Op::ScramStart {
            client_first: b"n,,n=u,r=a".to_vec(),
            source: Some(s("x")),
        },
        Op::ScramFinish {
            session: 1,
            client_final: Secret::new(b"c=biws".to_vec()),
        },
        Op::Ping,
        Op::RecordCounts,
        Op::CreateRoom {
            key: s("R1"),
            name: s("lobby"),
            invite: users.clone(),
            discoverable: Some(true),
            open_join: Some(false),
        },
        Op::OpenDirect {
            key: s("R2"),
            user: s("mimi://a/u/b"),
        },
        Op::ChangeMembers {
            room: s("R1"),
            invite: Some(users.clone()),
            remove: Some(users.clone()),
            roles: Some(vec![RoleChange {
                user: s("mimi://a/u/b"),
                role: Role::Admin,
                extra: Vec::new(),
            }]),
            leave: Some(true),
        },
        Op::SetSubject {
            room: s("R1"),
            subject: s("s"),
        },
        Op::Leave { room: s("R1") },
        Op::ForgetRoom { room: s("R1") },
        Op::HideRoom { room: s("R1") },
        Op::Send {
            key: s("K1"),
            room: s("R1"),
            text: s("hi"),
            body_type: None,
            files: Some(vec![OutgoingFile {
                blob_id: s("B1"),
                media_type: s("text/plain"),
                file_name: s("a.txt"),
                extra: Vec::new(),
            }]),
            expiry: Some(MessageExpiry {
                sender_expires_at: Some(9),
                burn_on_read: Some(true),
                expires_after_read_seconds: Some(30),
                extra: Vec::new(),
            }),
            in_reply_to: Some(s("M0")),
            in_reply_to_version: Some(vec![9, 9]),
            topic: Topic::Id(s("T")),
        },
        Op::Edit {
            message: s("M1"),
            text: s("x"),
            body_type: BodyType::Plain,
        },
        Op::Retract { message: s("M1") },
        Op::React {
            key: s("K2"),
            message: s("M1"),
            version: Some(vec![1]),
            reaction: s("+"),
        },
        Op::Unreact {
            message: s("M1"),
            reaction: s("+"),
        },
        Op::DeleteMessage { message: s("M1") },
        Op::Ban {
            key: s("B1"),
            room: s("R1"),
            user: s("mimi://a/u/b"),
            reason: Some(s("spam")),
            expires_at: Some(10),
        },
        Op::SetBanTerms {
            ban: s("B1"),
            reason: Some(s("r")),
            expires_at: Some(1),
        },
        Op::Unban { ban: s("B1") },
        Op::Kick {
            room: s("R1"),
            users: users.clone(),
        },
        Op::Report {
            messages: vec![s("M1")],
            reason: 3,
            note: s("n"),
        },
        Op::AddPerson {
            key: s("P1"),
            user: s("mimi://a/u/b"),
            display_name: Some(s("Bob")),
        },
        Op::RenamePerson {
            person: s("P1"),
            display_name: Some(s("B")),
        },
        Op::BlockPerson {
            person: s("P1"),
            blocked: true,
        },
        Op::ForgetPerson { person: s("P1") },
        Op::SetReadPosition {
            key: s("X1"),
            room: s("R1"),
            message: Some(s("M1")),
            at: Some(5),
        },
        Op::ForgetReadPosition { key: s("X1") },
        Op::SetMessageExpiry {
            room: s("R1"),
            seconds: Some(60),
        },
        Op::MarkRead {
            message: s("M1"),
            at: 7,
        },
        Op::Allow {
            user: s("mimi://a/u/b"),
        },
        Op::Deny {
            user: s("mimi://a/u/b"),
        },
        Op::Consents,
        Op::Devices,
        Op::ForgetDevice { device: s("D1") },
        Op::AcceptInvite { number: 1 },
        Op::DeclineInvite { number: 2 },
        Op::StartCall {
            key: s("C1"),
            parent: s("R1"),
            among: Some(users),
        },
        Op::SendCallSignal {
            room: s("C1"),
            kind: SignalKind::Candidate,
            sdp: s("a=x"),
        },
        Op::LookupRoom {
            uri: s("mimi://b/r/x"),
            again: Some(true),
        },
        Op::JoinCatalogueRoom {
            uri: s("mimi://b/r/x"),
        },
        Op::ForgetCatalogueRoom {
            uri: s("mimi://b/r/x"),
        },
        Op::SetRoomAccess {
            room: s("R1"),
            discoverable: Some(false),
            open_join: Some(true),
        },
        Op::CredentialActive { credential: -3 },
        Op::CredentialActive {
            credential: i64::MAX,
        },
    ]
}

fn image(pairs: &[(&str, Value)]) -> RecordImage {
    RecordImage::new(Value::Map(
        pairs.iter().map(|(k, v)| (text(k), v.clone())).collect(),
    ))
    .unwrap()
}

/// One of each agent message, and a Changed of every change.
#[allow(clippy::too_many_lines, reason = "one per message and change")]
fn every_agent_message() -> Vec<AgentMessage> {
    let room = image(&[
        ("key", text("R1")),
        ("n", Value::Nint(4)),
        (
            "members",
            Value::Array(vec![Value::Map(vec![(text("user"), text("u"))])]),
        ),
        ("on", Value::Bool(true)),
        ("none", Value::Null),
    ]);
    let k = || s("K1");
    let changes = vec![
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
            messages: vec![s("M1"), s("M2")],
            bans: vec![s("B1")],
        },
        Change::SystemChatAdded(k()),
        Change::SystemChatForgotten {
            key: k(),
            contact: s("P1"),
            messages: vec![s("M1")],
        },
        Change::CallSignal {
            room: s("C1"),
            sender: s("mimi://a/u/b"),
            kind: SignalKind::Offer,
            sdp: s("v=0"),
        },
        Change::MessageAdded(k()),
        Change::MessageChanged(k()),
        Change::MessageDeleted(k()),
        Change::MessageExpired(k()),
        Change::BanAdded(k()),
        Change::BanChanged(k()),
        Change::BanLifted(k()),
        Change::InvitePending(4),
        Change::InviteGone(5),
        Change::ReadPositionMoved(k()),
        Change::ReadPositionForgotten(k()),
        Change::CatalogueChanged(format!("mimi://b/r/{}", "x".repeat(400))),
    ];
    let mut messages = vec![
        AgentMessage::Hello(AgentHello {
            v: 1,
            boot: [7; 16],
            user: s("mimi://a/u/a"),
            extra: Vec::new(),
        }),
        AgentMessage::Records(Records {
            id: 1,
            records: vec![
                RecordEntry::Record(Record {
                    record_type: RecordType::Room,
                    record: room.clone(),
                    extra: Vec::new(),
                }),
                RecordEntry::Record(Record {
                    record_type: RecordType::Account,
                    record: image(&[("user", text("u"))]),
                    extra: Vec::new(),
                }),
            ],
            extra: Vec::new(),
        }),
        // Stubs (decision mimid-1wgh.275 item 4): with and without a
        // room, beside a record.
        AgentMessage::Records(Records {
            id: 6,
            records: vec![
                RecordEntry::Stub(stub(RecordType::Message, Some("R1"))),
                RecordEntry::Record(Record {
                    record_type: RecordType::Room,
                    record: room.clone(),
                    extra: Vec::new(),
                }),
                RecordEntry::Stub(stub(RecordType::Person, None)),
            ],
            extra: Vec::new(),
        }),
        AgentMessage::Changed(Changed {
            seq: 11,
            change: Change::MessageChanged(k()),
            record: None,
            stub: Some(stub(RecordType::Message, Some("R1"))),
            extra: Vec::new(),
        }),
        AgentMessage::Changed(Changed {
            seq: 12,
            change: Change::InvitePending(4),
            record: None,
            stub: Some(stub(RecordType::Invite, None)),
            extra: Vec::new(),
        }),
        AgentMessage::Loaded(Loaded {
            id: 1,
            seq: 9,
            extra: Vec::new(),
        }),
        AgentMessage::TooOld(TooOld {
            id: 2,
            extra: Vec::new(),
        }),
        AgentMessage::Answer(Answer {
            id: 3,
            result: Some(
                ActionResult {
                    outcome: Some(Outcome::Queued),
                    record: Some(room.clone()),
                    changed: Some(true),
                    value: None,
                    extra: Vec::new(),
                }
                .to_payload(),
            ),
            extra: Vec::new(),
        }),
        AgentMessage::Answer(Answer {
            id: 4,
            result: None,
            extra: Vec::new(),
        }),
        AgentMessage::Error(ErrorMessage {
            id: Some(5),
            code: ErrorCode::NotFound,
            text: Some(s("no such room")),
            capability: None,
            hub: false,
            extra: Vec::new(),
        }),
        AgentMessage::Error(ErrorMessage {
            id: Some(6),
            code: ErrorCode::NotAllowed,
            text: Some(s("the user's role does not hold canBan")),
            capability: Some(s("canBan")),
            hub: false,
            extra: Vec::new(),
        }),
        AgentMessage::Error(ErrorMessage {
            id: Some(7),
            code: ErrorCode::Refused,
            text: None,
            capability: None,
            hub: true,
            extra: Vec::new(),
        }),
        AgentMessage::Error(ErrorMessage::new(None, ErrorCode::Unauthorized)),
        AgentMessage::CredentialRevoked(CredentialRevoked {
            credential: -3,
            extra: Vec::new(),
        }),
    ];
    for change in changes {
        messages.push(AgentMessage::Changed(Changed {
            seq: 10,
            change,
            record: Some(room.clone()),
            stub: None,
            extra: Vec::new(),
        }));
    }
    messages
}

/// A stub of `record_type`, key `K1`, a size past a frame.
fn stub(record_type: RecordType, room: Option<&str>) -> RecordStub {
    RecordStub {
        record_type,
        key: s("K1"),
        size: 1_048_577,
        room: room.map(s),
        extra: Vec::new(),
    }
}

/// Values of every kind, to put where a member was.
fn replacements() -> Vec<Value> {
    vec![
        Value::Bool(true),
        Value::Uint(0),
        Value::Uint(256),
        Value::Uint(u64::MAX),
        Value::Nint(0),
        text(""),
        text("x"),
        text(&"k".repeat(MAX_KEY_LEN + 1)),
        Value::Bytes(Vec::new()),
        Value::Bytes(vec![1]),
        Value::Array(Vec::new()),
        Value::Array(vec![text("x")]),
        Value::Map(Vec::new()),
        Value::Null,
    ]
}

/// `value` with one change anywhere in it: a member or item removed or
/// replaced by each of [`replacements`], a container's contents changed
/// the same way below it, an unknown member added to each map.
fn mutations(value: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    match value {
        Value::Map(entries) => {
            for i in 0..entries.len() {
                let mut e = entries.clone();
                e.remove(i);
                out.push(Value::Map(e));
                for r in replacements() {
                    let mut e = entries.clone();
                    e[i].1 = r;
                    out.push(Value::Map(e));
                }
                for m in mutations(&entries[i].1) {
                    let mut e = entries.clone();
                    e[i].1 = m;
                    out.push(Value::Map(e));
                }
            }
            let mut e = entries.clone();
            e.push((text("zz"), Value::Array(vec![Value::Null])));
            out.push(Value::Map(e));
        }
        Value::Array(items) => {
            for i in 0..items.len() {
                let mut a = items.clone();
                a.remove(i);
                out.push(Value::Array(a));
                for r in replacements() {
                    let mut a = items.clone();
                    a[i] = r;
                    out.push(Value::Array(a));
                }
                for m in mutations(&items[i]) {
                    let mut a = items.clone();
                    a[i] = m;
                    out.push(Value::Array(a));
                }
            }
        }
        _ => {}
    }
    out
}

fn sweep(end: End, bodies: Vec<Vec<u8>>) -> usize {
    let mut cases: Vec<(&str, End, Vec<u8>)> = Vec::new();
    for bytes in bodies {
        let value = cbor::decode(&bytes).unwrap();
        cases.push(("valid", end, bytes));
        for m in mutations(&value) {
            cases.push(("mutated", end, cbor::encode(&m)));
        }
    }
    agree(&cases);
    cases.len()
}

#[test]
fn every_request_and_each_mutation_of_it_is_read_alike() {
    let mut bodies: Vec<Vec<u8>> = every_op()
        .into_iter()
        .enumerate()
        .map(|(i, op)| {
            FrontEndMessage::Request(Request {
                id: i as u64 + 1,
                op,
                extra: Vec::new(),
            })
            .encode()
        })
        .collect();
    bodies.push(
        FrontEndMessage::Hello(FrontEndHello {
            v: 1,
            front_end: s("purple"),
            instance: s("p-1"),
            credential: Secret::new(b"tok".to_vec()),
            extra: Vec::new(),
        })
        .encode(),
    );
    // Every request type is in the sweep.
    let names: std::collections::BTreeSet<&str> = every_op().iter().map(Op::name).collect();
    assert_eq!(names.len(), Op::names().len());
    let n = sweep(End::FrontEnd, bodies);
    assert!(n > 3_000, "{n} cases");
}

#[test]
fn every_agent_message_and_each_mutation_of_it_is_read_alike() {
    let bodies: Vec<Vec<u8>> = every_agent_message()
        .iter()
        .map(AgentMessage::encode)
        .collect();
    let n = sweep(End::Agent, bodies);
    assert!(n > 5_000, "{n} cases");
}

/// Every fixture cut short at each length, and with each octet replaced by
/// each of a few that start other kinds of item.
#[test]
fn fixtures_cut_short_or_with_an_octet_replaced_are_read_alike() {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../mimid-frontend/tests/fixtures");
    let mut cases: Vec<(&str, End, Vec<u8>)> = Vec::new();
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "hex"))
        .collect();
    names.sort();
    for path in names {
        let bytes = hex_fixture(&std::fs::read_to_string(&path).unwrap());
        for end in [End::Agent, End::FrontEnd] {
            for len in 0..bytes.len() {
                cases.push(("cut", end, bytes[..len].to_vec()));
            }
            for at in 0..bytes.len() {
                for b in [
                    0x00, 0x17, 0x18, 0x1c, 0x1f, 0x20, 0x3f, 0x40, 0x5f, 0x60, 0x7f, 0x80, 0x9f,
                    0xa0, 0xbf, 0xc0, 0xe0, 0xf4, 0xf6, 0xf7, 0xf8, 0xf9, 0xff,
                ] {
                    let mut changed = bytes.clone();
                    changed[at] = b;
                    cases.push(("octet", end, changed));
                }
            }
        }
    }
    agree(&cases);
}

// --- Frames ----------------------------------------------------------------

/// What `mfe-tool frames <chunk>` prints, from the Rust reader.
fn rust_frames(stream: &[u8], chunk: usize) -> String {
    let mut reader = Reader::new();
    let mut out = String::new();
    let mut at = 0;
    loop {
        let n = chunk.min(stream.len() - at);
        reader.push(&stream[at..at + n]);
        at += n;
        let mut failed = false;
        loop {
            match reader.next_frame() {
                Ok(Some(body)) => out.push_str(&format!("frame {}\n", hex(&body))),
                Ok(None) => break,
                Err(e) => {
                    out.push_str(&format!("error {e:?}\nid none\n"));
                    failed = true;
                    break;
                }
            }
        }
        if failed || at == stream.len() {
            break;
        }
    }
    out.push_str(&format!(
        "buffered {}\nwanted {}\n",
        reader.buffered(),
        reader.wanted()
    ));
    out
}

#[test]
fn frames_are_cut_and_refused_alike() {
    let max = u32::try_from(MAX_FRAME_LEN).unwrap();
    let two = [
        frame::encode(&[0xa0]).unwrap(),
        frame::encode(&[0xa1, 0x61, b'a', 0x01]).unwrap(),
    ]
    .concat();
    let streams: Vec<Vec<u8>> = vec![
        two.clone(),
        max.to_be_bytes().to_vec(),
        [(max + 1).to_be_bytes().to_vec(), vec![0; 64]].concat(),
        vec![0xff, 0xff, 0xff, 0xff, 0xa0],
        vec![0, 0, 0, 0],
        vec![0, 0, 1],
        vec![0, 0, 0, 3, 0xa0],
        [two.clone(), vec![0, 0, 0, 0], two].concat(),
        Vec::new(),
    ];
    for stream in &streams {
        for chunk in [1, 3, FRAME_PREFIX_LEN, 1000] {
            let c = tool(&["frames", &chunk.to_string()], stream);
            assert_eq!(c, rust_frames(stream, chunk), "{} by {chunk}", hex(stream));
        }
    }
    // The one past the limit is refused holding none of its body.
    let c = tool(&["frames", "1000"], &streams[2]);
    assert!(
        c.contains("error TooLarge(1048577)\n") && c.contains("buffered 0\n"),
        "{c}"
    );
    assert!(!c.contains("not sticky"), "{c}");
}

#[test]
fn a_payload_answer_and_an_answer_in_any_shape_are_read() {
    // Answer's result is any item (§4.4): even a scalar is carried.
    let cases: Vec<(&str, End, Vec<u8>)> = [
        Value::Uint(1),
        Value::Null,
        Value::Array(vec![Value::Bytes(vec![1])]),
    ]
    .into_iter()
    .map(|v| {
        let a = AgentMessage::Answer(Answer {
            id: 1,
            result: Some(Payload::new(v).unwrap()),
            extra: Vec::new(),
        });
        ("answer", End::Agent, a.encode())
    })
    .collect();
    agree(&cases);
}
