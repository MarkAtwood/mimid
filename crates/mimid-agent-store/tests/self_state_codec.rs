//! The self-state codec (docs/design/self-room.md §6.2, §10 Codec; bead
//! mimid-7n7n.23.3): fixtures in the fixed direction (decode, compare,
//! re-encode, byte-identical) and hostile input.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use mimi_content::MessageId;
use mimid_agent_store::self_state::codec::{
    Base, Block, Contact, DecodeError, EncodeError, MAX_DISPLAY_NAME_BYTES, MAX_OPS_PER_MESSAGE,
    MAX_SELF_STATE_MESSAGE_BYTES, MAX_SELF_STATE_URI_BYTES, MAX_UNKNOWN_OP_DEPTH, Op, Read,
    SelfState, Snapshot, UnknownOp, Version, VersionedEntry,
};
use sha2::{Digest, Sha256};

const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/self_state");

const BOB: &str = "mimi://a.example/u/bob";
const EVE: &str = "mimi://a.example/u/eve";
const TEAM: &str = "mimi://a.example/r/team";

// ------------------------------------------------------------- fixtures

/// Reads a hand-written `.hex` fixture: hex digits, whitespace ignored,
/// `;` to the end of the line a comment.
fn hand_hex(name: &str) -> Vec<u8> {
    let text = fs::read_to_string(Path::new(FIXTURE_DIR).join(format!("{name}.hex")))
        .unwrap_or_else(|e| panic!("read {name}.hex: {e}"));
    let digits: String = text
        .lines()
        .map(|line| line.split(';').next().unwrap_or(""))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    hex::decode(digits).unwrap_or_else(|e| panic!("{name}.hex: {e}"))
}

fn cbor2_output(name: &str) -> Vec<u8> {
    fs::read(Path::new(FIXTURE_DIR).join(format!("{name}.cbor")))
        .unwrap_or_else(|e| panic!("read {name}.cbor: {e}"))
}

fn message_id(octet: u8) -> MessageId {
    let mut id = [octet; 32];
    id[0] = 1;
    MessageId(id)
}

fn block(user: &str, blocked: bool) -> Op {
    Op::Block(Block {
        user: user.to_owned(),
        blocked,
        base: None,
    })
}

fn contact(user: &str, present: bool, name: Option<&str>) -> Op {
    Op::Contact(Contact {
        user: user.to_owned(),
        present,
        name: name.map(str::to_owned),
        base: None,
    })
}

fn team_read() -> Op {
    Op::Read(Read {
        room: TEAM.to_owned(),
        accepted_at: 1_764_806_400_123,
        message_id: message_id(0xaa),
        read_at: 1_764_806_405_000,
    })
}

fn entry(accepted_at: u64, id: u8, op: Op) -> VersionedEntry {
    VersionedEntry {
        accepted_at,
        message_id: message_id(id),
        entry: op,
    }
}

/// Decodes the fixture, compares it to `expected`, re-encodes it and
/// requires the same bytes. The hand-written hex and cbor2's output must
/// agree first.
fn check_fixture(name: &str, expected: &SelfState) {
    let bytes = hand_hex(name);
    assert_eq!(
        bytes,
        cbor2_output(name),
        "{name}: hand hex and cbor2 differ"
    );
    let decoded = SelfState::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(&decoded, expected, "{name}: decoded value");
    let encoded = decoded.encode().unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(encoded, bytes, "{name}: re-encoding differs");
}

#[test]
fn ops_block_fixture() {
    check_fixture("ops-block", &SelfState::Ops(vec![block(BOB, true)]));
}

#[test]
fn ops_contact_fixture() {
    check_fixture(
        "ops-contact",
        &SelfState::Ops(vec![
            contact(BOB, true, Some("Bob")),
            contact(EVE, false, None),
        ]),
    );
}

#[test]
fn ops_read_fixture() {
    check_fixture("ops-read", &SelfState::Ops(vec![team_read()]));
}

/// §5.5: an op of a kind this version does not know comes back byte for
/// byte.
#[test]
fn ops_unknown_fixture() {
    let bytes = hand_hex("ops-unknown");
    let SelfState::Ops(ops) = SelfState::decode(&bytes).expect("decode") else {
        panic!("not Ops");
    };
    let [first, Op::Unknown(unknown)] = &ops[..] else {
        panic!("wrong ops: {ops:?}");
    };
    assert_eq!(first, &block(BOB, false));
    assert_eq!(unknown.kind(), 7);
    // The op's own bytes, from the hex fixture's UnknownOp line on.
    let raw = hex::decode("8407a26161016162824200ff21f93e00f6").expect("hex");
    assert_eq!(unknown.as_bytes(), &raw[..]);
    let rebuilt = UnknownOp::new(&raw).expect("UnknownOp::new");
    check_fixture(
        "ops-unknown",
        &SelfState::Ops(vec![block(BOB, false), Op::Unknown(rebuilt)]),
    );
}

#[test]
fn snapshot_fixture() {
    let unknown = UnknownOp::new(&[0x82, 0x09, 0x61, 0x78]).expect("UnknownOp");
    check_fixture(
        "snapshot",
        &SelfState::Snapshot(Snapshot {
            entries: vec![
                entry(1_764_806_300_000, 0x11, block(BOB, true)),
                entry(
                    1_764_806_301_000,
                    0x22,
                    contact(BOB, true, Some("Al\u{200b}ice\u{202e}")),
                ),
                entry(1_764_806_405_000, 0x33, team_read()),
                entry(1_764_806_405_000, 0x44, Op::Unknown(unknown)),
            ],
            watermark: None,
        }),
    );
}

#[test]
fn snapshot_watermark_fixture() {
    check_fixture(
        "snapshot-watermark",
        &SelfState::Snapshot(Snapshot {
            entries: vec![entry(1_764_806_405_000, 0x33, contact(EVE, false, None))],
            watermark: Some(Version {
                accepted_at: 1_764_806_301_000,
                message_id: message_id(0x22),
            }),
        }),
    );
}

/// §5.1: versions order by `accepted_at`, then MessageId.
#[test]
fn versions_order_by_time_then_message_id() {
    let a = entry(5, 0x44, block(BOB, true)).version();
    let b = entry(6, 0x11, block(BOB, true)).version();
    let c = entry(6, 0x22, block(BOB, true)).version();
    assert!(a < b && b < c);
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
            hex
        })
}

#[test]
fn every_fixture_matches_its_recorded_sha256() {
    let dir = Path::new(FIXTURE_DIR);
    let record = fs::read_to_string(dir.join("PROVENANCE")).expect("read PROVENANCE");
    let mut recorded = BTreeSet::new();
    for line in record
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [expected, name] = fields[..] else {
            panic!("PROVENANCE row does not have 2 fields: {line:?}");
        };
        let bytes = fs::read(dir.join(name)).unwrap_or_else(|e| panic!("read {name}: {e}"));
        assert_eq!(sha256_hex(&bytes), expected, "SHA-256 mismatch for {name}");
        assert!(recorded.insert(name.to_owned()), "{name} listed twice");
    }
    let present: BTreeSet<String> = fs::read_dir(dir)
        .expect("list fixture directory")
        .map(|entry| {
            entry
                .expect("read directory entry")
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

// ------------------------------------------------------- hostile input

/// A CBOR head in shortest form.
fn head(major: u8, arg: u64) -> Vec<u8> {
    let m = major << 5;
    match arg {
        0..=23 => vec![m | arg as u8],
        24..=0xff => vec![m | 24, arg as u8],
        0x100..=0xffff => [&[m | 25][..], &(arg as u16).to_be_bytes()].concat(),
        0x1_0000..=0xffff_ffff => [&[m | 26][..], &(arg as u32).to_be_bytes()].concat(),
        _ => [&[m | 27][..], &arg.to_be_bytes()].concat(),
    }
}

fn text_item(bytes: &[u8]) -> Vec<u8> {
    [head(3, bytes.len() as u64), bytes.to_vec()].concat()
}

/// `[1, [0, [ops...]]]` around already encoded ops.
fn ops_message(ops: &[Vec<u8>]) -> Vec<u8> {
    [
        vec![0x82, 0x01, 0x82, 0x00],
        head(4, ops.len() as u64),
        ops.concat(),
    ]
    .concat()
}

/// A Block op whose user field is the raw text octets `user`.
fn block_item(user: &[u8]) -> Vec<u8> {
    [vec![0x83, 0x00], text_item(user), vec![0xf5]].concat()
}

/// A present Contact for Bob whose name is the raw text octets `name`.
fn contact_item(name: &[u8]) -> Vec<u8> {
    [
        vec![0x84, 0x01],
        text_item(BOB.as_bytes()),
        vec![0xf5],
        text_item(name),
    ]
    .concat()
}

/// An UnknownOp of kind 3 holding `values`.
fn unknown_item(values: &[u8], count: u64) -> Vec<u8> {
    [head(4, count + 1), vec![0x03], values.to_vec()].concat()
}

fn decode(bytes: &[u8]) -> Result<SelfState, DecodeError> {
    SelfState::decode(bytes)
}

fn ops_of(ops: Vec<Op>) -> SelfState {
    SelfState::Ops(ops)
}

#[test]
fn message_size_at_and_past_the_limit() {
    // An UnknownOp holding one byte string, sized so the whole message is
    // exactly the limit: 4 octets of message head, 1 of ops head, 1 of op
    // array head, 1 of kind, 5 of byte-string head (length > 0xffff).
    let fill = MAX_SELF_STATE_MESSAGE_BYTES - 12;
    let op = unknown_item(&[head(2, fill as u64), vec![0; fill]].concat(), 1);
    let at = ops_message(&[op]);
    assert_eq!(at.len(), MAX_SELF_STATE_MESSAGE_BYTES);
    let state = decode(&at).expect("a message at the limit decodes");
    assert_eq!(state.encode().expect("and encodes"), at);

    let fill = fill + 1;
    let op = unknown_item(&[head(2, fill as u64), vec![0; fill]].concat(), 1);
    let past = ops_message(std::slice::from_ref(&op));
    assert_eq!(past.len(), MAX_SELF_STATE_MESSAGE_BYTES + 1);
    assert_eq!(
        decode(&past),
        Err(DecodeError::TooLarge {
            len: MAX_SELF_STATE_MESSAGE_BYTES + 1
        })
    );
    // An UnknownOp alone may not exceed it either.
    assert_eq!(
        UnknownOp::new(&vec![0; MAX_SELF_STATE_MESSAGE_BYTES + 1]),
        Err(DecodeError::TooLarge {
            len: MAX_SELF_STATE_MESSAGE_BYTES + 1
        })
    );
    // The encoder refuses what the decoder would.
    let unknown = UnknownOp::new(&op[..op.len() - 1]);
    assert!(unknown.is_err(), "a truncated op is refused");
    let small = UnknownOp::new(&unknown_item(&[0x40], 1)).expect("small op");
    let big = ops_of(vec![
        Op::Unknown(small),
        Op::Unknown(
            UnknownOp::new(&unknown_item(
                &[head(2, (fill - 2) as u64), vec![0; fill - 2]].concat(),
                1,
            ))
            .expect("big op"),
        ),
    ]);
    assert!(matches!(big.encode(), Err(EncodeError::TooLarge { .. })));
}

#[test]
fn op_count_at_and_past_the_limit() {
    let op = block_item(BOB.as_bytes());
    let at = ops_message(&vec![op.clone(); MAX_OPS_PER_MESSAGE]);
    let SelfState::Ops(ops) = decode(&at).expect("1024 ops decode") else {
        panic!("not Ops");
    };
    assert_eq!(ops.len(), MAX_OPS_PER_MESSAGE);
    assert_eq!(ops_of(ops).encode().expect("encode"), at);

    let past = ops_message(&vec![op; MAX_OPS_PER_MESSAGE + 1]);
    assert_eq!(
        decode(&past),
        Err(DecodeError::TooManyOps {
            count: MAX_OPS_PER_MESSAGE as u64 + 1
        })
    );
    let too_many = ops_of(vec![block(BOB, true); MAX_OPS_PER_MESSAGE + 1]);
    assert!(matches!(
        too_many.encode(),
        Err(EncodeError::TooManyOps { count }) if count == MAX_OPS_PER_MESSAGE + 1
    ));
}

/// Decision mimid-1wgh.240: the cap bounds a snapshot's entries too.
#[test]
fn snapshot_entry_count_at_and_past_the_limit() {
    let one = entry(1, 0x11, block(BOB, true));
    let at = SelfState::Snapshot(Snapshot {
        entries: vec![one.clone(); MAX_OPS_PER_MESSAGE],
        watermark: None,
    });
    let bytes = at.encode().expect("1024 entries encode");
    assert_eq!(decode(&bytes).expect("and decode"), at);

    let past = SelfState::Snapshot(Snapshot {
        entries: vec![one; MAX_OPS_PER_MESSAGE + 1],
        watermark: None,
    });
    assert!(matches!(past.encode(), Err(EncodeError::TooManyOps { .. })));
    // The same message with its count raised by hand: 0x99 0x0401.
    let mut raised = bytes.clone();
    assert_eq!(&raised[4..7], &[0x99, 0x04, 0x00]);
    raised[6] = 0x01;
    assert_eq!(
        decode(&raised),
        Err(DecodeError::TooManyOps {
            count: MAX_OPS_PER_MESSAGE as u64 + 1
        })
    );
}

#[test]
fn empty_lists_are_refused() {
    assert_eq!(
        decode(&[0x82, 0x01, 0x82, 0x00, 0x80]),
        Err(DecodeError::Empty { field: "Ops" })
    );
    assert_eq!(
        decode(&[0x82, 0x01, 0x82, 0x01, 0x80]),
        Err(DecodeError::Empty { field: "Snapshot" })
    );
    assert!(matches!(
        ops_of(vec![]).encode(),
        Err(EncodeError::Empty { .. })
    ));
}

#[test]
fn display_name_at_and_past_the_limit() {
    // Multi-octet characters: the limit counts octets.
    let at = "\u{00e9}".repeat(MAX_DISPLAY_NAME_BYTES / 2);
    assert_eq!(at.len(), MAX_DISPLAY_NAME_BYTES);
    let bytes = ops_message(&[contact_item(at.as_bytes())]);
    let state = decode(&bytes).expect("a 256-octet name decodes");
    assert_eq!(state, ops_of(vec![contact(BOB, true, Some(&at))]));
    assert_eq!(state.encode().expect("encode"), bytes);

    let past = "a".repeat(MAX_DISPLAY_NAME_BYTES + 1);
    assert_eq!(
        decode(&ops_message(&[contact_item(past.as_bytes())])),
        Err(DecodeError::DisplayNameTooLong {
            len: MAX_DISPLAY_NAME_BYTES as u64 + 1
        })
    );
    assert!(matches!(
        ops_of(vec![contact(BOB, true, Some(&past))]).encode(),
        Err(EncodeError::DisplayNameTooLong { .. })
    ));
    // Refused on the declared length, before the octets are there.
    let declared_only = ops_message(&[[
        vec![0x84, 0x01],
        text_item(BOB.as_bytes()),
        vec![0xf5],
        head(3, u64::MAX),
    ]
    .concat()]);
    assert_eq!(
        decode(&declared_only),
        Err(DecodeError::DisplayNameTooLong { len: u64::MAX })
    );
}

/// Names pass NUL, bidi controls and zero-width characters through
/// unchanged; rendering them is the front end's job.
#[test]
fn names_keep_nul_bidi_and_zero_width() {
    for name in [
        "a\u{0}b",
        "\u{202e}evil\u{202c}",
        "\u{2067}x\u{2069}",
        "zero\u{200b}\u{200c}\u{200d}\u{feff}width",
        "\u{0}",
        "",
    ] {
        let bytes = ops_message(&[contact_item(name.as_bytes())]);
        let state = decode(&bytes).unwrap_or_else(|e| panic!("{name:?}: {e}"));
        assert_eq!(state, ops_of(vec![contact(BOB, true, Some(name))]));
        assert_eq!(state.encode().expect("encode"), bytes);
    }
}

#[test]
fn invalid_utf8_is_refused() {
    for bad in [
        &[0xff][..],
        &[0xc0, 0x80],
        &[0xed, 0xa0, 0x80],
        &[0xe2, 0x80],
    ] {
        let in_name = ops_message(&[contact_item(bad)]);
        assert!(
            matches!(
                decode(&in_name),
                Err(DecodeError::InvalidUtf8 { field: "name", .. })
            ),
            "{bad:x?} in a name"
        );
        let in_user = ops_message(&[block_item(&[b"mimi://a.example/u/", bad].concat())]);
        assert!(
            matches!(
                decode(&in_user),
                Err(DecodeError::InvalidUtf8 { field: "user", .. })
            ),
            "{bad:x?} in a user URI"
        );
        let in_unknown = ops_message(&[unknown_item(&text_item(bad), 1)]);
        assert!(
            matches!(decode(&in_unknown), Err(DecodeError::InvalidUtf8 { .. })),
            "{bad:x?} in an unknown op"
        );
    }
}

#[test]
fn uris_must_be_uris() {
    for bad in [
        "",
        "relative/path",
        "//a.example/u/bob",
        "mimi://a.example/u/b ob",
        "mimi://a.example/u/b\u{0}ob",
        "mimi://a.example/u/\u{202e}bob",
        "mimi://a.example/u/b\u{200b}ob",
        "mimi://a.example/u/b%zzob",
    ] {
        let bytes = ops_message(&[block_item(bad.as_bytes())]);
        assert!(
            matches!(
                decode(&bytes),
                Err(DecodeError::InvalidUri { field: "user", .. })
            ),
            "user {bad:?}"
        );
        assert!(
            matches!(
                ops_of(vec![block(bad, true)]).encode(),
                Err(EncodeError::InvalidUri { field: "user" })
            ),
            "encode user {bad:?}"
        );
        let read = Op::Read(Read {
            room: bad.to_owned(),
            accepted_at: 1,
            message_id: message_id(1),
            read_at: 1,
        });
        assert!(
            matches!(
                ops_of(vec![read]).encode(),
                Err(EncodeError::InvalidUri { field: "room" })
            ),
            "encode room {bad:?}"
        );
    }
}

#[test]
fn uri_length_at_and_past_the_limit() {
    let prefix = "mimi://a.example/u/";
    let at = format!(
        "{prefix}{}",
        "b".repeat(MAX_SELF_STATE_URI_BYTES - prefix.len())
    );
    let bytes = ops_message(&[block_item(at.as_bytes())]);
    assert_eq!(
        decode(&bytes).expect("URI at the limit"),
        ops_of(vec![block(&at, true)])
    );
    let past = format!("{at}b");
    assert_eq!(
        decode(&ops_message(&[block_item(past.as_bytes())])),
        Err(DecodeError::UriTooLong {
            field: "user",
            len: MAX_SELF_STATE_URI_BYTES as u64 + 1
        })
    );
    assert!(matches!(
        ops_of(vec![block(&past, true)]).encode(),
        Err(EncodeError::UriTooLong { field: "user", .. })
    ));
}

/// Non-shortest heads in each kind of field (RFC 8949 §4.2.1).
#[test]
fn non_shortest_heads_are_refused() {
    let canonical = hand_hex("ops-read");
    assert!(decode(&canonical).is_ok());
    let cases: Vec<(&str, Vec<u8>)> = vec![
        // version 1 as 0x18 0x01.
        (
            "version",
            [&[0x82, 0x18, 0x01][..], &canonical[2..]].concat(),
        ),
        // SelfState array(2) as 0x98 0x02.
        (
            "array length",
            [&[0x98, 0x02][..], &canonical[1..]].concat(),
        ),
        // ops array(1) as 0x99 0x0001.
        (
            "ops length",
            [&canonical[..4], &[0x99, 0x00, 0x01][..], &canonical[5..]].concat(),
        ),
        // room text(23) as 0x78 0x17.
        (
            "text length",
            [&canonical[..7], &[0x78, 0x17][..], &canonical[8..]].concat(),
        ),
        // message_id bytes(32) as 0x59 0x0020.
        (
            "bytes length",
            [&canonical[..40], &[0x59, 0x00, 0x20][..], &canonical[42..]].concat(),
        ),
    ];
    for (what, bytes) in cases {
        assert!(
            matches!(decode(&bytes), Err(DecodeError::NotShortestForm { .. })),
            "{what}: {:?}",
            decode(&bytes)
        );
    }
    // A small accepted_at in eight octets.
    let small = ops_message(&[[
        vec![0x85, 0x02],
        text_item(TEAM.as_bytes()),
        vec![0x1b, 0, 0, 0, 0, 0, 0, 0, 5],
        head(2, 32),
        message_id(1).0.to_vec(),
        vec![0x05],
    ]
    .concat()]);
    assert!(matches!(
        decode(&small),
        Err(DecodeError::NotShortestForm { .. })
    ));
    // Inside an UnknownOp: an integer, a float, a bignum.
    for value in [
        &[0x19, 0x00, 0x10][..],
        &[0xfa, 0x3f, 0xc0, 0x00, 0x00],
        &[0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0],
        &[0xc2, 0x41, 0x01],
        &[0xc2, 0x49, 0x00, 1, 2, 3, 4, 5, 6, 7, 8],
    ] {
        let bytes = ops_message(&[unknown_item(value, 1)]);
        assert!(
            matches!(decode(&bytes), Err(DecodeError::NotShortestForm { .. })),
            "{value:x?}"
        );
    }
}

#[test]
fn indefinite_lengths_are_refused() {
    let cases: Vec<Vec<u8>> = vec![
        // The SelfState array itself.
        vec![
            0x9f, 0x01, 0x82, 0x00, 0x81, 0x83, 0x00, 0x61, 0x61, 0xf5, 0xff,
        ],
        // The ops list.
        [
            vec![0x82, 0x01, 0x82, 0x00, 0x9f],
            block_item(BOB.as_bytes()),
            vec![0xff],
        ]
        .concat(),
        // A user URI as an indefinite text.
        ops_message(&[[
            vec![0x83, 0x00, 0x7f],
            text_item(BOB.as_bytes()),
            vec![0xff, 0xf5],
        ]
        .concat()]),
        // Indefinite map, array and byte string inside an UnknownOp.
        ops_message(&[unknown_item(&[0xbf, 0x01, 0x02, 0xff], 1)]),
        ops_message(&[unknown_item(&[0x9f, 0xff], 1)]),
        ops_message(&[unknown_item(&[0x5f, 0x41, 0x00, 0xff], 1)]),
    ];
    for bytes in cases {
        assert!(
            matches!(decode(&bytes), Err(DecodeError::IndefiniteLength { .. })),
            "{bytes:x?}: {:?}",
            decode(&bytes)
        );
    }
}

#[test]
fn trailing_bytes_are_refused() {
    let mut bytes = hand_hex("ops-block");
    bytes.push(0x00);
    assert_eq!(decode(&bytes), Err(DecodeError::TrailingBytes { count: 1 }));
    let mut two = hand_hex("snapshot");
    two.extend(hand_hex("ops-block"));
    assert!(matches!(
        decode(&two),
        Err(DecodeError::TrailingBytes { .. })
    ));
}

#[test]
fn truncation_anywhere_is_refused() {
    let bytes = hand_hex("snapshot");
    for len in 0..bytes.len() {
        assert_eq!(
            decode(&bytes[..len]),
            Err(DecodeError::Truncated),
            "truncated at {len}"
        );
    }
}

#[test]
fn unknown_version_and_body_kind_are_refused() {
    let mut v2 = hand_hex("ops-block");
    v2[1] = 0x02;
    assert_eq!(
        decode(&v2),
        Err(DecodeError::UnsupportedVersion { version: 2 })
    );
    // Another version's different shape is still reported as its version.
    assert_eq!(
        decode(&[0x83, 0x02, 0x00, 0x00]),
        Err(DecodeError::UnsupportedVersion { version: 2 })
    );
    assert_eq!(
        decode(&[0x81, 0x00]),
        Err(DecodeError::UnsupportedVersion { version: 0 })
    );
    let mut kind2 = hand_hex("ops-block");
    kind2[3] = 0x02;
    assert_eq!(
        decode(&kind2),
        Err(DecodeError::UnknownBodyKind { kind: 2 })
    );
    assert!(matches!(
        decode(&[0x80]),
        Err(DecodeError::WrongLength { .. })
    ));
    assert!(matches!(
        decode(&[0x83, 0x01, 0x82, 0x00, 0x81, 0x00]),
        Err(DecodeError::WrongLength {
            field: "SelfState",
            ..
        })
    ));
}

#[test]
fn invalid_enum_and_type_values_are_refused() {
    // `blocked` must be true or false: not 1, not null, not undefined.
    for value in [0x01, 0xf6, 0xf7] {
        let bytes =
            ops_message(&[[vec![0x83, 0x00], text_item(BOB.as_bytes()), vec![value]].concat()]);
        assert!(
            matches!(
                decode(&bytes),
                Err(DecodeError::UnexpectedType {
                    field: "blocked",
                    ..
                })
            ),
            "{value:x}"
        );
    }
    // Op kind negative or text.
    for kind in [&[0x20][..], &[0x61, 0x30]] {
        let bytes = ops_message(&[[&[0x82][..], kind, &[0x00]].concat()]);
        assert!(
            matches!(decode(&bytes), Err(DecodeError::UnexpectedType { .. })),
            "{kind:x?}"
        );
    }
    // Known kinds with the wrong arity: a Block of five elements, one
    // past its optional base (decision mimid-1wgh.350).
    let long_block = ops_message(&[[
        vec![0x85, 0x00],
        text_item(BOB.as_bytes()),
        vec![0xf5, 0xf6, 0xf6],
    ]
    .concat()]);
    assert!(matches!(
        decode(&long_block),
        Err(DecodeError::WrongLength { field: "Block", .. })
    ));
    // A base that is neither a Version nor null.
    let true_base = ops_message(&[[
        vec![0x84, 0x00],
        text_item(BOB.as_bytes()),
        vec![0xf5, 0xf5],
    ]
    .concat()]);
    assert!(matches!(
        decode(&true_base),
        Err(DecodeError::UnexpectedType { field: "base", .. })
    ));
    assert!(matches!(
        decode(&ops_message(&[vec![0x80]])),
        Err(DecodeError::WrongLength { field: "Op", .. })
    ));
    // A MessageId of 31 octets.
    let short_id = ops_message(&[[
        vec![0x85, 0x02],
        text_item(TEAM.as_bytes()),
        vec![0x01],
        head(2, 31),
        vec![1; 31],
        vec![0x01],
    ]
    .concat()]);
    assert!(matches!(
        decode(&short_id),
        Err(DecodeError::WrongLength {
            field: "message_id",
            expected: 32,
            found: 31
        })
    ));
    // A snapshot body of four elements.
    let snapshot = hand_hex("snapshot-watermark");
    let mut four = snapshot;
    assert_eq!(four[2], 0x83);
    four[2] = 0x84;
    assert!(matches!(
        decode(&four),
        Err(DecodeError::WrongLength {
            field: "Snapshot",
            ..
        })
    ));
}

/// Decision mimid-1wgh.240: "absent" has one encoding.
#[test]
fn absent_contact_with_a_name_is_refused() {
    let bytes = ops_message(&[[
        vec![0x84, 0x01],
        text_item(BOB.as_bytes()),
        vec![0xf4],
        text_item(b"Bob"),
    ]
    .concat()]);
    assert!(matches!(
        decode(&bytes),
        Err(DecodeError::ContactAbsentWithName { .. })
    ));
    assert!(matches!(
        ops_of(vec![contact(BOB, false, Some("Bob"))]).encode(),
        Err(EncodeError::ContactAbsentWithName)
    ));
    // Present with no name is a contact without a display name.
    let unnamed = ops_of(vec![contact(BOB, true, None)]);
    let bytes = unnamed.encode().expect("encode");
    assert_eq!(decode(&bytes).expect("decode"), unnamed);
}

#[test]
fn map_keys_in_unknown_ops_must_be_sorted_and_unique() {
    let sorted = ops_message(&[unknown_item(&[0xa2, 0x01, 0x00, 0x02, 0x00], 1)]);
    assert!(decode(&sorted).is_ok());
    let duplicate = ops_message(&[unknown_item(&[0xa2, 0x01, 0x00, 0x01, 0x00], 1)]);
    assert!(matches!(
        decode(&duplicate),
        Err(DecodeError::DuplicateMapKey { .. })
    ));
    let unsorted = ops_message(&[unknown_item(&[0xa2, 0x02, 0x00, 0x01, 0x00], 1)]);
    assert!(matches!(
        decode(&unsorted),
        Err(DecodeError::MapKeysNotSorted { .. })
    ));
    // Bytewise order of the encoded key: 0x18 0x18 (24) sorts after 0x17.
    let by_bytes = ops_message(&[unknown_item(&[0xa2, 0x17, 0x00, 0x18, 0x18, 0x00], 1)]);
    assert!(decode(&by_bytes).is_ok());
    // Text keys repeated deep inside.
    let deep_dup = ops_message(&[unknown_item(
        &[0x81, 0xa2, 0x61, 0x61, 0x00, 0x61, 0x61, 0x00],
        1,
    )]);
    assert!(matches!(
        decode(&deep_dup),
        Err(DecodeError::DuplicateMapKey { .. })
    ));
}

/// Nesting inside an UnknownOp, at and past [`MAX_UNKNOWN_OP_DEPTH`], and
/// far past it without exhausting the stack.
#[test]
fn unknown_op_nesting_at_and_past_the_limit() {
    // The op array is level 1, so MAX - 1 nested arrays reach the limit.
    let nested = |levels: usize| {
        let mut value = vec![0x81; levels];
        value.push(0x00);
        ops_message(&[unknown_item(&value, 1)])
    };
    let at = nested(MAX_UNKNOWN_OP_DEPTH - 1);
    let state = decode(&at).expect("nesting at the limit");
    assert_eq!(state.encode().expect("encode"), at);
    assert!(matches!(
        decode(&nested(MAX_UNKNOWN_OP_DEPTH)),
        Err(DecodeError::UnknownOpTooDeep { .. })
    ));
    // Tags and maps count as levels too.
    let mut tags = vec![0xc6; MAX_UNKNOWN_OP_DEPTH];
    tags.push(0x00);
    assert!(matches!(
        decode(&ops_message(&[unknown_item(&tags, 1)])),
        Err(DecodeError::UnknownOpTooDeep { .. })
    ));
    let mut maps = Vec::new();
    for _ in 0..MAX_UNKNOWN_OP_DEPTH {
        maps.extend([0xa1, 0x00]);
    }
    maps.push(0x00);
    assert!(matches!(
        decode(&ops_message(&[unknown_item(&maps, 1)])),
        Err(DecodeError::UnknownOpTooDeep { .. })
    ));
    let mut far = vec![0x81; 200_000];
    far.push(0x00);
    assert!(matches!(
        decode(&ops_message(&[unknown_item(&far, 1)])),
        Err(DecodeError::UnknownOpTooDeep { .. })
    ));
}

/// Declared counts and lengths far larger than the input fail at the end
/// of the input, without allocating for the declared size.
#[test]
fn huge_declared_sizes_fail_without_allocating() {
    // An UnknownOp of 2^64 - 1 elements.
    let huge_array =
        ops_message(&[[vec![0x9b], u64::MAX.to_be_bytes().to_vec(), vec![0x03]].concat()]);
    assert_eq!(decode(&huge_array), Err(DecodeError::Truncated));
    // A map of 2^64 - 1 pairs inside one.
    let huge_map = ops_message(&[unknown_item(
        &[vec![0xbb], u64::MAX.to_be_bytes().to_vec()].concat(),
        1,
    )]);
    assert_eq!(decode(&huge_map), Err(DecodeError::Truncated));
    // A byte string of 2^63 octets.
    let huge_bytes = ops_message(&[unknown_item(
        &[vec![0x5b], (1u64 << 63).to_be_bytes().to_vec()].concat(),
        1,
    )]);
    assert_eq!(decode(&huge_bytes), Err(DecodeError::Truncated));
    // An ops list of 2^64 - 1.
    let huge_ops = [
        vec![0x82, 0x01, 0x82, 0x00, 0x9b],
        u64::MAX.to_be_bytes().to_vec(),
    ]
    .concat();
    assert_eq!(
        decode(&huge_ops),
        Err(DecodeError::TooManyOps { count: u64::MAX })
    );
    // Many small items, each one octet, up to the size limit.
    let count = (MAX_SELF_STATE_MESSAGE_BYTES - 16) as u64;
    let wide = ops_message(&[unknown_item(&vec![0x00; count as usize], count)]);
    let state = decode(&wide).expect("a wide unknown op within the limit");
    assert_eq!(state.encode().expect("encode"), wide);
}

#[test]
fn floats_and_simple_values_in_unknown_ops() {
    let ok_values: [&[u8]; 6] = [
        &[0xf9, 0x7e, 0x00],             // NaN, the one encoding allowed
        &[0xf9, 0x7c, 0x00],             // +infinity
        &[0xfa, 0x47, 0xc3, 0x50, 0x00], // 100000.0, needs single
        &[0xfb, 0x3f, 0xb9, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a], // 0.1, needs double
        &[0xf8, 0x20],                   // simple(32)
        &[0xf7],                         // undefined
    ];
    for value in ok_values {
        let bytes = ops_message(&[unknown_item(value, 1)]);
        let state = decode(&bytes).unwrap_or_else(|e| panic!("{value:x?}: {e}"));
        assert_eq!(state.encode().expect("encode"), bytes);
    }
    for (value, nan) in [
        (&[0xf9, 0x7e, 0x01][..], true),
        (&[0xfa, 0x7f, 0xc0, 0x00, 0x00], true),
        (&[0xfb, 0x7f, 0xf8, 0, 0, 0, 0, 0, 0], true),
        (&[0xf8, 0x10], false),
        (&[0xfc], false),
        (&[0xff], false),
    ] {
        let result = decode(&ops_message(&[unknown_item(value, 1)]));
        if nan {
            assert!(
                matches!(result, Err(DecodeError::DisallowedNaN { .. })),
                "{value:x?}"
            );
        } else {
            assert!(
                matches!(result, Err(DecodeError::Malformed { .. })),
                "{value:x?}"
            );
        }
    }
}

#[test]
fn unknown_op_new_checks_its_bytes() {
    assert_eq!(
        UnknownOp::new(&[0x83, 0x00, 0x61, 0x61, 0xf5]),
        Err(DecodeError::InvalidUri {
            field: "user",
            offset: 2
        })
    );
    let known = [vec![0x83, 0x00], text_item(BOB.as_bytes()), vec![0xf5]].concat();
    assert_eq!(UnknownOp::new(&known), Err(DecodeError::KnownOpKind));
    assert_eq!(
        UnknownOp::new(&[0x81, 0x03, 0x00]),
        Err(DecodeError::TrailingBytes { count: 1 })
    );
    let op = UnknownOp::new(&[0x81, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
        .expect("the largest kind");
    assert_eq!(op.kind(), u64::MAX);
}

/// §6.2: a refusal is logged by kind, not content, so no error names what
/// it refused.
#[test]
fn errors_do_not_carry_content() {
    let secret = "mimi://secret.example/u/c\u{0}arol";
    let err = decode(&ops_message(&[block_item(secret.as_bytes())])).expect_err("refused");
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("secret"), "{shown}");
    let long = "Secret Name ".repeat(30);
    let err = decode(&ops_message(&[contact_item(long.as_bytes())])).expect_err("refused");
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("Secret"), "{shown}");
}

// -------------------------------------- base (decision mimid-1wgh.350)

fn held(accepted_at: u64, id: u8) -> Option<Base> {
    Some(Base::Held(Version {
        accepted_at,
        message_id: message_id(id),
    }))
}

#[test]
fn ops_base_fixture() {
    check_fixture(
        "ops-base",
        &SelfState::Ops(vec![
            Op::Block(Block {
                user: BOB.to_owned(),
                blocked: false,
                base: held(1_764_806_405_000, 0x55),
            }),
            Op::Contact(Contact {
                user: EVE.to_owned(),
                present: true,
                name: Some("Eve".to_owned()),
                base: Some(Base::NoEntry),
            }),
        ]),
    );
}

#[test]
fn snapshot_base_fixture() {
    check_fixture(
        "snapshot-base",
        &SelfState::Snapshot(Snapshot {
            entries: vec![entry(
                1_764_806_500_000,
                0x66,
                Op::Block(Block {
                    user: BOB.to_owned(),
                    blocked: true,
                    base: held(1_764_806_405_000, 0x55),
                }),
            )],
            watermark: None,
        }),
    );
}

/// A Block for Bob, unblocked, with the raw `base` item after `blocked`.
fn block_with_base(base: &[u8]) -> Vec<u8> {
    [
        vec![0x84, 0x00],
        text_item(BOB.as_bytes()),
        vec![0xf4],
        base.to_vec(),
    ]
    .concat()
}

/// A `Version` item from raw `accepted_at` and `message_id` items.
fn version_item(accepted_at: &[u8], id: &[u8]) -> Vec<u8> {
    [vec![0x82], accepted_at.to_vec(), id.to_vec()].concat()
}

fn id_item(len: usize) -> Vec<u8> {
    [head(2, len as u64), vec![1; len]].concat()
}

/// A base is a two-element Version of an unsigned integer and 32 octets,
/// or null; anything else is refused, and so is a Block or Contact one
/// element past it. A base at the integer limit round-trips.
#[test]
fn a_malformed_base_is_refused() {
    let at = |bytes: &[u8]| decode(&ops_message(&[block_with_base(bytes)]));
    assert!(matches!(
        at(&version_item(&[0x05], &id_item(32))),
        Ok(SelfState::Ops(_))
    ));
    // Three elements.
    assert!(matches!(
        at(&[vec![0x83, 0x05], id_item(32), vec![0x05]].concat()),
        Err(DecodeError::WrongLength { field: "base", .. })
    ));
    // One element, or none.
    assert!(matches!(
        at(&[vec![0x81, 0x05]].concat()),
        Err(DecodeError::WrongLength { field: "base", .. })
    ));
    assert!(matches!(
        at(&[0x80]),
        Err(DecodeError::WrongLength { field: "base", .. })
    ));
    // A MessageId of 31 or 33 octets.
    for len in [31, 33] {
        assert!(
            matches!(
                at(&version_item(&[0x05], &id_item(len))),
                Err(DecodeError::WrongLength {
                    field: "message_id",
                    expected: 32,
                    ..
                })
            ),
            "{len}"
        );
    }
    // accepted_at not in shortest form, negative, or text.
    for accepted_at in [&[0x18, 0x05][..], &[0x20], &[0x61, 0x30]] {
        assert!(
            matches!(
                at(&version_item(accepted_at, &id_item(32))),
                Err(DecodeError::NotShortestForm { .. } | DecodeError::UnexpectedType { .. })
            ),
            "{accepted_at:x?}"
        );
    }
    // Indefinite length, undefined, a text, a map.
    assert!(matches!(
        at(&[vec![0x9f, 0x05], id_item(32), vec![0xff]].concat()),
        Err(DecodeError::IndefiniteLength { .. })
    ));
    for other in [&[0xf7][..], &[0x61, 0x30], &[0xa0]] {
        assert!(
            matches!(
                at(other),
                Err(DecodeError::UnexpectedType { field: "base", .. })
            ),
            "{other:x?}"
        );
    }
    // Cut short inside the base.
    let whole = ops_message(&[block_with_base(&version_item(&[0x05], &id_item(32)))]);
    for cut in 1..=34 {
        assert_eq!(
            decode(&whole[..whole.len() - cut]),
            Err(DecodeError::Truncated),
            "{cut}"
        );
    }
    // A Contact one element past its base.
    let long_contact = ops_message(&[[
        vec![0x86, 0x01],
        text_item(BOB.as_bytes()),
        vec![0xf5, 0xf6, 0xf6, 0xf6],
    ]
    .concat()]);
    assert!(matches!(
        decode(&long_contact),
        Err(DecodeError::WrongLength {
            field: "Contact",
            ..
        })
    ));
    // The largest accepted_at, and both kinds of base, round-trip.
    let state = ops_of(vec![
        Op::Block(Block {
            user: BOB.to_owned(),
            blocked: true,
            base: Some(Base::Held(Version {
                accepted_at: u64::MAX,
                message_id: message_id(0xff),
            })),
        }),
        Op::Contact(Contact {
            user: BOB.to_owned(),
            present: false,
            name: None,
            base: Some(Base::NoEntry),
        }),
    ]);
    let bytes = state.encode().unwrap();
    assert_eq!(decode(&bytes).unwrap(), state);
    assert_eq!(decode(&bytes).unwrap().encode().unwrap(), bytes);
}

/// The frame decoders' sweep (mimid-frontend-ctest's hostile.rs), on the
/// self-state fixtures: every octet of every `.cbor` fixture replaced by
/// every value. The `.hex` files hold the same bytes, as the fixture
/// tests above check. Nothing may panic, and whatever decodes must
/// re-encode to the exact bytes that were decoded, so no non-canonical
/// form is accepted (docs/design/self-room.md §10 Codec).
#[test]
fn every_single_octet_replacement_of_a_fixture_round_trips_or_is_refused() {
    let dir = Path::new(FIXTURE_DIR);
    let mut fixtures: Vec<_> = fs::read_dir(dir)
        .expect("list fixture directory")
        .map(|entry| entry.expect("read directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "cbor"))
        .collect();
    fixtures.sort();
    assert!(!fixtures.is_empty(), "no self-state fixtures");

    let mut accepted = 0usize;
    let mut refused = 0usize;
    for path in fixtures {
        let name = path
            .file_name()
            .expect("fixture name")
            .to_string_lossy()
            .into_owned();
        let bytes = fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"));
        for at in 0..bytes.len() {
            for value in 0..=u8::MAX {
                let mut changed = bytes.clone();
                changed[at] = value;
                let outcome = std::panic::catch_unwind(|| SelfState::decode(&changed));
                let state = match outcome {
                    Ok(Ok(state)) => state,
                    Ok(Err(_)) => {
                        refused += 1;
                        continue;
                    }
                    Err(_) => {
                        panic!("{name}: decode panicked with octet {at} replaced by {value:#04x}")
                    }
                };
                accepted += 1;
                let encoded = state.encode().unwrap_or_else(|e| {
                    panic!(
                        "{name}: octet {at} replaced by {value:#04x} decoded, but encoding \
                         failed: {e}"
                    )
                });
                assert_eq!(
                    encoded, changed,
                    "{name}: octet {at} replaced by {value:#04x} decoded but re-encoded \
                     differently"
                );
            }
        }
    }
    eprintln!("self-state sweep: {accepted} accepted, {refused} refused");
}
