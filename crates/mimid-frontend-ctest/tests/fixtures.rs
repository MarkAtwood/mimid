//! The C library against the hand-encoded fixtures: step 1's
//! (crates/mimid-frontend/tests/fixtures) and this crate's own
//! (tests/fixtures, for requests the C library sends that step 1 has no
//! fixture of, and a `Records` frame mixing a record and a stub;
//! tests/fixtures/PROVENANCE).
//!
//! The direction of AGENTS.md: the C decoder decodes each fixture, its
//! dump is compared with the Rust decoder's dump of the same fixture, and
//! the C re-encoding must be the fixture's bytes. A fixture to be refused
//! is refused by both, for the same reason. A request the C library
//! builds through its API must be the fixture's frame, byte for byte.

use std::path::{Path, PathBuf};

use mimid_frontend::frame;
use mimid_frontend::{AgentMessage, FrontEndMessage};
use mimid_frontend_ctest::{End, agree, hex, hex_fixture, rust_says, tool};

fn step1_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../mimid-frontend/tests/fixtures")
}

fn own_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn read(dir: &Path, name: &str) -> Vec<u8> {
    let path = dir.join(format!("{name}.hex"));
    hex_fixture(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}")))
}

/// Every step 1 fixture, by which end sends it.
const STEP1: &[(&str, End)] = &[
    ("agent-hello", End::Agent),
    ("agent-hello-v2", End::Agent),
    ("agent-hello-v3", End::Agent),
    ("answer-action-consent-batch", End::Agent),
    ("answer-action-consent-requested", End::Agent),
    ("answer-action-queued", End::Agent),
    ("answer-credential-active", End::Agent),
    ("answer-history-stub", End::Agent),
    ("answer-scram-challenge", End::Agent),
    ("answer-unknown-member", End::Agent),
    ("blob-put", End::FrontEnd),
    ("change-members", End::FrontEnd),
    ("changed-call-signal", End::Agent),
    ("changed-catalogue", End::Agent),
    ("changed-catalogue-gone", End::Agent),
    ("changed-message-added", End::Agent),
    ("changed-room-forgotten", End::Agent),
    ("changed-stub", End::Agent),
    ("create-room-access", End::FrontEnd),
    ("credential-active", End::FrontEnd),
    ("credential-revoked", End::Agent),
    ("error-busy", End::Agent),
    ("error-capability-refused", End::Agent),
    ("error-not-allowed-capability", End::Agent),
    ("error-refused-hub", End::Agent),
    ("forget-catalogue-room", End::FrontEnd),
    ("front-end-hello", End::FrontEnd),
    ("front-end-hello-v2", End::FrontEnd),
    ("front-end-hello-v3", End::FrontEnd),
    ("front-end-hello-v4", End::FrontEnd),
    ("history", End::FrontEnd),
    ("join-catalogue-room", End::FrontEnd),
    ("load", End::FrontEnd),
    ("loaded", End::Agent),
    ("login", End::FrontEnd),
    ("lookup-room", End::FrontEnd),
    ("noncanonical-ping", End::FrontEnd),
    ("ping", End::FrontEnd),
    ("records-catalogue", End::Agent),
    ("records-ext", End::Agent),
    ("records", End::Agent),
    ("records-stub", End::Agent),
    ("report", End::FrontEnd),
    ("scram-start", End::FrontEnd),
    ("send", End::FrontEnd),
    ("service-hostile-text", End::FrontEnd),
    ("set-room-access", End::FrontEnd),
    ("subscribe", End::FrontEnd),
    ("too-old", End::Agent),
    ("unknown-type", End::FrontEnd),
];

/// This crate's fixtures: requests only the C side builds here.
const OWN: &[&str] = &[
    "blob-get",
    "create-room",
    "edit",
    "mark-read",
    "open-direct",
    "react",
    "scram-finish",
    "set-read-position",
];

/// This crate's fixtures of agent messages: what the C library reads
/// that step 1's fixtures do not show together.
const OWN_AGENT: &[&str] = &["records-mixed"];

/// The `.hex` files in `dir`, without the extension, sorted.
fn listed(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "hex"))
        .map(|p| p.file_stem().unwrap().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn every_fixture_is_listed_here() {
    let mut step1: Vec<String> = STEP1.iter().map(|(n, _)| (*n).to_owned()).collect();
    step1.sort();
    assert_eq!(
        listed(&step1_dir()),
        step1,
        "a step 1 fixture this test misses"
    );
    let mut own: Vec<String> = OWN
        .iter()
        .chain(OWN_AGENT)
        .map(|n| (*n).to_owned())
        .collect();
    own.sort();
    assert_eq!(listed(&own_dir()), own);
}

#[test]
fn c_decodes_every_step1_fixture_as_rust_does_and_re_encodes_it() {
    let cases: Vec<(&str, End, Vec<u8>)> = STEP1
        .iter()
        .map(|(name, end)| (*name, *end, read(&step1_dir(), name)))
        .collect();
    agree(&cases);
    // The comparison covers the re-encoding line; say it outright for the
    // fixtures that decode, and that the six to refuse are refused.
    for (name, end, bytes) in &cases {
        let said = rust_says(*end, bytes);
        if let Some(line) = said.lines().find(|l| l.starts_with("reencoded ")) {
            assert_eq!(line, format!("reencoded {}", hex(bytes)), "{name}");
        } else {
            assert!(
                [
                    "records-ext",
                    "noncanonical-ping",
                    "unknown-type",
                    "error-capability-refused",
                    "front-end-hello-v4"
                ]
                .contains(name),
                "{name} refused: {said}"
            );
        }
    }
}

#[test]
fn this_crates_fixtures_are_requests_both_decoders_read_and_re_encode() {
    let cases: Vec<(&str, End, Vec<u8>)> = OWN
        .iter()
        .map(|name| (*name, End::FrontEnd, read(&own_dir(), name)))
        .collect();
    for (name, _, bytes) in &cases {
        // The Rust decoder is the oracle of the hand encoding.
        let message = FrontEndMessage::decode(bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(message.encode(), *bytes, "{name}");
    }
    agree(&cases);
}

/// A record and a stub in one `Records` frame, the stub with a member
/// version 1 does not name: the Rust decoder (the oracle of the hand
/// encoding) reads and re-encodes it, and the C library reads the stub
/// through `mfe_stub_entry` as the Rust decoder does, and re-encodes it.
#[test]
fn a_records_frame_with_a_stub_is_read_alike() {
    let cases: Vec<(&str, End, Vec<u8>)> = OWN_AGENT
        .iter()
        .map(|name| (*name, End::Agent, read(&own_dir(), name)))
        .collect();
    for (name, _, bytes) in &cases {
        let message = AgentMessage::decode(bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(message.encode(), *bytes, "{name}");
    }
    agree(&cases);
    let said = rust_says(End::Agent, &read(&own_dir(), "records-mixed"));
    assert!(
        said.contains("stub Ban key \"B1\" size 0 room \"R1\"\n"),
        "{said}"
    );
    assert!(said.contains("record Room {\"key\": \"R1\"}\n"), "{said}");
}

/// A History page holding an image and a stub (step 1's
/// answer-history-stub.hex; decision mimid-1wgh.346): the C library's
/// `mfe_history_page` reads it as the Rust `HistoryPage` does, the stub
/// through `mfe_stub_entry`. The fixture's decoding and re-encoding by
/// both is in the step 1 test above.
#[test]
fn a_history_page_with_a_stub_is_read_alike() {
    let bytes = read(&step1_dir(), "answer-history-stub");
    let said = mimid_frontend_ctest::rust_history_says(&bytes);
    assert_eq!(
        said,
        "messages 2\n\
         message {\"key\": \"M1\", \"room\": \"R1\", \"text\": \"hi\"}\n\
         stub Message key \"M2\" size 1048577 room \"R1\"\n\
         more true\n"
    );
    mimid_frontend_ctest::agree_history(&[("answer-history-stub", bytes)]);
}

/// The C library builds `case`, framed.
fn built(case: &str) -> String {
    let out = tool(&["build", case], &[]);
    out.strip_prefix("frame ")
        .and_then(|s| s.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("{case}: {out}"))
        .to_owned()
}

#[test]
fn requests_the_c_library_builds_are_the_fixtures_byte_for_byte() {
    let step1 = [
        "front-end-hello",
        "load",
        "subscribe",
        "ping",
        "history",
        "change-members",
        "send",
        "login",
        "scram-start",
        "report",
        "blob-put",
        "service-hostile-text",
        "create-room-access",
        "lookup-room",
        "join-catalogue-room",
        "forget-catalogue-room",
        "set-room-access",
    ];
    for case in step1 {
        let expected = frame::encode(&read(&step1_dir(), case)).unwrap();
        assert_eq!(built(case), hex(&expected), "{case}");
    }
    for case in OWN {
        let expected = frame::encode(&read(&own_dir(), case)).unwrap();
        assert_eq!(built(case), hex(&expected), "{case}");
    }
}
