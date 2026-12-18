//! protocol-07 §5.9 reportAbuse at the hub (bead mimid-1wgh.6.31; decision
//! mimid-1wgh.21).
//!
//! Genuine franks come from the hub's own submitMessage path (bead
//! mimid-1wgh.6.29), on PrivateMessages a mimi-mls Member encrypted around
//! MIMI content. Forged franks are built with mimi-protocol's
//! `server_frank` and `FrankingIntegrityTbs::sign` using a wrong `hub_key`
//! or a wrong signing key, so each of the two checks is shown to bite on
//! its own.
//!
//! The reporter is authorized by the room's roles (`common/submit.rs`):
//! bob's member role holds `canReportAbuse`, the muted role, the banned
//! role and role 0 do not (room-policy-04 §8.3; decision mimid-1wgh.57).

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/logging.rs"]
mod logging;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/submit.rs"]
mod submit;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use common::*;
use mimi_content::{Disposition, Extensions, MimiContent, NestedPart, Part};
use mimi_mls::label::SignatureKeyPair;
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::AppDataDictionary;
use mimi_protocol::{
    AbuseReport, AbuseType, AbusiveMessage, Frank, FrankingIntegrityTbs, HubKey, IdentifierUri,
    ServerFrankingContext, SubmitMessageResponse, SubmitResult, UnverifiedAbusiveMessage,
    UnverifiedAbusiveMessages, franking_tag, server_frank,
};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::http::router;
use mimid_server::hub::{Hub, HubError};
use mimid_server::store::Store;
use mimid_telemetry::refusals::Refusal;
use submit::*;
use tower::ServiceExt;

const START_MS: u64 = 1_800_000_000_000;
/// Text that must never reach the log.
const BODY_CANARY: &str = "abusive-body-canary-7f3a91";
const NOTE_CANARY: &str = "report-note-canary-c04e5d";

fn from(domain: &str) -> Domain {
    Domain::try_from(domain.to_owned()).unwrap()
}

/// A MIMI content message (mimi-content-10 §4.1) from alice in [`ROOM_ID`]
/// with `salt` and a text body.
fn content(salt: [u8; 16], text: &str) -> Vec<u8> {
    content_with(salt, text, Some(ALICE), Some(ROOM_ID.as_bytes()))
}

fn content_with(
    salt: [u8; 16],
    text: &str,
    sender_uri: Option<&[u8]>,
    room_uri: Option<&[u8]>,
) -> Vec<u8> {
    let uri = |bytes: Option<&[u8]>| bytes.map(|b| String::from_utf8(b.to_vec()).unwrap());
    MimiContent {
        salt,
        replaces: None,
        topic_id: vec![],
        expires: None,
        in_reply_to: None,
        mimi_extensions: Extensions {
            sender_uri: uri(sender_uri),
            room_uri: uri(room_uri),
            other: BTreeMap::new(),
        },
        nested_part: NestedPart {
            disposition: Disposition::RENDER,
            language: String::new(),
            part: Part::Single {
                content_type: "text/plain;charset=utf-8".to_owned(),
                content: text.as_bytes().to_vec(),
            },
        },
    }
    .encode()
    .unwrap()
}

/// A hub at `START_MS` with one room alice created.
struct Fixture {
    _dir: tempfile::TempDir,
    store: Store,
    hub: Arc<Hub>,
    alice: Sender,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_stepping_hub(&dir.path().join("mimid.sqlite"), START_MS).await;
    let alice = create_room(&hub, ROOM_ID, b"group-abuse").await;
    Fixture {
        _dir: dir,
        store,
        hub: Arc::new(hub),
        alice,
    }
}

impl Fixture {
    /// alice sends `data` franked with `salt` through submitMessage; returns
    /// the AbusiveMessage a reporter would build from it.
    async fn send(&mut self, data: &[u8], salt: [u8; 16]) -> AbusiveMessage {
        let (message, _) = self.alice.franked(data, &salt);
        let response = self
            .hub
            .submit_message(ROOM_ID, &from(DOMAIN), &submit_request(&message, ALICE))
            .await
            .unwrap();
        let SubmitResult::Accepted {
            accepted_timestamp,
            frank: Some(frank),
        } = SubmitMessageResponse::tls_deserialize_exact(response.as_slice())
            .unwrap()
            .result
        else {
            panic!("message accepted with a frank");
        };
        AbusiveMessage {
            message_content: data.to_vec(),
            frank,
            accepted_timestamp,
        }
    }

    async fn report(&self, messages: Vec<AbusiveMessage>) -> Result<Vec<u8>, HubError> {
        self.hub
            .report_abuse(ROOM_ID, &from("b.example"), &encode(messages))
            .await
    }

    async fn post(&self, room_encoded: &str, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
        self.post_from(room_encoded, "mimi@b.example", body).await
    }

    async fn post_from(
        &self,
        room_encoded: &str,
        from_header: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Vec<u8>) {
        let base = BaseUrl::try_from("https://a.example".to_owned()).unwrap();
        let follower = Follower::new(domain(), self.store.clone(), Arc::new(FixedClock(0)));
        let response = router(directory(&base), Arc::clone(&self.hub), Arc::new(follower))
            .oneshot(
                Request::post(format!("/v1/reportAbuse/{room_encoded}"))
                    .header(header::FROM, from_header)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, body.to_vec())
    }

    /// The hub's franking HMAC key and Ed25519 private key, from the store.
    async fn secrets(&self) -> ([u8; 32], SignatureKeyPair) {
        let stored = self.store.hub_secret().await.unwrap().unwrap();
        let pair =
            SignatureKeyPair::from_raw(&stored.signature_private_key, &stored.signature_public_key)
                .unwrap();
        (stored.hub_key, pair)
    }
}

/// An AbuseReport from bob about alice carrying `messages`.
fn encode(messages: Vec<AbusiveMessage>) -> Vec<u8> {
    encode_from(BOB, messages)
}

/// An AbuseReport from `reporting_user` (empty: absent) about alice
/// carrying `messages`.
fn encode_from(reporting_user: &[u8], messages: Vec<AbusiveMessage>) -> Vec<u8> {
    AbuseReport {
        reporting_user: IdentifierUri::new(std::str::from_utf8(reporting_user).unwrap()).unwrap(),
        alleged_abuser_uri: IdentifierUri::new("mimi://a.example/u/alice").unwrap(),
        reason_code: AbuseType::RESERVED,
        note: NOTE_CANARY.as_bytes().to_vec(),
        messages,
        // mls-extensions-11 §4.6: an empty ComponentData list.
        abuse_extensions: AppDataDictionary::tls_deserialize_exact([0x00]).unwrap(),
    }
    .tls_serialize_detached()
    .unwrap()
}

/// The context alice's content asserts for a message accepted at
/// `accepted_timestamp`.
fn context(accepted_timestamp: u64) -> ServerFrankingContext {
    ServerFrankingContext {
        sender_uri: IdentifierUri::new(std::str::from_utf8(ALICE).unwrap()).unwrap(),
        room_uri: IdentifierUri::new(ROOM_ID).unwrap(),
        accepted_timestamp,
    }
}

/// A frank over `data` signed with `signing_key` after an HMAC with
/// `hub_key`.
fn forge(
    genuine: &AbusiveMessage,
    salt: &[u8; 16],
    hub_key: [u8; 32],
    signing_key: &SignatureKeyPair,
) -> Frank {
    let context = context(genuine.accepted_timestamp);
    let tag = franking_tag(salt, &genuine.message_content);
    FrankingIntegrityTbs {
        server_frank: server_frank(&HubKey::new(hub_key), &tag, &context).unwrap(),
        franking_signature_ciphersuite: genuine.frank.franking_signature_ciphersuite,
        context,
    }
    .sign(signing_key)
    .unwrap()
}

fn assert_refused(result: Result<Vec<u8>, HubError>, index: usize, name: &str) {
    match result {
        Err(HubError::UnverifiedAbusiveMessage { index: got }) => {
            assert_eq!(got, index, "{name}");
        }
        other => panic!("{name}: {other:?}"),
    }
}

#[tokio::test]
async fn genuine_franks_are_accepted() {
    let mut f = fixture().await;
    let first = f.send(&content([1; 16], "first"), [1; 16]).await;
    let second = f.send(&content([2; 16], "second"), [2; 16]).await;
    assert_eq!(f.report(vec![first.clone(), second]).await.unwrap(), b"");
    assert_eq!(f.report(vec![]).await.unwrap(), b"", "no messages");

    let (status, body) = f.post(ROOM_ID_ENCODED, encode(vec![first])).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty(), "§5.9: no response body");
}

#[tokio::test]
async fn forged_or_tampered_franks_are_refused() {
    let mut f = fixture().await;
    let salt = [3; 16];
    let genuine = f.send(&content(salt, "genuine"), salt).await;
    let (hub_key, signing_key) = f.secrets().await;
    // The test's own forgery with the real secrets reproduces the hub's
    // frank, so the forgeries below differ only in the key named.
    assert_eq!(forge(&genuine, &salt, hub_key, &signing_key), genuine.frank);

    let other = SignatureKeyPair::generate().unwrap();
    let with = |frank: Frank| AbusiveMessage {
        frank,
        ..genuine.clone()
    };
    let mut flipped = genuine.frank.clone();
    flipped.server_frank[0] ^= 0x01;
    let mut bad_signature = genuine.frank.clone();
    bad_signature.franking_integrity_signature[0] ^= 0x01;
    let cases = [
        ("server_frank flipped", with(flipped)),
        ("signature flipped", with(bad_signature)),
        (
            "right server_frank, wrong signing key",
            with(forge(&genuine, &salt, hub_key, &other)),
        ),
        (
            "wrong hub_key, right signing key",
            with(forge(&genuine, &salt, [0x5a; 32], &signing_key)),
        ),
        (
            "accepted_timestamp changed",
            AbusiveMessage {
                accepted_timestamp: genuine.accepted_timestamp + 1,
                ..genuine.clone()
            },
        ),
        (
            "content changed",
            AbusiveMessage {
                message_content: content(salt, "altered"),
                ..genuine.clone()
            },
        ),
        (
            "sender changed",
            AbusiveMessage {
                message_content: content_with(
                    salt,
                    "genuine",
                    Some(b"mimi://b.example/u/bob"),
                    Some(ROOM_ID.as_bytes()),
                ),
                ..genuine.clone()
            },
        ),
        (
            "no senderUri",
            AbusiveMessage {
                message_content: content_with(salt, "genuine", None, Some(ROOM_ID.as_bytes())),
                ..genuine.clone()
            },
        ),
        (
            "no roomUri",
            AbusiveMessage {
                message_content: content_with(salt, "genuine", Some(ALICE), None),
                ..genuine.clone()
            },
        ),
        (
            "not MIMI content",
            AbusiveMessage {
                message_content: b"not cbor".to_vec(),
                ..genuine.clone()
            },
        ),
    ];
    for (name, message) in cases {
        assert_refused(f.report(vec![message.clone()]).await, 0, name);
        assert_refused(
            f.report(vec![genuine.clone(), message]).await,
            1,
            &format!("{name}, second"),
        );
    }

    let mut flipped = genuine.frank.clone();
    flipped.server_frank[31] ^= 0x80;
    let (status, _) = f.post(ROOM_ID_ENCODED, encode(vec![with(flipped)])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

/// MIMI content hand-encoded from mimi-content-10 §4 and Appendix A.1, not
/// by mimid's encoder: a render part with text "hello" and the senderUri
/// and roomUri extensions set to `sender` and `room`.
fn hand_encoded_content(salt: [u8; 16], sender: &str, room: &str) -> Vec<u8> {
    // RFC 8949 text string head in shortest form (content-10 §6.1).
    let text = |s: &str| -> Vec<u8> {
        let len = u8::try_from(s.len()).unwrap();
        let head = if len < 24 {
            vec![0x60 + len]
        } else {
            vec![0x78, len]
        };
        [head, s.as_bytes().to_vec()].concat()
    };
    [
        vec![0x87],       // array(7): mimiContent
        vec![0x50],       // bytes(16): salt
        salt.to_vec(),    //
        vec![0xf6],       // replaces: null
        vec![0x40],       // topicId: bytes(0)
        vec![0xf6],       // expires: null
        vec![0xf6],       // inReplyTo: null
        vec![0xa2],       // map(2): mimiExtensions
        vec![0x01],       // 1: senderUri (§8.2.1)
        text(sender),     //
        vec![0x02],       // 2: roomUri (§8.2.1)
        text(room),       //
        vec![0x85],       // array(5): NestedPart
        vec![0x01],       // disposition: render
        vec![0x60],       // language: text(0)
        vec![0x01],       // single
        vec![0x78, 0x18], // contentType: text(24)
        b"text/plain;charset=utf-8".to_vec(),
        vec![0x45], // content: bytes(5)
        b"hello".to_vec(),
    ]
    .concat()
}

#[tokio::test]
async fn content_uri_extensions_must_match_the_enclosing_protocol() {
    // content-10 §3.3: a present senderUri or roomUri extension that differs
    // from the enclosing protocol's URI makes the message invalid. The
    // content here is franked as sent, so only that rule can refuse it
    // (bead mimid-1wgh.2.25; byte-exact, decision mimid-1wgh.5.58).
    let mut f = fixture().await;
    let alice = std::str::from_utf8(ALICE).unwrap();
    let salt = [5; 16];
    let matching = f
        .send(&hand_encoded_content(salt, alice, ROOM_ID), salt)
        .await;
    assert_eq!(f.report(vec![matching]).await.unwrap(), b"");

    let cases = [
        (
            "senderUri is not the sender",
            [6; 16],
            "mimi://b.example/u/bob",
            ROOM_ID,
        ),
        (
            "roomUri is not the room",
            [7; 16],
            alice,
            "mimi://a.example/r/two",
        ),
    ];
    for (name, salt, sender, room) in cases {
        let message = f
            .send(&hand_encoded_content(salt, sender, room), salt)
            .await;
        assert_refused(f.report(vec![message]).await, 0, name);
    }
}

/// A reporter whose role lacks `canReportAbuse`, or who is banned,
/// unlisted, absent or of another provider than `From`, is refused with
/// `403 report-not-allowed` before any frank is checked: each refused
/// report carries a frank that would not verify (decision mimid-1wgh.57).
#[tokio::test]
async fn reporters_without_can_report_abuse_are_refused() {
    let mut f = fixture().await;
    let salt = [9; 16];
    let genuine = f.send(&content(salt, "reported"), salt).await;
    let mut broken = genuine.clone();
    broken.frank.server_frank[0] ^= 0x01;
    for (name, reporter, from_domain) in [
        ("muted role", MUTED, "a.example"),
        ("banned", EVE, "b.example"),
        ("not a participant", MALLORY, "c.example"),
        ("absent reportingUser, role 0", &b""[..], "b.example"),
        ("reportingUser of another provider", BOB, "c.example"),
    ] {
        let body = encode_from(reporter, vec![broken.clone()]);
        assert!(
            matches!(
                f.hub.report_abuse(ROOM_ID, &from(from_domain), &body).await,
                Err(HubError::ReportNotAllowed)
            ),
            "{name}"
        );
        let (status, response) = f
            .post_from(ROOM_ID_ENCODED, &format!("mimi@{from_domain}"), body)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}");
        assert_eq!(problem_kind(&response), "report-not-allowed", "{name}");
    }
    // The same broken frank from bob, who may report, reaches the frank
    // check, and his genuine report is accepted.
    assert_refused(f.report(vec![broken]).await, 0, "bob, broken frank");
    assert_eq!(f.report(vec![genuine]).await.unwrap(), b"");
}

#[tokio::test]
async fn unknown_room_and_undecodable_report() {
    let f = fixture().await;
    let (status, _) = f
        .post("mimi%3A%2F%2Fa.example%2Fr%2Fnope", encode(vec![]))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .post(ROOM_ID_ENCODED, [encode(vec![]), vec![0x00]].concat())
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(matches!(
        f.hub
            .report_abuse(ROOM_ID, &from("b.example"), &[0x00])
            .await,
        Err(HubError::InvalidRequest(_))
    ));
}

/// Neither the hub's secrets nor the reported content or note reach the
/// log, at any level.
#[tokio::test]
async fn log_canary() {
    let logs = capture_logs();
    Refusal::AbuseReportAccepted.reset_for_test();
    Refusal::AbuseReportRefused.reset_for_test();
    let mut f = fixture().await;
    let salt = [4; 16];
    let data = content(salt, BODY_CANARY);
    let genuine = f.send(&data, salt).await;
    f.report(vec![genuine.clone()]).await.unwrap();
    let mut flipped = genuine.frank.clone();
    flipped.server_frank[0] ^= 0x01;
    assert_refused(
        f.report(vec![AbusiveMessage {
            frank: flipped,
            ..genuine.clone()
        }])
        .await,
        0,
        "canary",
    );

    let text = logs.contents();
    assert!(text.contains("abuse report accepted"), "outcome logged");
    assert!(text.contains("abuse report refused"), "outcome logged");
    let (hub_key, signing_key) = f.secrets().await;
    assert_secret_absent(&text, &hub_key, "hub_key");
    assert_secret_absent(
        &text,
        signing_key.expose_signature_key(),
        "signature private key",
    );
    assert_secret_absent(&text, &genuine.frank.server_frank, "server_frank");
    assert_secret_absent(&text, &data, "message_content");
    assert!(!text.contains(BODY_CANARY), "message body logged");
    assert!(!text.contains(NOTE_CANARY), "note logged");
}

/// An AbuseReport from bob about `alleged_abuser` carrying `messages` and
/// `abuse_extensions`.
fn encode_with(
    alleged_abuser: &str,
    messages: Vec<AbusiveMessage>,
    abuse_extensions: AppDataDictionary,
) -> Vec<u8> {
    AbuseReport {
        reporting_user: IdentifierUri::new(std::str::from_utf8(BOB).unwrap()).unwrap(),
        alleged_abuser_uri: IdentifierUri::new(alleged_abuser).unwrap(),
        reason_code: AbuseType::RESERVED,
        note: NOTE_CANARY.as_bytes().to_vec(),
        messages,
        abuse_extensions,
    }
    .tls_serialize_detached()
    .unwrap()
}

/// A burst of accepted abuse reports writes one line, the first, and
/// counts every one (bead mimid-hehk.199). The window is process-global,
/// so this is the only test in this binary that provokes it, as nextest
/// runs it.
#[tokio::test]
async fn accepted_reports_are_one_line_per_window() {
    let mut f = fixture().await;
    let salt = [4; 16];
    let genuine = f.send(&content(salt, "reported"), salt).await;
    let before = Refusal::AbuseReportAccepted.total();
    mimid_telemetry::refusals::reset_test_clock();
    let capture = logging::JsonCapture::start();
    for _ in 0..100 {
        assert_eq!(
            f.hub
                .report_abuse(ROOM_ID, &from("b.example"), &encode(vec![genuine.clone()]))
                .await
                .unwrap(),
            b""
        );
    }
    mimid_telemetry::refusals::advance_test_clock(mimid_telemetry::refusals::WINDOW);
    f.hub
        .report_abuse(ROOM_ID, &from("b.example"), &encode(vec![genuine]))
        .await
        .unwrap();
    mimid_telemetry::refusals::reset_test_clock();
    let lines: Vec<_> = capture
        .lines()
        .into_iter()
        .filter(|line| line["event"] == "abuse_report_accepted")
        .collect();
    assert_eq!(Refusal::AbuseReportAccepted.total() - before, 101);
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert_eq!(lines[0]["level"], "INFO");
    assert_eq!(lines[0]["fields"]["suppressed"], 0);
    assert_eq!(lines[1]["fields"]["suppressed"], 99);
}

/// A burst of abuse reports a bad frank refuses writes one line, the
/// first, and counts every one (bead mimid-hehk.199). The window is
/// process-global, so this is the only test in this binary that
/// provokes it, as nextest runs it.
#[tokio::test]
async fn refused_reports_are_one_line_per_window() {
    let mut f = fixture().await;
    let salt = [5; 16];
    let genuine = f.send(&content(salt, "reported"), salt).await;
    let mut broken = genuine;
    broken.frank.server_frank[0] ^= 0x01;
    let before = Refusal::AbuseReportRefused.total();
    mimid_telemetry::refusals::reset_test_clock();
    let capture = logging::JsonCapture::start();
    for _ in 0..100 {
        assert!(matches!(
            f.hub
                .report_abuse(ROOM_ID, &from("b.example"), &encode(vec![broken.clone()]))
                .await,
            Err(HubError::UnverifiedAbusiveMessage { .. })
        ));
    }
    mimid_telemetry::refusals::advance_test_clock(mimid_telemetry::refusals::WINDOW);
    assert!(matches!(
        f.hub
            .report_abuse(ROOM_ID, &from("b.example"), &encode(vec![broken]))
            .await,
        Err(HubError::UnverifiedAbusiveMessage { .. })
    ));
    mimid_telemetry::refusals::reset_test_clock();
    let lines: Vec<_> = capture
        .lines()
        .into_iter()
        .filter(|line| line["event"] == "abuse_report_refused")
        .collect();
    assert_eq!(Refusal::AbuseReportRefused.total() - before, 101);
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert_eq!(lines[0]["level"], "INFO");
    assert_eq!(lines[0]["fields"]["suppressed"], 0);
    assert_eq!(lines[1]["fields"]["suppressed"], 99);
}

/// A burst of abuse reports with a malformed unverified-messages
/// component writes one line, the first, and counts every one (bead
/// mimid-hehk.199). The window is process-global, so this is the only
/// test in this binary that provokes it, as nextest runs it.
#[tokio::test]
async fn dropped_report_extensions_are_one_line_per_window() {
    let f = fixture().await;
    let body = encode_with(
        "mimi://a.example/u/mallory",
        Vec::new(),
        AppDataDictionary::new(&[(0xf020, &[0x00])]).unwrap(),
    );
    let before = Refusal::AbuseReportExtensionDropped.total();
    mimid_telemetry::refusals::reset_test_clock();
    let capture = logging::JsonCapture::start();
    for _ in 0..100 {
        f.hub
            .report_abuse(ROOM_ID, &from("b.example"), &body)
            .await
            .unwrap();
    }
    mimid_telemetry::refusals::advance_test_clock(mimid_telemetry::refusals::WINDOW);
    f.hub
        .report_abuse(ROOM_ID, &from("b.example"), &body)
        .await
        .unwrap();
    mimid_telemetry::refusals::reset_test_clock();
    let lines: Vec<_> = capture
        .lines()
        .into_iter()
        .filter(|line| line["event"] == "abuse_report_extension_dropped")
        .collect();
    assert_eq!(Refusal::AbuseReportExtensionDropped.total() - before, 101);
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert_eq!(lines[0]["level"], "INFO");
    assert_eq!(lines[0]["fields"]["suppressed"], 0);
    assert_eq!(lines[1]["fields"]["suppressed"], 99);
}

/// Unfranked messages travel in mimid's `abuse_extensions` component 0xF020
/// (INVENTED, NOT FROM SPEC; decision mimid-1wgh.60). The hub verifies the
/// franked messages as before and counts the others as unverified: a mixed
/// report is accepted with one of each, a report of only unfranked
/// messages is accepted unverified, a bad frank still refuses the whole
/// report, and an unknown or malformed component changes nothing. Each
/// report names its own alleged abuser so its log line can be found among
/// those of the binary's other tests.
#[tokio::test]
async fn unfranked_messages_are_recorded_unverified() {
    let logs = capture_logs();
    let mut f = fixture().await;
    let salt = [8; 16];
    let franked = f.send(&content(salt, "franked"), salt).await;
    // alice's content, sent without going through the hub's franking.
    let unfranked = UnverifiedAbusiveMessages {
        messages: vec![UnverifiedAbusiveMessage {
            message_content: content([9; 16], "unfranked-body-canary-91c2"),
            accepted_timestamp: START_MS,
        }],
    };
    let with_unfranked = unfranked.to_extensions().unwrap();
    assert_eq!(
        with_unfranked
            .entries()
            .map(|(id, _)| id)
            .collect::<Vec<_>>(),
        [0xf020],
        "the component id of decision mimid-1wgh.60"
    );
    let abuser = |case: &str| format!("mimi://a.example/u/{case}");
    let report = |case: &str, messages, extensions| {
        let hub = Arc::clone(&f.hub);
        let body = encode_with(&abuser(case), messages, extensions);
        async move { hub.report_abuse(ROOM_ID, &from("b.example"), &body).await }
    };
    let mut flipped = franked.clone();
    flipped.frank.server_frank[0] ^= 0x01;
    let accepted = [
        ("mixed", vec![franked.clone()], with_unfranked.clone()),
        ("only-unfranked", vec![], with_unfranked.clone()),
        (
            "unknown-component",
            vec![franked.clone()],
            AppDataDictionary::new(&[(0x8001, b"not ours")]).unwrap(),
        ),
        (
            "malformed-component",
            vec![franked.clone()],
            AppDataDictionary::new(&[(0xf020, &[0x00])]).unwrap(),
        ),
    ];
    for (case, messages, extensions) in accepted {
        // Each case's line is read back below, so give each its own
        // window (bead mimid-hehk.199).
        Refusal::AbuseReportAccepted.reset_for_test();
        assert_eq!(
            report(case, messages, extensions).await.unwrap(),
            b"",
            "{case}"
        );
    }
    assert_refused(
        report("tampered", vec![flipped], with_unfranked.clone()).await,
        0,
        "a bad frank beside an unfranked message",
    );

    let text = logs.contents();
    let line = |case: &str| {
        let field = format!("alleged_abuser=\"{}\"", abuser(case));
        text.lines()
            .find(|line| line.contains(&field))
            .unwrap_or_else(|| panic!("{case} logged"))
            .to_owned()
    };
    for (case, verified, unverified) in [
        ("mixed", 1, 1),
        ("only-unfranked", 0, 1),
        ("unknown-component", 1, 0),
        ("malformed-component", 1, 0),
    ] {
        let line = line(case);
        assert!(line.contains("abuse report accepted"), "{case}: {line}");
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert!(
            fields.contains(&format!("verified={verified}").as_str()),
            "{case}: {line}"
        );
        assert!(
            fields.contains(&format!("unverified={unverified}").as_str()),
            "{case}: {line}"
        );
    }
    assert!(line("tampered").contains("abuse report refused"));
    assert!(
        text.contains("unverified_abusive_messages component malformed; dropped"),
        "the malformed component is noted"
    );
    assert!(
        !text.contains("unfranked-body-canary-91c2"),
        "no message content logged"
    );
}
