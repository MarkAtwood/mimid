//! The asking side of the keyMaterial retry hint (bead mimid-1wgh.55.7;
//! decision mimid-1wgh.356, INVENTED, NOT FROM SPEC): `PeerClient`, which
//! both the hub asking a target provider and the follower asking a peer
//! hub use, does not ask a #190 peer again for a user whose clients are
//! all exhausted and hinted until the earliest hint runs out, and then
//! does. Time is a manual clock the test sets; nothing sleeps.
//!
//! Oracle: the hand-encoded fixture
//! `mimi-protocol/tests/fixtures/extensions190/key_material_response_retry_hint.hex`
//! (hints of 60 s and 3600 s) and its protocol-07 twin, see their
//! PROVENANCE; hostile entries are built from the decision's text.

#![forbid(unsafe_code)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/fanout.rs"]
mod fanout;

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::routing::{get, post};
use common::*;
use fanout::ManualClock;
use mimi_mls::label::SignatureKeyPair;
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::{
    AppDataDictionary, CipherSuite, Credential, RequiredCapabilities, SignaturePublicKey,
};
use mimi_protocol::{
    ClientKeyMaterial, IdentifierUri, KeyMaterialRequestTbs, KeyMaterialResponse,
    KeyMaterialUserCode, Protocol, RETRY_HINT, WireProfile,
};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::peer::PeerClient;

const CATHY: &str = "mimi://c.example/u/cathy";
const DAVE: &[u8] = b"mimi://b.example/u/dave";
const T0: u64 = 1_700_000_000_000;

/// Bytes from a `.hex` fixture: hex pairs, whitespace, and `;` comments to
/// the end of the line.
fn hex(text: &str) -> Vec<u8> {
    let digits: String = text
        .lines()
        .map(|line| line.split(';').next().unwrap_or(""))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

/// Every client exhausted, hinted 60 s and 3600 s, #190 encoding.
fn hinted() -> Vec<u8> {
    hex(include_str!(
        "../../mimi-protocol/tests/fixtures/extensions190/key_material_response_retry_hint.hex"
    ))
}

/// [`hinted`]'s protocol-07 twin.
fn plain() -> Vec<u8> {
    hex(include_str!(
        "../../mimi-protocol/tests/fixtures/extensions190/key_material_response_retry_hint_draft07.hex"
    ))
}

fn opaque(bytes: &[u8]) -> Vec<u8> {
    [vec![u8::try_from(bytes.len()).unwrap()], bytes.to_vec()].concat()
}

fn uri(text: &str) -> IdentifierUri {
    IdentifierUri::new(text).unwrap()
}

fn c_example() -> Domain {
    Domain::try_from("c.example".to_owned()).unwrap()
}

/// A KeyMaterialRequest from `requester` for cathy in `room`, signed with
/// a fresh Ed25519 key, protocol-07 bytes.
fn request(requester: &[u8], room: &str) -> Vec<u8> {
    let pair = SignatureKeyPair::generate().unwrap();
    let key = SignaturePublicKey::tls_deserialize_exact(opaque(pair.verification_key())).unwrap();
    let credential =
        Credential::tls_deserialize_exact([&[0x00, 0x01][..], &opaque(requester)].concat())
            .unwrap();
    KeyMaterialRequestTbs {
        protocol: Protocol::Mls10,
        requesting_user: uri(std::str::from_utf8(requester).unwrap()),
        target_user: uri(CATHY),
        room_id: uri(room),
        acceptable_ciphersuites: vec![CipherSuite::tls_deserialize_exact([0x00, 0x01]).unwrap()],
        required_capabilities: RequiredCapabilities::tls_deserialize_exact([0x00, 0x00, 0x00])
            .unwrap(),
        requester_signature_key: key,
        requester_credential: credential,
    }
    .sign(&pair)
    .unwrap()
    .tls_serialize_detached()
    .unwrap()
}

#[derive(Clone)]
struct Script {
    replies: Arc<Mutex<VecDeque<Vec<u8>>>>,
    asked: Arc<Mutex<usize>>,
}

async fn answer(State(script): State<Script>, _body: Bytes) -> Vec<u8> {
    *script.asked.lock().unwrap() += 1;
    script
        .replies
        .lock()
        .unwrap()
        .pop_front()
        .expect("a scripted reply")
}

/// The target provider c.example, answering keyMaterial from `replies`
/// in order, and the client that reaches it speaking `profile`, timed by
/// `clock`.
struct Peer {
    client: PeerClient,
    asked: Arc<Mutex<usize>>,
}

impl Peer {
    async fn start(profile: WireProfile, clock: Arc<ManualClock>, replies: Vec<Vec<u8>>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let directory = format!("{{\"keyMaterial\": \"{base}/v1/keyMaterial/{{targetUser}}\"}}");
        let script = Script {
            replies: Arc::new(Mutex::new(replies.into())),
            asked: Arc::default(),
        };
        let app = Router::new()
            .route(
                "/.well-known/mimi-protocol-directory",
                get(move || async move { directory }),
            )
            .route("/v1/keyMaterial/{user}", post(answer))
            .with_state(script.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = PeerClient::new(
            &domain(),
            BTreeMap::from([(c_example(), BaseUrl::try_from(base).unwrap())]),
        )
        .unwrap()
        .with_wire_profiles(BTreeMap::from([(c_example(), profile)]))
        .with_clock(clock);
        Self {
            client,
            asked: script.asked,
        }
    }

    async fn ask(&self, request: &[u8]) -> Vec<u8> {
        self.client
            .key_material(&c_example(), CATHY, request.to_vec(), &[])
            .await
            .unwrap()
    }

    fn asked(&self) -> usize {
        *self.asked.lock().unwrap()
    }
}

/// A noConsent answer: no clients, so it never holds.
fn no_consent() -> Vec<u8> {
    [&[0x01, 0x05][..], &opaque(CATHY.as_bytes()), &[0x00]].concat()
}

#[tokio::test]
async fn the_peer_is_not_asked_again_until_the_earliest_hint_runs_out() {
    let clock = ManualClock::new(T0);
    let peer = Peer::start(
        WireProfile::Extensions190,
        clock.clone(),
        vec![hinted(), hinted(), hinted(), no_consent(), no_consent()],
    )
    .await;
    let bob = request(BOB, ROOM_ID);

    // The answer reaches the caller as protocol-07 bytes.
    assert_eq!(peer.ask(&bob).await, plain());
    assert_eq!(peer.asked(), 1);

    // Before the earlier hint (60 s) runs out: the same answer, and the
    // peer is not asked. The 3600 s hint does not count.
    assert_eq!(peer.ask(&bob).await, plain());
    clock.set(T0 + 59_999);
    assert_eq!(peer.ask(&request(BOB, ROOM_ID)).await, plain());
    assert_eq!(peer.asked(), 1);

    // Another requester, or another room, is asked for: consent is per
    // requester and per room.
    assert_eq!(peer.ask(&request(DAVE, ROOM_ID)).await, plain());
    assert_eq!(peer.asked(), 2);
    assert_eq!(
        peer.ask(&request(BOB, "mimi://a.example/r/two")).await,
        plain()
    );
    assert_eq!(peer.asked(), 3);

    // When it runs out, the peer is asked again; an answer without hints
    // ends the hold, so the next request asks too.
    clock.set(T0 + 60_000);
    assert_eq!(peer.ask(&bob).await, no_consent());
    assert_eq!(peer.asked(), 4);
    assert_eq!(peer.ask(&bob).await, no_consent());
    assert_eq!(peer.asked(), 5);
}

#[tokio::test]
async fn a_draft07_peer_is_asked_every_time() {
    let clock = ManualClock::new(T0);
    let peer = Peer::start(WireProfile::Draft07, clock, vec![plain(), plain()]).await;
    let bob = request(BOB, ROOM_ID);
    assert_eq!(peer.ask(&bob).await, plain());
    assert_eq!(peer.ask(&bob).await, plain());
    assert_eq!(peer.asked(), 2);
}

/// `plain()`'s response, #190-encoded with `first` and `second` as its
/// clients' extensions.
fn with_extensions(first: AppDataDictionary, second: AppDataDictionary) -> Vec<u8> {
    let (response, _) = KeyMaterialResponse::decode(WireProfile::Draft07, &plain()).unwrap();
    response
        .encode(WireProfile::Extensions190, &[first, second])
        .unwrap()
}

fn entry(data: &[u8]) -> AppDataDictionary {
    AppDataDictionary::new(&[(RETRY_HINT, data)]).unwrap()
}

/// A hint that is zero, past the cap or malformed is ignored, and so is
/// an answer with a client unhinted: each is protocol-07 behaviour, the
/// next request asks again. The answer itself stands.
#[tokio::test]
async fn hostile_hints_are_ignored_and_the_answer_stands() {
    let good = entry(&60u32.to_be_bytes());
    let cases: [(&str, AppDataDictionary); 7] = [
        ("zero", entry(&0u32.to_be_bytes())),
        ("one past the cap", entry(&86_401u32.to_be_bytes())),
        ("u32::MAX", entry(&u32::MAX.to_be_bytes())),
        ("three bytes", entry(&[0x00, 0x00, 0x3c])),
        ("a uint64", entry(&60u64.to_be_bytes())),
        ("empty data", entry(&[])),
        ("no entry", AppDataDictionary::default()),
    ];
    for (name, bad) in cases {
        let clock = ManualClock::new(T0);
        let reply = with_extensions(bad, good.clone());
        let peer = Peer::start(
            WireProfile::Extensions190,
            clock,
            vec![reply.clone(), reply],
        )
        .await;
        let bob = request(BOB, ROOM_ID);
        assert_eq!(peer.ask(&bob).await, plain(), "{name}");
        assert_eq!(peer.ask(&bob).await, plain(), "{name}");
        assert_eq!(peer.asked(), 2, "{name}");
    }
}

/// A hint on a client that is not exhausted means nothing, and the
/// answer does not hold.
#[tokio::test]
async fn a_hint_on_a_client_that_is_not_exhausted_does_not_hold() {
    let response = KeyMaterialResponse {
        protocol: Protocol::Mls10,
        user_status: KeyMaterialUserCode::NoCompatibleMaterial,
        user_uri: uri(CATHY),
        clients: vec![ClientKeyMaterial::NothingCompatible {
            client_uri: uri("mimi://c.example/u/cathy/1"),
            client_capabilities: None,
        }],
    };
    let reply = response
        .encode(WireProfile::Extensions190, &[entry(&60u32.to_be_bytes())])
        .unwrap();
    let clock = ManualClock::new(T0);
    let peer = Peer::start(
        WireProfile::Extensions190,
        clock,
        vec![reply.clone(), reply],
    )
    .await;
    let bob = request(BOB, ROOM_ID);
    let expected = response.tls_serialize_detached().unwrap();
    assert_eq!(peer.ask(&bob).await, expected);
    assert_eq!(peer.ask(&bob).await, expected);
    assert_eq!(peer.asked(), 2);
}
