//! The mimi-protocol #190 extension points on update requests and
//! responses (bead mimid-1wgh.55.5), both ways: a peer configured with
//! `WireProfile::Extensions190` gets and sends that encoding, and mimid's
//! own code keeps speaking protocol-07.
//!
//! Oracle: the joint IETF 127 vector jt-mls-02 (an UpdateRequest a hub
//! accepts from the setup's room; fixtures/joint-ietf127/mls-vectors.json)
//! as the protocol-07 bytes, and the draft's field order (PR #220): the
//! `update_extensions` dictionary after the bundle, the
//! `update_response_extensions` dictionary after `errorDescription`.

#![forbid(unsafe_code)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::routing::{get, post};
use common::*;
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::{AppDataDictionary, PartialGroupInfo, RatchetTreePresence};
use mimi_protocol::{
    GroupInfoOption, HandshakeBundle, UpdateRequest, UpdateResult, UpdateRoomResponse, Utf8String,
    WireProfile,
};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::hub::{Hub, HubError};
use mimid_server::peer::PeerClient;
use mimid_server::store::{Store, StoredHubSecret};
use serde_json::Value;

const VECTORS: &str = include_str!("fixtures/joint-ietf127/mls-vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// jt-mls-02's UpdateRequest, protocol-07 bytes.
fn jt_mls_02() -> Vec<u8> {
    let file = vectors();
    let v = file["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "jt-mls-02")
        .unwrap()
        .clone();
    unhex(&v["hex"])
}

/// One component, id 0x8001, data "r1".
fn ext() -> AppDataDictionary {
    AppDataDictionary::new(&[(0x8001, b"r1")]).unwrap()
}

fn a_example() -> Domain {
    Domain::try_from("a.example".to_owned()).unwrap()
}

/// The vectors' hub, hosting their room, speaking `profiles`.
async fn hub(path: &std::path::Path, profiles: BTreeMap<Domain, WireProfile>) -> (Store, Hub) {
    let setup = vectors()["setup"].clone();
    let store = Store::open_without_fsync(path, &domain()).await.unwrap();
    let key = |name: &str| <[u8; 32]>::try_from(unhex(&setup[name])).unwrap();
    let wanted = StoredHubSecret {
        signature_private_key: key("hub_signature_private_key"),
        signature_public_key: key("hub_signature_public_key"),
        hub_key: key("hub_franking_key"),
    };
    store
        .hub_secret_or_insert(|| Ok::<_, mimid_server::store::StoreError>(wanted))
        .await
        .unwrap();
    let hub = Hub::open(
        store.clone(),
        domain(),
        Arc::new(FixedClock(1_700_000_000_000)),
    )
    .await
    .unwrap()
    .with_wire_profiles(profiles);
    hub.create_room(
        setup["room"].as_str().unwrap(),
        setup["creator"].as_str().unwrap().as_bytes(),
        &unhex(&setup["group_info"]),
        &unhex(&setup["ratchet_tree"]),
    )
    .await
    .unwrap();
    (store, hub)
}

#[tokio::test]
async fn the_hub_speaks_a_peers_profile_on_update() {
    let dir = tempfile::tempdir().unwrap();
    let profiles = BTreeMap::from([(a_example(), WireProfile::Extensions190)]);
    let (store, hub) = hub(&dir.path().join("mimid.sqlite"), profiles).await;
    let room = vectors()["setup"]["room"].as_str().unwrap().to_owned();
    let request = UpdateRequest::tls_deserialize_exact(&jt_mls_02()[..]).unwrap();

    // protocol-07 bytes from a peer on the #190 profile lack the
    // dictionary: refused as not decoding.
    let error = hub
        .update(&room, &a_example(), &jt_mls_02())
        .await
        .unwrap_err();
    assert!(matches!(error, HubError::InvalidRequest(_)), "{error:?}");

    // The #190 encoding, with a component the hub does not know: accepted,
    // and the response in the same encoding, with no extensions.
    let body = request.encode(WireProfile::Extensions190, &ext()).unwrap();
    let answer = hub.update(&room, &a_example(), &body).await.unwrap();
    let (response, extensions) =
        UpdateRoomResponse::decode(WireProfile::Extensions190, &answer).unwrap();
    assert!(
        matches!(response.result, UpdateResult::Success { .. }),
        "{response:?}"
    );
    assert!(extensions.is_empty());
    close_hub(store, hub).await;
}

#[tokio::test]
async fn the_hub_refuses_an_unknown_group_info_representation_as_unusable() {
    let dir = tempfile::tempdir().unwrap();
    let profiles = BTreeMap::from([(a_example(), WireProfile::Extensions190)]);
    let (store, hub) = hub(&dir.path().join("mimid.sqlite"), profiles).await;
    let room = vectors()["setup"]["room"].as_str().unwrap().to_owned();
    let mut request = UpdateRequest::tls_deserialize_exact(&jt_mls_02()[..]).unwrap();
    let HandshakeBundle::Commit {
        group_info_option, ..
    } = &mut request.bundle
    else {
        panic!("jt-mls-02 is a Commit");
    };
    *group_info_option = GroupInfoOption::Unknown {
        representation: 3,
        payload: vec![0xaa, 0xbb],
    };
    let body = request
        .encode(WireProfile::Extensions190, &AppDataDictionary::default())
        .unwrap();

    // The decoder skips the payload and reaches the following fields;
    // the hub, which needs the GroupInfo, refuses the request itself.
    // InvalidRequest is a 400, not an internal Encode failure (500).
    let error = hub.update(&room, &a_example(), &body).await.unwrap_err();
    assert!(matches!(error, HubError::InvalidRequest(_)), "{error:?}");
    close_hub(store, hub).await;
}

#[tokio::test]
async fn the_hub_drops_an_oversized_dictionary_and_keeps_the_update() {
    let dir = tempfile::tempdir().unwrap();
    let profiles = BTreeMap::from([(a_example(), WireProfile::Extensions190)]);
    let (store, hub) = hub(&dir.path().join("mimid.sqlite"), profiles).await;
    let room = vectors()["setup"]["room"].as_str().unwrap().to_owned();

    // One entry more than MAX_EXTENSION_ENTRIES, encoded by hand (the
    // encoder refuses it): each is a component_id and an empty data<V>.
    let entries = mimi_protocol::MAX_EXTENSION_ENTRIES + 1;
    let mut content = Vec::new();
    for i in 0..entries {
        content.extend((0x8000 + u16::try_from(i).unwrap()).to_be_bytes());
        content.push(0x00);
    }
    // 99 bytes: a two-byte varint (RFC 9420 §2.1.2, prefix 0b01).
    let length = u16::try_from(content.len()).unwrap();
    assert!((64..0x4000).contains(&length));
    // PR #203 wraps the bundle's GroupInfo under Extensions190. Encode
    // that, then replace the empty dictionary the encoder adds with the
    // oversized one.
    let request = UpdateRequest::tls_deserialize_exact(&jt_mls_02()[..]).unwrap();
    let mut body = request
        .encode(WireProfile::Extensions190, &AppDataDictionary::default())
        .unwrap();
    assert_eq!(body.pop(), Some(0x00), "the empty dictionary");
    body.extend((length | 0x4000).to_be_bytes());
    body.extend(content);

    // Dropped, not refused (decision mimid-1wgh.353): the update is the
    // hub's to judge as if it had no extensions.
    let answer = hub.update(&room, &a_example(), &body).await.unwrap();
    let (response, _) = UpdateRoomResponse::decode(WireProfile::Extensions190, &answer).unwrap();
    assert!(
        matches!(response.result, UpdateResult::Success { .. }),
        "{response:?}"
    );
    close_hub(store, hub).await;
}

/// What the fake peer saw, and answers.
#[derive(Clone)]
struct Peer {
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    answer: Vec<u8>,
}

async fn record(State(peer): State<Peer>, body: Bytes) -> Vec<u8> {
    peer.seen.lock().unwrap().push(body.to_vec());
    peer.answer.clone()
}

/// A peer hub at b.example answering every update with `answer`.
async fn start(answer: Vec<u8>) -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let directory = format!("{{\"update\": \"{base}/v1/update/{{roomId}}\"}}");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/.well-known/mimi-protocol-directory",
            get(move || async move { directory }),
        )
        .route("/v1/update/{room}", post(record))
        .with_state(Peer {
            seen: Arc::clone(&seen),
            answer,
        });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, seen)
}

#[tokio::test]
async fn the_peer_client_speaks_a_peers_profile_on_update() {
    let b = Domain::try_from("b.example".to_owned()).unwrap();
    let response = UpdateRoomResponse {
        error_description: Utf8String::default(),
        result: UpdateResult::Success {
            accepted_timestamp: 1_700_000_000_000,
        },
    };
    let plain = jt_mls_02();
    let request = UpdateRequest::tls_deserialize_exact(&plain[..]).unwrap();
    // HavenDiv12 differs from protocol-07 only for a partial GroupInfo,
    // so give the peer one rather than jt-mls-02's full one.
    let mut partial = request.clone();
    let HandshakeBundle::Commit {
        group_info_option, ..
    } = &mut partial.bundle
    else {
        panic!("jt-mls-02 is a Commit");
    };
    *group_info_option = GroupInfoOption::Partial {
        partial_group_info: PartialGroupInfo::new(
            RatchetTreePresence::NoRatchetTree,
            &[0x00], // group_info_extensions<V>: empty
            &[0x51, 0x52, 0x53],
        )
        .unwrap(),
    };
    let partial_plain = partial.tls_serialize_detached().unwrap();
    let partial_haven = partial
        .encode(WireProfile::HavenDiv12, &AppDataDictionary::default())
        .unwrap();
    assert_ne!(partial_plain, partial_haven);
    let no_extensions = AppDataDictionary::default();
    for (profile, sent, input, answer) in [
        (
            WireProfile::Draft07,
            plain.clone(),
            plain.clone(),
            response.tls_serialize_detached().unwrap(),
        ),
        (
            WireProfile::Extensions190,
            request
                .encode(WireProfile::Extensions190, &AppDataDictionary::default())
                .unwrap(),
            plain.clone(),
            response.encode(WireProfile::Extensions190, &ext()).unwrap(),
        ),
        (
            WireProfile::HavenDiv12,
            partial_haven,
            partial_plain,
            response
                .encode(WireProfile::HavenDiv12, &no_extensions)
                .unwrap(),
        ),
    ] {
        let (base, seen) = start(answer).await;
        let client = PeerClient::new(
            &a_example(),
            BTreeMap::from([(b.clone(), BaseUrl::try_from(base).unwrap())]),
        )
        .unwrap()
        .with_wire_profiles(BTreeMap::from([(b.clone(), profile)]));
        let got = client
            .update(&b, "mimi://b.example/r/one", input)
            .await
            .unwrap();
        // The peer gets its encoding; the caller gets protocol-07 back.
        assert_eq!(seen.lock().unwrap().as_slice(), [sent], "{profile:?}");
        assert_eq!(
            got,
            response.tls_serialize_detached().unwrap(),
            "{profile:?}"
        );
    }
}

// --- Refusal reasons (bead mimid-1wgh.55.6; decision mimid-1wgh.354) ---

/// The prefix of mimid's reason URIs, as decision mimid-1wgh.55.2 names
/// it; written out here rather than taken from the code under test.
const REASON: &str = "tag:reviewcommit.com,2026:mimid:reason:";

fn b_example() -> Domain {
    Domain::try_from("b.example".to_owned()).unwrap()
}

/// The offsets in an UpdateRequest of its Commit's group_id content and
/// authenticated_data content, read from the RFC 9420 §6 framing:
/// `version` (2), `wire_format` (2), `group_id<V>`, `epoch` (8),
/// `sender` (1, then a 4-byte leaf index for a member), then
/// `authenticated_data<V>`. Every length here is a one-byte varint.
fn commit_offsets(request: &[u8]) -> (usize, usize) {
    let decoded = UpdateRequest::tls_deserialize_exact(request).unwrap();
    let mimi_protocol::HandshakeBundle::Commit {
        proposal_or_commit, ..
    } = decoded.bundle
    else {
        panic!("jt-mls-02 is a Commit");
    };
    let commit = proposal_or_commit.as_bytes();
    let start = request
        .windows(commit.len())
        .position(|window| window == commit)
        .unwrap();
    assert_eq!(commit[2..4], [0x00, 0x01], "mls_public_message");
    let group_id_len = usize::from(commit[4]);
    assert!(group_id_len < 0x40, "one-byte varint");
    let group_id = start + 5;
    let sender = group_id + group_id_len + 8;
    assert_eq!(request[sender], 0x01, "sender_type member");
    let aad_len = sender + 1 + 4;
    assert_eq!(request[aad_len], 0x01, "authenticated_data<V>, length 1");
    assert_eq!(request[aad_len + 1], 0x00, "an empty SafeAAD");
    (group_id, aad_len + 1)
}

/// The response in an Extensions190 answer, and its reason URI if any.
fn reason_of(answer: &[u8]) -> (UpdateRoomResponse, Option<String>) {
    let (response, extensions) =
        UpdateRoomResponse::decode(WireProfile::Extensions190, answer).unwrap();
    assert_eq!(extensions.dropped(), None);
    let reason = mimi_protocol::RefusalReason::from_dictionary(extensions.dictionary())
        .map(|reason| reason.unwrap().as_str().to_owned());
    (response, reason)
}

/// One refusal path per request: a peer on the #190 profile gets the
/// reason, a protocol-07 peer gets the same response with nothing added,
/// byte for byte.
#[tokio::test]
async fn a_refusal_carries_its_reason_to_an_extensions190_peer_only() {
    let room = vectors()["setup"]["room"].as_str().unwrap().to_owned();
    let plain = jt_mls_02();
    let (group_id, aad) = commit_offsets(&plain);

    let mut wrong_group = plain.clone();
    wrong_group[group_id] ^= 0x01;
    // mls-extensions-11 §4.9: aad_items<V> of length 1 holding no whole
    // SafeAADItem, so authenticated_data is not a SafeAAD.
    let mut not_safe_aad = plain.clone();
    not_safe_aad[aad] = 0x01;
    // The low byte of the sender's leaf index (just before
    // authenticated_data<V>): leaf 0 becomes leaf 1, whose key does not
    // verify alice's signature.
    let mut wrong_signer = plain.clone();
    wrong_signer[aad - 2] ^= 0x01;

    let cases: [(&str, Vec<u8>, Domain, &str); 4] = [
        ("wrong group", wrong_group, a_example(), "wrong-group"),
        (
            "not a SafeAAD",
            not_safe_aad,
            a_example(),
            "safe-aad-malformed",
        ),
        ("wrong signer", wrong_signer, a_example(), "invalid-mls"),
        (
            "From b.example",
            plain.clone(),
            b_example(),
            "from-domain-mismatch",
        ),
    ];
    for (name, request, from, code) in cases {
        let dir = tempfile::tempdir().unwrap();
        let both = BTreeMap::from([
            (a_example(), WireProfile::Extensions190),
            (b_example(), WireProfile::Extensions190),
        ]);
        let (store, extended) = hub(&dir.path().join("ext.sqlite"), both).await;
        let (store07, draft07) = hub(&dir.path().join("d07.sqlite"), BTreeMap::new()).await;

        let body = UpdateRequest::tls_deserialize_exact(&request[..])
            .unwrap()
            .encode(WireProfile::Extensions190, &AppDataDictionary::default())
            .unwrap();
        let answer = extended.update(&room, &from, &body).await.unwrap();
        let (response, reason) = reason_of(&answer);
        assert_eq!(response.result, UpdateResult::NotAllowed, "{name}");
        assert_eq!(reason, Some(format!("{REASON}{code}")), "{name}");

        // Byte-exact protocol-07: the same response with no field added.
        let answer07 = draft07.update(&room, &from, &request).await.unwrap();
        assert_eq!(
            answer07,
            response.tls_serialize_detached().unwrap(),
            "{name}"
        );
        close_hub(store, extended).await;
        close_hub(store07, draft07).await;
    }
}

/// Success, and a retry answered from the log, carry no reason.
#[tokio::test]
async fn only_a_refusal_carries_a_reason() {
    let dir = tempfile::tempdir().unwrap();
    let profiles = BTreeMap::from([(a_example(), WireProfile::Extensions190)]);
    let (store, hub) = hub(&dir.path().join("mimid.sqlite"), profiles).await;
    let room = vectors()["setup"]["room"].as_str().unwrap().to_owned();
    let body = UpdateRequest::tls_deserialize_exact(&jt_mls_02()[..])
        .unwrap()
        .encode(WireProfile::Extensions190, &AppDataDictionary::default())
        .unwrap();
    let (accepted, reason) = reason_of(&hub.update(&room, &a_example(), &body).await.unwrap());
    assert!(matches!(accepted.result, UpdateResult::Success { .. }));
    assert_eq!(reason, None);
    let (retried, reason) = reason_of(&hub.update(&room, &a_example(), &body).await.unwrap());
    assert_eq!(retried, accepted);
    assert_eq!(reason, None);
    close_hub(store, hub).await;
}

/// PeerClient decodes a peer hub's reason and logs it as received, any
/// URI; a malformed entry is logged as such, and the response stands.
#[tokio::test]
async fn the_peer_client_logs_a_peers_refusal_reason() {
    let logs = capture_logs();
    let b = b_example();
    let response = UpdateRoomResponse {
        error_description: Utf8String::new("no").unwrap(),
        result: UpdateResult::NotAllowed,
    };
    // Another implementation's own URI: logged as is.
    let theirs = "https://haven.example/reasons/roles-with-participants";
    let good = mimi_protocol::RefusalReason::new(theirs)
        .unwrap()
        .to_dictionary()
        .unwrap();
    // An entry whose data is not an IdentifierUri: its length runs past
    // the end.
    let bad = AppDataDictionary::new(&[(mimi_protocol::REFUSAL_REASON, &[0x09, b'x'])]).unwrap();
    for (dictionary, room) in [
        (good, "mimi://b.example/r/good"),
        (bad, "mimi://b.example/r/bad"),
    ] {
        let answer = response
            .encode(WireProfile::Extensions190, &dictionary)
            .unwrap();
        let (base, _) = start(answer).await;
        let client = PeerClient::new(
            &a_example(),
            BTreeMap::from([(b.clone(), BaseUrl::try_from(base).unwrap())]),
        )
        .unwrap()
        .with_wire_profiles(BTreeMap::from([(b.clone(), WireProfile::Extensions190)]));
        let got = client.update(&b, room, jt_mls_02()).await.unwrap();
        assert_eq!(got, response.tls_serialize_detached().unwrap());
    }
    let text = logs.contents();
    assert!(
        text.lines()
            .any(|line| line.contains("peer hub gave a refusal reason")
                && line.contains(theirs)
                && line.contains("mimi://b.example/r/good")),
        "no reason logged:\n{text}"
    );
    assert!(
        text.lines()
            .any(|line| line.contains("malformed refusal reason")
                && line.contains("mimi://b.example/r/bad")),
        "no malformed reason logged:\n{text}"
    );
}
