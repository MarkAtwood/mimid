//! The local control listener's routes (crate::local; beads mimid-1wgh.47
//! and mimid-1wgh.12.4). Groups come from the common `build_group` helper,
//! which builds them with mimi-mls Members; each refusal is one rule of
//! `Hub::create_room`, already covered in hub_foundation.rs, seen here
//! through its HTTP mapping.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use mimid_server::hub::{Hub, HubError};
use mimid_server::local::router;
use tower::ServiceExt;

async fn call(app: &Router, request: Request<Body>) -> (StatusCode, Vec<u8>) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, body.to_vec())
}

fn create(room_id: &str, group_info: &[u8], tree: &[u8]) -> Request<Body> {
    let body = serde_json::json!({
        "roomId": room_id,
        "creator": std::str::from_utf8(ALICE).unwrap(),
        "groupInfo": URL_SAFE_NO_PAD.encode(group_info),
        "ratchetTree": URL_SAFE_NO_PAD.encode(tree),
    });
    Request::post("/local/v1/rooms")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn fixture() -> (tempfile::TempDir, Arc<Hub>, Router) {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let hub = Arc::new(hub);
    let app = router(Arc::clone(&hub), store, None);
    (dir, hub, app)
}

/// `app` on a loopback listener, as `mimid admin` reaches it.
async fn serve_admin(app: Router) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

#[tokio::test]
async fn hub_sender_names_the_hub_key_and_domain() {
    let (_dir, hub, app) = fixture().await;
    let (status, body) = call(
        &app,
        Request::get("/local/v1/hub-sender")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(value["signatureKey"].as_str().unwrap())
            .unwrap(),
        hub.signature_public_key()
    );
    assert_eq!(value["identity"], "mimi://a.example");
}

#[tokio::test]
async fn a_valid_group_is_hosted_and_a_second_create_conflicts() {
    let (_dir, hub, app) = fixture().await;
    let group = build_group(&GroupSpec::valid_for(&hub), b"group-one");
    let (status, body) = call(
        &app,
        create(ROOM_ID, &group.group_info, &group.ratchet_tree),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["roomId"], ROOM_ID);
    hub.public_state(ROOM_ID)
        .await
        .expect("the hub hosts the room");

    let (status, body) = call(
        &app,
        create(ROOM_ID, &group.group_info, &group.ratchet_tree),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem_kind(&body), "room-exists");
}

#[tokio::test]
async fn a_group_the_hub_refuses_is_422() {
    let (_dir, hub, app) = fixture().await;
    let mut spec = GroupSpec::valid_for(&hub);
    spec.franking_agent = None;
    let group = build_group(&spec, b"group-one");
    let (status, body) = call(
        &app,
        create(ROOM_ID, &group.group_info, &group.ratchet_tree),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(problem_kind(&body), "group-refused");
    assert!(hub.public_state(ROOM_ID).await.is_err(), "nothing hosted");
}

/// Bead mimid-hehk.105: a parent-dependent room whose parent this hub
/// does not host, a room whose external receivers are not the hub, and a
/// room that requires the semiprivate format with no external receiver
/// are all refusals of what the creator sent: `422 group-refused`, not a
/// `500` and an ERROR event.
#[tokio::test]
async fn a_bad_parent_or_external_receiver_is_422() {
    let logs = capture_logs();
    let (_dir, hub, app) = fixture().await;
    let cases = [
        (
            "a parent room not hosted here",
            GroupSpec {
                base_room_policy: Some(child_room_policy("mimi://a.example/r/elsewhere")),
                ..GroupSpec::valid_for(&hub)
            },
        ),
        (
            "an external_receivers component that is not the hub",
            GroupSpec {
                external_receivers: Some(vec![0x00]),
                ..GroupSpec::valid_for(&hub)
            },
        ),
        (
            "the semiprivate format required with no external receiver",
            GroupSpec {
                required_wire_formats: vec![mimi_mls::wire::SEMIPRIVATE_WIRE_FORMAT],
                ..GroupSpec::valid_for(&hub)
            },
        ),
    ];
    for (why, spec) in cases {
        let group = build_group(&spec, b"group-one");
        let (status, body) = call(
            &app,
            create(ROOM_ID, &group.group_info, &group.ratchet_tree),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{why}: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(problem_kind(&body), "group-refused", "{why}");
        assert!(
            hub.public_state(ROOM_ID).await.is_err(),
            "{why}: not hosted"
        );
    }
    let text = logs.contents();
    let errors: Vec<_> = text
        .lines()
        .filter(|line| line.contains(" ERROR ") && line.contains("local room creation"))
        .collect();
    assert!(
        errors.is_empty(),
        "a client's refusal is not an operator error: {errors:#?}"
    );
}

/// Bead mimid-hehk.105: a `required_wire_formats` extension
/// (mls-extensions-11 §7.1.3) that does not decode is the creator's
/// mistake, refused `422 group-refused`, not `500`. mimi-mls will not
/// build such a group, so plain OpenMLS does: one leaf, signed, whose
/// GroupContext carries the extension as a vector that claims one octet
/// and has none.
#[tokio::test]
async fn an_undecodable_required_wire_formats_is_422() {
    use mimi_mls::tls_codec::Serialize;
    use openmls::prelude::{
        BasicCredential, Capabilities, Ciphersuite, CredentialType, CredentialWithKey, Extension,
        ExtensionType, Extensions, MlsGroup, OpenMlsProvider, UnknownExtension,
    };
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_rust_crypto::OpenMlsRustCrypto;

    let logs = capture_logs();
    let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    let extension = mimi_mls::wire::REQUIRED_WIRE_FORMATS_EXTENSION;
    let provider = OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
    let group = MlsGroup::builder()
        .with_group_id(openmls::group::GroupId::from_slice(&[7; 16]))
        .ciphersuite(suite)
        .with_capabilities(
            Capabilities::builder()
                .ciphersuites(vec![suite])
                .credentials(vec![CredentialType::Basic])
                .extensions(vec![ExtensionType::Unknown(extension)])
                .build(),
        )
        .with_group_context_extensions(
            Extensions::single(Extension::Unknown(extension, UnknownExtension(vec![0x01])))
                .unwrap(),
        )
        .build(
            &provider,
            &signer,
            CredentialWithKey {
                credential: BasicCredential::new(ALICE.to_vec()).into(),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .unwrap();
    let group_info = group
        .export_group_info(provider.crypto(), &signer, false)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let tree = group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();

    let (_dir, hub, app) = fixture().await;
    let (status, body) = call(&app, create(ROOM_ID, &group_info, &tree)).await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(problem_kind(&body), "group-refused");
    assert!(hub.public_state(ROOM_ID).await.is_err(), "not hosted");
    let text = logs.contents();
    let errors: Vec<_> = text
        .lines()
        .filter(|line| line.contains(" ERROR ") && line.contains("local room creation"))
        .collect();
    assert!(
        errors.is_empty(),
        "a client's refusal is not an operator error: {errors:#?}"
    );
}

/// Bead mimid-hehk.105: a parent-dependent room whose participants are
/// not a subset of the parent's is refused by room-policy-04 §5 with
/// `422 group-refused`, not `500`.
#[tokio::test]
async fn a_participant_outside_the_parent_is_422() {
    let logs = capture_logs();
    let (_dir, hub, app) = fixture().await;
    let parent_id = "mimi://a.example/r/parent";
    let parent = build_group(&GroupSpec::valid_for(&hub), b"parent-group");
    hub.create_room(parent_id, ALICE, &parent.group_info, &parent.ratchet_tree)
        .await
        .unwrap();

    let mut spec = GroupSpec::valid_for(&hub);
    spec.base_room_policy = Some(child_room_policy(parent_id));
    // The leaves are alice and bob, both listed, but the participant
    // list also names carol, whom the parent does not list.
    spec.participant_list = Some(participant_list(&[ALICE, BOB, b"mimi://a.example/u/carol"]));
    let child = build_group(&spec, b"child-group");
    let (status, body) = call(
        &app,
        create(
            "mimi://a.example/r/child",
            &child.group_info,
            &child.ratchet_tree,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(problem_kind(&body), "group-refused");
    assert!(
        hub.public_state("mimi://a.example/r/child").await.is_err(),
        "nothing hosted"
    );
    let text = logs.contents();
    let errors: Vec<_> = text
        .lines()
        .filter(|line| line.contains(" ERROR ") && line.contains("local room creation"))
        .collect();
    assert!(
        errors.is_empty(),
        "a client's refusal is not an operator error: {errors:#?}"
    );
}

#[tokio::test]
async fn a_malformed_policy_list_is_422() {
    // Bead mimid-hehk.51: roles_list or preauth_list that does not decode
    // is refused by Hub::create_room like any other group it will not
    // host, not accepted and then found unusable by every request.
    for (roles_list, preauth_list) in [(Some(vec![0x01]), None), (None, Some(vec![0x01]))] {
        let (_dir, hub, app) = fixture().await;
        let mut spec = GroupSpec::valid_for(&hub);
        spec.roles_list = roles_list;
        spec.preauth_list = preauth_list;
        let group = build_group(&spec, b"group-one");
        let (status, body) = call(
            &app,
            create(ROOM_ID, &group.group_info, &group.ratchet_tree),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(problem_kind(&body), "group-refused");
        assert!(hub.public_state(ROOM_ID).await.is_err(), "nothing hosted");
    }
}

#[tokio::test]
async fn a_room_under_another_domain_or_bad_base64_is_400() {
    let (_dir, hub, app) = fixture().await;
    let group = build_group(&GroupSpec::valid_for(&hub), b"group-one");
    let (status, body) = call(
        &app,
        create(
            "mimi://b.example/r/one",
            &group.group_info,
            &group.ratchet_tree,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(problem_kind(&body), "invalid-room-id");

    let body = serde_json::json!({
        "roomId": ROOM_ID,
        "creator": "mimi://a.example/u/alice",
        "groupInfo": "not base64url!",
        "ratchetTree": "",
    });
    let (status, body) = call(
        &app,
        Request::post("/local/v1/rooms")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(problem_kind(&body), "undecodable-request");
}

/// Decision 2 of bead mimid-1wgh.47: with `local_token` set, a call needs
/// `Authorization: Bearer <token>`; without one, or with another, it is a
/// 401 problem.
#[tokio::test]
async fn a_configured_local_token_is_required() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = common::open_hub(&dir.path().join("mimid.sqlite")).await;
    let token = "x".repeat(mimid_server::local::MIN_LOCAL_TOKEN_LEN);
    let app = router(
        Arc::new(hub),
        store,
        Some(mimid_server::local::LocalToken::try_from(token.clone()).unwrap()),
    );
    let call = |authorization: Option<String>| {
        let app = app.clone();
        async move {
            let mut request = axum::http::Request::get("/local/v1/hub-sender");
            if let Some(value) = authorization {
                request = request.header(axum::http::header::AUTHORIZATION, value);
            }
            tower::ServiceExt::oneshot(app, request.body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap()
                .status()
        }
    };
    use axum::http::StatusCode;
    assert_eq!(call(None).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        call(Some(format!("Bearer {token}y"))).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(call(Some(token.clone())).await, StatusCode::UNAUTHORIZED);
    assert_eq!(call(Some(format!("Bearer {token}"))).await, StatusCode::OK);
}

/// Bead mimid-1wgh.47.2: the room list and one room's summary, read from
/// the hub's view of the group; a room not hosted here is 404.
#[tokio::test]
async fn hosted_rooms_are_listed_and_read() {
    let (_dir, hub, app) = fixture().await;
    let get = |path: String| Request::get(path).body(Body::empty()).unwrap();
    let (status, body) = call(&app, get("/local/v1/rooms".into())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"rooms": []})
    );

    let group = build_group(&GroupSpec::valid_for(&hub), b"group-one");
    assert_eq!(
        call(
            &app,
            create(ROOM_ID, &group.group_info, &group.ratchet_tree)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (status, body) = call(&app, get("/local/v1/rooms".into())).await;
    assert_eq!(status, StatusCode::OK);
    let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let room = &list["rooms"][0];
    assert_eq!(room["roomId"], ROOM_ID);
    assert_eq!(room["groupId"], URL_SAFE_NO_PAD.encode(b"group-one"));
    assert_eq!(room["epoch"], 1);
    let alice = std::str::from_utf8(ALICE).unwrap();
    assert!(
        room["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|member| member["identity"] == alice),
        "{room}"
    );
    assert!(
        room["participants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["user"] == alice),
        "{room}"
    );

    let encoded = ROOM_ID.replace(':', "%3A").replace('/', "%2F");
    let (status, body) = call(&app, get(format!("/local/v1/rooms/{encoded}"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        *room
    );
    let (status, body) = call(
        &app,
        get("/local/v1/rooms/mimi%3A%2F%2Fa.example%2Fr%2Fnone".into()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(problem_kind(&body), "no-such-room");
}

const CLOSED_ROOM: &str = "mimi://a.example/r/closed";
const CLOSED_ROOM_ENCODED: &str = "mimi%3A%2F%2Fa.example%2Fr%2Fclosed";

/// Stores one readable closed room and one whose `created_at` is negative,
/// which the store cannot decode as a `RoomSnapshot`, so reading either
/// fails (bead mimid-hehk.112). The SQL route is the operator's own, and
/// the hub rebuilds its hosted rooms without reading closed ones, so this
/// leaves the hub serving while every `Store::closed_rooms` fails.
async fn store_unreadable_closed_room(app: &Router) {
    let statement = "INSERT INTO room \
                     (room_id, group_id, epoch, group_info, ratchet_tree, created_at, closed_at) \
                     VALUES ('mimi://a.example/r/closed', X'02', 0, X'00', X'', 1, 1), \
                            ('mimi://a.example/r/unreadable', X'01', 0, X'00', X'', -1, 1)";
    let (status, body) = call(
        app,
        Request::post("/local/v1/danger/sql")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "statement": statement }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the closed rows are stored: {}",
        String::from_utf8_lossy(&body)
    );
}

/// A closed room the store cannot read is a store failure, not a shorter
/// room list (bead mimid-hehk.112).
#[tokio::test]
async fn an_unreadable_closed_room_makes_the_room_list_fail() {
    let (_dir, _hub, app) = fixture().await;
    store_unreadable_closed_room(&app).await;
    let (status, body) = call(
        &app,
        Request::get("/local/v1/rooms").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "a failed closed-room read is not a 200 without those rooms: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(problem_kind(&body), "internal-error");
}

/// Asking for a closed room whose read fails with an unreadable row is a
/// store failure, not a 404 saying it is not hosted (bead mimid-hehk.112).
#[tokio::test]
async fn a_closed_room_behind_an_unreadable_row_is_not_reported_absent() {
    let (_dir, _hub, app) = fixture().await;
    store_unreadable_closed_room(&app).await;
    let (status, body) = call(
        &app,
        Request::get(format!("/local/v1/rooms/{CLOSED_ROOM_ENCODED}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "a failed closed-room read is not a 404 for {CLOSED_ROOM}: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(problem_kind(&body), "internal-error");
    assert!(
        !String::from_utf8_lossy(&body).contains("no-such-room"),
        "the answer does not claim the room is absent: {}",
        String::from_utf8_lossy(&body)
    );
}

/// Bead mimid-1wgh.47.3: a local user's JMAP account is created, listed,
/// and given a bearer token that the store then accepts; a foreign or
/// repeated user and a token for a user without an account are refused.
#[tokio::test]
async fn accounts_and_tokens_are_issued_for_local_users() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let app = router(Arc::new(hub), store.clone(), None);
    let alice = std::str::from_utf8(ALICE).unwrap();
    let json = |method: &str, path: &str, body: Option<serde_json::Value>| {
        let mut request = Request::builder().method(method).uri(path);
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        request
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap()
    };
    let (status, body) = call(
        &app,
        json(
            "POST",
            "/local/v1/users",
            Some(serde_json::json!({"user": alice})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(created["user"], alice);
    let account_id = created["accountId"].as_str().unwrap().to_owned();

    let (status, body) = call(
        &app,
        json(
            "POST",
            "/local/v1/users",
            Some(serde_json::json!({"user": alice})),
        ),
    )
    .await;
    assert_eq!(
        (status, problem_kind(&body)),
        (StatusCode::CONFLICT, "account-exists".to_owned())
    );
    let (status, body) = call(
        &app,
        json(
            "POST",
            "/local/v1/users",
            Some(serde_json::json!({"user": "mimi://b.example/u/bob"})),
        ),
    )
    .await;
    assert_eq!(
        (status, problem_kind(&body)),
        (StatusCode::BAD_REQUEST, "not-local-user".to_owned())
    );

    let (status, body) = call(&app, json("GET", "/local/v1/users", None)).await;
    assert_eq!(status, StatusCode::OK);
    let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(list["users"][0]["user"], alice);
    assert_eq!(list["users"][0]["accountId"], account_id);
    assert_eq!(list["users"].as_array().unwrap().len(), 1);

    let encoded = alice.replace(':', "%3A").replace('/', "%2F");
    let (status, body) = call(
        &app,
        json("POST", &format!("/local/v1/users/{encoded}/tokens"), None),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let token: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let token = mimid_server::store::BearerToken::parse(token["token"].as_str().unwrap()).unwrap();
    assert_eq!(
        store
            .account_for_token(&token)
            .await
            .unwrap()
            .map(|owner| owner.account_id),
        Some(account_id)
    );

    let (status, body) = call(
        &app,
        json(
            "POST",
            "/local/v1/users/mimi%3A%2F%2Fa.example%2Fu%2Fnobody/tokens",
            None,
        ),
    )
    .await;
    assert_eq!(
        (status, problem_kind(&body)),
        (StatusCode::NOT_FOUND, "no-such-user".to_owned())
    );
}

/// A local account's consent policy defaults to explicit, is readable
/// and settable through the operator route, appears in the user list,
/// and a successful change is logged (decision mimid-1wgh.369; bead
/// mimid-ln78.1).
#[tokio::test]
async fn a_local_users_consent_policy_is_read_and_set() {
    let logs = capture_logs();
    let (_dir, _hub, app) = fixture().await;
    let alice = std::str::from_utf8(ALICE).unwrap();
    let encoded = alice.replace(':', "%3A").replace('/', "%2F");
    let policy = format!("/local/v1/users/{encoded}/consent-policy");
    let json = |method: &str, path: &str, body: Option<serde_json::Value>| {
        let mut request = Request::builder().method(method).uri(path);
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        request
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap()
    };
    let (status, _) = call(
        &app,
        json(
            "POST",
            "/local/v1/users",
            Some(serde_json::json!({"user": alice})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // A new account is explicit.
    let (status, body) = call(&app, json("GET", &policy, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"user": alice, "consentMode": "explicit"})
    );
    // Set, and read back through both the policy route and the list.
    let (status, body) = call(
        &app,
        json(
            "POST",
            &policy,
            Some(serde_json::json!({"consentMode": "implicit"})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"user": alice, "consentMode": "implicit"})
    );
    let (_, body) = call(&app, json("GET", &policy, None)).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["consentMode"],
        "implicit"
    );
    let (_, body) = call(&app, json("GET", "/local/v1/users", None)).await;
    let users: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(users["users"][0]["consentMode"], "implicit");

    // An unknown mode is a bad request and changes nothing.
    let (status, body) = call(
        &app,
        json(
            "POST",
            &policy,
            Some(serde_json::json!({"consentMode": "allow"})),
        ),
    )
    .await;
    assert_eq!(
        (status, problem_kind(&body)),
        (StatusCode::BAD_REQUEST, "invalid-consent-mode".to_owned())
    );
    let (_, body) = call(&app, json("GET", &policy, None)).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["consentMode"],
        "implicit"
    );

    // Missing accounts are 404 on both methods.
    let missing = "/local/v1/users/mimi%3A%2F%2Fa.example%2Fu%2Fnobody/consent-policy";
    assert_eq!(
        call(&app, json("GET", missing, None)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &app,
            json(
                "POST",
                missing,
                Some(serde_json::json!({"consentMode": "explicit"}))
            )
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );

    // The successful change is one event with user and mode.
    let text = logs.contents();
    assert!(
        text.contains("a user's consent policy changed through the local control listener"),
        "{text}"
    );
    assert!(
        text.contains("mode=implicit") || text.contains("mode=\"implicit\""),
        "{text}"
    );
    assert!(
        text.contains("user=mimi://a.example/u/alice")
            || text.contains("user=\"mimi://a.example/u/alice\""),
        "{text}"
    );
}

/// An account's bearer token (the credential an agent uses) is not the
/// local operator credential: it cannot name another user on the
/// operator route (bead mimid-ln78.1).
#[tokio::test]
async fn an_agent_credential_cannot_read_or_set_another_users_consent_policy() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let local_secret = "x".repeat(mimid_server::local::MIN_LOCAL_TOKEN_LEN);
    let app = router(
        Arc::new(hub),
        store.clone(),
        Some(mimid_server::local::LocalToken::try_from(local_secret.clone()).unwrap()),
    );
    let provider = common::domain();
    let alice = std::str::from_utf8(ALICE).unwrap();
    let bob = "mimi://a.example/u/bob";
    let bob_id = store.create_account(&provider, bob, 1).await.unwrap();
    let agent_token = store.issue_token(&bob_id, 2).await.unwrap();
    let encoded = alice.replace(':', "%3A").replace('/', "%2F");
    let policy = format!("/local/v1/users/{encoded}/consent-policy");
    let call_with = |method: &str, token: &str, body: Option<serde_json::Value>| {
        let mut request = Request::builder()
            .method(method)
            .uri(&policy)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        request
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap()
    };
    let token = agent_token.expose_secret();
    for (method, body) in [
        ("GET", None),
        ("POST", Some(serde_json::json!({"consentMode": "implicit"}))),
    ] {
        let (status, _) = call(&app, call_with(method, &token, body)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method}");
    }
    // The local operator credential does reach the route.
    let (status, _) = call(&app, call_with("GET", &local_secret, None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "the route itself runs");
}

/// Bead mimid-v9co: a token is issued with a name, listed with its id,
/// name and times (never the token), and revoked by id; a repeated
/// revocation says so, an unknown id is 404, and a bad name or body is
/// 400.
#[tokio::test]
async fn tokens_are_named_listed_and_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let app = router(Arc::new(hub), store.clone(), None);
    let alice = std::str::from_utf8(ALICE).unwrap();
    store
        .create_account(&common::domain(), alice, 1)
        .await
        .unwrap();
    let tokens = format!(
        "/local/v1/users/{}/tokens",
        alice.replace(':', "%3A").replace('/', "%2F")
    );
    let post = |path: &str, body: Option<serde_json::Value>| {
        let mut request = Request::post(path);
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        request
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap()
    };
    let get = |path: &str| Request::get(path).body(Body::empty()).unwrap();

    let (status, body) = call(
        &app,
        post(&tokens, Some(serde_json::json!({"name": "Pidgin"}))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let named: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(named["name"], "Pidgin");
    let named_id = named["id"].as_str().unwrap().to_owned();
    let named_token = named["token"].as_str().unwrap().to_owned();
    let (status, _) = call(&app, post(&tokens, Some(serde_json::Value::Null))).await;
    assert_eq!(status, StatusCode::CREATED, "null is no body");
    let (status, body) = call(&app, post(&tokens, None)).await;
    assert_eq!(status, StatusCode::CREATED);
    let plain: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(plain["name"], serde_json::Value::Null);
    let plain_id = plain["id"].as_str().unwrap().to_owned();

    for (body, kind) in [
        (serde_json::json!({"name": ""}), "bad-token-name"),
        (serde_json::json!({"name": "a\u{7}b"}), "bad-token-name"),
        (serde_json::json!({"label": "x"}), "undecodable-request"),
        (serde_json::json!({"name": 7}), "undecodable-request"),
    ] {
        let (status, answer) = call(&app, post(&tokens, Some(body.clone()))).await;
        assert_eq!(
            (status, problem_kind(&answer)),
            (StatusCode::BAD_REQUEST, kind.to_owned()),
            "{body}"
        );
    }

    let (status, body) = call(&app, get(&tokens)).await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(body.clone()).unwrap();
    assert!(!text.contains(&named_token), "the list never shows a token");
    let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        list,
        serde_json::json!({"tokens": [
            {"id": named_id, "name": "Pidgin", "createdAt": list["tokens"][0]["createdAt"],
             "lastUsedAt": null, "revokedAt": null},
            {"id": list["tokens"][1]["id"], "name": null, "createdAt": list["tokens"][1]["createdAt"],
             "lastUsedAt": null, "revokedAt": null},
            {"id": plain_id, "name": null, "createdAt": list["tokens"][2]["createdAt"],
             "lastUsedAt": null, "revokedAt": null},
        ]})
    );
    assert!(list["tokens"][0]["createdAt"].as_u64().unwrap() > 0);

    let revoke = format!("/local/v1/tokens/{named_id}/revoke");
    let (status, body) = call(&app, post(&revoke, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"id": named_id, "result": "revoked"})
    );
    let (status, body) = call(&app, post(&revoke, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["result"],
        "already-revoked"
    );
    let token = mimid_server::store::BearerToken::parse(&named_token).unwrap();
    assert_eq!(store.account_for_token(&token).await.unwrap(), None);
    let (status, body) = call(&app, get(&tokens)).await;
    assert_eq!(status, StatusCode::OK);
    let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(list["tokens"][0]["revokedAt"].as_u64().is_some());
    assert_eq!(list["tokens"][2]["revokedAt"], serde_json::Value::Null);

    let (status, body) = call(&app, post("/local/v1/tokens/nosuchid/revoke", None)).await;
    assert_eq!(
        (status, problem_kind(&body)),
        (StatusCode::NOT_FOUND, "no-such-token".to_owned())
    );
    let (status, body) = call(
        &app,
        get("/local/v1/users/mimi%3A%2F%2Fa.example%2Fu%2Fnobody/tokens"),
    )
    .await;
    assert_eq!(
        (status, problem_kind(&body)),
        (StatusCode::NOT_FOUND, "no-such-user".to_owned())
    );
}

/// Bead mimid-1wgh.47.4: held consent requests and updates are listed,
/// requests first, `room` null for any room.
#[tokio::test]
async fn held_consent_is_listed() {
    use mimid_server::store::{ConsentDecision, ConsentKey, ReceivedConsent};
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let app = router(Arc::new(hub), store.clone(), None);
    let received = |at| ReceivedConsent {
        entry: vec![1, 2, 3],
        from_domain: "b.example".to_owned(),
        received_at: at,
    };
    store
        .put_consent_request(
            &ConsentKey {
                requester_uri: "mimi://b.example/u/bob",
                target_uri: "mimi://a.example/u/alice",
                room_id: None,
            },
            &received(10),
            1,
        )
        .await
        .unwrap();
    store
        .put_consent_update(
            &ConsentKey {
                requester_uri: "mimi://b.example/u/bob",
                target_uri: "mimi://a.example/u/alice",
                room_id: Some("mimi://b.example/r/den"),
            },
            ConsentDecision::Grant,
            &received(20),
        )
        .await
        .unwrap();
    let (status, body) = call(
        &app,
        Request::get("/local/v1/consent")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"consent": [
            {"requester": "mimi://b.example/u/bob", "target": "mimi://a.example/u/alice",
             "room": null, "decision": null, "from": "b.example", "receivedAt": 10},
            {"requester": "mimi://b.example/u/bob", "target": "mimi://a.example/u/alice",
             "room": "mimi://b.example/r/den", "decision": "grant", "from": "b.example", "receivedAt": 20},
        ]})
    );
}

/// Bead mimid-1wgh.47.6: `mimid admin` drives a real listener: it creates a
/// user and issues a token, presents the configured token, and reports a
/// refusal with its status and problem type.
#[tokio::test]
async fn the_admin_cli_drives_a_running_listener() {
    use mimid_server::admin::{AdminError, run};
    use mimid_server::local::LocalToken;
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let token = LocalToken::try_from("k".repeat(mimid_server::local::MIN_LOCAL_TOKEN_LEN)).unwrap();
    let app = router(Arc::new(hub), store, Some(token.clone()));
    let addr = serve_admin(app).await;
    let args = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let alice = std::str::from_utf8(ALICE).unwrap();

    let created = run(Some(addr), Some(&token), &args(&["add-user", alice]))
        .await
        .unwrap();
    assert!(created.contains("accountId"), "{created}");
    let issued = run(Some(addr), Some(&token), &args(&["token", alice]))
        .await
        .unwrap();
    assert!(issued.contains("\"token\""), "{issued}");
    let users = run(Some(addr), Some(&token), &args(&["users"]))
        .await
        .unwrap();
    assert!(users.contains(alice), "{users}");
    let named = run(
        Some(addr),
        Some(&token),
        &args(&["token", alice, "Pidgin at home"]),
    )
    .await
    .unwrap();
    let named: serde_json::Value = serde_json::from_str(&named).unwrap();
    assert_eq!(named["name"], "Pidgin at home");
    let id = named["id"].as_str().unwrap();
    let listed = run(Some(addr), Some(&token), &args(&["tokens", alice]))
        .await
        .unwrap();
    let listed: serde_json::Value = serde_json::from_str(&listed).unwrap();
    assert_eq!(listed["tokens"].as_array().unwrap().len(), 2);
    assert_eq!(listed["tokens"][1]["id"], id);
    let revoked = run(Some(addr), Some(&token), &args(&["revoke-token", id]))
        .await
        .unwrap();
    assert!(revoked.contains("\"revoked\""), "{revoked}");
    match run(
        Some(addr),
        Some(&token),
        &args(&["revoke-token", "nosuchid"]),
    )
    .await
    {
        Err(AdminError::Refused { status: 404, body }) => assert!(body.contains("no-such-token")),
        other => panic!("{other:?}"),
    }

    match run(Some(addr), None, &args(&["users"])).await {
        Err(AdminError::Refused { status: 401, body }) => assert!(body.contains("unauthorized")),
        other => panic!("{other:?}"),
    }
    match run(Some(addr), Some(&token), &args(&["add-user", alice])).await {
        Err(AdminError::Refused { status: 409, .. }) => {}
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        run(None, None, &args(&["users"])).await,
        Err(AdminError::NoListener)
    ));
}

/// `dump <table> --to <file>` creates its file readable by its owner
/// alone: the table may be key material, and `mode` applies only to a
/// file the call itself creates (bead mimid-hehk.61).
#[cfg(unix)]
#[tokio::test]
async fn a_new_dump_file_is_created_0600() {
    use std::os::unix::fs::PermissionsExt;

    use mimid_server::admin::run;

    let (dir, _hub, app) = fixture().await;
    let addr = serve_admin(app).await;
    let to = dir.path().join("hub_secret.json");
    let to_arg = to.display().to_string();
    let args = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

    let written = run(
        Some(addr),
        None,
        &args(&["dump", "hub_secret", "--to", &to_arg]),
    )
    .await
    .unwrap();
    assert_eq!(written, format!("written to {}", to.display()));
    let mode = std::fs::metadata(&to).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "a new file is its owner's alone");
    let answer: serde_json::Value = serde_json::from_slice(&std::fs::read(&to).unwrap()).unwrap();
    assert_eq!(answer["table"], "hub_secret", "{answer:#?}");
}

/// An existing `--to` path is refused, not truncated: `mode` would not
/// apply to it, so key material would keep whatever wider mode the file
/// already had (bead mimid-hehk.61).
#[cfg(unix)]
#[tokio::test]
async fn an_existing_dump_file_is_refused_and_left_as_it_was() {
    use std::os::unix::fs::PermissionsExt;

    use mimid_server::admin::{AdminError, run};

    let (dir, _hub, app) = fixture().await;
    let addr = serve_admin(app).await;
    let to = dir.path().join("hub_secret.json");
    std::fs::write(&to, b"an earlier dump\n").unwrap();
    std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o644)).unwrap();
    let to_arg = to.display().to_string();
    let args = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

    let source = match run(
        Some(addr),
        None,
        &args(&["dump", "hub_secret", "--to", &to_arg]),
    )
    .await
    {
        Err(AdminError::File { path, source }) => {
            assert_eq!(path, to);
            source
        }
        other => panic!("an existing dump file is refused: {other:?}"),
    };
    assert_eq!(source.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(
        std::fs::read(&to).unwrap(),
        b"an earlier dump\n",
        "not truncated"
    );
    let mode = std::fs::metadata(&to).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644, "and its mode is not changed");
}

/// A symlink at the `--to` path is refused with the path itself, and
/// the file it points at is not emptied (bead mimid-hehk.61).
#[cfg(unix)]
#[tokio::test]
async fn a_symlinked_dump_file_is_refused_and_its_target_left_alone() {
    use std::os::unix::fs::symlink;

    use mimid_server::admin::{AdminError, run};

    let (dir, _hub, app) = fixture().await;
    let addr = serve_admin(app).await;
    let target = dir.path().join("target.json");
    std::fs::write(&target, b"keep me\n").unwrap();
    let to = dir.path().join("hub_secret.json");
    symlink(&target, &to).unwrap();
    let to_arg = to.display().to_string();
    let args = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

    let source = match run(
        Some(addr),
        None,
        &args(&["dump", "hub_secret", "--to", &to_arg]),
    )
    .await
    {
        Err(AdminError::File { path, source }) => {
            assert_eq!(path, to);
            source
        }
        other => panic!("a symlinked dump file is refused: {other:?}"),
    };
    assert_eq!(source.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"keep me\n",
        "the target is not truncated"
    );
    assert!(
        std::fs::symlink_metadata(&to)
            .unwrap()
            .file_type()
            .is_symlink(),
        "and the link itself is left"
    );
}

/// Every table of the provider's database, and the rule that keeps key
/// material out of a terminal (bead mimid-1wgh.172.3).
#[tokio::test]
async fn every_table_is_listed_and_key_material_needs_a_file() {
    let (_dir, _hub, app) = fixture().await;

    let (status, body) = call(
        &app,
        Request::get("/local/v1/dump/tables")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let listed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let tables = listed["tables"].as_array().unwrap();
    let named = |name: &str| {
        tables
            .iter()
            .find(|t| t["table"] == name)
            .unwrap_or_else(|| panic!("{name} in {tables:#?}"))
            .clone()
    };

    // The migrations' tables, whichever module owns them.
    for name in [
        "room",
        "room_event",
        "room_fanout",
        "account",
        "token",
        "consent_record",
        "key_package",
        "provider_signing_key",
        "hub_secret",
        "accepted_request",
    ] {
        let _ = named(name);
    }

    // What is key material and what is not.
    assert_eq!(named("hub_secret")["keyMaterial"], true);
    assert_eq!(named("provider_signing_key")["keyMaterial"], true);
    assert_eq!(
        named("token")["keyMaterial"],
        true,
        "the SHA-256 of a token is the verifier a request is checked against"
    );
    assert_eq!(named("room")["keyMaterial"], false);
    assert_eq!(named("room_event")["keyMaterial"], false);

    // A table that is not key material is served as it is.
    let (status, body) = call(
        &app,
        Request::get("/local/v1/dump/tables/room")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(answer["table"], "room");
    assert!(answer["rows"].is_array(), "{answer:#?}");

    // One that is, is not: a terminal keeps it in scrollback.
    let (status, body) = call(
        &app,
        Request::get("/local/v1/dump/tables/hub_secret")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let refused: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        refused["type"].as_str().unwrap().ends_with("key-material"),
        "{refused:#?}"
    );
    assert!(
        refused["detail"].as_str().unwrap().contains("--to"),
        "it says what to do: {refused:#?}"
    );

    // And is, to a caller that says it is writing a file.
    let (status, body) = call(
        &app,
        Request::get("/local/v1/dump/tables/hub_secret?file=true")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(answer["table"], "hub_secret");

    // A table that does not exist is a 404 and not an empty answer.
    let (status, _) = call(
        &app,
        Request::get("/local/v1/dump/tables/sqlite_no_such_table")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A row's columns come back by name, and a blob column is tagged so a
/// reader can tell it from text (bead mimid-1wgh.172.3).
#[tokio::test]
async fn a_rows_columns_come_back_by_name_with_blobs_tagged() {
    let (_dir, _hub, app) = fixture().await;

    // The hub minted its own secret when it opened, which is a blob
    // column and the one table that certainly has a row.
    let (status, body) = call(
        &app,
        Request::get("/local/v1/dump/tables/hub_secret?file=true")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let rows = answer["rows"].as_array().unwrap();
    assert!(!rows.is_empty(), "the hub's own secret: {answer:#?}");
    let blobs: Vec<&serde_json::Value> = rows[0]
        .as_object()
        .unwrap()
        .values()
        .filter(|value| value.get("blob").is_some())
        .collect();
    assert!(!blobs.is_empty(), "a blob column is tagged: {:#?}", rows[0]);
    let hex = blobs[0]["blob"].as_str().unwrap();
    assert!(
        hex.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "lowercase hex: {hex}"
    );
}

/// Reading a table that holds key material is logged, and the answer
/// never is (bead mimid-1wgh.172.3).
///
/// The private provider key's route already works this way; this is the
/// same promise for every table, where the answer is a whole table of
/// rows rather than one key.
#[tokio::test]
async fn serving_key_material_is_logged_and_the_rows_are_not() {
    let logs = capture_logs();
    let (_dir, _hub, app) = fixture().await;

    let (status, body) = call(
        &app,
        Request::get("/local/v1/dump/tables/hub_secret?file=true")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();

    // Logged. The event carries the stable name an operator alerts on
    // (`admin_table_exported`, per mimid-telemetry's one event-identity
    // policy), which the JSON format prints and this text format does
    // not, so what is asserted here is the message and the field.
    let text = logs.contents();
    assert!(
        text.contains("a table holding key material was read"),
        "the export is logged: {text}"
    );
    assert!(
        text.contains("table=\"hub_secret\"") || text.contains("table=hub_secret"),
        "with which table it was: {text}"
    );

    // And every blob the answer carried is absent from the log.
    let rows = answer["rows"].as_array().unwrap();
    let mut checked = 0;
    for row in rows {
        for value in row.as_object().unwrap().values() {
            if let Some(hex) = value.get("blob").and_then(|b| b.as_str()) {
                let bytes: Vec<u8> = (0..hex.len() / 2)
                    .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
                    .collect();
                assert_secret_absent(&text, &bytes, "a dumped blob");
                checked += 1;
            }
        }
    }
    assert!(checked > 0, "and there was something to check: {answer:#?}");
}

/// A statement runs, and the rooms the hub holds in memory follow it
/// (bead mimid-1wgh.172.4).
///
/// This is the whole reason the write goes through the hub: a hub keeps
/// every room it serves in memory, rebuilt once when it opens, so a
/// write straight into the database would leave it serving the view from
/// before until a restart.
#[tokio::test]
async fn a_statement_is_followed_by_the_rooms_the_hub_holds() {
    let (_dir, hub, app) = fixture().await;
    let group = build_group(&GroupSpec::valid_for(&hub), b"group-one");
    assert_eq!(
        call(
            &app,
            create(ROOM_ID, &group.group_info, &group.ratchet_tree)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let get = |path: &str| Request::get(path.to_owned()).body(Body::empty()).unwrap();
    let listed: serde_json::Value =
        serde_json::from_slice(&call(&app, get("/local/v1/rooms")).await.1).unwrap();
    assert_eq!(listed["rooms"].as_array().unwrap().len(), 1);

    // Delete the room's row underneath the hub.
    let sql = |statement: &str| {
        Request::post("/local/v1/danger/sql")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "statement": statement }).to_string(),
            ))
            .unwrap()
    };
    let (status, body) = call(&app, sql("DELETE FROM room")).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(answer["rows"], 1, "{answer:#?}");
    assert_eq!(
        answer["rooms"], 0,
        "and the hub holds none afterwards: {answer:#?}"
    );

    // Which the hub's own answer agrees with, where before this went
    // through the hub it would have kept serving the room.
    let listed: serde_json::Value =
        serde_json::from_slice(&call(&app, get("/local/v1/rooms")).await.1).unwrap();
    assert_eq!(listed["rooms"].as_array().unwrap().len(), 0, "{listed:#?}");
}

/// Bead mimid-hehk.32: a statement that leaves a room unrebuildable has
/// committed, but the hub must not keep serving the rooms from before it.
/// Once the operator restores the row, the room is served again.
#[tokio::test]
async fn a_failed_rebuild_leaves_the_hub_serving_no_rooms() {
    let (_dir, hub, app) = fixture().await;
    let group = build_group(&GroupSpec::valid_for(&hub), b"group-one");
    assert_eq!(
        call(
            &app,
            create(ROOM_ID, &group.group_info, &group.ratchet_tree)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let before = hub.public_state(ROOM_ID).await.unwrap();
    assert_eq!(before.epoch, 1);

    let error = hub
        .admin_statement("UPDATE room SET group_info = X'00'")
        .await
        .unwrap_err();
    assert!(
        matches!(&error, HubError::Rebuild { room_id, .. } if room_id == ROOM_ID),
        "{error:?}"
    );

    assert!(matches!(
        hub.public_state(ROOM_ID).await,
        Err(HubError::NoSuchRoom)
    ));
    assert!(hub.room_summaries(Some(ROOM_ID)).await.unwrap().is_empty());
    let (status, body) = call(
        &app,
        Request::get("/local/v1/rooms").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"rooms": []})
    );

    let group_info: String = group
        .group_info
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let (_, rooms) = hub
        .admin_statement(&format!(
            "UPDATE room SET group_info = X'{group_info}' WHERE room_id = '{ROOM_ID}'"
        ))
        .await
        .unwrap();
    assert_eq!(rooms, 1);
    assert_eq!(hub.public_state(ROOM_ID).await.unwrap(), before);
}

/// What a statement costs another provider is said before it is believed
/// (bead mimid-1wgh.172.4).
#[tokio::test]
async fn a_statement_naming_a_table_others_depend_on_is_warned_about() {
    let (_dir, _hub, app) = fixture().await;
    let sql = |statement: &str| {
        Request::post("/local/v1/danger/sql")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "statement": statement }).to_string(),
            ))
            .unwrap()
    };

    let (status, body) = call(&app, sql("DELETE FROM room_event WHERE seq < 10")).await;
    assert_eq!(status, StatusCode::OK);
    let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let warnings: Vec<&str> = answer["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line.as_str().unwrap())
        .collect();
    assert_eq!(warnings.len(), 1, "{warnings:#?}");
    assert!(
        warnings[0].contains("out of window") && warnings[0].contains("nothing happened"),
        "it says what the follower cannot tell apart: {warnings:#?}"
    );

    // And a table nothing outside this provider depends on is not
    // warned about, so a warning means something.
    let (status, body) = call(&app, sql("DELETE FROM client")).await;
    assert_eq!(status, StatusCode::OK);
    let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(answer["warnings"], serde_json::json!([]), "{answer:#?}");
}

/// The views whose answer is in the join (bead mimid-1wgh.172.3.2).
///
/// Every query here runs against the real schema, which is the point: a
/// view built on a column that is not there compiles, because these are
/// run-time queries, and fails only when something asks for it.
#[tokio::test]
async fn the_views_answer_what_no_single_table_does() {
    let (_dir, hub, app) = fixture().await;
    let get = |path: String| Request::get(path).body(Body::empty()).unwrap();

    // Before any room: the views answer, empty.
    let (status, body) = call(&app, get("/local/v1/views/retention".into())).await;
    assert_eq!(status, StatusCode::OK);
    let retention: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(retention["hubLog"]["events"], 0, "{retention:#?}");
    assert!(
        retention["hubLog"]["oldestAcceptedAt"].is_null(),
        "{retention:#?}"
    );

    let (status, body) = call(&app, get("/local/v1/views/followers".into())).await;
    assert_eq!(status, StatusCode::OK);
    let followers: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        followers["followers"],
        serde_json::json!([]),
        "{followers:#?}"
    );

    // A room that is not hosted here is a 404, not an empty view.
    let (status, _) = call(
        &app,
        get("/local/v1/views/rooms/mimi%3A%2F%2Fa.example%2Fr%2Fnone".into()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // With a room hosted, its view has the room's own counters.
    let group = build_group(&GroupSpec::valid_for(&hub), b"group-one");
    assert_eq!(
        call(
            &app,
            create(ROOM_ID, &group.group_info, &group.ratchet_tree)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let path = format!(
        "/local/v1/views/rooms/{}",
        ROOM_ID
            .bytes()
            .map(
                |b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            )
            .collect::<String>()
    );
    let (status, body) = call(&app, get(path)).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let view: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(view["room"], ROOM_ID, "{view:#?}");
    assert!(
        view["nextFanoutSeq"].as_i64().unwrap() >= 1,
        "the room's own counter: {view:#?}"
    );
    assert!(view["events"].is_array(), "{view:#?}");
    assert!(view["destinations"].is_array(), "{view:#?}");
    assert!(
        view["fanoutSeqKept"].get("first").is_some(),
        "the line a catch-up is refused past: {view:#?}"
    );

    // A room with no destinations yet has no runs to break.
    assert_eq!(
        view["destinations"],
        serde_json::json!([]),
        "nothing has been fanned out: {view:#?}"
    );

    // And the hub log still counts nothing, because hosting a room is
    // not an event in it: a `room` row carries the GroupInfo, and
    // `room_event` holds what the hub has accepted since. The two are
    // worth keeping apart, since the retention view is about the
    // second.
    let (_, body) = call(&app, get("/local/v1/views/retention".into())).await;
    let retention: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(retention["hubLog"]["events"], 0, "{retention:#?}");
}

/// Runs are grouped from `room_fanout`'s own rows, since migration 0022
/// dropped the summary table that used to hold them (bead
/// mimid-1wgh.172.3.2).
#[tokio::test]
async fn a_destinations_runs_are_grouped_from_the_rows_that_are_there() {
    let (_dir, hub, app) = fixture().await;
    let group = build_group(&GroupSpec::valid_for(&hub), b"group-one");
    assert_eq!(
        call(
            &app,
            create(ROOM_ID, &group.group_info, &group.ratchet_tree)
        )
        .await
        .0,
        StatusCode::CREATED
    );

    // Two runs for one domain and one for another, written straight in:
    // what the view does with them is the grouping, and a fanout that
    // reached a provider is exactly a row here.
    let sql = |statement: &str| {
        Request::post("/local/v1/danger/sql")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "statement": statement }).to_string(),
            ))
            .unwrap()
    };
    let rows = [
        ("b.example", 1),
        ("b.example", 2),
        ("b.example", 5),
        ("c.example", 3),
    ]
    .iter()
    .map(|(domain, seq)| format!("('{ROOM_ID}', {seq}, '{domain}', x'00')"))
    .collect::<Vec<String>>()
    .join(", ");
    let (status, body) = call(
        &app,
        sql(&format!(
            "INSERT INTO room_fanout (room_id, fanout_seq, domain, bytes) VALUES {rows}"
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    let path = format!(
        "/local/v1/views/rooms/{}",
        ROOM_ID
            .bytes()
            .map(
                |b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            )
            .collect::<String>()
    );
    let (status, body) = call(&app, Request::get(path).body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let view: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let destinations = view["destinations"].as_array().unwrap();
    assert_eq!(destinations.len(), 2, "{destinations:#?}");

    let b = &destinations[0];
    assert_eq!(b["domain"], "b.example", "{destinations:#?}");
    assert_eq!(b["stored"], 3, "{b:#?}");
    assert_eq!(
        b["runs"],
        serde_json::json!([
            {"firstSeq": 1, "lastSeq": 2},
            {"firstSeq": 5, "lastSeq": 5},
        ]),
        "1 and 2 are one run, 5 is another: {b:#?}"
    );
    assert_eq!(
        b["contiguous"], false,
        "which is a break this provider cannot close, or one retention made: {b:#?}"
    );

    let c = &destinations[1];
    assert_eq!(c["domain"], "c.example", "{destinations:#?}");
    assert_eq!(c["contiguous"], true, "{c:#?}");
    assert_eq!(
        c["runs"],
        serde_json::json!([{"firstSeq": 3, "lastSeq": 3}]),
        "{c:#?}"
    );
}

/// A local user's name, attributes and deletion (bead
/// mimid-1wgh.172.5).
#[tokio::test]
async fn a_local_user_has_a_name_and_attributes_and_can_be_deleted() {
    let (_dir, _hub, app) = fixture().await;
    let alice = std::str::from_utf8(ALICE).unwrap();
    let encoded: String = alice
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();

    // A user that does not exist is a 404 everywhere, not an empty
    // profile.
    let (status, _) = call(
        &app,
        Request::get(format!("/local/v1/users/{encoded}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &app,
        Request::delete(format!("/local/v1/users/{encoded}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Made, with no name: a provider knows a user's URI and nothing
    // else about them until someone says so.
    let (status, _) = call(
        &app,
        Request::post("/local/v1/users")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::json!({ "user": alice }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = call(
        &app,
        Request::get(format!("/local/v1/users/{encoded}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let profile: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(profile["displayName"].is_null(), "{profile:#?}");
    assert_eq!(profile["attributes"], serde_json::json!({}), "{profile:#?}");

    // A name and two attributes.
    let post = |body: serde_json::Value| {
        Request::post(format!("/local/v1/users/{encoded}/profile"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let (status, body) = call(&app, post(serde_json::json!({"name": "Alice Smith"}))).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let profile: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(profile["displayName"], "Alice Smith", "{profile:#?}");

    let (_, body) = call(
        &app,
        post(serde_json::json!({"attribute": ["title", "Chief Yak Shaver"]})),
    )
    .await;
    let profile: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        profile["attributes"]["title"], "Chief Yak Shaver",
        "{profile:#?}"
    );
    assert_eq!(
        profile["displayName"], "Alice Smith",
        "and the name is still there: {profile:#?}"
    );

    // Removing one attribute leaves the other, and clearing the name
    // leaves the attributes.
    let (_, body) = call(
        &app,
        post(serde_json::json!({"attribute": ["title", null]})),
    )
    .await;
    let profile: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(profile["attributes"], serde_json::json!({}), "{profile:#?}");
    // Empty clears it, since a route cannot tell an absent JSON
    // member from a null one.
    let (_, body) = call(&app, post(serde_json::json!({"name": ""}))).await;
    let profile: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(profile["displayName"].is_null(), "{profile:#?}");

    // A token to delete along with the account.
    let (status, _) = call(
        &app,
        Request::post(format!("/local/v1/users/{encoded}/tokens"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "a token for alice");

    // Deleted, and the answer says what it left as well as what went.
    let (status, body) = call(
        &app,
        Request::delete(format!("/local/v1/users/{encoded}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let gone: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(gone["removed"]["tokens"], 1, "{gone:#?}");
    assert_eq!(gone["removed"]["blobs"], 0, "{gone:#?}");
    assert_eq!(gone["removed"]["blobOctets"], 0, "{gone:#?}");
    assert_eq!(gone["removed"]["keyPackageClaims"], 0, "{gone:#?}");
    assert!(gone["left"].get("keyPackageClaims").is_none(), "{gone:#?}");
    assert!(gone["left"].get("hostedRooms").is_some(), "{gone:#?}");

    // And it is gone from the listing as well as from its own route.
    let (status, _) = call(
        &app,
        Request::get(format!("/local/v1/users/{encoded}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, body) = call(
        &app,
        Request::get("/local/v1/users").body(Body::empty()).unwrap(),
    )
    .await;
    let users: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(users["users"], serde_json::json!([]), "{users:#?}");
}

/// A follower's own position, and the gap it knows about (bead
/// mimid-1wgh.172.3.3).
///
/// The sequence a follower compares against does not come from inside a
/// stored event -- `FanoutMessage` carries none -- but from the signed
/// `mimi-fanout-sequence` header beside it, kept per room on
/// `follower_room`. So the view reads `Store::follower_position` and not
/// the events.
#[tokio::test]
async fn the_follower_view_says_where_it_is_and_what_is_missing() {
    use mimid_server::store::{FanoutKind, NewFanout};
    use sha2::{Digest, Sha256};

    let (_dir, _hub, app) = fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let store =
        mimid_server::store::Store::open_without_fsync(&dir.path().join("mimid.sqlite"), &domain())
            .await
            .unwrap();
    let room = "mimi://b.example/r/followed";
    let hub = mimid_server::config::Domain::try_from("b.example".to_owned()).unwrap();
    let fanout = |bytes: &'static [u8]| {
        let hash: [u8; 32] = Sha256::digest(bytes).into();
        let mut sender_msg_id = [0; 16];
        sender_msg_id[..6].copy_from_slice(&1_700_000_000_000_u64.to_be_bytes()[2..]);
        sender_msg_id[6..].copy_from_slice(&hash[..10]);
        NewFanout {
            bytes,
            hash,
            message_hash: Sha256::digest([b"inner ", bytes].concat()).into(),
            sender_msg_id,
            hub_timestamp: 1_700_000_000_000,
            kind: FanoutKind::Application,
            group_id: None,
            welcome_refs: Vec::new(),
        }
    };

    // Sequence 1 arrives, then 4: the follower learns it is missing 2.
    store
        .append_fanout_at(room, &hub, 1_700_000_000_100, &[fanout(b"one")], 1)
        .await
        .unwrap();
    let appended = store
        .append_fanout_at(room, &hub, 1_700_000_000_400, &[fanout(b"four")], 4)
        .await
        .unwrap();
    assert_eq!(
        appended.gap_from,
        Some(2),
        "the delivery itself reveals the gap: {appended:#?}"
    );

    // The view says so, against the same store the routes read.
    let position = store.follower_position(room).await.unwrap().unwrap();
    assert_eq!(position.highest, 4, "{position:#?}");
    assert_eq!(position.gap_from, Some(2), "{position:#?}");
    assert!(!position.unfillable, "{position:#?}");

    let followers = store.followers().await.unwrap();
    assert_eq!(followers.len(), 1, "{followers:#?}");
    let view = &followers[0];
    assert_eq!(view["room"], room, "{view:#?}");
    assert_eq!(view["hub"], "b.example", "{view:#?}");
    assert_eq!(view["highestFanoutSeq"], 4, "{view:#?}");
    assert_eq!(view["gapFrom"], 2, "{view:#?}");
    assert_eq!(view["gapUnfillable"], false, "{view:#?}");

    // And once the hub says the range is older than it holds, the view
    // carries that too: it is the thing the design exists to surface,
    // because retrying cannot help. The range is given up, so the room
    // has no gap left to ask about (bead mimid-hehk.48).
    assert!(store.mark_gap_unfillable(room, 4).await.unwrap());
    let followers = store.followers().await.unwrap();
    assert_eq!(followers[0]["gapUnfillable"], true, "{:#?}", followers[0]);
    assert!(followers[0]["gapFrom"].is_null(), "{:#?}", followers[0]);

    // A room with no numbered fanout reads 0, which is "nothing to
    // compare against" and not "the hub is at zero".
    let other = "mimi://b.example/r/unnumbered";
    store
        .append_fanout(other, &hub, 1_700_000_000_500, &[fanout(b"plain")])
        .await
        .unwrap();
    let followers = store.followers().await.unwrap();
    let unnumbered = followers
        .iter()
        .find(|row| row["room"] == other)
        .unwrap_or_else(|| panic!("{followers:#?}"));
    assert_eq!(unnumbered["highestFanoutSeq"], 0, "{unnumbered:#?}");
    assert!(unnumbered["gapFrom"].is_null(), "{unnumbered:#?}");

    let _ = app;
    store.close().await;
}

/// `GET /local/v1/peers` lists what each peer was seen doing with its
/// franking mode and pin; `POST /local/v1/peers/forget` clears a pin,
/// and the hub's posture forgets it at once (decision mimid-1wgh.371).
#[tokio::test]
async fn peers_are_listed_and_forgotten() {
    let (_dir, hub, app) = fixture().await;
    let peer = mimid_server::config::Domain::try_from("b.example".to_owned()).unwrap();
    hub.posture().pin(&peer).await;
    let (status, body) = call(
        &app,
        Request::get("/local/v1/peers").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["peers"][0]["peer"], "b.example");
    assert_eq!(value["peers"][0]["franking"], "learn");
    assert_eq!(value["peers"][0]["pinned"], true);
    assert_eq!(value["peers"][0]["observations"][0]["kind"], "franks");
    assert_eq!(value["peers"][0]["observations"][0]["class"], "pin");

    let (status, body) = call(
        &app,
        Request::post("/local/v1/peers/forget")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"peer":"B.example","kind":"franks"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["removed"], 1);
    assert!(!hub.posture().is_pinned(&peer));
    let (_, body) = call(
        &app,
        Request::get("/local/v1/peers").body(Body::empty()).unwrap(),
    )
    .await;
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["peers"], serde_json::json!([]));
}

/// `loopback_host_only` lets through only a loopback name at the port, in
/// the one `Host` header or else the URI's authority, and refuses before
/// the token is checked, so a rebinding page learns nothing from a 401
/// (bead mimid-hehk.55). Oracle: the rule of mimid-agent's
/// `host_allowed`, without TLS names.
#[tokio::test]
async fn only_a_loopback_host_for_the_port_reaches_the_routes() {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let token: mimid_server::local::LocalToken =
        serde_json::from_str("\"0123456789abcdef0123456789abcdef\"").unwrap();
    let app =
        mimid_server::local::loopback_host_only(router(Arc::new(hub), store, Some(token)), 8099);
    let send = |hosts: &[&str], uri: &str, port_app: &Router| {
        let mut request = Request::get(uri);
        for host in hosts {
            request = request.header(header::HOST, *host);
        }
        let request = request.body(Body::empty()).unwrap();
        let app = port_app.clone();
        async move { call(&app, request).await.0 }
    };
    let users = "/local/v1/users";
    for good in [
        "127.0.0.1:8099",
        "[::1]:8099",
        "localhost:8099",
        "LocalHost:8099",
    ] {
        // Past the Host check, the missing token is what refuses it.
        assert_eq!(
            send(&[good], users, &app).await,
            StatusCode::UNAUTHORIZED,
            "{good}"
        );
    }
    for bad in [
        "evil.example",
        "evil.example:8099",
        "localhost.evil.example:8099",
        "127.0.0.1",
        "localhost",
        "127.0.0.1:8098",
        "127.0.0.2:8099",
        "[::ffff:127.0.0.1]:8099",
        "0.0.0.0:8099",
    ] {
        assert_eq!(
            send(&[bad], users, &app).await,
            StatusCode::MISDIRECTED_REQUEST,
            "{bad}"
        );
    }
    let two = ["localhost:8099", "localhost:8099"];
    assert_eq!(
        send(&two, users, &app).await,
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(
        send(&[], users, &app).await,
        StatusCode::MISDIRECTED_REQUEST
    );
    // HTTP/2: the URI's authority.
    let uri = "http://localhost:8099/local/v1/users";
    assert_eq!(send(&[], uri, &app).await, StatusCode::UNAUTHORIZED);
    let uri = "http://evil.example:8099/local/v1/users";
    assert_eq!(send(&[], uri, &app).await, StatusCode::MISDIRECTED_REQUEST);
    // At port 80 the bare names pass too.
    let (store, hub) = open_hub(&dir.path().join("other.sqlite")).await;
    let at_80 = mimid_server::local::loopback_host_only(router(Arc::new(hub), store, None), 80);
    assert_eq!(send(&["localhost"], users, &at_80).await, StatusCode::OK);
    assert_eq!(send(&["localhost:80"], users, &at_80).await, StatusCode::OK);
    assert_eq!(
        send(&["evil.example"], users, &at_80).await,
        StatusCode::MISDIRECTED_REQUEST
    );
}

/// A request carrying `Origin` is refused `403` (`cross-origin`) before the
/// token is checked and before the route runs, with or without
/// `local_token`: a browser sends `Origin` on every cross-site `POST`, and
/// such a page can send one to loopback blind, without a preflight, even
/// though it cannot read the answer (bead mimid-hehk.343). `mimid admin`
/// and `curl` send no `Origin`, and pass. Oracle: no token is minted and no
/// account made, read back without `Origin`.
#[tokio::test]
async fn a_request_with_an_origin_is_refused_before_it_runs() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "0123456789abcdef0123456789abcdef";
    for (index, local_token) in [None, Some(secret)].into_iter().enumerate() {
        let (store, hub) = open_hub(&dir.path().join(format!("{index}.sqlite"))).await;
        let token = local_token.map(|token| serde_json::from_value(token.into()).unwrap());
        let app =
            mimid_server::local::loopback_host_only(router(Arc::new(hub), store, token), 8099);
        let send =
            |method: &str, uri: &str, body: Option<serde_json::Value>, origin: Option<&str>| {
                let mut request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::HOST, "127.0.0.1:8099")
                    .header(header::CONTENT_TYPE, "application/json");
                if let Some(token) = local_token {
                    request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
                }
                if let Some(origin) = origin {
                    request = request.header(header::ORIGIN, origin);
                }
                let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
                let request = request.body(body).unwrap();
                let app = app.clone();
                async move { call(&app, request).await }
            };
        let evil = Some("https://evil.example");
        let alice = "mimi://a.example/u/alice";
        let users = "/local/v1/users";
        let tokens = "/local/v1/users/mimi%3A%2F%2Fa.example%2Fu%2Falice/tokens";

        // No Origin: the account is made, as `mimid admin` makes it.
        let (status, _) = send(
            "POST",
            users,
            Some(serde_json::json!({"user": alice})),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{local_token:?}");

        // With an Origin, even `null` and even holding the right token:
        // refused, and nothing runs.
        for origin in [evil, Some("null"), Some("http://127.0.0.1:8099")] {
            let (status, body) = send("POST", tokens, None, origin).await;
            assert_eq!(
                (status, problem_kind(&body)),
                (StatusCode::FORBIDDEN, "cross-origin".to_owned()),
                "{local_token:?} {origin:?}"
            );
        }
        let bob = serde_json::json!({"user": "mimi://a.example/u/bob"});
        let (status, _) = send("POST", users, Some(bob), evil).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{local_token:?}");
        let (status, _) = send("GET", users, None, evil).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{local_token:?}");

        let (status, body) = send("GET", tokens, None, None).await;
        assert_eq!(status, StatusCode::OK, "{local_token:?}");
        let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(list["tokens"], serde_json::json!([]), "{local_token:?}");
        let (status, body) = send("GET", users, None, None).await;
        assert_eq!(status, StatusCode::OK, "{local_token:?}");
        let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            list["users"].as_array().unwrap().len(),
            1,
            "{local_token:?}"
        );
    }
}

/// Stored attributes that are not a JSON object are a store failure, as
/// setting one of them already says, not an empty set of attributes
/// (bead mimid-hehk.154).
#[tokio::test]
async fn damaged_attributes_are_a_failure_not_an_empty_profile() {
    let (_dir, _hub, app) = fixture().await;
    let alice = std::str::from_utf8(ALICE).unwrap();
    let encoded: String = alice
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    let (status, _) = call(
        &app,
        Request::post("/local/v1/users")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::json!({ "user": alice }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    for damaged in ["not json", "[1, 2]"] {
        let (status, body) = call(
            &app,
            Request::post("/local/v1/danger/sql")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "statement": format!("UPDATE account SET attributes = '{damaged}'")
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let (status, body) = call(
            &app,
            Request::get(format!("/local/v1/users/{encoded}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{damaged}: {}",
            String::from_utf8_lossy(&body)
        );
    }
}

/// Bead mimid-hehk.80: the statement an operator gives `danger sql` is
/// never written to the log, at any level, whether it runs or fails.
///
/// The capture is at TRACE, so sqlx's own statement events (DEBUG, or
/// WARN for one over a second) reach it if anything does, and a
/// statement SQLite refuses for the very token holding the secret shows
/// whether the refusal's text, which quotes that token, is logged.
#[tokio::test]
async fn a_statement_never_reaches_the_log() {
    let logs = capture_logs();
    let (_dir, _hub, app) = fixture().await;
    let secret: [u8; 16] = *b"danger-sql-canry";
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let sql = |statement: String| {
        Request::post("/local/v1/danger/sql")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "statement": statement }).to_string(),
            ))
            .unwrap()
    };

    let (status, body) = call(
        &app,
        sql(format!("UPDATE client SET user_uri = x'{hex}' WHERE 0")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    // A syntax error at the blob literal: SQLite's message quotes it.
    let (status, body) = call(&app, sql(format!("UPDATE client SET x'{hex}'"))).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    let text = logs.contents();
    assert_secret_absent(&text, &secret, "a danger sql statement");
    assert!(
        text.contains("local control call failed"),
        "the failure itself is logged: {text}"
    );
    assert!(
        text.contains("sqlite_code=\"1\""),
        "by its SQLite code (SQLITE_ERROR): {text}"
    );
    let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        answer["type"]
            .as_str()
            .is_some_and(|kind| kind.ends_with(":internal-error")),
        "{answer}"
    );
    assert!(
        answer["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("syntax error")),
        "the operator who typed it is told why: {answer}"
    );
}
