//! The admin command client's request construction and strict response
//! types against the real local routes: a route whose answer the client
//! cannot decode fails here, before `mimid admin` prints it.

#[allow(dead_code, reason = "this test binary uses only part of the helpers")]
mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use common::*;
use mimid_admin::{Answer, Command};
use mimid_server::hub::Hub;
use tower::ServiceExt;

async fn fixture() -> (tempfile::TempDir, Arc<Hub>, Router) {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let hub = Arc::new(hub);
    let app = mimid_server::local::router(Arc::clone(&hub), store, None);
    (dir, hub, app)
}

async fn call(app: &Router, request: Request<Body>) -> (StatusCode, Vec<u8>) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    (status, body.to_vec())
}

async fn command(app: &Router, words: &[&str]) -> (StatusCode, Vec<u8>) {
    let command =
        Command::parse(&words.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    let request = command.request();
    let method = match request.method() {
        mimid_admin::Method::Get => "GET",
        mimid_admin::Method::Post => "POST",
        mimid_admin::Method::Delete => "DELETE",
    };
    let mut builder = Request::builder().method(method).uri(request.path());
    let body = request.body_json().unwrap();
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    let request = builder
        .body(body.map_or_else(Body::empty, Body::from))
        .unwrap();
    let (status, body) = call(app, request).await;
    if status.is_success() {
        Answer::decode(command.response_kind(), &body).unwrap_or_else(|error| {
            panic!(
                "{} did not decode as {:?}: {error}\n{}",
                command.name(),
                command.response_kind(),
                String::from_utf8_lossy(&body)
            )
        });
    }
    (status, body)
}

#[test]
fn the_shared_key_material_tables_are_the_servers() {
    assert_eq!(
        mimid_admin::KEY_MATERIAL_TABLES,
        mimid_server::store::dump::KEY_MATERIAL
    );
}

#[tokio::test]
async fn the_admin_commands_build_requests_whose_answers_decode() {
    let (_dir, hub, app) = fixture().await;
    let alice = std::str::from_utf8(ALICE).unwrap();
    for words in [
        &["hub-sender"][..],
        &["rooms"][..],
        &["users"][..],
        &["consent"][..],
        &["dump", "tables"][..],
        &["dump", "account"][..],
        &["views", "retention"][..],
        &["views", "followers"][..],
        &["views", "outbox"][..],
        &["peers"][..],
    ] {
        let (status, body) = command(&app, words).await;
        assert_eq!(status, StatusCode::OK, "{words:?}: {body:?}");
    }

    let (status, _) = command(&app, &["add-user", alice]).await;
    assert_eq!(status, StatusCode::CREATED);
    for words in [
        &["user", alice][..],
        &["set-name", alice, "Alice"][..],
        &["set-attr", alice, "color", "blue"][..],
        &["tokens", alice][..],
        &["consent-policy", alice][..],
        &["consent-policy", alice, "implicit"][..],
    ] {
        let (status, body) = command(&app, words).await;
        assert_eq!(status, StatusCode::OK, "{words:?}: {body:?}");
    }
    let (status, body) = command(&app, &["token", alice]).await;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    let (status, body) = command(&app, &["token", alice, "second"]).await;
    assert_eq!(status, StatusCode::CREATED);
    let issued: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let id = issued["id"].as_str().unwrap();
    let (status, _) = command(&app, &["revoke-token", id]).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = command(
        &app,
        &[
            "danger",
            "sql",
            "UPDATE account SET display_name = display_name",
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = command(&app, &["peers", "forget", "b.example"]).await;
    assert_eq!(status, StatusCode::OK);

    let group = build_group(&GroupSpec::valid_for(&hub), b"group-one");
    let body = serde_json::json!({
        "roomId": ROOM_ID,
        "creator": alice,
        "groupInfo": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&group.group_info),
        "ratchetTree": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&group.ratchet_tree),
    });
    let request = Request::post("/local/v1/rooms")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (status, body) = call(&app, request).await;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    for words in [
        &["rooms"][..],
        &["room", ROOM_ID][..],
        &["views", "room", ROOM_ID][..],
        &["drop-proposals", ROOM_ID][..],
        &["remove", ROOM_ID, alice][..],
    ] {
        let (status, body) = command(&app, words).await;
        assert_eq!(status, StatusCode::OK, "{words:?}: {body:?}");
    }
    // The remove above is still pending, so a second proposal conflicts.
    let (status, body) = command(&app, &["ban", ROOM_ID, alice]).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body:?}");
    let (status, _) = command(&app, &["delete-user", alice]).await;
    assert_eq!(status, StatusCode::OK);
}
