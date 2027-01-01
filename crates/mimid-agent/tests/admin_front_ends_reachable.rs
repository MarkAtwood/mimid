//! One command from every family of the shared admin surface is
//! reachable on each front end where it belongs (bead mimid-49fe.4).
//! The parser covers every command; this covers the dispatch and the
//! answer path end to end.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::path::Path;
use std::sync::Arc;

use common::irc::{Irc, Msg};
use common::{ALICE, BOB, Client, server};
use mimid_agent::Config;
use mimid_server::httpsig::SigningKey;
use mimid_server::provider_auth::RequestSigner;
use multi::{Enrolled, Multi, enrol, table_config};

fn config(server: &common::Server, dir: &Path, admin: std::net::SocketAddr) -> Config {
    table_config(
        server,
        dir,
        &format!(
            "[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.test\"\n\
             [provider]\nadmin = \"{admin}\"\n"
        ),
    )
}

async fn serve_admin(server: &common::Server) -> std::net::SocketAddr {
    let signer = Arc::new(RequestSigner::new(
        SigningKey::from_seed(&[0x0a; 32]),
        "test".to_owned(),
    ));
    let app = mimid_server::local::router_with_signer(
        Arc::clone(&server.hub),
        server.store.clone(),
        None,
        Some(signer),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

async fn make_operator(config: &Config) {
    let mut out = Vec::new();
    mimid_agent::users::users(
        config,
        &["operator".to_owned(), "alice".to_owned()],
        &mut out,
    )
    .await
    .unwrap();
    assert!(String::from_utf8(out).unwrap().contains("is an operator"));
}

fn service_lines(lines: &[Msg]) -> Vec<String> {
    lines
        .iter()
        .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
        .map(|m| m.text().to_owned())
        .collect()
}

async fn system_chat(store: &mimid_agent_store::Store) -> String {
    store.tell_reachability(false).await;
    store.system_chat().expect("a system Chat").key
}

/// Writes `text` in the system Chat; the body of the answer notice, the
/// one new message the server wrote.
async fn ask(client: &Client, chat: &str, text: &str) -> String {
    let before = client.messages(chat).await;
    let request = client
        .create(
            "Message",
            serde_json::json!({"chatId": chat, "body": text,
                               "sentAt": "2026-12-17T12:00:00Z"}),
        )
        .await;
    let request = request["id"].as_str().expect("an id").to_owned();
    let new: Vec<serde_json::Value> = client
        .messages(chat)
        .await
        .into_iter()
        .filter(|m| m["id"] != request.as_str() && !before.iter().any(|b| b["id"] == m["id"]))
        .collect();
    assert_eq!(new.len(), 1, "one answer to {text:?}: {new:#?}");
    new[0]["body"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_non_secret_admin_command_is_reachable_on_both_front_ends() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, _bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let admin = serve_admin(&server).await;
    let config = config(&server, dir.path(), admin);
    make_operator(&config).await;
    let daemon = Multi::start(&config).await;
    let irc = daemon.irc.unwrap();
    let (mut alice_irc, _) = Irc::register(irc, &alice.password, "alice", &[]).await;
    let alice_chat = system_chat(&daemon.alice).await;
    let alice_client = Client::connect(&daemon.base(), &alice.password).await;

    let missing_room = "mimi://a.example/r/no-such-room";
    let probe = "mimi://a.example/u/operator-probe";
    let commands = [
        "admin hub-sender".to_owned(),
        "admin rooms".to_owned(),
        format!("admin room {missing_room}"),
        format!("admin remove {missing_room} mimi://a.example/u/bob"),
        format!("admin ban {missing_room} mimi://a.example/u/bob"),
        format!("admin close-room {missing_room}"),
        format!("admin drop-proposals {missing_room}"),
        "admin users".to_owned(),
        format!("admin add-user {probe}"),
        "admin tokens mimi://a.example/u/bob".to_owned(),
        "admin revoke-token no-such-token".to_owned(),
        "admin consent".to_owned(),
        "admin provider-key".to_owned(),
        "admin dump tables".to_owned(),
        "admin dump account".to_owned(),
        // `danger sql` is not secret output: its answer is counts. The
        // system Chat still refuses it before running it, because
        // arbitrary SQL can change or destroy the hub's database with
        // no undo (decision mimid-1wgh.386); IRC runs it.
        format!("admin views room {missing_room}"),
        "admin views retention".to_owned(),
        "admin views followers".to_owned(),
        "admin views outbox".to_owned(),
        "admin views peers".to_owned(),
        "admin user mimi://a.example/u/bob".to_owned(),
        format!("admin set-name {probe} Probe"),
        format!("admin set-attr {probe} example value"),
        format!("admin delete-user {probe}"),
        "admin peers".to_owned(),
        "admin peers forget b.example".to_owned(),
        "admin peers forget b.example v1".to_owned(),
    ];
    for command in &commands {
        alice_irc.send(&format!("MIMID {command}")).await;
        let answer = service_lines(&alice_irc.sync().await);
        assert!(
            !answer.is_empty()
                && !answer
                    .iter()
                    .any(|line| line.contains("usage: admin") || line.contains("unknown command")),
            "IRC {command}: {answer:#?}"
        );

        let answer = ask(&alice_client, &alice_chat, command).await;
        assert!(
            !answer.contains("usage: admin") && !answer.contains("unknown command"),
            "JMAP {command}: {answer}"
        );
    }
    assert!(
        !daemon
            .alice
            .state()
            .messages()
            .values()
            .any(|message| message.body.contains("private_key_hex")),
        "no secret was made"
    );
    drop((alice_irc, alice_client));
    daemon.stop().await;
}
