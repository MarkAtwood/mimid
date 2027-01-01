//! The operator's shared hub-admin commands on IRC (`*mimid`, `MIMID`,
//! `SQUERY`) and in JMAP's system Chat (bead mimid-49fe.4;
//! docs/design/multi-user-agent.md §6).
//!
//! - A user without the operator flag is refused on both front ends,
//!   through the same service check as `users`.
//! - The non-secret commands run on both and answer with the shared
//!   handler's JSON. A secret command (`token`, `provider-key --private`,
//!   a key-material `dump`) is refused in the system Chat before the
//!   hub's admin API is called, and over IRC is shown once to the
//!   operator only. `danger sql` is refused there too, not because its
//!   answer is secret but because its SQL can change or destroy the
//!   hub's database with no undo (decision mimid-1wgh.386); over IRC it
//!   runs with the operator's warning.
//!
//! Oracles: the admin API's request count, the service NOTICEs, the
//! system Chat notices, and the hub's own records.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::State;
use axum::middleware;
use common::irc::{Irc, Msg};
use common::{ALICE, BOB, Client, server};
use mimid_agent::Config;
use mimid_agent_store::operator::{NO_STORED_SECRET, NOT_OPERATOR};
use mimid_server::httpsig::SigningKey;
use mimid_server::provider_auth::RequestSigner;
use multi::{Enrolled, Multi, enrol, table_config};

/// The requests the test's admin API saw, by path.
#[derive(Clone, Default)]
struct Hits(Arc<Mutex<Vec<String>>>);

impl Hits {
    fn count(&self, prefix: &str) -> usize {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|path| path.starts_with(prefix))
            .count()
    }
}

/// `server`'s loopback admin API with a provider signing key, recording
/// every request's path: what `[provider] admin` names.
async fn serve_admin(server: &common::Server, hits: Hits) -> std::net::SocketAddr {
    async fn note(
        State(hits): State<Hits>,
        request: axum::extract::Request,
        next: middleware::Next,
    ) -> axum::response::Response {
        let path = request.uri().path().to_owned();
        let response = next.run(request).await;
        hits.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(path);
        response
    }

    let signer = Arc::new(RequestSigner::new(
        SigningKey::from_seed(&[0x0a; 32]),
        "test".to_owned(),
    ));
    let app = mimid_server::local::router_with_signer(
        Arc::clone(&server.hub),
        server.store.clone(),
        None,
        Some(signer),
    )
    .layer(middleware::from_fn_with_state(hits, note));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

/// A configuration with IRC and `[provider] admin`.
fn config(server: &common::Server, dir: &Path, admin: Option<std::net::SocketAddr>) -> Config {
    let provider = admin.map_or_else(String::new, |admin| {
        format!("[provider]\nadmin = \"{admin}\"\n")
    });
    table_config(
        server,
        dir,
        &format!("[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.test\"\n{provider}"),
    )
}

/// `mimid-agent <config> users <words>`, as `main` runs it.
async fn cli(config: &Config, words: &[&str]) -> String {
    let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
    let mut out = Vec::new();
    mimid_agent::users::users(config, &words, &mut out)
        .await
        .unwrap();
    String::from_utf8(out).unwrap()
}

async fn make_operator(config: &Config, name: &str) {
    let out = cli(config, &["operator", name]).await;
    assert!(out.contains("is an operator"), "{out}");
}

/// The NOTICEs of the service among `lines`.
fn service_lines(lines: &[Msg]) -> Vec<String> {
    lines
        .iter()
        .filter(|m| m.command == "NOTICE" && m.source.starts_with("*mimid!"))
        .map(|m| m.text().to_owned())
        .collect()
}

/// The system Chat of `store`, made if the test's first notice has not
/// made it.
async fn system_chat(store: &mimid_agent_store::Store) -> String {
    store.tell_reachability(false).await;
    store.system_chat().expect("a system Chat").key
}

/// Writes `text` in the system Chat over JMAP; the body of the one notice
/// that answers it.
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
    assert_ne!(new[0]["senderId"], client.account.as_str(), "the server's");
    new[0]["body"].as_str().unwrap().to_owned()
}

/// The one JSON object among `lines`, decoded as `T`.
fn json_line<T: serde::de::DeserializeOwned>(lines: &[String]) -> T {
    let json = lines
        .iter()
        .find(|line| line.starts_with('{'))
        .unwrap_or_else(|| panic!("no JSON answer: {lines:#?}"));
    serde_json::from_str(json).unwrap_or_else(|error| panic!("{error}: {json}"))
}

/// Every message body stored in `store`, the system Chat's included.
fn stored_bodies(store: &mimid_agent_store::Store) -> String {
    store
        .state()
        .messages()
        .values()
        .map(|message| message.body.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_non_operator_is_refused_on_both_front_ends() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let hits = Hits::default();
    let admin = serve_admin(&server, hits.clone()).await;
    let config = config(&server, dir.path(), Some(admin));
    make_operator(&config, "alice").await;
    let daemon = Multi::start(&config).await;
    let irc = daemon.irc.unwrap();
    let (mut alice_irc, _) = Irc::register(irc, &alice.password, "alice", &[]).await;
    let (mut bob_irc, _) = Irc::register(irc, &bob.password, "bob", &[]).await;

    for line in [
        "MIMID admin rooms",
        "PRIVMSG *mimid :admin users",
        "SQUERY *mimid :admin hub-sender",
        // The operator command names a user; a non-operator may not
        // select another account through it.
        "PRIVMSG *mimid :admin consent-policy mimi://a.example/u/alice implicit",
    ] {
        bob_irc.send(line).await;
        let answer = service_lines(&bob_irc.sync().await);
        assert!(
            answer.iter().any(|line| line.contains(NOT_OPERATOR)),
            "{line}: {answer:#?}"
        );
        assert!(
            !answer.iter().any(|line| line.contains("\"rooms\"")),
            "{line} ran: {answer:#?}"
        );
    }
    assert_eq!(hits.count("/local/v1/"), 0, "a refusal runs nothing");

    // The operator's own session takes the same command on every IRC
    // path, and the answer is the shared handler's JSON.
    for line in [
        "MIMID admin rooms",
        "PRIVMSG *mimid :admin hub-sender",
        "SQUERY *mimid :admin users",
    ] {
        alice_irc.send(line).await;
        let answer = service_lines(&alice_irc.sync().await);
        assert!(
            answer.iter().any(|line| line.starts_with('{')),
            "{line}: {answer:#?}"
        );
        assert!(
            !answer.iter().any(|line| line.contains(NOT_OPERATOR)),
            "{line}: {answer:#?}"
        );
    }

    // JMAP's system Chat: the same boundary, the same shared handler.
    let bob_chat = system_chat(daemon.bob()).await;
    let bob_client = Client::connect(&daemon.base(), &bob.password).await;
    let answer = ask(&bob_client, &bob_chat, "admin rooms").await;
    assert!(answer.contains(NOT_OPERATOR), "{answer}");
    assert!(!answer.contains("\"rooms\""), "{answer}");

    let alice_chat = system_chat(&daemon.alice).await;
    let alice_client = Client::connect(&daemon.base(), &alice.password).await;
    let answer = ask(&alice_client, &alice_chat, "admin rooms").await;
    assert!(answer.contains("\"rooms\""), "{answer}");
    assert!(!answer.contains(NOT_OPERATOR), "{answer}");

    drop((alice_irc, bob_irc, alice_client, bob_client));
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn danger_sql_is_refused_before_any_request_reaches_the_hub_and_no_answer_is_stored() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, _bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let hits = Hits::default();
    let admin = serve_admin(&server, hits.clone()).await;
    let config = config(&server, dir.path(), Some(admin));
    make_operator(&config, "alice").await;
    let daemon = Multi::start(&config).await;
    let alice_chat = system_chat(&daemon.alice).await;
    let alice_client = Client::connect(&daemon.base(), &alice.password).await;

    let before = hits.count("/local/v1/");
    let answer = ask(
        &alice_client,
        &alice_chat,
        "admin danger sql DELETE FROM outbox WHERE 0",
    )
    .await;
    assert!(answer.contains(NO_STORED_SECRET), "{answer}");
    assert_eq!(
        hits.count("/local/v1/"),
        before,
        "the command reached the hub's admin API"
    );

    // The request is kept, as every system Chat request is, and the one
    // answer stored is the refusal: no result of the SQL statement is.
    let stored = stored_bodies(&daemon.alice);
    assert!(!stored.contains("\"rows\":"), "{stored}");
    assert!(!stored.contains("\"warnings\":"), "{stored}");
    assert_eq!(
        stored.matches(NO_STORED_SECRET).count(),
        1,
        "one refusal is stored: {stored}"
    );

    // The front-end socket is an operator-only answer, so the same
    // command runs there: the hub is asked, and the answer carries the
    // operator warning even though it is not secret.
    let before = hits.count("/local/v1/");
    let socket_answer = mimid_agent_store::service::run_for_socket(
        Arc::clone(&daemon.alice),
        None,
        "test",
        "test",
        "admin danger sql DELETE FROM outbox WHERE 0",
    )
    .await;
    assert_eq!(
        hits.count("/local/v1/"),
        before + 1,
        "the socket's command did not run: {socket_answer:#?}"
    );
    assert!(
        socket_answer.iter().any(|line| line.starts_with('{')),
        "{socket_answer:#?}"
    );
    assert!(
        socket_answer
            .iter()
            .any(|line| line.contains("cannot be undone")),
        "the operator warning: {socket_answer:#?}"
    );
    assert!(
        socket_answer.iter().any(|line| line.contains("sent only")),
        "the answer goes only to the front end that asked: {socket_answer:#?}"
    );
    drop(alice_client);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_admin_commands_are_refused_before_execution_in_jmap_and_shown_once_over_irc() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let hits = Hits::default();
    let admin = serve_admin(&server, hits.clone()).await;
    let config = config(&server, dir.path(), Some(admin));
    make_operator(&config, "alice").await;
    let daemon = Multi::start(&config).await;
    let irc = daemon.irc.unwrap();
    let (mut alice_irc, _) = Irc::register(irc, &alice.password, "alice", &[]).await;
    let (mut bob_irc, _) = Irc::register(irc, &bob.password, "bob", &[]).await;
    let bob_uri = "mimi://a.example/u/bob";

    let alice_chat = system_chat(&daemon.alice).await;
    let alice_client = Client::connect(&daemon.base(), &alice.password).await;
    let mut refused = vec![
        format!("admin token {bob_uri}"),
        "admin provider-key --private".to_owned(),
    ];
    let mut dumps = Vec::new();
    for table in mimid_admin::KEY_MATERIAL_TABLES {
        let path = dir.path().join(format!("jmap-{table}.json"));
        refused.push(format!("admin dump {table} --to {}", path.display()));
        dumps.push(path);
    }
    for command in refused {
        let before = hits.count("/local/v1/");
        let answer = ask(&alice_client, &alice_chat, &command).await;
        assert!(answer.contains(NO_STORED_SECRET), "{command}: {answer}");
        assert_eq!(
            hits.count("/local/v1/"),
            before,
            "{command} reached the admin API"
        );
        for dump in &dumps {
            assert!(!dump.exists(), "{command} wrote {}", dump.display());
        }
        // The request itself is kept in the system Chat; the only
        // answer stored is the refusal, never the command's output.
        let stored = stored_bodies(&daemon.alice);
        assert!(!stored.contains("private_key_hex"), "{command}: {stored}");
        assert!(!stored.contains("\"token\":"), "{command}: {stored}");
        assert!(!stored.contains("\"rows\":"), "{command}: {stored}");
        assert!(!stored.contains("\"warnings\":"), "{command}: {stored}");
    }

    // IRC: each secret command runs, its answer goes once to the
    // operator's connection, and the JSON carries the secret.
    alice_irc
        .send(&format!("MIMID admin token {bob_uri}"))
        .await;
    let token_answer = service_lines(&alice_irc.sync().await);
    let token: mimid_admin::TokenResponse = json_line(&token_answer);
    assert_eq!(
        token_answer
            .iter()
            .filter(|line| line.contains(&token.token))
            .count(),
        1,
        "shown once: {token_answer:#?}"
    );
    assert!(token_answer.iter().any(|line| line.contains("sent only")));
    assert_eq!(hits.count("/local/v1/users/"), 1, "the token call ran");
    assert!(
        !service_lines(&bob_irc.sync().await)
            .iter()
            .any(|line| line.contains(&token.token)),
        "another user's connection saw the token"
    );

    // The front-end socket's answer goes to the one front end that
    // asked, so it may carry the secret too (decision mimid-1wgh.265).
    let socket_answer = mimid_agent_store::service::run_for_socket(
        Arc::clone(&daemon.alice),
        None,
        "test",
        "test",
        &format!("admin token {bob_uri}"),
    )
    .await;
    let socket_token: mimid_admin::TokenResponse = json_line(&socket_answer);
    assert_eq!(
        socket_answer
            .iter()
            .filter(|line| line.contains(&socket_token.token))
            .count(),
        1,
        "shown once over the socket: {socket_answer:#?}"
    );
    assert!(socket_answer.iter().any(|line| line.contains("sent only")));
    assert_ne!(socket_token.token, token.token, "a fresh token");

    alice_irc
        .send("SQUERY *mimid :admin provider-key --private")
        .await;
    let key_answer = service_lines(&alice_irc.sync().await);
    let key: mimid_admin::PrivateProviderKeyResponse = json_line(&key_answer);
    assert_eq!(key.private_key_hex, "0a".repeat(32));
    assert_eq!(
        key_answer
            .iter()
            .filter(|line| line.contains(&key.private_key_hex))
            .count(),
        1,
        "shown once: {key_answer:#?}"
    );
    assert!(key_answer.iter().any(|line| line.contains("sent only")));

    let dump = dir.path().join("irc-key-material.json");
    alice_irc
        .send(&format!(
            "PRIVMSG *mimid :admin dump token --to {}",
            dump.display()
        ))
        .await;
    let dump_answer = service_lines(&alice_irc.sync().await);
    assert!(
        dump_answer
            .iter()
            .any(|line| line == &format!("written to {}", dump.display())),
        "{dump_answer:#?}"
    );
    let material = std::fs::read_to_string(&dump).unwrap();
    assert!(material.contains("\"table\":\"token\""), "{material}");
    assert!(
        !dump_answer.iter().any(|line| line.contains(&material)),
        "the file's key material was printed"
    );
    assert!(
        !service_lines(&bob_irc.sync().await)
            .iter()
            .any(|line| line.contains(&material)),
        "another user's connection saw the key material"
    );

    // The JMAP Chat, asked first, holds no secret: neither the token nor
    // the private key nor the dump's rows.
    let stored = stored_bodies(&daemon.alice);
    for (what, secret) in [
        ("the issued token", token.token.as_str()),
        ("the socket's token", socket_token.token.as_str()),
        ("the private provider key", key.private_key_hex.as_str()),
        ("the key-material dump", material.as_str()),
    ] {
        assert!(!stored.contains(secret), "{what} is in stored notices");
    }

    drop((alice_irc, bob_irc, alice_client));
    daemon.stop().await;
}
