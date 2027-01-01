//! `mimid-agent <config> users ...` against a running daemon
//! (docs/design/multi-user-agent.md §6, "A running daemon"; bead
//! mimid-vc8m.7.2), with a real hub on loopback and its admin API.
//!
//! What is driven, through `mimid_agent::users::users` as `main` calls
//! it, with the daemon holding the state directory and the
//! configuration's `listen` naming where it serves:
//!
//! - `users add bob` while the daemon runs alice: bob logs in over IRC
//!   and JMAP at once, with no restart, and his live stream is up: a
//!   room alice makes with him reaches his IRC connection as an INVITE;
//! - `users disable alice`: once the command returns, her open IRC
//!   connection, JMAP WebSocket and EventSource stream are closed, her
//!   logins fail, the daemon holds nothing of hers (her store's last
//!   reference is the test's), and none of her rows changes while a
//!   room bob makes with her arrives at the hub; bob is unaffected;
//!   `users enable alice` then lets her log in, and her sync picks up
//!   that room;
//! - `users disable alice` whose client goes away while the daemon waits
//!   to let her go: the command still runs to its end, and the daemon
//!   holds nothing of hers (bead mimid-hehk.96);
//! - `users disable alice` while an upload of hers has stopped sending
//!   its body: the upload is cut with 400 and the command returns
//!   (bead mimid-hehk.102);
//! - `users password` through the daemon: the old password fails, the
//!   new one works;
//! - the endpoint's one check: no credential, a wrong token, an app
//!   password (even its own user's), a wrong Host with the right operator
//!   token, and the operator token on the TLS listener are each refused,
//!   and nothing changes; the status request
//!   (`GET /mimid/users/status`, bead mimid-hehk.266) the same.
//!
//! Oracles: the bead's description and note §6 for what each command
//! must have done when it returns; the daemon's sockets as a client sees
//! them; the agent's database read beside the daemon for the rows; and
//! `Arc::strong_count` of the store the daemon started alice with, which
//! is the daemon's own record of what still uses it.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::path::Path;
use std::sync::Arc;

use common::irc::Irc;
use common::{ALICE, BOB, Client, fixture, server};
use futures_util::{SinkExt, StreamExt};
use mimid_agent::Config;
use mimid_agent::users::{UsersError, users};
use mimid_agent_store::Change;
use mimid_server::store::ConsentMode;
use multi::{Multi, irc_answer, rows_of, serve_admin, session_status, websocket};
use serde_json::{Value, json};

/// `users <words>`, as `main` runs it: what it printed.
async fn run(config: &Config, words: &[&str]) -> Result<String, UsersError> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let mut out = Vec::new();
    users(config, &words, &mut out).await?;
    Ok(String::from_utf8(out).unwrap())
}

/// The app password an answer shows, on its own indented line.
fn shown(out: &str) -> String {
    out.lines()
        .find_map(|line| line.strip_prefix("    "))
        .unwrap_or_else(|| panic!("no password shown: {out}"))
        .to_owned()
}

/// A hub with no account, its admin API, `names` enrolled with `users
/// add` before any daemon runs (each with its password), and a daemon of
/// the table with IRC, `extra` after the rest. The configuration
/// returned names the daemon's address as `listen`, as an operator's
/// would: the one the `users` commands ask.
async fn start(
    dir: &Path,
    names: &[&str],
    extra: &str,
) -> (common::Server, Multi, Config, Vec<String>) {
    start_with_invites(dir, names, "never", extra).await
}

/// [`start`] with the invite policy `invites`, for a test whose message
/// must reach its recipient's store.
async fn start_with_invites(
    dir: &Path,
    names: &[&str],
    invites: &str,
    extra: &str,
) -> (common::Server, Multi, Config, Vec<String>) {
    let server = server(dir, &[]).await;
    let admin = serve_admin(&server, None).await;
    let config = Config::parse(&multi::table_toml(
        &server,
        dir,
        "127.0.0.1:0",
        invites,
        &format!(
            "{extra}\n[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.live\"\n\
             [provider]\nadmin = \"{admin}\"\n"
        ),
    ))
    .unwrap();
    let mut passwords = Vec::new();
    for name in names {
        passwords.push(shown(&run(&config, &["add", name]).await.unwrap()));
        // These tests are about live user management, not the provider's
        // consent policy (decision mimid-1wgh.369): keep pre-0040
        // implicit behaviour for the account the admin API just made.
        let user = format!("mimi://a.example/u/{name}");
        assert!(
            server
                .store
                .set_consent_mode(&user, ConsentMode::Implicit)
                .await
                .unwrap()
        );
    }
    let daemon = Multi::start(&config).await;
    let mut live = config.clone();
    live.listen = Some(daemon.addr);
    (server, daemon, live, passwords)
}

/// Whether the WebSocket ends: a Close frame, an error, or the end of the
/// stream. Its end is the event.
async fn socket_closes(socket: &mut multi::Socket) {
    use tokio_tungstenite::tungstenite::Message;
    loop {
        match socket.next().await {
            None | Some(Err(_) | Ok(Message::Close(_))) => return,
            Some(Ok(_)) => {}
        }
    }
}

/// Sends `VTCStreamEnable`, then a Request the connection answers only
/// after the extension handler ran, and waits for that answer. The
/// answer is the event that the subscription, and its pump, exist.
async fn enable_call_signals(socket: &mut multi::Socket) {
    use tokio_tungstenite::tungstenite::Message;
    socket
        .send(Message::Text(
            json!({"@type": "VTCStreamEnable", "id": "enable"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    socket
        .send(Message::Text(
            json!({
                "@type": "Request",
                "id": "enabled",
                "using": ["urn:ietf:params:jmap:core"],
                "methodCalls": [],
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    loop {
        let frame = socket.next().await.expect("the socket closed").unwrap();
        let Message::Text(text) = frame else {
            continue;
        };
        let value: Value = serde_json::from_str(&text).unwrap();
        if value["requestId"] == json!("enable") {
            panic!("the socket refused VTCStreamEnable: {value}");
        }
        if value["requestId"] == json!("enabled") {
            return;
        }
    }
}

/// Waits until the user has no long-lived connection: the daemon drops
/// the WebSocket's connection guard when its handler has ended, and the
/// guard's count is the event.
async fn no_connections(store: &Arc<mimid_agent_store::Store>) {
    let mut changes = store.connections().changes();
    while store.connections().open() != 0 {
        changes.changed().await.unwrap();
    }
}

/// Waits until the daemon's clones of `store` are gone but `count`, the
/// test's own: an aborted task is dropped when the runtime next polls
/// it, so this yields to the scheduler. No clock, and bounded, so a
/// leaked task fails instead of hanging.
async fn eventually_store_released(store: &Arc<mimid_agent_store::Store>, count: usize) {
    for _ in 0..10_000 {
        if Arc::strong_count(store) == count {
            return;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        Arc::strong_count(store),
        count,
        "a task still holds the user's store"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_added_to_a_running_daemon_logs_in_and_hears_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let (server, daemon, live, _) = start(dir.path(), &["alice"], "").await;
    assert_eq!(daemon.users, 1);
    let irc = daemon.irc.unwrap();

    let out = run(&live, &["add", "bob"]).await.unwrap();
    assert!(out.contains(BOB), "{out}");
    assert!(
        out.contains("The running daemon runs the user now."),
        "{out}"
    );
    let password = shown(&out);
    assert!(password.starts_with("bob."), "{out}");
    // This test is about live user management, not consent (decision
    // mimid-1wgh.369): the account the admin API just made keeps the
    // pre-0040 implicit behaviour.
    assert!(
        server
            .store
            .set_consent_mode(BOB, ConsentMode::Implicit)
            .await
            .unwrap()
    );
    // The hub's account and token were the CLI's; the row and the first
    // KeyPackages the daemon's.
    assert!(server.store.account_of_user(BOB).await.unwrap().is_some());
    let key_packages = server.store.key_packages_of_user(BOB).await.unwrap();
    assert!(
        key_packages.iter().any(|k| !k.last_resort),
        "the daemon published bob's KeyPackages"
    );

    // No restart: bob logs in over JMAP and IRC.
    let bob = Client::connect(&daemon.base(), &password).await;
    assert!(bob.session.to_string().contains(BOB), "{}", bob.session);
    let (mut bob_irc, _) = Irc::register(irc, &password, "bob", &[]).await;

    // His live stream is up: a room alice makes with him reaches him.
    daemon
        .alice
        .create_room(daemon.alice.new_key(), "hello-bob", &[BOB.to_owned()])
        .await
        .unwrap();
    let invite = bob_irc.until_command("INVITE").await;
    assert!(invite.raw.contains("hello-bob"), "{}", invite.raw);

    // The same name again is refused, by the table, before the hub.
    assert!(matches!(
        run(&live, &["add", "bob"]).await,
        Err(UsersError::Exists(name)) if name == "bob"
    ));
    drop(bob_irc);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_disabled_is_let_go_at_once_and_enabled_again() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, live, passwords) = start(dir.path(), &["alice", "bob"], "").await;
    let [alice_pw, bob_pw] = <[String; 2]>::try_from(passwords).unwrap();
    let irc = daemon.irc.unwrap();
    let base = daemon.base();

    // alice: IRC, a WebSocket and an EventSource; bob: IRC and an
    // EventSource.
    let (mut alice_irc, _) = Irc::register(irc, &alice_pw, "alice", &[]).await;
    let mut alice_socket = websocket(&base, &alice_pw).await.unwrap();
    let alice_events = Client::connect(&base, &alice_pw).await.events().await;
    let (mut bob_irc, _) = Irc::register(irc, &bob_pw, "bob", &[]).await;
    let bob = Client::connect(&base, &bob_pw).await;
    let mut bob_events = bob.events().await;
    assert_eq!(daemon.alice.connections().open(), 3);

    let out = run(&live, &["disable", "alice"]).await.unwrap();
    assert!(
        out.contains("stopped it and closed its connections"),
        "{out}"
    );
    // When the command returns, the daemon holds nothing of alice's: the
    // store it started her with is referenced by this test alone.
    assert_eq!(
        Arc::strong_count(&daemon.alice),
        1,
        "a task of the daemon still holds alice's store"
    );
    // Her connections are closed, each kind.
    assert!(alice_irc.closes().await);
    let error = alice_irc
        .seen
        .iter()
        .find(|m| m.command == "ERROR")
        .unwrap_or_else(|| panic!("{:#?}", alice_irc.seen));
    // The daemon stops her before it reads the credential table again,
    // but a check elsewhere may read it first: either reason ends her.
    assert!(
        error.text().contains("the operator stopped this user")
            || error.text().contains("credential revoked"),
        "{error:#?}"
    );
    socket_closes(&mut alice_socket).await;
    alice_events.ends().await;
    // Her logins fail.
    assert_eq!(session_status(&base, &alice_pw).await, 401);
    assert_eq!(irc_answer(irc, &alice_pw, "alice").await, "464");

    // A room bob makes with her arrives at the hub, and none of her rows
    // changes: nothing of the daemon's takes it.
    let before = rows_of(dir.path(), "alice");
    let seq = daemon.bob().last_seq();
    let room = daemon
        .bob()
        .create_room(daemon.bob().new_key(), "while-away", &[ALICE.to_owned()])
        .await
        .unwrap();
    // bob's own SAVE of it is the event that it has gone through, not
    // his records holding it: the claim below is that alice's rows did
    // not change, and waiting on the records would let it pass before
    // the save that could have changed them had run (bead
    // mimid-hehk.329).
    common::until_store("bob's room saved", daemon.bob(), |s| {
        common::published_since(s, seq, |state, change| {
            matches!(change, Change::RoomAdded(key)
                if state.rooms().get(key).is_some_and(|r| r.uri == room.uri))
        })
    })
    .await;
    assert_eq!(rows_of(dir.path(), "alice"), before);

    // bob is unaffected: his IRC connection answers, his EventSource
    // reports his room, and he logs in again.
    bob_events.until_changed("Chat").await;
    bob_irc.send("PING :still-here").await;
    bob_irc.until_command("PONG").await;
    assert_eq!(session_status(&base, &bob_pw).await, 200);
    assert_eq!(irc_answer(irc, &bob_pw, "bob").await, "001");

    // enable: she logs in again, and her sync takes the room that
    // arrived while she was away.
    let out = run(&live, &["enable", "alice"]).await.unwrap();
    assert!(out.contains("the running daemon runs it"), "{out}");
    assert_eq!(session_status(&base, &alice_pw).await, 200);
    let (mut alice_irc, burst) = Irc::register(irc, &alice_pw, "alice", &[]).await;
    alice_irc.unread(burst);
    let invite = alice_irc.until_command("INVITE").await;
    assert!(invite.raw.contains("while-away"), "{}", invite.raw);
    assert_ne!(rows_of(dir.path(), "alice"), before);

    // Disabling one already disabled, or enabling one running, changes
    // nothing; a name no user has is refused.
    run(&live, &["enable", "alice"]).await.unwrap();
    assert!(matches!(
        run(&live, &["disable", "carol"]).await,
        Err(UsersError::NoSuchUser(name)) if name == "carol"
    ));
    drop((alice_irc, bob_irc, bob_events));
    daemon.stop().await;
}

/// A WebSocket whose client goes away ends its call-signal pump through
/// the extension's explicit `close`, and the store it held goes with it
/// (mimid-hehk.159).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_signal_pump_ends_when_its_websocket_closes() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, _live, passwords) =
        start(dir.path(), &["alice"], "[jmap]\nvtc = true").await;
    let store = Arc::clone(&daemon.alice);
    let before = Arc::strong_count(&store);
    let mut socket = websocket(&daemon.base(), &passwords[0]).await.unwrap();
    enable_call_signals(&mut socket).await;
    assert!(
        Arc::strong_count(&store) > before,
        "the call-signal pump holds the user's store"
    );

    // The client goes away: Connection::run ends and calls the
    // extension's close, which aborts the pump.
    socket.close(None).await.unwrap();
    drop(socket);
    no_connections(&store).await;
    // The daemon stops: everything of its own lets the store go, so only
    // the pump could keep it alive.
    daemon.stop().await;
    eventually_store_released(&store, 1).await;
    assert_eq!(
        Arc::strong_count(&store),
        1,
        "the call-signal pump still holds the user's store"
    );
}

/// A user stopped while a JMAP WebSocket has call signals enabled is let
/// go: the WebSocket's future is dropped without the extension's close,
/// and dropping CallSignals must abort the pump (mimid-hehk.159).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_stopped_with_call_signals_is_let_go() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, live, passwords) =
        start(dir.path(), &["alice"], "[jmap]\nvtc = true").await;
    let before = Arc::strong_count(&daemon.alice);
    let mut socket = websocket(&daemon.base(), &passwords[0]).await.unwrap();
    enable_call_signals(&mut socket).await;
    // `serve` starts the user's loops in another task, so `before` may or
    // may not already count them. Only the pump's own new reference is
    // the socket's doing.
    assert!(
        Arc::strong_count(&daemon.alice) > before,
        "the call-signal pump holds the user's store"
    );

    let out = run(&live, &["disable", "alice"]).await.unwrap();
    assert!(
        out.contains("stopped it and closed its connections"),
        "{out}"
    );
    socket_closes(&mut socket).await;
    eventually_store_released(&daemon.alice, 1).await;
    assert_eq!(
        Arc::strong_count(&daemon.alice),
        1,
        "a task of the stopped user's WebSocket still holds her store"
    );
    daemon.stop().await;
}

/// A `users disable` whose client goes away mid-command (Ctrl-C of the
/// CLI) still runs to its end (bead mimid-hehk.96): the daemon lets the
/// user go, so nothing of the daemon's keeps alice's loops running.
///
/// The hold is a guard of alice's own: the daemon's stop waits for it,
/// and its `closed` is the event that the command is under way. The
/// client then half-closes; hyper, which takes EOF as the connection's
/// end, closes the socket, and that EOF at the client is the event that
/// the request's handler was dropped. Only then is the guard let go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disable_whose_client_goes_away_still_lets_the_user_go() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, live, _) = start(dir.path(), &["alice", "bob"], "").await;
    let guard = daemon.alice.connections().hold().unwrap();

    let body = r#"{"name":"alice"}"#;
    let request = format!(
        "POST /mimid/users/disable HTTP/1.1\r\nHost: {}\r\n\
         Authorization: Bearer {}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        daemon.addr,
        daemon.token().trim(),
        body.len(),
    );
    let mut client = tokio::net::TcpStream::connect(daemon.addr).await.unwrap();
    client.write_all(request.as_bytes()).await.unwrap();
    // The daemon has begun the stop: it waits for the guard now.
    guard.closed().await;
    // The client goes away; the server's end of the socket is the event
    // that hyper dropped the handler.
    client.shutdown().await.unwrap();
    let mut rest = Vec::new();
    let _ = client.read_to_end(&mut rest).await;
    assert!(rest.is_empty(), "{}", String::from_utf8_lossy(&rest));
    drop(guard);

    // A second disable waits its turn behind the first, so once it
    // returns the first has run to its end, or was cut short.
    run(&live, &["disable", "alice"]).await.unwrap();
    assert_eq!(
        Arc::strong_count(&daemon.alice),
        1,
        "alice's loops still run, though the table says she is disabled"
    );
    daemon.stop().await;
}

/// A `users disable` does not wait for an upload of the user's whose
/// body has stopped arriving (bead mimid-hehk.102): the body's read is
/// cut, the upload answers 400, and the command returns with the daemon
/// holding nothing of the user's, so the operator's other commands,
/// which wait behind it, are not held up by the user's client.
///
/// The upload asks `Expect: 100-continue`, so hyper's `100 Continue`
/// is the event that the handler, past the guard that holds alice's
/// store, has begun to read the body; none of it is ever sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disable_cuts_an_upload_whose_body_has_stalled() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, live, passwords) = start(dir.path(), &["alice", "bob"], "").await;
    let alice = Client::connect(&daemon.base(), &passwords[0]).await;

    let request = format!(
        "POST /jmap/upload/{}/ HTTP/1.1\r\nHost: {}\r\n\
         Authorization: Bearer {}\r\nContent-Type: text/plain\r\n\
         Expect: 100-continue\r\nContent-Length: 100\r\n\r\n",
        alice.account, daemon.addr, passwords[0],
    );
    let mut upload =
        tokio::io::BufReader::new(tokio::net::TcpStream::connect(daemon.addr).await.unwrap());
    upload
        .get_mut()
        .write_all(request.as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    upload.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("HTTP/1.1 100"), "{line}");

    // Before the fix this waited for the body for as long as the client
    // chose to send none.
    run(&live, &["disable", "alice"]).await.unwrap();
    assert_eq!(
        Arc::strong_count(&daemon.alice),
        1,
        "a task of the daemon still holds alice's store"
    );
    let mut rest = String::new();
    let _ = upload.read_to_string(&mut rest).await;
    assert!(rest.contains("HTTP/1.1 400"), "{rest:?}");
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_password_replaced_through_the_daemon_works_and_the_old_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, live, passwords) = start(dir.path(), &["alice"], "").await;
    let old = &passwords[0];
    let irc = daemon.irc.unwrap();
    let (mut open, _) = Irc::register(irc, old, "alice", &[]).await;

    let out = run(&live, &["password", "alice"]).await.unwrap();
    let new = shown(&out);
    assert_ne!(&new, old);
    assert_eq!(session_status(&daemon.base(), old).await, 401);
    assert_eq!(session_status(&daemon.base(), &new).await, 200);
    assert_eq!(irc_answer(irc, old, "alice").await, "464");
    assert_eq!(irc_answer(irc, &new, "alice").await, "001");
    // The connection the old one opened closes, as for any revoked
    // credential (docs/design/frontend-auth.md §3.7).
    assert!(open.closes().await);
    daemon.stop().await;
}

/// The users endpoint's one check (AGENTS.md security table): the
/// operator's agent token, on the plain loopback listener. Each refusal
/// is shown by `disable alice` not having happened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_operator_token_on_the_loopback_listener_is_let_in() {
    let dir = tempfile::tempdir().unwrap();
    let tls = format!(
        "[jmap]\nlisten_tls = \"127.0.0.1:0\"\n\
         [tls]\nsource = \"files\"\nnames = [\"localhost\"]\n\
         [tls.files]\ncert = \"{}\"\nkey = \"{}\"\n",
        fixture("server.pem").display(),
        fixture("server.key").display(),
    );
    let (_server, daemon, _live, passwords) = start(dir.path(), &["alice", "bob"], &tls).await;
    let disable = |base: &str| format!("{base}/mimid/users/disable");
    let body = serde_json::json!({ "name": "alice" }).to_string();
    let plain = reqwest::Client::new();
    let ask = |credential: Option<String>| {
        let mut request = plain
            .post(disable(&daemon.base()))
            .header("content-type", "application/json")
            .body(body.clone());
        if let Some(credential) = credential {
            request = request.bearer_auth(credential);
        }
        async move { request.send().await.unwrap().status().as_u16() }
    };
    // No credential, a wrong token, and app passwords (alice's own, and
    // bob's) are each refused.
    assert_eq!(ask(None).await, 401);
    assert_eq!(ask(Some("not-the-token".to_owned())).await, 401);
    assert_eq!(ask(Some(passwords[0].clone())).await, 401);
    assert_eq!(ask(Some(passwords[1].clone())).await, 401);
    // The right operator token on a Host the listener does not answer
    // to: 421, before the credential is looked at, and no change.
    let wrong_host = plain
        .post(disable(&daemon.base()))
        .header(reqwest::header::HOST, "attacker.example")
        .header("content-type", "application/json")
        .bearer_auth(daemon.token().trim())
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_host.status().as_u16(), 421);
    assert_eq!(session_status(&daemon.base(), &passwords[0]).await, 200);
    // The operator token on the TLS listener: the path is not there.
    let ca = std::fs::read(fixture("ca.pem")).unwrap();
    let https = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca).unwrap())
        .build()
        .unwrap();
    let port = daemon.https.unwrap().port();
    let status = https
        .post(disable(&format!("https://localhost:{port}")))
        .header("content-type", "application/json")
        .bearer_auth(daemon.token().trim())
        .body(body.clone())
        .send()
        .await
        .unwrap()
        .status();
    assert!(!status.is_success(), "{status}");
    // The status request has the same one check (bead mimid-hehk.266):
    // refused for each wrong identity, and absent from the TLS listener.
    let status_at = |base: &str| format!("{base}/mimid/users/status");
    let get_status = |credential: Option<String>| {
        let mut request = plain.get(status_at(&daemon.base()));
        if let Some(credential) = credential {
            request = request.bearer_auth(credential);
        }
        async move {
            let answer = request.send().await.unwrap();
            (answer.status().as_u16(), answer.text().await.unwrap())
        }
    };
    for credential in [
        None,
        Some("not-the-token".to_owned()),
        Some(passwords[0].clone()),
        Some(passwords[1].clone()),
    ] {
        let (status, body) = get_status(credential).await;
        assert_eq!(status, 401, "{body}");
        assert!(!body.contains("not_running"), "{body}");
    }
    let tls_status = https
        .get(status_at(&format!("https://localhost:{port}")))
        .bearer_auth(daemon.token().trim())
        .send()
        .await
        .unwrap()
        .status();
    assert!(!tls_status.is_success(), "{tls_status}");
    let (status, body) = get_status(Some(daemon.token().trim().to_owned())).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({ "not_running": [] })
    );
    // None of them disabled alice.
    assert_eq!(session_status(&daemon.base(), &passwords[0]).await, 200);
    // The operator token on the loopback listener is let in; a malformed
    // body is refused after it.
    assert_eq!(ask(Some(daemon.token().trim().to_owned())).await, 200);
    assert_eq!(session_status(&daemon.base(), &passwords[0]).await, 401);
    let malformed = plain
        .post(disable(&daemon.base()))
        .header("content-type", "application/json")
        .bearer_auth(daemon.token().trim())
        .body(r#"{"name": "bob", "extra": 1}"#)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(malformed, 400);
    assert_eq!(session_status(&daemon.base(), &passwords[1]).await, 200);
    daemon.stop().await;
}

/// With no address to ask the daemon at (`listen` on port 0, or none),
/// a write is refused, naming why, and the hub is not asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_with_no_address_to_ask_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (server, daemon, live, _) = start(dir.path(), &["alice"], "").await;
    let mut unreachable = live.clone();
    unreachable.listen = Some("127.0.0.1:0".parse().unwrap());
    let refused = run(&unreachable, &["add", "bob"]).await.unwrap_err();
    assert!(matches!(refused, UsersError::DaemonRunning(_)), "{refused}");
    assert!(refused.to_string().contains("listen"), "{refused}");
    assert!(server.store.account_of_user(BOB).await.unwrap().is_none());
    assert!(matches!(
        run(&unreachable, &["disable", "alice"]).await,
        Err(UsersError::DaemonRunning(_))
    ));
    daemon.stop().await;
}

/// A request holding a guard of the user's until it is let go must not
/// hold `users disable` up: the user's stop is sent before the
/// connections are closed and waited for (bead mimid-hehk.241).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_stop_sends_the_signal_before_it_waits_for_connection_guards() {
    const WAIT: std::time::Duration = std::time::Duration::from_secs(60);

    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, live, _) = start(dir.path(), &["alice"], "").await;
    let store = Arc::clone(&daemon.alice);
    let guard = store.connections().hold().unwrap();
    let request = tokio::spawn(async move {
        // A long-lived request ends at the stop, not at the close: it
        // ends only if the stop came first.
        guard.closed().await;
        let stopping = store.stopping();
        drop(guard);
        stopping
    });
    let stopped = tokio::time::timeout(WAIT, run(&live, &["disable", "alice"]))
        .await
        .expect("the user's stop deadlocked on a request's guard")
        .unwrap();
    assert!(
        stopped.contains("stopped it and closed its connections"),
        "{stopped}"
    );
    assert!(
        request.await.unwrap(),
        "the user's stop was not sent before its connections were closed"
    );
    daemon.stop().await;
}

/// Bead mimid-hehk.131: a Web Push send still waiting for its push
/// service when the user is stopped is aborted with the user's tasks,
/// so the service's 410 cannot unregister the subscription after the
/// stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_stop_leaves_no_push_to_unregister() {
    use common::webpush::{ClientKeys, FakePushService};

    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, live, passwords) =
        start_with_invites(dir.path(), &["alice", "bob"], "any", "").await;
    let [alice_pw, bob_pw] = <[String; 2]>::try_from(passwords).unwrap();
    let irc = daemon.irc.unwrap();
    let mut service = FakePushService::start(410).await;
    service.hold();
    let pushes = Arc::clone(
        daemon
            .pushes
            .as_ref()
            .expect("a front end pushes, so the daemon has subscriptions"),
    );
    assert_eq!(
        pushes.user(),
        daemon.alice.tenant().user_id(),
        "the first user's subscriptions are alice's"
    );

    // alice's subscription, made with her app password.
    let (mut alice_irc, _) = Irc::register(
        irc,
        &alice_pw,
        "alice",
        &["message-tags", "server-time", "soju.im/webpush"],
    )
    .await;
    let endpoint = format!("http://{}/push/alice", service.addr);
    alice_irc
        .send(&format!(
            "WEBPUSH REGISTER {endpoint} {}",
            ClientKeys::new().register_keys()
        ))
        .await;
    assert_eq!(
        alice_irc.until_command("WEBPUSH").await.params,
        ["REGISTER", endpoint.as_str()]
    );
    drop(alice_irc);

    // bob's message pushes; the fake service holds its answer.
    let (mut bob_irc, _) = Irc::register(irc, &bob_pw, "bob", &[]).await;
    bob_irc.send("PRIVMSG alice@a.example :wake up").await;
    service.next().await;
    assert_eq!(pushes.list("irc").unwrap().len(), 1);

    // Registered before the release, so an unregister after the stop
    // is an event this test sees.
    let changed = pushes.changed().notified();
    tokio::pin!(changed);
    changed.as_mut().enable();
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        run(&live, &["disable", "alice"]),
    )
    .await
    .expect("the user's stop waited for a push")
    .unwrap();
    assert!(
        out.contains("stopped it and closed its connections"),
        "{out}"
    );
    service.release();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(10), changed)
            .await
            .is_err(),
        "a push unregistered the subscription after the user's stop"
    );
    assert_eq!(
        pushes.list("irc").unwrap().len(),
        1,
        "the push service's 410 was answered after the stop"
    );
    drop(bob_irc);
    daemon.stop().await;
}

/// The inode of the socket bound to loopback `port` in /proc/net/tcp.
#[cfg(target_os = "linux")]
fn tcp_inode_on(port: u16) -> Option<u64> {
    let table = std::fs::read_to_string("/proc/net/tcp").ok()?;
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let local = fields.get(1)?;
        let hex_port = local.rsplit(':').next()?;
        if u16::from_str_radix(hex_port, 16).ok()? != port {
            return None;
        }
        fields.get(9)?.parse().ok()
    })
}

/// Bead mimid-hehk.131: a client that accepts a DCC offer and does not
/// read does not keep the user's store or its connection past
/// `users disable`, and the stop does not wait for the transfer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_user_stop_does_not_wait_for_a_stalled_dcc_transfer() {
    use tokio::io::AsyncReadExt as _;

    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, live, passwords) = start(dir.path(), &["alice", "bob"], "").await;
    let [alice_pw, _bob_pw] = <[String; 2]>::try_from(passwords).unwrap();
    let jmap = Client::connect(&daemon.base(), &alice_pw).await;
    let (mut alice_irc, _) = Irc::register(
        daemon.irc.unwrap(),
        &alice_pw,
        "alice",
        &["message-tags", "server-time", "echo-message"],
    )
    .await;

    // A room with an attachment of the largest size the agent hands
    // out, made the way attachments are made.
    let chat = jmap
        .create(
            "Chat",
            serde_json::json!({"kind": "group", "name": "files", "memberIds": []}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let content = vec![b'x'; mimid_agent_store::blobs::MAX_ATTACHMENT_LEN];
    let url = jmap.session["uploadUrl"]
        .as_str()
        .unwrap()
        .replace("{accountId}", &jmap.account);
    let uploaded: serde_json::Value = serde_json::from_slice(
        &jmap
            .http
            .post(url)
            .bearer_auth(&alice_pw)
            .header("content-type", "application/octet-stream")
            .body(content.clone())
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let blob = uploaded["blobId"].as_str().unwrap().to_owned();
    jmap.create(
        "Message",
        serde_json::json!({"chatId": chat, "body": "here it is",
            "sentAt": "2026-11-29T12:00:00Z",
            "attachments": [{"blobId": blob, "filename": "big.bin",
            "contentType": "application/octet-stream", "size": content.len(),
            "sha256": blob.strip_prefix('s').unwrap()}]}),
    )
    .await;
    alice_irc.send("JOIN #files").await;
    let shown = alice_irc
        .until("the message with the attachment", |m| {
            m.command == "PRIVMSG" && m.text().contains("here it is")
        })
        .await;
    let msgid = shown.tags["msgid"].clone();
    alice_irc.send(&format!("MIMID dcc #files {msgid}")).await;
    let offer = loop {
        let msg = alice_irc.line().await;
        if msg.command == "PRIVMSG" && msg.text().contains("DCC SEND") {
            break msg;
        }
        assert!(
            !(msg.command == "NOTICE" && msg.source.starts_with("*mimid!")),
            "the service answered instead of offering: {msg:#?}"
        );
    };
    let body = offer.text().trim_matches('\x01').to_owned();
    let mut parts = body.split_whitespace();
    assert_eq!(parts.next(), Some("DCC"));
    assert_eq!(parts.next(), Some("SEND"));
    let _name = parts.next();
    let host: u32 = parts.next().unwrap().parse().unwrap();
    let port: u16 = parts.next().unwrap().parse().unwrap();
    let address = std::net::SocketAddr::from((std::net::Ipv4Addr::from(host), port));
    assert!(address.ip().is_loopback(), "local to this host: {address}");

    // Accept and take one octet, so the transfer is in flight, then
    // stop reading and keep the connection open.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(16 * 1024).unwrap();
    let mut stream = socket.connect(address).await.unwrap();
    let mut octet = [0u8; 1];
    stream.read_exact(&mut octet).await.unwrap();
    // The transfer is still on its way: the server has not closed.
    match stream.try_read(&mut octet) {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(0) => panic!("the transfer ended before the user's stop"),
        Ok(_) => {}
        Err(error) => panic!("the transfer failed before the user's stop: {error}"),
    }
    // The accepted socket the transfer is writing to, by its inode: a
    // task that outlives the stop still holds it, and reading the
    // client's side would only let that task finish.
    #[cfg(target_os = "linux")]
    let transfer_socket = {
        let inode = tcp_inode_on(port).expect("the accepted DCC socket");
        assert!(
            common::socket_inodes().contains(&inode),
            "the accepted DCC socket is not this process's"
        );
        inode
    };

    let out = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        run(&live, &["disable", "alice"]),
    )
    .await
    .expect("the user's stop waited for the stalled transfer");
    let out = out.unwrap();
    assert!(
        out.contains("stopped it and closed its connections"),
        "{out}"
    );
    assert_eq!(
        Arc::strong_count(&daemon.alice),
        1,
        "the stalled DCC transfer kept alice's store after her stop"
    );
    // And the transfer's socket is gone with it: the task does not
    // outlive the user's stop.
    #[cfg(target_os = "linux")]
    assert!(
        !common::socket_inodes().contains(&transfer_socket),
        "the DCC transfer's socket outlived the user's stop"
    );
    drop(stream);
    daemon.stop().await;
}
