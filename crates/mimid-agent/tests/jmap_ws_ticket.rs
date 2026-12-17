//! The JMAP WebSocket opened as a browser opens it (bug mimid-1wgh.186;
//! decision mimid-1wgh.195; docs/design/frontend-auth.md §4.2).
//!
//! A browser's WebSocket API cannot set `Authorization`, so before this a
//! browser could not open `/jmap/ws` at all, and a call signal reaches a
//! client no other way. The browser now asks `POST /mimid/ws-ticket` for
//! a ticket over its ordinary authenticated HTTP, and puts it in the
//! upgrade's query: `GET /jmap/ws?ticket=<ticket>`, with its own
//! `Origin`, which must be in `allowed_origins`.
//!
//! Oracles: decision mimid-1wgh.195 (one use, short life, bound to the
//! credential that minted it, `Origin` checked); RFC 6455 §4.1 (a browser
//! always sends `Origin` on the upgrade, and no `Authorization`);
//! draft-atwood-jmap-vtc-wss-00 §`VTCStreamEnable` and §`VTCCallSignal`.
//!
//! The socket lasts no longer than its credential (bug mimid-hehk.95;
//! docs/design/frontend-auth.md §3.7): revoking the password or replacing
//! the token that opened it, or that minted its ticket, closes it.
//!
//! Offline: daemons and a test provider in this process.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::{ALICE, BOB, Running, config, server};
use futures_util::{SinkExt, StreamExt};
use multi::{Enrolled, Multi, enrol, table_config};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

/// The page's origin, as `allowed_origins` names it.
const APP: &str = "http://app.example:3000";

/// The ticket endpoint. INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.195).
const TICKET_PATH: &str = "/mimid/ws-ticket";

type Stream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// `user`'s configuration with the VTC surface on and the page's origin
/// allowed.
fn browser_config(
    server: &common::Server,
    user: &'static str,
    dir: &std::path::Path,
    invites: &str,
) -> mimid_agent::Config {
    let mut config = config(server, user, dir, invites);
    config.jmap.vtc = true;
    config.allowed_origins = vec![APP.to_owned()];
    config
}

/// `POST /mimid/ws-ticket` with `authorization` (none if `None`) and the
/// page's `Origin`: the status and the body.
async fn ask_ticket_at(base: &str, authorization: Option<&str>) -> (u16, Value) {
    let mut request = reqwest::Client::new()
        .post(format!("{base}{TICKET_PATH}"))
        .header("Origin", APP);
    if let Some(authorization) = authorization {
        request = request.header("Authorization", authorization);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let body = response.bytes().await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/// [`ask_ticket_at`] on `daemon`.
async fn ask_ticket(daemon: &Running, authorization: Option<&str>) -> (u16, Value) {
    ask_ticket_at(&daemon.base(), authorization).await
}

/// A ticket minted with the agent token.
async fn ticket(daemon: &Running) -> String {
    let (status, body) = ask_ticket(daemon, Some(&format!("Bearer {}", daemon.token()))).await;
    assert_eq!(status, 200, "{body}");
    body["ticket"]
        .as_str()
        .unwrap_or_else(|| panic!("no ticket in {body}"))
        .to_owned()
}

/// The upgrade a browser sends for `new WebSocket(url, ["jmap"])` from
/// `origin` (none if `None`): `Sec-WebSocket-Protocol: jmap`, never an
/// `Authorization` header, `query` after `/jmap/ws`. The open socket, or
/// the refusal's status.
async fn open_at(
    base: &str,
    addr: std::net::SocketAddr,
    query: &str,
    origin: Option<&str>,
) -> Result<Stream, u16> {
    let url = base.replacen("http://", "ws://", 1) + "/jmap/ws" + query;
    let mut request = tokio_tungstenite::tungstenite::http::Request::builder()
        .uri(&url)
        .header("Host", addr.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .header("Sec-WebSocket-Protocol", "jmap");
    if let Some(origin) = origin {
        request = request.header("Origin", origin);
    }
    match tokio_tungstenite::connect_async(request.body(()).unwrap()).await {
        Ok((socket, response)) => {
            assert_eq!(response.status(), 101);
            assert_eq!(
                response
                    .headers()
                    .get("sec-websocket-protocol")
                    .map(|v| v.to_str().unwrap()),
                Some("jmap"),
                "RFC 8887 §4: the agent must select the jmap subprotocol"
            );
            Ok(socket)
        }
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            Err(response.status().as_u16())
        }
        Err(other) => panic!("the upgrade failed below HTTP: {other}"),
    }
}

/// [`open_at`] on `daemon`.
async fn open(daemon: &Running, query: &str, origin: Option<&str>) -> Result<Stream, u16> {
    open_at(&daemon.base(), daemon.addr, query, origin).await
}

/// The next `@type` `want` frame on `socket` whose `participantId` is
/// `from`. Other frames are skipped. No deadline: a frame that never
/// comes hangs the test and names what it was waiting for.
async fn until_signal(socket: &mut Stream) -> Value {
    eprintln!("waiting for a VTCCallSignal frame");
    loop {
        let frame = socket.next().await.expect("the socket closed").unwrap();
        let Message::Text(text) = frame else {
            continue;
        };
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_ne!(
            value["@type"],
            json!("RequestError"),
            "the socket refused a frame: {value}"
        );
        if value["@type"] == json!("VTCCallSignal") {
            return value;
        }
    }
}

/// The regression test of bug mimid-1wgh.186: a browser opens the socket
/// with a ticket and no `Authorization` header, sends `VTCStreamEnable`,
/// and receives the `VTCCallSignal` of an offer in its call. Before the
/// fix there was no way to: the upgrade answered `401`.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_browser_opens_the_socket_with_a_ticket_and_receives_a_call_signal() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&browser_config(&server, ALICE, dir.path(), "from-allowed")).await;
    let bob = Running::start(&browser_config(&server, BOB, dir.path(), "any")).await;
    let a = alice.client().await;
    let b = bob.client().await;
    let vtc = mimid_agent_jmap::vtc::CAPABILITY;

    // A chat, bob joining at his next sync, and alice's call in it.
    let mut b_chats = b.events().await;
    let contact = a.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let chat = a
        .create(
            "Chat",
            json!({"kind": "group", "name": "calls", "memberIds": [contact]}),
        )
        .await;
    let chat_a = chat["id"].as_str().unwrap().to_owned();
    b_chats.until_changed("Chat").await;
    let created = a
        .call_using(
            &[vtc],
            "VTCCall/set",
            json!({"create": {"k": {
                "callType": "room",
                "mediaTypes": ["audio"],
                "chatId": chat_a,
            }}}),
        )
        .await;
    let call_a = created["created"]["k"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("the call was not made: {created}"))
        .to_owned();

    // bob's page: a ticket over authenticated HTTP, then the socket as a
    // browser opens it.
    let ticket = ticket(&bob).await;
    let mut socket = open(&bob, &format!("?ticket={ticket}"), Some(APP))
        .await
        .unwrap_or_else(|status| panic!("the browser's upgrade was refused: {status}"));
    socket
        .send(Message::Text(
            json!({"@type": "VTCStreamEnable"}).to_string().into(),
        ))
        .await
        .unwrap();

    const OFFER: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=mid:0\r\n";
    let answer = a
        .call_using(
            &[vtc],
            "VTCCall/signal",
            json!({"callId": call_a, "signal": "offer", "sdp": OFFER}),
        )
        .await;
    assert!(answer.get("type").is_none(), "{answer}");
    let got = until_signal(&mut socket).await;
    assert_eq!(got["signal"], json!("offer"), "{got}");
    assert_eq!(got["sdp"], json!(OFFER), "{got}");

    alice.stop().await;
    bob.stop().await;
}

/// Every way a ticket upgrade is refused (decision mimid-1wgh.195), each
/// showing a wrong identity rejected (AGENTS.md "Security invariants").
/// One daemon; no call is needed to be refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ticket_upgrade_is_refused_unless_everything_holds() {
    use mimid_agent_store::credentials::tickets::{TICKET_LEN, TICKET_LIFETIME};
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&browser_config(&server, ALICE, dir.path(), "from-allowed")).await;
    let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();

    // No ticket, and no Authorization: 401, as before.
    assert_eq!(open(&alice, "", Some(APP)).await.err(), Some(401));
    assert_eq!(open(&alice, "?ticket=", Some(APP)).await.err(), Some(401));

    // A ticket nobody minted, of the right form: 401, and counted against
    // the source like a wrong password (credentials::limits). A login
    // first, which makes the limiter forget the two failures above; then
    // `first` false says it counted the forged ticket.
    ticket(&alice).await;
    let forged = "A".repeat(TICKET_LEN);
    assert_eq!(
        open(&alice, &format!("?ticket={forged}"), Some(APP))
            .await
            .err(),
        Some(401)
    );
    assert!(
        !alice.credentials.limiter().failed(loopback, None).first,
        "a wrong ticket must count as a failed login"
    );

    // A good ticket opens it once; the second use is refused.
    let once = ticket(&alice).await;
    let socket = open(&alice, &format!("?ticket={once}"), Some(APP))
        .await
        .unwrap();
    drop(socket);
    assert_eq!(
        open(&alice, &format!("?ticket={once}"), Some(APP))
            .await
            .err(),
        Some(401),
        "a ticket must be good once"
    );

    // A ticket one character off: 401, and the real one still works.
    let real = ticket(&alice).await;
    let mut wrong = real.clone().into_bytes();
    wrong[0] = if wrong[0] == b'A' { b'B' } else { b'A' };
    let wrong = String::from_utf8(wrong).unwrap();
    assert_eq!(
        open(&alice, &format!("?ticket={wrong}"), Some(APP))
            .await
            .err(),
        Some(401)
    );

    // From an Origin not in allowed_origins, or with none: 403, and the
    // ticket is not spent, so the right page can still use it.
    for origin in [Some("http://evil.example"), Some("null"), None] {
        assert_eq!(
            open(&alice, &format!("?ticket={real}"), origin).await.err(),
            Some(403),
            "{origin:?}"
        );
    }
    open(&alice, &format!("?ticket={real}"), Some(APP))
        .await
        .unwrap();

    // Expired: the daemon's ticket clock is moved past the lifetime, no
    // sleeping. The clock is put back after.
    let start = Instant::now();
    let offset = Arc::new(AtomicU64::new(0));
    let read = Arc::clone(&offset);
    alice.credentials.tickets().set_clock(Arc::new(move || {
        start + Duration::from_secs(read.load(Ordering::SeqCst))
    }));
    let stale = ticket(&alice).await;
    offset.store(TICKET_LIFETIME.as_secs(), Ordering::SeqCst);
    assert_eq!(
        open(&alice, &format!("?ticket={stale}"), Some(APP))
            .await
            .err(),
        Some(401),
        "an expired ticket must be refused"
    );
    alice
        .credentials
        .tickets()
        .set_clock(Arc::new(Instant::now));

    // Minting needs a credential: none, a wrong one.
    assert_eq!(ask_ticket(&alice, None).await.0, 401);
    assert_eq!(
        ask_ticket(&alice, Some(&format!("Bearer {}x", alice.token())))
            .await
            .0,
        401
    );

    // An app password's ticket, the password revoked by the CLI before
    // the ticket is used: refused at once, not when the ticket expires.
    let (_, password) = alice
        .store_credentials()
        .await
        .add("browser", "cli")
        .await
        .unwrap();
    let (status, body) = ask_ticket(&alice, Some(&format!("Bearer {}", password.shown()))).await;
    assert_eq!(status, 200, "{body}");
    let revoked = body["ticket"].as_str().unwrap().to_owned();
    alice
        .store_credentials()
        .await
        .revoke("browser", "cli")
        .await
        .unwrap();
    assert_eq!(
        open(&alice, &format!("?ticket={revoked}"), Some(APP))
            .await
            .err(),
        Some(401),
        "a revoked credential's ticket must be refused"
    );

    // The header path is unchanged for a client that can send one: no
    // Origin, no ticket.
    let url = alice.base().replacen("http://", "ws://", 1) + "/jmap/ws";
    let request = tokio_tungstenite::tungstenite::http::Request::builder()
        .uri(&url)
        .header("Host", alice.addr.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .header("Sec-WebSocket-Protocol", "jmap")
        .header("Authorization", format!("Bearer {}", alice.token()))
        .body(())
        .unwrap();
    tokio_tungstenite::connect_async(request).await.unwrap();

    alice.stop().await;
}

/// The upgrade a client that can set headers sends: `authorization` in
/// `Authorization`, no `Origin`, no ticket.
async fn open_with(daemon: &Running, authorization: &str) -> Stream {
    let url = daemon.base().replacen("http://", "ws://", 1) + "/jmap/ws";
    let request = tokio_tungstenite::tungstenite::http::Request::builder()
        .uri(&url)
        .header("Host", daemon.addr.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .header("Sec-WebSocket-Protocol", "jmap")
        .header("Authorization", authorization)
        .body(())
        .unwrap();
    tokio_tungstenite::connect_async(request).await.unwrap().0
}

/// Sends a `Core/echo` request on `socket` and returns what comes back
/// first: `Ok` with the `Response`, or `Err` with the Close frame's code
/// and reason (`None` if the socket ended without one). No deadline: the
/// agent always answers one or the other.
async fn echo(socket: &mut Stream) -> Result<Value, Option<(u16, String)>> {
    let sent = socket
        .send(Message::Text(
            json!({
                "@type": "Request",
                "id": "probe",
                "using": ["urn:ietf:params:jmap:core"],
                "methodCalls": [["Core/echo", {"probe": 1}, "c0"]],
            })
            .to_string()
            .into(),
        ))
        .await;
    if sent.is_err() {
        return Err(None);
    }
    loop {
        match socket.next().await {
            Some(Ok(Message::Text(text))) => {
                let value: Value = serde_json::from_str(&text).unwrap();
                if value["@type"] == json!("Response") {
                    return Ok(value);
                }
            }
            Some(Ok(Message::Close(frame))) => {
                return Err(frame.map(|f| (u16::from(f.code), f.reason.to_string())));
            }
            Some(Ok(_)) => {}
            None | Some(Err(_)) => return Err(None),
        }
    }
}

/// The regression test of bug mimid-hehk.95: revoking an app password
/// closes the sockets it opened, with its own header and through a ticket
/// it minted, and leaves a socket of another password working.
///
/// Oracles: docs/design/frontend-auth.md §3.7 (a revocation ends what the
/// credential opened); RFC 8887 §4.2 (1008 Policy Violation when the
/// credentials go). The revocation is the daemon's own table's, which
/// ticks its change signal before `revoke` returns, so a request sent
/// after it must meet the Close: an answer is the bug, seen rather than
/// waited out.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn revoking_a_password_closes_the_sockets_it_opened() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&browser_config(&server, ALICE, dir.path(), "any")).await;
    let (_, phone) = alice.credentials.add("phone", "test").await.unwrap();
    let (_, laptop) = alice.credentials.add("laptop", "test").await.unwrap();

    let mut by_header = open_with(&alice, &format!("Bearer {}", phone.shown())).await;
    let (status, body) = ask_ticket(&alice, Some(&format!("Bearer {}", phone.shown()))).await;
    assert_eq!(status, 200, "{body}");
    let ticket = body["ticket"].as_str().unwrap().to_owned();
    let mut by_ticket = open(&alice, &format!("?ticket={ticket}"), Some(APP))
        .await
        .unwrap();
    let mut other = open_with(&alice, &format!("Bearer {}", laptop.shown())).await;
    // All three answer while the password stands.
    for socket in [&mut by_header, &mut by_ticket, &mut other] {
        echo(socket).await.unwrap();
    }

    alice.credentials.revoke("phone", "test").await.unwrap();
    let closed = Err(Some((1008, "credential revoked".to_owned())));
    assert_eq!(
        echo(&mut by_header).await,
        closed,
        "the socket the revoked password opened must close, not answer"
    );
    assert_eq!(
        echo(&mut by_ticket).await,
        closed,
        "the socket a ticket of the revoked password opened must close, not answer"
    );
    let answer = echo(&mut other)
        .await
        .expect("another password's socket stays open");
    assert_eq!(
        answer["methodResponses"],
        json!([["Core/echo", {"probe": 1}, "c0"]])
    );

    alice.stop().await;
}

/// Replacing the agent token (`rotate-token`) closes the sockets the old
/// token opened, with its header and through a ticket it minted (bug
/// mimid-hehk.95; docs/design/frontend-auth.md §3.4, §3.7). The new
/// token is set on the daemon's own table, as the CLI's write is read
/// back by it, so the signal has ticked before the probe is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn rotating_the_token_closes_the_sockets_it_opened() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&browser_config(&server, ALICE, dir.path(), "any")).await;
    let mut by_header = open_with(&alice, &format!("Bearer {}", alice.token())).await;
    let ticket = ticket(&alice).await;
    let mut by_ticket = open(&alice, &format!("?ticket={ticket}"), Some(APP))
        .await
        .unwrap();
    echo(&mut by_header).await.unwrap();
    echo(&mut by_ticket).await.unwrap();

    // On the blocking pool: the write waits for the write gate by
    // blocking, as the CLI's does.
    let logins = Arc::clone(alice.credentials.logins());
    tokio::task::spawn_blocking(move || logins.set_operator_token(b"a-new-agent-token"))
        .await
        .unwrap()
        .unwrap();
    let closed = Err(Some((1008, "credential revoked".to_owned())));
    assert_eq!(
        echo(&mut by_header).await,
        closed,
        "the old token's socket must close, not answer"
    );
    assert_eq!(
        echo(&mut by_ticket).await,
        closed,
        "the socket of the old token's ticket must close, not answer"
    );

    alice.stop().await;
}

/// Without `allowed_origins` no page may use a ticket at all: the agent
/// has said no browser is welcome, so every ticket upgrade is `403`.
#[tokio::test]
async fn with_no_allowed_origins_a_ticket_opens_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Running::start(&config(&server, ALICE, dir.path(), "from-allowed")).await;
    let ticket = ticket(&alice).await;
    assert_eq!(
        open(&alice, &format!("?ticket={ticket}"), Some(APP))
            .await
            .err(),
        Some(403)
    );
    alice.stop().await;
}

/// Bug mimid-hehk.76: the ticket cap is per user, not per agent. One
/// user's browser filling its cap is refused without spending another
/// user's tickets: the other user of the same daemon still mints and
/// redeems, and the first user's tickets still open her sockets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_users_unused_tickets_do_not_take_another_users() {
    use mimid_agent_store::credentials::tickets::MAX_TICKETS;

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(
        &server,
        dir.path(),
        &format!("allowed_origins = [\"{APP}\"]"),
    );
    let daemon = Multi::start(&config).await;
    let base = daemon.base();

    // Freeze the ticket clock so a slow run cannot expire Alice's tickets
    // before she fills her cap.
    let start = Instant::now();
    daemon.logins.tickets().set_clock(Arc::new(move || start));

    // Alice's browser fills its cap; the next mint is 429.
    let mut alice_ticket = None;
    for _ in 0..MAX_TICKETS {
        let (status, body) =
            ask_ticket_at(&base, Some(&format!("Bearer {}", alice.password))).await;
        assert_eq!(status, 200, "{body}");
        if alice_ticket.is_none() {
            alice_ticket = Some(body["ticket"].as_str().unwrap().to_owned());
        }
    }
    let (status, _) = ask_ticket_at(&base, Some(&format!("Bearer {}", alice.password))).await;
    assert_eq!(status, 429, "a user past the cap must be refused");

    // Bob's ticket does not count against Alice's cap: he mints and
    // redeems his.
    let (status, body) = ask_ticket_at(&base, Some(&format!("Bearer {}", bob.password))).await;
    assert_eq!(status, 200, "{body}");
    let bobs = body["ticket"].as_str().unwrap().to_owned();
    let socket = open_at(&base, daemon.addr, &format!("?ticket={bobs}"), Some(APP))
        .await
        .unwrap_or_else(|status| panic!("bob's ticket was refused: {status}"));
    drop(socket);

    // Alice's tickets were not Bob's to spend: one still opens her
    // socket.
    let socket = open_at(
        &base,
        daemon.addr,
        &format!("?ticket={}", alice_ticket.unwrap()),
        Some(APP),
    )
    .await
    .unwrap_or_else(|status| panic!("alice's ticket was refused: {status}"));
    drop(socket);

    daemon.stop().await;
}
