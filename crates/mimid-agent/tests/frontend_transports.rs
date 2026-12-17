//! The front-end protocol's transports besides the default socket (beads
//! mimid-wmdj.1.10, mimid-wmdj.1.14, mimid-wmdj.1.15; decisions
//! mimid-1wgh.273 as Mark reviewed it, mimid-1wgh.334 as Mark decided and
//! revised it, mimid-1wgh.340): a configured socket path, plain TCP on
//! loopback, TLS, and the WebSocket at `/mimid/frontend` on its own TLS
//! listener and on `[jmap] listen_tls`, each over a real daemon.
//!
//! Oracles: the protocol's messages are mimid-frontend's, whose fixtures
//! are hand-encoded; the hello without a credential is a CBOR map written
//! out here, as tests/frontend_socket.rs writes it. The TLS client
//! trusts only the test CA (tests/fixtures/tls). The WebSocket refusals
//! are the HTTP status of the upgrade, read by tokio-tungstenite, not by
//! the agent's code; the socket's file is read from the file system.
//!
//! Every wait is on the connection itself (its answer or its close),
//! bounded by a timeout that fails the test (bead mimid-67e0).

#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use common::{ALICE, Running, config_toml, fixture, server, tls_client_config};
use futures::{SinkExt, StreamExt};
use mimid_agent::frontend_socket::{SocketError, WEBSOCKET_PATH};
use mimid_agent::{Config, ConfigError, Daemon, StartError};
use mimid_agent_store::api::StoreApi;
use mimid_frontend::cbor::{self, Value};
use mimid_frontend::frame;
use mimid_frontend::result::AnswerResult;
use mimid_frontend::{
    AgentMessage, ErrorCode, FrontEndHello, FrontEndMessage, Op, Secret, VERSION,
};
use mimid_frontend_client::{Client, Config as ClientConfig, ConnectError, Transport};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

/// The longest any one wait here takes before the test fails.
const WAIT: Duration = Duration::from_secs(60);

/// The origin `allowed_origins` lists in these tests.
const ALLOWED_ORIGIN: &str = "http://localhost:5173";

/// The `[tls]` table with the test certificate, whose names cover
/// `localhost`.
fn tls_table() -> String {
    format!(
        "[tls]\nsource = \"files\"\nnames = [\"localhost\"]\n[tls.files]\ncert = \"{}\"\nkey = \"{}\"\n",
        fixture("server.pem").display(),
        fixture("server.key").display()
    )
}

/// alice's configuration with every transport on: the socket, TCP, TLS,
/// and the WebSocket on its own listener and on `[jmap] listen_tls`.
fn every_transport(server: &common::Server, dir: &Path) -> Config {
    Config::parse(&config_toml(
        server,
        ALICE,
        dir,
        "never",
        &format!(
            "allowed_origins = [\"{ALLOWED_ORIGIN}\"]\n\
             [jmap]\nlisten_tls = \"127.0.0.1:0\"\n\
             [frontend]\nenabled = true\nlisten = \"127.0.0.1:0\"\n\
             listen_tls = \"127.0.0.1:0\"\nwebsocket = \"127.0.0.1:0\"\n{}",
            tls_table()
        ),
    ))
    .unwrap()
}

/// Every transport of `alice`, by name.
fn transports(config: &Config, alice: &Running) -> Vec<(&'static str, Transport)> {
    vec![
        (
            "unix",
            Transport::Unix(config.frontend.socket_path(&config.state_dir)),
        ),
        ("tcp", Transport::Tcp(alice.frontend_tcp.unwrap())),
        (
            "tls",
            Transport::Tls {
                address: format!("localhost:{}", alice.frontend_tls.unwrap().port()),
                server_name: "localhost".try_into().unwrap(),
                config: tls_client_config(),
            },
        ),
        ("wss", wss(alice.frontend_ws.unwrap(), ALLOWED_ORIGIN)),
        ("wss-jmap", wss(alice.https.unwrap(), ALLOWED_ORIGIN)),
    ]
}

/// The WebSocket transport to the listener at `addr`, sending `origin`.
fn wss(addr: SocketAddr, origin: &str) -> Transport {
    Transport::WebSocket {
        url: format!("wss://localhost:{}{WEBSOCKET_PATH}", addr.port()),
        tls: tls_client_config(),
        origin: origin.to_owned(),
    }
}

async fn connect(
    transport: Transport,
    instance: &str,
    credential: &str,
) -> Result<Client, ConnectError> {
    tokio::time::timeout(
        WAIT,
        Client::connect(
            ClientConfig::over(transport, "test", instance, credential.as_bytes().to_vec()),
            None,
        ),
    )
    .await
    .expect("the connection is answered in time")
}

/// Oracle: the note's §4.1 conversation is the same over every
/// transport, the WebSocket on its own listener and on `[jmap]
/// listen_tls` alike. Each loads the mirror (the user is the agent's), answers a
/// `Ping`, and answers `*mimid help` with the same lines the socket does;
/// one instance has one connection whatever it came over (decision
/// mimid-1wgh.334 item 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_transport_carries_the_same_conversation() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = every_transport(&server, dir.path());
    let alice = Running::start(&config).await;
    let token = alice.token();

    let mut replies = Vec::new();
    let mut clients = Vec::new();
    for (name, transport) in transports(&config, &alice) {
        let client = connect(transport, name, &token)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(client.state().user, ALICE, "{name}");
        let ping = tokio::time::timeout(WAIT, client.request(Op::Ping))
            .await
            .unwrap();
        assert!(ping.is_ok(), "{name}: {ping:?}");
        let help = tokio::time::timeout(
            WAIT,
            client.request(Op::Service {
                text: "help".to_owned(),
            }),
        )
        .await
        .unwrap()
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .unwrap();
        let lines = mimid_frontend::result::ServiceReply::from_payload(help)
            .unwrap()
            .lines;
        assert!(!lines.is_empty(), "{name}");
        replies.push((name, lines));
        clients.push(client);
    }
    let (_, first) = &replies[0];
    for (name, lines) in &replies {
        assert_eq!(lines, first, "{name} answers as the socket does");
    }

    // The instance "unix" is open on the socket: over TCP it is busy.
    let busy = connect(Transport::Tcp(alice.frontend_tcp.unwrap()), "unix", &token).await;
    assert!(
        matches!(&busy, Err(ConnectError::Refused { code, .. }) if code == "busy"),
        "{busy:?}"
    );
    drop(clients);
    alice.stop().await;
}

/// Oracle: decision mimid-1wgh.264 (the hello's credential is the only
/// gate off the socket) and .274 item 2 (a missing one is unauthorized).
/// Over every transport a wrong credential and a hello with none are
/// answered `unauthorized` and closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_transport_refuses_a_wrong_or_missing_credential() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = every_transport(&server, dir.path());
    let alice = Running::start(&config).await;
    let wrong = format!("{}x", alice.token());

    for (name, transport) in transports(&config, &alice) {
        let refused = connect(transport.clone(), name, &wrong).await;
        assert!(
            matches!(&refused, Err(ConnectError::Refused { code, .. }) if code == "unauthorized"),
            "{name}: {refused:?}"
        );

        // The codec builds no hello without a credential, so this one
        // is written by hand: {"t", "v", "frontEnd", "instance"}.
        let missing = cbor::encode(&Value::Map(vec![
            (Value::Text("t".into()), Value::Text("FrontEndHello".into())),
            (Value::Text("v".into()), Value::Uint(VERSION)),
            (Value::Text("frontEnd".into()), Value::Text("test".into())),
            (Value::Text("instance".into()), Value::Text(name.into())),
        ]));
        let mut raw = Raw::open(&transport).await;
        raw.send(&missing).await;
        match raw.recv().await {
            Some(AgentMessage::Error(e)) => assert_eq!(e.code, ErrorCode::Unauthorized, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
        assert!(raw.recv().await.is_none(), "{name}: the agent closes");
    }
    alice.stop().await;
}

/// The address the strangers of
/// [`strangers_before_their_hello_take_no_front_end_slot`] come from:
/// another loopback address than the front end's 127.0.0.1, so the
/// limiter counts them as another source (Linux answers all of
/// 127.0.0.0/8 on its loopback interface).
const STRANGER: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2));

/// A TLS connection to `addr` as `localhost`, from `from`.
async fn tls_from(
    from: std::net::IpAddr,
    addr: SocketAddr,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::new(from, 0)).unwrap();
    let stream = socket.connect(addr).await.unwrap();
    tokio_rustls::TlsConnector::from(tls_client_config())
        .connect("localhost".try_into().unwrap(), stream)
        .await
        .unwrap()
}

/// Oracle: decision mimid-1wgh.275 as Mark amended it on 2026-12-12
/// (bead mimid-hehk.295). Strangers over TLS and the WebSocket that never
/// send a hello, as many as the agent lets in, hold no front-end slot:
/// a front end with the token still connects over the Unix socket, TCP
/// and TLS. The strangers are opened past every cap, and the test goes
/// on only once the surplus has been answered `rateLimited`, so those
/// let in are known to be held (by the slots before the fix, by the
/// limiter's per-source cap after it), not merely not yet accepted.
/// Then the network's slots are filled by front ends with the token:
/// one more over TLS is answered `rateLimited` after its hello, and the
/// Unix socket, a pool of its own, still lets one in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_before_their_hello_take_no_front_end_slot() {
    use mimid_agent_store::credentials::limits::MAX_UNAUTHENTICATED_PER_SOURCE;
    use mimid_frontend::flow::MAX_CONNECTIONS;

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = every_transport(&server, dir.path());
    let alice = Running::start(&config).await;
    let token = alice.token();

    let held_at_most = MAX_CONNECTIONS.max(MAX_UNAUTHENTICATED_PER_SOURCE);
    let opened = 2 * held_at_most;
    let ws = alice.frontend_ws.unwrap();
    let url = format!("wss://localhost:{}{WEBSOCKET_PATH}", ws.port());
    let mut strangers = Vec::new();
    for n in 0..opened {
        strangers.push(if n % 2 == 0 {
            Raw::Stream(
                Box::new(tls_from(STRANGER, alice.frontend_tls.unwrap()).await),
                frame::Reader::new(),
            )
        } else {
            let stream: Box<dyn Io> = Box::new(tls_from(STRANGER, ws).await);
            let socket = handshake(request(&url, &[("origin", ALLOWED_ORIGIN)]), stream)
                .await
                .unwrap();
            Raw::WebSocket(Box::new(socket))
        });
    }
    {
        let mut answers: futures::stream::FuturesUnordered<_> =
            strangers.iter_mut().map(Raw::recv).collect();
        for _ in 0..opened - held_at_most {
            match answers.next().await.unwrap() {
                Some(AgentMessage::Error(e)) => assert_eq!(e.code, ErrorCode::RateLimited),
                other => panic!("a stranger past the caps is refused: {other:?}"),
            }
        }
    }

    // Held open: the TCP and TLS ones take two of the network's slots.
    let mut clients = Vec::new();
    for (name, transport) in transports(&config, &alice)
        .into_iter()
        .filter(|(name, _)| ["unix", "tcp", "tls"].contains(name))
    {
        let client = connect(transport, &format!("after-strangers-{name}"), &token).await;
        clients.push(client.unwrap_or_else(|e| panic!("{name}: {e}")));
    }

    // The rest of the network's pool, filled by front ends with the
    // token; the strangers, still open, hold none of it.
    for n in 2..MAX_CONNECTIONS {
        let client = connect(
            Transport::Tcp(alice.frontend_tcp.unwrap()),
            &format!("net-{n}"),
            &token,
        )
        .await;
        clients.push(client.unwrap_or_else(|e| panic!("net-{n}: {e}")));
    }
    let (_, tls) = transports(&config, &alice).swap_remove(2);
    let over = connect(tls, "net-over", &token).await;
    assert!(
        matches!(&over, Err(ConnectError::Refused { code, .. }) if code == "rateLimited"),
        "{over:?}"
    );
    let unix = connect(
        Transport::Unix(config.frontend.socket_path(&config.state_dir)),
        "unix-own-pool",
        &token,
    )
    .await;
    assert!(unix.is_ok(), "{:?}", unix.err());
    drop((clients, strangers));
    alice.stop().await;
}

/// Oracle: config.rs's rule, which AGENTS.md's plaintext-on-loopback
/// invariant asks for. `[frontend] listen` off loopback is refused
/// when the file is read, and by `Daemon::start` for a configuration
/// built in code, before anything is bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_tcp_refuses_a_non_loopback_address() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.1:8486"] {
        let parsed = Config::parse(&config_toml(
            &server,
            ALICE,
            dir.path(),
            "never",
            &format!("[frontend]\nlisten = \"{addr}\"\n"),
        ));
        assert!(
            matches!(parsed, Err(ConfigError::FrontendNotLoopback(a)) if a == addr.parse::<SocketAddr>().unwrap()),
            "{addr}: {parsed:?}"
        );
    }
    let mut config = common::config(&server, ALICE, dir.path(), "never");
    config.frontend.listen = Some("0.0.0.0:0".parse().unwrap());
    match Daemon::start(&config).await {
        Err(StartError::Config(ConfigError::FrontendNotLoopback(_))) => {}
        other => panic!("{:?}", other.map(|_| ())),
    }
    // TLS takes any address; it needs [tls].
    let no_tls = Config::parse(&config_toml(
        &server,
        ALICE,
        dir.path(),
        "never",
        "[frontend]\nlisten_tls = \"0.0.0.0:0\"\n",
    ));
    assert!(matches!(no_tls, Err(ConfigError::NoTls(_))), "{no_tls:?}");
}

/// Oracle: the Host check every path of `[jmap] listen_tls` has, and
/// decision mimid-1wgh.334 item 5 as Mark decided it (Origin), on both
/// mounts of the WebSocket (decision mimid-1wgh.340 item 2). A Host that
/// is no name of the listener is `421`, and an upgrade with no Origin or
/// a disallowed one `403`, all before the upgrade; an allowed Origin
/// reaches the hello. mimid-frontend-client sends the Origin it is
/// given, so with a foreign one it is refused `403` too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_websocket_requires_an_allowed_origin_and_host() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = every_transport(&server, dir.path());
    let alice = Running::start(&config).await;
    let token = alice.token();

    for (mount, addr) in [
        ("own", alice.frontend_ws.unwrap()),
        ("jmap", alice.https.unwrap()),
    ] {
        let url = format!("wss://localhost:{}{WEBSOCKET_PATH}", addr.port());
        let upgrade = |headers: &[(&str, &str)]| {
            let request = request(&url, headers);
            async move {
                let stream: Box<dyn Io> =
                    Box::new(common::tls_connect(addr, "localhost").await.unwrap());
                handshake(request, stream).await
            }
        };
        for host in ["evil.example:443", "localhost:1"] {
            assert_eq!(
                upgrade(&[("host", host), ("origin", ALLOWED_ORIGIN)])
                    .await
                    .err(),
                Some(421),
                "{mount}: {host}"
            );
        }
        assert_eq!(upgrade(&[]).await.err(), Some(403), "{mount}: no Origin");
        assert_eq!(
            upgrade(&[("origin", "http://evil.example")]).await.err(),
            Some(403),
            "{mount}: a foreign Origin"
        );
        // The listener's address is a name of it too.
        let by_address = format!("127.0.0.1:{}", addr.port());
        // Each connection names its own instance: the previous one is
        // only dropped, and the agent may not have seen it close yet, so
        // reusing the name could be answered `Busy` (decision
        // mimid-1wgh.266; bead mimid-rb2m).
        for (headers, instance) in [
            (&[("origin", ALLOWED_ORIGIN)][..], "by-name"),
            (
                &[("origin", ALLOWED_ORIGIN), ("host", &by_address)][..],
                "by-address",
            ),
        ] {
            let socket = upgrade(headers).await.expect("upgraded");
            let mut raw = Raw::WebSocket(Box::new(socket));
            raw.send(&hello(&token, &format!("origin-{mount}-{instance}")).encode())
                .await;
            let answer = raw.recv().await;
            assert!(
                matches!(answer, Some(AgentMessage::Hello(_))),
                "{mount} {instance}: {answer:?}"
            );
        }

        let foreign = connect(wss(addr, "http://evil.example"), "foreign", &token).await;
        assert!(
            matches!(
                &foreign,
                Err(ConnectError::WebSocket {
                    status: Some(403),
                    ..
                })
            ),
            "{mount}: {foreign:?}"
        );
    }
    alice.stop().await;
}

/// Bead mimid-hehk.315: the agent answers a WebSocket hello whose frame
/// header announces more than `flow::MAX_HELLO_LEN` (8 KiB, the cap of
/// bead mimid-hehk.277) `tooLarge` before its payload arrives, so an
/// unauthenticated peer cannot make it buffer a 1 MiB frame. The body is
/// never sent: an agent waiting for it would reach its hello timeout
/// instead. A normal hello on a new connection still gets in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_websocket_hello_past_its_limit_is_refused_before_its_body() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = every_transport(&server, dir.path());
    let alice = Running::start(&config).await;
    let token = alice.token();
    let addr = alice.frontend_ws.unwrap();
    let url = format!("wss://localhost:{}{WEBSOCKET_PATH}", addr.port());

    let stream: Box<dyn Io> = Box::new(common::tls_connect(addr, "localhost").await.unwrap());
    let mut socket = handshake(request(&url, &[("origin", ALLOWED_ORIGIN)]), stream)
        .await
        .unwrap();
    let limit = mimid_frontend::flow::MAX_HELLO_LEN as u64;
    assert_eq!(limit, 8 * 1024);
    // A masked client binary frame header (RFC 6455 §5.2) with the
    // 64-bit length form, announcing one octet past the cap, and no body.
    let mut header = vec![0x82, 0x80 | 127];
    header.extend_from_slice(&(limit + 1).to_be_bytes());
    header.extend_from_slice(&[0; 4]);
    socket.get_mut().write_all(&header).await.unwrap();
    let answer = match tokio::time::timeout(WAIT, socket.next()).await.unwrap() {
        Some(Ok(Message::Binary(body))) => AgentMessage::decode(&body).unwrap(),
        other => panic!("the agent answers the header without the body: {other:?}"),
    };
    match answer {
        AgentMessage::Error(error) => assert_eq!(error.code, ErrorCode::TooLarge),
        other => panic!("an oversized hello is tooLarge: {other:?}"),
    }
    assert!(
        matches!(
            tokio::time::timeout(WAIT, socket.next()).await.unwrap(),
            None | Some(Err(_)) | Some(Ok(Message::Close(_)))
        ),
        "the agent closes after the refusal"
    );

    let client = connect(wss(addr, ALLOWED_ORIGIN), "guard-valid", &token)
        .await
        .unwrap();
    assert_eq!(client.state().user, ALICE);
    let pong = tokio::time::timeout(WAIT, client.request(Op::Ping))
        .await
        .unwrap();
    assert!(pong.is_ok(), "{pong:?}");
    drop(client);
    alice.stop().await;
}

/// Oracle: decision mimid-1wgh.334 item 7 as Mark revised it (choice B).
/// With `[jmap] enabled = false`, so no JMAP and no `[jmap] listen_tls`,
/// `websocket` serves the protocol on its own TLS listener: the hello is
/// answered, a `Ping` and `*mimid help` too. That listener serves nothing
/// else: every other path, and another method on the path, is `404`
/// (decision mimid-1wgh.340 item 3), whatever credential is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_websocket_has_its_own_listener_without_jmap() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = Config::parse(&config_toml(
        &server,
        ALICE,
        dir.path(),
        "never",
        &format!(
            "allowed_origins = [\"{ALLOWED_ORIGIN}\"]\n\
             [jmap]\nenabled = false\n\
             [frontend]\nwebsocket = \"127.0.0.1:0\"\n{}",
            tls_table()
        ),
    ))
    .unwrap();
    let alice = Running::start(&config).await;
    assert!(alice.https.is_none(), "no [jmap] listen_tls");
    let own = alice.frontend_ws.unwrap();
    let token = alice.token();

    let client = connect(wss(own, ALLOWED_ORIGIN), "own", &token)
        .await
        .unwrap();
    assert_eq!(client.state().user, ALICE);
    let ping = tokio::time::timeout(WAIT, client.request(Op::Ping))
        .await
        .unwrap();
    assert!(ping.is_ok(), "{ping:?}");
    let help = tokio::time::timeout(
        WAIT,
        client.request(Op::Service {
            text: "help".to_owned(),
        }),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert!(
        !mimid_frontend::result::ServiceReply::from_payload(help)
            .unwrap()
            .lines
            .is_empty()
    );
    drop(client);

    let bearer = format!("Bearer {token}");
    for (method, path) in [
        ("GET", "/"),
        ("GET", "/.well-known/jmap"),
        ("GET", "/mimid/state"),
        ("POST", "/mimid/sync"),
        ("GET", "/mimid/frontend/x"),
        ("POST", WEBSOCKET_PATH),
    ] {
        let answer = https_request(own, method, path, &[("authorization", &bearer)]).await;
        assert!(
            answer.starts_with("HTTP/1.1 404 "),
            "{method} {path}: {answer}"
        );
    }
    alice.stop().await;
}

/// Oracle: decision mimid-1wgh.334 item 7 as Mark decided and revised it.
/// The plain loopback HTTP listener does not serve `/mimid/frontend`: an
/// upgrade there with an allowed Origin and the local token is `404`, as
/// any path it does not route. `websocket` is an address now: the
/// boolean of before is refused when the file is read, and an address
/// without `[tls]` is refused when the file is read and by
/// `Daemon::start`; it needs no `[jmap] listen_tls`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_websocket_is_not_served_on_plain_http() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = every_transport(&server, dir.path());
    let alice = Running::start(&config).await;
    let token = alice.token();
    let plain = alice.addr;
    let url = format!("ws://127.0.0.1:{}{WEBSOCKET_PATH}", plain.port());
    let bearer = format!("Bearer {token}");
    let request = request(
        &url,
        &[("origin", ALLOWED_ORIGIN), ("authorization", &bearer)],
    );
    let stream: Box<dyn Io> = Box::new(tokio::net::TcpStream::connect(plain).await.unwrap());
    assert_eq!(handshake(request, stream).await.err(), Some(404));
    alice.stop().await;

    let parse = |frontend: &str| {
        Config::parse(&config_toml(
            &server,
            ALICE,
            dir.path(),
            "never",
            &format!("allowed_origins = [\"{ALLOWED_ORIGIN}\"]\n[frontend]\n{frontend}\n"),
        ))
    };
    for old in ["websocket = true", "websocket = false"] {
        let refused = parse(old);
        assert!(
            matches!(refused, Err(ConfigError::Parse(_))),
            "{old}: {refused:?}"
        );
    }
    let no_tls = parse("websocket = \"127.0.0.1:0\"");
    assert!(
        matches!(no_tls, Err(ConfigError::NoTls("[frontend] websocket"))),
        "{no_tls:?}"
    );
    let mut config = common::config(&server, ALICE, dir.path(), "never");
    config.frontend.websocket = Some("127.0.0.1:0".parse().unwrap());
    match Daemon::start(&config).await {
        Err(StartError::Config(ConfigError::NoTls("[frontend] websocket"))) => {}
        other => panic!("{:?}", other.map(|_| ())),
    }
}

/// The status line and headers of a raw HTTP/1.1 request over TLS to the
/// listener at `addr`, with `headers` added, read until the agent closes.
async fn https_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> String {
    let mut stream = common::tls_connect(addr, "localhost").await.unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost:{}\r\nOrigin: {ALLOWED_ORIGIN}\r\n\
         Content-Length: 0\r\nConnection: close\r\n",
        addr.port()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    // A peer that closes without close_notify ends the read with an
    // error; what was read before it is the answer.
    let _ = tokio::time::timeout(WAIT, stream.read_to_end(&mut answer))
        .await
        .expect("the agent answers in time");
    String::from_utf8_lossy(&answer).into_owned()
}

/// A WebSocket upgrade request for `url` with `headers` added.
fn request(
    url: &str,
    headers: &[(&str, &str)],
) -> tokio_tungstenite::tungstenite::handshake::client::Request {
    let mut request = url.into_client_request().unwrap();
    for (name, value) in headers {
        request.headers_mut().insert(
            tokio_tungstenite::tungstenite::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    request
}

/// The upgrade of `request` over `stream`: the socket, or the agent's
/// HTTP status when it refuses.
async fn handshake(
    request: tokio_tungstenite::tungstenite::handshake::client::Request,
    stream: Box<dyn Io>,
) -> Result<tokio_tungstenite::WebSocketStream<Box<dyn Io>>, u16> {
    match tokio_tungstenite::client_async(request, stream).await {
        Ok((socket, _)) => Ok(socket),
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            Err(response.status().as_u16())
        }
        Err(other) => panic!("{other}"),
    }
}

/// Oracle: decision mimid-1wgh.273 as Mark reviewed it, and .334 item
/// 2. A configured path is made in its 0700 directory at mode 0600 and
/// served; a directory of another mode is refused, and so is a path a
/// socket is served at already, which is left in place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_configured_socket_path_is_made_checked_and_served() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let run = dir.path().join("run");
    std::fs::create_dir(&run).unwrap();
    let path = run.join("fe.sock");
    let config_for = |run_mode: u32| {
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(run_mode)).unwrap();
        Config::parse(&config_toml(
            &server,
            ALICE,
            dir.path(),
            "never",
            &format!(
                "[frontend]\nenabled = true\npath = \"{}\"\n",
                path.display()
            ),
        ))
        .unwrap()
    };

    match Daemon::start(&config_for(0o755)).await {
        Err(StartError::FrontendSocket(SocketError::StateDirMode { mode, .. })) => {
            assert_eq!(mode, 0o755);
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert!(!path.exists());

    let config = config_for(0o700);
    let alice = Running::start(&config).await;
    let metadata = std::fs::symlink_metadata(&path).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert!(!run.join("fe.tmp").exists());
    assert!(
        !config
            .state_dir
            .join(mimid_frontend::flow::SOCKET_NAME)
            .exists(),
        "the default path is not used"
    );
    let client = connect(Transport::Unix(path.clone()), "one", &alice.token())
        .await
        .unwrap();
    assert_eq!(client.state().user, ALICE);
    drop(client);

    // A second agent, another state directory, the same path: the
    // socket is served, so it is refused and left alone.
    let mut other = config.clone();
    other.state_dir = dir.path().join("other-state");
    match Daemon::start(&other).await {
        Err(StartError::FrontendSocket(SocketError::InUse { .. })) => {}
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert!(
        std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_socket()
    );
    alice.stop().await;
    assert!(!path.exists(), "removed when the daemon stops");

    // A path without enabled, or a relative one, is refused when read.
    for extra in [
        "[frontend]\npath = \"/tmp/x.sock\"\n",
        "[frontend]\nenabled = true\npath = \"x.sock\"\n",
    ] {
        let parsed = Config::parse(&config_toml(&server, ALICE, dir.path(), "never", extra));
        assert!(
            matches!(parsed, Err(ConfigError::Frontend(_))),
            "{extra}: {parsed:?}"
        );
    }
}

/// A hello presenting `credential` as instance `instance`.
fn hello(credential: &str, instance: &str) -> FrontEndMessage {
    FrontEndMessage::Hello(FrontEndHello {
        v: VERSION,
        front_end: "test".to_owned(),
        instance: instance.to_owned(),
        credential: Secret::new(credential.as_bytes().to_vec()),
        extra: Vec::new(),
    })
}

trait Io: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// One connection, frame bodies in and out, over a transport.
enum Raw {
    Stream(Box<dyn Io>, frame::Reader),
    WebSocket(Box<tokio_tungstenite::WebSocketStream<Box<dyn Io>>>),
}

impl Raw {
    async fn open(transport: &Transport) -> Self {
        match transport {
            Transport::Unix(path) => Self::Stream(
                Box::new(tokio::net::UnixStream::connect(path).await.unwrap()),
                frame::Reader::new(),
            ),
            Transport::Tcp(addr) => Self::Stream(
                Box::new(tokio::net::TcpStream::connect(addr).await.unwrap()),
                frame::Reader::new(),
            ),
            Transport::Tls { address, .. } => {
                let addr: SocketAddr = address.replace("localhost", "127.0.0.1").parse().unwrap();
                Self::Stream(
                    Box::new(common::tls_connect(addr, "localhost").await.unwrap()),
                    frame::Reader::new(),
                )
            }
            Transport::WebSocket { url, origin, .. } => {
                let port = url
                    .rsplit_once(':')
                    .and_then(|(_, rest)| rest.split('/').next())
                    .unwrap()
                    .parse::<u16>()
                    .unwrap();
                let addr = SocketAddr::from(([127, 0, 0, 1], port));
                let stream: Box<dyn Io> =
                    Box::new(common::tls_connect(addr, "localhost").await.unwrap());
                let socket = handshake(request(url, &[("origin", origin)]), stream)
                    .await
                    .unwrap();
                Self::WebSocket(Box::new(socket))
            }
            other => panic!("{other:?}"),
        }
    }

    async fn send(&mut self, body: &[u8]) {
        match self {
            Self::Stream(stream, _) => stream
                .write_all(&frame::encode(body).unwrap())
                .await
                .unwrap(),
            Self::WebSocket(socket) => socket
                .send(Message::Binary(body.to_vec().into()))
                .await
                .unwrap(),
        }
    }

    /// The next message, or `None` once the agent has closed.
    async fn recv(&mut self) -> Option<AgentMessage> {
        tokio::time::timeout(WAIT, self.recv_now())
            .await
            .expect("the agent answers or closes in time")
    }

    async fn recv_now(&mut self) -> Option<AgentMessage> {
        let message = match self {
            Self::Stream(stream, reader) => loop {
                if let Some(body) = reader.next_frame().unwrap() {
                    return Some(AgentMessage::decode(&body).unwrap());
                }
                let mut buffer = vec![0; 64 * 1024];
                let n = stream.read(&mut buffer).await.unwrap_or(0);
                if n == 0 {
                    return None;
                }
                reader.push(&buffer[..n]);
            },
            Self::WebSocket(socket) => next_binary(socket).await,
        };
        message.map(|body| AgentMessage::decode(&body).unwrap())
    }
}

/// The next binary message's body; `None` at the close.
async fn next_binary(
    socket: &mut tokio_tungstenite::WebSocketStream<Box<dyn Io>>,
) -> Option<Vec<u8>> {
    loop {
        match socket.next().await {
            None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return None,
            Some(Ok(Message::Binary(body))) => return Some(body.to_vec()),
            Some(Ok(_)) => {}
        }
    }
}
