//! The front-end protocol's transports besides the default socket (beads
//! mimid-wmdj.1.10, mimid-wmdj.1.14; decisions mimid-1wgh.273 as Mark
//! reviewed it, mimid-1wgh.334 as Mark decided it): a configured socket
//! path, plain TCP on loopback, TLS, and the WebSocket at
//! `/mimid/frontend` on `[jmap] listen_tls`, each over a real daemon.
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
/// and the WebSocket on `[jmap] listen_tls`, the one listener it is
/// served on.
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
             listen_tls = \"127.0.0.1:0\"\nwebsocket = true\n{}",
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
        ("wss", wss(alice, ALLOWED_ORIGIN)),
    ]
}

/// The WebSocket transport to `alice`'s `[jmap] listen_tls`, sending
/// `origin`.
fn wss(alice: &Running, origin: &str) -> Transport {
    Transport::WebSocket {
        url: format!(
            "wss://localhost:{}{WEBSOCKET_PATH}",
            alice.https.unwrap().port()
        ),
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
/// transport. Each loads the mirror (the user is the agent's), answers a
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

/// Oracle: http.rs's guard, which the WebSocket shares with every path
/// (Host), and decision mimid-1wgh.334 item 5 as Mark decided it
/// (Origin). A Host that is no name of the listener is `421`, and an
/// upgrade with no Origin or a disallowed one `403`, all before the
/// upgrade; an allowed Origin reaches the hello. mimid-frontend-client
/// sends the Origin it is given, so with a foreign one it is refused
/// `403` too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_websocket_requires_an_allowed_origin_and_host() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let config = every_transport(&server, dir.path());
    let alice = Running::start(&config).await;
    let token = alice.token();
    let https = alice.https.unwrap();
    let url = format!("wss://localhost:{}{WEBSOCKET_PATH}", https.port());

    let upgrade = |headers: &[(&str, &str)]| {
        let request = request(&url, headers);
        async move {
            let stream: Box<dyn Io> =
                Box::new(common::tls_connect(https, "localhost").await.unwrap());
            handshake(request, stream).await
        }
    };
    assert_eq!(
        upgrade(&[("host", "evil.example:443"), ("origin", ALLOWED_ORIGIN)])
            .await
            .err(),
        Some(421)
    );
    assert_eq!(upgrade(&[]).await.err(), Some(403), "no Origin");
    assert_eq!(
        upgrade(&[("origin", "http://evil.example")]).await.err(),
        Some(403),
        "a foreign Origin"
    );
    let socket = upgrade(&[("origin", ALLOWED_ORIGIN)])
        .await
        .expect("upgraded");
    let mut raw = Raw::WebSocket(Box::new(socket));
    raw.send(&hello(&token, "origin").encode()).await;
    assert!(matches!(raw.recv().await, Some(AgentMessage::Hello(_))));

    let foreign = connect(wss(&alice, "http://evil.example"), "foreign", &token).await;
    assert!(
        matches!(
            &foreign,
            Err(ConnectError::WebSocket {
                status: Some(403),
                ..
            })
        ),
        "{foreign:?}"
    );
    alice.stop().await;
}

/// Oracle: decision mimid-1wgh.334 item 7 as Mark decided it. The plain
/// loopback HTTP listener does not serve `/mimid/frontend`: an upgrade
/// there with an allowed Origin and the local token is `404`, as any
/// path it does not route. `websocket` without `[jmap] listen_tls` is
/// refused when the file is read and by `Daemon::start`.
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

    let refused = Config::parse(&config_toml(
        &server,
        ALICE,
        dir.path(),
        "never",
        &format!("allowed_origins = [\"{ALLOWED_ORIGIN}\"]\n[frontend]\nwebsocket = true\n"),
    ));
    assert!(
        matches!(refused, Err(ConfigError::Frontend(_))),
        "{refused:?}"
    );
    let mut config = common::config(&server, ALICE, dir.path(), "never");
    config.frontend.websocket = true;
    match Daemon::start(&config).await {
        Err(StartError::Config(ConfigError::Frontend(_))) => {}
        other => panic!("{:?}", other.map(|_| ())),
    }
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
