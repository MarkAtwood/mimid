//! HTTP listener deadlines (bead mimid-hehk.344): a connection that
//! stalls before or during a request is closed rather than holding its
//! descriptor until the client gives up, while a request and an upgraded
//! WebSocket that are in use are not cut off by the idle timer.
//!
//! The clock is paused for the waits: the deadline is the event, so the
//! runtime jumps to it. Nothing here sleeps.

#![forbid(unsafe_code)]

mod common;

use std::time::Duration;

use common::{ALICE, BOB, Running, config, server};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// mimid-server's request deadline, which the agent's listeners use too.
const REQUEST_WITHIN: Duration = Duration::from_secs(30);
/// The agent HTTPS listener's TLS handshake deadline
/// (`https::HANDSHAKE_WITHIN`).
const HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);

/// What a connection answers before the server closes it. Panics if it
/// is still open a second past `within` on the paused clock, which means
/// the listener missed the deadline that should have closed it.
async fn closed_after<S>(stream: &mut S, within: Duration) -> String
where
    S: AsyncRead + Unpin,
{
    let mut answer = Vec::new();
    let read = tokio::time::timeout(within + Duration::from_secs(1), async {
        let mut buf = [0_u8; 4096];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => answer.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await;
    assert!(
        read.is_ok(),
        "the server kept the connection open past {within:?}"
    );
    String::from_utf8_lossy(&answer).into_owned()
}

/// `sent` on a new connection to `addr`, then what the server answers
/// before it closes.
async fn answered(addr: std::net::SocketAddr, sent: &[u8], within: Duration) -> String {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(sent).await.unwrap();
    closed_after(&mut client, within).await
}

fn tls_config(server: &common::Server, dir: &std::path::Path) -> mimid_agent::Config {
    let mut config = config(server, ALICE, dir, "from-allowed");
    config.jmap.listen_tls = Some("127.0.0.1:0".parse().unwrap());
    // Also the front-end WebSocket's own listener, which is TLS only.
    config.frontend.websocket = Some("127.0.0.1:0".parse().unwrap());
    config.tls = Some(mimid_agent::tls::TlsSetting {
        source: mimid_agent::tls::TlsSource::Files,
        names: vec!["localhost".to_owned()],
        files: Some(mimid_agent::tls::TlsFiles {
            cert: common::fixture("server.pem"),
            key: common::fixture("server.key"),
        }),
        local_ca: None,
        acme: None,
    });
    config
}

fn ca_config(server: &common::Server, dir: &std::path::Path) -> mimid_agent::Config {
    let mut config = config(server, ALICE, dir, "from-allowed");
    config.jmap.listen_tls = Some("127.0.0.1:0".parse().unwrap());
    config.tls = Some(mimid_agent::tls::TlsSetting {
        source: mimid_agent::tls::TlsSource::LocalCa,
        names: vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
        files: None,
        local_ca: Some(mimid_agent::local_ca::LocalCaSetting {
            bootstrap: Some("127.0.0.1:0".parse().unwrap()),
        }),
        acme: None,
    });
    config
}

/// The plain `[jmap] listen` closes a connection that sends nothing, a
/// partial request head, or a partial body, and serves a whole request.
#[tokio::test]
async fn the_plain_listener_times_out_stalled_connections() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&config(&server, ALICE, dir.path(), "from-allowed")).await;
    tokio::time::pause();

    // Nothing at all: the idle deadline for a first request.
    assert_eq!(answered(alice.addr, b"", REQUEST_WITHIN).await, "");
    // A head that never ends: hyper's header deadline.
    assert_eq!(
        answered(alice.addr, b"GET / HTTP/1.1\r\nHost:", REQUEST_WITHIN).await,
        ""
    );
    // A whole request is still answered.
    let request = format!(
        "GET /.well-known/jmap HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        alice.addr,
        alice.token()
    );
    let answer = answered(alice.addr, request.as_bytes(), REQUEST_WITHIN).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");

    // A WebSocket upgraded on this listener outlives the HTTP idle
    // deadline: the idle timer belongs to the HTTP connection, which
    // ends with the 101, and the socket has its own life after it.
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let url = format!("ws://{}/jmap/ws", alice.addr);
    let request = tokio_tungstenite::tungstenite::http::Request::builder()
        .uri(&url)
        .header("Host", alice.addr.to_string())
        .header("Authorization", format!("Bearer {}", alice.token()))
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .header("Sec-WebSocket-Protocol", "jmap")
        .body(())
        .unwrap();
    let (mut socket, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.status(), 101);
    tokio::time::advance(3 * REQUEST_WITHIN).await;
    tokio::time::resume();
    socket
        .send(Message::Ping(b"ping".to_vec().into()))
        .await
        .unwrap();
    let pong = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match socket.next().await {
                Some(Ok(Message::Pong(payload))) => break Some(payload),
                Some(Ok(Message::Close(close))) => {
                    panic!("the WebSocket was closed: {close:?}")
                }
                Some(Ok(_)) => {}
                Some(Err(error)) => panic!("the WebSocket failed: {error}"),
                None => break None,
            }
        }
    })
    .await
    .expect("the WebSocket did not answer after the HTTP idle deadline");
    assert_eq!(pong.as_deref(), Some(&b"ping"[..]));

    alice.stop().await;
}

/// `[jmap] listen_tls` bounds the TLS handshake and then the request
/// head on the stream it handed over.
#[tokio::test]
async fn the_tls_listener_times_out_a_stalled_handshake_and_head() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&tls_config(&server, dir.path())).await;
    let https = alice.https.expect("the HTTPS listener is bound");
    tokio::time::pause();

    // A client that opens TCP and never starts TLS.
    assert_eq!(answered(https, b"", HANDSHAKE_WITHIN).await, "");

    // One that finishes TLS and then stalls in its request head.
    let mut stream = common::tls_connect(https, "localhost").await.unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\nHost:").await.unwrap();
    assert_eq!(closed_after(&mut stream, REQUEST_WITHIN).await, "");

    // The front-end WebSocket's own TLS listener, on the same loop:
    // its handshake, then a stalled request head.
    let frontend_ws = alice.frontend_ws.expect("the front-end WebSocket is bound");
    assert_eq!(answered(frontend_ws, b"", HANDSHAKE_WITHIN).await, "");
    let mut stream = common::tls_connect(frontend_ws, "localhost").await.unwrap();
    stream
        .write_all(b"GET /mimid/frontend HTTP/1.1\r\nHost:")
        .await
        .unwrap();
    assert_eq!(closed_after(&mut stream, REQUEST_WITHIN).await, "");

    // A complete request over TLS is still served.
    tokio::time::resume();
    let client = reqwest::Client::builder()
        .add_root_certificate(
            reqwest::Certificate::from_pem(&std::fs::read(common::fixture("ca.pem")).unwrap())
                .unwrap(),
        )
        .build()
        .unwrap();
    let response = client
        .get(format!(
            "https://localhost:{}/.well-known/jmap",
            https.port()
        ))
        .bearer_auth(alice.token())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    alice.stop().await;
}

/// The CA bootstrap listener, the most exposed of them, gets the same
/// request-head deadline (decision mimid-1wgh.127).
#[tokio::test]
async fn the_ca_bootstrap_listener_times_out_a_stalled_head() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&ca_config(&server, dir.path())).await;
    let bootstrap = alice
        .ca_bootstrap
        .expect("the CA bootstrap listener is bound");
    tokio::time::pause();

    assert_eq!(
        answered(
            bootstrap,
            b"GET /mimid/ca HTTP/1.1\r\nHost:",
            REQUEST_WITHIN
        )
        .await,
        ""
    );
    // The certificate is still served in the clear.
    tokio::time::resume();
    let response = reqwest::Client::new()
        .get(format!(
            "http://{bootstrap}{}",
            mimid_agent::local_ca::CA_PATH
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    alice.stop().await;
}
