//! The agent HTTP listeners' unauthenticated-connection cap (bead
//! mimid-hehk.74, docs/design/frontend-auth.md §7.1): a peer that has
//! not logged in holds one of its source's places, at most
//! `MAX_UNAUTHENTICATED_PER_SOURCE`, and one of its class's pool; a
//! successful login frees the place while the connection stays open;
//! another source has its own allowance; and a connection that never
//! logs in is closed at `LOGIN_WITHIN`, even if it keeps sending
//! requests.
//!
//! Real loopback TCP and TLS connections, nothing beyond them. The
//! source addresses are loopback aliases (127.0.0.1, 127.0.0.2), which
//! are distinct sources to the limiter.

#![forbid(unsafe_code)]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use common::{ALICE, BOB, Running, config, server};
use mimid_agent_store::credentials::limits::{LOGIN_WITHIN, MAX_UNAUTHENTICATED_PER_SOURCE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::client::TlsStream;

const FIRST: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
const SECOND: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

fn tls_config(server: &common::Server, dir: &std::path::Path) -> mimid_agent::Config {
    let mut config = config(server, ALICE, dir, "from-allowed");
    config.jmap.listen_tls = Some("127.0.0.1:0".parse().unwrap());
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

/// A TLS connection to `addr` from `source`, trusting the test CA.
async fn connect_from(addr: SocketAddr, source: IpAddr) -> TlsStream<TcpStream> {
    let socket = match source {
        IpAddr::V4(_) => TcpSocket::new_v4().unwrap(),
        IpAddr::V6(_) => TcpSocket::new_v6().unwrap(),
    };
    socket.bind(SocketAddr::new(source, 0)).unwrap();
    let stream = socket.connect(addr).await.unwrap();
    tokio_rustls::TlsConnector::from(common::tls_client_config())
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            stream,
        )
        .await
        .unwrap()
}

/// The end of the response head in `bytes`.
fn head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
}

/// Sends `request` and reads the response head, returning the head, the
/// body length it states, and whatever body bytes came with it.
async fn send<S>(stream: &mut S, request: &str) -> (String, usize, Vec<u8>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    let mut buf = [0_u8; 4096];
    let head_end = loop {
        if let Some(end) = head_end(&bytes) {
            break end;
        }
        let read = stream.read(&mut buf).await.unwrap();
        assert_ne!(read, 0, "the connection closed with no response");
        bytes.extend_from_slice(&buf[..read]);
    };
    let head = String::from_utf8_lossy(&bytes[..head_end]).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let body = bytes.split_off(head_end);
    (head, length, body)
}

/// The rest of a response body of `length` octets, `body` first.
async fn body_of<S>(stream: &mut S, mut body: Vec<u8>, length: usize) -> Vec<u8>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf = [0_u8; 64 * 1024];
    while body.len() < length {
        let read = stream.read(&mut buf).await.unwrap();
        assert_ne!(read, 0, "the connection closed in the response body");
        body.extend_from_slice(&buf[..read]);
    }
    body.truncate(length);
    body
}

/// The response to `request` on `stream`: its head and body, read to the
/// end the head states. Panics if the connection closes first.
async fn answer<S>(stream: &mut S, request: &str) -> String
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (head, length, body) = send(stream, request).await;
    let _ = body_of(stream, body, length).await;
    head
}

/// A request that is not authenticated, and its answer.
async fn unauthenticated<S>(stream: &mut S, port: u16) -> String
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    answer(
        stream,
        &format!("GET /.well-known/jmap HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"),
    )
    .await
}

/// An authenticated request, keeping the connection open.
async fn authenticated<S>(stream: &mut S, port: u16, token: &str) -> String
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    answer(
        stream,
        &format!(
            "GET /.well-known/jmap HTTP/1.1\r\nHost: localhost:{port}\r\n\
             Authorization: Bearer {token}\r\n\r\n"
        ),
    )
    .await
}

/// Creates a Chat with one attachment of `content` and returns its
/// link and blob id.
async fn attachment(alice: &Running, content: Vec<u8>) -> (String, String) {
    use serde_json::json;

    let jmap = alice.client().await;
    let chat = jmap
        .create(
            "Chat",
            json!({"kind": "group", "name": "files", "memberIds": []}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let url = jmap.session["uploadUrl"]
        .as_str()
        .unwrap()
        .replace("{accountId}", &jmap.account);
    let uploaded = jmap
        .http
        .post(url)
        .bearer_auth(alice.token())
        .header("content-type", "application/octet-stream")
        .body(content.clone())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let uploaded: serde_json::Value = serde_json::from_slice(&uploaded).unwrap();
    let blob = uploaded["blobId"].as_str().unwrap().to_owned();
    let sent = jmap
        .create(
            "Message",
            json!({"chatId": chat, "body": "an attachment", "sentAt": "2026-11-21T12:00:00Z",
                   "attachments": [{"blobId": blob, "filename": "blob.bin",
                   "contentType": "application/octet-stream", "size": content.len(),
                   "sha256": blob.strip_prefix('s').unwrap()}]}),
        )
        .await;
    let message = sent["id"].as_str().unwrap().to_owned();
    let link = alice
        .store
        .attachment_link(
            &message,
            &blob,
            mimid_agent_store::links::DEFAULT_LINK_LIFETIME,
        )
        .expect("a link");
    (link, blob)
}

/// The path of `link` on the HTTPS endpoint.
fn path_of(base: &str, link: &str) -> String {
    link.strip_prefix(base)
        .unwrap_or_else(|| panic!("{link} is not under {base}"))
        .to_owned()
}

/// A `GET` of `path` on the HTTPS listener at `port`.
fn get(path: &str, port: u16) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
}

/// Fills `source`'s per-source allowance with connections that sent one
/// unauthenticated request, so the limiter has definitely counted each.
async fn fill(addr: SocketAddr, source: IpAddr) -> Vec<TlsStream<TcpStream>> {
    let mut held = Vec::new();
    for _ in 0..MAX_UNAUTHENTICATED_PER_SOURCE {
        let mut stream = connect_from(addr, source).await;
        let response = unauthenticated(&mut stream, addr.port()).await;
        assert!(response.starts_with("HTTP/1.1 401"), "{response}");
        held.push(stream);
    }
    held
}

/// Whether a connection is closed, as an event: its read ends. A
/// connection the cap refused is closed at once; one the server keeps
/// is still open after a second.
async fn closed<S>(stream: &mut S) -> bool
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf = [0_u8; 64];
    matches!(
        tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf)).await,
        Ok(Ok(0) | Err(_))
    )
}

/// Eight unauthenticated connections from one source hold every place,
/// and the ninth is closed rather than served.
#[tokio::test]
async fn unauthenticated_connections_are_capped_per_source() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&tls_config(&server, dir.path())).await;
    let https = alice.https.expect("the HTTPS listener is bound");

    let held = fill(https, FIRST).await;
    assert_eq!(
        alice.credentials.limiter().unauthenticated(),
        MAX_UNAUTHENTICATED_PER_SOURCE
    );
    tokio::time::pause();
    let mut ninth = connect_from(https, FIRST).await;
    assert!(closed(&mut ninth).await, "the ninth connection was served");
    tokio::time::resume();

    drop(held);
    alice
        .credentials
        .limiter()
        .until_unauthenticated_at_most(0)
        .await;
    alice.stop().await;
}

/// A connection that logs in stops counting as unauthenticated while it
/// is still open, so the next connection from its source is admitted.
#[tokio::test]
async fn an_authenticated_connection_frees_its_place() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&tls_config(&server, dir.path())).await;
    let https = alice.https.expect("the HTTPS listener is bound");
    let token = alice.token();

    let mut held = fill(https, FIRST).await;
    let response = authenticated(&mut held[0], https.port(), &token).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(
        alice.credentials.limiter().unauthenticated(),
        MAX_UNAUTHENTICATED_PER_SOURCE - 1,
        "the authenticated connection still holds a place"
    );

    let mut replacement = connect_from(https, FIRST).await;
    let response = unauthenticated(&mut replacement, https.port()).await;
    assert!(
        response.starts_with("HTTP/1.1 401"),
        "the connection was not admitted: {response}"
    );

    drop(held);
    drop(replacement);
    alice
        .credentials
        .limiter()
        .until_unauthenticated_at_most(0)
        .await;
    alice.stop().await;
}

/// One source filling its allowance does not keep another source out.
#[tokio::test]
async fn sources_have_their_own_allowance() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&tls_config(&server, dir.path())).await;
    let https = alice.https.expect("the HTTPS listener is bound");

    let held = fill(https, FIRST).await;
    let mut other = connect_from(https, SECOND).await;
    let response = unauthenticated(&mut other, https.port()).await;
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    assert!(!closed(&mut other).await, "the other source was closed");

    drop(held);
    drop(other);
    alice
        .credentials
        .limiter()
        .until_unauthenticated_at_most(0)
        .await;
    alice.stop().await;
}

/// A connection that sends requests but never logs in is closed at
/// `LOGIN_WITHIN`: activity does not renew the login deadline, though it
/// does renew the idle one.
#[tokio::test]
async fn an_active_connection_is_closed_at_the_login_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&tls_config(&server, dir.path())).await;
    let https = alice.https.expect("the HTTPS listener is bound");
    tokio::time::pause();

    let mut stream = connect_from(https, FIRST).await;
    let response = unauthenticated(&mut stream, https.port()).await;
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    tokio::time::advance(LOGIN_WITHIN - Duration::from_secs(10)).await;
    let response = unauthenticated(&mut stream, https.port()).await;
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    tokio::time::advance(Duration::from_secs(11)).await;
    assert!(
        closed(&mut stream).await,
        "the connection outlived LOGIN_WITHIN without logging in"
    );

    alice.stop().await;
}

/// A valid attachment link is authorized by its own MAC, so its
/// connection stops counting as unauthenticated as soon as the route
/// checks that MAC: a response still streaming past `LOGIN_WITHIN`, and
/// past the graceful-close grace, is not cut off (AGENTS.md's attachment
/// boundary).
#[tokio::test]
async fn a_valid_attachment_link_outlives_the_login_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&tls_config(&server, dir.path())).await;
    let https = alice.https.expect("the HTTPS listener is bound");
    let content = vec![b'x'; 8 * 1024 * 1024];
    let (link, _) = attachment(&alice, content.clone()).await;
    let path = path_of(&alice.https_base(), &link);
    tokio::time::pause();

    let mut stream = connect_from(https, FIRST).await;
    let (head, length, body) = send(&mut stream, &get(&path, https.port())).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(length, content.len());
    assert_eq!(
        alice.credentials.limiter().unauthenticated(),
        0,
        "the valid link's connection still counts as unauthenticated"
    );

    // Past the login deadline and the grace a graceful close gets.
    tokio::time::advance(LOGIN_WITHIN + Duration::from_secs(31)).await;
    assert_eq!(body_of(&mut stream, body, length).await, content);

    alice.stop().await;
}

/// A link with a bad MAC, or an expired one, is refused and its
/// connection stays unauthenticated: it keeps its limiter place and is
/// closed at `LOGIN_WITHIN` even if it sends another request.
#[tokio::test]
async fn a_bad_or_expired_attachment_link_stays_unauthenticated() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&tls_config(&server, dir.path())).await;
    let https = alice.https.expect("the HTTPS listener is bound");
    let (link, blob) = attachment(&alice, b"a small attachment".to_vec()).await;
    let base = alice.https_base();
    let path = path_of(&base, &link);
    let mut segments: Vec<&str> = path.split('/').collect();
    let mac = segments[4];
    let wrong_mac = format!(
        "{}{}",
        if mac.starts_with('0') { '1' } else { '0' },
        &mac[1..]
    );
    segments[4] = &wrong_mac;
    let wrong_mac_path = segments.join("/");
    let expired = alice
        .store
        .attachment_links()
        .unwrap()
        .link(&blob, "x", 1_000);
    let expired_path = path_of(&base, &expired);
    tokio::time::pause();

    let mut bad_mac = connect_from(https, FIRST).await;
    let response = answer(&mut bad_mac, &get(&wrong_mac_path, https.port())).await;
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    let mut expired_stream = connect_from(https, FIRST).await;
    let response = answer(&mut expired_stream, &get(&expired_path, https.port())).await;
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    assert_eq!(
        alice.credentials.limiter().unauthenticated(),
        2,
        "a refused link released its connection's place"
    );

    // Activity renews the idle deadline, not the login one.
    tokio::time::advance(LOGIN_WITHIN - Duration::from_secs(10)).await;
    let response = answer(&mut bad_mac, &get(&wrong_mac_path, https.port())).await;
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    let response = answer(&mut expired_stream, &get(&expired_path, https.port())).await;
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    tokio::time::advance(Duration::from_secs(11)).await;
    assert!(closed(&mut bad_mac).await, "a bad MAC was not closed");
    assert!(
        closed(&mut expired_stream).await,
        "an expired link was not closed"
    );

    alice.stop().await;
}
