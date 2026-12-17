//! The per-user bound on blob downloads in flight
//! (docs/design/multi-user-agent.md §7; bead mimid-hehk.311).
//!
//! A user may start as many downloads as they like; at most
//! `MAX_CONCURRENT_DOWNLOADS` of theirs run at once, and the rest are
//! `429`. The permits are each user's, so one user's parallel downloads
//! never take another's share; a finished or failed download gives its
//! permit back; and the total is the limit times the users running, so
//! one user cannot monopolize it. An attachment link, which names no
//! user, is charged to the store whose live attachment names the blob
//! when one user's store has it, and to the agent's anonymous share
//! when several do, never to the first user's routes that serve it.
//!
//! Every wait is on an event: a response head, a whole body read, or a
//! semaphore's permit becoming free. Nothing sleeps.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use common::{ALICE, BOB, Client, Server, server};
use mimid_agent::{BLOBS_DIR, MAX_CONCURRENT_DOWNLOADS, MAX_SIZE_UPLOAD};
use multi::{Enrolled, Multi, enrol, table_config};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

/// Two enrolled users and a daemon serving both.
async fn two_users(dir: &Path) -> (Server, Multi, Enrolled, Enrolled) {
    let server = server(dir, &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir, &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let daemon = Multi::start(&table_config(&server, dir, "")).await;
    (server, daemon, alice, bob)
}

/// Uploads `content` as `client`; its blob id.
async fn upload(client: &Client, content: Vec<u8>) -> String {
    let url = client.session["uploadUrl"]
        .as_str()
        .unwrap()
        .replace("{accountId}", &client.account);
    let response = client
        .http
        .post(url)
        .bearer_auth(&client.token)
        .header("content-type", "application/octet-stream")
        .body(content)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
    let answer: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    answer["blobId"].as_str().unwrap().to_owned()
}

/// Downloads `blob` as `client`.
async fn download(client: &Client, blob: &str) -> reqwest::Response {
    let url = client.session["downloadUrl"]
        .as_str()
        .unwrap()
        .replace("{accountId}", &client.account)
        .replace("{blobId}", blob)
        .replace("{name}", "blob.bin")
        .replace("{type}", "application%2Foctet-stream");
    client
        .http
        .get(url)
        .bearer_auth(&client.token)
        .send()
        .await
        .unwrap()
}

/// A Chat with one Message naming `blob` of `size` octets, as `client`;
/// the Message's id.
async fn message_with_attachment(client: &Client, blob: &str, size: usize) -> String {
    let chat = client
        .create(
            "Chat",
            json!({"kind": "group", "name": "files", "memberIds": []}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sent = client
        .create(
            "Message",
            json!({"chatId": chat, "body": "an attachment",
                   "sentAt": "2026-12-17T00:00:00Z",
                   "attachments": [{"blobId": blob, "filename": "blob.bin",
                   "contentType": "application/octet-stream", "size": size,
                   "sha256": blob.strip_prefix('s').unwrap()}]}),
        )
        .await;
    sent["id"].as_str().unwrap().to_owned()
}

/// A `GET` of `account`'s `blob`.
fn request(addr: SocketAddr, account: &str, blob: &str, token: &str) -> String {
    format!(
        "GET /jmap/download/{account}/{blob}/blob.bin HTTP/1.1\r\n\
         Host: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
    )
}

/// The end of a response head.
fn head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
}

/// Reads the response head of `stream`, returning it and the body octets
/// that came with it.
async fn read_head(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut buf = [0_u8; 8192];
    loop {
        if let Some(end) = head_end(&bytes) {
            return (
                String::from_utf8_lossy(&bytes[..end]).into_owned(),
                bytes[end..].to_vec(),
            );
        }
        let read = stream.read(&mut buf).await.unwrap();
        assert_ne!(read, 0, "the connection closed with no response head");
        bytes.extend_from_slice(&buf[..read]);
    }
}

/// The `content-length` of `head`.
fn content_length(head: &str) -> usize {
    head.lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap()
}

/// Reads the rest of a response body of `length` octets, `body` first.
async fn read_body(stream: &mut TcpStream, mut body: Vec<u8>, length: usize) -> Vec<u8> {
    let mut buf = [0_u8; 64 * 1024];
    while body.len() < length {
        let read = stream.read(&mut buf).await.unwrap();
        assert_ne!(read, 0, "the connection closed in the response body");
        body.extend_from_slice(&buf[..read]);
    }
    assert_eq!(body.len(), length);
    body
}

/// A connection whose download's response head has arrived, its body
/// left unread so the server holds its permit. The small receive buffer
/// makes the server stop on the socket's backpressure after a little of
/// the body.
async fn held_download(
    addr: SocketAddr,
    account: &str,
    blob: &str,
    token: &str,
) -> (TcpStream, String, Vec<u8>) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(64 * 1024).unwrap();
    let mut stream = socket.connect(addr).await.unwrap();
    stream
        .write_all(request(addr, account, blob, token).as_bytes())
        .await
        .unwrap();
    let (head, body) = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    (stream, head, body)
}

/// A connection whose attachment link's response head has arrived, its
/// body left unread so the server holds the link's permit. The small
/// receive buffer makes the server stop on the socket's backpressure
/// after a little of the body.
async fn held_link(addr: SocketAddr, path: &str) -> (TcpStream, Vec<u8>) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(64 * 1024).unwrap();
    let mut stream = socket.connect(addr).await.unwrap();
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let (head, body) = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    (stream, body)
}

/// The response head of a `GET` of `path`.
async fn get_head(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    read_head(&mut stream).await.0
}

/// The answer to a `GET` read whole: the status line and the body.
async fn get_answer(addr: SocketAddr, account: &str, blob: &str, token: &str) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(request(addr, account, blob, token).as_bytes())
        .await
        .unwrap();
    let (head, body) = read_head(&mut stream).await;
    let length = content_length(&head);
    let body = read_body(&mut stream, body, length).await;
    (head, body)
}

/// Waits for every permit of `store`'s downloads to be free, and gives
/// them back. Waiting on the semaphore is the event; a permit a
/// finished or failed download did not return never comes, and the test
/// hangs here rather than sleeping.
async fn all_permits_free(store: &mimid_agent_store::Store) {
    let permits = Arc::clone(store.download_permits())
        .acquire_many_owned(u32::try_from(MAX_CONCURRENT_DOWNLOADS).unwrap())
        .await
        .unwrap();
    drop(permits);
}

/// One user's concurrent downloads stop at the computed limit while
/// another user's proceed, and one user cannot take the total: the
/// total is the limit times the users running, each user's share of it
/// their own (bead mimid-hehk.311).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_users_downloads_stop_at_the_limit_and_the_total_is_not_monopolizable() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, alice, bob) = two_users(dir.path()).await;
    let as_alice = Client::connect(&daemon.base(), &alice.password).await;
    let as_bob = Client::connect(&daemon.base(), &bob.password).await;

    // Both users may read the same content, each having uploaded it.
    let content = vec![7u8; MAX_SIZE_UPLOAD];
    let blob = upload(&as_alice, content.clone()).await;
    assert_eq!(upload(&as_bob, content).await, blob);

    // alice holds every permit of hers.
    let mut alices = Vec::new();
    for _ in 0..MAX_CONCURRENT_DOWNLOADS {
        alices.push(held_download(daemon.addr, &as_alice.account, &blob, &alice.password).await);
    }

    // Her next is refused, though bob's share is idle: she cannot
    // monopolize the agent's total.
    let (head, body) = get_answer(daemon.addr, &as_alice.account, &blob, &alice.password).await;
    assert!(head.starts_with("HTTP/1.1 429"), "{head}");
    let problem: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        problem["limit"],
        json!("maxConcurrentDownloads"),
        "{problem}"
    );

    // bob's downloads are served while every one of alice's is held.
    let response = download(&as_bob, &blob).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().len(), MAX_SIZE_UPLOAD);
    let mut bobs = Vec::new();
    for _ in 0..MAX_CONCURRENT_DOWNLOADS {
        bobs.push(held_download(daemon.addr, &as_bob.account, &blob, &bob.password).await);
    }
    let (head, _) = get_answer(daemon.addr, &as_bob.account, &blob, &bob.password).await;
    assert!(head.starts_with("HTTP/1.1 429"), "{head}");
    // The total in flight is the limit times the users running, each
    // user's share their own.
    drop(alices);
    drop(bobs);
    daemon.stop().await;
}

/// A download that finishes gives its permit back, and one that fails
/// after taking a permit does too (bead mimid-hehk.311).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_or_failed_download_releases_its_permit() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, alice, _bob) = two_users(dir.path()).await;
    let as_alice = Client::connect(&daemon.base(), &alice.password).await;

    // A blob big enough to hold a permit while its body is unread.
    let large = upload(&as_alice, vec![3u8; MAX_SIZE_UPLOAD]).await;
    let small = upload(&as_alice, b"abc".to_vec()).await;

    // Finished: hold every permit, read one body to its end, let the
    // others go, and every permit is free again.
    let mut held = Vec::new();
    for _ in 0..MAX_CONCURRENT_DOWNLOADS {
        held.push(held_download(daemon.addr, &as_alice.account, &large, &alice.password).await);
    }
    let (mut stream, head, body) = held.pop().unwrap();
    let length = content_length(&head);
    let _ = read_body(&mut stream, body, length).await;
    drop(stream);
    drop(held);
    all_permits_free(&daemon.alice).await;
    let response = download(&as_alice, &small).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().as_ref(), b"abc");

    // Failed: the blob is gone, so the download that took the last free
    // permit answers 404; the permit must come back all the same.
    std::fs::remove_file(daemon.state_dir.join(BLOBS_DIR).join(&small)).unwrap();
    let mut held = Vec::new();
    for _ in 0..MAX_CONCURRENT_DOWNLOADS - 1 {
        held.push(held_download(daemon.addr, &as_alice.account, &large, &alice.password).await);
    }
    let response = download(&as_alice, &small).await;
    assert_eq!(response.status(), 404);
    drop(held);
    all_permits_free(&daemon.alice).await;
    let response = download(&as_alice, &small).await;
    assert_eq!(response.status(), 404);
    daemon.stop().await;
}

/// An attachment link names no user: its download takes the permit of
/// the store whose live attachment names the blob, not the first user's
/// routes that serve the link (bead mimid-hehk.311).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attachment_downloads_are_charged_to_the_user_whose_blob_they_serve() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, alice, bob) = two_users(dir.path()).await;
    let as_alice = Client::connect(&daemon.base(), &alice.password).await;
    let as_bob = Client::connect(&daemon.base(), &bob.password).await;

    // Both may read the blob, and bob's Message names it, so a link to
    // it is live in bob's store.
    let content = vec![5u8; MAX_SIZE_UPLOAD];
    let blob = upload(&as_alice, content.clone()).await;
    assert_eq!(upload(&as_bob, content.clone()).await, blob);
    let message = message_with_attachment(&as_bob, &blob, content.len()).await;
    let link = daemon
        .bob()
        .attachment_link(
            &message,
            &blob,
            mimid_agent_store::links::DEFAULT_LINK_LIFETIME,
        )
        .expect("a link");
    let path = link
        .strip_prefix(&daemon.base())
        .unwrap_or_else(|| panic!("{link} is not under {}", daemon.base()))
        .to_owned();

    // The link's downloads hold bob's permits, though the link is served
    // by the first user's routes.
    let mut held = Vec::new();
    for _ in 0..MAX_CONCURRENT_DOWNLOADS {
        held.push(held_link(daemon.addr, &path).await);
    }
    // bob is at his limit; alice, whose routes served every link, is
    // not: her own download still goes.
    let response = download(&as_bob, &blob).await;
    assert_eq!(response.status(), 429);
    let response = download(&as_alice, &blob).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().len(), MAX_SIZE_UPLOAD);
    drop(held);
    daemon.stop().await;
}

/// A link to a blob live in several users' stores is charged to the
/// agent's anonymous share, not to any one of them: no user's permits
/// are spent, and the links are bounded all the same (bead
/// mimid-hehk.311).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_attachment_downloads_use_the_anonymous_share() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, daemon, alice, bob) = two_users(dir.path()).await;
    let as_alice = Client::connect(&daemon.base(), &alice.password).await;
    let as_bob = Client::connect(&daemon.base(), &bob.password).await;

    // Both users' Messages name the blob, so a link to it is live in
    // both stores.
    let content = vec![9u8; MAX_SIZE_UPLOAD];
    let blob = upload(&as_alice, content.clone()).await;
    assert_eq!(upload(&as_bob, content.clone()).await, blob);
    let _alices = message_with_attachment(&as_alice, &blob, content.len()).await;
    let bobs = message_with_attachment(&as_bob, &blob, content.len()).await;
    assert!(
        daemon.alice.live_attachment(&blob).is_some(),
        "alice's store must have it"
    );
    assert!(
        daemon.bob().live_attachment(&blob).is_some(),
        "bob's store must have it"
    );
    let link = daemon
        .bob()
        .attachment_link(
            &bobs,
            &blob,
            mimid_agent_store::links::DEFAULT_LINK_LIFETIME,
        )
        .expect("a link");
    let path = link
        .strip_prefix(&daemon.base())
        .unwrap_or_else(|| panic!("{link} is not under {}", daemon.base()))
        .to_owned();

    // The links hold the anonymous share, not alice's or bob's.
    let mut held = Vec::new();
    for _ in 0..MAX_CONCURRENT_DOWNLOADS {
        held.push(held_link(daemon.addr, &path).await);
    }
    let head = get_head(daemon.addr, &path).await;
    assert!(head.starts_with("HTTP/1.1 429"), "{head}");
    // Both users' own downloads still go.
    let response = download(&as_bob, &blob).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().len(), MAX_SIZE_UPLOAD);
    let response = download(&as_alice, &blob).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().len(), MAX_SIZE_UPLOAD);
    drop(held);
    daemon.stop().await;
}
