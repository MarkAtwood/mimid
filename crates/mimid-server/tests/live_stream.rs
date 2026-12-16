//! The live stream's route (docs/design/binary-live-stream.md): the
//! hello and its token check (the stream's row of the AGENTS.md boundary
//! table: a wrong identity is refused), the limits and hostile frames,
//! and the requests that need no MLS group. Scenarios with groups run in
//! the `stream_*` tests here and through agents in
//! crates/mimid-agent-core/tests.
//!
//! Oracles: the expected messages are written out from the note's CDDL
//! and its sections on requests and answers.

use std::collections::BTreeMap;
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use mimid_live::{
    AckResult, ClientHello, ClientMessage, ErrorMessage, Keepalive, Op, OpKind, ProviderMessage,
    Request, VERSION, code,
};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::Relay;
use mimid_server::http::router;
use mimid_server::hub::fanout::Fanout;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::store::{BearerToken, FanoutKind, NewFanout, Store};
use mimid_server::stream::{self, StreamOptions};
use sha2::{Digest, Sha256};
use tokio_tungstenite::tungstenite::Message;

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct Server {
    dir: tempfile::TempDir,
    base: String,
    store: Store,
    token: BearerToken,
    follower: Arc<Follower>,
}

/// a.example's stack as main.rs wires it, and Alice's account.
async fn server() -> Server {
    server_pinged(Keepalive::default()).await
}

/// [`server`], offering `keepalive` instead of the deployed pair, so the
/// keepalive tests take seconds rather than minutes (decision
/// mimid-1wgh.133, bead mimid-mm42). The pair is what the provider offers
/// and what it probes a client that states none on.
async fn server_pinged(keepalive: Keepalive) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_text = format!("http://{}", listener.local_addr().unwrap());
    let base = BaseUrl::try_from(base_text.clone()).unwrap();
    let store = Store::open_without_fsync(&dir.path().join("mimid.sqlite"), &domain)
        .await
        .unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let peers = || PeerClient::new(&domain, BTreeMap::new()).unwrap();
    let key_packages = Arc::new(KeyPackages::new(
        store.clone(),
        domain.clone(),
        Arc::clone(&clock),
    ));
    let follower = Arc::new(
        Follower::new(domain.clone(), store.clone(), Arc::clone(&clock))
            .with_peers(peers())
            .with_key_packages(Arc::clone(&key_packages)),
    );
    let fanout = Fanout::new(
        store.clone(),
        domain.clone(),
        peers(),
        Arc::clone(&follower),
        Arc::clone(&clock),
    )
    .spawn();
    let hub = Arc::new(
        Hub::open(store.clone(), domain.clone(), Arc::clone(&clock))
            .await
            .unwrap()
            .with_fanout(fanout)
            .with_peers(peers())
            .with_local_key_material(Arc::clone(&key_packages) as _),
    );
    follower
        .set_relay(Relay::new(Arc::clone(&hub), peers()))
        .unwrap();
    let account = store.create_account(&domain, ALICE, 1).await.unwrap();
    let token = store.issue_token(&account, 2).await.unwrap();
    let mut options = StreamOptions::default();
    options.live_keepalive = keepalive;
    options.message_retention = Some(3600);
    // Two KeyMaterial/fetch calls, then one an hour (bead mimid-e64f.21).
    options.key_material_limit = Some(mimid_server::stream::rate::RateLimit {
        burst: 2,
        refill_ms: 3_600_000,
    });
    let stream = stream::router(
        &base,
        store.clone(),
        Arc::clone(&hub),
        Arc::clone(&follower),
        options,
    )
    .unwrap();
    let app = router(directory(&base), hub, Arc::clone(&follower)).merge(stream);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        dir,
        base: base_text,
        store,
        token,
        follower,
    }
}

impl Server {
    fn url(&self) -> String {
        format!(
            "{}{}",
            self.base.replacen("http", "ws", 1),
            mimid_live::PATH
        )
    }

    async fn connect(&self) -> Socket {
        tokio_tungstenite::connect_async(self.url())
            .await
            .unwrap()
            .0
    }

    /// A connection after a successful hello.
    async fn open(&self) -> Socket {
        let mut socket = self.connect().await;
        send(&mut socket, &hello(&self.token.expose_secret())).await;
        match receive(&mut socket, None).await {
            Some(ProviderMessage::Hello(hello)) => {
                assert_eq!(hello.user_uri, ALICE);
                assert_eq!(hello.room_id_prefix, "mimi://a.example/r/");
                assert_eq!(
                    hello.max_message_bytes,
                    mimid_live::MAX_MESSAGE_BYTES as u64
                );
                // findings log F10, bead mimid-e64f.18: 4 MiB less 64 KiB.
                assert_eq!(hello.max_mls_object_size, Some(4_128_768));
                // Decision mimid-1wgh.82: as the options give it.
                assert_eq!(hello.message_retention, Some(3600));
                // Bead mimid-e64f.22: the default maxClients.
                assert_eq!(hello.max_clients, Some(10));
                // Clean-room finding C4: 365 days and an hour.
                assert_eq!(hello.max_key_package_lifetime, Some(31_539_600));
            }
            other => panic!("no ProviderHello: {other:?}"),
        }
        socket
    }
}

/// A hello that states no keepalive pair, as a client written before
/// version 2 does (bead mimid-mm42): the provider probes it on the pair
/// the provider stated itself.
fn hello(token: &str) -> ClientMessage {
    ClientMessage::Hello(ClientHello {
        versions: vec![VERSION],
        token: token.to_owned(),
        keepalive: None,
        extra: Vec::new(),
    })
}

/// A hello stating `keepalive`, the pair the provider then probes this
/// connection on (draft-atwood-mimi-keepalive-00 §4.3).
fn hello_stating(token: &str, keepalive: Keepalive) -> ClientMessage {
    ClientMessage::Hello(ClientHello {
        versions: vec![VERSION],
        token: token.to_owned(),
        keepalive: Some(keepalive),
        extra: Vec::new(),
    })
}

fn request(id: u64, op: Op) -> ClientMessage {
    ClientMessage::Request(Request {
        v: VERSION,
        id,
        op,
        extra: Vec::new(),
    })
}

async fn send(socket: &mut Socket, message: &ClientMessage) {
    socket
        .send(Message::Binary(message.encode().into()))
        .await
        .unwrap();
}

/// The next message, decoding an `Ack` as `kind`; `None` once the
/// provider closed.
///
/// The socket is the event: `next` is an await on the connection, so
/// the reactor wakes this when a frame arrives. No deadline, so a
/// provider that never answers hangs the test rather than failing it on
/// a loaded machine.
async fn receive(socket: &mut Socket, kind: Option<OpKind>) -> Option<ProviderMessage> {
    loop {
        let frame = socket.next().await;
        match frame {
            None | Some(Ok(Message::Close(_))) | Some(Err(_)) => return None,
            Some(Ok(Message::Binary(bytes))) => {
                return Some(ProviderMessage::decode(&bytes, |_| kind).unwrap());
            }
            Some(Ok(_)) => {}
        }
    }
}

/// The next message is an `Error` of `code` for `id`, and, if `closed`,
/// the connection then ends.
async fn expect_error(socket: &mut Socket, id: Option<u64>, code: &str, closed: bool) {
    match receive(socket, None).await {
        Some(ProviderMessage::Error(ErrorMessage {
            id: got, code: c, ..
        })) => {
            assert_eq!((got, c.as_str()), (id, code));
        }
        other => panic!("expected Error {code}, got {other:?}"),
    }
    if closed {
        assert!(receive(socket, None).await.is_none(), "closed after {code}");
    }
}

/// The stream is always served (decision mimid-1wgh.177), at the same
/// address as the MIMI protocol routes: the directory document and
/// `/mimid/live` answer on the one listener, as main.rs merges them, and
/// the stream needs no client certificate.
#[tokio::test]
async fn the_stream_is_served_beside_the_protocol_routes() {
    let server = server().await;
    let directory = reqwest::get(format!(
        "{}{}",
        server.base,
        mimid_server::directory::DIRECTORY_PATH
    ))
    .await
    .unwrap();
    assert_eq!(directory.status(), 200);
    let url = server.url();
    assert!(
        url.starts_with(&server.base.replacen("http", "ws", 1)),
        "{url}"
    );
    server.open().await;
}

#[tokio::test]
async fn a_wrong_malformed_or_revoked_token_is_refused_alike() {
    let server = server().await;
    // Never issued, and well formed.
    for token in [
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "not a token",
        "",
    ] {
        let mut socket = server.connect().await;
        send(&mut socket, &hello(token)).await;
        expect_error(&mut socket, None, code::UNAUTHORIZED, true).await;
    }
    // Revoked while connected: the next request is refused.
    let mut socket = server.open().await;
    send(&mut socket, &request(1, Op::ListChats)).await;
    assert!(matches!(
        receive(&mut socket, Some(OpKind::ListChats)).await,
        Some(ProviderMessage::Ack(_))
    ));
    assert!(server.store.revoke_token(&server.token, 3).await.unwrap());
    send(&mut socket, &request(2, Op::ListChats)).await;
    expect_error(&mut socket, None, code::UNAUTHORIZED, true).await;
    // And on a new connection.
    let mut socket = server.connect().await;
    send(&mut socket, &hello(&server.token.expose_secret())).await;
    expect_error(&mut socket, None, code::UNAUTHORIZED, true).await;
}

/// Bead mimid-v9co: revoking a token by its id closes the connections it
/// opened at once, with `Error` `unauthorized`, even an idle one with no
/// request to refuse; a connection of another token of the same user
/// stays open.
#[tokio::test]
async fn revoking_a_token_by_id_closes_its_idle_connections() {
    let server = server().await;
    // Three connections: past the cap of an account with no bound
    // client (bead mimid-hehk.299).
    server
        .store
        .bind_client(ALICE, "mimi://a.example/d/one", b"key-one", None)
        .await
        .unwrap();
    let account = server
        .store
        .account_for_token(&server.token)
        .await
        .unwrap()
        .unwrap();
    let other = server
        .store
        .issue_named_token(&account.account_id, Some("other"), 3)
        .await
        .unwrap();
    let mut first = server.open().await;
    let mut second = server.open().await;
    let mut kept = server.connect().await;
    send(&mut kept, &hello(&other.token.expose_secret())).await;
    assert!(matches!(
        receive(&mut kept, None).await,
        Some(ProviderMessage::Hello(_))
    ));

    assert_eq!(
        server
            .store
            .revoke_token_id(&account.token_id, 4)
            .await
            .unwrap(),
        mimid_server::store::TokenRevocation::Revoked
    );
    expect_error(&mut first, None, code::UNAUTHORIZED, true).await;
    expect_error(&mut second, None, code::UNAUTHORIZED, true).await;
    send(&mut kept, &request(1, Op::ListChats)).await;
    assert!(matches!(
        receive(&mut kept, Some(OpKind::ListChats)).await,
        Some(ProviderMessage::Ack(_))
    ));
}

/// Bead mimid-hehk.59: deleting an account revokes its tokens, so the
/// idle connections they opened close at once, with `Error` `unauthorized`;
/// another account's connection stays open.
#[tokio::test]
async fn deleting_an_account_closes_its_idle_connections() {
    let server = server().await;
    let account = server
        .store
        .account_for_token(&server.token)
        .await
        .unwrap()
        .unwrap();
    let tablet = server
        .store
        .issue_named_token(&account.account_id, Some("tablet"), 3)
        .await
        .unwrap();
    let mut laptop = server.open().await;
    let mut tablet_socket = server.connect().await;
    send(&mut tablet_socket, &hello(&tablet.token.expose_secret())).await;
    assert!(matches!(
        receive(&mut tablet_socket, None).await,
        Some(ProviderMessage::Hello(_))
    ));

    // Another account's connection, to check that it stays open.
    let bob = server
        .store
        .create_account(&Domain::try_from("a.example".to_owned()).unwrap(), BOB, 4)
        .await
        .unwrap();
    let bob_token = server.store.issue_token(&bob, 5).await.unwrap();
    let mut kept = server.connect().await;
    send(&mut kept, &hello(&bob_token.expose_secret())).await;
    assert!(matches!(
        receive(&mut kept, None).await,
        Some(ProviderMessage::Hello(_))
    ));

    let revocations = server.store.subscribe_revocations();
    let gone = server.store.delete_account(ALICE).await.unwrap().unwrap();
    assert_eq!(gone.tokens, 2, "{gone:?}");
    assert_eq!(server.store.tokens_of_user(ALICE).await.unwrap(), None);
    for token in [&server.token, &tablet.token] {
        assert!(
            server
                .store
                .account_for_token(token)
                .await
                .unwrap()
                .is_none()
        );
    }

    // The socket is the event: the deadline only turns a missing close
    // into a failure in seconds, not at nextest's ten-minute limit.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        expect_error(&mut laptop, None, code::UNAUTHORIZED, true).await;
        expect_error(&mut tablet_socket, None, code::UNAUTHORIZED, true).await;
    })
    .await
    .expect("deleting the account left its idle connection open");
    assert!(revocations.borrow().contains(&account.token_id));
    assert!(revocations.borrow().contains(&tablet.id));

    send(&mut kept, &request(1, Op::ListChats)).await;
    assert!(matches!(
        receive(&mut kept, Some(OpKind::ListChats)).await,
        Some(ProviderMessage::Ack(_))
    ));
}

#[tokio::test]
async fn the_hello_comes_first_and_once() {
    let server = server().await;
    let mut socket = server.connect().await;
    send(&mut socket, &request(1, Op::ListChats)).await;
    expect_error(&mut socket, None, code::BAD_MESSAGE, true).await;

    let mut socket = server.connect().await;
    let mut hello = hello(&server.token.expose_secret());
    if let ClientMessage::Hello(h) = &mut hello {
        h.versions = vec![1, 3];
    }
    send(&mut socket, &hello).await;
    expect_error(&mut socket, None, code::UNSUPPORTED_VERSION, true).await;

    let mut socket = server.open().await;
    send(&mut socket, &self::hello(&server.token.expose_secret())).await;
    expect_error(&mut socket, None, code::BAD_MESSAGE, true).await;
}

#[tokio::test]
async fn a_text_frame_closes_the_connection() {
    let server = server().await;
    let mut socket = server.open().await;
    socket.send(Message::Text("{}".into())).await.unwrap();
    expect_error(&mut socket, None, code::BAD_MESSAGE, true).await;
}

#[tokio::test]
async fn frames_past_the_limits_are_refused_and_at_them_accepted() {
    let server = server().await;
    // An Upload at maxMessageBytes is read; one byte more is tooLarge.
    let upload = |len: usize| {
        let empty = request(
            1,
            Op::Upload {
                data: Vec::new(),
                media_type: None,
            },
        )
        .encode()
        .len();
        // The bstr head grows from 1 to 5 bytes for this length.
        request(
            1,
            Op::Upload {
                data: vec![0; len - empty - 4],
                media_type: None,
            },
        )
    };
    let mut socket = server.open().await;
    let at = upload(mimid_live::MAX_MESSAGE_BYTES);
    assert_eq!(at.encode().len(), mimid_live::MAX_MESSAGE_BYTES);
    send(&mut socket, &at).await;
    // The store's own limit (16 MiB) refuses it, as JMAP's upload would.
    expect_error(&mut socket, Some(1), "tooLarge", false).await;
    send(&mut socket, &upload(mimid_live::MAX_MESSAGE_BYTES + 1)).await;
    expect_error(&mut socket, None, code::TOO_LARGE, true).await;

    // Any other request is held to maxRequestBytes.
    let mut socket = server.open().await;
    let send_of = |len: usize| {
        let empty = request(
            2,
            Op::Send {
                room: "mimi://a.example/r/x".to_owned(),
                message: Vec::new(),
                silent: None,
            },
        )
        .encode()
        .len();
        request(
            2,
            Op::Send {
                room: "mimi://a.example/r/x".to_owned(),
                message: vec![0; len - empty - 4],
                silent: None,
            },
        )
    };
    let at = send_of(mimid_live::MAX_REQUEST_BYTES);
    assert_eq!(at.encode().len(), mimid_live::MAX_REQUEST_BYTES);
    send(&mut socket, &at).await;
    // Read and checked as Room/send checks it: no Chat for that room.
    expect_error(&mut socket, Some(2), "invalidArguments", false).await;
    send(&mut socket, &send_of(mimid_live::MAX_REQUEST_BYTES + 1)).await;
    expect_error(&mut socket, None, code::TOO_LARGE, true).await;

    // A message one octet over maxMlsObjectSize fits the frame limit and
    // is refused by Room/send's own check (bead mimid-e64f.18).
    let mut socket = server.open().await;
    let over = request(
        3,
        Op::Send {
            room: "mimi://a.example/r/x".to_owned(),
            message: vec![0; mimid_server::stream::MAX_MLS_OBJECT_SIZE + 1],
            silent: None,
        },
    );
    send(&mut socket, &over).await;
    match receive(&mut socket, None).await {
        Some(ProviderMessage::Error(ErrorMessage {
            id: Some(3),
            code,
            detail,
            ..
        })) => {
            assert_eq!(code, "invalidArguments");
            assert!(
                detail.is_some_and(|d| d.contains("maxMlsObjectSize")),
                "the size check, not the Chat check, refused it"
            );
        }
        other => panic!("expected Error invalidArguments, got {other:?}"),
    }
}

#[tokio::test]
async fn a_request_that_does_not_decode_is_bad_message_with_its_id() {
    let server = server().await;
    let mut socket = server.open().await;
    // {"t": "Teleport", "v": 2, "id": 5}
    let mut frame = vec![0xa3, 0x61, b't', 0x68];
    frame.extend(b"Teleport");
    frame.extend([0x61, b'v', 0x02, 0x62, b'i', b'd', 0x05]);
    socket.send(Message::Binary(frame.into())).await.unwrap();
    expect_error(&mut socket, Some(5), code::BAD_MESSAGE, false).await;
    // A duplicate key: no id is trusted.
    let frame = vec![0xa2, 0x61, b'v', 0x02, 0x61, b'v', 0x02];
    socket.send(Message::Binary(frame.into())).await.unwrap();
    expect_error(&mut socket, None, code::BAD_MESSAGE, false).await;
    // The connection still works.
    send(&mut socket, &request(6, Op::ListConsent)).await;
    assert!(matches!(
        receive(&mut socket, Some(OpKind::ListConsent)).await,
        Some(ProviderMessage::Ack(_))
    ));
}

/// Bead mimid-1wgh.177.1.25 (clean-room findings S2, S14), §5.1: a frame
/// that breaks §3.3 gets a connection-level `badMessage` although its
/// `id` comes first in the map, and an integer key is such a fault; a
/// frame that passes §3.3 but is not a well-formed request gets
/// `badMessage` with its uint `id`, a missing `t` included. The
/// connection stays open after each (§4.5).
#[tokio::test]
async fn only_a_frame_that_passes_section_3_3_is_answered_with_its_id() {
    let server = server().await;
    let mut socket = server.open().await;
    let binary = |bytes: Vec<u8>| Message::Binary(bytes.into());
    // {"id": 5, "t": "ListChats", "v": 2, "x": float16 0.0}
    let mut frame = vec![0xa4, 0x62, b'i', b'd', 0x05, 0x61, b't', 0x69];
    frame.extend(b"ListChats");
    frame.extend([0x61, b'v', 0x02, 0x61, b'x', 0xf9, 0x00, 0x00]);
    socket.send(binary(frame)).await.unwrap();
    expect_error(&mut socket, None, code::BAD_MESSAGE, false).await;
    // {1: 0, "t": "ListChats", "v": 2, "id": 5}: mimid-live's fixture
    // list-chats-integer-key.hex.
    let mut frame = vec![0xa4, 0x01, 0x00, 0x61, b't', 0x69];
    frame.extend(b"ListChats");
    frame.extend([0x61, b'v', 0x02, 0x62, b'i', b'd', 0x05]);
    socket.send(binary(frame)).await.unwrap();
    expect_error(&mut socket, None, code::BAD_MESSAGE, false).await;
    // {"id": 6, "v": 2}: no `t`.
    let frame = vec![0xa2, 0x62, b'i', b'd', 0x06, 0x61, b'v', 0x02];
    socket.send(binary(frame)).await.unwrap();
    expect_error(&mut socket, Some(6), code::BAD_MESSAGE, false).await;
    // {"t": "Subscribe", "v": 2, "id": 7, "since": 1}: `since` not text.
    let mut frame = vec![0xa4, 0x61, b't', 0x69];
    frame.extend(b"Subscribe");
    frame.extend([0x61, b'v', 0x02, 0x62, b'i', b'd', 0x07, 0x65]);
    frame.extend(b"since");
    frame.push(0x01);
    socket.send(binary(frame)).await.unwrap();
    expect_error(&mut socket, Some(7), code::BAD_MESSAGE, false).await;
    send(&mut socket, &request(8, Op::ListConsent)).await;
    assert!(matches!(
        receive(&mut socket, Some(OpKind::ListConsent)).await,
        Some(ProviderMessage::Ack(_))
    ));
}

/// Beads mimid-hehk.11, mimid-hehk.277: a `ClientHello` is held to
/// `MAX_HELLO_BYTES`, 8 KiB, far under `maxRequestBytes`, and one past it
/// is refused `tooLarge` before it is decoded or its token checked; one
/// at it is accepted.
#[tokio::test]
async fn a_hello_past_its_limit_is_too_large_and_at_it_accepted() {
    use mimid_live::cbor::Value;
    let server = server().await;
    let token = server.token.expose_secret();
    // mimid's own hello is a small fraction of the limit.
    assert!(hello(&token).encode().len() < 256);
    let hello_of = |len: usize| {
        let padded = |n: usize| {
            ClientMessage::Hello(ClientHello {
                versions: vec![VERSION],
                token: token.to_string(),
                keepalive: None,
                extra: vec![(Value::Text("pad".into()), Value::Bytes(vec![0; n]))],
            })
        };
        // The bstr head grows from 1 to 3 octets for these lengths.
        let empty = padded(0).encode().len();
        padded(len - empty - 2)
    };
    const LIMIT: usize = 8 * 1024;
    assert_eq!(mimid_live::MAX_HELLO_BYTES, LIMIT);
    let at = hello_of(LIMIT);
    assert_eq!(at.encode().len(), LIMIT);
    let mut socket = server.connect().await;
    send(&mut socket, &at).await;
    assert!(matches!(
        receive(&mut socket, None).await,
        Some(ProviderMessage::Hello(_))
    ));

    let past = hello_of(LIMIT + 1);
    assert_eq!(past.encode().len(), LIMIT + 1);
    let mut socket = server.connect().await;
    send(&mut socket, &past).await;
    expect_error(&mut socket, None, code::TOO_LARGE, true).await;
}

/// Bead mimid-hehk.300: before the hello, a frame header announcing more
/// than `MAX_HELLO_BYTES` is refused `tooLarge` as soon as the header
/// arrives, without the server waiting for (and buffering) the body, and
/// so is a fragmented first message whose fragments add up past it. The
/// body is never sent: a server that waited for it would answer
/// `badMessage` at the hello timeout instead.
#[tokio::test]
async fn a_hello_header_past_its_limit_is_refused_before_its_body() {
    use tokio::io::AsyncWriteExt;
    use tokio_tungstenite::tungstenite::protocol::Role;
    let server = server().await;
    let limit = mimid_live::MAX_HELLO_BYTES as u64;
    // A client frame header (RFC 6455 §5.2): FIN and `opcode`, then the
    // mask bit and the 64-bit length form, then a zero masking key.
    let header = |fin: bool, opcode: u8, len: u64| {
        let mut header = vec![u8::from(fin) << 7 | opcode, 0x80 | 127];
        header.extend_from_slice(&len.to_be_bytes());
        header.extend_from_slice(&[0; 4]);
        header
    };
    let server = &server;
    let raw = |prefix: Vec<u8>| async move {
        let tcp = tokio::net::TcpStream::connect(server.base.trim_start_matches("http://"))
            .await
            .unwrap();
        let (socket, _) = tokio_tungstenite::client_async(server.url(), tcp)
            .await
            .unwrap();
        let mut tcp = socket.into_inner();
        tcp.write_all(&prefix).await.unwrap();
        tokio_tungstenite::WebSocketStream::from_raw_socket(
            tokio_tungstenite::MaybeTlsStream::Plain(tcp),
            Role::Client,
            None,
        )
        .await
    };

    // One binary frame announcing one octet past the limit.
    let mut socket = raw(header(true, 2, limit + 1)).await;
    expect_error(&mut socket, None, code::TOO_LARGE, true).await;

    // A first fragment of half the limit, sent whole, then a continuation
    // announcing the rest and one more.
    let mut prefix = header(false, 2, limit / 2);
    prefix.extend(std::iter::repeat_n(0, (limit / 2) as usize));
    prefix.extend(header(true, 0, limit - limit / 2 + 1));
    let mut socket = raw(prefix).await;
    expect_error(&mut socket, None, code::TOO_LARGE, true).await;
}

/// Bead mimid-1wgh.177.1.25 (clean-room finding S13), §4.3 rule 3: a
/// `ClientHello` with an empty `versions` is not well formed, so it is
/// `badMessage`, not `unsupportedVersion`, and not `badKeepalive` even
/// when its keepalive pair is broken too.
#[tokio::test]
async fn a_hello_with_no_versions_is_bad_message() {
    use mimid_live::cbor::Value;
    let server = server().await;
    let token = server.token.expose_secret();
    let hello_of = |pairs: &[(&str, Value)]| {
        let mut map = vec![
            (Value::Text("v".into()), Value::Uint(1)),
            (Value::Text("t".into()), Value::Text("ClientHello".into())),
            (Value::Text("versions".into()), Value::Array(Vec::new())),
            (Value::Text("token".into()), Value::Text(token.to_string())),
        ];
        map.extend(
            pairs
                .iter()
                .map(|(k, v)| (Value::Text((*k).into()), v.clone())),
        );
        mimid_live::cbor::encode(&Value::Map(map))
    };
    for frame in [
        hello_of(&[]),
        // A zero interval breaks §13.1 as well.
        hello_of(&[
            ("minIntervalSeconds", Value::Uint(0)),
            ("maxIdleSeconds", Value::Uint(120)),
        ]),
    ] {
        let mut socket = server.connect().await;
        socket.send(Message::Binary(frame.into())).await.unwrap();
        expect_error(&mut socket, None, code::BAD_MESSAGE, true).await;
    }
}

#[tokio::test]
async fn subscribe_without_messages_gives_the_message_state() {
    let server = server().await;
    let mut socket = server.open().await;
    send(
        &mut socket,
        &request(
            1,
            Op::Subscribe {
                since: None,
                after: None,
                from_now: None,
            },
        ),
    )
    .await;
    let state = match receive(&mut socket, Some(OpKind::Subscribe)).await {
        Some(ProviderMessage::Ack(ack)) => match ack.result {
            AckResult::Subscribe { state } => state,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    };
    // The Message state of a fresh account, s.m.g (projection.rs).
    assert_eq!(state, "0.0.0");
    send(
        &mut socket,
        &request(
            2,
            Op::Subscribe {
                since: None,
                after: None,
                from_now: None,
            },
        ),
    )
    .await;
    expect_error(&mut socket, Some(2), code::BAD_MESSAGE, false).await;

    // findings log F12: `after` is for a Subscribe without `since`.
    let mut socket = server.open().await;
    send(
        &mut socket,
        &request(
            1,
            Op::Subscribe {
                since: Some(state.clone()),
                after: Some(std::collections::BTreeMap::new()),
                from_now: None,
            },
        ),
    )
    .await;
    expect_error(&mut socket, Some(1), code::BAD_MESSAGE, false).await;

    // A state that does not parse, or one ahead of the account's.
    for since in ["x", "9.9", "9.9.9", "0.0.1"] {
        let mut socket = server.open().await;
        send(
            &mut socket,
            &request(
                1,
                Op::Subscribe {
                    since: Some(since.to_owned()),
                    after: None,
                    from_now: None,
                },
            ),
        )
        .await;
        expect_error(&mut socket, Some(1), code::CANNOT_RESUME, false).await;
    }
}

#[tokio::test]
async fn requests_are_answered_by_the_operations() {
    let server = server().await;
    let mut socket = server.open().await;
    send(&mut socket, &request(1, Op::ListKeyPackages)).await;
    match receive(&mut socket, Some(OpKind::ListKeyPackages)).await {
        Some(ProviderMessage::Ack(ack)) => assert!(matches!(
            ack.result,
            AckResult::ListKeyPackages { ref key_packages, .. } if key_packages.is_empty()
        )),
        other => panic!("{other:?}"),
    }
    // KeyPackage/set create of something that is no KeyPackage:
    // invalidProperties naming keyPackage, the same SetError.
    send(
        &mut socket,
        &request(
            2,
            Op::PublishKeyPackage {
                key_package: vec![1, 2, 3],
                last_resort: None,
            },
        ),
    )
    .await;
    match receive(&mut socket, None).await {
        Some(ProviderMessage::Error(error)) => {
            assert_eq!(error.code, "invalidProperties");
            assert_eq!(error.properties, Some(vec!["keyPackage".to_owned()]));
        }
        other => panic!("{other:?}"),
    }
    // Consent/set create with neither URI the account's: invalidProperties.
    send(
        &mut socket,
        &request(
            3,
            Op::CreateConsent {
                requester_uri: "mimi://b.example/u/x".to_owned(),
                target_uri: "mimi://c.example/u/y".to_owned(),
                room: None,
                requested: None,
                decision: None,
            },
        ),
    )
    .await;
    match receive(&mut socket, None).await {
        Some(ProviderMessage::Error(error)) => assert_eq!(error.code, "invalidProperties"),
        other => panic!("{other:?}"),
    }
    // A room the account has no Chat for.
    send(
        &mut socket,
        &request(
            4,
            Op::Unbind {
                room: "mimi://a.example/r/x".to_owned(),
            },
        ),
    )
    .await;
    expect_error(&mut socket, Some(4), "invalidArguments", false).await;
    send(
        &mut socket,
        &request(
            5,
            Op::FetchAsset {
                room: "mimi://a.example/r/x".to_owned(),
                url: "https://b.example/a".to_owned(),
            },
        ),
    )
    .await;
    expect_error(&mut socket, Some(5), code::NOT_FOUND, false).await;
    // An upload comes back at the asset URL.
    send(
        &mut socket,
        &request(
            6,
            Op::Upload {
                data: b"sealed".to_vec(),
                media_type: None,
            },
        ),
    )
    .await;
    match receive(&mut socket, Some(OpKind::Upload)).await {
        Some(ProviderMessage::Ack(ack)) => match ack.result {
            AckResult::Upload { url, size, blob_id } => {
                assert_eq!(size, 6);
                assert_eq!(url, format!("{}/assets/{blob_id}", server.base));
            }
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

/// Decision mimid-1wgh.83: after an operator deletes Messages by hand, a
/// Subscribe from a position before the deletion is `cannotResume`, and
/// one without a position, or from the new one, replays what is left.
#[tokio::test]
async fn subscribe_from_before_a_deletion_cannot_resume() {
    use mimid_server::store::{FanoutKind, NewFanout};
    use sha2::{Digest, Sha256};
    const DEN: &str = "mimi://c.example/r/den";
    let server = server().await;
    let c = Domain::try_from("c.example".to_owned()).unwrap();
    assert!(
        server
            .store
            .add_follower_member(DEN, &c, ALICE, 1, 1)
            .await
            .unwrap()
    );
    for i in 0..3u8 {
        let bytes = [b'm', i];
        let hash: [u8; 32] = Sha256::digest(bytes).into();
        let mut sender_msg_id = [0; 16];
        sender_msg_id[6..].copy_from_slice(&hash[..10]);
        server
            .store
            .append_fanout(
                DEN,
                &c,
                2,
                &[NewFanout {
                    bytes: &bytes,
                    hash,
                    message_hash: Sha256::digest([b"inner ", &bytes[..]].concat()).into(),
                    sender_msg_id,
                    hub_timestamp: 2,
                    kind: FanoutKind::Application,
                    group_id: None,
                    welcome_refs: Vec::new(),
                }],
            )
            .await
            .unwrap();
    }
    let subscribe = |since: Option<String>| {
        request(
            1,
            Op::Subscribe {
                since,
                after: None,
                from_now: None,
            },
        )
    };
    let mut socket = server.open().await;
    send(&mut socket, &subscribe(None)).await;
    let (all, before) = replay(&mut socket).await;
    assert_eq!(all.len(), 3);

    let db = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(server.dir.path().join("mimid.sqlite"))
            .foreign_keys(false),
    )
    .await
    .unwrap();
    sqlx::query("DELETE FROM follower_event WHERE message_id = ?")
        .bind(&all[1])
        .execute(&db)
        .await
        .unwrap();
    db.close().await;

    let mut socket = server.open().await;
    send(&mut socket, &subscribe(Some(before))).await;
    expect_error(&mut socket, Some(1), code::CANNOT_RESUME, false).await;
    let mut socket = server.open().await;
    send(&mut socket, &subscribe(None)).await;
    let (left, now) = replay(&mut socket).await;
    assert_eq!(left, [all[0].clone(), all[2].clone()]);
    let mut socket = server.open().await;
    send(&mut socket, &subscribe(Some(now))).await;
    let (none, _) = replay(&mut socket).await;
    assert!(none.is_empty());
}

/// Stores one FanoutMessage of bytes `bytes` in room `room` of
/// c.example straight into the store, as the follower would but without
/// announcing it on the change bus, so no subscribed connection looks for
/// it until something else makes it.
async fn store_quietly(server: &Server, room: &str, bytes: &[u8]) {
    use mimid_server::store::{FanoutKind, NewFanout};
    use sha2::{Digest, Sha256};
    let c = Domain::try_from("c.example".to_owned()).unwrap();
    let hash: [u8; 32] = Sha256::digest(bytes).into();
    let mut sender_msg_id = [0; 16];
    sender_msg_id[6..].copy_from_slice(&hash[..10]);
    server
        .store
        .append_fanout(
            room,
            &c,
            2,
            &[NewFanout {
                bytes,
                hash,
                message_hash: Sha256::digest([b"inner ", bytes].concat()).into(),
                sender_msg_id,
                hub_timestamp: 2,
                kind: FanoutKind::Application,
                group_id: None,
                welcome_refs: Vec::new(),
            }],
        )
        .await
        .unwrap();
}

/// Decision mimid-1wgh.183, §6.8: on a subscribed connection, the `Ack`
/// of a `Barrier` follows the `Deliver` of every Message stored before
/// it, and the `Position` that covers them. The Message here is stored
/// without a change-bus announcement, so only the Barrier's own delivery
/// step can find it. Without a subscription the Barrier is
/// `invalidArguments`, and the connection stays usable.
#[tokio::test]
async fn a_barrier_is_answered_after_every_message_stored_before_it() {
    const DEN: &str = "mimi://c.example/r/den";
    let server = server().await;
    let c = Domain::try_from("c.example".to_owned()).unwrap();
    assert!(
        server
            .store
            .add_follower_member(DEN, &c, ALICE, 1, 1)
            .await
            .unwrap()
    );

    let mut idle = server.open().await;
    send(&mut idle, &request(1, Op::Barrier)).await;
    expect_error(&mut idle, Some(1), code::INVALID_ARGUMENTS, false).await;
    send(&mut idle, &request(2, Op::ListConsent)).await;
    assert!(matches!(
        receive(&mut idle, Some(OpKind::ListConsent)).await,
        Some(ProviderMessage::Ack(_))
    ));

    let mut socket = server.open().await;
    send(
        &mut socket,
        &request(
            1,
            Op::Subscribe {
                since: None,
                after: None,
                from_now: None,
            },
        ),
    )
    .await;
    let (none, start) = replay(&mut socket).await;
    assert!(none.is_empty());
    store_quietly(&server, DEN, b"m0").await;
    send(&mut socket, &request(2, Op::Barrier)).await;
    let mut delivered = Vec::new();
    let mut position = None;
    loop {
        match receive(&mut socket, Some(OpKind::Barrier)).await {
            Some(ProviderMessage::Deliver(deliver)) => {
                assert_eq!(deliver.fanout, b"m0");
                delivered.push(deliver.message_id);
            }
            Some(ProviderMessage::Position(p)) => position = Some(p.state),
            Some(ProviderMessage::Changed(_)) => {}
            Some(ProviderMessage::Ack(ack)) => {
                assert_eq!((ack.id, ack.result), (2, AckResult::Done));
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(delivered.len(), 1, "the Message stored before the Barrier");
    let position = position.expect("a Position before the Ack");
    assert_ne!(position, start, "it moved");

    // With nothing new, the Ack comes alone.
    send(&mut socket, &request(3, Op::Barrier)).await;
    match receive(&mut socket, Some(OpKind::Barrier)).await {
        Some(ProviderMessage::Ack(ack)) => assert_eq!(ack.id, 3),
        other => panic!("{other:?}"),
    }
}

/// Bead mimid-1wgh.177.1.38, §6.2: a `Subscribe` with `fromNow` replays
/// nothing of an account with history; its `Ack`'s state is the
/// account's current position, the one a Subscribe without `since`
/// ends at, and a Message stored after it is delivered. With `since` or
/// `after` it is `badMessage`, and the connection stays unsubscribed.
#[tokio::test]
async fn subscribe_from_now_replays_nothing_and_delivers_what_follows() {
    const DEN: &str = "mimi://c.example/r/den";
    let server = server().await;
    let c = Domain::try_from("c.example".to_owned()).unwrap();
    assert!(
        server
            .store
            .add_follower_member(DEN, &c, ALICE, 1, 1)
            .await
            .unwrap()
    );
    for bytes in [b"h0", b"h1"] {
        store_quietly(&server, DEN, bytes).await;
    }
    let subscribe = |since: Option<&str>, after, from_now| {
        request(
            1,
            Op::Subscribe {
                since: since.map(str::to_owned),
                after,
                from_now,
            },
        )
    };
    let mut full = server.open().await;
    send(&mut full, &subscribe(None, None, None)).await;
    let (history, now) = replay(&mut full).await;
    assert_eq!(history.len(), 2);

    let mut refused = server.open().await;
    send(&mut refused, &subscribe(Some(&now), None, Some(true))).await;
    expect_error(&mut refused, Some(1), code::BAD_MESSAGE, false).await;
    send(
        &mut refused,
        &subscribe(None, Some(BTreeMap::new()), Some(true)),
    )
    .await;
    expect_error(&mut refused, Some(1), code::BAD_MESSAGE, false).await;
    // Not subscribed: a Barrier is refused.
    send(&mut refused, &request(2, Op::Barrier)).await;
    expect_error(&mut refused, Some(2), code::INVALID_ARGUMENTS, false).await;

    let mut socket = server.open().await;
    send(&mut socket, &subscribe(None, None, Some(true))).await;
    let (none, state) = replay(&mut socket).await;
    assert!(none.is_empty(), "no replay: {none:?}");
    assert_eq!(state, now);
    store_quietly(&server, DEN, b"n0").await;
    send(&mut socket, &request(2, Op::Barrier)).await;
    let mut delivered = Vec::new();
    loop {
        match receive(&mut socket, Some(OpKind::Barrier)).await {
            Some(ProviderMessage::Deliver(deliver)) => delivered.push(deliver.fanout),
            Some(ProviderMessage::Position(_) | ProviderMessage::Changed(_)) => {}
            Some(ProviderMessage::Ack(ack)) => {
                assert_eq!(ack.id, 2);
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(delivered, [b"n0".to_vec()]);
}

/// The `Deliver`s of a Subscribe's replay, by Message id, and its `Ack`'s
/// state.
async fn replay(socket: &mut Socket) -> (Vec<String>, String) {
    let mut delivered = Vec::new();
    loop {
        match receive(socket, Some(OpKind::Subscribe)).await {
            Some(ProviderMessage::Deliver(deliver)) => delivered.push(deliver.message_id),
            Some(ProviderMessage::Ack(ack)) => match ack.result {
                AckResult::Subscribe { state } => return (delivered, state),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }
}

/// Bead mimid-e64f.21: past the account's key material limit, the
/// stream answers `rateLimited` with `retryAfter`, before the request is
/// checked. Oracle: docs/design/binary-live-stream.md §5.6 and the limit
/// the server was given (2, then
/// one an hour).
#[tokio::test]
async fn key_material_over_the_limit_is_rate_limited() {
    let server = server().await;
    let mut socket = server.open().await;
    let fetch = |id| {
        request(
            id,
            Op::FetchKeyMaterial {
                room: "mimi://a.example/r/x".to_owned(),
                request: vec![0; 3],
            },
        )
    };
    // Within the limit, the request is checked as before.
    for id in 1..=2 {
        send(&mut socket, &fetch(id)).await;
        expect_error(&mut socket, Some(id), code::INVALID_ARGUMENTS, false).await;
    }
    // A second connection of the account shares its bucket.
    let mut socket = server.open().await;
    send(&mut socket, &fetch(7)).await;
    match receive(&mut socket, Some(OpKind::FetchKeyMaterial)).await {
        Some(ProviderMessage::Error(error)) => {
            assert_eq!(error.id, Some(7));
            assert_eq!(error.code, code::RATE_LIMITED);
            assert!(
                error
                    .retry_after
                    .is_some_and(|s| (3599..=3600).contains(&s))
            );
        }
        other => panic!("{other:?}"),
    }
}

/// The shortest pair the wire can carry, since both values are whole
/// seconds (draft-atwood-mimi-keepalive-00 §4.1): one second between
/// probes and four of idle, which is 15 x 1 < 4 x 4. The period a prober
/// paces itself by inside it is 1.333 seconds, and the keepalive tests
/// take seconds because of it.
fn probe_pair() -> Keepalive {
    Keepalive::new(1, 4).expect("15 x 1 < 4 x 4")
}

/// The provider probes a quiet connection with a WebSocket Ping
/// (decision mimid-1wgh.133). The stream has no keepalive message of its
/// own, so the probe is the transport's: it shows the far end's read loop
/// is turning, and it gives a middlebox that reaps idle carriers
/// something to see.
///
/// The client here states no pair, so the provider probes it on the pair
/// the provider stated itself: bead mimid-mm42's compatibility
/// requirement, that a client offering nothing still works.
///
/// The Ping is the event waited for, so a provider that never probes
/// hangs this test rather than failing it on a loaded machine.
#[tokio::test]
async fn a_quiet_connection_that_states_no_keepalive_is_pinged() {
    let server = server_pinged(probe_pair()).await;
    let mut socket = server.open().await;
    loop {
        match socket.next().await {
            Some(Ok(Message::Ping(payload))) => {
                assert!(payload.is_empty(), "{payload:?}");
                return;
            }
            Some(Ok(_)) => {}
            other => panic!("the connection ended before any Ping: {other:?}"),
        }
    }
}

/// The provider probes on the pair the client stated, not on its own
/// (draft-atwood-mimi-keepalive-00 §4.3): the provider here offers the
/// deployed pair, which would not probe for well over a minute, and the
/// client states seconds.
///
/// The deadline is the one assertion of time in these tests, and it is
/// what makes the test mean anything: ten seconds is longer than several
/// of the periods the client stated and shorter than one of the
/// provider's own, whose shortest jittered interval is 32 seconds, so
/// only a provider pacing itself by the client's pair meets it.
#[tokio::test]
async fn a_connection_is_probed_on_the_pair_it_stated() {
    let server = server_pinged(Keepalive::default()).await;
    let mut socket = server.connect().await;
    send(
        &mut socket,
        &hello_stating(&server.token.expose_secret(), probe_pair()),
    )
    .await;
    let pinged = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            match socket.next().await {
                Some(Ok(Message::Ping(_))) => return true,
                Some(Ok(_)) => {}
                other => panic!("the connection ended before any Ping: {other:?}"),
            }
        }
    })
    .await;
    assert_eq!(pinged, Ok(true), "no Ping on the client's own interval");
}

/// A connection that answers no Ping is closed. Not polling the socket
/// is what makes it silent: the WebSocket layer answers a Ping while a
/// client is reading, so a client that reads nothing sends nothing, as a
/// client whose carrier a middlebox reaped does.
///
/// The sleep is the input, not a deadline on an answer: it is how long
/// this client stays silent. Twice the idle tolerance, because the
/// provider gives up after three or four jittered periods, and a client
/// that woke sooner would answer a buffered Ping with a Pong and keep
/// the carrier alive. The assertion after it waits for the close with no
/// deadline at all, so a provider that keeps the connection forever hangs
/// the test.
#[tokio::test]
async fn a_connection_that_answers_no_ping_is_closed() {
    let pair = probe_pair();
    let server = server_pinged(pair).await;
    let mut socket = server.open().await;
    tokio::time::sleep(pair.max_idle() * 2).await; // clock is the event: the client's silence, an input
    loop {
        match socket.next().await {
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Binary(_))) => {}
            None | Some(Ok(Message::Close(_))) | Some(Err(_)) => return,
            Some(Ok(other)) => panic!("unexpected frame: {other:?}"),
        }
    }
}

/// Bead mimid-1wgh.177.1.35: a connection the provider keeps sending to
/// is closed all the same once its client falls silent. What the
/// provider sends says nothing about the far end: a carrier that is gone,
/// or a client that stopped reading, still lets frames into the kernel's
/// buffers. Oracle: docs/design/binary-live-stream.md §13.3 and
/// draft-atwood-mimi-keepalive-00 §4.4, which measure the idle tolerance
/// from when the far end was last heard, and the arithmetic of §13.4: the
/// prober closes at the end of the first quiet period by which two probes
/// are unanswered and `maxIdleSeconds` has passed, so before
/// `maxIdleSeconds` plus the longest interval, 1.2 P.
///
/// The client states two seconds and ten, whose shortest interval is
/// 2.67 seconds, and says nothing after its `Subscribe`: not polling the
/// socket is what keeps it from answering a Ping with a Pong. Meanwhile a
/// Message is stored in its room every half second, well inside that
/// interval even where a debug build's write takes half a second itself,
/// so each one reaches the provider's loop before a quiet period can run
/// out. The pair of [`probe_pair`] would not do: its shortest interval,
/// 1.07 seconds, is about two such writes.
///
/// The sleep is the input, the bound plus slack for a loaded machine.
/// After it the client reads what was buffered; a provider that has
/// closed has at most a few dozen frames waiting, and one that has not
/// keeps sending, so the read is given two seconds to reach the close.
#[tokio::test]
async fn a_client_that_only_receives_is_closed_when_it_falls_silent() {
    const ROOM: &str = "mimi://c.example/r/den";
    const EVERY: std::time::Duration = std::time::Duration::from_millis(500);
    const SLACK: std::time::Duration = std::time::Duration::from_secs(3);

    let pair = Keepalive::new(2, 10).expect("15 x 2 < 4 x 10");
    assert!(
        EVERY * 4 < pair.period() * 4 / 5,
        "a Message well inside every interval"
    );
    let server = server().await;
    let hub = Domain::try_from("c.example".to_owned()).unwrap();
    let since = server.store.follower_next_seq().await.unwrap();
    assert!(
        server
            .store
            .add_follower_member(ROOM, &hub, ALICE, since, 1)
            .await
            .unwrap()
    );
    let mut socket = server.connect().await;
    send(
        &mut socket,
        &hello_stating(&server.token.expose_secret(), pair),
    )
    .await;
    assert!(matches!(
        receive(&mut socket, None).await,
        Some(ProviderMessage::Hello(_))
    ));
    send(
        &mut socket,
        &request(
            1,
            Op::Subscribe {
                since: None,
                after: None,
                from_now: None,
            },
        ),
    )
    .await;
    assert!(matches!(
        receive(&mut socket, Some(OpKind::Subscribe)).await,
        Some(ProviderMessage::Ack(_))
    ));

    let store = server.store.clone();
    let announce = server.follower.appended_sender();
    let writer = tokio::spawn(async move {
        let mut every = tokio::time::interval(EVERY);
        for n in 0..u64::MAX {
            every.tick().await;
            let bytes = format!("message {n}").into_bytes();
            let hash: [u8; 32] = Sha256::digest(&bytes).into();
            let mut sender_msg_id = [0; 16];
            sender_msg_id[..8].copy_from_slice(&n.to_be_bytes());
            let appended = store
                .append_fanout(
                    ROOM,
                    &hub,
                    1,
                    &[NewFanout {
                        bytes: &bytes,
                        hash,
                        message_hash: Sha256::digest([b"inner ", &bytes[..]].concat()).into(),
                        sender_msg_id,
                        hub_timestamp: 1,
                        kind: FanoutKind::Application,
                        group_id: None,
                        welcome_refs: Vec::new(),
                    }],
                )
                .await
                .unwrap();
            for seq in appended.new_seqs {
                let _ = announce.send((ROOM.to_owned(), seq));
            }
        }
    });

    let silence = pair.max_idle() + pair.period() * 6 / 5 + SLACK;
    tokio::time::sleep(silence).await; // clock is the event: the client's silence, an input
    let closed = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let mut delivered = 0;
        loop {
            match socket.next().await {
                Some(Ok(Message::Binary(_))) => delivered += 1,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                None | Some(Ok(Message::Close(_))) | Some(Err(_)) => return delivered,
                Some(Ok(other)) => panic!("unexpected frame: {other:?}"),
            }
        }
    })
    .await;
    writer.abort();
    let delivered = closed.expect("the provider kept a silent client's connection open");
    // The provider was sending all along, so the test tested something.
    assert!(delivered > 1, "{delivered} frames");
}

/// A `ClientHello` whose pair leaves a prober no base period it may
/// legally pace itself by is refused with the stream's own code
/// (draft-atwood-mimi-keepalive-00 §4.1; bead mimid-mm42). The frame is
/// built from CBOR rather than from [`ClientHello`], which cannot hold
/// such a pair.
#[tokio::test]
async fn a_hello_whose_keepalive_leaves_no_room_is_refused() {
    use mimid_live::cbor::{Value, encode};

    let text = |t: &str| Value::Text(t.to_owned());
    let server = server().await;
    // Three times the interval at the idle tolerance, one second more
    // than that (the pair of bead mimid-f9x4.1, which leaves a prober no
    // legal base period), a pair of ones, and a zero interval.
    for (min, max) in [(30, 90), (30, 91), (1, 1), (0, 10)] {
        let mut socket = server.connect().await;
        let frame = encode(&Value::Map(vec![
            (text("v"), Value::Uint(1)),
            (text("t"), text("ClientHello")),
            (text("versions"), Value::Array(vec![Value::Uint(VERSION)])),
            (text("token"), text(&server.token.expose_secret())),
            (text("minIntervalSeconds"), Value::Uint(min)),
            (text("maxIdleSeconds"), Value::Uint(max)),
        ]));
        socket
            .send(Message::Binary(frame.into()))
            .await
            .expect("the frame goes out");
        expect_error(&mut socket, None, code::BAD_KEEPALIVE, true).await;
    }
}

/// Bead mimid-hehk.299: an account's live connections are capped at two
/// per bound client (a subscribed and a bulk one, decision
/// mimid-1wgh.184) plus `ACCOUNT_CONNECTION_SLACK`, computed at each
/// hello. Past it the account's oldest connection is closed with a
/// connection-level `rateLimited` (docs/design/binary-live-stream.md
/// §4.6), the newest is let in, and another account still connects.
/// Binding a client raises the cap at the next hello.
#[tokio::test]
async fn an_account_past_its_connection_cap_loses_its_oldest_and_another_connects() {
    let server = server().await;
    server
        .store
        .bind_client(ALICE, "mimi://a.example/d/one", b"key-one", None)
        .await
        .unwrap();
    let cap = mimid_server::admission::account_connection_cap(1);
    assert_eq!(cap, 2 + mimid_server::admission::ACCOUNT_CONNECTION_SLACK);
    let mut open = Vec::new();
    for _ in 0..cap {
        open.push(server.open().await);
    }
    // One past the cap: the oldest is closed, saying why.
    open.push(server.open().await);
    match receive(&mut open[0], None).await {
        Some(ProviderMessage::Error(error)) => {
            assert_eq!((error.id, error.code.as_str()), (None, code::RATE_LIMITED));
            assert!(
                error.retry_after.is_some_and(|after| after >= 1),
                "{error:?}"
            );
        }
        other => panic!("expected Error rateLimited, got {other:?}"),
    }
    assert!(receive(&mut open[0], None).await.is_none(), "closed");
    // The rest, the newest among them, are served.
    for (id, socket) in open.iter_mut().enumerate().skip(1) {
        send(socket, &request(id as u64, Op::ListChats)).await;
        assert!(matches!(
            receive(socket, Some(OpKind::ListChats)).await,
            Some(ProviderMessage::Ack(_))
        ));
    }
    // Another account connects meanwhile.
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let bob = server
        .store
        .create_account(&domain, "mimi://a.example/u/bob", 5)
        .await
        .unwrap();
    let bob = server.store.issue_token(&bob, 5).await.unwrap();
    let mut other = server.connect().await;
    send(&mut other, &hello(&bob.expose_secret())).await;
    assert!(matches!(
        receive(&mut other, None).await,
        Some(ProviderMessage::Hello(_))
    ));
    send(&mut other, &request(1, Op::ListChats)).await;
    assert!(matches!(
        receive(&mut other, Some(OpKind::ListChats)).await,
        Some(ProviderMessage::Ack(_))
    ));
    // A second bound client: two more connections close nothing.
    server
        .store
        .bind_client(ALICE, "mimi://a.example/d/two", b"key-two", None)
        .await
        .unwrap();
    open.push(server.open().await);
    open.push(server.open().await);
    for (id, socket) in open.iter_mut().enumerate().skip(1) {
        send(socket, &request(100 + id as u64, Op::ListChats)).await;
        assert!(matches!(
            receive(socket, Some(OpKind::ListChats)).await,
            Some(ProviderMessage::Ack(_))
        ));
    }
}
