//! `credentialTypes` of `ProviderHello` (bead mimid-1wgh.177.1.6;
//! docs/design/binary-live-stream.md §4.2): an agent whose credential
//! type the provider does not list publishes no KeyPackage and says why;
//! one whose type is listed, or a provider that lists none, publishes as
//! before.
//!
//! mimid's own provider always lists basic, the type of these agents, so
//! the provider here is a stand-in on a socket: it answers the hello with
//! the list under test and records every request, acknowledging each
//! `PublishKeyPackage` and `ListKeyPackages`. The oracle is what reached it.

use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use mimid_agent_core::{Agent, AgentConfig, AgentError, DidWebvhConfig, HostOptions};
use mimid_live::{
    Ack, AckResult, ClientMessage, Op, OpKind, ProviderHello, ProviderMessage, VERSION,
};
use tokio_tungstenite::tungstenite::Message;

const ALICE: &str = "mimi://a.example/u/alice";

/// An ExternalSender (RFC 9420 §12.1.8.1): a 32-octet signature key and
/// a BasicCredential whose identity is "hub".
fn hub_sender() -> Vec<u8> {
    let mut bytes = vec![0x20];
    bytes.extend([7; 32]);
    bytes.extend([0x00, 0x01, 0x03]);
    bytes.extend(b"hub");
    bytes
}

fn hello(credential_types: Option<Vec<u16>>) -> ProviderMessage {
    ProviderMessage::Hello(ProviderHello {
        version: VERSION,
        user_uri: ALICE.to_owned(),
        room_id_prefix: "mimi://a.example/r/".to_owned(),
        hub_sender: hub_sender(),
        cipher_suites: vec![1],
        credential_types,
        max_key_packages: 10,
        max_key_package_lifetime: None,
        max_clients: None,
        max_message_bytes: mimid_live::MAX_MESSAGE_BYTES as u64,
        max_request_bytes: mimid_live::MAX_REQUEST_BYTES as u64,
        max_mls_object_size: None,
        stores_assets: false,
        asset_lifetime: None,
        message_retention: None,
        fetches_assets: false,
        accepted_rooms: false,
        keepalive: None,
        extra: Vec::new(),
    })
}

/// Serves one connection at a fresh address with `credential_types` in
/// its hello: the base URL, and the kinds of the requests it received.
async fn provider(credential_types: Option<Vec<u16>>) -> (String, Arc<Mutex<Vec<OpKind>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let Some(Ok(Message::Binary(first))) = socket.next().await else {
            panic!("no ClientHello")
        };
        assert!(matches!(
            ClientMessage::decode(&first),
            Ok(ClientMessage::Hello(_))
        ));
        socket
            .send(Message::Binary(hello(credential_types).encode().into()))
            .await
            .unwrap();
        while let Some(Ok(frame)) = socket.next().await {
            let Message::Binary(bytes) = frame else {
                continue;
            };
            let Ok(ClientMessage::Request(request)) = ClientMessage::decode(&bytes) else {
                panic!("not a request")
            };
            log.lock().unwrap().push(request.op.kind());
            let result = match request.op {
                Op::PublishKeyPackage { .. } => AckResult::PublishKeyPackage {
                    key_package_ref: vec![0x20; 33],
                    last_resort: false,
                },
                Op::ListKeyPackages => AckResult::ListKeyPackages {
                    state: "0".to_owned(),
                    key_packages: Vec::new(),
                },
                _ => continue,
            };
            {
                let ack = ProviderMessage::Ack(Ack {
                    v: VERSION,
                    id: request.id,
                    result,
                    extra: Vec::new(),
                });
                socket
                    .send(Message::Binary(ack.encode().into()))
                    .await
                    .unwrap();
            }
        }
    });
    (base, seen)
}

async fn alice(base: String, dir: &std::path::Path) -> Agent {
    Agent::open(AgentConfig {
        server_url: base,
        token: "tok".to_owned(),
        user_uri: ALICE.to_owned(),
        state_dir: dir.join("alice"),
        full_tree_hubs: Vec::new(),
        did_webvh: DidWebvhConfig::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap()
}

/// A provider that lists only a did_webvh type: the basic agent mints
/// and sends nothing, neither to publish nor before hosting a room, and
/// the error names its type and the provider's list.
#[tokio::test]
async fn a_type_the_provider_does_not_list_is_not_published() {
    let dir = tempfile::tempdir().unwrap();
    let (base, seen) = provider(Some(vec![0x0008])).await;
    let mut agent = alice(base, dir.path()).await;
    assert_eq!(agent.credential_type(), 0x0001);
    let error = agent.publish_key_packages(2).await.unwrap_err();
    match &error {
        AgentError::CredentialTypeNotAccepted {
            credential_type,
            accepted,
        } => {
            assert_eq!(*credential_type, 0x0001);
            assert_eq!(accepted, &vec![0x0008]);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        error.to_string(),
        "the provider does not accept credential type 0x0001 in a KeyPackage; it accepts 0x0008"
    );
    assert!(matches!(
        agent.host_room(&HostOptions::named("r")).await,
        Err(AgentError::CredentialTypeNotAccepted { .. })
    ));
    assert_eq!(agent.key_packages_outstanding(), 0);
    // A request after them is answered, so it reached the provider, as
    // the two above would have, before it, had the agent sent them.
    agent.refresh_key_packages().await.unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![OpKind::ListKeyPackages]);
}

/// A provider that lists the agent's type, and one that lists none, get
/// the KeyPackages as before.
#[tokio::test]
async fn a_listed_type_or_no_list_is_published() {
    for types in [Some(vec![0x0001, 0x0008]), None] {
        let dir = tempfile::tempdir().unwrap();
        let (base, seen) = provider(types.clone()).await;
        let mut agent = alice(base, dir.path()).await;
        agent.publish_key_packages(2).await.unwrap();
        assert_eq!(agent.key_packages_outstanding(), 2, "{types:?}");
        assert_eq!(
            seen.lock()
                .unwrap()
                .iter()
                .filter(|k| **k == OpKind::PublishKeyPackage)
                .count(),
            2,
            "{types:?}"
        );
    }
}
