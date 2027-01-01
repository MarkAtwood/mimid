//! Two users, alice and bob, each an agent behind an [`AgentChat`], on one
//! in-process mimid server (a.example). Everything a chat client does goes
//! through JMAP method calls on a `jmap_server::Dispatcher`: alice creates
//! a group Chat with bob, bob's sync joins it once he allows alice, both
//! post and each reads the other's Message, and alice leaves (bead
//! mimid-1wgh.13.9). Publishing KeyPackages and the consent decision have
//! no JMAP Chat method, so they go to the agents directly.
//!
//! Oracles:
//!
//! - Text equality: each reader gets exactly the body the other posted.
//! - `senderMsgId` agreement: the sender's stored Message and the
//!   receiver's converted one carry the same `senderMsgId`, which both
//!   derive independently from the hub's acceptance time and the MIMI
//!   message ID (draft-atwood-jmap-chat-mimi-00 §Message Identifiers).
//! - Senders: the received Message's `senderId` is a ChatContact whose
//!   `identity` is the sender's user URI (§Senders).
//! - The room: both Chats are bound to the room alice's agent hosted, as
//!   each store records it, and neither carries a `roomId`, which
//!   jmap-chat-spec ff79fbd cut from draft-atwood-jmap-chat-mimi-00 (a
//!   converting party does not say how it records the binding, §Conventions
//!   and Definitions); the agents' participant lists after the leave.

#![forbid(unsafe_code)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex};

use jmap_server::{Dispatcher, Id, JmapRequest, State};
use mimi_content::{
    AV_METADATA_KEY, AvMediaType, AvMetadata, AvMetadataEntry, Disposition, ExtensionKey,
    Extensions, MimiContent, NestedPart, Part, PartSemantics,
};
use mimid_agent_core::{Agent, AgentConfig, RoomStatus};
use mimid_agent_jmap::{AgentChat, Options, SyncReport};
use mimid_live::{Ack, AckResult, ClientMessage, ErrorMessage, Op, ProviderMessage};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::Relay;
use mimid_server::http::router;
use mimid_server::hub::fanout::Fanout;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::store::Store;
use mimid_server::stream::{self, StreamOptions};
use serde_json::{Value, json};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";
/// The client's `sentAt` for every Message it posts.
const SENT_AT: &str = "2026-11-16T12:00:00Z";

/// A running server: its base URL and a token per user.
struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    /// What a client's waits are woken by.
    changes: common::Changes,
}

/// Starts a.example's stack as `main.rs` wires it, as
/// mimid-agent-core's two_agents test does, with accounts for `users`.
async fn server(dir: &Path, users: &[&'static str]) -> Server {
    server_with(dir, users, None).await
}

/// A stand-in for mimid-server's attachment operations, so a test can see
/// and alter what is stored: a relay in front of the server's live stream
/// (docs/design/binary-live-stream.md §12) that answers `Upload` itself,
/// keeping the octets under a `blobId` of its own and giving the URL
/// `{base}/assets/{blobId}`, and answers `FetchAsset` with the octets kept
/// for the URL's blobId, recording the request's room. Every other frame
/// passes on unchanged. No authorization of its own: the server behind it
/// checks each connection's hello.
#[derive(Clone, Default)]
struct Assets {
    /// blobId to the stored (sealed) octets.
    stored: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    /// The `room` of each `FetchAsset`, as the relay received it.
    fetched_rooms: Arc<Mutex<Vec<String>>>,
    /// How many of the next `FetchAsset`s answer `serverUnavailable`, the
    /// code the server gives where the asset's provider failed.
    unavailable: Arc<std::sync::atomic::AtomicUsize>,
}

impl Assets {
    /// The octets stored under `blob_id`, replaced by `change` of them.
    fn tamper(&self, blob_id: &str, change: impl FnOnce(&mut Vec<u8>)) {
        change(self.stored.lock().unwrap().get_mut(blob_id).unwrap());
    }

    fn ids(&self) -> Vec<String> {
        self.stored.lock().unwrap().keys().cloned().collect()
    }

    /// The answer to `request` when the stand-in owns its operation:
    /// `Upload` and `FetchAsset`; `None` for every other request.
    fn answer(&self, request: &mimid_live::Request, base: &str) -> Option<ProviderMessage> {
        use std::sync::atomic::Ordering;
        let result = match &request.op {
            Op::Upload { data, .. } => {
                let mut stored = self.stored.lock().unwrap();
                let blob_id = format!("blob{}", stored.len());
                stored.insert(blob_id.clone(), data.clone());
                AckResult::Upload {
                    url: format!("{base}/assets/{blob_id}"),
                    blob_id,
                    size: data.len() as u64,
                }
            }
            Op::FetchAsset { room, url } => {
                if self
                    .unavailable
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok()
                {
                    return Some(ProviderMessage::Error(ErrorMessage::new(
                        Some(request.id),
                        "serverUnavailable",
                    )));
                }
                self.fetched_rooms.lock().unwrap().push(room.clone());
                let blob_id = url.strip_prefix(&format!("{base}/assets/")).unwrap();
                match self.stored.lock().unwrap().get(blob_id) {
                    Some(bytes) => AckResult::FetchAsset {
                        data: bytes.clone(),
                    },
                    None => {
                        return Some(ProviderMessage::Error(ErrorMessage::new(
                            Some(request.id),
                            "notFound",
                        )));
                    }
                }
            }
            _ => return None,
        };
        Some(ProviderMessage::Ack(Ack {
            v: request.v,
            id: request.id,
            result,
            extra: Vec::new(),
        }))
    }
}

/// Serves [`Assets`] as a relay in front of the live stream of the
/// server at `upstream`: the base URL agents reach the server through.
async fn assets_relay(assets: Assets, upstream: String) -> String {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (assets, upstream) = (assets.clone(), upstream.clone());
            tokio::spawn(async move {
                let Ok(client) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                let url = format!("{}{}", upstream.replacen("http", "ws", 1), mimid_live::PATH);
                let Ok((server, _)) = tokio_tungstenite::connect_async(url).await else {
                    return;
                };
                let (to_client, mut from_client) = client.split();
                let (mut to_server, mut from_server) = server.split();
                // Both directions write to the client: the relay's own
                // answers and the server's frames.
                let to_client = Arc::new(tokio::sync::Mutex::new(to_client));
                let up = {
                    let to_client = Arc::clone(&to_client);
                    async move {
                        while let Some(Ok(message)) = from_client.next().await {
                            if let Message::Binary(bytes) = &message
                                && let Ok(ClientMessage::Request(request)) =
                                    ClientMessage::decode(bytes)
                                && let Some(answer) = assets.answer(&request, &upstream)
                            {
                                let frame = Message::Binary(answer.encode().into());
                                if to_client.lock().await.send(frame).await.is_err() {
                                    return;
                                }
                                continue;
                            }
                            if to_server.send(message).await.is_err() {
                                return;
                            }
                        }
                    }
                };
                let down = async move {
                    while let Some(Ok(message)) = from_server.next().await {
                        if to_client.lock().await.send(message).await.is_err() {
                            return;
                        }
                    }
                };
                tokio::select! {
                    () = up => {}
                    () = down => {}
                }
            });
        }
    });
    base
}

/// As [`server`], with [`Assets`] in front of it when `assets` is given.
async fn server_with(dir: &Path, users: &[&'static str], assets: Option<Assets>) -> Server {
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_text = format!("http://{}", listener.local_addr().unwrap());
    let base = BaseUrl::try_from(base_text.clone()).unwrap();
    let store = Store::open_without_fsync(&dir.join("mimid.sqlite"), &domain)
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
    let mut tokens = BTreeMap::new();
    for user in users {
        let account = store.create_account(&domain, user, 1).await.unwrap();
        // This test is not about the provider's consent policy
        // (decision mimid-1wgh.369): keep pre-0040 implicit behaviour
        // so its invitations need no consent exchange.
        store
            .set_consent_mode(user, mimid_server::store::ConsentMode::Implicit)
            .await
            .unwrap();
        let token = store.issue_token(&account, 2).await.unwrap();
        tokens.insert(*user, token.expose_secret());
    }
    let stream_routes = stream::router(
        &base,
        store,
        Arc::clone(&hub),
        Arc::clone(&follower),
        StreamOptions::default(),
    )
    .unwrap();
    let changes = common::Changes::of(&follower);
    let app = router(directory(&base), hub, follower).merge(stream_routes);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let base_text = match assets {
        Some(assets) => assets_relay(assets, base_text).await,
        None => base_text,
    };
    Server {
        base: base_text,
        tokens,
        changes,
    }
}

/// One user's JMAP Chat account over their agent, and a dispatcher
/// serving it.
struct Client {
    chat: Arc<AgentChat>,
    dispatcher: Dispatcher<Id>,
    /// The server's change signal, which wakes every wait below.
    changes: common::Changes,
}

impl Client {
    async fn new(server: &Server, user: &'static str, account: &str, dir: &Path) -> Self {
        Self::open(server, user, account, dir, false, false).await
    }

    /// As [`Client::new`]; with `persisted`, the account's objects are kept
    /// in the agent's database (bead mimid-1wgh.13.12), and with
    /// `blobs`, attachments in `<dir>/<user>-blobs` (bead mimid-1wgh.14).
    async fn open(
        server: &Server,
        user: &'static str,
        account: &str,
        dir: &Path,
        persisted: bool,
        blobs: bool,
    ) -> Self {
        Self::open_with(
            server,
            user,
            account,
            dir,
            persisted,
            blobs,
            Options::default(),
        )
        .await
    }

    /// As [`Client::open`], with `options`.
    async fn open_with(
        server: &Server,
        user: &'static str,
        account: &str,
        dir: &Path,
        persisted: bool,
        blobs: bool,
        options: Options,
    ) -> Self {
        let mut agent = Agent::open(AgentConfig {
            server_url: server.base.clone(),
            token: server.tokens[user].clone(),
            user_uri: user.to_owned(),
            state_dir: dir.join(user.rsplit('/').next().unwrap()),
            full_tree_hubs: Vec::new(),
            did_webvh: Default::default(),
            world_access: Default::default(),
            server_roots: Vec::new(),
        })
        .await
        .unwrap();
        agent.publish_key_packages(2).await.unwrap();
        let name = user.rsplit('/').next().unwrap();
        let mut chat = AgentChat::new(agent, Id::from(account), options);
        if persisted {
            chat = chat.persisted().await.unwrap();
        }
        if blobs {
            chat = chat.with_blobs(dir.join(format!("{name}-blobs"))).unwrap();
        }
        let chat = Arc::new(chat);
        let mut dispatcher = Dispatcher::new();
        AgentChat::register(&chat, &mut dispatcher);
        Self {
            chat,
            dispatcher,
            changes: server.changes.clone(),
        }
    }

    fn account(&self) -> &str {
        self.chat.account_id().as_ref()
    }

    /// One method call; returns its response arguments, or panics on a
    /// method-level error.
    async fn call(&self, method: &str, args: Value) -> Value {
        let (name, args) = self.raw_call(method, args).await;
        assert_eq!(name, method, "{args}");
        args
    }

    /// One method call; its response's name and arguments.
    async fn raw_call(&self, method: &str, mut args: Value) -> (String, Value) {
        args["accountId"] = json!(self.account());
        let request: JmapRequest = serde_json::from_value(json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:chat"],
            "methodCalls": [[method, args, "c0"]],
        }))
        .unwrap();
        let response = self
            .dispatcher
            .dispatch(request, self.chat.account_id().clone(), State::from("0"))
            .await;
        let response = serde_json::to_value(response).unwrap();
        let [name, args, _] = &response["methodResponses"][0].as_array().unwrap()[..] else {
            panic!("{response}");
        };
        (name.as_str().unwrap().to_owned(), args.clone())
    }

    /// The account's Message state.
    async fn message_state(&self) -> Value {
        self.call("Message/get", json!({"ids": []})).await["state"].clone()
    }

    /// The single created object of a `/set` create of `object`.
    async fn create(&self, type_name: &str, object: Value) -> Value {
        let answer = self
            .call(
                &format!("{type_name}/set"),
                json!({"create": {"k": object}}),
            )
            .await;
        assert!(
            answer["notCreated"]
                .as_object()
                .is_none_or(|m| m.is_empty()),
            "{answer}"
        );
        answer["created"]["k"].clone()
    }

    /// The SetError of a `/set` create of `object` that must fail.
    async fn refused_create(&self, type_name: &str, object: Value) -> Value {
        let answer = self
            .call(
                &format!("{type_name}/set"),
                json!({"create": {"k": object}}),
            )
            .await;
        answer["notCreated"]["k"].clone()
    }

    async fn get(&self, type_name: &str, ids: Option<Vec<&str>>) -> Vec<Value> {
        let answer = self
            .call(&format!("{type_name}/get"), json!({"ids": ids}))
            .await;
        answer["list"].as_array().unwrap().clone()
    }

    async fn messages(&self, chat: &str) -> Vec<Value> {
        let ids = self
            .call("Message/query", json!({"filter": {"chatId": chat}}))
            .await["ids"]
            .clone();
        let ids: Vec<String> = serde_json::from_value(ids).unwrap();
        self.get("Message", Some(ids.iter().map(String::as_str).collect()))
            .await
    }

    /// Syncs until `done` holds, for up to ten seconds (fanout to local
    /// users is asynchronous). Agent problems fail the test.
    /// Syncs until `done` picks a report, woken between syncs by the
    /// server.
    ///
    /// A sync is a request, so something has to say when to make one.
    /// The server's change signal is that something; the watch is taken
    /// before the first sync, so a change made while a sync is in
    /// flight waits in the channel instead of being missed.
    async fn sync_until<F, Fut>(&self, mut done: F) -> SyncReport
    where
        F: FnMut(SyncReport) -> Fut,
        Fut: Future<Output = Option<SyncReport>>,
    {
        let mut watch = self.changes.watch(self.chat.store());
        let what = format!("{}: the expected state", self.account());
        loop {
            let report = self.chat.sync().await.unwrap();
            assert!(report.problems.is_empty(), "{report:?}");
            if let Some(report) = done(report).await {
                return report;
            }
            watch.again(&what).await;
        }
    }

    /// Syncs until `chat` holds `n` messages or more, woken between
    /// syncs by the server.
    async fn sync_until_messages(&self, chat: &str, n: usize) -> Vec<Value> {
        let mut watch = self.changes.watch(self.chat.store());
        let what = format!("{}: {n} messages", self.account());
        loop {
            let report = self.chat.sync().await.unwrap();
            assert!(report.problems.is_empty(), "{report:?}");
            let messages = self.messages(chat).await;
            if messages.len() >= n {
                return messages;
            }
            watch.again(&what).await;
        }
    }
}

fn member_ids(chat: &Value) -> Vec<String> {
    let mut ids: Vec<String> = chat["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

#[tokio::test]
async fn two_accounts_chat_through_jmap() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Client::new(&server, ALICE, "alice", dir.path()).await;
    let bob = Client::new(&server, BOB, "bob", dir.path()).await;

    // alice: a contact for bob, then a group Chat with him.
    let bob_contact = alice.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let created = alice
        .create(
            "Chat",
            json!({"kind": "group", "name": "planning", "memberIds": [bob_contact]}),
        )
        .await;
    let chat_a = created["id"].as_str().unwrap().to_owned();
    assert!(created.get("roomId").is_none(), "{created}");
    let room = alice
        .chat
        .room_of_chat(&Id::from(chat_a.as_str()))
        .expect("the Chat is bound to a room");
    assert!(room.starts_with("mimi://a.example/r/"), "{room}");
    {
        let agent = alice.chat.agent().lock().await;
        assert_eq!(agent.participants(&room).unwrap(), [ALICE, BOB]);
    }

    // bob has not allowed alice: the invite stays pending, shown as a
    // Chat he is invited to (draft-atwood-jmap-chat-00 §Invitations).
    let report = bob
        .sync_until(|r| async move { (!r.pending_invites.is_empty()).then_some(r) })
        .await;
    assert!(report.joined.is_empty(), "{report:?}");
    let invited = bob.get("Chat", None).await;
    assert_eq!(invited.len(), 1, "{invited:?}");
    assert_eq!(invited[0]["members"][0]["membership"], json!("invited"));

    // Once he allows alice, the next sync joins by the policy: the
    // invited Chat goes, and the room's Chat comes.
    bob.chat.agent().lock().await.allow(ALICE).await.unwrap();
    let report = bob.chat.sync().await.unwrap();
    assert_eq!(report.joined, std::slice::from_ref(&room), "{report:?}");
    let chats = bob.get("Chat", None).await;
    assert_eq!(chats.len(), 1, "{chats:?}");
    let chat_b = chats[0]["id"].as_str().unwrap().to_owned();
    assert!(chats[0].get("roomId").is_none(), "{chats:?}");
    assert_eq!(
        bob.chat.room_of_chat(&Id::from(chat_b.as_str())),
        Some(room.clone())
    );
    assert_eq!(chats[0]["name"], json!("planning"));
    assert_eq!(chats[0]["kind"], json!("group"));
    // draft-atwood-jmap-chat-00 §Chat `historyVisibility` (bead
    // mimid-1wgh.294): bob gets nothing from before his Welcome.
    assert_eq!(chats[0]["historyVisibility"], json!("joined"));
    let contacts = bob.get("ChatContact", None).await;
    assert_eq!(contacts.len(), 1, "{contacts:?}");
    assert_eq!(contacts[0]["identity"], json!(ALICE));
    let alice_contact = contacts[0]["id"].as_str().unwrap().to_owned();
    let mut expected = vec![alice_contact.clone(), "bob".to_owned()];
    expected.sort();
    assert_eq!(member_ids(&chats[0]), expected);

    // alice posts; bob's /changes since before his sync report it.
    let sent = alice
        .create(
            "Message",
            json!({"chatId": chat_a, "body": "hello bob", "sentAt": SENT_AT}),
        )
        .await;
    let mine = alice
        .get("Message", Some(vec![sent["id"].as_str().unwrap()]))
        .await;
    assert_eq!(mine[0]["deliveryState"], json!("delivered"));
    assert_eq!(mine[0]["senderId"], json!("alice"));
    let before = bob.call("Message/get", json!({"ids": []})).await["state"].clone();
    let got = bob.sync_until_messages(&chat_b, 1).await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0]["body"], json!("hello bob"));
    assert_eq!(got[0]["bodyType"], json!("text/plain"));
    assert_eq!(got[0]["senderId"], json!(alice_contact));
    assert_eq!(got[0]["senderMsgId"], mine[0]["senderMsgId"]);
    assert_eq!(got[0]["sentAt"], mine[0]["deliveredAt"]);
    let changes = bob
        .call("Message/changes", json!({"sinceState": before}))
        .await;
    assert_eq!(changes["created"], json!([got[0]["id"]]), "{changes}");

    // bob answers; alice reads it from her contact for bob.
    let sent = bob
        .create(
            "Message",
            json!({"chatId": chat_b, "body": "hi alice", "sentAt": SENT_AT}),
        )
        .await;
    let bobs = bob
        .get("Message", Some(vec![sent["id"].as_str().unwrap()]))
        .await;
    let got = alice.sync_until_messages(&chat_a, 2).await;
    let reply = got
        .iter()
        .find(|m| m["body"] == json!("hi alice"))
        .unwrap_or_else(|| panic!("{got:?}"));
    assert_eq!(reply["senderId"], json!(bob_contact));
    assert_eq!(reply["senderMsgId"], bobs[0]["senderMsgId"]);
    // Her own Message is not stored twice.
    assert_eq!(got.len(), 2, "{got:?}");

    // A Markdown body is carried as Markdown, not flattened to plain text.
    let markdown = alice
        .create(
            "Message",
            json!({"chatId": chat_a, "body": "*hi*", "bodyType": "text/markdown", "sentAt": SENT_AT}),
        )
        .await;
    let mine = alice
        .get("Message", Some(vec![markdown["id"].as_str().unwrap()]))
        .await;
    assert_eq!(mine[0]["bodyType"], json!("text/markdown"), "{mine:?}");
    let got = bob.sync_until_messages(&chat_b, 3).await;
    let received = got
        .iter()
        .find(|m| m["body"] == json!("*hi*"))
        .unwrap_or_else(|| panic!("{got:?}"));
    assert_eq!(received["bodyType"], json!("text/markdown"), "{received:?}");
    let record = bob
        .chat
        .store()
        .state()
        .messages()
        .values()
        .find(|m| m.body == "*hi*")
        .cloned()
        .unwrap();
    assert_eq!(
        record.body_type,
        mimid_agent_store::content::BodyType::Markdown
    );
    // Her edit keeps the type on the wire and in the record.
    let id = markdown["id"].as_str().unwrap();
    let answer = alice
        .call(
            "Message/set",
            json!({"update": {id: {"body": "*hi* edited", "bodyType": "text/markdown"}}}),
        )
        .await;
    assert!(
        answer["updated"]
            .as_object()
            .is_some_and(|updated| updated.contains_key(id)),
        "{answer}"
    );
    bob.sync_until(|report| async move { (report.edits > 0).then_some(report) })
        .await;
    let got = bob.messages(&chat_b).await;
    let edited = got
        .iter()
        .find(|m| m["body"] == json!("*hi* edited"))
        .unwrap_or_else(|| panic!("{got:?}"));
    assert_eq!(edited["body"], json!("*hi* edited"), "{edited:?}");
    assert_eq!(edited["bodyType"], json!("text/markdown"), "{edited:?}");
    // A body type outside the advertised supportedBodyTypes is the JMAP
    // layer's invalidProperties.
    let refused = alice
        .refused_create(
            "Message",
            json!({"chatId": chat_a, "body": "<b>hi</b>", "bodyType": "text/html", "sentAt": SENT_AT}),
        )
        .await;
    assert_eq!(refused["type"], json!("invalidProperties"), "{refused}");
    assert_eq!(refused["properties"], json!(["bodyType"]), "{refused}");
    // A body over the agent's MAX_TEXT_LEN is refused by the JMAP layer's
    // limit check, before it reaches the agent.
    let long = "x".repeat(mimid_agent_core::MAX_TEXT_LEN + 1);
    let refused = alice
        .refused_create(
            "Message",
            json!({"chatId": chat_a, "body": long, "sentAt": SENT_AT}),
        )
        .await;
    assert_eq!(refused["type"], json!("tooLarge"), "{refused}");
    // A direct Chat is a one-to-one room now (docs/design/agent-frontends.md
    // §7.29; tests/groundwork.rs in mimid-agent); a channel stays refused.
    let refused = alice
        .refused_create("Chat", json!({"kind": "channel", "name": "c"}))
        .await;
    assert_eq!(refused["type"], json!("forbidden"), "{refused}");
    let refused = alice.refused_create("Space", json!({"name": "s"})).await;
    assert_eq!(refused["type"], json!("forbidden"), "{refused}");
    let answer = alice
        .call(
            "Chat/set",
            json!({"update": {chat_a.as_str(): {"name": "renamed"}}}),
        )
        .await;
    assert_eq!(
        answer["notUpdated"][chat_a.as_str()]["type"],
        json!("forbidden"),
        "{answer}"
    );
    // An edit of bob's Message (crate-jmap's sender check; edits of her
    // own are tests/edits.rs).
    let id = reply["id"].as_str().unwrap();
    let answer = alice
        .call("Message/set", json!({"update": {id: {"body": "edited"}}}))
        .await;
    assert_eq!(
        answer["notUpdated"][id]["type"],
        json!("forbidden"),
        "{answer}"
    );

    // alice leaves by removing herself; bob's agent commits it, and his
    // Chat's members follow the room.
    let answer = alice
        .call(
            "Chat/set",
            json!({"update": {chat_a.as_str(): {"removeMembers": ["alice"]}}}),
        )
        .await;
    assert!(
        answer["updated"]
            .as_object()
            .is_some_and(|m| m.contains_key(&chat_a)),
        "{answer}"
    );
    bob.sync_until(|r| {
        let bob = &bob;
        let chat_b = chat_b.clone();
        async move {
            let chats = bob.get("Chat", Some(vec![chat_b.as_str()])).await;
            (member_ids(&chats[0]) == ["bob"]).then_some(r)
        }
    })
    .await;
    assert_eq!(
        bob.chat.agent().lock().await.participants(&room).unwrap(),
        [BOB]
    );
    alice
        .sync_until(|r| {
            let alice = &alice;
            let room = room.clone();
            async move {
                let agent = alice.chat.agent().lock().await;
                agent
                    .rooms()
                    .iter()
                    .any(|i| i.uri == room && i.status == RoomStatus::Left)
                    .then_some(r)
            }
        })
        .await;
    let chats = alice.get("Chat", Some(vec![chat_a.as_str()])).await;
    assert!(
        !member_ids(&chats[0]).contains(&"alice".to_owned()),
        "{chats:?}"
    );
}

/// bob's Chats and Messages survive a restart of his agent and its JMAP
/// layer (bead mimid-1wgh.13.12): the agent cannot decrypt a message
/// twice, so the plaintext store is the only copy.
///
/// Oracles: the objects bob had before the restart, read through JMAP,
/// compared with the same reads after; a message after the restart lands
/// in the same Chat from the same ChatContact; the store file is 0600.
#[tokio::test]
async fn a_restart_keeps_chats_and_messages() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Client::new(&server, ALICE, "alice", dir.path()).await;
    let bob = Client::open(&server, BOB, "bob", dir.path(), true, false).await;
    bob.chat.agent().lock().await.allow(ALICE).await.unwrap();

    let bob_contact = alice.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let chat_a = alice
        .create(
            "Chat",
            json!({"kind": "group", "name": "kept", "memberIds": [bob_contact]}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    bob.sync_until(|r| async move { (!r.joined.is_empty()).then_some(r) })
        .await;
    let chats = bob.get("Chat", None).await;
    let chat_b = chats[0]["id"].as_str().unwrap().to_owned();
    alice
        .create(
            "Message",
            json!({"chatId": chat_a, "body": "before", "sentAt": SENT_AT}),
        )
        .await;
    let before = bob.sync_until_messages(&chat_b, 1).await;
    let chats = bob.get("Chat", None).await;
    assert_eq!(chats[0]["unreadCount"], json!(1));
    let contacts = bob.get("ChatContact", None).await;

    // Restart: everything of bob's is dropped, then opened from disk.
    drop(bob);
    let bob = Client::open(&server, BOB, "bob", dir.path(), true, false).await;
    assert_eq!(bob.get("Chat", None).await, chats);
    assert_eq!(bob.get("ChatContact", None).await, contacts);
    assert_eq!(bob.messages(&chat_b).await, before);

    // The next message joins the same Chat, from the same contact.
    alice
        .create(
            "Message",
            json!({"chatId": chat_a, "body": "after", "sentAt": SENT_AT}),
        )
        .await;
    let got = bob.sync_until_messages(&chat_b, 2).await;
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(bob.get("Chat", None).await.len(), 1);
    let new = got.iter().find(|m| m["body"] == json!("after")).unwrap();
    assert_eq!(new["senderId"], before[0]["senderId"]);
    let file = bob.chat.store().database_path();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

/// Pending MIMI invites as invited Chats (draft-atwood-jmap-chat-00
/// §Invitations; bead mimid-1wgh.298, decision mimid-1wgh.333): bob,
/// who has not allowed alice, sees each of her two rooms as a group Chat
/// whose one member is himself, `membership` `invited`, `invitedBy` her
/// ChatContact. He cannot post in one or change it; `acceptInvitation`
/// joins the first, which keeps its id and loses `membership`;
/// destroying the second declines it, and the agent has no invite left.
///
/// Oracles: the agent's own pending invites and participant list,
/// read without the JMAP layer, and the draft's text for the Chat's
/// shape and the errors.
#[tokio::test]
async fn invites_are_chats_to_accept_or_destroy() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Client::new(&server, ALICE, "alice", dir.path()).await;
    let bob = Client::new(&server, BOB, "bob", dir.path()).await;
    let bob_contact = alice.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut rooms = Vec::new();
    for name in ["accepted", "declined"] {
        let chat = alice
            .create(
                "Chat",
                json!({"kind": "group", "name": name, "memberIds": [bob_contact]}),
            )
            .await;
        rooms.push(
            alice
                .chat
                .room_of_chat(&Id::from(chat["id"].as_str().unwrap()))
                .unwrap(),
        );
    }
    bob.sync_until(|r| async move { (r.pending_invites.len() == 2).then_some(r) })
        .await;
    let chats = bob.get("Chat", None).await;
    assert_eq!(chats.len(), 2, "{chats:?}");
    let alice_contact = bob.get("ChatContact", None).await;
    let alice_contact = alice_contact
        .iter()
        .find(|c| c["identity"] == json!(ALICE))
        .map(|c| c["id"].clone());
    let named = |name: &str| {
        chats
            .iter()
            .find(|c| c["name"] == json!(name))
            .unwrap_or_else(|| panic!("no Chat {name}: {chats:?}"))
            .clone()
    };
    let (accepted, declined) = (named("accepted"), named("declined"));
    for chat in [&accepted, &declined] {
        assert_eq!(chat["kind"], json!("group"), "{chat}");
        assert_eq!(chat["historyVisibility"], json!("joined"), "{chat}");
        let members = chat["members"].as_array().unwrap();
        assert_eq!(members.len(), 1, "{chat}");
        assert_eq!(members[0]["id"], json!("bob"), "{chat}");
        assert_eq!(members[0]["membership"], json!("invited"), "{chat}");
        if let Some(alice_contact) = &alice_contact {
            assert_eq!(&members[0]["invitedBy"], alice_contact, "{chat}");
        }
    }
    let accepted_id = accepted["id"].as_str().unwrap().to_owned();
    let declined_id = declined["id"].as_str().unwrap().to_owned();

    // While invited: no Message, and nothing of the Chat changes.
    let refused = bob
        .refused_create(
            "Message",
            json!({"chatId": accepted_id, "body": "early", "sentAt": SENT_AT}),
        )
        .await;
    assert_eq!(refused["type"], json!("forbidden"), "{refused}");
    let answer = bob
        .call(
            "Chat/set",
            json!({"update": {&accepted_id: {"name": "renamed"}}}),
        )
        .await;
    assert_eq!(
        answer["notUpdated"][&accepted_id]["type"],
        json!("forbidden"),
        "{answer}"
    );
    // acceptInvitation takes `true` only (crate-jmap); nothing is joined.
    let answer = bob
        .call(
            "Chat/set",
            json!({"update": {&accepted_id: {"acceptInvitation": false}}}),
        )
        .await;
    assert_eq!(
        answer["notUpdated"][&accepted_id]["type"],
        json!("invalidProperties"),
        "{answer}"
    );
    assert_eq!(bob.chat.agent().lock().await.invites().len(), 2);

    // Accepting joins: the same Chat, bob a member without `membership`.
    let answer = bob
        .call(
            "Chat/set",
            json!({"update": {&accepted_id: {"acceptInvitation": true}}}),
        )
        .await;
    assert!(answer["updated"].get(&accepted_id).is_some(), "{answer}");
    // The join was the agent's; the next sync makes the room's record,
    // under the invited Chat's id.
    let report = bob.chat.sync().await.unwrap();
    assert!(report.problems.is_empty(), "{report:?}");
    assert_eq!(report.pending_invites.len(), 1, "{report:?}");
    assert_eq!(
        bob.chat.room_of_chat(&Id::from(accepted_id.as_str())),
        Some(rooms[0].clone())
    );
    {
        let agent = bob.chat.agent().lock().await;
        assert!(
            agent
                .participants(&rooms[0])
                .unwrap()
                .contains(&BOB.to_owned())
        );
    }
    let joined = &bob.get("Chat", Some(vec![&accepted_id])).await[0];
    let me = joined["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == json!("bob"))
        .unwrap_or_else(|| panic!("{joined}"));
    assert!(me.get("membership").is_none_or(Value::is_null), "{joined}");
    assert_eq!(member_ids(joined).len(), 2, "{joined}");

    // Destroying the other declines it: no invite, no Chat, no room.
    let answer = bob
        .call("Chat/set", json!({"destroy": [&declined_id]}))
        .await;
    assert_eq!(answer["destroyed"], json!([&declined_id]), "{answer}");
    assert!(bob.chat.agent().lock().await.invites().is_empty());
    bob.chat.sync().await.unwrap();
    let ids: Vec<Value> = bob
        .get("Chat", None)
        .await
        .iter()
        .map(|c| c["id"].clone())
        .collect();
    assert_eq!(ids, [json!(accepted_id)]);
    assert!(
        bob.chat
            .room_of_chat(&Id::from(declined_id.as_str()))
            .is_none()
    );
}

/// SHA-256("abc"), FIPS 180-2 Appendix B.1.
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// An Attachment of the blob of "abc" with `size` and `sha256`.
fn abc_attachment(blob_id: &str, size: u64, sha256: &str) -> Value {
    json!({
        "blobId": blob_id,
        "filename": "abc.txt",
        "contentType": "text/plain",
        "size": size,
        "sha256": sha256,
    })
}

/// Message/set creates with attachments (bead mimid-1wgh.14): a correct
/// one is sent; each wrong one is a SetError and stores nothing.
///
/// Oracles: the blob of "abc" has the FIPS 180-2 digest, so crate-jmap's
/// comparison with `attachment_blob` passes for it and fails for another
/// digest or size; `Message/query` finds only the correct Message.
#[tokio::test]
async fn attachments_are_checked_against_the_blob_store_and_limits() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Client::open(&server, ALICE, "alice", dir.path(), false, true).await;
    let chat = alice
        .create(
            "Chat",
            json!({"kind": "group", "name": "files", "memberIds": []}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let blob = alice.chat.store().put_blob(b"abc").unwrap();
    let blob_id = blob.id.as_ref().to_owned();
    let message = |attachments: Vec<Value>| json!({"chatId": chat, "body": "a file", "sentAt": SENT_AT, "attachments": attachments});

    // A correct Attachment passes the JMAP layer, reaches the agent, and
    // is sealed, uploaded to the server and sent.
    let created = alice
        .create(
            "Message",
            message(vec![abc_attachment(&blob_id, 3, SHA256_ABC)]),
        )
        .await;
    assert_eq!(
        created["attachments"][0]["blobId"],
        json!(blob_id),
        "{created}"
    );

    // The JMAP layer's checks against the blob store and the limits.
    let wrong_digest = format!("{}e", &SHA256_ABC[..63]);
    for (attachments, kind) in [
        (
            vec![abc_attachment(&blob_id, 4, SHA256_ABC)],
            "invalidProperties",
        ),
        (
            vec![abc_attachment(&blob_id, 3, &wrong_digest)],
            "invalidProperties",
        ),
        (
            vec![abc_attachment(
                &format!("s{}", "0".repeat(64)),
                3,
                SHA256_ABC,
            )],
            "invalidProperties",
        ),
        (
            vec![
                abc_attachment(&blob_id, 3, SHA256_ABC);
                mimid_agent_jmap::MAX_ATTACHMENTS_PER_MESSAGE + 1
            ],
            "tooLarge",
        ),
        (
            vec![abc_attachment(
                &blob_id,
                mimid_agent_jmap::MAX_ATTACHMENT_LEN as u64 + 1,
                SHA256_ABC,
            )],
            "tooLarge",
        ),
    ] {
        let refused = alice.refused_create("Message", message(attachments)).await;
        assert_eq!(refused["type"], json!(kind), "{refused}");
    }
    // Only the correct create above stored a Message.
    assert_eq!(alice.messages(&chat).await.len(), 1);

    // Without a blob store the account allows no attachments at all.
    let bob = Client::new(&server, BOB, "bob", dir.path()).await;
    let bobs = bob
        .create(
            "Chat",
            json!({"kind": "group", "name": "none", "memberIds": []}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let refused = bob
        .refused_create(
            "Message",
            json!({"chatId": bobs, "body": "x", "sentAt": SENT_AT,
                   "attachments": [abc_attachment(&blob_id, 3, SHA256_ABC)]}),
        )
        .await;
    assert_eq!(refused["type"], json!("tooLarge"), "{refused}");
    assert!(bob.messages(&bobs).await.is_empty());

    // Text still goes.
    alice
        .create(
            "Message",
            json!({"chatId": chat, "body": "text", "sentAt": SENT_AT}),
        )
        .await;
    assert_eq!(alice.messages(&chat).await.len(), 2);
}

/// SHA-256 of `bytes` in lowercase hex. The test using it first checks
/// it against FIPS 180-2's "abc" vector.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A file alice sends arrives in bob's account (bead mimid-1wgh.14),
/// through [`Assets`] standing in for the server's attachment routes.
///
/// Oracles: bob's blob holds exactly the octets alice's blob held; what
/// the server stored is not them (it is sealed: 16 octets longer, the GCM
/// tag); the received Attachment's `sha256` and `size` are those of the
/// plaintext; altered stored octets fail mimi-content-10 §4.5's hash check
/// and leave that attachment out with a problem reported.
#[tokio::test]
async fn attachments_travel_sealed_and_arrive_whole() {
    assert_eq!(sha256_hex(b"abc"), SHA256_ABC);
    let dir = tempfile::tempdir().unwrap();
    let assets = Assets::default();
    let server = server_with(dir.path(), &[ALICE, BOB], Some(assets.clone())).await;
    let alice = Client::open(&server, ALICE, "alice", dir.path(), false, true).await;
    let bob = Client::open(&server, BOB, "bob", dir.path(), false, true).await;
    bob.chat.agent().lock().await.allow(ALICE).await.unwrap();
    let bob_contact = alice.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let chat_a = alice
        .create(
            "Chat",
            json!({"kind": "group", "name": "files", "memberIds": [bob_contact]}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    bob.sync_until(|r| async move { (!r.joined.is_empty()).then_some(r) })
        .await;
    let chat_b = bob.get("Chat", None).await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let content: Vec<u8> = (0..=255u8).cycle().take(100_000).collect();
    let blob = alice.chat.store().put_blob(&content).unwrap();
    let attachment = json!({
        "blobId": blob.id, "filename": "data.bin", "contentType": "application/x-test",
        "size": content.len(), "sha256": sha256_hex(&content),
    });
    let sent = alice
        .create(
            "Message",
            json!({"chatId": chat_a, "body": "a file", "sentAt": SENT_AT,
                   "attachments": [attachment]}),
        )
        .await;
    let mine = alice
        .get("Message", Some(vec![sent["id"].as_str().unwrap()]))
        .await;
    assert_eq!(mine[0]["attachments"], json!([attachment]));
    let uploaded = assets.ids();
    assert_eq!(uploaded.len(), 1);
    let sealed = assets.stored.lock().unwrap()[&uploaded[0]].clone();
    assert_eq!(sealed.len(), content.len() + 16);
    assert_ne!(&sealed[..content.len()], content.as_slice());

    let got = bob.sync_until_messages(&chat_b, 1).await;
    assert_eq!(got[0]["body"], json!("a file"));
    assert_eq!(got[0]["senderMsgId"], mine[0]["senderMsgId"]);
    let received = &got[0]["attachments"][0];
    assert_eq!(received["filename"], json!("data.bin"));
    assert_eq!(received["contentType"], json!("application/x-test"));
    assert_eq!(received["size"], json!(content.len()));
    assert_eq!(received["sha256"], json!(sha256_hex(&content)));
    let kept = bob
        .chat
        .blobs()
        .unwrap()
        .get(received["blobId"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(kept, content);
    // bob fetched with FetchAsset, for the room.
    let chat_b = bob.get("Chat", None).await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let room = bob.chat.room_of_chat(&Id::from(chat_b.as_str())).unwrap();
    assert_eq!(*assets.fetched_rooms.lock().unwrap(), vec![room]);

    // Two attachments with no text; the stored octets of the second are
    // altered before bob fetches them. They are new content, not the
    // first message's file: that one would be reused, not uploaded again
    // (bead mimid-1wgh.177.1.45).
    let other = alice.chat.store().put_blob(b"abc").unwrap();
    let abc = abc_attachment(other.id.as_ref(), 3, SHA256_ABC);
    let tampered_content = b"another file".to_vec();
    let tampered_blob = alice.chat.store().put_blob(&tampered_content).unwrap();
    let second = json!({
        "blobId": tampered_blob.id, "filename": "data.bin",
        "contentType": "application/x-test", "size": tampered_content.len(),
        "sha256": sha256_hex(&tampered_content),
    });
    alice
        .create(
            "Message",
            json!({"chatId": chat_a, "body": "", "sentAt": SENT_AT,
                   "attachments": [abc, second]}),
        )
        .await;
    let ids = assets.ids();
    assert_eq!(ids.len(), 3);
    // Uploads are numbered in order: the third is the second attachment.
    assets.tamper(&ids[2], |octets| octets[0] ^= 1);
    let mut problems = Vec::new();
    let mut watch = bob.changes.watch(bob.chat.store());
    let got = loop {
        problems.extend(bob.chat.sync().await.unwrap().problems);
        let got = bob.messages(&chat_b).await;
        if got.len() == 2 {
            break got;
        }
        watch.again("bob's two attachments").await;
    };
    assert_eq!(got.len(), 2, "{got:?}");
    let only = got.iter().find(|m| m["body"] == json!("")).unwrap();
    assert_eq!(
        only["attachments"],
        json!([{
            "blobId": other.id, "filename": "abc.txt", "contentType": "text/plain",
            "size": 3, "sha256": SHA256_ABC,
        }])
    );
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("attachment 2 left out"),
        "{problems:?}"
    );
    assert!(!problems[0].contains("data.bin"), "{problems:?}");
}

/// A group Chat with `bob_contact` named `name`, as `client` creates it.
async fn group_chat(client: &Client, bob_contact: &str, name: &str) -> String {
    client
        .create(
            "Chat",
            json!({"kind": "group", "name": name, "memberIds": [bob_contact]}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Bob's Chat named `name`.
async fn chat_named(client: &Client, name: &str) -> String {
    let chats = client.get("Chat", None).await;
    chats
        .iter()
        .find(|chat| chat["name"] == json!(name))
        .unwrap_or_else(|| panic!("{name} among {chats:?}"))["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// A file sent into two rooms with bob is uploaded once and fetched once
/// (bead mimid-1wgh.177.1.45): the sender reuses the unexpired
/// ExternalPart of the same plaintext, and bob's fetched-ciphertext index
/// reuses the blob instead of fetching the same ExternalPart again.
///
/// Oracles: the stand-in's request counters; both messages open to the
/// very octets alice sent.
#[tokio::test]
async fn a_forwarded_attachment_is_fetched_once_and_opens() {
    let dir = tempfile::tempdir().unwrap();
    let assets = Assets::default();
    let server = server_with(dir.path(), &[ALICE, BOB], Some(assets.clone())).await;
    let alice = Client::open(&server, ALICE, "alice", dir.path(), false, true).await;
    let bob = Client::open(&server, BOB, "bob", dir.path(), true, true).await;
    bob.chat.agent().lock().await.allow(ALICE).await.unwrap();
    let bob_contact = alice.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let first = group_chat(&alice, &bob_contact, "files").await;
    bob.sync_until(|r| async move { (!r.joined.is_empty()).then_some(r) })
        .await;
    let first_b = chat_named(&bob, "files").await;
    let second = group_chat(&alice, &bob_contact, "forwarded").await;
    bob.sync_until(|r| async move { (!r.joined.is_empty()).then_some(r) })
        .await;
    let second_b = chat_named(&bob, "forwarded").await;

    let content = b"the same file, forwarded".to_vec();
    let blob = alice.chat.store().put_blob(&content).unwrap();
    let attachment = json!({
        "blobId": blob.id, "filename": "same.txt", "contentType": "text/plain",
        "size": content.len(), "sha256": sha256_hex(&content),
    });
    alice
        .create(
            "Message",
            json!({"chatId": first, "body": "first", "sentAt": SENT_AT,
                   "attachments": [attachment.clone()]}),
        )
        .await;
    let got = bob.sync_until_messages(&first_b, 1).await;
    assert_eq!(
        bob.chat
            .blobs()
            .unwrap()
            .get(got[0]["attachments"][0]["blobId"].as_str().unwrap())
            .unwrap()
            .unwrap(),
        content
    );
    assert_eq!(assets.ids().len(), 1, "one Upload");
    assert_eq!(
        assets.fetched_rooms.lock().unwrap().len(),
        1,
        "one FetchAsset"
    );

    // The same ExternalPart in a second room, as a forwarded message:
    // alice's send reuses its upload, and bob's fetch index its blob.
    alice
        .create(
            "Message",
            json!({"chatId": second, "body": "forwarded", "sentAt": SENT_AT,
                   "attachments": [attachment.clone()]}),
        )
        .await;
    let got = bob.sync_until_messages(&second_b, 1).await;
    assert_eq!(got[0]["attachments"][0]["filename"], json!("same.txt"));
    assert_eq!(
        bob.chat
            .blobs()
            .unwrap()
            .get(got[0]["attachments"][0]["blobId"].as_str().unwrap())
            .unwrap()
            .unwrap(),
        content
    );
    assert_eq!(assets.ids().len(), 1, "a second Upload");
    assert_eq!(
        assets.fetched_rooms.lock().unwrap().len(),
        1,
        "a second FetchAsset"
    );
}

/// Resending the same file in the same room uploads nothing a second
/// time and the receiver fetches nothing a second time (bead
/// mimid-1wgh.177.1.45).
///
/// Oracles: the stand-in's request counters; both messages open to the
/// very octets alice sent.
#[tokio::test]
async fn resending_a_file_uploads_once_and_fetches_once() {
    let dir = tempfile::tempdir().unwrap();
    let assets = Assets::default();
    let server = server_with(dir.path(), &[ALICE, BOB], Some(assets.clone())).await;
    let alice = Client::open(&server, ALICE, "alice", dir.path(), false, true).await;
    let bob = Client::open(&server, BOB, "bob", dir.path(), true, true).await;
    bob.chat.agent().lock().await.allow(ALICE).await.unwrap();
    let bob_contact = alice.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let chat_a = group_chat(&alice, &bob_contact, "files").await;
    bob.sync_until(|r| async move { (!r.joined.is_empty()).then_some(r) })
        .await;
    let chat_b = chat_named(&bob, "files").await;

    let content = b"the same file, sent again".to_vec();
    let blob = alice.chat.store().put_blob(&content).unwrap();
    let attachment = json!({
        "blobId": blob.id, "filename": "same.txt", "contentType": "text/plain",
        "size": content.len(), "sha256": sha256_hex(&content),
    });
    for body in ["first", "again"] {
        alice
            .create(
                "Message",
                json!({"chatId": chat_a, "body": body, "sentAt": SENT_AT,
                       "attachments": [attachment.clone()]}),
            )
            .await;
    }
    let got = bob.sync_until_messages(&chat_b, 2).await;
    for message in &got {
        assert_eq!(message["attachments"][0]["filename"], json!("same.txt"));
        assert_eq!(
            bob.chat
                .blobs()
                .unwrap()
                .get(message["attachments"][0]["blobId"].as_str().unwrap())
                .unwrap()
                .unwrap(),
            content
        );
    }
    assert_eq!(assets.ids().len(), 1, "a second Upload");
    assert_eq!(
        assets.fetched_rooms.lock().unwrap().len(),
        1,
        "a second FetchAsset"
    );
}

/// A receiver index row lives no longer than the blob it names (bead
/// mimid-1wgh.177.1.45): once the blob store no longer holds the
/// plaintext, the next sweep forgets the ciphertext hash.
#[tokio::test]
async fn a_receiver_index_row_goes_with_its_blob() {
    let dir = tempfile::tempdir().unwrap();
    let assets = Assets::default();
    let server = server_with(dir.path(), &[ALICE, BOB], Some(assets.clone())).await;
    let alice = Client::open(&server, ALICE, "alice", dir.path(), true, true).await;
    let bob = Client::open(&server, BOB, "bob", dir.path(), true, true).await;
    bob.chat.agent().lock().await.allow(ALICE).await.unwrap();
    let bob_contact = alice.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let chat_a = group_chat(&alice, &bob_contact, "files").await;
    bob.sync_until(|r| async move { (!r.joined.is_empty()).then_some(r) })
        .await;
    let chat_b = chat_named(&bob, "files").await;

    let content = b"an indexed attachment".to_vec();
    let blob = alice.chat.store().put_blob(&content).unwrap();
    let attachment = json!({
        "blobId": blob.id, "filename": "f.bin", "contentType": "application/octet-stream",
        "size": content.len(), "sha256": sha256_hex(&content),
    });
    alice
        .create(
            "Message",
            json!({"chatId": chat_a, "body": "a file", "sentAt": SENT_AT,
                   "attachments": [attachment]}),
        )
        .await;
    let got = bob.sync_until_messages(&chat_b, 1).await;
    let blob_id = got[0]["attachments"][0]["blobId"].as_str().unwrap();
    let database = bob.chat.store().database_path().to_owned();
    let rows = || {
        rusqlite::Connection::open(&database)
            .unwrap()
            .query_row("SELECT count(*) FROM fetched_parts", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };
    assert_eq!(rows(), 1, "the fetch was indexed");

    // The blob goes, though a message still names it (the operator's
    // direct removal), and the next sweep forgets the index row.
    assert!(
        bob.chat
            .blobs()
            .unwrap()
            .delete_if_unreferenced(
                blob_id,
                &BTreeSet::new(),
                std::time::SystemTime::now() + std::time::Duration::from_secs(1),
            )
            .unwrap()
    );
    bob.chat
        .store()
        .sweep_blobs(std::time::SystemTime::now() + std::time::Duration::from_secs(2));
    assert_eq!(rows(), 0, "the index outlived its blob");
}

/// The two reuse indexes are rows of the agent's database, so they
/// survive a restart with the blobs they name (bead
/// mimid-1wgh.177.1.45).
///
/// Oracles: the stand-in's request counters stay at one Upload and one
/// FetchAsset across the restart; both messages open.
#[tokio::test]
async fn the_attachment_reuse_indexes_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let assets = Assets::default();
    let server = server_with(dir.path(), &[ALICE, BOB], Some(assets.clone())).await;
    let alice = Client::open(&server, ALICE, "alice", dir.path(), true, true).await;
    let bob = Client::open(&server, BOB, "bob", dir.path(), true, true).await;
    bob.chat.agent().lock().await.allow(ALICE).await.unwrap();
    let bob_contact = alice.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let chat_a = group_chat(&alice, &bob_contact, "files").await;
    bob.sync_until(|r| async move { (!r.joined.is_empty()).then_some(r) })
        .await;
    let chat_b = chat_named(&bob, "files").await;

    let content = b"kept across a restart".to_vec();
    let blob = alice.chat.store().put_blob(&content).unwrap();
    let blob_id = blob.id.as_str().to_owned();
    let attachment = json!({
        "blobId": blob_id.clone(), "filename": "same.txt", "contentType": "text/plain",
        "size": content.len(), "sha256": sha256_hex(&content),
    });
    alice
        .create(
            "Message",
            json!({"chatId": chat_a, "body": "before", "sentAt": SENT_AT,
                   "attachments": [attachment.clone()]}),
        )
        .await;
    bob.sync_until_messages(&chat_b, 1).await;
    assert_eq!(assets.ids().len(), 1, "one Upload");
    assert_eq!(
        assets.fetched_rooms.lock().unwrap().len(),
        1,
        "one FetchAsset"
    );

    drop(alice);
    drop(bob);
    let alice = Client::open(&server, ALICE, "alice", dir.path(), true, true).await;
    let bob = Client::open(&server, BOB, "bob", dir.path(), true, true).await;
    // The same bytes are the same blob, and the indexes name it.
    assert_eq!(
        alice.chat.store().put_blob(&content).unwrap().id.as_str(),
        blob_id
    );
    alice
        .create(
            "Message",
            json!({"chatId": chat_a, "body": "after", "sentAt": SENT_AT,
                   "attachments": [attachment]}),
        )
        .await;
    let got = bob.sync_until_messages(&chat_b, 2).await;
    for message in &got {
        assert_eq!(
            bob.chat
                .blobs()
                .unwrap()
                .get(message["attachments"][0]["blobId"].as_str().unwrap())
                .unwrap()
                .unwrap(),
            content
        );
    }
    assert_eq!(assets.ids().len(), 1, "a second Upload after the restart");
    assert_eq!(
        assets.fetched_rooms.lock().unwrap().len(),
        1,
        "a second FetchAsset after the restart"
    );
}

/// A received attachment whose fetch fails for a reason that may pass is
/// kept and fetched again on a later sync (bead mimid-1wgh.14.5), also
/// after a restart; a final failure gives it up.
///
/// Oracles: the stand-in answers `serverUnavailable` exactly as often as
/// told, so the first sync cannot have the file and the retry can; the
/// retried Attachment's `sha256` is that of the octets alice sent (FIPS
/// 180-2 checked through `sha256_hex`), and bob's blob holds them; a
/// `notFound` (the stand-in has no such blob) is final.
#[tokio::test]
async fn a_failed_attachment_fetch_is_retried_until_it_arrives() {
    use std::sync::atomic::Ordering;
    let dir = tempfile::tempdir().unwrap();
    let assets = Assets::default();
    let server = server_with(dir.path(), &[ALICE, BOB], Some(assets.clone())).await;
    let alice = Client::open(&server, ALICE, "alice", dir.path(), false, true).await;
    let bob = Client::open(&server, BOB, "bob", dir.path(), true, true).await;
    bob.chat.agent().lock().await.allow(ALICE).await.unwrap();
    let bob_contact = alice.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let chat_a = alice
        .create(
            "Chat",
            json!({"kind": "group", "name": "files", "memberIds": [bob_contact]}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    bob.sync_until(|r| async move { (!r.joined.is_empty()).then_some(r) })
        .await;
    let chat_b = bob.get("Chat", None).await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (alice, chat_a) = (&alice, &chat_a);
    let send = |content: &'static [u8], name: &'static str| {
        let blob = alice.chat.store().put_blob(content).unwrap();
        let attachment = json!({
            "blobId": blob.id, "filename": name, "contentType": "text/plain",
            "size": content.len(), "sha256": sha256_hex(content),
        });
        let message = json!({"chatId": chat_a, "body": name, "sentAt": SENT_AT,
                             "attachments": [attachment]});
        async move { alice.create("Message", message).await }
    };
    // The server is down for bob's first fetch: the message arrives
    // without its file, which waits for a retry.
    assets.unavailable.store(1, Ordering::SeqCst);
    send(b"first file", "one.txt").await;
    let reports = sync_to(&bob, &chat_b, 1).await;
    assert!(
        reports
            .iter()
            .flat_map(|r| &r.problems)
            .any(|p| p.contains("attachment 1 not fetched yet, will retry")),
        "{reports:?}"
    );
    let got = bob.messages(&chat_b).await;
    assert_eq!(got[0]["body"], json!("one.txt"));
    assert_eq!(got[0]["attachments"], json!([]));
    assert_eq!(bob.chat.pending_attachments(), 1);
    // Not due yet: a sync now does not fetch.
    let report = bob.chat.sync().await.unwrap();
    assert_eq!(
        (report.attachments_retried, bob.chat.pending_attachments()),
        (0, 1)
    );

    bob.chat.retry_attachments_now();
    let report = bob.chat.sync().await.unwrap();
    assert_eq!(report.attachments_retried, 1, "{report:?}");
    assert_eq!(bob.chat.pending_attachments(), 0);
    let got = bob.messages(&chat_b).await;
    let attachment = &got[0]["attachments"][0];
    assert_eq!(attachment["sha256"], json!(sha256_hex(b"first file")));
    assert_eq!(attachment["filename"], json!("one.txt"));
    let blob_id = attachment["blobId"].as_str().unwrap();
    assert_eq!(
        bob.chat.blobs().unwrap().get(blob_id).unwrap().unwrap(),
        b"first file"
    );

    // A pending retry survives a restart of bob's agent: it is kept in
    // the plaintext store beside the Messages.
    assets.unavailable.store(1, Ordering::SeqCst);
    send(b"second file", "two.txt").await;
    sync_to(&bob, &chat_b, 2).await;
    assert_eq!(bob.chat.pending_attachments(), 1);
    drop(bob);
    let bob = Client::open(&server, BOB, "bob", dir.path(), true, true).await;
    assert_eq!(bob.chat.pending_attachments(), 1);
    bob.chat.retry_attachments_now();
    let report = bob.chat.sync().await.unwrap();
    assert_eq!(report.attachments_retried, 1, "{report:?}");
    let two = bob
        .messages(&chat_b)
        .await
        .into_iter()
        .find(|m| m["body"] == json!("two.txt"))
        .unwrap();
    assert_eq!(
        two["attachments"][0]["sha256"],
        json!(sha256_hex(b"second file"))
    );

    // A failure that will not pass gives the attachment up: the server
    // lost the blob (`notFound`) after the first attempt failed with
    // `serverUnavailable`.
    assets.unavailable.store(1, Ordering::SeqCst);
    send(b"third file", "three.txt").await;
    sync_to(&bob, &chat_b, 3).await;
    assert_eq!(bob.chat.pending_attachments(), 1);
    let newest = assets
        .ids()
        .into_iter()
        .max_by_key(|id| id[4..].parse::<u32>().unwrap())
        .unwrap();
    assets.stored.lock().unwrap().remove(&newest);
    bob.chat.retry_attachments_now();
    let report = bob.chat.sync().await.unwrap();
    assert_eq!(bob.chat.pending_attachments(), 0);
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("attachment 1 given up")),
        "{report:?}"
    );
    let three = bob
        .messages(&chat_b)
        .await
        .into_iter()
        .find(|m| m["body"] == json!("three.txt"))
        .unwrap();
    assert_eq!(three["attachments"], json!([]));
}

/// Syncs `client` until `chat` has `n` Messages, whatever problems the
/// syncs report; returns the reports.
///
/// Woken between syncs by the server's change signal.
async fn sync_to(client: &Client, chat: &str, n: usize) -> Vec<SyncReport> {
    let mut reports = Vec::new();
    let mut watch = client.changes.watch(client.chat.store());
    let what = format!("{n} messages for {}", client.account());
    loop {
        reports.push(client.chat.sync().await.unwrap());
        if client.messages(chat).await.len() >= n {
            return reports;
        }
        watch.again(&what).await;
    }
}

/// Decision mimid-1wgh.66 (bead mimid-s2qc): the store records no outbound
/// or lifecycle events however many Messages pass, and keeps a bounded
/// change log, so a `/changes` from before more changes than it keeps is
/// `cannotCalculateChanges` (RFC 8620 §5.2) while one within it lists the
/// changes.
///
/// Oracles: the store's recorded-event counts; the method error `type`
/// RFC 8620 §5.2 names; the created ids of a `/changes` within the limit
/// are exactly the Messages sent after its state.
#[tokio::test]
async fn the_store_keeps_a_bounded_change_log_and_records_no_events() {
    const LIMIT: usize = 4;
    const SENT: usize = 12;
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let options = || Options::default().with_change_log_limit(LIMIT);
    let alice =
        Client::open_with(&server, ALICE, "alice", dir.path(), false, false, options()).await;
    let bob = Client::open_with(&server, BOB, "bob", dir.path(), false, false, options()).await;
    bob.chat.agent().lock().await.allow(ALICE).await.unwrap();
    let bob_contact = alice.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let chat_a = alice
        .create(
            "Chat",
            json!({"kind": "group", "name": "long", "memberIds": [bob_contact]}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    bob.sync_until(|r| async move { (!r.joined.is_empty()).then_some(r) })
        .await;
    let chat_b = bob.get("Chat", None).await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (start_a, start_b) = (alice.message_state().await, bob.message_state().await);
    let mut late_state = Value::Null;
    let mut late_ids = Vec::new();
    for i in 0..SENT {
        if i == SENT - 2 {
            late_state = alice.message_state().await;
        }
        let sent = alice
            .create(
                "Message",
                json!({"chatId": chat_a, "body": format!("message {i}"), "sentAt": SENT_AT}),
            )
            .await;
        if i >= SENT - 2 {
            late_ids.push(sent["id"].clone());
        }
    }
    assert_eq!(bob.sync_until_messages(&chat_b, SENT).await.len(), SENT);

    for client in [&alice, &bob] {
        assert_eq!(client.chat.drain_store_events_for_test(), (0, 0));
    }
    for (client, start) in [(&alice, start_a), (&bob, start_b)] {
        let (name, answer) = client
            .raw_call("Message/changes", json!({"sinceState": start}))
            .await;
        assert_eq!(
            (name.as_str(), &answer["type"]),
            ("error", &json!("cannotCalculateChanges")),
            "{answer}"
        );
    }
    let answer = alice
        .call("Message/changes", json!({"sinceState": late_state}))
        .await;
    assert_eq!(answer["created"], json!(late_ids), "{answer}");
}

/// A call's own room gets no Chat, on either side, and the signalling in
/// it never becomes a Message: `kind` (draft-atwood-jmap-chat-00 §Chat)
/// has no value describing a call, so a Chat for one would sit among the
/// user's conversations (decision mimid-1wgh.120 as corrected by bead
/// mimid-1wgh.121). The room itself is there, and the call is reached
/// through the VTC surface rather than as a conversation.
#[tokio::test]
async fn a_call_room_is_not_a_chat() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Client::new(&server, ALICE, "alice", dir.path()).await;
    let bob = Client::new(&server, BOB, "bob", dir.path()).await;

    let bob_contact = alice.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let created = alice
        .create(
            "Chat",
            json!({"kind": "group", "name": "planning", "memberIds": [bob_contact]}),
        )
        .await;
    let chat_a = created["id"].as_str().unwrap().to_owned();
    bob.chat.agent().lock().await.allow(ALICE).await.unwrap();
    bob.sync_until(|r| {
        let bob = &bob;
        async move { (bob.get("Chat", None).await.len() == 1).then_some(r) }
    })
    .await;
    assert_eq!(bob.get("Chat", None).await.len(), 1, "the chat itself");

    // The call: a parent-dependent room of the chat, with bob in it.
    let store = alice.chat.store();
    let call = store
        .start_call(store.new_key(), &chat_a, None)
        .await
        .unwrap();
    store.save().await.unwrap();
    alice.chat.sync().await.unwrap();
    assert!(
        store.state().rooms().contains_key(&call.key),
        "the store keeps the call's room"
    );
    assert_eq!(
        alice.get("Chat", None).await.len(),
        1,
        "alice's call room is not a Chat"
    );

    // bob joins the call room and likewise sees no second Chat.
    let mut watch = bob.changes.watch(bob.chat.store());
    while bob.chat.store().state().room_of_uri(&call.uri).is_none() {
        bob.chat.sync().await.unwrap();
        if bob.chat.store().state().room_of_uri(&call.uri).is_some() {
            break;
        }
        watch.again("bob to join the call room").await;
    }
    let bob_call = bob
        .chat
        .store()
        .state()
        .room_of_uri(&call.uri)
        .cloned()
        .expect("bob joined the call room");
    assert_eq!(
        bob.get("Chat", None).await.len(),
        1,
        "bob's call room is not a Chat either"
    );
    assert_eq!(
        bob.chat.store().state().rooms()[&bob_call]
            .parent
            .as_deref(),
        alice
            .chat
            .room_of_chat(&Id::from(chat_a.as_str()))
            .as_deref(),
        "and it knows which chat the call is under"
    );

    // Signalling in it reaches bob and becomes no Message for either.
    let before = (
        alice.get("Message", None).await.len(),
        bob.get("Message", None).await.len(),
    );
    alice
        .chat
        .store()
        .send_call_signal(&call.key, mimid_agent_core::SignalKind::Offer, "v=0\r\n")
        .await
        .unwrap();
    alice.chat.store().save().await.unwrap();
    let mut watch = bob.changes.watch(bob.chat.store());
    watch
        .until("a signal to reach bob", async || {
            let report = bob.chat.sync().await.unwrap();
            if report.signals > 0 {
                return common::Outcome::Ready(());
            }
            // A signal recorded as content is the failure the assertion
            // below is for, and it moves the Message count rather than
            // `signals`. Without saying so, that failure is a wait for
            // a counter that will never move, which hangs instead of
            // failing (bead mimid-67e0).
            if bob.get("Message", None).await.len() > before.1 {
                return common::Outcome::Refuted("it arrived as a Message instead".to_owned());
            }
            common::Outcome::Waiting
        })
        .await;
    assert_eq!(
        (
            alice.get("Message", None).await.len(),
            bob.get("Message", None).await.len()
        ),
        before,
        "signalling is not content"
    );
}

/// End to end (decision mimid-1wgh.387): a MIMI message whose AV
/// metadata entry names its attachment arrives as a JMAP Attachment
/// with the vendor properties, and with no unprefixed hints.
#[tokio::test]
async fn av_metadata_hints_reach_jmap_attachments() {
    let dir = tempfile::tempdir().unwrap();
    let assets = Assets::default();
    let server = server_with(dir.path(), &[ALICE, BOB], Some(assets)).await;
    let alice = Client::open(&server, ALICE, "alice", dir.path(), false, true).await;
    let bob = Client::open(&server, BOB, "bob", dir.path(), false, true).await;
    bob.chat.agent().lock().await.allow(ALICE).await.unwrap();
    let bob_contact = alice.create("ChatContact", json!({"identity": BOB})).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let chat_a = alice
        .create(
            "Chat",
            json!({"kind": "group", "name": "av", "memberIds": [bob_contact]}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    bob.sync_until(|r| async move { (!r.joined.is_empty()).then_some(r) })
        .await;
    let chat_b = bob.get("Chat", None).await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let room = alice
        .chat
        .room_of_chat(&Id::from(chat_a.as_str()))
        .expect("alice's room");

    let sealed = mimid_agent_core::asset::seal(b"a video").unwrap();
    let url = alice
        .chat
        .agent()
        .lock()
        .await
        .provider_handle()
        .upload(sealed.stored.clone())
        .await
        .unwrap();
    let part = sealed.part(
        url,
        "video/mp4".to_owned(),
        "puppies.mp4".to_owned(),
        String::new(),
        0,
    );
    let mut other = BTreeMap::new();
    other.insert(
        ExtensionKey::Uint(AV_METADATA_KEY),
        AvMetadata {
            entries: vec![AvMetadataEntry {
                part_index: 2,
                media_type: AvMediaType::Video,
                width: Some(1920),
                height: Some(1080),
                duration: Some(37_000),
                preview_index: None,
                accessibility_text: Some("two puppies".to_owned()),
                rotation: None,
                other: BTreeMap::new(),
            }],
        }
        .encode()
        .unwrap(),
    );
    let content = MimiContent {
        salt: [9; 16],
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: Extensions {
            sender_uri: Some(ALICE.to_owned()),
            room_uri: Some(room.clone()),
            other,
        },
        nested_part: NestedPart {
            disposition: Disposition::RENDER,
            language: String::new(),
            part: Part::Multi {
                part_semantics: PartSemantics::ProcessAll,
                parts: vec![
                    NestedPart {
                        disposition: Disposition::RENDER,
                        language: String::new(),
                        part: Part::Single {
                            content_type: "text/plain".to_owned(),
                            content: b"a video".to_vec(),
                        },
                    },
                    NestedPart {
                        disposition: Disposition::ATTACHMENT,
                        language: String::new(),
                        part: Part::External(part),
                    },
                ],
            },
        },
    };
    alice
        .chat
        .agent()
        .lock()
        .await
        .send_content(&room, &content)
        .await
        .unwrap();

    let got = bob.sync_until_messages(&chat_b, 1).await;
    let attachment = &got[0]["attachments"][0];
    assert_eq!(attachment["filename"], json!("puppies.mp4"));
    assert_eq!(attachment["mimid.invalid:avWidth"], json!(1920));
    assert_eq!(attachment["mimid.invalid:avHeight"], json!(1080));
    assert_eq!(attachment["mimid.invalid:avDuration"], json!(37_000));
    assert_eq!(attachment["mimid.invalid:avAlt"], json!("two puppies"));
    for property in ["width", "height", "duration", "alt"] {
        assert!(
            !attachment
                .as_object()
                .expect("an Attachment object")
                .contains_key(property),
            "unprefixed {property}: {attachment:?}"
        );
    }
}
