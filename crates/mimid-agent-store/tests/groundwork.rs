//! The store groundwork for more front ends (epic mimid-qqtk;
//! docs/design/client-survey.md §1.3; docs/design/marmot-bridge.md §5 P1
//! to P3): replies, reactions, a received message's extensions,
//! one-to-one rooms and history, between a store and a plain agent on
//! one in-process mimid server.
//!
//! Oracle: the content the other side's plain agent decodes (the MIMI
//! fields as mimi-content-10 §4.1 names them), and the records the store
//! keeps of what that agent sent, compared with the values sent.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mimi_content::{MessageId, Part};
use mimid_agent_core::{Agent, AgentConfig, Event, HostOptions, ReceivedMessage};
use mimid_agent_store::action::{MemberChanges, Outcome, RoomAccess, SendOptions, Topic};
use mimid_agent_store::content::{BodyType, MARKDOWN_CONTENT_TYPE, MAX_RECEIVED_TEXT_LEN};
use mimid_agent_store::record::{NoticeKind, Octets, Reply, Sender};
use mimid_agent_store::{InvitePolicy, Store};
use mimid_live::OpKind;
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::directory::directory;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::Relay;
use mimid_server::http::router;
use mimid_server::hub::fanout::Fanout;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::stream::{self, StreamOptions};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";
const CAROL: &str = "mimi://a.example/u/carol";

/// A hang bound, not a latency assertion: a wait that should end on an
/// event fails after this long, while a loaded machine is not held to a
/// short deadline.
const HANG_BOUND: Duration = Duration::from_secs(60);

/// A running server: its base URL and a token per user.
struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    /// What a wait is woken by.
    changes: common::Changes,
    /// The hub and the server's store, for [`common::drained`].
    hub: Arc<Hub>,
    store: mimid_server::store::Store,
}

/// a.example's stack as mimid-server's `main.rs` wires it, on
/// `127.0.0.1:0`, with an account for each of `users` (as
/// mimid-agent-core's tests/common does).
async fn server(dir: &Path, users: &[&'static str]) -> Server {
    let domain = Domain::try_from("a.example".to_owned()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_text = format!("http://{}", listener.local_addr().unwrap());
    let base = BaseUrl::try_from(base_text.clone()).unwrap();
    let store = mimid_server::store::Store::open_without_fsync(&dir.join("mimid.sqlite"), &domain)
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
        store.clone(),
        Arc::clone(&hub),
        Arc::clone(&follower),
        StreamOptions::default(),
    )
    .unwrap();
    let changes = common::Changes::of(&follower);
    let app = router(directory(&base), Arc::clone(&hub), follower).merge(stream_routes);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        base: base_text,
        tokens,
        changes,
        hub,
        store,
    }
}

async fn agent(server: &Server, user: &'static str, dir: &Path) -> Agent {
    device(server, user, dir, user.rsplit('/').next().unwrap()).await
}

/// `user`'s device whose state directory is `name`.
async fn device(server: &Server, user: &'static str, dir: &Path, name: &str) -> Agent {
    Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[user].clone(),
        user_uri: user.to_owned(),
        state_dir: dir.join(name),
        full_tree_hubs: Vec::new(),
        did_webvh: Default::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap()
}

/// Polls `agent` until a message for which `wanted` holds arrives,
/// woken between polls by `changes`.
///
/// A poll that read anything is followed by another at once: one change
/// at the server can take an agent several polls, and waiting for a
/// second change that will not come would hang.
async fn until_message(
    agent: &mut Agent,
    changes: &common::Changes,
    wanted: impl Fn(&ReceivedMessage) -> bool,
) -> ReceivedMessage {
    let mut watch = changes.watch_agent(agent);
    loop {
        let events = agent.poll().await.unwrap();
        let progressed = !events.is_empty();
        for event in events {
            if let Event::Message(m) = event
                && wanted(&m)
            {
                return *m;
            }
        }
        if progressed {
            continue;
        }
        watch.next("the message").await;
    }
}

/// Syncs `store` until `done` holds, woken between syncs by `changes`
/// or by what the last sync wrote ([`common::Watch::again`]).
async fn until_store(store: &Store, changes: &common::Changes, done: impl Fn(&Store) -> bool) {
    let mut watch = changes.watch(store);
    loop {
        store.sync().await.unwrap();
        if done(store) {
            return;
        }
        watch.again("the store to get there").await;
    }
}

/// alice as a plain agent and bob as a store, in one room alice hosts;
/// the room's URI and its key in bob's store.
async fn alice_and_bob(dir: &Path) -> (Agent, Store, String, String, common::Changes) {
    let server = server(dir, &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir).await;
    let bob = Store::new(agent(&server, BOB, dir).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(4)
        .await
        .unwrap();
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let changes = server.changes.clone();
    until_store(&bob, &changes, |s| s.state().room_of_uri(&room).is_some()).await;
    let key = bob.state().room_of_uri(&room).cloned().unwrap();
    (alice, bob, room, key, changes)
}

/// The key of the message in `store` whose body is `body`.
fn key_of(store: &Store, body: &str) -> Option<String> {
    store
        .state()
        .messages()
        .values()
        .find(|m| m.body == body)
        .map(|m| m.key.clone())
}

/// Oracle: mimi-content-10 §5.2 (a reply's `inReplyTo` is the message ID
/// replied to), §9.3 (an edit changes only the NestedPart, so an edit of
/// a reply keeps its `inReplyTo`); draft-atwood-jmap-chat-mimi-00
/// §Message Identifiers (a reference resolves by octets 1 to 10).
#[tokio::test]
async fn replies_are_sent_kept_and_edited_with_their_target() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, room_key, changes) = alice_and_bob(dir.path()).await;
    let first = alice.send_text(&room, "question?").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "question?").is_some()).await;
    let target = key_of(&bob, "question?").unwrap();

    // Received: kept exactly, and resolved to the stored message.
    let mut options = SendOptions::new();
    options.in_reply_to = Some(target.clone());
    let sent = bob
        .send_message(bob.new_key(), &room_key, "answer", &[], &options)
        .await
        .unwrap();
    assert_eq!(sent.in_reply_to, Some(Reply::Message(target.clone())));
    assert_eq!(sent.in_reply_to_id, Some(Octets(first.message_id.0)));
    let got = until_message(&mut alice, &changes, |m| {
        m.text.as_deref() == Some("answer")
    })
    .await;
    assert_eq!(got.content.in_reply_to, Some(first.message_id));

    // An edit of the reply carries the same inReplyTo.
    bob.edit(&sent.key, "answer, edited", BodyType::Plain)
        .await
        .unwrap();
    let edit = until_message(&mut alice, &changes, |m| {
        m.text.as_deref() == Some("answer, edited")
    })
    .await;
    assert!(edit.content.replaces.is_some());
    assert_eq!(edit.content.in_reply_to, Some(first.message_id));

    // A reply alice sends is kept exactly; one to a message bob never
    // stored keeps its reference octets.
    let mut content_id = [7u8; 32];
    content_id[0] = 1;
    let unknown = MessageId(content_id);
    for (text, target) in [("re", first.message_id), ("re unknown", unknown)] {
        let mut options = mimid_agent_core::ContentOptions::new();
        options.in_reply_to = Some(target);
        alice
            .send_message_with(&room, text, &[], &options)
            .await
            .unwrap();
    }
    until_store(&bob, &changes, |s| key_of(s, "re unknown").is_some()).await;
    let re_key = key_of(&bob, "re").unwrap();
    let re = bob.state().messages()[&re_key].clone();
    assert_eq!(re.in_reply_to, Some(Reply::Message(target)));
    assert_eq!(re.in_reply_to_id, Some(Octets(first.message_id.0)));
    let other_key = key_of(&bob, "re unknown").unwrap();
    let other = bob.state().messages()[&other_key].clone();
    let mut reference = [0u8; 10];
    reference.copy_from_slice(&content_id[1..11]);
    assert_eq!(other.in_reply_to, Some(Reply::Reference(Octets(reference))));
    assert_eq!(other.in_reply_to_id, Some(Octets(content_id)));
}

/// Oracle: mimi-content-10 §5.4 and §8.3: a Markdown body goes on the
/// wire as `text/markdown;variant=GFM-MIMI`, and the record keeps the
/// body type; a plain body keeps the `text/plain;charset=utf-8` it has
/// always had, and an edit carries the type of its new body.
#[tokio::test]
async fn a_markdown_body_is_sent_as_gfm_mimi_and_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, _room, room_key, changes) = alice_and_bob(dir.path()).await;
    let text = "Kudos to [@Alice](mimi://a.example/u/alice)";
    let mut options = SendOptions::new();
    options.body_type = BodyType::Markdown;
    let sent = bob
        .send_message(bob.new_key(), &room_key, text, &[], &options)
        .await
        .unwrap();
    assert_eq!(sent.body_type, BodyType::Markdown);
    assert_eq!(sent.body, text);
    let got = until_message(&mut alice, &changes, |m| m.text.as_deref() == Some(text)).await;
    match &got.content.nested_part.part {
        Part::Single {
            content_type,
            content,
        } => {
            assert_eq!(content_type, MARKDOWN_CONTENT_TYPE);
            assert_eq!(content, text.as_bytes());
        }
        other => panic!("not a text part: {other:?}"),
    }

    let edited = "Kudos to [@Alice](mimi://a.example/u/alice), again";
    let (record, _) = bob
        .edit(&sent.key, edited, BodyType::Markdown)
        .await
        .unwrap();
    assert_eq!(record.body_type, BodyType::Markdown);
    let edit = until_message(&mut alice, &changes, |m| m.text.as_deref() == Some(edited)).await;
    assert_eq!(
        edit.content.replaces,
        Some(mimi_content::MessageId(sent.mimi_id.unwrap().0))
    );
    match &edit.content.nested_part.part {
        Part::Single { content_type, .. } => {
            assert_eq!(content_type, MARKDOWN_CONTENT_TYPE);
        }
        other => panic!("not a text part: {other:?}"),
    }

    // Plain stays byte-identical to what it always was.
    let plain = bob
        .send_message(bob.new_key(), &room_key, "plain", &[], &SendOptions::new())
        .await
        .unwrap();
    assert_eq!(plain.body_type, BodyType::Plain);
    let got = until_message(&mut alice, &changes, |m| m.text.as_deref() == Some("plain")).await;
    match &got.content.nested_part.part {
        Part::Single {
            content_type,
            content,
        } => {
            assert_eq!(content_type, "text/plain;charset=utf-8");
            assert_eq!(content, b"plain");
        }
        other => panic!("not a text part: {other:?}"),
    }
}

/// alice's `text` in `room` with mimi-content-10 `topicId` `topic`, built
/// by hand: the plain agent has no option for one.
async fn send_in_topic(alice: &mut Agent, room: &str, text: &str, topic: &[u8]) -> MessageId {
    let content = mimi_content::MimiContent {
        salt: [0x5a; 16],
        replaces: None,
        topic_id: topic.to_vec(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: mimi_content::Extensions {
            sender_uri: Some(ALICE.to_owned()),
            room_uri: Some(room.to_owned()),
            other: BTreeMap::new(),
        },
        nested_part: mimi_content::NestedPart {
            disposition: mimi_content::Disposition::RENDER,
            language: String::new(),
            part: mimi_content::Part::Single {
                content_type: "text/plain;charset=utf-8".to_owned(),
                content: text.as_bytes().to_vec(),
            },
        },
    };
    alice.send_content(room, &content).await.unwrap().message_id
}

/// Oracle: mimi-content-10 §4.1 (`topicId` {2}, a logical grouping),
/// §5.11 (later messages carry the same `topicId` to stay in the topic),
/// §9.3 (an edit changes only the NestedPart); decision mimid-1wgh.212
/// (a reply inherits its target's topic unless the caller says
/// otherwise). Regression test for bead mimid-7n7n.14: every message the
/// store sent had no `topicId`, so a reply left its peer's topic.
#[tokio::test]
async fn a_reply_stays_in_its_targets_topic() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, room_key, changes) = alice_and_bob(dir.path()).await;
    let first = send_in_topic(&mut alice, &room, "in plans", b"plans").await;
    until_store(&bob, &changes, |s| key_of(s, "in plans").is_some()).await;
    let target = key_of(&bob, "in plans").unwrap();
    assert_eq!(
        bob.state().messages()[&target].topic_id.as_deref(),
        Some("plans")
    );

    // A reply with no topic named inherits the target's, on the wire and
    // in the record.
    let mut options = SendOptions::new();
    options.in_reply_to = Some(target.clone());
    let reply = bob
        .send_message(bob.new_key(), &room_key, "agreed", &[], &options)
        .await
        .unwrap();
    assert_eq!(reply.topic_id.as_deref(), Some("plans"));
    let got = until_message(&mut alice, &changes, |m| {
        m.text.as_deref() == Some("agreed")
    })
    .await;
    assert_eq!(got.content.topic_id, b"plans");

    // An edit of it keeps the topic.
    bob.edit(&reply.key, "agreed, edited", BodyType::Plain)
        .await
        .unwrap();
    let edit = until_message(&mut alice, &changes, |m| {
        m.text.as_deref() == Some("agreed, edited")
    })
    .await;
    assert!(edit.content.replaces.is_some());
    assert_eq!(edit.content.topic_id, b"plans");

    // A message replying to nothing has no topic.
    let plain = bob
        .send_message(bob.new_key(), &room_key, "aside", &[], &SendOptions::new())
        .await
        .unwrap();
    assert_eq!(plain.topic_id, None);
    let got = until_message(&mut alice, &changes, |m| m.text.as_deref() == Some("aside")).await;
    assert!(got.content.topic_id.is_empty());

    // A reply the caller takes out of the topic, and a message the
    // caller puts in one.
    let mut options = SendOptions::new();
    options.in_reply_to = Some(target.clone());
    options.topic = Topic::Absent;
    let out = bob
        .send_message(bob.new_key(), &room_key, "outside", &[], &options)
        .await
        .unwrap();
    assert_eq!(out.topic_id, None);
    let got = until_message(&mut alice, &changes, |m| {
        m.text.as_deref() == Some("outside")
    })
    .await;
    assert!(got.content.topic_id.is_empty());
    assert_eq!(got.content.in_reply_to, Some(first));
    let mut options = SendOptions::new();
    options.topic = Topic::Id("lunch".to_owned());
    let named = bob
        .send_message(bob.new_key(), &room_key, "noon?", &[], &options)
        .await
        .unwrap();
    assert_eq!(named.topic_id.as_deref(), Some("lunch"));
    let got = until_message(&mut alice, &changes, |m| m.text.as_deref() == Some("noon?")).await;
    assert_eq!(got.content.topic_id, b"lunch");

    // A topic that would not map back to itself is refused, and nothing
    // is sent or kept.
    let before = bob.state().messages().len();
    for bad in [String::new(), "a".repeat(256)] {
        let mut options = SendOptions::new();
        options.topic = Topic::Id(bad);
        let refused = bob
            .send_message(bob.new_key(), &room_key, "never", &[], &options)
            .await;
        assert!(refused.is_err(), "{refused:?}");
    }
    assert_eq!(bob.state().messages().len(), before);
}

/// The reactions of message `key` in `store`, added up.
fn counts(store: &Store, key: &str) -> Vec<(String, Vec<String>)> {
    store.state().messages()[key].reaction_counts()
}

/// Sends `reactions` as one mimi-content-10 §5.3 reaction message from
/// `user`'s agent, all in a `processAll` MultiPart, so a test fills a
/// per-sender cap in one MLS message.
async fn send_reaction_parts(
    agent: &mut Agent,
    user: &str,
    room: &str,
    target: MessageId,
    reactions: &[&str],
) {
    let parts = reactions
        .iter()
        .map(|reaction| mimi_content::NestedPart {
            disposition: mimi_content::Disposition::REACTION,
            language: String::new(),
            part: mimi_content::Part::Single {
                content_type: "text/plain;charset=utf-8".to_owned(),
                content: reaction.as_bytes().to_vec(),
            },
        })
        .collect();
    let content = mimi_content::MimiContent {
        salt: [0x5a; 16],
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: Some(target),
        mimi_extensions: mimi_content::Extensions {
            sender_uri: Some(user.to_owned()),
            room_uri: Some(room.to_owned()),
            other: BTreeMap::new(),
        },
        nested_part: mimi_content::NestedPart {
            disposition: mimi_content::Disposition::REACTION,
            language: String::new(),
            part: mimi_content::Part::Multi {
                part_semantics: mimi_content::PartSemantics::ProcessAll,
                parts,
            },
        },
    };
    agent.send_content(room, &content).await.unwrap();
}

/// Oracle: mimi-content-10 §5.3 (a reaction is a message of disposition
/// `reaction` whose `inReplyTo` names the message), §5.7 (an unlike
/// replaces the reaction with a NullPart of that disposition, `inReplyTo`
/// still the message), §9.3 (only the sender may take it back).
#[tokio::test]
async fn reactions_are_sent_kept_added_up_and_taken_back() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, _, changes) = alice_and_bob(dir.path()).await;
    let first = alice.send_text(&room, "pick one").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "pick one").is_some()).await;
    let target = key_of(&bob, "pick one").unwrap();

    // bob's reaction, as alice's agent decodes it.
    let mine = bob.new_key();
    let (reacted, _) = bob.react(mine.clone(), &target, None, "👍").await.unwrap();
    assert_eq!(reacted.reactions.len(), 1);
    assert_eq!(reacted.reactions[0].key, mine);
    let got = until_message(&mut alice, &changes, |m| m.text.as_deref() == Some("👍")).await;
    assert_eq!(got.content.in_reply_to, Some(first.message_id));
    assert_eq!(
        got.content.nested_part.disposition,
        mimi_content::Disposition::REACTION
    );
    assert_eq!(got.reactions(), Some(vec!["👍".to_owned()]));
    let bobs_reaction = got.message_id;

    // alice reacts twice; bob adds them up.
    let heart = alice
        .send_reaction(&room, &first.message_id, "❤")
        .await
        .unwrap();
    alice
        .send_reaction(&room, &first.message_id, "👍")
        .await
        .unwrap();
    until_store(&bob, &changes, |s| {
        s.state().messages()[&target].reactions.len() == 3
    })
    .await;
    assert_eq!(
        counts(&bob, &target),
        [
            ("👍".to_owned(), vec![BOB.to_owned(), ALICE.to_owned()]),
            ("❤".to_owned(), vec![ALICE.to_owned()]),
        ]
    );

    // alice takes back her heart; her unlike of bob's reaction is refused.
    alice
        .send_unreaction(&room, &heart.message_id, &first.message_id, false)
        .await
        .unwrap();
    alice
        .send_unreaction(&room, &bobs_reaction, &first.message_id, false)
        .await
        .unwrap();
    alice.send_text(&room, "marker").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "marker").is_some()).await;
    assert_eq!(
        counts(&bob, &target),
        [("👍".to_owned(), vec![BOB.to_owned(), ALICE.to_owned()])]
    );

    // bob takes his back: alice's agent decodes the §5.7 shape.
    let (after, _) = bob.unreact(&target, &mine).await.unwrap();
    assert_eq!(after.reactions.len(), 1);
    let unlike = until_message(&mut alice, &changes, |m| {
        m.content.replaces == Some(bobs_reaction)
    })
    .await;
    assert_eq!(unlike.content.in_reply_to, Some(first.message_id));
    assert_eq!(
        unlike.content.nested_part.disposition,
        mimi_content::Disposition::REACTION
    );
    assert!(matches!(
        unlike.content.nested_part.part,
        mimi_content::Part::Null
    ));
    // Only the user's own reaction can be taken back.
    let alices = bob.state().messages()[&target].reactions[0].key.clone();
    assert!(bob.unreact(&target, &alices).await.is_err());

    // A reaction to a message bob never stored is not kept; a reaction
    // is no message of its own.
    let mut unknown = [9u8; 32];
    unknown[0] = 1;
    alice
        .send_reaction(&room, &MessageId(unknown), "🙃")
        .await
        .unwrap();
    alice.send_text(&room, "end").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "end").is_some()).await;
    assert!(key_of(&bob, "🙃").is_none() && key_of(&bob, "👍").is_none());
}

/// Bead mimid-hehk.296 (regression): a member's reactions are bounded
/// per sender, so one member filling their cap leaves the other
/// member's reactions stored, and the message holds at most the room's
/// members times that cap. Before, the 1024 cap was one total: one
/// member's 1024 reactions left every other member's out.
#[tokio::test]
async fn a_members_reaction_cap_leaves_the_other_members_reactions() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let changes = server.changes.clone();
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(4)
        .await
        .unwrap();
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    until_store(&bob, &changes, |s| s.state().room_of_uri(&room).is_some()).await;

    // Bob's second device: both members' reactions arrive at bob's
    // store, as the other member's do.
    bob.agent().lock().await.join_own_rooms().await.unwrap();
    let mut bob2 = device(&server, BOB, dir.path(), "bob-2").await;
    let mut watch = changes.watch_server();
    loop {
        bob2.join_own_rooms().await.unwrap();
        if bob2
            .rooms()
            .iter()
            .any(|r| r.uri == room && r.status == mimid_agent_core::RoomStatus::Active)
        {
            break;
        }
        if !bob2.poll().await.unwrap().is_empty() {
            continue;
        }
        watch.next("bob's second device to join").await;
    }

    // The external Commit moved the room on: alice catches up before
    // she sends, as her agent's stream wakes her.
    let epoch = bob2.epoch(&room).unwrap();
    let mut alice_watch = changes.watch_agent(&alice);
    loop {
        if alice.epoch(&room).is_ok_and(|at| at >= epoch) {
            break;
        }
        if !alice.poll().await.unwrap().is_empty() {
            continue;
        }
        alice_watch
            .next("alice to catch up with bob's device")
            .await;
    }

    let first = alice.send_text(&room, "pick one").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "pick one").is_some()).await;
    let target = key_of(&bob, "pick one").unwrap();
    let cap = mimid_agent_store::sync::MAX_REACTIONS_PER_SENDER;

    send_reaction_parts(&mut alice, ALICE, &room, first.message_id, &vec!["A"; cap]).await;
    until_store(&bob, &changes, |s| {
        s.state().messages()[&target]
            .reactions
            .iter()
            .filter(|r| r.sender == ALICE)
            .count()
            == cap
    })
    .await;

    send_reaction_parts(&mut bob2, BOB, &room, first.message_id, &vec!["B"; cap]).await;
    until_store(&bob, &changes, |s| {
        s.state().messages()[&target]
            .reactions
            .iter()
            .filter(|r| r.sender == BOB)
            .count()
            == cap
    })
    .await;
    assert_eq!(
        bob.state().messages()[&target].reactions.len(),
        2 * cap,
        "two members, each at their own cap"
    );

    // One past each cap is left out, and the marker messages make the
    // store's sync see them before it is checked.
    alice
        .send_reaction(&room, &first.message_id, "A+")
        .await
        .unwrap();
    bob2.send_reaction(&room, &first.message_id, "B+")
        .await
        .unwrap();
    alice.send_text(&room, "end alice").await.unwrap();
    bob2.send_text(&room, "end bob").await.unwrap();
    until_store(&bob, &changes, |s| {
        key_of(s, "end alice").is_some() && key_of(s, "end bob").is_some()
    })
    .await;
    assert_eq!(
        counts(&bob, &target),
        [
            ("A".to_owned(), vec![ALICE.to_owned()]),
            ("B".to_owned(), vec![BOB.to_owned()]),
        ]
    );
    assert_eq!(bob.state().messages()[&target].reactions.len(), 2 * cap);
}

/// Oracle: mimi-content-10 §4.1, "Even if the original message was
/// edited several times, a reply always refers to a specific version of
/// that message, and SHOULD refer to the most current version at the time
/// the reply is sent"; §5.3 (a reaction names its message as a reply
/// does); §9.3 (an unlike keeps the reaction's `inReplyTo`);
/// draft-atwood-jmap-chat-mimi-00 §Message Identifiers (a version
/// resolves by its reference octets). The IDs compared are those alice's
/// plain agent sent and decodes.
#[tokio::test]
async fn replies_and_reactions_name_the_latest_version() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let changes = server.changes.clone();
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let mut stores = Vec::new();
    for user in [BOB, CAROL] {
        let store = Store::new(agent(&server, user, dir.path()).await, InvitePolicy::Any);
        store.open_database().await.unwrap();
        store
            .agent()
            .lock()
            .await
            .publish_key_packages(4)
            .await
            .unwrap();
        stores.push(store);
    }
    let (bob, carol) = (&stores[0], &stores[1]);
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    alice.invite(&room, CAROL).await.unwrap();
    let first = alice.send_text(&room, "draft").await.unwrap();
    for store in [bob, carol] {
        until_store(store, &changes, |s| key_of(s, "draft").is_some()).await;
    }
    let room_key = bob.state().room_of_uri(&room).cloned().unwrap();
    let target = key_of(bob, "draft").unwrap();

    // alice edits. carol misses the edit: her agent's events are taken
    // past her store, as if the edit had never reached her.
    let edit = alice
        .send_edit(&room, &first.message_id, "final", false)
        .await
        .unwrap();
    {
        let mut agent = carol.agent().lock().await;
        until_message(&mut agent, &changes, |m| m.content.replaces.is_some()).await;
    }
    until_store(bob, &changes, |s| key_of(s, "final").is_some()).await;
    let record = bob.state().messages()[&target].clone();
    assert_eq!(record.mimi_id, Some(Octets(first.message_id.0)));
    assert_eq!(record.aliases, [Octets(edit.message_id.0)]);
    assert_eq!(record.latest_mimi_id(), Some(Octets(edit.message_id.0)));

    // bob saw the edit: his reply and reaction name it (JMAP: the
    // Message's current version).
    let mut options = SendOptions::new();
    options.in_reply_to = Some(target.clone());
    let reply = bob
        .send_message(bob.new_key(), &room_key, "agreed", &[], &options)
        .await
        .unwrap();
    assert_eq!(reply.in_reply_to, Some(Reply::Message(target.clone())));
    assert_eq!(reply.in_reply_to_id, Some(Octets(edit.message_id.0)));
    let got = until_message(&mut alice, &changes, |m| {
        m.text.as_deref() == Some("agreed")
    })
    .await;
    assert_eq!(got.content.in_reply_to, Some(edit.message_id));

    let mine = bob.new_key();
    let (reacted, _) = bob.react(mine.clone(), &target, None, "👍").await.unwrap();
    assert_eq!(reacted.reactions[0].in_reply_to, Octets(edit.message_id.0));
    let got = until_message(&mut alice, &changes, |m| m.text.as_deref() == Some("👍")).await;
    assert_eq!(got.content.in_reply_to, Some(edit.message_id));
    let reaction_id = got.message_id;
    bob.unreact(&target, &mine).await.unwrap();
    let unlike = until_message(&mut alice, &changes, |m| {
        m.content.replaces == Some(reaction_id)
    })
    .await;
    assert_eq!(unlike.content.in_reply_to, Some(edit.message_id));

    // A reply naming the version the user saw (IRC: the latest shown),
    // here the first.
    let mut options = SendOptions::new();
    options.in_reply_to = Some(target.clone());
    let mut v1 = [0u8; 10];
    v1.copy_from_slice(&first.message_id.0[1..11]);
    options.in_reply_to_version = Some(v1);
    let older = bob
        .send_message(bob.new_key(), &room_key, "as first written", &[], &options)
        .await
        .unwrap();
    assert_eq!(older.in_reply_to_id, Some(Octets(first.message_id.0)));

    // Receiving resolves any version: alice's replies to the first and
    // to the later version both name bob's record.
    for (text, version) in [("to v1", first.message_id), ("to v2", edit.message_id)] {
        let mut options = mimid_agent_core::ContentOptions::new();
        options.in_reply_to = Some(version);
        alice
            .send_message_with(&room, text, &[], &options)
            .await
            .unwrap();
    }
    until_store(bob, &changes, |s| key_of(s, "to v2").is_some()).await;
    for text in ["to v1", "to v2"] {
        let key = key_of(bob, text).unwrap();
        let message = bob.state().messages()[&key].clone();
        assert_eq!(message.in_reply_to, Some(Reply::Message(target.clone())));
    }

    // carol, who missed the edit, keeps bob's reply with its inReplyTo
    // exactly; the later version's reference octets name nothing she
    // stored, so it stays a reference. The reply to the first version
    // resolves. The reaction to the later version is not kept.
    until_store(carol, &changes, |s| key_of(s, "to v2").is_some()).await;
    let carols = key_of(carol, "draft").unwrap();
    let mut v2 = [0u8; 10];
    v2.copy_from_slice(&edit.message_id.0[1..11]);
    let agreed_key = key_of(carol, "agreed").unwrap();
    let agreed = carol.state().messages()[&agreed_key].clone();
    assert_eq!(agreed.in_reply_to_id, Some(Octets(edit.message_id.0)));
    assert_eq!(agreed.in_reply_to, Some(Reply::Reference(Octets(v2))));
    let to_v1_key = key_of(carol, "to v1").unwrap();
    let to_v1 = carol.state().messages()[&to_v1_key].clone();
    assert_eq!(to_v1.in_reply_to, Some(Reply::Message(carols.clone())));
    assert!(carol.state().messages()[&carols].reactions.is_empty());
    assert_eq!(carol.state().messages()[&carols].body, "draft");
}

/// The `mimid-on-behalf-of` value of docs/design/marmot-bridge.md §3.2,
/// encoded by hand (RFC 8949 §4.2.1 key order):
/// `{"src": "abcd", "uri": "nostr:npub1x", "name": "Bob"}`.
const ON_BEHALF_OF: [u8; 36] = [
    0xa3, 0x63, b's', b'r', b'c', 0x64, b'a', b'b', b'c', b'd', 0x63, b'u', b'r', b'i', 0x6c, b'n',
    b'o', b's', b't', b'r', b':', b'n', b'p', b'u', b'b', b'1', b'x', 0x64, b'n', b'a', b'm', b'e',
    0x63, b'B', b'o', b'b',
];

/// Oracle: mimi-content-10 §4.3 (extensions other than keys 1 and 2 are
/// kept as received), §9.3 (an edit keeps them);
/// docs/design/marmot-bridge.md §3.2 (the `mimid-on-behalf-of` map).
#[tokio::test]
async fn extensions_are_kept_sent_and_edited() {
    use mimi_content::{ExtensionKey, RawValue};
    use mimid_agent_store::record::{ExtensionName, ON_BEHALF_OF_KEY};
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, room_key, changes) = alice_and_bob(dir.path()).await;
    let on_behalf_of = RawValue::new(&ON_BEHALF_OF).unwrap();
    let mut options = mimid_agent_core::ContentOptions::new();
    options.extensions.insert(
        ExtensionKey::Text(ON_BEHALF_OF_KEY.to_owned()),
        on_behalf_of.clone(),
    );
    options
        .extensions
        .insert(ExtensionKey::Uint(99), RawValue::new(&[0x01]).unwrap());
    alice
        .send_message_with(&room, "relayed", &[], &options)
        .await
        .unwrap();
    until_store(&bob, &changes, |s| key_of(s, "relayed").is_some()).await;
    let key = key_of(&bob, "relayed").unwrap();
    let relayed = bob.state().messages()[&key].clone();
    let names: Vec<&ExtensionName> = relayed.extensions.iter().map(|e| &e.name).collect();
    assert_eq!(
        names,
        [
            &ExtensionName::Uint(99),
            &ExtensionName::Text(ON_BEHALF_OF_KEY.to_owned())
        ]
    );
    assert_eq!(relayed.extensions[0].value, "01");
    let who = relayed.on_behalf_of().unwrap();
    assert_eq!(who.uri, "nostr:npub1x");
    assert_eq!(who.name.as_deref(), Some("Bob"));
    assert_eq!(who.src.as_deref(), Some("abcd"));

    // Sent by the store, and sent again with an edit.
    let mut options = SendOptions::new();
    options.extensions.insert(
        ExtensionKey::Text(ON_BEHALF_OF_KEY.to_owned()),
        on_behalf_of.clone(),
    );
    let sent = bob
        .send_message(bob.new_key(), &room_key, "copied", &[], &options)
        .await
        .unwrap();
    assert!(sent.on_behalf_of().is_some());
    let got = until_message(&mut alice, &changes, |m| {
        m.text.as_deref() == Some("copied")
    })
    .await;
    let key = ExtensionKey::Text(ON_BEHALF_OF_KEY.to_owned());
    assert_eq!(
        got.content.mimi_extensions.other.get(&key),
        Some(&on_behalf_of)
    );
    bob.edit(&sent.key, "copied, edited", BodyType::Plain)
        .await
        .unwrap();
    let edit = until_message(&mut alice, &changes, |m| {
        m.text.as_deref() == Some("copied, edited")
    })
    .await;
    assert_eq!(
        edit.content.mimi_extensions.other.get(&key),
        Some(&on_behalf_of)
    );
}

/// Oracle: room-policy-04 §5 ("Rooms with fixed_membership set to true
/// (fixed-membership rooms) have the list of participants specified when
/// they are created ... other users cannot be added ... Ordinary users
/// cannot leave or be removed ... Only a single fixed-membership room can
/// exist for any unique set of participants"); docs/design/agent-frontends.md
/// §7.29 (one-to-one rooms are fixed_membership with max_users 2, found
/// again rather than made twice; a named ordinary room is not direct).
#[tokio::test]
async fn one_to_one_rooms_are_made_once_and_recognised() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, _, lobby, changes) = alice_and_bob(dir.path()).await;
    assert!(!bob.state().rooms()[&lobby].direct, "an ordinary room");
    assert_eq!(bob.direct_room(ALICE), None);

    let (made, new) = bob.open_direct(bob.new_key(), ALICE).await.unwrap();
    assert!(new && made.direct);
    assert_eq!(made.name.as_deref().unwrap_or(""), "");
    assert_eq!(made.direct_peer(BOB), Some(ALICE));
    let (again, new) = bob.open_direct(bob.new_key(), ALICE).await.unwrap();
    assert!(!new);
    assert_eq!(again.key, made.key);
    assert_eq!(bob.direct_room(ALICE), Some(made.key.clone()));
    assert!(bob.open_direct(bob.new_key(), BOB).await.is_err());

    // alice got the Welcome of bob's first Commit; joined, her agent sees
    // a fixed-membership room of two with max_users 2.
    let mut invite = None;
    let mut watch = changes.watch_agent(&alice);
    while invite.is_none() {
        let progressed = !alice.poll().await.unwrap().is_empty();
        invite = alice.invites().first().map(|i| i.number);
        if invite.is_some() {
            break;
        }
        // A poll that read something may have more to read.
        if progressed {
            continue;
        }
        watch.next("bob's invite to reach alice").await;
    }
    let joined = alice.join(invite.expect("bob's invite")).await.unwrap();
    assert_eq!(joined, made.uri);
    assert!(alice.is_direct(&joined).unwrap());
    assert!(alice.is_fixed_membership(&joined).unwrap());
    assert_eq!(alice.participants(&joined).unwrap().len(), 2);

    // §5: no one leaves it; the hub refuses a second fixed room of the
    // same two.
    assert!(alice.leave(&joined).await.is_err());
    let second = alice.host_room(&HostOptions::direct()).await.unwrap();
    let refused = alice.invite(&second, BOB).await;
    assert!(
        matches!(refused, Err(mimid_agent_core::AgentError::Refused { .. })),
        "{refused:?}"
    );
    assert_eq!(alice.participants(&second).unwrap(), [ALICE]);

    // An unnamed ordinary room of the two is not direct at bob's.
    let theirs = alice.host_room(&HostOptions::named("")).await.unwrap();
    alice.invite(&theirs, BOB).await.unwrap();
    until_store(&bob, &changes, |s| s.state().room_of_uri(&theirs).is_some()).await;
    let key = bob.state().room_of_uri(&theirs).cloned().unwrap();
    assert!(!bob.state().rooms()[&key].direct);
    assert_eq!(bob.direct_room(ALICE), Some(made.key.clone()));
}

/// Oracle: room-policy-04 §5 ("Only a single fixed-membership room can
/// exist for any unique set of participants"); bead mimid-604m.8. A sync
/// that records the one-to-one room while `Store::open_direct` is
/// between its look for the room and its hosting of a new one must not
/// leave a second room hosted for the pair: the hub refuses that room,
/// and the user's first message fails with their room already there.
///
/// The interleaving is placed, not raced, and no clock is read. The test
/// holds the agent while it starts both tasks; each says it is about to
/// ask for the agent before it asks, the sync first. `tokio::sync::Mutex`
/// hands the lock out in the order it was asked for, and on the
/// current-thread runtime a task runs to its first pending await before
/// the test is polled again, so when both messages are in, both tasks
/// are in the queue in that order: whatever `open_direct` does without
/// the agent, it has done, and the sync holds the agent next.
#[tokio::test]
async fn open_direct_does_not_host_a_second_room_over_a_sync() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    // Never: a Welcome is staged and not joined, so the join is this
    // test's to place.
    let bob = Arc::new(Store::new(
        agent(&server, BOB, dir.path()).await,
        InvitePolicy::Never,
    ));
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(4)
        .await
        .unwrap();
    let changes = server.changes.clone();

    // alice opens the one-to-one room from her side: bob's agent joins
    // it, and the record of it is the next sync's to make
    // (Store::accept_invite).
    let direct = alice.host_room(&HostOptions::direct()).await.unwrap();
    alice.invite(&direct, BOB).await.unwrap();
    until_store(&bob, &changes, |s| !s.state().invites.is_empty()).await;
    let number = bob.state().invites[0].number;
    assert_eq!(bob.accept_invite(number).await.unwrap(), direct);
    assert!(bob.state().room_of_uri(&direct).is_none());
    assert_eq!(bob.direct_room(ALICE), None);

    let held = bob.agent().lock().await;
    let (said_sync, syncing) = tokio::sync::oneshot::channel();
    let sync = tokio::spawn({
        let bob = Arc::clone(&bob);
        async move {
            let _ = said_sync.send(());
            bob.sync().await.unwrap();
        }
    });
    syncing.await.unwrap();
    let (said_open, opening) = tokio::sync::oneshot::channel();
    let open = tokio::spawn({
        let bob = Arc::clone(&bob);
        async move {
            let _ = said_open.send(());
            bob.open_direct(bob.new_key(), ALICE).await
        }
    });
    opening.await.unwrap();
    drop(held);
    sync.await.unwrap();
    let (room, new) = open.await.unwrap().expect("the room the sync recorded");

    assert!(!new, "the room was found, not hosted again");
    assert_eq!(room.uri, direct);
    assert_eq!(bob.direct_room(ALICE), Some(room.key.clone()));
    let directs: Vec<String> = bob
        .state()
        .rooms()
        .values()
        .filter(|r| r.direct)
        .map(|r| r.uri.clone())
        .collect();
    assert_eq!(
        directs,
        std::slice::from_ref(&direct),
        "one room for the pair"
    );
    assert_eq!(
        alice.participants(&direct).unwrap().len(),
        2,
        "nothing was added to alice's room"
    );
}

/// Oracle: room-policy-04 §5 ("Only a single fixed-membership room can
/// exist for any unique set of participants"); bead mimid-5km1.
/// `Store::accept_invite` joins the room and leaves the record to the
/// next `Store::sync`, so between the two nothing in the records says
/// the agent is in it. `Store::open_direct` with the other user must
/// find that room rather than host a second one for the pair, which the
/// hub refuses and which leaves the user's first message failing.
///
/// No interleaving and no clock: the invite is accepted and the room
/// opened in order, with no sync in between.
#[tokio::test]
async fn open_direct_finds_an_accepted_room_the_records_do_not_have() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    // Never: a Welcome is staged and not joined, so the join is this
    // test's to place, as it is for a user whose policy asks them.
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Never);
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(4)
        .await
        .unwrap();
    let changes = server.changes.clone();

    let direct = alice.host_room(&HostOptions::direct()).await.unwrap();
    alice.invite(&direct, BOB).await.unwrap();
    until_store(&bob, &changes, |s| !s.state().invites.is_empty()).await;
    let number = bob.state().invites[0].number;
    assert_eq!(bob.accept_invite(number).await.unwrap(), direct);
    assert!(bob.state().room_of_uri(&direct).is_none(), "no record yet");
    assert_eq!(bob.direct_room(ALICE), None);

    let (room, new) = bob
        .open_direct(bob.new_key(), ALICE)
        .await
        .expect("the room the invite was accepted into");

    assert!(!new, "the room was found, not hosted again");
    assert_eq!(room.uri, direct);
    assert!(room.direct);
    assert_eq!(bob.direct_room(ALICE), Some(room.key.clone()));
    let directs: Vec<String> = bob
        .state()
        .rooms()
        .values()
        .filter(|r| r.direct)
        .map(|r| r.uri.clone())
        .collect();
    assert_eq!(
        directs,
        std::slice::from_ref(&direct),
        "one room for the pair"
    );
    assert_eq!(
        alice.participants(&direct).unwrap().len(),
        2,
        "nothing was added to alice's room"
    );
}

/// Bead mimid-hehk.9: a pending invite's Welcome is staged (decrypted,
/// its tree built and every leaf signature verified) once, not again at
/// every sync while the invite waits. The details a sync shows it under
/// are still the staged ones.
///
/// Oracle: alice's room names and her user URI, which she put in the
/// rooms; the count is the agent's own (`Agent::welcome_stagings`).
/// No clock: each sync is awaited, and the third invite is waited for
/// on the store's change signal.
#[tokio::test]
async fn a_pending_invite_is_staged_once_not_at_every_sync() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    // Never: every invite stays pending, as one from a stranger does
    // under the default policy.
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Never);
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(4)
        .await
        .unwrap();
    let changes = server.changes.clone();
    for name in ["one", "two"] {
        let room = alice.host_room(&HostOptions::named(name)).await.unwrap();
        alice.invite(&room, BOB).await.unwrap();
    }
    until_store(&bob, &changes, |s| s.state().invites.len() == 2).await;
    let stagings = || async { bob.agent().lock().await.welcome_stagings() };
    let after_two = stagings().await;
    assert_eq!(after_two, 2, "each Welcome was staged once");

    for _ in 0..3 {
        bob.sync().await.unwrap();
    }

    assert_eq!(
        stagings().await,
        after_two,
        "syncs with the invites still pending stage nothing again"
    );
    let mut names: Vec<_> = bob
        .state()
        .invites
        .iter()
        .map(|i| {
            assert_eq!(i.inviter.as_deref(), Some(ALICE));
            i.room_name.clone().unwrap()
        })
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["one", "two"],
        "still shown under the staged details"
    );

    // A new invite is staged once, and the two before it not again.
    let three = alice.host_room(&HostOptions::named("three")).await.unwrap();
    alice.invite(&three, BOB).await.unwrap();
    until_store(&bob, &changes, |s| s.state().invites.len() == 3).await;
    bob.sync().await.unwrap();
    assert_eq!(stagings().await, after_two + 1);
}

/// Bead mimid-hehk.324 (Mark 2026-12-13): a contact, whose invite a full
/// pending-invite list keeps over a stranger's, is anyone the user has
/// ever shared a room with, not only someone in a room the device is in
/// now. alice shared a room with bob and removed him from it, so no room
/// of bob's has her; her invite, the oldest pending, survives a full
/// list's eviction, and carol's oldest goes instead. Before, alice was
/// weighed by the rooms of now and her invite was the one evicted.
///
/// Oracle: bob's pending invites, by inviter and room, against the rooms
/// alice and carol hosted. No clock: each wait is on the store's change
/// signal.
#[tokio::test]
async fn a_full_invite_list_keeps_the_invite_of_someone_once_shared_a_room_with() {
    use mimid_agent_core::MAX_PENDING_INVITES;
    use mimid_agent_store::record::RoomStatus;
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let mut carol = agent(&server, CAROL, dir.path()).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Never);
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(u32::try_from(MAX_PENDING_INVITES).unwrap() + 2)
        .await
        .unwrap();
    let changes = server.changes.clone();

    // A room shared once, and left: alice removes bob.
    let past = alice.host_room(&HostOptions::named("past")).await.unwrap();
    alice.invite(&past, BOB).await.unwrap();
    until_store(&bob, &changes, |s| !s.state().invites.is_empty()).await;
    let number = bob.state().invites[0].number;
    bob.accept_invite(number).await.unwrap();
    until_store(&bob, &changes, |s| s.state().room_of_uri(&past).is_some()).await;
    alice.remove(&past, BOB).await.unwrap();
    until_store(&bob, &changes, |s| {
        let state = s.state();
        state
            .room_of_uri(&past)
            .is_some_and(|key| state.rooms()[key].status == RoomStatus::Left)
    })
    .await;
    assert!(
        !bob.agent()
            .lock()
            .await
            .participants(&past)
            .is_ok_and(|users| users.iter().any(|u| u == ALICE)),
        "no room of bob's has alice now"
    );

    // alice's invite, the oldest, then carol's until the list is full,
    // and one more.
    let kept = alice.host_room(&HostOptions::named("kept")).await.unwrap();
    alice.invite(&kept, BOB).await.unwrap();
    until_store(&bob, &changes, |s| s.state().invites.len() == 1).await;
    let mut carols = Vec::new();
    for n in 0..MAX_PENDING_INVITES {
        let room = carol
            .host_room(&HostOptions::named(format!("carol-{n}")))
            .await
            .unwrap();
        carol.invite(&room, BOB).await.unwrap();
        carols.push(room);
    }
    let last = carols.last().unwrap().clone();
    until_store(&bob, &changes, |s| {
        s.state()
            .invites
            .iter()
            .any(|i| i.room.as_deref() == Some(last.as_str()))
    })
    .await;

    let invites = bob.state().invites.clone();
    assert_eq!(invites.len(), MAX_PENDING_INVITES, "{invites:?}");
    assert!(
        invites.iter().any(
            |i| i.room.as_deref() == Some(kept.as_str()) && i.inviter.as_deref() == Some(ALICE)
        ),
        "alice's invite was kept: {invites:?}"
    );
    assert!(
        !invites
            .iter()
            .any(|i| i.room.as_deref() == Some(carols[0].as_str())),
        "carol's oldest was evicted: {invites:?}"
    );
}

/// alice hosts a room named `name` and invites bob, whose store keeps
/// every invite pending; bob's agent takes the Welcome (as the receive
/// of a sync would) and nothing stages it yet. The path of bob's agent
/// database.
async fn invite_received_not_staged(
    server: &Server,
    alice: &mut Agent,
    bob: &Store,
    name: &str,
) -> std::path::PathBuf {
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(1)
        .await
        .unwrap();
    let room = alice.host_room(&HostOptions::named(name)).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let mut watch = {
        let agent = bob.agent().lock().await;
        server.changes.watch_agent(&agent)
    };
    watch
        .until("the Welcome at bob's agent", async || {
            let mut agent = bob.agent().lock().await;
            // The events stay in the journal for the store's sync.
            let (_events, _receipt) = agent.receive().await.unwrap();
            if agent.invites().is_empty() {
                common::Outcome::Waiting
            } else {
                common::Outcome::Ready(())
            }
        })
        .await;
    let agent = bob.agent().lock().await;
    assert_eq!(agent.welcome_stagings(), 0, "nothing staged it yet");
    agent.database_path().to_owned()
}

/// Bead mimid-hehk.279 (Mark 2026-12-12): a pending invite whose Welcome
/// fails staging for good is discarded at the sync that stages it, and
/// the user is told once; it is not staged again at later syncs.
///
/// The failure is a Welcome for none of this device's KeyPackages
/// (OpenMLS's `NoMatchingKeyPackage`): the test deletes bob's KeyPackage
/// rows after his agent took the Welcome, which no retry undoes.
///
/// Oracle: the invite's absence from the agent and the store, the
/// problem text the agent defines, and the agent's own staging count.
#[tokio::test]
async fn an_invite_whose_welcome_fails_for_good_is_discarded_and_told_once() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Never);
    let database = invite_received_not_staged(&server, &mut alice, &bob, "gone").await;
    let deleted = rusqlite::Connection::open(&database)
        .unwrap()
        .execute("DELETE FROM openmls_key_packages", [])
        .unwrap();
    assert!(deleted > 0, "bob's KeyPackages were stored");

    let report = bob.sync().await.unwrap();

    let told = |problems: &[String]| {
        problems
            .iter()
            .filter(|p| p.contains("could not be verified and was discarded"))
            .count()
    };
    assert_eq!(told(&report.problems), 1, "{:?}", report.problems);
    // The report keeps the cause under the invite error, not only the
    // outer "could not be verified" (bead mimid-hehk.124).
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("No matching key package")),
        "{:?}",
        report.problems
    );
    assert!(bob.agent().lock().await.invites().is_empty());
    assert!(bob.state().invites.is_empty(), "the store shows no invite");
    assert!(report.pending_invites.is_empty());
    assert_eq!(bob.agent().lock().await.welcome_stagings(), 1);

    let again = bob.sync().await.unwrap();
    assert_eq!(told(&again.problems), 0, "told once: {:?}", again.problems);
    assert_eq!(
        bob.agent().lock().await.welcome_stagings(),
        1,
        "a discarded invite is not staged again"
    );
}

/// Bead mimid-hehk.279: a pending invite whose Welcome fails staging
/// because this device's storage failed (its KeyPackage row does not
/// decode) is kept, with nothing told, and shows under its details once
/// the storage reads again.
///
/// Oracle: alice's room name and user URI, which she put in the room.
#[tokio::test]
async fn an_invite_whose_staging_fails_in_storage_is_kept_and_shows_later() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Never);
    let database = invite_received_not_staged(&server, &mut alice, &bob, "kept").await;
    let connection = rusqlite::Connection::open(&database).unwrap();
    let stored: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = connection
        .prepare("SELECT owner, key_package_ref, key_package FROM openmls_key_packages")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!stored.is_empty(), "bob's KeyPackages were stored");
    connection
        .execute("UPDATE openmls_key_packages SET key_package = x'00'", [])
        .unwrap();

    let report = bob.sync().await.unwrap();

    assert!(
        report.problems.iter().all(|p| !p.contains("discarded")),
        "{:?}",
        report.problems
    );
    assert_eq!(bob.agent().lock().await.invites().len(), 1, "kept");
    let shown = bob.state().invites.clone();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].inviter, None, "no details while storage fails");

    for (owner, reference, key_package) in &stored {
        connection
            .execute(
                "UPDATE openmls_key_packages SET key_package = ?3
                 WHERE owner = ?1 AND key_package_ref = ?2",
                rusqlite::params![owner, reference, key_package],
            )
            .unwrap();
    }
    bob.sync().await.unwrap();

    let shown = bob.state().invites.clone();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].inviter.as_deref(), Some(ALICE));
    assert_eq!(shown[0].room_name.as_deref(), Some("kept"));
}

/// Oracle: docs/design/agent-frontends.md §7.29 and §7.9, and the
/// decision on bead mimid-6vsk: writing to a user whose one-to-one room
/// was deleted here reopens that room, with the record the next sync
/// would have made for it.
#[tokio::test]
async fn open_direct_adopts_a_one_to_one_room_deleted_here() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, _, _lobby, changes) = alice_and_bob(dir.path()).await;
    // Enough key material for a second room's invite, so that a second
    // room is refused by the hub's policy and not by a missing
    // KeyPackage.
    alice.publish_key_packages(4).await.unwrap();
    let (direct, hosted) = bob.open_direct(bob.new_key(), ALICE).await.unwrap();
    assert!(hosted, "the first room for the pair is hosted");
    // alice joins, so the hub's fixed room has both participants and a
    // second room for the pair is refused (room-policy-04 §5).
    let mut watch = changes.watch_agent(&alice);
    let number = loop {
        let progressed = !alice.poll().await.unwrap().is_empty();
        if let Some(number) = alice.invites().first().map(|i| i.number) {
            break number;
        }
        if progressed {
            continue;
        }
        watch.next("bob's invite to reach alice").await;
    };
    alice.join(number).await.unwrap();
    alice.send_text(&direct.uri, "before").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "before").is_some()).await;

    // Deleted, not left: the agent stays in the room, so the next sync
    // would clear the tombstone and record the room again.
    let deleted = bob.forget_room(&direct.key).await.expect("the room");
    assert_eq!(deleted.removed.room.uri, direct.uri);
    assert_eq!(bob.direct_room(ALICE), None);
    assert_eq!(
        bob.state().forgotten_rooms(),
        std::slice::from_ref(&direct.uri)
    );

    let (back, new) = bob
        .open_direct(bob.new_key(), ALICE)
        .await
        .expect("the deleted room, adopted");

    assert!(!new, "the room was adopted, not hosted again");
    assert_eq!(back.uri, direct.uri);
    assert_ne!(back.key, direct.key, "a new record");
    assert!(back.direct);
    assert!(
        bob.state().forgotten_rooms().is_empty(),
        "its tombstone is gone"
    );
    assert_eq!(bob.direct_room(ALICE), Some(back.key.clone()));
    assert!(key_of(&bob, "before").is_none(), "it comes back empty");
    let directs: Vec<String> = bob
        .state()
        .rooms()
        .values()
        .filter(|r| r.direct)
        .map(|r| r.uri.clone())
        .collect();
    assert_eq!(
        directs,
        std::slice::from_ref(&direct.uri),
        "one room for the pair"
    );
    assert!(
        back.participants.iter().any(|p| p.user == ALICE),
        "the participants a sync's record would have"
    );

    // A half-made record would pass the URI checks above and fail here.
    bob.send(bob.new_key(), &back.key, "after", &[])
        .await
        .expect("a message into the adopted room");
    let got = until_message(&mut alice, &changes, |m| m.text.as_deref() == Some("after")).await;
    assert_eq!(got.room, direct.uri);
}

/// Oracle: bead mimid-hehk.238 item 1, and the front-end protocol note
/// §4.4, which gives `SetMessageExpiry` the `changed` member: setting
/// the room's expiry to what it already is changes nothing, and a room
/// that is not there changes nothing either.
#[tokio::test]
async fn setting_a_rooms_expiry_to_what_it_is_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (_alice, bob, _room, room_key, _changes) = alice_and_bob(dir.path()).await;
    assert!(!bob.set_message_expiry("nosuchroom", Some(60)), "no room");
    assert!(bob.set_message_expiry(&room_key, Some(60)), "set");
    assert!(!bob.set_message_expiry(&room_key, Some(60)), "set again");
    assert!(bob.set_message_expiry(&room_key, None), "cleared");
    assert!(!bob.set_message_expiry(&room_key, None), "cleared again");
    // 0 and None are one policy, so neither changes the other.
    assert!(!bob.set_message_expiry(&room_key, Some(0)), "zero is none");
}

/// Oracle: bead mimid-hehk.238 item 1, and the front-end protocol note
/// §4.4, which gives `MarkRead` the `changed` member: a first read of a
/// message is recorded whether or not the message has a read rule, so
/// it changed something; a second read of the same message, and a read
/// of a message that is not there, change nothing.
///
/// The message here has no read rule, which is the ordinary case and
/// the one the old `bool` got wrong: it reported the read rule's
/// expiry, so a recorded read of an ordinary message was sent to a
/// front end as `changed: false`.
#[tokio::test]
async fn a_first_read_is_a_change_even_without_a_read_rule() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, _room_key, changes) = alice_and_bob(dir.path()).await;
    alice.send_text(&room, "unread").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "unread").is_some()).await;
    let key = key_of(&bob, "unread").unwrap();
    let at = mimid_agent_store::sync::now_ms();

    assert!(
        !bob.mark_read("nosuchmessage", at).recorded(),
        "no such message"
    );
    assert!(
        bob.mark_read(&key, at).recorded(),
        "the first read is recorded"
    );
    assert!(
        !bob.mark_read(&key, at).recorded(),
        "the second read changes nothing"
    );
}

/// The bodies of `page`.
fn bodies(page: &mimid_agent_store::Page) -> Vec<&str> {
    page.messages.iter().map(|m| m.body.as_str()).collect()
}

/// Oracle: docs/design/agent-frontends.md §7.31 (hub order, pages before
/// and after a message, an edge or a time, exclusive of a message point;
/// deleted, locally deleted and due messages left out, retracted ones
/// kept), with the order alice sent in.
#[tokio::test]
async fn history_pages_in_hub_order() {
    use mimid_agent_store::{Direction, Point};
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, room_key, changes) = alice_and_bob(dir.path()).await;
    let mut sent = Vec::new();
    for n in 1..=6 {
        sent.push(alice.send_text(&room, &format!("m{n}")).await.unwrap());
    }
    until_store(&bob, &changes, |s| key_of(s, "m6").is_some()).await;
    let key = |body: &str| key_of(&bob, body).unwrap();
    let page =
        |point: Point, direction, limit| bob.history(&room_key, &point, direction, limit).unwrap();

    let latest = page(Point::Edge, Direction::Before, 2);
    assert_eq!((bodies(&latest), latest.more), (vec!["m5", "m6"], true));
    let older = page(Point::Message(key("m5")), Direction::Before, 2);
    assert_eq!((bodies(&older), older.more), (vec!["m3", "m4"], true));
    let oldest = page(Point::Message(key("m2")), Direction::Before, 2);
    assert_eq!((bodies(&oldest), oldest.more), (vec!["m1"], false));
    let first = page(Point::Edge, Direction::After, 3);
    assert_eq!((bodies(&first), first.more), (vec!["m1", "m2", "m3"], true));
    let rest = page(Point::Message(key("m3")), Direction::After, 10);
    assert_eq!((bodies(&rest), rest.more), (vec!["m4", "m5", "m6"], false));
    // A time: before is strictly before it, after is at or after it.
    let at = sent[3].accepted_at;
    let before = page(Point::Time(at), Direction::Before, 10);
    assert!(!bodies(&before).contains(&"m4") && bodies(&before).contains(&"m3"));
    let after = page(Point::Time(at), Direction::After, 1);
    assert_eq!(bodies(&after), ["m4"]);
    // A page of none still says whether there is more past the point.
    let none = page(Point::Message(key("m2")), Direction::Before, 0);
    assert_eq!((bodies(&none), none.more), (Vec::new(), true));
    let none = page(Point::Message(key("m1")), Direction::Before, 0);
    assert_eq!((bodies(&none), none.more), (Vec::new(), false));

    // Deleted here, deleted here only, retracted.
    bob.delete_message(&key("m2"));
    assert!(bob.mark_deleted(&key("m3"), sent[2].accepted_at));
    alice
        .send_retraction(&room, &sent[4].message_id, false)
        .await
        .unwrap();
    until_store(&bob, &changes, |s| {
        s.state()
            .messages()
            .values()
            .any(|m| m.deleted.is_some_and(|d| d.for_all))
    })
    .await;
    let all = page(Point::Edge, Direction::After, 100);
    assert_eq!(bodies(&all), ["m1", "m4", "", "m6"]);
    assert!(all.messages[2].deleted.is_some());
    assert!(
        bob.history(&room_key, &Point::Message(key("m3")), Direction::After, 1)
            .is_err()
    );
    assert!(
        bob.history("nosuchroom", &Point::Edge, Direction::After, 1)
            .is_err()
    );

    // Due under the room's expiry, though not yet deleted: left out.
    // The clock is the event: the expiry is one second, and nothing
    // publishes when a message merely becomes due. One sleep past it.
    bob.set_message_expiry(&room_key, Some(1));
    tokio::time::sleep(Duration::from_millis(1_100)).await; // clock is the event: a 1 s expiry
    assert!(
        page(Point::Edge, Direction::Before, 100)
            .messages
            .is_empty()
    );
}

/// purple-mimi §8.11 (bead mimid-s4oy.9): an invite the policy keeps
/// pending is declined: it leaves the records with `InviteGone`, the
/// agent drops it, and the next sync does not bring it back.
#[tokio::test]
async fn a_pending_invite_is_declined() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let changes = server.changes.clone();
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Never);
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(2)
        .await
        .unwrap();
    let room = alice.host_room(&HostOptions::named("no")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    until_store(&bob, &changes, |s| !s.state().invites.is_empty()).await;
    let number = bob.state().invites[0].number;
    let seq = bob.last_seq();

    bob.decline_invite(number).await.unwrap();
    assert!(bob.state().invites.is_empty());
    assert!(bob.agent().lock().await.invites().is_empty());
    bob.sync().await.unwrap();
    assert!(bob.state().invites.is_empty(), "not back at the next sync");
    assert!(bob.state().room_of_uri(&room).is_none(), "not joined");
    let changes = bob.changes_since(seq).unwrap();
    assert!(
        changes
            .iter()
            .any(|(_, c)| *c == mimid_agent_store::Change::InviteGone(number)),
        "{changes:?}"
    );
    assert!(bob.decline_invite(number).await.is_err());
}

/// The runner (purple-mimi §5.1): its sync loop joins what the policy
/// allows and tops the KeyPackages up, and every loop ends on the stop
/// signal.
#[tokio::test]
async fn the_runner_syncs_tops_up_and_stops() {
    use mimid_agent_store::runner::{Runner, RunnerHooks, RunnerOptions, SyncRound};

    /// Waits for a round of the runner after which `ready` holds.
    ///
    /// The KeyPackage top-up writes through the agent rather than the
    /// store, so no record changes and the store's change feed says
    /// nothing about it; the end of the round, which comes after the
    /// top-up (`Store::sync_rounds`), is the event. The last round is
    /// marked seen before each look, so one that ends between the look
    /// and the wait is not missed, and no lock is held across the wait:
    /// the sync loop needs the agent and the state itself.
    async fn after_round(
        rounds: &mut tokio::sync::watch::Receiver<SyncRound>,
        what: &str,
        mut ready: impl AsyncFnMut() -> bool,
    ) {
        loop {
            rounds.borrow_and_update();
            if ready().await {
                return;
            }
            eprintln!("waiting for a round of the runner after which {what}");
            rounds.changed().await.expect("the store keeps its sender");
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    alice.publish_key_packages(1).await.unwrap();
    let bob = Arc::new(Store::new(
        agent(&server, BOB, dir.path()).await,
        InvitePolicy::Any,
    ));
    bob.open_database().await.unwrap();
    let mut rounds = bob.sync_rounds();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &bob,
        RunnerOptions::new(Duration::from_millis(50), 3),
        &stopped,
        RunnerHooks::new(),
    );
    let topped_up = async || bob.agent().lock().await.key_packages_outstanding() == 3;
    after_round(&mut rounds, "the KeyPackages are topped up", topped_up).await;
    let room = alice.host_room(&HostOptions::named("run")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    after_round(&mut rounds, "bob is in the room", async || {
        bob.state().room_of_uri(&room).is_some()
    })
    .await;
    // The handed-out KeyPackage is replaced after the sync.
    after_round(&mut rounds, "the KeyPackages are topped up", topped_up).await;
    stop.send_replace(true);
    // The loops ending is the event, so awaiting the join is the
    // assertion: a loop that ignores the stop signal hangs here.
    runner.join().await;
}

/// Bead mimid-67e0.3: the runner publishes each round of its sync loop
/// when it has finished (`Store::sync_rounds`), the number one higher
/// per round, the count of rounds that progressed one higher for a round
/// that read something or failed, with whether its sync succeeded and
/// when one last did, and a waiter already waiting is woken by it; a
/// sync made by hand publishes nothing. With an hour's interval and no live stream the
/// loop turns only at its start and when the test wakes it, so each
/// wake is one round, which the `AfterSync` hook counts.
#[tokio::test]
async fn each_round_of_the_runner_is_published_once() {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use mimid_agent_store::runner::{AfterSync, Runner, RunnerHooks, RunnerOptions, SyncRound};
    use mimid_agent_store::{Change, Frontend, SyncError, SyncReport};

    /// Counts the passes of the sync loop.
    struct Count(Arc<AtomicU64>);

    impl AfterSync for Count {
        fn after_sync<'a>(
            &'a mut self,
            _store: &'a Store,
            _outcome: Result<&'a SyncReport, &'a SyncError>,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {})
        }
    }

    /// A front end that refuses the save once `fail` is set, so the sync
    /// fails with `SyncError::Save` without touching the network.
    struct Fussy(Arc<AtomicBool>);

    impl Frontend for Fussy {
        fn before_save<'a>(
            &'a self,
            _store: &'a Store,
            _changes: &'a [Change],
        ) -> Pin<Box<dyn Future<Output = Result<(), mimid_agent_store::FrontendError>> + Send + 'a>>
        {
            let fail = self.0.load(Ordering::SeqCst);
            Box::pin(async move {
                if fail {
                    Err("the front end refuses".into())
                } else {
                    Ok(())
                }
            })
        }
    }

    /// Wakes the runner over `store` and waits for the round that
    /// follows, which is the next: nothing else wakes it. The round
    /// before it, and it.
    async fn next_round(
        store: &Store,
        rounds: &mut tokio::sync::watch::Receiver<SyncRound>,
    ) -> (SyncRound, SyncRound) {
        let before = *rounds.borrow_and_update();
        store.sync_wanted().notify_one();
        rounds.changed().await.unwrap();
        let round = *rounds.borrow_and_update();
        assert_eq!(round.number, before.number + 1, "{round:?}");
        (before, round)
    }

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Arc::new(Store::new(
        agent(&server, BOB, dir.path()).await,
        InvitePolicy::Any,
    ));
    bob.open_database().await.unwrap();
    let fail = Arc::new(AtomicBool::new(false));
    bob.add_frontend(Arc::new(Fussy(Arc::clone(&fail))));
    let mut rounds = bob.sync_rounds();
    assert_eq!(*rounds.borrow(), SyncRound::default(), "no runner yet");
    let passes = Arc::new(AtomicU64::new(0));
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &bob,
        RunnerOptions::new(Duration::from_secs(3600), 1),
        &stopped,
        RunnerHooks::new().after(Box::new(Count(Arc::clone(&passes)))),
    );

    // The round the loop starts with.
    rounds.changed().await.unwrap();
    let first = *rounds.borrow_and_update();
    assert_eq!(first.number, 1, "{first:?}");
    assert!(first.succeeded, "{first:?}");
    let succeeded_at = first.last_success_ms.expect("a round succeeded");
    assert_eq!(passes.load(Ordering::SeqCst), 1);

    // A sync by hand is not a round of the runner's.
    bob.sync().await.unwrap();
    assert!(!rounds.has_changed().unwrap(), "{:?}", *rounds.borrow());

    // A waiter already waiting is woken by the next round, and only one
    // round ran.
    let waiter = tokio::spawn({
        let mut rounds = bob.sync_rounds();
        async move { *rounds.wait_for(|round| round.number > 1).await.unwrap() }
    });
    bob.sync_wanted().notify_one();
    let second = waiter.await.unwrap();
    assert_eq!(second.number, 2, "{second:?}");
    assert!(second.succeeded, "{second:?}");
    assert!(second.last_success_ms >= Some(succeeded_at), "{second:?}");
    assert_eq!(passes.load(Ordering::SeqCst), 2);
    rounds.changed().await.unwrap();
    assert_eq!(*rounds.borrow_and_update(), second);

    assert_eq!(second.progressed, first.progressed, "nothing came");

    // A round that reads something is one that progressed. The Welcome
    // reaches bob's agent after the invite is answered, so a round run
    // before it reads nothing; each change at the server, each `Deliver`
    // on bob's stream (no runner option takes it here) and each record
    // bob writes is a reason to run another.
    let mut server_changes = server.changes.watch(&bob);
    let room = alice
        .host_room(&HostOptions::named("rounds"))
        .await
        .unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let (before, joined) = server_changes
        .until("a round in which bob joins", async || {
            let (before, round) = next_round(&bob, &mut rounds).await;
            assert!(round.succeeded, "{round:?}");
            if bob.state().room_of_uri(&room).is_some() {
                common::Outcome::Ready((before, round))
            } else {
                common::Outcome::Waiting
            }
        })
        .await;
    assert_eq!(joined.progressed, before.progressed + 1, "the Welcome came");
    assert_eq!(passes.load(Ordering::SeqCst), joined.number);

    // A round whose sync fails is published as one, counts as one that
    // may have progressed, and keeps when the last that succeeded
    // finished.
    fail.store(true, Ordering::SeqCst);
    alice.send_text(&room, "hello").await.unwrap();
    let (before, failed) = server_changes
        .until("a round whose sync fails", async || {
            let (before, round) = next_round(&bob, &mut rounds).await;
            if round.succeeded {
                common::Outcome::Waiting
            } else {
                common::Outcome::Ready((before, round))
            }
        })
        .await;
    assert_eq!(failed.progressed, before.progressed + 1, "{failed:?}");
    assert_eq!(failed.last_success_ms, before.last_success_ms);
    assert_eq!(passes.load(Ordering::SeqCst), failed.number);

    stop.send_replace(true);
    runner.join().await;
}

/// `join_within` waits the grace period out and then aborts the loops
/// still running, naming them, so an embedder releasing an account holds
/// the last reference to the store (purple-mimi §6.3 items 8 to 10).
/// Bead mimid-2vxv.
#[tokio::test]
async fn a_loop_past_the_grace_period_is_aborted_and_named() {
    use std::future::Future;
    use std::pin::Pin;

    use mimid_agent_store::runner::{BeforeSync, Runner, RunnerHooks, RunnerOptions};

    /// A hook that never returns, so the sync loop cannot reach the stop
    /// signal: what §6.3 item 9 has to drop. It says when it has been
    /// entered, so the test stops the runner while the loop is in it
    /// rather than before the loop has run at all.
    struct Stuck(Arc<tokio::sync::Notify>);

    impl BeforeSync for Stuck {
        fn before_sync<'a>(
            &'a mut self,
            _store: &'a Store,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            let entered = Arc::clone(&self.0);
            Box::pin(async move {
                entered.notify_one();
                std::future::pending().await
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let store = Arc::new(Store::new(
        agent(&server, ALICE, dir.path()).await,
        InvitePolicy::Any,
    ));
    store.open_database().await.unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &store,
        RunnerOptions::new(Duration::from_millis(50), 1),
        &stopped,
        RunnerHooks::new().before(Box::new(Stuck(Arc::clone(&entered)))),
    );
    // The hook's own notification, so this returns the moment the loop
    // is inside it.
    entered.notified().await;
    stop.send_replace(true);
    // `join_within` is what is under test: it waits its grace period
    // out and then aborts, so it returns on its own and needs no outer
    // deadline. The grace is a hang bound, not the short scheduling
    // window the expiry loop used to have to fit into. Time is paused, so
    // the bound is virtual: Tokio runs the expiry loop before advancing
    // to the deadline, and the test does not wait 60 s on the wall clock.
    tokio::time::pause();
    let outcome = runner.join_within(HANG_BOUND).await;
    tokio::time::resume();
    assert_eq!(
        outcome.aborted,
        vec!["sync loop"],
        "the stuck loop is aborted and named; the expiry loop ended on its own"
    );
    assert!(!outcome.clean());
    // §6.3 item 10: with every loop gone, this is the last reference, so
    // the store and its state lock can be dropped.
    assert_eq!(Arc::strong_count(&store), 1, "every loop let the store go");

    // A runner whose loops all end on their own reports nothing aborted.
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &store,
        RunnerOptions::new(Duration::from_millis(50), 1),
        &stopped,
        RunnerHooks::new(),
    );
    stop.send_replace(true);
    let outcome = runner.join_within(HANG_BOUND).await;
    assert!(outcome.clean(), "{outcome:?}");
}

/// The sync loop hands each pass's outcome to the `AfterSync` hook, a
/// failed one included: the runner only logs a failure, so an embedder
/// that must report it (purple-mimi §7.4: `MIMI_ERR_NETWORK`) learns of
/// it here. Bead mimid-2vxv.
#[tokio::test]
async fn the_runner_reports_each_sync_outcome_to_the_hook() {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use mimid_agent_core::with_causes;
    use mimid_agent_store::runner::{AfterSync, Runner, RunnerHooks, RunnerOptions};
    use mimid_agent_store::{Change, Frontend, SyncError, SyncReport};

    /// Each outcome the hook saw: the messages stored, or the failure.
    type Seen = Arc<Mutex<Vec<Result<usize, String>>>>;

    struct Watcher(Seen, Arc<tokio::sync::Notify>);

    impl AfterSync for Watcher {
        fn after_sync<'a>(
            &'a mut self,
            _store: &'a Store,
            outcome: Result<&'a SyncReport, &'a SyncError>,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            let entry = outcome
                .map(|r| r.messages)
                .map_err(|error| with_causes(error));
            let seen = Arc::clone(&self.0);
            let pushed = Arc::clone(&self.1);
            Box::pin(async move {
                seen.lock().unwrap().push(entry);
                // The test waits on this rather than looking again every
                // so often: a turn of the loop is the event.
                pushed.notify_waiters();
            })
        }
    }

    /// A front end that refuses the save once `fail` is set, so the sync
    /// fails with `SyncError::Save` without touching the network.
    struct Fussy(Arc<AtomicBool>);

    impl Frontend for Fussy {
        fn before_save<'a>(
            &'a self,
            _store: &'a Store,
            _changes: &'a [Change],
        ) -> Pin<Box<dyn Future<Output = Result<(), mimid_agent_store::FrontendError>> + Send + 'a>>
        {
            let fail = self.0.load(Ordering::Relaxed);
            Box::pin(async move {
                if fail {
                    Err("the front end refuses".into())
                } else {
                    Ok(())
                }
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Arc::new(Store::new(
        agent(&server, BOB, dir.path()).await,
        InvitePolicy::Any,
    ));
    bob.open_database().await.unwrap();
    let fail = Arc::new(AtomicBool::new(false));
    bob.add_frontend(Arc::new(Fussy(Arc::clone(&fail))));
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let pushed = Arc::new(tokio::sync::Notify::new());
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let runner = Runner::start(
        &bob,
        RunnerOptions::new(Duration::from_millis(50), 1),
        &stopped,
        RunnerHooks::new().after(Box::new(Watcher(Arc::clone(&seen), Arc::clone(&pushed)))),
    );

    // Never hold the lock across a format argument: `assert!` keeps the
    // condition's guard alive while it builds the failure message, which
    // would deadlock on this same mutex.
    let snapshot = {
        let seen = Arc::clone(&seen);
        move || seen.lock().unwrap().clone()
    };
    // Woken by the hook, which notifies after each turn it records, so
    // this returns as soon as the turn the test is waiting for has run.
    // Registering the waiter before looking, because a turn between the
    // look and the wait would otherwise be missed.
    let wait_for = async |wanted: fn(&Result<usize, String>) -> bool| {
        loop {
            let next = pushed.notified();
            if snapshot().iter().any(wanted) {
                return true;
            }
            next.await;
        }
    };

    // A pass that succeeds is reported as one.
    assert!(
        wait_for(Result::is_ok).await,
        "a successful pass is reported: {:?}",
        snapshot()
    );

    // With the front end refusing, a pass that has something to save
    // fails, and that is reported too.
    fail.store(true, Ordering::Relaxed);
    let room = alice
        .host_room(&HostOptions::named("outcome"))
        .await
        .unwrap();
    alice.invite(&room, BOB).await.unwrap();
    alice.send_text(&room, "hello").await.unwrap();
    assert!(
        wait_for(Result::is_err).await,
        "a failed pass is reported: {:?}",
        snapshot()
    );
    let outcomes = snapshot();
    let failure = outcomes
        .iter()
        .find_map(|outcome| outcome.as_ref().err())
        .expect("a failure was just seen");
    assert!(
        failure.contains("the front end refuses"),
        "the hook is given why: {failure}"
    );

    stop.send_replace(true);
    // The loops ending is the event: a loop that ignores the stop
    // signal hangs here and says which test it was.
    runner.join().await;
}

/// purple-mimi §6.2 and §6.3 item 10: the store holds the state lock as
/// long as it has the database open, after `close` too, and releases it
/// when dropped.
#[tokio::test]
async fn the_store_holds_the_state_lock_until_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Store::new(agent(&server, ALICE, dir.path()).await, InvitePolicy::Never);
    alice.open_database().await.unwrap();
    assert!(alice.state_lock().intact());
    let reopen = || {
        Agent::open(AgentConfig {
            server_url: server.base.clone(),
            token: server.tokens[ALICE].clone(),
            user_uri: ALICE.to_owned(),
            state_dir: dir.path().join("alice"),
            full_tree_hubs: Vec::new(),
            did_webvh: Default::default(),
            world_access: Default::default(),
            server_roots: Vec::new(),
        })
    };
    assert!(matches!(
        reopen().await,
        Err(mimid_agent_core::AgentError::Locked { .. })
    ));
    alice.close().await.unwrap();
    assert!(matches!(
        reopen().await,
        Err(mimid_agent_core::AgentError::Locked { .. })
    ));
    drop(alice);
    reopen().await.unwrap();
}

/// Bead mimid-2vcw, option B (docs/design/agent-frontends.md §7.29): a
/// one-to-one room hidden here goes with its messages but is not left;
/// no sync brings it back, its next new message does, at once, as a new
/// record with only that message; `open_direct` brings it back too. An
/// ordinary room cannot be hidden.
#[tokio::test]
async fn a_hidden_direct_room_comes_back_with_its_next_message() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, _, lobby, changes) = alice_and_bob(dir.path()).await;
    assert!(matches!(
        bob.hide_room(&lobby).await,
        Err(mimid_agent_store::ActionError::NotDirect)
    ));
    let (direct, _) = bob.open_direct(bob.new_key(), ALICE).await.unwrap();
    let mut invite = None;
    let mut watch = changes.watch_agent(&alice);
    while invite.is_none() {
        let progressed = !alice.poll().await.unwrap().is_empty();
        invite = alice.invites().first().map(|i| i.number);
        if invite.is_some() {
            break;
        }
        // A poll that read something may have more to read.
        if progressed {
            continue;
        }
        watch.next("bob's invite to reach alice").await;
    }
    alice.join(invite.expect("bob's invite")).await.unwrap();
    alice.send_text(&direct.uri, "before").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "before").is_some()).await;

    let seq = bob.last_seq();
    let hidden = bob.hide_room(&direct.key).await.unwrap();
    assert_eq!(hidden.removed.room.uri, direct.uri);
    assert!(!bob.state().rooms().contains_key(&direct.key));
    assert!(key_of(&bob, "before").is_none(), "its messages go");
    assert_eq!(bob.direct_room(ALICE), None);
    // Drain: sync until one makes no difference, so "no sync brings it
    // back" is about every sync there is rather than the first three.
    let mut feed = bob.subscribe();
    loop {
        while feed.try_recv().is_ok() {}
        bob.sync().await.unwrap();
        if feed.try_recv().is_err() {
            break;
        }
    }
    assert!(
        bob.state().room_of_uri(&direct.uri).is_none(),
        "no sync brings it back"
    );
    assert!(
        bob.agent()
            .lock()
            .await
            .rooms()
            .iter()
            .any(|r| r.uri == direct.uri && r.status == mimid_agent_core::RoomStatus::Active),
        "not left: the devices stay"
    );
    assert!(
        bob.changes_since(seq).unwrap().iter().any(
            |(_, c)| matches!(c, mimid_agent_store::Change::RoomForgotten { key, .. } if *key == direct.key)
        )
    );

    alice.send_text(&direct.uri, "after").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "after").is_some()).await;
    let back = bob.state().room_of_uri(&direct.uri).cloned().unwrap();
    assert_ne!(back, direct.key, "a new record");
    assert!(bob.state().rooms()[&back].direct);
    assert_eq!(bob.direct_room(ALICE), Some(back.clone()));
    let bodies: Vec<String> = bob
        .state()
        .messages()
        .values()
        .filter(|m| m.room == back)
        .map(|m| m.body.clone())
        .collect();
    assert_eq!(bodies, ["after"], "only the new message");

    // Hidden again, then opened by the user: the same room, not a new one.
    bob.hide_room(&back).await.unwrap();
    let (again, new) = bob.open_direct(bob.new_key(), ALICE).await.unwrap();
    assert!(!new);
    assert_eq!(again.uri, direct.uri);
    assert!(again.direct);
    assert_eq!(bob.direct_room(ALICE), Some(again.key.clone()));
    bob.sync().await.unwrap();
    assert_eq!(bob.state().room_of_uri(&direct.uri), Some(&again.key));
}

/// Oracle: room-policy-04 §5 ("Ordinary users cannot leave or be
/// removed" from a fixed-membership room); decision mimid-1wgh.136.
/// `Store::leave` of a one-to-one room is refused as such before the
/// agent is asked: the room stays active in the agent and in the
/// records, and no `RoomLeft` is published. The one exception the hub
/// makes (`is_being_created_by`, decision mimid-1wgh.89) holds here too:
/// a fixed-membership room whose only participant is the user, its
/// others never added, can be left.
#[tokio::test]
async fn a_one_to_one_room_cannot_be_left() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, _, _, changes) = alice_and_bob(dir.path()).await;
    let (direct, _) = bob.open_direct(bob.new_key(), ALICE).await.unwrap();
    let mut invite = None;
    let mut watch = changes.watch_agent(&alice);
    while invite.is_none() {
        let progressed = !alice.poll().await.unwrap().is_empty();
        invite = alice.invites().first().map(|i| i.number);
        if invite.is_some() {
            break;
        }
        // A poll that read something may have more to read.
        if progressed {
            continue;
        }
        watch.next("bob's invite to reach alice").await;
    }
    alice.join(invite.expect("bob's invite")).await.unwrap();
    bob.sync().await.unwrap();

    let seq = bob.last_seq();
    let refused = bob.leave(&direct.key).await;
    assert!(
        matches!(
            refused,
            Err(mimid_agent_store::ActionError::FixedMembership)
        ),
        "{refused:?}"
    );
    bob.sync().await.unwrap();
    assert_eq!(
        bob.state().rooms()[&direct.key].status,
        mimid_agent_store::record::RoomStatus::Active
    );
    assert!(
        bob.agent()
            .lock()
            .await
            .rooms()
            .iter()
            .any(|r| r.uri == direct.uri && r.status == mimid_agent_core::RoomStatus::Active),
        "the devices stay"
    );
    assert!(
        !bob.changes_since(seq)
            .unwrap()
            .iter()
            .any(|(_, c)| matches!(c, mimid_agent_store::Change::RoomLeft(_))),
        "no RoomLeft"
    );
    assert_eq!(
        alice.participants(&direct.uri).unwrap().len(),
        2,
        "bob is still a participant at alice's"
    );

    // The exception: a fixed-membership room with bob alone.
    let alone = bob
        .agent()
        .lock()
        .await
        .host_room(&HostOptions::direct())
        .await
        .unwrap();
    until_store(&bob, &changes, |s| s.state().room_of_uri(&alone).is_some()).await;
    let key = bob.state().room_of_uri(&alone).cloned().unwrap();
    bob.leave(&key).await.unwrap();
    assert_eq!(
        bob.state().rooms()[&key].status,
        mimid_agent_store::record::RoomStatus::Leaving
    );
}

/// Oracle: room-policy-04 §5, "a user can remove all its clients from
/// the associated MLS group", and §8.1.2 `canRemoveOwnClient`, "without
/// changing the Participant list" (bead mimid-1wgh.138.2), in an ordinary
/// room and in a one-to-one room, which §5 lets no one leave: the hub
/// accepts both, alice's agent commits them, bob is still in the
/// participant list alice reads from her group, his record is left, and
/// the syncs after it do not bring the room back.
#[tokio::test]
async fn removing_all_ones_clients_keeps_one_a_participant() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, key, changes) = alice_and_bob(dir.path()).await;
    let (direct, _) = bob.open_direct(bob.new_key(), ALICE).await.unwrap();
    let mut watch = changes.watch_agent(&alice);
    loop {
        let progressed = !alice.poll().await.unwrap().is_empty();
        if let Some(number) = alice.invites().first().map(|i| i.number) {
            alice.join(number).await.unwrap();
            break;
        }
        if !progressed {
            watch.next("bob's invite to reach alice").await;
        }
    }
    bob.sync().await.unwrap();

    for (uri, key) in [(room, key), (direct.uri, direct.key)] {
        let seq = bob.last_seq();
        assert_eq!(
            bob.remove_own_clients(&key).await.unwrap(),
            mimid_agent_store::action::Outcome::Accepted
        );
        assert_eq!(
            bob.state().rooms()[&key].status,
            mimid_agent_store::record::RoomStatus::Leaving
        );
        bob.save().await.unwrap();
        assert!(
            bob.changes_since(seq)
                .unwrap()
                .iter()
                .any(|(_, c)| matches!(c, mimid_agent_store::Change::RoomLeft(k) if *k == key)),
            "RoomLeft"
        );
        // alice's agent, the one client of another user, commits it.
        let mut watch = changes.watch_agent(&alice);
        loop {
            let events = alice.poll().await.unwrap();
            if events.iter().any(|e| {
                matches!(e, Event::MembersChanged { room: r, committer: Some(c), .. }
                    if *r == uri && c == ALICE)
            }) {
                break;
            }
            if events.is_empty() {
                watch.next("alice to commit bob's removal").await;
            }
        }
        until_store(&bob, &changes, |s| {
            s.state().rooms()[&key].status == mimid_agent_store::record::RoomStatus::Left
        })
        .await;
        let mut participants = alice.participants(&uri).unwrap();
        participants.sort();
        assert_eq!(participants, [ALICE, BOB]);
        assert!(
            alice.clients(&uri).unwrap().iter().all(|c| c.user == ALICE),
            "no client of bob's"
        );
        // The next sync does not bring it back.
        bob.sync().await.unwrap();
        assert_eq!(
            bob.state().rooms()[&key].status,
            mimid_agent_store::record::RoomStatus::Left
        );
        assert!(
            !bob.agent()
                .lock()
                .await
                .rooms()
                .iter()
                .any(|r| r.uri == uri && r.status == mimid_agent_core::RoomStatus::Active),
            "no device of bob's is in it"
        );
    }
}

/// How many of `user`'s clients `store` counted in a shared group, as the
/// person record has it.
fn clients_of(store: &Store, user: &str) -> Option<u32> {
    let state = store.state();
    let key = state.person_of_user(user)?;
    state.people().get(key)?.clients
}

/// Oracle: `Agent::clients` of the room, which is the MLS group's leaves,
/// against the `clients` the store wrote on each person record
/// (`sync::refresh_clients`; docs/design/agent-frontends.md §7.39,
/// decision mimid-1wgh.146). A leaf added or removed moves the room's
/// epoch, which is the gate the pass runs under, and a user who shares no
/// room counts zero rather than keeping what the record had.
#[tokio::test]
async fn a_person_record_counts_the_clients_in_a_shared_group() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(4)
        .await
        .unwrap();
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let changes = server.changes.clone();

    // The first sync of this process counts every leaf, so alice's one
    // device is Some(1) and not left as None.
    until_store(&bob, &changes, |s| clients_of(s, ALICE) == Some(1)).await;

    // A person who shares no room is Some(0), not None: a contact with
    // nothing in any group is unreachable, which is the whole fact.
    // Written here as an upgraded record would arrive, with no `clients`
    // field at all.
    let carol_key = bob.new_key();
    bob.state()
        .insert_person(mimid_agent_store::record::Person {
            key: carol_key.clone(),
            user: CAROL.to_owned(),
            display_name: None,
            did: None,
            did_keys: Vec::new(),
            did_changed_at: None,
            clients: None,
            first_seen: 0,
            blocked: false,
            verified_scid: None,
            verified_at: None,
            ext: BTreeMap::new(),
        });
    assert_eq!(clients_of(&bob, CAROL), None, "no sync has counted yet");

    // A second device of alice's joins by external Commit, which moves
    // the epoch: alice is two, carol is repaired to zero.
    let seq = bob.last_seq();
    // Records that alice accepted the room, which is what the new device
    // finds (decision mimid-1wgh.63), as tests/send_crash.rs does.
    alice.join_own_rooms().await.unwrap();
    let mut second = device(&server, ALICE, dir.path(), "alice-2").await;
    let mut watch = changes.watch_server();
    loop {
        second.join_own_rooms().await.unwrap();
        if second
            .rooms()
            .iter()
            .any(|r| r.uri == room && r.status == mimid_agent_core::RoomStatus::Active)
        {
            break;
        }
        if !second.poll().await.unwrap().is_empty() {
            continue;
        }
        watch.next("the second device to join").await;
    }
    until_store(&bob, &changes, |s| clients_of(s, ALICE) == Some(2)).await;
    assert_eq!(clients_of(&bob, CAROL), Some(0));
    // The oracle for the counts: the leaves of the group as bob's own
    // agent has them, which is where the pass reads them.
    assert_eq!(
        bob.agent().lock().await.clients(&room).unwrap().len(),
        3,
        "two of alice's and one of bob's"
    );

    // The count is published as a change, so a front end that shows
    // reachability is told to read the record again.
    let alice_key = bob.state().person_of_user(ALICE).cloned().unwrap();
    assert!(
        bob.changes_since(seq)
            .unwrap()
            .iter()
            .any(|(_, c)| *c == mimid_agent_store::Change::PersonChanged(alice_key.clone())),
        "a PersonChanged for the moved count"
    );
}

/// One device in two shared rooms is one client, not two (bead
/// mimid-1wgh.151): `Person::clients` counts each device once, however
/// many shared groups it is a leaf of. The one-room test above cannot
/// tell that from a count of leaves across rooms.
///
/// Oracle: `Agent::clients` of each room, which is that group's leaves:
/// alice has one leaf in each, and she has one device.
#[tokio::test]
async fn a_person_record_counts_a_device_once_across_shared_rooms() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(4)
        .await
        .unwrap();
    let one = alice.host_room(&HostOptions::named("one")).await.unwrap();
    alice.invite(&one, BOB).await.unwrap();
    let two = alice.host_room(&HostOptions::named("two")).await.unwrap();
    alice.invite(&two, BOB).await.unwrap();
    let changes = server.changes.clone();

    // Both rooms joined; the sync after that counts both groups.
    until_store(&bob, &changes, |s| {
        let state = s.state();
        state.room_of_uri(&one).is_some() && state.room_of_uri(&two).is_some()
    })
    .await;
    bob.sync().await.unwrap();

    {
        let agent = bob.agent().lock().await;
        for room in [&one, &two] {
            let leaves = agent
                .clients(room)
                .unwrap()
                .into_iter()
                .filter(|c| c.user == ALICE)
                .count();
            assert_eq!(leaves, 1, "alice's one leaf in {room}");
        }
    }
    assert_eq!(
        clients_of(&bob, ALICE),
        Some(1),
        "one device of alice's, a leaf of two shared groups"
    );
}

/// A message from a blocked person is fetched, counted and not recorded
/// (bead mimid-1wgh.155).
///
/// Oracle: draft-atwood-jmap-chat-00 §ChatContact, `blocked` -- "messages
/// from this ChatContact are silently dropped by this mailbox". MIMI has
/// nothing to carry a block (the word is in none of protocol-07,
/// content-10, room-policy-04 or arch-03), so the drop is here, on
/// receive, and the sender is told nothing.
///
/// The absence is bounded by `SyncReport::blocked` and not by a timer:
/// the sync that dropped the message says so, which is positive evidence
/// the receive path ran rather than an inference from nothing arriving.
#[tokio::test]
async fn a_blocked_persons_message_is_dropped_on_receive() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, key, changes) = alice_and_bob(dir.path()).await;

    // One message through first, so bob's store holds a person record
    // for alice to block.
    alice.send_text(&room, "before the block").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "before the block").is_some()).await;
    let person = bob
        .state()
        .person_of_user(ALICE)
        .cloned()
        .expect("a person record for alice");
    assert!(bob.block_person(&person, true), "alice is blocked");

    // She sends while blocked. The sync fetches it and records nothing.
    alice.send_text(&room, "while blocked").await.unwrap();
    let mut watch = changes.watch(&bob);
    let dropped = watch
        .until("the sync that drops the blocked message", async || {
            let report = bob.sync().await.unwrap();
            if report.blocked > 0 {
                return common::Outcome::Ready(report);
            }
            // The sync that fetched it either dropped it or wrote it,
            // and the write is in the store by the time `sync` returns,
            // so the opposite outcome is already decided here. Saying
            // so is what makes this a failure: `blocked` is a counter
            // only the drop moves, and with the drop disabled the wait
            // for it held a core for 4h16m (bead mimid-67e0).
            if key_of(&bob, "while blocked").is_some() {
                return common::Outcome::Refuted(
                    "the blocked message was recorded instead of dropped".to_owned(),
                );
            }
            common::Outcome::Waiting
        })
        .await;
    assert_eq!(dropped.blocked, 1, "one message dropped: {dropped:?}");
    assert_eq!(dropped.messages, 0, "and none stored: {dropped:?}");
    assert!(
        key_of(&bob, "while blocked").is_none(),
        "no record for the blocked message"
    );
    // The room is untouched: blocking is not leaving, and the earlier
    // message stays. Unblocking brings nothing back, the message never
    // having been written.
    assert!(
        bob.state().room_of_uri(&room).is_some(),
        "still in the room"
    );
    assert!(
        key_of(&bob, "before the block").is_some(),
        "the first stays"
    );
    assert!(bob.block_person(&person, false), "alice is unblocked");
    bob.sync().await.unwrap();
    assert!(
        key_of(&bob, "while blocked").is_none(),
        "unblocking does not bring back what was dropped"
    );
    assert_eq!(bob.state().room_of_uri(&room), Some(&key));

    // And an unblocked sender is recorded again.
    alice.send_text(&room, "after the unblock").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "after the unblock").is_some()).await;
}

/// Decision mimid-1wgh.251: a block survives forgetting the person. The
/// forgotten person's next message is dropped as a blocked one, no
/// person record comes back for it, a record made for them again is
/// blocked, and only an explicit unblock lets their messages through.
///
/// Oracle: the decision's rule (forget removes the contact and its name;
/// the block stays until an explicit unblock). The drop is bounded by
/// `SyncReport::blocked`, as in
/// `a_blocked_persons_message_is_dropped_on_receive`.
#[tokio::test]
async fn a_block_survives_forgetting_the_person() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, _, changes) = alice_and_bob(dir.path()).await;
    alice.send_text(&room, "before the block").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "before the block").is_some()).await;
    let person = bob
        .state()
        .person_of_user(ALICE)
        .cloned()
        .expect("a person record for alice");
    assert!(bob.block_person(&person, true), "alice is blocked");
    let forgotten = bob.forget_person(&person).expect("forgotten");
    assert_eq!(forgotten.user, ALICE);
    assert!(
        bob.state().person_of_user(ALICE).is_none(),
        "the contact is gone"
    );

    alice.send_text(&room, "after the forget").await.unwrap();
    let mut watch = changes.watch(&bob);
    let dropped = watch
        .until(
            "the sync that drops the forgotten person's message",
            async || {
                let report = bob.sync().await.unwrap();
                if report.blocked > 0 {
                    return common::Outcome::Ready(report);
                }
                if key_of(&bob, "after the forget").is_some() {
                    return common::Outcome::Refuted(
                        "the forgotten person's message was recorded: the forget lifted the block"
                            .to_owned(),
                    );
                }
                common::Outcome::Waiting
            },
        )
        .await;
    assert_eq!(dropped.blocked, 1, "{dropped:?}");
    assert!(
        bob.state().person_of_user(ALICE).is_none(),
        "the dropped message brings no contact back"
    );

    // Made again, the record is blocked; an explicit unblock lifts it.
    let again = bob.new_key();
    assert!(
        bob.add_person(again.clone(), ALICE, None).blocked,
        "a record made again carries the block"
    );
    assert!(bob.block_person(&again, false), "alice is unblocked");
    assert!(!bob.state().is_blocked(ALICE));
    alice.send_text(&room, "after the unblock").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "after the unblock").is_some()).await;
}

/// Bead mimid-1wgh.177.1.40.2: the store's provider handle answers while
/// the store's agent lock is held, as by a sync or a send.
#[tokio::test]
async fn the_provider_handle_answers_while_the_agent_is_locked() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE]).await;
    let alice = Store::new(agent(&server, ALICE, dir.path()).await, InvitePolicy::Any);
    let held = alice.agent().lock().await;
    tokio::time::timeout(HANG_BOUND, alice.provider().chats())
        .await
        .expect("ListChats did not answer")
        .unwrap();
    tokio::time::timeout(HANG_BOUND, alice.provider().key_package_ids())
        .await
        .expect("ListKeyPackages did not answer")
        .unwrap();
    drop(held);
}

/// alice's `text` in `room` as one `text/plain` part, replacing
/// `replaces` when given, built by hand: the plain agent's own senders
/// stop at `MAX_TEXT_LEN`, and a peer's need not.
async fn send_raw(
    alice: &mut Agent,
    room: &str,
    text: &str,
    salt: u8,
    replaces: Option<MessageId>,
) -> MessageId {
    let content = mimi_content::MimiContent {
        salt: [salt; 16],
        replaces,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: mimi_content::Extensions {
            sender_uri: Some(ALICE.to_owned()),
            room_uri: Some(room.to_owned()),
            other: BTreeMap::new(),
        },
        nested_part: mimi_content::NestedPart {
            disposition: mimi_content::Disposition::RENDER,
            language: String::new(),
            part: mimi_content::Part::Single {
                content_type: "text/plain;charset=utf-8".to_owned(),
                content: text.as_bytes().to_vec(),
            },
        },
    };
    alice.send_content(room, &content).await.unwrap().message_id
}

/// Oracle: decision mimid-1wgh.381 (a received text past
/// `MAX_RECEIVED_TEXT_LEN` octets is never cut: its record keeps sender,
/// time and size and no text, and the room gets one notice; an edit the
/// same). Regression test for bead mimid-hehk.253: a received text was
/// kept whole whatever its length, up to the hub's 4 MiB body.
#[tokio::test]
async fn a_received_text_past_the_limit_is_a_stub_and_one_notice() {
    const LIMIT: usize = MAX_RECEIVED_TEXT_LEN;
    assert_eq!(LIMIT, 256 * 1024, "the decision's number");
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, room_key, changes) = alice_and_bob(dir.path()).await;
    // At the limit, ending in a two-octet character: kept whole.
    let at = format!("{}\u{e9}", "a".repeat(LIMIT - 2));
    assert_eq!(at.len(), LIMIT);
    send_raw(&mut alice, &room, &at, 1, None).await;
    // One octet past, the same character straddling the limit: a cut on
    // a character boundary would keep LIMIT - 1 octets and read whole.
    let past = format!("{}\u{e9}", "a".repeat(LIMIT - 1));
    assert_eq!(past.len(), LIMIT + 1);
    send_raw(&mut alice, &room, &past, 2, None).await;
    // Hostile: bidi and zero-width characters, a four-octet character
    // straddling the limit by three octets.
    let short = send_raw(&mut alice, &room, "short", 3, None).await;
    let hostile = format!("\u{202e}\u{200b}{}\u{1f600}", "b".repeat(LIMIT - 6 - 1));
    assert_eq!(hostile.len(), LIMIT + 3);
    send_raw(&mut alice, &room, &hostile, 4, Some(short)).await;
    alice.send_text(&room, "after").await.unwrap();
    until_store(&bob, &changes, |s| key_of(s, "after").is_some()).await;
    // A sync again stores nothing more.
    bob.sync().await.unwrap();

    let state = bob.state();
    let in_room = |m: &&mimid_agent_store::record::Message| m.room == room_key;
    let from_alice: Vec<_> = state
        .messages()
        .values()
        .filter(in_room)
        .filter(|m| m.sender == Sender::User(ALICE.to_owned()))
        .collect();
    assert_eq!(from_alice.len(), 4, "each stub is a record of its own");
    let whole = from_alice
        .iter()
        .find(|m| m.body == at)
        .expect("at the limit, whole");
    assert_eq!(whole.withheld, None);
    let stub = from_alice
        .iter()
        .find(|m| m.withheld == Some(LIMIT as u64 + 1))
        .expect("the stub keeps the size");
    assert_eq!(stub.body, "", "never cut");
    assert!(stub.mimi_id.is_some(), "and its ids");
    let edited = from_alice
        .iter()
        .find(|m| m.withheld == Some(LIMIT as u64 + 3))
        .expect("an edit past the limit leaves a stub");
    assert_eq!(edited.body, "", "never cut");
    assert_eq!(edited.edit_history.len(), 1);
    assert_eq!(edited.edit_history[0].body, "short");

    let notices: Vec<_> = state
        .messages()
        .values()
        .filter(in_room)
        .filter(|m| m.sender == Sender::Agent)
        .collect();
    assert_eq!(
        notices.len(),
        2,
        "one each, after a sync again: {notices:#?}"
    );
    for (message, octets, said) in [
        (stub, LIMIT as u64 + 1, "sent a message of 257 KiB"),
        (
            edited,
            LIMIT as u64 + 3,
            "sent an edit of a message of 257 KiB",
        ),
    ] {
        let notice = notices
            .iter()
            .find(|n| {
                n.notice
                    == Some(NoticeKind::TextTooLong {
                        message: message.key.clone(),
                        octets,
                    })
            })
            .expect("the notice names the stub and the size");
        assert!(notice.body.contains(said), "{}", notice.body);
    }
}

/// Oracle: protocol-07 §7.5 (a removed user is off the participant
/// list; an invite adds it back) and the room as alice's agent has it.
/// bob, offline, is removed from a room, carol is added, the subject is
/// set, and bob is invited back: his one sync reads the removal and the
/// new Welcome together. His record ends active with the room as it is
/// now (carol in, the new subject), a person record for carol, and a
/// `RoomChanged` in the feed (bead mimid-hehk.22: the removal's events,
/// applied after the join, left the participants of before it).
#[tokio::test]
async fn a_removal_and_new_invite_read_in_one_sync_leave_the_room_as_it_is_now() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = server(dir, &[ALICE, BOB, CAROL]).await;
    let mut alice = agent(&server, ALICE, dir).await;
    let mut carol = agent(&server, CAROL, dir).await;
    carol.publish_key_packages(2).await.unwrap();
    let bob = Store::new(agent(&server, BOB, dir).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(4)
        .await
        .unwrap();
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let changes = server.changes.clone();
    until_store(&bob, &changes, |s| s.state().room_of_uri(&room).is_some()).await;
    let key = bob.state().room_of_uri(&room).cloned().unwrap();

    // While bob's store does not sync.
    alice.remove(&room, BOB).await.unwrap();
    alice.invite(&room, CAROL).await.unwrap();
    alice.set_room_subject(&room, "after").await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    // Every one of them at bob's follower, so his one sync reads them all.
    common::drained(&server.hub, &server.store).await;

    let seq = bob.last_seq();
    let report = bob.sync().await.unwrap();
    assert!(report.joined.contains(&room), "{report:?}");
    let mut wanted = alice.participants(&room).unwrap();
    wanted.sort();
    assert_eq!(wanted, [ALICE, BOB, CAROL]);
    let state = bob.state();
    let record = &state.rooms()[&key];
    assert_eq!(record.status, mimid_agent_store::record::RoomStatus::Active);
    let mut participants: Vec<&str> = record
        .participants
        .iter()
        .map(|p| p.user.as_str())
        .collect();
    participants.sort();
    assert_eq!(participants, wanted, "{record:#?}");
    assert!(
        record.participants.iter().all(|p| p.role.is_some()),
        "{record:#?}"
    );
    assert_eq!(record.subject.as_deref(), Some("after"));
    assert!(
        state.person_of_user(CAROL).is_some(),
        "carol's person record"
    );
    drop(state);
    let feed = bob.changes_since(seq).unwrap();
    let changed = feed
        .iter()
        .rposition(|(_, c)| matches!(c, mimid_agent_store::Change::RoomChanged(k) if *k == key));
    let left = feed
        .iter()
        .rposition(|(_, c)| matches!(c, mimid_agent_store::Change::RoomLeft(k) if *k == key));
    assert!(changed.is_some() && changed > left, "{feed:?}");
}

/// A `mimi-content` text message whose envelope names `sender_uri` and
/// `room`, as `Agent::send_content` sends it.
fn enveloped(
    sender_uri: &str,
    room: &str,
    text: &str,
    salt: [u8; 16],
) -> mimi_content::MimiContent {
    mimi_content::MimiContent {
        salt,
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: mimi_content::Extensions {
            sender_uri: Some(sender_uri.to_owned()),
            room_uri: Some(room.to_owned()),
            other: BTreeMap::new(),
        },
        nested_part: mimi_content::NestedPart {
            disposition: mimi_content::Disposition::RENDER,
            language: String::new(),
            part: mimi_content::Part::Single {
                content_type: "text/plain;charset=utf-8".to_owned(),
                content: text.as_bytes().to_vec(),
            },
        },
    }
}

/// Oracle: AGENTS.md ("The envelope's sender must match the
/// authenticated MLS sender, checked before any write") and the
/// agent-core test `a_forged_sender_uri_is_one_problem_and_no_message`.
/// Carol sends a message whose `senderUri` names Alice; Bob's store
/// reports one problem and keeps no record of the forged message, then
/// stores Carol's following good message whole.
#[tokio::test]
async fn a_forged_sender_uri_leaves_no_message_record() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let mut alice = agent(&server, ALICE, dir.path()).await;
    let mut carol = agent(&server, CAROL, dir.path()).await;
    carol.publish_key_packages(2).await.unwrap();
    let bob = Store::new(agent(&server, BOB, dir.path()).await, InvitePolicy::Any);
    bob.open_database().await.unwrap();
    bob.agent()
        .lock()
        .await
        .publish_key_packages(2)
        .await
        .unwrap();
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let changes = server.changes.clone();
    until_store(&bob, &changes, |s| s.state().room_of_uri(&room).is_some()).await;

    alice.invite(&room, CAROL).await.unwrap();
    let mut watch = changes.watch_agent(&carol);
    let number = loop {
        let events = carol.poll().await.unwrap();
        if let Some(number) = events.iter().find_map(|event| match event {
            Event::InviteArrived { number } => Some(*number),
            _ => None,
        }) {
            break number;
        }
        if events.is_empty() {
            watch.next("carol's invite").await;
        }
    };
    carol.join(number).await.unwrap();

    let forged = enveloped(ALICE, &room, "forged", [0x42; 16]);
    carol.send_content(&room, &forged).await.unwrap();
    let good = carol.send_text(&room, "good").await.unwrap();

    let mut problems = Vec::new();
    let mut stored = 0;
    let mut watch = changes.watch(&bob);
    loop {
        let report = bob.sync().await.unwrap();
        problems.extend(report.problems);
        stored += report.messages;
        if key_of(&bob, "good").is_some() {
            break;
        }
        watch.again("the good message").await;
    }
    assert_eq!(stored, 1, "{stored} messages stored");
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("the senderUri does not match"),
        "{problems:?}"
    );
    let state = bob.state();
    assert_eq!(state.messages().len(), 1, "{:?}", state.messages().keys());
    let message = state.messages().values().next().unwrap();
    assert_eq!(message.body, "good");
    assert_eq!(message.sender, Sender::User(CAROL.to_owned()));
    assert_eq!(message.mimi_id, Some(Octets(good.message_id.0)));
}

/// A store for a runner test, its database open as the daemon opens it.
async fn runner_store(server: &Server, user: &'static str, dir: &Path) -> Arc<Store> {
    let store = Arc::new(Store::new(
        agent(server, user, dir).await,
        InvitePolicy::Any,
    ));
    store.open_database().await.unwrap();
    store
}

/// The first round a runner publishes, waited for on its event.
async fn first_runner_round(
    rounds: &mut tokio::sync::watch::Receiver<mimid_agent_store::runner::SyncRound>,
) -> mimid_agent_store::runner::SyncRound {
    loop {
        let round = *rounds.borrow_and_update();
        if round.number > 0 {
            return round;
        }
        eprintln!("waiting for the runner's first round");
        rounds.changed().await.expect("the store keeps its sender");
    }
}

/// Bead mimid-vc8m.15: with a bound of two, one user's initial sync
/// held forever in its hook leaves the other permit for the other
/// users, who both finish their first rounds. Nothing waits on a clock:
/// the hook's own notification says when the slow user holds a permit,
/// and the other runners' rounds say when they are done.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_slow_initial_sync_does_not_block_the_other_users() {
    use std::future::Future;
    use std::pin::Pin;

    use mimid_agent_store::runner::{BeforeSync, Runner, RunnerHooks, RunnerOptions, StartupGate};
    use tokio::sync::{Notify, watch};

    struct HoldFirst {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl BeforeSync for HoldFirst {
        fn before_sync<'a>(
            &'a mut self,
            _store: &'a Store,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            let entered = Arc::clone(&self.entered);
            let release = Arc::clone(&self.release);
            Box::pin(async move {
                entered.notify_one();
                release.notified().await;
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let alice = runner_store(&server, ALICE, dir.path()).await;
    let bob = runner_store(&server, BOB, dir.path()).await;
    let carol = runner_store(&server, CAROL, dir.path()).await;
    let gate = Arc::new(StartupGate::new(2));
    let (stop, stopped) = watch::channel(false);
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let options =
        || RunnerOptions::new(Duration::from_secs(3600), 1).with_startup(Some(Arc::clone(&gate)));

    let alice_rounds = alice.sync_rounds();
    let slow = Runner::start(
        &alice,
        options(),
        &stopped,
        RunnerHooks::new().before(Box::new(HoldFirst {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        })),
    );
    // The slow user is inside its first round and holds one of the two
    // permits.
    entered.notified().await;
    let mut bob_rounds = bob.sync_rounds();
    let mut carol_rounds = carol.sync_rounds();
    let bob_runner = Runner::start(&bob, options(), &stopped, RunnerHooks::new());
    let carol_runner = Runner::start(&carol, options(), &stopped, RunnerHooks::new());

    // The other permit serves bob, then carol; a bound of one would
    // leave both waiting behind the held user forever.
    assert!(first_runner_round(&mut bob_rounds).await.succeeded);
    assert!(first_runner_round(&mut carol_rounds).await.succeeded);
    assert_eq!(alice_rounds.borrow().number, 0, "the slow user is held");

    stop.send_replace(true);
    release.notify_one();
    for runner in [slow, bob_runner, carol_runner] {
        runner.join().await;
    }
}

/// Bead mimid-vc8m.15: a failed first sync returns its permit, so the
/// next user still gets its first round. The failure comes from a front
/// end refusing the save, which fails the sync without any network
/// fault; the next user's round is the event that says the permit came
/// back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_initial_sync_returns_its_startup_permit() {
    use std::future::Future;
    use std::pin::Pin;

    use mimid_agent_store::runner::{AfterSync, Runner, RunnerHooks, RunnerOptions, StartupGate};
    use mimid_agent_store::{Change, Frontend, SyncError, SyncReport};
    use tokio::sync::{Notify, watch};

    /// Refuses every save, so the store's sync fails.
    struct Refuse;

    impl Frontend for Refuse {
        fn before_save<'a>(
            &'a self,
            _store: &'a Store,
            _changes: &'a [Change],
        ) -> Pin<Box<dyn Future<Output = Result<(), mimid_agent_store::FrontendError>> + Send + 'a>>
        {
            Box::pin(async { Err("the front end refuses".into()) })
        }
    }

    /// Tells the test that the runner's first sync failed.
    struct Failed(Arc<Notify>);

    impl AfterSync for Failed {
        fn after_sync<'a>(
            &'a mut self,
            _store: &'a Store,
            outcome: Result<&'a SyncReport, &'a SyncError>,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            let failed = Arc::clone(&self.0);
            let is_failure = outcome.is_err();
            Box::pin(async move {
                if is_failure {
                    failed.notify_one();
                }
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = runner_store(&server, ALICE, dir.path()).await;
    let bob = runner_store(&server, BOB, dir.path()).await;
    alice.add_frontend(Arc::new(Refuse));
    let gate = Arc::new(StartupGate::new(1));
    let (stop, stopped) = watch::channel(false);
    let options =
        || RunnerOptions::new(Duration::from_secs(3600), 1).with_startup(Some(Arc::clone(&gate)));
    let failed = Arc::new(Notify::new());
    let mut alice_rounds = alice.sync_rounds();
    let alice_runner = Runner::start(
        &alice,
        options(),
        &stopped,
        RunnerHooks::new().after(Box::new(Failed(Arc::clone(&failed)))),
    );
    // The failing user is inside its first round, holding the only
    // permit.
    failed.notified().await;
    let mut bob_rounds = bob.sync_rounds();
    let bob_runner = Runner::start(&bob, options(), &stopped, RunnerHooks::new());

    // The failure ends the round and drops the permit; bob's round is
    // the event that says it was not kept.
    let round = first_runner_round(&mut bob_rounds).await;
    assert!(round.succeeded);
    let alice_round = first_runner_round(&mut alice_rounds).await;
    assert!(!alice_round.succeeded, "{alice_round:?}");
    stop.send_replace(true);
    for runner in [alice_runner, bob_runner] {
        runner.join().await;
    }
}

/// A MIMI media reaction from `user` to `target` in `room`, with one
/// inline `part` (mimi-content-10 §5.3; draft-atwood-jmap-chat-mimi-00
/// §Reactions), built by hand because the plain agent's
/// `send_message_with` sends external media only.
fn raw_media_reaction(
    user: &str,
    room: &str,
    target: MessageId,
    content_type: &str,
    bytes: Vec<u8>,
) -> mimi_content::MimiContent {
    mimi_content::MimiContent {
        salt: [0x42; 16],
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: Some(target),
        mimi_extensions: mimi_content::Extensions {
            sender_uri: Some(user.to_owned()),
            room_uri: Some(room.to_owned()),
            other: BTreeMap::new(),
        },
        nested_part: mimi_content::NestedPart {
            disposition: mimi_content::Disposition::REACTION,
            language: String::new(),
            part: mimi_content::Part::Single {
                content_type: content_type.to_owned(),
                content: bytes,
            },
        },
    }
}

/// The reply to `target` in `store`, once there is one.
fn reply_to(store: &Store, target: &str) -> Option<String> {
    store
        .state()
        .messages()
        .values()
        .find(|message| {
            message.key != target && message.in_reply_to == Some(Reply::Message(target.to_owned()))
        })
        .map(|message| message.key.clone())
}

#[tokio::test]
async fn an_inline_media_reaction_is_a_reply_with_a_blob() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, room_key, changes) = alice_and_bob(dir.path()).await;
    bob.set_blobs(mimid_agent_store::blobs::BlobStore::open(dir.path().join("bob-blobs")).unwrap())
        .unwrap();
    let target = bob
        .send_message(bob.new_key(), &room_key, "target", &[], &SendOptions::new())
        .await
        .unwrap();
    let target_id = mimi_content::MessageId(target.mimi_id.unwrap().0);
    let bytes = b"\x89PNG\r\n\x1a\ninline pixels".to_vec();
    let content = raw_media_reaction(ALICE, &room, target_id, "image/png", bytes.clone());
    alice.send_content(&room, &content).await.unwrap();

    let mut watch = changes.watch(&bob);
    let key = loop {
        let report = bob.sync().await.unwrap();
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        if let Some(key) = reply_to(&bob, &target.key) {
            break key;
        }
        watch.again("bob stores the inline media reaction").await;
    };
    let state = bob.state();
    let reply = &state.messages()[&key];
    assert_eq!(reply.in_reply_to, Some(Reply::Message(target.key.clone())));
    assert!(reply.body.is_empty());
    assert_eq!(reply.attachments.len(), 1, "{reply:?}");
    let attachment = &reply.attachments[0];
    assert_eq!(attachment.media_type, "image/png");
    assert_eq!(attachment.file_name, "attachment");
    assert_eq!(attachment.size, bytes.len() as u64);
    let stored = bob
        .blobs()
        .unwrap()
        .get(&attachment.blob_id)
        .unwrap()
        .unwrap();
    assert_eq!(stored, bytes);
    assert!(
        state.messages()[&target.key].reactions.is_empty(),
        "a media reaction is a reply, not a Reaction"
    );
}

#[tokio::test]
async fn an_inline_media_reaction_with_text_keeps_the_text_and_the_blob() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, room_key, changes) = alice_and_bob(dir.path()).await;
    bob.set_blobs(mimid_agent_store::blobs::BlobStore::open(dir.path().join("bob-blobs")).unwrap())
        .unwrap();
    let target = bob
        .send_message(bob.new_key(), &room_key, "target", &[], &SendOptions::new())
        .await
        .unwrap();
    let target_id = mimi_content::MessageId(target.mimi_id.unwrap().0);
    let bytes = b"inline pixels".to_vec();
    let mut content = raw_media_reaction(ALICE, &room, target_id, "image/png", bytes.clone());
    content.nested_part = mimi_content::NestedPart {
        disposition: mimi_content::Disposition::REACTION,
        language: String::new(),
        part: mimi_content::Part::Multi {
            part_semantics: mimi_content::PartSemantics::ProcessAll,
            parts: vec![
                mimi_content::NestedPart {
                    disposition: mimi_content::Disposition::REACTION,
                    language: String::new(),
                    part: mimi_content::Part::Single {
                        content_type: "text/plain;charset=utf-8".to_owned(),
                        content: b"look".to_vec(),
                    },
                },
                mimi_content::NestedPart {
                    disposition: mimi_content::Disposition::REACTION,
                    language: String::new(),
                    part: mimi_content::Part::Single {
                        content_type: "image/png".to_owned(),
                        content: bytes.clone(),
                    },
                },
            ],
        },
    };
    alice.send_content(&room, &content).await.unwrap();
    let mut watch = changes.watch(&bob);
    let key = loop {
        let report = bob.sync().await.unwrap();
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        if let Some(key) = reply_to(&bob, &target.key) {
            break key;
        }
        watch.again("bob stores the media reaction with text").await;
    };
    let state = bob.state();
    let reply = &state.messages()[&key];
    assert_eq!(reply.body, "look");
    assert_eq!(reply.attachments.len(), 1, "{reply:?}");
    assert_eq!(reply.attachments[0].media_type, "image/png");
    assert_eq!(
        bob.blobs()
            .unwrap()
            .get(&reply.attachments[0].blob_id)
            .unwrap()
            .unwrap(),
        bytes
    );
    assert!(state.messages()[&target.key].reactions.is_empty());
}

#[tokio::test]
async fn an_inline_media_reaction_with_a_bad_media_type_uses_the_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, room_key, changes) = alice_and_bob(dir.path()).await;
    bob.set_blobs(mimid_agent_store::blobs::BlobStore::open(dir.path().join("bob-blobs")).unwrap())
        .unwrap();
    let target = bob
        .send_message(bob.new_key(), &room_key, "target", &[], &SendOptions::new())
        .await
        .unwrap();
    let target_id = mimi_content::MessageId(target.mimi_id.unwrap().0);
    let content = raw_media_reaction(ALICE, &room, target_id, "not a media type", b"x".to_vec());
    alice.send_content(&room, &content).await.unwrap();
    let mut watch = changes.watch(&bob);
    let key = loop {
        bob.sync().await.unwrap();
        if let Some(key) = reply_to(&bob, &target.key) {
            break key;
        }
        watch.again("bob stores the media reaction").await;
    };
    let state = bob.state();
    assert_eq!(
        state.messages()[&key].attachments[0].media_type,
        "application/octet-stream"
    );
}

#[tokio::test]
async fn an_inline_media_reaction_without_a_blob_store_is_a_problem_not_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, room_key, changes) = alice_and_bob(dir.path()).await;
    assert!(bob.blobs().is_none());
    let target = bob
        .send_message(bob.new_key(), &room_key, "target", &[], &SendOptions::new())
        .await
        .unwrap();
    let target_id = mimi_content::MessageId(target.mimi_id.unwrap().0);
    let content = raw_media_reaction(ALICE, &room, target_id, "image/png", b"png".to_vec());
    alice.send_content(&room, &content).await.unwrap();
    let mut watch = changes.watch(&bob);
    let (key, problems) = loop {
        let report = bob.sync().await.unwrap();
        if let Some(key) = reply_to(&bob, &target.key) {
            break (key, report.problems);
        }
        watch.again("bob stores the media reaction").await;
    };
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("no blob store")),
        "{problems:?}"
    );
    let state = bob.state();
    assert!(state.messages()[&key].attachments.is_empty());
    assert!(state.messages()[&key].body.is_empty());
    assert!(state.messages()[&target.key].reactions.is_empty());
}

#[tokio::test]
async fn an_external_media_reaction_uses_the_attachment_fetch_path() {
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, bob, room, room_key, changes) = alice_and_bob(dir.path()).await;
    bob.set_blobs(mimid_agent_store::blobs::BlobStore::open(dir.path().join("bob-blobs")).unwrap())
        .unwrap();
    let target = bob
        .send_message(bob.new_key(), &room_key, "target", &[], &SendOptions::new())
        .await
        .unwrap();
    let target_id = mimi_content::MessageId(target.mimi_id.unwrap().0);
    let bytes = b"external pixels".to_vec();
    let mut options = mimid_agent_core::ContentOptions::new();
    options.in_reply_to = Some(target_id);
    options.media_reaction = true;
    alice
        .send_message_with(
            &room,
            "look",
            &[mimid_agent_core::OutgoingAttachment {
                content: bytes.clone(),
                content_type: "image/png".to_owned(),
                filename: "external.png".to_owned(),
            }],
            &options,
        )
        .await
        .unwrap();

    let mut watch = changes.watch(&bob);
    let key = loop {
        let report = bob.sync().await.unwrap();
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        if let Some(key) = reply_to(&bob, &target.key) {
            break key;
        }
        watch.again("bob fetches the external media reaction").await;
    };
    let state = bob.state();
    let reply = &state.messages()[&key];
    assert_eq!(reply.body, "look");
    assert_eq!(reply.attachments.len(), 1, "no inline duplicate: {reply:?}");
    let attachment = &reply.attachments[0];
    assert_eq!(attachment.media_type, "image/png");
    assert_eq!(attachment.file_name, "external.png");
    let stored = bob
        .blobs()
        .unwrap()
        .get(&attachment.blob_id)
        .unwrap()
        .unwrap();
    assert_eq!(stored, bytes);
    assert!(state.messages()[&target.key].reactions.is_empty());
}

/// A batch of invites whose targets have not consented continues through
/// every independent invite and reports each pending request (decision
/// mimid-1wgh.369), rather than stopping at the first.
#[tokio::test]
async fn consent_requests_continue_a_batch_and_keep_every_pending_invitee() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    for user in [BOB, CAROL] {
        server
            .store
            .set_consent_mode(user, mimid_server::store::ConsentMode::Explicit)
            .await
            .unwrap();
    }
    let mut bob = agent(&server, BOB, dir.path()).await;
    let mut carol = agent(&server, CAROL, dir.path()).await;
    bob.publish_key_packages(2).await.unwrap();
    carol.publish_key_packages(2).await.unwrap();
    let alice = Store::new(agent(&server, ALICE, dir.path()).await, InvitePolicy::Any);
    alice.open_database().await.unwrap();
    let room = alice
        .create_room(alice.new_key(), "planning", &[])
        .await
        .unwrap();

    let mut changes = MemberChanges::new();
    changes.invite = vec![BOB.to_owned(), CAROL.to_owned()];
    let outcome = alice.change_members(&room.key, &changes).await.unwrap();
    let Outcome::ConsentRequestedBatch { pending } = &outcome else {
        panic!("not a batch of consent requests: {outcome:?}");
    };
    assert_eq!(pending.len(), 2, "{pending:?}");
    assert_eq!(pending[0].user, BOB);
    assert_eq!(pending[0].room, room.uri);
    assert!(!pending[0].already_pending);
    assert_eq!(pending[1].user, CAROL);
    assert_eq!(pending[1].room, room.uri);
    assert!(!pending[1].already_pending);

    for (user, records) in [
        (BOB, bob.consents().await.unwrap()),
        (CAROL, carol.consents().await.unwrap()),
    ] {
        assert!(records.iter().any(|record| {
            record.requester == ALICE
                && record.target == user
                && record.room.as_deref() == Some(&room.uri)
                && record.requested
        }));
    }
}

/// A reciprocal grant whose write fails stays visible as a warning in
/// `consents` (decision mimid-1wgh.369). The membership is kept; the
/// obligation is retried and is not silently dropped.
#[tokio::test]
async fn consents_lists_a_pending_reciprocal_grant_and_its_warning() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut bob = agent(&server, BOB, dir.path()).await;
    bob.publish_key_packages(2).await.unwrap();
    let alice = Arc::new(Store::new(
        agent(&server, ALICE, dir.path()).await,
        InvitePolicy::Any,
    ));
    alice.open_database().await.unwrap();

    // Give Alice a grant from Bob, so the invite itself needs no
    // automatic consent request and the next CreateConsent is the
    // reciprocal grant's.
    alice
        .agent()
        .lock()
        .await
        .request_consent(BOB)
        .await
        .unwrap();
    bob.allow(ALICE).await.unwrap();
    let records = alice.agent().lock().await.consents().await.unwrap();
    assert!(records.iter().any(|record| {
        record.requester == ALICE
            && record.target == BOB
            && record.decision.as_deref() == Some("grant")
    }));

    // Hold the invite's Update until the first consent list is done,
    // then fail the reciprocal flush's list: its error says the records
    // could not be read and names no room. The warning must still say
    // which room's grant is pending.
    let room = alice
        .create_room(alice.new_key(), "planning", &[])
        .await
        .unwrap();
    let mut invite = MemberChanges::new();
    invite.invite = vec![BOB.to_owned()];
    let mut hold = alice.provider().hold_next(OpKind::Update);
    let (outcome, ()) = tokio::join!(alice.change_members(&room.key, &invite), async {
        hold.reached().await;
        alice.provider().fail_next_request(OpKind::ListConsent);
        hold.release();
    });
    assert_eq!(outcome.unwrap(), Outcome::Accepted, "the membership stands");
    assert!(!room.uri.is_empty());

    let pending = alice.reciprocal_grants().await;
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert_eq!(pending[0].invitee, BOB);
    assert_eq!(pending[0].room, room.uri);
    assert_eq!(
        pending[0].phase,
        mimid_agent_core::ReciprocalGrantPhase::ReadyToGrant
    );
    let error = pending[0].last_error.as_deref().expect("a failed attempt");
    assert!(
        error.contains("consent records could not be read"),
        "{error}"
    );
    assert!(
        !error.contains(&room.uri),
        "the fixture's error has no room"
    );

    let lines = mimid_agent_store::service::run_for_socket(
        Arc::clone(&alice),
        None,
        "test",
        "test 1",
        "consents",
    )
    .await;
    assert!(
        lines
            .iter()
            .any(|line| line.contains("automatic reciprocal consent grant(s) pending")),
        "{lines:#?}"
    );
    assert!(
        lines.iter().any(|line| line.contains("warning:")
            && line.contains(BOB)
            && line.contains(&room.uri)),
        "{lines:#?}"
    );
    assert!(
        lines.iter().any(|line| line.contains("consent policy:")),
        "{lines:#?}"
    );
}

/// The outcome precedence is queued, then consent requested, then
/// accepted (decision mimid-1wgh.369).
#[test]
fn consent_requested_sits_between_queued_and_accepted() {
    let pending = || Outcome::ConsentRequested {
        user: BOB.to_owned(),
        room: "mimi://a.example/r/x".to_owned(),
        already_pending: false,
    };
    assert_eq!(pending().and(Outcome::Accepted), pending());
    assert_eq!(Outcome::Accepted.and(pending()), pending());
    assert_eq!(pending().and(Outcome::Queued), Outcome::Queued);
    assert_eq!(Outcome::Queued.and(pending()), Outcome::Queued);
    let both = pending().and(pending());
    assert!(matches!(both, Outcome::ConsentRequestedBatch { ref pending } if pending.len() == 2));
    assert_eq!(both.and(Outcome::Queued), Outcome::Queued);
}

/// Creating a room or opening a one-to-one room with an unconsented
/// invite keeps the room and reports the pending request beside it
/// (decision mimid-1wgh.369).
#[tokio::test]
async fn create_and_direct_return_the_room_and_pending_consent() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    server
        .store
        .set_consent_mode(BOB, mimid_server::store::ConsentMode::Explicit)
        .await
        .unwrap();
    let mut bob = agent(&server, BOB, dir.path()).await;
    bob.publish_key_packages(2).await.unwrap();
    let alice = Store::new(agent(&server, ALICE, dir.path()).await, InvitePolicy::Any);
    alice.open_database().await.unwrap();

    let (room, outcome) = alice
        .create_room_with_outcome(
            alice.new_key(),
            "planning",
            RoomAccess::default(),
            &[BOB.to_owned()],
        )
        .await
        .unwrap();
    assert!(!room.uri.is_empty());
    assert!(matches!(
        outcome,
        Outcome::ConsentRequested { ref user, room: ref asked, already_pending: false }
            if user == BOB && asked == &room.uri
    ));

    let (direct, made, outcome) = alice
        .open_direct_with_outcome(alice.new_key(), BOB)
        .await
        .unwrap();
    assert!(made);
    assert!(direct.direct);
    assert!(matches!(
        outcome,
        Outcome::ConsentRequested { ref user, room: ref asked, already_pending: false }
            if user == BOB && asked == &direct.uri
    ));
}

/// A direct room made while the invite waits for consent is found
/// again, not made twice, including after a restart; the peer's grant
/// lets the retry add them under the same room key (decision
/// mimid-1wgh.369).
#[tokio::test]
async fn a_consent_pending_direct_room_is_found_and_retried_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    server
        .store
        .set_consent_mode(BOB, mimid_server::store::ConsentMode::Explicit)
        .await
        .unwrap();
    let mut bob = agent(&server, BOB, dir.path()).await;
    bob.publish_key_packages(2).await.unwrap();
    let alice = Store::new(agent(&server, ALICE, dir.path()).await, InvitePolicy::Any);
    alice.open_database().await.unwrap();

    let (room, made, outcome) = alice
        .open_direct_with_outcome(alice.new_key(), BOB)
        .await
        .unwrap();
    assert!(made);
    assert!(matches!(
        outcome,
        Outcome::ConsentRequested {
            already_pending: false,
            ..
        }
    ));
    assert_eq!(room.pending_direct_peer.as_deref(), Some(BOB));
    alice.save().await.unwrap();

    let (again, made, outcome) = alice
        .open_direct_with_outcome(alice.new_key(), BOB)
        .await
        .unwrap();
    assert!(!made);
    assert_eq!(again.key, room.key);
    assert!(matches!(
        outcome,
        Outcome::ConsentRequested {
            already_pending: true,
            ..
        }
    ));
    assert_eq!(
        alice
            .state()
            .rooms()
            .values()
            .filter(|room| room.direct)
            .count(),
        1,
        "the second call made no second room"
    );
    assert_eq!(
        bob.consents()
            .await
            .unwrap()
            .iter()
            .filter(|record| {
                record.requester == ALICE
                    && record.target == BOB
                    && record.room.as_deref() == Some(&room.uri)
            })
            .count(),
        1,
        "the retry made no second request"
    );
    alice.save().await.unwrap();
    drop(alice);

    // A new store over the same state directory finds the pending room.
    let alice = Store::new(agent(&server, ALICE, dir.path()).await, InvitePolicy::Any);
    alice.open_database().await.unwrap();
    assert_eq!(
        alice
            .state()
            .rooms()
            .get(&room.key)
            .and_then(|room| room.pending_direct_peer.as_deref()),
        Some(BOB),
        "the pending peer survives the restart"
    );
    bob.allow_in_room(ALICE, &room.uri).await.unwrap();

    let (retried, made, outcome) = alice
        .open_direct_with_outcome(alice.new_key(), BOB)
        .await
        .unwrap();
    assert!(!made);
    assert_eq!(retried.key, room.key);
    assert_eq!(outcome, Outcome::Accepted);
    assert_eq!(retried.pending_direct_peer, None);
    assert_eq!(
        alice
            .state()
            .rooms()
            .get(&room.key)
            .and_then(|room| room.pending_direct_peer.as_deref()),
        None,
        "the peer's arrival clears the pending peer"
    );

    // Before the sync has refreshed anything else, the accepted invite
    // still finds this room, not a second one.
    let (again, made, outcome) = alice
        .open_direct_with_outcome(alice.new_key(), BOB)
        .await
        .unwrap();
    assert!(!made);
    assert_eq!(again.key, room.key);
    assert_eq!(outcome, Outcome::Accepted);
    assert_eq!(
        alice
            .state()
            .rooms()
            .values()
            .filter(|room| room.direct)
            .count(),
        1
    );
}
