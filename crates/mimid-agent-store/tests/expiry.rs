//! Disappearing messages in the store (docs/design/agent-frontends.md
//! §7.20 to §7.23; bead mimid-tu1g): alice's and bob's stores over their
//! agents, with the records in each agent's database and a blob store
//! each, on one in-process mimid server.
//!
//! Each deletion is driven by [`Store::expire_due`] at a chosen time, so
//! the oracles are exact; where the wall clock matters (a message that
//! arrives after its time, a restart past a deadline) the test sleeps.
//!
//! Oracles: mimi-content-10 §4.1 (`expires`: absolute seconds since the
//! epoch, or seconds after the read), §9.1 and §9.3 (an edit changes only
//! the body); draft-atwood-jmap-chat-00 §Message (`senderExpiresAt` for
//! every copy, rejected when past; `burnOnRead` and
//! `expiresAfterReadSeconds` for the receiving mailbox only) and §Chat
//! `messageExpirySeconds` (local, "older than", from the arrival).

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use mimi_content::Expiration;
use mimid_agent_core::{Agent, AgentConfig, ContentOptions, FailPoint};
use mimid_agent_store::action::{Outcome as ActionOutcome, OutgoingFile};
use mimid_agent_store::blobs::{BlobStore, MIN_UNREFERENCED_AGE};
use mimid_agent_store::content::BodyType;
use mimid_agent_store::expiry::ExpiryError;
use mimid_agent_store::record::{
    Ban, Key, MessageExpiry, NoticeKind, Octets, RefusedChange, Tombstone,
};
use mimid_agent_store::sync::now_ms;
use mimid_agent_store::{ActionError, Change, FileError, Frontend, InvitePolicy, Store, SyncError};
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

/// A running server: its base URL and a token per user.
struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    /// What a wait is woken by.
    changes: common::Changes,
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
        store,
        Arc::clone(&hub),
        Arc::clone(&follower),
        StreamOptions::default(),
    )
    .unwrap();
    let changes = common::Changes::of(&follower);
    let app = router(directory(&base), hub, follower).merge(stream_routes);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        base: base_text,
        tokens,
        changes,
    }
}

async fn agent(server: &Server, user: &'static str, dir: &Path) -> Agent {
    Agent::open(AgentConfig {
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
    .unwrap()
}

/// A front end whose part in every save fails while it is set.
#[derive(Default)]
struct FailingSaves(AtomicBool);

impl Frontend for FailingSaves {
    fn before_save<'a>(
        &'a self,
        _store: &'a Store,
        _changes: &'a [Change],
    ) -> Pin<Box<dyn Future<Output = Result<(), mimid_agent_store::FrontendError>> + Send + 'a>>
    {
        let failing = self.0.load(Ordering::SeqCst);
        Box::pin(async move {
            if failing {
                Err("this test fails the save".into())
            } else {
                Ok(())
            }
        })
    }
}

/// `user`'s store over their agent, the records in the agent's database
/// and the blobs in `<dir>/<name>-blobs`, joining every invite, with a
/// front end that fails saves on demand.
async fn open(server: &Server, user: &'static str, dir: &Path) -> (Store, Arc<FailingSaves>) {
    let name = user.rsplit('/').next().unwrap();
    let blobs = BlobStore::open(dir.join(format!("{name}-blobs"))).unwrap();
    let store = Store::new(agent(server, user, dir).await, InvitePolicy::Any).with_blobs(blobs);
    store.open_database().await.unwrap();
    let saves = Arc::new(FailingSaves::default());
    store.add_frontend(Arc::clone(&saves) as Arc<dyn Frontend>);
    (store, saves)
}

/// alice's and bob's stores, and the key of the room alice hosted with
/// bob in it, in alice's store and in bob's.
struct Pair {
    alice: Store,
    bob: Store,
    bob_saves: Arc<FailingSaves>,
    room_a: Key,
    room_b: Key,
    /// What the waits below are woken by.
    changes: common::Changes,
}

async fn pair(server: &Server, dir: &Path) -> Pair {
    {
        let mut bob_agent = agent(server, BOB, dir).await;
        bob_agent.publish_key_packages(2).await.unwrap();
    }
    let (alice, _) = open(server, ALICE, dir).await;
    let (bob, bob_saves) = open(server, BOB, dir).await;
    let room = alice
        .create_room(alice.new_key(), "expiring", &[BOB.to_owned()])
        .await
        .unwrap();
    alice.save().await.unwrap();
    let mut watch = server.changes.watch(&bob);
    while bob.state().room_of_uri(&room.uri).is_none() {
        bob.sync().await.unwrap();
        if bob.state().room_of_uri(&room.uri).is_some() {
            break;
        }
        watch.again("bob to join the room").await;
    }
    let room_b = bob
        .state()
        .room_of_uri(&room.uri)
        .cloned()
        .expect("bob joined");
    Pair {
        alice,
        bob,
        bob_saves,
        room_a: room.key,
        room_b,
        changes: server.changes.clone(),
    }
}

/// The key of the message with `text` in `store`, if stored.
fn key_of(store: &Store, text: &str) -> Option<Key> {
    store
        .state()
        .messages()
        .values()
        .find(|m| m.body == text)
        .map(|m| m.key.clone())
}

/// What a sync reports for a message it did not store because its
/// `senderExpiresAt` had passed (`Store::sync`).
const PAST_ITS_TIME: &str = "a message whose expiry had passed";

/// Syncs until `text` is stored; its key.
///
/// Woken between syncs by `changes` or by what the last sync wrote
/// ([`common::Watch::again`]).
///
/// # Panics
///
/// When a sync skips a message as past its time and `text` is not
/// stored: such a message is never stored (draft-atwood-jmap-chat-00
/// §Message `senderExpiresAt`), so no later change could end the wait.
/// A test whose deadline is a few seconds away loses this race on a
/// loaded machine, and without the refusal it hung at 0% CPU (bead
/// mimid-1wgh.177.1.33).
async fn sync_until_stored(store: &Store, changes: &common::Changes, text: &str) -> Key {
    let mut watch = changes.watch(store);
    let wanted = format!("the message {text:?} stored");
    watch
        .until(&wanted, async || {
            let report = store.sync().await.unwrap();
            if let Some(key) = key_of(store, text) {
                return common::Outcome::Ready(key);
            }
            match report.skipped.iter().find(|s| s.contains(PAST_ITS_TIME)) {
                Some(skipped) => common::Outcome::Refuted(format!(
                    "a sync skipped a message as past its time ({skipped}), \
                     and a message past its time is never stored"
                )),
                None => common::Outcome::Waiting,
            }
        })
        .await
}

/// Syncs until a sync reports `what` among its skipped messages, as
/// [`sync_until_stored`].
async fn sync_until_skipped(store: &Store, changes: &common::Changes, what: &str) {
    let mut watch = changes.watch(store);
    let wanted = format!("a sync that skipped {what:?}");
    loop {
        let report = store.sync().await.unwrap();
        if report.skipped.iter().any(|s| s.contains(what)) {
            return;
        }
        watch.again(&wanted).await;
    }
}

/// Sends `text` from alice with `expiry`, saved; its key.
async fn send(pair: &Pair, text: &str, expiry: MessageExpiry) -> Key {
    let key = pair.alice.new_key();
    pair.alice
        .send_with(key.clone(), &pair.room_a, text, &[], expiry)
        .await
        .unwrap();
    pair.alice.save().await.unwrap();
    key
}

/// `MessageExpiry` with only `senderExpiresAt`.
fn at(ms: u64) -> MessageExpiry {
    MessageExpiry {
        sender_expires_at: Some(ms),
        ..MessageExpiry::default()
    }
}

/// Sends `text` from bob with `expiry`, applied to his record; its key.
async fn send_from_bob(pair: &Pair, text: &str, expiry: MessageExpiry) -> Key {
    let key = pair.bob.new_key();
    pair.bob
        .send_with(key.clone(), &pair.room_b, text, &[], expiry)
        .await
        .unwrap();
    key
}

/// Moves alice's room on by one epoch, once she has caught up with bob,
/// so the hub refuses as `epochTooOld` the outbox entries bob built at
/// the epoch he is at now. Woken by the server and alice's stream, never
/// by the clock.
async fn advance_room_epoch(pair: &Pair) {
    let uri = pair.alice.state().rooms()[&pair.room_a].uri.clone();
    let epoch = pair.bob.agent().lock().await.epoch(&uri).unwrap();
    let agent = pair.alice.agent();
    let mut alice = agent.lock().await;
    let mut watch = pair.changes.watch_agent(&alice);
    watch
        .until("alice to catch up with bob's epoch", async || {
            if alice.epoch(&uri).is_ok_and(|at| at >= epoch) {
                return common::Outcome::Ready(());
            }
            let _ = alice.poll().await.unwrap();
            common::Outcome::Waiting
        })
        .await;
    alice.set_room_subject(&uri, "moved on").await.unwrap();
}

/// Bead mimid-hehk.28 (regression): a queued change the hub refuses is
/// undone with a notice. Such a notice has no expiry of its own, so it
/// must not carry into history the text of a message that is going to
/// disappear. Every kind of `MessageExpiry` takes the same path; a
/// message with none keeps its quoted excerpt.
#[tokio::test]
async fn a_refusal_does_not_quote_a_disappearing_message() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let cases = [
        (
            send_from_bob(&pair, "plain secret", MessageExpiry::default()).await,
            "plain secret",
            false,
        ),
        (
            send_from_bob(&pair, "expires secret", at(now_ms() + 3_600_000)).await,
            "expires secret",
            true,
        ),
        (
            send_from_bob(
                &pair,
                "burn secret",
                MessageExpiry {
                    burn_on_read: true,
                    ..MessageExpiry::default()
                },
            )
            .await,
            "burn secret",
            true,
        ),
        (
            send_from_bob(
                &pair,
                "after-read secret",
                MessageExpiry {
                    expires_after_read_seconds: Some(60),
                    ..MessageExpiry::default()
                },
            )
            .await,
            "after-read secret",
            true,
        ),
    ];
    for (key, _, _) in &cases {
        pair.bob.provider().fail_next_request(OpKind::Send);
        let (_, outcome) = pair.bob.edit(key, "edited", BodyType::Plain).await.unwrap();
        assert_eq!(outcome, ActionOutcome::Queued);
    }

    advance_room_epoch(&pair).await;
    let mut watch = pair.changes.watch_all(&[&pair.bob]);
    watch
        .until("the four refusals told", async || {
            pair.bob.sync().await.unwrap();
            let state = pair.bob.state();
            let told = state
                .messages()
                .values()
                .filter(|m| {
                    matches!(
                        &m.notice,
                        Some(NoticeKind::ChangeRefused {
                            change: RefusedChange::Edit,
                            ..
                        })
                    )
                })
                .count();
            if told == cases.len() {
                common::Outcome::Ready(())
            } else {
                common::Outcome::Waiting
            }
        })
        .await;
    assert!(pair.bob.state().queued_changes.is_empty());

    for (key, text, disappearing) in &cases {
        let state = pair.bob.state();
        let notice = state
            .messages()
            .values()
            .find(|m| {
                matches!(
                    &m.notice,
                    Some(NoticeKind::ChangeRefused {
                        change: RefusedChange::Edit,
                        message,
                    }) if message == key
                )
            })
            .unwrap_or_else(|| panic!("no refusal notice for {text:?}"));
        assert!(notice.expiry.is_none(), "notice expiry changed");
        if *disappearing {
            assert!(!notice.body.contains(text), "{}", notice.body);
            assert!(
                notice.body.contains("a message without text"),
                "{}",
                notice.body
            );
        } else {
            assert!(
                notice.body.contains(&format!("\"{text}\"")),
                "{}",
                notice.body
            );
        }
    }
}

/// The changes `store` published after `seq`.
fn published_since(store: &Store, seq: u64) -> Vec<Change> {
    store
        .changes_since(seq)
        .unwrap()
        .into_iter()
        .map(|(_, c)| c)
        .collect()
}

/// How many rows of the messages table in `store`'s database hold `text`.
fn rows_with(store: &Store, text: &str) -> i64 {
    let database = rusqlite::Connection::open(store.database_path()).unwrap();
    database
        .query_row(
            "SELECT count(*) FROM messages WHERE instr(record, ?1) > 0",
            [text],
            |row| row.get(0),
        )
        .unwrap()
}

/// §7.20: the sender's time is sent as an absolute `expires` in whole
/// seconds and kept by both copies; at that time each store deletes its
/// record, leaves a tombstone, tells the front ends, and after the save
/// deletes the attachment's blob, the sender's upload included.
#[tokio::test]
async fn the_senders_time_deletes_every_copy_and_its_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let blob = pair.alice.put_blob(b"for a minute").unwrap();
    let blob_id = blob.id.as_str().to_owned();
    let asked = now_ms() + 60_500;
    let expected = asked / 1000 * 1000;
    let key_a = pair.alice.new_key();
    pair.alice
        .send_with(
            key_a.clone(),
            &pair.room_a,
            "timed",
            &[OutgoingFile::new(&blob_id, "text/plain", "a.txt")],
            at(asked),
        )
        .await
        .unwrap();
    pair.alice.save().await.unwrap();
    assert_eq!(
        pair.alice.state().messages()[&key_a].expiry,
        at(expected),
        "the sender's copy keeps the whole second sent"
    );
    let key_b = sync_until_stored(&pair.bob, &pair.changes, "timed").await;
    let (bob_blob, bob_expiry) = {
        let state = pair.bob.state();
        let m = &state.messages()[&key_b];
        (m.attachments[0].blob_id.clone(), m.expiry)
    };
    assert_eq!(bob_expiry, at(expected));
    assert!(pair.bob.blobs().unwrap().get(&bob_blob).unwrap().is_some());
    for store in [&pair.alice, &pair.bob] {
        assert_eq!(store.next_expiry(), Some(expected));
        assert!(store.expire_due(expected - 1).is_empty(), "not before");
    }

    for (store, key, blob) in [
        (&pair.alice, &key_a, &blob_id),
        (&pair.bob, &key_b, &bob_blob),
    ] {
        let seq = store.last_seq();
        assert_eq!(store.expire_due(expected), std::slice::from_ref(key));
        store.save().await.unwrap();
        assert!(!store.state().messages().contains_key(key));
        assert!(
            store
                .state()
                .tombstones()
                .iter()
                .any(|t| matches!(t, Tombstone::Message { .. })),
            "a tombstone keeps a delivery again out"
        );
        assert_eq!(
            published_since(store, seq),
            [Change::MessageExpired(key.clone())]
        );
        assert_eq!(rows_with(store, "timed"), 0, "the row is gone");
        assert!(store.blobs().unwrap().get(blob).unwrap().is_none());
        assert_eq!(store.next_expiry(), None);
    }
}

/// §7.20: an edit keeps the message's expiry, whatever `expires` the
/// edit carries (mimi-content-10 §9.3); a retracted message still goes at
/// its time; an edit of a message already gone here is dropped.
#[tokio::test]
async fn edits_and_retractions_keep_the_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let expected = (now_ms() + 120_000) / 1000 * 1000;
    let key_a = send(&pair, "v1", at(expected)).await;
    let key_b = sync_until_stored(&pair.bob, &pair.changes, "v1").await;

    pair.alice
        .edit(&key_a, "v2", BodyType::Plain)
        .await
        .unwrap();
    pair.alice.save().await.unwrap();
    sync_until_stored(&pair.bob, &pair.changes, "v2").await;
    // An edit carrying another expiry, sent past the store.
    let (uri, first) = {
        let state = pair.alice.state();
        let m = &state.messages()[&key_a];
        (
            state.rooms()[&m.room].uri.clone(),
            mimi_content::MessageId(m.mimi_id.unwrap().0),
        )
    };
    let mut other = ContentOptions::new();
    other.expires = Some(Expiration::Absolute(
        u32::try_from(expected / 1000 + 600).unwrap(),
    ));
    pair.alice
        .agent()
        .lock()
        .await
        .send_edit_with(&uri, &first, "v3", &other, false)
        .await
        .unwrap();
    sync_until_stored(&pair.bob, &pair.changes, "v3").await;
    assert_eq!(pair.bob.state().messages()[&key_b].expiry, at(expected));
    assert_eq!(pair.alice.state().messages()[&key_a].expiry, at(expected));

    pair.alice.retract(&key_a).await.unwrap();
    pair.alice.save().await.unwrap();
    let mut watch = pair.changes.watch(&pair.bob);
    loop {
        pair.bob.sync().await.unwrap();
        if pair.bob.state().messages()[&key_b].deleted.is_some() {
            break;
        }
        watch.again("the retraction to reach bob").await;
    }
    {
        let state = pair.bob.state();
        let m = &state.messages()[&key_b];
        assert!(m.deleted.is_some_and(|d| d.for_all) && m.body.is_empty());
        assert_eq!(m.expiry, at(expected), "a retraction keeps the expiry");
    }
    assert_eq!(pair.bob.expire_due(expected), [key_b]);

    // Gone at bob first (his policy, say), then edited by alice.
    let key_a = send(&pair, "w1", at(expected)).await;
    let key_b = sync_until_stored(&pair.bob, &pair.changes, "w1").await;
    assert!(pair.bob.expire(&key_b));
    pair.bob.save().await.unwrap();
    pair.alice
        .edit(&key_a, "w2", BodyType::Plain)
        .await
        .unwrap();
    pair.alice.save().await.unwrap();
    sync_until_skipped(&pair.bob, &pair.changes, "not stored here").await;
    assert_eq!(key_of(&pair.bob, "w2"), None);
}

/// §7.20: a message whose time passed before it arrived is not stored
/// ("Servers MUST reject a `senderExpiresAt` value that is already in the
/// past at delivery time"); one deleted at its time is not stored again
/// when the journal delivers it again, at the receiver or the sender; and
/// a time in the past or more than a year ahead is not sent.
#[tokio::test]
async fn a_message_past_its_time_is_not_stored_or_restored() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;

    // The clock is the event here: the point is that the message's time
    // has passed when bob syncs. One sleep to past that time, not a loop
    // around it; bob does not sync before it, so however long the wait,
    // "late" cannot be stored in time.
    //
    // alice must still send it before its time, so the time is set from
    // how long a send of hers took: four of those, at least two seconds,
    // rounded up to the whole second that is sent. A fixed 1.2 s, which
    // the store cuts down to the second, left as little as 0.2 s, which a
    // loaded machine overran and the send was refused as in the past
    // (bead mimid-1wgh.177.1.36).
    let started = now_ms();
    send(&pair, "first", MessageExpiry::default()).await;
    let took = now_ms().saturating_sub(started);
    let due = (now_ms() + (4 * took).max(2_000)).div_ceil(1000) * 1000;
    send(&pair, "late", at(due)).await;
    let wait = Duration::from_millis(due.saturating_sub(now_ms()) + 1);
    tokio::time::sleep(wait).await; // clock is the event: "late" falls due at `due`
    sync_until_skipped(&pair.bob, &pair.changes, "expiry had passed").await;
    assert_eq!(key_of(&pair.bob, "late"), None);

    // The acknowledgement fails, so the journal delivers it again; it was
    // deleted in between.
    let far = (now_ms() + 120_000) / 1000 * 1000;
    pair.bob
        .agent()
        .lock()
        .await
        .fail_next(FailPoint::Acknowledge);
    send(&pair, "gone", at(far)).await;
    let mut watch = pair.changes.watch(&pair.bob);
    loop {
        match pair.bob.sync().await {
            Err(SyncError::Save(FileError::Acknowledge(_))) => break,
            Err(e) => panic!("{e:?}"),
            Ok(_) => watch.again("the acknowledgement to fail").await,
        }
    }
    let key_b = key_of(&pair.bob, "gone").expect("in memory");
    assert_eq!(pair.bob.expire_due(far), [key_b]);
    pair.bob.sync().await.unwrap();
    pair.bob.sync().await.unwrap();
    assert_eq!(key_of(&pair.bob, "gone"), None, "not stored again");
    assert_eq!(rows_with(&pair.bob, "gone"), 0);

    // The sender's own copy: deleted before her sync reads it back from
    // her journal (Event::Sent), and not stored again then.
    let key_a = send(&pair, "own", at(far)).await;
    assert!(pair.alice.expire(&key_a));
    pair.alice.sync().await.unwrap();
    assert_eq!(key_of(&pair.alice, "own"), None);

    for (expiry, why) in [
        (at(now_ms() - 1), ExpiryError::InThePast),
        (
            at(now_ms() + 366 * 24 * 3600 * 1000),
            ExpiryError::TooFarAhead,
        ),
    ] {
        let error = pair
            .alice
            .send_with(pair.alice.new_key(), &pair.room_a, "no", &[], expiry)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, ActionError::Expiry(e) if *e == why),
            "{error:?}"
        );
    }
    assert_eq!(key_of(&pair.alice, "no"), None);
}

/// §7.22: burn-on-read and delete-after-read reach a mimid receiver as
/// a relative `expires`; a read deletes the receiver's copy at once, or
/// so many seconds later, while the sender's copy stays; a read position
/// past a message reads it.
#[tokio::test]
async fn read_rules_delete_the_receivers_copy_only() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let burn = MessageExpiry {
        burn_on_read: true,
        ..MessageExpiry::default()
    };
    let after = MessageExpiry {
        expires_after_read_seconds: Some(2),
        ..MessageExpiry::default()
    };
    let burn_a = send(&pair, "burn", burn).await;
    let after_a = send(&pair, "after", after).await;
    let plain_a = send(&pair, "plain", MessageExpiry::default()).await;
    let burn_b = sync_until_stored(&pair.bob, &pair.changes, "burn").await;
    let after_b = sync_until_stored(&pair.bob, &pair.changes, "after").await;
    let plain_b = sync_until_stored(&pair.bob, &pair.changes, "plain").await;
    assert_eq!(pair.bob.state().messages()[&burn_b].expiry, burn);
    assert_eq!(pair.bob.state().messages()[&after_b].expiry, after);
    assert_eq!(pair.bob.next_expiry(), None, "nothing read yet");

    // The sender's own copy has no read rule here.
    assert!(!pair.alice.mark_read(&burn_a, now_ms()).starts_expiry());

    let seq = pair.bob.last_seq();
    assert!(pair.bob.mark_read(&burn_b, now_ms()).starts_expiry());
    pair.bob.save().await.unwrap();
    assert!(!pair.bob.state().messages().contains_key(&burn_b));
    assert_eq!(
        published_since(&pair.bob, seq),
        [Change::MessageExpired(burn_b.clone())]
    );
    assert!(
        !pair.bob.mark_read(&burn_b, now_ms()).starts_expiry(),
        "once"
    );

    // A read position past "after" (and "plain") reads it.
    let read = now_ms();
    pair.bob.set_read_position(
        pair.bob.new_key(),
        pair.room_b.clone(),
        Some(plain_b.clone()),
        Some(read),
    );
    pair.bob.save().await.unwrap();
    assert_eq!(pair.bob.state().messages()[&after_b].read_at, Some(read));
    // A read position reads every received message up to it, not only
    // those with a read rule (decision mimid-1wgh.11.11.4); the read
    // rule alone sets an expiry.
    assert_eq!(pair.bob.state().messages()[&plain_b].read_at, Some(read));
    assert_eq!(pair.bob.next_expiry(), Some(read + 2_000));
    assert!(pair.bob.expire_due(read + 1_999).is_empty());
    assert_eq!(pair.bob.expire_due(read + 2_000), [after_b]);
    assert!(pair.bob.state().messages().contains_key(&plain_b));

    for key in [&burn_a, &after_a, &plain_a] {
        assert!(pair.alice.state().messages().contains_key(key));
    }
    assert_eq!(pair.alice.next_expiry(), None);
}

/// Decision mimid-1wgh.225, docs/design/self-room.md §2.4 and §5.3: a
/// read mark from another of bob's devices reads, at its read time, every
/// message of the room at or below it, which burns a burn-on-read message
/// held here; one that arrives later at or below the mark is read on
/// arrival, and a burn-on-read one is never stored, so no front end is
/// told of it. A message above the mark arrives unread. The mark is
/// applied directly, as the self room applies it with `[self_room]
/// share_reads` on (bead mimid-7n7n.23.9).
///
/// Oracle: the mark names the message by the `accepted_at` and MIMI
/// MessageId of alice's own copy, as another device of bob's would have
/// them from the hub, not by anything of bob's store.
#[tokio::test]
async fn a_shared_read_mark_reads_what_it_covers_and_what_arrives_under_it() {
    use mimid_agent_store::self_state::codec::{Op, Read, Version};
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    pair.bob.set_share_reads(true);
    let burn = MessageExpiry {
        burn_on_read: true,
        ..MessageExpiry::default()
    };
    let after = MessageExpiry {
        expires_after_read_seconds: Some(3_600),
        ..MessageExpiry::default()
    };
    // Held here before the mark.
    send(&pair, "held burn", burn).await;
    let held = sync_until_stored(&pair.bob, &pair.changes, "held burn").await;
    // Sent before the mark, not yet here.
    send(&pair, "late burn", burn).await;
    let late_after_a = send(&pair, "late after", after).await;
    let (accepted_at, message_id, room) = {
        let state = pair.alice.state();
        let marked = &state.messages()[&late_after_a];
        (
            marked.accepted_at,
            marked.mimi_id.expect("a message id").0,
            state.rooms()[&pair.room_a].uri.clone(),
        )
    };
    let read_at = now_ms();
    let seq = pair.bob.last_seq();
    let merged = pair.bob.apply_self_state(
        Version {
            accepted_at: 1,
            message_id: mimi_content::MessageId([9; 32]),
        },
        &[Op::Read(Read {
            room,
            accepted_at,
            message_id: mimi_content::MessageId(message_id),
            read_at,
        })],
    );
    assert_eq!(merged.applied.len(), 1, "{merged:?}");
    pair.bob.save().await.unwrap();
    assert!(!pair.bob.state().messages().contains_key(&held), "burned");
    assert_eq!(
        published_since(&pair.bob, seq),
        [Change::MessageExpired(held.clone())]
    );

    // Above the mark.
    send(&pair, "above burn", burn).await;
    let seq = pair.bob.last_seq();
    let above = sync_until_stored(&pair.bob, &pair.changes, "above burn").await;
    assert_eq!(pair.bob.state().messages()[&above].read_at, None, "unread");
    assert_eq!(key_of(&pair.bob, "late burn"), None, "never stored");
    let late_after = key_of(&pair.bob, "late after").expect("stored");
    assert_eq!(
        pair.bob.state().messages()[&late_after].read_at,
        Some(read_at),
        "read on arrival, at the mark's read time"
    );
    assert_eq!(pair.bob.next_expiry(), Some(read_at + 3_600_000));
    // Front ends were told of the two stored, and of nothing else.
    let added: Vec<Change> = published_since(&pair.bob, seq)
        .into_iter()
        .filter(|c| matches!(c, Change::MessageAdded(_) | Change::MessageExpired(_)))
        .collect();
    assert_eq!(
        added,
        [
            Change::MessageAdded(late_after),
            Change::MessageAdded(above)
        ]
    );
}

/// §7.22, decision mimid-1wgh.84: what alice's agent sends, decoded from
/// the MLS application data bob's agent receives. A read rule alone is
/// the standard relative `expires` (mimi-content-10 §4.1), `[true, 0]`
/// for burn on read and `[true, N]` for N seconds after the read, with no
/// extension; beside a sender's time, which takes `expires`, the read
/// rule is in mimid's extension, `[burnOnRead, expiresAfterReadSeconds]`
/// in deterministic CBOR (RFC 8949 §4.2.1, written out by hand).
#[tokio::test]
async fn read_rules_go_in_the_standard_expires_on_the_wire() {
    use mimi_content::{ExtensionKey, MimiContent};
    use mimid_agent_core::Event;
    use mimid_agent_store::expiry::READ_EXPIRY_KEY;

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let time = (now_ms() + 120_000) / 1000 * 1000;
    send(
        &pair,
        "burn",
        MessageExpiry {
            burn_on_read: true,
            ..MessageExpiry::default()
        },
    )
    .await;
    send(
        &pair,
        "after",
        MessageExpiry {
            expires_after_read_seconds: Some(300),
            ..MessageExpiry::default()
        },
    )
    .await;
    send(
        &pair,
        "both",
        MessageExpiry {
            sender_expires_at: Some(time),
            burn_on_read: false,
            expires_after_read_seconds: Some(300),
        },
    )
    .await;

    // Bob's agent, past his store: what arrives is not acknowledged.
    let mut wire: BTreeMap<String, MimiContent> = BTreeMap::new();
    let mut watch = pair.changes.watch_agent(&*pair.bob.agent().lock().await);
    while wire.len() < 3 {
        let (events, _receipt) = pair.bob.agent().lock().await.receive().await.unwrap();
        let progressed = !events.is_empty();
        for event in events {
            if let Event::Message(m) = event {
                let content = MimiContent::decode(&m.application_data).unwrap();
                wire.insert(m.text.clone().unwrap_or_default(), content);
            }
        }
        if wire.len() >= 3 {
            break;
        }
        // A receive that read something may have more to read.
        if progressed {
            continue;
        }
        watch.next("bob's agent to read all three").await;
    }
    let key = ExtensionKey::Text(READ_EXPIRY_KEY.to_owned());
    assert_eq!(wire["burn"].expires, Some(Expiration::Relative(0)));
    assert!(wire["burn"].mimi_extensions.other.is_empty());
    assert_eq!(wire["after"].expires, Some(Expiration::Relative(300)));
    assert!(wire["after"].mimi_extensions.other.is_empty());
    assert_eq!(
        wire["both"].expires,
        Some(Expiration::Absolute(u32::try_from(time / 1000).unwrap()))
    );
    assert_eq!(
        wire["both"].mimi_extensions.other[&key].as_bytes(),
        // array(2), false, unsigned(300) in two bytes
        [0x82, 0xf4, 0x19, 0x01, 0x2c]
    );
}

/// A wait for a message that its time kept from being stored fails with
/// the reason instead of waiting for ever: on a loaded machine,
/// `deletions_survive_a_restart_and_a_failed_save` lost the race to
/// store a message due a second later and sat at 0% CPU (bead
/// mimid-1wgh.177.1.33).
///
/// The minute is this test's bound, not the helper's: before the
/// helper refused, the wait hung, and the panic would have named the
/// timeout instead.
#[tokio::test]
#[should_panic(expected = "a message past its time is never stored")]
async fn a_wait_for_a_message_past_its_time_fails() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    // The clock is the event, as in
    // `a_message_past_its_time_is_not_stored_or_restored`: alice must
    // still send the message before its time, so measure a send of hers
    // first and give this one four of those, at least two seconds, rounded
    // up to the whole second that is sent. A fixed 1.2 s left as little as
    // 0.2 s after that rounding, which a loaded machine overran (bead
    // mimid-1wgh.177.1.36).
    let started = now_ms();
    send(&pair, "first", MessageExpiry::default()).await;
    let took = now_ms().saturating_sub(started);
    let due = (now_ms() + (4 * took).max(2_000)).div_ceil(1000) * 1000;
    send(&pair, "late", at(due)).await;
    let wait = Duration::from_millis(due.saturating_sub(now_ms()) + 1);
    tokio::time::sleep(wait).await; // clock is the event: "late" falls due at `due`
    let waited = tokio::time::timeout(
        Duration::from_secs(60),
        sync_until_stored(&pair.bob, &pair.changes, "late"),
    )
    .await;
    panic!("the wait ended without refusing: {waited:?}");
}

/// §7.21: a room's policy is local: it deletes the messages older than
/// it, counted from their arrival here, and none of the other member's.
#[tokio::test]
async fn a_rooms_policy_deletes_older_messages_here_only() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let key_a = send(&pair, "kept for ten seconds", MessageExpiry::default()).await;
    let key_b = sync_until_stored(&pair.bob, &pair.changes, "kept for ten seconds").await;
    let arrived = pair.bob.state().messages()[&key_b].received_at;
    let seq = pair.bob.last_seq();
    assert!(pair.bob.set_message_expiry(&pair.room_b, Some(10)));
    pair.bob.save().await.unwrap();
    assert_eq!(
        published_since(&pair.bob, seq),
        [Change::RoomChanged(pair.room_b.clone())]
    );
    assert_eq!(
        pair.bob.state().rooms()[&pair.room_b].message_expiry_seconds,
        Some(10)
    );
    assert_eq!(pair.bob.next_expiry(), Some(arrived + 10_001));
    assert!(pair.bob.expire_due(arrived + 10_000).is_empty());
    assert_eq!(pair.bob.expire_due(arrived + 10_001), [key_b]);
    assert!(pair.alice.state().messages().contains_key(&key_a));
    assert_eq!(
        pair.alice.state().rooms()[&pair.room_a].message_expiry_seconds,
        None
    );
    // 0 and None are both off.
    assert!(pair.bob.set_message_expiry(&pair.room_b, Some(0)));
    assert_eq!(
        pair.bob.state().rooms()[&pair.room_b].message_expiry_seconds,
        None
    );
    assert!(!pair.bob.set_message_expiry("no such room", Some(5)));
}

/// §7.23: the deadlines are in the database: a deletion that fell due
/// while the store was stopped happens at the next start, one due later
/// keeps its time, and a deletion whose save failed comes back at the
/// restart and is made again.
#[tokio::test]
async fn deletions_survive_a_restart_and_a_failed_save() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let Pair {
        alice,
        bob,
        bob_saves,
        room_a,
        changes,
        ..
    } = pair(&server, dir.path()).await;
    // "soon" is deleted a second after bob reads it, at a read time the
    // test sets once the message is stored. A deadline of the sender's
    // would have to be far enough off for the message to reach bob
    // first, and a sync past it never stores the message, which a
    // loaded machine made happen (beads mimid-1wgh.177.1.33,
    // mimid-67e0.4). "later" is a day off, past any run of the test.
    let later = (now_ms() + 86_400_000) / 1000 * 1000;
    alice
        .send_with(alice.new_key(), &room_a, "later", &[], at(later))
        .await
        .unwrap();
    alice.save().await.unwrap();
    sync_until_stored(&bob, &changes, "later").await;
    let after_read = MessageExpiry {
        expires_after_read_seconds: Some(1),
        ..MessageExpiry::default()
    };
    alice
        .send_with(alice.new_key(), &room_a, "soon", &[], after_read)
        .await
        .unwrap();
    alice.save().await.unwrap();
    let key_soon = sync_until_stored(&bob, &changes, "soon").await;
    let read = now_ms();
    assert!(bob.mark_read(&key_soon, read).starts_expiry());
    bob.save().await.unwrap();
    let soon = read + 1_000;
    assert_eq!(bob.next_expiry(), Some(soon));
    drop((bob, bob_saves));

    // Stopped past "soon". Here the clock is the event: bob's store is
    // dropped, so nothing will be published until it opens again. One
    // sleep to the deadline, not a loop around it.
    let wait = Duration::from_millis(soon.saturating_sub(now_ms()) + 1);
    tokio::time::sleep(wait).await; // clock is the event: "soon" expires at `soon`
    let (bob, saves) = open(&server, BOB, dir.path()).await;
    assert!(key_of(&bob, "soon").is_some(), "nothing ran while stopped");
    assert!(bob.next_expiry().is_some_and(|at| at <= now_ms()));
    assert_eq!(bob.expire_now().await.unwrap(), 1, "overdue at start");
    assert_eq!(key_of(&bob, "soon"), None);
    assert_eq!(bob.next_expiry(), Some(later));

    // The save of a deletion fails, then a crash.
    saves.0.store(true, Ordering::SeqCst);
    let key = key_of(&bob, "later").unwrap();
    assert_eq!(bob.expire_due(later), std::slice::from_ref(&key));
    assert!(bob.save().await.is_err());
    drop((bob, saves));
    let (bob, _saves) = open(&server, BOB, dir.path()).await;
    assert_eq!(key_of(&bob, "later"), Some(key.clone()), "not written");
    assert_eq!(bob.next_expiry(), Some(later));
    assert_eq!(bob.expire_due(later), [key]);
    bob.save().await.unwrap();
    drop(bob);
    let (bob, _saves) = open(&server, BOB, dir.path()).await;
    assert_eq!(key_of(&bob, "later"), None);
    assert_eq!(rows_with(&bob, "later"), 0);
}

/// Sends `text` from alice with an attachment of `content`, saved, and
/// waits until bob stored it: alice's key and upload, bob's key and blob.
async fn send_file(pair: &Pair, text: &str, content: &[u8]) -> (Key, String, Key, String) {
    let upload = pair.alice.put_blob(content).unwrap().id.to_string();
    let key_a = pair.alice.new_key();
    pair.alice
        .send_with(
            key_a.clone(),
            &pair.room_a,
            text,
            &[OutgoingFile::new(&upload, "text/plain", "a.txt")],
            MessageExpiry::default(),
        )
        .await
        .unwrap();
    pair.alice.save().await.unwrap();
    let key_b = sync_until_stored(&pair.bob, &pair.changes, text).await;
    let received = pair.bob.state().messages()[&key_b].attachments[0]
        .blob_id
        .clone();
    assert!(pair.bob.blobs().unwrap().get(&received).unwrap().is_some());
    (key_a, upload, key_b, received)
}

/// Whether `store`'s blob store has blob `id`.
fn has_blob(store: &Store, id: &str) -> bool {
    store.blobs().unwrap().info(id).unwrap().is_some()
}

/// Bead mimid-hehk.291 (regression): a retraction emptied the message's
/// attachments and left their files in the blob store for good. Now the
/// save after it deletes them, at the sender, whose upload the message
/// was sent in, and at the receiver, when the retraction arrives.
#[tokio::test]
async fn a_retracted_messages_attachment_blob_goes_after_the_save() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let (key_a, upload, key_b, received) = send_file(&pair, "retracted", b"taken back").await;
    let kept = send_file(&pair, "kept", b"stays").await;

    pair.alice.retract(&key_a).await.unwrap();
    pair.alice.save().await.unwrap();
    assert!(!has_blob(&pair.alice, &upload), "the sender's file stayed");

    let mut watch = pair.changes.watch(&pair.bob);
    watch
        .until("bob to apply the retraction", async || {
            pair.bob.sync().await.unwrap();
            match pair.bob.state().messages()[&key_b].deleted {
                Some(_) => common::Outcome::Ready(()),
                None => common::Outcome::Waiting,
            }
        })
        .await;
    assert!(
        !has_blob(&pair.bob, &received),
        "the receiver's file stayed"
    );
    assert!(has_blob(&pair.alice, &kept.1) && has_blob(&pair.bob, &kept.3));
}

/// Bead mimid-hehk.291 (regression): a message deleted here left its
/// attachments' files in the blob store for good. Now the save after
/// the deletion deletes a received one; the user's own upload stays its
/// hour (RFC 8620 §6), as a deleted chat's does, for the sweep.
#[tokio::test]
async fn a_deleted_messages_attachment_blob_goes_after_the_save() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let (key_a, upload, key_b, received) = send_file(&pair, "deleted", b"deleted here").await;

    assert!(pair.bob.delete_message(&key_b).is_some());
    pair.bob.save().await.unwrap();
    assert!(!has_blob(&pair.bob, &received), "the received file stayed");

    assert!(pair.alice.delete_message(&key_a).is_some());
    pair.alice.save().await.unwrap();
    assert!(has_blob(&pair.alice, &upload), "an upload keeps its hour");
}

/// Queues a retraction of `key` with the content the message holds, as
/// [`Store::retract`] does while the provider cannot be reached (bead
/// mimid-7n7n.30), after making its body, a revision and its kept frank
/// name `marker`, and retracting the record. The record holds nothing of
/// the marker then: only the queued change does.
fn queue_retraction(store: &Store, key: &Key, marker: &str) {
    use mimid_agent_store::queued::{Content, QueuedChange, Undo};
    use mimid_agent_store::record::Revision;
    use mimid_agent_store::report::KeptFrank;

    let mut state = store.state();
    let message = state.message_mut(key).expect("the message to retract");
    message.body = format!("{marker} body");
    message.edit_history = vec![Revision {
        body: format!("{marker} history"),
        body_type: message.body_type,
        edited_at: 1,
    }];
    message.kept_frank = Some(KeptFrank {
        room: message.room.clone(),
        message: format!("{marker} frank"),
        unverified: false,
    });
    let before = Content::of(message);
    assert!(state.retract_message(key, 2_000));
    state.queue_change(QueuedChange {
        mimi_id: Octets([7; 32]),
        message: key.clone(),
        undo: Undo::Retraction {
            before: Box::new(before),
            pending_attachments: Vec::new(),
        },
    });
}

/// How many rows of `store`'s database hold `text` in their record.
fn rows_holding(store: &Store, text: &str) -> i64 {
    let database = rusqlite::Connection::open(store.database_path()).unwrap();
    let mut rows = 0;
    for table in [
        "meta",
        "rooms",
        "people",
        "clients",
        "messages",
        "bans",
        "read_positions",
        "pending_attachments",
        "tombstones",
    ] {
        rows += database
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE instr(record, ?1) > 0"),
                [text],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
    }
    rows
}

/// Whether `store`'s database has the meta row `key`.
fn has_meta_row(store: &Store, key: &str) -> bool {
    let database = rusqlite::Connection::open(store.database_path()).unwrap();
    database
        .query_row("SELECT count(*) FROM meta WHERE key = ?1", [key], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
        > 0
}

/// What a queued retraction's content must do once its message is gone
/// (bead mimid-hehk.26): no queued change, no `queuedChanges` row, no
/// body, revision or kept frank left anywhere in the database, and no
/// attachment kept by the queue.
fn assert_queued_retraction_gone(store: &Store, marker: &str, blob_id: &str) {
    assert!(store.state().queued_changes.is_empty());
    assert!(!store.referenced_blobs().contains(blob_id));
    assert!(!has_meta_row(store, "queuedChanges"));
    assert_eq!(rows_holding(store, marker), 0);
}

/// Bead mimid-hehk.26 (regression): a retraction queued with the
/// message's content kept the body, edit history and kept frank in
/// `mimid.sqlite` after the message expired. The queue entry goes with
/// the message, and with it everything it kept.
#[tokio::test]
async fn a_queued_retractions_content_goes_with_its_expired_message() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let (key_a, upload, _key_b, _received) = send_file(&pair, "expiring", b"expiring").await;
    queue_retraction(&pair.alice, &key_a, "hehk26 expiring");
    assert_eq!(pair.alice.state().queued_changes.len(), 1);
    assert!(
        pair.alice.referenced_blobs().contains(&upload),
        "a queued retraction keeps its attachments' blobs"
    );
    pair.alice.save().await.unwrap();
    assert!(has_meta_row(&pair.alice, "queuedChanges"));

    assert!(pair.alice.expire(&key_a));
    pair.alice.save().await.unwrap();
    assert_queued_retraction_gone(&pair.alice, "hehk26 expiring", &upload);

    // A restart reads no queued change either.
    drop(pair);
    let (alice, _saves) = open(&server, ALICE, dir.path()).await;
    assert_queued_retraction_gone(&alice, "hehk26 expiring", &upload);
}

/// Bead mimid-hehk.26 (regression): the same for a message the user
/// deletes here.
#[tokio::test]
async fn a_queued_retractions_content_goes_with_its_deleted_message() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let (key_a, upload, _key_b, _received) = send_file(&pair, "deleted", b"deleted").await;
    queue_retraction(&pair.alice, &key_a, "hehk26 deleted");
    pair.alice.save().await.unwrap();
    assert!(has_meta_row(&pair.alice, "queuedChanges"));

    assert!(pair.alice.delete_message(&key_a).is_some());
    pair.alice.save().await.unwrap();
    assert_queued_retraction_gone(&pair.alice, "hehk26 deleted", &upload);

    drop(pair);
    let (alice, _saves) = open(&server, ALICE, dir.path()).await;
    assert_queued_retraction_gone(&alice, "hehk26 deleted", &upload);
}

/// Bead mimid-hehk.26 (regression): the same for a chat deleted with a
/// message whose retraction is queued.
#[tokio::test]
async fn a_queued_retractions_content_goes_with_its_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let (key_a, upload, _key_b, _received) = send_file(&pair, "forgotten", b"forgotten").await;
    queue_retraction(&pair.alice, &key_a, "hehk26 forgotten");
    pair.alice.save().await.unwrap();
    assert!(has_meta_row(&pair.alice, "queuedChanges"));

    let forgotten = pair
        .alice
        .forget_room(&pair.room_a)
        .await
        .expect("the room");
    assert!(forgotten.removed.messages.contains(&key_a));
    pair.alice.save().await.unwrap();
    assert_queued_retraction_gone(&pair.alice, "hehk26 forgotten", &upload);

    drop(pair);
    let (alice, _saves) = open(&server, ALICE, dir.path()).await;
    assert_queued_retraction_gone(&alice, "hehk26 forgotten", &upload);
}

/// Sets the time of blob `id`'s file in the blob directory `blobs` to
/// `ago` before now: how old the sweep finds it, without waiting.
fn age_blob(blobs: &Path, id: &str, ago: Duration) {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(blobs.join(id))
        .unwrap();
    file.set_modified(std::time::SystemTime::now() - ago)
        .unwrap();
}

/// Bead mimid-hehk.291 (regression): a file no record names (a crash's
/// leftover, an upload never sent) stayed until an upload needed room.
/// The sweep deletes it once it is older than the hour an upload is
/// kept (RFC 8620 §6), and keeps a younger upload and a file a record
/// names however old.
#[tokio::test]
async fn the_sweep_deletes_old_files_nothing_names_and_keeps_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;
    let (_, _, _, received) = send_file(&pair, "named", b"named by a record").await;
    let orphan = pair
        .bob
        .blobs()
        .unwrap()
        .put(b"left behind")
        .unwrap()
        .id
        .to_string();
    let fresh = pair.bob.put_blob(b"just uploaded").unwrap().id.to_string();
    let hour_and_a_bit = MIN_UNREFERENCED_AGE + Duration::from_secs(60);
    let blobs = dir.path().join("bob-blobs");
    age_blob(&blobs, &orphan, hour_and_a_bit);
    age_blob(&blobs, &received, hour_and_a_bit);

    assert_eq!(pair.bob.sweep_blobs(std::time::SystemTime::now()), 1);
    assert!(!has_blob(&pair.bob, &orphan), "the old orphan stayed");
    assert!(has_blob(&pair.bob, &fresh), "the fresh upload went");
    assert!(has_blob(&pair.bob, &received), "the named file went");
}

/// Bead mimid-hehk.292 (regression): the quota of unreferenced uploads
/// was one for the whole shared blob directory, so one user's uploads
/// within the hour refused every other user's. Now each running user has
/// a share of their own, and the directory's total is that share times
/// the users running: with a share of one blob, alice's upload fills
/// hers and refuses her next, bob's still goes in, and so does that of
/// carol, a third user started after them.
#[tokio::test]
async fn one_users_uploads_leave_the_others_room() {
    use mimid_agent_store::api::BlobAccessError;
    use mimid_agent_store::blobs::{BlobError, BlobQuota};
    const CAROL: &str = "mimi://a.example/u/carol";
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB, CAROL]).await;
    let shared = dir.path().join("blobs");
    let share = BlobQuota::new(1 << 20, 1);
    let open = async |user| {
        let blobs = BlobStore::open(&shared).unwrap().with_quota(share);
        Store::new(agent(&server, user, dir.path()).await, InvitePolicy::Any).with_blobs(blobs)
    };
    let over_quota = |put: Result<_, BlobAccessError>| {
        matches!(put, Err(BlobAccessError::Blob(BlobError::OverQuota)))
    };
    let alice = open(ALICE).await;
    let bob = open(BOB).await;

    alice.put_blob(b"alice's upload").unwrap();
    assert!(
        over_quota(alice.put_blob(b"alice's second")),
        "alice's own share is full"
    );
    bob.put_blob(b"bob's upload")
        .expect("alice's uploads refused bob's");
    assert!(
        over_quota(bob.put_blob(b"bob's second")),
        "bob's share is full"
    );
    let carol = open(CAROL).await;
    carol
        .put_blob(b"carol's upload")
        .expect("the total did not grow with the users running");
}

/// Bead mimid-hehk.323 (regression): a user's uploads were recorded in
/// memory only, so after a restart those from before it counted against
/// the directory's total but not the user's share, and the user could no
/// longer read them. Now they are in the user's `uploads` rows. One
/// upload, a restart and one more must leave the user's share of two
/// with room for the second but not a third: counting the first twice
/// refuses the second, and forgetting it admits the third.
#[tokio::test]
async fn an_upload_counts_against_its_users_share_once_after_a_restart() {
    use mimid_agent_store::api::BlobAccessError;
    use mimid_agent_store::blobs::{BlobError, BlobQuota};
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let shared = dir.path().join("blobs");
    let share = BlobQuota::new(1 << 20, 2);
    let open = async |user| {
        let blobs = BlobStore::open(&shared).unwrap().with_quota(share);
        let store =
            Store::new(agent(&server, user, dir.path()).await, InvitePolicy::Any).with_blobs(blobs);
        store.open_database().await.unwrap();
        store
    };
    let over_quota = |put: Result<_, BlobAccessError>| {
        matches!(put, Err(BlobAccessError::Blob(BlobError::OverQuota)))
    };

    let alice = open(ALICE).await;
    let first = alice.put_blob(b"alice's first").unwrap();
    assert!(alice.may_read_blob(first.id.as_ref()));
    drop(alice);

    // A restart: a new agent and store over the same state directory and
    // blob directory, with no save in between.
    let alice = open(ALICE).await;
    let _bob = open(BOB).await;
    assert!(
        alice.may_read_blob(first.id.as_ref()),
        "the upload from before the restart is no longer the user's"
    );
    alice
        .put_blob(b"alice's second")
        .expect("the upload from before the restart was counted twice");
    assert!(
        over_quota(alice.put_blob(b"alice's third")),
        "the upload from before the restart did not count against the user's share"
    );
}

/// Bead mimid-hehk.24 (regression): an expired ban whose lift sends
/// nothing is removed from the records, and its `BanLifted` is in the
/// feed before the sync's receive fails. The sync stops in its receive
/// with a send held, so a save can run while it is still on its way;
/// the change must be there, and a later successful sync must not make
/// it again.
#[tokio::test]
async fn an_expired_bans_lift_is_recorded_before_the_receive_fails() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;

    // Bob's room no longer holds carol banned, so the expired record is
    // lifted without a request to the provider.
    let key = pair.bob.new_key();
    pair.bob.state().insert_ban(Ban {
        key: key.clone(),
        room: pair.room_b.clone(),
        user: "mimi://a.example/u/carol".to_owned(),
        banned_by: BOB.to_owned(),
        reason: None,
        expires_at: Some(0),
        ext: BTreeMap::new(),
    });

    // A delivery for bob's next receive to fail on, and a message of his
    // own in the outbox whose send can be held, so the sync stops in
    // `receive` after `expire_bans`.
    pair.alice
        .send_with(
            pair.alice.new_key(),
            &pair.room_a,
            "trigger",
            &[],
            MessageExpiry::default(),
        )
        .await
        .unwrap();
    pair.alice.save().await.unwrap();
    pair.bob.provider().fail_next_request(OpKind::Send);
    pair.bob
        .send_with(
            pair.bob.new_key(),
            &pair.room_b,
            "queued",
            &[],
            MessageExpiry::default(),
        )
        .await
        .unwrap();
    let mut held = pair.bob.provider().hold_next(OpKind::Send);
    pair.bob
        .agent()
        .lock()
        .await
        .fail_next(FailPoint::BatchFailure(0));

    let before = pair.bob.last_seq();
    let syncing = pair.bob.sync();
    tokio::pin!(syncing);
    let mut reached = Box::pin(tokio::time::timeout(
        Duration::from_secs(10),
        held.reached(),
    ));
    let mut sync_result = None;
    let mut paused = false;
    tokio::select! {
        result = &mut syncing => sync_result = Some(result),
        reached = &mut reached => {
            reached.expect("the sync to reach its receive");
            paused = true;
        }
    }
    assert!(paused, "the sync ended before its receive: {sync_result:?}");

    // The lift is recorded already, so a save that runs while the
    // receive is still on its way publishes it.
    drop(reached);
    pair.bob.save().await.unwrap();
    let lifted = |changes: &[(u64, Change)]| {
        changes
            .iter()
            .filter(|(_, change)| *change == Change::BanLifted(key.clone()))
            .count()
    };
    let seen = pair.bob.changes_since(before).unwrap();
    assert_eq!(lifted(&seen), 1, "the lift reached the feed: {seen:?}");

    held.release();
    let result = syncing.await;
    assert!(matches!(result, Err(SyncError::Agent(_))), "{result:?}");
    assert!(!pair.bob.state().bans().contains_key(&key), "record lifted");

    // The next successful sync reads the delivery and does not make the
    // lift again.
    let mut watch = pair.changes.watch(&pair.bob);
    watch
        .until("bob to receive the trigger", async || {
            pair.bob.sync().await.unwrap();
            if key_of(&pair.bob, "trigger").is_some() {
                common::Outcome::Ready(())
            } else {
                common::Outcome::Waiting
            }
        })
        .await;
    assert_eq!(
        lifted(&pair.bob.changes_since(before).unwrap()),
        1,
        "no duplicate BanLifted"
    );
}

/// The same for an expired ban the room still holds: lifting it sends
/// the unban, which succeeds just before the sync's receive fails. Its
/// `BanLifted` is in the feed already (bead mimid-hehk.24).
#[tokio::test]
async fn an_expired_bans_successful_unban_is_recorded_before_the_receive_fails() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let pair = pair(&server, dir.path()).await;

    // A second room, for the outbox entry that holds alice's receive
    // below: an entry in the first room would make the unban queue
    // behind it instead of succeeding.
    let other = pair
        .alice
        .create_room(pair.alice.new_key(), "other", &[BOB.to_owned()])
        .await
        .unwrap();
    pair.alice.save().await.unwrap();
    let mut watch = pair.changes.watch(&pair.bob);
    while pair.bob.state().room_of_uri(&other.uri).is_none() {
        pair.bob.sync().await.unwrap();
        if pair.bob.state().room_of_uri(&other.uri).is_some() {
            break;
        }
        watch.again("bob to join the second room").await;
    }

    // A delivery for alice's next receive to fail on.
    let from_bob = pair
        .bob
        .send_with(
            pair.bob.new_key(),
            &pair.room_b,
            "from bob",
            &[],
            MessageExpiry::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        from_bob.delivery,
        mimid_agent_store::record::Delivery::Delivered
    );

    // Alice bans bob with an expiry already past: the ban Commit is
    // accepted and the record is expired at once.
    let key = pair.alice.new_key();
    let (_, outcome) = pair
        .alice
        .ban(key.clone(), &pair.room_a, BOB, None, Some(0))
        .await
        .unwrap();
    assert_eq!(outcome, ActionOutcome::Accepted);
    pair.alice.save().await.unwrap();

    // A message of alice's own in the other room's outbox whose send can
    // be held, so her sync stops in `receive` after `expire_bans` sent
    // the unban in the first room.
    pair.alice.provider().fail_next_request(OpKind::Send);
    pair.alice
        .send_with(
            pair.alice.new_key(),
            &other.key,
            "queued",
            &[],
            MessageExpiry::default(),
        )
        .await
        .unwrap();
    let mut held = pair.alice.provider().hold_next(OpKind::Send);
    pair.alice
        .agent()
        .lock()
        .await
        .fail_next(FailPoint::BatchFailure(0));

    let before = pair.alice.last_seq();
    let syncing = pair.alice.sync();
    tokio::pin!(syncing);
    let mut reached = Box::pin(tokio::time::timeout(
        Duration::from_secs(10),
        held.reached(),
    ));
    let mut sync_result = None;
    let mut paused = false;
    tokio::select! {
        result = &mut syncing => sync_result = Some(result),
        reached = &mut reached => {
            reached.expect("the sync to reach its receive");
            paused = true;
        }
    }
    assert!(paused, "the sync ended before its receive: {sync_result:?}");

    drop(reached);
    pair.alice.save().await.unwrap();
    let lifted = |changes: &[(u64, Change)]| {
        changes
            .iter()
            .filter(|(_, change)| *change == Change::BanLifted(key.clone()))
            .count()
    };
    let seen = pair.alice.changes_since(before).unwrap();
    assert_eq!(lifted(&seen), 1, "the lift reached the feed: {seen:?}");

    held.release();
    let result = syncing.await;
    assert!(matches!(result, Err(SyncError::Agent(_))), "{result:?}");
    assert!(
        !pair.alice.state().bans().contains_key(&key),
        "record lifted"
    );

    // The next sync succeeds (the trigger may be refused as a message
    // from a client the ban removed, which is a problem, not a failed
    // sync) and makes no second lift.
    pair.alice.sync().await.unwrap();
    assert_eq!(
        lifted(&pair.alice.changes_since(before).unwrap()),
        1,
        "no duplicate BanLifted"
    );
}
