//! Received attachments are fetched without the agent's lock (bead
//! mimid-1wgh.177.1.40, plan C; sub-issues S5, S6): a retry of an
//! attachment whose first fetch failed, and the first fetch of one a
//! sync receives, do not keep a user's send waiting.
//!
//! Oracles:
//!
//! - A `FetchAsset` parked before it is sent
//!   (`ProviderHandle::hold_next`) stands for a slow provider: a send
//!   that completes meanwhile did not wait for it.
//! - The records: the message, its attachments, the pending list.
//!
//! A sync dropped while a request or a front end's save is parked loses
//! no change from the feed (bead mimid-hehk.21); the oracle is the feed.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::Outcome;
use mimi_content::{
    AV_METADATA_KEY, AvMediaType, AvMetadata, AvMetadataEntry, Disposition, ExtensionKey,
    Extensions, MimiContent, NestedPart, Part, PartSemantics,
};
use mimid_agent_core::{Agent, AgentConfig, HeldRequest, HostOptions, OutgoingAttachment};
use mimid_agent_store::action::{Outcome as ActionOutcome, OutgoingFile};
use mimid_agent_store::blobs::BlobStore;
use mimid_agent_store::record::{Key, Tombstone};
use mimid_agent_store::retry::PendingAttachment;
use mimid_agent_store::{Change, Frontend, InvitePolicy, Store, SyncError, SyncReport};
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

/// A hang bound, not a latency assertion: the in-process server answers
/// when it answers, and a wait that should end on an event fails after
/// this long, while a loaded machine is not held to a short deadline.
const HANG_BOUND: Duration = Duration::from_secs(60);

struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    changes: common::Changes,
}

/// a.example's stack as in tests/provider_lists.rs.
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

/// `user`'s agent, its state in `dir`/`name`.
async fn agent(server: &Server, user: &'static str, dir: &Path, name: &str) -> Agent {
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

/// bob's store over his agent, the records in the agent's database, the
/// blobs in `dir`/bob-blobs, joining every invite.
async fn open_bob(server: &Server, dir: &Path) -> Arc<Store> {
    let blobs = BlobStore::open(dir.join("bob-blobs")).unwrap();
    let bob = Store::new(agent(server, BOB, dir, "bob").await, InvitePolicy::Any).with_blobs(blobs);
    bob.open_database().await.unwrap();
    Arc::new(bob)
}

/// alice, in a room of hers that bob has joined: alice, the room's URI
/// and the key of bob's record of it.
async fn alice_with_bob(server: &Server, dir: &Path, bob: &Store) -> (Agent, String, Key) {
    bob.agent()
        .lock()
        .await
        .publish_key_packages(2)
        .await
        .unwrap();
    let mut alice = agent(server, ALICE, dir, "alice").await;
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    let mut watch = server.changes.watch(bob);
    let key = watch
        .until("bob to join alice's room", async || {
            bob.sync().await.unwrap();
            match bob.state().room_of_uri(&room) {
                Some(key) => Outcome::Ready(key.clone()),
                None => Outcome::Waiting,
            }
        })
        .await;
    (alice, room, key)
}

/// The key of the message bob stored with `text`, if he has.
fn message_of(bob: &Store, text: &str) -> Option<Key> {
    bob.state()
        .messages()
        .iter()
        .find(|(_, m)| m.body == text)
        .map(|(key, _)| key.clone())
}

/// Syncs bob until he has stored the message with `text`; its key.
async fn sync_until_stored(server: &Server, bob: &Store, text: &str) -> Key {
    let mut watch = server.changes.watch(bob);
    watch
        .until(&format!("bob to store {text:?}"), async || {
            bob.sync().await.unwrap();
            match message_of(bob, text) {
                Some(key) => Outcome::Ready(key),
                None => Outcome::Waiting,
            }
        })
        .await
}

/// A pending entry for `content`, sealed and uploaded, against
/// `message` of room `uri`, due now: what a first fetch that failed in a
/// way that may pass would have left.
async fn pending_entry(bob: &Store, uri: &str, message: &Key, content: &[u8]) -> PendingAttachment {
    let sealed = mimid_agent_core::asset::seal(content).unwrap();
    let url = bob.provider().upload(sealed.stored.clone()).await.unwrap();
    let part = sealed.part(
        url,
        "text/plain".to_owned(),
        "a.txt".to_owned(),
        String::new(),
        0,
    );
    let mut entry = PendingAttachment::new(message.clone(), uri.to_owned(), 1, &part);
    entry.next_try = 0;
    entry
}

/// Puts `content`, sealed, at the server, and an entry for it into bob's
/// pending list, due now, against `message` of room `uri`: what a first
/// fetch that failed in a way that may pass would have left.
async fn pending_for(bob: &Store, uri: &str, message: &Key, content: &[u8]) {
    let entry = pending_entry(bob, uri, message, content).await;
    bob.state().push_pending_attachment(entry);
}

/// Sends a MIMI message with the text `text` and one external part, with
/// AV metadata `metadata`, as `alice` to `uri`.
async fn send_av_message(
    alice: &mut Agent,
    uri: &str,
    text: &str,
    part: mimi_content::ExternalPart,
    metadata: AvMetadata,
) {
    let mut other = BTreeMap::new();
    other.insert(
        ExtensionKey::Uint(AV_METADATA_KEY),
        metadata.encode().unwrap(),
    );
    let content = MimiContent {
        salt: [7; 16],
        replaces: None,
        topic_id: Vec::new(),
        expires: None,
        in_reply_to: None,
        mimi_extensions: Extensions {
            sender_uri: Some(ALICE.to_owned()),
            room_uri: Some(uri.to_owned()),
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
                            content: text.as_bytes().to_vec(),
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
    alice.send_content(uri, &content).await.unwrap();
}

fn av_entry(part_index: u16) -> AvMetadataEntry {
    AvMetadataEntry {
        part_index,
        media_type: AvMediaType::Video,
        width: Some(1920),
        height: Some(1080),
        duration: Some(37_000),
        preview_index: None,
        accessibility_text: Some("two puppies".to_owned()),
        rotation: None,
        other: BTreeMap::new(),
    }
}

/// Moves `alice`'s room `uri` on by one epoch, once she has caught up
/// with `bob`, so the hub refuses as `epochTooOld` the outbox entry bob
/// built at the epoch he is at now when he sends it again (protocol-07
/// §5.4). Woken by the server and alice's stream, never by the clock.
async fn advance_epoch(server: &Server, alice: &mut Agent, uri: &str, bob: &Store) {
    let epoch = bob.agent().lock().await.epoch(uri).unwrap();
    let mut watch = server.changes.watch_agent(alice);
    watch
        .until("alice to catch up with bob's epoch", async || {
            if alice.epoch(uri).is_ok_and(|at| at >= epoch) {
                return Outcome::Ready(());
            }
            let _ = alice.poll().await.unwrap();
            Outcome::Waiting
        })
        .await;
    alice.set_room_subject(uri, "moved on").await.unwrap();
}

/// Bead mimid-1wgh.177.1.40.8 (regression): a user's send does not wait
/// for an attachment the sync is fetching again, because the retry runs
/// without the agent's lock. Before, the retry held it across the fetch.
#[tokio::test]
async fn a_send_completes_while_a_retry_fetch_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let (mut alice, uri, room) = alice_with_bob(&server, dir.path(), &bob).await;

    alice.send_text(&uri, "for a file").await.unwrap();
    let message = sync_until_stored(&server, &bob, "for a file").await;
    pending_for(&bob, &uri, &message, b"a file").await;

    let mut held = bob.provider().hold_next(OpKind::FetchAsset);
    let syncing = tokio::spawn({
        let bob = Arc::clone(&bob);
        async move { bob.sync().await }
    });
    tokio::time::timeout(HANG_BOUND, held.reached())
        .await
        .expect("the sync to fetch the attachment again");
    tokio::time::timeout(HANG_BOUND, bob.send(bob.new_key(), &room, "now", &[]))
        .await
        .expect("the send waited for the held retry")
        .unwrap();
    held.release();
    let report = tokio::time::timeout(HANG_BOUND, syncing)
        .await
        .expect("the sync")
        .unwrap()
        .unwrap();
    assert_eq!(report.attachments_retried, 1, "{:?}", report.problems);
    assert_eq!(bob.pending_attachments(), 0);
    assert_eq!(bob.state().messages()[&message].attachments.len(), 1);
}

/// A file of `content`.
fn file(content: &[u8]) -> OutgoingAttachment {
    OutgoingAttachment {
        content: content.to_vec(),
        content_type: "text/plain".to_owned(),
        filename: "a.txt".to_owned(),
    }
}

/// Has alice send `text` with a file of `content`, and syncs bob, in a
/// task, until he has stored it, with his first fetch of a received
/// attachment held; returns once the fetch is held, the sync then between
/// its two phases, without the agent's lock. The task gives the report
/// of the sync that stored the message.
async fn sync_held_at_the_fetch(
    server: &Server,
    bob: &Arc<Store>,
    alice: &mut Agent,
    uri: &str,
    text: &'static str,
    content: &[u8],
) -> (Syncing, HeldRequest) {
    let mut held = bob.provider().hold_next(OpKind::FetchAsset);
    alice
        .send_message(uri, text, &[file(content)])
        .await
        .unwrap();
    let syncing = tokio::spawn({
        let bob = Arc::clone(bob);
        let mut watch = server.changes.watch(&bob);
        async move {
            loop {
                let report = bob.sync().await?;
                if message_of(&bob, text).is_some() {
                    return Ok(report);
                }
                watch.again("bob to store the message with a file").await;
            }
        }
    });
    tokio::time::timeout(HANG_BOUND, held.reached())
        .await
        .expect("the sync to fetch the attachment");
    (syncing, held)
}

/// A task of [`sync_held_at_the_fetch`].
type Syncing = tokio::task::JoinHandle<Result<SyncReport, SyncError>>;

/// Bead mimid-1wgh.177.1.40.9 (regression): a user's send does not wait
/// for an attachment the sync is receiving, because the sync fetches it
/// between two phases, without the agent's lock. Before, the fetch ran
/// under the lock, inside the round.
#[tokio::test]
async fn a_send_completes_while_a_received_attachment_fetch_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let (mut alice, uri, room) = alice_with_bob(&server, dir.path(), &bob).await;
    let (syncing, held) =
        sync_held_at_the_fetch(&server, &bob, &mut alice, &uri, "with a file", b"a file").await;
    tokio::time::timeout(HANG_BOUND, bob.send(bob.new_key(), &room, "now", &[]))
        .await
        .expect("the send waited for the held fetch")
        .unwrap();
    held.release();
    let report = tokio::time::timeout(HANG_BOUND, syncing)
        .await
        .expect("the sync")
        .unwrap()
        .unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    let message = message_of(&bob, "with a file").expect("the message");
    assert_eq!(bob.state().messages()[&message].attachments.len(), 1);
    assert_eq!(bob.pending_attachments(), 0);
}

/// How many blobs bob's blob store in `dir` holds.
/// The names of the files that appear in `dir` from now on, created or
/// moved in, as inotify reports them. The watch is in place when this
/// returns; a thread of its own reads it, and ends at the first event
/// after the receiver is dropped.
fn appearing(dir: &Path) -> tokio::sync::mpsc::UnboundedReceiver<String> {
    use rustix::fs::inotify::{self, CreateFlags, WatchFlags};

    let fd = inotify::init(CreateFlags::CLOEXEC).unwrap();
    inotify::add_watch(&fd, dir, WatchFlags::CREATE | WatchFlags::MOVED_TO).unwrap();
    let (send, receive) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let mut buffer = [std::mem::MaybeUninit::<u8>::uninit(); 4096];
        let mut reader = inotify::Reader::new(&fd, &mut buffer);
        loop {
            match reader.next() {
                Ok(event) => {
                    let Some(name) = event.file_name() else {
                        continue;
                    };
                    if send.send(name.to_string_lossy().into_owned()).is_err() {
                        return;
                    }
                }
                Err(rustix::io::Errno::INTR) => {}
                Err(error) => panic!("reading the inotify watch: {error}"),
            }
        }
    });
    receive
}

fn blobs_on_disk(dir: &Path) -> usize {
    std::fs::read_dir(dir.join("bob-blobs"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with('s'))
        .count()
}

/// Invariant I6 (bead mimid-1wgh.177.1.40.9): a message bob sends and
/// deletes while a sync fetches between its phases stays deleted. The
/// journal's copy of it came after the round's delivery was read, so the
/// round must not clear its tombstone; the next round brings the copy and
/// the tombstone keeps it out.
#[tokio::test]
async fn a_message_sent_and_deleted_while_a_fetch_is_held_stays_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let (mut alice, uri, room) = alice_with_bob(&server, dir.path(), &bob).await;
    let (syncing, held) =
        sync_held_at_the_fetch(&server, &bob, &mut alice, &uri, "with a file", b"a file").await;
    let mine = tokio::time::timeout(HANG_BOUND, bob.send(bob.new_key(), &room, "mine", &[]))
        .await
        .expect("the send waited for the held fetch")
        .unwrap();
    bob.delete_message(&mine.key).expect("the message sent");
    held.release();
    tokio::time::timeout(HANG_BOUND, syncing)
        .await
        .expect("the sync")
        .unwrap()
        .unwrap();
    for _ in 0..2 {
        bob.sync().await.unwrap();
        assert!(
            message_of(&bob, "mine").is_none(),
            "the deleted message came back"
        );
    }
    assert!(
        !bob.state()
            .tombstones()
            .iter()
            .any(|t| matches!(t, Tombstone::Message { .. })),
        "the tombstone outlived the round that acknowledged the copy"
    );
}

/// What a front end saw of the messages at each save: for each
/// `MessageAdded`, the key and how many attachments the record had; and
/// the keys of every `MessageChanged`.
#[derive(Default)]
struct Seen {
    added: Mutex<Vec<(Key, usize)>>,
    changed: Mutex<Vec<Key>>,
    /// For each message added, whether the user may read every one of
    /// its attachments (`Store::may_read_blob`) before the save.
    readable: Mutex<Vec<bool>>,
}

impl Frontend for Seen {
    fn before_save<'a>(
        &'a self,
        store: &'a Store,
        changes: &'a [Change],
    ) -> Pin<Box<dyn Future<Output = Result<(), mimid_agent_store::FrontendError>> + Send + 'a>>
    {
        for change in changes {
            match change {
                Change::MessageAdded(key) => {
                    let blobs: Vec<String> = store
                        .state()
                        .messages()
                        .get(key)
                        .map(|m| m.attachments.iter().map(|a| a.blob_id.clone()).collect())
                        .unwrap_or_default();
                    let readable = blobs.iter().all(|id| store.may_read_blob(id));
                    self.readable.lock().unwrap().push(readable);
                    self.added.lock().unwrap().push((key.clone(), blobs.len()));
                }
                Change::MessageChanged(key) => self.changed.lock().unwrap().push(key.clone()),
                _ => {}
            }
        }
        Box::pin(async { Ok(()) })
    }
}

/// A received message reaches the front ends once, as one `MessageAdded`
/// whose record already has its attachment, which the IRC front end
/// needs: it renders a message once, when it is added
/// (docs/design/agent-frontends.md §4). Fetched between the sync's
/// phases, the attachment is put in the record in the second. The front
/// ends are told of it before the save that writes it, and the user may
/// read it then (bead mimid-hehk.67): a front end may ask for it at once.
#[tokio::test]
async fn a_received_message_is_added_once_with_its_attachment() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let seen = Arc::new(Seen::default());
    bob.add_frontend(Arc::clone(&seen) as Arc<dyn Frontend>);
    let (mut alice, uri, _) = alice_with_bob(&server, dir.path(), &bob).await;
    alice
        .send_message(&uri, "with a file", &[file(b"a file")])
        .await
        .unwrap();
    let message = sync_until_stored(&server, &bob, "with a file").await;
    bob.sync().await.unwrap();
    let added: Vec<usize> = seen
        .added
        .lock()
        .unwrap()
        .iter()
        .filter(|(key, _)| *key == message)
        .map(|(_, attachments)| *attachments)
        .collect();
    assert_eq!(added, [1], "one MessageAdded, with the attachment");
    assert!(!seen.changed.lock().unwrap().contains(&message));
    assert!(
        seen.readable.lock().unwrap().iter().all(|r| *r),
        "an attachment the user may not read before its save"
    );
}

/// A crash between the sync's phases, after the attachment was fetched
/// into the blob store and before the round's records were written: the
/// journal delivers the message again after the restart, and it is
/// stored once, with its attachment, and the blob store holds the blob
/// once (blobs are content-addressed, so the second fetch puts the same
/// file).
#[tokio::test]
async fn a_crash_between_the_phases_redelivers_without_a_second_blob() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let (mut alice, uri, _) = alice_with_bob(&server, dir.path(), &bob).await;
    assert_eq!(blobs_on_disk(dir.path()), 0);
    let (syncing, held) =
        sync_held_at_the_fetch(&server, &bob, &mut alice, &uri, "crash", b"a file").await;
    // The second phase waits for the agent, which this test holds, once
    // the fetch has put the blob.
    let mut appearing = appearing(&dir.path().join("bob-blobs"));
    let mut syncing = syncing;
    let agent = bob.agent().lock().await;
    held.release();
    // The kernel says when the blob's file is renamed into place. The
    // sync ending is the other outcome: held at the agent before its
    // second phase, it can only end by failing.
    tokio::time::timeout(HANG_BOUND, async {
        loop {
            tokio::select! {
                name = appearing.recv() => {
                    if name.expect("the directory watch ended").starts_with('s') {
                        return;
                    }
                }
                ended = &mut syncing => {
                    panic!("the sync ended before it put the blob: {:?}", ended.map(|r| r.map(drop)))
                }
            }
        }
    })
    .await
    .expect("the fetch to put the blob");
    syncing.abort();
    assert!(syncing.await.unwrap_err().is_cancelled());
    assert!(message_of(&bob, "crash").is_none());
    drop(agent);
    drop(bob);

    let bob = open_bob(&server, dir.path()).await;
    sync_until_stored(&server, &bob, "crash").await;
    bob.sync().await.unwrap();
    let stored: Vec<usize> = bob
        .state()
        .messages()
        .values()
        .filter(|m| m.body == "crash")
        .map(|m| m.attachments.len())
        .collect();
    assert_eq!(stored, [1], "stored once, with its attachment");
    assert_eq!(blobs_on_disk(dir.path()), 1);
    assert_eq!(bob.pending_attachments(), 0);
}

/// Bead mimid-hehk.66 (regression): a blob a sync has fetched between its
/// phases, and no saved record names yet, outlives a save meanwhile that
/// deletes a chat holding the same file. Before, that save took what is in
/// use from the records alone, and the blob, stored before the chat was
/// deleted, went; the sync then saved a message naming a missing blob.
///
/// Oracle: the blob store's file, read after the deleting save, and the
/// message's attachments after the sync.
#[tokio::test]
async fn a_blob_fetched_and_not_yet_saved_outlives_a_deleted_chat_that_held_it() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let (mut alice, uri, _) = alice_with_bob(&server, dir.path(), &bob).await;
    // A second room, holding the file first.
    let other = alice.host_room(&HostOptions::named("s")).await.unwrap();
    alice.invite(&other, BOB).await.unwrap();
    let mut watch = server.changes.watch(&bob);
    let other_key = watch
        .until("bob to join the second room", async || {
            bob.sync().await.unwrap();
            match bob.state().room_of_uri(&other) {
                Some(key) => Outcome::Ready(key.clone()),
                None => Outcome::Waiting,
            }
        })
        .await;
    alice
        .send_message(&other, "first copy", &[file(b"shared")])
        .await
        .unwrap();
    let first_copy = sync_until_stored(&server, &bob, "first copy").await;
    let shared = bob.state().messages()[&first_copy].attachments[0]
        .blob_id
        .clone();

    // The same file again in the first room, then another: the fetch of
    // the second is held, so the sync waits between its phases with the
    // shared file stored again and no record naming it yet.
    let mut first = bob.provider().hold_next(OpKind::FetchAsset);
    alice
        .send_message(&uri, "second copy", &[file(b"shared"), file(b"other")])
        .await
        .unwrap();
    let syncing: Syncing = tokio::spawn({
        let bob = Arc::clone(&bob);
        let mut watch = server.changes.watch(&bob);
        async move {
            loop {
                let report = bob.sync().await?;
                if message_of(&bob, "second copy").is_some() {
                    return Ok(report);
                }
                watch.again("bob to store the second copy").await;
            }
        }
    });
    tokio::time::timeout(HANG_BOUND, first.reached())
        .await
        .expect("the sync to fetch the shared file");
    let mut second = bob.provider().hold_next(OpKind::FetchAsset);
    first.release();
    tokio::time::timeout(HANG_BOUND, second.reached())
        .await
        .expect("the sync to fetch the other file");

    let forgotten = bob.forget_room(&other_key).await.expect("the second room");
    assert!(forgotten.removed.blobs.contains(&shared), "{forgotten:?}");
    bob.save().await.unwrap();
    assert!(
        bob.blobs().unwrap().get(&shared).unwrap().is_some(),
        "the deleting save took the blob the sync had fetched"
    );

    second.release();
    let report = tokio::time::timeout(HANG_BOUND, syncing)
        .await
        .expect("the sync")
        .unwrap()
        .unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    let message = message_of(&bob, "second copy").expect("the message");
    let attachments = bob.state().messages()[&message].attachments.clone();
    assert_eq!(attachments.len(), 2);
    for attachment in &attachments {
        assert!(
            bob.blobs()
                .unwrap()
                .get(&attachment.blob_id)
                .unwrap()
                .is_some(),
            "{attachment:?}"
        );
    }
}

/// A front end whose first save handed a `MessageAdded` parks in
/// [`Frontend::before_save`]: it says so on `reached`, then waits on
/// `release`, which the test drops only after it has dropped the save.
struct ParksAtAdded {
    armed: Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
}

impl Frontend for ParksAtAdded {
    fn before_save<'a>(
        &'a self,
        _store: &'a Store,
        changes: &'a [Change],
    ) -> Pin<Box<dyn Future<Output = Result<(), mimid_agent_store::FrontendError>> + Send + 'a>>
    {
        let parked = if changes.iter().any(|c| matches!(c, Change::MessageAdded(_))) {
            self.armed.lock().unwrap().take()
        } else {
            None
        };
        Box::pin(async move {
            if let Some((reached, release)) = parked {
                let _ = reached.send(());
                let _ = release.await;
            }
            Ok(())
        })
    }
}

/// Whether the feed published `change` after sequence number `since`.
fn published(bob: &Store, since: u64, change: &Change) -> bool {
    bob.changes_since(since)
        .unwrap()
        .iter()
        .any(|(_, c)| c == change)
}

/// Bead mimid-hehk.21 (regression): a sync dropped inside its save (a
/// JMAP client that closed its `POST`, whose handler hyper drops) loses
/// nothing from the feed. The round has put the message in the records;
/// the next save publishes its `MessageAdded`. Before, the save had
/// taken the changes from the feed and the drop discarded them, and the
/// next sync, delivered the message again, found it stored and made no
/// change: no front end was told of it.
///
/// Oracle: the feed (`Store::changes_since`) after the next sync.
#[tokio::test]
async fn a_sync_dropped_in_its_save_still_publishes_the_message() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let (reached_tx, reached) = tokio::sync::oneshot::channel();
    let (release, release_rx) = tokio::sync::oneshot::channel::<()>();
    bob.add_frontend(Arc::new(ParksAtAdded {
        armed: Mutex::new(Some((reached_tx, release_rx))),
    }) as Arc<dyn Frontend>);
    let (mut alice, uri, _) = alice_with_bob(&server, dir.path(), &bob).await;
    let before = bob.last_seq();
    alice.send_text(&uri, "dropped").await.unwrap();
    let syncing = tokio::spawn({
        let bob = Arc::clone(&bob);
        let mut watch = server.changes.watch(&bob);
        async move {
            loop {
                bob.sync().await.unwrap();
                watch.again("bob to receive the message").await;
            }
        }
    });
    tokio::time::timeout(HANG_BOUND, reached)
        .await
        .expect("the save to hand over the MessageAdded")
        .unwrap();
    syncing.abort();
    assert!(syncing.await.unwrap_err().is_cancelled());
    drop(release);
    let message = message_of(&bob, "dropped").expect("the round applied the message");

    bob.sync().await.unwrap();
    assert!(
        published(&bob, before, &Change::MessageAdded(message)),
        "{:?}",
        bob.changes_since(before)
    );
}

/// Bead mimid-hehk.21 (regression): a sync dropped during an attachment
/// retry, after an earlier retry put its attachment in a message's
/// record, loses nothing from the feed: the next save publishes that
/// message's `MessageChanged`. Before, the change was in the sync's own
/// list until the retries ended, and the drop discarded it.
///
/// Oracle: the feed after the next sync.
#[tokio::test]
async fn a_sync_dropped_in_a_retry_still_publishes_what_it_fetched() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let (mut alice, uri, _) = alice_with_bob(&server, dir.path(), &bob).await;
    alice.send_text(&uri, "one").await.unwrap();
    alice.send_text(&uri, "two").await.unwrap();
    let one = sync_until_stored(&server, &bob, "one").await;
    let two = sync_until_stored(&server, &bob, "two").await;
    pending_for(&bob, &uri, &one, b"file one").await;
    pending_for(&bob, &uri, &two, b"file two").await;

    let before = bob.last_seq();
    let mut first = bob.provider().hold_next(OpKind::FetchAsset);
    let syncing = tokio::spawn({
        let bob = Arc::clone(&bob);
        async move { bob.sync().await }
    });
    tokio::time::timeout(HANG_BOUND, first.reached())
        .await
        .expect("the first retry");
    let mut second = bob.provider().hold_next(OpKind::FetchAsset);
    first.release();
    tokio::time::timeout(HANG_BOUND, second.reached())
        .await
        .expect("the second retry");
    syncing.abort();
    assert!(syncing.await.unwrap_err().is_cancelled());
    drop(second);
    assert_eq!(bob.state().messages()[&one].attachments.len(), 1);
    assert!(bob.state().messages()[&two].attachments.is_empty());

    bob.sync().await.unwrap();
    assert!(
        published(&bob, before, &Change::MessageChanged(one)),
        "{:?}",
        bob.changes_since(before)
    );
}

/// Bead mimid-hehk.23 (regression): a message retracted while a retry's
/// fetch of its attachment is on its way stays retracted, without the
/// file, and the fetched blob goes at the sync's save. Before, the
/// retry found the retracted record still there and put the file on it
/// for good: the blob counted as referenced and the IRC attachment list
/// offered it.
///
/// Oracles: the record after the sync, and bob's blob store on disk.
#[tokio::test]
async fn a_message_retracted_while_a_retry_fetch_is_held_stays_without_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let (_alice, uri, room) = alice_with_bob(&server, dir.path(), &bob).await;
    let mine = bob.send(bob.new_key(), &room, "mine", &[]).await.unwrap();
    pending_for(&bob, &uri, &mine.key, b"a file").await;

    let mut held = bob.provider().hold_next(OpKind::FetchAsset);
    let syncing = tokio::spawn({
        let bob = Arc::clone(&bob);
        async move { bob.sync().await }
    });
    tokio::time::timeout(HANG_BOUND, held.reached())
        .await
        .expect("the sync to fetch the attachment again");
    tokio::time::timeout(HANG_BOUND, bob.retract(&mine.key))
        .await
        .expect("the retraction waited for the held retry")
        .unwrap();
    held.release();
    let report = tokio::time::timeout(HANG_BOUND, syncing)
        .await
        .expect("the sync")
        .unwrap()
        .unwrap();
    assert_eq!(report.attachments_retried, 0, "{:?}", report.problems);
    let message = bob.state().messages()[&mine.key].clone();
    assert!(message.deleted.is_some_and(|d| d.for_all), "{message:?}");
    assert!(message.attachments.is_empty(), "{:?}", message.attachments);
    assert_eq!(bob.pending_attachments(), 0);
    assert_eq!(blobs_on_disk(dir.path()), 0, "the fetched blob was kept");
}

/// Bead mimid-hehk.336 (regression): a retraction of a message with an
/// attachment still waiting for a retry is queued, and the hub refuses it
/// (`epochTooOld` after alice moved the room on). The undo gives back the
/// message's earlier content and the entry the retraction took, and the
/// retry the same sync runs claims that entry and fetches the attachment
/// once. Before, only the content came back: the entry stayed gone, so
/// the attachment was never fetched.
///
/// The fetch is held while the undo's state is read, so the test sees the
/// restored entry before the retry takes it; the oracles are the record,
/// the pending list and the blob store.
#[tokio::test]
async fn an_undone_queued_retraction_restores_the_pending_attachment_it_took() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let (mut alice, uri, room) = alice_with_bob(&server, dir.path(), &bob).await;
    let mine = bob.send(bob.new_key(), &room, "mine", &[]).await.unwrap();
    pending_for(&bob, &uri, &mine.key, b"a file").await;
    assert_eq!(bob.pending_attachments(), 1);

    bob.provider().fail_next_request(OpKind::Send);
    let (_, outcome) = bob.retract(&mine.key).await.unwrap();
    assert_eq!(outcome, ActionOutcome::Queued);
    assert_eq!(
        bob.pending_attachments(),
        0,
        "the retraction took the entry"
    );
    assert!(bob.state().messages()[&mine.key].deleted.is_some());

    advance_epoch(&server, &mut alice, &uri, &bob).await;

    let mut held = bob.provider().hold_next(OpKind::FetchAsset);
    let syncing = tokio::spawn({
        let bob = Arc::clone(&bob);
        async move { bob.sync().await }
    });
    tokio::time::timeout(HANG_BOUND, held.reached())
        .await
        .expect("the undo to restore the entry and the retry to claim it");
    {
        let state = bob.state();
        let message = &state.messages()[&mine.key];
        assert_eq!(message.body, "mine", "{message:#?}");
        assert_eq!(message.deleted, None, "{message:#?}");
        assert!(message.attachments.is_empty(), "{message:#?}");
        assert_eq!(state.pending_attachments().len(), 1, "the entry is back");
    }
    held.release();
    let report = tokio::time::timeout(HANG_BOUND, syncing)
        .await
        .expect("the sync")
        .unwrap()
        .unwrap();
    assert_eq!(report.attachments_retried, 1, "{:?}", report.problems);
    let message = bob.state().messages()[&mine.key].clone();
    assert_eq!(message.body, "mine", "{message:#?}");
    assert_eq!(message.deleted, None, "{message:#?}");
    assert_eq!(message.attachments.len(), 1, "{message:#?}");
    assert_eq!(bob.pending_attachments(), 0);
    assert_eq!(blobs_on_disk(dir.path()), 1);

    // Nothing fetches it a second time.
    let held = bob.provider().hold_next(OpKind::FetchAsset);
    let again = tokio::time::timeout(HANG_BOUND, bob.sync()).await;
    assert!(again.is_ok(), "the attachment was fetched again");
    again.unwrap().unwrap();
    drop(held);
    assert_eq!(bob.state().messages()[&mine.key].attachments.len(), 1);
}

/// Bead mimid-hehk.336: an attachment already fetched before the
/// retraction is on the message, not on the pending list; the undo must
/// not put an entry for it back, so the retry does not fetch it again.
/// The held fetch is the oracle: a sync that tries one waits here and
/// times out, while a sync that has nothing to fetch finishes.
#[tokio::test]
async fn an_undone_queued_retraction_does_not_fetch_an_attachment_again() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let (mut alice, uri, room) = alice_with_bob(&server, dir.path(), &bob).await;
    let blob = bob.put_blob(b"a file").unwrap();
    let mine = bob
        .send(
            bob.new_key(),
            &room,
            "mine",
            &[OutgoingFile::new(blob.id, "text/plain", "a.txt")],
        )
        .await
        .unwrap();
    assert_eq!(mine.attachments.len(), 1, "{mine:#?}");
    assert_eq!(bob.pending_attachments(), 0);

    bob.provider().fail_next_request(OpKind::Send);
    let (_, outcome) = bob.retract(&mine.key).await.unwrap();
    assert_eq!(outcome, ActionOutcome::Queued);
    assert!(bob.state().messages()[&mine.key].attachments.is_empty());
    advance_epoch(&server, &mut alice, &uri, &bob).await;

    let held = bob.provider().hold_next(OpKind::FetchAsset);
    let synced = tokio::time::timeout(HANG_BOUND, bob.sync()).await;
    assert!(synced.is_ok(), "the fetched attachment was fetched again");
    synced.unwrap().unwrap();
    drop(held);

    let message = bob.state().messages()[&mine.key].clone();
    assert_eq!(message.body, "mine", "{message:#?}");
    assert_eq!(message.deleted, None, "{message:#?}");
    assert_eq!(message.attachments.len(), 1, "{message:#?}");
    assert_eq!(bob.pending_attachments(), 0);
    assert!(bob.state().queued_changes.is_empty());
}

/// AV metadata hints are read from a received MIMI message by part index
/// and stored on its fetched attachment; invalid AV metadata is ignored
/// without failing the message (decision mimid-1wgh.44.46).
#[tokio::test]
async fn received_attachments_carry_their_av_hints() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let (mut alice, uri, _room) = alice_with_bob(&server, dir.path(), &bob).await;

    let sealed = mimid_agent_core::asset::seal(b"a video").unwrap();
    let url = alice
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
    send_av_message(
        &mut alice,
        &uri,
        "a video",
        part,
        AvMetadata {
            entries: vec![av_entry(2)],
        },
    )
    .await;
    let message = sync_until_stored(&server, &bob, "a video").await;
    let hints = {
        let state = bob.state();
        let attachment = &state.messages()[&message].attachments[0];
        (
            attachment.width,
            attachment.height,
            attachment.duration,
            attachment.alt.clone(),
        )
    };
    assert_eq!(
        hints,
        (
            Some(1920),
            Some(1080),
            Some(37_000),
            Some("two puppies".to_owned())
        )
    );

    // The entry names a part that does not exist: the message and its
    // attachment are stored, and only the hints are lost.
    let sealed = mimid_agent_core::asset::seal(b"bad av").unwrap();
    let url = alice
        .provider_handle()
        .upload(sealed.stored.clone())
        .await
        .unwrap();
    let part = sealed.part(
        url,
        "video/mp4".to_owned(),
        "bad.mp4".to_owned(),
        String::new(),
        0,
    );
    send_av_message(
        &mut alice,
        &uri,
        "bad av",
        part,
        AvMetadata {
            entries: vec![av_entry(99)],
        },
    )
    .await;
    let message = sync_until_stored(&server, &bob, "bad av").await;
    let hints = {
        let state = bob.state();
        let attachment = &state.messages()[&message].attachments[0];
        (
            attachment.width,
            attachment.height,
            attachment.duration,
            attachment.alt.clone(),
        )
    };
    assert_eq!(hints, (None, None, None, None));
}

/// A retry entry keeps the hints of the attachment whose fetch failed,
/// and the attachment it later adds to the message carries them.
#[tokio::test]
async fn a_retried_attachment_keeps_its_av_hints() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = open_bob(&server, dir.path()).await;
    let (mut alice, uri, _room) = alice_with_bob(&server, dir.path(), &bob).await;

    alice.send_text(&uri, "for a retry").await.unwrap();
    let message = sync_until_stored(&server, &bob, "for a retry").await;
    let mut entry = pending_entry(&bob, &uri, &message, b"a file").await;
    entry.width = Some(640);
    entry.height = Some(480);
    entry.duration = Some(9450);
    entry.alt = Some("laughter".to_owned());
    bob.state().push_pending_attachment(entry);

    let report = bob.sync().await.unwrap();
    assert_eq!(report.attachments_retried, 1, "{:?}", report.problems);
    assert_eq!(bob.pending_attachments(), 0);
    let state = bob.state();
    let attachment = &state.messages()[&message].attachments[0];
    assert_eq!(
        (
            attachment.width,
            attachment.height,
            attachment.duration,
            attachment.alt.as_deref()
        ),
        (Some(640), Some(480), Some(9450), Some("laughter"))
    );
}
