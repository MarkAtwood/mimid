//! The account's view of the follower log as the live stream gives it
//! (bead mimid-1wgh.11.3): which Messages a subscription delivers, the
//! Chats `ListChats` lists, the Chat state the `Changed` notice watches,
//! and what deletion and the retention sweep leave.
//!
//! Oracles:
//!
//! - the visibility rules of decisions mimid-1wgh.7.7 and
//!   mimid-1wgh.12.17 (a member sees the events inside its memberships, a
//!   Welcome only its claimant), and the plan of mimid-1wgh.12 §3 "State
//!   strings" for the positions;
//! - receiver-assigned ids (Chat and Message ULIDs, which are random) are
//!   read straight from the database;
//! - FanoutMessages are opaque test bytes written to the store directly:
//!   the projection never decodes them;
//! - `room_metadata` is encoded by hand from the TLS presentation
//!   language (protocol-07 §7.6; RFC 9420 §2.1.2).

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "shared helpers; this test binary uses a subset")]
#[path = "common/notify.rs"]
mod common_notify;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/key_packages.rs"]
mod key_packages;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/live.rs"]
mod live;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{FixedClock, domain, open_hub};
use live::{Listener, Live, Op};
use mimi_mls::ErrorSource;
use mimi_mls::member::{AppDataUpdate, ComponentOp};
use mimi_mls::tls_codec::Serialize;
use mimi_protocol::component_id::ROOM_METADATA;
use mimi_protocol::{IdentifierUri, RichDescription, RoomMetaData, UpdateResult, Utf8String};
use mimid_live::{AckResult, ChatEntry, ProviderMessage, code};
use mimid_server::config::{BaseUrl, Domain};
use mimid_server::follower::Follower;
use mimid_server::hub::Hub;
use mimid_server::hub::fanout::LocalDelivery;
use mimid_server::store::{
    AcceptedKind, BearerToken, ConsentDecision, ConsentKey, FanoutKind, MetadataUpdate, NewFanout,
    ReceivedConsent, Store,
};
use mimid_server::stream::{self, StreamOptions};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";
/// A room followed here, hosted by c.example.
const DEN: &str = "mimi://c.example/r/den";
/// Another followed room of c.example.
const PATIO: &str = "mimi://c.example/r/patio";

/// 2023-11-14T22:15:00Z.
const JOINED: u64 = 1_700_000_100_000;
/// 2023-11-14T22:15:00.123Z.
const RECEIVED: u64 = 1_700_000_100_123;
/// 2023-11-14T22:13:20.001Z.
const HUB_TS: u64 = 1_700_000_000_001;

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    hub: Arc<Hub>,
    base: String,
    follower: Arc<Follower>,
    alice_token: BearerToken,
    bob_token: BearerToken,
}

async fn fixture() -> Fixture {
    fixture_with(StreamOptions::default()).await
}

async fn fixture_with(options: StreamOptions) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mimid.sqlite");
    let (store, hub) = open_hub(&path).await;
    let hub = Arc::new(hub);
    let alice_id = store.create_account(&domain(), ALICE, 1).await.unwrap();
    let alice_token = store.issue_token(&alice_id, 2).await.unwrap();
    let bob_id = store.create_account(&domain(), BOB, 3).await.unwrap();
    let bob_token = store.issue_token(&bob_id, 4).await.unwrap();
    let follower = Arc::new(Follower::new(
        domain(),
        store.clone(),
        Arc::new(FixedClock(5)),
    ));
    let listener = Listener::bind().await;
    let app = stream::router(
        &BaseUrl::try_from(listener.base.clone()).unwrap(),
        store.clone(),
        Arc::clone(&hub),
        Arc::clone(&follower),
        options,
    )
    .unwrap();
    let base = listener.serve(app);
    Fixture {
        _dir: dir,
        path,
        store,
        hub,
        base,
        follower,
        alice_token,
        bob_token,
    }
}

fn hub_of(room: &str) -> Domain {
    let host = room
        .strip_prefix("mimi://")
        .and_then(|rest| rest.split('/').next())
        .unwrap();
    Domain::try_from(host.to_owned()).unwrap()
}

/// A FanoutMessage of the opaque `bytes`; distinct bytes are distinct
/// messages.
fn fanout<'a>(bytes: &'a [u8], kind: FanoutKind, welcome_refs: Vec<&'a [u8]>) -> NewFanout<'a> {
    let hash: [u8; 32] = Sha256::digest(bytes).into();
    let mut sender_msg_id = [0; 16];
    sender_msg_id[..6].copy_from_slice(&HUB_TS.to_be_bytes()[2..]);
    sender_msg_id[6..].copy_from_slice(&hash[..10]);
    NewFanout {
        bytes,
        hash,
        message_hash: Sha256::digest([b"inner ", bytes].concat()).into(),
        sender_msg_id,
        hub_timestamp: HUB_TS,
        kind,
        group_id: None,
        welcome_refs,
    }
}

/// A connection as the sqlite3 CLI makes it: foreign keys off.
async fn operator(path: &std::path::Path) -> SqlitePool {
    SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(path)
            .foreign_keys(false),
    )
    .await
    .unwrap()
}

/// The Message ids of `delivered`.
fn ids(delivered: &[(String, Vec<u8>)]) -> Vec<String> {
    delivered.iter().map(|(id, _)| id.clone()).collect()
}

impl Fixture {
    /// Stores an application FanoutMessage of `bytes` in `room`; returns
    /// its seq.
    async fn append(&self, room: &str, received_at: u64, bytes: &[u8]) -> u64 {
        let appended = self
            .store
            .append_fanout(
                room,
                &hub_of(room),
                received_at,
                &[fanout(bytes, FanoutKind::Application, Vec::new())],
            )
            .await
            .unwrap();
        appended.new_seqs[0]
    }

    async fn join(&self, room: &str, user: &str, since_seq: u64, now: u64) {
        assert!(
            self.store
                .add_follower_member(room, &hub_of(room), user, since_seq, now)
                .await
                .unwrap()
        );
    }

    async fn db(&self) -> SqlitePool {
        update::connect(&self.path).await
    }

    async fn chat_id(&self, user: &str, room: &str) -> String {
        let db = self.db().await;
        let id = sqlx::query_scalar(
            "SELECT chat_id FROM follower_chat WHERE user_uri = ? AND room_id = ?",
        )
        .bind(user)
        .bind(room)
        .fetch_one(&db)
        .await
        .unwrap();
        db.close().await;
        id
    }

    async fn message_id(&self, seq: u64) -> String {
        let db = self.db().await;
        let id = sqlx::query_scalar("SELECT message_id FROM follower_event WHERE seq = ?")
            .bind(i64::try_from(seq).unwrap())
            .fetch_one(&db)
            .await
            .unwrap();
        db.close().await;
        id
    }

    /// A claim by alice on `kp_ref`, as a keyMaterial answer leaves one.
    async fn claim(&self, kp_ref: &[u8]) {
        self.claim_by(ALICE, kp_ref, 1).await;
    }

    /// A claim on `user`'s KeyPackage `kp_ref` made at `claimed_at`.
    async fn claim_by(&self, user: &str, kp_ref: &[u8], claimed_at: u64) {
        let db = self.db().await;
        sqlx::query(
            "INSERT INTO key_package_claim \
             (ref, user_uri, client_id, requester, room_id, claimed_at) \
             VALUES (?, ?, 'client', 'mimi://c.example/u/carol', ?, ?)",
        )
        .bind(kp_ref)
        .bind(user)
        .bind(DEN)
        .bind(i64::try_from(claimed_at).unwrap())
        .execute(&db)
        .await
        .unwrap();
        db.close().await;
    }

    async fn alice(&self) -> Live {
        Live::open(&self.base, &self.alice_token.expose_secret()).await
    }

    async fn bob(&self) -> Live {
        Live::open(&self.base, &self.bob_token.expose_secret()).await
    }

    /// `user`'s Messages, from the start, on a new connection: their ids
    /// and the position after them.
    async fn everything(&self, live: Live) -> (Vec<String>, String) {
        let mut live = live;
        let (delivered, state) = live.subscribe(None).await;
        (ids(&delivered), state)
    }

    async fn close(self) {
        drop(self.hub);
        self.store.close().await;
    }
}

/// The Chat state and the Chats of `live`'s account.
async fn chats(live: &mut Live) -> (String, Vec<ChatEntry>) {
    match live.ok(Op::ListChats).await {
        AckResult::ListChats { state, chats } => (state, chats),
        other => panic!("{other:?}"),
    }
}

/// The plan's required regression test (plan of mimid-1wgh.12 §3 "State
/// strings"): a relayed join's membership starts at a seq taken before the
/// request was sent, so it can reveal an event below the client's
/// position. A subscription from that position must still deliver it.
#[tokio::test]
async fn a_join_below_the_position_is_delivered() {
    let f = fixture().await;
    f.join(DEN, ALICE, 1, JOINED).await;
    f.append(DEN, RECEIVED, b"den one").await;
    // alice's relayed update to PATIO: the since seq is taken first...
    let since = f.store.follower_next_seq().await.unwrap();
    // ...then PATIO stores an event she will see, and DEN another...
    let hidden = f.append(PATIO, RECEIVED, b"patio one").await;
    let later = f.append(DEN, RECEIVED, b"den two").await;
    assert!(hidden < later);
    // ...and her client reads its position now.
    let (_, state) = f.everything(f.alice().await).await;
    assert_eq!(state, format!("{later}.1.0"));
    // The hub accepts; the membership is recorded below the position.
    f.join(PATIO, ALICE, since, JOINED).await;

    let mut alice = f.alice().await;
    let (delivered, position) = alice.subscribe(Some(&state)).await;
    assert_eq!(ids(&delivered), [f.message_id(hidden).await]);
    assert_eq!(position, format!("{later}.2.0"));
    // The Chat is new.
    let (_, listed) = chats(&mut alice).await;
    let patio = f.chat_id(ALICE, PATIO).await;
    assert!(
        listed
            .iter()
            .any(|chat| chat.chat_id == patio && chat.room == PATIO && chat.bound),
        "{listed:?}"
    );
    f.close().await;
}

/// Leaving hides later events but keeps the Chat and its Messages
/// (docs/design/binary-live-stream.md §8.1), unbound (findings log F4);
/// rejoining finds the
/// same Chat, bound again.
#[tokio::test]
async fn leaving_keeps_the_chat_and_rejoining_finds_it() {
    let f = fixture().await;
    f.join(DEN, ALICE, 1, JOINED).await;
    let kept = f.append(DEN, RECEIVED, b"before leaving").await;
    let chat_id = f.chat_id(ALICE, DEN).await;
    assert!(
        f.store
            .leave_follower_room(DEN, ALICE, JOINED + 1)
            .await
            .unwrap()
    );
    f.append(DEN, RECEIVED + 1, b"while away").await;
    let (delivered, _) = f.everything(f.alice().await).await;
    assert_eq!(delivered, [f.message_id(kept).await]);
    let mut alice = f.alice().await;
    let (_, listed) = chats(&mut alice).await;
    assert_eq!(
        listed
            .iter()
            .map(|c| (c.chat_id.as_str(), c.room.as_str(), c.bound))
            .collect::<Vec<_>>(),
        [(chat_id.as_str(), DEN, false)]
    );

    let rejoin_since = f.store.follower_next_seq().await.unwrap();
    f.join(DEN, ALICE, rejoin_since, JOINED + 2).await;
    let back = f.append(DEN, RECEIVED + 2, b"after rejoining").await;
    assert_eq!(f.chat_id(ALICE, DEN).await, chat_id);
    let (delivered, _) = f.everything(f.alice().await).await;
    assert_eq!(
        delivered,
        [f.message_id(kept).await, f.message_id(back).await]
    );
    let (_, listed) = chats(&mut alice).await;
    assert_eq!(
        listed
            .iter()
            .map(|c| (c.chat_id.as_str(), c.bound))
            .collect::<Vec<_>>(),
        [(chat_id.as_str(), true)]
    );
    f.close().await;
}

/// A Welcome is delivered only to a user holding a claim on one of its
/// KeyPackageRefs, and it makes that user a member with a Chat (decisions
/// mimid-1wgh.7.7, mimid-1wgh.12.17).
#[tokio::test]
async fn a_welcome_is_delivered_only_to_its_claimant() {
    let f = fixture().await;
    const KP_REF: &[u8] = b"\x20alice's key package reference..";
    f.claim(KP_REF).await;
    f.join(DEN, BOB, 1, JOINED).await;
    let appended = f
        .store
        .append_fanout(
            DEN,
            &hub_of(DEN),
            RECEIVED,
            &[fanout(b"welcome", FanoutKind::Welcome, vec![KP_REF])],
        )
        .await
        .unwrap();
    let welcome = f.message_id(appended.new_seqs[0]).await;
    let mut alice = f.alice().await;
    let (delivered, _) = alice.subscribe(None).await;
    assert_eq!(delivered, [(welcome, b"welcome".to_vec())]);
    let (_, listed) = chats(&mut alice).await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].chat_id, f.chat_id(ALICE, DEN).await);
    assert_eq!(listed[0].room, DEN);
    let (bob, _) = f.everything(f.bob().await).await;
    assert!(bob.is_empty(), "{bob:?}");
    f.close().await;
}

/// `room_metadata` (protocol-07 §7.6) with `room_uri` [`common::ROOM_ID`]
/// and `room_name` "Clubhouse", encoded by hand from the TLS presentation
/// language: each field is a variable-length vector with a one-octet
/// length (RFC 9420 §2.1.2).
const CLUBHOUSE_METADATA: &[u8] = &[
    // room_uri<V>: 22 octets.
    0x16, b'm', b'i', b'm', b'i', b':', b'/', b'/', b'a', b'.', b'e', b'x', b'a', b'm', b'p', b'l',
    b'e', b'/', b'r', b'/', b'o', b'n', b'e', // room_name<V>: 9 octets.
    0x09, b'C', b'l', b'u', b'b', b'h', b'o', b'u', b's', b'e',
    // room_descriptions<V>, room_avatar<V>, room_subject<V>, room_mood<V>:
    // empty.
    0x00, 0x00, 0x00, 0x00,
];

/// As [`CLUBHOUSE_METADATA`], with `room_name` "Lounge" (6 octets).
const LOUNGE_METADATA: &[u8] = &[
    0x16, b'm', b'i', b'm', b'i', b':', b'/', b'/', b'a', b'.', b'e', b'x', b'a', b'm', b'p', b'l',
    b'e', b'/', b'r', b'/', b'o', b'n', b'e', 0x06, b'L', b'o', b'u', b'n', b'g', b'e', 0x00, 0x00,
    0x00, 0x00,
];

/// `room_metadata` for [`common::ROOM_ID`] named "Clubhouse", with a
/// plain-text description in each of `descriptions` (language tag, text).
fn described(descriptions: &[(&str, &str)]) -> Vec<u8> {
    let uri = IdentifierUri::new(common::ROOM_ID).unwrap();
    RoomMetaData {
        room_uri: uri.clone(),
        room_name: Utf8String::new("Clubhouse".to_owned()).unwrap(),
        room_descriptions: descriptions
            .iter()
            .map(|(tag, text)| RichDescription {
                media_type: Vec::new(),
                language_tag: tag.as_bytes().to_vec(),
                description_content: text.as_bytes().to_vec(),
            })
            .collect(),
        room_avatar: uri,
        room_subject: Utf8String::new(String::new()).unwrap(),
        room_mood: Utf8String::new(String::new()).unwrap(),
    }
    .tls_serialize_detached()
    .unwrap()
}

/// Alice commits `metadata` as the room's `room_metadata`, and the hub
/// accepts it.
async fn rename(f: &Fixture, room: &mut update::MemberRoom, metadata: &[u8]) {
    let bundle = room
        .alice_group
        .commit(
            &room.alice,
            &[],
            &[],
            &[AppDataUpdate::Update {
                component_id: ROOM_METADATA,
                update: metadata.to_vec(),
            }],
            |component_id, _current, op| -> Result<Option<Vec<u8>>, ErrorSource> {
                match (component_id, op) {
                    (ROOM_METADATA, ComponentOp::Update(updates)) => {
                        Ok(updates.last().map(|update| update.to_vec()))
                    }
                    _ => Err("unexpected AppDataUpdate".into()),
                }
            },
        )
        .unwrap();
    room.alice_group.merge_pending_commit(&room.alice).unwrap();
    let request = update::commit_request(
        &bundle.commit,
        None,
        &bundle.group_info,
        &room.alice_group.ratchet_tree().unwrap(),
    );
    let response = f
        .hub
        .update(common::ROOM_ID, &domain(), &request)
        .await
        .unwrap();
    assert!(matches!(
        update::response(&response).0,
        UpdateResult::Success { .. }
    ));
}

/// JM-8 re-decided (decisions mimid-1wgh.12.25, mimid-1wgh.11.9): a hosted
/// room's name and descriptions are part of the Chat state while the user
/// is a member and not otherwise, so the state changes exactly when what
/// the user may know of them does (mimid-1wgh.51 for descriptions).
#[tokio::test]
async fn a_hosted_room_rename_moves_the_chat_state_only_for_a_member() {
    let f = fixture().await;
    let decoded = <RoomMetaData as mimi_mls::tls_codec::Deserialize>::tls_deserialize_exact(
        CLUBHOUSE_METADATA,
    )
    .unwrap();
    assert_eq!(decoded.room_name.as_str(), "Clubhouse");

    let mut room = update::member_room(&f.hub, common::ROOM_ID, b"projection-group").await;
    let since = f.store.follower_next_seq().await.unwrap();
    f.join(common::ROOM_ID, ALICE, since, JOINED).await;
    f.join(DEN, ALICE, 1, JOINED).await;
    let mut alice = f.alice().await;
    let (before, _) = chats(&mut alice).await;

    rename(&f, &mut room, CLUBHOUSE_METADATA).await;
    let (named, _) = chats(&mut alice).await;
    assert_ne!(named, before);
    // A description alone moves it too.
    rename(&f, &mut room, &described(&[("en", "Where we meet")])).await;
    let (described_state, _) = chats(&mut alice).await;
    assert_ne!(described_state, named);

    // Out of the room, the name is "" (decision mimid-1wgh.11.9), which
    // moves the state.
    assert!(
        f.store
            .leave_follower_room(common::ROOM_ID, ALICE, JOINED + 1)
            .await
            .unwrap()
    );
    let (out, _) = chats(&mut alice).await;
    assert_ne!(out, described_state);

    // A rename while out changes nothing the user may know, nor the state.
    rename(&f, &mut room, LOUNGE_METADATA).await;
    let (renamed_out, _) = chats(&mut alice).await;
    assert_eq!(renamed_out, out);

    // Rejoining shows the current name and changes the state.
    let since = f.store.follower_next_seq().await.unwrap();
    f.join(common::ROOM_ID, ALICE, since, JOINED + 2).await;
    let (back, _) = chats(&mut alice).await;
    assert_ne!(back, out);
    f.close().await;
}

/// mimid-1wgh.11.6: a change to alice's Chats reaches her subscribed
/// connection as a `Changed` naming Chat, after which `ListChats` gives
/// another state and the Chat unbound.
#[tokio::test]
async fn a_chat_change_is_pushed_as_changed() {
    let f = fixture().await;
    // A hosted room with a name: leaving it clears the name the Chat shows,
    // which moves the Chat state (decision mimid-1wgh.11.9).
    let mut room = update::member_room(&f.hub, common::ROOM_ID, b"push-group").await;
    let since = f.store.follower_next_seq().await.unwrap();
    f.join(common::ROOM_ID, ALICE, since, JOINED).await;
    rename(&f, &mut room, CLUBHOUSE_METADATA).await;
    let mut alice = f.alice().await;
    let (before, _) = chats(&mut alice).await;
    alice.subscribe(None).await;

    let user = mimid_server::follower::relay::LocalUser::authenticated(&domain(), ALICE).unwrap();
    f.follower.leave(&user, common::ROOM_ID).await.unwrap();
    // The notice is the event: no deadline, so a provider that never
    // sends it hangs the test rather than failing it on a slow machine.
    alice.changed("Chat").await;
    let (after, listed) = chats(&mut alice).await;
    assert_ne!(after, before);
    assert!(listed.iter().all(|chat| !chat.bound), "{listed:?}");
    f.close().await;
}

/// findings log F16: a `Position` after new Messages is sent only once a
/// subscription from the earlier position gives them; the position it
/// announces is the one such a subscription reaches, and the Message is
/// among what it delivers.
#[tokio::test]
async fn a_pushed_position_already_shows_the_message() {
    let f = fixture().await;
    let since = f.store.follower_next_seq().await.unwrap();
    f.join(common::ROOM_ID, ALICE, since, JOINED).await;
    let mut alice = f.alice().await;
    let (_, before) = alice.subscribe(None).await;
    f.follower
        .deliver(
            common::ROOM_ID,
            &common_notify::application_fanout(common_notify::T2, common_notify::APPLICATION_1),
            mimid_server::fanout_sequence::Sequences::NONE,
        )
        .await
        .unwrap();
    // The Position is the event.
    let (pushed, announced) = alice.deliveries().await;
    assert_eq!(pushed.len(), 1);
    assert_ne!(announced, before);
    let mut again = f.alice().await;
    let (delivered, reached) = again.subscribe(Some(&before)).await;
    assert_eq!(reached, announced);
    assert_eq!(delivered, pushed);
    f.close().await;
}

/// Bead mimid-1wgh.177.1.27 (clean-room finding S10): a stored message
/// neither moves the Chat state `ListChats` gives nor brings a `Changed`
/// to a subscribed connection. Oracle: docs/design/binary-live-stream.md
/// §7, "Stored messages need no notice: they arrive as `Deliver`s", and
/// its list of what moves the Chat state (a Chat created, bound or
/// unbound, its accepted record, the room's name), which a message is not.
#[tokio::test]
async fn a_stored_message_moves_no_chat_state() {
    let f = fixture().await;
    let since = f.store.follower_next_seq().await.unwrap();
    f.join(common::ROOM_ID, ALICE, since, JOINED).await;
    let mut alice = f.alice().await;
    let (before, _) = chats(&mut alice).await;
    alice.subscribe(None).await;

    for (n, application) in [common_notify::APPLICATION_1, common_notify::APPLICATION_2]
        .into_iter()
        .enumerate()
    {
        f.follower
            .deliver(
                common::ROOM_ID,
                &common_notify::application_fanout(common_notify::T2, application),
                mimid_server::fanout_sequence::Sequences::NONE,
            )
            .await
            .unwrap();
        // Up to this message's Position, with no Changed: a notice from the
        // first message's pass would come before the second's Position,
        // since one task makes the passes in turn.
        let mut delivered = 0;
        loop {
            match alice.next_pushed().await {
                Some(ProviderMessage::Deliver(_)) => delivered += 1,
                Some(ProviderMessage::Position(_)) => break,
                other => panic!("message {n}: expected Deliver or Position, got {other:?}"),
            }
        }
        assert_eq!(delivered, 1, "message {n}");
    }
    let (after, _) = chats(&mut alice).await;
    assert_eq!(after, before);
    f.close().await;
}

/// Bead mimid-1wgh.177.1.39: deleting a stored message, as an operator
/// does by hand (decision mimid-1wgh.83) and the retention sweep does
/// through the same trigger (decision mimid-1wgh.82), neither moves the
/// Chat state `ListChats` gives nor brings a `Changed` to a subscribed
/// connection. Oracle: docs/design/binary-live-stream.md §7, whose list
/// of what moves the Chat state (a Chat created, bound or unbound, its
/// accepted record, the room's name) has no deletion, and §8.1, whose
/// Chat fields (`chatId`, `room`, `bound`, `accepted`) no deletion
/// changes.
#[tokio::test]
async fn a_deleted_message_moves_no_chat_state() {
    let f = fixture().await;
    let since = f.store.follower_next_seq().await.unwrap();
    f.join(common::ROOM_ID, ALICE, since, JOINED).await;
    let doomed = f.append(common::ROOM_ID, RECEIVED, b"doomed").await;
    let mut alice = f.alice().await;
    let (before, _) = chats(&mut alice).await;
    let (delivered, _) = alice.subscribe(None).await;
    assert_eq!(delivered.len(), 1);

    let db = operator(&f.path).await;
    sqlx::query("DELETE FROM follower_event WHERE seq = ?")
        .bind(i64::try_from(doomed).unwrap())
        .execute(&db)
        .await
        .unwrap();
    db.close().await;

    // A deletion wakes no pass; each stored message does. The first pass
    // after the deletion would end with the notice, before the second
    // message's Position.
    for (n, application) in [common_notify::APPLICATION_1, common_notify::APPLICATION_2]
        .into_iter()
        .enumerate()
    {
        f.follower
            .deliver(
                common::ROOM_ID,
                &common_notify::application_fanout(common_notify::T2, application),
                mimid_server::fanout_sequence::Sequences::NONE,
            )
            .await
            .unwrap();
        let mut delivered = 0;
        loop {
            match alice.next_pushed().await {
                Some(ProviderMessage::Deliver(_)) => delivered += 1,
                Some(ProviderMessage::Position(_)) => break,
                other => panic!("message {n}: expected Deliver or Position, got {other:?}"),
            }
        }
        assert_eq!(delivered, 1, "message {n}");
    }
    let (after, _) = chats(&mut alice).await;
    assert_eq!(after, before);
    f.close().await;
}

/// Decision mimid-1wgh.83: rows an operator deletes by hand, while the
/// server runs, not a prefix, a Welcome among them: a subscription from
/// before is `cannotResume`, one from the start delivers what is left,
/// and new traffic gets an id after every id handed out. The plain case
/// is `live_stream::subscribe_from_before_a_deletion_cannot_resume`.
#[tokio::test]
async fn rows_deleted_out_of_band_are_answered_cleanly() {
    let f = fixture().await;
    f.join(DEN, ALICE, 1, JOINED).await;
    let mut seqs = Vec::new();
    for i in 0..6u8 {
        seqs.push(f.append(DEN, RECEIVED, &[b'm', i]).await);
    }
    let mut message_ids = Vec::new();
    for seq in &seqs {
        message_ids.push(f.message_id(*seq).await);
    }
    // A Welcome for alice, with its ref, deleted too.
    const KP_REF: &[u8] = b"\x20alice's key package reference..";
    f.claim(KP_REF).await;
    let welcome = f
        .store
        .append_fanout(
            DEN,
            &hub_of(DEN),
            RECEIVED,
            &[fanout(b"welcome", FanoutKind::Welcome, vec![KP_REF])],
        )
        .await
        .unwrap()
        .new_seqs[0];
    let mut alice = f.alice().await;
    let (_, old) = alice.subscribe(None).await;
    let (old_chat, _) = chats(&mut alice).await;

    // Not a prefix: the second, the newest application message, and the
    // Welcome.
    let db = operator(&f.path).await;
    for seq in [seqs[1], seqs[5], welcome] {
        sqlx::query("DELETE FROM follower_event WHERE seq = ?")
            .bind(i64::try_from(seq).unwrap())
            .execute(&db)
            .await
            .unwrap();
    }
    let refs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM welcome_ref")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(refs, 0, "the Welcome's refs went with it");
    db.close().await;

    let mut alice = f.alice().await;
    let refused = alice
        .refused(Op::Subscribe {
            since: Some(old.clone()),
            after: None,
            from_now: None,
        })
        .await;
    assert_eq!(refused.code, code::CANNOT_RESUME);
    let (left, now) = f.everything(f.alice().await).await;
    assert_ne!(now, old, "a deletion moves the position");
    assert_eq!(
        left,
        [
            message_ids[0].clone(),
            message_ids[2].clone(),
            message_ids[3].clone(),
            message_ids[4].clone()
        ],
        "what is left"
    );
    let (new_chat, _) = chats(&mut alice).await;
    assert_eq!(new_chat, old_chat, "a deletion moves no Chat state");

    // New traffic: its id sorts after every id handed out, the deleted
    // newest included, and a subscription from the new position gives it.
    let seq = f.append(DEN, RECEIVED, b"after").await;
    let new_id = f.message_id(seq).await;
    assert!(
        new_id > message_ids[5],
        "{new_id} after the deleted {}",
        message_ids[5]
    );
    let mut alice = f.alice().await;
    let (delivered, _) = alice.subscribe(Some(&now)).await;
    assert_eq!(ids(&delivered), [new_id]);
    f.close().await;
}

/// Bead mimid-hehk.4: a Subscribe with `after` delivers, in log order,
/// every Message of a Chat it does not name and, in a Chat it names, those
/// whose id sorts after the one given (docs/design/binary-live-stream.md
/// §6.2; findings log F12), now that the bound is in the query: nothing
/// when every Chat is at its last Message, everything when `after` is
/// empty or names an id before every Message, and the same past an id no
/// longer stored. Oracle: the ids read from the database and the order
/// they were appended in.
#[tokio::test]
async fn a_replay_after_delivers_what_follows_each_chat_s_id() {
    use std::collections::BTreeMap;

    let f = fixture().await;
    f.join(DEN, ALICE, 1, JOINED).await;
    f.join(PATIO, ALICE, 1, JOINED).await;
    let mut seqs = Vec::new();
    for (room, bytes) in [
        (DEN, b"d1"),
        (PATIO, b"p1"),
        (DEN, b"d2"),
        (PATIO, b"p2"),
        (DEN, b"d3"),
    ] {
        seqs.push(f.append(room, RECEIVED, bytes).await);
    }
    let mut id = Vec::new();
    for seq in &seqs {
        id.push(f.message_id(*seq).await);
    }
    let (d1, p1, d2, p2, d3) = (&id[0], &id[1], &id[2], &id[3], &id[4]);
    let (den, patio) = (f.chat_id(ALICE, DEN).await, f.chat_id(ALICE, PATIO).await);
    let (all, state) = f.everything(f.alice().await).await;
    assert_eq!(all, id);

    let replay = |after: Vec<(&str, &str)>| {
        let after: BTreeMap<String, String> = after
            .into_iter()
            .map(|(chat, id)| (chat.to_owned(), id.to_owned()))
            .collect();
        async {
            let mut alice = f.alice().await;
            let (delivered, position) = alice.subscribe_with(None, Some(after)).await;
            assert_eq!(position, state, "the position does not depend on after");
            ids(&delivered)
        }
    };
    assert_eq!(replay(vec![]).await, id, "an empty after is everything");
    assert_eq!(
        replay(vec![(&den, "0")]).await,
        id,
        "an id before every Message is everything"
    );
    assert_eq!(
        replay(vec![(&den, d3), (&patio, p2)]).await,
        Vec::<String>::new(),
        "every Chat at its last Message is nothing"
    );
    assert_eq!(
        replay(vec![(&den, d2)]).await,
        [p1.clone(), p2.clone(), d3.clone()],
        "past d2 in den, all of patio"
    );
    assert_eq!(
        replay(vec![(&den, d1), (&patio, p1), ("no such chat", "0")]).await,
        [d2.clone(), p2.clone(), d3.clone()],
        "a Chat id that names no Chat is passed over"
    );
    // An id between two Messages of a Chat, and the same id once deleted:
    // the next of that Chat on.
    assert_eq!(
        replay(vec![(&den, p1)]).await,
        [p1.clone(), d2.clone(), p2.clone(), d3.clone()]
    );
    let db = operator(&f.path).await;
    sqlx::query("DELETE FROM follower_event WHERE seq = ?")
        .bind(i64::try_from(seqs[2]).unwrap())
        .execute(&db)
        .await
        .unwrap();
    db.close().await;
    let (_, state) = f.everything(f.alice().await).await;
    let mut alice = f.alice().await;
    let after = BTreeMap::from([(den.clone(), d2.clone())]);
    let (delivered, position) = alice.subscribe_with(None, Some(after)).await;
    assert_eq!(position, state);
    assert_eq!(
        ids(&delivered),
        [p1.clone(), p2.clone(), d3.clone()],
        "past the deleted d2"
    );
    f.close().await;
}

/// Decision mimid-1wgh.82: the sweep deletes what the hub accepted a
/// retention ago, in batches, from both logs, and nothing newer. Oracle:
/// the counts written here.
#[tokio::test]
async fn the_sweep_deletes_expired_messages_in_batches() {
    use mimid_server::retention::{MESSAGE_SWEEP_BATCH, MessageSweeper};
    use mimid_server::store::{EventKind, NewEvent};
    const RETENTION_MS: u64 = 7 * 24 * 3600 * 1000;
    const NOW: u64 = HUB_TS + RETENTION_MS + 1;
    let f = fixture().await;
    f.join(DEN, ALICE, 1, JOINED).await;
    // More expired than one batch, the last one expired (accepted exactly
    // a retention ago), and two kept.
    let old = usize::try_from(MESSAGE_SWEEP_BATCH).unwrap() + 3;
    let mut bodies: Vec<(Vec<u8>, u64)> = (0..old)
        .map(|i| (format!("old {i}").into_bytes(), HUB_TS))
        .collect();
    bodies.push((b"at the edge".to_vec(), HUB_TS + 1));
    bodies.push((b"just kept".to_vec(), HUB_TS + 2));
    bodies.push((b"new".to_vec(), NOW));
    for (bytes, hub_timestamp) in &bodies {
        let mut message = fanout(bytes, FanoutKind::Application, Vec::new());
        message.hub_timestamp = *hub_timestamp;
        f.store
            .append_fanout(DEN, &hub_of(DEN), RECEIVED, &[message])
            .await
            .unwrap();
    }
    // The hub log: one expired event, one kept, in a room this server
    // hosts (a row of `room` stands for it).
    let db = operator(&f.path).await;
    sqlx::query(
        "INSERT INTO room (room_id, group_id, epoch, group_info, ratchet_tree, created_at) \
         VALUES ('mimi://a.example/r/hall', x'01', 1, x'00', x'00', 0)",
    )
    .execute(&db)
    .await
    .unwrap();
    db.close().await;
    for (hash, accepted_at) in [(&b"h-old"[..], HUB_TS), (&b"h-new"[..], NOW)] {
        f.store
            .append_event(
                &NewEvent {
                    room_id: "mimi://a.example/r/hall",
                    epoch: 1,
                    accepted_at,
                    kind: EventKind::Application,
                    hash,
                },
                &[],
            )
            .await
            .unwrap();
    }
    let before = f.store.event_counts().await.unwrap();
    assert_eq!((before.follower, before.hub), (old as u64 + 3, 2));
    let swept = MessageSweeper::new(
        f.store.clone(),
        Arc::new(FixedClock(NOW)),
        std::time::Duration::from_millis(RETENTION_MS),
    )
    .sweep()
    .await
    .unwrap();
    assert_eq!((swept.follower, swept.hub), (old as u64 + 1, 1));
    let after = f.store.event_counts().await.unwrap();
    assert_eq!((after.follower, after.hub), (2, 1));
    let (left, _) = f.everything(f.alice().await).await;
    assert_eq!(left.len(), 2);
    f.close().await;
}

/// Every claim's (user, ref), in that order.
async fn claims(f: &Fixture) -> Vec<(String, Vec<u8>)> {
    let db = f.db().await;
    let rows = sqlx::query_as("SELECT user_uri, ref FROM key_package_claim ORDER BY user_uri, ref")
        .fetch_all(&db)
        .await
        .unwrap();
    db.close().await;
    rows
}

/// The number of rows `query` counts for `user`.
async fn count_for(db: &SqlitePool, query: &str, user: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(query.to_owned()))
        .bind(user)
        .fetch_one(db)
        .await
        .unwrap()
}

/// The number of rows in `table`.
async fn count_all(db: &SqlitePool, table: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
        .fetch_one(db)
        .await
        .unwrap()
}

/// Bead mimid-hehk.304; decision mimid-1wgh.12.38 as amended 2026-12-12:
/// the message sweep deletes a KeyPackage claim made longer ago than both
/// the longest KeyPackage lifetime (RFC 9420 §7.2,
/// `MAX_KEY_PACKAGE_LIFETIME_SECONDS`) and the retention, unless a stored
/// Welcome names its KeyPackage, so last-resort reuse cannot grow the
/// table for good. A newer claim, and one a stored Welcome still needs
/// for its visibility, stay.
///
/// Oracle: the claim times written here against the cutoffs worked by
/// hand, at the sweep's own edge (made exactly a window ago: expired).
#[tokio::test]
async fn the_sweep_deletes_old_claims_no_stored_welcome_names() {
    use mimi_mls::wire::MAX_KEY_PACKAGE_LIFETIME_SECONDS;
    use mimid_server::retention::MessageSweeper;
    const LIFETIME_MS: u64 = MAX_KEY_PACKAGE_LIFETIME_SECONDS * 1000;
    const NOW: u64 = HUB_TS + 1;
    let f = fixture().await;
    f.join(DEN, ALICE, 1, JOINED).await;
    f.claim_by(ALICE, b"1 old, unnamed", 1).await;
    f.claim_by(ALICE, b"2 old, named", 1).await;
    f.claim_by(ALICE, b"3 at the edge", NOW - LIFETIME_MS).await;
    f.claim_by(ALICE, b"4 just kept", NOW - LIFETIME_MS + 1)
        .await;
    f.store
        .append_fanout(
            DEN,
            &hub_of(DEN),
            RECEIVED,
            &[fanout(
                b"welcome",
                FanoutKind::Welcome,
                vec![&b"2 old, named"[..]],
            )],
        )
        .await
        .unwrap();
    let sweep = |retention_ms: u64| {
        MessageSweeper::new(
            f.store.clone(),
            Arc::new(FixedClock(NOW)),
            Duration::from_millis(retention_ms),
        )
    };
    let refs = |rows: Vec<(String, Vec<u8>)>| -> Vec<Vec<u8>> {
        rows.into_iter().map(|(_, r)| r).collect()
    };

    // A retention longer than the lifetime: the claim must be older
    // than both, so "3 at the edge", past the lifetime only, stays.
    let swept = sweep(2 * LIFETIME_MS).sweep().await.unwrap();
    assert_eq!(swept.claims, 1, "{swept:?}");
    assert_eq!(
        refs(claims(&f).await),
        [&b"2 old, named"[..], b"3 at the edge", b"4 just kept"]
    );

    // A retention shorter than the lifetime: the lifetime decides.
    let swept = sweep(7 * 24 * 3600 * 1000).sweep().await.unwrap();
    assert_eq!(swept.claims, 1, "{swept:?}");
    assert_eq!(
        refs(claims(&f).await),
        [&b"2 old, named"[..], b"4 just kept"],
        "the named claim stays while its Welcome is stored"
    );
    // ... and still shows the Welcome to its claimant.
    let (seen, _) = f.everything(f.alice().await).await;
    assert_eq!(seen.len(), 1, "{seen:?}");
    f.close().await;
}

/// Bead mimid-hehk.304; decision mimid-1wgh.12.38 as amended 2026-12-12:
/// deleting an account deletes the claims on its KeyPackages, and counts
/// them; another user's claims stay.
#[tokio::test]
async fn deleting_an_account_deletes_its_claims() {
    let f = fixture().await;
    f.claim_by(ALICE, b"alice 1", 1).await;
    f.claim_by(ALICE, b"alice 2", 2).await;
    f.claim_by(BOB, b"bob", 3).await;
    let gone = f.store.delete_account(ALICE).await.unwrap().unwrap();
    assert_eq!(gone.claims, 2, "{gone:?}");
    assert_eq!(claims(&f).await, [(BOB.to_owned(), b"bob".to_vec())]);
    f.close().await;
}

/// Bead mimid-hehk.58: `rooms_left` counts the open rooms this provider
/// hosts that the deleted user was still in: not a room with no member,
/// not one the user left, and not another user's.
#[tokio::test]
async fn deleting_an_account_counts_only_the_open_rooms_the_user_was_in() {
    const MINE: &str = "mimi://a.example/r/mine";
    const LEFT: &str = "mimi://a.example/r/left";
    const THEIRS: &str = "mimi://a.example/r/theirs";
    const EMPTY: &str = "mimi://a.example/r/empty";
    let f = fixture().await;
    // Four open hosted rooms. The memberships below decide which of them
    // the deleted user is still in.
    let db = f.db().await;
    for (room, group_id) in [(MINE, 0x11), (LEFT, 0x12), (THEIRS, 0x13), (EMPTY, 0x14)] {
        sqlx::query(
            "INSERT INTO room (room_id, group_id, epoch, group_info, ratchet_tree, created_at) \
             VALUES (?, ?, 1, x'00', x'00', 0)",
        )
        .bind(room)
        .bind(&[group_id][..])
        .execute(&db)
        .await
        .unwrap();
    }
    db.close().await;
    f.join(MINE, ALICE, 1, JOINED).await;
    f.join(LEFT, ALICE, 1, JOINED).await;
    assert!(
        f.store
            .leave_follower_room(LEFT, ALICE, JOINED + 1)
            .await
            .unwrap()
    );
    f.join(THEIRS, BOB, 1, JOINED).await;

    let gone = f.store.delete_account(ALICE).await.unwrap().unwrap();
    assert_eq!(gone.rooms_left, 1, "{gone:?}");
    f.close().await;
}

/// Bead mimid-hehk.57: a local user's follower, Chat, Consent and
/// accepted-request rows are keyed by URI. Deleting the account must take
/// them with it, or the next account created under that URI inherits the
/// old user's rooms, retained messages, consent decisions and asset
/// access. Hosted rooms and their follower log are provider state and
/// stay.
#[tokio::test]
async fn a_recreated_account_inherits_no_chats_messages_or_asset_access() {
    let f = fixture().await;
    f.join(DEN, ALICE, 1, JOINED).await;
    f.join(PATIO, ALICE, 1, JOINED).await;
    f.append(DEN, RECEIVED, b"retained message").await;
    let den_chat = f.chat_id(ALICE, DEN).await;
    let written = f
        .store
        .update_chat_private_metadata(ALICE, &den_chat, |_| {
            Ok::<_, ()>(Some(r#"{"mimi":{"read":true}}"#.to_owned()))
        })
        .await
        .unwrap();
    assert!(matches!(written, MetadataUpdate::Written));

    let key_request = key_packages::request(&key_packages::Ask {
        requesting_user: ALICE,
        credential_identity: ALICE,
        target_user: BOB,
        room_id: DEN,
        required_capabilities: key_packages::NO_REQUIREMENTS,
    });
    // An asset of another user, which membership of DEN would let the
    // old account fetch.
    let mut bob = f.bob().await;
    let url = match bob
        .ok(Op::Upload {
            data: b"bob's asset".to_vec(),
            media_type: None,
        })
        .await
    {
        AckResult::Upload { url, .. } => url,
        other => panic!("{other:?}"),
    };
    drop(bob);

    f.store.delete_account(ALICE).await.unwrap().unwrap();
    let account = f.store.create_account(&domain(), ALICE, 10).await.unwrap();
    let token = f.store.issue_token(&account, 11).await.unwrap();
    let mut new = Live::open(&f.base, &token.expose_secret()).await;

    let (_, listed) = chats(&mut new).await;
    assert!(listed.is_empty(), "{listed:?}");
    let (replayed, _) = new.subscribe(None).await;
    assert!(replayed.is_empty(), "{replayed:?}");

    let error = new
        .refused(Op::FetchAsset {
            room: DEN.to_owned(),
            url,
        })
        .await;
    assert_eq!(error.code, "notFound", "{error:?}");
    assert_eq!(
        error.detail.as_deref(),
        Some("not a member of a followed room"),
        "{error:?}"
    );

    let error = new
        .refused(Op::FetchKeyMaterial {
            room: DEN.to_owned(),
            request: key_request,
        })
        .await;
    assert_eq!(error.code, mimid_live::code::INVALID_ARGUMENTS, "{error:?}");
    assert_eq!(
        error.detail.as_deref(),
        Some("no Chat of this account is bound to roomId"),
        "{error:?}"
    );

    // The old Chat's privateMetadata went with the Chat.
    let db = f.db().await;
    assert_eq!(
        count_for(
            &db,
            "SELECT COUNT(*) FROM chat_private_metadata WHERE chat_id = ?",
            &den_chat,
        )
        .await,
        0
    );
    db.close().await;
    f.close().await;
}

/// Bead mimid-hehk.57: the Consent rows of a deleted user go with the
/// account, so the next account under the URI sees neither the old
/// records nor their state. Received requests and updates addressed to
/// the URI go too.
#[tokio::test]
async fn a_recreated_account_inherits_no_consent() {
    let f = fixture().await;
    let carol = "mimi://c.example/u/carol";
    let outgoing = ConsentKey {
        requester_uri: ALICE,
        target_uri: BOB,
        room_id: None,
    };
    f.store
        .create_consent_record(ALICE, &outgoing, true, None, 1)
        .await
        .unwrap()
        .unwrap();
    let incoming = ConsentKey {
        requester_uri: carol,
        target_uri: ALICE,
        room_id: Some(DEN),
    };
    f.store
        .create_consent_record(ALICE, &incoming, false, Some(ConsentDecision::Revoke), 2)
        .await
        .unwrap()
        .unwrap();
    // One destroyed record, pruned: it leaves the account's floor in
    // consent_pruned. Another destroyed later stays in consent_destroyed.
    let dead = f
        .store
        .create_consent_record(
            ALICE,
            &ConsentKey {
                requester_uri: carol,
                target_uri: ALICE,
                room_id: None,
            },
            false,
            Some(ConsentDecision::Grant),
            3,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(
        f.store
            .destroy_consent_record(ALICE, &dead.id, 4)
            .await
            .unwrap()
    );
    assert_eq!(f.store.prune_consent_destroyed(10).await.unwrap(), 1);
    let dead = f
        .store
        .create_consent_record(
            ALICE,
            &ConsentKey {
                requester_uri: carol,
                target_uri: ALICE,
                room_id: Some(PATIO),
            },
            false,
            Some(ConsentDecision::Grant),
            5,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(
        f.store
            .destroy_consent_record(ALICE, &dead.id, 50)
            .await
            .unwrap()
    );
    let received = ReceivedConsent {
        entry: b"consent entry".to_vec(),
        from_domain: "c.example".to_owned(),
        received_at: 1,
    };
    f.store
        .put_consent_request(
            &ConsentKey {
                requester_uri: carol,
                target_uri: ALICE,
                room_id: None,
            },
            &received,
            10,
        )
        .await
        .unwrap();
    f.store
        .put_consent_update(
            &ConsentKey {
                requester_uri: ALICE,
                target_uri: carol,
                room_id: None,
            },
            ConsentDecision::Revoke,
            &received,
        )
        .await
        .unwrap();
    assert_eq!(f.store.consent_records(ALICE).await.unwrap().len(), 2);
    assert!(f.store.consent_state(ALICE).await.unwrap() > 0);

    f.store.delete_account(ALICE).await.unwrap().unwrap();
    let account = f.store.create_account(&domain(), ALICE, 10).await.unwrap();
    let token = f.store.issue_token(&account, 11).await.unwrap();
    let mut new = Live::open(&f.base, &token.expose_secret()).await;
    match new.ok(Op::ListConsent).await {
        AckResult::ListConsent { state, records } => {
            assert_eq!(state, "0");
            assert!(records.is_empty(), "{records:?}");
        }
        other => panic!("{other:?}"),
    }
    // The old target's revoke no longer answers for the new account.
    assert_eq!(
        f.store.consent_decision(ALICE, carol, DEN).await.unwrap(),
        None
    );

    let db = f.db().await;
    for (query, what) in [
        (
            "SELECT COUNT(*) FROM consent_record WHERE owner_uri = ?",
            "records",
        ),
        (
            "SELECT COUNT(*) FROM consent_destroyed WHERE owner_uri = ?",
            "destroyed records",
        ),
        (
            "SELECT COUNT(*) FROM consent_pruned WHERE owner_uri = ?",
            "pruning floor",
        ),
        (
            "SELECT COUNT(*) FROM consent_request WHERE target_uri = ?",
            "received requests",
        ),
        (
            "SELECT COUNT(*) FROM consent_update WHERE requester_uri = ?",
            "received updates",
        ),
    ] {
        assert_eq!(count_for(&db, query, ALICE).await, 0, "{what}");
    }
    db.close().await;
    f.close().await;
}

/// Bead mimid-hehk.57: exactly the deleted user's URI-keyed rows go;
/// another user's rows and the provider's follower log stay, and
/// key_package_claim keeps the behaviour of bead mimid-hehk.304.
#[tokio::test]
async fn deleting_an_account_removes_only_that_users_uri_keyed_rows() {
    let f = fixture().await;
    let carol = "mimi://c.example/u/carol";
    let mut chats_of = std::collections::BTreeMap::new();
    for user in [ALICE, BOB] {
        f.join(DEN, user, 1, JOINED).await;
        let chat = f.chat_id(user, DEN).await;
        chats_of.insert(user, chat.clone());
        let written = f
            .store
            .update_chat_private_metadata(user, &chat, |_| {
                Ok::<_, ()>(Some(r#"{"mimi":{"read":true}}"#.to_owned()))
            })
            .await
            .unwrap();
        assert!(matches!(written, MetadataUpdate::Written));
        let key = ConsentKey {
            requester_uri: user,
            target_uri: carol,
            room_id: None,
        };
        f.store
            .create_consent_record(user, &key, true, None, 1)
            .await
            .unwrap()
            .unwrap();
        f.store
            .record_accepted(
                user,
                DEN,
                AcceptedKind::Send,
                &[u8::try_from(user.len()).unwrap(); 32],
                b"response",
                1,
            )
            .await
            .unwrap();
        assert_eq!(
            f.store
                .bind_client(
                    user,
                    &format!("{user}/device"),
                    format!("{user} key").as_bytes(),
                    None,
                )
                .await
                .unwrap(),
            mimid_server::store::ClientBinding::Bound
        );
        assert_eq!(
            f.store
                .insert_key_package(&mimid_server::store::NewKeyPackage {
                    client_id: &format!("{user}/device"),
                    user_uri: user,
                    signature_key: format!("{user} key").as_bytes(),
                    reference: format!("{user} ref").as_bytes(),
                    bytes: b"key package",
                    last_resort: false,
                    not_after: 9_000_000_000,
                })
                .await
                .unwrap(),
            mimid_server::store::KeyPackageInsert::Inserted
        );
    }
    f.append(DEN, RECEIVED, b"shared retained message").await;
    f.claim_by(ALICE, b"alice claim", 1).await;
    f.claim_by(BOB, b"bob claim", 2).await;
    let received = ReceivedConsent {
        entry: b"consent entry".to_vec(),
        from_domain: "c.example".to_owned(),
        received_at: 1,
    };
    f.store
        .put_consent_request(
            &ConsentKey {
                requester_uri: carol,
                target_uri: BOB,
                room_id: None,
            },
            &received,
            10,
        )
        .await
        .unwrap();
    f.store
        .put_consent_update(
            &ConsentKey {
                requester_uri: BOB,
                target_uri: carol,
                room_id: None,
            },
            ConsentDecision::Grant,
            &received,
        )
        .await
        .unwrap();

    let db = f.db().await;
    let provider_before = (
        count_all(&db, "follower_room").await,
        count_all(&db, "follower_event").await,
    );
    db.close().await;

    let gone = f.store.delete_account(ALICE).await.unwrap().unwrap();
    assert_eq!(gone.claims, 1, "{gone:?}");
    let alice_hash = [u8::try_from(ALICE.len()).unwrap(); 32];
    assert_eq!(
        f.store
            .accepted_response(ALICE, DEN, AcceptedKind::Send, &alice_hash, 1000)
            .await
            .unwrap(),
        None,
        "the old account's accepted answer is not replayed"
    );
    assert_eq!(f.store.key_package_modseq(ALICE).await.unwrap(), 0);
    assert_eq!(f.store.client_modseq(ALICE).await.unwrap(), 0);

    let db = f.db().await;
    for (query, what) in [
        (
            "SELECT COUNT(*) FROM follower_member WHERE user_uri = ?",
            "memberships",
        ),
        (
            "SELECT COUNT(*) FROM follower_chat WHERE user_uri = ?",
            "Chats",
        ),
        (
            "SELECT COUNT(*) FROM consent_record WHERE owner_uri = ?",
            "consent records",
        ),
        (
            "SELECT COUNT(*) FROM accepted_request WHERE user_uri = ?",
            "accepted requests",
        ),
        (
            "SELECT COUNT(*) FROM key_package_change WHERE user_uri = ?",
            "KeyPackage change state",
        ),
        (
            "SELECT COUNT(*) FROM client_change WHERE user_uri = ?",
            "Client change state",
        ),
    ] {
        assert_eq!(count_for(&db, query, ALICE).await, 0, "alice's {what}");
        assert_eq!(
            count_for(&db, query, BOB).await,
            1,
            "bob's {what} must stay"
        );
    }
    for (user, expected) in [(ALICE, 0), (BOB, 1)] {
        assert_eq!(
            count_for(
                &db,
                "SELECT COUNT(*) FROM chat_private_metadata WHERE chat_id = ?",
                &chats_of[user],
            )
            .await,
            expected,
            "{user}'s private metadata"
        );
    }
    // key_package_claim is not user state: bead mimid-hehk.304 deletes
    // the deleted owner's claims and leaves the others'.
    assert_eq!(
        count_for(
            &db,
            "SELECT COUNT(*) FROM key_package_claim WHERE user_uri = ?",
            ALICE,
        )
        .await,
        0
    );
    assert_eq!(
        count_for(
            &db,
            "SELECT COUNT(*) FROM key_package_claim WHERE user_uri = ?",
            BOB,
        )
        .await,
        1
    );
    // The rooms the provider follows and their log are not the user's.
    assert_eq!(
        (
            count_all(&db, "follower_room").await,
            count_all(&db, "follower_event").await,
        ),
        provider_before
    );
    db.close().await;
    f.close().await;
}

/// `ProviderHello` states `messageRetention` when the options give one
/// (decision mimid-1wgh.82), and leaves it out otherwise. The configured
/// case is also asserted in `live_stream`'s hello.
#[tokio::test]
async fn the_hello_states_the_message_retention() {
    for retention in [Some(604_800), None] {
        let mut options = StreamOptions::default();
        options.message_retention = retention;
        let f = fixture_with(options).await;
        assert_eq!(f.alice().await.hello.message_retention, retention);
        f.close().await;
    }
}

/// Bead mimid-1wgh.177.1.29: every Message stored while subscriptions
/// follow is delivered to each of them without a later write to wake it.
///
/// Writers store Messages in one room concurrently, each announcing its
/// event the way the follower does (after the commit, through
/// [`Follower::appended_sender`]), while more connections than the store
/// has read connections subscribe, and others keep the read pool and the
/// hub's room lock busy with `ListChats`. Nothing is written after the
/// last Message, so a wake-up lost between a write and a subscriber's
/// read leaves that subscriber short for good, and the deadline turns
/// that hang into a failure naming who is short.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stored_messages_reach_every_subscriber_without_a_later_write() {
    /// Accounts subscribed while the writers run.
    const SUBSCRIBERS: usize = 8;
    /// Connections asking `ListChats` over and over meanwhile.
    const PRESSURE: usize = 4;
    const WRITERS: usize = 4;
    const PER_WRITER: usize = 50;
    const TOTAL: usize = WRITERS * PER_WRITER;
    /// Long enough for a loaded machine to catch up (a run has taken
    /// 78 s at a load average of 100, against 2 s idle); only a stall
    /// waits it out.
    const DEADLINE: Duration = Duration::from_secs(300);

    let f = fixture().await;
    let mut tokens = Vec::new();
    for i in 0..SUBSCRIBERS {
        let user = format!("mimi://a.example/u/subscriber{i}");
        let n = u64::try_from(i).unwrap();
        let id = f
            .store
            .create_account(&domain(), &user, 100 + n)
            .await
            .unwrap();
        tokens.push(f.store.issue_token(&id, 200 + n).await.unwrap());
        f.join(DEN, &user, 1, JOINED).await;
    }

    let mut followers = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        let mut live = Live::open(&f.base, &token.expose_secret()).await;
        let (replayed, _) = live.subscribe(None).await;
        assert!(replayed.is_empty(), "{replayed:?}");
        followers.push(tokio::spawn(async move {
            let mut seen = BTreeSet::new();
            let got = tokio::time::timeout(DEADLINE, async {
                while seen.len() < TOTAL {
                    let (delivered, _) = live.deliveries().await;
                    seen.extend(ids(&delivered));
                }
            })
            .await;
            assert!(
                got.is_ok(),
                "subscriber {i} stalled with {} of {TOTAL} Messages",
                seen.len()
            );
            seen
        }));
    }

    // Four connections of alice's: one client bound, so that the
    // account's connection cap (bead mimid-hehk.299) keeps them all.
    f.store
        .bind_client(ALICE, "mimi://a.example/d/spare-0", b"spare-0", None)
        .await
        .unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let mut pressure = Vec::new();
    for _ in 0..PRESSURE {
        let mut live = f.alice().await;
        let done = Arc::clone(&done);
        pressure.push(tokio::spawn(async move {
            while !done.load(Ordering::SeqCst) {
                chats(&mut live).await;
            }
        }));
    }

    let mut writers = Vec::new();
    for w in 0..WRITERS {
        let store = f.store.clone();
        let announce = f.follower.appended_sender();
        writers.push(tokio::spawn(async move {
            for n in 0..PER_WRITER {
                let bytes = format!("writer {w} message {n}").into_bytes();
                let appended = store
                    .append_fanout(
                        DEN,
                        &hub_of(DEN),
                        RECEIVED,
                        &[fanout(&bytes, FanoutKind::Application, Vec::new())],
                    )
                    .await
                    .unwrap();
                for seq in appended.new_seqs {
                    let _ = announce.send((DEN.to_owned(), seq));
                }
            }
        }));
    }
    for writer in writers {
        writer.await.unwrap();
    }

    let db = f.db().await;
    let stored: BTreeSet<String> =
        sqlx::query_scalar("SELECT message_id FROM follower_event WHERE room_id = ?")
            .bind(DEN)
            .fetch_all(&db)
            .await
            .unwrap()
            .into_iter()
            .collect();
    db.close().await;
    assert_eq!(stored.len(), TOTAL);
    for follower in followers {
        assert_eq!(follower.await.unwrap(), stored);
    }
    done.store(true, Ordering::SeqCst);
    for task in pressure {
        task.await.unwrap();
    }
    f.close().await;
}
