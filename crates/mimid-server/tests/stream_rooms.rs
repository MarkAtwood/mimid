//! `CreateRoom`, `Update`, `Send`, `Unbind` and `FetchGroupInfo`
//! (docs/design/binary-live-stream.md §8; beads mimid-1wgh.12.4,
//! mimid-1wgh.12.6 to mimid-1wgh.12.8) over the live stream: alice
//! publishes a KeyPackage, builds a one-member group with mimi-mls, has
//! this server host it, renames it, sends to it and unbinds it.

#![allow(
    clippy::result_large_err,
    reason = "a refused request is the live stream's ErrorMessage, read at once"
)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/group_info.rs"]
mod group_info;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/live.rs"]
mod live;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/logging.rs"]
mod logging;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::sync::Arc;

use common::{
    APP_COMPONENTS, FRANK_AAD_ONLY, FixedClock, HUB_IDENTITY, ROOM_APP_COMPONENTS, SAFE_AAD,
    domain, franking_agent, no_components, open_hub,
};
use live::{Listener, Live, Op};
use mimi_mls::member::{ExternalSender, Member};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::{Identity, KeyPackageKind};
use mimi_protocol::component_id::{FRANKING_AGENT, PARTICIPANT_LIST, ROOM_METADATA};
use mimi_protocol::{FanoutEvent, FanoutMessage, IdentifierUri, RoomMetaData, Utf8String};
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, ROLES_LIST};
use mimid_live::{
    AckResult, ChatEntry, ClientHello, ClientMessage, ErrorMessage, OpKind, ProviderMessage,
    Request, VERSION, code,
};
use mimid_server::admission::{Accounts, AdmissionLimits};
use mimid_server::config::BaseUrl;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::{LocalUser, Relay};
use mimid_server::hub::Hub;
use mimid_server::peer::PeerClient;
use mimid_server::store::BearerToken;
use mimid_server::stream::{self, StreamOptions};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://b.example/u/bob";
const CAROL: &str = "mimi://a.example/u/carol";

struct Fixture {
    _dir: tempfile::TempDir,
    base: String,
    hub: Arc<Hub>,
    key_packages: Arc<KeyPackages>,
    token: BearerToken,
    /// alice's account id.
    account: String,
    /// The database, read to see what a request wrote.
    db: sqlx::SqlitePool,
    store: mimid_server::store::Store,
}

async fn fixture() -> Fixture {
    fixture_with(StreamOptions::default()).await
}

async fn fixture_with(options: StreamOptions) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let hub = Arc::new(hub);
    let key_packages = Arc::new(KeyPackages::new(
        store.clone(),
        domain(),
        Arc::new(FixedClock(key_packages_now())),
    ));
    let follower = Follower::new(domain(), store.clone(), Arc::new(FixedClock(5)))
        .with_key_packages(Arc::clone(&key_packages));
    follower
        .set_relay(Relay::new(
            Arc::clone(&hub),
            PeerClient::new(&domain(), std::collections::BTreeMap::new()).unwrap(),
        ))
        .unwrap();
    let account = store.create_account(&domain(), ALICE, 1).await.unwrap();
    let token = store.issue_token(&account, 2).await.unwrap();
    let listener = Listener::bind().await;
    let app = stream::router(
        &BaseUrl::try_from(listener.base.clone()).unwrap(),
        store.clone(),
        Arc::clone(&hub),
        Arc::new(follower),
        options,
    )
    .unwrap();
    let base = listener.serve(app);
    let db = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}?mode=ro",
        dir.path().join("mimid.sqlite").display()
    ))
    .await
    .unwrap();
    Fixture {
        _dir: dir,
        base,
        hub,
        key_packages,
        token,
        account,
        db,
        store,
    }
}

fn key_packages_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}

/// Unpadded lowercase RFC 4648 §6 base32.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

fn room_metadata(room_id: &str) -> Vec<u8> {
    let uri = IdentifierUri::new(room_id).unwrap();
    RoomMetaData {
        room_uri: uri.clone(),
        room_name: Utf8String::new("Planning".to_owned()).unwrap(),
        room_descriptions: vec![],
        room_avatar: uri,
        room_subject: Utf8String::new(String::new()).unwrap(),
        room_mood: Utf8String::new(String::new()).unwrap(),
    }
    .tls_serialize_detached()
    .unwrap()
}

/// What a group may get wrong, for the refusal cases.
#[derive(Clone, Copy, Default)]
struct Spec<'a> {
    room_id: Option<&'a str>,
    /// The room metadata's room_uri, if not the room ID; `Some("")` leaves
    /// the metadata out (and room_metadata out of app_components).
    metadata_room_uri: Option<&'a str>,
    group_id: Option<&'a [u8]>,
    participants: Option<&'a [&'a [u8]]>,
    /// No roles_list and no base_room_policy: an open room.
    open: bool,
    /// The room ID the base_room_policy names as its parent, if any.
    parent: Option<&'a str>,
    /// The encoded `external_receivers` component
    /// (semiprivatemessage-08 §3), if any.
    external_receivers: Option<&'a [u8]>,
    /// The GroupContext's `required_wire_formats` (mls-extensions-11
    /// §7.1.3), if any.
    required_wire_formats: Option<&'a [u16]>,
}

/// alice's one-member group for `spec`, as (groupInfo, ratchetTree), and
/// the room ID it names. `alice` has published a KeyPackage when `bound`.
fn group(hub: &Hub, alice: &Identity, spec: Spec<'_>) -> (Vec<u8>, Vec<u8>, String) {
    let (group_info, tree, room_id, _) = group_member(hub, alice, spec);
    (group_info, tree, room_id)
}

/// As [`group`], with alice's group, to go on using it.
fn group_member(hub: &Hub, alice: &Identity, spec: Spec<'_>) -> (Vec<u8>, Vec<u8>, String, Member) {
    let room_id = spec.room_id.map_or_else(
        || format!("mimi://a.example/r/{}", base32(&rand16())),
        str::to_owned,
    );
    let key = *hub.signature_public_key();
    let senders = [ExternalSender {
        signature_key: key.to_vec(),
        identity: HUB_IDENTITY.to_vec(),
    }];
    let without_metadata = spec.metadata_room_uri == Some("");
    let mut app_components = if without_metadata {
        app_components_without_room_metadata()
    } else {
        ROOM_APP_COMPONENTS.to_vec()
    };
    if spec.external_receivers.is_some() {
        // A component with state in the GroupContext must be listed
        // (mls-extensions-11 §5).
        let mut ids = app_components[1..].to_vec();
        ids.extend(mimi_mls::wire::EXTERNAL_RECEIVERS_COMPONENT.to_be_bytes());
        app_components = [vec![u8::try_from(ids.len()).unwrap()], ids].concat();
    }
    let mut components = vec![
        (APP_COMPONENTS, app_components),
        (SAFE_AAD, FRANK_AAD_ONLY.to_vec()),
        (FRANKING_AGENT, franking_agent(&key, HUB_IDENTITY)),
        // alice as a member (role 2); room_metadata updates need no
        // capability at the hub (decision mimid-1wgh.6.2), so she may
        // rename the room.
        (
            PARTICIPANT_LIST,
            update::members_list(spec.participants.unwrap_or(&[ALICE.as_bytes()]))
                .tls_serialize_detached()
                .unwrap(),
        ),
    ];
    if !without_metadata {
        components.push((
            ROOM_METADATA,
            room_metadata(spec.metadata_room_uri.unwrap_or(&room_id)),
        ));
    }
    if let Some(external_receivers) = spec.external_receivers {
        components.push((
            mimi_mls::wire::EXTERNAL_RECEIVERS_COMPONENT,
            external_receivers.to_vec(),
        ));
    }
    // The hub requires a base_room_policy by default (bead mimid-jf20).
    if !spec.open {
        components.push((ROLES_LIST, update::roles_list()));
        components.push((
            BASE_ROOM_POLICY,
            spec.parent
                .map_or_else(common::base_room_policy, common::child_room_policy),
        ));
    }
    let group_id = spec
        .group_id
        .map_or_else(|| rand16().to_vec(), <[u8]>::to_vec);
    let mut group = if spec.external_receivers.is_some() {
        Member::create_with_leaf_components(
            alice,
            &group_id,
            &senders,
            &components,
            &[mimi_mls::wire::EXTERNAL_RECEIVERS_COMPONENT],
        )
    } else {
        Member::create_requiring(
            alice,
            &group_id,
            &senders,
            &components,
            spec.required_wire_formats.unwrap_or(&[]),
        )
    }
    .unwrap();
    let bundle = group.commit(alice, &[], &[], &[], no_components).unwrap();
    group.merge_pending_commit(alice).unwrap();
    let tree = group.ratchet_tree().unwrap();
    (bundle.group_info, tree, room_id, group)
}

fn rand16() -> [u8; 16] {
    mimi_mls::label::random_array::<16>().unwrap()
}

impl Fixture {
    async fn alice(&self, bound: bool) -> Identity {
        let alice =
            Identity::generate(ALICE.as_bytes(), mimi_mls::Store::open_in_memory().unwrap())
                .unwrap();
        if bound {
            self.key_packages
                .upload_key_package(
                    &LocalUser::authenticated(&domain(), ALICE).unwrap(),
                    &alice.key_package(KeyPackageKind::OneTime).unwrap(),
                )
                .await
                .unwrap();
        }
        alice
    }

    async fn live(&self) -> Live {
        Live::open(&self.base, &self.token.expose_secret()).await
    }

    async fn create(
        &self,
        live: &mut Live,
        group_info: &[u8],
        tree: &[u8],
        room_id: &str,
    ) -> Result<AckResult, ErrorMessage> {
        live.call(Op::CreateRoom {
            room: room_id.to_owned(),
            group_info: group_info.to_vec(),
            ratchet_tree: tree.to_vec(),
        })
        .await
    }

    /// A token of carol's, a second local user, with an account of her
    /// own.
    async fn carol(&self) -> BearerToken {
        let account = self
            .store
            .create_account(&domain(), CAROL, 1)
            .await
            .unwrap();
        self.store.issue_token(&account, 2).await.unwrap()
    }

    /// The hosted room's current name, as the hub holds it.
    async fn room_name(&self, room_id: &str) -> String {
        self.hub
            .room_texts([room_id])
            .await
            .get(room_id)
            .map(|texts| texts.name.clone())
            .unwrap_or_default()
    }
}

/// A read-write connection to the fixture's database, for simulating a
/// crash between the hub's writes and the writes that finish a
/// Room/create.
async fn writable(f: &Fixture) -> sqlx::SqlitePool {
    sqlx::SqlitePool::connect(&format!(
        "sqlite://{}",
        f._dir.path().join("mimid.sqlite").display()
    ))
    .await
    .unwrap()
}

/// The account's Chats, with the Chat state.
async fn chats(live: &mut Live) -> (String, Vec<ChatEntry>) {
    match live.ok(Op::ListChats).await {
        AckResult::ListChats { state, chats } => (state, chats),
        other => panic!("{other:?}"),
    }
}

/// The ids and FanoutMessages of every Message of the account, in the
/// order they were stored, as a subscription from the start delivers
/// them.
async fn messages(f: &Fixture) -> Vec<(String, Vec<u8>)> {
    f.live().await.subscribe(None).await.0
}

fn assert_invalid(answer: Result<AckResult, ErrorMessage>, why: &str) -> ErrorMessage {
    match answer {
        Err(error) if error.code == code::INVALID_ARGUMENTS => error,
        other => panic!("{why}: expected invalidArguments, got {other:?}"),
    }
}

#[tokio::test]
async fn a_one_member_group_becomes_a_hosted_room_and_a_bound_chat() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
    let created = f.create(&mut live, &group_info, &tree, &room_id).await;
    let Ok(AckResult::CreateRoom { chat_id }) = created else {
        panic!("{created:?}");
    };
    assert_eq!(f.hub.public_state(&room_id).await.unwrap().epoch, 1);

    let (_, list) = chats(&mut live).await;
    let chat = list.iter().find(|c| c.chat_id == chat_id).unwrap();
    assert_eq!(chat.room, room_id);
    assert!(chat.bound);
    assert_eq!(f.room_name(&room_id).await, "Planning");

    // The same request again is answered from the accepted-request
    // record with the same Chat, not by making a second room or Chat
    // (bead mimid-hehk.269; findings log F11).
    let replayed = f.create(&mut live, &group_info, &tree, &room_id).await;
    assert_eq!(
        replayed,
        Ok(AckResult::CreateRoom {
            chat_id: chat_id.clone()
        })
    );
    let (_, list) = chats(&mut live).await;
    assert_eq!(list.iter().filter(|c| c.room == room_id).count(), 1);

    // Different bytes for the same room are not the accepted request:
    // the hub still refuses the room as in use.
    let (other_info, other_tree, _) = group(
        &f.hub,
        &alice,
        Spec {
            room_id: Some(&room_id),
            ..Spec::default()
        },
    );
    assert_invalid(
        f.create(&mut live, &other_info, &other_tree, &room_id)
            .await,
        "the same room with another group",
    );
    let (_, list) = chats(&mut live).await;
    assert_eq!(list.iter().filter(|c| c.room == room_id).count(), 1);
    assert_eq!(f.store.rooms().await.unwrap().len(), 1, "one hosted room");
    let accepted: i64 = sqlx::query_scalar("SELECT count(*) FROM accepted_request")
        .fetch_one(&f.db)
        .await
        .unwrap();
    assert_eq!(accepted, 1, "one accepted Room/create");
}

/// Bead mimid-hehk.269: an accepted Room/create whose replay row is
/// lost is answered from the room the hub already stored, with the same
/// Chat and one new accepted row.
#[tokio::test]
async fn an_accepted_create_is_recovered_after_its_record_is_lost() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
    let Ok(AckResult::CreateRoom { chat_id }) =
        f.create(&mut live, &group_info, &tree, &room_id).await
    else {
        panic!("not created");
    };
    let db = writable(&f).await;
    sqlx::query("DELETE FROM accepted_request")
        .execute(&db)
        .await
        .unwrap();
    db.close().await;

    let recovered = f.create(&mut live, &group_info, &tree, &room_id).await;
    assert_eq!(
        recovered,
        Ok(AckResult::CreateRoom {
            chat_id: chat_id.clone()
        })
    );
    assert_eq!(f.store.rooms().await.unwrap().len(), 1, "one room");
    let (_, list) = chats(&mut live).await;
    assert_eq!(list.iter().filter(|c| c.room == room_id).count(), 1);
    assert!(list.iter().any(|c| c.chat_id == chat_id && c.bound));
    let db = writable(&f).await;
    let accepted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM accepted_request WHERE room_id = ?1 AND kind = 'create_room'",
    )
    .bind(&room_id)
    .fetch_one(&db)
    .await
    .unwrap();
    db.close().await;
    assert_eq!(accepted, 1, "the retry recorded the answer again");
}

/// Bead mimid-hehk.269: an accepted Room/create is not replayed as a
/// success after its creator left. The accepted row is kept, but the
/// Chat is unbound, so recovery refuses the ended membership.
#[tokio::test]
async fn an_accepted_create_is_not_replayed_after_its_creator_left() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
    let Ok(AckResult::CreateRoom { chat_id }) =
        f.create(&mut live, &group_info, &tree, &room_id).await
    else {
        panic!("not created");
    };
    assert!(f.store.chat_bound(ALICE, &room_id).await.unwrap());
    assert!(
        f.store
            .leave_follower_room(&room_id, ALICE, key_packages_now())
            .await
            .unwrap()
    );
    assert!(!f.store.chat_bound(ALICE, &room_id).await.unwrap());

    // The accepted row is still there: the fast path must not use it.
    let accepted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM accepted_request WHERE room_id = ?1 AND kind = 'create_room'",
    )
    .bind(&room_id)
    .fetch_one(&f.db)
    .await
    .unwrap();
    assert_eq!(accepted, 1, "the accepted row is kept");
    assert_invalid(
        f.create(&mut live, &group_info, &tree, &room_id).await,
        "the creator left",
    );

    let current: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM follower_member \
         WHERE room_id = ?1 AND user_uri = ?2 AND left_at IS NULL",
    )
    .bind(&room_id)
    .bind(ALICE)
    .fetch_one(&f.db)
    .await
    .unwrap();
    assert_eq!(current, 0, "the leave was not undone");
    let (_, list) = chats(&mut live).await;
    let mine: Vec<_> = list.iter().filter(|chat| chat.room == room_id).collect();
    assert_eq!(mine.len(), 1, "no second Chat: {mine:?}");
    assert_eq!(mine[0].chat_id, chat_id);
    assert!(!mine[0].bound, "the old Chat stays unbound");
}

/// Bead mimid-hehk.269: a lost Chat is replaced while the membership is
/// current. The accepted row is refreshed to the new Chat id, so a
/// replay does not name the Chat that is gone.
#[tokio::test]
async fn a_lost_chat_is_rebound_and_its_accepted_row_refreshed() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
    let Ok(AckResult::CreateRoom { chat_id: old_chat }) =
        f.create(&mut live, &group_info, &tree, &room_id).await
    else {
        panic!("not created");
    };
    let db = writable(&f).await;
    for statement in [
        "DELETE FROM chat_private_metadata WHERE chat_id IN \
         (SELECT chat_id FROM follower_chat WHERE room_id = ?1)",
        "DELETE FROM follower_chat WHERE room_id = ?1",
    ] {
        sqlx::query(statement)
            .bind(&room_id)
            .execute(&db)
            .await
            .unwrap();
    }
    db.close().await;
    assert!(
        !f.store.chat_bound(ALICE, &room_id).await.unwrap(),
        "the Chat is gone"
    );

    let recovered = f.create(&mut live, &group_info, &tree, &room_id).await;
    let Ok(AckResult::CreateRoom { chat_id }) = recovered else {
        panic!("{recovered:?}");
    };
    assert_ne!(chat_id, old_chat, "a new Chat was bound");
    assert!(f.store.chat_bound(ALICE, &room_id).await.unwrap());
    let (_, list) = chats(&mut live).await;
    let mine: Vec<_> = list.iter().filter(|chat| chat.room == room_id).collect();
    assert_eq!(mine.len(), 1, "one Chat: {mine:?}");
    assert_eq!(mine[0].chat_id, chat_id);
    assert!(mine[0].bound);
    let response: Vec<u8> = sqlx::query_scalar(
        "SELECT response FROM accepted_request WHERE room_id = ?1 AND kind = 'create_room'",
    )
    .bind(&room_id)
    .fetch_one(&f.db)
    .await
    .unwrap();
    assert_eq!(String::from_utf8(response).unwrap(), chat_id);
}

/// Bead mimid-hehk.269: an operator-closed room is not replayed from
/// its accepted row, even though the Chat and the row remain. The
/// RoomExists branch refuses it.
#[tokio::test]
async fn an_accepted_create_is_not_replayed_after_the_room_is_closed() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
    let Ok(AckResult::CreateRoom { .. }) = f.create(&mut live, &group_info, &tree, &room_id).await
    else {
        panic!("not created");
    };
    assert!(
        f.store
            .close_room(&room_id, key_packages_now())
            .await
            .unwrap()
    );
    // Closing keeps every row, but the room is no longer open, so the
    // Chat is unbound and the accepted row is still there.
    assert!(!f.store.chat_bound(ALICE, &room_id).await.unwrap());
    let (_, list) = f.store.projection_chats(ALICE).await.unwrap();
    let chat = list
        .iter()
        .find(|chat| chat.room_id == room_id)
        .expect("the Chat is kept");
    assert!(!chat.bound, "a closed room's Chat is unbound");
    let accepted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM accepted_request WHERE room_id = ?1 AND kind = 'create_room'",
    )
    .bind(&room_id)
    .fetch_one(&f.db)
    .await
    .unwrap();
    assert_eq!(accepted, 1);

    assert_invalid(
        f.create(&mut live, &group_info, &tree, &room_id).await,
        "the room is closed",
    );

    let chats: i64 = sqlx::query_scalar("SELECT count(*) FROM follower_chat WHERE room_id = ?1")
        .bind(&room_id)
        .fetch_one(&f.db)
        .await
        .unwrap();
    assert_eq!(chats, 1, "no second Chat");
}

/// Bead mimid-hehk.269: a tombstoned room stays refused for the same
/// Room/create, and its rows are not recreated.
#[tokio::test]
async fn a_tombstoned_room_stays_refused_for_the_same_create() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
    let Ok(AckResult::CreateRoom { .. }) = f.create(&mut live, &group_info, &tree, &room_id).await
    else {
        panic!("not created");
    };
    assert!(
        f.store
            .tombstone_room(&room_id, key_packages_now())
            .await
            .unwrap()
    );
    assert!(f.store.room_tombstone(&room_id).await.unwrap().is_some());

    assert_invalid(
        f.create(&mut live, &group_info, &tree, &room_id).await,
        "the room is tombstoned",
    );

    let chats: i64 = sqlx::query_scalar("SELECT count(*) FROM follower_chat WHERE room_id = ?1")
        .bind(&room_id)
        .fetch_one(&f.db)
        .await
        .unwrap();
    assert_eq!(chats, 0, "the Chat was not recreated");
}

/// Bead mimid-hehk.269: recovery does not resurrect a creator who left
/// after the room was made. The hub still has the room and names the
/// caller as creator, but the ended membership stays ended and the
/// retry is refused.
#[tokio::test]
async fn a_create_recovery_does_not_rejoin_a_creator_who_left() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
    let Ok(AckResult::CreateRoom { chat_id }) =
        f.create(&mut live, &group_info, &tree, &room_id).await
    else {
        panic!("not created");
    };
    assert!(
        f.store
            .leave_follower_room(&room_id, ALICE, key_packages_now())
            .await
            .unwrap()
    );
    let db = writable(&f).await;
    sqlx::query("DELETE FROM accepted_request WHERE room_id = ?1")
        .bind(&room_id)
        .execute(&db)
        .await
        .unwrap();
    db.close().await;

    assert_invalid(
        f.create(&mut live, &group_info, &tree, &room_id).await,
        "the creator left",
    );

    let current: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM follower_member \
         WHERE room_id = ?1 AND user_uri = ?2 AND left_at IS NULL",
    )
    .bind(&room_id)
    .bind(ALICE)
    .fetch_one(&f.db)
    .await
    .unwrap();
    let accepted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM accepted_request WHERE room_id = ?1 AND kind = 'create_room'",
    )
    .bind(&room_id)
    .fetch_one(&f.db)
    .await
    .unwrap();
    assert_eq!((current, accepted), (0, 0), "no membership or record");
    let (_, list) = chats(&mut live).await;
    let mine: Vec<_> = list.iter().filter(|chat| chat.room == room_id).collect();
    assert_eq!(mine.len(), 1, "no second Chat: {mine:?}");
    assert_eq!(mine[0].chat_id, chat_id);
    assert!(!mine[0].bound, "the old Chat stays unbound");
}

/// Bead mimid-hehk.269: a crash after the hub stored the room but
/// before the creator's Chat and accepted row leaves the room; the
/// retry binds a Chat and records the answer, without a second room.
#[tokio::test]
async fn a_create_is_recovered_after_a_crash_before_chat_binding() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
    let Ok(AckResult::CreateRoom { .. }) = f.create(&mut live, &group_info, &tree, &room_id).await
    else {
        panic!("not created");
    };
    let db = writable(&f).await;
    for statement in [
        "DELETE FROM chat_private_metadata WHERE chat_id IN \
         (SELECT chat_id FROM follower_chat WHERE room_id = ?1)",
        "DELETE FROM follower_chat WHERE room_id = ?1",
        "DELETE FROM follower_member WHERE room_id = ?1",
        "DELETE FROM follower_room WHERE room_id = ?1",
        "DELETE FROM accepted_request WHERE room_id = ?1",
    ] {
        sqlx::query(statement)
            .bind(&room_id)
            .execute(&db)
            .await
            .unwrap();
    }
    db.close().await;

    let recovered = f.create(&mut live, &group_info, &tree, &room_id).await;
    let Ok(AckResult::CreateRoom { chat_id }) = recovered else {
        panic!("{recovered:?}");
    };
    assert!(!chat_id.is_empty());
    assert_eq!(f.store.rooms().await.unwrap().len(), 1, "one room");
    let (_, list) = chats(&mut live).await;
    assert_eq!(list.iter().filter(|c| c.room == room_id).count(), 1);
    let chat = list.iter().find(|c| c.room == room_id).unwrap();
    assert_eq!(chat.chat_id, chat_id);
    assert!(chat.bound, "the Chat is bound");
    let db = writable(&f).await;
    let accepted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM accepted_request WHERE room_id = ?1 AND kind = 'create_room'",
    )
    .bind(&room_id)
    .fetch_one(&db)
    .await
    .unwrap();
    db.close().await;
    assert_eq!(accepted, 1);
}

/// binary-live-stream.md §10.2 (bead mimid-e64f.22): destroying
/// binary-live-stream.md §10.2 (bead mimid-e64f.22): destroying
/// the Client record of the key unbinds it, and `CreateRoom` then
/// refuses a group whose leaf has that key. Oracle: the note's text, and
/// the record id computed here from the identity's key (base32 of the
/// SHA-256 of the SignaturePublicKey's octets, the one-octet length 32
/// first: decision mimid-1wgh.7.8, amended by bead mimid-1wgh.177.1.26).
#[tokio::test]
async fn a_destroyed_client_cannot_create_a_room() {
    use sha2::Digest;
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let key = alice.signature_public_key();
    assert_eq!(key.len(), 32, "an Ed25519 key");
    let id = base32(&sha2::Sha256::digest([&[0x20][..], key].concat()));
    assert_eq!(
        live.ok(Op::DestroyClient { client_id: id }).await,
        AckResult::Done
    );
    match live.ok(Op::ListKeyPackages).await {
        AckResult::ListKeyPackages { key_packages, .. } => {
            assert!(key_packages.is_empty(), "its KeyPackages went with it");
        }
        other => panic!("{other:?}"),
    }
    let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
    assert_invalid(
        f.create(&mut live, &group_info, &tree, &room_id).await,
        "an unbound key",
    );
}

/// A room without room metadata, whose app_components does not list
/// room_metadata either, is created: metadata is optional (bead
/// mimid-1wgh.12.45), and such a room can add members whose clients do not
/// support room_metadata (mls-extensions-11 §5).
#[tokio::test]
async fn a_room_without_metadata_is_created() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id) = group(
        &f.hub,
        &alice,
        Spec {
            metadata_room_uri: Some(""),
            ..Spec::default()
        },
    );
    let created = f.create(&mut live, &group_info, &tree, &room_id).await;
    assert!(
        matches!(created, Ok(AckResult::CreateRoom { .. })),
        "{created:?}"
    );
    assert_eq!(f.room_name(&room_id).await, "");
}

#[tokio::test]
async fn groups_that_break_a_rule_are_refused() {
    let capture = logging::JsonCapture::start();
    let f = fixture().await;
    let bound = f.alice(true).await;
    let unbound = f.alice(false).await;
    let mut live = f.live().await;
    let short_group_id = [7u8; 8];
    let two: &[&[u8]] = &[ALICE.as_bytes(), BOB.as_bytes()];
    let cases: Vec<(&str, &Identity, Spec<'_>)> = vec![
        (
            "rule 2: the leaf's key is not bound to the account",
            &unbound,
            Spec::default(),
        ),
        (
            "rule 4: two participants",
            &bound,
            Spec {
                participants: Some(two),
                ..Spec::default()
            },
        ),
        (
            "rule 5: a room ID that is not base32 of 16 octets",
            &bound,
            Spec {
                room_id: Some("mimi://a.example/r/planning"),
                ..Spec::default()
            },
        ),
        (
            "rule 5: another provider's room ID",
            &bound,
            Spec {
                room_id: Some("mimi://b.example/r/aaaaaaaaaaaaaaaaaaaaaaaaaa"),
                ..Spec::default()
            },
        ),
        (
            "rule 5: room metadata naming another room",
            &bound,
            Spec {
                metadata_room_uri: Some("mimi://a.example/r/aaaaaaaaaaaaaaaaaaaaaaaaaa"),
                ..Spec::default()
            },
        ),
        (
            "rule 5: room metadata naming the room in another path case",
            &bound,
            Spec {
                room_id: Some("mimi://a.example/r/aaaaaaaaaaaaaaaaaaaaaaaaaa"),
                metadata_room_uri: Some("mimi://a.example/r/AAAAAAAAAAAAAAAAAAAAAAAAAA"),
                ..Spec::default()
            },
        ),
        (
            "rule 5: room metadata naming the room in another scheme and host case",
            &bound,
            Spec {
                room_id: Some("mimi://a.example/r/bbbbbbbbbbbbbbbbbbbbbbbbba"),
                metadata_room_uri: Some("MIMI://A.Example/r/bbbbbbbbbbbbbbbbbbbbbbbbba"),
                ..Spec::default()
            },
        ),
        (
            "rule 5: room metadata naming the room with an encoded unreserved octet",
            &bound,
            Spec {
                room_id: Some("mimi://a.example/r/bbbbbbbbbbbbbbbbbbbbbbbbba"),
                metadata_room_uri: Some("mimi://a.example/r/%62bbbbbbbbbbbbbbbbbbbbbbbba"),
                ..Spec::default()
            },
        ),
        (
            "rule 7: no base_room_policy, which the hub requires by default",
            &bound,
            Spec {
                open: true,
                ..Spec::default()
            },
        ),
        (
            "rule 8: a parent room not hosted here",
            &bound,
            Spec {
                parent: Some("mimi://a.example/r/elsewhere"),
                ..Spec::default()
            },
        ),
        (
            "rule 3: external_receivers is not the hub",
            &bound,
            Spec {
                external_receivers: Some(&[0x00]),
                ..Spec::default()
            },
        ),
        (
            "rule 3: semiprivate required with no external receiver",
            &bound,
            Spec {
                required_wire_formats: Some(&[mimi_mls::wire::SEMIPRIVATE_WIRE_FORMAT]),
                ..Spec::default()
            },
        ),
        (
            "rule 6: an 8-octet group ID",
            &bound,
            Spec {
                group_id: Some(&short_group_id),
                ..Spec::default()
            },
        ),
    ];
    for (why, alice, spec) in cases {
        let (group_info, tree, room_id) = group(&f.hub, alice, spec);
        let error = assert_invalid(f.create(&mut live, &group_info, &tree, &room_id).await, why);
        assert!(
            error
                .detail
                .as_deref()
                .unwrap_or_default()
                .contains(expected_reason(why)),
            "{why}: refused for another reason: {error:?}"
        );
        assert!(
            f.hub.public_state(&room_id).await.is_err(),
            "{why}: not hosted"
        );
    }
    // Octets that are no GroupInfo.
    assert_invalid(
        f.create(&mut live, &[0xff, 0xff], &[], "mimi://a.example/r/x")
            .await,
        "junk",
    );
    let lines = capture.lines();
    assert!(
        lines.iter().all(|line| line["level"] != "ERROR"),
        "a client's refusal is not an operator error: {lines:#?}"
    );
}

/// The phrase of the refusal each case must get.
/// [`ROOM_APP_COMPONENTS`] without room_metadata (0x0023): a room that
/// does not require it (mls-extensions-11 §5).
fn app_components_without_room_metadata() -> Vec<u8> {
    let ids: Vec<u8> = ROOM_APP_COMPONENTS[1..]
        .chunks(2)
        .filter(|id| *id != [0x00, 0x23])
        .flatten()
        .copied()
        .collect();
    [vec![u8::try_from(ids.len()).unwrap()], ids].concat()
}

fn expected_reason(why: &str) -> &'static str {
    match why {
        "rule 5: room metadata naming another room"
        | "rule 5: room metadata naming the room in another path case"
        | "rule 5: room metadata naming the room in another scheme and host case"
        | "rule 5: room metadata naming the room with an encoded unreserved octet" => {
            "room_uri is not the room's ID"
        }
        "rule 2: the leaf's key is not bound to the account" => "not bound to this account",
        "rule 4: two participants" => "not exactly userUri",
        "rule 5: a room ID that is not base32 of 16 octets" => "base32 of 16 octets",
        "rule 5: another provider's room ID" => "base32 of 16 octets",
        "rule 6: an 8-octet group ID" => "not 16 octets",
        // Bead mimid-hehk.105: these used to be answered serverFail.
        "rule 8: a parent room not hosted here" => "is not hosted here",
        "rule 3: external_receivers is not the hub" => "external_receivers is not exactly the hub",
        "rule 3: semiprivate required with no external receiver" => {
            "required_wire_formats requires SemiPrivateMessage but no external receiver is listed"
        }
        "rule 7: no base_room_policy, which the hub requires by default" => {
            "the hub refuses this group"
        }
        _ => unreachable!("{why}"),
    }
}

fn rename_apply(
    component_id: u16,
    _current: Option<&[u8]>,
    op: mimi_mls::member::ComponentOp<'_>,
) -> Result<Option<Vec<u8>>, mimi_mls::ErrorSource> {
    match (component_id, op) {
        (ROOM_METADATA, mimi_mls::member::ComponentOp::Update(updates)) => {
            Ok(updates.last().map(|update| update.to_vec()))
        }
        _ => Err("unexpected AppDataUpdate".into()),
    }
}

/// Beads mimid-1wgh.12.6 to mimid-1wgh.12.8: once created, the room is
/// renamed with `Update` and sent to with `Send`; each accepted handshake
/// or message is stored as a Message of the Chat (the hub does not send
/// the owner's own back). After `Unbind` the Chat is not bound: `Send` is
/// refused, and `Unbind` still works.
#[tokio::test]
async fn a_room_is_updated_sent_to_and_unbound() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id, mut group) = group_member(&f.hub, &alice, Spec::default());
    let Ok(AckResult::CreateRoom { chat_id }) =
        f.create(&mut live, &group_info, &tree, &room_id).await
    else {
        panic!("not created");
    };
    assert_eq!(messages(&f).await.len(), 0);

    // Update: alice renames the room.
    let renamed = {
        let uri = IdentifierUri::new(&room_id).unwrap();
        RoomMetaData {
            room_uri: uri.clone(),
            room_name: Utf8String::new("Launch".to_owned()).unwrap(),
            room_descriptions: vec![],
            room_avatar: uri,
            room_subject: Utf8String::new(String::new()).unwrap(),
            room_mood: Utf8String::new(String::new()).unwrap(),
        }
        .tls_serialize_detached()
        .unwrap()
    };
    let bundle = group
        .commit(
            &alice,
            &[],
            &[],
            &[mimi_mls::member::AppDataUpdate::Update {
                component_id: ROOM_METADATA,
                update: renamed,
            }],
            rename_apply,
        )
        .unwrap();
    group.merge_pending_commit(&alice).unwrap();
    let request = update::commit_request(
        &bundle.commit,
        None,
        &bundle.group_info,
        &group.ratchet_tree().unwrap(),
    );
    let update_op = || Op::Update {
        room: room_id.clone(),
        request: request.clone(),
    };
    let updated = live.ok(update_op()).await;
    let AckResult::Update {
        accepted_at,
        error_description,
        message_ids,
    } = updated.clone()
    else {
        panic!("{updated:?}");
    };
    assert!(accepted_at > 0);
    assert_eq!(
        error_description, None,
        "an empty errorDescription is left out"
    );
    assert_eq!(f.room_name(&room_id).await, "Launch");
    let stored: Vec<String> = messages(&f).await.into_iter().map(|(id, _)| id).collect();
    assert_eq!(stored.len(), 1, "alice's own Commit is stored");
    // findings log F18: the answer names the stored copy.
    assert_eq!(message_ids, Some(stored.clone()));
    // findings log F11: the same request again gets the same answer, not
    // the hub's wrongEpoch for a Commit it has, and stores nothing more.
    assert_eq!(
        live.ok(update_op()).await,
        updated,
        "a lost answer is given again"
    );
    assert_eq!(messages(&f).await.len(), 1);

    // Send.
    let data = b"hello room";
    let tag = mimi_protocol::franking_tag(&[9; 16], data);
    let message = group
        .send(
            &alice,
            data,
            &[(mimi_protocol::component_id::FRANK_AAD, tag.to_vec())],
        )
        .unwrap();
    let send_op = || Op::Send {
        room: room_id.clone(),
        message: message.clone(),
        silent: None,
    };
    let sent = live.ok(send_op()).await;
    let AckResult::Send {
        frank, message_ids, ..
    } = sent.clone()
    else {
        panic!("{sent:?}");
    };
    let all = messages(&f).await;
    assert_eq!(all.len(), 2, "alice's own message is stored");
    // findings log F18 and F3: the stored copy, and the hub's frank as the
    // stored FanoutMessage carries it.
    assert_eq!(message_ids, Some(vec![all[1].0.clone()]));
    let FanoutEvent::Application {
        frank: Some(stored_frank),
        ..
    } = FanoutMessage::tls_deserialize_exact(&all[1].1[..])
        .unwrap()
        .event
    else {
        panic!("the stored copy is not a franked application message");
    };
    assert_eq!(frank, Some(stored_frank.tls_serialize_detached().unwrap()));
    // findings log F11: the same message again is answered as before,
    // acceptance time included, without reaching the hub again.
    assert_eq!(
        live.ok(send_op()).await,
        sent,
        "a lost answer is given again"
    );
    assert_eq!(messages(&f).await.len(), 2);

    // Bad requests.
    for (why, op) in [
        (
            "an Update that does not decode",
            Op::Update {
                room: room_id.clone(),
                request: vec![0; 3],
            },
        ),
        (
            "a Send that does not decode",
            Op::Send {
                room: room_id.clone(),
                message: vec![0; 3],
                silent: None,
            },
        ),
        (
            "an Update of a room with no Chat",
            Op::Update {
                room: "mimi://a.example/r/none".to_owned(),
                request: vec![0; 3],
            },
        ),
    ] {
        assert_invalid(live.call(op).await, why);
    }

    // Unbind. findings log F4 and F15: the Chat goes from bound to not,
    // and the Chat state moves.
    let (before, list) = chats(&mut live).await;
    assert!(list.iter().any(|c| c.chat_id == chat_id && c.bound));
    let unbind = |room: &str| Op::Unbind {
        room: room.to_owned(),
    };
    assert_eq!(live.ok(unbind(&room_id)).await, AckResult::Done);
    let (after, list) = chats(&mut live).await;
    assert!(list.iter().any(|c| c.chat_id == chat_id && !c.bound));
    assert_ne!(after, before);
    assert_invalid(live.call(send_op()).await, "a Send to an unbound Chat");
    assert_eq!(
        live.ok(unbind(&room_id)).await,
        AckResult::Done,
        "unbinding an unbound Chat is fine"
    );
    assert_invalid(
        live.call(unbind("mimi://a.example/r/none")).await,
        "an Unbind of a room with no Chat",
    );
}

/// Bead mimid-1wgh.12.8: alice's second client fetches the GroupInfo of
/// her room for an external join; the hub's GroupInfoResponse comes back
/// whole. A junk request, or a room the hub does not host, is refused.
#[tokio::test]
async fn a_second_client_fetches_the_group_info() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
    f.create(&mut live, &group_info, &tree, &room_id)
        .await
        .unwrap();

    let request = group_info::Requester::new(ALICE.as_bytes()).request(None);
    let fetched = live
        .ok(Op::FetchGroupInfo {
            room: room_id.clone(),
            request: request.clone(),
        })
        .await;
    let AckResult::FetchGroupInfo { status, response } = fetched else {
        panic!("{fetched:?}");
    };
    assert_eq!(status, "success");
    let decoded = mimi_protocol::GroupInfoResponse::tls_deserialize_exact(&response[..]).unwrap();
    assert_eq!(decoded.status(), mimi_protocol::GroupInfoCode::Success);

    for (room, request) in [
        (room_id.clone(), vec![0; 3]),
        ("mimi://a.example/r/none".to_owned(), request),
    ] {
        assert_invalid(
            live.call(Op::FetchGroupInfo {
                room: room.clone(),
                request,
            })
            .await,
            &room,
        );
    }
}

/// A Chat id is the caller's own Chat or it is `notFound`: carol naming
/// alice's Chat must not set its accepted record or move alice's Chat
/// state (bead mimid-hehk.243; AGENTS.md: each check has a test showing
/// a wrong identity is rejected).
#[tokio::test]
async fn another_accounts_chat_id_does_not_take_the_accepted_record() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
    let Ok(AckResult::CreateRoom { chat_id }) =
        f.create(&mut live, &group_info, &tree, &room_id).await
    else {
        panic!("not created");
    };
    let carol = f.carol().await;
    let mut carol_live = Live::open(&f.base, &carol.expose_secret()).await;
    let (state, list) = chats(&mut live).await;
    let before = list
        .iter()
        .find(|chat| chat.chat_id == chat_id)
        .unwrap()
        .clone();
    assert!(!before.accepted, "{before:?}");

    let refused = carol_live
        .refused(Op::SetChatAccepted {
            chat_id: chat_id.clone(),
            accepted: true,
        })
        .await;
    assert_eq!(refused.code, "notFound", "{refused:?}");

    // Alice's Chat is as it was: no accepted record, and no Chat state
    // moved by a write that should not have happened.
    let (after_state, list) = chats(&mut live).await;
    assert_eq!(after_state, state);
    let after = list.iter().find(|chat| chat.chat_id == chat_id).unwrap();
    assert_eq!(after, &before);
    let written: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM chat_private_metadata WHERE chat_id = ?")
            .bind(&chat_id)
            .fetch_one(&f.db)
            .await
            .unwrap();
    assert_eq!(written, 0);
}

/// docs/design/binary-live-stream.md §7, the Chat bullet (bead
/// mimid-1wgh.177.1.40.4): a Chat created, the name of a room the
/// provider hosts changed, the Chat's accepted record set, and the Chat
/// unbound each reach a subscribed connection of the account as a
/// `Changed` naming Chat, with nothing asked on that connection. The
/// agent lists its Chats only on such a notice, so a change that sends
/// none is never seen.
///
/// Each step has a watcher of its own, subscribed after the step before
/// has finished, so a late notice of one step cannot stand in for a
/// missing notice of the next. Waits have no deadline: a provider that
/// sends no notice hangs the test.
#[tokio::test]
async fn every_chat_change_section_7_names_is_pushed() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    // `live` and five watchers: two spare clients bound, so that the
    // account's connection cap (bead mimid-hehk.299) keeps them all.
    for spare in ["mimi://a.example/d/spare-0", "mimi://a.example/d/spare-1"] {
        f.store
            .bind_client(ALICE, spare, spare.as_bytes(), None)
            .await
            .unwrap();
    }
    let mut live = f.live().await;
    let watch = || async {
        let mut watcher = f.live().await;
        watcher.subscribe(None).await;
        watcher
    };

    // A Chat created.
    let mut watcher = watch().await;
    let (group_info, tree, room_id, mut group) = group_member(&f.hub, &alice, Spec::default());
    let Ok(AckResult::CreateRoom { chat_id }) =
        f.create(&mut live, &group_info, &tree, &room_id).await
    else {
        panic!("not created");
    };
    watcher.changed("Chat").await;

    // The hosted room's name.
    let mut watcher = watch().await;
    let renamed = {
        let uri = IdentifierUri::new(&room_id).unwrap();
        RoomMetaData {
            room_uri: uri.clone(),
            room_name: Utf8String::new("Renamed".to_owned()).unwrap(),
            room_descriptions: vec![],
            room_avatar: uri,
            room_subject: Utf8String::new(String::new()).unwrap(),
            room_mood: Utf8String::new(String::new()).unwrap(),
        }
        .tls_serialize_detached()
        .unwrap()
    };
    let bundle = group
        .commit(
            &alice,
            &[],
            &[],
            &[mimi_mls::member::AppDataUpdate::Update {
                component_id: ROOM_METADATA,
                update: renamed,
            }],
            rename_apply,
        )
        .unwrap();
    group.merge_pending_commit(&alice).unwrap();
    let request = update::commit_request(
        &bundle.commit,
        None,
        &bundle.group_info,
        &group.ratchet_tree().unwrap(),
    );
    live.ok(Op::Update {
        room: room_id.clone(),
        request,
    })
    .await;
    assert_eq!(f.room_name(&room_id).await, "Renamed");
    watcher.changed("Chat").await;

    // The accepted record.
    let mut watcher = watch().await;
    assert_eq!(
        live.ok(Op::SetChatAccepted {
            chat_id,
            accepted: true,
        })
        .await,
        AckResult::Done
    );
    watcher.changed("Chat").await;

    // The Chat unbound.
    let mut watcher = watch().await;
    assert_eq!(
        live.ok(Op::Unbind {
            room: room_id.clone(),
        })
        .await,
        AckResult::Done
    );
    watcher.changed("Chat").await;
}

/// Bead mimid-1wgh.6.95: a local account with its places taken and its
/// waiting ceiling reached is refused `rateLimited` with a jittered
/// `retryAfter`, before anything is written; another account, a member
/// of the same room, has its message accepted meanwhile (bead
/// mimid-1wgh.6.97); once the first account's places free up, its
/// message is accepted too.
///
/// The account's place and its one waiting request are taken on the
/// stream's own `Accounts`, as a request in flight takes them, so no
/// timing decides what is held.
#[tokio::test]
async fn an_account_over_its_queue_is_rate_limited_and_another_is_not() {
    let accounts = Arc::new(Accounts::new(AdmissionLimits {
        account_in_flight: 1,
        account_waiting: Some(1),
        ..AdmissionLimits::default()
    }));
    let mut options = StreamOptions::default();
    options.admission = Arc::clone(&accounts);
    let f = fixture_with(options).await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id, mut group) = group_member(&f.hub, &alice, Spec::default());
    let Ok(AckResult::CreateRoom { .. }) = f.create(&mut live, &group_info, &tree, &room_id).await
    else {
        panic!("not created");
    };
    let (carol, mut carol_group) = add_carol(&f, &mut live, &alice, &mut group, &room_id).await;
    let data = b"over the limit";
    let tag = mimi_protocol::franking_tag(&[9; 16], data);
    let message = group
        .send(
            &alice,
            data,
            &[(mimi_protocol::component_id::FRANK_AAD, tag.to_vec())],
        )
        .unwrap();
    let send_op = || Op::Send {
        room: room_id.clone(),
        message: message.clone(),
        silent: None,
    };
    let events = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM room_event")
            .fetch_one(&f.db)
            .await
            .unwrap()
    };
    let before = events().await;

    let place = accounts.enter(&f.account, ALICE).await.unwrap();
    let waiting = accounts.enter(&f.account, ALICE);
    tokio::pin!(waiting);
    std::future::poll_fn(|context| {
        assert!(waiting.as_mut().poll(context).is_pending(), "it waits");
        std::task::Poll::Ready(())
    })
    .await;

    let refused = live.call(send_op()).await.unwrap_err();
    assert_eq!(refused.code, code::RATE_LIMITED);
    let retry_after = refused.retry_after.expect("rateLimited carries retryAfter");
    assert!((2..4).contains(&retry_after), "{retry_after}");
    assert_eq!(events().await, before, "a refusal writes nothing");

    // carol's account has its own queue: her message to the same room,
    // while alice is still over hers, is accepted and written (bead
    // mimid-1wgh.6.97).
    let mut carol_live = Live::open(&f.base, &f.carol().await.expose_secret()).await;
    let carol_message = franked(&carol, &mut carol_group, b"carol, not limited");
    let sent = carol_live
        .call(Op::Send {
            room: room_id.clone(),
            message: carol_message,
            silent: None,
        })
        .await;
    assert!(matches!(sent, Ok(AckResult::Send { .. })), "{sent:?}");
    assert_eq!(events().await, before + 1, "carol's message is written");
    let refused = live.call(send_op()).await.unwrap_err();
    assert_eq!(refused.code, code::RATE_LIMITED, "alice is still over hers");

    drop(place);
    drop(waiting.await.unwrap());
    let sent = live.call(send_op()).await;
    assert!(matches!(sent, Ok(AckResult::Send { .. })), "{sent:?}");
    assert_eq!(events().await, before + 2);
}

/// A room an account is alone in counts against a cap that grows with
/// the rooms it shares with others (bead mimid-hehk.302; decision
/// mimid-1wgh.374 as amended): alice fills hers with one-member rooms and
/// the next `CreateRoom` is `overQuota`, writing nothing, while carol, a
/// second account, still creates a room. Once carol is added to one of
/// alice's rooms, alice has a room with someone else in it, and two more
/// one-member rooms fit: the one carol joined stops counting and the cap
/// grows by one.
#[tokio::test]
async fn an_account_alone_in_too_many_rooms_is_over_quota_and_another_is_not() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let slack = mimid_server::hub::SOLO_ROOM_SLACK;
    let mut first = None;
    for _ in 0..slack {
        let (group_info, tree, room_id, member) = group_member(&f.hub, &alice, Spec::default());
        let created = f.create(&mut live, &group_info, &tree, &room_id).await;
        assert!(
            matches!(created, Ok(AckResult::CreateRoom { .. })),
            "{created:?}"
        );
        first.get_or_insert((room_id, member));
    }
    let rooms = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM room")
            .fetch_one(&f.db)
            .await
            .unwrap()
    };
    let before = rooms().await;
    let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
    let refused = f
        .create(&mut live, &group_info, &tree, &room_id)
        .await
        .unwrap_err();
    assert_eq!(refused.code, "overQuota", "{refused:?}");
    assert_eq!(rooms().await, before, "a refusal writes nothing");
    assert!(f.hub.public_state(&room_id).await.is_err(), "not hosted");

    // carol's rooms are her own count.
    let carol =
        Identity::generate(CAROL.as_bytes(), mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    f.key_packages
        .upload_key_package(
            &LocalUser::authenticated(&domain(), CAROL).unwrap(),
            &carol.key_package(KeyPackageKind::OneTime).unwrap(),
        )
        .await
        .unwrap();
    let mut carol_live = Live::open(&f.base, &f.carol().await.expose_secret()).await;
    let carols = Spec {
        participants: Some(&[CAROL.as_bytes()]),
        ..Spec::default()
    };
    let (group_info, tree, carol_room) = group(&f.hub, &carol, carols);
    let created = f
        .create(&mut carol_live, &group_info, &tree, &carol_room)
        .await;
    assert!(
        matches!(created, Ok(AckResult::CreateRoom { .. })),
        "carol is not limited by alice's rooms: {created:?}"
    );

    // alice shares a room with carol: it no longer counts, and the cap
    // grows by one, so two more fit and a third does not.
    let (shared, mut member) = first.unwrap();
    add_carol(&f, &mut live, &alice, &mut member, &shared).await;
    for _ in 0..2 {
        let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
        let created = f.create(&mut live, &group_info, &tree, &room_id).await;
        assert!(
            matches!(created, Ok(AckResult::CreateRoom { .. })),
            "{created:?}"
        );
    }
    let (group_info, tree, room_id) = group(&f.hub, &alice, Spec::default());
    let refused = f
        .create(&mut live, &group_info, &tree, &room_id)
        .await
        .unwrap_err();
    assert_eq!(refused.code, "overQuota", "{refused:?}");
}

/// `identity` encrypts `data` with a `frank_aad` item over it
/// (protocol-07 §5.4.1.1).
fn franked(identity: &Identity, member: &mut Member, data: &[u8]) -> Vec<u8> {
    let tag = mimi_protocol::franking_tag(&[9; 16], data);
    member
        .send(
            identity,
            data,
            &[(mimi_protocol::component_id::FRANK_AAD, tag.to_vec())],
        )
        .unwrap()
}

/// alice, over `live`, adds carol, a second local user, to the room
/// `group` is alice's member of, with role member; carol joins from the
/// Welcome, and her account follows the room as this server's follower
/// does on a Welcome, so it has a bound Chat for it. Returns carol and
/// her member of the group.
async fn add_carol(
    f: &Fixture,
    live: &mut Live,
    alice: &Identity,
    group: &mut Member,
    room_id: &str,
) -> (Identity, Member) {
    let carol =
        Identity::generate(CAROL.as_bytes(), mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    let key_package = carol.key_package(KeyPackageKind::OneTime).unwrap();
    let added = mimi_mls::member::AppDataUpdate::Update {
        component_id: PARTICIPANT_LIST,
        update: mimi_protocol::ParticipantListUpdate {
            changed_role_participants: vec![],
            removed_indices: vec![],
            added_participants: vec![mimi_protocol::UserRolePair {
                user: CAROL.as_bytes().to_vec(),
                role_index: update::ROLE_MEMBER,
            }],
        }
        .tls_serialize_detached()
        .unwrap(),
    };
    let bundle = group
        .commit(
            alice,
            &[&key_package],
            &[],
            &[added],
            mimi_protocol::components::apply_commit_op,
        )
        .unwrap();
    group.merge_pending_commit(alice).unwrap();
    let tree = group.ratchet_tree().unwrap();
    let welcome = bundle.welcome.expect("carol is added");
    let updated = live
        .call(Op::Update {
            room: room_id.to_owned(),
            request: update::commit_request(
                &bundle.commit,
                Some(&welcome),
                &bundle.group_info,
                &tree,
            ),
        })
        .await;
    assert!(
        matches!(updated, Ok(AckResult::Update { .. })),
        "{updated:?}"
    );
    let carol_group = Member::join_welcome(&carol, &welcome, Some(&tree))
        .unwrap()
        .member;
    f.store
        .add_follower_member(room_id, &domain(), CAROL, 0, 1)
        .await
        .unwrap();
    (carol, carol_group)
}

type RawSocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn raw_send(socket: &mut RawSocket, message: &ClientMessage) {
    use futures_util::SinkExt;
    socket
        .send(tokio_tungstenite::tungstenite::Message::Binary(
            message.encode().into(),
        ))
        .await
        .unwrap();
}

/// The next message; the socket is the event.
async fn raw_receive(socket: &mut RawSocket, kind: Option<OpKind>) -> Option<ProviderMessage> {
    use futures_util::StreamExt;
    loop {
        match socket.next().await {
            None | Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_))) | Some(Err(_)) => {
                return None;
            }
            Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(bytes))) => {
                return Some(ProviderMessage::decode(&bytes, |_| kind).unwrap());
            }
            Some(Ok(_)) => {}
        }
    }
}

fn raw_request(id: u64, op: Op) -> ClientMessage {
    ClientMessage::Request(Request {
        v: VERSION,
        id,
        op,
        extra: Vec::new(),
    })
}

/// A connection of Alice's, after the hello.
async fn raw_open(f: &Fixture) -> RawSocket {
    let (mut socket, _) = tokio_tungstenite::connect_async(live::url(&f.base))
        .await
        .unwrap();
    raw_send(
        &mut socket,
        &ClientMessage::Hello(ClientHello {
            versions: vec![VERSION],
            token: f.token.expose_secret().to_owned(),
            keepalive: None,
            extra: Vec::new(),
        }),
    )
    .await;
    assert!(matches!(
        raw_receive(&mut socket, None).await,
        Some(ProviderMessage::Hello(_))
    ));
    socket
}

/// A franked application message of `group` in `room`.
fn send_op(group: &mut Member, alice: &Identity, room: &str, data: &[u8]) -> Op {
    let tag = mimi_protocol::franking_tag(&[9; 16], data);
    let message = group
        .send(
            alice,
            data,
            &[(mimi_protocol::component_id::FRANK_AAD, tag.to_vec())],
        )
        .unwrap();
    Op::Send {
        room: room.to_owned(),
        message,
        silent: None,
    }
}

/// Bead mimid-hehk.236: with the room held so that 16 Sends wait in the
/// hub, the connection holds 16 outstanding places and refuses the 17th
/// `rateLimited`. Releasing the room answers all 16, and a refusal leaves
/// no place behind: the same limit is reached again on the next round,
/// and the request after the release is answered.
#[tokio::test]
async fn sixteen_sends_reach_the_outstanding_limit_and_refusals_do_not_leak() {
    let f = fixture().await;
    let alice = f.alice(true).await;
    let mut live = f.live().await;
    let (group_info, tree, room_id, mut group) = group_member(&f.hub, &alice, Spec::default());
    assert!(matches!(
        f.create(&mut live, &group_info, &tree, &room_id).await,
        Ok(AckResult::CreateRoom { .. })
    ));
    drop(live);
    let mut socket = raw_open(&f).await;
    let mut next_id = 1_u64;

    for _round in 0..3 {
        let mut sends = Vec::new();
        for _ in 0..mimid_live::MAX_OUTSTANDING {
            let id = next_id;
            next_id += 1;
            let data = format!("send {id}");
            sends.push((id, send_op(&mut group, &alice, &room_id, data.as_bytes())));
        }

        let hold = f.hub.hold_room_for_test(&room_id).await.unwrap();
        for (id, op) in &sends {
            raw_send(&mut socket, &raw_request(*id, op.clone())).await;
        }
        // Barrier is handled in the connection's own loop, after the
        // Sends: its answer proves all 16 have been read and hold their
        // outstanding places, while their tasks wait for the room.
        let barrier = next_id;
        next_id += 1;
        raw_send(&mut socket, &raw_request(barrier, Op::Barrier)).await;
        match raw_receive(&mut socket, None).await {
            Some(ProviderMessage::Error(error)) => {
                assert_eq!(error.id, Some(barrier));
                assert_eq!(error.code, code::INVALID_ARGUMENTS);
            }
            other => panic!("unexpected {other:?}"),
        }

        let refused = next_id;
        next_id += 1;
        let data = format!("send {refused}");
        raw_send(
            &mut socket,
            &raw_request(
                refused,
                send_op(&mut group, &alice, &room_id, data.as_bytes()),
            ),
        )
        .await;
        match raw_receive(&mut socket, Some(OpKind::Send)).await {
            Some(ProviderMessage::Error(error)) => {
                assert_eq!(error.id, Some(refused));
                assert_eq!(error.code, code::RATE_LIMITED);
                // §5.1's outstanding-request refusal carries no
                // retryAfter; the account limits' do.
                assert_eq!(error.retry_after, None);
            }
            other => panic!("unexpected {other:?}"),
        }

        drop(hold);
        let mut answered = std::collections::BTreeSet::new();
        while answered.len() < mimid_live::MAX_OUTSTANDING {
            match raw_receive(&mut socket, Some(OpKind::Send)).await {
                Some(ProviderMessage::Ack(ack)) => {
                    assert!(answered.insert(ack.id), "duplicate answer to {}", ack.id);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        let expected: std::collections::BTreeSet<u64> = sends.iter().map(|(id, _)| *id).collect();
        assert_eq!(answered, expected);

        let list = next_id;
        next_id += 1;
        raw_send(&mut socket, &raw_request(list, Op::ListChats)).await;
        match raw_receive(&mut socket, Some(OpKind::ListChats)).await {
            Some(ProviderMessage::Ack(ack)) => assert_eq!(ack.id, list),
            other => panic!("unexpected {other:?}"),
        }
    }
}
