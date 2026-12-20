//! A message sent right after an invitation reaches the invitee (bead
//! mimid-1wgh.177.1.34).
//!
//! The provider stores a local user's accepted message at once
//! (`Follower::store_accepted`, decision mimid-1wgh.7.30), while the
//! Welcome of an accepted Commit reaches the provider only through the
//! hub's fanout queue. A message sent in the new epoch before the queue
//! is delivered is therefore stored before the Welcome, and a membership
//! that started at the Welcome hid it from the invitee for good.
//!
//! a.example hosts the room and is the provider of alice, who invites
//! dave, also of a.example. The fanout worker is driven by hand, so the
//! order is fixed: alice's Commit adding dave is accepted, alice sends a
//! message in the new epoch, and only then is the queue delivered.
//!
//! Oracles:
//!
//! - the hub's acceptance of the Commit and the message, and dave's
//!   Member, built from the Welcome dave sees, decrypting the message;
//! - the follower log's kinds in seq order, read straight from the
//!   database.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/key_packages.rs"]
mod key_packages;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/submit.rs"]
mod submit;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::{ALICE, BOB, ROOM_ID, no_components};
use key_packages::{Ask, NO_REQUIREMENTS};
use mimi_mls::member::{AppDataUpdate, ComponentOp, Incoming, Member};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::{ErrorSource, Identity, KeyPackageKind};
use mimi_protocol::component_id::{FRANK_AAD, PARTICIPANT_LIST};
use mimi_protocol::{
    ClientKeyMaterial, FanoutEvent, FanoutMessage, KeyMaterialResponse, ParticipantListUpdate,
    SubmitMessageResponse, SubmitResult, UpdateResult, UserRolePair, franking_tag,
};
use mimid_server::config::Domain;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::{LocalUser, Relay};
use mimid_server::hub::fanout::Fanout;
use mimid_server::hub::{Clock, Hub, SystemClock};
use mimid_server::peer::PeerClient;
use mimid_server::store::{ConsentDecision, Store};
use update::{ROLE_MEMBER, members_list};

/// A user of a.example, the hub's own provider, whom alice invites.
const DAVE: &[u8] = b"mimi://a.example/u/dave";

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

fn user(uri: &[u8]) -> LocalUser {
    LocalUser::authenticated(&common::domain(), text(uri)).unwrap()
}

/// An AppDataUpdate adding `user` to the participant list with
/// [`ROLE_MEMBER`].
fn add_participant(user: &[u8]) -> AppDataUpdate {
    AppDataUpdate::Update {
        component_id: PARTICIPANT_LIST,
        update: ParticipantListUpdate {
            changed_role_participants: vec![],
            removed_indices: vec![],
            added_participants: vec![UserRolePair {
                user: user.to_vec(),
                role_index: ROLE_MEMBER,
            }],
        }
        .tls_serialize_detached()
        .unwrap(),
    }
}

type Applied = Result<Option<Vec<u8>>, ErrorSource>;

/// An `apply` function whose participant list update gives `users`,
/// written out by hand: protocol-07 §7.5 appends added participants.
fn list_becomes(
    users: &'static [&'static [u8]],
) -> impl FnMut(u16, Option<&[u8]>, ComponentOp<'_>) -> Applied {
    move |component_id, _current, op| match (component_id, op) {
        (PARTICIPANT_LIST, ComponentOp::Update(_)) => {
            Ok(Some(members_list(users).tls_serialize_detached().unwrap()))
        }
        _ => Err("unexpected AppDataUpdate".into()),
    }
}

/// a.example as `main.rs` wires it, except that the fanout worker is not
/// spawned: the test delivers the outbox with [`Fanout::deliver_due`].
struct Provider {
    _dir: tempfile::TempDir,
    store: Store,
    db: sqlx::SqlitePool,
    hub: Arc<Hub>,
    follower: Arc<Follower>,
    key_packages: Arc<KeyPackages>,
    fanout: Fanout<Arc<Follower>>,
}

impl Provider {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let domain = common::domain();
        let path = dir.path().join("mimid.sqlite");
        let store = Store::open_without_fsync(&path, &domain).await.unwrap();
        let db = update::connect(&path).await;
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let peers = || PeerClient::new(&domain, BTreeMap::<Domain, _>::new()).unwrap();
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
        );
        let hub = Arc::new(
            Hub::open(store.clone(), domain.clone(), Arc::clone(&clock))
                .await
                .unwrap()
                .with_peers(peers())
                .with_local_key_material(Arc::clone(&key_packages) as _),
        );
        follower
            .set_relay(Relay::new(Arc::clone(&hub), peers()))
            .unwrap();
        Self {
            _dir: dir,
            store,
            db,
            hub,
            follower,
            key_packages,
            fanout,
        }
    }

    /// The kinds of the room's follower log, in seq order.
    async fn kinds(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT kind FROM follower_event WHERE room_id = ? ORDER BY seq")
            .bind(ROOM_ID)
            .fetch_all(&self.db)
            .await
            .unwrap()
    }

    /// Every FanoutMessage `uri` may see in the room, in order.
    async fn visible(&self, uri: &[u8]) -> Vec<FanoutMessage> {
        self.follower
            .events(&user(uri), ROOM_ID, 0, 100)
            .await
            .unwrap()
            .into_iter()
            .map(|event| FanoutMessage::tls_deserialize_exact(&event.bytes).unwrap())
            .collect()
    }
}

/// alice invites dave, and her next message is stored before the hub's
/// fanout delivers the Welcome; dave still sees the message, after the
/// Welcome that lets him read it.
#[tokio::test]
async fn a_message_stored_before_the_welcome_reaches_the_invitee() {
    let mut a = Provider::start().await;

    // Epoch 1: alice hosts a room with bob; alice's membership starts at
    // the next event, as the caller of create_room records it.
    let (room, group_info, tree) = update::member_group(
        &a.hub,
        b"welcome-order",
        &members_list(&[ALICE, BOB]),
        common::base_room_policy(),
    );
    let update::MemberRoom {
        alice,
        alice_group: mut group,
        ..
    } = room;
    let since = a.store.follower_next_seq().await.unwrap();
    a.hub
        .create_room(ROOM_ID, ALICE, &group_info, &tree)
        .await
        .unwrap();
    a.store
        .add_follower_member(ROOM_ID, &common::domain(), text(ALICE), since, 0)
        .await
        .unwrap();

    // dave uploads a KeyPackage, which alice claims through keyMaterial.
    let dave = Identity::generate(DAVE, mimi_mls::Store::open_in_memory().unwrap()).unwrap();
    a.key_packages
        .upload_key_package(
            &user(DAVE),
            &dave.key_package(KeyPackageKind::OneTime).unwrap(),
        )
        .await
        .unwrap();
    common::set_consent_decision(
        &a.store,
        &common::domain(),
        text(DAVE),
        text(ALICE),
        Some(ROOM_ID),
        ConsentDecision::Grant,
        0,
    )
    .await;
    let response = a
        .follower
        .relay_key_material(
            &user(ALICE),
            &key_packages::request(&Ask {
                requesting_user: text(ALICE),
                credential_identity: text(ALICE),
                target_user: text(DAVE),
                room_id: ROOM_ID,
                required_capabilities: NO_REQUIREMENTS,
            }),
        )
        .await
        .unwrap();
    let response = KeyMaterialResponse::tls_deserialize_exact(&response).unwrap();
    let [ClientKeyMaterial::Success { key_package, .. }] = response.clients.as_slice() else {
        panic!("one client with a KeyPackage: {:?}", response.clients);
    };
    let key_package = key_package.tls_serialize_detached().unwrap();

    // Epoch 2: alice adds dave. The hub accepts and queues the Commit and
    // the Welcome; the provider stores alice's own copy of the Commit.
    let bundle = group
        .commit(
            &alice,
            &[&key_package],
            &[],
            &[add_participant(DAVE)],
            list_becomes(&[ALICE, BOB, DAVE]),
        )
        .unwrap();
    group.merge_pending_commit(&alice).unwrap();
    let response = a
        .follower
        .relay_update(
            &user(ALICE),
            ROOM_ID,
            &update::commit_request(
                &bundle.commit,
                bundle.welcome.as_deref(),
                &bundle.group_info,
                &group.ratchet_tree().unwrap(),
            ),
        )
        .await
        .unwrap();
    assert!(matches!(
        update::response(&response).0,
        UpdateResult::Success { .. }
    ));

    // alice sends in epoch 2 before the queue moves.
    let data = b"hello dave".to_vec();
    let salt = [7; 16];
    let message = group
        .send(
            &alice,
            &data,
            &[(FRANK_AAD, franking_tag(&salt, &data).to_vec())],
        )
        .unwrap();
    let response = a
        .follower
        .relay_submit_message(
            &user(ALICE),
            ROOM_ID,
            &submit::submit_request(&message, ALICE),
        )
        .await
        .unwrap();
    assert!(matches!(
        SubmitMessageResponse::tls_deserialize_exact(response.as_slice())
            .unwrap()
            .result,
        SubmitResult::Accepted { .. }
    ));

    // The queue: the Commit and the message are echoes, absorbed, and the
    // Welcome is stored after the message.
    assert_eq!(a.fanout.deliver_due().await.unwrap(), None);
    assert_eq!(a.kinds().await, ["commit", "application", "welcome"]);

    // dave sees the message, and the Welcome lets him read it. The Commit
    // that added him is from before he joined and stays hidden.
    let seen = a.visible(DAVE).await;
    let kinds: Vec<&str> = seen
        .iter()
        .map(|message| match &message.event {
            FanoutEvent::Application { .. } => "application",
            FanoutEvent::Welcome { .. } => "welcome",
            FanoutEvent::Commit { .. } => "commit",
            FanoutEvent::Proposal { .. } => "proposal",
        })
        .collect();
    assert_eq!(kinds, ["application", "welcome"], "dave's view");
    let FanoutEvent::Welcome {
        message: welcome,
        ratchet_tree_option,
    } = &seen[1].event
    else {
        unreachable!()
    };
    let mut dave_group = Member::join_welcome(
        &dave,
        welcome.as_bytes(),
        ratchet_tree_option.ratchet_tree(),
    )
    .unwrap()
    .member;
    let FanoutEvent::Application { message, .. } = &seen[0].event else {
        unreachable!()
    };
    match dave_group
        .process(&dave, message.as_bytes(), no_components)
        .unwrap()
    {
        Incoming::Application {
            sender_identity,
            data: got,
            ..
        } => {
            assert_eq!(sender_identity, ALICE);
            assert_eq!(got, data);
        }
        other => panic!("not an application message: {other:?}"),
    }
}
