//! Sender trust on messages, verification, and accepting a changed
//! identity (bead mimid-7n7n.10.6; docs/design/identity-trust.md §2.3,
//! §3.2, §4.3, §5.2, §5.3; decisions mimid-1wgh.207, mimid-1wgh.208,
//! mimid-1wgh.210).
//!
//! - Each received message names its device and keeps the trust it
//!   arrived with: a verified person's new BasicCredential device gives
//!   `unverified`, and a later verify rewrites no earlier message.
//! - Accepting a downgrade writes the warning notice, and the next sync
//!   binds the contact's devices again.
//! - Verifying a changed contact accepts the SCID they presented, and
//!   only the one the user compared.
//! - The comparison codes, two-sided, one-sided and the user's own, are
//!   the fingerprint module's.
//! - A reaction keeps its own device key and trust, independent of the
//!   Message's and of later verification, edits and retractions
//!   (decision mimid-islt).
//!
//! Oracles: the precedence table of identity-trust.md §2.3 (the
//! row-by-row test is `record`'s unit test); the digits are
//! `mimid_agent_core::fingerprint`'s over the SCIDs the test's logs
//! made (that module is checked against a Python reproduction of
//! libsignal's arithmetic, tests/fixtures/fingerprint in
//! mimid-agent-core); a device's key is its agent's own signature key.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mimid_agent_core::fingerprint::{client_id, comparison_code, user_half};
use mimid_agent_core::mls_didwebvh::PublicKey;
use mimid_agent_core::mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mimid_agent_core::{Agent, AgentConfig, HostOptions, RoomStatus, SenderBinding};
use mimid_agent_store::action::{Code, Comparison};
use mimid_agent_store::notice::{identity_accepted_notice, one_sided_label};
use mimid_agent_store::record::{Message, NoticeKind, Sender, SenderTrust};
use mimid_agent_store::{ActionError, Change, InvitePolicy, Store};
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

struct Server {
    base: String,
    tokens: BTreeMap<&'static str, String>,
    changes: common::Changes,
}

/// a.example's stack as in tests/clients.rs.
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

/// `user`'s device whose state is in `dir/name`.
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

/// A did:webvh log for `user` listing `devices`, with one update key
/// from `seed`: another seed, another SCID.
fn log(user: &str, seed: u8, devices: &[&Agent]) -> DidLog {
    let signer = UpdateKey::from_seed(&[seed; 32]);
    let keys: Vec<PublicKey> = devices
        .iter()
        .map(|d| d.signature_public_key().try_into().unwrap())
        .collect();
    DidLog::create_also_known_as(
        "a.example",
        user.rsplit('/').next().unwrap(),
        "2026-12-03T12:00:00Z",
        &Parameters {
            update_keys: Some(vec![signer.multikey()]),
            next_key_hashes: None,
        },
        &signer,
        &keys,
        &[user.to_owned()],
    )
    .unwrap()
}

/// The store over `user`'s device `name`, with its database.
async fn store(server: &Server, user: &'static str, dir: &Path, name: &str) -> Store {
    let store = Store::new(device(server, user, dir, name).await, InvitePolicy::Any);
    store.open_database().await.unwrap();
    store
}

/// Syncs `store` until `done` holds.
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

/// Has `second`, a device of a user whose first device recorded `room`
/// as accepted, join it by external Commit, as tests/clients.rs does.
async fn join_own_room(second: &mut Agent, room: &str, changes: &common::Changes) {
    let mut watch = changes.watch_server();
    loop {
        second.join_own_rooms().await.unwrap();
        if second
            .rooms()
            .iter()
            .any(|r| r.uri == room && r.status == RoomStatus::Active)
        {
            return;
        }
        if !second.poll().await.unwrap().is_empty() {
            continue;
        }
        watch.next("the second device to join").await;
    }
}

/// `store`'s message whose body is `body`, if stored.
fn message(store: &Store, body: &str) -> Option<Message> {
    store
        .state()
        .messages()
        .values()
        .find(|m| m.body == body && m.notice.is_none())
        .cloned()
}

/// Sends `body` from `agent` into `room` and syncs `store` until it is
/// stored; returns it.
async fn received(
    store: &Store,
    changes: &common::Changes,
    agent: &mut Agent,
    room: &str,
    body: &str,
) -> Message {
    agent.send_text(room, body).await.unwrap();
    until_store(store, changes, |s| message(s, body).is_some()).await;
    message(store, body).unwrap()
}

/// `agent`'s Client key.
fn key_of(agent: &Agent) -> String {
    client_id(agent.signature_public_key()).to_string()
}

/// Where [`notices`] says a notice of the system Chat is: an
/// account-level notice goes there (bead mimid-7n7n.28, step 2).
const SYSTEM: &str = "the system Chat";

/// `store`'s notices of `kind`'s variant: (room URI, or [`SYSTEM`], the
/// notice, its text).
fn notices(store: &Store, which: fn(&NoticeKind) -> bool) -> Vec<(String, NoticeKind, String)> {
    let state = store.state();
    state
        .messages()
        .values()
        .filter_map(|m| {
            let kind = m.notice.as_ref().filter(|k| which(k))?;
            assert_eq!(m.sender, Sender::Agent);
            let place = if state.is_system_chat(&m.room) {
                SYSTEM.to_owned()
            } else {
                state.rooms()[&m.room].uri.clone()
            };
            Some((place, kind.clone(), m.body.clone()))
        })
        .collect()
}

/// alice has two BasicCredential devices; bob verifies the first by its
/// fingerprint. Its messages are `provider` before and `verified` after;
/// the second device's are `unverified` until bob verifies it too, and
/// verifying it rewrites none already stored. Forgetting alice forgets
/// her devices' records, each published.
#[tokio::test]
async fn a_verified_persons_new_basic_device_is_unverified_and_snapshots_stay() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let changes = server.changes.clone();
    let mut a1 = device(&server, ALICE, dir.path(), "alice-1").await;
    let bob = store(&server, BOB, dir.path(), "bob").await;
    bob.agent()
        .lock()
        .await
        .publish_key_packages(1)
        .await
        .unwrap();
    let room = a1.host_room(&HostOptions::named("r")).await.unwrap();
    a1.invite(&room, BOB).await.unwrap();

    let first = received(&bob, &changes, &mut a1, &room, "one").await;
    assert_eq!(first.sender_client, Some(key_of(&a1)));
    assert_eq!(first.sender_trust, Some(SenderTrust::Provider));

    // A one-to-one room. A verification notice is account-level (bead
    // mimid-7n7n.28): one, in the system Chat.
    a1.publish_key_packages(1).await.unwrap();
    let (_direct, made) = bob.open_direct(bob.new_key(), ALICE).await.unwrap();
    assert!(made);
    until_store(&bob, &changes, |s| {
        s.state().clients().contains_key(&key_of(&a1))
    })
    .await;
    let seq = bob.last_seq();
    assert!(bob.verify_client(&key_of(&a1)).await.unwrap());
    assert!(!bob.verify_client(&key_of(&a1)).await.unwrap(), "once");
    let record = bob.state().clients()[&key_of(&a1)].clone();
    assert!(record.verified_at.is_some());
    bob.save().await.unwrap();
    let published: Vec<Change> = bob
        .changes_since(seq)
        .unwrap()
        .into_iter()
        .map(|(_, c)| c)
        .collect();
    assert!(published.contains(&Change::ClientChanged(key_of(&a1))));
    let verified = notices(&bob, |k| {
        matches!(k, NoticeKind::VerificationChanged { .. })
    });
    assert_eq!(verified.len(), 1, "{verified:#?}");
    assert_eq!(verified[0].0, SYSTEM);
    assert_eq!(
        verified[0].1,
        NoticeKind::VerificationChanged {
            user: ALICE.to_owned(),
            client: Some(key_of(&a1)),
            verified: true,
        }
    );
    let group = &record.fingerprint.unwrap()[..5];
    assert!(
        verified[0].2.contains(&format!("fingerprint {group} ...")),
        "{}",
        verified[0].2
    );

    let second = received(&bob, &changes, &mut a1, &room, "two").await;
    assert_eq!(second.sender_trust, Some(SenderTrust::Verified));
    assert_eq!(
        message(&bob, "one").unwrap().sender_trust,
        Some(SenderTrust::Provider),
        "not rewritten by the verify"
    );

    // alice's second device: not covered by what bob verified.
    a1.join_own_rooms().await.unwrap();
    let mut a2 = device(&server, ALICE, dir.path(), "alice-2").await;
    join_own_room(&mut a2, &room, &changes).await;
    let third = received(&bob, &changes, &mut a2, &room, "three").await;
    assert_eq!(third.sender_client, Some(key_of(&a2)));
    assert_eq!(third.sender_trust, Some(SenderTrust::Unverified));
    assert!(third.sender_trust.unwrap().is_marked());

    until_store(&bob, &changes, |s| {
        s.state().clients().contains_key(&key_of(&a2))
    })
    .await;
    assert!(bob.verify_client(&key_of(&a2)).await.unwrap());
    let fourth = received(&bob, &changes, &mut a2, &room, "four").await;
    assert_eq!(fourth.sender_trust, Some(SenderTrust::Verified));
    assert_eq!(
        message(&bob, "three").unwrap().sender_trust,
        Some(SenderTrust::Unverified),
        "a later verify rewrites no earlier snapshot"
    );

    // Unverified again, the device is `unverified` while the other one
    // is still verified, and nothing stored moves.
    assert!(bob.unverify_client(&key_of(&a2)).await.unwrap());
    assert!(!bob.unverify_client(&key_of(&a2)).await.unwrap());
    let fifth = received(&bob, &changes, &mut a2, &room, "five").await;
    assert_eq!(fifth.sender_trust, Some(SenderTrust::Unverified));
    assert_eq!(
        message(&bob, "four").unwrap().sender_trust,
        Some(SenderTrust::Verified)
    );
    let unverified = notices(&bob, |k| {
        matches!(
            k,
            NoticeKind::VerificationChanged {
                verified: false,
                ..
            }
        )
    });
    assert_eq!(unverified.len(), 1, "{unverified:#?}");

    // No such device; and none of alice's is anything per user.
    assert!(matches!(
        bob.verify_client("nosuchclient").await,
        Err(ActionError::NoSuchClient(_))
    ));
    let refused = bob.verify_person(ALICE, "QmAnything").await;
    assert!(
        matches!(&refused, Err(ActionError::NoUserIdentity(why)) if why.contains("nothing per-user")),
        "{refused:?}"
    );
    assert!(matches!(
        bob.comparison_code(ALICE).await,
        Err(ActionError::NoUserIdentity(_))
    ));

    // Forgetting alice forgets her devices, each published.
    let person = bob.state().person_of_user(ALICE).unwrap().clone();
    let seq = bob.last_seq();
    bob.forget_person(&person).unwrap();
    assert!(bob.state().clients().values().all(|c| c.user != ALICE));
    bob.save().await.unwrap();
    let published: Vec<Change> = bob
        .changes_since(seq)
        .unwrap()
        .into_iter()
        .map(|(_, c)| c)
        .collect();
    for key in [key_of(&a1), key_of(&a2)] {
        assert!(
            published.contains(&Change::ClientForgotten(key)),
            "{published:?}"
        );
    }
}

/// bob, with no did:webvh of his own, sees alice's 30-digit half with
/// the one-sided label. A BasicCredential device of alice's breaks the
/// pin: its message is `changed`. bob accepts the downgrade: the warning
/// notice goes into the room holding the identity notice, the next sync
/// binds the device as BasicCredential with no Commit, and its next
/// message is `provider` while the earlier one stays `changed`.
#[tokio::test]
async fn an_accepted_downgrade_warns_and_the_next_sync_rebinds() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let changes = server.changes.clone();
    let mut a1 = device(&server, ALICE, dir.path(), "alice-1").await;
    let log = log(ALICE, 0x11, &[&a1]);
    let scid = log.verified().scid().to_owned();
    a1.use_did_webvh_credential(log.credential().unwrap())
        .await
        .unwrap();
    let bob = store(&server, BOB, dir.path(), "bob").await;
    bob.agent()
        .lock()
        .await
        .publish_key_packages(2)
        .await
        .unwrap();
    let one = a1.host_room(&HostOptions::named("one")).await.unwrap();
    a1.invite(&one, BOB).await.unwrap();
    let pinned = received(&bob, &changes, &mut a1, &one, "pinned").await;
    assert_eq!(pinned.sender_trust, Some(SenderTrust::Pinned));
    assert!(!SenderTrust::Pinned.is_marked());

    // One-sided: alice's half, the same digits her own agent shows.
    let comparison = bob.comparison_code(ALICE).await.unwrap();
    let half = user_half(&scid, ALICE).unwrap();
    assert_eq!(
        (comparison.user.as_str(), comparison.scid.as_str()),
        (ALICE, scid.as_str())
    );
    assert!(!comparison.changed);
    assert_eq!(
        comparison.code,
        Code::TheirsOnly {
            half,
            label: one_sided_label(ALICE),
        }
    );
    // bob has nothing of his own to show.
    assert!(matches!(
        bob.comparison_code(BOB).await,
        Err(ActionError::NoUserIdentity(_))
    ));

    // A BasicCredential device of alice's, against bob's pin.
    let mut basic = device(&server, ALICE, dir.path(), "alice-basic").await;
    let two = basic.host_room(&HostOptions::named("two")).await.unwrap();
    basic.invite(&two, BOB).await.unwrap();
    let before = received(&bob, &changes, &mut basic, &two, "before").await;
    assert_eq!(before.sender_trust, Some(SenderTrust::Changed));
    assert_eq!(before.sender_client, Some(key_of(&basic)));
    until_store(&bob, &changes, |s| {
        s.state()
            .clients()
            .get(&key_of(&basic))
            .is_some_and(|c| matches!(c.binding, SenderBinding::DidWebvhChanged { .. }))
    })
    .await;
    // One identity notice, however many of alice's rooms report it (bead
    // mimid-7n7n.28).
    let identity = notices(&bob, |k| matches!(k, NoticeKind::IdentityChanged { .. }));
    assert_eq!(identity.len(), 1, "{identity:#?}");

    // The downgrade.
    let accepted = bob.accept_identity(ALICE, None).await.unwrap();
    assert!(accepted.is_downgrade());
    assert_eq!(accepted.previous.as_deref(), Some(scid.as_str()));
    assert_eq!(bob.agent().lock().await.pinned_scid(ALICE), None);
    let warned = notices(&bob, |k| matches!(k, NoticeKind::IdentityAccepted { .. }));
    assert_eq!(warned.len(), 1, "{warned:#?}");
    let (room, kind, text) = &warned[0];
    assert_eq!(room, SYSTEM);
    assert_eq!(
        kind,
        &NoticeKind::IdentityAccepted {
            user: ALICE.to_owned(),
            previous: Some(scid.clone()),
            scid: None,
        }
    );
    assert_eq!(text, &identity_accepted_notice(ALICE, None));
    assert!(text.starts_with("Security warning"), "{text}");

    // The next sync binds alice's devices again, with no Commit.
    bob.sync().await.unwrap();
    assert_eq!(
        bob.state().clients()[&key_of(&basic)].binding,
        SenderBinding::Basic
    );
    let after = received(&bob, &changes, &mut basic, &two, "after").await;
    assert_eq!(after.sender_trust, Some(SenderTrust::Provider));
    assert_eq!(
        message(&bob, "before").unwrap().sender_trust,
        Some(SenderTrust::Changed),
        "the snapshot outlives the accept"
    );
    assert!(matches!(
        bob.comparison_code(ALICE).await,
        Err(ActionError::NoUserIdentity(_))
    ));
}

/// alice and bob both have did:webvh: the code is the 60 digits of both
/// halves, and bob's own half is one of them. bob verifies alice; her
/// messages are `verified`. alice then presents another SCID (bob's
/// invite is refused against the pin): the code is over it, marked
/// changed; confirming the old SCID is refused, confirming the new one
/// accepts it and verifies it, after which the device of the old SCID
/// is `changed`.
#[tokio::test]
async fn verifying_a_changed_contact_accepts_only_the_compared_scid() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let changes = server.changes.clone();
    let mut a1 = device(&server, ALICE, dir.path(), "alice-1").await;
    let alice_log = log(ALICE, 0x11, &[&a1]);
    let old = alice_log.verified().scid().to_owned();
    a1.use_did_webvh_credential(alice_log.credential().unwrap())
        .await
        .unwrap();
    let bob = store(&server, BOB, dir.path(), "bob").await;
    let own = {
        let mut agent = bob.agent().lock().await;
        let bob_log = log(BOB, 0x22, &[&*agent]);
        agent
            .use_did_webvh_credential(bob_log.credential().unwrap())
            .await
            .unwrap();
        agent.publish_key_packages(1).await.unwrap();
        bob_log.verified().scid().to_owned()
    };
    let one = a1.host_room(&HostOptions::named("one")).await.unwrap();
    a1.invite(&one, BOB).await.unwrap();
    let first = received(&bob, &changes, &mut a1, &one, "first").await;
    assert_eq!(first.sender_trust, Some(SenderTrust::Pinned));

    // Two-sided, the same from either side.
    let bob_half = user_half(&own, BOB).unwrap();
    let alice_half = user_half(&old, ALICE).unwrap();
    let comparison = bob.comparison_code(ALICE).await.unwrap();
    assert_eq!(
        comparison.code,
        Code::Both(comparison_code(&bob_half, &alice_half))
    );
    assert_eq!(
        comparison.code,
        Code::Both(comparison_code(&alice_half, &bob_half))
    );
    let Comparison { scid, changed, .. } = comparison;
    assert_eq!((scid.as_str(), changed), (old.as_str(), false));
    assert_eq!(
        bob.comparison_code(BOB).await.unwrap().code,
        Code::Own(bob_half)
    );
    assert!(matches!(
        bob.verify_person(BOB, &own).await,
        Err(ActionError::OwnIdentity)
    ));

    assert!(bob.verify_person(ALICE, &old).await.unwrap());
    assert!(!bob.verify_person(ALICE, &old).await.unwrap(), "once");
    let person = bob.state().person_of_user(ALICE).unwrap().clone();
    assert_eq!(
        bob.state().people()[&person].verified_scid.as_deref(),
        Some(old.as_str())
    );
    let verified = received(&bob, &changes, &mut a1, &one, "verified").await;
    assert_eq!(verified.sender_trust, Some(SenderTrust::Verified));

    // alice under another log: bob's invite of her is refused, and the
    // SCID she presented is kept.
    let mut a2 = device(&server, ALICE, dir.path(), "alice-2").await;
    let rotated = log(ALICE, 0x33, &[&a2]);
    let new = rotated.verified().scid().to_owned();
    a2.use_did_webvh_credential(rotated.credential().unwrap())
        .await
        .unwrap();
    a2.publish_key_packages(1).await.unwrap();
    {
        let mut agent = bob.agent().lock().await;
        let two = agent.host_room(&HostOptions::named("two")).await.unwrap();
        assert!(agent.invite(&two, ALICE).await.is_err());
        assert_eq!(agent.presented_scid(ALICE), Some(new.as_str()));
    }
    let comparison = bob.comparison_code(ALICE).await.unwrap();
    assert_eq!(
        (comparison.scid.as_str(), comparison.changed),
        (new.as_str(), true)
    );
    assert_eq!(
        comparison.code,
        Code::Both(comparison_code(
            &user_half(&own, BOB).unwrap(),
            &user_half(&new, ALICE).unwrap()
        ))
    );

    // Confirming digits that are not the ones presented now is refused,
    // and moves nothing.
    let refused = bob.verify_person(ALICE, &old).await;
    assert!(
        matches!(&refused, Err(ActionError::ComparedOther { compared, current })
                 if *compared == old && *current == new),
        "{refused:?}"
    );
    assert_eq!(
        bob.agent().lock().await.pinned_scid(ALICE),
        Some(old.as_str())
    );

    // Confirming the new one accepts it and verifies it.
    assert!(bob.verify_person(ALICE, &new).await.unwrap());
    {
        let agent = bob.agent().lock().await;
        assert_eq!(agent.pinned_scid(ALICE), Some(new.as_str()));
        assert_eq!(agent.presented_scid(ALICE), None);
    }
    assert_eq!(
        bob.state().people()[&person].verified_scid.as_deref(),
        Some(new.as_str())
    );
    // a1 still presents the old SCID: changed, now that the pin moved.
    let stale = received(&bob, &changes, &mut a1, &one, "stale").await;
    assert_eq!(stale.sender_trust, Some(SenderTrust::Changed));
    assert_eq!(
        message(&bob, "verified").unwrap().sender_trust,
        Some(SenderTrust::Verified)
    );

    // Unverifying clears it.
    assert!(bob.unverify_person(ALICE).await);
    assert!(!bob.unverify_person(ALICE).await);
    assert_eq!(bob.state().people()[&person].verified_scid, None);
}

/// Regression test for bead mimid-7n7n.28, step 2: an account-level
/// notice goes into the system Chat, made at the first one even for a
/// user in no room, and later ones into the same Chat; the Chat is no
/// room, and its history is readable like a room's. Deleted, it goes
/// with its notices, and the next notice makes a new one under a new
/// key (Mark, 2026-12-03, 4A).
#[tokio::test]
async fn account_notices_make_and_fill_the_system_chat_and_it_comes_back_new() {
    use mimid_agent_store::history::{Direction, Point};
    use mimid_agent_store::reachability::reachability_notice;

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = store(&server, BOB, dir.path(), "bob").await;
    assert!(bob.system_chat().is_none(), "none before the first notice");

    let seq = bob.last_seq();
    bob.tell_reachability(false).await;
    let chat = bob.system_chat().expect("made by the first notice");
    assert!(bob.state().rooms().is_empty(), "the system Chat is no room");
    let published: Vec<Change> = bob
        .changes_since(seq)
        .unwrap()
        .into_iter()
        .map(|(_, c)| c)
        .collect();
    assert!(published.contains(&Change::SystemChatAdded(chat.key.clone())));
    bob.tell_reachability(true).await;
    assert_eq!(bob.system_chat().unwrap().key, chat.key, "the same Chat");
    let notices = notices(&bob, |k| {
        matches!(
            k,
            NoticeKind::ProviderUnreachable | NoticeKind::ProviderReachable
        )
    });
    let texts: Vec<&str> = notices.iter().map(|(_, _, t)| t.as_str()).collect();
    assert_eq!(
        texts,
        [reachability_notice(false), reachability_notice(true)],
        "{notices:#?}"
    );
    assert!(notices.iter().all(|(place, _, _)| place == SYSTEM));
    let page = bob
        .history(&chat.key, &Point::Edge, Direction::Before, 10)
        .unwrap();
    assert_eq!(page.messages.len(), 2);

    let seq = bob.last_seq();
    assert_eq!(bob.forget_system_chat(), Some(chat.key.clone()));
    assert!(bob.system_chat().is_none());
    assert!(
        bob.state().messages().is_empty(),
        "its notices went with it"
    );
    bob.save().await.unwrap();
    let published: Vec<Change> = bob
        .changes_since(seq)
        .unwrap()
        .into_iter()
        .map(|(_, c)| c)
        .collect();
    assert!(
        published.iter().any(
            |c| matches!(c, Change::SystemChatForgotten { key, messages, .. }
                if *key == chat.key && messages.len() == 2)
        ),
        "{published:#?}"
    );
    assert_eq!(bob.forget_system_chat(), None);

    bob.tell_reachability(false).await;
    let again = bob.system_chat().expect("made again by the next notice");
    assert_ne!(again.key, chat.key);
    assert_ne!(again.contact, chat.contact);
    assert_eq!(bob.state().system_messages().len(), 1);
}

/// Regression test for bead mimid-7n7n.32: the provider lost, back and
/// lost again in one millisecond is three notices, the last saying it is
/// lost, not two that leave the user told it is back.
#[tokio::test]
async fn reachability_transitions_in_one_millisecond_are_each_told() {
    use mimid_agent_store::reachability::reachability_notice;

    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let bob = store(&server, BOB, dir.path(), "bob").await;

    let at = 1_700_000_100_123;
    bob.tell_reachability_at(false, at).await;
    bob.tell_reachability_at(true, at).await;
    bob.tell_reachability_at(false, at).await;
    let notices = notices(&bob, |k| {
        matches!(
            k,
            NoticeKind::ProviderUnreachable | NoticeKind::ProviderReachable
        )
    });
    let texts: Vec<&str> = notices.iter().map(|(_, _, t)| t.as_str()).collect();
    assert_eq!(
        texts,
        [
            reachability_notice(false),
            reachability_notice(true),
            reachability_notice(false)
        ],
        "{notices:#?}"
    );
}

/// Regression test for bead mimid-hehk.126: an edit, a reaction and a
/// retraction from a device of alice's that bob has not verified are
/// marked by that device's trust, not by the trust of the message they
/// change. alice's first device is verified; her second sends the edit,
/// the reaction and the retraction of the first device's messages, and
/// each record they change is `unverified` and names the second device.
/// The first device editing the second's message after that keeps the
/// mark: an edit never makes a message less marked.
#[tokio::test]
async fn an_edit_reaction_or_retraction_carries_its_own_devices_trust() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let changes = server.changes.clone();
    let mut a1 = device(&server, ALICE, dir.path(), "alice-1").await;
    let bob = store(&server, BOB, dir.path(), "bob").await;
    bob.agent()
        .lock()
        .await
        .publish_key_packages(1)
        .await
        .unwrap();
    let room = a1.host_room(&HostOptions::named("r")).await.unwrap();
    a1.invite(&room, BOB).await.unwrap();
    received(&bob, &changes, &mut a1, &room, "hello").await;
    until_store(&bob, &changes, |s| {
        s.state().clients().contains_key(&key_of(&a1))
    })
    .await;
    assert!(bob.verify_client(&key_of(&a1)).await.unwrap());
    let edited = a1.send_text(&room, "to edit").await.unwrap();
    let reacted = a1.send_text(&room, "to react to").await.unwrap();
    let retracted = a1.send_text(&room, "to retract").await.unwrap();
    until_store(&bob, &changes, |s| message(s, "to retract").is_some()).await;
    for body in ["to edit", "to react to", "to retract"] {
        assert_eq!(
            message(&bob, body).unwrap().sender_trust,
            Some(SenderTrust::Verified),
            "{body}"
        );
    }

    a1.join_own_rooms().await.unwrap();
    let mut a2 = device(&server, ALICE, dir.path(), "alice-2").await;
    join_own_room(&mut a2, &room, &changes).await;

    // The edit: the record shows the second device's text, so its trust.
    a2.send_edit(&room, &edited.message_id, "edited by two", false)
        .await
        .unwrap();
    until_store(&bob, &changes, |s| message(s, "edited by two").is_some()).await;
    let m = message(&bob, "edited by two").unwrap();
    assert_eq!(m.sender_trust, Some(SenderTrust::Unverified));
    assert_eq!(m.sender_client, Some(key_of(&a2)));

    // The reaction: its own record keeps its device's trust.
    a2.send_reaction(&room, &reacted.message_id, "+1")
        .await
        .unwrap();
    until_store(&bob, &changes, |s| {
        message(s, "to react to").is_some_and(|m| !m.reactions.is_empty())
    })
    .await;
    let m = message(&bob, "to react to").unwrap();
    assert_eq!(m.reactions[0].sender_trust, Some(SenderTrust::Unverified));
    assert_eq!(m.reactions[0].sender_client, Some(key_of(&a2)));
    assert_eq!(
        m.sender_trust,
        Some(SenderTrust::Verified),
        "the message's own"
    );

    // The retraction.
    let key = message(&bob, "to retract").unwrap().key;
    a2.send_retraction(&room, &retracted.message_id, false)
        .await
        .unwrap();
    until_store(&bob, &changes, |s| {
        s.state().messages()[&key].deleted.is_some()
    })
    .await;
    let m = bob.state().messages()[&key].clone();
    assert_eq!(m.sender_trust, Some(SenderTrust::Unverified));
    assert_eq!(m.sender_client, Some(key_of(&a2)));
    // Another message's retraction leaves the reaction's own snapshot.
    let m = message(&bob, "to react to").unwrap();
    assert_eq!(m.reactions[0].sender_trust, Some(SenderTrust::Unverified));
    assert_eq!(m.reactions[0].sender_client, Some(key_of(&a2)));

    // The verified device editing it again does not take the mark away.
    // It reads the second device's join first, or its epoch is old.
    a1.poll().await.unwrap();
    a1.send_edit(&room, &edited.message_id, "edited by one", false)
        .await
        .unwrap();
    until_store(&bob, &changes, |s| message(s, "edited by one").is_some()).await;
    let m = message(&bob, "edited by one").unwrap();
    assert_eq!(m.sender_trust, Some(SenderTrust::Unverified));
    assert_eq!(m.sender_client, Some(key_of(&a2)));

    // Verifying the reacting device later rewrites no reaction: the
    // snapshot is what was true when it arrived (decision mimid-islt).
    until_store(&bob, &changes, |s| {
        s.state().clients().contains_key(&key_of(&a2))
    })
    .await;
    assert!(bob.verify_client(&key_of(&a2)).await.unwrap());
    let m = message(&bob, "to react to").unwrap();
    assert_eq!(m.reactions[0].sender_trust, Some(SenderTrust::Unverified));
    assert_eq!(m.reactions[0].sender_client, Some(key_of(&a2)));

    // An edit of the reacted-to Message moves the Message's pair, never
    // the reaction's (decision mimid-islt).
    a1.send_edit(
        &room,
        &reacted.message_id,
        "react target edited by one",
        false,
    )
    .await
    .unwrap();
    until_store(&bob, &changes, |s| {
        message(s, "react target edited by one").is_some()
    })
    .await;
    let m = message(&bob, "react target edited by one").unwrap();
    assert_eq!(m.sender_trust, Some(SenderTrust::Verified));
    assert_eq!(m.sender_client, Some(key_of(&a1)));
    assert_eq!(m.reactions[0].sender_trust, Some(SenderTrust::Unverified));
    assert_eq!(m.reactions[0].sender_client, Some(key_of(&a2)));
}
