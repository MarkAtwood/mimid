//! A Welcome too large to carry the room's ratchet tree (decision
//! mimid-1wgh.81; bug mimid-jvde), through a real mimid server: the hub
//! sends it with the RatchetTreeOption `distributionService`, and each
//! invited device fetches the tree with GroupInfo/fetch, over JMAP or over
//! the live stream, joins from the Welcome with it, and talks.
//!
//! The hub's limit is lowered with its test hook
//! (`Hub::with_body_limit`), not by a room of thousands. The limit is one
//! octet under the length of the `full` Welcome in a first run of the same
//! scenario with the real limit; every length in it is fixed, and the test
//! checks that the second run's `full` Welcome would have had that length.
//!
//! Oracles:
//!
//! - The Welcome FanoutMessage bob's provider stored, decoded: `full` with
//!   the hub's tree under the real limit, `distributionService` and no tree
//!   under the lowered one.
//! - MLS agreement after the join (RFC 9420 §8.7): the joined devices
//!   verified the fetched tree against the Welcome's signed GroupInfo.
//! - Plaintext equality both ways, under the sender's message ID.
//! - The room's roles lack `canAddOwnClient`, so the hub's room policy
//!   would refuse bob's GroupInfo/fetch: the devices get the tree because
//!   they hold leaves of the group (`group_info.rs` step 4 of the hub).

#![forbid(unsafe_code)]

mod common;

use std::path::Path;

use common::{
    ALICE, BOB, Server, assert_agreement, poll_until, roles_without_add_own_client, sends,
    server_limited,
};
use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::{RatchetTreeOption, RatchetTreeRepresentation};
use mimi_protocol::{FanoutEvent, FanoutMessage};
use mimid_agent_core::lookup::{RoomLookup, RoomRefusal};
use mimid_agent_core::{Agent, AgentConfig, DATABASE_FILE, DidWebvhConfig, Event, HostOptions};
use mimid_server::store::FanoutKind;
use mimid_server::stream::StreamOptions;

/// bob's devices: one Welcome with three
/// `EncryptedGroupSecrets`, which is what makes the `full` Welcome longer
/// than the groupInfo response (see the hub's test hub_welcome_tree.rs).
const BOB_DEVICES: [&str; 3] = ["bob1", "bob2", "bob3"];

async fn device_on(server: &Server, user: &'static str, dir: &Path, name: &str) -> Agent {
    Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[user].clone(),
        user_uri: user.to_owned(),
        state_dir: dir.join(name),
        full_tree_hubs: Vec::new(),
        did_webvh: DidWebvhConfig::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap()
}

/// A server with the live stream and the hub's `limit`, alice, bob's
/// devices, and a room alice hosts and invites bob to.
struct Scene {
    _dir: tempfile::TempDir,
    server: Server,
    alice: Agent,
    bobs: Vec<Agent>,
    room: String,
}

async fn scene(limit: Option<usize>) -> Scene {
    let dir = tempfile::tempdir().unwrap();
    let server = server_limited(dir.path(), &[ALICE, BOB], StreamOptions::default(), limit).await;
    let mut alice = device_on(&server, ALICE, dir.path(), "alice").await;
    alice.publish_key_packages(1).await.unwrap();
    let mut bobs = Vec::new();
    for name in BOB_DEVICES {
        let mut bob = device_on(&server, BOB, dir.path(), name).await;
        bob.publish_key_packages(1).await.unwrap();
        bobs.push(bob);
    }
    let options = HostOptions {
        roles: Some(roles_without_add_own_client()),
        ..HostOptions::named("crowded")
    };
    let room = alice.host_room(&options).await.unwrap();
    alice.invite(&room, BOB).await.unwrap();
    Scene {
        _dir: dir,
        server,
        alice,
        bobs,
        room,
    }
}

/// The Welcome FanoutMessage bob's provider stored for `room`, as stored.
async fn stored_welcome(server: &Server, room: &str) -> Vec<u8> {
    // The follower announces each event it stores, which is the only
    // way a Welcome gets here. The receiver is taken before the look,
    // so one stored in between waits rather than being missed.
    let mut appended = server.follower.subscribe();
    loop {
        let events = server
            .store
            .follower_events(BOB, room, 0, 100)
            .await
            .unwrap();
        if let Some(welcome) = events.into_iter().find(|e| e.kind == FanoutKind::Welcome) {
            return welcome.bytes;
        }
        eprintln!("waiting for a Welcome stored for bob");
        let _ = appended.recv().await;
    }
}

#[tokio::test]
async fn oversized_welcome_is_joined_with_the_fetched_tree() {
    // The real limit: the Welcome carries the hub's tree.
    let probe = scene(None).await;
    let full = stored_welcome(&probe.server, &probe.room).await;
    let FanoutEvent::Welcome {
        ratchet_tree_option,
        ..
    } = FanoutMessage::tls_deserialize_exact(&full).unwrap().event
    else {
        panic!("not a Welcome");
    };
    assert_eq!(
        ratchet_tree_option.representation(),
        RatchetTreeRepresentation::Full
    );
    let state = probe.server.hub.public_state(&probe.room).await.unwrap();
    assert_eq!(
        ratchet_tree_option.ratchet_tree(),
        Some(state.ratchet_tree.as_slice())
    );
    let full_len = full.len();
    drop(probe);

    // One octet less: the Welcome goes without the tree.
    let Scene {
        _dir,
        server,
        mut alice,
        mut bobs,
        room,
    } = scene(Some(full_len - 1)).await;
    let stored = stored_welcome(&server, &room).await;
    let fanout = FanoutMessage::tls_deserialize_exact(&stored).unwrap();
    let timestamp = fanout.timestamp;
    let FanoutEvent::Welcome {
        message,
        ratchet_tree_option,
    } = fanout.event
    else {
        panic!("not a Welcome");
    };
    assert_eq!(
        ratchet_tree_option.representation(),
        RatchetTreeRepresentation::DistributionService
    );
    let state = server.hub.public_state(&room).await.unwrap();
    let as_full = FanoutMessage {
        timestamp,
        event: FanoutEvent::Welcome {
            message,
            ratchet_tree_option: RatchetTreeOption::full(&state.ratchet_tree).unwrap(),
        },
    }
    .tls_serialize_detached()
    .unwrap();
    assert_eq!(as_full.len(), full_len, "the same lengths as the first run");

    for bob in &mut bobs {
        let number = poll_until(bob, &server, |e| match e {
            Event::InviteArrived { number } => Some(*number),
            _ => None,
        })
        .await;
        assert_eq!(bob.inviter(number).unwrap(), ALICE);
        assert_eq!(bob.join(number).await.unwrap(), room);
        assert_agreement(&room, bob, &alice);
    }

    let [b1, b2, b3] = bobs.as_mut_slice() else {
        unreachable!()
    };
    sends(
        &mut alice,
        &server,
        &room,
        "to every device",
        ALICE,
        &mut [&mut *b1, &mut *b2, &mut *b3],
    )
    .await;
    sends(
        b1,
        &server,
        &room,
        "from bob1",
        BOB,
        &mut [&mut alice, &mut *b2, &mut *b3],
    )
    .await;
    sends(
        b2,
        &server,
        &room,
        "from bob2 on the stream",
        BOB,
        &mut [&mut alice, &mut *b1, &mut *b3],
    )
    .await;
    sends(
        b3,
        &server,
        &room,
        "from bob3",
        BOB,
        &mut [&mut alice, &mut *b1, &mut *b2],
    )
    .await;
}

/// Bead mimid-hehk.116: a tree fetch the provider answers `rateLimited`
/// (with a `retryAfter` the stream does not wait out), `serverFail` or
/// `unauthorized` keeps the Welcome for the next receive, which fetches
/// the tree and makes the invite; none of them drops it with a
/// `Problem`, which `poll_until` would panic on. One code per device of
/// bob's, each answered once in place of the provider.
#[cfg(feature = "fail-points")]
#[tokio::test]
async fn a_tree_fetch_answered_retry_later_or_server_fail_keeps_the_welcome() {
    use mimid_live::{OpKind, code};

    let probe = scene(None).await;
    let full_len = stored_welcome(&probe.server, &probe.room).await.len();
    drop(probe);

    let Scene {
        _dir,
        server,
        mut bobs,
        room,
        ..
    } = scene(Some(full_len - 1)).await;
    let answers = [
        (code::RATE_LIMITED, Some(60)),
        (code::SERVER_FAIL, None),
        (code::UNAUTHORIZED, None),
    ];
    for (bob, (code, retry_after)) in bobs.iter_mut().zip(answers) {
        let provider = bob.provider_handle();
        provider.answer_requests_after(OpKind::FetchGroupInfo, None, code, retry_after, 1);
        // The first fetch is answered as above; the agent keeps the
        // Welcome and backs off (bead mimid-hehk.286), so the test moves
        // its clock to the end of the first wait rather than waiting it.
        let mut changed = server.changed();
        loop {
            let events = bob.poll().await.unwrap();
            assert!(
                !events
                    .iter()
                    .any(|event| matches!(event, Event::Problem { .. })),
                "{code}: {events:#?}"
            );
            if provider.requests(OpKind::FetchGroupInfo) > 0 {
                break;
            }
            common::look_again(
                "the first tree fetch",
                &mut changed,
                Some(&bob.stream_wake()),
            )
            .await;
        }
        bob.advance_clock(std::time::Duration::from_secs(60));
        let number = poll_until(bob, &server, |e| match e {
            Event::InviteArrived { number } => Some(*number),
            _ => None,
        })
        .await;
        // The answered fetch and the one that got the tree.
        assert_eq!(provider.requests(OpKind::FetchGroupInfo), 2, "{code}");
        assert_eq!(bob.join(number).await.unwrap(), room, "{code}");
    }
}

/// Bead mimid-7n7n.41.16: a room whose GroupInfo and tree are longer than
/// the hub sends (decision mimid-1wgh.81) is a look-up's `TooLarge`,
/// which the agent knows by the live stream's `tooLarge` alone.
#[tokio::test]
async fn a_room_too_large_to_send_is_looked_up_as_too_large() {
    let dir = tempfile::tempdir().unwrap();
    // A room with alice alone is created whatever the limit (the hub
    // measures the groupInfo response only for a Commit with a Welcome),
    // and its groupInfo response is longer than 64 octets.
    let server = server_limited(dir.path(), &[ALICE], StreamOptions::default(), Some(64)).await;
    let mut alice = device_on(&server, ALICE, dir.path(), "alice").await;
    let room = alice
        .host_room(&HostOptions::named("crowded"))
        .await
        .unwrap();
    assert_eq!(
        alice.room_details(&room).await.unwrap(),
        RoomLookup::Refused(RoomRefusal::TooLarge)
    );
}

/// Bead mimid-hehk.286: a Welcome whose tree fetch keeps failing is not
/// asked for again at every receive, and once the KeyPackage it was
/// encrypted to is past `not_after` it is dropped with a Problem, freeing
/// its pending-invite slot.
#[cfg(feature = "fail-points")]
#[tokio::test]
async fn a_failing_tree_fetch_backs_off_and_stops_at_key_package_expiry() {
    use std::time::Duration;

    use mimid_live::{OpKind, code};

    let probe = scene(None).await;
    let full_len = stored_welcome(&probe.server, &probe.room).await.len();
    drop(probe);
    let Scene {
        _dir: dir,
        server,
        mut bobs,
        ..
    } = scene(Some(full_len - 1)).await;
    let bob = &mut bobs[0];
    let provider = bob.provider_handle();
    provider.answer_requests(OpKind::FetchGroupInfo, None, code::SERVER_FAIL, u32::MAX);

    // Poll until the Welcome has been read and the first tree fetch has
    // failed. The server's own change is the wake-up.
    let mut changed = server.changed();
    loop {
        let events = bob.poll().await.unwrap();
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::Problem { .. })),
            "{events:#?}"
        );
        if provider.requests(OpKind::FetchGroupInfo) > 0 {
            break;
        }
        common::look_again(
            "the first tree fetch",
            &mut changed,
            Some(&bob.stream_wake()),
        )
        .await;
    }
    assert_eq!(provider.requests(OpKind::FetchGroupInfo), 1);

    // The next receive is too soon.
    let events = bob.poll().await.unwrap();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::Problem { .. })),
        "{events:#?}"
    );
    assert_eq!(
        provider.requests(OpKind::FetchGroupInfo),
        1,
        "the tree was fetched again at once"
    );

    // At the end of the first backoff it is asked again.
    bob.advance_clock(Duration::from_secs(60));
    bob.poll().await.unwrap();
    assert_eq!(provider.requests(OpKind::FetchGroupInfo), 2);

    // Past the KeyPackage's not_after the Welcome is dropped with a
    // Problem and no further request is made.
    bob.advance_clock(Duration::from_secs(366 * 24 * 60 * 60));
    let events = bob.poll().await.unwrap();
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::Problem { description, .. } if description.contains("KeyPackage")
        )),
        "{events:#?}"
    );
    assert!(bob.invites().is_empty());
    assert_eq!(
        provider.requests(OpKind::FetchGroupInfo),
        2,
        "the expired Welcome was fetched again"
    );
    let db = rusqlite::Connection::open(dir.path().join("bob1").join(DATABASE_FILE)).unwrap();
    let awaiting: i64 = db
        .query_row("SELECT COUNT(*) FROM awaiting_tree", [], |row| row.get(0))
        .unwrap();
    assert_eq!(awaiting, 0, "the pending-invite slot is still held");
}
