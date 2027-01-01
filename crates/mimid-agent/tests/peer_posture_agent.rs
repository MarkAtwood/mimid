//! The agent's franking posture, end to end across two providers
//! (docs/design/peer-posture.md §4, §5.5; decision mimid-1wgh.371; bead
//! mimid-nako §8): learn, then the pin a frank leaves, then the
//! downgrade an unfranked message after it is.
//!
//! bob of b.example sends into a franked room alice of a.example hosts.
//! Two things have to be arranged for an unfranked message to reach
//! alice's agent at all, and both are what the note describes rather
//! than test scaffolding:
//!
//! - a.example's hub takes `[franking.peers."b.example"] mode =
//!   "allow"`, so it passes the message on instead of refusing it
//!   itself (§4). Under the hub's default `learn` it would pin
//!   b.example at the first frank and refuse everything unfranked
//!   after that, and the agent's own posture would never be asked.
//! - bob's agent leaves the `frank_aad` Safe AAD item out
//!   (`FailPoint::NoFrankAad`). Nothing else in the repository sends an
//!   unfranked message into a franked room, which is why this path had
//!   no end-to-end test.
//!
//! Oracles, all on alice's side and none of them the code under test:
//!
//! - whether the message is shown at all, which is what the posture
//!   decides: shown unverified while b.example is not pinned, discarded
//!   once it is;
//! - `Agent::peers`, the rows of the peer table, with their kind, class
//!   and count, and the pin.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB_B, Running, config, two_providers_with, until_store};
use mimid_agent_core::FailPoint;
use mimid_agent_store::Store;
use mimid_agent_store::action::RoomAccess;
use mimid_agent_store::record::Sender;

/// The deviation this test drives (`mimid_telemetry::peer_deviation`).
const UNFRANKED: &str = "unfranked_in_franked_room";

/// bob's domain, which a.example's hub is told to take unfranked
/// messages from.
const B: &str = "b.example";

/// The key of `store`'s record of room `uri`.
fn room_key(store: &Store, uri: &str) -> Option<String> {
    store
        .state()
        .rooms()
        .values()
        .find(|room| room.uri == uri)
        .map(|room| room.key.clone())
}

/// Whether `store` holds bob's message reading `body`.
fn has(store: &Store, body: &str) -> bool {
    store
        .state()
        .messages()
        .values()
        .any(|m| m.body == body && m.sender == Sender::User(BOB_B.to_owned()))
}

/// bob sends `body`; with `franked` false his agent leaves the
/// `frank_aad` item out, as a peer whose agent does not frank.
async fn send(bob: &Running, room: &str, body: &str, franked: bool) {
    if !franked {
        bob.store
            .agent()
            .lock()
            .await
            .fail_next(FailPoint::NoFrankAad);
    }
    let key = room_key(&bob.store, room).expect("bob's record of the room");
    bob.store
        .send(bob.store.new_key(), &key, body, &[])
        .await
        .unwrap();
}

/// alice's row for b.example: whether it is pinned, and the class and
/// count of its `unfranked_in_franked_room` row if it has one.
async fn peer(alice: &Running) -> (bool, Option<(String, u64)>) {
    let views = alice.store.agent().lock().await.peers().unwrap();
    let Some(view) = views.into_iter().find(|v| v.peer == B) else {
        return (false, None);
    };
    let row = view
        .rows
        .iter()
        .find(|r| r.kind == UNFRANKED)
        .map(|r| (r.class.clone(), r.count));
    (view.pinned, row)
}

/// Learn, pin, downgrade, in that order, through `Agent::receive`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unfranked_message_is_shown_until_the_peer_is_pinned() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers_with(dir.path(), &[ALICE], &[BOB_B], &[B]).await;
    let alice = Running::start(&config(&a, ALICE, dir.path(), "any")).await;
    let bob = Running::start(&config(&b, BOB_B, dir.path(), "any")).await;

    let room = alice
        .store
        .create_room_with(
            alice.store.new_key(),
            "Franked",
            RoomAccess::default(),
            &[BOB_B.to_owned()],
        )
        .await
        .unwrap()
        .uri;
    until_store("bob's record of the room", &bob.store, |s| {
        room_key(s, &room).is_some()
    })
    .await;
    assert_eq!(peer(&alice).await, (false, None), "nothing seen yet");

    // LEARN. b.example is not pinned, so an unfranked message is shown,
    // unverified, and recorded as wrong (§4).
    send(&bob, &room, "unfranked first", false).await;
    until_store("the unfranked message", &alice.store, |s| {
        has(s, "unfranked first")
    })
    .await;
    // The row is written in the receive that showed the message.
    assert_eq!(
        peer(&alice).await,
        (false, Some(("wrong".to_owned(), 1))),
        "shown, and recorded as wrong"
    );

    // PIN. A frank from b.example pins it.
    send(&bob, &room, "franked", true).await;
    until_store("the franked message", &alice.store, |s| has(s, "franked")).await;
    let (pinned, row) = peer(&alice).await;
    assert!(pinned, "a frank pins the domain");
    assert_eq!(row, Some(("wrong".to_owned(), 1)), "the learn row stands");

    // DOWNGRADE. Unfranked after the pin is discarded, not shown, and
    // the row says so. The claim that it is not shown is made
    // observable by a franked message sent after it: alice shows that
    // one, and the room is in order, so the discarded one is not
    // coming.
    send(&bob, &room, "unfranked after the pin", false).await;
    send(&bob, &room, "franked again", true).await;
    until_store("the message after the downgrade", &alice.store, |s| {
        has(s, "franked again")
    })
    .await;
    assert!(
        !has(&alice.store, "unfranked after the pin"),
        "an unfranked message from a pinned peer is discarded"
    );
    assert_eq!(
        peer(&alice).await,
        (true, Some(("downgrade".to_owned(), 2))),
        "the pin reopens the window, so the first downgrade is recorded at once"
    );
}
