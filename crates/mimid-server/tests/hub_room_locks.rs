//! Each hosted room has a lock of its own (bead mimid-1wgh.6.85): while
//! one room is held, as a request holds it mid-update, another room's
//! messages and Commits are accepted, and the held room's own request
//! waits for it and is accepted once it is let go.
//!
//! The oracle is the hub's own answers: `accepted` and `success` decoded
//! from the protocol-07 responses. Under one lock over all rooms
//! (decision mimid-1wgh.6.7) the other room's request waits for the held
//! room, and the test never finishes.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/submit.rs"]
mod submit;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/update.rs"]
mod update;

use std::sync::Arc;

use common::*;
use mimi_mls::tls_codec::Deserialize;
use mimi_protocol::component_id::FRANK_AAD;
use mimi_protocol::{SubmitMessageResponse, SubmitResult, UpdateResult, franking_tag};
use update::MemberRoom;

const HELD: &str = "mimi://a.example/r/held";
const FREE: &str = "mimi://a.example/r/free";

/// A submitMessage request of alice's in `room`.
fn message(room: &mut MemberRoom, text: &[u8]) -> Vec<u8> {
    let tag = franking_tag(&[1; 16], text);
    let sent = room
        .alice_group
        .send(&room.alice, text, &[(FRANK_AAD, tag.to_vec())])
        .unwrap();
    submit::submit_request(&sent, ALICE)
}

fn accepted(response: &[u8]) -> bool {
    matches!(
        SubmitMessageResponse::tls_deserialize_exact(response)
            .unwrap()
            .result,
        SubmitResult::Accepted { .. }
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_room_is_served_while_one_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let (_store, hub) = open_hub(&dir.path().join("hub.sqlite")).await;
    let hub = Arc::new(hub);
    let mut held_room = update::member_room(&hub, HELD, b"held").await;
    let mut free_room = update::member_room(&hub, FREE, b"free").await;
    let waiting_request = message(&mut held_room, b"waits");
    let free_message = message(&mut free_room, b"goes through");
    let bundle = free_room
        .alice_group
        .commit(&free_room.alice, &[], &[], &[], no_components)
        .unwrap();
    free_room
        .alice_group
        .merge_pending_commit(&free_room.alice)
        .unwrap();
    let free_commit = update::commit_request(
        &bundle.commit,
        None,
        &bundle.group_info,
        &free_room.alice_group.ratchet_tree().unwrap(),
    );

    let hold = hub.hold_room_for_test(HELD).await.unwrap();
    let waiting = tokio::spawn({
        let hub = Arc::clone(&hub);
        async move { hub.submit_message(HELD, &domain(), &waiting_request).await }
    });

    // The other room's message and Commit are answered while HELD is held.
    let answer = hub
        .submit_message(FREE, &domain(), &free_message)
        .await
        .unwrap();
    assert!(accepted(&answer));
    let answer = hub.update(FREE, &domain(), &free_commit).await.unwrap();
    assert!(matches!(
        update::response(&answer).0,
        UpdateResult::Success { .. }
    ));
    // The held room's own request cannot have been answered: it needs the
    // room's lock, which the test still holds.
    assert!(!waiting.is_finished());

    drop(hold);
    let answer = waiting.await.unwrap().unwrap();
    assert!(accepted(&answer));
}
