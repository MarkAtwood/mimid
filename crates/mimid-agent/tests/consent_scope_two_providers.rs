//! A room-scoped consent request and answer cross providers without
//! becoming an any-room grant (decision mimid-1wgh.369).

#![forbid(unsafe_code)]

mod common;

use std::path::Path;

use common::{ALICE, BOB_B, two_providers};
use mimid_agent_core::{Agent, AgentConfig, ConsentRecord, DidWebvhConfig};

const ROOM: &str = "mimi://a.example/r/scoped";

async fn agent(server: &common::Server, user: &'static str, dir: &Path, name: &str) -> Agent {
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

fn scope<'a>(
    records: &'a [ConsentRecord],
    requester: &str,
    target: &str,
    room: Option<&str>,
) -> Option<&'a ConsentRecord> {
    records.iter().find(|record| {
        record.requester == requester && record.target == target && record.room.as_deref() == room
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_room_scoped_request_and_answer_cross_providers() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = two_providers(dir.path(), &[ALICE], &[BOB_B]).await;
    let mut alice = agent(&a, ALICE, dir.path(), "alice").await;
    let mut bob = agent(&b, BOB_B, dir.path(), "bob").await;

    alice.request_consent_in_room(BOB_B, ROOM).await.unwrap();
    let bob_records = bob.consents().await.unwrap();
    let request = scope(&bob_records, ALICE, BOB_B, Some(ROOM)).expect("bob's request");
    assert!(request.requested);
    assert!(scope(&bob_records, ALICE, BOB_B, None).is_none());

    bob.allow_in_room(ALICE, ROOM).await.unwrap();
    let bob_records = bob.consents().await.unwrap();
    let granted = scope(&bob_records, ALICE, BOB_B, Some(ROOM)).expect("bob's grant");
    assert_eq!(granted.decision.as_deref(), Some("grant"));
    assert!(!granted.requested);
    assert!(scope(&bob_records, ALICE, BOB_B, None).is_none());

    let alice_records = alice.consents().await.unwrap();
    let answer = scope(&alice_records, ALICE, BOB_B, Some(ROOM)).expect("alice's answer");
    assert_eq!(answer.decision.as_deref(), Some("grant"));
    assert!(scope(&alice_records, ALICE, BOB_B, None).is_none());
}
