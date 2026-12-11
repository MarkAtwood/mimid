//! Each operation counts into its own latency instruments and no other
//! (bead mimid-604m.11): the agent's MLS work and the round trips are
//! separate, so a send counts once in `mls.encrypt` and once in
//! `round_trip.submit` and `round_trip.send`, never one number for both.
//!
//! Its own test binary: the instruments are process-global, and each
//! step is read as the change it made to every count.
//!
//! Oracle: the operations this test performs, one at a time, with only
//! one agent acting in each step.

#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;

use common::{ALICE, BOB, device, poll_until, server};
use mimid_agent_core::{Event, HostOptions, latency};

/// Every instrument's count over its longest window.
fn counts() -> BTreeMap<&'static str, u64> {
    latency::all()
        .map(|instrument| (instrument.name(), instrument.report().windows[2].count))
        .collect()
}

/// What changed between `before` and now: only the instruments named,
/// by at least the count given (exactly, when `exact`).
fn changed(before: &BTreeMap<&'static str, u64>, expected: &[(&str, u64)], exact: bool) {
    let after = counts();
    for (name, now) in &after {
        let delta = now - before[name];
        match expected.iter().find(|(n, _)| n == name) {
            Some((_, want)) if exact => assert_eq!(delta, *want, "{name}: {after:#?}"),
            Some((_, want)) => assert!(delta >= *want, "{name}: {delta} < {want}"),
            None => assert_eq!(delta, 0, "{name} is not this operation's: {after:#?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn each_operation_counts_in_its_own_instruments() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut alice = device(&server, ALICE, dir.path(), "alice").await;
    let mut bob = device(&server, BOB, dir.path(), "bob").await;
    bob.publish_key_packages(2).await.unwrap();
    bob.allow(ALICE).await.unwrap();
    alice.publish_key_packages(1).await.unwrap();

    let before = counts();
    let room = alice.host_room(&HostOptions::named("timed")).await.unwrap();
    changed(&before, &[("mimid.agent.mls.create_group", 1)], true);

    let before = counts();
    alice.invite(&room, BOB).await.unwrap();
    changed(
        &before,
        &[
            ("mimid.agent.mls.commit", 1),
            ("mimid.agent.round_trip.update", 1),
        ],
        true,
    );

    let before = counts();
    let number = poll_until(&mut bob, &server, |e| match e {
        Event::InviteArrived { number } => Some(*number),
        _ => None,
    })
    .await;
    changed(
        &before,
        &[
            ("mimid.agent.round_trip.receive", 1),
            ("mimid.agent.round_trip.finish_outbox", 1),
            ("mimid.agent.round_trip.fetch", 1),
            ("mimid.agent.mls.handle", 1),
        ],
        false,
    );

    let before = counts();
    assert_eq!(bob.join(number).await.unwrap(), room);
    changed(&before, &[("mimid.agent.mls.welcome", 1)], true);

    let before = counts();
    alice.send_text(&room, "timed").await.unwrap();
    changed(
        &before,
        &[
            ("mimid.agent.mls.encrypt", 1),
            ("mimid.agent.round_trip.submit", 1),
            ("mimid.agent.round_trip.send", 1),
        ],
        true,
    );

    // The lines STATS a prints: one per instrument, MLS half first.
    let lines = latency::report_lines();
    assert_eq!(lines.len(), latency::MLS.len() + latency::ROUND_TRIP.len());
    assert!(
        lines[0].starts_with("mimid.agent.mls.encrypt: 1m "),
        "{lines:#?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("mimid.agent.round_trip.send: ") && l.contains(" p99 ")),
        "{lines:#?}"
    );
}
