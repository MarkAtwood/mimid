//! The cap on one user's long-lived connections, across IRC and JMAP
//! (docs/design/multi-user-agent.md §7; bead mimid-vc8m.10), through a
//! daemon of two users.
//!
//! alice opens IRC connections, a JMAP WebSocket and an EventSource up
//! to [`MAX_CONNECTIONS_PER_USER`]; one more of each kind is refused (IRC
//! with `ERROR` and a close before any of her data, JMAP with `429` and
//! `Retry-After`) while bob, on the same daemon, still connects. Then
//! one of alice's IRC connections closed with QUIT, one dropped without
//! a word, her WebSocket dropped and her EventSource dropped each give
//! their place back, and she connects again. With `connections_per_user
//! = 2` the third connection is refused, by IRC naming 2 (bead
//! mimid-vc8m.13).
//!
//! Oracles: the bead's description for what is counted and refused;
//! RFC 6585 §4 for 429 and RFC 9110 §10.2.3 for `Retry-After`. The waits
//! are on events: a QUIT's close is read on the socket, which the daemon
//! shuts after giving the place back, and an abrupt drop is waited for
//! on the store's count of open connections
//! ([`mimid_agent_store::connections::Connections::changes`]), which is
//! the daemon's own record of the place.

#![forbid(unsafe_code)]

mod common;
#[path = "common/multi.rs"]
mod multi;

use std::sync::Arc;

use common::irc::Irc;
use common::{ALICE, BOB, Client, server};
use mimid_agent_store::Store;
use mimid_agent_store::connections::MAX_CONNECTIONS_PER_USER;
use mimid_telemetry::refusals::Refusal;
use multi::{Enrolled, Multi, enrol, table_config, websocket};

/// The status and `Retry-After` of an EventSource request at `base` with
/// `credential`, which must be refused.
async fn eventsource_refused(base: &str, credential: &str) -> (u16, String) {
    let response = reqwest::Client::new()
        .get(format!(
            "{base}/jmap/eventsource?types=*&closeafter=no&ping=0"
        ))
        .bearer_auth(credential)
        .send()
        .await
        .unwrap();
    let retry = response
        .headers()
        .get("retry-after")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    (response.status().as_u16(), retry)
}

/// Registers on `addr` with `password` and `nick`, which must succeed.
async fn registered(addr: std::net::SocketAddr, password: &str, nick: &str) -> Irc {
    Irc::register(addr, password, nick, &[]).await.0
}

/// A registration with `password` that must be refused by the cap of
/// `max`: an `ERROR` naming it and a close, with no 001 and nothing of
/// the user's after the SASL-less login.
async fn irc_refused(addr: std::net::SocketAddr, password: &str, nick: &str, max: usize) {
    let mut irc = Irc::connect(addr).await;
    irc.send(&format!("PASS {password}")).await;
    irc.send(&format!("NICK {nick}")).await;
    irc.send(&format!("USER {nick} 0 * :a test client")).await;
    assert!(irc.closes().await);
    assert!(
        !irc.seen.iter().any(|m| m.command == "001"),
        "{:#?}",
        irc.seen
    );
    let error = irc
        .seen
        .iter()
        .find(|m| m.command == "ERROR")
        .unwrap_or_else(|| panic!("{:#?}", irc.seen));
    assert!(
        error
            .text()
            .contains(&format!("Too many user connections ({max})")),
        "{error:#?}"
    );
}

/// Waits until `store`'s user has fewer than the cap open.
async fn below_cap(store: &Arc<Store>) {
    let mut open = store.connections().changes();
    open.wait_for(|n| *n < MAX_CONNECTIONS_PER_USER)
        .await
        .unwrap();
}

/// The lock [`cap_count_turn`] hands out one at a time.
fn cap_count_lock() -> &'static tokio::sync::Mutex<()> {
    static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    &TURN
}

/// The turn that keeps the process-global count of connections refused
/// at the cap to one test at a time. The first test reads that count,
/// and both tests' refused connections add to it, so each holds this
/// turn from its first line to its last: a refusal of one test must not
/// satisfy the other's assertion.
async fn cap_count_turn() -> tokio::sync::MutexGuard<'static, ()> {
    cap_count_lock().lock().await
}

/// The cap's count is read by one test at a time: a second observer
/// cannot take the turn while the first holds it.
#[tokio::test]
async fn only_one_test_reads_the_caps_count_at_a_time() {
    let _turn = cap_count_turn().await;
    assert!(
        cap_count_lock().try_lock().is_err(),
        "a second test took the cap's count while the first held its turn"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_user_at_the_cap_is_refused_and_another_is_not() {
    let _turn = cap_count_turn().await;
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(
        &server,
        dir.path(),
        "[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.cap\"\n",
    );
    let daemon = Multi::start(&config).await;
    let irc = daemon.irc.unwrap();
    let base = daemon.base();
    let refusals = Refusal::AgentConnectionCapReached.total();

    // One WebSocket, one EventSource, IRC for the rest.
    let mut socket = Some(websocket(&base, &alice.password).await.unwrap());
    let client = Client::connect(&base, &alice.password).await;
    let mut events = Some(client.events().await);
    let mut ircs = Vec::new();
    for _ in 2..MAX_CONNECTIONS_PER_USER {
        ircs.push(registered(irc, &alice.password, "alice").await);
    }
    assert_eq!(daemon.alice.connections().open(), MAX_CONNECTIONS_PER_USER);

    // One more of each is refused.
    irc_refused(irc, &alice.password, "alice", MAX_CONNECTIONS_PER_USER).await;
    let refused = websocket(&base, &alice.password).await.unwrap_err();
    assert_eq!(refused.status(), 429);
    assert_eq!(refused.headers()["retry-after"], "30");
    assert_eq!(
        eventsource_refused(&base, &alice.password).await,
        (429, "30".to_owned())
    );
    assert_eq!(daemon.alice.connections().open(), MAX_CONNECTIONS_PER_USER);
    assert_eq!(
        Refusal::AgentConnectionCapReached.total(),
        refusals + 3,
        "each refusal is counted"
    );

    // bob is not alice: he connects over both.
    let bob_irc = registered(irc, &bob.password, "bob").await;
    let bob_socket = websocket(&base, &bob.password).await.unwrap();
    assert_eq!(daemon.bob().connections().open(), 2);

    // QUIT: the place comes back after the socket closes, not before.
    // `shut_down` drops the guard only once the transport shutdown has
    // settled, so that a connection counts until its transport is gone
    // (mimid-agent-irc conn.rs), and the close this client sees is what
    // that shutdown wrote. So seeing the close says nothing yet about
    // the count: wait for it, as the three drops below do.
    let mut quitting = ircs.pop().unwrap();
    quitting.send("QUIT :bye").await;
    assert!(quitting.closes().await);
    below_cap(&daemon.alice).await;
    ircs.push(registered(irc, &alice.password, "alice").await);

    // An IRC connection dropped without a word.
    drop(ircs.pop());
    below_cap(&daemon.alice).await;
    ircs.push(registered(irc, &alice.password, "alice").await);

    // The WebSocket dropped.
    drop(socket.take());
    below_cap(&daemon.alice).await;
    let socket = websocket(&base, &alice.password).await.unwrap();

    // The EventSource dropped.
    drop(events.take());
    below_cap(&daemon.alice).await;
    let events = client.events().await;
    assert_eq!(daemon.alice.connections().open(), MAX_CONNECTIONS_PER_USER);

    drop((socket, events, ircs, bob_irc, bob_socket));
    daemon.stop().await;
}

/// `connections_per_user = 2`: alice's two connections are let in, the
/// third is refused over both front ends, and IRC's line names 2, not
/// the default (bead mimid-vc8m.13).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_configured_cap_replaces_the_default() {
    let _turn = cap_count_turn().await;
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let [alice, _bob] = <[Enrolled; 2]>::try_from(enrol(&server, dir.path(), &[ALICE, BOB]).await)
        .ok()
        .unwrap();
    let config = table_config(
        &server,
        dir.path(),
        "connections_per_user = 2\n[irc]\nlisten = \"127.0.0.1:0\"\nserver_name = \"irc.cap\"\n",
    );
    let daemon = Multi::start(&config).await;
    let irc = daemon.irc.unwrap();
    let base = daemon.base();
    assert_eq!(daemon.alice.connections().max(), 2);

    let first = registered(irc, &alice.password, "alice").await;
    let second = websocket(&base, &alice.password).await.unwrap();
    assert_eq!(daemon.alice.connections().open(), 2);
    irc_refused(irc, &alice.password, "alice", 2).await;
    assert_eq!(
        websocket(&base, &alice.password)
            .await
            .unwrap_err()
            .status(),
        429
    );
    assert_eq!(daemon.alice.connections().open(), 2);

    drop((first, second));
    daemon.stop().await;
}
