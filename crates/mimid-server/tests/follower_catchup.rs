//! A follower asking its hub for the fanout it missed
//! (docs/design/mimi-catchup.md §5, §10; INVENTED, NOT FROM SPEC, bead
//! mimid-1wgh.37.104.4).
//!
//! The hub here is a mock serving a directory and a scripted catchUp, so
//! these hold the FOLLOWER's half: that it asks from the right place,
//! applies what comes back through the live path, stops when caught up,
//! and leaves a hub that does not offer catch-up alone. A real hub
//! answering a real follower is bead mimid-1wgh.37.104.5.

#![forbid(unsafe_code)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/notify.rs"]
mod common_notify;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "fixtures/notify/generate.rs"]
mod generate;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/logging.rs"]
mod logging;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use common::capture_logs;
use common_notify::*;
use mimi_protocol::tls_codec::Deserialize;
use mimi_protocol::{CatchUpEntry, CatchUpRequest, CatchUpResponse, FanoutMessage};
use mimid_server::config::BaseUrl;
use mimid_telemetry::refusals::Refusal;

/// A directory with every protocol-07 §5.1 member and no `catchUp`: a
/// hub that does not support catch-up.
const WITHOUT: &str = r#"{
  "keyMaterial": "BASE/v1/keyMaterial/{targetUser}",
  "update": "BASE/v1/update/{roomId}",
  "notify": "BASE/v1/notify/{roomId}",
  "submitMessage": "BASE/v1/submitMessage/{roomId}",
  "groupInfo": "BASE/v1/groupInfo/{roomId}",
  "requestConsent": "BASE/v1/requestConsent/{targetDomain}",
  "updateConsent": "BASE/v1/updateConsent/{requesterDomain}",
  "identifierQuery": "BASE/v1/identifierQuery/{domain}",
  "reportAbuse": "BASE/v1/reportAbuse/{roomId}",
  "proxyDownload": "BASE/v1/proxyDownload/{downloadUrl}"
}"#;

#[derive(Clone, Default)]
struct HubState {
    directory: Arc<String>,
    /// One answer per catchUp request, in order.
    answers: Arc<Mutex<Vec<CatchUpResponse>>>,
    /// The `from` of each request received, in order.
    asked: Arc<Mutex<Vec<u64>>>,
    /// Answer every request with the same thing, never consuming it: a
    /// hub whose answer does not advance.
    repeat: bool,
    /// How many of the next requests to fail with a 503, as a hub that
    /// is restarting or overloaded does.
    fail_next: Arc<AtomicUsize>,
    /// When set, the next request says it has arrived on the first and
    /// waits for the second before it is answered, so a test can act
    /// while a fill is in flight.
    hold: Arc<Mutex<Option<Hold>>>,
}

type Hold = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

/// A mock hub: a directory, and a catchUp that answers from a script.
struct MockHub {
    base: BaseUrl,
    state: HubState,
}

impl MockHub {
    async fn start(with_catch_up: bool, answers: Vec<CatchUpResponse>) -> Self {
        Self::start_inner(with_catch_up, answers, false).await
    }

    /// A hub that answers every request with `answer`, forever.
    async fn start_repeating(answer: CatchUpResponse) -> Self {
        Self::start_inner(true, vec![answer], true).await
    }

    async fn start_inner(with_catch_up: bool, answers: Vec<CatchUpResponse>, repeat: bool) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut directory = WITHOUT.replace("BASE", &base);
        if with_catch_up {
            directory = directory.replace(
                "\n}",
                &format!(",\n  \"catchUp\": \"{base}/v1/catchUp/{{roomId}}\"\n}}"),
            );
        }
        let state = HubState {
            directory: Arc::new(directory),
            answers: Arc::new(Mutex::new(answers)),
            asked: Arc::default(),
            repeat,
            fail_next: Arc::default(),
            hold: Arc::default(),
        };
        let app = Router::new()
            .route(
                "/.well-known/mimi-protocol-directory",
                get(|State(s): State<HubState>| async move { s.directory.to_string() }),
            )
            .route("/v1/catchUp/{roomId}", post(serve_catch_up))
            .with_state(state.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            base: BaseUrl::try_from(base).unwrap(),
            state,
        }
    }

    fn asked(&self) -> Vec<u64> {
        self.state.asked.lock().unwrap().clone()
    }

    /// Fails the next `count` requests with a 503.
    fn fail_next(&self, count: usize) {
        self.state.fail_next.store(count, Ordering::SeqCst);
    }

    /// Holds the next request: the first receiver resolves when it
    /// arrives, and it is answered once the sender is used or dropped.
    fn hold_next(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *self.state.hold.lock().unwrap() = Some((arrived_tx, release_rx));
        (arrived_rx, release_tx)
    }
}

async fn serve_catch_up(State(state): State<HubState>, body: axum::body::Bytes) -> Response {
    let request = CatchUpRequest::decode(&body).expect("a well-formed request");
    state.asked.lock().unwrap().push(request.from);
    let hold = state.hold.lock().unwrap().take();
    if let Some((arrived, release)) = hold {
        let _ = arrived.send(());
        let _ = release.await;
    }
    if state
        .fail_next
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let answer = if state.repeat {
        state.answers.lock().unwrap().first().cloned()
    } else {
        state.answers.lock().unwrap().pop()
    };
    match answer {
        Some(answer) => answer.to_body().unwrap().into_response(),
        // The §5.1 refusal is a response code in a 200, not an HTTP
        // status (bead mimid-1wgh.37.104.14), so the mock answers as a
        // hub does.
        None => CatchUpResponse::out_of_window(0)
            .to_body()
            .unwrap()
            .into_response(),
    }
}

fn entry(sequence: u64, fanout: &[u8]) -> CatchUpEntry {
    CatchUpEntry {
        sequence,
        message: FanoutMessage::tls_deserialize_exact(fanout).expect("a fanout decodes"),
    }
}

/// Gives `room_id` a current local member, as a join leaves one.
async fn with_local_member(p: &Provider, room_id: &str, hub: &str) {
    p.store
        .add_follower_member(room_id, &domain_of(hub), BOB_URI, 0, 1)
        .await
        .unwrap();
}

/// Makes the follower hold sequence 1 of `room_id` for a local member.
async fn follow_at(p: &Provider, room_id: &str, hub: &str) {
    with_local_member(p, room_id, hub).await;
    p.follower
        .accept_fanout_at(
            room_id,
            &domain_of(hub),
            &application_fanout(T1, APPLICATION_1),
            1,
        )
        .await
        .unwrap();
}

/// A follower whose hub is `hub`, following rooms of a.example.
async fn follower_of(hub: &MockHub) -> Provider {
    let p = Provider::start_with_peers(
        FOLLOWER_DOMAIN,
        BTreeMap::from([(domain_of("a.example"), hub.base.clone())]),
    )
    .await;
    // A follower probes the rooms its users are still in (bead
    // mimid-hehk.342), so a normal catch-up fixture has one.
    with_local_member(&p, ROOM, "a.example").await;
    p
}

/// Puts the follower at sequence 1 and then jumps to 3, so sequence 2 is
/// the recorded gap.
async fn with_a_gap(p: &Provider) {
    with_local_member(p, ROOM, "a.example").await;
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &application_fanout(T1, APPLICATION_1),
            1,
        )
        .await
        .unwrap();
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &commit_fanout(T3, COMMIT_CAROL),
            3,
        )
        .await
        .unwrap();
    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!(at.gap_from, Some(2), "2 is missing");
}

/// Oracle: §5. The gap is asked for from one below the first missing
/// sequence, because `from` means "after this", and what comes back is
/// applied so the follower holds it.
#[tokio::test]
async fn a_follower_fills_its_gap_from_the_hub() {
    let answer = CatchUpResponse::served(3, vec![entry(2, &application_fanout(T2, APPLICATION_2))]);
    let hub = MockHub::start(true, vec![answer]).await;
    let p = follower_of(&hub).await;
    with_a_gap(&p).await;

    let recovered = p.follower.fill_gap(ROOM).await.unwrap();
    assert_eq!(recovered, 1, "the one missing fanout");
    assert_eq!(hub.asked(), vec![1], "asked from one below the gap");

    // The gap is cleared, and the recovered fanout is held exactly as a
    // delivered one would be.
    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!(at.gap_from, None, "filled, so no gap");
    assert_eq!(at.highest, 3);
}

/// Oracle: §5. A hub that publishes no `catchUp` template does not
/// support catch-up, which is the whole of the negotiation: the follower
/// asks nothing and does not treat it as an error.
#[tokio::test]
async fn a_hub_without_the_template_is_left_alone() {
    let hub = MockHub::start(false, Vec::new()).await;
    let p = follower_of(&hub).await;
    with_a_gap(&p).await;

    let recovered = p.follower.fill_gap(ROOM).await.unwrap();
    assert_eq!(recovered, 0, "nothing recovered and no error");
    assert!(
        hub.asked().is_empty(),
        "and nothing was asked: {:?}",
        hub.asked()
    );
    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!(
        at.gap_from,
        Some(2),
        "the gap stays recorded: this hub cannot help, which is not the \
         same as there being nothing missing"
    );
}

/// A room with no recorded gap asks nothing, which is what keeps the
/// `/notify` path cheap: it records a gap and returns, and only a room
/// with one costs a request.
#[tokio::test]
async fn a_room_with_no_gap_asks_nothing() {
    let hub = MockHub::start(true, Vec::new()).await;
    let p = follower_of(&hub).await;
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &application_fanout(T1, APPLICATION_1),
            1,
        )
        .await
        .unwrap();

    assert_eq!(p.follower.fill_gap(ROOM).await.unwrap(), 0);
    assert!(
        p.follower
            .fill_gap("mimi://a.example/r/never")
            .await
            .unwrap()
            == 0
    );
    assert!(hub.asked().is_empty(), "no gap, no request");
}

/// A gap wider than one answer takes several, each asking from the last
/// sequence the one before it gave.
///
/// Oracle: §5 -- a hub may return fewer than asked for, and
/// `MAX_CATCH_UP_ENTRIES` caps an answer at 256, so a follower far
/// behind must ask again. The answers here are scripted short to make
/// that happen without 256 fixtures.
///
/// This is the shape the first version got wrong: it stopped when the
/// ANSWER said the hub had more, which asks again for sequences the
/// follower already holds above the gap. The run has to abut what it
/// already had, which is what `target` is.
#[tokio::test]
async fn a_wide_gap_takes_several_answers() {
    // The follower will hold 1 and then jump to 5, so 2, 3 and 4 are
    // missing. Answers pop from the end, so the last listed is served
    // first.
    let hub = MockHub::start(
        true,
        vec![
            CatchUpResponse::served(5, vec![entry(4, &commit_fanout(T2, COMMIT_CAROL))]),
            CatchUpResponse::served(
                5,
                vec![
                    entry(2, &application_fanout(T2, APPLICATION_2)),
                    entry(3, &application_fanout(T3, APPLICATION_1)),
                ],
            ),
        ],
    )
    .await;
    let p = follower_of(&hub).await;
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &application_fanout(T1, APPLICATION_1),
            1,
        )
        .await
        .unwrap();
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &commit_fanout(T3, COMMIT_CAROL),
            5,
        )
        .await
        .unwrap();
    assert_eq!(
        p.store
            .follower_position(ROOM)
            .await
            .unwrap()
            .unwrap()
            .gap_from,
        Some(2)
    );

    let recovered = p.follower.fill_gap(ROOM).await.unwrap();
    assert_eq!(recovered, 3, "2, 3 and 4");
    assert_eq!(
        hub.asked(),
        vec![1, 3],
        "from one below the gap, then from the last it was given"
    );
    assert_eq!(
        p.store
            .follower_position(ROOM)
            .await
            .unwrap()
            .unwrap()
            .gap_from,
        None,
        "the run reached what the follower already held, so it is whole"
    );
}

/// Oracle: §5.1. A hub that no longer holds the missing range answers
/// `outOfWindow`, which is an ANSWER and not a failure: the fanout is
/// gone for good, retrying cannot help, so it is recorded against the
/// room instead of returned as an error. It is a response code inside a
/// `200` rather than an HTTP status, so that only the hub can say it.
///
/// This is the case the whole design exists for. Before it, a follower
/// that missed a `/notify` lost that ciphertext and nobody was told.
#[tokio::test]
async fn an_unfillable_gap_is_recorded_rather_than_retried() {
    // No scripted answers, so the mock refuses with outOfWindow.
    let hub = MockHub::start(true, Vec::new()).await;
    let p = follower_of(&hub).await;
    with_a_gap(&p).await;

    let recovered = p.follower.fill_gap(ROOM).await.unwrap();
    assert_eq!(recovered, 0, "nothing could be recovered");
    assert_eq!(hub.asked(), vec![1], "it did ask, once");

    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert!(at.unfillable, "and recorded that it cannot be filled");
    assert_eq!(
        at.gap_from, None,
        "the dropped range is given up, not kept as the room's gap, so a \
         later loss can be noticed and filled (bead mimid-hehk.48)"
    );
}

/// An unfillable gap reaches the provider's own JMAP clients, which is
/// what makes it not-silent: it counts against the room's `gone`, so a
/// `/changes` from the state before it cannot be followed and the client
/// resyncs (RFC 8620 §5.6 `cannotCalculateChanges`; decisions
/// mimid-1wgh.82, mimid-1wgh.83).
///
/// Each lost range counts once. A range is one fact however many times
/// anything retries, and counting per attempt would move the cursor
/// forever and make every client resync forever; but a second range
/// lost later is a second fact, and counts again (bead mimid-hehk.48).
#[tokio::test]
async fn an_unfillable_gap_moves_what_clients_follow() {
    let hub = MockHub::start(true, Vec::new()).await;
    let p = follower_of(&hub).await;
    with_a_gap(&p).await;
    let before: i64 = sqlx::query_scalar("SELECT SUM(gone) FROM follower_room")
        .fetch_one(&p.db)
        .await
        .unwrap();

    p.follower.fill_gap(ROOM).await.unwrap();
    let after: i64 = sqlx::query_scalar("SELECT SUM(gone) FROM follower_room")
        .fetch_one(&p.db)
        .await
        .unwrap();
    assert_eq!(
        after,
        before + 1,
        "the count a client's state is compared against has moved, so \
         /changes refuses and the client resyncs"
    );

    // Asked again, it is already recorded: the count does not move.
    p.follower.fill_gap(ROOM).await.unwrap();
    p.follower.probe_all().await.unwrap();
    let again: i64 = sqlx::query_scalar("SELECT SUM(gone) FROM follower_room")
        .fetch_one(&p.db)
        .await
        .unwrap();
    assert_eq!(again, after, "one gap, counted once, however often asked");

    // A second loss, 4 held and then a jump to 6, is a second range: the
    // hub no longer holds 5 either, and that counts.
    deliver(&p, 4, APPLICATION_2).await;
    deliver(&p, 6, COMMIT_BOB).await;
    p.follower.fill_gap(ROOM).await.unwrap();
    let second: i64 = sqlx::query_scalar("SELECT SUM(gone) FROM follower_room")
        .fetch_one(&p.db)
        .await
        .unwrap();
    assert_eq!(second, after + 1, "a second lost range counts again");
    assert_eq!(
        hub.asked(),
        vec![1, 3, 4],
        "the gap, the probe from 3, then the second gap from 4"
    );
}

/// A probe finds fanout that no jump could reveal: the tail of a room
/// that then went quiet (decision mimid-1wgh.37.104.11).
///
/// Oracle: the follower holds 1 and nothing else ever arrives. Jump
/// detection cannot help -- there is no later fanout to jump -- so
/// without the probe this provider's users silently miss sequence 2
/// forever. The probe asks from what it holds and is told.
#[tokio::test]
async fn a_probe_finds_a_tail_no_jump_would_reveal() {
    let hub = MockHub::start(
        true,
        vec![CatchUpResponse::served(
            2,
            vec![entry(2, &application_fanout(T2, APPLICATION_2))],
        )],
    )
    .await;
    let p = follower_of(&hub).await;
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &application_fanout(T1, APPLICATION_1),
            1,
        )
        .await
        .unwrap();
    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!(
        (at.highest, at.gap_from),
        (1, None),
        "nothing looks wrong from here, which is the problem"
    );

    let recovered = p.follower.probe_all().await.unwrap();
    assert_eq!(recovered, 1, "the tail it could not have noticed");
    assert_eq!(hub.asked(), vec![1], "asked from what it holds");
    assert_eq!(
        p.store
            .follower_position(ROOM)
            .await
            .unwrap()
            .unwrap()
            .highest,
        2
    );
}

/// A probe told there is more asks again from the last entry it got,
/// until the hub says it is caught up (bead mimid-hehk.49: a hub pages
/// a long tail by size). Before the fix it took one page and left the
/// rest for the next probe.
///
/// Oracle: the scripted pages, served(3) carrying 2 and then 3, and the
/// requests the hub saw.
#[tokio::test]
async fn a_probe_follows_the_pages_to_the_end() {
    // Popped from the end: the first page is last.
    let hub = MockHub::start(
        true,
        vec![
            CatchUpResponse::served(3, vec![entry(3, &commit_fanout(T3, COMMIT_CAROL))]),
            CatchUpResponse::served(3, vec![entry(2, &application_fanout(T2, APPLICATION_2))]),
        ],
    )
    .await;
    let p = follower_of(&hub).await;
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &application_fanout(T1, APPLICATION_1),
            1,
        )
        .await
        .unwrap();

    assert_eq!(p.follower.probe(ROOM, 1).await.unwrap(), 2, "both pages");
    assert_eq!(hub.asked(), vec![1, 2], "the second from the first's last");
    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!((at.highest, at.gap_from), (3, None));
}

/// A probe asks nothing for a room whose highest is 0.
///
/// This is the trap in the design: 0 is what a hub that does not number
/// its fanout leaves -- every implementation but this one today -- and
/// `from` means "after this", so asking from 0 would ask for the room's
/// whole retained history, for every room, every interval.
#[tokio::test]
async fn a_probe_never_asks_from_zero() {
    let hub = MockHub::start(true, Vec::new()).await;
    let p = follower_of(&hub).await;
    // A hub that numbers nothing: the delivery is stored, the position
    // stays 0.
    p.follower
        .accept_fanout(
            ROOM,
            &domain_of("a.example"),
            &application_fanout(T1, APPLICATION_1),
        )
        .await
        .unwrap();
    assert_eq!(
        p.store
            .follower_position(ROOM)
            .await
            .unwrap()
            .unwrap()
            .highest,
        0
    );

    assert_eq!(p.follower.probe_all().await.unwrap(), 0);
    assert!(
        hub.asked().is_empty(),
        "nothing was asked: a probe from 0 would ask for everything, got {:?}",
        hub.asked()
    );
    // And asked directly, it still refuses.
    assert_eq!(p.follower.probe(ROOM, 0).await.unwrap(), 0);
    assert!(hub.asked().is_empty());
}

/// A range the hub has dropped is never asked for again (decision
/// mimid-1wgh.37.104.10), but the room is not given up with it: the
/// probe still covers it (bead mimid-hehk.48). Before the fix the
/// unfillable flag left the room out of the probe for good.
#[tokio::test]
async fn an_unfillable_range_is_not_asked_again_but_the_room_is_probed() {
    let hub = MockHub::start(true, Vec::new()).await;
    let p = follower_of(&hub).await;
    with_a_gap(&p).await;
    p.follower.fill_gap(ROOM).await.unwrap();
    assert_eq!(hub.asked(), vec![1], "asked once, and refused");
    assert!(
        p.store
            .follower_position(ROOM)
            .await
            .unwrap()
            .unwrap()
            .unfillable
    );

    // A fill asks nothing: there is no gap left to ask about.
    assert_eq!(p.follower.fill_gap(ROOM).await.unwrap(), 0);
    // The probe asks past what is held, not for the dropped range.
    assert_eq!(p.follower.probe_all().await.unwrap(), 0);
    assert_eq!(
        hub.asked(),
        vec![1, 3],
        "the probe asked from 3, and nothing asked from 1 again: a dropped \
         range cannot come back"
    );
}

/// A loss after an unfillable one is noticed and filled like any other
/// (bead mimid-hehk.48). Before the fix the first range stayed recorded
/// as the room's gap, so the jump to 6 recorded nothing and 5 was never
/// asked for: catch-up was off for the room for good.
#[tokio::test]
async fn a_later_gap_after_an_unfillable_one_is_filled() {
    // Answers pop from the end: the first gap is out of window, the
    // second is served.
    let hub = MockHub::start(
        true,
        vec![
            CatchUpResponse::served(6, vec![entry(5, &application_fanout(T4, APPLICATION_1))]),
            CatchUpResponse::out_of_window(3),
        ],
    )
    .await;
    let p = follower_of(&hub).await;
    with_a_gap(&p).await;
    assert_eq!(p.follower.fill_gap(ROOM).await.unwrap(), 0);

    deliver(&p, 4, APPLICATION_2).await;
    let appended = deliver(&p, 6, COMMIT_BOB).await;
    assert_eq!(appended, Some(5), "the jump to 6 records 5 as missing");
    assert_eq!(p.follower.fill_gap(ROOM).await.unwrap(), 1, "5 recovered");
    assert_eq!(hub.asked(), vec![1, 4]);
    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!((at.highest, at.gap_from), (6, None));
}

/// A gap only partly out of the window is filled from what the hub
/// still holds (bead mimid-hehk.48). The follower holds 1 and 5; the hub
/// has dropped 2 and holds 3 onward, which its `oldestHeld` says, so 2
/// is given up and 3 and 4 are asked for. Before the fix the whole gap
/// was given up on the refusal and 3 and 4 were never asked for.
#[tokio::test]
async fn a_gap_partly_out_of_the_window_fills_what_is_held() {
    let hub = MockHub::start(
        true,
        vec![
            CatchUpResponse::served(
                5,
                vec![
                    entry(3, &application_fanout(T2, APPLICATION_2)),
                    entry(4, &commit_fanout(T3, COMMIT_BOB)),
                ],
            ),
            CatchUpResponse::out_of_window(3),
        ],
    )
    .await;
    let p = follower_of(&hub).await;
    deliver(&p, 1, APPLICATION_1).await;
    deliver(&p, 5, COMMIT_CAROL).await;
    let before: i64 = sqlx::query_scalar("SELECT SUM(gone) FROM follower_room")
        .fetch_one(&p.db)
        .await
        .unwrap();

    assert_eq!(p.follower.fill_gap(ROOM).await.unwrap(), 2, "3 and 4");
    assert_eq!(
        hub.asked(),
        vec![1, 2],
        "from one below the gap, then from one below what the hub holds"
    );
    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!((at.highest, at.gap_from), (5, None));
    assert!(at.unfillable, "2 is gone, and that is recorded");
    let after: i64 = sqlx::query_scalar("SELECT SUM(gone) FROM follower_room")
        .fetch_one(&p.db)
        .await
        .unwrap();
    assert_eq!(after, before + 1, "one range lost, counted once");
}

/// A refusal for a gap that holds nothing missing counts nothing. A
/// fill a delivery overtook leaves a gap recorded at what the follower
/// already holds (`Store::clear_gap`), and a hub that has since dropped
/// that fanout answers out-of-window; nothing this provider's users
/// lack is gone, so `gone` must not move and make every client resync
/// (bead mimid-hehk.48).
#[tokio::test]
async fn a_refused_gap_of_nothing_missing_counts_nothing() {
    let hub = MockHub::start(true, Vec::new()).await;
    let p = follower_of(&hub).await;
    with_a_gap(&p).await;
    // What an overtaken fill leaves: the gap at 3, which is held.
    p.store.clear_gap(ROOM, 2).await.unwrap();
    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!((at.highest, at.gap_from), (3, Some(3)));
    let before: i64 = sqlx::query_scalar("SELECT SUM(gone) FROM follower_room")
        .fetch_one(&p.db)
        .await
        .unwrap();

    assert_eq!(p.follower.fill_gap(ROOM).await.unwrap(), 0);
    assert_eq!(hub.asked(), vec![2]);
    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!(at.gap_from, None, "nothing was missing");
    assert!(!at.unfillable, "and nothing was lost");
    let after: i64 = sqlx::query_scalar("SELECT SUM(gone) FROM follower_room")
        .fetch_one(&p.db)
        .await
        .unwrap();
    assert_eq!(after, before);
}

/// Delivers the MLSMessage `message` at sequence `seq`, and returns the
/// gap the delivery recorded.
async fn deliver(p: &Provider, seq: u64, message: &[u8]) -> Option<u64> {
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &application_fanout(T4, message),
            seq,
        )
        .await
        .unwrap()
}

/// A hub whose answer does not advance past what was asked is asked
/// once more at most, never forever.
///
/// Oracle: a peer's answer is untrusted (AGENTS.md), so the loop must
/// fail closed rather than trust a hub to make progress. The hub here
/// always returns sequence 1 while claiming to hold 100, which is what
/// a buggy `from` comparison on its side would look like. Before the
/// guard, `from = last` set `from` back to 1 and the follower asked the
/// same question forever, applying the same fanout in a tight loop.
#[tokio::test]
async fn a_hub_that_does_not_advance_does_not_spin() {
    let hub = MockHub::start_repeating(CatchUpResponse::served(
        100,
        vec![entry(1, &application_fanout(T1, APPLICATION_1))],
    ))
    .await;
    let p = follower_of(&hub).await;
    // A wide gap, so neither the target nor caught_up stops the loop.
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &application_fanout(T1, APPLICATION_1),
            2,
        )
        .await
        .unwrap();
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &commit_fanout(T3, COMMIT_CAROL),
            50,
        )
        .await
        .unwrap();
    assert_eq!(
        p.store
            .follower_position(ROOM)
            .await
            .unwrap()
            .unwrap()
            .gap_from,
        Some(3)
    );

    // `fill_gap` is what is under test: it bounds its own requests and
    // returns, so a deadline here would only hide a spin behind a
    // number. One that spins hangs the test and says which it was.
    p.follower.fill_gap(ROOM).await.unwrap();
    assert!(
        hub.asked().len() <= 2,
        "asked a bounded number of times, got {} requests",
        hub.asked().len()
    );
    // Giving up is not filling: 3 to 49 are still missing, so the gap
    // stays for the next attempt (bead mimid-hehk.47).
    assert_eq!(
        p.store
            .follower_position(ROOM)
            .await
            .unwrap()
            .unwrap()
            .gap_from,
        Some(3),
        "a hub that did not advance filled nothing"
    );
}

/// A hub that answers a fill with nothing has filled nothing, so the
/// gap stays recorded (bead mimid-hehk.47). Before the fix the empty
/// answer ended the loop and the gap was cleared with 2 still missing.
#[tokio::test]
async fn an_empty_answer_keeps_the_gap() {
    let hub = MockHub::start(true, vec![CatchUpResponse::served(3, Vec::new())]).await;
    let p = follower_of(&hub).await;
    with_a_gap(&p).await;

    assert_eq!(p.follower.fill_gap(ROOM).await.unwrap(), 0);
    assert_eq!(hub.asked(), vec![1]);
    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!(at.gap_from, Some(2), "2 is still missing");
}

/// A fill that fails is tried again by the probe, the trigger that runs
/// on its own (bead mimid-hehk.47; decision mimid-1wgh.37.104.9).
///
/// The fill a jump starts is the only other trigger, and a recorded gap
/// keeps a later jump from starting one, so before the fix a single 503
/// lost sequence 2 for good: the probe asked from 3, past it.
#[tokio::test]
async fn a_failed_fill_is_retried_by_the_probe() {
    let hub = MockHub::start(
        true,
        vec![CatchUpResponse::served(
            3,
            vec![entry(2, &application_fanout(T2, APPLICATION_2))],
        )],
    )
    .await;
    let p = follower_of(&hub).await;
    with_a_gap(&p).await;
    hub.fail_next(1);

    p.follower
        .fill_gap(ROOM)
        .await
        .expect_err("the hub answered 503");
    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!(at.gap_from, Some(2), "a failed fill keeps its gap");

    let recovered = p.follower.probe_all().await.unwrap();
    assert_eq!(recovered, 1, "the probe filled the gap");
    assert_eq!(
        hub.asked()[..2],
        [1, 1],
        "asked from one below the gap both times"
    );
    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!((at.highest, at.gap_from), (3, None));
}

/// A failed fill is logged with its whole source chain, so an operator
/// can tell a 503 from a timeout or a TLS failure rather than only that
/// the hub refused or failed the request (bead mimid-hehk.120).
#[tokio::test]
async fn a_failed_catch_up_logs_its_source() {
    let logs = capture_logs();
    let hub = MockHub::start(true, Vec::new()).await;
    let p = follower_of(&hub).await;
    with_a_gap(&p).await;
    hub.fail_next(1);

    p.follower.probe_all().await.unwrap();

    let text = logs.contents();
    let failures: Vec<_> = text
        .lines()
        .filter(|line| line.contains(ROOM) && line.contains("could not fill the gap"))
        .collect();
    assert!(!failures.is_empty(), "the failed fill was logged:\n{text}");
    for line in failures {
        assert!(line.contains("error.sources"), "no source: {line}");
        assert!(line.contains("peer answered 503"), "no cause: {line}");
    }
}

/// A failed probe logs its source chain as a failed fill does (bead
/// mimid-hehk.120).
#[tokio::test]
async fn a_failed_probe_logs_its_source() {
    let logs = capture_logs();
    let hub = MockHub::start(true, Vec::new()).await;
    let p = follower_of(&hub).await;
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &application_fanout(T1, APPLICATION_1),
            1,
        )
        .await
        .unwrap();
    hub.fail_next(1);

    p.follower.probe_all().await.unwrap();

    let text = logs.contents();
    let failures: Vec<_> = text
        .lines()
        .filter(|line| line.contains(ROOM) && line.contains("could not probe this room"))
        .collect();
    assert!(!failures.is_empty(), "the failed probe was logged:\n{text}");
    for line in failures {
        assert!(line.contains("error.sources"), "no source: {line}");
        assert!(line.contains("peer answered 503"), "no cause: {line}");
    }
}

/// A sweep that cannot list the rooms logs its source chain, as a failed
/// fill or probe does (bead mimid-hehk.120).
#[tokio::test]
async fn a_failed_probe_sweep_logs_its_source() {
    let logs = capture_logs();
    let hub = MockHub::start(true, Vec::new()).await;
    let p = follower_of(&hub).await;
    p.store.close().await;
    let probe = Arc::clone(&p.follower).spawn_probe(std::time::Duration::from_secs(3600));

    let text = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        logs.wait_for("could not list the rooms to probe"),
    )
    .await
    .expect("the failed sweep was logged");
    probe.abort();

    let failures: Vec<_> = text
        .lines()
        .filter(|line| line.contains("could not list the rooms to probe"))
        .collect();
    assert_eq!(failures.len(), 1, "the failed sweep was logged:\n{text}");
    for line in failures {
        assert!(line.contains("error.sources"), "no source: {line}");
        assert!(line.contains("closed pool"), "no cause: {line}");
    }
}

/// A jump that arrives while a fill is in flight is not forgotten when
/// the fill closes the gap it started with (bead mimid-hehk.47).
///
/// The store records only the first gap, so the second jump, from 3 to
/// 6, recorded nothing; before the fix the fill then cleared the gap and
/// 4 and 5 were never asked for.
#[tokio::test]
async fn a_jump_during_a_fill_is_kept() {
    let hub = MockHub::start(
        true,
        vec![CatchUpResponse::served(
            3,
            vec![entry(2, &application_fanout(T2, APPLICATION_2))],
        )],
    )
    .await;
    let p = follower_of(&hub).await;
    with_a_gap(&p).await;
    let (arrived, release) = hub.hold_next();

    let fill = {
        let follower = Arc::clone(&p.follower);
        tokio::spawn(async move { follower.fill_gap(ROOM).await })
    };
    arrived.await.unwrap();
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &commit_fanout(T3, COMMIT_BOB),
            6,
        )
        .await
        .unwrap();
    release.send(()).unwrap();
    assert_eq!(fill.await.unwrap().unwrap(), 1);

    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!(
        (at.highest, at.gap_from),
        (6, Some(4)),
        "up to 3 is held; 4 and 5 are still missing"
    );
}

/// A room of a hub that sorts before [`ROOM`]'s, so a probe that asks
/// one room after another asks it first.
const DEAD_ROOM: &str = "mimi://a-dead.example/r/one";
/// A second room of the same hub.
const DEAD_ROOM_2: &str = "mimi://a-dead.example/r/two";

/// A follower whose peers are `hub` for a.example and `dead` for
/// a-dead.example, holding sequence 1 of each of `dead_rooms`.
async fn follower_with_a_dead_peer(
    hub: &MockHub,
    dead: std::net::SocketAddr,
    dead_rooms: &[&str],
) -> Provider {
    let p = Provider::start_with_peers(
        FOLLOWER_DOMAIN,
        BTreeMap::from([
            (domain_of("a.example"), hub.base.clone()),
            (
                domain_of("a-dead.example"),
                BaseUrl::try_from(format!("http://{dead}")).unwrap(),
            ),
        ]),
    )
    .await;
    for room in dead_rooms {
        with_local_member(&p, room, "a-dead.example").await;
        p.follower
            .accept_fanout_at(
                room,
                &domain_of("a-dead.example"),
                &application_fanout(T1, APPLICATION_1),
                1,
            )
            .await
            .unwrap();
    }
    p
}

/// A peer that never answers does not hold up the probe of another
/// (bead mimid-hehk.50). Before the fix the probe asked one room after
/// another across every hub, so the healthy hub's gap waited for the
/// dead hub's request to time out.
///
/// Oracle: the dead peer accepts the connection and never answers, and
/// tells the test when the follower gives up on it and closes it. The
/// healthy hub's gap must be filled while that connection is still
/// open; the close coming first is the failure.
#[tokio::test]
async fn a_dead_peer_does_not_hold_up_the_probe_of_another() {
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    let (closed_tx, mut closed_rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut connection, _) = dead.accept().await.unwrap();
            let closed = closed_tx.clone();
            tokio::spawn(async move {
                // Reads and discards until the follower closes it.
                let mut sink = tokio::io::sink();
                let _ = tokio::io::copy(&mut connection, &mut sink).await;
                let _ = closed.send(());
            });
        }
    });
    let hub = MockHub::start(
        true,
        vec![CatchUpResponse::served(
            3,
            vec![entry(2, &application_fanout(T2, APPLICATION_2))],
        )],
    )
    .await;
    let p = follower_with_a_dead_peer(&hub, dead_addr, &[DEAD_ROOM]).await;
    with_a_gap(&p).await;
    let mut positions = p.follower.subscribe_positions();

    let follower = Arc::clone(&p.follower);
    tokio::spawn(async move { follower.probe_all().await });
    let filled = async {
        loop {
            if positions.recv().await.unwrap() == ROOM
                && p.store
                    .follower_position(ROOM)
                    .await
                    .unwrap()
                    .unwrap()
                    .gap_from
                    .is_none()
            {
                break;
            }
        }
    };
    tokio::select! {
        () = filled => {}
        _ = closed_rx.recv() => panic!(
            "the follower gave up on the dead peer before it filled the \
             healthy hub's gap: the probe waited for the dead peer"
        ),
    }
    let at = p.store.follower_position(ROOM).await.unwrap().unwrap();
    assert_eq!((at.highest, at.gap_from), (3, None));
}

/// Once a request to a peer fails at the transport, the probe asks it
/// nothing more until the next round (bead mimid-hehk.50): a dead peer
/// costs one failure per round, not one per room. Before the fix each
/// of its rooms paid the whole timeout in turn.
///
/// Oracle: the connections the dead peer accepted, each closed at once
/// so the request fails without a timeout. Two of its rooms, one
/// connection.
#[tokio::test]
async fn a_peer_that_fails_is_not_asked_again_this_round() {
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let (connection, _) = dead.accept().await.unwrap();
            counted.fetch_add(1, Ordering::SeqCst);
            drop(connection);
        }
    });
    let hub = MockHub::start(
        true,
        vec![CatchUpResponse::served(
            2,
            vec![entry(2, &application_fanout(T2, APPLICATION_2))],
        )],
    )
    .await;
    let p = follower_with_a_dead_peer(&hub, dead_addr, &[DEAD_ROOM, DEAD_ROOM_2]).await;
    follow_at(&p, ROOM, "a.example").await;

    assert_eq!(
        p.follower.probe_all().await.unwrap(),
        1,
        "the healthy hub's tail is still found"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "the dead peer's second room was asked after its first failed"
    );
}

/// A room that is followed but has no current local member is not
/// probed: there is nobody here for whom its missed fanout would be
/// recovered (bead mimid-hehk.342). One such room never had a member;
/// the other lost its last one, and then an in-flight fanout moved its
/// stored position again, so leaving did not leave it at zero.
///
/// Oracle: only the room with a current member is asked about.
#[tokio::test]
async fn a_room_without_a_current_local_member_is_not_probed() {
    let hub = MockHub::start(true, Vec::new()).await;
    let p = follower_of(&hub).await;
    let never = "mimi://a.example/r/never-joined";
    let left = "mimi://a.example/r/left";
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &application_fanout(T1, APPLICATION_1),
            1,
        )
        .await
        .unwrap();
    p.follower
        .accept_fanout_at(
            never,
            &domain_of("a.example"),
            &application_fanout(T1, APPLICATION_1),
            7,
        )
        .await
        .unwrap();
    with_local_member(&p, left, "a.example").await;
    p.follower
        .accept_fanout_at(
            left,
            &domain_of("a.example"),
            &application_fanout(T1, APPLICATION_1),
            1,
        )
        .await
        .unwrap();
    assert!(p.store.leave_follower_room(left, BOB_URI, 2).await.unwrap());
    p.follower
        .accept_fanout_at(
            left,
            &domain_of("a.example"),
            &application_fanout(T2, APPLICATION_2),
            2,
        )
        .await
        .unwrap();
    assert_eq!(
        p.store
            .follower_position(left)
            .await
            .unwrap()
            .unwrap()
            .highest,
        2,
        "the fanout after the last member left gives the room a position \
         again"
    );

    assert_eq!(p.follower.probe_all().await.unwrap(), 0);
    assert_eq!(
        hub.asked(),
        vec![1],
        "only the room with a current local member was probed: {:?}",
        hub.asked()
    );
}

/// One 503 can be a room's own transient failure, so it does not end a
/// hub's sweep (bead mimid-hehk.342). Only repeated 503s do.
///
/// Oracle: all three of the hub's rooms are asked.
#[tokio::test]
async fn one_503_does_not_stop_a_hubs_sweep() {
    let hub = MockHub::start(true, Vec::new()).await;
    let p = follower_of(&hub).await;
    let others = ["mimi://a.example/r/two-503", "mimi://a.example/r/three-503"];
    follow_at(&p, ROOM, "a.example").await;
    for room in others {
        follow_at(&p, room, "a.example").await;
    }
    hub.fail_next(1);

    assert_eq!(p.follower.probe_all().await.unwrap(), 0);
    assert_eq!(
        hub.asked().len(),
        3,
        "the first 503 did not stop the other rooms: {:?}",
        hub.asked()
    );
}

/// A hub that answers 503 for one room after another stops being asked
/// for the rest of the round, after two in a row; one 503 may be
/// transient, but repeated ones say the hub is not serving this
/// provider (bead mimid-hehk.342). Other hubs are swept at the same time
/// and are unaffected.
///
/// Oracle: the unhealthy hub's four rooms cost two requests, not four,
/// while the healthy hub's tail is recovered.
#[tokio::test]
async fn repeated_503s_stop_only_that_hubs_sweep() {
    let healthy = MockHub::start(
        true,
        vec![CatchUpResponse::served(
            2,
            vec![entry(2, &application_fanout(T2, APPLICATION_2))],
        )],
    )
    .await;
    let unavailable = MockHub::start(true, Vec::new()).await;
    let p = Provider::start_with_peers(
        FOLLOWER_DOMAIN,
        BTreeMap::from([
            (domain_of("a.example"), healthy.base.clone()),
            (domain_of("busy.example"), unavailable.base.clone()),
        ]),
    )
    .await;
    follow_at(&p, ROOM, "a.example").await;
    for room in [
        "mimi://busy.example/r/one",
        "mimi://busy.example/r/two",
        "mimi://busy.example/r/three",
        "mimi://busy.example/r/four",
    ] {
        follow_at(&p, room, "busy.example").await;
    }
    unavailable.fail_next(usize::MAX);

    let recovered = p.follower.probe_all().await.unwrap();

    assert_eq!(recovered, 1, "the healthy hub's tail was recovered");
    assert_eq!(
        unavailable.asked().len(),
        2,
        "two consecutive 503s ended that hub's sweep: {:?}",
        unavailable.asked()
    );
    assert_eq!(healthy.asked(), vec![1], "the healthy hub was asked");
}

/// A burst of answers that do not advance writes one line, the first,
/// and counts every one (bead mimid-hehk.199). The window is
/// process-global, so this is the only test in this binary that
/// provokes it, as nextest runs it.
#[tokio::test]
async fn non_advancing_answers_are_one_line_per_window() {
    let hub = MockHub::start_repeating(CatchUpResponse::served(
        100,
        vec![entry(1, &application_fanout(T1, APPLICATION_1))],
    ))
    .await;
    let p = follower_of(&hub).await;
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &application_fanout(T1, APPLICATION_1),
            2,
        )
        .await
        .unwrap();
    p.follower
        .accept_fanout_at(
            ROOM,
            &domain_of("a.example"),
            &commit_fanout(T3, COMMIT_CAROL),
            50,
        )
        .await
        .unwrap();

    let before = Refusal::CatchUpDidNotAdvance.total();
    mimid_telemetry::refusals::reset_test_clock();
    let capture = logging::JsonCapture::start();
    for _ in 0..100 {
        p.follower.fill_gap(ROOM).await.unwrap();
    }
    mimid_telemetry::refusals::advance_test_clock(mimid_telemetry::refusals::WINDOW);
    p.follower.fill_gap(ROOM).await.unwrap();
    mimid_telemetry::refusals::reset_test_clock();
    let lines: Vec<_> = capture
        .lines()
        .into_iter()
        .filter(|line| line["event"] == "catch_up_did_not_advance")
        .collect();
    assert_eq!(Refusal::CatchUpDidNotAdvance.total() - before, 101);
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert_eq!(lines[0]["level"], "WARN");
    assert_eq!(lines[0]["fields"]["suppressed"], 0);
    assert_eq!(lines[1]["fields"]["suppressed"], 99);
}

/// A burst of failed catch-up fills writes one line, the first, and
/// counts every one (bead mimid-hehk.199). The window is process-global,
/// so this is the only test in this binary that provokes it, as nextest
/// runs it.
#[tokio::test]
async fn failed_catch_ups_are_one_line_per_window() {
    let hub = MockHub::start(true, Vec::new()).await;
    let p = follower_of(&hub).await;
    with_a_gap(&p).await;
    hub.fail_next(1_000);

    let before = Refusal::CatchUpFailed.total();
    mimid_telemetry::refusals::reset_test_clock();
    let capture = logging::JsonCapture::start();
    for _ in 0..100 {
        let _ = p.follower.probe_all().await.unwrap();
    }
    mimid_telemetry::refusals::advance_test_clock(mimid_telemetry::refusals::WINDOW);
    let _ = p.follower.probe_all().await.unwrap();
    mimid_telemetry::refusals::reset_test_clock();
    let lines: Vec<_> = capture
        .lines()
        .into_iter()
        .filter(|line| line["event"] == "catch_up_failed")
        .collect();
    assert_eq!(Refusal::CatchUpFailed.total() - before, 101);
    assert_eq!(lines.len(), 2, "{lines:#?}");
    assert_eq!(lines[0]["level"], "WARN");
    assert_eq!(lines[0]["fields"]["suppressed"], 0);
    assert_eq!(lines[1]["fields"]["suppressed"], 99);
}
