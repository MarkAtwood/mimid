//! `rateLimited` with `retryAfter` (docs/design/binary-live-stream.md
//! §5.6; bead mimid-e64f.21): the agent
//! waits as the server says and calls again, instead of failing.
//!
//! Oracle: the draft's "A client that receives `rateLimited` waits before
//! it calls again, at least `retryAfter` seconds when it is present", and
//! the limit the server was given: one KeyMaterial/fetch, then one each
//! 1.5 s, so the second invite's fetch is answered `retryAfter` = 2 s.
//!
//! The server's clock is held still from the first invite until it
//! answers `rateLimited`, so the bucket cannot refill however slowly the
//! first invite runs, and the wait is measured from that answer, not from
//! when the test started the second invite (bead mimid-1wgh.177.1.31: a
//! slow first invite let the bucket refill and the wait come out short).

mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{ALICE, BOB, CAROL, Server, server_with};
use mimid_agent_core::{Agent, AgentConfig, DidWebvhConfig, HostOptions};
use mimid_server::hub::{Clock, SystemClock};
use mimid_server::stream::StreamOptions;
use mimid_server::stream::rate::RateLimit;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

/// No time held: [`HeldClock`] follows the system clock.
const RUNNING: u64 = 0;

/// The system clock, or the instant it was held at while one is set.
struct HeldClock(AtomicU64);

impl HeldClock {
    fn hold(&self) {
        self.0.store(SystemClock.now_ms(), Ordering::SeqCst);
    }

    fn release(&self) {
        self.0.store(RUNNING, Ordering::SeqCst);
    }
}

impl Clock for HeldClock {
    fn now_ms(&self) -> u64 {
        match self.0.load(Ordering::SeqCst) {
            RUNNING => SystemClock.now_ms(),
            held => held,
        }
    }
}

/// One `rateLimited` answer as the server logged it, or the agent's wait.
#[derive(Debug, Clone, Copy)]
struct Seen {
    at: Instant,
    /// The server's `retry_after` (seconds), or the agent's `wait_ms`.
    value: u64,
}

/// Records the server's `rate_limited` events and the agent's
/// `agent_rate_limited` ones, and releases the clock at the first
/// `rate_limited`, so the agent's retry finds the bucket refilling.
#[derive(Clone)]
struct Watch {
    clock: Arc<HeldClock>,
    answers: Arc<Mutex<Vec<Seen>>>,
    waits: Arc<Mutex<Vec<Seen>>>,
}

struct Number<'a>(&'a str, Option<u64>);

impl Visit for Number<'_> {
    fn record_u64(&mut self, field: &Field, value: u64) {
        if field.name() == self.0 {
            self.1 = Some(value);
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if field.name() == self.0 {
            self.1 = u64::try_from(value).ok();
        }
    }

    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
}

impl Subscriber for Watch {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_event() && matches!(metadata.name(), "rate_limited" | "agent_rate_limited")
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let at = Instant::now();
        let (field, list) = match event.metadata().name() {
            "rate_limited" => {
                self.clock.release();
                ("retry_after_s", &self.answers)
            }
            "agent_rate_limited" => ("retry_in_ms", &self.waits),
            _ => return,
        };
        let mut number = Number(field, None);
        event.record(&mut number);
        let value = number.1.expect("the event carries its number");
        list.lock().unwrap().push(Seen { at, value });
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

async fn device(server: &Server, user: &'static str, dir: &std::path::Path) -> Agent {
    Agent::open(AgentConfig {
        server_url: server.base.clone(),
        token: server.tokens[user].clone(),
        user_uri: user.to_owned(),
        state_dir: dir.join(user.rsplit('/').next().unwrap()),
        full_tree_hubs: Vec::new(),
        did_webvh: DidWebvhConfig::default(),
        world_access: Default::default(),
        server_roots: Vec::new(),
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn the_agent_waits_out_rate_limited() {
    let clock = Arc::new(HeldClock(AtomicU64::new(RUNNING)));
    let watch = Watch {
        clock: Arc::clone(&clock),
        answers: Arc::default(),
        waits: Arc::default(),
    };
    // The only test in this binary: the server's tasks run on the
    // runtime's other threads, which a thread-local subscriber misses.
    tracing::subscriber::set_global_default(watch.clone()).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let mut options = StreamOptions::default();
    options.clock = Arc::clone(&clock) as Arc<dyn Clock>;
    options.key_material_limit = Some(RateLimit {
        burst: 1,
        refill_ms: 1500,
    });
    let server = server_with(dir.path(), &[ALICE, BOB, CAROL], options).await;
    let mut alice = device(&server, ALICE, dir.path()).await;
    for user in [BOB, CAROL] {
        device(&server, user, dir.path())
            .await
            .publish_key_packages(1)
            .await
            .unwrap();
    }
    let room = alice.host_room(&HostOptions::named("r")).await.unwrap();
    // Held until the server answers rateLimited: the first invite takes
    // the only token, and none comes back while it runs.
    clock.hold();
    alice.invite(&room, BOB).await.unwrap();
    assert!(watch.answers.lock().unwrap().is_empty());
    alice.invite(&room, CAROL).await.unwrap();
    let done = Instant::now();

    let answers = watch.answers.lock().unwrap().clone();
    let [answer] = answers[..] else {
        panic!("one rateLimited answer, not {answers:?}");
    };
    assert_eq!(answer.value, 2, "retryAfter for a 1.5 s refill");
    let waits = watch.waits.lock().unwrap().clone();
    let [wait] = waits[..] else {
        panic!("one wait by the agent, not {waits:?}");
    };
    assert_eq!(wait.value, 2000, "the agent waits retryAfter");
    // The retry, and so the invite's end, comes no earlier than
    // retryAfter after the server answered.
    let waited = done.duration_since(answer.at);
    assert!(
        waited >= Duration::from_secs(answer.value),
        "the invite ended {waited:?} after rateLimited"
    );
    let mut participants = alice.participants(&room).unwrap();
    participants.sort();
    assert_eq!(participants, [ALICE, BOB, CAROL]);
}
