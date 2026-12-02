//! What the tests here share: the server's change signal, so a test
//! waits on the server rather than on the clock.
//!
//! Each test file wires its own copy of a.example's stack, because each
//! wants the hub, the routes or the accounts a little differently. What
//! they all want is the same: a way to know when the server has
//! something a client's next sync would fetch, so the sync happens then
//! rather than every hundred milliseconds until a count runs out.
//!
//! mimid-agent-store's tests have the same module: a test module cannot be
//! shared between crates without making it a crate of its own. Neither
//! copy is the original, so a change to one belongs in both.

#![allow(dead_code)]

use mimid_server::follower::Follower;
use tokio::sync::broadcast;

/// How many wake-ups are kept for a receiver that has not read them.
///
/// Generous: a receiver that falls behind is told, and told to look
/// again rather than replay, so the only cost of a large buffer is
/// memory.
const CAPACITY: usize = 1024;

/// One wake-up for each thing the server stores that a client could
/// then fetch: an event in any room, a membership added or ended, a
/// local user's Consent.
///
/// The in-process stand-in for the EventSource that wakes the daemon's
/// sync loop in production. The follower's three announcements are
/// merged because what a test waits for is "the server has something
/// for me", and which of the three carried it is the implementation's
/// business.
#[derive(Clone)]
pub struct Changes(broadcast::Sender<()>);

impl Changes {
    /// Forwards `follower`'s announcements, each on its own task, which
    /// ends when the follower drops that sender.
    #[must_use]
    pub fn of(follower: &Follower) -> Self {
        let (sender, _) = broadcast::channel(CAPACITY);
        Self::forward(follower.subscribe(), sender.clone());
        Self::forward(follower.subscribe_membership(), sender.clone());
        Self::forward(follower.subscribe_consent(), sender.clone());
        Self(sender)
    }

    fn forward<T: Clone + Send + 'static>(
        mut source: broadcast::Receiver<T>,
        sender: broadcast::Sender<()>,
    ) {
        tokio::spawn(async move {
            loop {
                match source.recv().await {
                    // A lag is still a change, and the receiver only
                    // needs to know that there was one.
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
                        let _ = sender.send(());
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        });
    }

    /// A watch on the changes from now on, and on what `store` writes.
    ///
    /// Take it before the look that might miss something: a
    /// `broadcast` receiver keeps what is published from its
    /// subscription on, so a change made while a sync is in flight is
    /// waiting rather than lost.
    #[must_use]
    pub fn watch(&self, store: &mimid_agent_store::Store) -> Watch {
        Watch {
            server: self.0.subscribe(),
            local: Some(store.subscribe()),
            stream: Some(store.stream_wake()),
            woken: 0,
        }
    }

    /// A watch on the server's changes alone, for a waiter that has no
    /// store of its own to watch: an `Agent` without an `AgentChat`
    /// over it, or an HTTP client of the server's.
    ///
    /// Such a waiter judges its own progress -- an `Agent::poll` that
    /// returned events has more to read -- so [`Watch::next`] waits for
    /// the server without asking about a store.
    #[must_use]
    pub fn watch_server(&self) -> Watch {
        Watch {
            server: self.0.subscribe(),
            local: None,
            stream: None,
            woken: 0,
        }
    }

    /// [`Changes::watch_server`] that also wakes on `agent`'s live
    /// stream: a `Deliver` that arrives after a look found nothing wakes
    /// only the stream, and the server says nothing more (bead
    /// mimid-oeue).
    #[must_use]
    pub fn watch_agent(&self, agent: &mimid_agent_core::Agent) -> Watch {
        Watch {
            stream: Some(agent.stream_wake()),
            ..self.watch_server()
        }
    }
}

/// A watch on a [`Changes`] and on one store, from where it was taken.
pub struct Watch {
    server: broadcast::Receiver<()>,
    local: Option<broadcast::Receiver<u64>>,
    /// The agent's live stream wake-up, when the watch has one.
    stream: Option<std::sync::Arc<tokio::sync::Notify>>,
    woken: u64,
}

impl Watch {
    /// Returns when there is reason to look again.
    ///
    /// Two reasons, in order. The store wrote something since the last
    /// look, so the sync that just ran made progress and the next one
    /// may make more: one change at the server can take an agent
    /// several syncs to work through, and waiting for a second change
    /// that will never come would hang. Otherwise the server has
    /// changed, which is when a sync is worth making at all.
    ///
    /// There is no deadline. A change that never comes hangs the test
    /// and names itself, where a count of tries would have failed on a
    /// loaded machine instead (beads mimid-gn1w, mimid-zr08).
    pub async fn again(&mut self, what: &str) {
        let mut wrote = false;
        if let Some(local) = &mut self.local {
            // Drain, so the next call does not see these again.
            while local.try_recv().is_ok() {
                wrote = true;
            }
        }
        if wrote {
            return;
        }
        self.next(what).await;
    }

    /// Waits for the next change at the server, whatever the caller's
    /// own state.
    ///
    /// For a waiter that judges its own progress: it calls this only
    /// when its last look found nothing at all, so there is nothing to
    /// do until the server has something.
    pub async fn next(&mut self, what: &str) {
        if self.woken.is_multiple_of(32) {
            eprintln!(
                "waiting for {what}: the server has changed {} times",
                self.woken
            );
        }
        self.woken += 1;
        // Or the agent's own stream: the server announces as it stores,
        // and a look made at once can come before the `Deliver` reaches
        // the agent, which then wakes only the stream. Its `Notify` keeps
        // a permit, so one from before this wait counts.
        let stream = self.stream.clone();
        let pushed = async {
            match stream {
                Some(wake) => wake.notified().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            received = self.server.recv() => match received {
                Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => {
                    panic!("the server stopped before {what}")
                }
            },
            () = pushed => {}
        }
    }
}

/// What a turn of a [`Watch::until`] loop decided.
///
/// The three cases are the point of the type. A wait on a change feed
/// has no deadline, so a wait for something that will never come does
/// not fail: it hangs for ever, and a hung suite reports nothing at all
/// -- which is what one proof run did for 4h16m (bead mimid-67e0). The
/// cure is not a clock but a bound on the OTHER outcome: where the step
/// that could deliver what is waited for could instead decide against
/// it, saying so turns the hang into a failure with a reason.
///
/// Naming [`Self::Refuted`] is therefore not optional bookkeeping. A
/// loop written as `if ready { break } else { wait }` cannot express
/// it, which is how the hang gets written by accident; this enum makes
/// a step that has no refutation say so by returning
/// [`Self::Waiting`], and such a wait can still hang. The bound on
/// those is the CI job's, not any test's.
pub enum Outcome<T> {
    /// What was waited for, with whatever the step read.
    Ready(T),
    /// The opposite outcome is already decided, and this says how it
    /// was seen. The wait fails now rather than waiting for a signal
    /// that cannot come.
    Refuted(String),
    /// Neither yet: wait for the next change and step again.
    Waiting,
}

impl Watch {
    /// Repeats `step` until it reports [`Outcome::Ready`], failing as
    /// soon as it reports [`Outcome::Refuted`].
    ///
    /// `step` runs once before the first wait, so an outcome already
    /// decided is returned or failed on without waiting. Between runs
    /// this waits on [`Watch::again`], so nothing is polled and nothing
    /// is timed.
    ///
    /// `what` names the thing waited for, in the progress line and in
    /// the refusal.
    ///
    /// # Panics
    ///
    /// On [`Outcome::Refuted`], with its reason.
    pub async fn until<T>(&mut self, what: &str, mut step: impl AsyncFnMut() -> Outcome<T>) -> T {
        loop {
            match step().await {
                Outcome::Ready(value) => return value,
                Outcome::Refuted(why) => panic!("not {what}: {why}"),
                Outcome::Waiting => self.again(what).await,
            }
        }
    }
}
