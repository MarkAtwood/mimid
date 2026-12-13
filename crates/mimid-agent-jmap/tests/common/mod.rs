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

use std::sync::Arc;
use std::time::Duration;

use mimid_server::follower::Follower;
use tokio::sync::{Notify, broadcast};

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
            locals: vec![store.subscribe()],
            wakes: vec![store.stream_wake()],
            woken: 0,
        }
    }

    /// A watch on the changes from now on and on each of `stores`: what
    /// it writes, its live stream, and its own wish for another sync
    /// (`Store::sync_wanted`, which an action or a snapshot falling due
    /// notifies, as it wakes the runner's sync loop in production).
    ///
    /// For a test that syncs several stores by hand with no runner over
    /// them: one store's sync can make work for another's without the
    /// server announcing anything the first one's watch would see.
    /// With a runner over a store, its `sync_wanted` is the runner's to
    /// take, so watch that store with [`Changes::watch`] instead.
    #[must_use]
    pub fn watch_all(&self, stores: &[&mimid_agent_store::Store]) -> Watch {
        Watch {
            server: self.0.subscribe(),
            locals: stores.iter().map(|store| store.subscribe()).collect(),
            wakes: stores
                .iter()
                .flat_map(|store| [store.stream_wake(), Arc::clone(store.sync_wanted())])
                .collect(),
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
            locals: Vec::new(),
            wakes: Vec::new(),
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
            wakes: vec![agent.stream_wake()],
            ..self.watch_server()
        }
    }
}

/// A watch on a [`Changes`] and on the stores it was taken for, from
/// where it was taken.
pub struct Watch {
    server: broadcast::Receiver<()>,
    /// What each watched store writes.
    locals: Vec<broadcast::Receiver<u64>>,
    /// Wake-ups that keep a permit (`notify_one`): an agent's live
    /// stream, a store's wish for another sync.
    wakes: Vec<Arc<Notify>>,
    woken: u64,
}

/// How long until the soonest deadline any of `stores` keeps for a sync
/// of its own, `None` if none keeps one: a self-room snapshot due after
/// its jitter ([`mimid_agent_store::Store::snapshot_wait`]) or reads held
/// for their delay ([`mimid_agent_store::Store::read_sync_wait`]).
///
/// The runner's sync loop sleeps to the same deadline. A sleep to a
/// deadline the store itself set is not a guess: nothing else would
/// announce that the time has come.
#[must_use]
pub fn next_due(stores: &[&mimid_agent_store::Store]) -> Option<Duration> {
    stores
        .iter()
        .flat_map(|store| [store.snapshot_wait(), store.read_sync_wait()])
        .flatten()
        .min()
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
        self.again_by(what, None).await;
    }

    /// [`Watch::again`], or at `deadline` from now if nothing comes
    /// sooner: for a store that keeps a deadline of its own
    /// ([`next_due`]).
    pub async fn again_by(&mut self, what: &str, deadline: Option<Duration>) {
        let mut wrote = false;
        for local in &mut self.locals {
            // Drain, so the next call does not see these again.
            while local.try_recv().is_ok() {
                wrote = true;
            }
        }
        if wrote {
            return;
        }
        let due = async {
            match deadline {
                Some(deadline) => tokio::time::sleep(deadline).await, // clock is the event: the store's own snapshot or read deadline
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = self.next(what) => {}
            () = due => {}
        }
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
        // a permit, so one from before this wait counts; so does a
        // store's `sync_wanted`.
        let wakes = self.wakes.clone();
        let pushed = async move {
            let mut waiting: Vec<_> = wakes.iter().map(|wake| Box::pin(wake.notified())).collect();
            std::future::poll_fn(|cx| {
                for notified in &mut waiting {
                    if notified.as_mut().poll(cx).is_ready() {
                        return std::task::Poll::Ready(());
                    }
                }
                std::task::Poll::Pending
            })
            .await;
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

/// Waits until `hub`'s outbox in `store` is empty: every fanout it
/// accepted has reached the follower.
///
/// An agent's call returns once the hub accepts its request, and the
/// follower stores the accepted FanoutMessage for the local users then,
/// ahead of the hub's own delivery of it (protocol-07 §5.5; decision
/// mimid-1wgh.7.30). That delivery comes later, from the fanout worker,
/// and stores the message again if it is gone. A test that deletes
/// events by hand calls this first, or the delivery can put back what it
/// deleted (beads mimid-hehk.281, mimid-hehk.316).
///
/// Woken by the fanout worker, which notifies after each pass over the
/// outbox; the waiter is registered before the look, so a pass that ends
/// in between is waiting rather than missed. A row that never leaves
/// hangs the test and says so. mimid-agent-core's tests/common has the
/// same wait.
pub async fn drained(hub: &mimid_server::hub::Hub, store: &mimid_server::store::Store) {
    let passed = Arc::clone(
        hub.fanout()
            .expect("the test server's hub has the fanout worker")
            .passed(),
    );
    eprintln!("waiting for every fanout row to be delivered");
    loop {
        let next_pass = passed.notified();
        if store.outbox_heads().await.unwrap().is_empty() {
            return;
        }
        next_pass.await;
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
    pub async fn until<T>(&mut self, what: &str, step: impl AsyncFnMut() -> Outcome<T>) -> T {
        self.until_due(what, &[], step).await
    }

    /// [`Watch::until`], also stepping again at the soonest deadline
    /// `stores` keep for a sync of their own ([`next_due`]), as their
    /// runner would.
    ///
    /// # Panics
    ///
    /// On [`Outcome::Refuted`], with its reason.
    pub async fn until_due<T>(
        &mut self,
        what: &str,
        stores: &[&mimid_agent_store::Store],
        mut step: impl AsyncFnMut() -> Outcome<T>,
    ) -> T {
        loop {
            match step().await {
                Outcome::Ready(value) => return value,
                Outcome::Refuted(why) => panic!("not {what}: {why}"),
                Outcome::Waiting => self.again_by(what, next_due(stores)).await,
            }
        }
    }
}
