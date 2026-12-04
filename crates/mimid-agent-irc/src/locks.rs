//! The front end's locks and the one order they are taken in (bead
//! mimid-1wgh.201).
//!
//! Lock order, continuing the store's ([`mimid_agent_store::Store`]:
//! the sync lock, then the agent, then the state, the feed last and
//! alone):
//!
//! 1. the store's sync lock and agent lock, which this crate takes only
//!    alone, through [`StoreApi::ping`] (`PING` waits for the agent and
//!    lets go);
//! 2. the store's state lock ([`StoreApi::state`]; outside the agent's
//!    process the client's mirror, under one lock of the same kind);
//! 3. the names ([`Names`], [`crate::conn::Shared::names`]), taken after
//!    the state when both are held, never before: a save hands every
//!    front end its changes ([`mimid_agent_store::Frontend::before_save`],
//!    or out of process the client's `ChangeHook`) and the IRC front
//!    end's part of it ([`crate::listen`]) needs the state to name a
//!    room, so that path fixes the order for every other;
//! 4. the leaf locks of [`crate::conn::Shared`] (the part reasons, the
//!    session registry, the command counts): each taken and let go in
//!    one method, which takes nothing else while it holds it.
//!
//! The state and the names are `std::sync::Mutex`es: neither is held
//! across an await. A task holding the names that needs the state lets
//! go of the names first, or takes the state before them.
//!
//! What holds both goes through [`Locks`], so the test below can run
//! those paths against locks that force the interleaving in which an
//! order disagreeing with this one deadlocks.
//!
//! # Limitations
//!
//! - The order is checked for the paths that go through [`Locks`]; a
//!   path that takes the two locks through [`StoreApi::state`] and
//!   [`crate::conn::Shared::names`] directly relies on review.

use std::sync::MutexGuard;

use mimid_agent_store::State;
use mimid_agent_store::api::StoreApi;

use crate::names::Names;

/// The state and the names, to be taken in that order (the module's
/// lock order).
pub(crate) trait Locks {
    /// The store's records, locked ([`StoreApi::state`]).
    fn state(&self) -> MutexGuard<'_, State>;
    /// The names, locked; after [`Locks::state`] when both are held.
    fn names(&self) -> MutexGuard<'_, Names>;
}

/// A store and the front end's names.
pub(crate) struct StoreLocks<'a> {
    pub(crate) store: &'a dyn StoreApi,
    pub(crate) names: &'a std::sync::Mutex<Names>,
}

impl Locks for StoreLocks<'_> {
    fn state(&self) -> MutexGuard<'_, State> {
        self.store.state()
    }

    fn names(&self) -> MutexGuard<'_, Names> {
        self.names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Locks for crate::conn::Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.store.state()
    }

    fn names(&self) -> MutexGuard<'_, Names> {
        crate::conn::Shared::names(self)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
    use std::thread::{self, ThreadId};
    use std::time::Duration;

    use mimid_agent_store::Change;
    use mimid_agent_store::record::Room;
    use serde_json::json;

    use super::*;

    const ME: &str = "mimi://a.example/u/alice";

    /// Long enough for a loaded machine; the rounds that pass take
    /// microseconds, so it is waited out only by a deadlock.
    const DEADLOCKED_AFTER: Duration = Duration::from_secs(20);

    /// Which lock.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Which {
        State,
        Names,
    }

    /// Who wants and who holds which first lock.
    #[derive(Default)]
    struct Gate {
        /// Each thread's first lock, announced before it is asked for.
        wants: HashMap<ThreadId, Which>,
        /// The threads holding their first lock.
        holds: HashSet<ThreadId>,
    }

    /// The two locks, for two threads, each of which, once it holds its
    /// first lock, waits until the other has asked for its own first
    /// lock and, if that is the other lock, holds it. Two paths that take
    /// the locks in opposite orders then each hold one and ask for the
    /// other, every time; two that agree go one after the other.
    struct Forced {
        state: Mutex<State>,
        names: Mutex<Names>,
        gate: Mutex<Gate>,
        changed: Condvar,
    }

    impl Forced {
        fn new() -> Self {
            let mut state = State::default();
            let room: Room = serde_json::from_value(json!({
                "key": "r1", "uri": "mimi://a.example/r/lobby", "name": "lobby",
                "status": "active",
            }))
            .unwrap();
            state.rooms.insert("r1".to_owned(), room);
            Self {
                state: Mutex::new(state),
                names: Mutex::new(Names::new(ME)),
                gate: Mutex::new(Gate::default()),
                changed: Condvar::new(),
            }
        }

        fn take<'a, T>(&'a self, which: Which, lock: &'a Mutex<T>) -> MutexGuard<'a, T> {
            let me = thread::current().id();
            let first = {
                let mut gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
                let first = !gate.wants.contains_key(&me);
                if first {
                    gate.wants.insert(me, which);
                    self.changed.notify_all();
                }
                first
            };
            let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            if first {
                let mut gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
                gate.holds.insert(me);
                self.changed.notify_all();
                drop(
                    self.changed
                        .wait_while(gate, |gate| {
                            match gate.wants.iter().find(|(id, _)| **id != me) {
                                None => true,
                                Some((id, wants)) => *wants != which && !gate.holds.contains(id),
                            }
                        })
                        .unwrap_or_else(PoisonError::into_inner),
                );
            }
            guard
        }
    }

    impl Locks for Forced {
        fn state(&self) -> MutexGuard<'_, State> {
            self.take(Which::State, &self.state)
        }

        fn names(&self) -> MutexGuard<'_, Names> {
            self.take(Which::Names, &self.names)
        }
    }

    /// Bead mimid-1wgh.201: `/msg *mimid rooms` and the front end's part
    /// of a save, run together, both finish. Before the fix `rooms` took
    /// the names and then the state, and the save the state and then the
    /// names; [`Forced`] makes each hold its first lock while the other
    /// takes its own, so that order deadlocked in every round.
    #[test]
    fn rooms_and_a_save_do_not_deadlock() {
        for round in 0..50 {
            let locks = Arc::new(Forced::new());
            let (done, finished) = mpsc::channel();
            let rooms = {
                let locks = Arc::clone(&locks);
                let done = done.clone();
                thread::spawn(move || {
                    let rooms = crate::service::rooms_listed(&*locks);
                    done.send(()).unwrap();
                    rooms
                })
            };
            {
                let locks = Arc::clone(&locks);
                thread::spawn(move || {
                    crate::listen::note_changes(&*locks, &[Change::RoomChanged("r1".to_owned())]);
                    done.send(()).unwrap();
                });
            }
            for _ in 0..2 {
                assert!(
                    finished.recv_timeout(DEADLOCKED_AFTER).is_ok(),
                    "round {round}: rooms and the save deadlocked"
                );
            }
            let rooms = rooms.join().unwrap();
            assert_eq!(rooms.len(), 1);
            assert_eq!(rooms[0].0, "mimi://a.example/r/lobby");
        }
    }
}
