//! What is waiting or stuck on this device: the outbox, room by room,
//! and the groups it holds out of sync or behind a gap (bead
//! mimid-1wgh.138.6), and its stock of KeyPackages (bead
//! mimid-1wgh.138.11). INVENTED, NOT FROM SPEC: a diagnostic, for the
//! `status` service command and IRC's `STATS a`.
//!
//! Two ways to read it. [`crate::Agent::backlog`] reads under the
//! caller's hold of the agent, from its own connection and its state in
//! memory. A [`BacklogReader`], which [`crate::Agent::backlog_reader`]
//! hands out once, reads without the agent: a connection of its own,
//! opened for the read and allowed only to query, sees the outbox and the
//! `agent_state` row as the agent last committed them, and what the
//! agent keeps in memory alone (the not-before of a room the provider
//! answered `rateLimited`, decision mimid-1wgh.349, bead mimid-xqh1; how
//! often an entry was sent again) comes from a copy the agent publishes
//! under a lock it holds only to update it. A sync holds the agent for as
//! long as a sync takes, and a diagnostic that waits behind the thing it
//! is diagnosing is worth less than one that says what it can see.
//!
//! # Limitations
//!
//! - An entry's age is not known: the outbox keeps no time, and adding
//!   one is a change of the agent's schema. What is given instead is how
//!   often this run of the agent has sent it again
//!   ([`OutboxRoom::sent_again`]), which a restart sets back to 0.
//! - A [`BacklogReader`] sees an out-of-sync mark once the transaction
//!   that saved it has committed, so a read during the sync that sets
//!   one may miss it.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};

use crate::AgentError;
use crate::outbox::{self, Kind};
use crate::state::State;

/// How long a [`BacklogReader`] waits for SQLite's own lock. INVENTED
/// VALUE, NOT FROM SPEC: reads in WAL mode do not wait for a writer, so
/// this is for a checkpoint or a recovery, and a diagnostic would rather
/// fail than wait the agent's ten seconds.
const READ_TIMEOUT: Duration = Duration::from_secs(1);

/// What is waiting or stuck ([`crate::Agent::backlog`],
/// [`BacklogReader::read`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Backlog {
    /// The rooms with entries in the outbox, by room URI.
    pub outbox: Vec<OutboxRoom>,
    /// The groups this device marked out of sync (decision
    /// mimid-1wgh.4.61): a Commit or message failed, and the group waits
    /// as it is rather than being deleted (AGENTS.md).
    pub out_of_sync: Vec<OutOfSync>,
    /// The rooms behind a gap: a message of a later epoch than the
    /// group's arrived, so Commits were missed, and the room waits for a
    /// rejoin (decision mimid-1wgh.83).
    pub gaps: Vec<String>,
    /// How many of the KeyPackages this device published the provider
    /// still holds, as last counted ([`crate::Agent::key_packages_outstanding`];
    /// bead mimid-1wgh.138.11). Not part of [`Backlog::is_empty`]: a
    /// stock is not something waiting.
    pub key_packages: u32,
}

impl Backlog {
    /// Whether nothing waits and nothing is stuck.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.outbox.is_empty() && self.out_of_sync.is_empty() && self.gaps.is_empty()
    }
}

/// One room's outbox entries.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OutboxRoom {
    /// The room URI.
    pub room: String,
    /// Application messages waiting.
    pub messages: usize,
    /// Commits of this device waiting.
    pub commits: usize,
    /// Sets of proposals (a leave, a credential Update) waiting.
    pub proposals: usize,
    /// External Commits (joins) waiting.
    pub external_commits: usize,
    /// Rooms being created by Room/create waiting (bead
    /// mimid-hehk.269).
    pub creates: usize,
    /// How often this run of the agent has sent the room's oldest entry
    /// again, the first attempt not counted.
    pub sent_again: u32,
    /// How long until the room's entries may be sent again, where the
    /// provider answered `rateLimited` with a `retryAfter` the stream did
    /// not wait out (docs/design/binary-live-stream.md §5.6; bead
    /// mimid-xqh1). `None` where nothing holds them back so.
    pub not_before: Option<Duration>,
}

impl OutboxRoom {
    /// Every entry of the room.
    #[must_use]
    pub fn total(&self) -> usize {
        self.messages + self.commits + self.proposals + self.external_commits + self.creates
    }
}

/// A group marked out of sync.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OutOfSync {
    /// The room URI.
    pub room: String,
    /// The epoch the group is at.
    pub epoch: u64,
    /// Why it was marked.
    pub reason: String,
}

/// What the agent keeps in memory only and publishes for a
/// [`BacklogReader`].
#[derive(Debug, Default)]
pub(crate) struct Published {
    /// Per room, when its entries may be sent again, on the runtime's
    /// clock (not the agent's test clock, which may run ahead).
    pub not_before: BTreeMap<String, tokio::time::Instant>,
    /// Per outbox entry, how often this run sent it again.
    pub sent_again: BTreeMap<i64, u32>,
}

/// Locks `published`, a poisoned lock taken as it is: what it holds is
/// counts and times, which a panic cannot leave half written.
pub(crate) fn lock(published: &Mutex<Published>) -> std::sync::MutexGuard<'_, Published> {
    published.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Reads [`Backlog`] without the agent ([`crate::Agent::backlog_reader`]).
#[derive(Debug, Clone)]
pub struct BacklogReader {
    pub(crate) path: PathBuf,
    pub(crate) user: String,
    /// The user's row in `users`.
    pub(crate) tenant: crate::Tenant,
    pub(crate) published: Arc<Mutex<Published>>,
}

impl BacklogReader {
    /// What is waiting or stuck, as the agent last committed it.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the database cannot be opened or read,
    /// and [`AgentError::State`] if its `agent_state` row is not this
    /// user's.
    pub fn read(&self) -> Result<Backlog, AgentError> {
        let database = |what: &str, source: rusqlite::Error| AgentError::Database {
            path: self.path.clone(),
            what: what.to_owned(),
            source: source.into(),
        };
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let connection = Connection::open_with_flags(&self.path, flags)
            .map_err(|e| database("opening for the backlog", e))?;
        connection
            .busy_timeout(READ_TIMEOUT)
            .map_err(|e| database("configuring", e))?;
        let state =
            crate::state::read(self.tenant.on(&connection), &self.user).map_err(|detail| {
                AgentError::State {
                    path: self.path.clone(),
                    detail,
                    source: None,
                }
            })?;
        let entries = outbox::summary(self.tenant.on(&connection))
            .map_err(|e| database("reading the outbox", e))?;
        Ok(build(&entries, &state, &lock(&self.published)))
    }
}

/// The backlog of the outbox `entries` (oldest first) and `state`, with
/// what `published` holds.
pub(crate) fn build(
    entries: &[(i64, String, Kind)],
    state: &State,
    published: &Published,
) -> Backlog {
    let now = tokio::time::Instant::now();
    let mut rooms: BTreeMap<&str, OutboxRoom> = BTreeMap::new();
    for (id, room, kind) in entries {
        let entry = rooms.entry(room.as_str()).or_insert_with(|| OutboxRoom {
            room: room.clone(),
            messages: 0,
            commits: 0,
            proposals: 0,
            external_commits: 0,
            creates: 0,
            // The first is the oldest.
            sent_again: published.sent_again.get(id).copied().unwrap_or(0),
            not_before: published
                .not_before
                .get(room)
                .map(|at| at.saturating_duration_since(now))
                .filter(|left| !left.is_zero()),
        });
        match kind {
            Kind::Message => entry.messages += 1,
            Kind::Commit => entry.commits += 1,
            Kind::Proposals => entry.proposals += 1,
            Kind::ExternalCommit => entry.external_commits += 1,
            Kind::CreateRoom => entry.creates += 1,
        }
    }
    Backlog {
        outbox: rooms.into_values().collect(),
        out_of_sync: state
            .rooms
            .iter()
            .filter_map(|(room, held)| {
                held.out_of_sync.as_ref().map(|(epoch, reason)| OutOfSync {
                    room: room.clone(),
                    epoch: *epoch,
                    reason: reason.clone(),
                })
            })
            .collect(),
        gaps: state.gaps.keys().cloned().collect(),
        key_packages: u32::try_from(state.key_packages.len()).unwrap_or(u32::MAX),
    }
}
