//! The change feed (docs/design/agent-frontends.md §2, "The change
//! feed"): every [`Change`] to the records, from a sync or from a write of
//! any front end, is kept until the next [`crate::Store::save`], which
//! hands it to every registered front end ([`crate::Frontend`]), gives it
//! a sequence number, logs it and wakes the subscribers
//! ([`crate::Store::subscribe`]). A subscriber keeps the last sequence
//! number it applied and reads what came after it with
//! [`crate::Store::changes_since`].
//!
//! # Limitations
//!
//! - The log is in memory and bounded ([`MAX_LOGGED_CHANGES`]). A
//!   subscriber that fell further behind gets [`TooOld`] and reloads
//!   what it shows.
//! - Sequence numbers start again at each start of the store, which
//!   [`TooOld`] does not catch: a number from an earlier run is answered
//!   with this run's changes after it, or with nothing. Each run has its
//!   own boot id ([`crate::Store::boot`]); a subscriber keeps it with its
//!   number and resumes through [`crate::Store::resume`], which answers
//!   [`Stale::Restarted`] for another run's (decision mimid-1wgh.263).
//! - A change is published at the save that follows it, whether or not
//!   that save could write the database: the records in memory hold it
//!   already, and the next save that succeeds writes it.
//! - A save or a sync whose future is dropped part way (an HTTP request
//!   whose client went away) publishes nothing of what it had; the next
//!   save publishes it, and hands it to the front ends again (bead
//!   mimid-hehk.21). Until some save runs, the next sync's at the
//!   latest, a subscriber is not told of it.

use std::collections::VecDeque;

use crate::change::Change;

/// The changes the store's log keeps for [`crate::Store::changes_since`].
/// INVENTED VALUE, NOT FROM SPEC: the JMAP front end's change-log default
/// (mimid-agent-jmap's `CHANGE_LOG_LIMIT`, decision mimid-1wgh.66).
pub const MAX_LOGGED_CHANGES: usize = 4096;

/// [`crate::Store::changes_since`] was asked for changes the log no longer
/// keeps; the subscriber reloads what it shows from the records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the change log no longer reaches back to change {0}")]
pub struct TooOld(pub u64);

/// The octets of a boot id ([`Boot`]). INVENTED VALUE, NOT FROM SPEC
/// (decision mimid-1wgh.263, D3): as many as a random UUID carries and
/// more, so two runs do not collide.
pub const BOOT_LEN: usize = 16;

/// A run of the store: [`BOOT_LEN`] random octets made at each start
/// ([`crate::Store::boot`]).
pub type Boot = [u8; BOOT_LEN];

/// A new boot id from the OS RNG; if that fails, a ULID's octets (48
/// bits of the time in milliseconds and 80 random bits), which still
/// differ from any earlier run's.
pub(crate) fn new_boot() -> Boot {
    let mut boot = [0u8; BOOT_LEN];
    if getrandom::fill(&mut boot).is_err() {
        boot = ulid::Ulid::generate().to_bytes();
    }
    boot
}

/// Why [`crate::Store::resume`] cannot answer from the log: the
/// subscriber reloads what it shows from the records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Stale {
    /// The boot id is not this run's: the store restarted since, and
    /// the subscriber's sequence number is another run's.
    #[error("the store restarted since: its change numbers began again")]
    Restarted,
    /// The log no longer reaches back that far.
    #[error(transparent)]
    TooOld(#[from] TooOld),
}

/// The changes not yet published, and the log of those that were.
#[derive(Debug, Default)]
pub(crate) struct Feed {
    /// Recorded since the last save, in order.
    pending: Vec<Change>,
    /// The last [`MAX_LOGGED_CHANGES`] published, by sequence number.
    log: VecDeque<(u64, Change)>,
    /// The sequence number of the last change published; 0 before any.
    last: u64,
}

impl Feed {
    /// Keeps `changes` for the next save.
    pub(crate) fn record(&mut self, changes: impl IntoIterator<Item = Change>) {
        self.pending.extend(changes);
    }

    /// The changes recorded since the last save, taken.
    pub(crate) fn take(&mut self) -> Vec<Change> {
        std::mem::take(&mut self.pending)
    }

    /// Puts `changes`, taken and not published, back before those
    /// recorded since: a save dropped part way (bead mimid-hehk.21).
    pub(crate) fn untake(&mut self, changes: Vec<Change>) {
        self.pending.splice(0..0, changes);
    }

    /// Logs `changes` under the next sequence numbers and returns the
    /// last one, or `None` if there are none.
    pub(crate) fn publish(&mut self, changes: Vec<Change>) -> Option<u64> {
        if changes.is_empty() {
            return None;
        }
        for change in changes {
            self.last += 1;
            self.log.push_back((self.last, change));
        }
        let excess = self.log.len().saturating_sub(MAX_LOGGED_CHANGES);
        self.log.drain(..excess);
        Some(self.last)
    }

    /// The sequence number of the last change published.
    pub(crate) fn last(&self) -> u64 {
        self.last
    }

    /// Every change published after `seq`, in order.
    pub(crate) fn since(&self, seq: u64) -> Result<Vec<(u64, Change)>, TooOld> {
        if seq >= self.last {
            return Ok(Vec::new());
        }
        let oldest = self.log.front().map_or(self.last + 1, |(n, _)| *n);
        if seq + 1 < oldest {
            return Err(TooOld(seq));
        }
        Ok(self.log.iter().filter(|(n, _)| *n > seq).cloned().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn added(n: usize) -> Change {
        Change::MessageAdded(format!("M{n}"))
    }

    /// Oracle: docs/design/agent-frontends.md §2, "The change feed": each
    /// change gets the next sequence number, a subscriber reads what came
    /// after the last one it applied, and one that fell behind the bounded
    /// log is told so.
    #[test]
    fn changes_are_numbered_logged_and_bounded() {
        let mut feed = Feed::default();
        assert_eq!(feed.publish(Vec::new()), None);
        assert_eq!(feed.since(0), Ok(Vec::new()));

        feed.record([added(1), added(2)]);
        feed.record([added(3)]);
        let taken = feed.take();
        assert_eq!(taken, [added(1), added(2), added(3)]);
        assert!(feed.take().is_empty());
        // A save dropped part way puts them back before what came since.
        feed.record([added(4)]);
        feed.untake(taken);
        assert_eq!(feed.take(), [added(1), added(2), added(3), added(4)]);
        let taken = vec![added(1), added(2), added(3)];
        assert_eq!(feed.publish(taken), Some(3));
        assert_eq!(feed.last(), 3);
        assert_eq!(feed.since(1), Ok(vec![(2, added(2)), (3, added(3))]));
        assert_eq!(feed.since(3), Ok(Vec::new()));

        let many: Vec<Change> = (4..=MAX_LOGGED_CHANGES + 4).map(added).collect();
        let last = feed.publish(many).unwrap();
        assert_eq!(last, MAX_LOGGED_CHANGES as u64 + 4);
        // Changes 1 to 4 are gone: from 3 on, 4 is missing.
        assert_eq!(feed.since(3), Err(TooOld(3)));
        let since = feed.since(4).unwrap();
        assert_eq!(since.len(), MAX_LOGGED_CHANGES);
        assert_eq!(since[0], (5, added(5)));
    }
}
