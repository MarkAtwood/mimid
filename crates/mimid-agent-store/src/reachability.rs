//! Telling the user whether the provider can be reached (bead
//! mimid-7n7n.20; decision mimid-1wgh.202; INVENTED, NOT FROM SPEC). The
//! sync loop ([`crate::runner`]) hands each sync's outcome to a
//! [`Reachability`], which says when the user is to be told, and
//! [`Store::tell_reachability`] stores the notice that tells them: one
//! account-level agent notice ([`crate::notice`] "Where a notice goes";
//! bead mimid-7n7n.28), in the system Chat, which IRC shows as a NOTICE
//! from the `*mimid` service nick and JMAP as a Message of the account's
//! system Chat (`systemChatId`). Not in the user's self room:
//! reachability is a fact about this device, and must not reach the
//! user's other devices (decision mimid-1wgh.202).
//!
//! - A sync that fails because the live stream could not be opened or
//!   was lost ([`AgentError::Stream`], [`AgentError::StreamOff`]) means
//!   the provider cannot be reached; a sync that succeeds means it can.
//!   Any other failure (a refusal, a malformed answer, a save) says
//!   nothing either way: the provider answered, or was not asked.
//! - The user is told when that differs from what they were last told,
//!   and only then: however many syncs fail in a row, one notice. At
//!   start the provider counts as reachable, as the user last knew it:
//!   an agent that opened from its saved hello with the provider out of
//!   reach (bead mimid-7n7n.18) tells them at its first sync, which
//!   fails.
//! - An unreachable notice comes no sooner than
//!   [`REACHABILITY_NOTICE_INTERVAL`] after the last one, so a provider
//!   that comes and goes says so once per interval; one that stays away
//!   past it is reported at the first sync after it. That it is back is
//!   told at once: it follows an unreachable notice, so the pair is
//!   already limited.
//!
//! # Limitations
//!
//! - What is observed is the sync's outcome, not the connection: a
//!   connection lost and opened again between two syncs is not seen, and
//!   one lost is seen at the next sync, which the stream's reconnection
//!   delay wakes.
//! - The state is in memory: a restart starts again from reachable.
//! - A notice is keyed by its millisecond and its ordinal in the store's
//!   run (decision mimid-1wgh.223): a wall clock set back onto the
//!   millisecond of an earlier run's notice of the same ordinal and
//!   state stores none.
//! - The texts are English only.

use std::time::{Duration, Instant};

use mimid_agent_core::AgentError;
use sha2::{Digest, Sha256};

use crate::convert::MessageRef;
use crate::record::NoticeKind;
use crate::store::Store;
use crate::sync::{SyncError, SyncReport, now_ms};

/// The least time between two notices that the provider cannot be
/// reached, so a provider that comes and goes does not fill the user's
/// rooms. INVENTED VALUE, NOT FROM SPEC.
pub const REACHABILITY_NOTICE_INTERVAL: Duration = Duration::from_secs(60);

/// What the user was last told of the provider, and when they were last
/// told it was unreachable.
#[derive(Debug)]
pub struct Reachability {
    told_reachable: bool,
    last_unreachable: Option<Instant>,
}

impl Default for Reachability {
    fn default() -> Self {
        Self::new()
    }
}

impl Reachability {
    /// The provider reachable, as the user last knew it (module
    /// documentation).
    #[must_use]
    pub fn new() -> Self {
        Self {
            told_reachable: true,
            last_unreachable: None,
        }
    }

    /// Takes the outcome of a sync that ended at `now`, and returns what
    /// the user is to be told now: `Some(false)` that the provider cannot
    /// be reached, `Some(true)` that it is back, `None` nothing (module
    /// documentation).
    pub fn observe(
        &mut self,
        outcome: Result<&SyncReport, &SyncError>,
        now: Instant,
    ) -> Option<bool> {
        let reachable = match outcome {
            Ok(_) => true,
            Err(SyncError::Agent(AgentError::Stream { .. } | AgentError::StreamOff { .. })) => {
                false
            }
            Err(_) => return None,
        };
        if reachable == self.told_reachable {
            return None;
        }
        if !reachable {
            if self
                .last_unreachable
                .is_some_and(|at| now.saturating_duration_since(at) < REACHABILITY_NOTICE_INTERVAL)
            {
                return None;
            }
            self.last_unreachable = Some(now);
        }
        self.told_reachable = reachable;
        Some(reachable)
    }
}

/// The reference octets of the reachability notice made at `at`
/// (milliseconds) as the `ordinal`th of its store's run (from 0): the
/// first 10 octets of SHA-256 over a label, `reachable` or
/// `unreachable`, the time and the ordinal, each ended by a NUL. The
/// ordinal tells apart transitions in one millisecond, the time those of
/// different runs. INVENTED, NOT FROM SPEC; decision mimid-1wgh.223.
#[must_use]
pub fn reachability_notice_ref(reachable: bool, at: u64, ordinal: u64) -> MessageRef {
    let mut hash = Sha256::new();
    for part in [
        "mimid provider-reachability notice",
        if reachable {
            "reachable"
        } else {
            "unreachable"
        },
        &at.to_string(),
        &ordinal.to_string(),
    ] {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    let digest = hash.finalize();
    let mut out = [0u8; 10];
    out.copy_from_slice(&digest[..10]);
    out
}

/// The text of a reachability notice. No address, no cause: the user can
/// act on neither.
#[must_use]
pub fn reachability_notice(reachable: bool) -> &'static str {
    if reachable {
        "Notice from your mimid agent: your provider is reachable again."
    } else {
        "Notice from your mimid agent: your provider can't be reached; messages you send \
         will be queued."
    }
}

impl Store {
    /// Stores the notice that the provider is reachable (`reachable`) or
    /// cannot be reached, as the agent's, in the system Chat
    /// ([`crate::record::SystemChat`]), publishes it and
    /// saves (module documentation). A failed save is logged; the record
    /// stays, and the next save writes it.
    pub async fn tell_reachability(&self, reachable: bool) {
        self.tell_reachability_at(reachable, now_ms()).await;
    }

    /// [`Store::tell_reachability`] for a transition observed at `at`
    /// (milliseconds), which keys the notice with its ordinal
    /// ([`reachability_notice_ref`]): each call is one more notice, even
    /// in the same millisecond (bead mimid-7n7n.32).
    pub async fn tell_reachability_at(&self, reachable: bool, at: u64) {
        let ordinal = self
            .reachability_notices
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let kind = if reachable {
            NoticeKind::ProviderReachable
        } else {
            NoticeKind::ProviderUnreachable
        };
        let mut changes = Vec::new();
        let told = self.store_account_notice(
            None,
            "",
            reachability_notice_ref(reachable, at, ordinal),
            kind,
            &mut changes,
            |_| reachability_notice(reachable).to_owned(),
        );
        tracing::info!(
            name: "agent_provider_reachability",
            reachable,
            told,
            "the user is told whether the provider can be reached"
        );
        if changes.is_empty() {
            return;
        }
        self.record(changes);
        if let Err(error) = self.save().await {
            tracing::warn!(
                name: "agent_reachability_save_failed",
                error = &error as &dyn std::error::Error,
                "the reachability notice was not saved; the next save writes it"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unreachable() -> SyncError {
        SyncError::Agent(AgentError::Stream {
            what: "Subscribe".to_owned(),
            detail: "connection refused".to_owned(),
        })
    }

    #[test]
    fn a_run_of_failures_is_told_once_and_the_return_once() {
        let mut r = Reachability::new();
        let t = Instant::now();
        let ok = SyncReport::default();
        assert_eq!(r.observe(Ok(&ok), t), None);
        assert_eq!(r.observe(Err(&unreachable()), t), Some(false));
        assert_eq!(r.observe(Err(&unreachable()), t), None);
        assert_eq!(r.observe(Err(&unreachable()), t), None);
        assert_eq!(r.observe(Ok(&ok), t), Some(true));
        assert_eq!(r.observe(Ok(&ok), t), None);
    }

    #[test]
    fn another_failure_says_nothing() {
        let mut r = Reachability::new();
        let other = SyncError::Agent(AgentError::Invalid("no".to_owned()));
        assert_eq!(r.observe(Err(&other), Instant::now()), None);
    }

    #[test]
    fn a_flapping_provider_is_reported_once_per_interval() {
        let mut r = Reachability::new();
        let t = Instant::now();
        let ok = SyncReport::default();
        assert_eq!(r.observe(Err(&unreachable()), t), Some(false));
        assert_eq!(r.observe(Ok(&ok), t), Some(true));
        let soon = t + REACHABILITY_NOTICE_INTERVAL - Duration::from_millis(1);
        assert_eq!(r.observe(Err(&unreachable()), soon), None);
        assert_eq!(r.observe(Ok(&ok), soon), None);
        assert_eq!(r.observe(Err(&unreachable()), soon), None);
        // Still away once the interval has passed: told then.
        let later = t + REACHABILITY_NOTICE_INTERVAL;
        assert_eq!(r.observe(Err(&unreachable()), later), Some(false));
    }

    // Oracle: Python, hashlib.sha256(b"mimid provider-reachability
    // notice\0unreachable\01700000100123\00\0").digest()[:10].hex(), and
    // the same with ordinal 1.
    #[test]
    fn notices_are_keyed_by_state_time_and_ordinal() {
        let key = reachability_notice_ref(false, 1_700_000_100_123, 0);
        assert_eq!(hex(&key), ORACLE);
        assert_eq!(
            hex(&reachability_notice_ref(false, 1_700_000_100_123, 1)),
            ORACLE_NEXT
        );
        assert_ne!(reachability_notice_ref(true, 1_700_000_100_123, 0), key);
    }

    const ORACLE: &str = "8421f8275aec021b1f27";
    const ORACLE_NEXT: &str = "3169cdb97c0968e13636";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
