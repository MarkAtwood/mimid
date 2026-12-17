//! Message retention (decision mimid-1wgh.82; docs/design/binary-live-stream.md
//! §4.2 `messageRetention`, §6.6).
//!
//! mimid-server keeps the events of its logs, the follower log a
//! subscription delivers from and the hub log of the rooms it hosts, for
//! [`DEFAULT_MESSAGE_RETENTION_SECS`] (7 days) after the hub accepted
//! them, unless the operator sets another interval or `"unlimited"`
//! (`message_retention_secs` in the configuration file). The live
//! stream's `ProviderHello` states the interval as
//! `messageRetention`, and leave it out when it is unlimited.
//!
//! The [`MessageSweeper`] deletes expired events every
//! [`MESSAGE_SWEEP_INTERVAL`], [`MESSAGE_SWEEP_BATCH`] rows of each log per
//! transaction, letting other tasks run between batches, so a large
//! backlog never holds the database for long. Deleting is by the hub's
//! acceptance time (the FanoutMessage `timestamp`, the hub log's
//! `accepted_at`), as the note counts retention from storing. What
//! depends on a deleted row is described in [`crate::store`]'s retention
//! module; rows deleted by an operator are handled the same way (decision
//! mimid-1wgh.83).
//!
//! Each sweep also deletes the fanout outbox's rows enqueued the same
//! retention or longer ago, so a peer that never comes back does not
//! keep its queue for good (bead mimid-hehk.303; decision
//! mimid-1wgh.6.19 as amended 2026-12-12): a row retried that long
//! carries events the room's log no longer has, which catch-up could
//! not restore either. With unlimited retention rows are retried until
//! delivered or refused, as before.
//!
//! Each sweep also deletes the KeyPackage claims made longer ago than
//! both the retention and the longest KeyPackage lifetime
//! ([`MAX_KEY_PACKAGE_LIFETIME_SECONDS`], RFC 9420 §7.2; an upload's
//! lifetime must hold the time of upload, so by then the KeyPackage has
//! expired) whose KeyPackage no stored Welcome names, so a peer claiming
//! a reusable last-resort KeyPackage again and again does not grow the
//! table for good (bead mimid-hehk.304; decision mimid-1wgh.12.38 as
//! amended 2026-12-12). With unlimited retention no claim is older than
//! both, and every claim is kept until its user's account is deleted.
//!
//! With [`MessageSweeper::with_hub`], each sweep also closes the hub's
//! rooms that have had no event for the same retention and that are
//! abandoned or left to their creator alone
//! ([`crate::hub::Hub::close_idle_rooms`]; bead mimid-hehk.302). Unlike an
//! operator's close, this deletes the room's rows and keeps only a
//! tombstone for its ID (bead mimid-hehk.335). With
//! unlimited retention there is no sweep and no room is closed this way.
//!
//! # Limitations
//!
//! - A request the hub accepted more than the retention ago is no longer
//!   recognised by its hash in the hub log; repeated after that, it is
//!   processed as new (the follower's `accepted_request` record, kept 30
//!   days, still answers a user's own repeat).
//! - Deleting a FanoutMessage also ends its deduplication: the same
//!   FanoutMessage delivered again after it expired is stored again.
//! - An outbox row dropped this way is not reported to its destination;
//!   a peer that returns finds the gap and asks catch-up, which answers
//!   with what the room's kept fanout still holds.
//! - With unlimited retention claims are kept until their user's account
//!   is deleted, so last-resort reuse grows the claim table at the
//!   requesters' rate, as the logs grow at their senders'.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Deserializer};

use mimi_mls::wire::MAX_KEY_PACKAGE_LIFETIME_SECONDS;

use crate::hub::{Clock, Hub};
use crate::store::{ExpiredEvents, Store, StoreError};

/// The default retention, 7 days in seconds (Mark, 2026-11-21; decision
/// mimid-1wgh.82). INVENTED, NOT FROM SPEC: the note leaves it to the
/// provider.
pub const DEFAULT_MESSAGE_RETENTION_SECS: u64 = 7 * 24 * 60 * 60;

/// The shortest retention the configuration file accepts, one hour.
/// INVENTED, NOT FROM SPEC.
pub const MIN_MESSAGE_RETENTION_SECS: u64 = 3600;

/// How often [`MessageSweeper::spawn`] deletes expired events. INVENTED,
/// NOT FROM SPEC.
pub const MESSAGE_SWEEP_INTERVAL: Duration = Duration::from_secs(600);

/// Rows of each log one sweep transaction deletes at most. INVENTED, NOT
/// FROM SPEC.
pub const MESSAGE_SWEEP_BATCH: u64 = 500;

/// How long events are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageRetention {
    /// Kept forever; `messageRetention` is left out.
    Unlimited,
    /// Kept this many seconds after the hub accepted them.
    Seconds(u64),
}

impl Default for MessageRetention {
    fn default() -> Self {
        Self::Seconds(DEFAULT_MESSAGE_RETENTION_SECS)
    }
}

impl MessageRetention {
    /// The seconds to advertise as `messageRetention`, or `None` for no
    /// limit.
    #[must_use]
    pub fn seconds(self) -> Option<u64> {
        match self {
            Self::Unlimited => None,
            Self::Seconds(seconds) => Some(seconds),
        }
    }
}

/// `message_retention_secs`: a number of seconds, or the string
/// `"unlimited"`.
impl<'de> Deserialize<'de> for MessageRetention {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Setting {
            Seconds(u64),
            Text(String),
        }
        match Setting::deserialize(deserializer)? {
            Setting::Seconds(seconds) => Ok(Self::Seconds(seconds)),
            Setting::Text(text) if text == "unlimited" => Ok(Self::Unlimited),
            Setting::Text(text) => Err(serde::de::Error::custom(format!(
                "message_retention_secs is a number of seconds or \"unlimited\", not {text:?}"
            ))),
        }
    }
}

/// Deletes events a retention after the hub accepted them (module
/// documentation).
pub struct MessageSweeper {
    store: Store,
    clock: Arc<dyn Clock>,
    retention: Duration,
    /// The hub whose idle rooms each sweep closes, if any.
    hub: Option<Arc<Hub>>,
}

impl std::fmt::Debug for MessageSweeper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageSweeper")
            .field("retention", &self.retention)
            .finish_non_exhaustive()
    }
}

impl MessageSweeper {
    /// A sweeper of `store`'s logs, which deletes each event `retention`
    /// after its hub acceptance, by `clock`.
    #[must_use]
    pub fn new(store: Store, clock: Arc<dyn Clock>, retention: Duration) -> Self {
        Self {
            store,
            clock,
            retention,
            hub: None,
        }
    }

    /// The same sweeper, which after each sweep also closes `hub`'s rooms
    /// that have been idle for the retention and are abandoned or left to
    /// their creator ([`Hub::close_idle_rooms`]; bead mimid-hehk.302).
    #[must_use]
    pub fn with_hub(mut self, hub: Arc<Hub>) -> Self {
        self.hub = Some(hub);
        self
    }

    /// Deletes every event accepted `retention` or longer ago, every
    /// outbox row enqueued that long ago, and every KeyPackage claim made
    /// that long and [`MAX_KEY_PACKAGE_LIFETIME_SECONDS`] ago that no
    /// stored Welcome names, batch by batch, and logs how many: one event
    /// per sweep, never one per row.
    ///
    /// # Errors
    ///
    /// Returns the store's error, already logged; what earlier batches
    /// deleted stays deleted, and the next sweep goes on.
    pub async fn sweep(&self) -> Result<ExpiredEvents, StoreError> {
        let retention_ms = u64::try_from(self.retention.as_millis()).unwrap_or(u64::MAX);
        let now_ms = self.clock.now_ms();
        // Accepted at or before now - window: expired. A window longer
        // than the clock's reading expires nothing.
        let cutoff = |window_ms: u64| {
            now_ms
                .checked_sub(window_ms)
                .map_or(0, |oldest_kept| oldest_kept.saturating_add(1))
        };
        let cutoff_ms = cutoff(retention_ms);
        // A claim must be older than both (bead mimid-hehk.304).
        let claim_cutoff_ms =
            cutoff(retention_ms.max(MAX_KEY_PACKAGE_LIFETIME_SECONDS.saturating_mul(1000)));
        let mut total = ExpiredEvents::default();
        loop {
            let deleted = match self.delete_batch(cutoff_ms, claim_cutoff_ms).await {
                Ok(deleted) => deleted,
                Err(error) => {
                    tracing::warn!(
                        name: "message_sweep_failed",
                        error = &error as &dyn std::error::Error,
                        follower = total.follower,
                        hub = total.hub,
                        outbox = total.outbox,
                        claims = total.claims,
                        "expired messages not all deleted; the next sweep goes on"
                    );
                    return Err(error);
                }
            };
            total.follower += deleted.follower;
            total.hub += deleted.hub;
            total.outbox += deleted.outbox;
            total.claims += deleted.claims;
            if deleted.follower < MESSAGE_SWEEP_BATCH
                && deleted.hub < MESSAGE_SWEEP_BATCH
                && deleted.outbox < MESSAGE_SWEEP_BATCH
                && deleted.claims < MESSAGE_SWEEP_BATCH
            {
                break;
            }
            // Requests run between batches.
            tokio::task::yield_now().await;
        }
        if let Some(hub) = &self.hub {
            // Failures are logged there, and the next sweep goes on.
            match hub.close_idle_rooms(self.retention).await {
                Ok(0) => {}
                Ok(closed) => tracing::info!(
                    name: "idle_rooms_closed",
                    closed,
                    "idle rooms closed"
                ),
                Err(error) => tracing::warn!(
                    name: "room_close_idle_failed",
                    error = &error as &dyn std::error::Error,
                    "idle rooms not read; the next sweep goes on"
                ),
            }
        }
        if total.follower > 0 || total.hub > 0 || total.outbox > 0 || total.claims > 0 {
            tracing::info!(
                name: "message_sweep",
                follower = total.follower,
                hub = total.hub,
                outbox = total.outbox,
                claims = total.claims,
                "expired messages deleted"
            );
        } else {
            tracing::debug!(name: "message_sweep", "no expired messages");
        }
        Ok(total)
    }

    /// One batch of each table: events and outbox rows before
    /// `cutoff_ms`, claims before `claim_cutoff_ms`.
    async fn delete_batch(
        &self,
        cutoff_ms: u64,
        claim_cutoff_ms: u64,
    ) -> Result<ExpiredEvents, StoreError> {
        let mut deleted = self
            .store
            .delete_expired_events(cutoff_ms, MESSAGE_SWEEP_BATCH)
            .await?;
        deleted.claims = self
            .store
            .delete_expired_claims(claim_cutoff_ms, MESSAGE_SWEEP_BATCH)
            .await?;
        Ok(deleted)
    }

    /// Sweeps now and then every [`MESSAGE_SWEEP_INTERVAL`], until the
    /// task is aborted.
    ///
    /// # Panics
    ///
    /// Panics if called outside a Tokio runtime.
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(MESSAGE_SWEEP_INTERVAL);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                // A failure is logged in sweep and retried next tick.
                let _ = self.sweep().await;
            }
        })
    }
}
