//! The `outbox` table: fanout request bodies not yet delivered, FIFO per
//! (room, destination domain) and retried until delivered, refused, or
//! a message retention old (decision mimid-1wgh.6.19 as amended
//! 2026-12-12; the message sweep drops them, [`crate::retention`]), up
//! to a cap per destination (decision mimid-1wgh.360).
//!
//! # The cap
//!
//! Each destination other than the hub's own may hold at most its share
//! of the free space of the filesystem the database is on: that free
//! space divided by the number of destinations other than the hub's own
//! with rows queued, worked out at each enqueue to a destination with
//! rows queued and at each look at the depths (bead mimid-hehk.303).
//! The share is a cap on body octets, and, divided by
//! [`OUTBOX_ROW_OVERHEAD`], on rows. Free space shrinks as the queues
//! grow, so the queues together settle at no more than about half of
//! what was free, the rest left to the logs and to everything else on
//! the filesystem. An operator may set lower fixed ceilings
//! ([`OutboxLimits`], `[fanout_outbox]`); the cap is whichever is lower.
//! INVENTED, NOT FROM SPEC.
//!
//! A fanout that would take a destination past either cap is *shed*
//! for it: accepted, kept in `room_fanout` like every fanout, so the
//! destination can fetch it by catch-up (docs/design/mimi-catchup.md
//! §5), but not queued for delivery. The room's other destinations are
//! not affected, and a destination that drains below its cap is queued
//! for again from the next fanout. INVENTED, NOT FROM SPEC.
//!
//! The counts are the `outbox_depth` table, which triggers on `outbox`
//! keep (`migrations/0030_outbox_cap.sql`), and the check reads them in
//! the transaction that inserts the rows. All writes go through the
//! store's one write connection (decision mimid-1wgh.42), so no other
//! enqueue runs between the check and the insert; and a writer in
//! another process (the admin CLI) holding SQLite's lock makes the
//! transaction wait or fail, never interleave.
//!
//! The hub's own domain is never shed: its rows are delivered in
//! process, and catch-up, which asks a room's hub over the network,
//! could not recover one.
//!
//! # Near full
//!
//! A destination is *near full* once its queued rows or octets reach
//! [`OutboxLimits::warn_percent`] of the cap, so that an operator can
//! act before anything is shed (bead mimid-1wgh.6.93). The store only
//! reports it ([`OutboxDepth::near_full`]); `hub::fanout` warns of it.
//! INVENTED, NOT FROM SPEC.

use std::path::Path;
use std::sync::Arc;

use super::{Store, StoreError, from_sql_int, to_sql_int};
use crate::config::Domain;

/// The operator's fixed ceiling on the rows of one destination's queue
/// when none is set: none, so the share of free space alone caps it
/// (bead mimid-hehk.303).
pub const DEFAULT_OUTBOX_MAX_ROWS: u64 = u64::MAX;

/// The operator's fixed ceiling on the body octets of one destination's
/// queue when none is set: none, so the share of free space alone caps
/// it (bead mimid-hehk.303).
pub const DEFAULT_OUTBOX_MAX_BYTES: u64 = u64::MAX;

/// The octets of free space one queued row is counted as taking besides
/// its body, which turns a destination's share into a cap on its rows.
/// INVENTED, NOT FROM SPEC: an outbox row's other columns (a room URI,
/// a domain, four integers) and its entries in the table's indexes,
/// which repeat the domain and the room URI, come to a few hundred
/// octets for a room URI of a hundred or so; 512 errs high, so a queue
/// of empty bodies cannot outgrow its share.
pub const OUTBOX_ROW_OVERHEAD: u64 = 512;

/// The share of a destination's cap, in percent of `max_rows` or of
/// `max_bytes`, at which it is near full and warned of (bead
/// mimid-1wgh.6.93). INVENTED, NOT FROM SPEC: early enough that an
/// operator has the last fifth of the queue to act in.
pub const DEFAULT_OUTBOX_WARN_PERCENT: u8 = 80;

/// How far, in percentage points, a destination warned of as near full
/// must fall below [`OutboxLimits::warn_percent`] before crossing it
/// warns again, so that a queue hovering at the threshold does not warn
/// on every delivery and every enqueue (bead mimid-1wgh.6.93).
/// INVENTED, NOT FROM SPEC.
pub const OUTBOX_WARN_HYSTERESIS_PERCENT: u8 = 10;

/// The least `max_bytes` accepted: the largest request body the server
/// takes ([`crate::http::MAX_BODY_LEN`]), so a cap cannot be set under
/// one message. An empty queue takes a row of any size regardless.
pub const MIN_OUTBOX_MAX_BYTES: u64 = crate::http::MAX_BODY_LEN as u64;

/// The cap on each destination's queue (see the module documentation):
/// the operator's fixed ceilings as the store is given them
/// ([`Store::with_outbox_limits`]), and the cap in force at a moment, the
/// ceilings lowered to the share of free space
/// ([`Store::outbox_limits`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxLimits {
    /// The most rows queued for one destination.
    pub max_rows: u64,
    /// The most body octets queued for one destination.
    pub max_bytes: u64,
    /// The share of either cap, in percent from 1 to 100, at which a
    /// destination is near full ([`OutboxLimits::near_full`]).
    pub warn_percent: u8,
}

impl Default for OutboxLimits {
    fn default() -> Self {
        Self {
            max_rows: DEFAULT_OUTBOX_MAX_ROWS,
            max_bytes: DEFAULT_OUTBOX_MAX_BYTES,
            warn_percent: DEFAULT_OUTBOX_WARN_PERCENT,
        }
    }
}

impl OutboxLimits {
    /// These limits lowered to a share of `share` octets of free space:
    /// at most `share` body octets, and at most `share` divided by
    /// [`OUTBOX_ROW_OVERHEAD`] rows.
    #[must_use]
    pub fn within_share(self, share: u64) -> Self {
        Self {
            max_rows: self.max_rows.min(share / OUTBOX_ROW_OVERHEAD),
            max_bytes: self.max_bytes.min(share),
            warn_percent: self.warn_percent,
        }
    }

    /// Whether a queue of `rows` rows and `bytes` octets takes one more
    /// of `len` octets. An empty queue takes any row, so a message is
    /// never shed for its size alone.
    #[must_use]
    pub fn admits(self, rows: u64, bytes: u64, len: u64) -> bool {
        rows == 0 || (rows < self.max_rows && bytes.saturating_add(len) <= self.max_bytes)
    }

    /// Whether a queue of `rows` rows and `bytes` octets is at its cap:
    /// it takes no further row of any size.
    #[must_use]
    pub fn at_cap(self, rows: u64, bytes: u64) -> bool {
        rows > 0 && (rows >= self.max_rows || bytes >= self.max_bytes)
    }

    /// Whether a queue of `rows` rows and `bytes` octets is near full:
    /// either has reached [`OutboxLimits::warn_percent`] of its cap. A
    /// queue at its cap is near full too.
    #[must_use]
    pub fn near_full(self, rows: u64, bytes: u64) -> bool {
        rows > 0
            && (reaches(rows, self.max_rows, self.warn_percent)
                || reaches(bytes, self.max_bytes, self.warn_percent))
    }

    /// Whether a queue of `rows` rows and `bytes` octets is far enough
    /// below the threshold for crossing it again to warn again: both
    /// under [`OUTBOX_WARN_HYSTERESIS_PERCENT`] points below
    /// [`OutboxLimits::warn_percent`], or empty.
    #[must_use]
    pub fn rearms(self, rows: u64, bytes: u64) -> bool {
        let rearm = self
            .warn_percent
            .saturating_sub(OUTBOX_WARN_HYSTERESIS_PERCENT);
        rows == 0 || !(reaches(rows, self.max_rows, rearm) || reaches(bytes, self.max_bytes, rearm))
    }
}

/// Whether `value` is at least `percent` percent of `cap`, without
/// overflow.
fn reaches(value: u64, cap: u64, percent: u8) -> bool {
    u128::from(value) * 100 >= u128::from(cap) * u128::from(percent)
}

/// Where the store learns how many octets are free for the outbox to
/// grow into ([`Store::with_free_space`]) and for the accounts' blob
/// quotas to be shares of (`super::blobs::Store::recheck_blob_quota`):
/// by default the space the filesystem holding the database has free
/// for an unprivileged user, `statvfs`'s `f_bavail` blocks of
/// `f_frsize` octets.
#[derive(Clone)]
pub struct FreeSpace(Arc<dyn Fn() -> std::io::Result<u64> + Send + Sync>);

impl FreeSpace {
    /// Free space as `read` reports it, in octets.
    pub fn new(read: impl Fn() -> std::io::Result<u64> + Send + Sync + 'static) -> Self {
        Self(Arc::new(read))
    }

    /// The free space of the filesystem holding `dir`.
    pub(super) fn of_dir(dir: &Path) -> Self {
        let dir = dir.to_owned();
        Self::new(move || {
            let stat = rustix::fs::statvfs(&dir)?;
            Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
        })
    }

    /// The free octets the source reports now.
    ///
    /// The outbox ([`FreeSpace::now`]) and the blob quota
    /// ([`super::blobs::Store::recheck_blob_quota`]) each read it and
    /// decide what a failure means.
    pub(super) fn read(&self) -> std::io::Result<u64> {
        (self.0)()
    }

    /// The free octets now, or 0 if they cannot be read, so that a
    /// destination with rows queued is shed rather than allowed past a
    /// cap that cannot be worked out (fail closed); its fanout is still
    /// kept for catch-up.
    fn now(&self) -> u64 {
        self.read().unwrap_or_else(|error| {
            tracing::warn!(
                name: "outbox_free_space_unknown",
                error = &error as &dyn std::error::Error,
                "free space not read; fanout to destinations with rows queued is shed"
            );
            0
        })
    }
}

impl std::fmt::Debug for FreeSpace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FreeSpace").finish_non_exhaustive()
    }
}

/// A fanout not queued for a destination at its cap.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ShedFanout {
    /// The destination.
    pub domain: String,
    /// The room's fanout sequence the destination will find missing.
    pub fanout_seq: u64,
    /// The rows queued for the destination when it was shed.
    pub queued_rows: u64,
    /// Their body octets.
    pub queued_bytes: u64,
}

/// One destination's share of the outbox, for an operator
/// ([`Store::outbox_depths`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OutboxDepth {
    /// The destination.
    pub domain: String,
    /// The rows queued for it.
    pub queued_rows: u64,
    /// Their body octets.
    pub queued_bytes: u64,
    /// When its oldest queued row was enqueued, milliseconds since the
    /// UNIX epoch; `None` with nothing queued.
    pub oldest_enqueued_at: Option<u64>,
    /// Fanouts shed for it since the database was made.
    pub shed_rows: u64,
    /// When the last was, milliseconds since the UNIX epoch.
    pub last_shed_at: Option<u64>,
    /// Whether it is at its cap now ([`OutboxLimits::at_cap`]); never
    /// for the hub's own domain.
    pub at_cap: bool,
    /// Whether it is near full now ([`OutboxLimits::near_full`]): at or
    /// past the warning threshold, at its cap included; never for the
    /// hub's own domain.
    pub near_full: bool,
}

/// An undelivered fanout request.
#[derive(Clone, PartialEq, Eq)]
pub struct OutboxRow {
    /// The row's ID. IDs grow in enqueue order, which is delivery order
    /// within one (room, domain) pair.
    pub id: u64,
    /// The full room URI (decision mimid-1wgh.5.18).
    pub room_id: String,
    /// The destination provider domain.
    pub domain: Domain,
    /// The `/notify` request body: concatenated FanoutMessages
    /// (protocol-07 §5.5), as enqueued.
    pub body: Vec<u8>,
    /// Delivery attempts made so far.
    pub attempts: u64,
    /// Earliest time of the next attempt, milliseconds since the UNIX epoch.
    pub next_attempt_at: u64,
    /// The room's fanout sequence for this delivery
    /// (docs/design/mimi-catchup.md §4; bead mimid-1wgh.37.104.1), or 0
    /// for a row enqueued before sequences existed. Carried on the row
    /// rather than looked up from it, so a delivery after a restart
    /// sends the same number without matching a body back to an event.
    pub fanout_seq: u64,
}

/// Omits the body: it is MLS ciphertext and handshake data that must not
/// reach logs (AGENTS.md security invariants).
impl std::fmt::Debug for OutboxRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboxRow")
            .field("id", &self.id)
            .field("room_id", &self.room_id)
            .field("domain", &self.domain)
            .field("body_len", &self.body.len())
            .field("attempts", &self.attempts)
            .field("next_attempt_at", &self.next_attempt_at)
            .field("fanout_seq", &self.fanout_seq)
            .finish()
    }
}

/// [`Store::outbox_heads_to`]'s query, bound to the domain as `?1`: the
/// domain's rooms stepped through in `outbox_by_domain_room`, each the
/// first room after the last, then each room's lowest ID there, so every
/// step is one seek and the queued rows behind each head are not read
/// (bead mimid-hehk.5). The recursion ends on the NULL that `MIN` gives
/// past the last room, which the join drops.
const HEADS_TO: &str = "WITH RECURSIVE room(room_id) AS ( \
       SELECT MIN(room_id) FROM outbox WHERE domain = ?1 \
       UNION ALL \
       SELECT (SELECT MIN(n.room_id) FROM outbox n \
               WHERE n.domain = ?1 AND n.room_id > room.room_id) \
       FROM room WHERE room.room_id IS NOT NULL \
     ) \
     SELECT o.id, o.room_id, o.domain, o.body, o.attempts, o.next_attempt_at, o.fanout_seq \
     FROM room JOIN outbox o ON o.id = \
       (SELECT MIN(h.id) FROM outbox h WHERE h.domain = ?1 AND h.room_id = room.room_id) \
     ORDER BY o.id";

/// [`Store::outbox_domains`]'s query: the domains whose count of queued
/// rows, which the triggers of `migrations/0030_outbox_cap.sql` keep, is
/// not zero, rather than a walk of every queued row (bead mimid-hehk.5).
const DOMAINS: &str = "SELECT domain FROM outbox_depth WHERE rows > 0 ORDER BY domain";

/// The count of destinations other than the hub's own, bound as `?1`,
/// with rows queued: the number the free space is divided among.
const QUEUES: &str = "SELECT COUNT(*) FROM outbox_depth WHERE rows > 0 AND domain <> ?";

impl Store {
    /// Appends a fanout request for `domain` in the room `room_id`, due at
    /// `now_ms`, at the room's next fanout sequence, and returns its row
    /// ID, or `None` if `domain` was at its cap and the fanout was shed
    /// for it (kept for catch-up, not queued; see the module
    /// documentation).
    ///
    /// [`Store::append_event`] is the usual path and numbers the event
    /// and its outbox rows together; this one is for a fanout with no
    /// event of its own, and takes a sequence of the same counter so the
    /// two cannot collide.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `now_ms` exceeds `i64::MAX`,
    /// and [`StoreError::Sqlx`] if the insert fails, including when the
    /// room is not stored.
    pub async fn enqueue_fanout(
        &self,
        room_id: &str,
        domain: &Domain,
        body: &[u8],
        now_ms: u64,
    ) -> Result<Option<u64>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let fanout_seq = super::log::next_fanout_seq(&mut tx, room_id).await?;
        let now = to_sql_int(now_ms)?;
        let id = match self.admit(&mut tx, domain.as_str(), body, now).await? {
            Some(_) => None,
            None => {
                let id: i64 = sqlx::query_scalar(
                    "INSERT INTO outbox \
                     (room_id, domain, body, next_attempt_at, fanout_seq, enqueued_at) \
                     VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
                )
                .bind(room_id)
                .bind(domain.as_str())
                .bind(body)
                .bind(now)
                .bind(fanout_seq)
                .bind(now)
                .fetch_one(&mut *tx)
                .await?;
                Some(from_sql_int(id)?)
            }
        };
        // As [`Store::append_event`] does: the fanout is what catch-up
        // serves (docs/design/mimi-catchup.md §5), shed or not.
        super::log::keep_fanout(&mut tx, room_id, domain.as_str(), fanout_seq, body).await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Decides, in the enqueuing transaction `tx`, whether a row of
    /// `body` for `domain` is queued: `None` to queue it, or the
    /// destination's queued rows and octets when it is at its cap, in
    /// which case the shed is counted against it at `now`.
    ///
    /// The module documentation says why no other enqueue can run
    /// between this and the insert.
    pub(super) async fn admit(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        domain: &str,
        body: &[u8],
        now: i64,
    ) -> Result<Option<(u64, u64)>, StoreError> {
        if domain == self.own_domain.as_str() {
            return Ok(None);
        }
        let depth: Option<(i64, i64)> =
            sqlx::query_as("SELECT rows, bytes FROM outbox_depth WHERE domain = ?")
                .bind(domain)
                .fetch_optional(&mut **tx)
                .await?;
        let (rows, bytes) = match depth {
            Some((rows, bytes)) => (from_sql_int(rows)?, from_sql_int(bytes)?),
            None => (0, 0),
        };
        let len = u64::try_from(body.len()).unwrap_or(u64::MAX);
        // An empty queue takes any row, so the share is not worked out
        // for one.
        if rows == 0 {
            return Ok(None);
        }
        let queues: i64 = sqlx::query_scalar(QUEUES)
            .bind(self.own_domain.as_str())
            .fetch_one(&mut **tx)
            .await?;
        if self
            .limits_among(from_sql_int(queues)?)
            .admits(rows, bytes, len)
        {
            return Ok(None);
        }
        sqlx::query("INSERT OR IGNORE INTO outbox_depth (domain) VALUES (?)")
            .bind(domain)
            .execute(&mut **tx)
            .await?;
        sqlx::query(
            "UPDATE outbox_depth SET shed_rows = shed_rows + 1, last_shed_at = ? \
             WHERE domain = ?",
        )
        .bind(now)
        .bind(domain)
        .execute(&mut **tx)
        .await?;
        Ok(Some((rows, bytes)))
    }

    /// Every destination with rows queued or fanout shed, in order of
    /// domain: what each holds of the outbox and whether it is near full
    /// or at its cap (beads mimid-1wgh.6.89, mimid-1wgh.6.93). INVENTED,
    /// NOT FROM SPEC.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails and
    /// [`StoreError::OutOfRange`] if a stored count is negative.
    pub async fn outbox_depths(&self) -> Result<Vec<OutboxDepth>, StoreError> {
        /// domain, rows, bytes, shed_rows, last_shed_at, oldest enqueued_at.
        type DepthRow = (String, i64, i64, i64, Option<i64>, Option<i64>);
        let rows: Vec<DepthRow> = sqlx::query_as(
            "SELECT d.domain, d.rows, d.bytes, d.shed_rows, d.last_shed_at, \
             (SELECT o.enqueued_at FROM outbox o WHERE o.domain = d.domain \
              ORDER BY o.id LIMIT 1) \
             FROM outbox_depth d WHERE d.rows > 0 OR d.shed_rows > 0 ORDER BY d.domain",
        )
        .fetch_all(&self.reader)
        .await?;
        let queues = rows
            .iter()
            .filter(|(domain, rows, ..)| *rows > 0 && domain != self.own_domain.as_str())
            .count();
        let limits = self.limits_among(u64::try_from(queues).unwrap_or(u64::MAX));
        rows.into_iter()
            .map(|(domain, rows, bytes, shed, last_shed, oldest)| {
                let queued_rows = from_sql_int(rows)?;
                let queued_bytes = from_sql_int(bytes)?;
                let capped = domain != self.own_domain.as_str();
                let at_cap = capped && limits.at_cap(queued_rows, queued_bytes);
                let near_full = capped && limits.near_full(queued_rows, queued_bytes);
                Ok(OutboxDepth {
                    domain,
                    queued_rows,
                    queued_bytes,
                    oldest_enqueued_at: oldest.map(from_sql_int).transpose()?,
                    shed_rows: from_sql_int(shed)?,
                    last_shed_at: last_shed.map(from_sql_int).transpose()?,
                    at_cap,
                    near_full,
                })
            })
            .collect()
    }

    /// The cap in force on each destination's queue now: the ceilings
    /// of [`Store::with_outbox_limits`] lowered to each destination's
    /// share of the free space, among the destinations other than the
    /// hub's own with rows queued (see the module documentation).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the count of destinations cannot
    /// be read.
    pub async fn outbox_limits(&self) -> Result<OutboxLimits, StoreError> {
        let queues: i64 = sqlx::query_scalar(QUEUES)
            .bind(self.own_domain.as_str())
            .fetch_one(&self.reader)
            .await?;
        Ok(self.limits_among(from_sql_int(queues)?))
    }

    /// The cap in force with `queues` destinations holding rows: the
    /// free space now, divided among them, as the ceilings allow.
    ///
    /// ponytail: one `statvfs` per enqueue to a destination with rows
    /// queued, inside the write transaction; the ceiling is a system call
    /// per such destination per accepted message. Upgrade path: keep the
    /// figure for a second.
    fn limits_among(&self, queues: u64) -> OutboxLimits {
        self.outbox_limits
            .within_share(self.free_space.now() / queues.max(1))
    }

    /// This handle, with `limits` as the fixed ceilings on each
    /// destination's queue from now on, under which the share of free
    /// space caps it; [`OutboxLimits::default`], no ceiling, until it is
    /// called. The limits belong to the handle and its later clones, so
    /// the server sets them once, as it opens the store.
    #[must_use]
    pub fn with_outbox_limits(mut self, limits: OutboxLimits) -> Self {
        self.outbox_limits = limits;
        self
    }

    /// This handle, learning the free space the outbox's cap and each
    /// account's blob byte quota are shares of from `free_space` rather
    /// than from the filesystem holding the database: for tests, which
    /// cannot set what a disk has free. Like the limits, it belongs to
    /// the handle and its later clones. The outbox reads it at each
    /// check; the blob quota takes its new share at the next
    /// [`Store::recheck_blob_quota`] (the blob sweep's).
    #[must_use]
    pub fn with_free_space(mut self, free_space: FreeSpace) -> Self {
        self.free_space = free_space;
        self
    }

    /// Returns the head of every (room, domain) queue: the row with the
    /// lowest ID, the only one that may be attempted (decision
    /// mimid-1wgh.6.19). Ordered by ID.
    ///
    /// ponytail: every call loads every head's body; the ceiling is memory
    /// and I/O proportional to the number of stalled queues. Upgrade path:
    /// select heads without bodies and load one body per attempt.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails,
    /// [`StoreError::OutOfRange`] if a stored integer is negative, and
    /// [`StoreError::Corrupt`] if a stored domain is not a valid domain.
    pub async fn outbox_heads(&self) -> Result<Vec<OutboxRow>, StoreError> {
        let rows: Vec<OutboxSqlRow> = sqlx::query_as(
            "SELECT id, room_id, domain, body, attempts, next_attempt_at, fanout_seq \
             FROM outbox \
             WHERE id IN (SELECT MIN(id) FROM outbox GROUP BY room_id, domain) \
             ORDER BY id",
        )
        .fetch_all(&self.reader)
        .await?;
        rows.into_iter().map(OutboxRow::try_from).collect()
    }

    /// Returns the head of every (room, `domain`) queue, ordered by ID:
    /// [`Store::outbox_heads`] for one destination, which is what that
    /// destination's fanout worker attempts (decision mimid-1wgh.359).
    /// Each room's head is found by a seek in `outbox_by_domain_room`, so
    /// the cost grows with the number of rooms queued for, not with the
    /// rows behind their heads (bead mimid-hehk.5).
    ///
    /// # Errors
    ///
    /// As [`Store::outbox_heads`].
    pub async fn outbox_heads_to(&self, domain: &Domain) -> Result<Vec<OutboxRow>, StoreError> {
        let rows: Vec<OutboxSqlRow> = sqlx::query_as(HEADS_TO)
            .bind(domain.as_str())
            .fetch_all(&self.reader)
            .await?;
        rows.into_iter().map(OutboxRow::try_from).collect()
    }

    /// Returns the first rows of the (`room_id`, `domain`) queue, from its
    /// head, in queue order: at most `max_rows` of them, and no more
    /// than fit in `max_bytes` body octets together, except that the head
    /// is returned whatever its size. The rows a fanout batch may take
    /// (decision mimid-1wgh.363); none if the queue is empty.
    ///
    /// # Errors
    ///
    /// As [`Store::outbox_heads`], and [`StoreError::OutOfRange`] if
    /// `max_rows` or `max_bytes` exceeds `i64::MAX`.
    pub async fn outbox_batch(
        &self,
        room_id: &str,
        domain: &Domain,
        max_rows: usize,
        max_bytes: u64,
    ) -> Result<Vec<OutboxRow>, StoreError> {
        let max_rows = i64::try_from(max_rows).map_err(|_| StoreError::OutOfRange)?;
        let rows: Vec<OutboxSqlRow> = sqlx::query_as(
            "SELECT id, room_id, domain, body, attempts, next_attempt_at, fanout_seq FROM ( \
               SELECT *, ROW_NUMBER() OVER (ORDER BY id) AS position, \
                 SUM(length(body)) OVER (ORDER BY id ROWS UNBOUNDED PRECEDING) AS running \
               FROM outbox WHERE room_id = ? AND domain = ? ORDER BY id LIMIT ? \
             ) WHERE position = 1 OR running <= ? ORDER BY id",
        )
        .bind(room_id)
        .bind(domain.as_str())
        .bind(max_rows)
        .bind(to_sql_int(max_bytes)?)
        .fetch_all(&self.reader)
        .await?;
        rows.into_iter().map(OutboxRow::try_from).collect()
    }

    /// Returns every destination domain with a row in the outbox, in
    /// order: the destinations a fanout worker is needed for. Read from
    /// the counts in `outbox_depth`, one row per destination ever queued
    /// for, not from the outbox itself (bead mimid-hehk.5).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails, and
    /// [`StoreError::Corrupt`] if a stored domain is not a valid domain.
    pub async fn outbox_domains(&self) -> Result<Vec<Domain>, StoreError> {
        let domains: Vec<String> = sqlx::query_scalar(DOMAINS).fetch_all(&self.reader).await?;
        domains
            .into_iter()
            .map(|domain| {
                Domain::try_from(domain).map_err(|_| StoreError::Corrupt("outbox domain"))
            })
            .collect()
    }

    /// Removes the delivered row `id`. Removing a row that is already gone
    /// succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `id` exceeds `i64::MAX`, and
    /// [`StoreError::Sqlx`] if the delete fails.
    pub async fn mark_delivered(&self, id: u64) -> Result<(), StoreError> {
        self.delete_outbox_row(id).await
    }

    /// Removes the delivered rows `ids`, all in one transaction: the rows
    /// of a batch the destination accepted (decision mimid-1wgh.363).
    /// Rows already gone are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if an id exceeds `i64::MAX`,
    /// and [`StoreError::Sqlx`] if a delete fails; then none is removed.
    pub async fn mark_all_delivered(&self, ids: &[u64]) -> Result<(), StoreError> {
        let ids = ids
            .iter()
            .map(|id| to_sql_int(*id))
            .collect::<Result<Vec<_>, _>>()?;
        self.committer
            .write(move |tx| {
                Box::pin(async move {
                    for id in ids {
                        sqlx::query("DELETE FROM outbox WHERE id = ?")
                            .bind(id)
                            .execute(&mut **tx)
                            .await?;
                    }
                    Ok(())
                })
            })
            .await
    }

    /// Deletes outbox row `id`, in the next group's transaction
    /// (`store::group`).
    async fn delete_outbox_row(&self, id: u64) -> Result<(), StoreError> {
        self.mark_all_delivered(&[id]).await
    }

    /// Removes row `id` without delivering it: the destination refused it
    /// for good (decision mimid-1wgh.6.19, amended 2026-11-15).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `id` exceeds `i64::MAX`, and
    /// [`StoreError::Sqlx`] if the delete fails.
    pub async fn drop_refused(&self, id: u64) -> Result<(), StoreError> {
        self.delete_outbox_row(id).await
    }

    /// Records a failed attempt on row `id`: counts it and sets the time of
    /// the next attempt.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `id` or `next_attempt_at`
    /// exceeds `i64::MAX`, and [`StoreError::Sqlx`] if the update fails.
    pub async fn record_attempt(&self, id: u64, next_attempt_at: u64) -> Result<(), StoreError> {
        let (id, next_attempt_at) = (to_sql_int(id)?, to_sql_int(next_attempt_at)?);
        self.committer
            .write(move |tx| {
                Box::pin(async move {
                    sqlx::query(
                        "UPDATE outbox SET attempts = attempts + 1, next_attempt_at = ? \
                         WHERE id = ?",
                    )
                    .bind(next_attempt_at)
                    .bind(id)
                    .execute(&mut **tx)
                    .await?;
                    Ok(())
                })
            })
            .await
    }

    /// Brings row `id`'s next attempt forward to `at`, if it was later;
    /// its count of attempts is unchanged. For the fanout's reachability
    /// check, which makes a paused destination's probe due at once
    /// (decision mimid-1wgh.372).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `id` or `at` exceeds
    /// `i64::MAX`, and [`StoreError::Sqlx`] if the update fails.
    pub async fn advance_attempt(&self, id: u64, at: u64) -> Result<(), StoreError> {
        let (id, at) = (to_sql_int(id)?, to_sql_int(at)?);
        self.committer
            .write(move |tx| {
                Box::pin(async move {
                    sqlx::query(
                        "UPDATE outbox SET next_attempt_at = ? \
                         WHERE id = ? AND next_attempt_at > ?",
                    )
                    .bind(at)
                    .bind(id)
                    .bind(at)
                    .execute(&mut **tx)
                    .await?;
                    Ok(())
                })
            })
            .await
    }
}

/// An `outbox` row as SQLite returns it.
#[derive(sqlx::FromRow)]
struct OutboxSqlRow {
    id: i64,
    room_id: String,
    domain: String,
    body: Vec<u8>,
    attempts: i64,
    next_attempt_at: i64,
    fanout_seq: i64,
}

impl TryFrom<OutboxSqlRow> for OutboxRow {
    type Error = StoreError;

    fn try_from(row: OutboxSqlRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: from_sql_int(row.id)?,
            room_id: row.room_id,
            domain: Domain::try_from(row.domain)
                .map_err(|_| StoreError::Corrupt("outbox domain"))?,
            body: row.body,
            fanout_seq: from_sql_int(row.fanout_seq)?,
            attempts: from_sql_int(row.attempts)?,
            next_attempt_at: from_sql_int(row.next_attempt_at)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: OutboxLimits = OutboxLimits {
        max_rows: 10,
        max_bytes: 1_000,
        warn_percent: 80,
    };

    /// Bead mimid-1wgh.6.93: near full at 80% of either cap, re-armed
    /// under 70% of both. Oracle: the percentages of 10 rows and 1000
    /// octets, counted by hand.
    #[test]
    fn near_full_is_either_cap_at_the_threshold_and_rearms_under_both() {
        assert!(!LIMITS.near_full(0, 0));
        assert!(!LIMITS.near_full(7, 799));
        assert!(LIMITS.near_full(8, 0), "8 of 10 rows");
        assert!(LIMITS.near_full(1, 800), "800 of 1000 octets");
        assert!(LIMITS.near_full(10, 1_000), "at the cap is near full too");
        assert!(LIMITS.rearms(0, 0));
        assert!(LIMITS.rearms(6, 699));
        assert!(!LIMITS.rearms(7, 0), "70% is not under 70%");
        assert!(!LIMITS.rearms(1, 700));
    }

    /// The query plan of `sql` with its parameters bound to NULL, as
    /// SQLite's EXPLAIN QUERY PLAN details.
    async fn plan(sql: &str) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        let domain = Domain::try_from("a.example".to_owned()).unwrap();
        let store = Store::open(&dir.path().join("mimid.sqlite"), &domain)
            .await
            .unwrap();
        let plan: Vec<(i64, i64, i64, String)> =
            sqlx::query_as(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}")))
                .fetch_all(&store.reader)
                .await
                .unwrap();
        store.close().await;
        plan.into_iter().map(|(.., detail)| detail).collect()
    }

    /// Bead mimid-hehk.5: a destination's heads are found by one seek
    /// per room in `outbox_by_domain_room`, not by reading every queued
    /// row of the domain and grouping them. Oracle: SQLite's own plan.
    /// The plan is SQLite's planner's choice, so a planner change could
    /// fail this without a change here.
    #[tokio::test]
    async fn heads_to_seeks_each_room_and_reads_no_backlog() {
        let details = plan(HEADS_TO).await;
        for seek in [
            "SEARCH n USING COVERING INDEX outbox_by_domain_room (domain=? AND room_id>?)",
            "SEARCH h USING COVERING INDEX outbox_by_domain_room (domain=? AND room_id=?)",
            "SEARCH o USING INTEGER PRIMARY KEY (rowid=?)",
        ] {
            assert!(details.iter().any(|d| d == seek), "{seek}: {details:#?}");
        }
        assert!(
            !details
                .iter()
                .any(|d| (d.starts_with("SCAN ") && d != "SCAN room")
                    || d.contains("TEMP B-TREE FOR GROUP BY")),
            "{details:#?}"
        );
    }

    /// Bead mimid-hehk.5: the destinations are read from the counts
    /// the triggers keep, not by walking every queued row.
    #[tokio::test]
    async fn domains_reads_the_counts_not_the_outbox() {
        let details = plan(DOMAINS).await;
        assert!(
            !details
                .iter()
                .any(|d| d.contains("outbox ") || d.ends_with("outbox")),
            "{details:#?}"
        );
        assert!(
            details.iter().any(|d| d.contains("outbox_depth")),
            "{details:#?}"
        );
    }

    #[test]
    fn the_extreme_thresholds() {
        let at_cap = OutboxLimits {
            warn_percent: 100,
            ..LIMITS
        };
        assert!(!at_cap.near_full(9, 999));
        assert!(at_cap.near_full(10, 0));
        assert!(at_cap.rearms(8, 0), "under 90%");
        let low = OutboxLimits {
            warn_percent: 5,
            ..LIMITS
        };
        assert!(low.near_full(1, 0));
        assert!(!low.rearms(1, 0), "re-armed only when empty");
        assert!(low.rearms(0, 0));
        let huge = OutboxLimits {
            max_rows: u64::MAX,
            max_bytes: u64::MAX,
            warn_percent: 100,
        };
        assert!(huge.near_full(u64::MAX, 0), "no overflow");
        assert!(!huge.near_full(u64::MAX - 1, u64::MAX - 1));
    }
}
