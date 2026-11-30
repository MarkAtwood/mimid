//! The views an operator asks for that are not one table read out (bead
//! mimid-1wgh.172.3.2). INVENTED, NOT FROM SPEC.
//!
//! `dump <table>` gives any table's rows. These answer the questions
//! whose answer is in the join: what another provider can still fetch
//! of a room, where its view of that room stops being contiguous, and
//! how far back either log still reaches.
//!
//! Two views an operator might expect are not here, and the reason is
//! not that they were skipped:
//!
//! - **The directory** is served to anyone at
//!   [`crate::directory::DIRECTORY_PATH`] with no authorization
//!   (protocol-07 §5.1), so it is one `curl` away and an admin route
//!   for it would be a second way to be wrong about it.
//! - **A follower's missing ranges** cannot be computed. A hub's own
//!   log carries `room_event.fanout_seq`, and `room_fanout` has a row
//!   per sequence per destination, so the hub side can say exactly what
//!   it holds for whom. `follower_event` keeps no fanout sequence of
//!   its own: a row is the FanoutMessage as received, deduplicated by
//!   hash. So this server, as a follower, cannot say from its tables
//!   which sequences it never saw (bead mimid-1wgh.172.3.3). What
//!   [`Store::followers`] gives is what is there.

use serde_json::{Value, json};

use super::{Store, StoreError};

/// One destination's fanout of a room.
#[derive(Debug, Clone)]
pub struct Destination {
    /// The destination provider's domain.
    pub domain: String,
    /// How many FanoutMessages are stored for it.
    pub stored: i64,
    /// The runs of fanout sequences it took part in, each inclusive.
    pub runs: Vec<(i64, i64)>,
}

impl Destination {
    /// Whether its runs are one unbroken stretch.
    ///
    /// More than one run means the rows stored for this provider break:
    /// either it was out of the room for those sequences, or they have
    /// been pruned with their events. [`Store::destinations`] says why
    /// the two cannot be told apart.
    pub fn contiguous(&self) -> bool {
        self.runs.len() <= 1
    }
}

impl Store {
    /// What a room's log holds and what each destination can still
    /// fetch of it.
    ///
    /// `None` where there is no such hosted room.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the database cannot be read.
    pub async fn room_view(&self, room_id: &str) -> Result<Option<Value>, StoreError> {
        let room: Option<(i64,)> =
            sqlx::query_as("SELECT next_fanout_seq FROM room WHERE room_id = ?1")
                .bind(room_id)
                .fetch_optional(&self.reader)
                .await?;
        let Some((next_fanout_seq,)) = room else {
            return Ok(None);
        };
        let events: Vec<(String, i64, i64, i64, i64, i64)> = sqlx::query_as(
            "SELECT kind, count(*), min(seq), max(seq), min(accepted_at), max(accepted_at) \
             FROM room_event WHERE room_id = ?1 GROUP BY kind ORDER BY kind",
        )
        .bind(room_id)
        .fetch_all(&self.reader)
        .await?;
        let (fanout_low, fanout_high): (Option<i64>, Option<i64>) = sqlx::query_as(
            "SELECT min(fanout_seq), max(fanout_seq) FROM room_event \
             WHERE room_id = ?1 AND fanout_seq > 0",
        )
        .bind(room_id)
        .fetch_one(&self.reader)
        .await?;
        let destinations = self.destinations(room_id).await?;
        Ok(Some(json!({
            "room": room_id,
            "nextFanoutSeq": next_fanout_seq,
            "events": events
                .iter()
                .map(|(kind, count, first, last, first_at, last_at)| json!({
                    "kind": kind,
                    "stored": count,
                    "firstSeq": first,
                    "lastSeq": last,
                    "firstAcceptedAt": first_at,
                    "lastAcceptedAt": last_at,
                }))
                .collect::<Vec<Value>>(),
            // The sequences a destination may ask for are bounded below
            // by what retention has left, so this is the line a
            // catch-up is refused past as out of window.
            "fanoutSeqKept": json!({"first": fanout_low, "last": fanout_high}),
            "destinations": destinations
                .iter()
                .map(|destination| json!({
                    "domain": destination.domain,
                    "stored": destination.stored,
                    "runs": destination
                        .runs
                        .iter()
                        .map(|(first, last)| json!({"firstSeq": first, "lastSeq": last}))
                        .collect::<Vec<Value>>(),
                    "contiguous": destination.contiguous(),
                }))
                .collect::<Vec<Value>>(),
        })))
    }

    /// Each destination of `room_id`, with what is stored for it and the
    /// runs of fanout sequences those rows make.
    ///
    /// The runs come from `room_fanout`'s own rows and not from a
    /// summary: migration 0022 dropped `room_provider_range` (Mark,
    /// 2026-11-25) because a `room_fanout` row exists for a sequence
    /// and a domain exactly when that provider was a destination of it,
    /// so the rows answer the question exactly where the ranges
    /// answered it in summary.
    ///
    /// What that migration gave up is what [`Destination::contiguous`]
    /// cannot tell apart, and this is the one place it matters: a
    /// `room_fanout` row dies with its event when retention sweeps, so
    /// a break between two runs is either a stretch this provider was
    /// not in the room for or a stretch that has been pruned. The view
    /// reports the break; it cannot say which it is.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the database cannot be read.
    pub async fn destinations(&self, room_id: &str) -> Result<Vec<Destination>, StoreError> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT domain, fanout_seq FROM room_fanout WHERE room_id = ?1 \
             ORDER BY domain, fanout_seq",
        )
        .bind(room_id)
        .fetch_all(&self.reader)
        .await?;
        let mut out: Vec<Destination> = Vec::new();
        for (domain, seq) in rows {
            match out.last_mut() {
                // A sequence one past the last extends the run; any
                // other starts a new one.
                Some(last) if last.domain == domain => {
                    last.stored += 1;
                    match last.runs.last_mut() {
                        Some(run) if run.1 + 1 == seq => run.1 = seq,
                        _ => last.runs.push((seq, seq)),
                    }
                }
                _ => out.push(Destination {
                    domain,
                    stored: 1,
                    runs: vec![(seq, seq)],
                }),
            }
        }
        Ok(out)
    }

    /// How far back each log still reaches.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the database cannot be read.
    pub async fn retention_view(&self) -> Result<Value, StoreError> {
        let (hub_oldest, hub_newest, hub_rows): (Option<i64>, Option<i64>, i64) =
            sqlx::query_as("SELECT min(accepted_at), max(accepted_at), count(*) FROM room_event")
                .fetch_one(&self.reader)
                .await?;
        let (follower_oldest, follower_newest, follower_rows): (Option<i64>, Option<i64>, i64) =
            sqlx::query_as(
                "SELECT min(hub_timestamp), max(hub_timestamp), count(*) FROM follower_event",
            )
            .fetch_one(&self.reader)
            .await?;
        Ok(json!({
            // The sweeper deletes by the hub's acceptance time, so the
            // oldest kept is where a catch-up starts being refused.
            "hubLog": {
                "events": hub_rows,
                "oldestAcceptedAt": hub_oldest,
                "newestAcceptedAt": hub_newest,
            },
            "followerLog": {
                "events": follower_rows,
                "oldestHubTimestamp": follower_oldest,
                "newestHubTimestamp": follower_newest,
            },
        }))
    }

    /// What this server holds as a follower of other providers' rooms.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the database cannot be read.
    pub async fn followers(&self) -> Result<Vec<Value>, StoreError> {
        let rooms: Vec<(String, String, i64, i64)> = sqlx::query_as(
            "SELECT room_id, hub_domain, first_seen, gone FROM follower_room ORDER BY room_id",
        )
        .fetch_all(&self.reader)
        .await?;
        let mut out = Vec::with_capacity(rooms.len());
        for (room_id, hub_domain, first_seen, gone) in rooms {
            let (events, oldest, newest): (i64, Option<i64>, Option<i64>) = sqlx::query_as(
                "SELECT count(*), min(hub_timestamp), max(hub_timestamp) FROM follower_event \
                 WHERE room_id = ?1",
            )
            .bind(&room_id)
            .fetch_one(&self.reader)
            .await?;
            out.push(json!({
                "room": room_id,
                "hub": hub_domain,
                "firstSeen": first_seen,
                "events": events,
                "oldestHubTimestamp": oldest,
                "newestHubTimestamp": newest,
                // What retention has already taken from this room, so
                // that `events` is read against what there was.
                "swept": gone,
            }));
        }
        Ok(out)
    }
}
