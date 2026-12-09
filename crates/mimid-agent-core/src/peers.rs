//! Peer posture in the agent (docs/design/peer-posture.md; decision
//! mimid-1wgh.371): how strictly the agent treats an unfranked message in
//! a room that requires franking, following what the sender's domain has
//! shown it does, and the log of it. INVENTED, NOT FROM SPEC.
//!
//! A peer here is the domain of a message's authenticated MLS sender (the
//! credential identity's domain), the only thing the agent can key on
//! (§3, §9). Each has a franking mode ([`FrankingMode`]): the
//! configuration's `[franking] default`, `learn` unless the user says
//! otherwise, or its own `[franking.peers."<domain>"] mode`. A franked
//! message whose frank verifies pins its sender's domain: its clients
//! frank. Under `learn` an unfranked message in a franked room is shown,
//! unverified, from a domain not pinned and discarded from a pinned one,
//! a *downgrade*; `require` discards it, `allow` shows it. Every one is
//! observed, *wrong* or *downgrade* (§4). A message with only half a frank
//! is discarded in every mode ([`crate::frank`]).
//!
//! The observations and pins are the `peer_observation` table of the
//! agent's database, its own `schema_version` part (`peers`,
//! [`SCHEMA_VERSION`]), created when missing, so a database made before
//! it is neither converted nor refused. It lives in this crate, beside
//! the frank check, rather than in mimid-agent-store's records: the
//! decision is made inside `Agent::receive`, under the agent's lock, and
//! a pin commits in the transaction of the message that set it (plan of
//! bead mimid-nako).
//!
//! An observation is counted at once (`mimid.peer_deviations`, by kind and
//! class only: a sender's domain is chosen by whoever is in the room,
//! §5.3), and when a line is due (the first of a (domain, kind) in the
//! process, then one a window) written with the count since and logged
//! as `peer_deviation`.
//!
//! # Limitations
//!
//! - The table holds at most [`MAX_OBSERVED_DOMAINS`] domains. A new one
//!   past it evicts the least recently seen domain that is not pinned,
//!   with its rows; a pin is never evicted (§4.2), so with every domain
//!   pinned a new domain's observation is logged and counted but not
//!   written, and a new pin is kept in memory only, until a restart.
//! - The observations counted between two lines of a (domain, kind)
//!   reach the table with the next line: a process that stops first
//!   loses them from the table, not from the counter.
//! - A pin is trust on first use (§4.2).
//! - The `unfranked_from` key of mimid-dcha is read for one release as
//!   mode `allow` for each listed domain, with a WARN at start.

use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use mimid_telemetry::peer_deviation::{Class, Deviations, Kind, PeerLabel};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;

/// The most domains the table holds. INVENTED VALUE, NOT FROM SPEC
/// (docs/design/peer-posture.md §5.4): a sender's domain is chosen by
/// whoever is in a room, so the table is bounded.
pub const MAX_OBSERVED_DOMAINS: usize = 1024;

/// The `kind` of a pin's row: the domain's clients were seen franking.
/// INVENTED, NOT FROM SPEC: the note names no kind for it.
pub const PIN_KIND: &str = "franks";

/// The `class` of a pin's row.
pub const PIN_CLASS: &str = "pin";

/// The schema of the table, the `peers` part of `schema_version`.
pub const SCHEMA_VERSION: i64 = 1;

/// The table's row in `schema_version`.
const SCHEMA_PART: &str = "peers";

/// The table (docs/design/peer-posture.md §5.4).
const SCHEMA: &str = "
CREATE TABLE peer_observation (
    peer TEXT NOT NULL,
    kind TEXT NOT NULL,
    class TEXT NOT NULL CHECK (class IN ('surprising', 'wrong', 'downgrade', 'pin')),
    first_seen_ms INTEGER NOT NULL CHECK (first_seen_ms >= 0),
    last_seen_ms INTEGER NOT NULL CHECK (last_seen_ms >= first_seen_ms),
    count INTEGER NOT NULL CHECK (count >= 1),
    PRIMARY KEY (peer, kind)
) STRICT;
";

/// A domain's franking mode (§4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum FrankingMode {
    /// An unfranked message in a franked room is discarded (decision
    /// mimid-1wgh.6.3's rule, and mimi-protocol #169's).
    Require,
    /// Shown from a domain not pinned, discarded from a pinned one.
    #[default]
    Learn,
    /// Shown, pinned or not.
    Allow,
}

impl FrankingMode {
    /// The mode's name in the configuration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Require => "require",
            Self::Learn => "learn",
            Self::Allow => "allow",
        }
    }
}

/// The modes: a default and each domain's own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrankingSettings {
    /// The mode of a domain with none of its own.
    pub default: FrankingMode,
    /// Each domain's own, by its lowercase name.
    pub peers: BTreeMap<String, FrankingMode>,
}

/// One row of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerObservation {
    /// The sender's domain.
    pub peer: String,
    /// A catalogue name, or [`PIN_KIND`].
    pub kind: String,
    /// The latest observation's class, or [`PIN_CLASS`].
    pub class: String,
    /// The first sighting, milliseconds since the UNIX epoch.
    pub first_seen_ms: u64,
    /// The last one written.
    pub last_seen_ms: u64,
    /// How many in all.
    pub count: u64,
}

/// A domain's rows with its mode and pin, for `do peers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerView {
    /// The domain.
    pub peer: String,
    /// Its franking mode.
    pub mode: FrankingMode,
    /// Whether its clients were seen franking.
    pub pinned: bool,
    /// Its rows, the pin's among them.
    pub rows: Vec<PeerObservation>,
}

/// What to do with an unfranked message in a franked room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unfranked {
    /// Whether it is shown, unverified.
    pub accepted: bool,
    /// The class of its observation.
    pub class: Class,
}

/// The posture's state: the modes, the pins as last read or written, and
/// the windows of the log.
#[derive(Debug)]
pub(crate) struct Peers {
    settings: FrankingSettings,
    pins: BTreeSet<String>,
    deviations: Deviations,
}

impl Default for Peers {
    fn default() -> Self {
        Self {
            settings: FrankingSettings::default(),
            pins: BTreeSet::new(),
            deviations: Deviations::new(
                PeerLabel::Omitted,
                MAX_OBSERVED_DOMAINS.saturating_mul(Kind::ALL.len()),
            ),
        }
    }
}

impl Peers {
    /// Makes the table when the database has none, and reads the pins.
    /// A table of another schema version is refused.
    pub(crate) fn open(connection: &Connection) -> Result<Self, String> {
        let version: Option<i64> = connection
            .query_row(
                "SELECT version FROM schema_version WHERE part = ?1",
                [SCHEMA_PART],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("reading the peers schema version: {e}"))?;
        match version {
            Some(SCHEMA_VERSION) => {}
            None => connection
                .execute_batch(&format!(
                    "BEGIN IMMEDIATE; {SCHEMA} \
                     INSERT INTO schema_version (part, version) VALUES ('{SCHEMA_PART}', {SCHEMA_VERSION}); \
                     COMMIT;"
                ))
                .map_err(|e| {
                    let _ = connection.execute_batch("ROLLBACK");
                    format!("creating the peer table: {e}")
                })?,
            Some(other) => {
                return Err(format!(
                    "the peer table has schema version {other}; this agent reads only \
                     version {SCHEMA_VERSION} and converts none"
                ));
            }
        }
        let mut peers = Self::default();
        peers.reload(connection);
        Ok(peers)
    }

    /// Reads the pins again from the table: after a rollback undid a
    /// pin written in the transaction.
    pub(crate) fn reload(&mut self, connection: &Connection) {
        match pins(connection) {
            Ok(pins) => self.pins = pins,
            Err(error) => tracing::warn!(
                name: "peer_pins_unread",
                error = &error as &dyn std::error::Error,
                "the franking pins could not be read; those held stay"
            ),
        }
    }

    /// Sets the modes.
    pub(crate) fn set_settings(&mut self, settings: FrankingSettings) {
        self.settings = settings;
    }

    /// `domain`'s mode.
    pub(crate) fn mode(&self, domain: &str) -> FrankingMode {
        self.settings
            .peers
            .get(&domain.to_ascii_lowercase())
            .copied()
            .unwrap_or(self.settings.default)
    }

    /// Whether `domain` is pinned.
    pub(crate) fn is_pinned(&self, domain: &str) -> bool {
        self.pins.contains(&domain.to_ascii_lowercase())
    }

    /// What to do with an unfranked message in a franked room from
    /// `domain` (§4's table).
    pub(crate) fn unfranked(&self, domain: &str) -> Unfranked {
        match self.mode(domain) {
            FrankingMode::Require => Unfranked {
                accepted: false,
                class: Class::Wrong,
            },
            FrankingMode::Learn if self.is_pinned(domain) => Unfranked {
                accepted: false,
                class: Class::Downgrade,
            },
            FrankingMode::Learn | FrankingMode::Allow => Unfranked {
                accepted: true,
                class: Class::Wrong,
            },
        }
    }

    /// Pins `domain`, written in the caller's transaction the first time
    /// this process sees it.
    pub(crate) fn pin(&mut self, connection: &Connection, domain: &str) {
        let domain = domain.to_ascii_lowercase();
        if self.pins.contains(&domain) {
            return;
        }
        match record(connection, &domain, PIN_KIND, PIN_CLASS, now_ms(), 1) {
            Ok(Some(_)) => {
                tracing::info!(
                    name: "peer_pinned",
                    peer = domain,
                    "a sender's domain was seen franking; its unfranked messages are now \
                     discarded under learn"
                );
            }
            Ok(None) => tracing::warn!(
                name: "peer_observation_full",
                peer = domain,
                "the peer table is full of pins; this one is kept in memory only"
            ),
            Err(error) => tracing::warn!(
                name: "peer_observation_failed",
                peer = domain,
                error = &error as &dyn std::error::Error,
                "the pin could not be written; it is kept in memory only"
            ),
        }
        // The next unfranked message is a downgrade, logged at once.
        self.deviations
            .forget(&domain, Some(Kind::UnfrankedInFrankedRoom));
        self.pins.insert(domain);
    }

    /// Observes `domain` doing `kind`, of `class`, in `room`: counted,
    /// written in the caller's transaction and logged as the module
    /// documentation says.
    pub(crate) fn observe(
        &mut self,
        connection: &Connection,
        domain: &str,
        kind: Kind,
        class: Class,
        room: &str,
    ) {
        let domain = domain.to_ascii_lowercase();
        let Some(suppressed) = self.deviations.observe(&domain, kind, class) else {
            return;
        };
        let recorded = match record(
            connection,
            &domain,
            kind.name(),
            class.as_str(),
            now_ms(),
            suppressed.saturating_add(1),
        ) {
            Ok(recorded) => recorded,
            Err(error) => {
                tracing::warn!(
                    name: "peer_observation_failed",
                    peer = domain,
                    kind = kind.name(),
                    error = &error as &dyn std::error::Error,
                    "a peer observation could not be written"
                );
                None
            }
        };
        if kind.is_logged() {
            log_deviation(
                &domain,
                kind,
                class,
                recorded.is_some_and(|(new, _)| new),
                recorded.map(|(_, count)| count),
                suppressed,
                room,
            );
        }
    }

    /// Clears `domain`'s rows of `kind`, or all of them with `None`, a
    /// pin included; returns how many went.
    pub(crate) fn forget(
        &mut self,
        connection: &Connection,
        domain: &str,
        kind: Option<&str>,
    ) -> rusqlite::Result<u64> {
        let domain = domain.to_ascii_lowercase();
        let removed = match kind {
            Some(kind) => connection.execute(
                "DELETE FROM peer_observation WHERE peer = ?1 AND kind = ?2",
                params![domain, kind],
            )?,
            None => {
                connection.execute("DELETE FROM peer_observation WHERE peer = ?1", [&domain])?
            }
        };
        if kind.is_none_or(|kind| kind == PIN_KIND) {
            self.pins.remove(&domain);
        }
        self.deviations
            .forget(&domain, kind.and_then(Kind::from_name));
        Ok(u64::try_from(removed).unwrap_or(u64::MAX))
    }

    /// Every domain with a row, a configured mode or a pin.
    pub(crate) fn view(&self, connection: &Connection) -> rusqlite::Result<Vec<PeerView>> {
        let mut by_peer: BTreeMap<String, Vec<PeerObservation>> = BTreeMap::new();
        for row in rows(connection)? {
            by_peer.entry(row.peer.clone()).or_default().push(row);
        }
        for peer in self.settings.peers.keys().chain(self.pins.iter()) {
            by_peer.entry(peer.clone()).or_default();
        }
        Ok(by_peer
            .into_iter()
            .map(|(peer, rows)| PeerView {
                mode: self.mode(&peer),
                pinned: self.is_pinned(&peer),
                peer,
                rows,
            })
            .collect())
    }
}

/// Milliseconds since the UNIX epoch; 0 before it.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

fn sql_int(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// The pinned domains.
fn pins(connection: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    let mut select = connection.prepare("SELECT peer FROM peer_observation WHERE kind = ?1")?;
    let rows = select.query_map([PIN_KIND], |row| row.get(0))?;
    rows.collect()
}

/// Every row, by peer and kind.
pub(crate) fn rows(connection: &Connection) -> rusqlite::Result<Vec<PeerObservation>> {
    let mut select = connection.prepare(
        "SELECT peer, kind, class, first_seen_ms, last_seen_ms, count \
         FROM peer_observation ORDER BY peer, kind",
    )?;
    let rows = select.query_map([], |row| {
        let int = |i: usize| -> rusqlite::Result<u64> {
            let value: i64 = row.get(i)?;
            Ok(u64::try_from(value).unwrap_or(0))
        };
        Ok(PeerObservation {
            peer: row.get(0)?,
            kind: row.get(1)?,
            class: row.get(2)?,
            first_seen_ms: int(3)?,
            last_seen_ms: int(4)?,
            count: int(5)?,
        })
    })?;
    rows.collect()
}

/// Adds `n` observations to `peer`'s row of `kind`, making room for a new
/// domain past [`MAX_OBSERVED_DOMAINS`]. `Some((new, count))`, or `None`
/// when the table is full of pinned domains.
fn record(
    connection: &Connection,
    peer: &str,
    kind: &str,
    class: &str,
    at_ms: u64,
    n: u64,
) -> rusqlite::Result<Option<(bool, u64)>> {
    let existing: Option<i64> = connection
        .query_row(
            "SELECT count FROM peer_observation WHERE peer = ?1 AND kind = ?2",
            params![peer, kind],
            |row| row.get(0),
        )
        .optional()?;
    if existing.is_none() && !make_room(connection, peer)? {
        return Ok(None);
    }
    let count: i64 = connection.query_row(
        "INSERT INTO peer_observation (peer, kind, class, first_seen_ms, last_seen_ms, count) \
         VALUES (?1, ?2, ?3, ?4, ?4, ?5) \
         ON CONFLICT (peer, kind) DO UPDATE SET \
         class = excluded.class, \
         last_seen_ms = max(last_seen_ms, excluded.last_seen_ms), \
         count = count + excluded.count \
         RETURNING count",
        params![peer, kind, class, sql_int(at_ms), sql_int(n.max(1))],
        |row| row.get(0),
    )?;
    Ok(Some((
        existing.is_none(),
        u64::try_from(count).unwrap_or(u64::MAX),
    )))
}

/// Whether `peer` may have a row: it has one already, the table holds
/// fewer than [`MAX_OBSERVED_DOMAINS`] domains, or the least recently
/// seen domain that is not pinned was evicted for it.
fn make_room(connection: &Connection, peer: &str) -> rusqlite::Result<bool> {
    let (known, domains): (bool, i64) = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM peer_observation WHERE peer = ?1), \
         (SELECT count(DISTINCT peer) FROM peer_observation)",
        [peer],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if known || usize::try_from(domains).unwrap_or(usize::MAX) < MAX_OBSERVED_DOMAINS {
        return Ok(true);
    }
    let oldest: Option<String> = connection
        .query_row(
            "SELECT peer FROM peer_observation \
             WHERE peer NOT IN (SELECT peer FROM peer_observation WHERE kind = ?1) \
             GROUP BY peer ORDER BY max(last_seen_ms), peer LIMIT 1",
            [PIN_KIND],
            |row| row.get(0),
        )
        .optional()?;
    let Some(oldest) = oldest else {
        return Ok(false);
    };
    connection.execute("DELETE FROM peer_observation WHERE peer = ?1", [&oldest])?;
    Ok(true)
}

/// The `peer_deviation` line (§5.1): INFO for *surprising*, WARN for
/// *wrong* and *downgrade*.
fn log_deviation(
    peer: &str,
    kind: Kind,
    class: Class,
    new: bool,
    count: Option<u64>,
    suppressed: u64,
    room_id: &str,
) {
    if class.is_warning() {
        tracing::warn!(
            name: "peer_deviation",
            peer,
            kind = kind.name(),
            class = class.as_str(),
            spec = kind.spec(),
            new,
            count,
            suppressed,
            room_id,
            "a sender's domain did something wrong"
        );
    } else {
        tracing::info!(
            name: "peer_deviation",
            peer,
            kind = kind.name(),
            class = class.as_str(),
            spec = kind.spec(),
            new,
            count,
            suppressed,
            room_id,
            "a sender's domain did something surprising"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database() -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE schema_version (part TEXT PRIMARY KEY NOT NULL, \
                 version INTEGER NOT NULL);",
            )
            .unwrap();
        connection
    }

    fn settings(default: FrankingMode, peers: &[(&str, FrankingMode)]) -> FrankingSettings {
        FrankingSettings {
            default,
            peers: peers.iter().map(|(d, m)| ((*d).to_owned(), *m)).collect(),
        }
    }

    /// §4's table, keyed on the sender's domain in any case.
    #[test]
    fn the_modes_follow_the_table() {
        let connection = database();
        let mut peers = Peers::open(&connection).unwrap();
        peers.set_settings(settings(
            FrankingMode::Learn,
            &[
                ("strict.example", FrankingMode::Require),
                ("lax.example", FrankingMode::Allow),
            ],
        ));
        assert!(peers.unfranked("b.example").accepted);
        peers.pin(&connection, "B.Example");
        assert_eq!(
            peers.unfranked("b.example"),
            Unfranked {
                accepted: false,
                class: Class::Downgrade
            }
        );
        assert!(!peers.unfranked("STRICT.example").accepted);
        peers.pin(&connection, "lax.example");
        assert!(peers.unfranked("lax.example").accepted);
    }

    /// A pin is read back by a later open, and `forget` clears it.
    #[test]
    fn a_pin_survives_a_reopen_and_forget_clears_it() {
        let connection = database();
        Peers::open(&connection)
            .unwrap()
            .pin(&connection, "b.example");
        let mut peers = Peers::open(&connection).unwrap();
        assert!(peers.is_pinned("b.example"));
        assert_eq!(
            peers
                .forget(&connection, "b.example", Some(PIN_KIND))
                .unwrap(),
            1
        );
        assert!(!peers.is_pinned("b.example"));
        assert!(!Peers::open(&connection).unwrap().is_pinned("b.example"));
    }

    /// Another schema version of the table is refused, not converted.
    #[test]
    fn another_schema_version_is_refused() {
        let connection = database();
        Peers::open(&connection).unwrap();
        connection
            .execute(
                "UPDATE schema_version SET version = 2 WHERE part = 'peers'",
                [],
            )
            .unwrap();
        assert!(Peers::open(&connection).is_err());
    }

    /// Past [`MAX_OBSERVED_DOMAINS`] the least recently seen domain that
    /// is not pinned goes; a pin never does, and with every domain
    /// pinned nothing is written.
    #[test]
    fn the_bound_evicts_the_least_recently_seen_and_never_a_pin() {
        let connection = database();
        Peers::open(&connection).unwrap();
        record(&connection, "pinned.example", PIN_KIND, PIN_CLASS, 0, 1).unwrap();
        record(
            &connection,
            "pinned.example",
            "unfranked_in_franked_room",
            "wrong",
            0,
            1,
        )
        .unwrap();
        for i in 1..MAX_OBSERVED_DOMAINS {
            let at = u64::try_from(i).unwrap();
            record(
                &connection,
                &format!("d{i}.example"),
                "unfranked_in_franked_room",
                "wrong",
                at,
                1,
            )
            .unwrap()
            .unwrap();
        }
        record(
            &connection,
            "new.example",
            "unfranked_in_franked_room",
            "wrong",
            5_000,
            1,
        )
        .unwrap()
        .unwrap();
        let peers: BTreeSet<String> = rows(&connection)
            .unwrap()
            .into_iter()
            .map(|r| r.peer)
            .collect();
        assert_eq!(peers.len(), MAX_OBSERVED_DOMAINS);
        assert!(peers.contains("pinned.example"), "the oldest, but pinned");
        assert!(!peers.contains("d1.example"), "the oldest not pinned went");
        assert!(peers.contains("new.example"));

        connection
            .execute("DELETE FROM peer_observation", [])
            .unwrap();
        for i in 0..MAX_OBSERVED_DOMAINS {
            record(
                &connection,
                &format!("p{i}.example"),
                PIN_KIND,
                PIN_CLASS,
                0,
                1,
            )
            .unwrap()
            .unwrap();
        }
        assert_eq!(
            record(&connection, "late.example", PIN_KIND, PIN_CLASS, 1, 1).unwrap(),
            None
        );
    }

    /// Ten thousand unfranked messages from one domain are one row and
    /// one new line; the downgrade after a pin is logged at once.
    #[test]
    fn ten_thousand_are_one_row_and_a_downgrade_is_logged_at_once() {
        let connection = database();
        let mut peers = Peers::open(&connection).unwrap();
        let captured = mimid_telemetry::logging::testing::lines(|| {
            for _ in 0..10_000 {
                peers.observe(
                    &connection,
                    "noisy.example",
                    Kind::UnfrankedInFrankedRoom,
                    Class::Wrong,
                    "mimi://hub.example/r/x",
                );
            }
            peers.pin(&connection, "noisy.example");
            peers.observe(
                &connection,
                "noisy.example",
                Kind::UnfrankedInFrankedRoom,
                Class::Downgrade,
                "mimi://hub.example/r/x",
            );
        });
        let lines: Vec<_> = captured
            .iter()
            .filter(|line| line["event"] == "peer_deviation")
            .collect();
        assert_eq!(lines.len(), 2, "{captured:?}");
        assert_eq!(lines[0]["fields"]["new"], true);
        assert_eq!(lines[0]["fields"]["class"], "wrong");
        assert_eq!(lines[1]["level"], "WARN");
        assert_eq!(lines[1]["fields"]["class"], "downgrade");
        assert_eq!(lines[1]["fields"]["new"], false);
        let rows = rows(&connection).unwrap();
        assert_eq!(rows.len(), 2, "one observation row and one pin");
    }
}
