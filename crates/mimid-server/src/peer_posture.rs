//! Peer posture (docs/design/peer-posture.md; decision mimid-1wgh.371):
//! how strictly the hub treats each peer's unfranked messages, following
//! what the peer has shown it does, and the log of what peers do that is
//! surprising or wrong. INVENTED, NOT FROM SPEC.
//!
//! Each peer has a franking mode ([`FrankingMode`]): `[franking] default`,
//! `learn` unless the operator says otherwise, or its own
//! `[franking.peers."<domain>"] mode`. A peer whose submitMessage carries a
//! `frank_aad` item that decodes is **pinned**: its clients frank. Under
//! `learn`, an unfranked message in a franked room is accepted from a peer
//! not pinned and refused from a pinned one, a *downgrade*; `require`
//! refuses it, `allow` accepts it. Every one is observed, class *wrong* or
//! *downgrade* (§4). This provider's own domain is held to `require` and
//! never observed: its agents always frank.
//!
//! An observation ([`PeerPosture::observe`]) is counted at once
//! (`mimid.peer_deviations`, labelled by peer for a configured peer), and
//! when a line is due ([`mimid_telemetry::peer_deviation::Deviations`]: the
//! first of a (peer, kind) in the process, then one a window) it is written
//! to the `peer_observation` table with the count since its last line and
//! logged as `peer_deviation`, INFO or WARN by class (§5). So a peer that
//! sends ten thousand of one kind writes one row, a line a window and an
//! update a window, not ten thousand. A pin is written once, the first
//! time it is seen in the process.
//!
//! The table holds at most [`crate::store::MAX_OBSERVED_PEERS`] peers,
//! and a provider with a DNS key can be anyone. One slot per configured
//! peer is kept from strangers, and a configured peer takes a stranger's
//! slot when the table is full, so a stranger cannot fill it and lose an
//! honest configured peer's pin across a restart (bead mimid-hehk.63).
//!
//! `mimid admin peers` reads the table with each peer's mode; `mimid admin
//! peers forget <domain> [<kind>]` clears rows, a pin included
//! ([`PeerPosture::forget`]).
//!
//! # Limitations
//!
//! - The pins the hub decides by are in memory, loaded from the table at
//!   start and changed by [`PeerPosture::pin`] and [`PeerPosture::forget`].
//!   A row written or deleted with `mimid admin danger sql` is read at the
//!   next start (or the next `forget` of that peer).
//! - The observations counted between two lines of a (peer, kind) reach
//!   the table with the next line: a process that stops first loses them
//!   from the table, not from the counter.
//! - A pin is trust on first use: a peer that has never franked is let in
//!   by `learn` exactly as by `allow` (§4.2).
//! - The `unfranked_peers` key of mimid-dcha is read for one release as
//!   mode `allow` for each listed peer, with a WARN at start
//!   (`franking_legacy_key`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use mimid_telemetry::peer_deviation::{Class, Deviations, Kind, PeerLabel};
use serde::Deserialize;

use crate::config::Domain;
use crate::hub::Clock;
use crate::store::{PeerObservation, Store, StoreError};

/// The `kind` of a pin's row: the peer's clients were seen franking
/// (§4.1). INVENTED, NOT FROM SPEC: the note names no kind for it.
pub const PIN_KIND: &str = "franks";

/// The `class` of a pin's row.
pub const PIN_CLASS: &str = "pin";

/// How many (peer, kind) windows the log keeps. INVENTED VALUE, NOT FROM
/// SPEC: the table's peer bound times the catalogue.
const MAX_WINDOWS: usize = crate::store::MAX_OBSERVED_PEERS * Kind::ALL.len();

/// A peer's franking mode (§4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum FrankingMode {
    /// An unfranked message in a franked room is refused (decision
    /// mimid-1wgh.6.3's rule, and mimi-protocol #169's).
    Require,
    /// Accepted from a peer not pinned, refused from a pinned one.
    #[default]
    Learn,
    /// Accepted, pinned or not.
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

/// `[franking]` in the configuration file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrankingConfig {
    /// The mode of a peer with none of its own; `learn` by default.
    #[serde(default)]
    pub default: FrankingMode,
    /// `[franking.peers."<domain>"]`: a peer's own mode.
    #[serde(default)]
    pub peers: BTreeMap<Domain, PeerFranking>,
}

/// `[franking.peers."<domain>"]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerFranking {
    /// The peer's mode.
    pub mode: FrankingMode,
}

/// What to do with an unfranked message in a franked room from a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unfranked {
    /// Whether it is accepted, delivered unfranked.
    pub accepted: bool,
    /// The class of its observation: *wrong*, or *downgrade* from a pinned
    /// peer under `learn`.
    pub class: Class,
}

/// A peer's rows with its mode and whether it is pinned, for `mimid admin
/// peers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerView {
    /// The peer's domain.
    pub peer: String,
    /// Its franking mode.
    pub mode: FrankingMode,
    /// Whether its clients were seen franking.
    pub pinned: bool,
    /// Its rows, the pin's among them.
    pub rows: Vec<PeerObservation>,
}

/// The posture and the log, shared by the hub, the follower and the
/// peer client.
pub struct PeerPosture {
    store: Store,
    own: Domain,
    clock: Arc<dyn Clock>,
    default: FrankingMode,
    modes: BTreeMap<Domain, FrankingMode>,
    pins: Mutex<BTreeSet<String>>,
    /// The peers whose observation rows are always kept: the operator's
    /// configured peers, so a stranger cannot fill the table and lose
    /// one's franking pin (bead mimid-hehk.63).
    reserved: BTreeSet<String>,
    deviations: Deviations,
}

impl std::fmt::Debug for PeerPosture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerPosture")
            .field("own", &self.own)
            .field("default", &self.default)
            .field("modes", &self.modes)
            .finish_non_exhaustive()
    }
}

impl PeerPosture {
    /// The posture of the provider `own` over `store`, with `franking`'s
    /// modes, each of `legacy_allow` (`unfranked_peers`) as `allow` unless
    /// `franking` names it, and the pins the table holds. `configured` are
    /// the operator's peers: the counter's `peer` label takes their names
    /// and no other, and their observation rows are reserved in the
    /// table, along with those of peers `franking` or `legacy_allow`
    /// names.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the pins cannot be read.
    pub async fn open(
        store: Store,
        own: Domain,
        clock: Arc<dyn Clock>,
        franking: &FrankingConfig,
        legacy_allow: &[Domain],
        configured: BTreeSet<String>,
    ) -> Result<Self, StoreError> {
        let mut modes: BTreeMap<Domain, FrankingMode> = legacy_allow
            .iter()
            .map(|peer| (peer.clone(), FrankingMode::Allow))
            .collect();
        modes.extend(
            franking
                .peers
                .iter()
                .map(|(peer, setting)| (peer.clone(), setting.mode)),
        );
        let pins = store.peers_observed(PIN_KIND).await?.into_iter().collect();
        // Configured peers keep their rows even when the table is full:
        // a stranger's rows go first, so an honest peer's franking pin
        // survives a restart (bead mimid-hehk.63).
        let reserved: BTreeSet<String> = configured
            .iter()
            .cloned()
            .chain(modes.keys().map(|peer| peer.as_str().to_owned()))
            .collect();
        Ok(Self {
            store,
            own,
            clock,
            default: franking.default,
            modes,
            pins: Mutex::new(pins),
            reserved,
            deviations: Deviations::new(PeerLabel::Configured(configured), MAX_WINDOWS),
        })
    }

    /// [`PeerPosture::open`] with the defaults: every peer `learn`.
    ///
    /// # Errors
    ///
    /// As [`PeerPosture::open`].
    pub async fn open_default(
        store: Store,
        own: Domain,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StoreError> {
        Self::open(
            store,
            own,
            clock,
            &FrankingConfig::default(),
            &[],
            BTreeSet::new(),
        )
        .await
    }

    /// `peer`'s franking mode: [`FrankingMode::Require`] for this
    /// provider's own domain.
    #[must_use]
    pub fn mode(&self, peer: &Domain) -> FrankingMode {
        if *peer == self.own {
            return FrankingMode::Require;
        }
        self.modes.get(peer).copied().unwrap_or(self.default)
    }

    /// Whether `peer`'s clients were seen franking.
    #[must_use]
    pub fn is_pinned(&self, peer: &Domain) -> bool {
        lock(&self.pins).contains(peer.as_str())
    }

    /// What to do with an unfranked message in a franked room from `peer`
    /// (§4's table).
    #[must_use]
    pub fn unfranked(&self, peer: &Domain) -> Unfranked {
        let pinned = self.is_pinned(peer);
        match self.mode(peer) {
            FrankingMode::Require => Unfranked {
                accepted: false,
                class: Class::Wrong,
            },
            FrankingMode::Learn if pinned => Unfranked {
                accepted: false,
                class: Class::Downgrade,
            },
            FrankingMode::Learn | FrankingMode::Allow => Unfranked {
                accepted: true,
                class: Class::Wrong,
            },
        }
    }

    /// Pins `peer`: its clients frank (§4.1). Written to the table the
    /// first time in the process; never for this provider's own domain.
    pub async fn pin(&self, peer: &Domain) {
        if *peer == self.own || !lock(&self.pins).insert(peer.as_str().to_owned()) {
            return;
        }
        // The next unfranked message is a downgrade, and is logged at
        // once whatever the window of the earlier ones (§8).
        self.deviations
            .forget(peer.as_str(), Some(Kind::UnfrankedInFrankedRoom));
        let now = self.clock.now_ms();
        match self
            .store
            .record_peer_observation(peer.as_str(), PIN_KIND, PIN_CLASS, now, 1, &self.reserved)
            .await
        {
            Ok(Some(_)) => tracing::info!(
                name: "peer_pinned",
                peer = %peer,
                "a peer's clients were seen franking; its unfranked messages are now \
                 refused under learn"
            ),
            Ok(None) => tracing::warn!(
                name: "peer_observation_full",
                peer = %peer,
                "the peer table is full; the pin is kept in memory only"
            ),
            Err(error) => tracing::warn!(
                name: "peer_observation_failed",
                peer = %peer,
                error = &error as &dyn std::error::Error,
                "the pin could not be written; it is kept in memory only"
            ),
        }
    }

    /// Observes `peer` doing `kind`, of class `class`, in `room_id` if
    /// there is one: counted, written and logged as the module
    /// documentation says. Never for this provider's own domain. A store
    /// failure is logged and does not fail the caller.
    pub async fn observe(&self, peer: &Domain, kind: Kind, class: Class, room_id: Option<&str>) {
        if *peer == self.own {
            return;
        }
        let Some(suppressed) = self.deviations.observe(peer.as_str(), kind, class) else {
            return;
        };
        let now = self.clock.now_ms();
        let recorded = match self
            .store
            .record_peer_observation(
                peer.as_str(),
                kind.name(),
                class.as_str(),
                now,
                suppressed.saturating_add(1),
                &self.reserved,
            )
            .await
        {
            Ok(recorded) => recorded,
            Err(error) => {
                tracing::warn!(
                    name: "peer_observation_failed",
                    peer = %peer,
                    kind = kind.name(),
                    error = &error as &dyn std::error::Error,
                    "a peer observation could not be written"
                );
                None
            }
        };
        if kind.is_logged() {
            log_deviation(
                peer.as_str(),
                kind,
                class,
                recorded.is_some_and(|r| r.new),
                recorded.map(|r| r.count),
                suppressed,
                room_id,
            );
        }
    }

    /// Clears `peer`'s rows of `kind`, or all of them with `None`, a pin
    /// included; returns how many went.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the table cannot be written.
    pub async fn forget(&self, peer: &str, kind: Option<&str>) -> Result<u64, StoreError> {
        let removed = self.store.forget_peer_observations(peer, kind).await?;
        if kind.is_none_or(|kind| kind == PIN_KIND) {
            lock(&self.pins).remove(peer);
        }
        match kind {
            None => self.deviations.forget(peer, None),
            Some(name) => {
                if let Some(kind) = Kind::from_name(name) {
                    self.deviations.forget(peer, Some(kind));
                }
            }
        }
        tracing::info!(
            name: "peer_forgotten",
            peer,
            kind = kind.unwrap_or("*"),
            removed,
            "peer observations forgotten"
        );
        Ok(removed)
    }

    /// Every peer with a row, a configured mode or a pin, with its mode.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the table cannot be read.
    pub async fn view(&self) -> Result<Vec<PeerView>, StoreError> {
        let mut by_peer: BTreeMap<String, Vec<PeerObservation>> = BTreeMap::new();
        for row in self.store.peer_observations().await? {
            by_peer.entry(row.peer.clone()).or_default().push(row);
        }
        for peer in self.modes.keys() {
            by_peer.entry(peer.as_str().to_owned()).or_default();
        }
        for peer in lock(&self.pins).iter() {
            by_peer.entry(peer.clone()).or_default();
        }
        Ok(by_peer
            .into_iter()
            .map(|(peer, rows)| {
                let domain = Domain::try_from(peer.clone()).ok();
                PeerView {
                    mode: domain.as_ref().map_or(self.default, |d| self.mode(d)),
                    pinned: lock(&self.pins).contains(&peer),
                    peer,
                    rows,
                }
            })
            .collect())
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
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
    room_id: Option<&str>,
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
            "a peer did something wrong"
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
            "a peer did something surprising"
        );
    }
}

/// Warns that `unfranked_peers` (mimid-server) is read as mode `allow` for
/// each listed peer, naming the replacement; nothing when it is empty.
pub fn warn_legacy(peers: &[Domain]) {
    if !peers.is_empty() {
        let peers: Vec<&str> = peers.iter().map(Domain::as_str).collect();
        tracing::warn!(
            name: "franking_legacy_key",
            key = "unfranked_peers",
            ?peers,
            "unfranked_peers is read as [franking.peers.\"<domain>\"] mode = \"allow\" for \
             each listed peer, for one release; set that instead"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hub::SystemClock;

    fn domain(name: &str) -> Domain {
        Domain::try_from(name.to_owned()).unwrap()
    }

    async fn posture(
        dir: &tempfile::TempDir,
        franking: &FrankingConfig,
        legacy: &[Domain],
    ) -> PeerPosture {
        posture_for(dir, franking, legacy, BTreeSet::new()).await
    }

    async fn posture_for(
        dir: &tempfile::TempDir,
        franking: &FrankingConfig,
        legacy: &[Domain],
        configured: BTreeSet<String>,
    ) -> PeerPosture {
        let store = Store::open(&dir.path().join("db.sqlite"), &domain("hub.example"))
            .await
            .unwrap();
        PeerPosture::open(
            store,
            domain("hub.example"),
            Arc::new(SystemClock),
            franking,
            legacy,
            configured,
        )
        .await
        .unwrap()
    }

    /// §4's table: `learn` accepts until the peer is pinned, then refuses
    /// as a downgrade; `require` refuses; `allow` accepts, pinned or not;
    /// this provider's own domain is held to `require` and never pinned.
    #[tokio::test]
    async fn the_modes_follow_the_table() {
        let dir = tempfile::tempdir().unwrap();
        let mut franking = FrankingConfig::default();
        franking.peers.insert(
            domain("strict.example"),
            PeerFranking {
                mode: FrankingMode::Require,
            },
        );
        let p = posture(&dir, &franking, &[domain("old.example")]).await;
        let learn = domain("peer.example");
        let accepted = |class| Unfranked {
            accepted: true,
            class,
        };
        let refused = |class| Unfranked {
            accepted: false,
            class,
        };
        assert_eq!(p.unfranked(&learn), accepted(Class::Wrong));
        p.pin(&learn).await;
        assert_eq!(p.unfranked(&learn), refused(Class::Downgrade));
        assert_eq!(
            p.unfranked(&domain("strict.example")),
            refused(Class::Wrong)
        );
        let allow = domain("old.example");
        assert_eq!(
            p.mode(&allow),
            FrankingMode::Allow,
            "unfranked_peers is allow"
        );
        p.pin(&allow).await;
        assert_eq!(p.unfranked(&allow), accepted(Class::Wrong));
        let own = domain("hub.example");
        p.pin(&own).await;
        assert!(!p.is_pinned(&own));
        assert_eq!(p.unfranked(&own), refused(Class::Wrong));
    }

    /// A pin survives a restart, and `forget` clears it, in memory and in
    /// the table.
    #[tokio::test]
    async fn a_pin_survives_a_restart_and_forget_clears_it() {
        let dir = tempfile::tempdir().unwrap();
        let peer = domain("peer.example");
        {
            let p = posture(&dir, &FrankingConfig::default(), &[]).await;
            p.pin(&peer).await;
        }
        let p = posture(&dir, &FrankingConfig::default(), &[]).await;
        assert!(p.is_pinned(&peer), "read back from the table");
        assert_eq!(p.forget("peer.example", Some(PIN_KIND)).await.unwrap(), 1);
        assert!(!p.is_pinned(&peer));
        assert!(p.unfranked(&peer).accepted);
        let p = posture(&dir, &FrankingConfig::default(), &[]).await;
        assert!(!p.is_pinned(&peer), "gone from the table too");
    }

    /// A configured peer's pin is written even when strangers fill the
    /// table, so it survives a restart.
    #[tokio::test]
    async fn a_configured_peers_pin_survives_a_table_full_of_strangers() {
        let dir = tempfile::tempdir().unwrap();
        let honest = domain("honest.example");
        {
            let store =
                Store::open_without_fsync(&dir.path().join("db.sqlite"), &domain("hub.example"))
                    .await
                    .unwrap();
            for i in 0..crate::store::MAX_OBSERVED_PEERS {
                store
                    .record_peer_observation(
                        &format!("p{i}.example"),
                        "franks",
                        "pin",
                        1,
                        1,
                        &BTreeSet::new(),
                    )
                    .await
                    .unwrap()
                    .unwrap();
            }
        }
        let configured: BTreeSet<String> = [honest.as_str().to_owned()].into();
        let p = posture_for(&dir, &FrankingConfig::default(), &[], configured.clone()).await;
        p.pin(&honest).await;
        assert!(p.is_pinned(&honest));
        // Restart: read the pin back from the table.
        let p = posture_for(&dir, &FrankingConfig::default(), &[], configured).await;
        assert!(
            p.is_pinned(&honest),
            "the pin was written despite the full table"
        );
    }

    /// Ten thousand unfranked messages from one peer write one row, and
    /// the first is new.
    #[tokio::test]
    async fn ten_thousand_observations_are_one_row() {
        let dir = tempfile::tempdir().unwrap();
        let p = posture(&dir, &FrankingConfig::default(), &[]).await;
        let peer = domain("noisy.example");
        for _ in 0..10_000 {
            p.observe(&peer, Kind::UnfrankedInFrankedRoom, Class::Wrong, None)
                .await;
        }
        let view = p.view().await.unwrap();
        assert_eq!(view.len(), 1);
        assert_eq!(view[0].rows.len(), 1);
        assert_eq!(
            view[0].rows[0].count, 1,
            "the rest wait for the next line, a window later"
        );
    }

    /// The first observation of a (peer, kind) is logged with `new`, WARN
    /// for *wrong* and INFO for *surprising*; a second within the window
    /// is not logged; another peer's same kind is logged at once.
    #[test]
    fn the_first_of_a_peer_and_kind_is_logged_as_new() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let p = rt.block_on(posture(&dir, &FrankingConfig::default(), &[]));
        let (a, b) = (domain("a.example"), domain("b.example"));
        let captured = mimid_telemetry::logging::testing::lines(|| {
            rt.block_on(async {
                let kind = Kind::UnfrankedInFrankedRoom;
                p.observe(&a, kind, Class::Wrong, Some("mimi://hub.example/r/x"))
                    .await;
                p.observe(&a, kind, Class::Wrong, None).await;
                p.observe(&b, kind, Class::Wrong, None).await;
                p.observe(
                    &a,
                    Kind::ConsentGrantedWithoutUpdate,
                    Class::Surprising,
                    None,
                )
                .await;
                p.observe(&a, Kind::RefusedMalformed, Class::Wrong, None)
                    .await;
            });
        });
        let lines: Vec<_> = captured
            .iter()
            .filter(|line| line["event"] == "peer_deviation")
            .collect();
        assert_eq!(lines.len(), 3, "{captured:?}");
        assert_eq!(lines[0]["level"], "WARN");
        assert_eq!(lines[0]["fields"]["peer"], "a.example");
        assert_eq!(lines[0]["fields"]["kind"], "unfranked_in_franked_room");
        assert_eq!(lines[0]["fields"]["class"], "wrong");
        assert_eq!(lines[0]["fields"]["new"], true);
        assert_eq!(lines[0]["fields"]["count"], 1);
        assert_eq!(lines[0]["fields"]["room_id"], "mimi://hub.example/r/x");
        assert_eq!(lines[1]["fields"]["peer"], "b.example");
        assert_eq!(lines[1]["fields"]["new"], true);
        assert_eq!(lines[2]["level"], "INFO");
        assert_eq!(lines[2]["fields"]["kind"], "consent_granted_without_update");
        let rows = rt.block_on(p.view()).unwrap();
        assert!(
            rows[0]
                .rows
                .iter()
                .any(|row| row.kind == "refused_malformed"),
            "refused_malformed is written, not logged"
        );
    }

    /// The configuration's shape: `[franking] default` and per-peer modes,
    /// `learn` when absent, unknown keys refused.
    #[test]
    fn the_configuration_parses() {
        let config: FrankingConfig =
            toml::from_str("default = \"require\"\n[peers.\"peer.example\"]\nmode = \"allow\"\n")
                .unwrap();
        assert_eq!(config.default, FrankingMode::Require);
        assert_eq!(
            config.peers[&domain("peer.example")].mode,
            FrankingMode::Allow
        );
        let empty: FrankingConfig = toml::from_str("").unwrap();
        assert_eq!(empty.default, FrankingMode::Learn);
        assert!(toml::from_str::<FrankingConfig>("default = \"sometimes\"").is_err());
        assert!(toml::from_str::<FrankingConfig>("strict = true").is_err());
    }
}
