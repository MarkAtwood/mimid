//! The room catalogue (docs/design/room-catalogue.md, bead mimid-7n7n.41):
//! every room the user has met, from the rooms they are in that are
//! discoverable, the room URIs in the messages they receive, and the
//! invites they declined or that lapsed, and the rooms they asked to look
//! up.
//!
//! [`scan`] finds room URIs in message text (§3.2), `sources` records
//! what a sync, a declined invite and an invite that cannot be joined
//! show (§3.1 to §3.3), and `lookup` asks a room's hub about it when the
//! user asks (§5), recording a room it did not hold (§3.5). [`Catalogue`] holds
//! the rooms met (§4): for each, its [`CatalogueRoom`], its
//! [`Sighting`]s and at most one [`CatalogueDetails`], kept in
//! [`crate::State::catalogue`] and saved in three tables of
//! `mimid.sqlite` ([`crate::db`]), so a sync's sightings commit with the
//! messages they came from. The Store reads it with
//! [`crate::Store::catalogue`] and [`crate::Store::catalogue_room`] and
//! publishes [`crate::Change::CatalogueChanged`] when a room's entry
//! changes.
//!
//! Strictly append-only (Mark, Q4; decision mimid-1wgh.312): a sighting
//! is never changed, and deleting, retracting, expiring or burning the
//! message it came from leaves it, `message` key and all. That departs
//! from mimi-content-10 §4.1, which says an expired message SHOULD be
//! "locally deleted and disregarded": the message is deleted, the link
//! it carried is not disregarded. Only the bounds below and
//! [`Catalogue::forget`] delete anything, and they delete whole rows.
//!
//! The bounds (§4.4), each enforced as a row is added:
//!
//! - [`MAX_SIGHTINGS_PER_ROOM`] per room: the earliest is kept always,
//!   and past it the earliest of the others goes (decisions
//!   mimid-1wgh.308, mimid-1wgh.331);
//! - [`MAX_CATALOGUE_ROOMS`] rooms: past it the room with the oldest
//!   `last_met` that the user is not in goes, with its sightings and
//!   details; a room the user is in never goes, and a new room is refused
//!   when every room held is one the user is in (decisions
//!   mimid-1wgh.309, mimid-1wgh.331);
//! - [`MAX_DETAILS_PER_ROOM`] details row per room, the latest (decision
//!   mimid-1wgh.310);
//! - names at [`MAX_CATALOGUE_NAME`] and subjects and descriptions at
//!   [`MAX_CATALOGUE_TEXT`] octets, cut on a character boundary (decision
//!   mimid-1wgh.311).
//!
//! # Limitations
//!
//! - A room the user asks to look up ([`crate::Store::lookup_room`],
//!   `lookup`, §5) or to join ([`crate::Store::join_catalogue_room`])
//!   that the catalogue does not hold is recorded, with a
//!   [`SightingKind::Requested`] sighting, only when the look-up returns
//!   the room's details or the join succeeds (decisions mimid-1wgh.338
//!   item 3, mimid-1wgh.339 item 3): a refusal of it is not kept, so
//!   §5.1 rule 3 does not hold back a retry, and the catalogue has no
//!   record that the room was asked about.
//! - The sources (`sources`, §3.1 to §3.3) record what this device
//!   receives: a room met only on another of the user's devices is not
//!   here.
//! - The whole catalogue is held in memory, as every other record is.
//! - The catalogue is this device's: another device of the user's has
//!   its own (§11 item 11).
//! - See [`scan`] for what the recognizer misses.

use std::collections::{BTreeMap, BTreeSet};

use crate::record::{CatalogueDetails, CatalogueRoom, DetailsRecord, Key, Sighting, SightingKind};

mod lookup;
pub mod scan;
mod sources;

pub(crate) use sources::{seconds, sight, sight_links, welcome_unusable};

/// The most sightings a catalogue room keeps. INVENTED, NOT FROM SPEC:
/// decision mimid-1wgh.308.
pub const MAX_SIGHTINGS_PER_ROOM: usize = 16;

/// The most rooms the catalogue holds. INVENTED, NOT FROM SPEC: decision
/// mimid-1wgh.309.
pub const MAX_CATALOGUE_ROOMS: usize = 1024;

/// The most details rows a catalogue room keeps: the latest. INVENTED,
/// NOT FROM SPEC: decision mimid-1wgh.310.
pub const MAX_DETAILS_PER_ROOM: usize = 1;

/// The longest subject or description kept, in octets. INVENTED, NOT
/// FROM SPEC: decision mimid-1wgh.311.
pub const MAX_CATALOGUE_TEXT: usize = 1024;

/// The longest room name kept, in octets: the cap `Agent::host_room` puts
/// on `room_name`. Decision mimid-1wgh.311.
pub const MAX_CATALOGUE_NAME: usize = 255;

/// The most open-join target roles a details row keeps. INVENTED, NOT
/// FROM SPEC: decision mimid-1wgh.331.
pub const MAX_CATALOGUE_TARGET_ROLES: usize = 16;

/// One catalogue room's rows as one record: what the front-end protocol
/// carries of it, as a `Catalogue` record whose image is this form's JSON
/// (docs/design/room-catalogue.md §6.3; decision mimid-1wgh.345 item 2),
/// and what a front end outside the process puts in its own
/// [`Catalogue`] ([`Catalogue::put`]).
///
/// Unlike [`CatalogueEntry`] it does not say whether the user is in the
/// room: that follows from the Room records, which the front end holds as
/// well ([`crate::State::catalogue_entries`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogueRecord {
    /// The room row.
    pub room: CatalogueRoom,
    /// Its sightings, earliest first.
    pub sightings: Vec<Sighting>,
    /// Its details row, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<CatalogueDetails>,
}

impl From<CatalogueEntry> for CatalogueRecord {
    fn from(entry: CatalogueEntry) -> Self {
        Self {
            room: entry.room,
            sightings: entry.sightings,
            details: entry.details,
        }
    }
}

/// A sighting to add ([`Catalogue::add_sighting`]): a [`Sighting`]
/// without its row id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSighting {
    /// The room URI, in any spelling of a room URI.
    pub uri: String,
    /// How the room was met.
    pub kind: SightingKind,
    /// When, in seconds since the UNIX epoch.
    pub at: u64,
    /// Who showed it ([`Sighting::by`]).
    pub by: Option<String>,
    /// The message's store key ([`Sighting::message`]).
    pub message: Option<Key>,
    /// The room name the source carried; cut to [`MAX_CATALOGUE_NAME`].
    pub name: Option<String>,
}

/// What [`Catalogue::add_sighting`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Added {
    /// The room is new to the catalogue; `evicted` is the room that went
    /// to make space for it, if one did.
    NewRoom {
        /// The room URI, normalized.
        uri: String,
        /// The room evicted.
        evicted: Option<String>,
    },
    /// The room was held, and the sighting is kept.
    Sighting {
        /// The room URI, normalized.
        uri: String,
    },
    /// Nothing changed: the room holds this sighting already, or it is
    /// earlier than every sighting kept but the first, past
    /// [`MAX_SIGHTINGS_PER_ROOM`].
    Unchanged,
}

/// Why the catalogue refused a sighting or details.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Refused {
    /// The URI is not a room URI ([`scan::room_uri`]).
    #[error("not a room URI")]
    NotARoomUri,
    /// The catalogue holds [`MAX_CATALOGUE_ROOMS`] rooms, every one a
    /// room the user is in.
    #[error("the catalogue holds {MAX_CATALOGUE_ROOMS} rooms the user is in")]
    Full,
    /// Details of a room the catalogue does not hold.
    #[error("no such catalogue room")]
    NoSuchRoom,
    /// A refusal's details with an epoch other than 0.
    #[error("a refusal's epoch is not 0")]
    RefusalEpoch,
}

/// One catalogue room and all it holds, as [`crate::Store::catalogue`]
/// gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CatalogueEntry {
    /// The room.
    pub room: CatalogueRoom,
    /// Its sightings, earliest first.
    pub sightings: Vec<Sighting>,
    /// Its latest details, if any.
    pub details: Option<CatalogueDetails>,
    /// Whether the user is in the room now (a room record of it that is
    /// active or leaving): a front end shows it as a joined room, from
    /// the room record (§4.3).
    pub joined: bool,
}

/// One room's rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) room: CatalogueRoom,
    /// Earliest first, by [`order`].
    pub(crate) sightings: Vec<Sighting>,
    pub(crate) details: Option<CatalogueDetails>,
}

/// The rooms the user has met (see the module documentation).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalogue {
    entries: BTreeMap<String, Entry>,
    /// The next sighting's row id.
    next_id: u64,
}

/// The order sightings are kept in and trimmed by: time, then every
/// field but the row id, so the same sightings in any order of arrival
/// leave the same rows (decision mimid-1wgh.331).
fn order(s: &Sighting) -> impl Ord + '_ {
    (s.at, s.kind, &s.by, &s.message, &s.name)
}

/// `text` cut to at most `max` octets, on a character boundary.
pub(crate) fn cut(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

impl Catalogue {
    /// How many rooms it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it holds no room.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The room URIs it holds, in order.
    pub fn uris(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// Whether a room it does not hold could be added: it holds fewer
    /// than [`MAX_CATALOGUE_ROOMS`] rooms, or one that `joined` (as for
    /// [`Catalogue::add_sighting`]) does not hold, which would be evicted.
    pub(crate) fn can_take(&self, joined: &BTreeSet<String>) -> bool {
        self.entries.len() < MAX_CATALOGUE_ROOMS || self.entries.keys().any(|u| !joined.contains(u))
    }

    /// Adds `new` to the catalogue, making its room if it is new, within
    /// the bounds of the module documentation. `joined` holds the room
    /// URIs the user is in, normalized as [`scan::room_uri`] gives them;
    /// none of them is evicted.
    ///
    /// # Errors
    ///
    /// [`Refused::NotARoomUri`] and [`Refused::Full`]; nothing is then
    /// changed.
    pub fn add_sighting(
        &mut self,
        new: NewSighting,
        joined: &BTreeSet<String>,
    ) -> Result<Added, Refused> {
        let uri = scan::room_uri(&new.uri).ok_or(Refused::NotARoomUri)?;
        let sighting = Sighting {
            id: self.next_id,
            uri: uri.clone(),
            kind: new.kind,
            at: new.at,
            by: new.by,
            message: new.message,
            name: new.name.map(|n| cut(n, MAX_CATALOGUE_NAME)),
        };
        if let Some(entry) = self.entries.get_mut(&uri) {
            let at = entry
                .sightings
                .partition_point(|s| order(s) < order(&sighting));
            if entry.sightings.iter().any(|s| order(s) == order(&sighting)) {
                return Ok(Added::Unchanged);
            }
            entry.sightings.insert(at, sighting);
            if entry.sightings.len() > MAX_SIGHTINGS_PER_ROOM {
                // The earliest is kept; the earliest of the others goes.
                let gone = entry.sightings.remove(1);
                if gone.id == self.next_id {
                    return Ok(Added::Unchanged);
                }
            }
            self.next_id += 1;
            entry.room.first_met = entry.sightings[0].at;
            entry.room.last_met = entry.sightings[entry.sightings.len() - 1].at;
            return Ok(Added::Sighting { uri });
        }
        let mut evicted = None;
        if self.entries.len() >= MAX_CATALOGUE_ROOMS {
            let victim = self
                .entries
                .iter()
                .filter(|(u, _)| !joined.contains(*u))
                .min_by_key(|(u, e)| (e.room.last_met, *u))
                .map(|(u, _)| u.clone())
                .ok_or(Refused::Full)?;
            self.entries.remove(&victim);
            evicted = Some(victim);
        }
        self.next_id += 1;
        self.entries.insert(
            uri.clone(),
            Entry {
                room: CatalogueRoom {
                    uri: uri.clone(),
                    first_met: sighting.at,
                    last_met: sighting.at,
                    ext: BTreeMap::new(),
                },
                sightings: vec![sighting],
                details: None,
            },
        );
        Ok(Added::NewRoom { uri, evicted })
    }

    /// Keeps `details` as room `details.uri`'s details, if they are newer
    /// than what it holds: a later epoch than the details held, or a
    /// refusal, or anything in place of a refusal. Details of the same
    /// epoch as those held change nothing: a row is immutable per (room,
    /// epoch). Texts are cut to their bounds. Returns whether anything
    /// changed.
    ///
    /// # Errors
    ///
    /// [`Refused::NotARoomUri`], [`Refused::NoSuchRoom`], and
    /// [`Refused::RefusalEpoch`]; nothing is then changed.
    pub fn write_details(&mut self, mut details: CatalogueDetails) -> Result<bool, Refused> {
        let uri = scan::room_uri(&details.uri).ok_or(Refused::NotARoomUri)?;
        let entry = self.entries.get_mut(&uri).ok_or(Refused::NoSuchRoom)?;
        details.uri = uri;
        match &mut details.record {
            DetailsRecord::Refused { .. } if details.epoch != 0 => {
                return Err(Refused::RefusalEpoch);
            }
            DetailsRecord::Refused { .. } => {}
            DetailsRecord::Room(facts) => {
                facts.room_name = facts.room_name.take().map(|t| cut(t, MAX_CATALOGUE_NAME));
                facts.room_subject = facts
                    .room_subject
                    .take()
                    .map(|t| cut(t, MAX_CATALOGUE_TEXT));
                facts.description = facts.description.take().map(|t| cut(t, MAX_CATALOGUE_TEXT));
                facts.open_join_targets.truncate(MAX_CATALOGUE_TARGET_ROLES);
            }
        }
        let newer = match &entry.details {
            None => true,
            Some(held) => match (&held.record, &details.record) {
                (DetailsRecord::Room(_), DetailsRecord::Room(_)) => details.epoch > held.epoch,
                _ => *held != details,
            },
        };
        if newer {
            entry.details = Some(details);
        }
        Ok(newer)
    }

    /// Deletes room `uri` (in any spelling) with its sightings and details
    /// (`forget-room`, §4.4); the next sighting brings it back as a new
    /// room. Returns the normalized URI if it was held.
    pub fn forget(&mut self, uri: &str) -> Option<String> {
        let uri = scan::room_uri(uri)?;
        self.entries.remove(&uri).map(|_| uri)
    }

    /// Puts `record`'s rows in place of those its room holds, as they
    /// came from the agent: what a front end outside the process does with
    /// a `Catalogue` record (decision mimid-1wgh.345). The rows are
    /// checked as a load checks the database's rows, and the
    /// room's front-end extensions held are kept, since the agent sends
    /// none.
    ///
    /// # Errors
    ///
    /// What is wrong, as text, for rows that break a rule or a bound, or
    /// a room that would be one past [`MAX_CATALOGUE_ROOMS`]; nothing is
    /// then changed.
    pub fn put(&mut self, record: CatalogueRecord) -> Result<(), String> {
        let uri = record.room.uri.clone();
        if !self.entries.contains_key(&uri) && self.entries.len() >= MAX_CATALOGUE_ROOMS {
            return Err(format!("more than {MAX_CATALOGUE_ROOMS} catalogue rooms"));
        }
        let one = Self::from_rows(
            vec![record.room],
            record.sightings,
            record.details.into_iter().collect(),
        )?;
        let Some(mut entry) = one.entries.into_values().next() else {
            return Err(format!("catalogue room {uri:?} was not read"));
        };
        if let Some(held) = self.entries.get(&uri) {
            entry.room.ext = held.room.ext.clone();
        }
        self.next_id = self.next_id.max(one.next_id);
        self.entries.insert(uri, entry);
        Ok(())
    }

    /// Room `uri`'s rows as one record, its front-end extensions left
    /// out: what the agent sends a front end outside the process.
    #[must_use]
    pub fn record(&self, uri: &str) -> Option<CatalogueRecord> {
        self.entries.get(uri).map(|e| CatalogueRecord {
            room: CatalogueRoom {
                ext: BTreeMap::new(),
                ..e.room.clone()
            },
            sightings: e.sightings.clone(),
            details: e.details.clone(),
        })
    }

    /// Sets front end `frontend`'s extension of room `uri`; returns
    /// whether the room is held.
    pub fn set_ext(&mut self, uri: &str, frontend: &str, value: serde_json::Value) -> bool {
        let Some(entry) = scan::room_uri(uri).and_then(|u| self.entries.get_mut(&u)) else {
            return false;
        };
        entry.room.ext.insert(frontend.to_owned(), value);
        true
    }

    /// Every room, in URI order, with `joined` the room URIs the user is
    /// in.
    #[must_use]
    pub fn entries(&self, joined: &BTreeSet<String>) -> Vec<CatalogueEntry> {
        self.entries
            .iter()
            .map(|(uri, e)| CatalogueEntry {
                room: e.room.clone(),
                sightings: e.sightings.clone(),
                details: e.details.clone(),
                joined: joined.contains(uri),
            })
            .collect()
    }

    /// Room `uri` (normalized), with `joined` the room URIs the user is
    /// in.
    #[must_use]
    pub fn entry(&self, uri: &str, joined: &BTreeSet<String>) -> Option<CatalogueEntry> {
        self.entries.get(uri).map(|e| CatalogueEntry {
            room: e.room.clone(),
            sightings: e.sightings.clone(),
            details: e.details.clone(),
            joined: joined.contains(uri),
        })
    }

    /// The sightings of room `uri` (normalized), earliest first, if it is
    /// held.
    pub(crate) fn sightings(&self, uri: &str) -> Option<&[Sighting]> {
        self.entries.get(uri).map(|e| e.sightings.as_slice())
    }

    /// The rows by room, for [`crate::db`].
    pub(crate) fn rows(&self) -> &BTreeMap<String, Entry> {
        &self.entries
    }

    /// A catalogue of `rooms`, `sightings` and `details` as read from the
    /// database, checked as strictly as the rules that wrote them: each
    /// room under its own normalized URI, each sighting and details row of
    /// a room held, no bound passed, `first_met` and `last_met` those of
    /// the sightings kept.
    ///
    /// # Errors
    ///
    /// What is wrong, as text.
    pub(crate) fn from_rows(
        rooms: Vec<CatalogueRoom>,
        sightings: Vec<Sighting>,
        details: Vec<CatalogueDetails>,
    ) -> Result<Self, String> {
        if rooms.len() > MAX_CATALOGUE_ROOMS {
            return Err(format!("more than {MAX_CATALOGUE_ROOMS} catalogue rooms"));
        }
        let mut entries = BTreeMap::new();
        for room in rooms {
            if scan::room_uri(&room.uri).as_deref() != Some(room.uri.as_str()) {
                return Err(format!(
                    "catalogue room {:?} is not a normalized room URI",
                    room.uri
                ));
            }
            entries.insert(
                room.uri.clone(),
                Entry {
                    room,
                    sightings: Vec::new(),
                    details: None,
                },
            );
        }
        let mut next_id = 0;
        let mut ids = BTreeSet::new();
        for s in sightings {
            if !ids.insert(s.id) {
                return Err(format!("catalogue sighting {} twice", s.id));
            }
            next_id = next_id.max(s.id.saturating_add(1));
            if s.name
                .as_ref()
                .is_some_and(|n| n.len() > MAX_CATALOGUE_NAME)
            {
                return Err(format!("catalogue sighting {}: name too long", s.id));
            }
            let entry = entries
                .get_mut(&s.uri)
                .ok_or_else(|| format!("catalogue sighting {} of a room not held", s.id))?;
            entry.sightings.push(s);
        }
        for d in details {
            let entry = entries
                .get_mut(&d.uri)
                .ok_or_else(|| format!("catalogue details of {:?}, a room not held", d.uri))?;
            if entry.details.is_some() {
                return Err(format!(
                    "more than {MAX_DETAILS_PER_ROOM} details row of {:?}",
                    d.uri
                ));
            }
            match &d.record {
                DetailsRecord::Refused { .. } if d.epoch != 0 => {
                    return Err(format!(
                        "catalogue details of {:?}: a refusal's epoch",
                        d.uri
                    ));
                }
                DetailsRecord::Room(f)
                    if f.room_name
                        .as_ref()
                        .is_some_and(|t| t.len() > MAX_CATALOGUE_NAME)
                        || f.room_subject
                            .as_ref()
                            .is_some_and(|t| t.len() > MAX_CATALOGUE_TEXT)
                        || f.description
                            .as_ref()
                            .is_some_and(|t| t.len() > MAX_CATALOGUE_TEXT)
                        || f.open_join_targets.len() > MAX_CATALOGUE_TARGET_ROLES =>
                {
                    return Err(format!("catalogue details of {:?} past a bound", d.uri));
                }
                _ => {}
            }
            entry.details = Some(d);
        }
        for (uri, entry) in &mut entries {
            entry.sightings.sort_by(|a, b| order(a).cmp(&order(b)));
            let (Some(first), Some(last)) = (entry.sightings.first(), entry.sightings.last())
            else {
                return Err(format!("catalogue room {uri:?} has no sighting"));
            };
            if entry.sightings.len() > MAX_SIGHTINGS_PER_ROOM {
                return Err(format!(
                    "catalogue room {uri:?} has more than {MAX_SIGHTINGS_PER_ROOM} sightings"
                ));
            }
            if entry.room.first_met != first.at || entry.room.last_met != last.at {
                return Err(format!(
                    "catalogue room {uri:?}: first or last met is not its sightings'"
                ));
            }
        }
        Ok(Self { entries, next_id })
    }
}

impl crate::Store {
    /// Every catalogue room, in URI order, each with whether the user is
    /// in it now.
    #[must_use]
    pub fn catalogue(&self) -> Vec<CatalogueEntry> {
        self.state().catalogue_entries()
    }

    /// Catalogue room `uri`, in any spelling, if the catalogue holds it.
    #[must_use]
    pub fn catalogue_room(&self, uri: &str) -> Option<CatalogueEntry> {
        self.state().catalogue_entry(uri)
    }

    /// Adds `new` to the catalogue ([`Catalogue::add_sighting`]) and
    /// records [`crate::Change::CatalogueChanged`] for its room, and for
    /// the room evicted to make space, if one was. Nothing is sent or
    /// looked up. The next save writes it.
    ///
    /// # Errors
    ///
    /// Those of [`Catalogue::add_sighting`]; nothing is then changed.
    pub fn record_sighting(&self, new: NewSighting) -> Result<Added, Refused> {
        let mut changes = Vec::new();
        let added = sight(&mut self.state(), new, &mut changes)?;
        self.record(changes);
        Ok(added)
    }

    /// Keeps `details` for their room ([`Catalogue::write_details`]),
    /// recording [`crate::Change::CatalogueChanged`] if they changed
    /// anything; returns whether they did.
    ///
    /// # Errors
    ///
    /// Those of [`Catalogue::write_details`]; nothing is then changed.
    pub fn record_catalogue_details(&self, details: CatalogueDetails) -> Result<bool, Refused> {
        let uri = scan::room_uri(&details.uri).ok_or(Refused::NotARoomUri)?;
        let changed = self.state().catalogue.write_details(details)?;
        if changed {
            self.record([crate::Change::CatalogueChanged(uri)]);
        }
        Ok(changed)
    }

    /// Deletes catalogue room `uri`, in any spelling, with its sightings
    /// and details (`forget-room`, §4.4), recording
    /// [`crate::Change::CatalogueChanged`]; false if it was not held. A
    /// room the user is in stays joined: only its catalogue rows go.
    pub fn forget_catalogue_room(&self, uri: &str) -> bool {
        let Some(uri) = self.state().catalogue.forget(uri) else {
            return false;
        };
        self.record([crate::Change::CatalogueChanged(uri)]);
        true
    }
}
