//! The records as a front end outside the agent's process sees them
//! (docs/design/agent-frontend-protocol.md §3.1; decision mimid-1wgh.261,
//! D1): each record's serde JSON form, as the database keeps it, with
//! two things taken out.
//!
//! - **`ext`** (and the system Chat's `contactExt`, and a catalogue
//!   room's, which a `Catalogue` record holds one level down,
//!   [`crate::catalogue::Catalogue::record`]): what in-process
//!   front ends keep in the records. A front end outside the process
//!   keeps its own names in its own database (plan step 5a), and one
//!   front end's `ext` is no other's business.
//! - **The user's self room** (docs/design/self-room.md): any room that
//!   `Agent::is_self_room` or `Agent::left_self_room` names, with its
//!   messages, bans, read positions and invites. The sync never makes a
//!   Room record for one ([`crate::sync`]), so this is the second guard,
//!   not the first: no front end, in process or not, shows the self room.
//!
//! The values are JSON ([`serde_json::Value`]); the agent's socket server
//! writes them as CBOR (D1: JSON numbers as CBOR integers, and no record
//! holds a float). This module knows nothing of the socket or its
//! framing, and does not depend on the protocol crate.
//!
//! # Limitations
//!
//! - Which rooms are the self room is read from the agent
//!   ([`crate::Store::hidden_rooms`]), under its lock, so a caller reads
//!   it once per batch rather than per record; a room that becomes a self
//!   room in between is caught by the next read.
//! - A [`Change`] whose record is gone by the time it is projected (a
//!   message added and deleted in one batch) projects as [`Projected::Gone`],
//!   as it is now.
//! - `RoomForgotten` and the other removals carry no record, so they are
//!   not checked against the self room: the record they would name was
//!   never made.

use std::collections::BTreeSet;

use serde::Serialize;

use crate::change::Change;
use crate::record::Key;
use crate::state::State;
use crate::store::Store;

/// The rooms no front end is shown: the user's self rooms, by URI
/// ([`Store::hidden_rooms`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HiddenRooms {
    uris: BTreeSet<String>,
}

impl HiddenRooms {
    /// The rooms of `uris`.
    #[must_use]
    pub fn new(uris: impl IntoIterator<Item = String>) -> Self {
        Self {
            uris: uris.into_iter().collect(),
        }
    }

    /// Whether the room `uri` is hidden.
    #[must_use]
    pub fn contains(&self, uri: &str) -> bool {
        self.uris.contains(uri)
    }

    /// Whether the room `uri`, in any spelling, is hidden: compared in
    /// the normal form the catalogue keeps its rooms by
    /// ([`crate::catalogue::scan::room_uri`]), since the agent names a
    /// self room as its record has it.
    #[must_use]
    pub fn has_catalogue(&self, uri: &str) -> bool {
        let normal = crate::catalogue::scan::room_uri(uri);
        self.contains(uri)
            || self
                .uris
                .iter()
                .any(|h| normal.is_some() && crate::catalogue::scan::room_uri(h) == normal)
    }

    /// Whether the room whose record key is `room` is hidden: its Room
    /// record's URI is.
    fn has_key(&self, state: &State, room: &str) -> bool {
        state
            .rooms
            .get(room)
            .is_some_and(|record| self.contains(&record.uri))
    }
}

impl Store {
    /// The rooms of [`State::rooms`] and of the pending invites that the
    /// agent names as this user's self room (`Agent::is_self_room`, or
    /// `Agent::left_self_room` for one this device left for the kept
    /// one), and the self rooms it is in. Takes the agent's lock, then
    /// the state's.
    pub async fn hidden_rooms(&self) -> HiddenRooms {
        let agent = self.agent().lock().await;
        let mut uris: BTreeSet<String> = agent.self_rooms().into_iter().collect();
        let candidates: Vec<String> = {
            let state = self.state();
            state
                .rooms
                .values()
                .map(|room| room.uri.clone())
                .chain(state.invites.iter().filter_map(|i| i.room.clone()))
                .collect()
        };
        for uri in candidates {
            if agent.is_self_room(&uri).unwrap_or(false) || agent.left_self_room(&uri) {
                uris.insert(uri);
            }
        }
        HiddenRooms { uris }
    }
}

/// Which record a [`WireRecord`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Kind {
    /// A [`crate::record::Room`].
    Room,
    /// The [`crate::record::SystemChat`].
    SystemChat,
    /// A [`crate::record::Person`].
    Person,
    /// A [`crate::record::Client`].
    Client,
    /// A [`crate::record::Message`].
    Message,
    /// A [`crate::record::Ban`].
    Ban,
    /// A [`crate::record::ReadPosition`].
    ReadPosition,
    /// A pending [`crate::record::Invite`]; its key is its number in
    /// decimal.
    Invite,
    /// A catalogue room, as a [`crate::catalogue::CatalogueRecord`]; its
    /// key is its room URI in normal form (decision mimid-1wgh.345).
    Catalogue,
}

impl Kind {
    /// The kind's name as the wire carries it: `room`, `systemChat`,
    /// `person`, `client`, `message`, `ban`, `readPosition`, `invite`,
    /// `catalogue`. INVENTED, NOT FROM SPEC (decisions mimid-1wgh.261,
    /// mimid-1wgh.345).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Room => "room",
            Self::SystemChat => "systemChat",
            Self::Person => "person",
            Self::Client => "client",
            Self::Message => "message",
            Self::Ban => "ban",
            Self::ReadPosition => "readPosition",
            Self::Invite => "invite",
            Self::Catalogue => "catalogue",
        }
    }
}

/// One record as a front end outside the process gets it.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct WireRecord {
    /// Which record.
    pub kind: Kind,
    /// Its store key (an invite's number, in decimal).
    pub key: Key,
    /// Its serde JSON form, without `ext`.
    pub value: serde_json::Value,
}

/// What a [`Change`] carries to a front end outside the process.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Projected {
    /// The record it names, as it is now.
    Record(WireRecord),
    /// The record it names is gone (removed, or removed since).
    Gone,
    /// It is about a hidden room: send nothing.
    Hidden,
    /// It names no record and carries what it says ([`Change::CallSignal`]).
    NoRecord,
}

/// `record` as JSON, without its `ext`. `None` only if serialization
/// fails, which the records' derived forms do not.
fn value_of<T: Serialize>(record: &T) -> Option<serde_json::Value> {
    let mut value = serde_json::to_value(record).ok()?;
    if let Some(object) = value.as_object_mut() {
        object.remove("ext");
        object.remove("contactExt");
    }
    Some(value)
}

fn wire<T: Serialize>(kind: Kind, key: &str, record: &T) -> Option<WireRecord> {
    Some(WireRecord {
        kind,
        key: key.to_owned(),
        value: value_of(record)?,
    })
}

/// The record of `kind` under `key` in `state`, projected; `None` if
/// there is none or it belongs to a hidden room.
#[must_use]
pub fn record(state: &State, kind: Kind, key: &str, hidden: &HiddenRooms) -> Option<WireRecord> {
    match kind {
        Kind::Room => state
            .rooms
            .get(key)
            .filter(|room| !hidden.contains(&room.uri))
            .and_then(|room| wire(kind, key, room)),
        Kind::SystemChat => state
            .system_chat
            .as_ref()
            .filter(|chat| chat.key == key)
            .and_then(|chat| wire(kind, key, chat)),
        Kind::Person => state.people.get(key).and_then(|p| wire(kind, key, p)),
        Kind::Client => state.clients.get(key).and_then(|c| wire(kind, key, c)),
        Kind::Message => state
            .messages
            .get(key)
            .filter(|m| !hidden.has_key(state, &m.room))
            .and_then(|m| wire(kind, key, m)),
        Kind::Ban => state
            .bans
            .get(key)
            .filter(|b| !hidden.has_key(state, &b.room))
            .and_then(|b| wire(kind, key, b)),
        Kind::ReadPosition => state
            .read_positions
            .get(key)
            .filter(|r| !hidden.has_key(state, &r.room))
            .and_then(|r| wire(kind, key, r)),
        Kind::Invite => state
            .invites
            .iter()
            .find(|i| i.number.to_string() == key)
            .filter(|i| !i.room.as_deref().is_some_and(|uri| hidden.contains(uri)))
            .and_then(|i| wire(kind, key, i)),
        Kind::Catalogue => state
            .catalogue
            .record(key)
            .filter(|_| !hidden.has_catalogue(key))
            .and_then(|c| wire(kind, key, &c)),
    }
}

/// Every record in `state` a front end outside the process is shown, in
/// [`Kind`] order and by key within each: what it loads before it follows
/// the change feed.
#[must_use]
pub fn records(state: &State, hidden: &HiddenRooms) -> Vec<WireRecord> {
    let keys = |kind: Kind, keys: Vec<Key>| keys.into_iter().map(move |key| (kind, key));
    let all = keys(Kind::Room, state.rooms.keys().cloned().collect())
        .chain(keys(
            Kind::SystemChat,
            state.system_chat.iter().map(|c| c.key.clone()).collect(),
        ))
        .chain(keys(Kind::Person, state.people.keys().cloned().collect()))
        .chain(keys(Kind::Client, state.clients.keys().cloned().collect()))
        .chain(keys(
            Kind::Message,
            state.messages.keys().cloned().collect(),
        ))
        .chain(keys(Kind::Ban, state.bans.keys().cloned().collect()))
        .chain(keys(
            Kind::ReadPosition,
            state.read_positions.keys().cloned().collect(),
        ))
        .chain(keys(
            Kind::Invite,
            state.invites.iter().map(|i| i.number.to_string()).collect(),
        ))
        .chain(keys(
            Kind::Catalogue,
            state.catalogue.uris().map(str::to_owned).collect(),
        ));
    all.filter_map(|(kind, key)| record(state, kind, &key, hidden))
        .collect()
}

/// What `change` carries to a front end outside the process, read from
/// `state` as it is now.
#[must_use]
pub fn change(state: &State, change: &Change, hidden: &HiddenRooms) -> Projected {
    let (kind, key) = match change {
        Change::PersonAdded(key) | Change::PersonChanged(key) => (Kind::Person, key.clone()),
        Change::ClientAdded(key) | Change::ClientChanged(key) => (Kind::Client, key.clone()),
        Change::RoomAdded(key) | Change::RoomChanged(key) | Change::RoomLeft(key) => {
            (Kind::Room, key.clone())
        }
        Change::SystemChatAdded(key) => (Kind::SystemChat, key.clone()),
        Change::MessageAdded(key) | Change::MessageChanged(key) => (Kind::Message, key.clone()),
        Change::BanAdded(key) | Change::BanChanged(key) => (Kind::Ban, key.clone()),
        Change::ReadPositionMoved(key) => (Kind::ReadPosition, key.clone()),
        Change::InvitePending(number) => (Kind::Invite, number.to_string()),
        // docs/design/room-catalogue.md §6.3; decision mimid-1wgh.345: the
        // entry as it is now, or gone.
        Change::CatalogueChanged(uri) => (Kind::Catalogue, uri.clone()),
        Change::CallSignal { room, .. } => {
            return if hidden.has_key(state, room) {
                Projected::Hidden
            } else {
                Projected::NoRecord
            };
        }
        Change::PersonForgotten(_)
        | Change::ClientForgotten(_)
        | Change::RoomForgotten { .. }
        | Change::SystemChatForgotten { .. }
        | Change::MessageDeleted(_)
        | Change::MessageExpired(_)
        | Change::BanLifted(_)
        | Change::InviteGone(_)
        | Change::ReadPositionForgotten(_) => return Projected::Gone,
    };
    if let Some(record) = record(state, kind, &key, hidden) {
        return Projected::Record(record);
    }
    if is_hidden(state, kind, &key, hidden) {
        Projected::Hidden
    } else {
        Projected::Gone
    }
}

/// Whether the record of `kind` under `key` exists and belongs to a
/// hidden room.
fn is_hidden(state: &State, kind: Kind, key: &str, hidden: &HiddenRooms) -> bool {
    match kind {
        Kind::Room => state
            .rooms
            .get(key)
            .is_some_and(|r| hidden.contains(&r.uri)),
        Kind::Message => state
            .messages
            .get(key)
            .is_some_and(|m| hidden.has_key(state, &m.room)),
        Kind::Ban => state
            .bans
            .get(key)
            .is_some_and(|b| hidden.has_key(state, &b.room)),
        Kind::ReadPosition => state
            .read_positions
            .get(key)
            .is_some_and(|r| hidden.has_key(state, &r.room)),
        Kind::Invite => state.invites.iter().any(|i| {
            i.number.to_string() == key && i.room.as_deref().is_some_and(|u| hidden.contains(u))
        }),
        Kind::Catalogue => state.catalogue.record(key).is_some() && hidden.has_catalogue(key),
        Kind::SystemChat | Kind::Person | Kind::Client => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{Ext, Room, RoomStatus};

    fn room(key: &str, uri: &str) -> Room {
        let mut ext = Ext::new();
        ext.insert("irc".to_owned(), serde_json::json!({"channel": "#x"}));
        Room {
            key: key.to_owned(),
            uri: uri.to_owned(),
            name: None,
            subject: None,
            subject_set: None,
            status: RoomStatus::Active,
            participants: Vec::new(),
            role_names: Default::default(),
            role_capabilities: Default::default(),
            message_expiry_seconds: None,
            direct: false,
            pending_direct_peer: None,
            parent: None,
            call: false,
            discoverable: false,
            open_join: false,
            access_set: None,
            ext,
        }
    }

    /// Oracle: D1 (decision mimid-1wgh.261): the record's serde form,
    /// `ext` removed; and the self room is never shown.
    #[test]
    fn ext_is_stripped_and_a_hidden_room_projects_as_hidden() {
        let mut state = State::new("mimi://a.example/u/alice");
        state
            .rooms
            .insert("R1".into(), room("R1", "mimi://a.example/r/one"));
        state
            .rooms
            .insert("R2".into(), room("R2", "mimi://a.example/r/self"));
        let hidden = HiddenRooms::new(["mimi://a.example/r/self".to_owned()]);

        let all = records(&state, &hidden);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].key, "R1");
        assert!(all[0].value.get("ext").is_none());
        assert_eq!(all[0].value["uri"], "mimi://a.example/r/one");

        assert_eq!(
            change(&state, &Change::RoomAdded("R2".into()), &hidden),
            Projected::Hidden
        );
        assert_eq!(
            change(&state, &Change::RoomChanged("R9".into()), &hidden),
            Projected::Gone
        );
        assert!(matches!(
            change(&state, &Change::RoomChanged("R1".into()), &hidden),
            Projected::Record(WireRecord {
                kind: Kind::Room,
                ..
            })
        ));
    }

    /// Oracle: decision mimid-1wgh.345 items 2 and 3: a catalogue room
    /// goes out by its URI, its `ext` left out; one gone projects as
    /// gone; the self room's entry, in any spelling, is never shown.
    #[test]
    fn a_catalogue_room_projects_by_uri_without_ext() {
        use crate::catalogue::NewSighting;
        use crate::record::SightingKind;
        let mut state = State::new("mimi://a.example/u/alice");
        for uri in ["mimi://b.example/r/club", "MIMI://A.Example/r/self"] {
            state
                .add_sighting(NewSighting {
                    uri: uri.to_owned(),
                    kind: SightingKind::Message,
                    at: 5,
                    by: Some("mimi://b.example/u/bob".to_owned()),
                    message: Some("M1".to_owned()),
                    name: None,
                })
                .unwrap();
        }
        assert!(state.catalogue.set_ext(
            "mimi://b.example/r/club",
            "irc",
            serde_json::json!({"channel": "#club"})
        ));
        let hidden = HiddenRooms::new(["mimi://a.example/r/self".to_owned()]);

        let all = records(&state, &hidden);
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(all[0].kind, Kind::Catalogue);
        assert_eq!(all[0].key, "mimi://b.example/r/club");
        assert!(all[0].value["room"].get("ext").is_none());
        assert_eq!(all[0].value["sightings"][0]["message"], "M1");

        let club = Change::CatalogueChanged("mimi://b.example/r/club".into());
        assert!(matches!(
            change(&state, &club, &hidden),
            Projected::Record(WireRecord {
                kind: Kind::Catalogue,
                ..
            })
        ));
        assert_eq!(
            change(
                &state,
                &Change::CatalogueChanged("mimi://a.example/r/self".into()),
                &hidden
            ),
            Projected::Hidden
        );
        state.catalogue.forget("mimi://b.example/r/club");
        assert_eq!(change(&state, &club, &hidden), Projected::Gone);
    }
}
