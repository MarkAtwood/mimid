//! Where the IRC front end keeps what it remembers about names: the
//! [`NameStore`] trait, and [`ExtNames`], the in-process implementation
//! (bead mimid-wmdj.1.5; docs/design/agent-frontend-protocol.md §3.3
//! item 1).
//!
//! What a name store keeps, for one IRC instance:
//!
//! - each person's nick, when it was given, and the nicks they held
//!   before ([`crate::names`]; bead mimid-1wgh.140.8);
//! - each room's channel name, or, for a one-to-one room, when its query
//!   was closed (`PART <nick>`; bead mimid-2vcw);
//! - each room catalogue room's channel name, held while the user is
//!   not in it (docs/design/room-catalogue.md §6.1 "Names"), by room URI:
//!   [`ExtNames`] in the catalogue room's `ext["irc"]`,
//!   [`crate::names_db::DbNames`] in a table of its own (decision
//!   mimid-1wgh.345 item 9);
//! - for each login, the highest system notice it was shown
//!   (the system Chat; decision mimid-1wgh.217);
//! - the Web Push subscriptions and the VAPID key (soju.im/webpush).
//!
//! [`ExtNames`] keeps all of it where the in-process front end always
//! has: in each record's `ext["irc"]`, the store's own `ext["irc"]`, and
//! the agent's push tables, so the store's save writes the names with
//! the records that caused them. [`crate::names_db::DbNames`] keeps it in
//! a database of the IRC process's own, `irc.sqlite`, for a front end
//! out of process, whose records come from the agent without `ext`.
//!
//! Names belong to one instance (decision mimid-1wgh.266, D6): two name
//! stores never share a name, so two IRC instances over one account name
//! independently.
//!
//! What the stores keep is what [`crate::names::Names`] decided; a store
//! checks nothing. The rules (which nick is valid, who has one) are
//! `Names`', applied to what a store reads back as to anything else.
//!
//! # Limitations
//!
//! - A write a store could not make is logged and not retried until the
//!   name is noted again (decision mimid-1wgh.290); the name holds in
//!   memory for the run, so only a restart can show the difference.
//!   [`ExtNames`] never fails: its writes are saved with the store's
//!   next save.
//! - [`ExtNames`] keeps no push subscriptions itself: in process the
//!   daemon opens the agent's push tables once for every front end and
//!   hands them to [`crate::IrcFrontEnd::enable_web_push`], so
//!   [`NameStore::push_subscriptions`] answers only what it was given.

use std::collections::BTreeSet;
use std::sync::Arc;

use mimid_agent_store::State;
use mimid_agent_store::push::{PushError, PushSubscriptions};
use mimid_agent_store::record::{CatalogueRoom, Ext, Key, Person, Room};
use serde_json::{Map, Value, json};

use crate::names::{EXT_KEY, Had, MAX_NICK_HISTORY};

/// What a room's name slot holds: a channel name, or, for a one-to-one
/// room, when its query was closed. The two are one slot in both
/// stores, as they were in `ext["irc"]`: writing one drops the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomName {
    /// The channel name the room is shown under.
    Channel(String),
    /// When the user last closed the one-to-one room's query, in
    /// milliseconds since the epoch. INVENTED, NOT FROM SPEC: the field
    /// (bead mimid-2vcw).
    HiddenAt(u64),
}

/// Why a name store could not be opened or written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NameStoreError {
    /// Creating the database file or its directory failed.
    #[error("the IRC names in {path}")]
    Io {
        /// The file.
        path: std::path::PathBuf,
        /// The failure.
        #[source]
        source: std::io::Error,
    },
    /// SQLite failed.
    #[error("the IRC names in {path}")]
    Database {
        /// The database file.
        path: std::path::PathBuf,
        /// The failure.
        #[source]
        source: rusqlite::Error,
    },
    /// The database is of a schema version this front end does not
    /// read, or a row is malformed.
    #[error("the IRC names are malformed: {0}")]
    Malformed(String),
    /// The push tables could not be opened.
    #[error("the IRC push subscriptions")]
    Push(#[from] PushError),
}

/// Everything the IRC front end keeps about names, for one instance.
///
/// Every method takes the record or state it is about, so that a store
/// that keeps names in the records ([`ExtNames`]) and one that keeps them
/// apart ([`crate::names_db::DbNames`], by record key) have one
/// interface. Reads never fail: a store reads what it holds once, when it
/// is opened. Called under the names lock, after the state lock
/// (the crate's lock order), and never across an await.
pub trait NameStore: std::fmt::Debug + Send {
    /// The nick kept for `person`, if any, as it was written: the caller
    /// checks it.
    fn nick(&self, person: &Person) -> Option<String>;

    /// When `person` was given the nick kept for them, in milliseconds
    /// since the epoch; `None` where none is kept or it was kept before
    /// the time was.
    fn since(&self, person: &Person) -> Option<u64>;

    /// The nicks `person` held before the one kept for them, newest
    /// first, at most [`MAX_NICK_HISTORY`].
    fn had(&self, person: &Person) -> Vec<Had>;

    /// Keeps `nick` as `person`'s, given at `now`. A different nick kept
    /// for them before goes to their history ([`NameStore::had`]),
    /// dated from its own `since` to `now`; past [`MAX_NICK_HISTORY`] the
    /// oldest entry goes.
    ///
    /// # Errors
    ///
    /// [`NameStoreError`] if the store could not write it; nothing is
    /// changed then.
    fn give_nick(
        &mut self,
        person: &mut Person,
        nick: &str,
        now: u64,
    ) -> Result<(), NameStoreError>;

    /// Drops what is kept for the person whose record, `key`, is
    /// forgotten: their nick and its history.
    ///
    /// # Errors
    ///
    /// [`NameStoreError`] if the store could not write it.
    fn forget_person(&mut self, key: &str) -> Result<(), NameStoreError>;

    /// The channel name kept for `room`, if any, as it was written.
    fn channel(&self, room: &Room) -> Option<String>;

    /// When `room`'s query was closed, if that is what is kept for it.
    fn hidden_at(&self, room: &Room) -> Option<u64>;

    /// Keeps `name` in `room`'s slot, or, with `None`, empties it.
    ///
    /// # Errors
    ///
    /// [`NameStoreError`] if the store could not write it; nothing is
    /// changed then.
    fn set_room(&mut self, room: &mut Room, name: Option<RoomName>) -> Result<(), NameStoreError>;

    /// Drops what is kept for the room whose record, `key`, is forgotten.
    ///
    /// # Errors
    ///
    /// [`NameStoreError`] if the store could not write it.
    fn forget_room(&mut self, key: &str) -> Result<(), NameStoreError>;

    /// The highest `seq` of a system notice login `login` was shown, 0
    /// for a login never seen (decision mimid-1wgh.217).
    fn system_shown(&self, state: &State, login: &str) -> u64;

    /// Notes that `login` was shown the system notice of `seq`; a lower
    /// `seq` than the one kept changes nothing.
    ///
    /// # Errors
    ///
    /// [`NameStoreError`] if the store could not write it.
    fn note_system_shown(
        &mut self,
        state: &mut State,
        login: &str,
        seq: u64,
    ) -> Result<(), NameStoreError>;

    /// The Web Push subscriptions and VAPID key this instance keeps, if
    /// it keeps them itself ([`crate::IrcFrontEnd::enable_web_push`]
    /// takes them).
    fn push_subscriptions(&self) -> Option<Arc<PushSubscriptions>>;

    /// The channel name kept for catalogue room `room`, if any, as it was
    /// written (docs/design/room-catalogue.md §6.1 "Names"). None by
    /// default: a store that keeps no catalogue names.
    fn catalogue_channel(&self, room: &CatalogueRoom) -> Option<String> {
        let _ = room;
        None
    }

    /// Keeps `channel` as catalogue room `uri`'s channel name, in
    /// `state`'s catalogue or apart. By default nothing is kept, and the
    /// name holds in memory for the run.
    ///
    /// # Errors
    ///
    /// [`NameStoreError`] if the store could not write it.
    fn set_catalogue_channel(
        &mut self,
        state: &mut State,
        uri: &str,
        channel: &str,
    ) -> Result<(), NameStoreError> {
        let _ = (state, uri, channel);
        Ok(())
    }

    /// Catalogue room `uri` (in normal form) is gone from the catalogue:
    /// drops the channel name kept for it, so that a room met again is
    /// named afresh (decision mimid-1wgh.345 item 9). By default nothing:
    /// a store that keeps the name in the catalogue's own row loses it
    /// with the row.
    ///
    /// # Errors
    ///
    /// [`NameStoreError`] if the store could not write it.
    fn forget_catalogue_channel(&mut self, uri: &str) -> Result<(), NameStoreError> {
        let _ = uri;
        Ok(())
    }

    /// Drops what is kept for every person whose record key is not in
    /// `people`, every room whose key is not in `rooms` and every
    /// catalogue room whose URI (in normal form) is not in `catalogue`:
    /// called with what a complete load of the records holds, for the
    /// records forgotten while no change could say so (bead
    /// mimid-wmdj.1.12). All or nothing. Returns how many people, rooms
    /// and catalogue rooms lost their rows. By default nothing: a store
    /// that keeps names in the records loses them with the records.
    ///
    /// # Errors
    ///
    /// [`NameStoreError`] if the store could not write it; nothing is
    /// changed then.
    fn prune(
        &mut self,
        people: &BTreeSet<Key>,
        rooms: &BTreeSet<Key>,
        catalogue: &BTreeSet<String>,
    ) -> Result<Pruned, NameStoreError> {
        let _ = (people, rooms, catalogue);
        Ok(Pruned::default())
    }
}

/// What [`NameStore::prune`] dropped: how many people, rooms and
/// catalogue rooms lost what was kept for them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pruned {
    /// People.
    pub people: usize,
    /// Rooms.
    pub rooms: usize,
    /// Catalogue rooms.
    pub catalogue: usize,
}

impl Pruned {
    /// Whether nothing was dropped.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// The in-process name store: `ext["irc"]` of each record and of the
/// store, saved with the store's next save, and the agent's push tables.
/// The default, and exactly what the front end kept before the trait.
#[derive(Debug, Default)]
pub struct ExtNames {
    push: Option<Arc<PushSubscriptions>>,
}

impl ExtNames {
    /// A name store over the records' `ext["irc"]`, with `push`, the
    /// agent's push tables, if the caller has them to hand.
    #[must_use]
    pub fn new(push: Option<Arc<PushSubscriptions>>) -> Self {
        Self { push }
    }
}

/// The key of the system Chat marks in the store's `ext["irc"]`.
const SHOWN: &str = "systemShown";

impl NameStore for ExtNames {
    fn nick(&self, person: &Person) -> Option<String> {
        kept(&person.ext, "nick")
    }

    fn since(&self, person: &Person) -> Option<u64> {
        kept_time(&person.ext, "since")
    }

    fn had(&self, person: &Person) -> Vec<Had> {
        let mut had: Vec<Had> = history(&person.ext)
            .iter()
            .filter_map(|entry| {
                Some(Had {
                    nick: entry.get("nick").and_then(Value::as_str)?.to_owned(),
                    from: entry.get("from").and_then(Value::as_u64),
                    to: entry.get("to").and_then(Value::as_u64)?,
                })
            })
            .collect();
        had.reverse();
        had
    }

    fn give_nick(
        &mut self,
        person: &mut Person,
        nick: &str,
        now: u64,
    ) -> Result<(), NameStoreError> {
        let held = kept(&person.ext, "nick");
        let mut was = history(&person.ext);
        // The nick this record held meant this person until now, which is
        // what a client looking at older scrollback needs (bead
        // mimid-1wgh.140.8). The entries are kept as they were written,
        // malformed ones included: another version of this front end
        // wrote them.
        if let Some(had) = held
            && had != nick
        {
            was.push(json!({
                "nick": had,
                "from": kept_time(&person.ext, "since"),
                "to": now,
            }));
            if let Some(over) = was.len().checked_sub(MAX_NICK_HISTORY) {
                was.drain(..over);
            }
        }
        let mut entry = json!({ "nick": nick, "since": now });
        if !was.is_empty() {
            entry["was"] = Value::Array(was);
        }
        person.ext.insert(EXT_KEY.to_owned(), entry);
        Ok(())
    }

    fn forget_person(&mut self, _key: &str) -> Result<(), NameStoreError> {
        // The record and its `ext` are gone with it.
        Ok(())
    }

    fn channel(&self, room: &Room) -> Option<String> {
        kept(&room.ext, "channel")
    }

    fn hidden_at(&self, room: &Room) -> Option<u64> {
        kept_time(&room.ext, "hiddenAt")
    }

    fn set_room(&mut self, room: &mut Room, name: Option<RoomName>) -> Result<(), NameStoreError> {
        match name {
            Some(RoomName::Channel(channel)) => {
                room.ext
                    .insert(EXT_KEY.to_owned(), json!({ "channel": channel }));
            }
            Some(RoomName::HiddenAt(at)) => {
                room.ext
                    .insert(EXT_KEY.to_owned(), json!({ "hiddenAt": at }));
            }
            None => {
                room.ext.remove(EXT_KEY);
            }
        }
        Ok(())
    }

    fn forget_room(&mut self, _key: &str) -> Result<(), NameStoreError> {
        Ok(())
    }

    fn system_shown(&self, state: &State, login: &str) -> u64 {
        state
            .ext
            .get(EXT_KEY)
            .and_then(|irc| irc.get(SHOWN))
            .and_then(|shown| shown.get(login))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    }

    fn note_system_shown(
        &mut self,
        state: &mut State,
        login: &str,
        seq: u64,
    ) -> Result<(), NameStoreError> {
        let irc = state
            .ext
            .entry(EXT_KEY.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !irc.is_object() {
            *irc = Value::Object(Map::new());
        }
        let shown = &mut irc[SHOWN];
        if !shown.is_object() {
            *shown = Value::Object(Map::new());
        }
        let before = shown.get(login).and_then(Value::as_u64).unwrap_or(0);
        if seq > before {
            shown[login] = json!(seq);
        }
        Ok(())
    }

    fn push_subscriptions(&self) -> Option<Arc<PushSubscriptions>> {
        self.push.clone()
    }

    fn catalogue_channel(&self, room: &CatalogueRoom) -> Option<String> {
        kept(&room.ext, "channel")
    }

    fn set_catalogue_channel(
        &mut self,
        state: &mut State,
        uri: &str,
        channel: &str,
    ) -> Result<(), NameStoreError> {
        // A room the catalogue no longer holds has nothing to keep it in;
        // its hold goes with the change that dropped it.
        state
            .catalogue
            .set_ext(uri, EXT_KEY, json!({ "channel": channel }));
        Ok(())
    }
}

/// The text kept under `field` in `ext["irc"]`.
pub(crate) fn kept(ext: &Ext, field: &str) -> Option<String> {
    ext.get(EXT_KEY)
        .and_then(|v| v.get(field))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// When `field` of `ext["irc"]` says, in milliseconds since the epoch.
fn kept_time(ext: &Ext, field: &str) -> Option<u64> {
    ext.get(EXT_KEY)
        .and_then(|v| v.get(field))
        .and_then(Value::as_u64)
}

/// The history in `ext["irc"]["was"]`, oldest first, as it was written.
pub(crate) fn history(ext: &Ext) -> Vec<Value> {
    ext.get(EXT_KEY)
        .and_then(|v| v.get("was"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

#[cfg(test)]
#[path = "name_store_tests.rs"]
mod tests;
