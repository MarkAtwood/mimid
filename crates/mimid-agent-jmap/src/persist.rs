//! The plaintext store (bead mimid-1wgh.13.12): the account's Chats,
//! ChatBans, Messages, ChatContacts and ReadPositions kept in the store's
//! file, so they survive a restart, with what received Messages keep for
//! reports ([`crate::report`]) and each Message's MIMI message IDs
//! ([`crate::edits`]). They must: the agent cannot decrypt a message
//! again, since MLS consumes the keys (RFC 9420 §9.2). A live call is not
//! stored: its `VTCCall` is derived from its room (`Render::new_call`).
//!
//! The store owns its database ([`mimid_agent_store::Store::open_database`]:
//! its tables in the agent's SQLite database, opened by
//! [`AgentChat::persisted`]; docs/design/agent-frontends.md §3 steps 4
//! and 9, §7.10). It holds the records,
//! and in each record's `ext["jmap"]` what the JMAP object has beyond what
//! the record renders to ([`crate::render`]); the accountId is in the
//! store's own `ext["jmap"]`. At each save, whoever asks for it, the
//! store has this front end rebuild `ext["jmap"]` from the backend's
//! objects ([`JmapExt`], a [`Frontend`]), then writes what changed in one
//! transaction. At start each record goes back into the
//! `MemoryBackend` under its key (`seed_object`), as the object it was,
//! with what the record owns and JMAP cannot see change while it is off
//! re-derived: a group Chat's members from the room's participants and
//! roles, and a Message's delivery fields from its delivery
//! (docs/design/agent-frontends.md §7.11); a record without
//! `ext["jmap"]`, stored while JMAP was off, gets an object made new
//! from the record alone, and the next save keeps it (§7.11). There is
//! no reading of the `chat.json` this crate wrote before the store
//! (§7.10).
//!
//! The same save first has this front end show the changes it publishes
//! ([`crate::project`]), so every record saved, whoever made it (a sync,
//! another front end, a JMAP write a save overtook), carries its JMAP
//! object in `ext["jmap"]`, and a crash after the save loses none.
//!
//! # Limitations
//!
//! - Each save rebuilds every record's `ext["jmap"]` and encodes every
//!   record to find what changed, though it writes only that.
//! - At start a group Chat's `members` is rebuilt from the room record.
//!   A member added while JMAP was off gets the start as `joinedAt`; a
//!   participant who is banned or has no ChatContact is not shown, as in
//!   the projection; a room record that has no participants yet keeps
//!   the `ext["jmap"]` list rather than being shown as empty. A Message's
//!   delivery fields are re-derived only when its delivery state differs
//!   from the record's, so every other JMAP-only property stays exact.
//! - The change log is in memory and starts empty at each start, so a
//!   restart costs every client a full resync: its `/changes` and
//!   `/queryChanges` from a state of the run before are
//!   `cannotCalculateChanges`, and an `ifInState` of one is
//!   `stateMismatch`. Every state string carries the run it came from
//!   (`AgentChat::issued` in the backend; bead mimid-hehk.119).
//! - A call room of a store from before bead mimid-1wgh.121, whose call
//!   rooms kept Chats, is skipped at open, not repaired: no Chat is shown
//!   for it, and the next save drops the Chat its record kept.
//! - [`AgentChat::sync`] acknowledges what the agent delivered in the
//!   transaction that writes the records (bead mimid-1vul.10), so a crash
//!   before it commits delivers it again (bead mimid-s4b1); a Message
//!   destroyed meanwhile stays destroyed (the store's tombstones). The
//!   agent journals what it decrypts in the transaction that consumes the
//!   MLS secrets, so no crash loses a message there either.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;

use jmap_chat_server::memory::MemoryBackend;
use jmap_chat_types::{
    Chat, ChatBan, ChatContact, ChatMember, DeliveryState, Message, ReadPosition,
};
use jmap_server::{GetObject, Id, JmapObject, JmapReads, UTCDate, now_utc_string};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

use mimid_agent_store::record::{self, Ext, RoomStatus};
use mimid_agent_store::{Change, FileError, Frontend, FrontendError, State, Store};

use crate::backend::AgentChat;
use crate::project::{delivery_json, delivery_state};
use crate::render::{JMAP, Render, laid_over, not_rendered};

/// Why the plaintext store could not be read or written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PersistError {
    /// Reading or writing the file failed, or SQLite did.
    #[error("the plaintext store {path}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The failure.
        #[source]
        source: std::io::Error,
    },
    /// The file is not a store this version reads.
    #[error("the plaintext store {path} is malformed: {reason}")]
    Malformed {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// The in-memory store refused a read.
    #[error("reading the objects to store: {0}")]
    Store(String),
    /// A front end could not bring its part of the records up to date
    /// before a save ([`mimid_agent_store::Frontend`]); its error is the
    /// source, so the reason beneath it reaches the local report or log
    /// (bead mimid-hehk.354).
    #[error("a front end's part of the plaintext store")]
    Frontend(#[source] mimid_agent_store::FrontendError),
}

/// The backend's objects by type name and id.
type Objects = BTreeMap<&'static str, BTreeMap<String, Map<String, Value>>>;

fn malformed(path: &Path, reason: impl Into<String>) -> PersistError {
    PersistError::Malformed {
        path: path.to_owned(),
        reason: reason.into(),
    }
}

fn file_error(path: &Path, error: FileError) -> PersistError {
    match error {
        FileError::Io { path, source } => PersistError::Io { path, source },
        FileError::Database { path, source } => PersistError::Io {
            path,
            source: std::io::Error::other(source),
        },
        FileError::Malformed(reason) => malformed(path, reason),
        FileError::Frontend(source) => PersistError::Frontend(source),
        e => malformed(path, e.to_string()),
    }
}

/// A failure of [`mimid_agent_store::Store::save`].
pub(crate) fn save_error(error: FileError) -> PersistError {
    file_error(Path::new("the plaintext store"), error)
}

/// The accountId the store's own `ext["jmap"]` names.
fn account_of(state: &State) -> Option<String> {
    state
        .ext
        .get(JMAP)?
        .get("account")?
        .as_str()
        .map(str::to_owned)
}

/// A record's `ext["jmap"]`, if it has a JMAP object.
fn jmap_ext(ext: &Ext) -> Option<&Map<String, Value>> {
    ext.get(JMAP).and_then(Value::as_object)
}

/// The object a record with `ext` renders back to, if `ext` keeps one;
/// else the object made for it new (`fresh`; §7.11).
fn seed<T: DeserializeOwned + Serialize>(
    ext: &Ext,
    rendered: impl FnOnce() -> Result<Map<String, Value>, String>,
    fresh: impl FnOnce() -> Result<Value, String>,
) -> Seed {
    match jmap_ext(ext) {
        Some(ext) => Seed::Kept(rendered().and_then(|r| laid_over::<T>(r, ext))),
        None => Seed::Fresh(fresh().and_then(|v| {
            serde_json::from_value::<T>(v)
                .and_then(|t| serde_json::to_value(t))
                .map_err(|e| e.to_string())
                .map(object_of)
        })),
    }
}

/// The JMAP object of a record: as it was saved, or made new.
enum Seed {
    /// Rendered back with what `ext["jmap"]` keeps.
    Kept(Result<Map<String, Value>, String>),
    /// Made from the record alone, which has no `ext["jmap"]`.
    Fresh(Result<Map<String, Value>, String>),
}

/// The group Chat `object` of `room` with `members` from the record as
/// it is now (bead mimid-hehk.153). A group's rendering leaves its
/// members to `ext["jmap"]`, which is from the last save with JMAP on;
/// membership and roles can have changed while it was off. The record's
/// participants are the source: [`Render::members`] keeps the old entry
/// of anyone still a member (their `joinedAt` and any JMAP-only
/// property), takes their role from the record, adds a new member at
/// `now`, and drops one the room no longer has. The user is left out of
/// a room they are leaving or have left, as [`Render::new_chat`] does.
fn current_members(
    render: &Render<'_>,
    room: &record::Room,
    mut object: Map<String, Value>,
    now: &UTCDate,
) -> Result<Map<String, Value>, String> {
    // An active room's record has no participants until a sync fills
    // them (one a front end has just made). It cannot say who is in the
    // room, so keep the list `ext["jmap"]` has rather than show it empty
    // (bead mimid-hehk.153).
    if room.status == RoomStatus::Active && room.participants.is_empty() {
        return Ok(object);
    }
    let existing: Vec<ChatMember> = match object.get("members") {
        None | Some(Value::Null) => Vec::new(),
        Some(members) => {
            serde_json::from_value(members.clone()).map_err(|e| format!("members: {e}"))?
        }
    };
    let mut members = render.members(room, &existing, now);
    if room.status != RoomStatus::Active {
        members.retain(|member| member.id != *render.account);
    }
    // The same members in another order is not a change: leave the
    // object exactly as it was, JMAP-only properties included.
    let by_id = |members: &[ChatMember]| -> BTreeMap<String, ChatMember> {
        members
            .iter()
            .map(|member| (member.id.to_string(), member.clone()))
            .collect()
    };
    if existing.len() == members.len() && by_id(&existing) == by_id(&members) {
        return Ok(object);
    }
    object.insert(
        "members".to_owned(),
        serde_json::to_value(members).map_err(|e| e.to_string())?,
    );
    Ok(object)
}

/// The Message `object` of `message` with the delivery fields the
/// record owns when the delivery it says is not the object's (bead
/// mimid-hehk.153): a send queued while JMAP was on and accepted while
/// it was off is `delivered`, not the `pending` kept in `ext["jmap"]`.
/// A Message whose delivery state is already the record's is left
/// exactly as it was, so a date text or other JMAP-only property in
/// `ext["jmap"]` survives.
fn current_delivery(
    message: &record::Message,
    mut object: Map<String, Value>,
) -> Map<String, Value> {
    let current = object
        .get("deliveryState")
        .and_then(|state| serde_json::from_value::<DeliveryState>(state.clone()).ok());
    if current == Some(delivery_state(message.delivery)) {
        return object;
    }
    for (key, value) in delivery_json(message) {
        if value.is_null() {
            object.remove(&key);
        } else {
            object.insert(key, value);
        }
    }
    object
}

fn object_of(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn json_of<T: Serialize>(value: &T) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|e| e.to_string())
}

/// The JMAP object of every record of `state`: (type name, key, object).
/// A record that has no `ext["jmap"]` was made while no JMAP front end
/// was registered (JMAP off, docs/design/agent-frontends.md §7.11) and
/// gets an object made new, as the projection makes one when a sync
/// brings the record, created (a Chat, its members, a ChatBan) at `now`.
/// A Message's `receivedAt` is the record's arrival time (§7.18), not
/// `now`, which would date every old Message at this start.
fn seeds(render: &Render<'_>, now: &UTCDate) -> Vec<(&'static str, String, Seed)> {
    let state = render.state;
    let mut out = Vec::new();
    for p in state.people().values() {
        let person = || render.person(p);
        let fresh = || render.person(p).map(Value::Object);
        let object = seed::<ChatContact>(&p.ext, person, fresh);
        out.push((ChatContact::TYPE_NAME, p.key.clone(), object));
    }
    for r in state.rooms().values() {
        // A call's own room is not a conversation
        // (Render::is_call_room): its JMAP object is a VTCCall, derived
        // from the room (Render::new_call), not a Chat.
        if Render::is_call_room(r) {
            continue;
        }
        let fresh = || json_of(&render.new_chat(r, now.clone()));
        let mut object = seed::<Chat>(&r.ext, || render.room(r), fresh);
        if !r.direct {
            object = match object {
                Seed::Kept(Ok(object)) => Seed::Kept(current_members(render, r, object, now)),
                other => other,
            };
        }
        out.push((Chat::TYPE_NAME, r.key.clone(), object));
    }
    // The system Chat and its contact (bead mimid-7n7n.28): what the
    // record renders is what a new one is.
    if let Some(chat) = &state.system_chat {
        let contact = || render.system_contact(chat);
        let fresh = || render.system_contact(chat).map(Value::Object);
        let object = seed::<ChatContact>(&chat.contact_ext, contact, fresh);
        out.push((ChatContact::TYPE_NAME, chat.contact.clone(), object));
        let rendered = || render.system_chat(chat);
        let fresh = || render.system_chat(chat).map(Value::Object);
        let object = seed::<Chat>(&chat.ext, rendered, fresh);
        out.push((Chat::TYPE_NAME, chat.key.clone(), object));
    }
    for b in state.bans().values() {
        let fresh = || json_of(&render.new_ban(b, now.clone()));
        let object = seed::<ChatBan>(&b.ext, || render.ban(b), fresh);
        out.push((ChatBan::TYPE_NAME, b.key.clone(), object));
    }
    for m in state.messages().values() {
        // A Message of a room that has no Chat has nowhere to be.
        if state
            .rooms()
            .get(&m.room)
            .is_some_and(crate::render::Render::is_call_room)
        {
            continue;
        }
        let fresh = || {
            let mut message = render.new_message(m)?;
            message.delivery_state = crate::project::delivery_state(m.delivery);
            json_of(&message)
        };
        let mut object = seed::<Message>(&m.ext, || render.message(m), fresh);
        object = match object {
            Seed::Kept(Ok(object)) => Seed::Kept(Ok(current_delivery(m, object))),
            other => other,
        };
        out.push((Message::TYPE_NAME, m.key.clone(), object));
    }
    for r in state.read_positions().values() {
        let position = || render.read_position(r);
        let fresh = || render.read_position(r).map(Value::Object);
        let object = seed::<ReadPosition>(&r.ext, position, fresh);
        out.push((ReadPosition::TYPE_NAME, r.key.clone(), object));
    }
    out
}

/// The `ext["jmap"]` of a record whose JMAP object is `object` (none
/// without one) and whose rendering is `rendered`; counts in `inexact`
/// an object it does not give back exactly.
fn kept<T: DeserializeOwned + Serialize>(
    object: Option<&Map<String, Value>>,
    rendered: Result<Map<String, Value>, String>,
    inexact: &mut usize,
) -> Option<Value> {
    let object = object?;
    let rendered = rendered.unwrap_or_default();
    let ext = not_rendered(object, &rendered);
    if laid_over::<T>(rendered, &ext).as_ref() != Ok(object) {
        *inexact += 1;
    }
    Some(Value::Object(ext))
}

fn set_ext(ext: &mut Ext, jmap: Option<Value>) {
    match jmap {
        Some(jmap) => {
            ext.insert(JMAP.to_owned(), jmap);
        }
        None => {
            ext.remove(JMAP);
        }
    }
}

impl AgentChat {
    /// Keeps this account's objects in the store's tables of the agent's
    /// SQLite database ([`mimid_agent_store::Store::open_database`]),
    /// first loading what they hold (see the module documentation).
    ///
    /// # Errors
    ///
    /// [`PersistError::Io`] if a file exists and cannot be read or the
    /// database fails, and [`PersistError::Malformed`] if it is not a
    /// store this version reads for this account. A store that cannot be
    /// read is never replaced.
    pub async fn persisted(self) -> Result<Self, PersistError> {
        let path = self.store.database_path().to_owned();
        self.store
            .open_database()
            .await
            .map_err(|e| file_error(&path, e))?;
        self.load_records(&path)?;
        Ok(self)
    }

    /// Checks that the records are this account's, then seeds the JMAP
    /// object of every record that has one; `path` names the database in
    /// errors.
    pub(crate) fn load_records(&self, path: &Path) -> Result<(), PersistError> {
        if let Some(account) = account_of(&self.store.state())
            && account != self.account.as_ref()
        {
            return Err(malformed(
                path,
                format!("account {account} is not this one"),
            ));
        }
        self.seed_records(path)
    }

    /// Seeds the JMAP object of every record: as it was saved, or, for a
    /// record without `ext["jmap"]`, made new (§7.11).
    fn seed_records(&self, path: &Path) -> Result<(), PersistError> {
        let seeds = {
            let state = self.store.state();
            let render = Render {
                state: &state,
                account: &self.account,
                user: &self.user,
            };
            seeds(&render, &now_utc_string())
        };
        let mut fresh = 0usize;
        for (type_name, key, object) in seeds {
            let object = match object {
                Seed::Kept(object) => object,
                Seed::Fresh(object) => {
                    fresh += 1;
                    object
                }
            };
            let object = object.map_err(|e| malformed(path, format!("{type_name} {key}: {e}")))?;
            self.inner.seed_object(
                &self.account,
                type_name,
                &Id::from(key.as_str()),
                Value::Object(object),
            );
        }
        if fresh > 0 {
            tracing::info!(
                name: "agent_chat_objects_made_from_records",
                fresh,
                "records stored while JMAP was off are shown as new JMAP objects"
            );
        }
        Ok(())
    }

    /// Writes what changed in the records to the store's database, if there
    /// is one ([`Store::save`]), which first has the JMAP front end rebuild
    /// `ext["jmap"]` from the objects the backend holds now (see the module
    /// documentation).
    ///
    /// # Errors
    ///
    /// [`PersistError`] if reading the objects or writing the file fails;
    /// the old file is then still in place.
    pub async fn save(&self) -> Result<(), PersistError> {
        self.store.save().await.map_err(save_error)
    }

    /// [`AgentChat::save`] after a JMAP write, which has succeeded in
    /// memory whatever happens here: a failure is logged, since the write
    /// already answered the client.
    pub(crate) async fn save_or_log(&self) {
        if let Err(error) = self.save().await {
            tracing::error!(
                name: "agent_chat_store_failed",
                error = &error as &dyn std::error::Error,
                "the plaintext store was not written"
            );
        }
    }
}

/// The JMAP front end's part in every save ([`Frontend`]): it shows the
/// changes the save publishes ([`crate::project`]), then, with a database,
/// rebuilds each record's `ext["jmap"]` from the objects the backend holds
/// (see the module documentation). It holds the backend itself (a
/// `MemoryBackend` clone shares its state), so the store can run it for
/// any save.
pub(crate) struct JmapExt {
    pub(crate) inner: MemoryBackend,
    pub(crate) account: Id,
    pub(crate) user: String,
}

impl Frontend for JmapExt {
    fn before_save<'a>(
        &'a self,
        store: &'a Store,
        changes: &'a [Change],
    ) -> Pin<Box<dyn Future<Output = Result<(), FrontendError>> + Send + 'a>> {
        Box::pin(async move {
            self.project(store, changes)
                .await
                .map_err(|e| Box::new(e) as FrontendError)?;
            if !store.has_database() {
                return Ok(());
            }
            let mut objects = Objects::new();
            for (type_name, values) in [
                (ChatContact::TYPE_NAME, self.all::<ChatContact>().await?),
                (Chat::TYPE_NAME, self.all::<Chat>().await?),
                (ChatBan::TYPE_NAME, self.all::<ChatBan>().await?),
                (Message::TYPE_NAME, self.all::<Message>().await?),
                (ReadPosition::TYPE_NAME, self.all::<ReadPosition>().await?),
            ] {
                let by_id = objects.entry(type_name).or_default();
                for value in values {
                    if let Value::Object(object) = value
                        && let Some(Value::String(id)) = object.get("id")
                    {
                        by_id.insert(id.clone(), object);
                    }
                }
            }
            self.keep_objects(store, &objects);
            Ok(())
        })
    }

    /// The value of any property named `blobId` or ending in `BlobId`, at
    /// any depth, of what the records keep for JMAP alone (`ext["jmap"]`:
    /// an attachment's thumbnail, a Chat's avatar), but not inside
    /// `metadata` or `privateMetadata`, which the client writes as it
    /// likes. Each was checked as one the user may read when it was
    /// written ([`unreadable_blob`]), so each is also a blob the user may
    /// read ([`Store::may_read_blob`]; bead mimid-hehk.67).
    fn named_blobs(&self, state: &State) -> BTreeSet<String> {
        let mut ids = BTreeSet::new();
        let exts = state
            .people()
            .values()
            .map(|r| &r.ext)
            .chain(state.rooms().values().map(|r| &r.ext))
            .chain(state.bans().values().map(|r| &r.ext))
            .chain(state.messages().values().map(|r| &r.ext))
            .chain(state.read_positions().values().map(|r| &r.ext))
            .chain(state.system_chat.iter().map(|c| &c.ext))
            .chain(std::iter::once(&state.ext));
        for ext in exts {
            if let Some(value) = ext.get(JMAP) {
                collect_blob_ids(value, &mut ids);
            }
        }
        ids
    }
}

/// Adds to `ids` the string value of every property of `value`, at any
/// depth, named `blobId` or ending in `BlobId`, except inside a client's
/// free-form JSON ([`free_form`]).
fn collect_blob_ids(value: &Value, ids: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                named_in(key, value, ids);
            }
        }
        Value::Array(values) => {
            for value in values {
                collect_blob_ids(value, ids);
            }
        }
        _ => {}
    }
}

/// Adds to `ids` the blob ids property `key` with `value` names, as
/// [`collect_blob_ids`] finds them. `key` may be a patch's JSON Pointer
/// (RFC 8620 §5.3): its first segment says whether it is free-form, its
/// last what property it sets.
fn named_in(key: &str, value: &Value, ids: &mut BTreeSet<String>) {
    if free_form(key) {
        return;
    }
    let name = key.rsplit('/').next().unwrap_or(key);
    if (name == "blobId" || name.ends_with("BlobId"))
        && let Value::String(id) = value
    {
        ids.insert(id.clone());
        return;
    }
    collect_blob_ids(value, ids);
}

/// Whether property `key` (or the JSON Pointer `key` begins with) holds
/// JSON the client writes as it likes (`metadata`, `privateMetadata`):
/// a `blobId` in it names nothing, and grants no read (bead
/// mimid-hehk.67).
fn free_form(key: &str) -> bool {
    matches!(key.split('/').next(), Some("metadata" | "privateMetadata"))
}

/// The property of `object`, a JMAP object to create or a patch, that
/// names a blob the user may not read ([`Store::may_read_blob`]), or
/// `None`. What a write names is kept in `ext["jmap"]`, and every blob id
/// there is one the user may read ([`Frontend::named_blobs`]), so each is
/// checked before it is written (bead mimid-hehk.67).
pub(crate) fn unreadable_blob(store: &Store, object: &Map<String, Value>) -> Option<String> {
    object
        .iter()
        .find(|(key, value)| {
            let mut ids = BTreeSet::new();
            named_in(key, value, &mut ids);
            ids.iter().any(|id| !store.may_read_blob(id))
        })
        .map(|(key, _)| key.split('/').next().unwrap_or(key).to_owned())
}

impl JmapExt {
    async fn all<O: GetObject + Serialize + Send + Sync>(
        &self,
    ) -> Result<Vec<Value>, FrontendError> {
        let failed = |e: &dyn std::fmt::Display| {
            FrontendError::from(format!("reading the objects to store: {e}"))
        };
        let (objects, _) = self
            .inner
            .get_objects::<O>(&self.account, &self.account, None, None)
            .await
            .map_err(|e| failed(&e))?;
        objects
            .iter()
            .map(|o| serde_json::to_value(o).map_err(|e| failed(&e)))
            .collect()
    }

    /// Rebuilds every record's `ext["jmap"]` from `objects`: what the
    /// object has beyond the record's rendering, or none for a record
    /// without an object. An object without a record is not kept: every
    /// JMAP write makes its record through the store, so there should be
    /// none, and one is logged.
    fn keep_objects(&self, store: &Store, objects: &Objects) {
        let mut state = store.state();
        let account = self.account.as_ref();
        state
            .ext
            .insert(JMAP.to_owned(), serde_json::json!({ "account": account }));
        for (&type_name, by_id) in objects {
            let unheld = by_id
                .keys()
                .filter(|id| match type_name {
                    "ChatContact" => {
                        !state.people().contains_key(*id)
                            && state.system_chat.as_ref().is_none_or(|c| c.contact != **id)
                    }
                    "Chat" => !state.rooms().contains_key(*id) && !state.is_system_chat(id),
                    "ChatBan" => !state.bans().contains_key(*id),
                    "Message" => !state.messages().contains_key(*id),
                    _ => !state.read_positions().contains_key(*id),
                })
                .count();
            if unheld > 0 {
                tracing::warn!(
                    name: "agent_chat_object_without_record",
                    type_name,
                    unheld,
                    "JMAP objects without a record in the store are not saved"
                );
            }
        }
        let empty = BTreeMap::new();
        let of = |type_name: &str, key: &str| objects.get(type_name).unwrap_or(&empty).get(key);
        let mut inexact = 0;
        let (people, rooms, bans, messages, positions, system) = {
            let render = Render {
                state: &state,
                account: &self.account,
                user: &self.user,
            };
            let people: Vec<_> = state
                .people()
                .values()
                .map(|p| {
                    let o = of(ChatContact::TYPE_NAME, &p.key);
                    (
                        p.key.clone(),
                        kept::<ChatContact>(o, render.person(p), &mut inexact),
                    )
                })
                .collect();
            let rooms: Vec<_> = state
                .rooms()
                .values()
                .map(|r| {
                    let o = of(Chat::TYPE_NAME, &r.key);
                    (r.key.clone(), kept::<Chat>(o, render.room(r), &mut inexact))
                })
                .collect();
            let bans: Vec<_> = state
                .bans()
                .values()
                .map(|b| {
                    let o = of(ChatBan::TYPE_NAME, &b.key);
                    (
                        b.key.clone(),
                        kept::<ChatBan>(o, render.ban(b), &mut inexact),
                    )
                })
                .collect();
            let messages: Vec<_> = state
                .messages()
                .values()
                .map(|m| {
                    let o = of(Message::TYPE_NAME, &m.key);
                    (
                        m.key.clone(),
                        kept::<Message>(o, render.message(m), &mut inexact),
                    )
                })
                .collect();
            let positions: Vec<_> = state
                .read_positions()
                .values()
                .map(|r| {
                    let o = of(ReadPosition::TYPE_NAME, &r.key);
                    let rendered = render.read_position(r);
                    (
                        r.key.clone(),
                        kept::<ReadPosition>(o, rendered, &mut inexact),
                    )
                })
                .collect();
            let system = state.system_chat.as_ref().map(|c| {
                let chat = of(Chat::TYPE_NAME, &c.key);
                let contact = of(ChatContact::TYPE_NAME, &c.contact);
                (
                    kept::<Chat>(chat, render.system_chat(c), &mut inexact),
                    kept::<ChatContact>(contact, render.system_contact(c), &mut inexact),
                )
            });
            (people, rooms, bans, messages, positions, system)
        };
        if inexact > 0 {
            tracing::warn!(
                name: "agent_chat_objects_inexact",
                inexact,
                "the store cannot give back these JMAP objects exactly"
            );
        }
        for (key, ext) in people {
            if let Some(r) = state.person_mut(&key) {
                set_ext(&mut r.ext, ext);
            }
        }
        for (key, ext) in rooms {
            if let Some(r) = state.room_mut(&key) {
                set_ext(&mut r.ext, ext);
            }
        }
        for (key, ext) in bans {
            if let Some(r) = state.ban_mut(&key) {
                set_ext(&mut r.ext, ext);
            }
        }
        for (key, ext) in messages {
            if let Some(r) = state.message_mut(&key) {
                set_ext(&mut r.ext, ext);
            }
        }
        for (key, ext) in positions {
            if let Some(r) = state.read_position_mut(&key) {
                set_ext(&mut r.ext, ext);
            }
        }
        if let (Some((chat, contact)), Some(record)) = (system, state.system_chat.as_mut()) {
            set_ext(&mut record.ext, chat);
            set_ext(&mut record.contact_ext, contact);
        }
    }
}

#[cfg(test)]
mod blob_name_tests {
    use super::*;
    use serde_json::json;

    /// A typed `*BlobId` names a blob, in an object or as a patch's JSON
    /// Pointer; one inside `metadata` or `privateMetadata`, which the
    /// client writes as it likes, names nothing (bead mimid-hehk.67).
    #[test]
    fn free_form_json_names_no_blob() {
        let mut ids = BTreeSet::new();
        collect_blob_ids(
            &json!({
                "attachments": [{"blobId": "sA", "thumbnailBlobId": "sT"}],
                "metadata": {"blobId": "sM", "x": [{"avatarBlobId": "sM2"}]},
                "privateMetadata": {"blobId": "sP"},
                "metadata/a/blobId": "sM3",
                "attachments/0/thumbnailBlobId": "sT2",
            }),
            &mut ids,
        );
        assert_eq!(ids, BTreeSet::from(["sA", "sT", "sT2"].map(String::from)));
    }
}

#[cfg(test)]
mod error_tests {
    use super::*;

    /// A SQLite failure reaches the caller as the I/O failure it is,
    /// with the SQLite error kept, not as a malformed store (bead
    /// mimid-hehk.150).
    #[test]
    fn a_database_failure_keeps_its_sqlite_error() {
        let sqlite = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
            Some("database or disk is full".to_owned()),
        );
        let error = file_error(
            Path::new("mimid.sqlite"),
            FileError::Database {
                path: PathBuf::from("mimid.sqlite"),
                source: sqlite,
            },
        );
        let PersistError::Io { path, source } = &error else {
            panic!("not PersistError::Io: {error:?}");
        };
        assert_eq!(path.as_path(), Path::new("mimid.sqlite"));
        let sqlite = source
            .get_ref()
            .and_then(|source| source.downcast_ref::<rusqlite::Error>())
            .expect("the SQLite error is the I/O error's payload");
        assert_eq!(
            sqlite.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DiskFull)
        );
        assert!(std::error::Error::source(&error).is_some());
    }

    /// Bead mimid-hehk.354: a front end's failure keeps the reason
    /// beneath its outer error when a JMAP sync reports it, too.
    #[test]
    fn a_frontend_failure_keeps_its_source_in_the_sync_error() {
        #[derive(Debug, thiserror::Error)]
        #[error("showing the changes")]
        struct Show(#[source] Cause);

        #[derive(Debug, thiserror::Error)]
        #[error("the front end's storage is unavailable")]
        struct Cause;

        let error = file_error(
            Path::new("the plaintext store"),
            FileError::Frontend(Box::new(Show(Cause))),
        );
        assert!(matches!(error, PersistError::Frontend(_)), "{error:?}");
        let error = crate::sync::SyncError::Persist(error);
        let text = mimid_agent_core::with_causes(&error);
        assert!(text.contains("showing the changes"), "{text}");
        assert!(
            text.contains("the front end's storage is unavailable"),
            "{text}"
        );
    }
}
