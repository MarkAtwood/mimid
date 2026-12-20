//! The state directory (0700) and its one database, `mimid.sqlite`
//! ([`DATABASE_FILE`], 0600; bead mimid-1vul.10). It holds:
//!
//! - OpenMLS's state, through [`mimi_mls::Store`]: the identity's private
//!   keys, KeyPackage private keys and the groups (OpenMLS's own tables
//!   and migration history);
//! - `users`: one row per user of the database ([`crate::users`];
//!   docs/design/multi-user-agent.md §2.2), whose `id` is the `user_id`
//!   first in the key of every per-user table, and the `owner` of the
//!   user's rows in OpenMLS's tables ([`crate::UserId::mls_owner`]);
//! - `agent_state`: one row per user, the user and the public bookkeeping
//!   ([`State`]) as JSON, including the durable reciprocal-grant
//!   obligations keyed by their invite Commits' outbox ids
//!   ([`State::reciprocal_grants`], decision mimid-1wgh.369);
//! - `pending_invite`: the Welcome and ratchet tree of each invite
//!   pending ([`Invite`]), one row per invite written when it changes, so
//!   the `agent_state` row that every message rewrites does not carry
//!   them (bead mimid-hehk.8), the `schema_version` part
//!   `pending_invite`; the Welcome and tree are read from the row when
//!   they are needed, and not kept in memory (beads mimid-hehk.274,
//!   mimid-hehk.319);
//! - `awaiting_tree`: the Welcome of each one waiting for its ratchet
//!   tree ([`Awaiting`]), one row per Welcome written once and deleted
//!   when it becomes an invite or is dropped, read when its tree is
//!   fetched (bead mimid-hehk.319), the `schema_version` part
//!   `awaiting_tree`; the row's number is in the `agent_state` record
//!   with the room, the retry count and next try, and the KeyPackage's
//!   `not_after` (bead mimid-hehk.286);
//! - `consumed_welcome`: the digest of each Welcome already used
//!   ([`Consumed`]), so a second copy is dropped, one row per Welcome
//!   written once and deleted when it is the oldest past
//!   [`MAX_CONSUMED_WELCOMES`] (bead mimid-hehk.319), the
//!   `schema_version` part `consumed_welcome`;
//! - `held_message`: each MLSMessage held for a room not joined yet
//!   ([`Held`]), one row per message written once and deleted when it is
//!   replayed or dropped, read only for the replay (bead mimid-hehk.274),
//!   the `schema_version` part `held_message`;
//! - `journal`: the delivery journal ([`crate::journal`]);
//! - `outbox`: what this agent is sending, until the provider's answer is
//!   handled ([`crate::outbox`]);
//! - `peer_observation`: what senders' domains were seen doing, and the
//!   franking pins ([`crate::peers`]), the `schema_version` part `peers`;
//! - `schema_version`: one row per part of the database that keeps its
//!   own schema, `agent` for this crate's tables ([`SCHEMA_VERSION`]); a
//!   caller that keeps its own tables in the database (mimid-agent-store's
//!   records) adds its own row.
//!
//! OpenMLS writes through the same connection with no transaction of its
//! own, so the agent's state, the journal and OpenMLS's writes commit
//! together when [`crate::Agent`] wraps them in one transaction
//! (`Agent::receive`, `Agent::join`).
//!
//! A new directory gets a new database and identity. An existing directory
//! or file that others can reach is refused unless the caller allows it,
//! and one its group can reach is opened with a warning
//! ([`crate::file_mode`]); so is a
//! database of another schema version (nothing is converted: one of the
//! single-user layout, before version 5, is refused with
//! [`AgentError::OldSchema`] and left as it is), and a
//! directory holding the files of a layout before this one
//! (`state.json`, `mls.sqlite`, `chat.sqlite`, or the database under its
//! earlier name `agent.sqlite`), which this agent does not read.

use std::collections::BTreeMap;
use std::fs::{DirBuilder, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use mimi_mls::Identity;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::AgentError;
use crate::file_mode::WorldAccess;
use crate::journal::Journaled;
use crate::provider::MAX_SENT;
use crate::uri::normalized_uri;
use crate::users::Tenant;
use crate::users::tenant::Db;

/// The database in the state directory.
/// It was `agent.sqlite` until Mark's decision of 2026-11-21
/// (docs/design/agent-frontends.md §7.17); a directory holding a file of
/// that name is refused, not converted.
pub const DATABASE_FILE: &str = "mimid.sqlite";

/// The schema of this crate's tables. Version 5 is the multi-user schema
/// (docs/design/multi-user-agent.md §2.2; bead mimid-vc8m.3): the `users`
/// table, and `user_id` first in the key of `agent_state`, `journal` and
/// `outbox`. It is a fresh schema: a database of an earlier version, the
/// single-user layout, is refused ([`AgentError::OldSchema`]), not
/// converted (Mark, 2026-12-10). Of the single-user versions, 1 (bead
/// mimid-1vul.10) was the first in SQLite, 2 added the outbox
/// (docs/design/agent-frontends.md §3 step 10), 3 its proposals and
/// external Commits (§7.19), and 4 whether a message goes `silent`
/// (docs/design/binary-live-stream.md §8.6).
pub const SCHEMA_VERSION: i64 = 5;

/// This crate's row in `schema_version`.
pub(crate) const SCHEMA_PART: &str = "agent";

/// The `schema_version` part of the `pending_invite` table, made when a
/// database has none (bead mimid-hehk.8): a version 5 database made
/// before it gains the table at its next open, without a new version of
/// [`SCHEMA_PART`], and its invites move there from the `agent_state`
/// row ([`read`]).
const INVITES_SCHEMA_PART: &str = "pending_invite";

/// The schema of the `pending_invite` table.
const INVITES_SCHEMA_VERSION: i64 = 1;

/// The `schema_version` part of the `held_message` table, made when a
/// database has none, as [`INVITES_SCHEMA_PART`] is (bead
/// mimid-hehk.274): the held messages of a state saved before it move
/// there from the `agent_state` row at the next open ([`read`]).
const HELD_SCHEMA_PART: &str = "held_message";

/// The schema of the `held_message` table.
const HELD_SCHEMA_VERSION: i64 = 1;

/// The `schema_version` part of the `awaiting_tree` table, made when a
/// database has none, as [`INVITES_SCHEMA_PART`] is (bead
/// mimid-hehk.319): the Welcomes waiting for their tree that a state
/// saved before holds in the row, hex, move there at the next open
/// ([`read`]).
const AWAITING_SCHEMA_PART: &str = "awaiting_tree";

/// The schema of the `awaiting_tree` table.
const AWAITING_SCHEMA_VERSION: i64 = 1;

/// One row per Welcome waiting for its ratchet tree ([`Awaiting`]): the
/// MLSMessage as it came. The number and the room stay in the
/// `agent_state` row, as an invite's do.
const AWAITING_SCHEMA: &str = "
CREATE TABLE awaiting_tree (
    user_id INTEGER NOT NULL REFERENCES users(id),
    number INTEGER NOT NULL,
    welcome BLOB NOT NULL,
    PRIMARY KEY (user_id, number)
) STRICT;
";

/// The `schema_version` part of the `consumed_welcome` table, made when a
/// database has none (bead mimid-hehk.319): the used Welcomes that a
/// state saved before holds in the row, hex, move there at the next open
/// ([`read`]).
const CONSUMED_SCHEMA_PART: &str = "consumed_welcome";

/// The schema of the `consumed_welcome` table.
const CONSUMED_SCHEMA_VERSION: i64 = 1;

/// One row per Welcome already used ([`Consumed`]), keyed by its
/// `number`, which orders them oldest first: the SHA-256 digest of the
/// MLSMessage, which is all a second copy is told by.
const CONSUMED_SCHEMA: &str = "
CREATE TABLE consumed_welcome (
    user_id INTEGER NOT NULL REFERENCES users(id),
    number INTEGER NOT NULL,
    digest BLOB NOT NULL,
    PRIMARY KEY (user_id, number)
) STRICT;
";

/// One row per held message ([`Held`]), keyed by its `number`, which
/// orders a user's held messages oldest first across all rooms (the
/// order [`State::trim_held`] drops them in); `room` is the key the
/// message is held under. The message and its Frank are the octets as
/// they came. `accepted_at` is the hub's `u64` as SQLite's `i64`, bit
/// for bit.
const HELD_SCHEMA: &str = "
CREATE TABLE held_message (
    user_id INTEGER NOT NULL REFERENCES users(id),
    number INTEGER NOT NULL,
    room TEXT NOT NULL,
    accepted_at INTEGER NOT NULL,
    message BLOB NOT NULL,
    frank BLOB,
    PRIMARY KEY (user_id, number)
) STRICT;
";

/// One row per invite pending ([`Invite`]): its Welcome and, when it has
/// one, its ratchet tree. The number and the room stay in the
/// `agent_state` row.
const INVITES_SCHEMA: &str = "
CREATE TABLE pending_invite (
    user_id INTEGER NOT NULL REFERENCES users(id),
    number INTEGER NOT NULL,
    welcome BLOB NOT NULL,
    ratchet_tree BLOB,
    PRIMARY KEY (user_id, number)
) STRICT;
";

/// The files of the layouts before [`DATABASE_FILE`], which are not read:
/// the JSON state with the MLS and chat databases beside it, and the one
/// database under its earlier name, `agent.sqlite`.
const OLD_FILES: [&str; 4] = ["state.json", "mls.sqlite", "chat.sqlite", OLD_DATABASE_FILE];

/// [`DATABASE_FILE`]'s name until 2026-11-21.
const OLD_DATABASE_FILE: &str = "agent.sqlite";

/// How long a statement waits for another connection's write lock (the
/// store's records share the file).
pub(crate) const BUSY_TIMEOUT: Duration = Duration::from_secs(10);

/// This crate's tables. `schema_version` is shared with whoever else keeps
/// tables in the database, so it is created only if missing; so is
/// `users` ([`crate::users::SCHEMA`]). A journal entry's `seq` is
/// numbered across users and never reused (`AUTOINCREMENT`), since a
/// [`crate::Receipt`] names entries up to one; `user_id` comes first in a
/// unique index beside it.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS schema_version (part TEXT PRIMARY KEY NOT NULL,
                                           version INTEGER NOT NULL);
CREATE TABLE agent_state (user_id INTEGER PRIMARY KEY NOT NULL REFERENCES users(id),
                          record TEXT NOT NULL);
CREATE TABLE journal (seq INTEGER PRIMARY KEY AUTOINCREMENT,
                      user_id INTEGER NOT NULL REFERENCES users(id),
                      entry TEXT NOT NULL);
CREATE UNIQUE INDEX journal_user_seq ON journal (user_id, seq);
";

/// Where a room stands for this user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoomStatus {
    /// A member: messages are sent and received.
    Active,
    /// The leave proposals were sent (protocol-07 §3.5); waiting for the
    /// Commit that removes this user.
    Leaving,
    /// Removed. The MLS group is no longer used.
    Left,
}

/// One room this user is or was in.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Room {
    pub status: RoomStatus,
    /// A saved `OutOfSync` mark (decision mimid-1wgh.4.61): epoch, reason.
    #[serde(default)]
    pub out_of_sync: Option<(u64, String)>,
    /// Whether the mark was left by this device's own accepted Commit,
    /// which it could not apply, and the agent retries the resync by
    /// itself after a backoff (bead mimid-hehk.272). Kept so a restart
    /// does not turn the automatic repair into one the user must ask
    /// for. Cleared when the room is rejoined or left, or when the
    /// resync's external Commit is in the outbox, which sends it again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_resync: bool,
    /// For a room this device joined by external Commit or by Welcome,
    /// the epoch it joined in: earlier messages cannot be decrypted by it
    /// and are skipped (decisions mimid-1wgh.61, mimid-1wgh.181). `None`
    /// for a room it created, and for a Welcome join saved before this
    /// was set for one.
    #[serde(default)]
    pub joined_epoch: Option<u64>,
    /// A self room of this user's that this device left for the kept
    /// one ([`crate::Agent::abandon_self_room`]). Its group state is
    /// gone, so [`crate::Agent::is_self_room`] can no longer recognize
    /// it, but events of it the journal still holds are of a self room
    /// all the same ([`crate::Agent::left_self_room`]; bead mimid-z4hm).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub left_self_room: bool,
}

/// A Welcome waiting for [`crate::Agent::join`].
///
/// The Welcome and the tree are kept in the `pending_invite` table, one
/// row per invite written when it changes, and not in the `agent_state`
/// row, which every message rewrites: a tree is about 400 octets a
/// member (bead mimid-hehk.8). The row keeps the number and the room. A
/// state saved before holds both in the row, read from there once and
/// moved to the table at the next start ([`read`]). Once saved, neither
/// is kept in memory ([`Octets::Stored`]): they are read from the row by
/// [`invite_octets`] when the invite is staged or joined, so the
/// [`MAX_PENDING_INVITES`] Welcomes and trees of up to a frame each do
/// not stay resident (beads mimid-hehk.274, mimid-hehk.319). What tells
/// a second copy of the Welcome is its [`Invite::digest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Invite {
    /// The MLSMessage carrying the Welcome. A state saved before the
    /// table holds it in the row, hex; one with none there and no row
    /// is refused by [`read`].
    #[serde(
        default = "no_welcome",
        skip_serializing,
        deserialize_with = "saved_welcome"
    )]
    pub welcome: Octets,
    /// The SHA-256 digest of the Welcome ([`welcome_digest`]), set when
    /// it is kept and by [`read`].
    #[serde(skip)]
    pub digest: Digest,
    /// The full ratchet tree, when it came with the Welcome. A state
    /// saved before the table holds it in the row, hex.
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "saved_tree",
        rename = "ratchet_tree"
    )]
    pub ratchet_tree: Option<Octets>,
    /// The number [`crate::Agent::join`] takes; stable while other
    /// invites come and go.
    pub number: u64,
    /// The `roomId` of the Chat the Welcome was stored in
    /// (docs/design/binary-live-stream.md §6.1 rule 2), when the server
    /// gave one: the room of a group without `room_metadata` (bead
    /// mimid-6vsz).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    /// The MLS group ID (hex) the Welcome names, as
    /// [`mimi_mls::member::Member::welcome_group`] reads it, unverified,
    /// once when the Welcome is kept (or at the agent's opening, for a
    /// state saved before it was kept here): the group whose held
    /// messages get a share of their own ([`State::trim_held`]; bead
    /// mimid-hehk.325). `None` if this device cannot open the Welcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// A Welcome that came with the RatchetTreeOption `distributionService`,
/// waiting for the ratchet tree from the room's hub before it becomes an
/// invite (decision mimid-1wgh.81).
///
/// Kept as an [`Invite`] is (bead mimid-hehk.319): the `agent_state` row
/// keeps the number and the room, the Welcome is in its `awaiting_tree`
/// row, written once and read by [`awaiting_welcome`] when the tree is
/// fetched, and not kept in memory once saved.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Awaiting {
    /// The key of its row, which orders the Welcomes waiting, oldest
    /// first; given by [`State::await_tree`].
    pub number: u64,
    /// The `roomId` of the Chat it was stored in, as [`Invite::room`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    /// The MLS group ID (hex) the Welcome names, as [`Invite::group`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// The MLSMessage carrying the Welcome, where it is.
    #[serde(skip, default = "no_welcome")]
    pub welcome: Octets,
    /// The SHA-256 digest of the Welcome ([`welcome_digest`]).
    #[serde(skip)]
    pub digest: Digest,
    /// The last second at which the KeyPackage this Welcome names may be
    /// added (RFC 9420 §7.2 `not_after`), read from the KeyPackage when
    /// the Welcome is kept (bead mimid-hehk.286). Past it the Welcome
    /// cannot become an invite, so it is dropped instead of being fetched
    /// for ever. `None` when the KeyPackage was not held (a state saved
    /// before this was recorded): the next fetch tries to learn it.
    #[serde(default)]
    pub key_package_not_after: Option<u64>,
    /// How many tree fetches in a row have failed in a way that may
    /// pass: the doubling count of the per-Welcome backoff
    /// ([`crate::backoff`]; bead mimid-hehk.286).
    #[serde(default)]
    pub failures: u32,
    /// When the tree may be fetched again after a failure, milliseconds
    /// since the Unix epoch on the agent's clock; 0 means at once. Kept
    /// in the state, so a restart does not start the backoff again.
    #[serde(default)]
    pub retry_at: u64,
}

/// A Welcome already joined, declined, discarded or evicted, so that a
/// second copy of it is dropped: its digest, in its `consumed_welcome`
/// row (bead mimid-hehk.319).
#[derive(Debug, Clone)]
pub(crate) struct Consumed {
    /// The key of its row, which orders the used Welcomes, oldest first;
    /// given by [`State::consume_welcome`].
    pub number: u64,
    /// The SHA-256 digest of the Welcome ([`welcome_digest`]).
    pub digest: Digest,
    /// Whether the next [`save`] writes its row.
    pub unsaved: bool,
}

/// The SHA-256 digest of a Welcome's MLSMessage, which tells a second
/// copy of it, octet for octet, without keeping the octets.
pub(crate) type Digest = [u8; 32];

/// [`Digest`] of `welcome`.
pub(crate) fn welcome_digest(welcome: &[u8]) -> Digest {
    use sha2::Digest as _;
    sha2::Sha256::digest(welcome).into()
}

/// Where octets kept in a row of their own are: an invite's Welcome or
/// tree ([`Invite`]), or a Welcome waiting for its tree ([`Awaiting`]).
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Octets {
    /// In the row: read with [`invite_octets`] or [`awaiting_welcome`].
    Stored,
    /// Not written yet: the next [`save`] writes it and keeps
    /// [`Octets::Stored`] in its place. Empty only for a Welcome that
    /// is missing ([`no_welcome`]).
    Unsaved(Vec<u8>),
}

impl std::fmt::Debug for Octets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Octets::Stored => f.write_str("Stored"),
            Octets::Unsaved(octets) => write!(f, "Unsaved({} octets)", octets.len()),
        }
    }
}

/// A Welcome not known yet: the row's, read by [`read`], takes its
/// place, and one still missing then is refused.
fn no_welcome() -> Octets {
    Octets::Unsaved(Vec::new())
}

/// [`Invite::welcome`] as a state saved before bead mimid-hehk.8 holds it
/// in the row: hex.
fn saved_welcome<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Octets, D::Error> {
    hex::decode(String::deserialize(d)?)
        .map(Octets::Unsaved)
        .map_err(|_| serde::de::Error::custom("an invite's Welcome is not hex"))
}

/// [`State::saved_awaiting`] and [`State::consumed_welcomes`] as a state
/// saved before bead mimid-hehk.319 holds them in the row: each Welcome
/// hex.
fn saved_welcomes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
    Vec::<String>::deserialize(d)?
        .into_iter()
        .map(|welcome| {
            hex::decode(welcome).map_err(|_| serde::de::Error::custom("a Welcome is not hex"))
        })
        .collect()
}

/// [`State::consumed_welcomes`] as a state saved before bead
/// mimid-hehk.319 holds them: kept unsaved, so the next [`save`] moves
/// them to their table, and numbered by [`read`].
fn saved_consumed<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Consumed>, D::Error> {
    Ok(saved_welcomes(d)?
        .iter()
        .map(|welcome| Consumed {
            number: 0,
            digest: welcome_digest(welcome),
            unsaved: true,
        })
        .collect())
}

/// [`Invite::ratchet_tree`] as a state saved before bead mimid-hehk.8
/// holds it in the row: hex, or none.
fn saved_tree<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Octets>, D::Error> {
    Option::<String>::deserialize(d)?
        .map(|tree| {
            hex::decode(tree)
                .map(Octets::Unsaved)
                .map_err(|_| serde::de::Error::custom("an invite's ratchet tree is not hex"))
        })
        .transpose()
}

/// An MLSMessage held for a room not joined yet, replayed at the join.
///
/// Its octets are in its `held_message` row, written by the [`save`]
/// after it came and not again (bead mimid-hehk.274): the state keeps
/// what [`State::trim_held`] decides by, and the octets only until that
/// save. [`held_octets`] reads them back for the replay.
#[derive(Debug, Clone)]
pub(crate) struct Held {
    /// The key of its row, which orders a user's held messages, oldest
    /// first; given by [`State::hold`].
    pub number: u64,
    /// The room URI, or `group:<hex>` for a group whose ID is not one.
    pub room: String,
    /// The hub's acceptance time in milliseconds.
    pub accepted_at: u64,
    /// The octets the message and its Frank came in, as counted against
    /// [`HELD_OCTETS_PER_ROOM`].
    pub octets: usize,
    /// The message and its Frank until the next [`save`] writes them to
    /// their row; `None` once it has.
    pub unsaved: Option<HeldOctets>,
}

/// What a held message came as.
#[derive(Clone)]
pub(crate) struct HeldOctets {
    /// The MLSMessage.
    pub message: Vec<u8>,
    /// The hub's Frank for an application message (protocol-07 §5.4).
    pub frank: Option<Vec<u8>>,
}

impl std::fmt::Debug for HeldOctets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldOctets")
            .field("message", &self.message.len())
            .field("frank", &self.frank.as_ref().map(Vec::len))
            .finish()
    }
}

impl Held {
    /// A message held for `room`, not saved yet; [`State::hold`] numbers
    /// it.
    pub fn new(room: String, accepted_at: u64, message: Vec<u8>, frank: Option<Vec<u8>>) -> Self {
        Held {
            number: 0,
            room,
            accepted_at,
            octets: message.len() + frank.as_ref().map_or(0, Vec::len),
            unsaved: Some(HeldOctets { message, frank }),
        }
    }
}

/// [`State::held`] as a state saved before bead mimid-hehk.274 holds it
/// in the row, each message and Frank hex: kept unsaved, so the next
/// [`save`] moves them to their table, and numbered by [`read`].
fn saved_held<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Held>, D::Error> {
    #[derive(Deserialize)]
    struct Saved {
        room: String,
        message: String,
        accepted_at: u64,
        #[serde(default)]
        frank: Option<String>,
    }
    let not_hex = |_| serde::de::Error::custom("a held message is not hex");
    Vec::<Saved>::deserialize(d)?
        .into_iter()
        .map(|saved| {
            let message = hex::decode(saved.message).map_err(not_hex)?;
            let frank = saved.frank.map(hex::decode).transpose().map_err(not_hex)?;
            Ok(Held::new(saved.room, saved.accepted_at, message, frank))
        })
        .collect()
}

/// One Message in [`State::handled`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum Handled {
    /// The Message `id` of Chat `chat`.
    InChat { chat: String, id: String },
    /// A bare id, as a state saved before bead mimid-1wgh.177.1.26 holds
    /// it: handled in whichever Chat has a Message of that id. mimid's
    /// provider gives ids unique across the provider, so for it this
    /// matched one Message, and still does.
    Id(String),
}

/// One Message in [`State::own_ids`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum OwnId {
    /// The Message `id` stored for what this device sent to `room`: of
    /// the Chat bound to that room.
    InRoom { room: String, id: String },
    /// A bare id, as a state saved before bead mimid-1wgh.177.1.43 holds
    /// it: this device's in whichever Chat has a Message of that id.
    /// mimid's provider gives ids unique across the provider, so for it
    /// this matched one Message, and still does.
    Id(String),
}

/// Where a room-scoped reciprocal grant owed for an invitation stands
/// (decision mimid-1wgh.369). `AwaitingAcceptance` lasts until the
/// invite's Commit is accepted; `ReadyToGrant` is the durable obligation
/// the agent flushes to the invitee's Consent records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReciprocalGrantState {
    AwaitingAcceptance,
    ReadyToGrant,
}

/// Where a pending automatic reciprocal grant stands, for a front end
/// (decision mimid-1wgh.369). INVENTED, NOT FROM SPEC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReciprocalGrantPhase {
    /// The invite's Commit has not been accepted yet.
    AwaitingAcceptance,
    /// The invite may have been accepted: the grant is owed and is
    /// retried until acknowledged or its deadline passes.
    ReadyToGrant,
}

impl ReciprocalGrantPhase {
    /// The phase as a short name, as the state stores it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingAcceptance => "awaiting_acceptance",
            Self::ReadyToGrant => "ready_to_grant",
        }
    }
}

/// One automatic reciprocal grant this agent still owes (decision
/// mimid-1wgh.369), for a front end's `consents` listing. INVENTED, NOT
/// FROM SPEC.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReciprocalGrantStatus {
    /// The user the grant is owed to.
    pub invitee: String,
    /// The room it is scoped to.
    pub room: String,
    /// Where it stands.
    pub phase: ReciprocalGrantPhase,
    /// When the obligation was made, milliseconds since the Unix epoch
    /// on this device's clock.
    pub created_ms: u64,
    /// When it became ready to grant, if it has.
    pub ready_ms: Option<u64>,
    /// When the next attempt may go, milliseconds on the same clock.
    pub retry_at: u64,
    /// The last failure, if an attempt has failed. A terminal failure is
    /// reported as an [`crate::Event::Problem`] warning and the
    /// obligation is removed.
    pub last_error: Option<String>,
}

/// One automatic room-scoped consent grant this agent owes an invitee
/// after inviting them (decision mimid-1wgh.369), keyed in
/// [`State::reciprocal_grants`] by the outbox id of the invite's Commit.
/// It is written with that Commit and stays until the grant is
/// acknowledged, so a crash or a lost answer cannot lose it. INVENTED,
/// NOT FROM SPEC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReciprocalGrant {
    /// The invited user, as the KeyPackage credential named them.
    pub invitee: String,
    /// The room the invitation was for.
    pub room: String,
    /// Whether the invite's Commit has been accepted (or may have been).
    pub state: ReciprocalGrantState,
    /// When the obligation was made, milliseconds since the Unix epoch
    /// on this device's clock.
    pub created_ms: u64,
    /// When the obligation became ready to grant, milliseconds on the
    /// same clock: the retry deadline is counted from here, not from
    /// [`ReciprocalGrant::created_ms`], so an invite that waited a week
    /// for acceptance gets its full retry window (decision
    /// mimid-1wgh.369). `None` for an obligation still waiting for
    /// acceptance, and for state written before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_ms: Option<u64>,
    /// When the next flush may try, milliseconds on the same clock; 0
    /// means at once.
    #[serde(default)]
    pub retry_at: u64,
    /// Failures in a row, for the retry backoff.
    #[serde(default)]
    pub failures: u32,
    /// The last delivery failure, shown in the warning and kept so a
    /// retry does not repeat it. `None` before the first attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// The `agent_state` row. Holds no private key: those are in OpenMLS's
/// tables only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct State {
    pub user_uri: String,
    /// Ed25519 signature public key, hex; what [`Identity::load`] needs.
    pub signature_public_key: String,
    #[serde(default)]
    pub rooms: BTreeMap<String, Room>,
    #[serde(default)]
    pub invites: Vec<Invite>,
    /// MLSMessages for rooms not joined yet, oldest first: what is kept
    /// of each in memory, its octets being in the `held_message` table
    /// ([`Held`]). Not in the row; a state saved before the table holds
    /// them there, read once ([`saved_held`]).
    #[serde(default, skip_serializing, deserialize_with = "saved_held")]
    pub held: Vec<Held>,
    /// Welcomes already used, oldest first, at most
    /// `MAX_CONSUMED_WELCOMES` (`crate::agent`): their digests, in the
    /// `consumed_welcome` table. Not in the row; a state saved before the
    /// table holds them there, hex, read once ([`saved_consumed`]).
    #[serde(default, skip_serializing, deserialize_with = "saved_consumed")]
    pub consumed_welcomes: Vec<Consumed>,
    /// Welcomes that came with the RatchetTreeOption
    /// `distributionService`, oldest first, waiting for the ratchet tree
    /// from the room's hub before they become invites (decision
    /// mimid-1wgh.81): each one's number and room, its Welcome being in
    /// the `awaiting_tree` table ([`Awaiting`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub awaiting: Vec<Awaiting>,
    /// The Welcomes waiting for their tree as a state saved before bead
    /// mimid-hehk.319 holds them in the row, hex, under the name
    /// `awaiting_tree`: read once, and moved to [`State::awaiting`] by
    /// [`State::adopt_saved_awaiting`].
    #[serde(
        default,
        skip_serializing,
        rename = "awaiting_tree",
        deserialize_with = "saved_welcomes"
    )]
    pub saved_awaiting: Vec<Vec<u8>>,
    /// For [`State::saved_awaiting`], by Welcome (hex), the `roomId` of
    /// the Chat each was stored in, as a state saved before bead
    /// mimid-hehk.319 holds it.
    #[serde(default, skip_serializing, rename = "awaiting_tree_rooms")]
    pub saved_awaiting_rooms: BTreeMap<String, String>,
    /// The KeyPackages this device published that the server still
    /// holds, by id (the unpadded base64url KeyPackageRef), as of
    /// `key_package_state` and the publishing since (findings log F9).
    #[serde(default)]
    pub key_packages: Vec<String>,
    /// The KeyPackage state `key_packages` was last checked at.
    #[serde(default)]
    pub key_package_state: Option<String>,
    /// Whether the server has accepted a KeyPackage of this identity, which
    /// binds its signature key to the account; Room/create refuses a leaf
    /// whose key is not bound (docs/design/binary-live-stream.md §8.4
    /// condition 2, §9.1).
    #[serde(default)]
    pub signature_key_bound: bool,
    /// MLS group ID (hex) to room URI. Rooms made with Room/create have a
    /// random 16-octet group ID (docs/design/binary-live-stream.md §8.4).
    #[serde(default)]
    pub group_rooms: BTreeMap<String, String>,
    /// Rooms this device sent Room/create for whose answer did not come
    /// (lost, `serverFail`, or a crash before it), each with its MLS
    /// group ID (hex): written with the group, in its transaction, and
    /// removed when the room is taken up or refused. The hub may host
    /// the room, so its group is kept, and the room is taken up when the
    /// account's Chats list it ([`crate::Agent::join_own_rooms`]; bead
    /// mimid-hehk.107).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub creating: BTreeMap<String, String>,
    /// When each room of [`State::creating`] was first recorded as
    /// being created, milliseconds since the UNIX epoch on this
    /// device's clock (bead mimid-hehk.269). A state saved before this
    /// field has none for its rooms; [`crate::Agent::take_up_created`]
    /// gives such a room the time it first sees it, so the upgrade does
    /// not expire it at once.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub creating_at: BTreeMap<String, u64>,
    /// The JMAP Message state read up to, or none before the first poll.
    #[serde(default)]
    pub message_state: Option<String>,
    /// The Messages after `message_state` already handled that
    /// `last_handled` does not cover, each by its Chat and id: a poll
    /// interrupted part way does not handle them twice. A `messageId` is
    /// unique within its Chat only (docs/design/binary-live-stream.md
    /// §6.1 rule 7, §6.7; bead mimid-1wgh.177.1.26). Read through
    /// [`State::was_handled`].
    ///
    /// Only a Message of no Chat is added: one of a Chat is recorded by
    /// moving `last_handled`, so a catch-up writes a state of the same
    /// size after each Message rather than one that grows by an entry per
    /// Message (bead mimid-hehk.7). A state saved before holds an entry
    /// for every Message, and those still count until the next receive
    /// that reaches its end clears the list.
    #[serde(default)]
    pub handled: Vec<Handled>,
    /// The Message being handled when this agent committed a leave from
    /// inside it, and how many of its FanoutMessages were handled before:
    /// the transaction of a Message ends before that Commit is sent, and
    /// a restart goes on from there.
    #[serde(default)]
    pub in_progress: Option<(String, usize)>,
    /// Digests of the MLSMessages this user sent, newest last, so their
    /// stored copies are skipped when polling
    /// (docs/design/binary-live-stream.md §6.1 rule 4, §8.5). Saved
    /// before each one leaves.
    #[serde(default)]
    pub sent: Vec<u64>,
    /// The Messages the provider stored for what this device sent
    /// (`messageIds`, findings log F18), each with the room it was sent
    /// to, newest last: skipped when receiving, before the digests are
    /// looked at. A `messageId` is unique within its Chat only, so an id
    /// is this device's in the Chat bound to its room only
    /// (docs/design/binary-live-stream.md §6.1 rule 7, §6.7; bead
    /// mimid-1wgh.177.1.43). Read through [`State::is_own_id`].
    #[serde(default)]
    pub own_ids: Vec<OwnId>,
    /// Per Chat id, the id of the last Message handled in it: a Message
    /// whose id does not sort after it is handled already (ids sort in
    /// the order they were stored, findings log F2), and after
    /// `cannotCalculateChanges` only the later ones are fetched (F12).
    #[serde(default)]
    pub last_handled: BTreeMap<String, String>,
    /// The number the next invite gets.
    #[serde(default = "one")]
    pub next_invite: u64,
    /// This device's `did_webvh` credential, the TLS encoding of its
    /// `DIDWebVHCredential`, hex; none for a BasicCredential identity
    /// (draft-atwood-mls-didwebvh-credential-01).
    #[serde(default)]
    pub did_webvh_credential: Option<String>,
    /// The SCID pinned for each contact that presented a `did_webvh`
    /// credential, by the contact's normalized user URI (draft §Reference
    /// Identifiers; decision mimid-1wgh.4.81.21).
    #[serde(default)]
    pub pinned_scids: BTreeMap<String, String>,
    /// Per contact, the latest SCID it presented that did not match its
    /// pin, oldest first, at most [`MAX_PRESENTED_SCIDS`]: what
    /// [`crate::Agent::accept_identity`] may re-pin to
    /// (docs/design/identity-trust.md §4.2; decision mimid-1wgh.210).
    /// INVENTED, NOT FROM SPEC. Read and written through
    /// [`State::presented_scid`] and [`State::record_presented_scid`].
    #[serde(default)]
    pub presented_scids: Vec<PresentedScid>,
    /// Rooms this device left or was removed from, whose record of the
    /// user's acceptance the next [`crate::Agent::join_own_rooms`] removes
    /// (decision mimid-1wgh.63 item 6).
    #[serde(default)]
    pub withdrawn: Vec<String>,
    /// Rooms from which this device removed every client of the user
    /// ([`crate::Agent::remove_own_clients`], from the hub's acceptance),
    /// which [`crate::Agent::rejoin_unplugged`] may rejoin, until a join
    /// of the room is accepted. INVENTED, NOT FROM SPEC (bead
    /// mimid-1wgh.138.17): what tells an unplug from a kick, which leave
    /// the group looking the same.
    #[serde(default)]
    pub unplugged: Vec<String>,
    /// Rooms this device joined from a Welcome only to leave them, because
    /// the user declined the invite ([`crate::Agent::decline_invite`];
    /// decision mimid-1wgh.358), oldest first. Their events are not
    /// delivered and [`crate::Agent::rooms`] does not list them, so no
    /// front end shows a room the user said no to. The join that puts a
    /// room here queues its leave in the same transaction (bead
    /// mimid-hehk.157). A room stays here after it is left, so the events
    /// of the Commit that removes this device are dropped too, until a
    /// later join of the room or the list's bound drops it. INVENTED, NOT
    /// FROM SPEC.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declining: Vec<String>,
    /// Rooms whose Chat the next [`crate::Agent::receive`] unbinds: a
    /// Commit this device processed removed the last of the account's
    /// clients from the group, or the user left the room as its last
    /// participant (binary-live-stream.md Sections 8.1, 8.7).
    /// A room stays here until the server acknowledges the `Unbind`.
    #[serde(default)]
    pub unbind: Vec<String>,
    /// Per room, the hub acceptance time of the last MLS message this
    /// device took in for it: where a gap of lost messages starts
    /// (decision mimid-1wgh.83).
    #[serde(default)]
    pub last_seen: BTreeMap<String, u64>,
    /// Rooms whose group fell behind: a message came for a later epoch
    /// than the group's, so Commits were missed (deleted at the provider
    /// after its retention, or by its operator; decisions mimid-1wgh.82,
    /// mimid-1wgh.83). Each waits for a rejoin by external Commit.
    #[serde(default)]
    pub gaps: BTreeMap<String, Gap>,
    /// What the agent keeps of its provider's last hello, for a start
    /// with the provider out of reach (bead mimid-7n7n.18;
    /// [`crate::hello::SavedHello`]). Kept as JSON and read only when
    /// needed, so a saved hello this agent cannot read leaves the rest of
    /// the state readable: it is then not used, and the next hello
    /// replaces it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_hello: Option<serde_json::Value>,
    /// The room-scoped reciprocal grants owed to users this agent
    /// invited, by the outbox id of each invite's Commit (decision
    /// mimid-1wgh.369). Bounded by [`MAX_RECIPROCAL_GRANTS`]; old state
    /// has none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reciprocal_grants: BTreeMap<i64, ReciprocalGrant>,
    /// What the `pending_invite` table holds for this user as of the last
    /// [`save`] or [`read`]: each invite's number, and whether its row
    /// has a tree. [`save`] writes the rows of the invites that differ
    /// from it and deletes the rows of those gone, and nothing when none
    /// changed. `None` when it is not known (after a rollback whose state
    /// could not be read again), and then [`save`] writes every row.
    #[serde(skip)]
    pub stored_invites: Option<StoredInvites>,
    /// The numbers of the rows the `held_message` table holds for this
    /// user as of the last [`save`] or [`read`]: [`save`] deletes the
    /// rows of those no longer in [`State::held`] and writes those not
    /// saved yet. `None` when it is not known, as
    /// [`State::stored_invites`]; then [`save`] reads them from the
    /// table.
    #[serde(skip)]
    pub stored_held: Option<std::collections::BTreeSet<u64>>,
    /// The numbers of the rows the `awaiting_tree` table holds for this
    /// user as of the last [`save`] or [`read`], as
    /// [`State::stored_held`].
    #[serde(skip)]
    pub stored_awaiting: Option<std::collections::BTreeSet<u64>>,
    /// The numbers of the rows the `consumed_welcome` table holds for
    /// this user as of the last [`save`] or [`read`], as
    /// [`State::stored_held`].
    #[serde(skip)]
    pub stored_consumed: Option<std::collections::BTreeSet<u64>>,
}

/// [`State::stored_invites`]: by invite number, whether its row has a
/// ratchet tree. A row's Welcome never changes, and its tree only comes
/// later ([`crate::Agent`]'s `add_invite`), so this is what tells a row
/// to write.
pub(crate) type StoredInvites = BTreeMap<u64, bool>;

/// The most Welcomes a device keeps for [`crate::Agent::join`]: the
/// invites pending ([`crate::Agent::invites`]) and the Welcomes waiting
/// for their ratchet tree, together. Past it a new one takes the place
/// of the oldest from a non-contact, someone the user has never shared
/// a room with (`Agent::evict_invite`; beads mimid-hehk.318,
/// mimid-hehk.324); when every one is a contact's, the new one is
/// refused with an [`crate::Event::Problem`] and not kept, so the
/// invites already pending stay; joining or declining one makes room,
/// and the inviter has to invite again (bead mimid-hehk.8). INVENTED,
/// NOT FROM SPEC: the value. A tree's size is bounded by the live stream's message, at most
/// [`mimid_live::MAX_MESSAGE_BYTES`], so this bounds the octets the
/// invites hold.
pub const MAX_PENDING_INVITES: usize = 32;

/// The most automatic reciprocal grants a device keeps waiting or
/// retrying, one per invite Commit in the outbox or accepted and not yet
/// acknowledged (decision mimid-1wgh.369). Derived from
/// [`MAX_PENDING_INVITES`]: a user owes at most one such grant per
/// outstanding invitation, and the same bound keeps a hostile or broken
/// provider from growing the state without limit. At the cap a new
/// automatic invitation is refused rather than evicting an obligation.
/// INVENTED, NOT FROM SPEC.
pub const MAX_RECIPROCAL_GRANTS: usize = MAX_PENDING_INVITES;

/// Used Welcomes remembered ([`State::consumed_welcomes`]), so a second
/// copy is dropped. INVENTED, NOT FROM SPEC: the value.
pub(crate) const MAX_CONSUMED_WELCOMES: usize = 16;

/// The most octets of MLSMessages (and their Franks) [`State::held`]
/// keeps for one room not joined yet, the oldest dropped first: one
/// live-stream frame's worth, so the largest message the provider can
/// send is held, and a room's held messages cost no more than one more
/// pending Welcome's tree (bead mimid-hehk.284). It is also each pending
/// Welcome's group's share, and the share all other groups have together
/// ([`State::trim_held`]; bead mimid-hehk.325), so all rooms together
/// hold at most one more than the pending Welcomes, which
/// [`MAX_PENDING_INVITES`] bounds.
pub(crate) const HELD_OCTETS_PER_ROOM: usize = mimid_live::MAX_MESSAGE_BYTES;

/// The most contacts [`State::presented_scids`] keeps an SCID for; past
/// it the oldest entry goes, so a contact whose change was seen long ago
/// is accepted again only after it presents its SCID again.
pub(crate) const MAX_PRESENTED_SCIDS: usize = 256;

/// An SCID a contact presented against its pin (field
/// [`State::presented_scids`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PresentedScid {
    /// The contact's normalized user URI.
    pub user: String,
    /// The SCID it presented.
    pub scid: String,
}

/// A room's lost messages (decision mimid-1wgh.83): the hub acceptance
/// times they lie between.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Gap {
    /// The last message taken in before the gap, if any.
    pub from: Option<u64>,
    /// The last message that could not be taken in.
    pub to: u64,
}

fn one() -> u64 {
    1
}

impl State {
    /// Whether this device has never received and nothing names its
    /// signature key yet: no position saved, no Message handled, no
    /// KeyPackage published or key bound, no room, invite or held
    /// message. No Message stored for the account can be for such a
    /// device, so its first `Subscribe` may start at the account's
    /// current position (`fromNow`, docs/design/binary-live-stream.md
    /// §6.2; bead mimid-1wgh.177.1.38). A device that published a
    /// KeyPackage before its first receive is not fresh, and is replayed
    /// the account's store, so a Welcome made from that KeyPackage is not
    /// passed over.
    pub fn is_fresh(&self) -> bool {
        self.message_state.is_none()
            && self.handled.is_empty()
            && self.last_handled.is_empty()
            && self.in_progress.is_none()
            && !self.signature_key_bound
            && self.key_packages.is_empty()
            && self.rooms.is_empty()
            && self.group_rooms.is_empty()
            && self.creating.is_empty()
            && self.invites.is_empty()
            && self.held.is_empty()
            && self.awaiting.is_empty()
    }

    /// The SCID `user` (a normalized user URI) last presented against its
    /// pin, if it is kept ([`State::presented_scids`]).
    pub fn presented_scid(&self, user: &str) -> Option<&str> {
        self.presented_scids
            .iter()
            .find(|presented| presented.user == user)
            .map(|presented| presented.scid.as_str())
    }

    /// Records that `user` (a normalized user URI) presented `scid`
    /// against its pin, replacing what it presented before, and keeps the
    /// newest [`MAX_PRESENTED_SCIDS`].
    pub fn record_presented_scid(&mut self, user: &str, scid: &str) {
        self.presented_scids
            .retain(|presented| presented.user != user);
        self.presented_scids.push(PresentedScid {
            user: user.to_owned(),
            scid: scid.to_owned(),
        });
        let excess = self
            .presented_scids
            .len()
            .saturating_sub(MAX_PRESENTED_SCIDS);
        self.presented_scids.drain(..excess);
    }

    /// Forgets what `user` (a normalized user URI) presented.
    pub fn forget_presented_scid(&mut self, user: &str) {
        self.presented_scids
            .retain(|presented| presented.user != user);
    }

    /// Whether the Message `id` of Chat `chat` is in [`State::handled`].
    pub fn was_handled(&self, chat: &str, id: &str) -> bool {
        self.handled.iter().any(|handled| match handled {
            Handled::InChat { chat: c, id: i } => c == chat && i == id,
            Handled::Id(i) => i == id,
        })
    }

    /// Records the Message `id` of Chat `chat` as handled.
    pub fn mark_handled(&mut self, chat: &str, id: &str) {
        self.handled.push(Handled::InChat {
            chat: chat.to_owned(),
            id: id.to_owned(),
        });
    }

    /// Whether the Message `id`, of a Chat bound to `room` (none when
    /// the Chat is bound to no room this device knows), is in
    /// [`State::own_ids`].
    pub fn is_own_id(&self, room: Option<&str>, id: &str) -> bool {
        self.own_ids.iter().any(|own| match own {
            OwnId::InRoom { room: r, id: i } => Some(r.as_str()) == room && i == id,
            OwnId::Id(i) => i == id,
        })
    }

    /// Records `ids`, the Messages the provider stored for what this
    /// device sent to `room`, in [`State::own_ids`], keeping the newest
    /// [`MAX_SENT`].
    pub fn remember_own_ids(&mut self, room: &str, ids: &[String]) {
        self.own_ids.extend(ids.iter().map(|id| OwnId::InRoom {
            room: room.to_owned(),
            id: id.clone(),
        }));
        let excess = self.own_ids.len().saturating_sub(MAX_SENT);
        self.own_ids.drain(..excess);
    }

    /// Adds an invite of `welcome` (the MLSMessage) for `group` (its
    /// [`Invite::group`]) under the next number, and returns that number.
    pub fn push_invite(
        &mut self,
        welcome: Vec<u8>,
        ratchet_tree: Option<Vec<u8>>,
        room: Option<String>,
        group: Option<String>,
    ) -> u64 {
        let number = self.next_invite;
        self.next_invite += 1;
        self.invites.push(Invite {
            digest: welcome_digest(&welcome),
            welcome: Octets::Unsaved(welcome),
            ratchet_tree: ratchet_tree.map(Octets::Unsaved),
            number,
            room,
            group,
        });
        number
    }

    /// Keeps `welcome` (the MLSMessage) for `group` (its
    /// [`Awaiting::group`]), stored in the Chat of `room`, waiting for its
    /// tree, under the next number.
    pub fn await_tree(&mut self, welcome: Vec<u8>, room: Option<String>, group: Option<String>) {
        let last = self.awaiting.iter().map(|a| a.number).max();
        let stored = self
            .stored_awaiting
            .as_ref()
            .and_then(|s| s.last().copied());
        self.awaiting.push(Awaiting {
            number: last.max(stored).map_or(1, |n| n + 1),
            room,
            group,
            digest: welcome_digest(&welcome),
            welcome: Octets::Unsaved(welcome),
            key_package_not_after: None,
            failures: 0,
            retry_at: 0,
        });
    }

    /// Notes the Welcome of `digest` as used, so that it is not taken
    /// again, the list kept at [`MAX_CONSUMED_WELCOMES`], the oldest
    /// dropped.
    pub fn consume_welcome(&mut self, digest: Digest) {
        let last = self.consumed_welcomes.last().map(|c| c.number);
        let stored = self
            .stored_consumed
            .as_ref()
            .and_then(|s| s.last().copied());
        self.consumed_welcomes.push(Consumed {
            number: last.max(stored).map_or(1, |n| n + 1),
            digest,
            unsaved: true,
        });
        let excess = self
            .consumed_welcomes
            .len()
            .saturating_sub(MAX_CONSUMED_WELCOMES);
        self.consumed_welcomes.drain(..excess);
    }

    /// Whether the Welcome of `digest` is kept already, as an invite or
    /// waiting for its tree, or was used.
    pub fn knows_welcome(&self, digest: &Digest) -> bool {
        self.invites.iter().any(|i| i.digest == *digest)
            || self.awaiting.iter().any(|a| a.digest == *digest)
            || self.consumed_welcomes.iter().any(|c| c.digest == *digest)
    }

    /// Moves [`State::saved_awaiting`], read from a row saved before bead
    /// mimid-hehk.319, to [`State::awaiting`], unsaved, each with its
    /// room, numbered after those there.
    fn adopt_saved_awaiting(&mut self) {
        let mut rooms = std::mem::take(&mut self.saved_awaiting_rooms);
        for welcome in std::mem::take(&mut self.saved_awaiting) {
            let room = rooms.remove(&hex::encode(&welcome));
            self.await_tree(welcome, room, None);
        }
    }

    /// What the `pending_invite` table should hold for [`State::invites`]
    /// ([`State::stored_invites`]).
    fn invite_rows(&self) -> StoredInvites {
        self.invites
            .iter()
            .map(|invite| (invite.number, invite.ratchet_tree.is_some()))
            .collect()
    }

    /// Whether the invites pending and the Welcomes waiting for their
    /// tree are [`MAX_PENDING_INVITES`] already, so no other may be kept.
    pub fn invites_full(&self) -> bool {
        self.invites.len() + self.awaiting.len() >= MAX_PENDING_INVITES
    }

    /// Keeps `held` under the next number, then [`State::trim_held`].
    pub fn hold(&mut self, mut held: Held) {
        let last = self.held.last().map(|h| h.number);
        let stored = self.stored_held.as_ref().and_then(|s| s.last().copied());
        held.number = last.max(stored).map_or(1, |n| n + 1);
        self.held.push(held);
        self.trim_held();
    }

    /// Whether the rows of the `pending_invite`, `held_message`,
    /// `awaiting_tree` and `consumed_welcome` tables are what this state
    /// holds, as far as [`State::stored_invites`], [`State::stored_held`],
    /// [`State::stored_awaiting`] and [`State::stored_consumed`] know: if
    /// not, the next [`save`] writes.
    fn rows_saved(&self) -> bool {
        let same = |stored: &Option<std::collections::BTreeSet<u64>>,
                    numbers: &mut dyn Iterator<Item = u64>| {
            stored
                .as_ref()
                .is_some_and(|stored| stored.iter().copied().eq(numbers))
        };
        self.stored_invites.as_ref() == Some(&self.invite_rows())
            && self.invites.iter().all(|i| i.welcome == Octets::Stored)
            && self.held.iter().all(|held| held.unsaved.is_none())
            && same(&self.stored_held, &mut self.held.iter().map(|h| h.number))
            && self.awaiting.iter().all(|a| a.welcome == Octets::Stored)
            && same(
                &self.stored_awaiting,
                &mut self.awaiting.iter().map(|a| a.number),
            )
            && self.consumed_welcomes.iter().all(|c| !c.unsaved)
            && same(
                &self.stored_consumed,
                &mut self.consumed_welcomes.iter().map(|c| c.number),
            )
    }

    /// Drops the held messages of the rooms in `keys` (room URIs or
    /// `group:<hex>`), then [`State::trim_held`]: for an invite or a
    /// Welcome that is dropped, whose join will not replay them (bead
    /// mimid-hehk.284).
    pub fn drop_held(&mut self, keys: &[String]) {
        self.held.retain(|held| !keys.contains(&held.room));
        self.trim_held();
    }

    /// Holds [`State::held`] to [`HELD_OCTETS_PER_ROOM`] a room, dropping
    /// the oldest first. Each group a pending invite or a Welcome waiting
    /// for its tree names ([`Invite::group`]) has that share to itself;
    /// the rooms of all other groups share one more (bead
    /// mimid-hehk.325), so all rooms together hold at most one share
    /// more than there are pending Welcomes, and a stranger's messages
    /// for groups of their own push out only each other. A room keeps a run of its
    /// newest messages: once one of its messages is dropped, every older
    /// one of the room goes too, since a replay with a gap would fail at
    /// the gap anyway; and so does the shared share.
    pub fn trim_held(&mut self) {
        let invited: std::collections::BTreeSet<String> = self
            .invites
            .iter()
            .map(|i| &i.group)
            .chain(self.awaiting.iter().map(|a| &a.group))
            .flatten()
            .filter_map(|group| hex::decode(group).ok())
            .map(|group| self.held_room(&group))
            .collect();
        let mut per_room: BTreeMap<&str, usize> = BTreeMap::new();
        let mut shared = 0usize;
        let mut shared_full = false;
        let mut keep = vec![false; self.held.len()];
        for (index, held) in self.held.iter().enumerate().rev() {
            let octets = held.octets;
            let own_share = invited.contains(&held.room);
            let room = per_room.entry(held.room.as_str()).or_default();
            if *room == usize::MAX {
                continue;
            }
            if !own_share && (shared_full || shared + octets > HELD_OCTETS_PER_ROOM) {
                shared_full = true;
                continue;
            }
            if *room + octets > HELD_OCTETS_PER_ROOM {
                *room = usize::MAX;
                continue;
            }
            *room += octets;
            if !own_share {
                shared += octets;
            }
            keep[index] = true;
        }
        let mut keep = keep.into_iter();
        self.held.retain(|_| keep.next().unwrap_or(false));
    }

    /// The key the messages of MLS group `group_id` are held under
    /// ([`Held::room`]): its room URI if this user knows the group, else
    /// its ID if that is a room URI, else `group:<hex>`, so that a
    /// message of a Room/create room still to be joined is held and
    /// replayed at the join.
    pub fn held_room(&self, group_id: &[u8]) -> String {
        self.room_of_group(group_id)
            .or_else(|| {
                String::from_utf8(group_id.to_vec())
                    .ok()
                    .filter(|r| mimi_protocol::IdentifierUri::new(r).is_ok())
            })
            .unwrap_or_else(|| format!("group:{}", hex::encode(group_id)))
    }

    /// The room URI of MLS group `group_id`, if this user knows the group.
    pub fn room_of_group(&self, group_id: &[u8]) -> Option<String> {
        self.group_rooms.get(&hex::encode(group_id)).cloned()
    }
}

/// Whose state [`StateDir::load_or_create`] opens.
#[derive(Clone, Copy)]
pub(crate) enum Whose<'a> {
    /// The database's one user ([`crate::users::single_user`]): the user
    /// URI's row is made on a fresh database with `live_token`, and a
    /// database of another user, or of several, is refused.
    Single {
        /// The live-stream token the row is given.
        live_token: &'a str,
    },
    /// The user of a row the caller has already had made or read, whose
    /// `user_uri` must be the one opened (bead mimid-vc8m.4).
    Tenant(&'a Tenant),
}

impl std::fmt::Debug for Whose<'_> {
    /// The tenant, or the `Single` shape with its live-stream token
    /// redacted (AGENTS.md's "secrets never reach logs").
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Single { .. } => f
                .debug_struct("Single")
                .field("live_token", &"<redacted>")
                .finish(),
            Self::Tenant(tenant) => f.debug_tuple("Tenant").field(tenant).finish(),
        }
    }
}

/// An open state directory, its lock held ([`crate::StateLock`]).
pub(crate) struct StateDir {
    dir: PathBuf,
    path: PathBuf,
    world_access: WorldAccess,
    lock: std::sync::Arc<crate::StateLock>,
}

impl StateDir {
    /// As [`StateDir::open_with_access`], refusing world access.
    #[cfg(test)]
    pub fn open(dir: &Path) -> Result<Self, AgentError> {
        Self::open_with_access(dir, WorldAccess::Refuse)
    }

    /// Opens (creating with mode 0700) `dir` and takes its lock, before
    /// anything opens the database. The directory, the lock and the
    /// database are held to [`crate::file_mode::check`] under
    /// `world_access`.
    ///
    /// # Errors
    ///
    /// [`AgentError::Locked`] if another agent holds the lock, and
    /// [`AgentError::State`] if the directory cannot be used.
    pub fn open_with_access(dir: &Path, world_access: WorldAccess) -> Result<Self, AgentError> {
        private_dir(dir, world_access)?;
        let lock = crate::StateLock::acquire_with_access(dir, world_access)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            path: dir.join(DATABASE_FILE),
            world_access,
            lock: std::sync::Arc::new(lock),
        })
    }

    /// [`StateDir::open_with_access`] under `lock`, a lock of `dir` the
    /// caller already holds, rather than a new one: for a process that
    /// opens several users' agents in one state directory, which has one
    /// lock (docs/design/multi-user-agent.md §5; bead mimid-vc8m.6).
    ///
    /// # Errors
    ///
    /// [`AgentError::State`] if the directory cannot be used, or `lock`
    /// is not `dir`'s ([`crate::LOCK_FILE`] or
    /// [`crate::REMOVAL_LOCK_FILE`]) or is no longer intact.
    pub fn open_held(
        dir: &Path,
        world_access: WorldAccess,
        lock: std::sync::Arc<crate::StateLock>,
    ) -> Result<Self, AgentError> {
        private_dir(dir, world_access)?;
        let ours = [crate::LOCK_FILE, crate::REMOVAL_LOCK_FILE]
            .iter()
            .any(|file| lock.path() == dir.join(file));
        if !ours || !lock.intact() {
            return Err(AgentError::State {
                path: dir.to_path_buf(),
                detail: "the state lock held is not this directory's".to_owned(),
                source: None,
            });
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            path: dir.join(DATABASE_FILE),
            world_access,
            lock,
        })
    }

    /// The held lock.
    pub fn lock(&self) -> &std::sync::Arc<crate::StateLock> {
        &self.lock
    }

    /// The database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reloads the identity and state for `user_uri`, or makes the
    /// database and mints a new identity if the directory holds none,
    /// for the user `whose` names ([`Whose`]). With `did_webvh.support`, a
    /// BasicCredential identity supports `did_webvh` (decision
    /// mimid-1wgh.4.81.23); a stored `did_webvh` credential is reloaded
    /// under `did_webvh.code_points`.
    pub(crate) fn load_or_create(
        &self,
        user_uri: &str,
        whose: Whose<'_>,
        did_webvh: &crate::DidWebvhConfig,
    ) -> Result<(Identity, State, Tenant), AgentError> {
        let (mut identity, state, user) =
            self.load_or_create_identity(user_uri, whose, did_webvh)?;
        if did_webvh.support {
            identity.support_did_webvh(did_webvh.code_points);
        }
        Ok((identity, state, user))
    }

    fn load_or_create_identity(
        &self,
        user_uri: &str,
        whose: Whose<'_>,
        did_webvh: &crate::DidWebvhConfig,
    ) -> Result<(Identity, State, Tenant), AgentError> {
        let connection = self.connection()?;
        // Read before anything is written, so a database refused here is
        // left as it was (bead mimid-vc8m.3).
        let version = crate::users::schema_version(&connection, SCHEMA_PART)
            .map_err(|e| self.database_error("reading the schema version", e))?;
        match version {
            None | Some(SCHEMA_VERSION) => {}
            Some(found) if found < SCHEMA_VERSION => {
                return Err(AgentError::OldSchema {
                    path: self.path.clone(),
                    old: crate::OldSchema {
                        part: SCHEMA_PART.to_owned(),
                        found,
                        required: SCHEMA_VERSION,
                    },
                });
            }
            Some(other) => {
                return Err(self.refused(format!(
                    "has schema version {other}; this agent reads only version \
                     {SCHEMA_VERSION} and converts none"
                )));
            }
        }
        // Configured before OpenMLS's migrations run, not after. An
        // unconfigured connection does them under SQLite's defaults: a
        // rollback journal at synchronous FULL, created, written, flushed
        // and deleted on every open, for a journal this database is
        // configured not to use, with the directory flushed for making it
        // (bead mimid-y2rs).
        configure(&connection).map_err(|e| self.database_error("configuring", e))?;
        // Every write of this connection's is made under the file's write
        // gate from here on (bead mimid-vc8m.9).
        self.gate()
            .watch(&connection)
            .map_err(|e| self.database_error("configuring", e))?;
        let user = self.tables_and_user(&connection, version.is_none(), user_uri, whose)?;
        // OpenMLS's migrations write, each statement a transaction.
        let store = {
            let _turn = self.gate().enter();
            mimi_mls::Store::from_connection_for(connection, user.user_id().mls_owner())
        }
        .map_err(|e| AgentError::mls(format!("opening {DATABASE_FILE}"), e))?;
        let held: bool = store
            .connection()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM agent_state WHERE user_id = ?1)",
                [user.user_id()],
                |row| row.get(0),
            )
            .map_err(|e| self.database_error("reading the state", e))?;
        let (identity, state) = if held {
            self.load(user_uri, &user, did_webvh, store)?
        } else {
            self.create(user_uri, &user, store)?
        };
        Ok((identity, state, user))
    }

    /// Makes this crate's tables if `fresh`, and has the user `whose`
    /// names, in one transaction.
    fn tables_and_user(
        &self,
        connection: &Connection,
        fresh: bool,
        user_uri: &str,
        whose: Whose<'_>,
    ) -> Result<Tenant, AgentError> {
        let schema = |e| self.database_error("creating the tables", e);
        let _turn = self.gate().enter();
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(schema)?;
        let made = (|| {
            if fresh {
                connection
                    .execute_batch(crate::users::SCHEMA)
                    .map_err(schema)?;
                connection.execute_batch(SCHEMA).map_err(schema)?;
                connection
                    .execute_batch(crate::outbox::SCHEMA)
                    .map_err(schema)?;
                connection
                    .execute(
                        "INSERT INTO schema_version (part, version) VALUES (?1, ?2)",
                        params![SCHEMA_PART, SCHEMA_VERSION],
                    )
                    .map_err(schema)?;
            }
            // Bead mimid-9pkw: a users table made by an earlier build has
            // no operator column; bead mimid-hehk.286's outbox retry
            // columns are added the same way. Both are additive changes
            // to an existing multi-user database; its schema version
            // stays.
            connection
                .execute_batch(crate::users::SCHEMA)
                .map_err(schema)?;
            crate::users::ensure_operator_column(connection).map_err(schema)?;
            crate::outbox::ensure_schema(connection).map_err(schema)?;
            for (part, version, tables) in [
                (INVITES_SCHEMA_PART, INVITES_SCHEMA_VERSION, INVITES_SCHEMA),
                (HELD_SCHEMA_PART, HELD_SCHEMA_VERSION, HELD_SCHEMA),
                (
                    AWAITING_SCHEMA_PART,
                    AWAITING_SCHEMA_VERSION,
                    AWAITING_SCHEMA,
                ),
                (
                    CONSUMED_SCHEMA_PART,
                    CONSUMED_SCHEMA_VERSION,
                    CONSUMED_SCHEMA,
                ),
            ] {
                let found: Option<i64> = connection
                    .query_row(
                        "SELECT version FROM schema_version WHERE part = ?1",
                        [part],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(schema)?;
                match found {
                    Some(found) if found == version => {}
                    None => {
                        connection.execute_batch(tables).map_err(schema)?;
                        connection
                            .execute(
                                "INSERT INTO schema_version (part, version) VALUES (?1, ?2)",
                                params![part, version],
                            )
                            .map_err(schema)?;
                    }
                    Some(other) => {
                        return Err(self.refused(format!(
                            "has the {part} table at schema version {other}; this agent \
                             reads only version {version} and converts none"
                        )));
                    }
                }
            }
            match whose {
                Whose::Single { live_token } => {
                    crate::users::single_user(connection, user_uri, live_token).map_err(|e| match e
                    {
                        crate::users::SingleUserError::Refused(why) => self.refused(why),
                        crate::users::SingleUserError::Database(e) => {
                            self.database_error("reading the users table", e)
                        }
                        other => self.refused(other.to_string()),
                    })
                }
                Whose::Tenant(tenant) => {
                    let row: Option<(String, bool)> = connection
                        .query_row(
                            "SELECT user_uri, disabled FROM users WHERE id = ?1",
                            [tenant.user_id()],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .optional()
                        .map_err(|e| self.database_error("reading the users table", e))?;
                    match row {
                        // Under a removal's lock a daemon may be running,
                        // and it runs every enabled user (crate::lock).
                        Some((_, false))
                            if self.lock.path() == self.dir.join(crate::REMOVAL_LOCK_FILE) =>
                        {
                            Err(self.refused(format!(
                                "user {} is enabled: only a disabled user's agent is opened \
                                 to remove the user",
                                tenant.user_id()
                            )))
                        }
                        Some((uri, _)) if normalized_uri(&uri) == normalized_uri(user_uri) => {
                            Ok(tenant.clone())
                        }
                        Some((uri, _)) => Err(self.refused(format!(
                            "user {} is {uri}, not {user_uri}",
                            tenant.user_id()
                        ))),
                        None => Err(self
                            .refused(format!("has no user {} (for {user_uri})", tenant.user_id()))),
                    }
                }
            }
        })();
        match made {
            Ok(user) => {
                connection
                    .execute_batch("COMMIT")
                    .map_err(|e| self.database_error("committing the tables", e))?;
                Ok(user)
            }
            Err(error) => {
                let _ = connection.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    /// Reads `user`'s state from the database of `store`, and the
    /// identity it names.
    fn load(
        &self,
        user_uri: &str,
        user: &Tenant,
        did_webvh: &crate::DidWebvhConfig,
        store: mimi_mls::Store,
    ) -> Result<(Identity, State), AgentError> {
        let mut state = read(user.on(store.connection()), user_uri).map_err(|e| self.refused(e))?;
        // Invites, held messages and Welcomes in the row, as a state
        // saved before beads mimid-hehk.8, mimid-hehk.274 and
        // mimid-hehk.319 holds them, move to their tables now, in one
        // transaction.
        if !state.rows_saved() {
            let _turn = self.gate().enter();
            save(user.on(store.connection()), &mut state, &[]).map_err(|e| {
                self.database_error(
                    "moving the invites, held messages and Welcomes to their tables",
                    e,
                )
            })?;
        }
        let public_key = hex::decode(&state.signature_public_key)
            .map_err(|_| self.refused("signature_public_key is not hex"))?;
        let identity = match &state.did_webvh_credential {
            None => Identity::load(user_uri.as_bytes(), &public_key, store)
                .map_err(|e| AgentError::mls("reloading the identity", e))?,
            Some(hex_credential) => {
                let credential = hex::decode(hex_credential)
                    .ok()
                    .and_then(|bytes| {
                        mimi_mls::mls_didwebvh::DidWebvhCredential::decode(&bytes).ok()
                    })
                    .ok_or_else(|| {
                        self.refused("did_webvh_credential is not a DIDWebVHCredential")
                    })?;
                Identity::load_did_webvh(did_webvh.code_points, credential, &public_key, store)
                    .map_err(|e| AgentError::mls("reloading the did_webvh identity", e))?
            }
        };
        Ok((identity, state))
    }

    /// Makes a new identity for `user_uri` and its `agent_state` row in one
    /// transaction: a crash leaves no half-made agent, and the next start
    /// makes it again.
    fn create(
        &self,
        user_uri: &str,
        user: &Tenant,
        store: mimi_mls::Store,
    ) -> Result<(Identity, State), AgentError> {
        let _turn = self.gate().enter();
        store
            .connection()
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| self.database_error("starting the new state", e))?;
        // Dropping the store on an error closes the connection, which
        // rolls the transaction back.
        let identity = Identity::generate(user_uri.as_bytes(), store)
            .map_err(|e| AgentError::mls("generating the identity", e))?;
        let state = State {
            user_uri: user_uri.to_owned(),
            signature_public_key: hex::encode(identity.signature_public_key()),
            rooms: BTreeMap::new(),
            invites: Vec::new(),
            held: Vec::new(),
            consumed_welcomes: Vec::new(),
            awaiting: Vec::new(),
            saved_awaiting: Vec::new(),
            saved_awaiting_rooms: BTreeMap::new(),
            key_packages: Vec::new(),
            key_package_state: None,
            signature_key_bound: false,
            group_rooms: BTreeMap::new(),
            creating: BTreeMap::new(),
            creating_at: BTreeMap::new(),
            message_state: None,
            handled: Vec::new(),
            in_progress: None,
            sent: Vec::new(),
            own_ids: Vec::new(),
            last_handled: BTreeMap::new(),
            next_invite: 1,
            did_webvh_credential: None,
            pinned_scids: BTreeMap::new(),
            presented_scids: Vec::new(),
            withdrawn: Vec::new(),
            unplugged: Vec::new(),
            declining: Vec::new(),
            unbind: Vec::new(),
            last_seen: BTreeMap::new(),
            gaps: BTreeMap::new(),
            provider_hello: None,
            reciprocal_grants: BTreeMap::new(),
            stored_invites: Some(StoredInvites::new()),
            stored_held: Some(std::collections::BTreeSet::new()),
            stored_awaiting: Some(std::collections::BTreeSet::new()),
            stored_consumed: Some(std::collections::BTreeSet::new()),
        };
        let connection = identity.store().connection();
        let record = record_of(&state).map_err(|e| self.refused(e))?;
        connection
            .execute(
                "INSERT INTO agent_state (user_id, record) VALUES (?1, ?2)",
                params![user.user_id(), record],
            )
            .map_err(|e| self.database_error("writing the new state", e))?;
        connection
            .execute_batch("COMMIT")
            .map_err(|e| self.database_error("committing the new state", e))?;
        Ok((identity, state))
    }

    /// The provider's hello saved in `user_uri`'s state
    /// ([`State::provider_hello`]), read without creating or changing
    /// anything: `None` when the directory holds no database yet, or one
    /// with no state of this crate's schema version or of this user, as
    /// before a first start finished.
    ///
    /// # Errors
    ///
    /// [`AgentError::State`] if the file or its state is refused, as
    /// [`StateDir::load_or_create`] refuses it, and
    /// [`AgentError::Database`] if it cannot be read.
    pub(crate) fn saved_hello(
        &self,
        user_uri: &str,
    ) -> Result<Option<serde_json::Value>, AgentError> {
        if !self.path.exists() {
            return Ok(None);
        }
        private_file(&self.path, self.world_access)?;
        let connection = Connection::open_with_flags(
            &self.path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| self.database_error("opening", e))?;
        connection
            .busy_timeout(BUSY_TIMEOUT)
            .map_err(|e| self.database_error("configuring", e))?;
        let version = crate::users::schema_version(&connection, SCHEMA_PART)
            .map_err(|e| self.database_error("reading the schema version", e))?;
        if version != Some(SCHEMA_VERSION) {
            return Ok(None);
        }
        let Some(user) = crate::users::find(&connection, user_uri)
            .map_err(|e| self.database_error("reading the users table", e))?
        else {
            return Ok(None);
        };
        let state = read(user.on(&connection), user_uri).map_err(|e| self.refused(e))?;
        Ok(state.provider_hello)
    }

    /// A connection to the database file, made with mode 0600 first if
    /// missing, so SQLite never creates it with the umask's mode, after
    /// checking that the directory holds no files of the older layout.
    /// Nothing is written to the database.
    fn connection(&self) -> Result<Connection, AgentError> {
        if !self.path.exists() {
            for old in OLD_FILES {
                let path = self.dir.join(old);
                if path.exists() {
                    let what = if old == OLD_DATABASE_FILE {
                        format!(
                            "is the agent's database under its earlier name; this agent reads \
                             only {DATABASE_FILE} and does not convert or rename the old one"
                        )
                    } else {
                        "is of the agent's older state layout, which this agent does not read"
                            .to_owned()
                    };
                    return Err(AgentError::State {
                        path,
                        detail: format!(
                            "{what}; use another state directory, or remove this one's files \
                             (an identity in them is lost) so that a new {DATABASE_FILE} is made"
                        ),
                        source: None,
                    });
                }
            }
        }
        create_database_file(&self.path).map_err(|e| state_io(&self.path, "create", e))?;
        private_file(&self.path, self.world_access)?;
        let connection =
            Connection::open(&self.path).map_err(|e| self.database_error("opening", e))?;
        connection
            .busy_timeout(BUSY_TIMEOUT)
            .map_err(|e| self.database_error("configuring", e))?;
        Ok(connection)
    }

    /// The write gate of the database file (bead mimid-vc8m.9): every
    /// connection the agent keeps on it is watched, and every write it
    /// makes is under a turn.
    pub(crate) fn gate(&self) -> std::sync::Arc<crate::write_gate::WriteGate> {
        crate::write_gate::WriteGate::of(&self.path)
    }

    /// A database failure.
    pub fn database_error(&self, what: &str, source: rusqlite::Error) -> AgentError {
        AgentError::Database {
            path: self.path.clone(),
            what: what.to_owned(),
            source: source.into(),
        }
    }

    /// The database is refused: `detail` says why.
    pub(crate) fn refused(&self, detail: impl Into<String>) -> AgentError {
        AgentError::State {
            path: self.path.clone(),
            detail: detail.into(),
            source: None,
        }
    }
}

/// Sets what every connection to the database needs: a wait for another
/// connection's write lock ([`BUSY_TIMEOUT`]), a write-ahead log, and
/// `secure_delete`, so the text of an acknowledged journal entry is
/// overwritten instead of staying in a free page.
///
/// `journal_mode` belongs to the database and not to the connection, so
/// one of the four connections the agent's process opens on this file
/// would be enough to put it in WAL. Each of the four sets it, so the
/// file's mode does not depend on which one opens first; the cost is a
/// pragma that returns `wal` and changes nothing. `busy_timeout` is set
/// first, so the pragma waits for another connection rather than failing
/// at once.
///
/// With a log, `secure_delete` zeroes the freed page into a log frame, and
/// the database file keeps the page that carried the old text until a
/// checkpoint copies the frame back. So the overwrite that a rollback
/// journal made at the commit now lands at the next checkpoint, and the
/// window between them is the exposure. There is no checkpoint on the
/// delete path: decision mimid-1wgh.134 took the fsyncs and said so.
fn configure(connection: &Connection) -> rusqlite::Result<()> {
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    // Commits are not flushed to the device (decision mimid-1wgh.134 took
    // the fsyncs; this gives them back). What NORMAL gives up is the last
    // commits to a power loss or an operating-system crash: a transaction
    // stays atomic, the database stays consistent, and a commit survives a
    // crash of this process, which is the case the outbox and the
    // ratchet-generation hazard are about. Per connection, unlike
    // journal_mode, so all four connections set it.
    connection.pragma_update(None, "synchronous", "NORMAL")?;
    connection.pragma_update(None, "secure_delete", true)
}

fn record_of(state: &State) -> Result<String, String> {
    serde_json::to_string(state).map_err(|e| format!("the state does not serialize: {e}"))
}

/// `user`'s state, read from the database, which must be `user_uri`'s;
/// why not, as text.
pub(crate) fn read(db: Db<'_>, user_uri: &str) -> Result<State, String> {
    let (connection, user) = (db.connection(), db.user());
    let record: Option<String> = connection
        .query_row(
            "SELECT record FROM agent_state WHERE user_id = ?1",
            [user],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("cannot read the agent state: {e}"))?;
    let Some(record) = record else {
        return Err("holds no agent state".to_owned());
    };
    let mut state: State = serde_json::from_str(&record)
        .map_err(|e| format!("the agent state does not parse: {e}"))?;
    if state.user_uri != user_uri {
        return Err(format!(
            "holds the state of {}, not {user_uri}",
            state.user_uri
        ));
    }
    if state.reciprocal_grants.len() > MAX_RECIPROCAL_GRANTS {
        return Err(format!(
            "holds {} reciprocal grants, more than {MAX_RECIPROCAL_GRANTS}",
            state.reciprocal_grants.len()
        ));
    }
    read_invites(db, &mut state).map_err(|e| format!("cannot read the pending invites: {e}"))?;
    if let Some(invite) = state.invites.iter().find(|i| i.welcome == no_welcome()) {
        return Err(format!("invite {} has no Welcome", invite.number));
    }
    read_held(db, &mut state).map_err(|e| format!("cannot read the held messages: {e}"))?;
    read_awaiting(db, &mut state)
        .map_err(|e| format!("cannot read the Welcomes waiting for their tree: {e}"))?;
    if let Some(awaiting) = state.awaiting.iter().find(|a| a.welcome == no_welcome()) {
        return Err(format!(
            "Welcome {} waiting for its tree has no row",
            awaiting.number
        ));
    }
    read_consumed(db, &mut state).map_err(|e| format!("cannot read the used Welcomes: {e}"))?;
    Ok(state)
}

/// Fills `state`'s invites from the `pending_invite` table, and sets
/// [`State::stored_invites`] to what it holds. A row wins over a Welcome
/// the `agent_state` row still holds; a row of no invite of the state is
/// counted as stored, so the next [`save`] deletes it. A row's Welcome is
/// read for its digest and not kept, and its tree is not read
/// ([`Octets::Stored`]).
fn read_invites(db: Db<'_>, state: &mut State) -> rusqlite::Result<()> {
    let mut select = db.connection().prepare(
        "SELECT number, welcome, ratchet_tree IS NOT NULL FROM pending_invite WHERE user_id = ?1",
    )?;
    let rows = select.query_map([db.user()], |row| {
        Ok((
            row.get::<_, u64>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, bool>(2)?,
        ))
    })?;
    let mut stored = StoredInvites::new();
    for row in rows {
        let (number, welcome, tree) = row?;
        stored.insert(number, tree);
        if let Some(invite) = state.invites.iter_mut().find(|i| i.number == number) {
            invite.welcome = Octets::Stored;
            invite.digest = welcome_digest(&welcome);
            invite.ratchet_tree = tree.then_some(Octets::Stored);
        }
    }
    state.stored_invites = Some(stored);
    for invite in &mut state.invites {
        if let Octets::Unsaved(welcome) = &invite.welcome {
            invite.digest = welcome_digest(welcome);
        }
    }
    Ok(())
}

/// Sets `state`'s [`State::awaiting`] from the `awaiting_tree` table and
/// the row, as [`read_invites`] does for invites, after moving those of a
/// row saved before bead mimid-hehk.319 there
/// ([`State::adopt_saved_awaiting`]); sets [`State::stored_awaiting`] to
/// the rows' numbers.
fn read_awaiting(db: Db<'_>, state: &mut State) -> rusqlite::Result<()> {
    let mut select = db
        .connection()
        .prepare("SELECT number, welcome FROM awaiting_tree WHERE user_id = ?1")?;
    let rows = select.query_map([db.user()], |row| {
        Ok((row.get::<_, u64>(0)?, row.get::<_, Vec<u8>>(1)?))
    })?;
    let mut stored = std::collections::BTreeSet::new();
    for row in rows {
        let (number, welcome) = row?;
        stored.insert(number);
        if let Some(awaiting) = state.awaiting.iter_mut().find(|a| a.number == number) {
            awaiting.welcome = Octets::Stored;
            awaiting.digest = welcome_digest(&welcome);
        }
    }
    state.stored_awaiting = Some(stored);
    state.adopt_saved_awaiting();
    Ok(())
}

/// Puts `user`'s rows of the `consumed_welcome` table before `state`'s
/// [`State::consumed_welcomes`], which holds only those of a row saved
/// before bead mimid-hehk.319, numbered here after the rows, and keeps
/// the newest [`MAX_CONSUMED_WELCOMES`]; sets [`State::stored_consumed`]
/// to the rows' numbers.
fn read_consumed(db: Db<'_>, state: &mut State) -> rusqlite::Result<()> {
    let rows: Vec<Consumed> = db
        .connection()
        .prepare("SELECT number, digest FROM consumed_welcome WHERE user_id = ?1 ORDER BY number")?
        .query_map([db.user()], |row| {
            let digest: Vec<u8> = row.get(1)?;
            Ok(Consumed {
                number: row.get(0)?,
                digest: digest.try_into().map_err(|_| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Blob,
                        "a used Welcome's digest is not 32 octets".into(),
                    )
                })?,
                unsaved: false,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    state.stored_consumed = Some(rows.iter().map(|c| c.number).collect());
    let saved = std::mem::take(&mut state.consumed_welcomes);
    state.consumed_welcomes = rows;
    for consumed in saved {
        state.consume_welcome(consumed.digest);
    }
    Ok(())
}

/// What `user`'s rows of the `pending_invite` table hold: by number,
/// whether the row has a tree.
fn stored_invites(db: Db<'_>) -> rusqlite::Result<StoredInvites> {
    db.connection()
        .prepare("SELECT number, ratchet_tree IS NOT NULL FROM pending_invite WHERE user_id = ?1")?
        .query_map([db.user()], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect()
}

/// An invite's Welcome and, when it has one, its ratchet tree.
pub(crate) type InviteOctets = (Vec<u8>, Option<Vec<u8>>);

/// The Welcome and ratchet tree in the `pending_invite` row of `user`'s
/// invite `number`, read when they are needed ([`Octets::Stored`]); none
/// if the row is not there.
pub(crate) fn invite_octets(db: Db<'_>, number: u64) -> rusqlite::Result<Option<InviteOctets>> {
    db.connection()
        .query_row(
            "SELECT welcome, ratchet_tree FROM pending_invite WHERE user_id = ?1 AND number = ?2",
            params![db.user(), number],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
}

/// The Welcome of `awaiting`: from memory if not saved yet, else read
/// from its `awaiting_tree` row; none if the row is not there.
pub(crate) fn awaiting_welcome(
    db: Db<'_>,
    awaiting: &Awaiting,
) -> rusqlite::Result<Option<Vec<u8>>> {
    match &awaiting.welcome {
        Octets::Unsaved(welcome) => Ok(Some(welcome.clone())),
        Octets::Stored => db
            .connection()
            .query_row(
                "SELECT welcome FROM awaiting_tree WHERE user_id = ?1 AND number = ?2",
                params![db.user(), awaiting.number],
                |row| row.get(0),
            )
            .optional(),
    }
}

/// Puts what `user`'s rows of the `held_message` table say of each
/// message before `state`'s [`State::held`], which holds only those of a
/// row saved before bead mimid-hehk.274, numbered here after the rows;
/// sets [`State::stored_held`] to the rows' numbers.
fn read_held(db: Db<'_>, state: &mut State) -> rusqlite::Result<()> {
    let mut held: Vec<Held> = db
        .connection()
        .prepare(
            "SELECT number, room, accepted_at, length(message) + coalesce(length(frank), 0)
             FROM held_message WHERE user_id = ?1 ORDER BY number",
        )?
        .query_map([db.user()], |row| {
            Ok(Held {
                number: row.get(0)?,
                room: row.get(1)?,
                accepted_at: row.get::<_, i64>(2)?.cast_unsigned(),
                octets: row.get(3)?,
                unsaved: None,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    state.stored_held = Some(held.iter().map(|h| h.number).collect());
    let next = held.last().map_or(1, |h| h.number + 1);
    for (number, mut saved) in (next..).zip(std::mem::take(&mut state.held)) {
        saved.number = number;
        held.push(saved);
    }
    state.held = held;
    Ok(())
}

/// The message and Frank of each of `held`, in order, for the replay at
/// a join: from memory if not saved yet, else read from its row; `None`
/// for one whose row is not there.
pub(crate) fn held_octets(
    db: Db<'_>,
    held: Vec<Held>,
) -> rusqlite::Result<Vec<(Held, Option<HeldOctets>)>> {
    let mut select = db
        .connection()
        .prepare("SELECT message, frank FROM held_message WHERE user_id = ?1 AND number = ?2")?;
    held.into_iter()
        .map(|mut held| {
            let octets = match held.unsaved.take() {
                Some(octets) => Some(octets),
                None => select
                    .query_row(params![db.user(), held.number], |row| {
                        Ok(HeldOctets {
                            message: row.get(0)?,
                            frank: row.get(1)?,
                        })
                    })
                    .optional()?,
            };
            Ok((held, octets))
        })
        .collect()
}

/// Brings `user`'s rows of the `pending_invite` table to `state`'s
/// invites: the rows of invites new since [`State::stored_invites`] are
/// written, a tree that came since is written into its row, the rows of
/// invites gone are deleted, and with nothing changed nothing is. With
/// [`State::stored_invites`] not known, the table is read for it. Returns
/// what the table then holds; an invite not in it has no row, and its
/// Welcome is gone.
fn write_invites(db: Db<'_>, state: &State) -> rusqlite::Result<StoredInvites> {
    let (connection, user) = (db.connection(), db.user());
    let read;
    let stored = match &state.stored_invites {
        Some(stored) => stored,
        None => {
            read = stored_invites(db)?;
            &read
        }
    };
    let mut now = stored.clone();
    for number in stored.keys() {
        if !state.invites.iter().any(|i| i.number == *number) {
            connection.execute(
                "DELETE FROM pending_invite WHERE user_id = ?1 AND number = ?2",
                params![user, number],
            )?;
            now.remove(number);
        }
    }
    for invite in &state.invites {
        let unsaved = match &invite.ratchet_tree {
            Some(Octets::Unsaved(tree)) => Some(tree),
            _ => None,
        };
        match stored.get(&invite.number) {
            // A Welcome counted as stored whose row is gone cannot be
            // written again: the invite is dropped ([`save`]).
            None => {
                let Octets::Unsaved(welcome) = &invite.welcome else {
                    continue;
                };
                connection.execute(
                    "INSERT INTO pending_invite (user_id, number, welcome, ratchet_tree)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![user, invite.number, welcome, unsaved],
                )?;
                now.insert(invite.number, unsaved.is_some());
            }
            Some(false) if unsaved.is_some() => {
                connection.execute(
                    "UPDATE pending_invite SET ratchet_tree = ?3 WHERE user_id = ?1 AND number = ?2",
                    params![user, invite.number, unsaved],
                )?;
                now.insert(invite.number, true);
            }
            Some(_) => {}
        }
    }
    Ok(now)
}

/// Brings `user`'s rows of the `held_message` table to `state`'s
/// [`State::held`]: the rows of messages no longer held are deleted, and
/// those not saved yet written, each once. With [`State::stored_held`]
/// not known, the table is read for it. Returns the numbers the table
/// then holds.
fn write_held(db: Db<'_>, state: &State) -> rusqlite::Result<std::collections::BTreeSet<u64>> {
    let (connection, user) = (db.connection(), db.user());
    let mut now = match &state.stored_held {
        Some(stored) => stored.clone(),
        None => connection
            .prepare("SELECT number FROM held_message WHERE user_id = ?1")?
            .query_map([user], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?,
    };
    let kept: std::collections::BTreeSet<u64> = state.held.iter().map(|h| h.number).collect();
    for number in now.difference(&kept).copied().collect::<Vec<_>>() {
        connection.execute(
            "DELETE FROM held_message WHERE user_id = ?1 AND number = ?2",
            params![user, number],
        )?;
        now.remove(&number);
    }
    for held in &state.held {
        if let Some(octets) = &held.unsaved {
            connection.execute(
                "INSERT OR REPLACE INTO held_message
                   (user_id, number, room, accepted_at, message, frank)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    user,
                    held.number,
                    held.room,
                    held.accepted_at.cast_signed(),
                    octets.message,
                    octets.frank
                ],
            )?;
            now.insert(held.number);
        }
    }
    Ok(now)
}

/// Brings `user`'s rows of the `awaiting_tree` table to `state`'s
/// [`State::awaiting`]: the rows of Welcomes no longer waiting are
/// deleted, and those not saved yet written, each once. With
/// [`State::stored_awaiting`] not known, the table is read for it.
/// Returns the numbers the table then holds.
fn write_awaiting(db: Db<'_>, state: &State) -> rusqlite::Result<std::collections::BTreeSet<u64>> {
    let (connection, user) = (db.connection(), db.user());
    let mut now = match &state.stored_awaiting {
        Some(stored) => stored.clone(),
        None => connection
            .prepare("SELECT number FROM awaiting_tree WHERE user_id = ?1")?
            .query_map([user], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?,
    };
    let kept: std::collections::BTreeSet<u64> = state.awaiting.iter().map(|a| a.number).collect();
    for number in now.difference(&kept).copied().collect::<Vec<_>>() {
        connection.execute(
            "DELETE FROM awaiting_tree WHERE user_id = ?1 AND number = ?2",
            params![user, number],
        )?;
        now.remove(&number);
    }
    for awaiting in &state.awaiting {
        if let Octets::Unsaved(welcome) = &awaiting.welcome {
            connection.execute(
                "INSERT OR REPLACE INTO awaiting_tree (user_id, number, welcome)
                 VALUES (?1, ?2, ?3)",
                params![user, awaiting.number, welcome],
            )?;
            now.insert(awaiting.number);
        }
    }
    Ok(now)
}

/// Brings `user`'s rows of the `consumed_welcome` table to `state`'s
/// [`State::consumed_welcomes`], as [`write_awaiting`] does.
fn write_consumed(db: Db<'_>, state: &State) -> rusqlite::Result<std::collections::BTreeSet<u64>> {
    let (connection, user) = (db.connection(), db.user());
    let mut now = match &state.stored_consumed {
        Some(stored) => stored.clone(),
        None => connection
            .prepare("SELECT number FROM consumed_welcome WHERE user_id = ?1")?
            .query_map([user], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?,
    };
    let kept: std::collections::BTreeSet<u64> =
        state.consumed_welcomes.iter().map(|c| c.number).collect();
    for number in now.difference(&kept).copied().collect::<Vec<_>>() {
        connection.execute(
            "DELETE FROM consumed_welcome WHERE user_id = ?1 AND number = ?2",
            params![user, number],
        )?;
        now.remove(&number);
    }
    for consumed in state.consumed_welcomes.iter().filter(|c| c.unsaved) {
        connection.execute(
            "INSERT OR REPLACE INTO consumed_welcome (user_id, number, digest)
             VALUES (?1, ?2, ?3)",
            params![user, consumed.number, consumed.digest],
        )?;
        now.insert(consumed.number);
    }
    Ok(now)
}

/// Whether `user`'s `agent_state` row already holds what [`save`] would
/// write for `state`: the same serialisation, compared as the text the
/// row holds, so a difference is a difference of state and never of
/// formatting; and its invites and held messages are the ones
/// [`State::stored_invites`] and [`State::stored_held`] say their tables
/// hold. A row that cannot be read, or is not there, answers `false` and
/// the caller writes.
pub(crate) fn is_saved(db: Db<'_>, state: &State) -> bool {
    if !state.rows_saved() {
        return false;
    }
    let (connection, user) = (db.connection(), db.user());
    let Ok(record) = record_of(state) else {
        return false;
    };
    let stored: Option<String> = connection
        .query_row(
            "SELECT record FROM agent_state WHERE user_id = ?1",
            params![user],
            |row| row.get(0),
        )
        .optional()
        .unwrap_or_default();
    stored.as_deref() == Some(record.as_str())
}

/// Writes `user`'s `state`, the rows of its invites, held messages and
/// kept Welcomes that changed ([`State::stored_invites`],
/// [`State::stored_held`], [`State::stored_awaiting`],
/// [`State::stored_consumed`]), and appends `undelivered` to its journal,
/// all or none: inside a transaction the caller has open, or in one of
/// its own. Once written, the octets of Welcomes, trees and held messages
/// are dropped from memory, read from their rows when needed.
///
/// A Welcome, tree or held message the state counts as stored whose row
/// is not there (after a rollback whose state could not be read again)
/// cannot be written from memory: the invite is then kept without its
/// tree, and an invite without its Welcome, a Welcome waiting for its
/// tree and the held message are dropped.
pub(crate) fn save(
    db: Db<'_>,
    state: &mut State,
    undelivered: &[Journaled],
) -> rusqlite::Result<()> {
    let connection = db.connection();
    let record = record_of(state).map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
    connection.execute_batch("SAVEPOINT agent_save")?;
    let written = connection
        .execute(
            "UPDATE agent_state SET record = ?1 WHERE user_id = ?2",
            params![record, db.user()],
        )
        .and_then(|rows| {
            if rows == 1 {
                Ok(())
            } else {
                Err(rusqlite::Error::QueryReturnedNoRows)
            }
        })
        .and_then(|()| {
            Ok((
                write_invites(db, state)?,
                write_held(db, state)?,
                write_awaiting(db, state)?,
                write_consumed(db, state)?,
            ))
        })
        .and_then(|rows| crate::journal::append(db, undelivered).map(|()| rows));
    match written {
        Ok((invites, held, awaiting, consumed)) => {
            connection.execute_batch("RELEASE agent_save")?;
            state.invites.retain(|i| invites.contains_key(&i.number));
            for invite in &mut state.invites {
                invite.welcome = Octets::Stored;
                invite.ratchet_tree = invites
                    .get(&invite.number)
                    .copied()
                    .unwrap_or(false)
                    .then_some(Octets::Stored);
            }
            state.held.retain(|h| held.contains(&h.number));
            for kept in &mut state.held {
                kept.unsaved = None;
            }
            state.awaiting.retain(|a| awaiting.contains(&a.number));
            for kept in &mut state.awaiting {
                kept.welcome = Octets::Stored;
            }
            state
                .consumed_welcomes
                .retain(|c| consumed.contains(&c.number));
            for kept in &mut state.consumed_welcomes {
                kept.unsaved = false;
            }
            state.stored_invites = Some(invites);
            state.stored_held = Some(held);
            state.stored_awaiting = Some(awaiting);
            state.stored_consumed = Some(consumed);
            Ok(())
        }
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK TO agent_save; RELEASE agent_save");
            Err(error)
        }
    }
}

fn state_io(path: &Path, what: &str, source: std::io::Error) -> AgentError {
    AgentError::State {
        path: path.to_path_buf(),
        detail: format!("cannot {what}"),
        source: Some(source),
    }
}

/// [`private_dir`], for [`crate::StateLock::take_dir`].
pub(crate) fn make_private_dir(dir: &Path, world_access: WorldAccess) -> Result<(), AgentError> {
    private_dir(dir, world_access)
}

/// Creates `dir` (and missing parents) with mode 0700, and holds an
/// existing one to [`crate::file_mode::check`].
fn private_dir(dir: &Path, world_access: WorldAccess) -> Result<(), AgentError> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| state_io(dir, "create", e))?;
    check_mode(dir, world_access)
}

/// Refuses anything but a regular file, and holds it to
/// [`crate::file_mode::check`].
fn private_file(path: &Path, world_access: WorldAccess) -> Result<(), AgentError> {
    // `O_CREAT|O_EXCL` fails with EEXIST on a directory too, so its
    // caller's AlreadyExists arm does not show that a file is there, and
    // the mode check would report a directory's mode (bead mimid-8se8).
    let metadata = std::fs::metadata(path).map_err(|e| state_io(path, "inspect", e))?;
    if !metadata.is_file() {
        return Err(AgentError::State {
            path: path.to_path_buf(),
            detail: "is not a regular file".to_owned(),
            source: None,
        });
    }
    check_mode(path, world_access)
}

fn check_mode(path: &Path, world_access: WorldAccess) -> Result<(), AgentError> {
    let mode = std::fs::metadata(path)
        .map_err(|e| state_io(path, "inspect", e))?
        .permissions()
        .mode();
    crate::file_mode::check(path, mode, world_access).map_err(AgentError::from)
}

/// The `agent_state` row with `room` marked out of sync at `epoch` for
/// `reason`, as JSON to write back (bead mimid-1wgh.172.2). INVENTED,
/// NOT FROM SPEC.
///
/// This is what AGENTS.md asks for in place of deleting a group's state:
/// "Never delete group state because decryption fails. Mark the group
/// out of sync and wait." The mark is this crate's own
/// (`Room::out_of_sync`, decision mimid-1wgh.4.61), so amending it goes
/// through the type that holds it rather than through a hand-written
/// UPDATE of the JSON.
///
/// A room the row does not hold is added with the mark on it, since a
/// room whose group is in OpenMLS's tables but whose row is gone is one
/// of the states an operator reaches for this to fix.
///
/// Only the room's entry is replaced in the row; every other field stays
/// as it was, so a row saved before its Welcomes or held messages moved
/// to their tables keeps them for the agent's next open to move (bead
/// mimid-hehk.319), rather than losing what the type reads but does not
/// write.
///
/// # Errors
///
/// [`serde_json::Error`] where `record` is not an `agent_state` row.
pub fn mark_out_of_sync(
    record: &str,
    room: &str,
    epoch: u64,
    reason: &str,
) -> Result<String, serde_json::Error> {
    let mut state: State = serde_json::from_str(record)?;
    let held = state.rooms.entry(room.to_owned()).or_insert(Room {
        status: RoomStatus::Active,
        out_of_sync: None,
        auto_resync: false,
        joined_epoch: None,
        left_self_room: false,
    });
    held.out_of_sync = Some((epoch, reason.to_owned()));
    // An operator's mark is not the accepted-Commit case the agent
    // retries by itself (bead mimid-hehk.272).
    held.auto_resync = false;
    let mut row: serde_json::Value = serde_json::from_str(record)?;
    row["rooms"][room] = serde_json::to_value(&*held)?;
    serde_json::to_string(&row)
}

/// Makes the database file at `path`, mode 0600, if there is none, so that
/// SQLite never makes it with wider permissions; its `-wal` and `-shm`
/// files take the file's.
///
/// An existing file is not opened, not even to be closed again: closing
/// any descriptor of a file drops every POSIX lock the process has on it
/// (fcntl(2)), SQLite's own among them, and another process's last
/// connection then takes the database for unused and deletes the
/// write-ahead log under this one's (<https://sqlite.org/howtocorrupt.html>
/// section 2.2). Nothing in the agent opens the file but SQLite and this.
///
/// # Errors
///
/// The file system's.
pub fn create_database_file(path: &Path) -> std::io::Result<()> {
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Err(error) if error.kind() != ErrorKind::AlreadyExists => Err(error),
        _ => Ok(()),
    }
}

/// The rooms one user's `agent_state` row names ([`rooms_at`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredRooms {
    /// Every room the device is or was in, in octet order, the ones it
    /// joined only to decline an invite among them.
    pub rooms: Vec<crate::RoomInfo>,
    /// Each Welcome not joined yet, waiting for its ratchet tree or not:
    /// the user's leaf is in that group since the inviter's Commit. The
    /// room is the Chat's the server stored it in, if it named one.
    pub invites: Vec<Option<String>>,
}

/// The rooms `tenant`'s `agent_state` row in the database at `path`
/// names, read without opening the user's agent: for `users remove`, whose
/// provider may be gone (docs/design/multi-user-agent.md §6.1; bead
/// mimid-vc8m.7.3). As of the agent's last save; none if the user's agent
/// has never been opened. Reads only.
///
/// # Errors
///
/// [`AgentError::Database`], and [`AgentError::State`] if the row does not
/// parse.
pub fn rooms_at(path: &Path, tenant: &Tenant) -> Result<StoredRooms, AgentError> {
    let record: Option<String> = crate::users::read_at(path, "reading the state", |connection| {
        connection
            .query_row(
                "SELECT record FROM agent_state WHERE user_id = ?1",
                [tenant.user_id()],
                |row| row.get(0),
            )
            .optional()
    })?;
    let Some(record) = record else {
        return Ok(StoredRooms::default());
    };
    let mut state: State = serde_json::from_str(&record).map_err(|e| AgentError::State {
        path: path.to_owned(),
        detail: format!("the agent state does not parse: {e}"),
        source: None,
    })?;
    // A row the agent has not opened since bead mimid-hehk.319.
    state.adopt_saved_awaiting();
    Ok(StoredRooms {
        rooms: state
            .rooms
            .into_iter()
            .map(|(uri, room)| crate::RoomInfo {
                uri,
                status: room.status,
            })
            .collect(),
        invites: state
            .invites
            .into_iter()
            .map(|invite| invite.room)
            .chain(state.awaiting.into_iter().map(|awaiting| awaiting.room))
            .collect(),
    })
}

/// What the `agent_state` row says, as JSON a dump writes (bead
/// mimid-1wgh.172.1). INVENTED, NOT FROM SPEC.
///
/// The row's type is this crate's own and private, so a reader outside it
/// would have to guess at field names that no test of theirs would
/// catch renaming. This deserializes the row through the type itself:
/// the view breaks where the row's own serde does, and loudly.
///
/// A long list is a count rather than its items, since what an operator
/// asks of it is how many; a per-room map is given in full, because
/// which room is broken is the question. No private key is here to
/// leave out: the row holds none, and the signature key in it is the
/// public half.
///
/// The held messages, the invites' Welcomes and trees, the Welcomes
/// waiting for their tree and the used Welcomes are in tables of their
/// own (`held_message`, `pending_invite`, `awaiting_tree`,
/// `consumed_welcome`), not in the row, so this does not count held
/// messages or used Welcomes (beads mimid-hehk.274, mimid-hehk.319).
///
/// # Errors
///
/// [`serde_json::Error`] where `record` is not an `agent_state` row.
pub fn describe_state(record: &str) -> Result<serde_json::Value, serde_json::Error> {
    use serde_json::json;

    let mut state: State = serde_json::from_str(record)?;
    state.adopt_saved_awaiting();
    let rooms: serde_json::Map<String, serde_json::Value> = state
        .rooms
        .iter()
        .map(|(room, held)| {
            let value = json!({
                "status": held.status,
                "out_of_sync": held.out_of_sync.as_ref().map(|(epoch, why)| json!({
                    "epoch": epoch,
                    "reason": why,
                })),
                "joined_epoch": held.joined_epoch,
                "last_seen": state.last_seen.get(room),
                "gap": state.gaps.get(room).map(|gap| json!(gap)),
            });
            (room.clone(), value)
        })
        .collect();
    Ok(json!({
        "user": state.user_uri,
        "signature_public_key": state.signature_public_key,
        "signature_key_bound": state.signature_key_bound,
        "did_webvh_credential": state.did_webvh_credential.is_some(),
        "rooms": rooms,
        // The two that answer "what is broken": a mark this device set
        // when it could not keep up, and a room whose Commits are gone.
        "out_of_sync": state
            .rooms
            .iter()
            .filter(|(_, held)| held.out_of_sync.is_some())
            .map(|(room, _)| room.clone())
            .collect::<Vec<String>>(),
        "gaps": state.gaps.keys().cloned().collect::<Vec<String>>(),
        "invites": state.invites.len(),
        "awaiting_tree": state.awaiting.len(),
        "reciprocal_grants": state.reciprocal_grants.len(),
        "key_packages": state.key_packages.len(),
        "key_package_state": state.key_package_state,
        "group_rooms": state.group_rooms.len(),
        "message_state": state.message_state,
        "handled": state.handled.len(),
        "in_progress": state.in_progress.as_ref().map(|(id, done)| json!({
            "message": id,
            "fanouts_handled": done,
        })),
        "last_handled": state.last_handled,
        "sent": state.sent.len(),
        "own_ids": state.own_ids.len(),
        "pinned_scids": state.pinned_scids,
        "presented_scids": state.presented_scids,
        "withdrawn": state.withdrawn,
        "unplugged": state.unplugged,
        "declining": state.declining,
        "unbind": state.unbind,
        "next_invite": state.next_invite,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Oracle: AGENTS.md's "secrets never reach logs": [`Whose::Single`]
    /// names its token's place without printing the token.
    #[test]
    fn whose_debug_redacts_the_live_token() {
        let token = "live-token-that-must-not-be-printed";
        let printed = format!("{:?}", Whose::Single { live_token: token });
        assert!(!printed.contains(token), "{printed}");
        assert!(printed.contains("Single"), "{printed}");
        assert!(printed.contains("live_token: \"<redacted>\""), "{printed}");
    }

    /// A directory where the database belongs is named as one (bead
    /// mimid-8se8). Opening it with `O_CREAT|O_EXCL` fails with EEXIST,
    /// as a file there would, so without the check it was reported as a
    /// file with the directory's mode.
    #[test]
    fn a_directory_at_the_database_path_is_not_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = StateDir::open(&dir.path().join("s")).unwrap();
        let path = dir.path().join("s").join(DATABASE_FILE);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o775)).unwrap();
        let err = state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap_err();
        assert!(
            matches!(&err, AgentError::State { path: p, detail, .. }
                if *p == path && detail == "is not a regular file"),
            "{err:?}"
        );
    }

    /// A held MLSMessage for `room` of `octets` octets.
    fn held_of(room: &str, octets: usize, accepted_at: u64) -> Held {
        Held::new(room.to_owned(), accepted_at, vec![0; octets], None)
    }

    /// Bead mimid-hehk.284: held messages are bounded by their octets,
    /// not their count. Three messages of most of a frame each, far
    /// fewer than any count limit, hold one room's worth at most: the
    /// oldest go first, and the newest of each room stays. With no
    /// invite pending, all rooms together hold one frame's worth; each
    /// pending invite or Welcome waiting for its tree adds one.
    #[test]
    fn held_messages_are_bounded_by_octets_per_room_and_per_pending_invite() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = StateDir::open(&dir.path().join("s")).unwrap();
        let (_, mut s, _) = state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        let big = mimid_live::MAX_MESSAGE_BYTES / 2 + 1;
        let kept = |s: &State| -> Vec<(String, u64)> {
            s.held
                .iter()
                .map(|h| (h.room.clone(), h.accepted_at))
                .collect()
        };

        // One room: two big messages pass its frame's worth, so the older
        // goes at once.
        s.hold(held_of("group:aa", big, 1));
        s.hold(held_of("group:aa", big, 2));
        assert_eq!(kept(&s), [("group:aa".to_owned(), 2)]);
        // A message of the room's very size still fits, alone.
        s.hold(held_of("group:aa", mimid_live::MAX_MESSAGE_BYTES, 3));
        assert_eq!(kept(&s), [("group:aa".to_owned(), 3)]);

        // No invite pending: two rooms share one frame's worth.
        s.held.clear();
        s.hold(held_of("group:aa", big, 4));
        s.hold(held_of("group:bb", big, 5));
        assert_eq!(kept(&s), [("group:bb".to_owned(), 5)]);

        // One pending invite and one Welcome waiting for its tree: three
        // frames' worth, a room's worth for each of their groups and one
        // for the rest.
        s.push_invite(b"w1".to_vec(), None, None, Some("aa".to_owned()));
        s.await_tree(b"w2".to_vec(), None, Some("bb".to_owned()));
        s.held.clear();
        let most = mimid_live::MAX_MESSAGE_BYTES - 1;
        for (at, room) in ["group:aa", "group:bb", "group:cc"].iter().enumerate() {
            s.hold(held_of(room, most, at as u64));
        }
        assert_eq!(s.held.len(), 3);
        // A fourth room, of no kept Welcome, pushes out only the other
        // such room.
        s.hold(held_of("group:dd", most, 9));
        assert_eq!(
            kept(&s).into_iter().map(|(r, _)| r).collect::<Vec<_>>(),
            ["group:aa", "group:bb", "group:dd"]
        );

        // Many small messages of one room are not cut at a count.
        s.held.clear();
        for at in 0..1000 {
            s.hold(held_of("group:aa", 100, at));
        }
        assert_eq!(s.held.len(), 1000);
    }

    /// Bead mimid-hehk.325: each pending invite's group and each
    /// Welcome waiting for its tree has a share of its own, and messages
    /// for groups no kept Welcome names share one more. One invite's
    /// room filling its share, and its inviter's messages for groups of
    /// their own, do not push out what is held for another invite's room
    /// or a Welcome waiting for its tree.
    #[test]
    fn one_rooms_held_messages_do_not_push_out_another_invites() {
        let dir = tempfile::tempdir().unwrap();
        let (_, _, mut s, _) = open_bob(dir.path());
        s.push_invite(b"w1".to_vec(), None, None, Some("aa".to_owned()));
        s.push_invite(b"w2".to_vec(), None, None, Some("bb".to_owned()));
        s.await_tree(b"w3".to_vec(), None, Some("cc".to_owned()));
        let most = mimid_live::MAX_MESSAGE_BYTES - 1;
        s.hold(held_of("group:bb", most, 1));
        s.hold(held_of("group:cc", most, 2));
        let mut at = 3;
        // Invite aa's room fills its share many times over, and groups no
        // kept Welcome names flood the shared one.
        for _ in 0..10 {
            s.hold(held_of("group:aa", most, at));
            at += 1;
        }
        for stranger in 0..100u8 {
            s.hold(held_of(&format!("group:{stranger:02x}ff"), most, at));
            at += 1;
        }
        let rooms: Vec<&str> = s.held.iter().map(|h| h.room.as_str()).collect();
        assert_eq!(rooms, ["group:bb", "group:cc", "group:aa", "group:63ff"]);
        // All together hold a share for each kept Welcome and one more.
        let total: usize = s.held.iter().map(|h| h.octets).sum();
        assert!(total <= HELD_OCTETS_PER_ROOM * (s.invites.len() + s.awaiting.len() + 1));
    }

    /// Opens (or makes) bob's state in `dir`, for the tests of what a
    /// save writes.
    fn open_bob(dir: &Path) -> (StateDir, Identity, State, Tenant) {
        let state_dir = StateDir::open(&dir.join("s")).unwrap();
        let (identity, state, user) = state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        (state_dir, identity, state, user)
    }

    /// Bead mimid-hehk.274: held messages are kept in rows of their own,
    /// written once, so a save after holding them does not write their
    /// octets again: the `agent_state` row stays small, and a save of
    /// another change writes no held row.
    #[test]
    fn a_save_after_holding_messages_does_not_rewrite_them() {
        let dir = tempfile::tempdir().unwrap();
        let (state_dir, identity, mut state, user) = open_bob(dir.path());
        let connection = identity.store().connection();
        let save_now = |state: &mut State| {
            let _turn = state_dir.gate().enter();
            save(user.on(connection), state, &[]).unwrap();
        };
        let record_length = || -> usize {
            connection
                .query_row("SELECT length(record) FROM agent_state", [], |row| {
                    row.get(0)
                })
                .unwrap()
        };
        save_now(&mut state);
        let empty = record_length();
        for at in 0..8 {
            state.hold(held_of("group:aa", 4096, at));
        }
        save_now(&mut state);
        assert!(
            record_length() < empty + 1024,
            "8 held messages of 4096 octets grew the row from {empty} to {} octets",
            record_length()
        );
        let held_rows = || -> i64 {
            connection
                .query_row("SELECT count(*) FROM held_message", [], |row| row.get(0))
                .unwrap()
        };
        assert_eq!(held_rows(), 8);
        assert!(
            state.held.iter().all(|h| h.unsaved.is_none()),
            "not resident"
        );
        let turn = state_dir.gate().enter();
        connection
            .execute_batch(
                "CREATE TEMP TABLE held_write (n INTEGER);
                 CREATE TEMP TRIGGER held_inserted AFTER INSERT ON held_message
                 BEGIN INSERT INTO held_write VALUES (1); END;
                 CREATE TEMP TRIGGER held_deleted AFTER DELETE ON held_message
                 BEGIN INSERT INTO held_write VALUES (1); END;",
            )
            .unwrap();
        drop(turn);
        state.message_state = Some("7".to_owned());
        save_now(&mut state);
        assert!(record_length() < empty + 1024);
        let written: i64 = connection
            .query_row("SELECT count(*) FROM held_write", [], |row| row.get(0))
            .unwrap();
        assert_eq!(written, 0, "a save of no held change writes no held row");
        // Dropping a room's messages deletes their rows, and only those.
        state.hold(held_of("group:bb", 10, 9));
        state.drop_held(&["group:aa".to_owned()]);
        save_now(&mut state);
        assert_eq!(held_rows(), 1);
    }

    /// Bead mimid-hehk.274: a pending invite's ratchet tree is not
    /// resident: once saved, the state in memory holds no copy of it, and
    /// it is read from its row when it is needed.
    #[test]
    fn a_pending_invites_tree_is_not_held_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let tree = "c0ffee".repeat(64);
        {
            let (state_dir, identity, _, _) = open_bob(dir.path());
            let _turn = state_dir.gate().enter();
            identity
                .store()
                .connection()
                .execute(
                    "UPDATE agent_state SET record =
                       json_set(record, '$.invites', json(?1), '$.next_invite', 2)",
                    [format!(
                        r#"[{{"welcome":"0a0b","ratchet_tree":"{tree}","number":1}}]"#
                    )],
                )
                .unwrap();
        }
        // Moved to the table at this open, and not kept.
        let (_, _, state, _) = open_bob(dir.path());
        let resident = format!("{state:?}");
        assert!(!resident.contains(&tree), "{resident}");
        let bytes = format!("{:?}", hex::decode(&tree).unwrap());
        assert!(!resident.contains(&bytes[1..bytes.len() - 1]), "{resident}");
        drop(state);
        // And at an ordinary open.
        let (_, _, state, _) = open_bob(dir.path());
        let resident = format!("{state:?}");
        assert!(!resident.contains(&tree), "{resident}");
        assert!(!resident.contains(&bytes[1..bytes.len() - 1]), "{resident}");
    }

    /// Bead mimid-hehk.274: a row saved before the `held_message` table
    /// (`tests/fixtures/held/v5-held.json`, written by the code before
    /// it) has its held messages moved to the table at the open, in
    /// order, and removed from the row; the replay reads the same octets
    /// back, and a message replayed or dropped leaves its row at the next
    /// save, which writes no other held row.
    #[test]
    fn held_messages_of_an_old_row_move_to_their_table_at_the_open() {
        let fixture = include_str!("../tests/fixtures/held/v5-held.json");
        let dir = tempfile::tempdir().unwrap();
        {
            let (state_dir, identity, _, _) = open_bob(dir.path());
            let _turn = state_dir.gate().enter();
            identity
                .store()
                .connection()
                .execute(
                    "UPDATE agent_state SET record = json_set(record, '$.held', json(?1))",
                    [fixture.trim()],
                )
                .unwrap();
        }
        let (state_dir, identity, mut state, user) = open_bob(dir.path());
        let connection = identity.store().connection();
        let record: String = connection
            .query_row("SELECT record FROM agent_state", [], |row| row.get(0))
            .unwrap();
        assert!(!record.contains("\"held\""), "{record}");
        type Row = (u64, String, i64, Vec<u8>, Option<Vec<u8>>);
        let rows = || -> Vec<Row> {
            connection
                .prepare(
                    "SELECT number, room, accepted_at, message, frank FROM held_message
                     ORDER BY number",
                )
                .unwrap()
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let x = "mimi://a.example/r/x".to_owned();
        assert_eq!(
            rows(),
            [
                (
                    1,
                    "group:aa".to_owned(),
                    1_700_000_000_000,
                    vec![0, 1, 2, 3, 4],
                    Some(vec![0xf1, 0xf2])
                ),
                (2, x.clone(), 1_700_000_000_001, vec![0x0a, 0x0b], None),
                (
                    3,
                    "group:aa".to_owned(),
                    1_700_000_000_002,
                    vec![5, 6, 7, 8],
                    None
                ),
            ]
        );
        assert!(is_saved(user.on(connection), &state), "moved at the open");
        assert!(state.held.iter().all(|h| h.unsaved.is_none()));
        assert_eq!(
            state
                .held
                .iter()
                .map(|h| (h.number, h.octets))
                .collect::<Vec<_>>(),
            [(1, 7), (2, 2), (3, 4)]
        );

        // A join of group:aa reads its two back, in order.
        let (replay, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut state.held)
            .into_iter()
            .partition(|h| h.room == "group:aa");
        state.held = keep;
        let replay = held_octets(user.on(connection), replay).unwrap();
        let octets: Vec<_> = replay
            .iter()
            .map(|(h, o)| {
                let o = o.as_ref().unwrap();
                (h.accepted_at, o.message.clone(), o.frank.clone())
            })
            .collect();
        assert_eq!(
            octets,
            [
                (
                    1_700_000_000_000,
                    vec![0, 1, 2, 3, 4],
                    Some(vec![0xf1, 0xf2])
                ),
                (1_700_000_000_002, vec![5, 6, 7, 8], None),
            ]
        );
        let turn = state_dir.gate().enter();
        connection
            .execute_batch(
                "CREATE TEMP TABLE held_write (n INTEGER);
                 CREATE TEMP TRIGGER held_inserted AFTER INSERT ON held_message
                 BEGIN INSERT INTO held_write VALUES (1); END;",
            )
            .unwrap();
        save(user.on(connection), &mut state, &[]).unwrap();
        drop(turn);
        assert_eq!(rows(), [(2, x, 1_700_000_000_001, vec![0x0a, 0x0b], None)]);
        let inserted: i64 = connection
            .query_row("SELECT count(*) FROM held_write", [], |row| row.get(0))
            .unwrap();
        assert_eq!(inserted, 0, "the message still held is not written again");
        // The next message is numbered after every row kept.
        state.hold(held_of("group:bb", 3, 9));
        assert_eq!(state.held.last().unwrap().number, 3);
    }

    #[test]
    fn invite_numbers_stay_put_when_an_earlier_invite_is_joined() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = StateDir::open(&dir.path().join("s")).unwrap();
        let (_, mut s, _) = state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        assert_eq!(s.push_invite(b"w1".to_vec(), None, None, None), 1);
        assert_eq!(s.push_invite(b"w2".to_vec(), None, None, None), 2);
        s.invites.remove(0);
        assert_eq!(s.invites[0].number, 2);
        assert_eq!(s.push_invite(b"w3".to_vec(), None, None, None), 3);
    }

    /// What a dump says about this row is what the row holds, and the
    /// two questions an operator asks it first are which rooms this
    /// device knows are broken: one it marked out of sync itself, and
    /// one whose Commits are gone (bead mimid-1wgh.172.1).
    #[test]
    fn the_described_row_names_every_broken_room_and_counts_the_long_lists() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = StateDir::open(&dir.path().join("s")).unwrap();
        let (_, mut state, _) = state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        let behind = "mimi://a.example/r/behind";
        let lost = "mimi://a.example/r/lost";
        let well = "mimi://a.example/r/well";
        for (room, out_of_sync) in [
            (behind, Some((7, "a Commit would not apply".to_owned()))),
            (lost, None),
            (well, None),
        ] {
            state.rooms.insert(
                room.to_owned(),
                Room {
                    status: RoomStatus::Active,
                    out_of_sync,
                    auto_resync: false,
                    joined_epoch: None,
                    left_self_room: false,
                },
            );
        }
        state.gaps.insert(
            lost.to_owned(),
            Gap {
                from: Some(4),
                to: 9,
            },
        );
        state.last_seen.insert(behind.to_owned(), 1_700_000_000_000);
        state.key_packages = vec!["k1".to_owned(), "k2".to_owned(), "k3".to_owned()];
        state.mark_handled("c1", "m1");
        state.mark_handled("c1", "m2");
        state.push_invite(vec![0xaa], None, None, None);

        let described =
            describe_state(&serde_json::to_string(&state).unwrap()).expect("the row describes");
        assert_eq!(described["user"], "mimi://a.example/u/bob");
        assert_eq!(
            described["out_of_sync"],
            serde_json::json!([behind]),
            "the one it marked itself: {described:#?}"
        );
        assert_eq!(
            described["gaps"],
            serde_json::json!([lost]),
            "and the one whose Commits are gone: {described:#?}"
        );
        assert_eq!(described["rooms"][behind]["out_of_sync"]["epoch"], 7);
        assert_eq!(
            described["rooms"][behind]["out_of_sync"]["reason"],
            "a Commit would not apply"
        );
        assert_eq!(
            described["rooms"][behind]["last_seen"],
            1_700_000_000_000_i64
        );
        assert_eq!(described["rooms"][lost]["gap"]["to"], 9);
        assert!(
            described["rooms"][well]["out_of_sync"].is_null()
                && described["rooms"][well]["gap"].is_null(),
            "and says nothing of a room that is fine: {described:#?}"
        );

        // A long list is its count, which is what is asked of it.
        assert_eq!(described["key_packages"], 3);
        assert_eq!(described["handled"], 2);
        assert_eq!(described["invites"], 1);

        // The signature key in the row is the public half, and no
        // private key is in the row at all.
        let text = serde_json::to_string(&described).unwrap();
        assert!(text.contains("signature_public_key"), "{text}");
        assert!(!text.contains("private"), "{text}");
    }

    /// What [`is_saved`] answers has to be the state and not its
    /// spelling: the same state is saved however often it is serialised,
    /// and one changed field is a change (bead mimid-604m.7).
    #[test]
    fn a_state_counts_as_saved_only_while_it_matches_the_row() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = StateDir::open(&dir.path().join("s")).unwrap();
        let (identity, mut state, user) = state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        let connection = identity.store().connection();
        assert!(
            is_saved(user.on(connection), &state),
            "as written at first use"
        );

        state
            .pinned_scids
            .insert("mimi://a.example/u/alice".to_owned(), "scid".to_owned());
        assert!(!is_saved(user.on(connection), &state), "one field changed");
        {
            let _turn = state_dir.gate().enter();
            save(user.on(connection), &mut state, &[]).unwrap();
        }
        assert!(is_saved(user.on(connection), &state), "saved again");

        // Another state's row is not this one's.
        let other = StateDir::open(&dir.path().join("o")).unwrap();
        let (_, mine, _) = other
            .load_or_create(
                "mimi://a.example/u/carol",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        assert!(!is_saved(user.on(connection), &mine));
    }

    /// An invite's Welcome and tree live in the `pending_invite` table
    /// and not in the `agent_state` row; a state saved before, with them
    /// in the row, has them moved at its next open; a row is written when
    /// its invite comes or changes and deleted when it goes, and a save
    /// that changes no invite writes none (bead mimid-hehk.8).
    ///
    /// Oracle: the table's rows, the stored row's JSON, and an
    /// `AFTER INSERT` and `AFTER DELETE` trigger counting the table's
    /// writes.
    #[test]
    fn invites_are_kept_in_their_table_and_written_when_they_change() {
        const BOB: &str = "mimi://a.example/u/bob";
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            let state_dir = StateDir::open(&dir.path().join("s")).unwrap();
            let (identity, state, user) = state_dir
                .load_or_create(
                    BOB,
                    Whose::Single {
                        live_token: "token",
                    },
                    &crate::DidWebvhConfig::default(),
                )
                .unwrap();
            (state_dir, identity, state, user)
        };
        let (state_dir, identity, _, _) = open();
        let turn = state_dir.gate().enter();
        // A row as saved before the table: both invites' octets in it.
        identity
            .store()
            .connection()
            .execute(
                "UPDATE agent_state SET record =
                   json_set(record, '$.invites', json(?1), '$.next_invite', 3)",
                [r#"[{"welcome":"0a0b","ratchet_tree":"0c","number":1},
                     {"welcome":"0d","ratchet_tree":null,"number":2,"room":"mimi://a.example/r/x"}]"#],
            )
            .unwrap();
        drop((turn, state_dir, identity));

        let (state_dir, identity, mut state, user) = open();
        let connection = identity.store().connection();
        let invites = |state: &State| {
            state
                .invites
                .iter()
                .map(|i| {
                    (
                        i.number,
                        i.welcome.clone(),
                        i.digest,
                        i.ratchet_tree.clone(),
                    )
                })
                .collect::<Vec<_>>()
        };
        // The tree moved to its row at the open, and is read from there.
        assert_eq!(
            invites(&state),
            [
                (
                    1,
                    Octets::Stored,
                    welcome_digest(&[0x0a, 0x0b]),
                    Some(Octets::Stored)
                ),
                (2, Octets::Stored, welcome_digest(&[0x0d]), None)
            ]
        );
        assert_eq!(
            invite_octets(user.on(connection), 1).unwrap(),
            Some((vec![0x0a, 0x0b], Some(vec![0x0c])))
        );
        assert_eq!(
            state.invites[1].room.as_deref(),
            Some("mimi://a.example/r/x")
        );
        let record: String = connection
            .query_row("SELECT record FROM agent_state", [], |row| row.get(0))
            .unwrap();
        assert!(
            !record.contains("\"welcome\"") && !record.contains("\"ratchet_tree\""),
            "{record}"
        );
        let rows = || -> Vec<(u64, Vec<u8>, Option<Vec<u8>>)> {
            connection
                .prepare("SELECT number, welcome, ratchet_tree FROM pending_invite ORDER BY number")
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(
            rows(),
            [
                (1, vec![0x0a, 0x0b], Some(vec![0x0c])),
                (2, vec![0x0d], None)
            ]
        );
        assert!(is_saved(user.on(connection), &state), "moved at the open");

        let turn = state_dir.gate().enter();
        connection
            .execute_batch(
                "CREATE TEMP TABLE invite_write (n INTEGER);
                 CREATE TEMP TRIGGER invite_inserted AFTER INSERT ON pending_invite
                 BEGIN INSERT INTO invite_write VALUES (1); END;
                 CREATE TEMP TRIGGER invite_deleted AFTER DELETE ON pending_invite
                 BEGIN INSERT INTO invite_write VALUES (1); END;",
            )
            .unwrap();
        drop(turn);
        let written = || -> i64 {
            connection
                .query_row("SELECT count(*) FROM invite_write", [], |row| row.get(0))
                .unwrap()
        };
        let save_now = |state: &mut State| {
            let _turn = state_dir.gate().enter();
            save(user.on(connection), state, &[]).unwrap();
        };

        // A change elsewhere in the state writes no invite.
        state.message_state = Some("7".to_owned());
        save_now(&mut state);
        assert_eq!(written(), 0, "a save of no invite change");

        // A tree that comes later, a new invite and one gone.
        state.invites[1].ratchet_tree = Some(Octets::Unsaved(vec![0x0e]));
        state.push_invite(vec![0x0f], None, None, None);
        state.invites.remove(0);
        save_now(&mut state);
        assert_eq!(
            rows(),
            [(2, vec![0x0d], Some(vec![0x0e])), (3, vec![0x0f], None)]
        );
        assert_eq!(state.invites[0].ratchet_tree, Some(Octets::Stored));
        // The row of the invite gone deleted, and the new one inserted;
        // the tree that came later is an UPDATE, which no trigger counts.
        assert_eq!(written(), 2);

        // Not known: the table read, a stale row deleted.
        let turn = state_dir.gate().enter();
        connection
            .execute(
                "INSERT INTO pending_invite (user_id, number, welcome) VALUES (?1, 9, x'00')",
                [user.user_id()],
            )
            .unwrap();
        drop(turn);
        state.stored_invites = None;
        assert!(!is_saved(user.on(connection), &state));
        save_now(&mut state);
        assert_eq!(
            rows(),
            [(2, vec![0x0d], Some(vec![0x0e])), (3, vec![0x0f], None)]
        );
        assert!(is_saved(user.on(connection), &state));
    }

    /// [`State::presented_scids`] keeps one SCID per contact, the
    /// latest, and no more than [`MAX_PRESENTED_SCIDS`] contacts: past it
    /// the oldest goes (bead mimid-7n7n.10.4).
    #[test]
    fn presented_scids_keep_the_latest_per_contact_and_the_newest_contacts() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = StateDir::open(&dir.path().join("s")).unwrap();
        let (_, mut state, _) = state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        let user = |n: usize| format!("mimi://a.example/u/c{n}");
        state.record_presented_scid(&user(0), "first");
        state.record_presented_scid(&user(0), "second");
        assert_eq!(state.presented_scid(&user(0)), Some("second"));
        assert_eq!(state.presented_scids.len(), 1);
        for n in 1..=MAX_PRESENTED_SCIDS {
            state.record_presented_scid(&user(n), "scid");
        }
        assert_eq!(state.presented_scids.len(), MAX_PRESENTED_SCIDS);
        assert_eq!(state.presented_scid(&user(0)), None, "the oldest went");
        assert_eq!(state.presented_scid(&user(1)), Some("scid"));
        assert_eq!(
            state.presented_scid(&user(MAX_PRESENTED_SCIDS)),
            Some("scid")
        );
        state.forget_presented_scid(&user(1));
        assert_eq!(state.presented_scid(&user(1)), None);
    }

    #[test]
    fn state_reloads_and_refuses_another_user() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let (identity, _, _) = StateDir::open(&path)
            .unwrap()
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        let public = identity.signature_public_key().to_vec();
        drop(identity);
        let (again, _, _) = StateDir::open(&path)
            .unwrap()
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        assert_eq!(again.signature_public_key(), public);
        drop(again);
        assert!(matches!(
            StateDir::open(&path).unwrap().load_or_create(
                "mimi://a.example/u/eve",
                Whose::Single {
                    live_token: "token"
                },
                &crate::DidWebvhConfig::default()
            ),
            Err(AgentError::State { .. })
        ));
    }

    /// The MLS and state connection puts the file in a write-ahead log
    /// (decision mimid-1wgh.134, bead mimid-604m.4), so a writer among the
    /// agent's four connections stops excluding every reader. The mode is
    /// read by a connection that set nothing, since it belongs to the
    /// database and not to the connection that set it.
    /// Every connection the agent opens on its database commits without
    /// waiting for the device: `synchronous` is NORMAL, not SQLite's
    /// default FULL.
    ///
    /// What that gives up is the last commits to a power loss or an
    /// operating-system crash. A transaction stays atomic, the database
    /// stays consistent, and a commit survives a crash of this process,
    /// which is the case the outbox and the ratchet-generation hazard
    /// are about (docs/design/agent-frontends.md section 3 step 10).
    ///
    /// Per connection, unlike `journal_mode`, so each of the four the
    /// process opens sets it and each is asserted where it is set.
    #[test]
    fn a_configured_connection_does_not_flush_on_every_commit() {
        let dir = tempfile::tempdir().unwrap();
        let connection = Connection::open(dir.path().join("s.sqlite")).unwrap();
        configure(&connection).unwrap();
        let synchronous: i64 = connection
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        assert_eq!(synchronous, 1, "NORMAL (1), not FULL (2)");
    }

    #[test]
    fn the_database_is_in_wal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        drop(
            StateDir::open(&path)
                .unwrap()
                .load_or_create(
                    "mimi://a.example/u/bob",
                    Whose::Single {
                        live_token: "token",
                    },
                    &crate::DidWebvhConfig::default(),
                )
                .unwrap(),
        );
        let connection = Connection::open(path.join(DATABASE_FILE)).unwrap();
        let mode: String = connection
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    }

    /// A daemon killed mid-write leaves a log beside the database, which
    /// the next start must recover rather than refuse: the identity comes
    /// back, and the log and its database keep mode 0600. The image of the
    /// killed daemon is the database and its log copied while a store
    /// still holds them open, which is what is on disk when nothing
    /// checkpointed.
    #[test]
    fn a_log_left_by_a_killed_daemon_is_recovered() {
        let config = crate::DidWebvhConfig::default();
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("live");
        let state_dir = StateDir::open(&live).unwrap();
        let (identity, _, _) = state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &config,
            )
            .unwrap();
        let public = identity.signature_public_key().to_vec();

        // Still open, and far short of the auto-checkpoint, so the log
        // holds writes the database file does not have.
        let log = live.join(format!("{DATABASE_FILE}-wal"));
        assert!(log.exists(), "no log beside the database");
        assert!(
            std::fs::metadata(&log).unwrap().len() > 0,
            "the log is empty"
        );
        let killed = dir.path().join("killed");
        DirBuilder::new().mode(0o700).create(&killed).unwrap();
        for file in [DATABASE_FILE, &format!("{DATABASE_FILE}-wal")] {
            std::fs::copy(live.join(file), killed.join(file)).unwrap();
        }
        drop(identity);
        drop(state_dir);

        let (again, _, _) = StateDir::open(&killed)
            .unwrap()
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &config,
            )
            .unwrap();
        assert_eq!(again.signature_public_key(), public);
        drop(again);
        for file in [DATABASE_FILE, &format!("{DATABASE_FILE}-wal")] {
            let path = killed.join(file);
            if path.exists() {
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{}", path.display());
            }
        }
    }

    /// The database is made 0600 with this crate's schema version, and a
    /// database of another version is refused, not converted: an older
    /// one, of the single-user layout, with [`AgentError::OldSchema`].
    #[test]
    fn the_database_is_private_and_another_schema_version_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let config = crate::DidWebvhConfig::default();
        drop(
            StateDir::open(&path)
                .unwrap()
                .load_or_create(
                    "mimi://a.example/u/bob",
                    Whose::Single {
                        live_token: "token",
                    },
                    &config,
                )
                .unwrap(),
        );
        let file = path.join(DATABASE_FILE);
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let connection = Connection::open(&file).unwrap();
        let version = |c: &Connection| -> i64 {
            c.query_row(
                "SELECT version FROM schema_version WHERE part = 'agent'",
                [],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert_eq!(version(&connection), SCHEMA_VERSION);
        for other in [SCHEMA_VERSION - 1, SCHEMA_VERSION + 1] {
            connection
                .execute(
                    "UPDATE schema_version SET version = ?1 WHERE part = 'agent'",
                    [other],
                )
                .unwrap();
            match StateDir::open(&path).unwrap().load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &config,
            ) {
                Err(AgentError::OldSchema { old, .. }) if other < SCHEMA_VERSION => {
                    assert_eq!(
                        old,
                        crate::OldSchema {
                            part: "agent".to_owned(),
                            found: other,
                            required: SCHEMA_VERSION,
                        }
                    );
                }
                Err(AgentError::State { detail, .. }) if other > SCHEMA_VERSION => {
                    assert!(
                        detail.contains(&format!("schema version {other}")),
                        "{detail}"
                    );
                }
                other => panic!("not refused as it should be: {:?}", other.map(|_| ())),
            }
        }
    }

    /// A database of the single-user layout (agent schema version 4, as
    /// that agent wrote it, its `agent_state` keyed by the user's URI) is
    /// refused with [`AgentError::OldSchema`], which names the version
    /// found and the one read and says a fresh database is needed, and is
    /// left byte for byte as it was (bead mimid-vc8m.3; Mark, 2026-12-10:
    /// no migration).
    #[test]
    fn a_single_user_database_is_refused_and_left_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        let file = path.join(DATABASE_FILE);
        {
            let old = Connection::open(&file).unwrap();
            old.pragma_update(None, "journal_mode", "WAL").unwrap();
            old.execute_batch(
                "CREATE TABLE schema_version (part TEXT PRIMARY KEY NOT NULL,
                                              version INTEGER NOT NULL);
                 CREATE TABLE agent_state (user TEXT PRIMARY KEY NOT NULL, record TEXT NOT NULL);
                 CREATE TABLE journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, entry TEXT NOT NULL);
                 INSERT INTO schema_version VALUES ('agent', 4), ('store', 15);
                 INSERT INTO agent_state VALUES ('mimi://a.example/u/bob', '{}');",
            )
            .unwrap();
            // Checkpointed, so the bytes compared are all in the file.
            old.pragma_update(None, "journal_mode", "DELETE").unwrap();
        }
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = std::fs::read(&file).unwrap();

        let err = StateDir::open(&path)
            .unwrap()
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .map(|_| ())
            .unwrap_err();
        match &err {
            AgentError::OldSchema { path: refused, old } => {
                assert_eq!(*refused, file);
                assert_eq!((old.found, old.required), (4, SCHEMA_VERSION));
            }
            other => panic!("not refused as old: {other:?}"),
        }
        let said = std::error::Error::source(&err).unwrap().to_string();
        assert!(said.contains("version 4"), "{said}");
        assert!(
            said.contains(&format!("version {SCHEMA_VERSION}")),
            "{said}"
        );
        assert!(said.contains("fresh database"), "{said}");
        assert_eq!(
            std::fs::read(&file).unwrap(),
            before,
            "the database changed"
        );
        assert!(
            !path.join(format!("{DATABASE_FILE}-wal")).exists()
                || std::fs::metadata(path.join(format!("{DATABASE_FILE}-wal")))
                    .unwrap()
                    .len()
                    == 0,
            "something was written to a log"
        );
    }

    /// A directory holding a file of a layout before `mimid.sqlite`,
    /// `agent.sqlite` among them, is refused, and no database is made in
    /// it.
    #[test]
    fn the_older_layout_is_refused() {
        for old in OLD_FILES {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("s");
            let state_dir = StateDir::open(&path).unwrap();
            std::fs::write(path.join(old), b"{}").unwrap();
            match state_dir.load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            ) {
                Err(AgentError::State {
                    path: refused,
                    detail,
                    ..
                }) => {
                    assert_eq!(refused, path.join(old));
                    if old == "agent.sqlite" {
                        assert!(detail.contains("earlier name"), "{detail}");
                        assert!(detail.contains("mimid.sqlite"), "{detail}");
                    } else {
                        assert!(detail.contains("older state layout"), "{detail}");
                    }
                }
                other => panic!("{old} not refused: {:?}", other.map(|_| ())),
            }
            assert!(!path.join(DATABASE_FILE).exists(), "{old}");
        }
    }

    /// Bead mimid-1wgh.177.1.26 (clean-room finding S8): a `messageId` is
    /// unique within its Chat only (docs/design/binary-live-stream.md
    /// §6.1 rule 7, §6.7), so a Message handled in one Chat does not make
    /// another Chat's Message of the same id handled.
    #[test]
    fn a_message_is_handled_in_its_own_chat_only() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = StateDir::open(&dir.path().join("s")).unwrap();
        let (_, mut state, _) = state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        state.mark_handled("C1", "M1");
        assert!(state.was_handled("C1", "M1"));
        assert!(!state.was_handled("C2", "M1"), "another Chat's M1");
        assert!(!state.was_handled("C1", "M2"));
    }

    /// Bead mimid-1wgh.177.1.26: a state saved when `handled` held bare
    /// ids still loads, and each such id counts as handled in any Chat,
    /// which is what it meant then; what is saved now carries the Chat.
    #[test]
    fn a_state_with_handled_ids_of_no_chat_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = StateDir::open(&dir.path().join("s")).unwrap();
        let (_, mut state, _) = state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        state.mark_handled("C1", "M1");
        let mut record: serde_json::Value =
            serde_json::from_str(&record_of(&state).unwrap()).unwrap();
        assert_eq!(
            record["handled"],
            serde_json::json!([{"chat": "C1", "id": "M1"}]),
            "saved with its Chat"
        );
        record["handled"] = serde_json::json!(["M0", {"chat": "C1", "id": "M1"}]);
        let loaded: State = serde_json::from_value(record).unwrap();
        assert!(loaded.was_handled("C1", "M0") && loaded.was_handled("C9", "M0"));
        assert!(loaded.was_handled("C1", "M1") && !loaded.was_handled("C9", "M1"));
    }

    /// Bead mimid-1wgh.177.1.43 (follow-up to clean-room finding S8): a
    /// `messageId` is unique within its Chat only, and §6.7 of
    /// docs/design/binary-live-stream.md pairs an `Ack`'s `messageIds`
    /// with the Chat bound to the request's room. A Message of another
    /// Chat with the id of one this device sent is not its own.
    #[test]
    fn an_own_message_id_is_own_in_its_room_only() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = StateDir::open(&dir.path().join("s")).unwrap();
        let (_, mut state, _) = state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        state.remember_own_ids("R1", &["M1".to_owned()]);
        assert!(state.is_own_id(Some("R1"), "M1"));
        assert!(!state.is_own_id(Some("R2"), "M1"), "another Chat's M1");
        assert!(
            !state.is_own_id(None, "M1"),
            "a Chat bound to no known room"
        );
        assert!(!state.is_own_id(Some("R1"), "M2"));
    }

    /// Bead mimid-1wgh.177.1.43: the newest [`MAX_SENT`] ids are kept.
    #[test]
    fn own_message_ids_keep_the_newest() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = StateDir::open(&dir.path().join("s")).unwrap();
        let (_, mut state, _) = state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        let ids: Vec<String> = (0..=MAX_SENT).map(|i| format!("M{i}")).collect();
        state.remember_own_ids("R1", &ids);
        assert_eq!(state.own_ids.len(), MAX_SENT);
        assert!(!state.is_own_id(Some("R1"), "M0"), "the oldest is dropped");
        assert!(state.is_own_id(Some("R1"), &format!("M{MAX_SENT}")));
    }

    /// Bead mimid-1wgh.177.1.43: a state saved when `own_ids` held bare
    /// ids still loads, and each such id counts as own in any Chat, which
    /// is what it meant then; what is saved now carries the room.
    #[test]
    fn a_state_with_own_ids_of_no_room_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = StateDir::open(&dir.path().join("s")).unwrap();
        let (_, mut state, _) = state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        state.remember_own_ids("R1", &["M1".to_owned()]);
        let mut record: serde_json::Value =
            serde_json::from_str(&record_of(&state).unwrap()).unwrap();
        assert_eq!(
            record["own_ids"],
            serde_json::json!([{"room": "R1", "id": "M1"}]),
            "saved with its room"
        );
        record["own_ids"] = serde_json::json!(["M0", {"room": "R1", "id": "M1"}]);
        let loaded: State = serde_json::from_value(record).unwrap();
        assert!(loaded.is_own_id(Some("R1"), "M0") && loaded.is_own_id(Some("R9"), "M0"));
        assert!(loaded.is_own_id(None, "M0"));
        assert!(loaded.is_own_id(Some("R1"), "M1") && !loaded.is_own_id(Some("R9"), "M1"));
    }

    #[test]
    fn a_world_readable_directory_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let refused = StateDir::open(&path).err().unwrap();
        assert!(
            matches!(&refused, AgentError::State { path: p, detail, .. }
                if *p == path
                    && detail.contains("0o755")
                    && detail.contains(&format!("chmod o-rwx {}", path.display()))
                    && detail.contains("allow_world_access_to_state = true")),
            "{refused:?}"
        );
    }

    /// Bead mimid-ed63: a state directory and database restored under a
    /// umask of 002, so their group can reach them, open with a warning
    /// for each; before, the agent refused to start.
    #[test]
    fn a_group_readable_directory_and_database_open_with_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        {
            let state_dir = StateDir::open(&path).unwrap();
            state_dir
                .load_or_create(
                    "mimi://a.example/u/bob",
                    Whose::Single {
                        live_token: "token",
                    },
                    &crate::DidWebvhConfig::default(),
                )
                .unwrap();
        }
        let database = path.join(DATABASE_FILE);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o770)).unwrap();
        std::fs::set_permissions(&database, std::fs::Permissions::from_mode(0o660)).unwrap();
        let captured = mimid_telemetry::logging::testing::lines(|| {
            let state_dir = StateDir::open(&path).unwrap();
            state_dir
                .load_or_create(
                    "mimi://a.example/u/bob",
                    Whose::Single {
                        live_token: "token",
                    },
                    &crate::DidWebvhConfig::default(),
                )
                .unwrap();
        });
        let warned: Vec<_> = captured
            .iter()
            .filter(|line| line["event"] == "agent_state_group_access")
            .map(|line| {
                (
                    line["fields"]["path"].clone(),
                    line["fields"]["mode"].clone(),
                )
            })
            .collect();
        assert_eq!(
            warned,
            [
                (path.display().to_string().into(), "0o770".into()),
                (database.display().to_string().into(), "0o660".into()),
            ],
            "{captured:?}"
        );
    }

    /// Bead mimid-ed63: the user who means it opens a world-readable state
    /// directory and database.
    #[test]
    fn the_override_opens_a_world_readable_directory_and_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        {
            let state_dir = StateDir::open(&path).unwrap();
            state_dir
                .load_or_create(
                    "mimi://a.example/u/bob",
                    Whose::Single {
                        live_token: "token",
                    },
                    &crate::DidWebvhConfig::default(),
                )
                .unwrap();
        }
        let database = path.join(DATABASE_FILE);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&database, std::fs::Permissions::from_mode(0o644)).unwrap();
        let state_dir = StateDir::open_with_access(&path, WorldAccess::Allow).unwrap();
        state_dir
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .unwrap();
        drop(state_dir);
        // Without it the database is refused too, with its own path.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let refused = StateDir::open(&path)
            .unwrap()
            .load_or_create(
                "mimi://a.example/u/bob",
                Whose::Single {
                    live_token: "token",
                },
                &crate::DidWebvhConfig::default(),
            )
            .err()
            .unwrap();
        assert!(
            matches!(&refused, AgentError::State { path: p, detail, .. }
                if *p == database && detail.contains("0o644")),
            "{refused:?}"
        );
    }

    /// Bead mimid-hehk.319: the Welcomes a state keeps (pending invites,
    /// those waiting for their tree, and those already used) are in rows
    /// of their own, written once: a save after keeping them does not
    /// write their octets into the `agent_state` row, nor again into
    /// their rows, and the state in memory holds no copy of them.
    #[test]
    fn a_save_after_keeping_welcomes_does_not_rewrite_them() {
        let dir = tempfile::tempdir().unwrap();
        let (state_dir, identity, mut state, user) = open_bob(dir.path());
        let connection = identity.store().connection();
        let save_now = |state: &mut State| {
            let _turn = state_dir.gate().enter();
            save(user.on(connection), state, &[]).unwrap();
        };
        let record_length = || -> usize {
            connection
                .query_row("SELECT length(record) FROM agent_state", [], |row| {
                    row.get(0)
                })
                .unwrap()
        };
        save_now(&mut state);
        let empty = record_length();
        let welcome = |n: u8| {
            let mut w = vec![n; 4096];
            w[..4].copy_from_slice(&[0, 1, 0, 3]);
            w
        };
        for n in 0..8 {
            state.await_tree(welcome(n), None, None);
        }
        for n in 8..16 {
            state.push_invite(welcome(n), None, None, None);
        }
        for n in 16..32 {
            state.consume_welcome(welcome_digest(&welcome(n)));
        }
        save_now(&mut state);
        assert!(
            record_length() < empty + 1024,
            "16 Welcomes of 4096 octets and 16 used ones grew the row from {empty} to {} octets",
            record_length()
        );
        assert!(
            state.invites.iter().all(|i| i.welcome == Octets::Stored)
                && state.awaiting.iter().all(|a| a.welcome == Octets::Stored),
            "not resident"
        );
        let resident = format!("{state:?}");
        for n in 0..16 {
            let w = welcome(n);
            let bytes = format!("{:?}", &w[4..64]);
            assert!(
                !resident.contains(&hex::encode(&w[4..64])),
                "Welcome {n} resident as hex"
            );
            assert!(
                !resident.contains(&bytes[1..bytes.len() - 1]),
                "Welcome {n} resident"
            );
        }
        // A save of another change writes no Welcome row.
        let turn = state_dir.gate().enter();
        connection
            .execute_batch(
                "CREATE TEMP TABLE welcome_write (n INTEGER);
                 CREATE TEMP TRIGGER invite_inserted AFTER INSERT ON pending_invite
                 BEGIN INSERT INTO welcome_write VALUES (1); END;
                 CREATE TEMP TRIGGER invite_updated AFTER UPDATE ON pending_invite
                 BEGIN INSERT INTO welcome_write VALUES (1); END;
                 CREATE TEMP TRIGGER invite_deleted AFTER DELETE ON pending_invite
                 BEGIN INSERT INTO welcome_write VALUES (1); END;
                 CREATE TEMP TRIGGER awaiting_inserted AFTER INSERT ON awaiting_tree
                 BEGIN INSERT INTO welcome_write VALUES (1); END;
                 CREATE TEMP TRIGGER awaiting_deleted AFTER DELETE ON awaiting_tree
                 BEGIN INSERT INTO welcome_write VALUES (1); END;
                 CREATE TEMP TRIGGER consumed_inserted AFTER INSERT ON consumed_welcome
                 BEGIN INSERT INTO welcome_write VALUES (1); END;
                 CREATE TEMP TRIGGER consumed_deleted AFTER DELETE ON consumed_welcome
                 BEGIN INSERT INTO welcome_write VALUES (1); END;",
            )
            .unwrap();
        drop(turn);
        let before = record_length();
        state.message_state = Some("7".to_owned());
        save_now(&mut state);
        assert!(record_length() <= before + 8);
        let written: i64 = connection
            .query_row("SELECT count(*) FROM welcome_write", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            written, 0,
            "a save of no Welcome change writes no Welcome row"
        );
    }

    /// Bead mimid-hehk.319: a row saved before the `awaiting_tree` and
    /// `consumed_welcome` tables (`tests/fixtures/welcomes/v5-welcomes.json`,
    /// written by the code before them) has its Welcomes waiting for
    /// their tree and its used Welcomes moved to those tables at the open,
    /// in order, each with its room, and removed from the row. A second
    /// copy of each is still known; a Welcome that stops waiting leaves
    /// its row at the next save, and the used ones keep the newest
    /// [`MAX_CONSUMED_WELCOMES`] rows.
    #[test]
    fn welcomes_of_an_old_row_move_to_their_tables_at_the_open() {
        let fixture = include_str!("../tests/fixtures/welcomes/v5-welcomes.json");
        let dir = tempfile::tempdir().unwrap();
        {
            let (state_dir, identity, _, _) = open_bob(dir.path());
            let _turn = state_dir.gate().enter();
            identity
                .store()
                .connection()
                .execute(
                    "UPDATE agent_state SET record = json_patch(record, ?1)",
                    [fixture.trim()],
                )
                .unwrap();
        }
        let (state_dir, identity, mut state, user) = open_bob(dir.path());
        let connection = identity.store().connection();
        let record: String = connection
            .query_row("SELECT record FROM agent_state", [], |row| row.get(0))
            .unwrap();
        assert!(
            !record.contains("awaiting_tree") && !record.contains("consumed_welcomes"),
            "{record}"
        );
        let awaiting_rows = || -> Vec<(u64, Vec<u8>)> {
            connection
                .prepare("SELECT number, welcome FROM awaiting_tree ORDER BY number")
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let consumed_rows = || -> Vec<(u64, Vec<u8>)> {
            connection
                .prepare("SELECT number, digest FROM consumed_welcome ORDER BY number")
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let (aa, bb, cc) = (
            vec![0, 1, 0, 3, 0xaa, 0x01],
            vec![0, 1, 0, 3, 0xbb, 0x02],
            vec![0, 1, 0, 3, 0xcc, 0x03],
        );
        assert_eq!(
            awaiting_rows(),
            [(1, aa.clone()), (2, bb.clone()), (3, cc.clone())]
        );
        assert_eq!(
            state
                .awaiting
                .iter()
                .map(|a| (a.number, a.room.clone(), a.welcome.clone()))
                .collect::<Vec<_>>(),
            [
                (1, None, Octets::Stored),
                (2, Some("mimi://a.example/r/b".to_owned()), Octets::Stored),
                (3, None, Octets::Stored),
            ]
        );
        let used = [0xd1u8, 0xd2, 0xd3].map(|n| vec![0, 1, 0, 3, n]);
        assert_eq!(
            consumed_rows(),
            used.iter()
                .zip(1..)
                .map(|(w, n)| (n, welcome_digest(w).to_vec()))
                .collect::<Vec<_>>()
        );
        assert!(is_saved(user.on(connection), &state), "moved at the open");
        for welcome in [&aa, &bb, &cc].into_iter().chain(&used) {
            assert!(state.knows_welcome(&welcome_digest(welcome)));
        }
        assert!(!state.knows_welcome(&welcome_digest(&[0, 1, 0, 3, 0xee])));
        assert_eq!(
            awaiting_welcome(user.on(connection), &state.awaiting[1]).unwrap(),
            Some(bb.clone())
        );
        // What users remove reads: the room of the Welcome waiting.
        assert_eq!(
            rooms_at(state_dir.path(), &user).unwrap().invites,
            [None, Some("mimi://a.example/r/b".to_owned()), None]
        );

        // One stops waiting; more are used than are kept.
        state.awaiting.remove(1);
        for n in 0..MAX_CONSUMED_WELCOMES {
            state.consume_welcome(welcome_digest(&[n as u8]));
        }
        {
            let _turn = state_dir.gate().enter();
            save(user.on(connection), &mut state, &[]).unwrap();
        }
        assert_eq!(awaiting_rows(), [(1, aa), (3, cc)]);
        let kept = consumed_rows();
        assert_eq!(kept.len(), MAX_CONSUMED_WELCOMES);
        assert_eq!(
            kept[0],
            (4, welcome_digest(&[0]).to_vec()),
            "the oldest went"
        );
        // And so it reads back.
        drop((state, identity, state_dir));
        let (_, _, state, _) = open_bob(dir.path());
        assert_eq!(
            state.awaiting.iter().map(|a| a.number).collect::<Vec<_>>(),
            [1, 3]
        );
        assert!(!state.knows_welcome(&welcome_digest(&used[0])));
        assert!(state.knows_welcome(&welcome_digest(&[0])));
    }
}
