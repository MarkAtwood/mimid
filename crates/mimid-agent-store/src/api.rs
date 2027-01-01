//! What a front end asks of the store and of the credential table, as two
//! traits ([`StoreApi`], [`Authenticator`]), so that one front end's code
//! can serve from the agent's process, over a [`Store`] and the
//! database's [`Logins`], or from a process of its own, over the front-end
//! socket (docs/design/agent-frontend-protocol.md §3, §5; bead
//! mimid-wmdj.1, step 2).
//!
//! [`StoreApi`] is exactly the `Store` methods mimid-agent-irc calls,
//! with the same names and arguments, and four more that replace its two
//! reaches past the store: [`StoreApi::ping`] for the agent lock a `PING`
//! waits on (decision mimid-1wgh.132), and [`StoreApi::blob_put`],
//! [`StoreApi::blob_get`] and [`StoreApi::blob_info`] for the blob store.
//! One more has no counterpart on `Store`: [`StoreApi::too_large`], for
//! a record the socket sent only as a stub, which a `Store` never has.
//! `Store::add_frontend` is not in it: registering a [`crate::Frontend`]
//! is the in-process path, which keeps names in `ext` (step 5a).
//!
//! The rule for sync and async: what a front end can answer from the
//! records it holds (a remote one from its mirror of them) is a plain
//! method; what writes, needs the agent, or needs a key the agent alone
//! holds is a boxed future, because over the socket it is a request.
//! So `mark_read`, `set_message_expiry`, `set_read_position`,
//! `attachment_link` and `did_of` (the user's own DID is no record) are
//! async here though they are not on `Store`.
//!
//! [`Authenticator`] is what mimid-agent-irc asks of [`Logins`]: the
//! plain check, the two SCRAM steps, the revocation watch, the note of a
//! use and the per-source and per-name limits. Making, listing and revoking app
//! passwords are not in it: those are `*mimid` service commands, which
//! over the socket run at the agent (decision mimid-1wgh.265, D5;
//! [`crate::service::run_for_socket`]).
//!
//! # Limitations
//!
//! - mimid-agent-irc calls these traits and nothing else of the store and
//!   the table (step 5b), but two things in process: it registers its
//!   [`crate::Frontend`] on the `Store`, and its `*mimid` service runs
//!   [`crate::service::run`], whose `Caller` hands out the `Store` and
//!   user's `Credentials` themselves (outside the process those commands go to
//!   the agent as `Service`). A test lists IRC's calls and requires each
//!   to be here (tests/frontend_api.rs). Six methods IRC called until the
//!   shared service took its room commands (bead mimid-1wgh.138.14) stay
//!   for other front ends: `attachment_link`, `kick`, `report`,
//!   `send_call`, `send_with` and `set_message_expiry`.
//! - An [`Authenticator`] over the socket makes its [`Login`] from the
//!   agent's answer ([`Login::from_agent`]), which
//!   [`Logins::mint_ticket`] refuses, so a WebSocket ticket still
//!   follows only a check of the agent's own table (decision
//!   mimid-1wgh.284).
//! - Over the socket a write can fail in ways a [`Store`] cannot:
//!   [`RemoteError`], carried as [`ActionError::Remote`] and
//!   [`BlobAccessError::Remote`]. So `mark_read`, `set_message_expiry`
//!   and `set_read_position` answer a `Result` here, though on `Store`
//!   they cannot fail (decision mimid-1wgh.286).
//! - [`ScramExchange`] carries an implementation's state as `dyn Any`:
//!   an exchange started by one [`Authenticator`] and finished by
//!   another is refused as malformed, not mistaken.

use std::any::Any;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, MutexGuard};
use std::time::Duration;

use mimid_agent_core::AbuseType;
use tokio::sync::{broadcast, watch};

use crate::action::{ActionError, MemberChanges, Outcome, OutgoingFile, Reported, SendOptions};
use crate::blobs::{BlobError, BlobInfo};
use crate::change::Change;
use crate::credentials::limits::Limiter;
use crate::credentials::scram::{ScramError, ServerFirst};
use crate::credentials::{CredentialId, Login, Logins};
use crate::db::FileError;
use crate::feed::TooOld;
use crate::history::{Direction, Page, Point};
use crate::projection::Kind;
use crate::record::{Ban, Call, Key, Message, MessageExpiry, ReadPosition, Room, SystemChat};
use crate::state::State;
use crate::store::{RecordCounts, Store, offload};

/// A boxed future, as [`crate::Frontend::before_save`] returns, so that
/// [`StoreApi`] and [`Authenticator`] are object safe.
pub type ApiFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What a front end outside the agent's process answers every write
/// with while it cannot reach the agent (decision mimid-1wgh.267, D7):
/// one fixed text, whichever the write and whichever the front end, so
/// that a user learns the one thing that matters. Nothing is queued: the
/// agent's outbox stays the only queue. INVENTED, NOT FROM SPEC.
pub const AGENT_DOWN: &str =
    "the agent is not running: nothing was done and nothing is queued; try again once it is back";

/// Why a request a front end made over the front-end socket was not done
/// (mimid-frontend-client). A [`Store`] never returns one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RemoteError {
    /// The agent cannot be reached; nothing was sent (D7, [`AGENT_DOWN`]).
    #[error("{AGENT_DOWN}")]
    AgentDown,
    /// The connection closed after the request was sent and before its
    /// answer came: the agent may or may not have done it.
    #[error(
        "the connection to the agent was lost before it answered: whether it was done is not known"
    )]
    Lost,
    /// The agent refused it: its error `code` (mimid-frontend's
    /// `ErrorCode` name) and `text`, which for a Store action is the
    /// store's own error text (decision mimid-1wgh.276).
    #[error("{text}")]
    Refused {
        /// The error code's wire name, `notFound` and the like.
        code: String,
        /// The agent's text.
        text: String,
        /// With `notAllowed`: the room-policy-04 capability the user's
        /// role lacks, when that is why (decision mimid-1wgh.348), as
        /// [`ActionError::missing_capability`] answers in process.
        capability: Option<String>,
        /// With `refused`: the room's hub refused the update, as
        /// `AgentError::Refused` says in process (decision
        /// mimid-1wgh.348).
        hub: bool,
    },
    /// The agent's answer is not the one the request has.
    #[error("the agent's answer could not be read: {0}")]
    BadAnswer(String),
    /// The protocol has no request for it (decision mimid-1wgh.286).
    #[error("{0}")]
    NotOverTheSocket(&'static str),
}

/// Why a blob could not be read or kept through [`StoreApi`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BlobAccessError {
    /// The agent keeps no attachment bytes: it has no blob store.
    #[error("no blob store: this agent keeps no attachment bytes")]
    NoBlobStore,
    /// The blob store's own error.
    #[error(transparent)]
    Blob(#[from] BlobError),
    /// What is in use could not be read, so an upload could not be held
    /// to the quota of unreferenced blobs ([`crate::Store::put_blob`]).
    #[error("the blobs in use could not be read")]
    InUse(#[source] FileError),
    /// Over the front-end socket: the agent refused or could not be
    /// asked, or what it gave does not match its id.
    #[error(transparent)]
    Remote(#[from] RemoteError),
}

/// A record a front end outside the agent's process was sent only as a
/// stub, its image too large for a frame ([`StoreApi::too_large`]).
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.330).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TooLarge {
    /// The octets of its image, encoded.
    pub size: u64,
    /// The key of the room it belongs to, if it has one (a message, a
    /// ban, a read position).
    pub room: Option<Key>,
}

impl TooLarge {
    /// A stub's `size` and `room`.
    #[must_use]
    pub fn new(size: u64, room: Option<Key>) -> Self {
        Self { size, room }
    }
}

/// The store as a front end uses it: [`Store`]'s methods of the same
/// names, which the [`Store`] implementation calls (see the module
/// documentation for which are async and why).
pub trait StoreApi: Send + Sync {
    /// [`Store::state`].
    fn state(&self) -> MutexGuard<'_, State>;
    /// [`Store::new_key`].
    fn new_key(&self) -> Key;
    /// [`Store::user`].
    fn user(&self) -> &str;
    /// [`Store::last_seq`].
    fn last_seq(&self) -> u64;
    /// [`Store::subscribe`].
    fn subscribe(&self) -> broadcast::Receiver<u64>;
    /// [`Store::changes_since`].
    ///
    /// # Errors
    ///
    /// [`TooOld`] if the log no longer keeps every change after `seq`
    /// ([`crate::feed::MAX_LOGGED_CHANGES`]): the caller reloads what
    /// it shows from the records, then goes on from
    /// [`StoreApi::last_seq`].
    fn changes_since(&self, seq: u64) -> Result<Vec<(u64, Change)>, TooOld>;
    /// [`Store::direct_room`].
    fn direct_room(&self, user: &str) -> Option<Key>;
    /// [`Store::system_chat`].
    fn system_chat(&self) -> Option<SystemChat>;
    /// [`Store::record_counts`].
    fn record_counts(&self) -> RecordCounts;
    /// The lines of the `status` service command, rooms named by URI
    /// ([`crate::service::status_lines`]; bead mimid-1wgh.138.6): what
    /// waits in the agent's outbox and which groups are out of sync. A
    /// future, since over the socket it is the agent's to answer.
    fn status(&self) -> ApiFuture<'_, Vec<String>>;
    /// [`Store::history`].
    ///
    /// # Errors
    ///
    /// Those of [`Store::history`].
    fn history(
        &self,
        room: &str,
        point: &Point,
        direction: Direction,
        limit: usize,
    ) -> Result<Page, ActionError>;
    /// Whether record `key` of `kind` is one the front end was sent only
    /// as a stub, too large for a frame of the front-end socket (decision
    /// mimid-1wgh.275 item 4; decision mimid-1wgh.330): its size and
    /// room. Such a record is in neither [`StoreApi::state`] nor a
    /// [`StoreApi::history`] page as it is now; one sent whole before is
    /// kept there as it was. Always `None` for a [`Store`], which holds
    /// every record whole; the default.
    fn too_large(&self, kind: Kind, key: &str) -> Option<TooLarge> {
        let _ = (kind, key);
        None
    }
    /// [`Store::did_of`].
    fn did_of<'a>(&'a self, user: &'a str) -> ApiFuture<'a, Option<String>>;
    /// [`Store::attachment_link`].
    fn attachment_link<'a>(
        &'a self,
        message: &'a str,
        blob_id: &'a str,
        lifetime: Duration,
    ) -> ApiFuture<'a, Option<String>>;
    /// [`Store::save`].
    fn save(&self) -> ApiFuture<'_, Result<(), FileError>>;
    /// [`Store::mark_read`], reporting [`Read::recorded`]: whether the
    /// read was recorded, which is the front-end protocol's `changed`.
    /// A caller that needs to know whether the read started the
    /// message's expiry asks the [`Store`] itself; the socket does not
    /// carry that fact (bead mimid-hehk.238 item 1).
    ///
    /// # Errors
    ///
    /// Never on a [`Store`]; [`ActionError::Remote`] over the socket.
    ///
    /// [`Read::recorded`]: crate::Read::recorded
    fn mark_read<'a>(&'a self, key: &'a str, at: u64) -> ApiFuture<'a, Result<bool, ActionError>>;
    /// [`Store::set_message_expiry`].
    ///
    /// # Errors
    ///
    /// Never on a [`Store`]; [`ActionError::Remote`] over the socket.
    fn set_message_expiry<'a>(
        &'a self,
        key: &'a str,
        seconds: Option<u64>,
    ) -> ApiFuture<'a, Result<bool, ActionError>>;
    /// [`Store::set_read_position`].
    ///
    /// # Errors
    ///
    /// Never on a [`Store`]; [`ActionError::Remote`] over the socket.
    fn set_read_position(
        &self,
        key: Key,
        room: Key,
        message: Option<Key>,
        at: Option<u64>,
    ) -> ApiFuture<'_, Result<ReadPosition, ActionError>>;
    /// [`Store::create_room`].
    fn create_room<'a>(
        &'a self,
        key: Key,
        name: &'a str,
        invite: &'a [String],
    ) -> ApiFuture<'a, Result<Room, ActionError>>;
    /// [`Store::open_direct`].
    fn open_direct<'a>(
        &'a self,
        key: Key,
        user: &'a str,
    ) -> ApiFuture<'a, Result<(Room, bool), ActionError>>;
    /// [`Store::accept_invite`].
    fn accept_invite(&self, number: u64) -> ApiFuture<'_, Result<String, ActionError>>;
    /// [`Store::change_members`].
    fn change_members<'a>(
        &'a self,
        key: &'a str,
        changes: &'a MemberChanges,
    ) -> ApiFuture<'a, Result<Outcome, ActionError>>;
    /// [`Store::set_subject`].
    fn set_subject<'a>(
        &'a self,
        key: &'a str,
        subject: &'a str,
    ) -> ApiFuture<'a, Result<Outcome, ActionError>>;
    /// [`Store::set_room_access`].
    ///
    /// # Errors
    ///
    /// Those of [`Store::set_room_access`]; over the socket (the request
    /// `SetRoomAccess`), its [`RemoteError`]s as well.
    fn set_room_access<'a>(
        &'a self,
        key: &'a str,
        discoverable: Option<bool>,
        open_join: Option<bool>,
    ) -> ApiFuture<'a, Result<Outcome, ActionError>>;
    /// [`Store::join_catalogue_room`].
    ///
    /// # Errors
    ///
    /// Those of [`Store::join_catalogue_room`]; over the socket (the
    /// request `JoinCatalogueRoom`), its [`RemoteError`]s as well.
    fn join_catalogue_room<'a>(
        &'a self,
        uri: &'a str,
    ) -> ApiFuture<'a, Result<String, ActionError>>;
    /// [`Store::leave`].
    fn leave<'a>(&'a self, key: &'a str) -> ApiFuture<'a, Result<Outcome, ActionError>>;
    /// [`Store::kick`].
    fn kick<'a>(
        &'a self,
        key: &'a str,
        users: &'a [String],
    ) -> ApiFuture<'a, Result<Outcome, ActionError>>;
    /// [`Store::ban`].
    fn ban<'a>(
        &'a self,
        ban_key: Key,
        key: &'a str,
        user: &'a str,
        reason: Option<String>,
        expires_at: Option<u64>,
    ) -> ApiFuture<'a, Result<(Ban, Outcome), ActionError>>;
    /// [`Store::unban`].
    fn unban<'a>(
        &'a self,
        key: &'a str,
    ) -> ApiFuture<'a, Result<Option<(Ban, Outcome)>, ActionError>>;
    /// [`Store::send_message`].
    fn send_message<'a>(
        &'a self,
        key: Key,
        room: &'a str,
        text: &'a str,
        files: &'a [OutgoingFile],
        options: &'a SendOptions,
    ) -> ApiFuture<'a, Result<Message, ActionError>>;
    /// [`Store::send_with`].
    fn send_with<'a>(
        &'a self,
        key: Key,
        room: &'a str,
        text: &'a str,
        files: &'a [OutgoingFile],
        expiry: MessageExpiry,
    ) -> ApiFuture<'a, Result<Message, ActionError>>;
    /// [`Store::send_call`].
    fn send_call<'a>(
        &'a self,
        key: Key,
        room: &'a str,
        text: &'a str,
        call: &'a Call,
        expiry: MessageExpiry,
    ) -> ApiFuture<'a, Result<Message, ActionError>>;
    /// [`Store::retract`].
    fn retract<'a>(
        &'a self,
        key: &'a str,
    ) -> ApiFuture<'a, Result<(Message, Outcome), ActionError>>;
    /// [`Store::react`].
    fn react<'a>(
        &'a self,
        key: Key,
        message: &'a str,
        version: Option<&'a crate::convert::MessageRef>,
        reaction: &'a str,
    ) -> ApiFuture<'a, Result<(Message, Outcome), ActionError>>;
    /// [`Store::unreact`].
    fn unreact<'a>(
        &'a self,
        message: &'a str,
        reaction: &'a str,
    ) -> ApiFuture<'a, Result<(Message, Outcome), ActionError>>;
    /// [`Store::report`].
    fn report<'a>(
        &'a self,
        keys: &'a [Key],
        reason: AbuseType,
        note: &'a str,
    ) -> ApiFuture<'a, Result<Reported, ActionError>>;
    /// Resolves once the agent's lock was free: what IRC's `PING` waits
    /// for, so that a PONG says the next message could have been taken
    /// (decision mimid-1wgh.132). Replaces `store.agent().lock()`.
    fn ping(&self) -> ApiFuture<'_, ()>;
    /// Keeps `content` as an unreferenced blob, the user's upload
    /// ([`Store::put_blob`]).
    fn blob_put<'a>(
        &'a self,
        content: &'a [u8],
    ) -> ApiFuture<'a, Result<BlobInfo, BlobAccessError>>;
    /// Blob `id`'s content, checked against its id, or `None` if it is
    /// not kept or not this user's to read ([`crate::blobs::BlobStore::get`],
    /// [`Store::may_read_blob`]).
    fn blob_get<'a>(
        &'a self,
        id: &'a str,
    ) -> ApiFuture<'a, Result<Option<Vec<u8>>, BlobAccessError>>;
    /// Blob `id`'s size and digest as it is on disk, or `None` if it is
    /// not kept or not this user's to read ([`crate::blobs::BlobStore::info`],
    /// [`Store::may_read_blob`]).
    fn blob_info<'a>(
        &'a self,
        id: &'a str,
    ) -> ApiFuture<'a, Result<Option<BlobInfo>, BlobAccessError>>;
}

impl StoreApi for Store {
    fn state(&self) -> MutexGuard<'_, State> {
        Store::state(self)
    }

    fn new_key(&self) -> Key {
        Store::new_key(self)
    }

    fn user(&self) -> &str {
        Store::user(self)
    }

    fn last_seq(&self) -> u64 {
        Store::last_seq(self)
    }

    fn subscribe(&self) -> broadcast::Receiver<u64> {
        Store::subscribe(self)
    }

    fn changes_since(&self, seq: u64) -> Result<Vec<(u64, Change)>, TooOld> {
        Store::changes_since(self, seq)
    }

    fn direct_room(&self, user: &str) -> Option<Key> {
        Store::direct_room(self, user)
    }

    fn system_chat(&self) -> Option<SystemChat> {
        Store::system_chat(self)
    }

    fn record_counts(&self) -> RecordCounts {
        Store::record_counts(self)
    }

    fn status(&self) -> ApiFuture<'_, Vec<String>> {
        Box::pin(std::future::ready(crate::service::status_lines(self)))
    }

    fn history(
        &self,
        room: &str,
        point: &Point,
        direction: Direction,
        limit: usize,
    ) -> Result<Page, ActionError> {
        Store::history(self, room, point, direction, limit)
    }

    fn did_of<'a>(&'a self, user: &'a str) -> ApiFuture<'a, Option<String>> {
        Box::pin(std::future::ready(Store::did_of(self, user)))
    }

    fn attachment_link<'a>(
        &'a self,
        message: &'a str,
        blob_id: &'a str,
        lifetime: Duration,
    ) -> ApiFuture<'a, Option<String>> {
        Box::pin(std::future::ready(Store::attachment_link(
            self, message, blob_id, lifetime,
        )))
    }

    fn save(&self) -> ApiFuture<'_, Result<(), FileError>> {
        Box::pin(Store::save(self))
    }

    fn mark_read<'a>(&'a self, key: &'a str, at: u64) -> ApiFuture<'a, Result<bool, ActionError>> {
        Box::pin(std::future::ready(Ok(
            Store::mark_read(self, key, at).recorded()
        )))
    }

    fn set_message_expiry<'a>(
        &'a self,
        key: &'a str,
        seconds: Option<u64>,
    ) -> ApiFuture<'a, Result<bool, ActionError>> {
        Box::pin(std::future::ready(Ok(Store::set_message_expiry(
            self, key, seconds,
        ))))
    }

    fn set_read_position(
        &self,
        key: Key,
        room: Key,
        message: Option<Key>,
        at: Option<u64>,
    ) -> ApiFuture<'_, Result<ReadPosition, ActionError>> {
        Box::pin(std::future::ready(Ok(Store::set_read_position(
            self, key, room, message, at,
        ))))
    }

    fn create_room<'a>(
        &'a self,
        key: Key,
        name: &'a str,
        invite: &'a [String],
    ) -> ApiFuture<'a, Result<Room, ActionError>> {
        Box::pin(Store::create_room(self, key, name, invite))
    }

    fn open_direct<'a>(
        &'a self,
        key: Key,
        user: &'a str,
    ) -> ApiFuture<'a, Result<(Room, bool), ActionError>> {
        Box::pin(Store::open_direct(self, key, user))
    }

    fn accept_invite(&self, number: u64) -> ApiFuture<'_, Result<String, ActionError>> {
        Box::pin(Store::accept_invite(self, number))
    }

    fn change_members<'a>(
        &'a self,
        key: &'a str,
        changes: &'a MemberChanges,
    ) -> ApiFuture<'a, Result<Outcome, ActionError>> {
        Box::pin(Store::change_members(self, key, changes))
    }

    fn set_subject<'a>(
        &'a self,
        key: &'a str,
        subject: &'a str,
    ) -> ApiFuture<'a, Result<Outcome, ActionError>> {
        Box::pin(Store::set_subject(self, key, subject))
    }

    fn set_room_access<'a>(
        &'a self,
        key: &'a str,
        discoverable: Option<bool>,
        open_join: Option<bool>,
    ) -> ApiFuture<'a, Result<Outcome, ActionError>> {
        Box::pin(Store::set_room_access(self, key, discoverable, open_join))
    }

    fn join_catalogue_room<'a>(
        &'a self,
        uri: &'a str,
    ) -> ApiFuture<'a, Result<String, ActionError>> {
        Box::pin(Store::join_catalogue_room(self, uri))
    }

    fn leave<'a>(&'a self, key: &'a str) -> ApiFuture<'a, Result<Outcome, ActionError>> {
        Box::pin(Store::leave(self, key))
    }

    fn kick<'a>(
        &'a self,
        key: &'a str,
        users: &'a [String],
    ) -> ApiFuture<'a, Result<Outcome, ActionError>> {
        Box::pin(Store::kick(self, key, users))
    }

    fn ban<'a>(
        &'a self,
        ban_key: Key,
        key: &'a str,
        user: &'a str,
        reason: Option<String>,
        expires_at: Option<u64>,
    ) -> ApiFuture<'a, Result<(Ban, Outcome), ActionError>> {
        Box::pin(Store::ban(self, ban_key, key, user, reason, expires_at))
    }

    fn unban<'a>(
        &'a self,
        key: &'a str,
    ) -> ApiFuture<'a, Result<Option<(Ban, Outcome)>, ActionError>> {
        Box::pin(Store::unban(self, key))
    }

    fn send_message<'a>(
        &'a self,
        key: Key,
        room: &'a str,
        text: &'a str,
        files: &'a [OutgoingFile],
        options: &'a SendOptions,
    ) -> ApiFuture<'a, Result<Message, ActionError>> {
        Box::pin(Store::send_message(self, key, room, text, files, options))
    }

    fn send_with<'a>(
        &'a self,
        key: Key,
        room: &'a str,
        text: &'a str,
        files: &'a [OutgoingFile],
        expiry: MessageExpiry,
    ) -> ApiFuture<'a, Result<Message, ActionError>> {
        Box::pin(Store::send_with(self, key, room, text, files, expiry))
    }

    fn send_call<'a>(
        &'a self,
        key: Key,
        room: &'a str,
        text: &'a str,
        call: &'a Call,
        expiry: MessageExpiry,
    ) -> ApiFuture<'a, Result<Message, ActionError>> {
        Box::pin(Store::send_call(self, key, room, text, call, expiry))
    }

    fn retract<'a>(
        &'a self,
        key: &'a str,
    ) -> ApiFuture<'a, Result<(Message, Outcome), ActionError>> {
        Box::pin(Store::retract(self, key))
    }

    fn react<'a>(
        &'a self,
        key: Key,
        message: &'a str,
        version: Option<&'a crate::convert::MessageRef>,
        reaction: &'a str,
    ) -> ApiFuture<'a, Result<(Message, Outcome), ActionError>> {
        Box::pin(Store::react(self, key, message, version, reaction))
    }

    fn unreact<'a>(
        &'a self,
        message: &'a str,
        reaction: &'a str,
    ) -> ApiFuture<'a, Result<(Message, Outcome), ActionError>> {
        Box::pin(Store::unreact(self, message, reaction))
    }

    fn report<'a>(
        &'a self,
        keys: &'a [Key],
        reason: AbuseType,
        note: &'a str,
    ) -> ApiFuture<'a, Result<Reported, ActionError>> {
        Box::pin(Store::report(self, keys, reason, note))
    }

    fn ping(&self) -> ApiFuture<'_, ()> {
        Box::pin(async move {
            drop(self.agent().lock().await);
        })
    }

    fn blob_put<'a>(
        &'a self,
        content: &'a [u8],
    ) -> ApiFuture<'a, Result<BlobInfo, BlobAccessError>> {
        if self.blobs().is_none() {
            return Box::pin(std::future::ready(Err(BlobAccessError::NoBlobStore)));
        }
        let io = self.io_parts();
        let content = content.to_vec();
        let now = std::time::SystemTime::now();
        Box::pin(offload(move || io.put_blob_at(&content, now)))
    }

    fn blob_get<'a>(
        &'a self,
        id: &'a str,
    ) -> ApiFuture<'a, Result<Option<Vec<u8>>, BlobAccessError>> {
        if self.blobs().is_none() {
            return Box::pin(std::future::ready(Err(BlobAccessError::NoBlobStore)));
        }
        let io = self.io_parts();
        let id = id.to_owned();
        Box::pin(offload(move || io.blob_get(&id)))
    }

    fn blob_info<'a>(
        &'a self,
        id: &'a str,
    ) -> ApiFuture<'a, Result<Option<BlobInfo>, BlobAccessError>> {
        if self.blobs().is_none() {
            return Box::pin(std::future::ready(Err(BlobAccessError::NoBlobStore)));
        }
        let io = self.io_parts();
        let id = id.to_owned();
        Box::pin(offload(move || io.blob_info(&id)))
    }
}

/// A SCRAM-SHA-256 exchange between its two steps
/// ([`Authenticator::scram_start`], [`Authenticator::scram_finish`]): the
/// server's first message, and what the [`Authenticator`] that started
/// it keeps until the client's final message. Its `Debug` output names
/// neither.
pub struct ScramExchange {
    message: String,
    state: Box<dyn Any + Send + Sync>,
}

impl std::fmt::Debug for ScramExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScramExchange").finish_non_exhaustive()
    }
}

impl ScramExchange {
    /// An exchange whose server-first message is `message`, keeping
    /// `state` for the [`Authenticator`] that made it.
    pub fn new<T: Any + Send + Sync>(message: String, state: T) -> Self {
        Self {
            message,
            state: Box::new(state),
        }
    }

    /// The server's first message, to send to the client.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The state kept, if it is a `T`.
    #[must_use]
    pub fn state<T: Any>(&self) -> Option<&T> {
        self.state.downcast_ref()
    }
}

/// The credential checks a front end makes of its own users
/// (docs/design/frontend-auth.md §3, §4.1; across users,
/// docs/design/multi-user-agent.md §4): what mimid-agent-irc asks of
/// [`Logins`], which implements it.
pub trait Authenticator: Send + Sync {
    /// [`Logins::check_plain`]: the active credential whose token
    /// `presented` is, refused if `username` (SASL PLAIN's authcid, when
    /// the client sent one) is not its user's name.
    fn check_plain<'a>(
        &'a self,
        presented: &'a [u8],
        username: Option<&'a [u8]>,
    ) -> ApiFuture<'a, Option<Login>>;
    /// [`Logins::scram_start`].
    ///
    /// # Errors
    ///
    /// [`ScramError`] for a malformed first message or a channel-binding
    /// request.
    fn scram_start<'a>(
        &'a self,
        client_first: &'a [u8],
    ) -> ApiFuture<'a, Result<ScramExchange, ScramError>>;
    /// [`Logins::scram_finish`]: the credential the proof matches,
    /// and the server's final message.
    ///
    /// # Errors
    ///
    /// [`ScramError`]; [`ScramError::Malformed`] also for an exchange
    /// this authenticator did not start.
    fn scram_finish<'a>(
        &'a self,
        exchange: &'a ScramExchange,
        client_final: &'a [u8],
    ) -> ApiFuture<'a, Result<(Login, String), ScramError>>;
    /// [`Logins::changes`]: ticks when the set of active credentials
    /// changes; a session then asks [`Authenticator::is_active`] about its
    /// own.
    fn changes(&self) -> watch::Receiver<u64>;
    /// [`Logins::is_active`].
    fn is_active(&self, id: CredentialId) -> bool;
    /// [`Logins::note_used`].
    fn note_used(&self, id: CredentialId, by: &str);
    /// [`Logins::first_use`]: whether this is `id`'s first successful
    /// login this run, which a loopback login logs at INFO.
    fn first_use(&self, id: CredentialId) -> bool;
    /// [`Logins::limiter`]: the failed-login slowdown and the cap on
    /// connections not logged in, per source and per name.
    fn limiter(&self) -> &Arc<Limiter>;
}

impl Authenticator for Logins {
    fn check_plain<'a>(
        &'a self,
        presented: &'a [u8],
        username: Option<&'a [u8]>,
    ) -> ApiFuture<'a, Option<Login>> {
        Box::pin(self.check_plain_offloaded(presented, username))
    }

    fn scram_start<'a>(
        &'a self,
        client_first: &'a [u8],
    ) -> ApiFuture<'a, Result<ScramExchange, ScramError>> {
        Box::pin(std::future::ready(
            Logins::scram_start(self, client_first)
                .map(|first| ScramExchange::new(first.message().to_owned(), first)),
        ))
    }

    fn scram_finish<'a>(
        &'a self,
        exchange: &'a ScramExchange,
        client_final: &'a [u8],
    ) -> ApiFuture<'a, Result<(Login, String), ScramError>> {
        Box::pin(std::future::ready(match exchange.state::<ServerFirst>() {
            Some(first) => Logins::scram_finish(self, first, client_final),
            None => Err(ScramError::Malformed),
        }))
    }

    fn changes(&self) -> watch::Receiver<u64> {
        Logins::changes(self)
    }

    fn is_active(&self, id: CredentialId) -> bool {
        Logins::is_active(self, id)
    }

    fn note_used(&self, id: CredentialId, by: &str) {
        Logins::note_used(self, id, by);
    }

    fn first_use(&self, id: CredentialId) -> bool {
        Logins::first_use(self, id)
    }

    fn limiter(&self) -> &Arc<Limiter> {
        Logins::limiter(self)
    }
}
