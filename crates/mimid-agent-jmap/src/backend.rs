//! [`AgentChat`]: a JMAP Chat backend whose store is crate-jmap's
//! `MemoryBackend` and whose writes go to MIMI rooms through an [`Agent`].

use std::sync::Arc;

use jmap_chat_server::memory::{MemoryBackend, MemoryError};
use jmap_chat_server::{
    AttachmentBlob, ChatEvents, ChatLimits, ChatMessageLifecycle, ChatModeration, ChatResolvers,
    ChatRestrictions, ChatSettings, ChatStore, DelegateChatAccessPolicy, DelegateChatSpaces,
    DelegateSpacePolicy,
};
use jmap_chat_types::{
    BodyType, Chat, ChatBan, ChatContact, ChatMember, ChatMemberRole, ChatTrustCapability, Message,
    ReadPosition,
};
use jmap_server::{
    BackendSetError, Dispatcher, GetObject, Id, JmapAccounts, JmapObject, JmapReads, SetError,
    SetErrorType, SetObject, UTCDate,
};
use mimid_agent_core::{Agent, AgentError, MAX_TEXT_LEN, with_causes};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::project::VTC;
use mimid_agent_store::action::{
    Confirm, MemberChanges, OutgoingFile, Refusal, Role, SendOptions, Topic, Verification,
};
use mimid_agent_store::blobs::{BlobError, BlobQuota, BlobStore, MAX_ATTACHMENT_LEN};
use mimid_agent_store::convert::parse_utc_date;
use mimid_agent_store::record::{Call, MessageExpiry, RoomStatus};
use mimid_agent_store::{ActionError, ExpiryError, Store};

pub use mimid_agent_store::InvitePolicy;
pub use mimid_agent_store::sync::MAX_ATTACHMENTS_PER_MESSAGE;

/// The change-log entries the store keeps per data type, by default: a
/// client's `/changes` from an older state is `cannotCalculateChanges`
/// (RFC 8620 §5.2) and it resyncs. INVENTED VALUE, NOT FROM SPEC
/// (decision mimid-1wgh.66).
pub const CHANGE_LOG_LIMIT: usize = 4096;

/// Settings of an [`AgentChat`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Options {
    /// Which invites to join.
    pub invites: InvitePolicy,
    /// The change-log entries kept per data type ([`CHANGE_LOG_LIMIT`]
    /// by default; at least one is kept).
    pub change_log_limit: usize,
    /// The user's share of the quota of unreferenced blobs
    /// ([`BlobQuota::default`] by default; decision mimid-1wgh.68; bead
    /// mimid-hehk.292).
    pub blob_quota: BlobQuota,
    /// The VTC surface: off by default, with the relays of
    /// [`crate::vtc::demo_ice_servers`] (decision mimid-1wgh.119).
    pub vtc: crate::vtc::VtcOptions,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            invites: InvitePolicy::default(),
            change_log_limit: CHANGE_LOG_LIMIT,
            blob_quota: BlobQuota::default(),
            vtc: crate::vtc::VtcOptions::default(),
        }
    }
}

impl Options {
    /// Options with invite policy `invites`.
    pub fn with_invites(mut self, invites: InvitePolicy) -> Self {
        self.invites = invites;
        self
    }

    /// Options keeping `limit` change-log entries per data type.
    pub fn with_change_log_limit(mut self, limit: usize) -> Self {
        self.change_log_limit = limit;
        self
    }

    /// Options holding the user's unreferenced uploads to `quota`, their
    /// share.
    pub fn with_blob_quota(mut self, quota: BlobQuota) -> Self {
        self.blob_quota = quota;
        self
    }

    /// Options with the VTC surface configured as `vtc`.
    pub fn with_vtc(mut self, vtc: crate::vtc::VtcOptions) -> Self {
        self.vtc = vtc;
        self
    }
}

/// One user's MIMI rooms as a JMAP Chat account.
///
/// The records live in a [`Store`], which is the agent's journal
/// consumer and may serve other front ends too ([`AgentChat::over`]); the
/// JMAP objects live in a crate-jmap `MemoryBackend`, a projection of the
/// records under their keys, which every save of the store brings up to
/// date with what the store's change feed publishes (the `project` module).
/// Each client write is a call of the store's method for it
/// ([`mimid_agent_store::action`]), which sends what means something in
/// MIMI through the [`Agent`] and writes the records; the write hook
/// translates JMAP ids to store keys and user URIs, and the store's
/// errors to SetErrors, then writes the JMAP object and saves. See the
/// crate documentation for what maps and what does not.
pub struct AgentChat {
    pub(crate) inner: MemoryBackend,
    /// This run of `inner`, which every state string given out starts
    /// with ([`AgentChat::issued`]).
    run: String,
    pub(crate) account: Id,
    pub(crate) user: String,
    /// The agent, the records and the blob store, maybe shared with other
    /// front ends.
    pub(crate) store: Arc<Store>,
    pub(crate) options: Options,
    /// The push subscriptions, when the daemon enabled push
    /// ([`AgentChat::enable_push`]; crate::push).
    pub(crate) push: Option<Arc<mimid_agent_store::push::PushSubscriptions>>,
    /// The credential table the system Chat's `passwords` and `password
    /// revoke` act on ([`AgentChat::with_credentials`]; bead
    /// mimid-7n7n.31).
    pub(crate) credentials: Option<Arc<mimid_agent_store::credentials::Credentials>>,
    /// What the system Chat keeps between requests for the catalogue's
    /// commands (crate::command; decision mimid-1wgh.344).
    pub(crate) catalogue_memory: Arc<std::sync::Mutex<crate::command::CatalogueMemory>>,
}

impl std::fmt::Debug for AgentChat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentChat")
            .field("account", &self.account)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl AgentChat {
    /// An account `account_id` over `agent`, empty until the first
    /// [`AgentChat::sync`], with a [`Store`] of its own that joins the
    /// invites [`Options::invites`] allows.
    pub fn new(agent: Agent, account_id: Id, options: Options) -> Self {
        let store = Arc::new(Store::new(agent, options.invites.clone()));
        Self::build(store, account_id, options)
    }

    /// An account `account_id` over `store`, which the caller has opened
    /// ([`Store::open_database`]) and given its blob store
    /// ([`Store::with_blobs`]), and which other front ends may share:
    /// each record of it is shown, under its key, as the object it was
    /// saved as, and a record saved with no JMAP object (stored while
    /// JMAP was off) as an object made new from the record, as a sync
    /// would have made it (docs/design/agent-frontends.md §7.11). From now on every save of the store,
    /// whoever asks for it, shows the changes it publishes as JMAP objects
    /// and keeps them in `ext["jmap"]` (see `persist`). The store's
    /// invite policy and blob quota are its own: [`Options::invites`] and
    /// [`Options::blob_quota`] are not used.
    ///
    /// # Errors
    ///
    /// [`crate::PersistError::Malformed`] if the records are another
    /// account's, or a record, with what `ext["jmap"]` keeps of it, does
    /// not make a JMAP object.
    pub fn over(
        store: Arc<Store>,
        account_id: Id,
        options: Options,
    ) -> Result<Self, crate::PersistError> {
        let chat = Self::build(store, account_id, options);
        chat.load_records(std::path::Path::new("the plaintext store"))?;
        Ok(chat)
    }

    /// An account over `store`, with the JMAP front end registered on it.
    fn build(store: Arc<Store>, account_id: Id, options: Options) -> Self {
        // Decision mimid-1wgh.66: a bounded change log, and no outbound or
        // lifecycle events recorded, since nothing here reads them (every
        // outbound change goes to the agent in the write hooks).
        let inner = MemoryBackend::new()
            .with_change_log_limit(options.change_log_limit)
            .with_event_limit(0);
        inner.register_account(&account_id);
        let user = store.user().to_owned();
        // Every save, whoever asks for it, shows its changes and rebuilds
        // ext["jmap"] first.
        store.add_frontend(Arc::new(crate::persist::JmapExt {
            inner: inner.clone(),
            account: account_id.clone(),
            user: user.clone(),
        }));
        Self {
            inner,
            run: run_id(),
            account: account_id,
            user,
            store,
            options,
            push: None,
            credentials: None,
            catalogue_memory: Arc::default(),
        }
    }

    /// Offers RFC 8620 push subscriptions, with the `chatPush` extension
    /// of draft-atwood-jmap-chat-push-00, over `subscriptions` (bead
    /// mimid-1wgh.99; [`crate::push`]).
    ///
    /// Without this the endpoint registers no `PushSubscription` method
    /// at all, so a client sees the type as unsupported rather than as
    /// present and broken. The same store backs the IRC front end's
    /// `soju.im/webpush`; rows are keyed by front end, so one store can
    /// be shared.
    #[must_use]
    pub fn enable_push(
        mut self,
        subscriptions: Arc<mimid_agent_store::push::PushSubscriptions>,
    ) -> Self {
        self.push = Some(subscriptions);
        self
    }

    /// Gives the system Chat's commands the credential table every front
    /// end checks logins against, so that `passwords` and `password
    /// revoke` work there (bead mimid-7n7n.31). Without it they answer
    /// that there is none.
    #[must_use]
    pub fn with_credentials(
        mut self,
        credentials: Arc<mimid_agent_store::credentials::Credentials>,
    ) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Keeps attachments in a [`BlobStore`] in `dir` (created 0700 if
    /// missing): uploads, the attachments of Messages sent, and those
    /// fetched for Messages received, with unreferenced blobs held to
    /// [`Options::blob_quota`]. Without it Messages carry no attachments:
    /// the account's limits allow none and received ones are left out. A
    /// store that has a blob store already ([`AgentChat::over`]) keeps it,
    /// and this logs a warning.
    ///
    /// # Errors
    ///
    /// The [`BlobError`] of [`BlobStore::open`].
    pub fn with_blobs(self, dir: impl Into<std::path::PathBuf>) -> Result<Self, BlobError> {
        let blobs = BlobStore::open(dir)?.with_quota(self.options.blob_quota);
        if self.store.set_blobs(blobs).is_err() {
            tracing::warn!(
                name: "agent_chat_blob_store_kept",
                "the store has a blob store already; it is kept"
            );
        }
        Ok(self)
    }

    /// Every blob id the store names, for the blob store's quota
    /// (decision mimid-1wgh.68; [`Store::blobs_in_use`]): each message's
    /// attachments ([`Store::referenced_blobs`]), and the value of any
    /// property named `blobId` or ending in `BlobId`, at any depth, of what
    /// the records keep for JMAP alone (`ext["jmap"]`: an attachment's
    /// thumbnail, a Chat's avatar), and whatever other front ends name,
    /// and every blob another user of the agent's database names. A
    /// destroyed Message is no longer stored and a retracted one has no
    /// attachments, so theirs do not count.
    ///
    /// Attachments waiting for another fetch ([`crate::retry`]) name a
    /// URL, not a blob here, so they add nothing; a blob a retry stores is
    /// named by its Message in the same sync and is younger than
    /// [`crate::MIN_UNREFERENCED_AGE`] meanwhile.
    ///
    /// # Errors
    ///
    /// [`crate::PersistError::Store`] if another user's blobs cannot be
    /// read; the caller then deletes nothing.
    pub async fn referenced_blobs(
        &self,
    ) -> Result<std::collections::BTreeSet<String>, crate::PersistError> {
        self.store
            .blobs_in_use()
            .map_err(|e| crate::PersistError::Store(with_causes(&e)))
    }

    /// `invalidProperties` on the property of `object` (a create or a
    /// patch) that names a blob the user may not read, or `None`: what
    /// `ext["jmap"]` keeps grants a read ([`Store::may_read_blob`]), so
    /// no id goes in unchecked (bead mimid-hehk.67).
    fn unreadable_blob(&self, object: &serde_json::Map<String, Value>) -> Option<SetError> {
        let property = crate::persist::unreadable_blob(&self.store, object)?;
        Some(
            set_error(
                SetErrorType::InvalidProperties,
                format!("{property} names a blob this account does not have"),
            )
            .with_properties([property]),
        )
    }

    /// The blob store, if there is one: the daemon serves uploads and
    /// downloads from it.
    pub fn blobs(&self) -> Option<&BlobStore> {
        self.store.blobs()
    }

    /// Test-only: drains the store's recorded outbound and lifecycle
    /// events and returns how many there were (decision mimid-1wgh.66:
    /// none are recorded).
    #[doc(hidden)]
    pub fn drain_store_events_for_test(&self) -> (usize, usize) {
        (
            self.inner.drain_outbound_events().len(),
            self.inner.drain_lifecycle_events().len(),
        )
    }

    /// Registers the JMAP Chat methods (`Chat/*`, `Message/*`,
    /// `ChatContact/*`, `ChatBan/*`, `Message/reportAbuse`
    /// ([`crate::report`]) and the rest of crate-jmap's set) on
    /// `dispatcher`, served by `this`. Not `PushSubscription/*`, which
    /// are the request's credential's ([`AgentChat::register_push`]).
    pub fn register(this: &Arc<Self>, dispatcher: &mut Dispatcher<Id>) {
        jmap_chat_server::register_chat_handlers(dispatcher, Arc::clone(this));
        crate::vtc_backend::register(this, dispatcher);
    }

    /// How the VTC surface is configured ([`crate::vtc::VtcOptions`]).
    pub fn vtc_options(&self) -> &crate::vtc::VtcOptions {
        &self.options.vtc
    }

    /// The JMAP account id.
    pub fn account_id(&self) -> &Id {
        &self.account
    }

    /// The agent, for what JMAP Chat has no method for: publishing
    /// KeyPackages and consent decisions. Never `Agent::receive` or
    /// `Agent::acknowledge` ([`Store::agent`]).
    pub fn agent(&self) -> &Arc<Mutex<Agent>> {
        self.store.agent()
    }

    /// The store this account is over.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// The Chat bound to MIMI room `room`: the key of its room record.
    pub fn chat_of_room(&self, room: &str) -> Option<Id> {
        self.store
            .state()
            .room_of_uri(room)
            .map(|key| Id::from(key.as_str()))
    }

    /// The MIMI room of Chat `chat`.
    pub fn room_of_chat(&self, chat: &Id) -> Option<String> {
        self.store
            .state()
            .rooms()
            .get(chat.as_ref())
            .map(|room| room.uri.clone())
    }

    /// The number of the pending invite whose invited Chat is `chat`
    /// (draft-atwood-jmap-chat-00 §Invitations; decision
    /// mimid-1wgh.333), if `chat` is one: an
    /// [`record::invite_key`](mimid_agent_store::record::invite_key) that
    /// no room record has yet and whose invite is still pending.
    pub(crate) fn invite_of_chat(&self, chat: &Id) -> Option<u64> {
        let number = mimid_agent_store::record::invite_number(chat.as_ref())?;
        let state = self.store.state();
        (!state.rooms().contains_key(chat.as_ref())
            && state.invites.iter().any(|i| i.number == number))
        .then_some(number)
    }

    /// `result`, after saving the store when it is a success.
    async fn saved<T, E>(&self, result: Result<T, E>) -> Result<T, E> {
        if result.is_ok() {
            self.save_or_log().await;
        }
        result
    }

    /// The stored object `id` of type `O`.
    pub(crate) async fn stored<O: GetObject + Send + Sync>(
        &self,
        id: &Id,
    ) -> Result<Option<O>, MemoryError> {
        let (mut found, _) = self
            .inner
            .get_objects::<O>(
                &self.account,
                &self.account,
                Some(std::slice::from_ref(id)),
                None,
            )
            .await?;
        Ok(found.pop())
    }

    /// The `identity` of ChatContact `id`.
    pub(crate) async fn contact_identity(&self, id: &Id) -> Result<Option<String>, MemoryError> {
        Ok(self.stored::<ChatContact>(id).await?.map(|c| c.identity))
    }

    /// The id of the account's system Chat, if there is one now
    /// (draft-atwood-jmap-chat-00 §The System Chat; bead mimid-7n7n.28):
    /// the account capability's `systemChatId`.
    pub fn system_chat_id(&self) -> Option<Id> {
        self.store
            .state()
            .system_chat
            .as_ref()
            .map(|c| Id::from(c.key.as_str()))
    }

    /// The account capability's `ownIdentity` (draft-atwood-jmap-chat-00
    /// §OwnIdentity; bead mimid-7n7n.10.9): the user's own half of a
    /// comparison code and their devices now, as the records have them
    /// ([`crate::trust::own_identity`]).
    #[must_use]
    pub fn own_identity(&self) -> Value {
        crate::trust::own_identity(&self.store.state())
    }

    /// The id of the system Chat's contact, the server, if there is one.
    fn system_contact_id(&self) -> Option<Id> {
        self.store
            .state()
            .system_chat
            .as_ref()
            .map(|c| Id::from(c.contact.as_str()))
    }

    /// The MIMI user URIs of the ChatContacts `ids`, or `invalidProperties`
    /// on `property` if one is not a ChatContact. The system Chat's
    /// contact is `forbidden` on `property`: it is not a user, and "an
    /// attempt to add the system Chat's contact to another Chat" MUST be
    /// rejected so (draft-atwood-jmap-chat-00 §The System Chat; decision
    /// mimid-1wgh.218).
    pub(crate) async fn users_of(
        &self,
        ids: &[Id],
        property: &str,
    ) -> Result<Vec<String>, SetFailure> {
        let mut users = Vec::with_capacity(ids.len());
        let system = self.system_contact_id();
        for id in ids {
            if system.as_ref() == Some(id) {
                return Err(SetFailure::set(
                    set_error(
                        SetErrorType::Forbidden,
                        "the system Chat's contact is the server, not a user",
                    )
                    .with_properties([property]),
                ));
            }
            match self.contact_identity(id).await.map_err(SetFailure::Other)? {
                Some(user) => users.push(user),
                None => {
                    return Err(SetFailure::set(
                        set_error(
                            SetErrorType::InvalidProperties,
                            format!("{id} is not a ChatContact"),
                        )
                        .with_properties([property]),
                    ));
                }
            }
        }
        Ok(users)
    }

    fn check_account(&self, account_id: &Id) -> Result<(), SetFailure> {
        if *account_id == self.account {
            Ok(())
        } else {
            Err(SetFailure::set(set_error(
                SetErrorType::Forbidden,
                "not this agent's account",
            )))
        }
    }

    /// `Chat/set` create: a group Chat hosts a new MIMI room named after
    /// the Chat and invites its other members.
    async fn create_chat<O, F>(&self, build: F) -> Result<(Id, O), BackendSetError<MemoryError>>
    where
        O: SetObject + Send + Sync,
        F: FnOnce(&Id) -> O + Send,
    {
        let id = self.inner.mint_id();
        let value = serde_json::to_value(build(&id)).map_err(serde_failure)?;
        if let Some(refusal) = value
            .as_object()
            .and_then(|object| crate::writable::CHAT.refusal(object))
        {
            return Err(BackendSetError::SetError(Box::new(refusal)));
        }
        if let Some(refusal) = value.as_object().and_then(|o| self.unreadable_blob(o)) {
            return Err(BackendSetError::SetError(Box::new(refusal)));
        }
        if value["kind"] == "direct" {
            return self.create_direct_chat(id, value).await;
        }
        if value["kind"] != "group" {
            return Err(forbidden("only a group or direct Chat maps to a MIMI room"));
        }
        let name = value["name"].as_str().unwrap_or_default().to_owned();
        let members: Vec<ChatMember> =
            serde_json::from_value(value["members"].clone()).unwrap_or_default();
        let others: Vec<Id> = members
            .iter()
            .filter(|m| m.id != self.account)
            .map(|m| m.id.clone())
            .collect();
        let users = self
            .users_of(&others, "memberIds")
            .await
            .map_err(SetFailure::into_backend)?;

        let room = self
            .store
            .create_room(key(&id), &name, &users)
            .await
            .map_err(action_failure)?;
        // Local (docs/design/agent-frontends.md §7.21).
        if let Some(seconds) = value["messageExpirySeconds"].as_u64() {
            self.store.set_message_expiry(&room.key, Some(seconds));
        }
        let chat = serde_json::from_value::<O>(value).map_err(serde_failure)?;
        let chat = self.insert_shown(&id, chat).await?;
        Ok((id, chat))
    }

    /// `ChatContact/set` create: refused with `invalidProperties` on
    /// `identity` (RFC 8620 §5.3) unless the identity is a MIMI user URI
    /// (draft-atwood-jmap-chat-mimi-00; protocol-07 §2.1), so no Person
    /// is made for a user no room can reach (bead mimid-7n7n.16).
    async fn create_contact<O, F>(&self, build: F) -> Result<(Id, O), BackendSetError<MemoryError>>
    where
        O: SetObject + Send + Sync,
        F: FnOnce(&Id) -> O + Send,
    {
        let id = self.inner.mint_id();
        let contact = build(&id);
        let value = serde_json::to_value(&contact).map_err(serde_failure)?;
        let identity = value["identity"].as_str().unwrap_or_default();
        if mimid_agent_core::uri::user_uri_domain(identity).is_none() {
            return Err(BackendSetError::SetError(Box::new(
                set_error(
                    SetErrorType::InvalidProperties,
                    "identity is not a MIMI user URI (mimi://<domain>/u/<id>)",
                )
                .with_properties(["identity"]),
            )));
        }
        let contact = self.inner.insert_object(&self.account, contact).await?;
        self.record_local(O::TYPE_NAME, &id).await;
        Ok((id, contact))
    }

    /// `Chat/set` create of a direct Chat (draft-atwood-jmap-chat-00
    /// §Creating a Direct Chat; docs/design/agent-frontends.md §7.29):
    /// the one-to-one room with the user of `contactId`
    /// ([`Store::open_direct`]), a fixed-membership room whose first
    /// Commit adds them, or
    /// `alreadyExists` naming the Chat of the one there is.
    async fn create_direct_chat<O: SetObject + Send + Sync>(
        &self,
        id: Id,
        value: Value,
    ) -> Result<(Id, O), BackendSetError<MemoryError>> {
        let contact: Id = serde_json::from_value(value["contactId"].clone()).map_err(|_| {
            BackendSetError::SetError(Box::new(
                set_error(SetErrorType::InvalidProperties, "contactId is required")
                    .with_properties(["contactId"]),
            ))
        })?;
        // draft-atwood-jmap-chat-00 §The System Chat: a direct Chat with
        // its contact is the system Chat, which exists.
        if self.system_contact_id().as_ref() == Some(&contact)
            && let Some(system) = self.system_chat_id()
        {
            return Err(BackendSetError::SetError(Box::new(
                SetError::new(SetErrorType::AlreadyExists).with_existing_id(system),
            )));
        }
        let users = self
            .users_of(std::slice::from_ref(&contact), "contactId")
            .await
            .map_err(SetFailure::into_backend)?;
        let Some(user) = users.first() else {
            return Err(forbidden("contactId names no user"));
        };
        let (room, new) = self
            .store
            .open_direct(key(&id), user)
            .await
            .map_err(action_failure)?;
        if !new {
            return Err(BackendSetError::SetError(Box::new(
                SetError::new(SetErrorType::AlreadyExists)
                    .with_existing_id(Id::from(room.key.as_str())),
            )));
        }
        // Local (docs/design/agent-frontends.md §7.21).
        if let Some(seconds) = value["messageExpirySeconds"].as_u64() {
            self.store.set_message_expiry(&room.key, Some(seconds));
        }
        let chat = serde_json::from_value::<O>(value).map_err(serde_failure)?;
        let chat = self.insert_shown(&id, chat).await?;
        Ok((id, chat))
    }

    /// `Chat/set` update of a Chat bound to a room
    /// ([`Store::change_members`]): added members are invited, removed
    /// members are removed from the room (`Agent::remove`), a changed role
    /// is a role change (`Agent::change_role`: "admin" and "member" are the
    /// room's roles of those names), and the owner's own removal leaves
    /// the room (decision mimid-1wgh.62 items 7, 8). The owner's own role
    /// cannot be changed.
    async fn update_room_chat(&self, chat_id: &Id, patch: &Value) -> Result<(), SetFailure> {
        let Some(after) = patch.get("members") else {
            return Ok(());
        };
        let after: Vec<ChatMember> = serde_json::from_value(after.clone()).map_err(|e| {
            SetFailure::set(
                set_error(SetErrorType::InvalidPatch, e.to_string()).with_properties(["members"]),
            )
        })?;
        let before = self
            .stored::<Chat>(chat_id)
            .await
            .map_err(SetFailure::Other)?
            .and_then(|c| c.members)
            .unwrap_or_default();
        let has = |list: &[ChatMember], id: &Id| list.iter().any(|m| m.id == *id);
        let removed: Vec<Id> = before
            .iter()
            .filter(|m| !has(&after, &m.id))
            .map(|m| m.id.clone())
            .collect();
        let added: Vec<Id> = after
            .iter()
            .filter(|m| !has(&before, &m.id))
            .map(|m| m.id.clone())
            .collect();
        let role_of = |list: &[ChatMember], id: &Id| {
            list.iter().find(|m| m.id == *id).map(|m| m.role.clone())
        };
        let changed: Vec<(Id, ChatMemberRole)> = after
            .iter()
            .filter(|m| role_of(&before, &m.id).is_some_and(|r| r != m.role))
            .map(|m| (m.id.clone(), m.role.clone()))
            .collect();
        if changed.iter().any(|(id, _)| *id == self.account) {
            return Err(SetFailure::set(
                set_error(
                    SetErrorType::Forbidden,
                    "the owner's own role in a MIMI room cannot be changed",
                )
                .with_properties(["members"]),
            ));
        }
        let others: Vec<Id> = removed
            .iter()
            .filter(|id| **id != self.account)
            .cloned()
            .collect();
        let leaving = others.len() < removed.len();
        let added = self.users_of(&added, "addMembers").await?;
        let removed = self.users_of(&others, "removeMembers").await?;
        let changed_ids: Vec<Id> = changed.iter().map(|(id, _)| id.clone()).collect();
        let changed_users = self.users_of(&changed_ids, "updateMemberRoles").await?;
        let mut changes = MemberChanges::new();
        changes.invite = added;
        changes.remove = removed;
        changes.roles = changed_users
            .into_iter()
            .zip(&changed)
            .map(|(user, (_, role))| {
                let role = if role.has_admin_authority() {
                    Role::Admin
                } else {
                    Role::Member
                };
                (user, role)
            })
            .collect();
        changes.leave = leaving;
        // A change the agent queued is made, as far as the client is
        // concerned: it is sent when the provider can be reached, and
        // the Chat follows the room when the sync reads it back (bead
        // mimid-7n7n.26).
        self.store
            .change_members(chat_id.as_ref(), &changes)
            .await
            .map(drop)
            .map_err(action_set_failure)
    }

    /// `Message/set` create ([`Store::send`]): the body goes to the Chat's
    /// room as a `text/plain` or GFM-MIMI Markdown MIMI message, as its
    /// `bodyType` asks, with each attachment's blob encrypted, uploaded
    /// and sent as an ExternalPart (`Agent::send_message`), and the
    /// stored Message, the client's attachments included, carries the
    /// `senderMsgId` its recipients derive. A reply with at least one
    /// attachment is sent as a MIMI media reaction (disposition
    /// `reaction` on the root and every part), and a text-only reply or
    /// a JMAP Reaction keeps its ordinary path
    /// (draft-atwood-jmap-chat-mimi-00 §Reactions; decision
    /// mimid-1wgh.388). crate-jmap has already checked each blob's size
    /// and digest (`attachment_blob`); a blob gone since is
    /// `invalidProperties`.
    async fn create_message_in_room<F>(
        &self,
        build: F,
    ) -> Result<(Id, Message), BackendSetError<MemoryError>>
    where
        F: FnOnce(&Id) -> Message + Send,
    {
        let id = self.inner.mint_id();
        let mut message = build(&id);
        // A Message in the system Chat is a command (bead mimid-7n7n.31;
        // Mark, 2026-12-03, 2B), never forwarded
        // (draft-atwood-jmap-chat-00 §The System Chat).
        if self.system_chat_id().as_ref() == Some(&message.chat_id) {
            return self.system_command(id, message).await;
        }
        if self.room_of_chat(&message.chat_id).is_none() {
            return Err(forbidden("the Chat is not bound to a MIMI room"));
        }
        if let Some(property) = unsupported_message_property(&message) {
            return Err(BackendSetError::SetError(Box::new(
                set_error(
                    SetErrorType::Forbidden,
                    format!("{property} is not supported over MIMI by this server"),
                )
                .with_properties([property]),
            )));
        }
        let value = serde_json::to_value(&message).map_err(serde_failure)?;
        if let Some(refusal) = value.as_object().and_then(|o| self.unreadable_blob(o)) {
            return Err(BackendSetError::SetError(Box::new(refusal)));
        }
        let expiry = requested_expiry(&message)?;
        if let Some(call) = requested_call(&message)? {
            if message.topic_id.is_some() {
                return Err(BackendSetError::SetError(Box::new(
                    set_error(
                        SetErrorType::Forbidden,
                        "a call to join is not sent in a topic by this server",
                    )
                    .with_properties(["topicId"]),
                )));
            }
            if message.reply_to.is_some() {
                return Err(BackendSetError::SetError(Box::new(
                    set_error(
                        SetErrorType::Forbidden,
                        "a call to join is not sent as a reply by this server",
                    )
                    .with_properties(["replyTo"]),
                )));
            }
            let sent = self
                .store
                .send_call(
                    key(&id),
                    message.chat_id.as_ref(),
                    &message.body,
                    &call,
                    expiry,
                )
                .await
                .map_err(action_failure)?;
            message.sender_msg_id = crate::render::sender_assigned_id(&sent.sender_msg_id)
                .map_err(|e| BackendSetError::Other(MemoryError::new(e)))?;
            message.delivery_state = crate::project::delivery_state(sent.delivery);
            message.delivered_at = crate::project::delivered_at(&sent);
            let stored = self.insert_shown(&id, message).await?;
            return Ok((id, stored));
        }
        let files: Vec<OutgoingFile> = message
            .attachments
            .iter()
            .map(|a| OutgoingFile::new(a.blob_id.as_ref(), &a.content_type, &a.filename))
            .collect();
        let mut options = SendOptions::new();
        options.expiry = expiry;
        options.body_type = crate::edits::store_body_type(&message.body_type);
        if let Some(target) = &message.reply_to {
            // §Message `replyTo`: it must name a Message of the same Chat.
            if !self.store.state().messages().contains_key(target.as_ref()) {
                return Err(action_failure(ActionError::NotReferable(key(target))));
            }
            options.in_reply_to = Some(key(target));
            // draft-atwood-jmap-chat-mimi-00 §Reactions and decision
            // mimid-1wgh.388: a JMAP reply carrying media is the inverse
            // of a MIMI media reaction. A text-only reply stays an
            // ordinary MIMI reply; an emoji Reaction is unaffected.
            options.media_reaction = !files.is_empty();
        }
        // §Message `topicId`: "a reply inherits neither topicId nor
        // subject", so the store is told the topic, or none (decision
        // mimid-1wgh.212).
        options.topic = match &message.topic_id {
            Some(topic) => Topic::Id(topic.clone()),
            None => Topic::Absent,
        };
        let sent = self
            .store
            .send_message(
                key(&id),
                message.chat_id.as_ref(),
                &message.body,
                &files,
                &options,
            )
            .await
            .map_err(action_failure)?;
        message.sender_msg_id = crate::render::sender_assigned_id(&sent.sender_msg_id)
            .map_err(|e| BackendSetError::Other(MemoryError::new(e)))?;
        message.delivery_state = crate::project::delivery_state(sent.delivery);
        message.delivered_at = crate::project::delivered_at(&sent);
        let stored = self.insert_shown(&id, message).await?;
        Ok((id, stored))
    }

    /// `Message/set` create in the system Chat (the `command` module):
    /// the request is recorded as the owner's Message, run, and answered
    /// by a notice after it; nothing reaches the agent. A request is text
    /// alone: attachments, a reply, a topic or a call are `forbidden`.
    async fn system_command(
        &self,
        id: Id,
        mut message: Message,
    ) -> Result<(Id, Message), BackendSetError<MemoryError>> {
        if !message.attachments.is_empty()
            || message.reply_to.is_some()
            || message.topic_id.is_some()
            || requested_call(&message)?.is_some()
            || unsupported_message_property(&message).is_some()
        {
            return Err(forbidden("a command in the system Chat is its text alone"));
        }
        let Some(record) = self.store.record_system_request(key(&id), &message.body) else {
            return Err(forbidden("there is no system Chat"));
        };
        message.sender_msg_id = crate::render::sender_assigned_id(&record.sender_msg_id)
            .map_err(|e| BackendSetError::Other(MemoryError::new(e)))?;
        message.delivery_state = crate::project::delivery_state(record.delivery);
        message.delivered_at = crate::project::delivered_at(&record);
        let lines = crate::command::answer(
            Arc::clone(&self.store),
            self.credentials.clone(),
            self.push.clone(),
            Arc::clone(&self.catalogue_memory),
            message.chat_id.as_ref(),
            &message.body,
        )
        .await;
        self.store.answer_in_system_chat(&lines);
        let stored = self.insert_shown(&id, message).await?;
        Ok((id, stored))
    }

    /// `Chat/set` destroy (draft-atwood-jmap-chat-00 §Destroying a Chat;
    /// docs/design/agent-frontends.md §7.9): the room is left if the agent
    /// is in it ([`Store::leave`]), the Chat is destroyed (crate-jmap
    /// destroys its ReadPositions), and the store deletes the room with its
    /// records ([`Store::forget_room`]). The save that follows destroys
    /// its Messages and ChatBans too ([`crate::project`]), each a change of
    /// its type, so a client's `/changes` sees them go, and then deletes
    /// the blobs of its attachments that nothing names any more
    /// ([`Store::save`]). The history of the room's other members is
    /// theirs: nothing is sent but the leave.
    ///
    /// A direct Chat, an active one-to-one room, is not left (bead
    /// mimid-2vcw, option B; room-policy-04 §5: "Ordinary users cannot
    /// leave"): it is hidden here ([`Store::hide_room`]), every device
    /// stays in the room, nothing is sent, and the next new message in it
    /// makes a new Chat. Its Messages go as above.
    async fn destroy_chat<O: SetObject + Send + Sync>(
        &self,
        caller: &Id,
        account_id: &Id,
        id: &Id,
    ) -> Result<(), BackendSetError<MemoryError>> {
        // The system Chat goes with its notices and its contact; the next
        // notice makes a new one (Mark, 2026-12-03, 4A; decision
        // mimid-1wgh.218). Nothing is sent.
        if self.system_chat_id().as_ref() == Some(id) {
            self.inner
                .destroy_object::<O>(caller, account_id, id)
                .await?;
            self.store.forget_system_chat();
            self.save_or_log().await;
            return Ok(());
        }
        // An invited Chat: destroying it declines (draft-atwood-jmap-chat-00
        // §Invitations; decision mimid-1wgh.333), as IRC's decline does:
        // the user leaves the room the invite added them to, which the
        // other members see (decision mimid-1wgh.358), or only this device
        // does when another device of the user accepted it (bead
        // mimid-1wgh.138.25). A destroy has no words to say that with;
        // the log says what was done.
        if let Some(number) = self.invite_of_chat(id) {
            let declined = self
                .store
                .decline_invite(number)
                .await
                .map_err(action_failure)?;
            tracing::info!(
                name: "jmap_invite_declined",
                number,
                outcome = ?declined,
                "an invited Chat was destroyed, declining its invite"
            );
            self.inner
                .destroy_object::<O>(caller, account_id, id)
                .await?;
            self.save_or_log().await;
            return Ok(());
        }
        let direct = self
            .store
            .state()
            .rooms()
            .get(id.as_ref())
            .is_some_and(|room| room.direct && room.status == RoomStatus::Active);
        if !direct && self.room_of_chat(id).is_some() {
            self.store
                .leave(id.as_ref())
                .await
                .map_err(action_failure)?;
        }
        self.inner
            .destroy_object::<O>(caller, account_id, id)
            .await?;
        if direct {
            // The room was checked just now; a sync between that made it
            // something else leaves it as it is.
            if let Err(error) = self.store.hide_room(id.as_ref()).await {
                tracing::warn!(
                    name: "agent_direct_chat_not_hidden",
                    error = &error as &dyn std::error::Error,
                    "a destroyed direct Chat's room could not be hidden"
                );
            }
        } else {
            self.store.forget_room(id.as_ref()).await;
        }
        // The blobs stay if this fails: the database still names them.
        self.save_or_log().await;
        Ok(())
    }

    /// Stores `object`, the JMAP object `id` a write hook made for the
    /// record of the same key that the store just made. A save may have
    /// come between and shown the record already ([`crate::project`]):
    /// the object the hook made then replaces it, property by property,
    /// so the `/set` response and the stored object agree. One that
    /// looked before this and stores its own after keeps this one
    /// (bead mimid-hehk.307).
    pub(crate) async fn insert_shown<O: SetObject + Send + Sync>(
        &self,
        id: &Id,
        object: O,
    ) -> Result<O, BackendSetError<MemoryError>> {
        let value = serde_json::to_value(&object).map_err(serde_failure)?;
        match self.inner.insert_object(&self.account, object).await {
            Err(BackendSetError::SetError(e)) if e.error_type == SetErrorType::AlreadyExists => {}
            inserted => return inserted,
        }
        let patch: serde_json::Map<String, Value> = value
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(key, _)| *key != "id")
            .map(|(key, v)| (key.clone(), v.clone()))
            .collect();
        let patch = serde_json::from_value(Value::Object(patch)).map_err(serde_failure)?;
        self.inner
            .update_object::<O>(&self.account, &self.account, id, patch)
            .await?;
        serde_json::from_value(value).map_err(serde_failure)
    }

    /// Writes into the records what a client changed of a local object
    /// `id` of type `type_name` (a ChatContact's `displayName`, a
    /// ReadPosition, a Message's local deletion), as the backend holds it
    /// after the write, through the store's method for it. A Message's
    /// local read/deletion beside a content write is recorded by
    /// [`Self::record_message_local`] instead, whatever that write did.
    /// A failure to read the object is logged: the write has already
    /// succeeded.
    async fn record_local(&self, type_name: &str, id: &Id) {
        if let Err(error) = self.try_record_local(type_name, id).await {
            tracing::error!(
                name: "agent_chat_record_failed",
                type_name,
                error = &error as &dyn std::error::Error,
                "a JMAP write was not written into the store's records"
            );
        }
    }

    async fn try_record_local(&self, type_name: &str, id: &Id) -> Result<(), MemoryError> {
        let date = |d: &UTCDate| parse_utc_date(d.as_ref());
        match type_name {
            // The system Chat's contact is no person (decision
            // mimid-1wgh.218): what a client sets on it stays in its
            // object.
            "ChatContact" if self.system_contact_id().as_ref() == Some(id) => {}
            "ChatContact" => {
                if let Some(contact) = self.stored::<ChatContact>(id).await? {
                    let held = self
                        .store
                        .rename_person(id.as_ref(), contact.display_name.clone());
                    if !held {
                        self.store
                            .add_person(key(id), &contact.identity, contact.display_name);
                    }
                    // After the create above, so a contact created and
                    // blocked in one request is blocked. A create does
                    // not unblock: the record it made carries a block
                    // that outlived forgetting the user, which only an
                    // explicit unblock lifts, and the projection writes
                    // it back (decisions mimid-1wgh.251, .252 item 3).
                    if held || contact.blocked {
                        self.store.block_person(id.as_ref(), contact.blocked);
                    }
                }
            }
            "ReadPosition" => {
                if let Some(position) = self.stored::<ReadPosition>(id).await? {
                    self.store.set_read_position(
                        key(id),
                        key(&position.chat_id),
                        position.last_read_message_id.as_ref().map(key),
                        position.last_read_at.as_ref().and_then(date),
                    );
                }
            }
            "Message" => {
                let Some(message) = self.stored::<Message>(id).await? else {
                    return Ok(());
                };
                if let Some(at) = message.deleted_at.as_ref().and_then(date) {
                    self.store.mark_deleted(id.as_ref(), at);
                }
                // The owner's readAt is the read of the read rules
                // (docs/design/agent-frontends.md §7.22); only the first
                // counts. The client's readDisposition travels with it.
                if let Some(at) = message.read_at.as_ref().and_then(date) {
                    let disposition = message
                        .read_disposition
                        .as_ref()
                        .and_then(read_disposition_text)
                        .unwrap_or_else(|| "displayed".to_owned());
                    self.store
                        .mark_read_with_disposition(id.as_ref(), at, &disposition);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Records the local read and deletion state a `Message/set` update
    /// `patch` carries, as [`Store::mark_read`] and
    /// [`Store::mark_deleted`] keep it, after the content writes have
    /// been attempted, whatever their result. A reaction and an edit are
    /// sent one after the other, and a failure of the edit leaves the
    /// reaction sent (bead mimid-hehk.163); the local state is recorded
    /// all the same.
    ///
    /// A `deletedAt` beside `deletedForAll` is not local. crate-jmap's
    /// `augment_patch` replaces it with the server's time whenever
    /// `deletedForAll` is true, so the backend sees only the retraction's
    /// timestamp; the client's value, if it supplied both, is gone before
    /// the patch arrives. A retraction that was sent keeps its deletion,
    /// at the hub's acceptance time and for everyone
    /// ([`Store::retract`]); one that was not leaves no local deletion.
    /// Without `deletedForAll`, `deletedAt` is the client's local
    /// deletion, and it is recorded even when a reaction or edit in the
    /// same patch fails.
    fn record_message_local(&self, id: &Id, patch: &Value) {
        let at = |field: &str| {
            patch
                .get(field)
                .filter(|value| !value.is_null())
                .and_then(Value::as_str)
                .and_then(parse_utc_date)
        };
        let retracts = patch.get("deletedForAll").and_then(Value::as_bool) == Some(true);
        if !retracts && let Some(at) = at("deletedAt") {
            self.store.mark_deleted(id.as_ref(), at);
        }
        // The owner's readAt is the read of the read rules
        // (docs/design/agent-frontends.md §7.22); only the first counts.
        // A readDisposition is stored as the client gave it, unknown
        // values included (draft-atwood-jmap-chat-00 §ReadDisposition).
        if let Some(at) = at("readAt") {
            let disposition = patch
                .get("readDisposition")
                .and_then(Value::as_str)
                .unwrap_or("displayed");
            self.store
                .mark_read_with_disposition(id.as_ref(), at, disposition);
        }
    }

    /// Forgets in the records the local object `id` of type `type_name`
    /// that a client destroyed: a Message (with a tombstone), a
    /// ChatContact or a ReadPosition.
    fn forget_local(&self, type_name: &str, id: &Id) {
        match type_name {
            "Message" => {
                self.store.delete_message(id.as_ref());
            }
            "ChatContact" => {
                self.store.forget_person(id.as_ref());
            }
            "ReadPosition" => {
                self.store.forget_read_position(id.as_ref());
            }
            _ => {}
        }
    }
}

/// A `ChatContact/set` update's verifications ([`take_verification`]):
/// what the store is asked, and for each device the patch's paths, which
/// a refusal names.
pub(crate) struct Asked {
    verification: Verification,
    device_paths: Vec<(String, Vec<String>)>,
}

/// Takes out of patch `map` the properties of draft-atwood-jmap-chat-00
/// §Verifying a Contact (`verified`, `verifiedComparisonCode`,
/// `devices/<id>/verified`, `devices/<id>/verifiedFingerprint`), none of
/// which the backend's object is written from: the echoes are never
/// stored, and the rest is the store's. `None` when the patch has none.
/// crate-jmap's handler has refused every other `devices` path and every
/// shape it judges alone (a missing echo, an echo alone, a value of the
/// wrong type), so what is left is taken as it comes.
pub(crate) fn take_verification(map: &mut serde_json::Map<String, Value>) -> Option<Asked> {
    let confirm = |verified: Option<Value>, echo: Option<Value>| -> Option<Confirm> {
        match verified?.as_bool()? {
            true => Some(Confirm::Verify {
                shown: echo
                    .and_then(|e| e.as_str().map(str::to_owned))
                    .unwrap_or_default(),
            }),
            false => Some(Confirm::Unverify),
        }
    };
    let mut verification = Verification::default();
    let mut device_paths = Vec::new();
    let echo = map.remove("verifiedComparisonCode");
    verification.person = confirm(map.remove("verified"), echo);
    let devices: std::collections::BTreeSet<String> = map
        .keys()
        .filter_map(|k| k.strip_prefix("devices/")?.split_once('/'))
        .map(|(device, _)| device.to_owned())
        .collect();
    for device in devices {
        let verified_path = format!("devices/{device}/verified");
        let echo_path = format!("devices/{device}/verifiedFingerprint");
        let paths: Vec<String> = [&verified_path, &echo_path]
            .into_iter()
            .filter(|p| map.contains_key(*p))
            .cloned()
            .collect();
        let echo = map.remove(&echo_path);
        if let Some(confirm) = confirm(map.remove(&verified_path), echo) {
            verification.devices.push((device.clone(), confirm));
        }
        device_paths.push((device, paths));
    }
    let asked = verification.person.is_some() || !device_paths.is_empty();
    asked.then_some(Asked {
        verification,
        device_paths,
    })
}

impl AgentChat {
    /// Makes the verifications `asked` of ChatContact `id` through the
    /// store ([`Store::apply_verification`], which compares each echo
    /// under the agent's lock), or refuses all of them with
    /// `invalidProperties` naming the property draft-atwood-jmap-chat-00
    /// §Verifying a Contact names for each reason.
    async fn verify_contact(
        &self,
        id: &Id,
        asked: &Asked,
    ) -> Result<(), BackendSetError<MemoryError>> {
        let user = self
            .store
            .state()
            .people()
            .get(id.as_ref())
            .map(|p| p.user.clone());
        let refusals = match user {
            Some(user) => match self
                .store
                .apply_verification(&user, &asked.verification)
                .await
            {
                Ok(()) => return Ok(()),
                Err(ActionError::NotVerified(refusals)) => refusals,
                Err(e) => return Err(action_failure(e)),
            },
            // No person: the system Chat's contact, the server, which
            // has no code and no devices.
            None => {
                let mut refusals = Vec::new();
                if matches!(asked.verification.person, Some(Confirm::Verify { .. })) {
                    refusals.push(Refusal::NoCode);
                }
                refusals.extend(
                    asked
                        .device_paths
                        .iter()
                        .map(|(device, _)| Refusal::NoSuchDevice(device.clone())),
                );
                if refusals.is_empty() {
                    return Ok(());
                }
                refusals
            }
        };
        let paths_of = |device: &str| -> Vec<String> {
            asked
                .device_paths
                .iter()
                .find(|(d, _)| d == device)
                .map(|(_, paths)| paths.clone())
                .unwrap_or_default()
        };
        let mut properties = std::collections::BTreeSet::new();
        for refusal in refusals {
            match refusal {
                Refusal::NoCode | Refusal::OwnerOnly => {
                    properties.insert("verified".to_owned());
                }
                Refusal::CodeNotShown => {
                    properties.insert("verifiedComparisonCode".to_owned());
                }
                Refusal::NoSuchDevice(device) => properties.extend(paths_of(&device)),
                Refusal::NoFingerprint(device) => {
                    properties.insert(format!("devices/{device}/verified"));
                }
                Refusal::FingerprintNotShown(device) => {
                    properties.insert(format!("devices/{device}/verifiedFingerprint"));
                }
                // Refusal is #[non_exhaustive].
                _ => {
                    properties.insert("verified".to_owned());
                }
            }
        }
        Err(BackendSetError::SetError(Box::new(
            set_error(
                SetErrorType::InvalidProperties,
                "the verification does not match what this contact shows now",
            )
            .with_properties(properties),
        )))
    }
}

/// The store key of the record JMAP id `id` names: the same text.
pub(crate) fn key(id: &Id) -> String {
    id.as_ref().to_owned()
}

/// `invalidProperties` on `attachments`: blob `id` is not in the store, or
/// there is no store.
fn no_blob(id: Option<&str>) -> BackendSetError<MemoryError> {
    let description = match id {
        Some(id) => format!("no blob {id}"),
        None => "this account stores no attachments".to_owned(),
    };
    BackendSetError::SetError(Box::new(
        set_error(SetErrorType::InvalidProperties, description).with_properties(["attachments"]),
    ))
}

/// The first property of a Message to create that MIMI text messages do
/// not carry here: `crate::writable::MESSAGE`'s refused list, except
/// that `bodyType` is refused only away from `text/plain` and
/// `text/markdown`, and `threadRootId` only without the `replyTo` it is
/// derived from.
pub(crate) fn unsupported_message_property(message: &Message) -> Option<&'static str> {
    // bodyType is implemented for `text/plain` and `text/markdown`,
    // which is a condition on the value rather than on the property
    // being carried, so it is not in the refused list the sweep below
    // reads.
    if !matches!(&message.body_type, BodyType::Plain | BodyType::Markdown) {
        return Some("bodyType");
    }
    // crate-jmap derives threadRootId from replyTo itself
    // (draft-atwood-jmap-chat-00 §Threads), so the sweep must not refuse
    // the derived one; without replyTo it has no MIMI form.
    if message.thread_root_id.is_some() && message.reply_to.is_none() {
        return Some("threadRootId");
    }
    let value = serde_json::to_value(message).ok()?;
    crate::writable::MESSAGE.carried(value.as_object()?, &["threadRootId"])
}

/// The expiry a `Message/set` create asks (draft-atwood-jmap-chat-00
/// §Message; docs/design/agent-frontends.md §7.20, §7.22), or
/// `invalidProperties` on the property that cannot be sent: an
/// `expiresAfterReadSeconds` past `uint .size 4`, as `expires` and
/// [`mimid_agent_store::expiry::READ_EXPIRY_KEY`] carry it, or a date
/// that does not parse. crate-jmap has already refused a
/// `senderExpiresAt` in the past; the store checks it again, that it is
/// at most a year ahead, and that `expiresAfterReadSeconds` is at most a
/// year.
fn requested_expiry(message: &Message) -> Result<MessageExpiry, BackendSetError<MemoryError>> {
    let invalid = |property: &str, why: &str| {
        BackendSetError::SetError(Box::new(
            set_error(SetErrorType::InvalidProperties, why).with_properties([property]),
        ))
    };
    let mut expiry = MessageExpiry::default();
    if let Some(at) = &message.sender_expires_at {
        expiry.sender_expires_at = Some(
            parse_utc_date(at.as_ref())
                .ok_or_else(|| invalid("senderExpiresAt", "not a UTCDate"))?,
        );
    }
    expiry.burn_on_read = message.burn_on_read == Some(true);
    if let Some(seconds) = message.expires_after_read_seconds {
        expiry.expires_after_read_seconds = Some(u32::try_from(seconds).map_err(|_| {
            invalid(
                "expiresAfterReadSeconds",
                "more seconds than MIMI carries (2^32 - 1)",
            )
        })?);
    }
    Ok(expiry)
}

/// The call to join a `Message/set` create asks
/// (docs/design/agent-frontends.md §7.24), as its `actions`: none for no
/// actions; one MessageAction of `type` [`VTC`] (draft-atwood-jmap-chat-00
/// §Endpoint), its `uri` the URL, its `label` the description and its
/// `expiresAt` the part's `expires`, cut to the second. Anything else is
/// `invalidProperties` on `actions`: another type, more than one action,
/// `metadata` (MIMI has no place for it), an `expiresAt` that is no
/// UTCDate or past `uint .size 4` seconds, or attachments beside it.
/// [`Store::send_call`] checks the URL and the label's length.
fn requested_call(message: &Message) -> Result<Option<Call>, BackendSetError<MemoryError>> {
    let invalid = |why: &str| {
        BackendSetError::SetError(Box::new(
            set_error(SetErrorType::InvalidProperties, why).with_properties(["actions"]),
        ))
    };
    let [action] = message.actions.as_slice() else {
        return if message.actions.is_empty() {
            Ok(None)
        } else {
            Err(invalid("at most one action, a call, is sent over MIMI"))
        };
    };
    if action.action_type != VTC {
        return Err(invalid(&format!("only a call ({VTC}) is sent over MIMI")));
    }
    if action.metadata.is_some() {
        return Err(invalid("a call's metadata is not sent over MIMI"));
    }
    if !message.attachments.is_empty() {
        return Err(invalid("a call is sent without attachments"));
    }
    let expires = match &action.expires_at {
        None => None,
        Some(at) => {
            let ms = parse_utc_date(at.as_ref()).ok_or_else(|| invalid("not a UTCDate"))?;
            Some(u32::try_from(ms / 1000).map_err(|_| invalid("expiresAt is too far ahead"))?)
        }
    };
    Ok(Some(Call {
        url: action.uri.clone(),
        description: action.label.clone().unwrap_or_default(),
        expires,
    }))
}

/// A failure of a write hook before the store is touched.
pub(crate) enum SetFailure {
    Set(Box<SetError>),
    Other(MemoryError),
}

impl SetFailure {
    fn set(e: SetError) -> Self {
        Self::Set(Box::new(e))
    }

    fn into_backend(self) -> BackendSetError<MemoryError> {
        match self {
            Self::Set(e) => BackendSetError::SetError(e),
            Self::Other(e) => BackendSetError::Other(e),
        }
    }
}

pub(crate) fn set_error(kind: SetErrorType, description: impl Into<String>) -> SetError {
    SetError::new(kind).with_description(description)
}

/// The refusal for the first property of `patch` that this front end
/// does not implement for `O` (`crate::writable`), or `None`.
fn refused_property<O: SetObject>(
    patch: &O::Patch,
) -> Result<Option<SetError>, BackendSetError<MemoryError>> {
    let Some(writable) = crate::writable::for_type(O::TYPE_NAME) else {
        return Ok(None);
    };
    let value = serde_json::to_value(patch).map_err(serde_failure)?;
    Ok(value
        .as_object()
        .and_then(|object| writable.refusal(object)))
}

pub(crate) fn forbidden(description: &str) -> BackendSetError<MemoryError> {
    BackendSetError::SetError(Box::new(set_error(SetErrorType::Forbidden, description)))
}

/// The wire value of a JMAP [`ReadDisposition`](jmap_chat_types::ReadDisposition)
/// as a stored string, unknown values included.
fn read_disposition_text(disposition: &jmap_chat_types::ReadDisposition) -> Option<String> {
    match serde_json::to_value(disposition) {
        Ok(Value::String(text)) => Some(text),
        _ => None,
    }
}

pub(crate) fn serde_failure(e: serde_json::Error) -> BackendSetError<MemoryError> {
    BackendSetError::Other(MemoryError::new(format!("converting an object: {e}")))
}

/// The failure for an agent error: the hub's or the room's refusal, and
/// a change the agent refuses while it has not reached its provider
/// since it started without it (bead mimid-7n7n.18), are `forbidden`, a
/// room the agent is not in is `notFound`, a value the agent refuses is
/// `invalidProperties`, each with the agent's description (the client is
/// the user's own); anything else (network, storage, MLS) is the
/// handler's `serverFail`.
pub(crate) fn agent_set_failure(e: AgentError) -> SetFailure {
    let kind = match &e {
        AgentError::Refused { .. }
        | AgentError::NoKeyMaterial { .. }
        | AgentError::NotReached { .. } => SetErrorType::Forbidden,
        AgentError::NoSuchRoom(_) => SetErrorType::NotFound,
        AgentError::Invalid(_) => SetErrorType::InvalidProperties,
        _ => return SetFailure::Other(MemoryError::new(with_causes(&e))),
    };
    SetFailure::set(set_error(kind, e.to_string()))
}

/// The failure for a refusal of the store's write methods: the agent's
/// as [`agent_set_failure`]; a room the store does not hold, a role
/// change the room does not allow and a message that cannot be edited
/// `forbidden`; an attachment not in the blob store `invalidProperties`;
/// anything else `serverFail`.
pub(crate) fn action_set_failure(e: ActionError) -> SetFailure {
    let members = |description: &str| {
        SetFailure::set(
            set_error(SetErrorType::Forbidden, description).with_properties(["members"]),
        )
    };
    let forbidden =
        |description: &str| SetFailure::set(set_error(SetErrorType::Forbidden, description));
    match e {
        ActionError::Agent(e) => agent_set_failure(e),
        ActionError::NoSuchRoom(_) => forbidden("the Chat is not bound to a MIMI room"),
        // Decision mimid-1wgh.203 part 3: the reason names what the room
        // lacks.
        ActionError::NoSuchRole { .. } => members(&e.to_string()),
        ActionError::OwnRole => members("the owner's own role in a MIMI room cannot be changed"),
        // room-policy-04 §5; decision mimid-1wgh.136. A destroy of such a
        // Chat or the owner taken out of its members.
        ActionError::FixedMembership => forbidden(&e.to_string()),
        // Only edits and retractions name a message, and a Message whose
        // record is gone has no MIMI message ID either.
        ActionError::NoSuchMessage(_) | ActionError::NotEditable(_) => forbidden(
            "no MIMI message ID is kept for this Message, so it cannot be edited or retracted",
        ),
        ActionError::TooManyVersions => forbidden("the Message has too many versions"),
        ActionError::NoSuchReaction(_) => SetFailure::set(
            set_error(SetErrorType::Forbidden, "no such reaction of the owner's")
                .with_properties(["reactions"]),
        ),
        // draft-atwood-jmap-chat-00 §Message `replyTo`: "Servers MUST
        // validate that this ID exists in the same Chat before storing."
        ActionError::NotReferable(_) => SetFailure::set(
            set_error(
                SetErrorType::InvalidProperties,
                "replyTo names no Message of this Chat that MIMI can refer to",
            )
            .with_properties(["replyTo"]),
        ),
        ActionError::NoBlobStore => match no_blob(None) {
            BackendSetError::SetError(e) => SetFailure::Set(e),
            _ => SetFailure::Other(MemoryError::new("no blob store")),
        },
        ActionError::NoSuchBlob(id) => match no_blob(Some(&id)) {
            BackendSetError::SetError(e) => SetFailure::Set(e),
            _ => SetFailure::Other(MemoryError::new(format!("no blob {id}"))),
        },
        // draft-atwood-jmap-chat-00 §Message `senderExpiresAt`: "in
        // `Message/set` the rejection is an `invalidProperties` SetError
        // with `properties: ["senderExpiresAt"]`".
        ActionError::InvalidCall(_) => SetFailure::set(
            set_error(SetErrorType::InvalidProperties, e.to_string()).with_properties(["actions"]),
        ),
        ActionError::Expiry(e) => {
            let property = match e {
                ExpiryError::ReadTooLong => "expiresAfterReadSeconds",
                _ => "senderExpiresAt",
            };
            SetFailure::set(
                set_error(SetErrorType::InvalidProperties, e.to_string())
                    .with_properties([property]),
            )
        }
        e => SetFailure::Other(MemoryError::new(with_causes(&e))),
    }
}

pub(crate) fn action_failure(e: ActionError) -> BackendSetError<MemoryError> {
    action_set_failure(e).into_backend()
}

/// The JMAP types this backend serves; the rest of crate-jmap's set
/// (Space, SpaceInvite, SpaceBan, CustomEmoji, PresenceStatus) has no MIMI
/// meaning here. ChatBan writes go through the ChatBan hooks
/// ([`crate::moderate`]), not the generic ones.
fn served(type_name: &str) -> bool {
    matches!(
        type_name,
        "Chat" | "Message" | "ChatContact" | "ReadPosition" | "ChatBan"
    )
}

/// Writes of these types are local: they change only this account.
fn local(type_name: &str) -> bool {
    matches!(type_name, "ChatContact" | "ReadPosition")
}

fn unsupported_type(type_name: &str) -> BackendSetError<MemoryError> {
    BackendSetError::SetError(Box::new(set_error(
        SetErrorType::Forbidden,
        format!("{type_name} is not supported by this server"),
    )))
}

impl JmapAccounts for AgentChat {
    type Error = MemoryError;
    type CallerCtx = Id;

    async fn account_exists(&self, caller: &Id, account_id: &Id) -> Result<bool, MemoryError> {
        Ok(*account_id == self.account && self.inner.account_exists(caller, account_id).await?)
    }
}

/// A new run id: 64 random bits in hex, or the time in nanoseconds if
/// the OS RNG fails, which still differs from any earlier run's.
///
/// Not [`Store::boot`]: the counters it guards are the `MemoryBackend`'s,
/// made with each [`AgentChat`], not with the store. It needs to be
/// unique, not secret: a client that guesses it learns nothing and can
/// only ask for changes of its own account.
fn run_id() -> String {
    let n = getrandom::u64().unwrap_or_else(|_| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64)
    });
    format!("{n:016x}")
}

impl AgentChat {
    /// `state`, a state of `inner`, as a client sees it:
    /// `<run>-<state>`, where `<run>` is this run's id ([`run_id`]).
    ///
    /// `inner`'s states are per-type counters that start at 0 in every
    /// process, and a restart seeds the objects without moving them, so
    /// the same string names different points in two runs. With the run
    /// in it, a state from another run is no state of this one: `/changes`
    /// and `/queryChanges` from it are `cannotCalculateChanges` (RFC 8620
    /// §5.2, §5.6) and an `ifInState` of it is `stateMismatch` (§5.3),
    /// since crate-jmap compares `ifInState` with what `get_state` gives.
    /// The string stays opaque to clients, as RFC 8620 §1.2 has it.
    fn issued(&self, state: &jmap_server::State) -> jmap_server::State {
        // ponytail: every restart costs every client a full resync. The
        // upgrade is states from persisted sequence numbers
        // (docs/design/agent-frontends.md §2, the JMAP projection).
        jmap_server::State::from(format!("{}-{state}", self.run))
    }

    /// The state of `inner` that `state` names, if this run issued it
    /// ([`AgentChat::issued`]); `None` for another run's or a string that
    /// does not parse.
    fn redeemed(&self, state: &jmap_server::State) -> Option<jmap_server::State> {
        let rest = state.as_ref().strip_prefix(self.run.as_str())?;
        rest.strip_prefix('-').map(jmap_server::State::from)
    }
}

/// Reads go to the object store, except a `VTCCall`, which is DERIVED
/// from the room it is a call of rather than stored (Mark 2026-11-25;
/// `crate::render::Render::new_call`).
///
/// This is why the impl is written out instead of delegating: a call has
/// no stored object to read, so `get_objects` computes it, and the three
/// methods that depend on a change log say they cannot calculate one.
///
/// It is also the one place state strings leave and enter the endpoint:
/// every state given out is `AgentChat::issued`, and every state taken
/// in is `AgentChat::redeemed` first (bead mimid-hehk.119). `/set`
/// responses, `ifInState`, the EventSource and Web Push all read
/// `get_state` here, never `inner`'s.
impl JmapReads for AgentChat {
    async fn get_objects<O: GetObject + Send + Sync>(
        &self,
        caller: &Id,
        account_id: &Id,
        ids: Option<&[Id]>,
        properties: Option<&[String]>,
    ) -> Result<(Vec<O>, Vec<Id>), MemoryError> {
        if O::TYPE_NAME == jmap_vtc_types::VtcCall::TYPE_NAME {
            return self.derived_calls(ids);
        }
        self.inner
            .get_objects::<O>(caller, account_id, ids, properties)
            .await
    }

    async fn get_state<O: JmapObject + Send + Sync>(
        &self,
        caller: &Id,
        account_id: &Id,
    ) -> Result<jmap_server::State, MemoryError> {
        if O::TYPE_NAME == jmap_vtc_types::VtcCall::TYPE_NAME {
            // The live calls themselves, so the token moves when a call
            // starts or ends and a client knows to re-fetch.
            return Ok(self.issued(&self.calls_state().as_str().into()));
        }
        let state = self.inner.get_state::<O>(caller, account_id).await?;
        Ok(self.issued(&state))
    }

    async fn get_changes<O: JmapObject + Send + Sync>(
        &self,
        caller: &Id,
        account_id: &Id,
        params: jmap_server::ChangesParams<'_>,
    ) -> Result<jmap_server::ChangesResult, jmap_server::BackendChangesError<MemoryError>> {
        if O::TYPE_NAME == jmap_vtc_types::VtcCall::TYPE_NAME {
            // A derived collection has no change log, so there is no
            // honest incremental answer: RFC 8620 §5.6's
            // `cannotCalculateChanges` tells the client to re-fetch,
            // which is what the state token above makes it do anyway.
            return Err(jmap_server::BackendChangesError::CannotCalculate);
        }
        let since = self
            .redeemed(params.since_state)
            .ok_or(jmap_server::BackendChangesError::CannotCalculate)?;
        let mut params = params;
        params.since_state = &since;
        let mut result = self
            .inner
            .get_changes::<O>(caller, account_id, params)
            .await?;
        result.new_state = self.issued(&result.new_state);
        Ok(result)
    }

    async fn query_objects<O: jmap_server::QueryObject + Send + Sync>(
        &self,
        caller: &Id,
        account_id: &Id,
        params: jmap_server::QueryParams<'_, O>,
    ) -> Result<jmap_server::QueryResult, jmap_server::BackendQueryError<MemoryError>> {
        let mut result = self
            .inner
            .query_objects::<O>(caller, account_id, params)
            .await?;
        result.query_state = self.issued(&result.query_state);
        Ok(result)
    }

    async fn query_changes<O: jmap_server::QueryObject + Send + Sync>(
        &self,
        caller: &Id,
        account_id: &Id,
        params: jmap_server::QueryChangesParams<'_, O>,
    ) -> Result<jmap_server::QueryChangesResult, jmap_server::BackendChangesError<MemoryError>>
    {
        let since = self
            .redeemed(params.since_query_state)
            .ok_or(jmap_server::BackendChangesError::CannotCalculate)?;
        let mut params = params;
        params.since_query_state = &since;
        let mut result = self
            .inner
            .query_changes::<O>(caller, account_id, params)
            .await?;
        result.old_query_state = self.issued(&result.old_query_state);
        result.new_query_state = self.issued(&result.new_query_state);
        Ok(result)
    }
}

impl ChatStore for AgentChat {
    async fn create_object<O, F>(
        &self,
        caller: &Id,
        account_id: &Id,
        create_id: &str,
        build: F,
    ) -> Result<(Id, O), BackendSetError<MemoryError>>
    where
        O: SetObject + Send + Sync,
        F: FnOnce(&Id) -> O + Send,
    {
        self.check_account(account_id)
            .map_err(SetFailure::into_backend)?;
        let result = match O::TYPE_NAME {
            "Chat" => self.create_chat(build).await,
            "ChatContact" => self.create_contact(build).await,
            name if local(name) => {
                let created = self
                    .inner
                    .create_object(caller, account_id, create_id, build)
                    .await;
                if let Ok((id, _)) = &created {
                    self.record_local(name, id).await;
                }
                created
            }
            name => Err(unsupported_type(name)),
        };
        self.saved(result).await
    }

    async fn create_message<F>(
        &self,
        _caller: &Id,
        account_id: &Id,
        _create_id: &str,
        build: F,
    ) -> Result<(Id, Message), BackendSetError<MemoryError>>
    where
        F: FnOnce(&Id) -> Message + Send,
    {
        self.check_account(account_id)
            .map_err(SetFailure::into_backend)?;
        let result = self.create_message_in_room(build).await;
        self.saved(result).await
    }

    async fn update_object<O: SetObject + Send + Sync>(
        &self,
        caller: &Id,
        account_id: &Id,
        id: &Id,
        patch: O::Patch,
    ) -> Result<Option<O>, BackendSetError<MemoryError>> {
        self.check_account(account_id)
            .map_err(SetFailure::into_backend)?;
        let mut patch = patch;
        let mut content = false;
        let mut expiry_policy = None;
        let mut verifying = false;
        // Before anything is written or sent: a property this front end
        // does not implement is refused rather than kept in the record's
        // `ext["jmap"]` and given back at every read
        // (crate::writable; bead mimid-1wgh.156).
        if let Some(refusal) = refused_property::<O>(&patch)? {
            return Err(BackendSetError::SetError(Box::new(refusal)));
        }
        let value = serde_json::to_value(&patch).map_err(serde_failure)?;
        if let Some(refusal) = value.as_object().and_then(|o| self.unreadable_blob(o)) {
            return Err(BackendSetError::SetError(Box::new(refusal)));
        }
        match O::TYPE_NAME {
            "Chat" => {
                // An invited Chat: may_update_chat let through only
                // `acceptInvitation`, which crate-jmap has checked and
                // turned into the owner's entry without `membership`.
                // Joining is the agent's processing of the Welcome; a
                // failure refuses the acceptance (draft-atwood-jmap-chat-00
                // §Chat/set: `forbidden` "when the group's authority
                // refuses the acceptance"; decision mimid-1wgh.333).
                if let Some(number) = self.invite_of_chat(id) {
                    self.store
                        .accept_invite_as(number, id.as_ref().to_owned())
                        .await
                        .map_err(|e| {
                            forbidden(&format!(
                                "the invitation could not be accepted: {}",
                                with_causes(&e)
                            ))
                        })?;
                } else if self.room_of_chat(id).is_some() {
                    let value = serde_json::to_value(&patch).map_err(serde_failure)?;
                    self.update_room_chat(id, &value)
                        .await
                        .map_err(SetFailure::into_backend)?;
                    // Local (docs/design/agent-frontends.md §7.21); null
                    // clears it.
                    expiry_policy = value
                        .get("messageExpirySeconds")
                        .map(serde_json::Value::as_u64);
                }
            }
            // may_update_message admits local Message properties, edits
            // and deletions; edits and deletions for all go to the room
            // first (crate::edits).
            "Message" => {
                let mut value = serde_json::to_value(&patch).map_err(serde_failure)?;
                let written = async {
                    if let Some(reacted) = self.send_reactions(id, &value).await? {
                        value = reacted;
                        patch = serde_json::from_value(value.clone()).map_err(serde_failure)?;
                        content = true;
                    }
                    if let Some(changed) = self.send_change(id, &value).await? {
                        patch = serde_json::from_value(changed).map_err(serde_failure)?;
                        content = true;
                    }
                    Ok::<(), BackendSetError<MemoryError>>(())
                }
                .await;
                // A reaction is sent before an edit, and a failure of
                // the edit leaves the reaction sent (bead
                // mimid-hehk.163): record the local read and deletion
                // whatever the content writes did.
                self.record_message_local(id, &value);
                written?;
            }
            // draft-atwood-jmap-chat-00 §Verifying a Contact: the store
            // checks and makes the verifications; the echoes are never
            // stored, and the save's projection writes what they changed
            // (bead mimid-7n7n.10.9).
            "ChatContact" => {
                let mut value = serde_json::to_value(&patch).map_err(serde_failure)?;
                if let Value::Object(map) = &mut value
                    && let Some(asked) = take_verification(map)
                {
                    self.verify_contact(id, &asked).await?;
                    verifying = true;
                    patch = serde_json::from_value(value).map_err(serde_failure)?;
                }
            }
            name if local(name) => {}
            name => return Err(unsupported_type(name)),
        }
        let empty = serde_json::to_value(&patch)
            .ok()
            .and_then(|v| v.as_object().map(serde_json::Map::is_empty))
            .unwrap_or(false);
        let result = if verifying && empty {
            Ok(None)
        } else {
            self.inner
                .update_object::<O>(caller, account_id, id, patch)
                .await
        };
        // An edit or retraction is in the records already.
        if result.is_ok() && !content {
            self.record_local(O::TYPE_NAME, id).await;
        }
        if result.is_ok()
            && let Some(seconds) = expiry_policy
        {
            self.store.set_message_expiry(id.as_ref(), seconds);
        }
        let result = self.saved(result).await;
        if verifying && result.is_ok() {
            // RFC 8620 §5.3: the server-set properties the verification
            // moved (`trust`, `devices`), as the save's projection wrote
            // them.
            let contact = self
                .stored::<ChatContact>(id)
                .await
                .map_err(BackendSetError::Other)?;
            return contact
                .map(|c| serde_json::to_value(c).and_then(serde_json::from_value))
                .transpose()
                .map_err(serde_failure);
        }
        result
    }

    async fn destroy_object<O: SetObject + Send + Sync>(
        &self,
        caller: &Id,
        account_id: &Id,
        id: &Id,
    ) -> Result<(), BackendSetError<MemoryError>> {
        self.check_account(account_id)
            .map_err(SetFailure::into_backend)?;
        let result = match O::TYPE_NAME {
            // It saves by itself.
            "Chat" => return self.destroy_chat::<O>(caller, account_id, id).await,
            // The system Chat names it while it exists (decision
            // mimid-1wgh.218).
            "ChatContact" if self.system_contact_id().as_ref() == Some(id) => Err(forbidden(
                "the system Chat's contact goes only with the system Chat",
            )),
            // Destroying a Message or a local object is local.
            name if name == "Message" || local(name) => {
                self.inner
                    .destroy_object::<O>(caller, account_id, id)
                    .await?;
                self.forget_local(name, id);
                Ok(())
            }
            name => Err(unsupported_type(name)),
        };
        self.saved(result).await
    }

    fn supports_type<O: JmapObject>(&self, _caller: &Id, account_id: &Id) -> bool {
        *account_id == self.account && served(O::TYPE_NAME)
    }
}

/// Every write that reaches other members already went to the agent in
/// the write hooks; typing, receipts, reactions and presence are not sent
/// (crate Limitations), so `on_outbound_event` is the trait's no-op.
/// MemoryBackend's on_chat_destroyed, on_space_destroyed and
/// on_space_ban_created only record events for its tests, without bound,
/// so they are left at the trait defaults too.
impl ChatEvents for AgentChat {}

impl ChatRestrictions for AgentChat {
    /// A room's name, description and avatar are MLS group state that
    /// the agent does not change, so a client may not set them on a Chat
    /// bound to a room (draft-atwood-jmap-chat-mimi-00 §Conventions and
    /// Definitions: the Chat the converting party stores the room's
    /// Messages in; here, the Chat whose id is a room record's key). Member
    /// roles go to the room (`update_room_chat`; decision mimid-1wgh.62).
    async fn may_update_chat(
        &self,
        _caller: &Id,
        _account_id: &Id,
        chat: &Chat,
        patch_keys: &[&str],
    ) -> Result<Result<(), SetError>, MemoryError> {
        // An invited Chat takes `acceptInvitation` alone; the group
        // behind it is not joined, so nothing else of it can change
        // (decision mimid-1wgh.333). `update_object` does the join, once
        // crate-jmap has checked the value. An invite that is no longer
        // pending (declined on IRC, joined by a sync) has no invited Chat
        // to accept.
        if mimid_agent_store::record::invite_number(chat.id.as_ref()).is_some()
            && self.room_of_chat(&chat.id).is_none()
        {
            if self.invite_of_chat(&chat.id).is_none() {
                return Ok(Err(set_error(
                    SetErrorType::Forbidden,
                    "the invitation is no longer pending",
                )));
            }
            if let Some(key) = patch_keys.iter().find(|k| **k != "acceptInvitation") {
                let key = key.split('/').next().unwrap_or(key);
                return Ok(Err(set_error(
                    SetErrorType::Forbidden,
                    format!("{key} of a Chat the owner is invited to cannot be changed"),
                )
                .with_properties([key])));
            }
            return Ok(Ok(()));
        }
        const ROOM_STATE: &[&str] = &["name", "description", "avatarBlobId"];
        let refused = patch_keys
            .iter()
            .map(|k| k.split('/').next().unwrap_or(k))
            .find(|k| ROOM_STATE.contains(k));
        Ok(match refused {
            Some(key) if self.room_of_chat(&chat.id).is_some() => Err(set_error(
                SetErrorType::Forbidden,
                format!("{key} of a MIMI room cannot be changed here"),
            )
            .with_properties([key])),
            _ => Ok(()),
        })
    }

    /// The owner's read state (`readAt`, and `readDisposition` beside
    /// it, which crate-jmap refuses alone) and `privateMetadata` of a
    /// Message are local; `body` and `bodyType` (an edit) and `deletedForAll` (a
    /// retraction) go to the room as MIMI content with `replaces`, and
    /// `deletedAt` alone is a local deletion (crate::edits; decision
    /// mimid-1wgh.65). crate-jmap checks that only the owner's Messages are
    /// edited or deleted for all. `reactions/<senderReactionId>` adds or
    /// takes back the owner's reaction ([`crate::reactions`]). Mentions are
    /// not sent over MIMI here.
    async fn may_update_message(
        &self,
        _caller: &Id,
        _account_id: &Id,
        chat: &Chat,
        _message: &Message,
        patch_keys: &[&str],
    ) -> Result<Result<(), SetError>, MemoryError> {
        // A notice of the system Chat takes only what is local: there is
        // no room to send anything to (decision mimid-1wgh.218).
        // `readDisposition` goes with `readAt`: crate-jmap refuses it
        // alone with `invalidProperties`, as draft-atwood-jmap-chat-00
        // §Message `readDisposition` has it.
        const SYSTEM_ALLOWED: &[&str] =
            &["readAt", "readDisposition", "privateMetadata", "deletedAt"];
        if self.system_chat_id().as_ref() == Some(&chat.id) {
            let refused = patch_keys
                .iter()
                .map(|k| k.split('/').next().unwrap_or(k))
                .find(|k| !SYSTEM_ALLOWED.contains(k));
            if let Some(key) = refused {
                return Ok(Err(set_error(
                    SetErrorType::Forbidden,
                    format!("{key} of a notice in the system Chat cannot be changed"),
                )
                .with_properties([key])));
            }
            return Ok(Ok(()));
        }
        const ALLOWED: &[&str] = &[
            "reactions",
            "readAt",
            "readDisposition",
            "privateMetadata",
            "body",
            "bodyType",
            "deletedAt",
            "deletedForAll",
        ];
        let refused = patch_keys
            .iter()
            .map(|k| k.split('/').next().unwrap_or(k))
            .find(|k| !ALLOWED.contains(k));
        Ok(match refused {
            Some(key) => Err(set_error(
                SetErrorType::Forbidden,
                format!("{key} is not supported over MIMI by this server"),
            )
            .with_properties([key])),
            None => Ok(()),
        })
    }
}

impl ChatModeration for AgentChat {
    /// `Message/reportAbuse` (draft-atwood-jmap-chat-00
    /// §Message/reportAbuse) bound to MIMI ([`crate::report`]): one
    /// AbuseReport to the room's hub through the agent.
    async fn report_abuse(
        &self,
        _caller: &Id,
        account_id: &Id,
        request: &jmap_chat_types::ReportAbuseRequest,
        _messages: &[Message],
    ) -> Result<Result<jmap_chat_types::ReportAbuseResponse, jmap_server::JmapError>, MemoryError>
    {
        if *account_id != self.account {
            return Ok(Err(jmap_server::JmapError::account_not_found()));
        }
        Ok(self.report_messages(request).await)
    }

    /// [`crate::moderate`]: the ban is `Agent::ban`, one Commit that also
    /// removes the user's clients, in place of the default's
    /// `removeMembers` update.
    async fn create_chat_ban<F>(
        &self,
        _caller: &Id,
        account_id: &Id,
        _create_id: &str,
        build: F,
    ) -> Result<(Id, ChatBan), BackendSetError<MemoryError>>
    where
        F: FnOnce(&Id) -> ChatBan + Send,
    {
        self.check_account(account_id)
            .map_err(SetFailure::into_backend)?;
        let result = self.create_ban(build).await;
        self.saved(result).await
    }

    /// `reason` and `expiresAt` are this account's only
    /// ([`crate::moderate`]).
    async fn update_chat_ban(
        &self,
        caller: &Id,
        account_id: &Id,
        id: &Id,
        patch: jmap_types::PatchObject,
    ) -> Result<Option<ChatBan>, BackendSetError<MemoryError>> {
        self.check_account(account_id)
            .map_err(SetFailure::into_backend)?;
        if let Some(refusal) = refused_property::<ChatBan>(&patch)? {
            return Err(BackendSetError::SetError(Box::new(refusal)));
        }
        let result = self
            .inner
            .update_object::<ChatBan>(caller, account_id, id, patch)
            .await;
        if result.is_ok()
            && let Some(ban) = self
                .stored::<ChatBan>(id)
                .await
                .map_err(BackendSetError::Other)?
        {
            let expires_at = ban
                .expires_at
                .as_ref()
                .and_then(|d| parse_utc_date(d.as_ref()));
            self.store
                .set_ban_terms(id.as_ref(), ban.reason, expires_at);
        }
        self.saved(result).await
    }

    /// `Agent::unban`, never adding a client ([`crate::moderate`]).
    async fn destroy_chat_ban(
        &self,
        _caller: &Id,
        account_id: &Id,
        id: &Id,
    ) -> Result<(), BackendSetError<MemoryError>> {
        self.check_account(account_id)
            .map_err(SetFailure::into_backend)?;
        let result = self.destroy_ban(id).await;
        self.saved(result).await
    }

    /// draft-atwood-jmap-chat-mimi-00 §Moderation `kickMembers`:
    /// `Agent::kick` of each user ([`crate::moderate`]).
    async fn kick_chat_members(
        &self,
        _caller: &Id,
        account_id: &Id,
        chat: &Chat,
        user_ids: &[Id],
    ) -> Result<Result<(), SetError>, MemoryError> {
        if let Err(failure) = self.check_account(account_id) {
            return match failure {
                SetFailure::Set(e) => Ok(Err(*e)),
                SetFailure::Other(e) => Err(e),
            };
        }
        self.kick(chat, user_ids).await
    }
}

impl ChatSettings for AgentChat {
    /// What this backend accepts, not `MemoryBackend`'s defaults: one
    /// `text/plain` or `text/markdown` body of at most [`MAX_TEXT_LEN`]
    /// octets (what `Agent::send_message` takes) and no threads (see the
    /// crate Limitations). With a blob store, up to
    /// [`MAX_ATTACHMENTS_PER_MESSAGE`] attachments of at most
    /// [`MAX_ATTACHMENT_LEN`] octets each; without one, none. The JMAP
    /// layer checks a create against these before it reaches the agent.
    fn limits(&self, caller: &Id, account_id: &Id) -> ChatLimits {
        let (count, bytes) = match self.store.blobs() {
            Some(_) => (
                MAX_ATTACHMENTS_PER_MESSAGE as u64,
                MAX_ATTACHMENT_LEN as u64,
            ),
            None => (0, 0),
        };
        self.inner
            .limits(caller, account_id)
            .with_supported_body_types(&["text/plain", "text/markdown"])
            .with_max_body_bytes(MAX_TEXT_LEN as u64)
            .with_max_attachments_per_message(count)
            .with_max_attachment_bytes(bytes)
            .with_supports_threads(false)
    }

    /// Edits keep the old bodies, at most
    /// [`crate::edits::MAX_EDIT_HISTORY`] (decision mimid-1wgh.65).
    fn retains_edit_history(&self) -> bool {
        true
    }

    fn maintains_unread_count(&self) -> bool {
        self.inner.maintains_unread_count()
    }

    async fn owner_user_id(
        &self,
        _caller: &Id,
        account_id: &Id,
    ) -> Result<Option<String>, MemoryError> {
        Ok((*account_id == self.account).then(|| self.user.clone()))
    }

    /// The agent holds the MLS state, so it has the end-to-end view
    /// draft-atwood-jmap-chat-00 §End-to-End Identity and Trust asks of a
    /// server advertising `urn:ietf:params:jmap:chat:trust` (bead
    /// mimid-1wgh.279): its account has the capability, with
    /// [`AgentChat::own_identity`]. The daemon advertises the same value
    /// in the Session.
    async fn trust_capability(
        &self,
        _caller: &Id,
        account_id: &Id,
    ) -> Result<Option<ChatTrustCapability>, MemoryError> {
        if *account_id != self.account {
            return Ok(None);
        }
        // ChatTrustCapability is #[non_exhaustive]: built through serde.
        serde_json::from_value(json!({ "ownIdentity": self.own_identity() }))
            .map(Some)
            .map_err(|e| MemoryError::new(format!("ownIdentity: {e}")))
    }
}

impl ChatResolvers for AgentChat {
    /// The size and digest of a blob in the store, which crate-jmap
    /// compares with the Attachment; a blob the store does not have, or
    /// that the user may not read ([`Store::may_read_blob`]), is
    /// `invalidProperties` on `attachments`.
    async fn attachment_blob(
        &self,
        _caller: &Id,
        account_id: &Id,
        blob_id: &Id,
    ) -> Result<Result<Option<AttachmentBlob>, SetError>, MemoryError> {
        let refused = |e: BackendSetError<MemoryError>| match e {
            BackendSetError::SetError(e) => Ok(Err(*e)),
            BackendSetError::Other(e) => Err(e),
            e => Err(MemoryError::new(with_causes(&e))),
        };
        let Some(blobs) = self.store.blobs().filter(|_| *account_id == self.account) else {
            return refused(no_blob(None));
        };
        // Another user's blob is one the store does not have (bead
        // mimid-hehk.67).
        if !self.store.may_read_blob(blob_id.as_ref()) {
            return refused(no_blob(Some(blob_id.as_ref())));
        }
        match blobs.info(blob_id.as_ref()) {
            Ok(Some(info)) => Ok(Ok(Some(AttachmentBlob::new(info.size, info.sha256)))),
            Ok(None) => refused(no_blob(Some(blob_id.as_ref()))),
            Err(e) => Err(MemoryError::new(with_causes(&e))),
        }
    }
}

// The rest is MemoryBackend's.

impl DelegateChatSpaces for AgentChat {
    type Target = MemoryBackend;

    fn chat_spaces(&self) -> &MemoryBackend {
        &self.inner
    }
}

impl DelegateSpacePolicy for AgentChat {
    type Target = MemoryBackend;

    fn space_policy(&self) -> &MemoryBackend {
        &self.inner
    }
}

impl DelegateChatAccessPolicy for AgentChat {
    type Target = MemoryBackend;

    fn chat_access_policy(&self) -> &MemoryBackend {
        &self.inner
    }
}

/// Expiry is the store's (docs/design/agent-frontends.md §7.20 to
/// §7.23): it deletes each record at its deadline and the projection
/// hard-deletes the Message (`crate::project`). These hooks are for the
/// handler's own deletions, which go to the store too.
impl ChatMessageLifecycle for AgentChat {
    /// draft-atwood-jmap-chat-00 §Message `burnOnRead`: the owner's
    /// `readAt` on a received burn-on-read Message. The backend checks the
    /// patch and hard-deletes the Message in one step; then the store
    /// deletes the record as read ([`Store::mark_read`]), everywhere, and
    /// saves.
    async fn read_and_burn_message(
        &self,
        caller: &Id,
        account_id: &Id,
        message_id: &Id,
        patch: jmap_types::PatchObject,
    ) -> Result<(), BackendSetError<MemoryError>> {
        self.check_account(account_id)
            .map_err(SetFailure::into_backend)?;
        let patch_value = serde_json::to_value(&patch).ok();
        let read_at = patch_value
            .as_ref()
            .and_then(|p| p.get("readAt").and_then(Value::as_str).map(str::to_owned))
            .and_then(|at| parse_utc_date(&at))
            .unwrap_or_else(mimid_agent_store::sync::now_ms);
        let read_disposition = patch_value
            .as_ref()
            .and_then(|p| p.get("readDisposition").and_then(Value::as_str))
            .unwrap_or("displayed")
            .to_owned();
        self.inner
            .read_and_burn_message(caller, account_id, message_id, patch)
            .await?;
        if !self
            .store
            .mark_read_with_disposition(message_id.as_ref(), read_at, &read_disposition)
            .starts_expiry()
        {
            // The record had no read rule the object showed: delete it as
            // the object was. This asks about the expiry, not about
            // whether the read was recorded: an already-read record, and
            // one that is not there, are deleted here too, as they were
            // when the two questions shared one `bool` (bead
            // mimid-hehk.238 item 1).
            self.store.expire(message_id.as_ref());
        }
        self.save_or_log().await;
        Ok(())
    }

    /// A Message the handler expires: the store deletes the record as at
    /// its expiry, then the backend the Message.
    async fn expire_message(
        &self,
        caller: &Id,
        account_id: &Id,
        message_id: &Id,
    ) -> Result<(), MemoryError> {
        if *account_id != self.account {
            return Ok(());
        }
        let expired = self.store.expire(message_id.as_ref());
        self.inner
            .expire_message(caller, account_id, message_id)
            .await?;
        if expired {
            self.save_or_log().await;
        }
        Ok(())
    }
}
