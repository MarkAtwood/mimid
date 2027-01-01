//! [`StoreApi`] and [`Authenticator`] for [`Client`]: reads from the
//! mirror, everything else as a request (docs/design/
//! agent-frontend-protocol.md §4.3, §4.4).

use std::net::IpAddr;
use std::sync::{Arc, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mimid_agent_core::{AbuseType, ReportOutcome};
use mimid_agent_store::action::{
    ActionError, MemberChanges, Outcome as StoreOutcome, OutgoingFile as StoreFile, PendingConsent,
    Reported, Role as StoreRole, RoomAccess, SendOptions, Topic as StoreTopic,
};
use mimid_agent_store::api::{
    ApiFuture, Authenticator, BlobAccessError, RemoteError, ScramExchange, StoreApi, TooLarge,
};
use mimid_agent_store::blobs::{BlobId, BlobInfo};
use mimid_agent_store::catalogue::CatalogueRecord;
use mimid_agent_store::content::BodyType as StoreBodyType;
use mimid_agent_store::credentials::limits::Limiter;
use mimid_agent_store::credentials::scram::ScramError;
use mimid_agent_store::credentials::{CredentialId, Login};
use mimid_agent_store::db::FileError;
use mimid_agent_store::feed::TooOld;
use mimid_agent_store::projection::Kind;
use mimid_agent_store::record::{
    Ban, Call, Key, Message, MessageExpiry as StoreExpiry, ReadPosition, Room, SystemChat,
};
use mimid_agent_store::{Change, Direction, Page, Point, RecordCounts, State};
use mimid_frontend::cbor::Value;
use mimid_frontend::result::{
    ActionResult, AnswerResult, BlobChunk, BlobInfo as WireBlobInfo, BlobUpload, ConsentRequest,
    Credential, Link as WireLink, Outcome, ScramChallenge, ScramFinal, ServiceReply,
};
use mimid_frontend::{
    BLOB_CHUNK_LEN, BodyType as WireBodyType, ErrorCode, MessageExpiry, Op, OutgoingFile, Payload,
    RecordImage, RecordType, Role, RoleChange, Secret, Topic,
};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, watch};

use crate::mirror::{self, AdoptAt, Typed};
use crate::{Client, lock};

/// Why `send_call` is refused (decision mimid-1wgh.286; bead
/// mimid-1wgh.138.21). INVENTED, NOT FROM SPEC.
const NO_CALL_REQUEST: &str = "a call link has no request over the front-end socket: send it \
     as the Service command call <room URI> <url> [<description>]";

/// Why `send_message` with extensions is refused.
const NO_EXTENSIONS: &str =
    "Send over the front-end socket carries no mimi-content extensions (note §4.3)";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn bad(what: &str) -> RemoteError {
    RemoteError::BadAnswer(what.to_owned())
}

/// `payload` read as `T`.
fn result<T: AnswerResult>(payload: Option<Payload>, what: &str) -> Result<T, RemoteError> {
    let payload = payload.ok_or_else(|| bad(&format!("{what} has no result")))?;
    T::from_payload(payload).map_err(|e| bad(&format!("{what}: {e}")))
}

/// `image` as the record `T`.
fn record<T: DeserializeOwned>(
    image: Option<&RecordImage>,
    what: &'static str,
) -> Result<T, RemoteError> {
    let image = image.ok_or_else(|| bad(&format!("the answer carries no {what}")))?;
    mirror::typed(image, what).map_err(|e| bad(&e.to_string()))
}

/// [`outcome_of`] for the operations that gained an outcome only with
/// `consentRequested` (decision mimid-1wgh.369): an answer with no
/// `outcome` from an agent of version 1 or 2, which could not send one,
/// means what the operation always meant before, the room made or the
/// invite accepted. A version 3 agent must send it.
fn outcome_of_or_accepted(
    version: u64,
    result: &ActionResult,
) -> Result<StoreOutcome, RemoteError> {
    if version < 3 && result.outcome.is_none() {
        return Ok(StoreOutcome::Accepted);
    }
    outcome_of(result)
}

fn outcome_of(result: &ActionResult) -> Result<StoreOutcome, RemoteError> {
    match result.outcome {
        Some(Outcome::Accepted) => Ok(StoreOutcome::Accepted),
        Some(Outcome::Queued) => Ok(StoreOutcome::Queued),
        Some(Outcome::ConsentRequested) => {
            let value = result
                .value
                .as_ref()
                .map(Payload::value)
                .ok_or_else(|| bad("consentRequested carries no value"))?;
            if let Some(request) = ConsentRequest::from_value(value) {
                return Ok(StoreOutcome::ConsentRequested {
                    user: request.user,
                    room: request.room,
                    already_pending: request.already_pending,
                });
            }
            let Value::Map(entries) = value else {
                return Err(bad("consentRequested's value is not a map"));
            };
            let pending = entries
                .iter()
                .find(|(key, _)| matches!(key, Value::Text(key) if key == "pendingConsents"))
                .and_then(|(_, value)| match value {
                    Value::Array(items) => Some(items),
                    _ => None,
                })
                .ok_or_else(|| bad("consentRequested's value names no pendingConsents"))?;
            let pending = pending
                .iter()
                .map(|value| {
                    let request = ConsentRequest::from_value(value)
                        .ok_or_else(|| bad("a pendingConsents entry is not a consent request"))?;
                    Ok(PendingConsent::new(
                        request.user,
                        request.room,
                        request.already_pending,
                    ))
                })
                .collect::<Result<Vec<_>, RemoteError>>()?;
            Ok(StoreOutcome::ConsentRequestedBatch { pending })
        }
        None => Err(bad("the answer carries no outcome")),
    }
}

impl Client {
    /// Sends Store action `op` and reads its `ActionResult`.
    async fn act(&self, op: Op) -> Result<ActionResult, RemoteError> {
        let payload = self.request(op).await?;
        result(payload, "a Store action")
    }

    /// As [`Client::act`], with where the mirror stood when the action
    /// was sent, for the answer's record: the connection task may have
    /// deleted it in between (bead mimid-hehk.201).
    async fn act_marked(&self, op: Op) -> Result<(ActionResult, AdoptAt), RemoteError> {
        let at = lock(&self.shared.deletions).mark();
        let payload = self.request(op).await?;
        Ok((result(payload, "a Store action")?, at))
    }

    /// Puts what an action's answer carries into the mirror, if no
    /// record of its key is there yet and the mirror has not seen it
    /// deleted since the action was sent (crate documentation,
    /// Limitations; bead mimid-hehk.201).
    pub(crate) fn adopt(&self, at: AdoptAt, record: Typed) {
        let mut state = lock(&self.shared.state);
        let deletions = lock(&self.shared.deletions);
        mirror::adopt(&mut state, &deletions, at, record);
    }

    /// [`Authenticator::check_plain`] with the address the front end's
    /// user came from, which the agent counts failures against (decision
    /// mimid-1wgh.274). `None` while the agent is down, as for a wrong
    /// secret; the log says which.
    ///
    /// A `username` is checked here, before the agent is asked, since
    /// `Login` carries none (docs/design/agent-frontend-protocol.md §4.4):
    /// with an app password it must be its `<name>`
    /// (`mimid_agent_store::credentials::username_may_present`;
    /// docs/design/multi-user-agent.md §4). A mismatch is `None` without a
    /// request, as a wrong secret is `None` after one: it says nothing of
    /// the secret.
    pub async fn check_plain_from(
        &self,
        presented: &[u8],
        username: Option<&[u8]>,
        source: Option<IpAddr>,
    ) -> Option<Login> {
        if !mimid_agent_store::credentials::username_may_present(username, presented) {
            tracing::debug!("a login's username is not its credential's user");
            return None;
        }
        let op = Op::Login {
            secret: Secret::new(presented.to_vec()),
            source: source.map(|ip| ip.to_string()),
        };
        match self.request(op).await {
            Ok(payload) => match result::<Credential>(payload, "Login") {
                Ok(c) => Some(Login::from_agent(CredentialId(c.id), c.name)),
                Err(error) => {
                    tracing::debug!(
                        error = &error as &dyn std::error::Error,
                        "the agent's answer to Login"
                    );
                    None
                }
            },
            Err(RemoteError::Refused { code, .. })
                if ErrorCode::of(&code) == Some(ErrorCode::Unauthorized) =>
            {
                None
            }
            Err(error) => {
                tracing::warn!(
                    name: "frontend_client_login_unchecked",
                    error = &error as &dyn std::error::Error,
                    "a login could not be checked at the agent"
                );
                None
            }
        }
    }

    /// Asks the agent whether credential `id` is still active
    /// (`CredentialActive`, version 2; decision mimid-1wgh.382), for a
    /// credential the front end keeps something of from before this
    /// connection, which the agent pushes no `CredentialRevoked` for.
    /// `Some(false)` is also kept: [`Authenticator::is_active`] answers
    /// `false` for it from then on, and [`Authenticator::changes`] ticks.
    /// After `Some(true)` the agent pushes its revocation while the
    /// connection lasts. `None` from an agent of version 1, which has no
    /// such request: the front end then knows only the revocations
    /// pushed to it.
    ///
    /// # Errors
    ///
    /// [`RemoteError`]: [`RemoteError::AgentDown`] while down, the
    /// connection lost, or an answer that is no bool.
    pub async fn credential_active(&self, id: CredentialId) -> Result<Option<bool>, RemoteError> {
        let link = self.shared.link().ok_or(RemoteError::AgentDown)?;
        let op = Op::CredentialActive { credential: id.0 };
        if op.since() > link.version {
            return Ok(None);
        }
        let active = match link.request(op).await?.as_ref().map(Payload::value) {
            Some(Value::Bool(active)) => *active,
            other => {
                return Err(RemoteError::BadAnswer(format!(
                    "CredentialActive answered {other:?}"
                )));
            }
        };
        if !active && lock(&self.shared.revoked).insert(id.0) {
            self.shared.credential_changes.send_modify(|n| *n += 1);
        }
        Ok(Some(active))
    }

    /// [`Authenticator::scram_start`] with the address the front end's
    /// user came from (see [`Client::check_plain_from`]).
    ///
    /// # Errors
    ///
    /// The [`ScramError`] the agent's text names, and
    /// [`ScramError::Unavailable`] while it is down.
    pub async fn scram_start_from(
        &self,
        client_first: &[u8],
        source: Option<IpAddr>,
    ) -> Result<ScramExchange, ScramError> {
        let Some(link) = self.shared.link() else {
            return Err(ScramError::Unavailable);
        };
        let op = Op::ScramStart {
            client_first: client_first.to_vec(),
            source: source.map(|ip| ip.to_string()),
        };
        let payload = link.request(op).await.map_err(|e| scram_error(&e))?;
        let challenge: ScramChallenge =
            result(payload, "ScramStart").map_err(|_| ScramError::Unavailable)?;
        let message =
            String::from_utf8(challenge.server_first).map_err(|_| ScramError::Unavailable)?;
        Ok(ScramExchange::new(
            message,
            RemoteScram {
                generation: link.generation,
                session: challenge.session,
            },
        ))
    }

    /// A `*mimid` command line, run at the agent (`Service`; decision
    /// mimid-1wgh.265): the lines it answers.
    ///
    /// # Errors
    ///
    /// [`RemoteError::Refused`] carrying the agent's own refusal, which
    /// is how an unknown command, an unauthorized one and a command
    /// that failed all arrive; a command the agent ran and refused is
    /// not an error here. Otherwise the transport's:
    /// [`RemoteError::AgentDown`], [`RemoteError::Lost`] if the
    /// connection went while the command was outstanding, so it may
    /// have run, and [`RemoteError::BadAnswer`].
    pub async fn service(&self, text: &str) -> Result<Vec<String>, RemoteError> {
        let payload = self
            .request(Op::Service {
                text: text.to_owned(),
            })
            .await?;
        Ok(result::<ServiceReply>(payload, "Service")?.lines)
    }
}

/// A SCRAM exchange as the agent holds it: on which connection, under
/// which number.
#[derive(Debug, Clone, Copy)]
struct RemoteScram {
    generation: u64,
    session: u64,
}

/// The [`ScramError`] whose RFC 5802 §7 text the agent sent, or
/// [`ScramError::Unavailable`].
fn scram_error(error: &RemoteError) -> ScramError {
    match error {
        // The code is read into its enum rather than compared as text:
        // a name that is not one of the protocol's falls to the last
        // arm instead of silently matching nothing (bead
        // mimid-hehk.187). The texts are SCRAM's (RFC 5802 §5.1
        // server-error-value), not this protocol's, so they stay
        // literals.
        RemoteError::Refused { code, text, .. } => match (ErrorCode::of(code), text.as_str()) {
            (Some(ErrorCode::Unauthorized), _) | (_, "invalid-proof") => ScramError::Proof,
            (_, "channel-binding-not-supported") => ScramError::ChannelBinding,
            (_, "channel-bindings-dont-match") => ScramError::BindingMismatch,
            (_, "extensions-not-supported") => ScramError::Extension,
            (Some(ErrorCode::InvalidArguments | ErrorCode::NotFound), _) => ScramError::Malformed,
            _ => ScramError::Unavailable,
        },
        _ => ScramError::Unavailable,
    }
}

fn files_of(files: &[StoreFile]) -> Option<Vec<OutgoingFile>> {
    (!files.is_empty()).then(|| {
        files
            .iter()
            .map(|f| OutgoingFile {
                blob_id: f.blob_id.clone(),
                media_type: f.media_type.clone(),
                file_name: f.file_name.clone(),
                extra: Vec::new(),
            })
            .collect()
    })
}

fn expiry_of(expiry: &StoreExpiry) -> Option<MessageExpiry> {
    (*expiry != StoreExpiry::default()).then(|| MessageExpiry {
        sender_expires_at: expiry.sender_expires_at,
        burn_on_read: expiry.burn_on_read.then_some(true),
        expires_after_read_seconds: expiry.expires_after_read_seconds.map(u64::from),
        extra: Vec::new(),
    })
}

impl Client {
    /// `Store::create_room_with_outcome` over the socket (decision
    /// mimid-1wgh.369): the room, and the outcome of its invites. The
    /// record is still the room when an invite waits for consent.
    ///
    /// # Errors
    ///
    /// Those of the action and [`RemoteError`].
    pub async fn create_room_with_outcome(
        &self,
        key: Key,
        name: &str,
        access: RoomAccess,
        invite: &[String],
    ) -> Result<(Room, StoreOutcome), ActionError> {
        let version = self.shared.link().ok_or(RemoteError::AgentDown)?.version;
        let (result, at) = self
            .act_marked(Op::CreateRoom {
                key,
                name: name.to_owned(),
                invite: invite.to_vec(),
                discoverable: access.discoverable.then_some(true),
                open_join: access.open_join.then_some(true),
            })
            .await?;
        let room: Room = record(result.record.as_ref(), "Room")?;
        let outcome = outcome_of_or_accepted(version, &result)?;
        self.adopt(at, Typed::Room(room.clone()));
        Ok((room, outcome))
    }

    /// `Store::open_direct_with_outcome` over the socket (decision
    /// mimid-1wgh.369): the room, whether it was made, and the outcome
    /// of its invite.
    ///
    /// # Errors
    ///
    /// Those of the action and [`RemoteError`].
    pub async fn open_direct_with_outcome(
        &self,
        key: Key,
        user: &str,
    ) -> Result<(Room, bool, StoreOutcome), ActionError> {
        let version = self.shared.link().ok_or(RemoteError::AgentDown)?.version;
        let (result, at) = self
            .act_marked(Op::OpenDirect {
                key,
                user: user.to_owned(),
            })
            .await?;
        let room: Room = record(result.record.as_ref(), "Room")?;
        let made = result.changed.unwrap_or(false);
        let outcome = outcome_of_or_accepted(version, &result)?;
        self.adopt(at, Typed::Room(room.clone()));
        Ok((room, made, outcome))
    }

    /// `Store::start_call_with_outcome` over the socket (decision
    /// mimid-1wgh.369).
    ///
    /// # Errors
    ///
    /// Those of the action and [`RemoteError`].
    pub async fn start_call_with_outcome(
        &self,
        key: Key,
        parent: &str,
        among: Option<&[String]>,
    ) -> Result<(Room, StoreOutcome), ActionError> {
        let version = self.shared.link().ok_or(RemoteError::AgentDown)?.version;
        let (result, at) = self
            .act_marked(Op::StartCall {
                key,
                parent: parent.to_owned(),
                among: among.map(<[String]>::to_vec),
            })
            .await?;
        let room: Room = record(result.record.as_ref(), "Room")?;
        let outcome = outcome_of_or_accepted(version, &result)?;
        self.adopt(at, Typed::Room(room.clone()));
        Ok((room, outcome))
    }

    async fn send(
        &self,
        key: Key,
        room: &str,
        text: &str,
        files: &[StoreFile],
        options: &SendOptions,
    ) -> Result<Message, ActionError> {
        if !options.extensions.is_empty() {
            return Err(RemoteError::NotOverTheSocket(NO_EXTENSIONS).into());
        }
        let (result, at) = self
            .act_marked(Op::Send {
                key,
                room: room.to_owned(),
                text: text.to_owned(),
                body_type: match options.body_type {
                    StoreBodyType::Markdown => Some(WireBodyType::Markdown),
                    _ => None,
                },
                files: files_of(files),
                expiry: expiry_of(&options.expiry),
                in_reply_to: options.in_reply_to.clone(),
                in_reply_to_version: options.in_reply_to_version.map(|r| r.to_vec()),
                topic: match &options.topic {
                    StoreTopic::Absent => Topic::Absent,
                    StoreTopic::Id(id) => Topic::Id(id.clone()),
                    _ => Topic::OfReply,
                },
            })
            .await?;
        let message: Message = record(result.record.as_ref(), "Message")?;
        self.adopt(at, Typed::Message(Box::new(message.clone())));
        Ok(message)
    }

    async fn message_and_outcome(&self, op: Op) -> Result<(Message, StoreOutcome), ActionError> {
        let result = self.act(op).await?;
        let message: Message = record(result.record.as_ref(), "Message")?;
        Ok((message, outcome_of(&result)?))
    }

    async fn outcome(&self, op: Op) -> Result<StoreOutcome, ActionError> {
        let result = self.act(op).await?;
        Ok(outcome_of(&result)?)
    }

    async fn changed(&self, op: Op) -> Result<bool, ActionError> {
        Ok(self.act(op).await?.changed.unwrap_or(false))
    }

    /// `Store::create_room_with` over the socket: a room created with
    /// `access` (`CreateRoom` with `discoverable` and `openJoin`; decision
    /// mimid-1wgh.345 item 6).
    ///
    /// # Errors
    ///
    /// Those of `Store::create_room_with`, and [`RemoteError`].
    pub async fn create_room_with(
        &self,
        key: Key,
        name: &str,
        access: RoomAccess,
        invite: &[String],
    ) -> Result<Room, ActionError> {
        let (result, at) = self
            .act_marked(Op::CreateRoom {
                key,
                name: name.to_owned(),
                invite: invite.to_vec(),
                discoverable: access.discoverable.then_some(true),
                open_join: access.open_join.then_some(true),
            })
            .await?;
        let room: Room = record(result.record.as_ref(), "Room")?;
        self.adopt(at, Typed::Room(room.clone()));
        Ok(room)
    }

    /// `Store::lookup_room` over the socket (`LookupRoom`): the room's
    /// catalogue record as the look-up left it, put in the mirror if the
    /// mirror holds none of it yet and has not seen it deleted since;
    /// one it holds is left for its `CatalogueChanged`, as every
    /// answer's record is.
    ///
    /// # Errors
    ///
    /// Those of `Store::lookup_room`, as the agent's text, and
    /// [`RemoteError`].
    pub async fn lookup_room(
        &self,
        uri: &str,
        again: bool,
    ) -> Result<CatalogueRecord, ActionError> {
        let (result, at) = self
            .act_marked(Op::LookupRoom {
                uri: uri.to_owned(),
                again: again.then_some(true),
            })
            .await?;
        let catalogue: CatalogueRecord = record(result.record.as_ref(), "Catalogue")?;
        self.adopt(at, Typed::Catalogue(catalogue.clone()));
        Ok(catalogue)
    }

    /// `Store::forget_catalogue_room` over the socket
    /// (`ForgetCatalogueRoom`): whether the catalogue held the room.
    ///
    /// # Errors
    ///
    /// Those of `Store::forget_catalogue_room`, and [`RemoteError`]
    /// through [`ActionError::Remote`] for the transport.
    pub async fn forget_catalogue_room(&self, uri: &str) -> Result<bool, ActionError> {
        self.changed(Op::ForgetCatalogueRoom {
            uri: uri.to_owned(),
        })
        .await
    }

    async fn blob_chunk(&self, id: &str, offset: u64) -> Result<Option<BlobChunk>, RemoteError> {
        match self
            .request(Op::BlobGet {
                blob_id: id.to_owned(),
                offset,
            })
            .await
        {
            Ok(payload) => Ok(Some(result(payload, "BlobGet")?)),
            Err(RemoteError::Refused { code, .. }) if code == "notFound" => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// A blob's info as the agent gave it, its id checked against its digest.
fn blob_info(info: WireBlobInfo) -> Result<BlobInfo, RemoteError> {
    let id = BlobId::of_digest(&info.sha256);
    if id.as_str() != info.blob_id {
        return Err(bad("the blob id the agent gave is not its digest's"));
    }
    Ok(BlobInfo {
        id,
        size: info.size,
        sha256: info.sha256,
    })
}

impl StoreApi for Client {
    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.shared.state)
    }

    fn new_key(&self) -> Key {
        let mut keys = lock(&self.shared.keys);
        // generate() fails only past 2^80 keys in one millisecond.
        keys.generate()
            .unwrap_or_else(|_| ulid::Ulid::generate())
            .to_string()
    }

    fn user(&self) -> &str {
        &self.shared.user
    }

    fn last_seq(&self) -> u64 {
        lock(&self.shared.feed).last()
    }

    fn subscribe(&self) -> broadcast::Receiver<u64> {
        self.shared.ticks.subscribe()
    }

    fn changes_since(&self, seq: u64) -> Result<Vec<(u64, Change)>, TooOld> {
        lock(&self.shared.feed).since(seq)
    }

    fn direct_room(&self, user: &str) -> Option<Key> {
        lock(&self.shared.state).direct_room(user).cloned()
    }

    fn system_chat(&self) -> Option<SystemChat> {
        lock(&self.shared.state).system_chat.clone()
    }

    fn record_counts(&self) -> RecordCounts {
        let last = self.last_seq();
        RecordCounts::of(&lock(&self.shared.state), last)
    }

    /// The outbox and the groups are the agent's, not records the mirror
    /// holds, so this is the `status` service command run at the agent
    /// (bead mimid-1wgh.138.6).
    fn status(&self) -> ApiFuture<'_, Vec<String>> {
        Box::pin(async move {
            match self.service("status").await {
                Ok(lines) => lines,
                Err(error) => vec![format!("the agent did not answer status: {error}")],
            }
        })
    }

    fn history(
        &self,
        room: &str,
        point: &Point,
        direction: Direction,
        limit: usize,
    ) -> Result<Page, ActionError> {
        mimid_agent_store::history::page(
            &lock(&self.shared.state),
            room,
            point,
            direction,
            limit,
            now_ms(),
        )
    }

    fn too_large(&self, kind: Kind, key: &str) -> Option<TooLarge> {
        let record_type = match kind {
            Kind::Room => RecordType::Room,
            Kind::SystemChat => RecordType::SystemChat,
            Kind::Person => RecordType::Person,
            Kind::Client => RecordType::Client,
            Kind::Message => RecordType::Message,
            Kind::Ban => RecordType::Ban,
            Kind::ReadPosition => RecordType::ReadPosition,
            Kind::Invite => RecordType::Invite,
            Kind::Catalogue => RecordType::Catalogue,
            _ => return None,
        };
        lock(&self.shared.stubs)
            .get(&(record_type, key.to_owned()))
            .cloned()
    }

    fn did_of<'a>(&'a self, user: &'a str) -> ApiFuture<'a, Option<String>> {
        let did = (user != self.shared.user)
            .then(|| {
                let state = lock(&self.shared.state);
                state
                    .person_of_user(user)
                    .and_then(|key| state.people().get(key))
                    .and_then(|person| person.did.clone())
            })
            .flatten();
        Box::pin(std::future::ready(did))
    }

    fn attachment_link<'a>(
        &'a self,
        message: &'a str,
        blob_id: &'a str,
        lifetime: Duration,
    ) -> ApiFuture<'a, Option<String>> {
        Box::pin(async move {
            let payload = self
                .request(Op::AttachmentLink {
                    message: message.to_owned(),
                    blob_id: blob_id.to_owned(),
                    lifetime: lifetime.as_secs(),
                })
                .await
                .ok()?;
            result::<WireLink>(payload, "AttachmentLink")
                .ok()
                .map(|l| l.url)
        })
    }

    fn save(&self) -> ApiFuture<'_, Result<(), FileError>> {
        // The agent saves after every action a front end sends
        // (docs/design/agent-frontend-protocol.md §4.5): there is nothing
        // here to save.
        Box::pin(std::future::ready(Ok(())))
    }

    fn mark_read<'a>(&'a self, key: &'a str, at: u64) -> ApiFuture<'a, Result<bool, ActionError>> {
        Box::pin(self.changed(Op::MarkRead {
            message: key.to_owned(),
            at,
        }))
    }

    fn set_message_expiry<'a>(
        &'a self,
        key: &'a str,
        seconds: Option<u64>,
    ) -> ApiFuture<'a, Result<bool, ActionError>> {
        Box::pin(self.changed(Op::SetMessageExpiry {
            room: key.to_owned(),
            seconds,
        }))
    }

    fn set_read_position(
        &self,
        key: Key,
        room: Key,
        message: Option<Key>,
        at: Option<u64>,
    ) -> ApiFuture<'_, Result<ReadPosition, ActionError>> {
        Box::pin(async move {
            let (result, at) = self
                .act_marked(Op::SetReadPosition {
                    key,
                    room,
                    message,
                    at,
                })
                .await?;
            let position: ReadPosition = record(result.record.as_ref(), "ReadPosition")?;
            self.adopt(at, Typed::ReadPosition(position.clone()));
            Ok(position)
        })
    }

    fn create_room<'a>(
        &'a self,
        key: Key,
        name: &'a str,
        invite: &'a [String],
    ) -> ApiFuture<'a, Result<Room, ActionError>> {
        Box::pin(async move {
            let (room, _) = self
                .create_room_with_outcome(key, name, RoomAccess::default(), invite)
                .await?;
            Ok(room)
        })
    }

    fn open_direct<'a>(
        &'a self,
        key: Key,
        user: &'a str,
    ) -> ApiFuture<'a, Result<(Room, bool), ActionError>> {
        Box::pin(async move {
            let (room, made, _) = self.open_direct_with_outcome(key, user).await?;
            Ok((room, made))
        })
    }

    fn accept_invite(&self, number: u64) -> ApiFuture<'_, Result<String, ActionError>> {
        Box::pin(async move {
            let result = self.act(Op::AcceptInvite { number }).await?;
            match result.value.map(Payload::into_value) {
                Some(Value::Text(room)) => Ok(room),
                _ => Err(bad("AcceptInvite's answer carries no room").into()),
            }
        })
    }

    fn change_members<'a>(
        &'a self,
        key: &'a str,
        changes: &'a MemberChanges,
    ) -> ApiFuture<'a, Result<StoreOutcome, ActionError>> {
        let list = |users: &[String]| (!users.is_empty()).then(|| users.to_vec());
        let roles = (!changes.roles.is_empty()).then(|| {
            changes
                .roles
                .iter()
                .map(|(user, role)| RoleChange {
                    user: user.clone(),
                    role: match role {
                        StoreRole::Admin => Role::Admin,
                        _ => Role::Member,
                    },
                    extra: Vec::new(),
                })
                .collect()
        });
        Box::pin(self.outcome(Op::ChangeMembers {
            room: key.to_owned(),
            invite: list(&changes.invite),
            remove: list(&changes.remove),
            roles,
            leave: changes.leave.then_some(true),
        }))
    }

    fn set_subject<'a>(
        &'a self,
        key: &'a str,
        subject: &'a str,
    ) -> ApiFuture<'a, Result<StoreOutcome, ActionError>> {
        Box::pin(self.outcome(Op::SetSubject {
            room: key.to_owned(),
            subject: subject.to_owned(),
        }))
    }

    fn set_room_access<'a>(
        &'a self,
        key: &'a str,
        discoverable: Option<bool>,
        open_join: Option<bool>,
    ) -> ApiFuture<'a, Result<StoreOutcome, ActionError>> {
        Box::pin(self.outcome(Op::SetRoomAccess {
            room: key.to_owned(),
            discoverable,
            open_join,
        }))
    }

    fn join_catalogue_room<'a>(
        &'a self,
        uri: &'a str,
    ) -> ApiFuture<'a, Result<String, ActionError>> {
        Box::pin(async move {
            let result = self
                .act(Op::JoinCatalogueRoom {
                    uri: uri.to_owned(),
                })
                .await?;
            match result.value.map(Payload::into_value) {
                Some(Value::Text(room)) => Ok(room),
                _ => Err(bad("JoinCatalogueRoom's answer carries no room").into()),
            }
        })
    }

    fn leave<'a>(&'a self, key: &'a str) -> ApiFuture<'a, Result<StoreOutcome, ActionError>> {
        Box::pin(self.outcome(Op::Leave {
            room: key.to_owned(),
        }))
    }

    fn kick<'a>(
        &'a self,
        key: &'a str,
        users: &'a [String],
    ) -> ApiFuture<'a, Result<StoreOutcome, ActionError>> {
        Box::pin(self.outcome(Op::Kick {
            room: key.to_owned(),
            users: users.to_vec(),
        }))
    }

    fn ban<'a>(
        &'a self,
        ban_key: Key,
        key: &'a str,
        user: &'a str,
        reason: Option<String>,
        expires_at: Option<u64>,
    ) -> ApiFuture<'a, Result<(Ban, StoreOutcome), ActionError>> {
        Box::pin(async move {
            let (result, at) = self
                .act_marked(Op::Ban {
                    key: ban_key,
                    room: key.to_owned(),
                    user: user.to_owned(),
                    reason,
                    expires_at,
                })
                .await?;
            let ban: Ban = record(result.record.as_ref(), "Ban")?;
            self.adopt(at, Typed::Ban(ban.clone()));
            Ok((ban, outcome_of(&result)?))
        })
    }

    fn unban<'a>(
        &'a self,
        key: &'a str,
    ) -> ApiFuture<'a, Result<Option<(Ban, StoreOutcome)>, ActionError>> {
        Box::pin(async move {
            let result = self
                .act(Op::Unban {
                    ban: key.to_owned(),
                })
                .await?;
            if result.record.is_none() {
                return Ok(None);
            }
            let ban: Ban = record(result.record.as_ref(), "Ban")?;
            Ok(Some((ban, outcome_of(&result)?)))
        })
    }

    fn send_message<'a>(
        &'a self,
        key: Key,
        room: &'a str,
        text: &'a str,
        files: &'a [StoreFile],
        options: &'a SendOptions,
    ) -> ApiFuture<'a, Result<Message, ActionError>> {
        Box::pin(self.send(key, room, text, files, options))
    }

    fn send_with<'a>(
        &'a self,
        key: Key,
        room: &'a str,
        text: &'a str,
        files: &'a [StoreFile],
        expiry: StoreExpiry,
    ) -> ApiFuture<'a, Result<Message, ActionError>> {
        Box::pin(async move {
            let mut options = SendOptions::new();
            options.expiry = expiry;
            self.send(key, room, text, files, &options).await
        })
    }

    fn send_call<'a>(
        &'a self,
        _key: Key,
        _room: &'a str,
        _text: &'a str,
        _call: &'a Call,
        _expiry: StoreExpiry,
    ) -> ApiFuture<'a, Result<Message, ActionError>> {
        Box::pin(std::future::ready(Err(RemoteError::NotOverTheSocket(
            NO_CALL_REQUEST,
        )
        .into())))
    }

    fn retract<'a>(
        &'a self,
        key: &'a str,
    ) -> ApiFuture<'a, Result<(Message, StoreOutcome), ActionError>> {
        Box::pin(self.message_and_outcome(Op::Retract {
            message: key.to_owned(),
        }))
    }

    fn react<'a>(
        &'a self,
        key: Key,
        message: &'a str,
        version: Option<&'a mimid_agent_store::convert::MessageRef>,
        reaction: &'a str,
    ) -> ApiFuture<'a, Result<(Message, StoreOutcome), ActionError>> {
        Box::pin(self.message_and_outcome(Op::React {
            key,
            message: message.to_owned(),
            version: version.map(|v| v.to_vec()),
            reaction: reaction.to_owned(),
        }))
    }

    fn unreact<'a>(
        &'a self,
        message: &'a str,
        reaction: &'a str,
    ) -> ApiFuture<'a, Result<(Message, StoreOutcome), ActionError>> {
        Box::pin(self.message_and_outcome(Op::Unreact {
            message: message.to_owned(),
            reaction: reaction.to_owned(),
        }))
    }

    fn report<'a>(
        &'a self,
        keys: &'a [Key],
        reason: AbuseType,
        note: &'a str,
    ) -> ApiFuture<'a, Result<Reported, ActionError>> {
        Box::pin(async move {
            let result = self
                .act(Op::Report {
                    messages: keys.to_vec(),
                    reason: reason.0,
                    note: note.to_owned(),
                })
                .await?;
            let value = result
                .value
                .map(Payload::into_value)
                .ok_or_else(|| bad("Report's answer carries no value"))?;
            let member = |name: &str| match &value {
                Value::Map(entries) => entries.iter().find_map(|(k, v)| match (k, v) {
                    (Value::Text(k), Value::Text(v)) if k == name => Some(v.clone()),
                    _ => None,
                }),
                _ => None,
            };
            let room = member("room").ok_or_else(|| bad("Report's value has no room"))?;
            // The agent's names for mimid-agent-core's ReportOutcome
            // (decision mimid-1wgh.276); the status of a refusal is not
            // carried.
            let outcome = match member("outcome").as_deref() {
                Some("accepted") => ReportOutcome::Accepted,
                Some("notAllowed") => ReportOutcome::NotAllowed,
                Some("unverifiedMessage") => ReportOutcome::UnverifiedMessage,
                Some("refused") => ReportOutcome::Refused { status: None },
                _ => return Err(bad("Report's value has no known outcome").into()),
            };
            Ok(Reported::new(room, outcome))
        })
    }

    fn ping(&self) -> ApiFuture<'_, ()> {
        Box::pin(async move {
            // Down, the answer is at once (D7): a front end's keepalive
            // must not drop its users for the agent's absence.
            if let Err(error) = self.request(mimid_frontend::Op::Ping).await {
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "Ping not answered by the agent"
                );
            }
        })
    }

    fn blob_put<'a>(
        &'a self,
        content: &'a [u8],
    ) -> ApiFuture<'a, Result<BlobInfo, BlobAccessError>> {
        Box::pin(async move {
            let mut chunks = content.chunks(BLOB_CHUNK_LEN).peekable();
            let mut upload = None;
            loop {
                let data = chunks.next().unwrap_or_default();
                let last = chunks.peek().is_none();
                // A first chunk that leaves the upload open declares the
                // whole size, so the agent can bound how long it may sit
                // idle (bead mimid-hehk.288).
                let size = (upload.is_none() && !last)
                    .then(|| u64::try_from(content.len()).unwrap_or(u64::MAX));
                let payload = self
                    .request(Op::BlobPut {
                        upload,
                        size,
                        data: data.to_vec(),
                        last,
                    })
                    .await?;
                if last {
                    let info = blob_info(result::<WireBlobInfo>(payload, "BlobPut")?)?;
                    let sha256: [u8; 32] = Sha256::digest(content).into();
                    if info.sha256 != sha256 || info.size != content.len() as u64 {
                        return Err(bad("the agent kept other content than was sent").into());
                    }
                    return Ok(info);
                }
                upload = Some(result::<BlobUpload>(payload, "BlobPut")?.upload);
            }
        })
    }

    fn blob_get<'a>(
        &'a self,
        id: &'a str,
    ) -> ApiFuture<'a, Result<Option<Vec<u8>>, BlobAccessError>> {
        Box::pin(async move {
            let mut content = Vec::new();
            loop {
                let Some(chunk) = self.blob_chunk(id, content.len() as u64).await? else {
                    return Ok(None);
                };
                if chunk.data.is_empty() && (content.len() as u64) < chunk.size {
                    return Err(bad("an empty chunk before the blob's end").into());
                }
                content.extend_from_slice(&chunk.data);
                if content.len() as u64 >= chunk.size {
                    break;
                }
            }
            let sha256: [u8; 32] = Sha256::digest(&content).into();
            if BlobId::of_digest(&sha256).as_str() != id {
                return Err(bad("the content the agent gave is not the blob's").into());
            }
            Ok(Some(content))
        })
    }

    fn blob_info<'a>(
        &'a self,
        id: &'a str,
    ) -> ApiFuture<'a, Result<Option<BlobInfo>, BlobAccessError>> {
        Box::pin(async move {
            match self
                .request(Op::BlobInfo {
                    blob_id: id.to_owned(),
                })
                .await
            {
                Ok(payload) => {
                    let info = blob_info(result::<WireBlobInfo>(payload, "BlobInfo")?)?;
                    if info.id.as_str() != id {
                        return Err(bad("the agent answered for another blob").into());
                    }
                    Ok(Some(info))
                }
                Err(RemoteError::Refused { code, .. }) if code == "notFound" => Ok(None),
                Err(error) => Err(error.into()),
            }
        })
    }
}

impl Authenticator for Client {
    fn check_plain<'a>(
        &'a self,
        presented: &'a [u8],
        username: Option<&'a [u8]>,
    ) -> ApiFuture<'a, Option<Login>> {
        Box::pin(self.check_plain_from(presented, username, None))
    }

    fn scram_start<'a>(
        &'a self,
        client_first: &'a [u8],
    ) -> ApiFuture<'a, Result<ScramExchange, ScramError>> {
        Box::pin(self.scram_start_from(client_first, None))
    }

    fn scram_finish<'a>(
        &'a self,
        exchange: &'a ScramExchange,
        client_final: &'a [u8],
    ) -> ApiFuture<'a, Result<(Login, String), ScramError>> {
        Box::pin(async move {
            let Some(started) = exchange.state::<RemoteScram>().copied() else {
                return Err(ScramError::Malformed);
            };
            let Some(link) = self.shared.link() else {
                return Err(ScramError::Unavailable);
            };
            if link.generation != started.generation {
                // The agent held it on a connection that has ended.
                return Err(ScramError::Unavailable);
            }
            let payload = link
                .request(Op::ScramFinish {
                    session: started.session,
                    client_final: Secret::new(client_final.to_vec()),
                })
                .await
                .map_err(|e| scram_error(&e))?;
            let done: ScramFinal =
                result(payload, "ScramFinish").map_err(|_| ScramError::Unavailable)?;
            let server_final =
                String::from_utf8(done.server_final).map_err(|_| ScramError::Unavailable)?;
            Ok((
                Login::from_agent(CredentialId(done.credential.id), done.credential.name),
                server_final,
            ))
        })
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.shared.credential_changes.subscribe()
    }

    fn is_active(&self, id: CredentialId) -> bool {
        !lock(&self.shared.revoked).contains(&id.0)
    }

    fn note_used(&self, id: CredentialId, by: &str) {
        // The agent notes the use when it checks the credential (decision
        // mimid-1wgh.274), with the front end and instance it knows.
        let _ = (id, by);
    }

    fn first_use(&self, id: CredentialId) -> bool {
        // Since this client was made: the front end's own run, not the
        // agent's, which logs its own line for the login.
        lock(&self.shared.used_this_run).insert(id.0)
    }

    fn limiter(&self) -> &Arc<Limiter> {
        &self.shared.limiter
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An older agent's answer with no outcome means `accepted` for the
    /// actions that gained one in version 3; a version 3 answer without
    /// it is malformed (decision mimid-1wgh.369).
    #[test]
    fn a_missing_outcome_is_accepted_only_from_before_version_3() {
        let missing = ActionResult::default();
        assert_eq!(
            outcome_of_or_accepted(2, &missing).unwrap(),
            StoreOutcome::Accepted
        );
        assert!(outcome_of_or_accepted(3, &missing).is_err());
    }

    /// The client maps a consent-request outcome, one or a batch, back
    /// to the Store's outcome (decision mimid-1wgh.369).
    #[test]
    fn consent_request_outcomes_map_back_to_the_store() {
        let one = ActionResult {
            outcome: Some(Outcome::ConsentRequested),
            value: Some(
                Payload::new(
                    ConsentRequest {
                        user: "mimi://a/u/b".to_owned(),
                        room: "mimi://a/r/one".to_owned(),
                        already_pending: false,
                    }
                    .to_value(),
                )
                .unwrap(),
            ),
            ..ActionResult::default()
        };
        assert_eq!(
            outcome_of(&one).unwrap(),
            StoreOutcome::ConsentRequested {
                user: "mimi://a/u/b".to_owned(),
                room: "mimi://a/r/one".to_owned(),
                already_pending: false,
            }
        );

        let two = ConsentRequest {
            user: "mimi://a/u/c".to_owned(),
            room: "mimi://a/r/two".to_owned(),
            already_pending: true,
        };
        let batch = ActionResult {
            outcome: Some(Outcome::ConsentRequested),
            value: Some(
                Payload::new(Value::Map(vec![(
                    Value::Text("pendingConsents".to_owned()),
                    Value::Array(vec![
                        ConsentRequest {
                            user: "mimi://a/u/b".to_owned(),
                            room: "mimi://a/r/one".to_owned(),
                            already_pending: false,
                        }
                        .to_value(),
                        two.to_value(),
                    ]),
                )]))
                .unwrap(),
            ),
            ..ActionResult::default()
        };
        let StoreOutcome::ConsentRequestedBatch { pending } = outcome_of(&batch).unwrap() else {
            panic!("not a batch");
        };
        assert_eq!(pending.len(), 2);
        assert_eq!(
            pending[1],
            PendingConsent::new(two.user, two.room, two.already_pending)
        );
    }
}
