//! [`AgentError`], the one error type of the public API.

use std::error::Error as StdError;
use std::path::PathBuf;

/// A boxed error source.
pub type Source = Box<dyn StdError + Send + Sync + 'static>;

/// Why an [`crate::Agent`] operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AgentError {
    /// This room's media secret for the epoch it is in was already
    /// exported and is no longer held: mls-extensions-11 §4.4's exporter
    /// gives it once, and the agent keeps it only in memory, so a
    /// restart inside an epoch loses it for good. A new epoch gives a
    /// new secret, which is what [`crate::Agent::rekey`] is for
    /// (bead mimid-1wgh.129).
    ///
    /// It is its own variant and not an [`AgentError::Mls`] because it
    /// is the one export failure a caller can do something about.
    #[error("the media secret for this epoch was already exported and is no longer held")]
    SecretConsumed {
        /// The room.
        room: String,
        /// The epoch whose secret is gone.
        epoch: u64,
    },
    /// The server refused a request with an `Error` (decision
    /// mimid-1wgh.79): its code, named as the draft-atwood-jmap-chat-mimi-00
    /// method error or SetError it was defined as.
    #[error("{method}: {kind}{}", if .description.is_empty() { String::new() } else { format!(": {}", .description) })]
    Method {
        /// The operation, by the name of the draft method it was.
        method: String,
        /// The `Error`'s code.
        kind: String,
        /// The `Error`'s `detail`, or empty.
        description: String,
        /// The `Error`'s `retryAfter`, in seconds: how long the server
        /// asks the client to wait before it calls again.
        retry_after: Option<u64>,
    },
    /// The live stream to the server failed: it could not be opened, or
    /// it closed, or a request timed out (docs/design/binary-live-stream.md).
    #[error("{what}: the live stream failed: {detail}")]
    Stream {
        /// The request.
        what: String,
        /// What went wrong.
        detail: String,
    },
    /// The provider does not serve the live stream: the WebSocket upgrade
    /// at `<server_url>/mimid/live` was answered `404`, as a server that
    /// is not mimid, or a mimid server from before the stream was its
    /// only protocol, answers it. Connecting again does not help.
    #[error("the provider at {url} does not serve the live stream")]
    StreamOff {
        /// The stream's URL.
        url: String,
    },
    /// The provider's account belongs to another user than the one
    /// configured: its hello (`userUri` of `ProviderHello`) names
    /// `provider`, so the token is another user's (docs/design/purple-mimi.md §7.2).
    #[error("the token is {provider}'s, not {configured}'s")]
    WrongUser {
        /// The configured user URI.
        configured: String,
        /// The user URI the provider named.
        provider: String,
    },
    /// The provider could not be reached at start (`cause`), and the agent
    /// cannot open from a saved hello (`reason`): a first start has none,
    /// and one of another server URL, user, live stream version or format
    /// is not used (bead mimid-7n7n.18; module `hello`). Starting again
    /// once the provider can be reached does.
    #[error("{cause}; the agent cannot start without its provider: {reason}")]
    CannotStartOffline {
        /// Why the provider could not be reached.
        cause: Box<AgentError>,
        /// Why the saved hello is not used.
        reason: String,
    },
    /// The agent opened from its saved hello with its provider out of
    /// reach, has not reached it since, and `what` needs it: a Commit, a
    /// proposal or a join built on a group state that may be behind its
    /// hub, or a request the provider must answer first (bead
    /// mimid-7n7n.18; [`crate::Agent::provider_reached`]). Nothing was
    /// done. A message is not refused this way: it is queued
    /// ([`AgentError::Queued`]).
    #[error(
        "{what} needs the provider, which has not been reached since the agent started \
         without it"
    )]
    NotReached {
        /// What was asked for.
        what: String,
    },
    /// The provider's hello lists the credential types it accepts in a
    /// KeyPackage (`credentialTypes` of `ProviderHello`), and this
    /// identity's is not one of them, so the agent publishes no
    /// KeyPackage: the provider would refuse it
    /// (docs/design/binary-live-stream.md §4.2, §9.1; bead
    /// mimid-1wgh.177.1.6). Trying again does not help; another
    /// identity, or a provider that accepts this type, does.
    #[error(
        "the provider does not accept credential type {credential_type:#06x} in a KeyPackage; \
         it accepts {}",
        list_credential_types(.accepted)
    )]
    CredentialTypeNotAccepted {
        /// This identity's credential type (RFC 9420 §17.5).
        credential_type: u16,
        /// The types the provider listed.
        accepted: Vec<u16>,
    },
    /// Another process, or another agent in this one, holds the state
    /// directory's lock (`<state_dir>/lock`; [`crate::StateLock`]).
    #[error("{}: the state directory is in use by another agent", .path.display())]
    Locked {
        /// The lock file.
        path: PathBuf,
    },
    /// The server's answer is not what the stream's specification says
    /// it is.
    #[error("{what}: the server's answer is malformed: {detail}")]
    Malformed {
        /// The request.
        what: String,
        /// What is wrong.
        detail: String,
    },
    /// The room's hub refused an update or a message.
    #[error("{what} was refused: {reason}")]
    Refused {
        /// The operation.
        what: String,
        /// The response code and description.
        reason: String,
    },
    /// A message was encrypted and kept in the outbox, but the provider
    /// could not be asked to send it, or its answer was lost (`cause`):
    /// whether the hub has it is not known. This is not a refusal. The
    /// next [`crate::Agent::receive`] sends the same bytes again, and the
    /// message then arrives as [`crate::Event::Sent`] under `message_id`,
    /// or, if the hub refuses it then, as [`crate::Event::Unsent`]
    /// (module `outbox`; bead mimid-7n7n.19).
    #[error("{cause}; the message is queued and is sent when the provider can be reached")]
    Queued {
        /// The message's MIMI message ID (mimi-content-10 §3.3).
        message_id: mimi_content::MessageId,
        /// Why it could not be sent now.
        cause: Box<AgentError>,
    },
    /// A Commit or proposals of this device (a membership or role
    /// change, a subject change, a leave) were made and kept in the
    /// outbox, but the provider could not be asked to send them, or its
    /// answer was lost (`cause`): whether the hub has them is not known.
    /// This is not a refusal. The group keeps the pending Commit or the
    /// proposals, and the next [`crate::Agent::receive`] sends the same
    /// bytes again; the change then arrives as it does for a Commit an
    /// earlier attempt left ([`crate::Event::MembersChanged`], a room
    /// leaving), or, if the hub refuses it then, as an
    /// [`crate::Event::Problem`] (module `outbox`; bead mimid-7n7n.26).
    #[error("{what}: {cause}; it is queued and is sent when the provider can be reached")]
    UpdateQueued {
        /// The operation and its room.
        what: String,
        /// Why it could not be sent now.
        cause: Box<AgentError>,
    },
    /// The user has no usable key material for us.
    #[error("keyMaterial for {user}: {code}")]
    NoKeyMaterial {
        /// The target user.
        user: String,
        /// The `userStatus`, or why the answer had no KeyPackage.
        code: String,
    },
    /// The caller asked for something that cannot be done.
    #[error("{0}")]
    Invalid(String),
    /// No room with that URI is known to this agent, or it is not active.
    #[error("no active room {0}")]
    NoSuchRoom(String),
    /// The user's role in the room does not hold the room-policy-04
    /// capability a change needs, by the room's own `roles_list`; nothing
    /// was sent.
    #[error("the user's role in {room} does not hold {capability}")]
    NotPermitted {
        /// The room URI.
        room: String,
        /// The capability's room-policy-04 name, e.g.
        /// `canChangeRoomSubject`.
        capability: &'static str,
    },
    /// No pending invite with that number.
    #[error("no pending invite {0}")]
    NoSuchInvite(u64),
    /// A fetched attachment could not be opened.
    #[error("the attachment: {0}")]
    Asset(#[from] crate::asset::AssetError),
    /// An MLS operation failed.
    #[error("{what}")]
    Mls {
        /// The operation.
        what: String,
        /// The mimi-mls error.
        #[source]
        source: Source,
    },
    /// A message could not be encoded or decoded.
    #[error("{what}")]
    Encoding {
        /// What was being encoded or decoded.
        what: String,
        /// The codec's error.
        #[source]
        source: Source,
    },
    /// The agent's database failed.
    #[error("{}: {what}", .path.display())]
    Database {
        /// The database file.
        path: PathBuf,
        /// What was being done.
        what: String,
        /// SQLite's error.
        #[source]
        source: Source,
    },
    /// The state directory cannot be used.
    #[error("{}: {detail}", .path.display())]
    State {
        /// The file or directory.
        path: PathBuf,
        /// What is wrong.
        detail: String,
        /// The I/O error, if any.
        #[source]
        source: Option<std::io::Error>,
    },
}

impl AgentError {
    pub(crate) fn mls(what: impl Into<String>, source: impl Into<Source>) -> Self {
        Self::Mls {
            what: what.into(),
            source: source.into(),
        }
    }

    pub(crate) fn encoding(what: impl Into<String>, source: impl Into<Source>) -> Self {
        Self::Encoding {
            what: what.into(),
            source: source.into(),
        }
    }

    /// A tls_codec error, which does not implement [`std::error::Error`]
    /// in every version, as an encoding error.
    pub(crate) fn tls(what: impl Into<String>, error: impl std::fmt::Debug) -> Self {
        Self::Encoding {
            what: what.into(),
            source: format!("{error:?}").into(),
        }
    }

    pub(crate) fn malformed(what: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::Malformed {
            what: what.into(),
            detail: detail.into(),
        }
    }
}

/// `types` for a message: each as `0x` and four hex digits, or "none".
fn list_credential_types(types: &[u16]) -> String {
    if types.is_empty() {
        return "none".to_owned();
    }
    types
        .iter()
        .map(|t| format!("{t:#06x}"))
        .collect::<Vec<_>>()
        .join(", ")
}
