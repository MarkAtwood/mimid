//! [`AgentError`], the one error type of the public API.

use std::error::Error as StdError;
use std::path::PathBuf;

/// A boxed error source.
pub type Source = Box<dyn StdError + Send + Sync + 'static>;

/// `error` followed by each of its sources, joined with `: `, so a
/// reporting boundary does not lose the reason behind an outer error.
///
/// This is for the agent's own logs and the text it shows its user or
/// operator. Text sent to a peer or hub must not use it: an error's
/// sources can name local paths and other details that are not theirs.
#[must_use]
pub fn with_causes(error: &dyn StdError) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// Why an [`crate::Agent`] operation failed.
///
/// Not every error means that what was asked was not done:
/// [`AgentError::Queued`] and [`AgentError::UpdateQueued`] mean that the
/// message, Commit or proposals are kept in the outbox and the next
/// [`crate::Agent::receive`] sends them, so the caller must not make them
/// again. [`AgentError::NotReached`] means that nothing was done, because
/// the operation needs a provider the agent has not reached since it
/// started from its saved hello.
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
    /// directory's lock (`<state_dir>/lock`; [`crate::StateLock`]), or a
    /// user's removal holds `<state_dir>/lock.remove`
    /// ([`crate::REMOVAL_LOCK_FILE`]).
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
    ///
    /// `code` is the answer's response code and nothing else, so that
    /// code it is can be compared without parsing a sentence; any text
    /// the hub sent with it is `description` (bead mimid-hehk.187). The
    /// two used to share one field, which meant a refusal carrying a
    /// description never matched a comparison against a bare code.
    #[error("{what} was refused: {code}{}", .description.as_deref().map(|d| format!(": {d}")).unwrap_or_default())]
    Refused {
        /// The operation.
        what: String,
        /// The response code by its protocol-07 name, as
        /// [`mimi_protocol::SubmitResponseCode::name`] and its siblings
        /// write it, or a live-stream code from [`mimid_live::code`].
        code: String,
        /// What the hub said beyond the code, if anything.
        description: Option<String>,
    },
    /// A message was kept in the outbox, but the provider could not be
    /// asked to send it, its answer was lost, the provider asked for it
    /// later, or an earlier entry of its room waits
    /// ([`AgentError::HeldBehind`]) (`cause`, whose
    /// [`AgentError::request_outcome`] is not
    /// [`RequestOutcome::Refused`]): whether the hub has it is not known,
    /// or it does not yet. A message that was already sent is kept as the
    /// bytes sent; one queued behind an earlier entry is kept as
    /// plaintext and encrypted at its turn, after an accepted Commit has
    /// made the epoch it goes in (bead mimid-hehk.185). This is not a
    /// refusal. The next [`crate::Agent::receive`] sends it, and the
    /// message then arrives as [`crate::Event::Sent`] under `message_id`,
    /// or, if the hub or the provider refuses it then, as
    /// [`crate::Event::Unsent`] (module `outbox`; bead mimid-7n7n.19;
    /// decision mimid-1wgh.349).
    #[error("{cause}; the message is queued and is sent when the provider can be reached")]
    Queued {
        /// The message's MIMI message ID (mimi-content-10 §3.3).
        message_id: mimi_content::MessageId,
        /// Why it could not be sent now.
        cause: Box<AgentError>,
    },
    /// A Commit or proposals of this device (a membership or role
    /// change, a subject change, a leave) were made and kept in the
    /// outbox, but the provider could not be asked to send them, their
    /// answer was lost, the provider asked for them later, or an earlier
    /// entry of their room waits ([`AgentError::HeldBehind`]) (`cause`,
    /// whose [`AgentError::request_outcome`] is not
    /// [`RequestOutcome::Refused`]): whether the hub has them is not
    /// known, or it does not yet. This is not a refusal. The group keeps
    /// the pending Commit or the proposals, and the next
    /// [`crate::Agent::receive`] sends the same bytes again; the change
    /// then arrives as it does for a Commit an earlier attempt left
    /// ([`crate::Event::MembersChanged`], a room leaving), or, if the hub
    /// or the provider refuses it then, as an [`crate::Event::Problem`]
    /// (module `outbox`; bead mimid-7n7n.26; decision mimid-1wgh.349).
    #[error("{what}: {cause}; it is queued and is sent when the provider can be reached")]
    UpdateQueued {
        /// The operation and its room.
        what: String,
        /// Why it could not be sent now.
        cause: Box<AgentError>,
    },
    /// The `cause` of [`AgentError::Queued`] or
    /// [`AgentError::UpdateQueued`] for a send made while an earlier
    /// outbox entry of its room waits, or while the provider's
    /// `retryAfter` holds the room: it is not sent yet, but kept in the
    /// outbox behind that entry, and goes when it does (decision
    /// mimid-1wgh.349 as amended for bead mimid-hehk.314; bead
    /// mimid-hehk.185).
    #[error("an earlier message or change in {room} waits to be sent, and goes first")]
    HeldBehind {
        /// The room URI.
        room: String,
    },
    /// The user has no usable key material for us.
    #[error("keyMaterial for {user}: {code}")]
    NoKeyMaterial {
        /// The target user.
        user: String,
        /// The `userStatus`, or why the answer had no KeyPackage.
        code: String,
        /// The automatic consent request's delivery failure, when there
        /// was one (decision mimid-1wgh.369). KeyMaterial was still
        /// asked, so the invite can succeed despite it.
        request_error: Option<Box<AgentError>>,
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
    /// Pending invite `number`'s Welcome failed staging for good (it is
    /// malformed, fails verification, or is for none of this device's
    /// KeyPackages), so the invite was discarded, with an
    /// [`crate::Event::Problem`] (bead mimid-hehk.279).
    #[error("invite {number} could not be verified and was discarded")]
    InviteDiscarded {
        /// The invite's number.
        number: u64,
        /// Why staging failed.
        #[source]
        source: Source,
    },
    /// A fetched attachment could not be opened. The reason is in the
    /// message and is not a source: showing the message alone or with
    /// [`with_causes`] gives the same text, and the reason has no cause of
    /// its own (beads mimid-hehk.124, mimid-hehk.160).
    #[error("the attachment: {0}")]
    Asset(crate::asset::AssetError),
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
    /// The database is of the single-user layout, which this agent does
    /// not read or convert (docs/design/multi-user-agent.md §2; bead
    /// mimid-vc8m.3). Nothing in it was changed.
    #[error("{}", .path.display())]
    OldSchema {
        /// The database file.
        path: PathBuf,
        /// Which part is old, and its version and the one read.
        #[source]
        old: crate::OldSchema,
    },
}

impl From<crate::asset::AssetError> for AgentError {
    fn from(error: crate::asset::AssetError) -> Self {
        Self::Asset(error)
    }
}

/// What a failed request says about whether the server applied it
/// (decision mimid-1wgh.349): [`AgentError::request_outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestOutcome {
    /// No answer came (the connection was lost, the request timed out,
    /// the answer did not decode), or the provider answered `serverFail`,
    /// which says the request may have had an effect
    /// (docs/design/binary-live-stream.md §5.4): whether the server
    /// applied it is not known. The same bytes may be sent again; the
    /// provider answers a request its hub already accepted from its
    /// record (findings log F11).
    Unknown,
    /// The provider answered `serverUnavailable`, `rateLimited` or
    /// `unauthorized`: the request was not applied, and may pass if made
    /// again later. `unauthorized` is the token not (or no longer)
    /// authenticating the account (docs/design/binary-live-stream.md
    /// §4.4), which a new token mends; the request itself was not judged,
    /// so it is held until a sync gets through with a working credential
    /// (Mark 2026-12-06 on bead mimid-xqh1). A `rateLimited` with a
    /// `retryAfter` the stream did not wait out itself is not sent again
    /// before then (§5.6; `retry_after` of [`AgentError::Method`]).
    RetryLater,
    /// The provider or the hub answered with any other error: the request
    /// was not applied (RFC 8620 §3.6.2: a method-level error leaves the
    /// server's state unchanged), and making it again does not help.
    Refused,
}

impl AgentError {
    /// What this error, as the result of a request to the provider, says
    /// about whether the server applied it (decision mimid-1wgh.349).
    /// Only the server's answers are definite: an [`AgentError::Method`]
    /// other than `serverFail`, `serverUnavailable`, `rateLimited` and
    /// `unauthorized`, and an [`AgentError::Refused`], are
    /// [`RequestOutcome::Refused`]; `serverUnavailable`, `rateLimited`
    /// and `unauthorized` are [`RequestOutcome::RetryLater`] (bead
    /// mimid-xqh1). Every other error, including one this agent made
    /// itself, is [`RequestOutcome::Unknown`].
    #[must_use]
    pub fn request_outcome(&self) -> RequestOutcome {
        use mimid_live::code;
        match self {
            Self::Method { kind, .. } => match kind.as_str() {
                // unauthorized: the credential failed, not the request;
                // a new token mends it (bead mimid-xqh1).
                code::SERVER_UNAVAILABLE | code::RATE_LIMITED | code::UNAUTHORIZED => {
                    RequestOutcome::RetryLater
                }
                // "The request may have had an effect" (§5.4), unlike
                // the RFC 8620 errors the decision's rule rests on.
                code::SERVER_FAIL => RequestOutcome::Unknown,
                _ => RequestOutcome::Refused,
            },
            Self::Refused { .. } => RequestOutcome::Refused,
            _ => RequestOutcome::Unknown,
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("saving {path}")]
    struct Save {
        path: String,
        #[source]
        source: Open,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("opening the database")]
    struct Open(#[source] std::io::Error);

    #[derive(Debug, thiserror::Error)]
    #[error(transparent)]
    struct Transparent(#[from] Save);

    /// Each reporting boundary shows the outer context and the reason
    /// beneath it, not the outer message alone (bead mimid-hehk.124).
    #[test]
    fn with_causes_renders_every_source() {
        let error = Save {
            path: "mimid.sqlite".to_owned(),
            source: Open(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                "disk is full",
            )),
        };
        assert_eq!(
            with_causes(&error),
            "saving mimid.sqlite: opening the database: disk is full"
        );
    }

    /// A transparent wrapper forwards its inner error's source, so its own
    /// message is not repeated before that source (bead mimid-hehk.124).
    #[test]
    fn with_causes_does_not_repeat_a_transparent_wrapper() {
        let error = Transparent(Save {
            path: "mimid.sqlite".to_owned(),
            source: Open(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                "disk is full",
            )),
        });
        assert_eq!(
            with_causes(&error),
            "saving mimid.sqlite: opening the database: disk is full"
        );
    }

    fn method(kind: &str) -> AgentError {
        AgentError::Method {
            method: "Room/update".to_owned(),
            kind: kind.to_owned(),
            description: String::new(),
            retry_after: None,
        }
    }

    /// Decision mimid-1wgh.349 and bead mimid-xqh1, for the codes of
    /// docs/design/binary-live-stream.md §5.4 a request can be answered
    /// with, and for a code not defined yet.
    #[test]
    fn each_answer_is_classed_as_the_decision_says() {
        use mimid_live::code;
        for kind in [
            code::SERVER_UNAVAILABLE,
            code::RATE_LIMITED,
            code::UNAUTHORIZED,
        ] {
            assert_eq!(method(kind).request_outcome(), RequestOutcome::RetryLater);
        }
        assert_eq!(
            method(code::SERVER_FAIL).request_outcome(),
            RequestOutcome::Unknown
        );
        for kind in [
            code::INVALID_ARGUMENTS,
            code::FORBIDDEN,
            code::NOT_FOUND,
            code::TOO_LARGE,
            "overQuota",
            "aCodeNotYetDefined",
        ] {
            assert_eq!(
                method(kind).request_outcome(),
                RequestOutcome::Refused,
                "{kind}"
            );
        }
        let refused = AgentError::Refused {
            what: "Room/send".to_owned(),
            code: code::EPOCH_TOO_OLD.to_owned(),
            description: None,
        };
        assert_eq!(refused.request_outcome(), RequestOutcome::Refused);
        let lost = AgentError::Stream {
            what: "Room/update".to_owned(),
            detail: "closed".to_owned(),
        };
        assert_eq!(lost.request_outcome(), RequestOutcome::Unknown);
        let malformed = AgentError::malformed("Room/update", "an Ack of another kind");
        assert_eq!(malformed.request_outcome(), RequestOutcome::Unknown);
    }

    /// The attachment's reason is in the message, which is what a user is
    /// shown, and not also a source that a chain would print again (bead
    /// mimid-hehk.160).
    #[test]
    fn an_attachment_error_says_its_reason_once() {
        let error = AgentError::from(crate::asset::AssetError::HashMismatch);
        assert_eq!(
            error.to_string(),
            "the attachment: the content does not match its contentHash"
        );
        assert!(std::error::Error::source(&error).is_none(), "{error}");
    }

    /// A refusal's `code` is the code alone, whether or not the hub
    /// sent a description, and the description still reaches the
    /// message a person reads.
    ///
    /// The two used to share one field. A caller comparing it against a
    /// bare code therefore matched only the refusals that carried no
    /// text, and the update path always carried text, so its refusals
    /// never matched (bead mimid-hehk.187).
    #[test]
    fn a_refusals_code_is_the_code_alone_and_its_description_is_shown() {
        use mimid_live::code;

        let bare = AgentError::Refused {
            what: "Room/send".to_owned(),
            code: code::EPOCH_TOO_OLD.to_owned(),
            description: None,
        };
        let described = AgentError::Refused {
            what: "Room/send".to_owned(),
            code: code::EPOCH_TOO_OLD.to_owned(),
            description: Some("the hub is at epoch 9".to_owned()),
        };

        for error in [&bare, &described] {
            let AgentError::Refused { code, .. } = error else {
                panic!("{error}");
            };
            assert_eq!(code, code::EPOCH_TOO_OLD, "the code carries no text");
        }

        assert_eq!(bare.to_string(), "Room/send was refused: epochTooOld");
        assert_eq!(
            described.to_string(),
            "Room/send was refused: epochTooOld: the hub is at epoch 9",
            "and a person still sees what the hub said"
        );
    }
}
