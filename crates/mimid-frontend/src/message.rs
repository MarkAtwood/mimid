//! The messages of versions 1, 2 and 3 (docs/design/agent-frontend-protocol.md
//! §4.3, whose CDDL each type mirrors). INVENTED, NOT FROM SPEC (decisions
//! mimid-1wgh.261 to mimid-1wgh.272, mimid-1wgh.382).

use mimid_live::cbor::{self, Value};

use crate::fields::{Extra, Fields, Writer, as_text, check_len};
use crate::frame::{self, FrameError};
use crate::payload::{Payload, RecordImage};
use crate::{
    BLOB_CHUNK_LEN, BOOT_LEN, DecodeError, MAX_CAPABILITY_LEN, MAX_FRAME_LEN, MAX_FRONT_END_LEN,
    MAX_INSTANCE_LEN, MAX_SCRAM_LEN, MAX_SECRET_LEN, MessageError, OLDEST_VERSION, VERSION,
};

/// A closed set of text values: an enum, its wire names, and a reader
/// that refuses any other name.
macro_rules! names {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $($(#[$vmeta:meta])* $variant:ident = $text:literal,)+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$vmeta])* $variant,)+
        }

        impl $name {
            /// Its name on the wire.
            #[must_use]
            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }

            /// The value `name` names, if any.
            #[must_use]
            pub fn of(name: &str) -> Option<Self> {
                match name {
                    $($text => Some(Self::$variant),)+
                    _ => None,
                }
            }

            #[allow(dead_code, reason = "not every set is read from a member")]
            pub(crate) fn read(f: &mut Fields, key: &'static str) -> Result<Self, DecodeError> {
                let t = f.text(key)?;
                Self::of(&t).ok_or(DecodeError::UnknownValue { member: key, value: t })
            }

            #[allow(dead_code, reason = "not every set is read from a member")]
            pub(crate) fn opt_read(
                f: &mut Fields,
                key: &'static str,
            ) -> Result<Option<Self>, DecodeError> {
                f.take(key)
                    .map(|v| {
                        let t = $crate::fields::as_text(key, v)?;
                        Self::of(&t).ok_or(DecodeError::UnknownValue { member: key, value: t })
                    })
                    .transpose()
            }
        }
    };
}
pub(crate) use names;

/// A presented secret: the hello's `credential` or `Login`'s `secret`.
/// Its `Debug` output is redacted (AGENTS.md "Secrets never reach logs").
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// The secret `octets`.
    #[must_use]
    pub fn new(octets: Vec<u8>) -> Self {
        Self(octets)
    }

    /// The octets, for the credential table to check.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

names! {
    /// `direction` of `History` (mimid-agent-store `history::Direction`).
    pub enum Direction {
        /// Older messages than the point.
        Before = "before",
        /// Newer messages than the point.
        After = "after",
    }
}

names! {
    /// `role` of a [`RoleChange`] (mimid-agent-store `action::Role`).
    pub enum Role {
        /// A role holding a moderation capability.
        Admin = "admin",
        /// A role that may send and holds no moderation capability.
        Member = "member",
    }
}

names! {
    /// `bodyType` of `Edit` and of a `Send` (mimid-agent-store
    /// `content::BodyType`, whose serde names these are).
    pub enum BodyType {
        /// `text/plain`.
        Plain = "text/plain",
        /// `text/markdown`.
        Markdown = "text/markdown",
    }
}

names! {
    /// `kind` of a call signal (mimid-agent-core `SignalKind`, whose
    /// tokens these are).
    pub enum SignalKind {
        /// An SDP offer.
        Offer = "offer",
        /// An SDP answer.
        Answer = "answer",
        /// One ICE candidate.
        Candidate = "candidate",
    }
}

names! {
    /// `type` of a [`Record`]: which record of the store's an image is
    /// (mimid-agent-store `record`), or `Account`, the store-wide fields
    /// that are no record (`State` less its maps of records).
    #[non_exhaustive]
    pub enum RecordType {
        /// The store-wide fields.
        Account = "Account",
        /// `record::Room`.
        Room = "Room",
        /// `record::Message`.
        Message = "Message",
        /// `record::Person`.
        Person = "Person",
        /// `record::Client`.
        Client = "Client",
        /// `record::Ban`.
        Ban = "Ban",
        /// `record::SystemChat`.
        SystemChat = "SystemChat",
        /// `record::ReadPosition`.
        ReadPosition = "ReadPosition",
        /// `record::Invite`.
        Invite = "Invite",
        /// One room of the catalogue, `catalogue::CatalogueRecord`, by
        /// its room URI (decision mimid-1wgh.345 item 2).
        Catalogue = "Catalogue",
    }
}

names! {
    /// `code` of an [`ErrorMessage`]: mimid-live's code of the same
    /// name where one fits (decision mimid-1wgh.272), and `busy`.
    #[non_exhaustive]
    pub enum ErrorCode {
        /// The frame is no message of this version, or not one this end
        /// takes now.
        BadMessage = "badMessage",
        /// The hello's `v` is not one the agent speaks.
        UnsupportedVersion = "unsupportedVersion",
        /// The hello's credential, a `Login`, or a SCRAM exchange failed.
        Unauthorized = "unauthorized",
        /// The frame, or what it asks for, is over a limit.
        TooLarge = "tooLarge",
        /// Too many requests outstanding, or failures from one source.
        RateLimited = "rateLimited",
        /// The agent failed.
        ServerFail = "serverFail",
        /// The request's members are not usable.
        InvalidArguments = "invalidArguments",
        /// What the request names does not exist.
        NotFound = "notFound",
        /// Room policy or the user's role does not allow it.
        NotAllowed = "notAllowed",
        /// Refused for another reason the agent states in `text`.
        Forbidden = "forbidden",
        /// The hub or the agent refused it.
        Refused = "refused",
        /// The provider could not be reached for something that cannot
        /// wait in the outbox.
        ServerUnavailable = "serverUnavailable",
        /// A connection with the same `instance` is open (decision
        /// mimid-1wgh.266). INVENTED, NOT FROM SPEC.
        Busy = "busy",
    }
}

/// A role change in `ChangeMembers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleChange {
    /// The user's URI.
    pub user: String,
    /// The role they get.
    pub role: Role,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

/// An attachment of `Send`, by blob (mimid-agent-store
/// `action::OutgoingFile`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingFile {
    /// The blob id in the agent's blob store.
    pub blob_id: String,
    /// Its media type.
    pub media_type: String,
    /// A suggested file name, or empty.
    pub file_name: String,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

/// `expiry` of `Send`: mimid-agent-store's `record::MessageExpiry`, whose
/// serde names these are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageExpiry {
    /// `senderExpiresAt`: when every copy is deleted, in milliseconds.
    pub sender_expires_at: Option<u64>,
    /// `burnOnRead`.
    pub burn_on_read: Option<bool>,
    /// `expiresAfterReadSeconds`, at most `u32::MAX`.
    pub expires_after_read_seconds: Option<u64>,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

/// `topic` of `Send` (mimid-agent-store `action::Topic`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Topic {
    /// Member absent: the topic of the message it replies to.
    #[default]
    OfReply,
    /// `null`: no topic, even for a reply.
    Absent,
    /// Text: this `topicId`.
    Id(String),
}

/// What a [`Request`] asks, one variant per message type. The Store
/// actions are named after the `mimid_agent_store::Store` method each
/// stands for (the plan in bead mimid-wmdj.1, step 1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Op {
    /// `Load`: every record, in [`Records`] frames, then [`Loaded`].
    Load,
    /// `Subscribe`: every change after sequence number `from`, then each
    /// as it is published, as [`Changed`] frames; [`TooOld`] if the feed
    /// no longer reaches back to `from`.
    Subscribe {
        /// The last sequence number the front end applied.
        from: u64,
    },
    /// `History`: a page of a room's messages (`Store::history`).
    History {
        /// The room's key, or the system Chat's.
        room: String,
        /// The message the page starts after or ends before.
        message: Option<String>,
        /// The hub time the page starts at, in milliseconds. With neither
        /// this nor `message` the page starts at the newest or oldest
        /// edge.
        time: Option<u64>,
        /// Which way.
        direction: Direction,
        /// The most messages wanted; the agent cuts it to the store's
        /// limit and to what fits in a frame.
        limit: u64,
    },
    /// `AttachmentLink`: a link to an attachment (`Store::attachment_link`).
    AttachmentLink {
        /// The message's key.
        message: String,
        /// The attachment's blob id.
        blob_id: String,
        /// How long the link holds, in seconds.
        lifetime: u64,
    },
    /// `BlobPut`: one chunk of a blob being put (decision mimid-1wgh.268).
    BlobPut {
        /// The upload this continues, from the answer to the chunk
        /// before; absent for the first.
        upload: Option<u64>,
        /// The total octets of the upload, on its first chunk; absent
        /// when the front end declares no size. The agent then allows
        /// for the largest blob (bead mimid-hehk.288).
        size: Option<u64>,
        /// At most [`BLOB_CHUNK_LEN`] octets.
        data: Vec<u8>,
        /// Whether this is the last chunk.
        last: bool,
    },
    /// `BlobGet`: one chunk of a blob's content.
    BlobGet {
        /// The blob id.
        blob_id: String,
        /// Where in the content the chunk starts.
        offset: u64,
    },
    /// `BlobInfo`: a blob's size and digest.
    BlobInfo {
        /// The blob id.
        blob_id: String,
    },
    /// `Service`: a `*mimid` command line, run by the agent (decision
    /// mimid-1wgh.265).
    Service {
        /// The command line.
        text: String,
    },
    /// `Login`: check a front-end user's presented secret against the
    /// credential table (`Logins::check_plain`).
    Login {
        /// The secret.
        secret: Secret,
        /// Where the front end's user connected from, for the per-source
        /// limiter.
        source: Option<String>,
    },
    /// `ScramStart`: the client-first message of a SCRAM-SHA-256 exchange
    /// (`Logins::scram_start`).
    ScramStart {
        /// The client-first message.
        client_first: Vec<u8>,
        /// As in `Login`.
        source: Option<String>,
    },
    /// `ScramFinish`: the client-final message (`Logins::scram_finish`).
    ScramFinish {
        /// The exchange, from the answer to `ScramStart`.
        session: u64,
        /// The client-final message, which carries the proof.
        client_final: Secret,
    },
    /// `Ping`: answered once the agent's lock is taken (decision
    /// mimid-1wgh.270).
    Ping,
    /// `RecordCounts`: how many of each record the agent holds.
    RecordCounts,
    /// `CreateRoom` (`Store::create_room_with`).
    CreateRoom {
        /// The new room's key.
        key: String,
        /// Its name.
        name: String,
        /// Users to invite.
        invite: Vec<String>,
        /// Whether the room is discoverable (room-policy-04 §5); absent
        /// is false (decision mimid-1wgh.345 item 6).
        discoverable: Option<bool>,
        /// Whether anyone may join it: `canOpenJoin` on role 0
        /// (room-policy-04 §8.1.1); absent is false.
        open_join: Option<bool>,
    },
    /// `OpenDirect` (`Store::open_direct`).
    OpenDirect {
        /// The key for the room if one is made.
        key: String,
        /// The other user.
        user: String,
    },
    /// `ChangeMembers` (`Store::change_members`).
    ChangeMembers {
        /// The room's key.
        room: String,
        /// Users to invite.
        invite: Option<Vec<String>>,
        /// Users to remove.
        remove: Option<Vec<String>>,
        /// Role changes.
        roles: Option<Vec<RoleChange>>,
        /// Whether the user leaves.
        leave: Option<bool>,
    },
    /// `SetSubject` (`Store::set_subject`).
    SetSubject {
        /// The room's key.
        room: String,
        /// The subject.
        subject: String,
    },
    /// `Leave` (`Store::leave`).
    Leave {
        /// The room's key.
        room: String,
    },
    /// `ForgetRoom` (`Store::forget_room`).
    ForgetRoom {
        /// The room's key.
        room: String,
    },
    /// `HideRoom` (`Store::hide_room`).
    HideRoom {
        /// The room's key.
        room: String,
    },
    /// `Send` (`Store::send_message`).
    Send {
        /// The new message's key.
        key: String,
        /// The room's key.
        room: String,
        /// The text.
        text: String,
        /// Its body type, absent for the plain text every front end
        /// sent before GFM-MIMI mentions; `text/markdown` for a body of
        /// mention links (mimi-content-10 §5.4).
        body_type: Option<BodyType>,
        /// Attachments.
        files: Option<Vec<OutgoingFile>>,
        /// How it disappears.
        expiry: Option<MessageExpiry>,
        /// The key of the message it replies to.
        in_reply_to: Option<String>,
        /// The reference octets of the version replied to.
        in_reply_to_version: Option<Vec<u8>>,
        /// Its topic.
        topic: Topic,
    },
    /// `Edit` (`Store::edit`).
    Edit {
        /// The message's key.
        message: String,
        /// The new text.
        text: String,
        /// Its body type.
        body_type: BodyType,
    },
    /// `Retract` (`Store::retract`).
    Retract {
        /// The message's key.
        message: String,
    },
    /// `React` (`Store::react`).
    React {
        /// The reaction message's key.
        key: String,
        /// The key of the message reacted to.
        message: String,
        /// The reference octets of the version reacted to.
        version: Option<Vec<u8>>,
        /// The reaction.
        reaction: String,
    },
    /// `Unreact` (`Store::unreact`).
    Unreact {
        /// The key of the message reacted to.
        message: String,
        /// The reaction taken back.
        reaction: String,
    },
    /// `DeleteMessage` (`Store::delete_message`).
    DeleteMessage {
        /// The message's key.
        message: String,
    },
    /// `Ban` (`Store::ban`).
    Ban {
        /// The new ban's key.
        key: String,
        /// The room's key.
        room: String,
        /// The user banned.
        user: String,
        /// A local reason.
        reason: Option<String>,
        /// When it ends, in milliseconds.
        expires_at: Option<u64>,
    },
    /// `SetBanTerms` (`Store::set_ban_terms`).
    SetBanTerms {
        /// The ban's key.
        ban: String,
        /// A local reason.
        reason: Option<String>,
        /// When it ends, in milliseconds.
        expires_at: Option<u64>,
    },
    /// `Unban` (`Store::unban`).
    Unban {
        /// The ban's key.
        ban: String,
    },
    /// `Kick` (`Store::kick`).
    Kick {
        /// The room's key.
        room: String,
        /// The users removed, at least one.
        users: Vec<String>,
    },
    /// `Report` (`Store::report`).
    Report {
        /// The messages' keys, at least one.
        messages: Vec<String>,
        /// The protocol-07 §5.9 `AbuseType`.
        reason: u8,
        /// The user's note.
        note: String,
    },
    /// `AddPerson` (`Store::add_person`).
    AddPerson {
        /// The new person's key.
        key: String,
        /// Their user URI.
        user: String,
        /// A local display name.
        display_name: Option<String>,
    },
    /// `RenamePerson` (`Store::rename_person`).
    RenamePerson {
        /// The person's key.
        person: String,
        /// The local display name; absent removes it.
        display_name: Option<String>,
    },
    /// `BlockPerson` (`Store::block_person`).
    BlockPerson {
        /// The person's key.
        person: String,
        /// Blocked or not.
        blocked: bool,
    },
    /// `ForgetPerson` (`Store::forget_person`).
    ForgetPerson {
        /// The person's key.
        person: String,
    },
    /// `SetReadPosition` (`Store::set_read_position`).
    SetReadPosition {
        /// The read position's key.
        key: String,
        /// The room's key.
        room: String,
        /// The last message read.
        message: Option<String>,
        /// When, in milliseconds.
        at: Option<u64>,
    },
    /// `ForgetReadPosition` (`Store::forget_read_position`).
    ForgetReadPosition {
        /// The read position's key.
        key: String,
    },
    /// `SetMessageExpiry` (`Store::set_message_expiry`).
    SetMessageExpiry {
        /// The room's key.
        room: String,
        /// Seconds after reading; absent turns it off.
        seconds: Option<u64>,
    },
    /// `MarkRead` (`Store::mark_read`).
    MarkRead {
        /// The message's key.
        message: String,
        /// When, in milliseconds.
        at: u64,
    },
    /// `Allow` (`Store::allow`).
    Allow {
        /// The user's URI.
        user: String,
    },
    /// `Deny` (`Store::deny`).
    Deny {
        /// The user's URI.
        user: String,
    },
    /// `Consents` (`Store::consents`).
    Consents,
    /// `Devices` (`Store::devices`).
    Devices,
    /// `ForgetDevice` (`Store::forget_device`).
    ForgetDevice {
        /// The device's id.
        device: String,
    },
    /// `AcceptInvite` (`Store::accept_invite`).
    AcceptInvite {
        /// The invite's number.
        number: u64,
    },
    /// `DeclineInvite` (`Store::decline_invite`).
    DeclineInvite {
        /// The invite's number.
        number: u64,
    },
    /// `StartCall` (`Store::start_call`).
    StartCall {
        /// The call room's key.
        key: String,
        /// The key of the room the call belongs to.
        parent: String,
        /// Who to invite; everyone in the parent when absent.
        among: Option<Vec<String>>,
    },
    /// `SendCallSignal` (`Store::send_call_signal`).
    SendCallSignal {
        /// The call room's key.
        room: String,
        /// Which signal.
        kind: SignalKind,
        /// The session description or candidate.
        sdp: String,
    },
    /// `LookupRoom` (`Store::lookup_room`; docs/design/room-catalogue.md
    /// §5.1).
    LookupRoom {
        /// The room URI, in any spelling.
        uri: String,
        /// Whether to ask about a room whose last look-up was refused;
        /// absent is false.
        again: Option<bool>,
    },
    /// `JoinCatalogueRoom` (`Store::join_catalogue_room`; §5.3).
    JoinCatalogueRoom {
        /// The room URI, in any spelling.
        uri: String,
    },
    /// `ForgetCatalogueRoom` (`Store::forget_catalogue_room`; §4.4).
    ForgetCatalogueRoom {
        /// The room URI, in any spelling.
        uri: String,
    },
    /// `SetRoomAccess` (`Store::set_room_access`; §7.2).
    SetRoomAccess {
        /// The room's key.
        room: String,
        /// Whether it is discoverable, if that changes.
        discoverable: Option<bool>,
        /// Whether anyone may join it, if that changes.
        open_join: Option<bool>,
    },
    /// `CredentialActive`: whether a credential of the user's is still
    /// active (`Credentials::is_active`), answered `true` or `false`.
    /// Version 2 only: on a connection whose hello said version 1 it is
    /// no message of that version (decision mimid-1wgh.382).
    CredentialActive {
        /// The credential's id, as `Login`'s answer gave it.
        credential: i64,
    },
}

/// Every `Op` message type, in the order of [`Op`].
pub(crate) const OP_NAMES: &[&str] = &[
    "Load",
    "Subscribe",
    "History",
    "AttachmentLink",
    "BlobPut",
    "BlobGet",
    "BlobInfo",
    "Service",
    "Login",
    "ScramStart",
    "ScramFinish",
    "Ping",
    "RecordCounts",
    "CreateRoom",
    "OpenDirect",
    "ChangeMembers",
    "SetSubject",
    "Leave",
    "ForgetRoom",
    "HideRoom",
    "Send",
    "Edit",
    "Retract",
    "React",
    "Unreact",
    "DeleteMessage",
    "Ban",
    "SetBanTerms",
    "Unban",
    "Kick",
    "Report",
    "AddPerson",
    "RenamePerson",
    "BlockPerson",
    "ForgetPerson",
    "SetReadPosition",
    "ForgetReadPosition",
    "SetMessageExpiry",
    "MarkRead",
    "Allow",
    "Deny",
    "Consents",
    "Devices",
    "ForgetDevice",
    "AcceptInvite",
    "DeclineInvite",
    "StartCall",
    "SendCallSignal",
    "LookupRoom",
    "JoinCatalogueRoom",
    "ForgetCatalogueRoom",
    "SetRoomAccess",
    "CredentialActive",
];

fn non_empty<T>(key: &'static str, items: Vec<T>) -> Result<Vec<T>, DecodeError> {
    if items.is_empty() {
        return Err(DecodeError::Invalid(key));
    }
    Ok(items)
}

impl Op {
    /// Its message type, `t`.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Load => "Load",
            Self::Subscribe { .. } => "Subscribe",
            Self::History { .. } => "History",
            Self::AttachmentLink { .. } => "AttachmentLink",
            Self::BlobPut { .. } => "BlobPut",
            Self::BlobGet { .. } => "BlobGet",
            Self::BlobInfo { .. } => "BlobInfo",
            Self::Service { .. } => "Service",
            Self::Login { .. } => "Login",
            Self::ScramStart { .. } => "ScramStart",
            Self::ScramFinish { .. } => "ScramFinish",
            Self::Ping => "Ping",
            Self::RecordCounts => "RecordCounts",
            Self::CreateRoom { .. } => "CreateRoom",
            Self::OpenDirect { .. } => "OpenDirect",
            Self::ChangeMembers { .. } => "ChangeMembers",
            Self::SetSubject { .. } => "SetSubject",
            Self::Leave { .. } => "Leave",
            Self::ForgetRoom { .. } => "ForgetRoom",
            Self::HideRoom { .. } => "HideRoom",
            Self::Send { .. } => "Send",
            Self::Edit { .. } => "Edit",
            Self::Retract { .. } => "Retract",
            Self::React { .. } => "React",
            Self::Unreact { .. } => "Unreact",
            Self::DeleteMessage { .. } => "DeleteMessage",
            Self::Ban { .. } => "Ban",
            Self::SetBanTerms { .. } => "SetBanTerms",
            Self::Unban { .. } => "Unban",
            Self::Kick { .. } => "Kick",
            Self::Report { .. } => "Report",
            Self::AddPerson { .. } => "AddPerson",
            Self::RenamePerson { .. } => "RenamePerson",
            Self::BlockPerson { .. } => "BlockPerson",
            Self::ForgetPerson { .. } => "ForgetPerson",
            Self::SetReadPosition { .. } => "SetReadPosition",
            Self::ForgetReadPosition { .. } => "ForgetReadPosition",
            Self::SetMessageExpiry { .. } => "SetMessageExpiry",
            Self::MarkRead { .. } => "MarkRead",
            Self::Allow { .. } => "Allow",
            Self::Deny { .. } => "Deny",
            Self::Consents => "Consents",
            Self::Devices => "Devices",
            Self::ForgetDevice { .. } => "ForgetDevice",
            Self::AcceptInvite { .. } => "AcceptInvite",
            Self::DeclineInvite { .. } => "DeclineInvite",
            Self::StartCall { .. } => "StartCall",
            Self::SendCallSignal { .. } => "SendCallSignal",
            Self::LookupRoom { .. } => "LookupRoom",
            Self::JoinCatalogueRoom { .. } => "JoinCatalogueRoom",
            Self::ForgetCatalogueRoom { .. } => "ForgetCatalogueRoom",
            Self::SetRoomAccess { .. } => "SetRoomAccess",
            Self::CredentialActive { .. } => "CredentialActive",
        }
    }

    /// Every message type a request may have.
    #[must_use]
    pub fn names() -> &'static [&'static str] {
        OP_NAMES
    }

    /// The op of type `t`, or `None` if no request has that type.
    #[allow(clippy::too_many_lines, reason = "one arm per message type")]
    fn read(t: &str, f: &mut Fields) -> Result<Option<Self>, DecodeError> {
        Ok(Some(match t {
            "Load" => Self::Load,
            "Subscribe" => Self::Subscribe {
                from: f.uint("from")?,
            },
            "History" => {
                let op = Self::History {
                    room: f.key("room")?,
                    message: f.opt_key("message")?,
                    time: f.opt_uint("time")?,
                    direction: Direction::read(f, "direction")?,
                    limit: f.uint("limit")?,
                };
                if let Self::History {
                    message: Some(_),
                    time: Some(_),
                    ..
                } = op
                {
                    return Err(DecodeError::Invalid("History names a message and a time"));
                }
                op
            }
            "AttachmentLink" => Self::AttachmentLink {
                message: f.key("message")?,
                blob_id: f.key("blobId")?,
                lifetime: f.uint("lifetime")?,
            },
            "BlobPut" => {
                let upload = f.opt_uint("upload")?;
                let size = f.opt_uint("size")?;
                let data = f.bytes("data")?;
                if data.len() > BLOB_CHUNK_LEN {
                    return Err(DecodeError::BadLength {
                        member: "data",
                        max: BLOB_CHUNK_LEN,
                    });
                }
                Self::BlobPut {
                    upload,
                    size,
                    data,
                    last: f.bool("last")?,
                }
            }
            "BlobGet" => Self::BlobGet {
                blob_id: f.key("blobId")?,
                offset: f.uint("offset")?,
            },
            "BlobInfo" => Self::BlobInfo {
                blob_id: f.key("blobId")?,
            },
            "Service" => Self::Service {
                text: f.text("text")?,
            },
            "Login" => Self::Login {
                secret: Secret(f.bounded_bytes("secret", MAX_SECRET_LEN)?),
                source: f.opt_text("source")?,
            },
            "ScramStart" => Self::ScramStart {
                client_first: f.bounded_bytes("clientFirst", MAX_SCRAM_LEN)?,
                source: f.opt_text("source")?,
            },
            "ScramFinish" => Self::ScramFinish {
                session: f.uint("session")?,
                client_final: Secret(f.bounded_bytes("clientFinal", MAX_SCRAM_LEN)?),
            },
            "Ping" => Self::Ping,
            "RecordCounts" => Self::RecordCounts,
            "CreateRoom" => Self::CreateRoom {
                key: f.key("key")?,
                name: f.text("name")?,
                invite: f.texts("invite")?,
                discoverable: f.opt_bool("discoverable")?,
                open_join: f.opt_bool("openJoin")?,
            },
            "OpenDirect" => Self::OpenDirect {
                key: f.key("key")?,
                user: f.text("user")?,
            },
            "ChangeMembers" => Self::ChangeMembers {
                room: f.key("room")?,
                invite: f.opt_texts("invite")?,
                remove: f.opt_texts("remove")?,
                roles: f
                    .opt_list("roles")?
                    .map(|items| items.into_iter().map(RoleChange::read).collect())
                    .transpose()?,
                leave: f.opt_bool("leave")?,
            },
            "SetSubject" => Self::SetSubject {
                room: f.key("room")?,
                subject: f.text("subject")?,
            },
            "Leave" => Self::Leave {
                room: f.key("room")?,
            },
            "ForgetRoom" => Self::ForgetRoom {
                room: f.key("room")?,
            },
            "HideRoom" => Self::HideRoom {
                room: f.key("room")?,
            },
            "Send" => Self::Send {
                key: f.key("key")?,
                room: f.key("room")?,
                text: f.text("text")?,
                body_type: BodyType::opt_read(f, "bodyType")?,
                files: f
                    .opt_list("files")?
                    .map(|items| items.into_iter().map(OutgoingFile::read).collect())
                    .transpose()?,
                expiry: f.take("expiry").map(MessageExpiry::read).transpose()?,
                in_reply_to: f.opt_key("inReplyTo")?,
                in_reply_to_version: f.opt_bytes("inReplyToVersion")?,
                topic: match f.take("topic") {
                    None => Topic::OfReply,
                    Some(Value::Null) => Topic::Absent,
                    Some(v) => Topic::Id(as_text("topic", v)?),
                },
            },
            "Edit" => Self::Edit {
                message: f.key("message")?,
                text: f.text("text")?,
                body_type: BodyType::read(f, "bodyType")?,
            },
            "Retract" => Self::Retract {
                message: f.key("message")?,
            },
            "React" => Self::React {
                key: f.key("key")?,
                message: f.key("message")?,
                version: f.opt_bytes("version")?,
                reaction: f.text("reaction")?,
            },
            "Unreact" => Self::Unreact {
                message: f.key("message")?,
                reaction: f.text("reaction")?,
            },
            "DeleteMessage" => Self::DeleteMessage {
                message: f.key("message")?,
            },
            "Ban" => Self::Ban {
                key: f.key("key")?,
                room: f.key("room")?,
                user: f.text("user")?,
                reason: f.opt_text("reason")?,
                expires_at: f.opt_uint("expiresAt")?,
            },
            "SetBanTerms" => Self::SetBanTerms {
                ban: f.key("ban")?,
                reason: f.opt_text("reason")?,
                expires_at: f.opt_uint("expiresAt")?,
            },
            "Unban" => Self::Unban { ban: f.key("ban")? },
            "Kick" => Self::Kick {
                room: f.key("room")?,
                users: non_empty("users", f.texts("users")?)?,
            },
            "Report" => Self::Report {
                messages: non_empty("messages", f.keys("messages")?)?,
                reason: u8::try_from(f.uint("reason")?)
                    .map_err(|_| DecodeError::Invalid("reason"))?,
                note: f.text("note")?,
            },
            "AddPerson" => Self::AddPerson {
                key: f.key("key")?,
                user: f.text("user")?,
                display_name: f.opt_text("displayName")?,
            },
            "RenamePerson" => Self::RenamePerson {
                person: f.key("person")?,
                display_name: f.opt_text("displayName")?,
            },
            "BlockPerson" => Self::BlockPerson {
                person: f.key("person")?,
                blocked: f.bool("blocked")?,
            },
            "ForgetPerson" => Self::ForgetPerson {
                person: f.key("person")?,
            },
            "SetReadPosition" => Self::SetReadPosition {
                key: f.key("key")?,
                room: f.key("room")?,
                message: f.opt_key("message")?,
                at: f.opt_uint("at")?,
            },
            "ForgetReadPosition" => Self::ForgetReadPosition { key: f.key("key")? },
            "SetMessageExpiry" => Self::SetMessageExpiry {
                room: f.key("room")?,
                seconds: f.opt_uint("seconds")?,
            },
            "MarkRead" => Self::MarkRead {
                message: f.key("message")?,
                at: f.uint("at")?,
            },
            "Allow" => Self::Allow {
                user: f.text("user")?,
            },
            "Deny" => Self::Deny {
                user: f.text("user")?,
            },
            "Consents" => Self::Consents,
            "Devices" => Self::Devices,
            "ForgetDevice" => Self::ForgetDevice {
                device: f.text("device")?,
            },
            "AcceptInvite" => Self::AcceptInvite {
                number: f.uint("number")?,
            },
            "DeclineInvite" => Self::DeclineInvite {
                number: f.uint("number")?,
            },
            "StartCall" => Self::StartCall {
                key: f.key("key")?,
                parent: f.key("parent")?,
                among: f.opt_texts("among")?,
            },
            "SendCallSignal" => Self::SendCallSignal {
                room: f.key("room")?,
                kind: SignalKind::read(f, "kind")?,
                sdp: f.text("sdp")?,
            },
            "LookupRoom" => Self::LookupRoom {
                uri: f.text("uri")?,
                again: f.opt_bool("again")?,
            },
            "JoinCatalogueRoom" => Self::JoinCatalogueRoom {
                uri: f.text("uri")?,
            },
            "ForgetCatalogueRoom" => Self::ForgetCatalogueRoom {
                uri: f.text("uri")?,
            },
            "SetRoomAccess" => Self::SetRoomAccess {
                room: f.key("room")?,
                discoverable: f.opt_bool("discoverable")?,
                open_join: f.opt_bool("openJoin")?,
            },
            "CredentialActive" => Self::CredentialActive {
                credential: f.int("credential")?,
            },
            _ => return Ok(None),
        }))
    }

    #[allow(clippy::too_many_lines, reason = "one arm per message type")]
    fn write(&self, w: &mut Writer) {
        match self {
            Self::Load | Self::Ping | Self::RecordCounts | Self::Consents | Self::Devices => {}
            Self::Subscribe { from } => {
                w.uint("from", *from);
            }
            Self::History {
                room,
                message,
                time,
                direction,
                limit,
            } => {
                w.text("room", room)
                    .opt_text("message", message.as_deref())
                    .opt_uint("time", *time)
                    .text("direction", direction.name())
                    .uint("limit", *limit);
            }
            Self::AttachmentLink {
                message,
                blob_id,
                lifetime,
            } => {
                w.text("message", message)
                    .text("blobId", blob_id)
                    .uint("lifetime", *lifetime);
            }
            Self::BlobPut {
                upload,
                size,
                data,
                last,
            } => {
                w.opt_uint("upload", *upload)
                    .opt_uint("size", *size)
                    .bytes("data", data)
                    .bool("last", *last);
            }
            Self::BlobGet { blob_id, offset } => {
                w.text("blobId", blob_id).uint("offset", *offset);
            }
            Self::BlobInfo { blob_id } => {
                w.text("blobId", blob_id);
            }
            Self::Service { text } => {
                w.text("text", text);
            }
            Self::Login { secret, source } => {
                w.bytes("secret", &secret.0)
                    .opt_text("source", source.as_deref());
            }
            Self::ScramStart {
                client_first,
                source,
            } => {
                w.bytes("clientFirst", client_first)
                    .opt_text("source", source.as_deref());
            }
            Self::ScramFinish {
                session,
                client_final,
            } => {
                w.uint("session", *session)
                    .bytes("clientFinal", &client_final.0);
            }
            Self::CreateRoom {
                key,
                name,
                invite,
                discoverable,
                open_join,
            } => {
                w.text("key", key)
                    .text("name", name)
                    .texts("invite", invite)
                    .opt_bool("discoverable", *discoverable)
                    .opt_bool("openJoin", *open_join);
            }
            Self::OpenDirect { key, user } => {
                w.text("key", key).text("user", user);
            }
            Self::ChangeMembers {
                room,
                invite,
                remove,
                roles,
                leave,
            } => {
                w.text("room", room)
                    .opt_texts("invite", invite.as_deref())
                    .opt_texts("remove", remove.as_deref())
                    .opt_put(
                        "roles",
                        roles
                            .as_ref()
                            .map(|r| Value::Array(r.iter().map(RoleChange::value).collect())),
                    )
                    .opt_bool("leave", *leave);
            }
            Self::SetSubject { room, subject } => {
                w.text("room", room).text("subject", subject);
            }
            Self::Leave { room } | Self::ForgetRoom { room } | Self::HideRoom { room } => {
                w.text("room", room);
            }
            Self::Send {
                key,
                room,
                text,
                body_type,
                files,
                expiry,
                in_reply_to,
                in_reply_to_version,
                topic,
            } => {
                w.text("key", key)
                    .text("room", room)
                    .text("text", text)
                    .opt_text("bodyType", body_type.map(BodyType::name))
                    .opt_put(
                        "files",
                        files
                            .as_ref()
                            .map(|f| Value::Array(f.iter().map(OutgoingFile::value).collect())),
                    )
                    .opt_put("expiry", expiry.as_ref().map(MessageExpiry::value))
                    .opt_text("inReplyTo", in_reply_to.as_deref())
                    .opt_bytes("inReplyToVersion", in_reply_to_version.as_deref());
                match topic {
                    Topic::OfReply => {}
                    Topic::Absent => {
                        w.put("topic", Value::Null);
                    }
                    Topic::Id(id) => {
                        w.text("topic", id);
                    }
                }
            }
            Self::Edit {
                message,
                text,
                body_type,
            } => {
                w.text("message", message)
                    .text("text", text)
                    .text("bodyType", body_type.name());
            }
            Self::Retract { message } | Self::DeleteMessage { message } => {
                w.text("message", message);
            }
            Self::React {
                key,
                message,
                version,
                reaction,
            } => {
                w.text("key", key)
                    .text("message", message)
                    .opt_bytes("version", version.as_deref())
                    .text("reaction", reaction);
            }
            Self::Unreact { message, reaction } => {
                w.text("message", message).text("reaction", reaction);
            }
            Self::Ban {
                key,
                room,
                user,
                reason,
                expires_at,
            } => {
                w.text("key", key)
                    .text("room", room)
                    .text("user", user)
                    .opt_text("reason", reason.as_deref())
                    .opt_uint("expiresAt", *expires_at);
            }
            Self::SetBanTerms {
                ban,
                reason,
                expires_at,
            } => {
                w.text("ban", ban)
                    .opt_text("reason", reason.as_deref())
                    .opt_uint("expiresAt", *expires_at);
            }
            Self::Unban { ban } => {
                w.text("ban", ban);
            }
            Self::Kick { room, users } => {
                w.text("room", room).texts("users", users);
            }
            Self::Report {
                messages,
                reason,
                note,
            } => {
                w.texts("messages", messages)
                    .uint("reason", u64::from(*reason))
                    .text("note", note);
            }
            Self::AddPerson {
                key,
                user,
                display_name,
            } => {
                w.text("key", key)
                    .text("user", user)
                    .opt_text("displayName", display_name.as_deref());
            }
            Self::RenamePerson {
                person,
                display_name,
            } => {
                w.text("person", person)
                    .opt_text("displayName", display_name.as_deref());
            }
            Self::BlockPerson { person, blocked } => {
                w.text("person", person).bool("blocked", *blocked);
            }
            Self::ForgetPerson { person } => {
                w.text("person", person);
            }
            Self::SetReadPosition {
                key,
                room,
                message,
                at,
            } => {
                w.text("key", key)
                    .text("room", room)
                    .opt_text("message", message.as_deref())
                    .opt_uint("at", *at);
            }
            Self::ForgetReadPosition { key } => {
                w.text("key", key);
            }
            Self::SetMessageExpiry { room, seconds } => {
                w.text("room", room).opt_uint("seconds", *seconds);
            }
            Self::MarkRead { message, at } => {
                w.text("message", message).uint("at", *at);
            }
            Self::Allow { user } | Self::Deny { user } => {
                w.text("user", user);
            }
            Self::ForgetDevice { device } => {
                w.text("device", device);
            }
            Self::AcceptInvite { number } | Self::DeclineInvite { number } => {
                w.uint("number", *number);
            }
            Self::StartCall { key, parent, among } => {
                w.text("key", key)
                    .text("parent", parent)
                    .opt_texts("among", among.as_deref());
            }
            Self::SendCallSignal { room, kind, sdp } => {
                w.text("room", room)
                    .text("kind", kind.name())
                    .text("sdp", sdp);
            }
            Self::LookupRoom { uri, again } => {
                w.text("uri", uri).opt_bool("again", *again);
            }
            Self::JoinCatalogueRoom { uri } | Self::ForgetCatalogueRoom { uri } => {
                w.text("uri", uri);
            }
            Self::SetRoomAccess {
                room,
                discoverable,
                open_join,
            } => {
                w.text("room", room)
                    .opt_bool("discoverable", *discoverable)
                    .opt_bool("openJoin", *open_join);
            }
            Self::CredentialActive { credential } => {
                w.int("credential", *credential);
            }
        }
    }

    /// The oldest version that has this request: a front end sends it
    /// only on a connection whose hello agreed that version or a later
    /// one, and the agent refuses it, as no message of the version, on
    /// one whose hello said an earlier.
    #[must_use]
    pub fn since(&self) -> u64 {
        match self {
            Self::CredentialActive { .. } => 2,
            _ => 1,
        }
    }
}

impl RoleChange {
    fn read(value: Value) -> Result<Self, DecodeError> {
        let mut f = Fields::of("roles", value)?;
        Ok(Self {
            user: f.text("user")?,
            role: Role::read(&mut f, "role")?,
            extra: f.rest(),
        })
    }

    fn value(&self) -> Value {
        Writer::default()
            .text("user", &self.user)
            .text("role", self.role.name())
            .finish(&self.extra)
    }
}

impl OutgoingFile {
    fn read(value: Value) -> Result<Self, DecodeError> {
        let mut f = Fields::of("files", value)?;
        Ok(Self {
            blob_id: f.key("blobId")?,
            media_type: f.text("mediaType")?,
            file_name: f.text("fileName")?,
            extra: f.rest(),
        })
    }

    fn value(&self) -> Value {
        Writer::default()
            .text("blobId", &self.blob_id)
            .text("mediaType", &self.media_type)
            .text("fileName", &self.file_name)
            .finish(&self.extra)
    }
}

impl MessageExpiry {
    fn read(value: Value) -> Result<Self, DecodeError> {
        let mut f = Fields::of("expiry", value)?;
        let expiry = Self {
            sender_expires_at: f.opt_uint("senderExpiresAt")?,
            burn_on_read: f.opt_bool("burnOnRead")?,
            expires_after_read_seconds: f.opt_uint("expiresAfterReadSeconds")?,
            extra: f.rest(),
        };
        if expiry
            .expires_after_read_seconds
            .is_some_and(|s| s > u64::from(u32::MAX))
        {
            return Err(DecodeError::Invalid("expiresAfterReadSeconds"));
        }
        Ok(expiry)
    }

    fn value(&self) -> Value {
        Writer::default()
            .opt_uint("senderExpiresAt", self.sender_expires_at)
            .opt_bool("burnOnRead", self.burn_on_read)
            .opt_uint("expiresAfterReadSeconds", self.expires_after_read_seconds)
            .finish(&self.extra)
    }
}

/// `FrontEndHello`: the first message of a connection.
#[derive(Clone, PartialEq, Eq)]
pub struct FrontEndHello {
    /// `v`: the version the front end speaks.
    pub v: u64,
    /// `frontEnd`: what kind of front end it is (`irc`, `xmpp`, `purple`),
    /// 1 to [`MAX_FRONT_END_LEN`] octets.
    pub front_end: String,
    /// `instance`: which one, 1 to [`MAX_INSTANCE_LEN`] octets; the agent
    /// holds one connection per instance (decision mimid-1wgh.266).
    pub instance: String,
    /// `credential`: the agent token or an app password (decision
    /// mimid-1wgh.264, as amended), 1 to [`MAX_SECRET_LEN`] octets.
    pub credential: Secret,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

impl std::fmt::Debug for FrontEndHello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrontEndHello")
            .field("v", &self.v)
            .field("front_end", &self.front_end)
            .field("instance", &self.instance)
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

/// A request: `id` and one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// `id`, unique among the front end's outstanding requests.
    pub id: u64,
    /// What is asked.
    pub op: Op,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

/// A message from the front end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontEndMessage {
    /// The first message of a connection.
    Hello(FrontEndHello),
    /// Any later one.
    Request(Request),
}

/// `AgentHello`: the agent's answer to a hello it accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentHello {
    /// `v`: the version the connection speaks.
    pub v: u64,
    /// `boot`: made at each start of the store; a front end that saved
    /// another reloads (decision mimid-1wgh.263).
    pub boot: [u8; BOOT_LEN],
    /// `user`: the user's URI.
    pub user: String,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

/// One record of a [`Records`] frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// `type`: which record.
    pub record_type: RecordType,
    /// `record`: its image.
    pub record: RecordImage,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

impl Record {
    fn value(&self) -> Value {
        Writer::default()
            .text("type", self.record_type.name())
            .put("record", self.record.value().clone())
            .finish(&self.extra)
    }
}

/// `RecordStub`: what the agent sends in place of a record whose image
/// does not fit in one frame, in `Load` and in its `Changed`, rather than
/// leave the record out (decision mimid-1wgh.275 item 4, as Mark changed
/// it on 2026-12-04; decision mimid-1wgh.330). It carries no image, and
/// its `tooLarge` is always `true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordStub {
    /// `type`: which record.
    pub record_type: RecordType,
    /// `key`: the record's key (an invite's number, in decimal).
    pub key: String,
    /// `size`: the octets of the record's image, encoded; of its JSON
    /// form, for a record that has no image.
    pub size: u64,
    /// `room`: the key of the room the record belongs to, for a record
    /// that has one (a Message, a Ban, a ReadPosition), so that a front
    /// end can say where it is.
    pub room: Option<String>,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

impl RecordStub {
    /// The stub map named `what`: its `type`, then
    /// [`RecordStub::read_rest`].
    pub(crate) fn read(what: &'static str, value: Value) -> Result<Self, DecodeError> {
        let mut f = Fields::of(what, value)?;
        let record_type = RecordType::read(&mut f, "type")?;
        Self::read_rest(record_type, f)
    }

    /// The members after `type`, in this order: `tooLarge`, which must be
    /// true; no `record`; `key`, `size`, `room`.
    pub(crate) fn read_rest(record_type: RecordType, mut f: Fields) -> Result<Self, DecodeError> {
        if !f.bool("tooLarge")? {
            return Err(DecodeError::Invalid("tooLarge"));
        }
        if f.take("record").is_some() {
            return Err(DecodeError::Invalid("record"));
        }
        Ok(Self {
            record_type,
            key: f.key("key")?,
            size: f.uint("size")?,
            room: f.opt_key("room")?,
            extra: f.rest(),
        })
    }

    pub(crate) fn value(&self) -> Value {
        Writer::default()
            .text("type", self.record_type.name())
            .text("key", &self.key)
            .bool("tooLarge", true)
            .uint("size", self.size)
            .opt_text("room", self.room.as_deref())
            .finish(&self.extra)
    }
}

/// One entry of a [`Records`] frame: a record, or the stub of one too
/// large for a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordEntry {
    /// `{type, record}`.
    Record(Record),
    /// `{type, key, tooLarge, size, ? room}`.
    Stub(RecordStub),
}

impl RecordEntry {
    /// An entry: a stub if it has a `tooLarge` member, else a record.
    fn read(value: Value) -> Result<Self, DecodeError> {
        let mut f = Fields::of("records", value)?;
        let record_type = RecordType::read(&mut f, "type")?;
        if f.has("tooLarge") {
            return RecordStub::read_rest(record_type, f).map(Self::Stub);
        }
        Ok(Self::Record(Record {
            record_type,
            record: RecordImage::new(f.need("record")?)?,
            extra: f.rest(),
        }))
    }

    fn value(&self) -> Value {
        match self {
            Self::Record(r) => r.value(),
            Self::Stub(s) => s.value(),
        }
    }
}

impl From<Record> for RecordEntry {
    fn from(record: Record) -> Self {
        Self::Record(record)
    }
}

impl From<RecordStub> for RecordEntry {
    fn from(stub: RecordStub) -> Self {
        Self::Stub(stub)
    }
}

/// `Records`: some of the records a `Load` asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Records {
    /// The `Load`'s `id`.
    pub id: u64,
    /// The records, a stub in place of each too large for a frame.
    pub records: Vec<RecordEntry>,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

/// `Loaded`: the last frame of a `Load`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    /// The `Load`'s `id`.
    pub id: u64,
    /// The feed's sequence number the records were read at: `Subscribe`
    /// from it.
    pub seq: u64,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

/// What moved, mirroring mimid-agent-store's `change::Change` variant by
/// variant. The keyed variants name a record by its key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[allow(
    missing_docs,
    reason = "each mirrors the store's variant of the same name"
)]
pub enum Change {
    PersonAdded(String),
    PersonChanged(String),
    PersonForgotten(String),
    ClientAdded(String),
    ClientChanged(String),
    ClientForgotten(String),
    RoomAdded(String),
    RoomChanged(String),
    RoomLeft(String),
    RoomForgotten {
        key: String,
        messages: Vec<String>,
        bans: Vec<String>,
    },
    SystemChatAdded(String),
    SystemChatForgotten {
        key: String,
        contact: String,
        messages: Vec<String>,
    },
    CallSignal {
        room: String,
        sender: String,
        kind: SignalKind,
        sdp: String,
    },
    MessageAdded(String),
    MessageChanged(String),
    MessageDeleted(String),
    MessageExpired(String),
    BanAdded(String),
    BanChanged(String),
    BanLifted(String),
    InvitePending(u64),
    InviteGone(u64),
    ReadPositionMoved(String),
    ReadPositionForgotten(String),
    /// A catalogue room, named by its room URI in normal form, a `uri`
    /// member rather than a `key` (decision mimid-1wgh.345 item 3).
    CatalogueChanged(String),
}

impl Change {
    /// Its `change` name.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::PersonAdded(_) => "PersonAdded",
            Self::PersonChanged(_) => "PersonChanged",
            Self::PersonForgotten(_) => "PersonForgotten",
            Self::ClientAdded(_) => "ClientAdded",
            Self::ClientChanged(_) => "ClientChanged",
            Self::ClientForgotten(_) => "ClientForgotten",
            Self::RoomAdded(_) => "RoomAdded",
            Self::RoomChanged(_) => "RoomChanged",
            Self::RoomLeft(_) => "RoomLeft",
            Self::RoomForgotten { .. } => "RoomForgotten",
            Self::SystemChatAdded(_) => "SystemChatAdded",
            Self::SystemChatForgotten { .. } => "SystemChatForgotten",
            Self::CallSignal { .. } => "CallSignal",
            Self::MessageAdded(_) => "MessageAdded",
            Self::MessageChanged(_) => "MessageChanged",
            Self::MessageDeleted(_) => "MessageDeleted",
            Self::MessageExpired(_) => "MessageExpired",
            Self::BanAdded(_) => "BanAdded",
            Self::BanChanged(_) => "BanChanged",
            Self::BanLifted(_) => "BanLifted",
            Self::InvitePending(_) => "InvitePending",
            Self::InviteGone(_) => "InviteGone",
            Self::ReadPositionMoved(_) => "ReadPositionMoved",
            Self::ReadPositionForgotten(_) => "ReadPositionForgotten",
            Self::CatalogueChanged(_) => "CatalogueChanged",
        }
    }

    fn read(f: &mut Fields) -> Result<Self, DecodeError> {
        let name = f.text("change")?;
        let keyed: Option<fn(String) -> Self> = match name.as_str() {
            "PersonAdded" => Some(Self::PersonAdded),
            "PersonChanged" => Some(Self::PersonChanged),
            "PersonForgotten" => Some(Self::PersonForgotten),
            "ClientAdded" => Some(Self::ClientAdded),
            "ClientChanged" => Some(Self::ClientChanged),
            "ClientForgotten" => Some(Self::ClientForgotten),
            "RoomAdded" => Some(Self::RoomAdded),
            "RoomChanged" => Some(Self::RoomChanged),
            "RoomLeft" => Some(Self::RoomLeft),
            "SystemChatAdded" => Some(Self::SystemChatAdded),
            "MessageAdded" => Some(Self::MessageAdded),
            "MessageChanged" => Some(Self::MessageChanged),
            "MessageDeleted" => Some(Self::MessageDeleted),
            "MessageExpired" => Some(Self::MessageExpired),
            "BanAdded" => Some(Self::BanAdded),
            "BanChanged" => Some(Self::BanChanged),
            "BanLifted" => Some(Self::BanLifted),
            "ReadPositionMoved" => Some(Self::ReadPositionMoved),
            "ReadPositionForgotten" => Some(Self::ReadPositionForgotten),
            _ => None,
        };
        if let Some(make) = keyed {
            return Ok(make(f.key("key")?));
        }
        let keys = |f: &mut Fields, k: &'static str| -> Result<Vec<String>, DecodeError> {
            f.array(k)?
                .into_iter()
                .map(|v| {
                    let t = as_text(k, v)?;
                    check_len(k, t.len(), crate::MAX_KEY_LEN)?;
                    Ok(t)
                })
                .collect()
        };
        Ok(match name.as_str() {
            "RoomForgotten" => Self::RoomForgotten {
                key: f.key("key")?,
                messages: keys(f, "messages")?,
                bans: keys(f, "bans")?,
            },
            "SystemChatForgotten" => Self::SystemChatForgotten {
                key: f.key("key")?,
                contact: f.key("contact")?,
                messages: keys(f, "messages")?,
            },
            "CallSignal" => Self::CallSignal {
                room: f.key("room")?,
                sender: f.text("sender")?,
                kind: SignalKind::read(f, "kind")?,
                sdp: f.text("sdp")?,
            },
            "InvitePending" => Self::InvitePending(f.uint("number")?),
            "InviteGone" => Self::InviteGone(f.uint("number")?),
            "CatalogueChanged" => Self::CatalogueChanged(f.text("uri")?),
            _ => {
                return Err(DecodeError::UnknownValue {
                    member: "change",
                    value: name,
                });
            }
        })
    }

    fn write(&self, w: &mut Writer) {
        w.text("change", self.name());
        match self {
            Self::PersonAdded(key)
            | Self::PersonChanged(key)
            | Self::PersonForgotten(key)
            | Self::ClientAdded(key)
            | Self::ClientChanged(key)
            | Self::ClientForgotten(key)
            | Self::RoomAdded(key)
            | Self::RoomChanged(key)
            | Self::RoomLeft(key)
            | Self::SystemChatAdded(key)
            | Self::MessageAdded(key)
            | Self::MessageChanged(key)
            | Self::MessageDeleted(key)
            | Self::MessageExpired(key)
            | Self::BanAdded(key)
            | Self::BanChanged(key)
            | Self::BanLifted(key)
            | Self::ReadPositionMoved(key)
            | Self::ReadPositionForgotten(key) => {
                w.text("key", key);
            }
            Self::RoomForgotten {
                key,
                messages,
                bans,
            } => {
                w.text("key", key)
                    .texts("messages", messages)
                    .texts("bans", bans);
            }
            Self::SystemChatForgotten {
                key,
                contact,
                messages,
            } => {
                w.text("key", key)
                    .text("contact", contact)
                    .texts("messages", messages);
            }
            Self::CallSignal {
                room,
                sender,
                kind,
                sdp,
            } => {
                w.text("room", room)
                    .text("sender", sender)
                    .text("kind", kind.name())
                    .text("sdp", sdp);
            }
            Self::InvitePending(number) | Self::InviteGone(number) => {
                w.uint("number", *number);
            }
            Self::CatalogueChanged(uri) => {
                w.text("uri", uri);
            }
        }
    }
}

/// `Changed`: one change of the feed, pushed after `Subscribe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changed {
    /// The change's sequence number.
    pub seq: u64,
    /// What moved.
    pub change: Change,
    /// The record the change names, as it is now; absent if it is gone,
    /// if the change names none, or if [`Changed::stub`] stands for it.
    pub record: Option<RecordImage>,
    /// `stub`: the record the change names, as it is now, if its image
    /// does not fit in a frame. Never with [`Changed::record`].
    pub stub: Option<RecordStub>,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

/// `TooOld`: the feed no longer reaches back to `Subscribe`'s `from`;
/// the front end loads again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TooOld {
    /// The `Subscribe`'s `id`.
    pub id: u64,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

/// `Answer`: a request done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The request's `id`.
    pub id: u64,
    /// What it came to, in the shape the CDDL gives for the request
    /// ([`crate::result`]); absent where it gives none.
    pub result: Option<Payload>,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

/// `Error`: a request refused, or a frame that is no message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorMessage {
    /// The request's `id`, if the frame had one.
    pub id: Option<u64>,
    /// Why.
    pub code: ErrorCode,
    /// A description for the user, if any.
    pub text: Option<String>,
    /// With [`ErrorCode::NotAllowed`] only: the room-policy-04
    /// capability the user's role lacks, when that is why (1 to
    /// [`MAX_CAPABILITY_LEN`] octets; decision mimid-1wgh.348).
    pub capability: Option<String>,
    /// With [`ErrorCode::Refused`] only: the room's hub refused the
    /// update, as against the provider's or hub's other refusals. On the
    /// wire `hub: true`, or absent; `false` is refused (decision
    /// mimid-1wgh.348).
    pub hub: bool,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

impl ErrorMessage {
    /// An error with `code` and nothing else.
    #[must_use]
    pub fn new(id: Option<u64>, code: ErrorCode) -> Self {
        Self {
            id,
            code,
            text: None,
            capability: None,
            hub: false,
            extra: Vec::new(),
        }
    }

    /// Reads the members after `id` (decision mimid-1wgh.348): a
    /// `capability` with a code other than `notAllowed`, or a `hub` that
    /// is not `true` or comes with a code other than `refused`, is
    /// refused, so that each `Error` has one encoding.
    fn read(id: Option<u64>, f: &mut Fields) -> Result<Self, DecodeError> {
        let code = ErrorCode::read(f, "code")?;
        let text = f.opt_text("text")?;
        let capability = if f.has("capability") {
            if code != ErrorCode::NotAllowed {
                return Err(DecodeError::Invalid("capability"));
            }
            Some(f.bounded("capability", MAX_CAPABILITY_LEN)?)
        } else {
            None
        };
        let hub = match f.opt_bool("hub")? {
            None => false,
            Some(true) if code == ErrorCode::Refused => true,
            Some(_) => return Err(DecodeError::Invalid("hub")),
        };
        Ok(Self {
            id,
            code,
            text,
            capability,
            hub,
            extra: Vec::new(),
        })
    }
}

/// `CredentialRevoked`: a credential was revoked, so the front end ends
/// the sessions of its users who logged in with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRevoked {
    /// The credential's id, as `Login`'s answer gave it.
    pub credential: i64,
    /// Members the CDDL does not name.
    pub extra: Extra,
}

/// A message from the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AgentMessage {
    /// The answer to the front end's hello.
    Hello(AgentHello),
    /// Some records of a `Load`.
    Records(Records),
    /// The end of a `Load`.
    Loaded(Loaded),
    /// One change of the feed.
    Changed(Changed),
    /// A `Subscribe` the feed cannot serve.
    TooOld(TooOld),
    /// A request done.
    Answer(Answer),
    /// A request refused.
    Error(ErrorMessage),
    /// A credential revoked.
    CredentialRevoked(CredentialRevoked),
}

/// The body of a frame as one map, checked: within [`MAX_FRAME_LEN`],
/// strict CBOR (decision mimid-1wgh.262), and in the core deterministic
/// encoding, map keys in order included.
fn body(bytes: &[u8]) -> Result<Fields, DecodeError> {
    if bytes.len() > MAX_FRAME_LEN {
        return Err(DecodeError::TooLarge(bytes.len()));
    }
    let value = cbor::decode(bytes)?;
    // Every other part of RFC 8949 §4.2.1 the decoder refuses already, so
    // the encoding differs only if a map's keys are out of order.
    if cbor::encode(&value) != bytes {
        return Err(DecodeError::NotCanonical);
    }
    Fields::of("the frame", value)
}

fn check_version(v: u64) -> Result<(), DecodeError> {
    if (OLDEST_VERSION..=VERSION).contains(&v) {
        Ok(())
    } else {
        Err(DecodeError::UnknownVersion(v))
    }
}

fn head(w: &mut Writer, t: &str) {
    w.text("t", t);
}

/// `bytes` with its length prefix: [`frame::encode`].
fn framed(body: Vec<u8>) -> Result<Vec<u8>, FrameError> {
    frame::encode(&body)
}

impl FrontEndMessage {
    /// Decodes one frame body.
    ///
    /// # Errors
    ///
    /// A [`MessageError`] carrying the request's `id` if it was read.
    pub fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        let mut f = body(bytes).map_err(|e| MessageError::new(None, e))?;
        let t = f.text("t").map_err(|e| MessageError::new(None, e))?;
        if t == "FrontEndHello" {
            let hello = (|| {
                let v = f.uint("v")?;
                check_version(v)?;
                Ok(FrontEndHello {
                    v,
                    front_end: f.bounded("frontEnd", MAX_FRONT_END_LEN)?,
                    instance: f.bounded("instance", MAX_INSTANCE_LEN)?,
                    credential: Secret(f.bounded_bytes("credential", MAX_SECRET_LEN)?),
                    extra: Vec::new(),
                })
            })()
            .map_err(|e| MessageError::new(None, e))?;
            return Ok(Self::Hello(FrontEndHello {
                extra: f.rest(),
                ..hello
            }));
        }
        let id = f.opt_uint("id").map_err(|e| MessageError::new(None, e))?;
        if !OP_NAMES.contains(&t.as_str()) {
            return Err(MessageError::new(id, DecodeError::UnknownType(t)));
        }
        let id = id.ok_or_else(|| MessageError::new(None, DecodeError::MissingMember("id")))?;
        let fail = |e| MessageError::new(Some(id), e);
        let op = Op::read(&t, &mut f)
            .map_err(fail)?
            .ok_or_else(|| fail(DecodeError::UnknownType(t)))?;
        Ok(Self::Request(Request {
            id,
            op,
            extra: f.rest(),
        }))
    }

    /// The frame body: core deterministic CBOR.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        let value = match self {
            Self::Hello(hello) => {
                head(&mut w, "FrontEndHello");
                w.uint("v", hello.v)
                    .text("frontEnd", &hello.front_end)
                    .text("instance", &hello.instance)
                    .bytes("credential", &hello.credential.0)
                    .finish(&hello.extra)
            }
            Self::Request(request) => {
                head(&mut w, request.op.name());
                w.uint("id", request.id);
                request.op.write(&mut w);
                w.finish(&request.extra)
            }
        };
        cbor::encode(&value)
    }

    /// The frame: [`FrontEndMessage::encode`] with its length prefix.
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLarge`] if the body is over [`MAX_FRAME_LEN`].
    pub fn to_frame(&self) -> Result<Vec<u8>, FrameError> {
        framed(self.encode())
    }
}

impl AgentMessage {
    /// Decodes one frame body.
    ///
    /// # Errors
    ///
    /// A [`MessageError`] carrying the message's `id` if it was read.
    #[allow(clippy::too_many_lines, reason = "one arm per message type")]
    pub fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        let mut f = body(bytes).map_err(|e| MessageError::new(None, e))?;
        let t = f.text("t").map_err(|e| MessageError::new(None, e))?;
        let message = (|| -> Result<Self, MessageError> {
            let none = |e| MessageError::new(None, e);
            Ok(match t.as_str() {
                "AgentHello" => {
                    let v = f.uint("v").map_err(none)?;
                    check_version(v).map_err(none)?;
                    let boot = f.bytes("boot").map_err(none)?;
                    let boot: [u8; BOOT_LEN] = boot.try_into().map_err(|_| {
                        none(DecodeError::BadLength {
                            member: "boot",
                            max: BOOT_LEN,
                        })
                    })?;
                    Self::Hello(AgentHello {
                        v,
                        boot,
                        user: f.text("user").map_err(none)?,
                        extra: Vec::new(),
                    })
                }
                "Changed" => {
                    let seq = f.uint("seq").map_err(none)?;
                    let change = Change::read(&mut f).map_err(none)?;
                    let record = f
                        .take("record")
                        .map(RecordImage::new)
                        .transpose()
                        .map_err(none)?;
                    let stub = match f.take("stub") {
                        Some(_) if record.is_some() => {
                            return Err(none(DecodeError::Invalid("stub")));
                        }
                        Some(stub) => Some(RecordStub::read("stub", stub).map_err(none)?),
                        None => None,
                    };
                    Self::Changed(Changed {
                        seq,
                        change,
                        record,
                        stub,
                        extra: Vec::new(),
                    })
                }
                "CredentialRevoked" => Self::CredentialRevoked(CredentialRevoked {
                    credential: f.int("credential").map_err(none)?,
                    extra: Vec::new(),
                }),
                "Error" => {
                    let id = f.opt_uint("id").map_err(none)?;
                    Self::Error(
                        ErrorMessage::read(id, &mut f).map_err(|e| MessageError::new(id, e))?,
                    )
                }
                "Records" | "Loaded" | "TooOld" | "Answer" => {
                    let id = f.uint("id").map_err(none)?;
                    let fail = |e| MessageError::new(Some(id), e);
                    match t.as_str() {
                        "Records" => Self::Records(Records {
                            id,
                            records: f
                                .array("records")
                                .map_err(fail)?
                                .into_iter()
                                .map(RecordEntry::read)
                                .collect::<Result<_, _>>()
                                .map_err(fail)?,
                            extra: Vec::new(),
                        }),
                        "Loaded" => Self::Loaded(Loaded {
                            id,
                            seq: f.uint("seq").map_err(fail)?,
                            extra: Vec::new(),
                        }),
                        "TooOld" => Self::TooOld(TooOld {
                            id,
                            extra: Vec::new(),
                        }),
                        _ => Self::Answer(Answer {
                            id,
                            result: f.take("result").map(Payload::read),
                            extra: Vec::new(),
                        }),
                    }
                }
                _ => return Err(none(DecodeError::UnknownType(t.clone()))),
            })
        })()?;
        let extra = f.rest();
        Ok(match message {
            Self::Hello(m) => Self::Hello(AgentHello { extra, ..m }),
            Self::Records(m) => Self::Records(Records { extra, ..m }),
            Self::Loaded(m) => Self::Loaded(Loaded { extra, ..m }),
            Self::Changed(m) => Self::Changed(Changed { extra, ..m }),
            Self::TooOld(m) => Self::TooOld(TooOld { extra, ..m }),
            Self::Answer(m) => Self::Answer(Answer { extra, ..m }),
            Self::Error(m) => Self::Error(ErrorMessage { extra, ..m }),
            Self::CredentialRevoked(m) => Self::CredentialRevoked(CredentialRevoked { extra, ..m }),
        })
    }

    /// The frame body: core deterministic CBOR.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        let value = match self {
            Self::Hello(m) => {
                head(&mut w, "AgentHello");
                w.uint("v", m.v)
                    .bytes("boot", &m.boot)
                    .text("user", &m.user)
                    .finish(&m.extra)
            }
            Self::Records(m) => {
                head(&mut w, "Records");
                w.uint("id", m.id)
                    .put(
                        "records",
                        Value::Array(m.records.iter().map(RecordEntry::value).collect()),
                    )
                    .finish(&m.extra)
            }
            Self::Loaded(m) => {
                head(&mut w, "Loaded");
                w.uint("id", m.id).uint("seq", m.seq).finish(&m.extra)
            }
            Self::Changed(m) => {
                head(&mut w, "Changed");
                w.uint("seq", m.seq);
                m.change.write(&mut w);
                w.opt_put("record", m.record.as_ref().map(|r| r.value().clone()))
                    .opt_put("stub", m.stub.as_ref().map(RecordStub::value))
                    .finish(&m.extra)
            }
            Self::TooOld(m) => {
                head(&mut w, "TooOld");
                w.uint("id", m.id).finish(&m.extra)
            }
            Self::Answer(m) => {
                head(&mut w, "Answer");
                w.uint("id", m.id)
                    .opt_put("result", m.result.as_ref().map(|p| p.value().clone()))
                    .finish(&m.extra)
            }
            Self::Error(m) => {
                head(&mut w, "Error");
                w.opt_uint("id", m.id)
                    .text("code", m.code.name())
                    .opt_text("text", m.text.as_deref())
                    .opt_text("capability", m.capability.as_deref())
                    .opt_bool("hub", m.hub.then_some(true))
                    .finish(&m.extra)
            }
            Self::CredentialRevoked(m) => {
                head(&mut w, "CredentialRevoked");
                w.int("credential", m.credential).finish(&m.extra)
            }
        };
        cbor::encode(&value)
    }

    /// The frame: [`AgentMessage::encode`] with its length prefix.
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLarge`] if the body is over [`MAX_FRAME_LEN`].
    pub fn to_frame(&self) -> Result<Vec<u8>, FrameError> {
        framed(self.encode())
    }
}
