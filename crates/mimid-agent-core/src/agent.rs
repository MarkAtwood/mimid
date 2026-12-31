//! [`Agent`]: one user's MIMI client, reached through the user's mimid
//! server's live stream.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use mimi_content::{
    Disposition, Expiration, ExtensionKey, Extensions, ExternalPart, MessageId, MessageStatusError,
    MessageStatusReport, MimiContent, NestedPart, Part, PartSemantics, RawValue,
    is_message_status_content_type,
};
use mimi_mls::label::LabelSigner;
use mimi_mls::member::{
    AppDataUpdate, CommitBundle, CommitSummary, ExternalSender, Incoming, Member, MemberError,
    OutOfSync, Sender, WelcomeDetails,
};
use mimi_mls::tls_codec::{Deserialize, Serialize, VLBytes};
use mimi_mls::wire::{
    AppDataDictionary, CipherSuite, ContentType, Credential, GroupInfo, HPKEPublicKey, MLSMessage,
    RatchetTreeOption, RatchetTreeRepresentation, RequiredCapabilities, SignaturePublicKey,
    Welcome,
};
use mimi_mls::{Identity, KeyPackageKind};
use mimi_protocol::component_id::{
    CALL_ROOM, FRANK_AAD, FRANKING_AGENT, MEDIA_KEYS, MIMID_SELF_ROOM, PARTICIPANT_LIST,
    ROOM_METADATA,
};
use mimi_protocol::{
    AbuseReport, AbuseType, AbusiveMessage, ClientKeyMaterial, FanoutEvent, FanoutMessage, Frank,
    FrankingAgentData, GroupInfoOption, GroupInfoRequestTbs, HandshakeBundle, IdentifierUri,
    KeyMaterialRequestTbs, KeyMaterialUserCode, MAX_UNVERIFIED_ABUSIVE_MESSAGES,
    ParticipantListData, ParticipantListUpdate, Protocol, RoomMetaData, UnverifiedAbusiveMessage,
    UnverifiedAbusiveMessages, UpdateRequest, UpdateResult, UserRolePair, UserindexRolePair,
    Utf8String, franking_tag,
};
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, ROLES_LIST, STATUS_NOTIFICATION_POLICY};
use mimi_room_policy::{
    BANNED_ROLE_INDEX, BaseRoomPolicy, Bool, Capability, NO_ROLE_INDEX, Role, RoleData,
    SingleSourceRoleChangeTargets, StatusNotificationPolicy, Uri,
};
use mimid_telemetry::refusals::Refusal;

use crate::backoff::Backoff;
use crate::binding::{LeafCache, RoomLeaves, SenderBinding, leaf_binding};
use crate::call_signal::CallSignal;
use crate::didwebvh::{DidWebvhConfig, Pin, RoomClient, check_pin, required_capabilities};
use crate::error::RequestOutcome;
use crate::frank::{self, VerifiedFrank};
use crate::hello::SavedHello;
use crate::journal::{self, Journaled, Receipt};
use crate::lookup::{FetchFailure, Opened, RoomLookup};
use crate::media::MediaSecret;
use crate::outbox;
use crate::provider::{
    Accepted, ChatList, ConsentRecord, Fetched, KeyPackageList, Provider, ProviderHandle,
};
use crate::state::{
    Held, HeldOctets, ReciprocalGrant, ReciprocalGrantState, Room, RoomStatus, State, StateDir,
};
use crate::uri::{normalized_uri, user_uri_domain};
use crate::write_gate;
use crate::{AgentError, with_causes};
use mimi_protocol::components::apply_commit_op;
use tracing::Instrument;

/// `octets` as lowercase hex, the rendering a record keeps a message ID
/// in (`mimid_agent_store::record::Octets`, whose crate is above this
/// one), so a span and a record join on the string (bead mimid-604m).
///
/// An IRC `msgid` tag and a JMAP `senderMsgId` do not: both carry the
/// ULID built from the hub's acceptance time and octets 1 through 10 of
/// the message ID, so joining a span to either means decoding that ULID
/// rather than matching this string.
fn hex(octets: &[u8]) -> String {
    let mut text = String::with_capacity(octets.len() * 2);
    for octet in octets {
        use std::fmt::Write;
        // Writing to a String cannot fail.
        let _ = write!(text, "{octet:02x}");
    }
    text
}

/// mls-extensions-11 §5 `app_components`.
const APP_COMPONENTS: u16 = 0x0001;
/// mls-extensions-11 §5 `safe_aad` component.
const SAFE_AAD: u16 = 0x0002;
/// RFC 9420 §17.5 `basic` credential type.
const BASIC_CREDENTIAL_TYPE: u16 = 0x0001;
/// RFC 9420 §6 MLSMessage headers: mls10, then wire_format.
pub(crate) const GROUP_INFO_HEADER: [u8; 4] = [0x00, 0x01, 0x00, 0x04];
const WELCOME_HEADER: [u8; 4] = [0x00, 0x01, 0x00, 0x03];
/// How long past a KeyPackage's `not_after` its private keys are kept
/// ([`Agent::forget_expired_key_packages`]): the clock skew between an
/// adder and this agent that a Welcome made at the end of the lifetime may
/// carry. INVENTED, NOT FROM SPEC: the value, the hour OpenMLS backdates
/// every KeyPackage's `not_before` by for the same skew.
pub const KEY_PACKAGE_EXPIRY_MARGIN: std::time::Duration = std::time::Duration::from_secs(60 * 60);
/// Rooms kept in the state's `declining` list (decision mimid-1wgh.358).
/// INVENTED, NOT FROM SPEC: the value.
const MAX_DECLINING: usize = 64;

/// How long an automatic reciprocal grant is retried after its invite
/// was accepted (decision mimid-1wgh.369). After this, the obligation is
/// dropped with a visible warning, and a later invite may make a new one.
/// INVENTED, NOT FROM SPEC: a week covers a provider's outage or a
/// user's offline weekend without leaving an obligation forever.
const RECIPROCAL_GRANT_RETRY_DEADLINE: std::time::Duration =
    std::time::Duration::from_secs(7 * 24 * 60 * 60);

/// A warning about an automatic reciprocal grant: the room and user it
/// concerns, and what happened (decision mimid-1wgh.369).
#[derive(Debug, Clone)]
struct ReciprocalGrantWarning {
    room: String,
    invitee: String,
    description: String,
}

/// What the invitee's consent records say about an automatic reciprocal
/// grant at the invitation's room scope or any scope (decision
/// mimid-1wgh.369).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReciprocalDecision {
    /// No grant stands: create or update the exact room record.
    Grant,
    /// The invitee already granted what is needed; nothing to send.
    Satisfied,
    /// An explicit revoke stands: never overwrite it.
    Revoked,
}

/// What one attempt to make an automatic reciprocal grant came to.
#[derive(Debug)]
enum ReciprocalAttempt {
    /// The grant was already in place; the obligation is done.
    Satisfied,
    /// The grant was acknowledged; the obligation is done.
    Granted,
    /// The attempt may have had an effect but has no acknowledgement:
    /// keep the obligation and try again later.
    Retry(String),
    /// The attempt is over for good: an explicit revoke, a permanent
    /// refusal or the retry deadline.
    Ended(String),
}

/// The keys [`crate::state::State::held`] files the messages of MLS group
/// `group_id` under while it is not joined ([`Agent::incoming_mls`]): its
/// ID when that is a room URI, and `group:<hex>`.
fn held_keys(group_id: &[u8]) -> Vec<String> {
    let mut keys = vec![format!("group:{}", hex::encode(group_id))];
    if let Ok(uri) = std::str::from_utf8(group_id)
        && IdentifierUri::new(uri).is_ok()
    {
        keys.push(uri.to_owned());
    }
    keys
}

/// The [`Event::Problem`] of a Welcome refused because
/// [`crate::state::MAX_PENDING_INVITES`] are pending, every one from a
/// contact, so none is evicted for it ([`Agent::evict_invite`]), in
/// `chat_room`, the Chat the server stored it in, if it named one.
fn invites_full_problem(chat_room: Option<String>) -> Event {
    tracing::warn!(
        name: "agent_invite_refused_full",
        limit = crate::state::MAX_PENDING_INVITES,
        "an invite was refused: the most pending invites are kept already, all from contacts"
    );
    Event::Problem {
        room: chat_room,
        description: format!(
            "an invite was refused: {} pending invites are kept already, all from people \
             you share a room with; join or decline one, and ask for the invite again",
            crate::state::MAX_PENDING_INVITES
        ),
    }
}
/// Whether staging a pending invite's Welcome failed for good: because of
/// the Welcome itself, so that staging it again fails again (bead
/// mimid-hehk.279, Mark 2026-12-12). Malformed ([`MemberError::Decode`],
/// [`MemberError::UnexpectedMessage`]), failing verification (the
/// GroupInfo signature, the tree hash and leaf signatures, decryption,
/// and none of this device's KeyPackages, all [`MemberError::Join`];
/// [`MemberError::InvalidGroupInfo`], [`MemberError::MissingRatchetTree`])
/// or a signer's credential that does not bind
/// ([`MemberError::X509`], [`MemberError::DidWebvh`]; mimi-mls does no
/// I/O, so neither waits on a fetch). [`MemberError::Storage`], this
/// device's database failing, may pass; so is anything else, which
/// staging is not documented to return, so that an unforeseen error
/// keeps the invite rather than losing it.
///
/// ponytail: OpenMLS's `LibraryError` (a bug of OpenMLS's own) comes as
/// [`MemberError::Join`] and discards the invite too; staging the same
/// input again would meet the same bug.
fn welcome_fails_for_good(error: &MemberError) -> bool {
    matches!(
        error,
        MemberError::Decode(_)
            | MemberError::UnexpectedMessage
            | MemberError::Join(_)
            | MemberError::InvalidGroupInfo(_)
            | MemberError::MissingRatchetTree
            | MemberError::X509(_)
            | MemberError::DidWebvh(_)
    )
}

/// "member" in [`default_roles`] (room-policy-04 §8.1.3 reserves 1 for
/// "banned"): the role this agent gives the users it adds in an open room;
/// in a room with roles it is the one named "member"
/// ([`Agent::member_role`]).
const ROLE: u32 = 2;
/// The role the creator of a room this agent hosts gets: 3, "admin" in
/// [`default_roles`] (decision mimid-1wgh.56).
const ADMIN_ROLE: u32 = 3;
/// room-policy-04 §8.1.3: role 1 must have this name for canBan and
/// canUnban.
const BANNED_ROLE_NAME: &str = "banned";
/// draft-atwood-jmap-chat-mimi-00 §Moderation (jmap-chat-spec 735503c;
/// clean-room finding C8): the role a member has is the room's role of
/// this name, matched octet for octet.
const MEMBER_ROLE_NAME: &str = "member";
/// The role of a self room's one user, 2 "self" in [`self_roles`]
/// (decision mimid-1wgh.230).
const SELF_ROLE_NAME: &str = "self";
/// The longest text sent as one message, in octets. INVENTED, NOT FROM
/// SPEC.
pub const MAX_TEXT_LEN: usize = 16 * 1024;
/// The longest received text a message keeps, in octets of its UTF-8. A
/// longer one is never cut: the message is kept without it, its size in
/// [`ReceivedMessage::withheld`], and the room gets one notice. Enforced
/// where a message is decoded, before the text is copied into a
/// [`ReceivedMessage`] or its journal entry, and again where the store
/// makes its record (decision mimid-1wgh.381; bead mimid-hehk.308).
/// mimi-content-10 sets no length; this bounds what one peer's message
/// costs every recipient. INVENTED, NOT FROM SPEC.
pub const MAX_RECEIVED_TEXT_LEN: usize = 256 * 1024;
const TEXT_PLAIN: &str = "text/plain;charset=utf-8";
/// How long each member waits after the one before it to commit another
/// member's pending proposals, a leave's or the hub's (bead
/// mimid-1wgh.198): the eligible members are ranked by leaf index, rank 0
/// commits at once, and rank `r` once they have waited `r` times this
/// with no Commit seen. One member commits, not all of them, unless the
/// earlier ones are away. INVENTED, NOT FROM SPEC; decision
/// mimid-1wgh.214.
pub const LEAVE_COMMIT_STAGGER: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a legacy room whose Room/create outbox entry is gone is kept
/// before it is given up, when a Chat list fetched in the same pass has
/// no bound Chat for it and nothing else happened in it
/// (bead mimid-hehk.269).
/// 24 hours by default: long enough for a Chat to arrive after a lost
/// answer, short enough that a request the hub never got does not keep a
/// group forever. A Room/create whose outbox entry still exists is
/// retried and is never expired by this timer. INVENTED, NOT FROM SPEC;
/// `creating_expiry_secs` sets it.
pub const DEFAULT_CREATING_EXPIRY: std::time::Duration =
    std::time::Duration::from_secs(24 * 60 * 60);

/// How long [`Agent::join_known_own_rooms`] waits before it tries again
/// to make a self room that could not be made: a minute after the first
/// failure, doubling with each failure in a row, at most an hour (with
/// equal jitter, [`crate::backoff`]). INVENTED, NOT FROM SPEC (bead
/// mimid-hehk.107): without it, a server that refuses the room is asked
/// again at every sync.
const SELF_ROOM_RETRY: crate::backoff::Backoff = crate::backoff::Backoff::new(
    std::time::Duration::from_secs(60),
    std::time::Duration::from_secs(60 * 60),
);

/// How long [`Agent::resync`] of a room marked out of sync by an accepted
/// Commit waits between tries: a minute after the first failure, doubling
/// with each further failure in a row, at most a day (equal jitter,
/// [`Backoff`]). INVENTED, NOT FROM SPEC (bead mimid-hehk.272; Mark
/// 2026-12-12). The first automatic try is one of these waits after the
/// mark; the user is told only when a try fails.
const RESYNC_RETRY: Backoff = Backoff::new(
    std::time::Duration::from_secs(60),
    std::time::Duration::from_secs(24 * 60 * 60),
);

/// How long a Welcome whose ratchet-tree fetch may pass waits before it
/// is asked again: one minute after the first failure, doubling with each
/// further failure in a row, at most an hour (equal jitter, [`Backoff`]).
/// INVENTED, NOT FROM SPEC (bead mimid-hehk.286): a hub that is down must
/// not be asked at every receive, and one that comes back is found. The
/// count and the next try are in the Welcome's state, so a restart does
/// not begin them again; the bound is the KeyPackage's `not_after`, past
/// which the Welcome is dropped.
const TREE_FETCH_RETRY: Backoff = Backoff::new(
    std::time::Duration::from_secs(60),
    std::time::Duration::from_secs(60 * 60),
);

/// What [`Agent::open`] needs.
#[derive(Clone)]
pub struct AgentConfig {
    /// The mimid server's base URL; the live stream is at
    /// `<server_url>/mimid/live`.
    pub server_url: String,
    /// The user's bearer token at that server.
    pub token: String,
    /// The user's URI, `mimi://<domain>/u/<id>`.
    pub user_uri: String,
    /// The state directory (created 0700).
    pub state_dir: PathBuf,
    /// The provider domains of hubs whose rooms get the full ratchet tree
    /// with every Commit (RatchetTreeOption `full`) instead of
    /// `distributionService`, which is the default (bead mimid-1wgh.46.20.7).
    /// Both are allowed (protocol-07 §5.3, ratchet-tree-options-02 §3);
    /// `full` is for a hub that does not rebuild the tree from the Commits
    /// it sees, and so cannot check who made a change without it. It costs
    /// the tree, which grows with the room, on every Commit. Compared
    /// without regard to ASCII case.
    pub full_tree_hubs: Vec<String>,
    /// draft-atwood-mls-didwebvh-credential-01: the code points, whether a
    /// BasicCredential identity supports `did_webvh` (default yes), and an
    /// optional log file from the user's controller that switches this
    /// device to a `did_webvh` credential (bead mimid-1wgh.4.81.18).
    pub did_webvh: DidWebvhConfig,
    /// Whether a state directory or file that anyone on the machine can
    /// reach is opened ([`crate::file_mode`]); refused by default.
    pub world_access: crate::WorldAccess,
    /// DER X.509 CA certificates trusted for the server's certificate,
    /// in addition to the Web PKI roots ([`crate::ServerTls`]; bead
    /// mimid-9ebz): for a server whose certificate a private CA issued.
    /// Empty, the default, trusts the Web PKI roots alone.
    pub server_roots: Vec<Vec<u8>>,
}

impl std::fmt::Debug for AgentConfig {
    /// Everything but the live-stream bearer token, which is redacted
    /// (AGENTS.md's "secrets never reach logs").
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentConfig")
            .field("server_url", &self.server_url)
            .field("token", &"<redacted>")
            .field("user_uri", &self.user_uri)
            .field("state_dir", &self.state_dir)
            .field("full_tree_hubs", &self.full_tree_hubs)
            .field("did_webvh", &self.did_webvh)
            .field("world_access", &self.world_access)
            .field("server_roots", &self.server_roots)
            .finish()
    }
}

/// How [`Agent::host_room`] makes a room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostOptions {
    /// The room's name, put in its `room_metadata`.
    pub name: String,
    /// Whether the room carries `room_metadata` (protocol-07 §7.6). A room
    /// with it requires every member to support the component
    /// (mls-extensions-11 §5), so a room for users of providers that do
    /// not can leave it out (docs/design/binary-live-stream.md §8.4).
    pub metadata: bool,
    /// An open room: no franking and no room policy, only the participant
    /// list (decision mimid-1wgh.52). A mimid hub refuses to host it
    /// unless its operator sets `require_room_policy = false` (bead
    /// mimid-jf20), and so does any hub that requires franking.
    pub open: bool,
    /// The room's `roles_list` in place of the default one (room-policy-04
    /// §3), for a room that is not open. The creator gets role 3 and
    /// participants this agent adds get role 2, so the list must define
    /// both. In a [`HostOptions::direct`] room the creator gets role 2
    /// too.
    pub roles: Option<RoleData>,
    /// A one-to-one room (docs/design/agent-frontends.md §7.29; decision
    /// mimid-1wgh.87 as revised): room-policy-04 §5 `fixed_membership`
    /// with `max_users` 2, the creator in role 2 "member" of
    /// `direct_roles` (unless `roles` is given), which holds no
    /// `canAddParticipant`. The other user is added by the first Commit,
    /// [`Agent::invite`]; nobody can be added after it. Not with `open`.
    pub direct: bool,
    /// The room URI of this room's parent, making it a parent-dependent
    /// room (room-policy-04 §5): its participants must stay a subset of
    /// the parent's, and a user who leaves the parent is removed from
    /// this room too. A call among the members of a chat is the case it
    /// is for (draft-atwood-mimi-calls §4.1; decision mimid-1wgh.113).
    ///
    /// The parent must be a room this agent is in, on the same provider:
    /// §5 puts a parent-dependent room "always ... on the same Hub as the
    /// parent room", and a hub that does not host the parent cannot check
    /// the subset rule, so mimid's refuses to host the room at all.
    /// Not with `open`, which has no room policy to put it in.
    ///
    /// A parent-dependent room is not thereby a call: that is what
    /// [`HostOptions::call`] says.
    pub parent: Option<String>,
    /// A call's own room: the room carries the `call_room` component
    /// (`mimi_protocol::component_id::CALL_ROOM`, INVENTED, NOT FROM
    /// SPEC; decision mimid-1wgh.205), which is how an invitee tells a
    /// call from any other parent-dependent room
    /// ([`InviteDetails::call`], [`Agent::is_call_room`]). Only with
    /// [`HostOptions::parent`]: a call belongs to a chat.
    pub call: bool,
    /// The user's self room, where its own devices share user-level state
    /// (docs/design/self-room.md §3; decisions mimid-1wgh.229,
    /// mimid-1wgh.230): room-policy-04 §5 with `max_users` 1 and not
    /// `fixed_membership`, the creator in role 2 "self",
    /// which holds no capability that adds a user, lets one leave or
    /// changes a role. No `room_metadata`, no `franking_agent` and no
    /// history policy. The GroupContext carries the
    /// `mimi_protocol::component_id::MIMID_SELF_ROOM` marker, which only
    /// this group's own leaf lists, not the identity's KeyPackages
    /// (self-room.md §3.4). [`crate::self_room`] recognizes the room.
    ///
    /// Only with every other option at its [`HostOptions::self_room`]
    /// value. A hub that requires franking refuses to host it.
    pub self_room: bool,
    /// A discoverable room: its `base_room_policy` has `discoverable`
    /// true (room-policy-04 §5), so every member's room catalogue keeps
    /// it (docs/design/room-catalogue.md §3.1, §7.1). Who may join it
    /// from outside is not changed by this: that is
    /// [`HostOptions::open_join`].
    ///
    /// Not with `open`, which has no `base_room_policy` to say it in, nor
    /// with `direct`, `self_room` or `call` (decision mimid-1wgh.320).
    pub discoverable: bool,
    /// An open-join room: role 0 holds `canOpenJoin`, so any user not in
    /// the participant list may add themselves by external Commit
    /// (room-policy-04 §8.1.1), into the role the room's own
    /// `authorized_role_changes` entry from 0 on role 0 names. The rule
    /// is the one [`Agent::set_room_access`] opens a room by (decision
    /// mimid-1wgh.341, reading (c)). The default roles carry that entry
    /// built in: they gain a role 0 holding `canOpenJoin` only, with an
    /// entry from 0 to the member role (2) (decision mimid-1wgh.321).
    /// With [`HostOptions::roles`], their role 0 gains `canOpenJoin` if it
    /// has an entry from 0 to a non-zero role, and the room is refused
    /// otherwise, since no member role is guessed. Whether the room is
    /// listed anywhere is not changed by this: that is
    /// [`HostOptions::discoverable`].
    ///
    /// Not with `open`, `direct`, `self_room` or `call` (decision
    /// mimid-1wgh.320).
    pub open_join: bool,
    /// The room's `status_notification_policy` component
    /// (room-policy-04 §6.1), when it has one: whether members send
    /// delivery notifications and read receipts. `None` leaves the
    /// component out; a receiver then treats both as optional
    /// (decision mimid-1wgh.11.11.4).
    pub status_notifications: Option<StatusNotificationPolicy>,
}

impl HostOptions {
    /// A room named `name` with metadata, franking and the default room
    /// policy.
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            metadata: true,
            open: false,
            roles: None,
            direct: false,
            parent: None,
            call: false,
            self_room: false,
            discoverable: false,
            open_join: false,
            status_notifications: None,
        }
    }

    /// A parent-dependent room ([`HostOptions::parent`]) named `name`,
    /// whose parent is the room `parent`: a sub-room of a chat. Not a
    /// call; [`HostOptions::call_in`] makes those. Otherwise as
    /// [`HostOptions::named`].
    pub fn child_of(parent: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            parent: Some(parent.into()),
            ..Self::named(name)
        }
    }

    /// A call's own room ([`HostOptions::call`]) under the chat
    /// `parent`, unnamed: a [`HostOptions::child_of`] room that carries
    /// the call marker.
    pub fn call_in(parent: impl Into<String>) -> Self {
        Self {
            call: true,
            ..Self::child_of(parent, "")
        }
    }

    /// A one-to-one room ([`HostOptions::direct`]): no name, with
    /// metadata and franking.
    pub fn direct() -> Self {
        Self {
            direct: true,
            ..Self::named("")
        }
    }

    /// The user's self room ([`HostOptions::self_room`]): no name and no
    /// metadata.
    pub fn self_room() -> Self {
        Self {
            metadata: false,
            self_room: true,
            ..Self::named("")
        }
    }
}

/// What [`Agent::accept_identity`] changed: enough for a front end to
/// say so, and to warn on a downgrade (decision mimid-1wgh.210).
/// INVENTED, NOT FROM SPEC.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IdentityAccepted {
    /// The contact's user URI, as the caller gave it.
    pub user: String,
    /// The SCID the contact was pinned to before, if any.
    pub previous: Option<String>,
    /// The SCID the contact is pinned to now; `None` after a downgrade,
    /// which removed the pin.
    pub accepted: Option<String>,
}

impl IdentityAccepted {
    /// Whether the accept removed a pin instead of moving it: a
    /// BasicCredential device of the contact's is no longer refused or
    /// reported, which is the provider impersonation the pin guards
    /// against (decision mimid-1wgh.4.81.21). A front end warns of it.
    pub fn is_downgrade(&self) -> bool {
        self.accepted.is_none()
    }
}

/// A room this agent knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomInfo {
    /// The room URI.
    pub uri: String,
    /// Where it stands.
    pub status: RoomStatus,
}

/// The most messages [`Agent::report_abuse`] puts in one report.
/// INVENTED, NOT FROM SPEC.
pub const MAX_REPORTED_MESSAGES: usize = 16;

// Every report's unfranked messages fit the component (decision
// mimid-1wgh.60).
const _: () = assert!(MAX_REPORTED_MESSAGES <= MAX_UNVERIFIED_ABUSIVE_MESSAGES);

/// The longest `note` [`Agent::report_abuse`] sends, in octets: mimid-server's
/// default description limit. INVENTED, NOT FROM SPEC.
pub const MAX_NOTE_LEN: usize = 4096;

/// The hub's answer to [`Agent::report_abuse`], as the user's server
/// relays it (decision mimid-1wgh.58).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReportOutcome {
    /// The hub accepted the report. That says nothing about any action
    /// taken (protocol-07 §5.9).
    Accepted,
    /// The hub's room policy does not let this user report
    /// (room-policy-04 §8.3 `canReportAbuse`; decision mimid-1wgh.57).
    NotAllowed,
    /// A reported message's frank did not verify at the hub (decision
    /// mimid-1wgh.6.65).
    UnverifiedMessage,
    /// The hub refused the report for another reason: another provider's
    /// hub with this HTTP status, when the server gives it (findings log
    /// F8: `status` is optional).
    Refused {
        /// The `4xx` status, if the server gave one.
        status: Option<u16>,
    },
}

/// A Welcome waiting for [`Agent::join`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingInvite {
    /// The number [`Agent::join`] takes.
    pub number: u64,
    /// Whether the full ratchet tree came with it (a join needs it).
    pub has_ratchet_tree: bool,
}

/// What [`Agent::invite`] did when it was not refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InviteOutcome {
    /// The user's KeyPackages were fetched and the Commit adding them
    /// was sent.
    Invited {
        /// A warning for the user when the automatic reciprocal consent
        /// grant could not be confirmed at once (decision
        /// mimid-1wgh.369): the invite stands, and the grant is retried
        /// until it is acknowledged or its deadline passes. `None` when
        /// the grant was made, was already in place, or was not needed.
        warning: Option<String>,
    },
    /// The target's provider refused key material for want of consent,
    /// and a room-scoped request is pending there (decision
    /// mimid-1wgh.369). The user can retry the invite after the target
    /// answers; the invite is not replayed automatically.
    ConsentRequested {
        /// The invited user.
        user: String,
        /// The room the request is for.
        room: String,
        /// Whether a request was already pending before this invite,
        /// rather than sent by it.
        already_pending: bool,
    },
}

impl InviteOutcome {
    /// The successful outcome with no warning: the value
    /// [`variant@InviteOutcome::Invited`] had when it was a unit variant, kept so
    /// existing callers and pattern matches keep working.
    #[allow(non_upper_case_globals)]
    pub const Invited: Self = Self::Invited { warning: None };

    /// The warning of a successful invite whose reciprocal grant is not
    /// confirmed, if any.
    #[must_use]
    pub fn warning(&self) -> Option<&str> {
        match self {
            Self::Invited { warning } => warning.as_deref(),
            _ => None,
        }
    }
}

/// What the Welcome of a pending invite says ([`Agent::invite_details`]),
/// read by staging it without joining.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InviteDetails {
    /// The inviter's user URI, as [`Agent::inviter`] gives it.
    pub inviter: String,
    /// The room URI: the room metadata's `room_uri`, else the group ID,
    /// as [`Agent::join`] reads it; `None` if neither is a URI, and then
    /// joining fails.
    pub room: Option<String>,
    /// The room metadata's `room_name` (room-policy-04 RoomMetaData), if
    /// the group has room metadata.
    pub room_name: Option<String>,
    /// The URI of the room's parent, if the invite is to a
    /// parent-dependent room (room-policy-04 §5 `parent_room`), read
    /// from the Welcome's `base_room_policy` -- the same bytes
    /// [`Agent::parent_room`] reads after joining.
    ///
    /// A call's own room is such a room, with the chat it belongs to as
    /// its parent ([`HostOptions::call_in`]), so a caller can tell an
    /// invite to a call from an invite to a chat WITHOUT joining it
    /// (bead mimid-1wgh.130). Any other sub-room has a parent too;
    /// [`InviteDetails::call`] is what tells a call apart (bead
    /// mimid-7n7n.12).
    pub parent: Option<String>,
    /// Whether the room is a call's own room: its GroupContext carries
    /// the `call_room` component (INVENTED, NOT FROM SPEC; decision
    /// mimid-1wgh.205), as [`HostOptions::call`] rooms do. An embedder
    /// that holds its own call state decides what to do with that;
    /// mimid's store joins such an invite whatever its invite policy
    /// says, when its parent is a room this user is in (bead
    /// mimid-7n7n.12).
    pub call: bool,
}

/// A decrypted application message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedMessage {
    /// The room URI.
    pub room: String,
    /// The sender's user URI, from its MLS credential.
    pub sender: String,
    /// The MIMI message ID (mimi-content-10 §3.3).
    pub message_id: MessageId,
    /// The hub's acceptance time, in milliseconds since the epoch (the
    /// FanoutMessage `timestamp`, protocol-07 §5.5). With `message_id` it
    /// gives the JMAP `senderMsgId` (draft-atwood-jmap-chat-mimi-00
    /// §Message Identifiers).
    pub accepted_at: u64,
    /// The decoded content. For a message whose text was past
    /// [`MAX_RECEIVED_TEXT_LEN`], the text part is empty: its octets are
    /// not kept ([`ReceivedMessage::withheld`]).
    pub content: MimiContent,
    /// The MLS `application_data` exactly as received: the content's
    /// encoding, which the `franking_tag` and the message ID cover. An
    /// abuse report carries these bytes (protocol-07 §5.9; decision
    /// mimid-1wgh.6.66), never a re-encoding of `content`. Empty for a
    /// message whose text was past [`MAX_RECEIVED_TEXT_LEN`], which is
    /// not kept whole and so cannot be reported exactly.
    pub application_data: Vec<u8>,
    /// The text, when the content is one `text/*` part. `None` when there
    /// is no such part, or when it was past [`MAX_RECEIVED_TEXT_LEN`] and
    /// not kept (then [`ReceivedMessage::withheld`] holds its size).
    pub text: Option<String>,
    /// The size in octets of the text when it was past
    /// [`MAX_RECEIVED_TEXT_LEN`], as a store keeps it in
    /// `Message::withheld` (decision mimid-1wgh.381). The text itself is
    /// not held: [`ReceivedMessage::text`] is `None`, the content's text
    /// part is empty, and [`ReceivedMessage::application_data`] is empty.
    pub withheld: Option<u64>,
    /// The hub's frank, verified (protocol-07 §5.4.1.3), or `None` for an
    /// unfranked message in a room that does not require franking.
    pub frank: Option<VerifiedFrank>,
    /// The sending leaf's SignaturePublicKey octets, without the length
    /// prefix, read in the epoch the message was decrypted in: the device
    /// that sent it (docs/design/identity-trust.md §4.1). Empty for a
    /// message this device sent and for one journaled before this field
    /// existed.
    pub sender_key: Vec<u8>,
    /// How the sending leaf's key was bound to `sender` when the message
    /// was decrypted (docs/design/identity-trust.md §2.1, §4.1; decision
    /// mimid-1wgh.207). `None` for a message this device sent and for one
    /// journaled before this field existed.
    pub sender_binding: Option<SenderBinding>,
}

impl ReceivedMessage {
    /// The message's attachments: the ExternalParts at the top level or
    /// in a top-level `processAll` MultiPart (mimi-content-10 §4.5), but
    /// those of disposition `session`, which name a call to join, not
    /// content to fetch ([`ReceivedMessage::session_parts`]). Fetch one
    /// with [`Agent::fetch_attachment`].
    pub fn attachments(&self) -> Vec<&ExternalPart> {
        top_level_parts(&self.content.nested_part)
            .filter(|part| part.disposition != Disposition::SESSION)
            .filter_map(|part| match &part.part {
                Part::External(external) => Some(external),
                _ => None,
            })
            .collect()
    }

    /// The message status report this message carries
    /// (draft-mahy-mimi-message-status-02 §3), if its body is one
    /// SinglePart whose media type essence is
    /// [`mimi_content::MESSAGE_STATUS_CONTENT_TYPE`].
    ///
    /// `Some(Err(_))` means the part is a status report whose content is
    /// malformed: it is a problem, not a message to store. `None` means
    /// it is an ordinary message.
    pub fn status_report(&self) -> Option<Result<MessageStatusReport, MessageStatusError>> {
        let Part::Single {
            content_type,
            content,
        } = &self.content.nested_part.part
        else {
            return None;
        };
        if !is_message_status_content_type(content_type) {
            return None;
        }
        Some(MessageStatusReport::decode(content))
    }

    /// The message's attachments as [`ReceivedMessage::attachments`] sees
    /// them, each with its depth-first part index (content-10 §4.4): a
    /// lone root part is 0, and the children of a root `processAll`
    /// MultiPart are numbered from 1, counting every part of a nested
    /// child's subtree. An AV metadata entry (draft-mahy-mimi-av-metadata
    /// -02 §3) names the part it describes with this index.
    pub fn attachments_with_indices(&self) -> Vec<(u16, &ExternalPart)> {
        self.top_level_parts_with_indices()
            .into_iter()
            .filter(|(_, part)| part.disposition != Disposition::SESSION)
            .filter_map(|(index, part)| match &part.part {
                Part::External(external) => Some((index, external)),
                _ => None,
            })
            .collect()
    }

    /// The media parts of a MIMI media reaction
    /// (mimi-content-10 §5.3; draft-atwood-jmap-chat-mimi-00
    /// §Reactions): the message's body is a reaction naming
    /// `inReplyTo`, it is not an emoji reaction ([`Self::reactions`] is
    /// `None`), and the parts are the non-text media at the top level or
    /// in a top-level `processAll` MultiPart, external or inline, with
    /// their depth-first part indices (content-10 §4.4). Session parts
    /// are calls, not media. An empty vector for an emoji reaction or an
    /// ordinary message.
    pub fn media_reaction_parts(&self) -> Vec<(u16, &NestedPart)> {
        let body = &self.content.nested_part;
        if body.disposition != Disposition::REACTION
            || self.content.in_reply_to.is_none()
            || self.content.replaces.is_some()
            || self.reactions().is_some()
        {
            return Vec::new();
        }
        self.top_level_parts_with_indices()
            .into_iter()
            .filter(|(_, part)| part.disposition != Disposition::SESSION)
            .filter(|(_, part)| match &part.part {
                Part::Single { content_type, .. } => {
                    !content_type.to_ascii_lowercase().starts_with("text/")
                }
                Part::External(_) => true,
                _ => false,
            })
            .collect()
    }

    /// Every top-level part with its depth-first part index, as
    /// [`Self::attachments_with_indices`] numbers them.
    fn top_level_parts_with_indices(&self) -> Vec<(u16, &NestedPart)> {
        let mut parts = Vec::new();
        match &self.content.nested_part.part {
            Part::Multi {
                part_semantics: PartSemantics::ProcessAll,
                parts: children,
            } => {
                // The root is part 0; its first child is 1. A child that
                // is itself a MultiPart occupies its whole subtree, so
                // the next sibling starts past it.
                let mut index = 1u32;
                for child in children {
                    parts.push((index as u16, child));
                    index = index.saturating_add(subtree_len(child));
                }
            }
            _ => parts.push((0, &self.content.nested_part)),
        }
        parts
    }

    /// The message's parts of disposition `session` (mimi-content-10
    /// §4.4, §5.10: a multimedia session description, or a URI to join
    /// one), external or inline, at the top level or in a top-level
    /// `processAll` MultiPart. Never fetched: the URL is the receiver's
    /// to open, if they choose to.
    pub fn session_parts(&self) -> Vec<&NestedPart> {
        top_level_parts(&self.content.nested_part)
            .filter(|part| part.disposition == Disposition::SESSION)
            .collect()
    }

    /// The reactions this message carries (mimi-content-10 §5.3), if it
    /// is a reaction: its body has disposition `reaction`, it names the
    /// message reacted to in `inReplyTo`, and it is one `text/*` part of
    /// at most [`MAX_REACTION_LEN`] octets, or a `processAll` MultiPart
    /// of such parts each of disposition `reaction` (§5.3: "a separate
    /// part inside a MultiPart with processAll semantics"; Appendix B.2).
    /// `None` for anything else: a reaction of another media type, which
    /// draft-atwood-jmap-chat-mimi-00 §Reactions carries as a reply, is
    /// a message, and so is one that names no message.
    pub fn reactions(&self) -> Option<Vec<String>> {
        let body = &self.content.nested_part;
        if body.disposition != Disposition::REACTION
            || self.content.in_reply_to.is_none()
            || self.content.replaces.is_some()
        {
            return None;
        }
        let one = |part: &NestedPart| match &part.part {
            Part::Single {
                content_type,
                content,
            } if part.disposition == Disposition::REACTION
                && content_type.to_ascii_lowercase().starts_with("text/")
                && !content.is_empty()
                && content.len() <= MAX_REACTION_LEN =>
            {
                String::from_utf8(content.clone()).ok()
            }
            _ => None,
        };
        match &body.part {
            Part::Multi {
                part_semantics: PartSemantics::ProcessAll,
                parts,
            } => parts.iter().map(one).collect(),
            _ => one(body).map(|r| vec![r]),
        }
    }

    /// The protocol-07 §5.9 `AbusiveMessage` for reporting this message
    /// with [`Agent::report_abuse`]: its `application_data`, its frank and
    /// the hub's acceptance time. `None` for an unfranked message; report
    /// that with [`ReceivedMessage::reported_message`].
    pub fn abusive_message(&self) -> Option<AbusiveMessage> {
        self.frank.as_ref().map(|verified| AbusiveMessage {
            message_content: self.application_data.clone(),
            frank: verified.frank.clone(),
            accepted_timestamp: verified.context.accepted_timestamp,
        })
    }

    /// The message as [`Agent::report_abuse`] takes it: its
    /// [`ReceivedMessage::abusive_message`] if it is franked, otherwise its
    /// `application_data` and acceptance time, unverified (decision
    /// mimid-1wgh.60).
    pub fn reported_message(&self) -> ReportedMessage {
        self.abusive_message().map_or_else(
            || {
                ReportedMessage::Unfranked(UnverifiedAbusiveMessage {
                    message_content: self.application_data.clone(),
                    accepted_timestamp: self.accepted_at,
                })
            },
            ReportedMessage::Franked,
        )
    }
}

/// A message for [`Agent::report_abuse`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReportedMessage {
    /// A franked message: a protocol-07 §5.9 `AbusiveMessage`, which the
    /// hub verifies.
    Franked(AbusiveMessage),
    /// A message without a frank, sent unverified in the report's
    /// `abuse_extensions` (INVENTED, NOT FROM SPEC; decision
    /// mimid-1wgh.60). Only a mimid hub reads it.
    Unfranked(UnverifiedAbusiveMessage),
}

impl ReportedMessage {
    /// The message's `application_data` as received.
    pub fn message_content(&self) -> &[u8] {
        match self {
            Self::Franked(message) => &message.message_content,
            Self::Unfranked(message) => &message.message_content,
        }
    }
}

/// How many part indices the subtree rooted at `part` occupies,
/// including `part` (content-10 §4.4).
fn subtree_len(part: &NestedPart) -> u32 {
    let mut len = 1u32;
    if let Part::Multi { parts, .. } = &part.part {
        for child in parts {
            len = len.saturating_add(subtree_len(child));
        }
    }
    len
}

/// The part itself, or the parts of a top-level `processAll` MultiPart.
fn top_level_parts(part: &NestedPart) -> impl Iterator<Item = &NestedPart> {
    let parts: &[NestedPart] = match &part.part {
        Part::Multi {
            part_semantics: PartSemantics::ProcessAll,
            parts,
        } => parts,
        _ => std::slice::from_ref(part),
    };
    parts.iter()
}

/// [`top_level_parts`] mutably.
fn top_level_parts_mut(part: &mut NestedPart) -> &mut [NestedPart] {
    let multi = matches!(
        &part.part,
        Part::Multi {
            part_semantics: PartSemantics::ProcessAll,
            ..
        }
    );
    if multi {
        if let Part::Multi { parts, .. } = &mut part.part {
            return parts;
        }
        unreachable!("the part was just checked to be a MultiPart");
    }
    std::slice::from_mut(part)
}

/// A file to send with [`Agent::send_message`].
#[derive(Clone, PartialEq, Eq)]
pub struct OutgoingAttachment {
    /// The file's content.
    pub content: Vec<u8>,
    /// Its media type.
    pub content_type: String,
    /// A suggested file name, or empty.
    pub filename: String,
}

impl std::fmt::Debug for OutgoingAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutgoingAttachment")
            .field("len", &self.content.len())
            .field("content_type", &self.content_type)
            .field("filename", &self.filename)
            .finish()
    }
}

/// An attachment encrypted and uploaded through the provider handle
/// ([`ProviderHandle::upload_attachment`]), to send with
/// [`Agent::send_uploaded_with`]: the ExternalPart that names it, with
/// its key. Its `Debug` shows neither the key nor the URL, which is the
/// only credential for the stored blob (binary-live-stream.md Section
/// 12.1).
#[derive(Clone, PartialEq, Eq)]
pub struct UploadedAttachment {
    pub(crate) part: ExternalPart,
}

impl From<ExternalPart> for UploadedAttachment {
    /// The part of an upload made earlier, reused as it is (bead
    /// mimid-1wgh.177.1.45): the bytes at its URL are the ciphertext of
    /// the same plaintext under the same key and nonce.
    fn from(part: ExternalPart) -> Self {
        Self { part }
    }
}

impl UploadedAttachment {
    /// The ExternalPart a receiver fetches and opens.
    #[must_use]
    pub fn part(&self) -> &ExternalPart {
        &self.part
    }
}

impl std::fmt::Debug for UploadedAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadedAttachment")
            .field("size", &self.part.size)
            .field("content_type", &self.part.content_type)
            .field("filename", &self.part.filename)
            .finish_non_exhaustive()
    }
}

/// The most octets of a reaction [`Agent::send_reaction`] sends, and that
/// a received one may have ([`ReceivedMessage::reactions`]): room for the
/// longest emoji sequences (a flag with tag characters is 28, the §5.3
/// health worker 17). INVENTED, NOT FROM SPEC.
pub const MAX_REACTION_LEN: usize = 64;

/// The content type of a reaction [`Agent::send_reaction`] sends: the
/// §5.3 example's.
const REACTION_CONTENT_TYPE: &str = "text/plain;charset=utf-8";

/// What a message to send carries besides its body
/// ([`Agent::send_message_with`], [`Agent::send_edit_with`]): its
/// mimi-content-10 §4.1 `topicId`, `expires` and `inReplyTo`, and
/// extensions beside `senderUri` and `roomUri` (§4.3). The default
/// carries none of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContentOptions {
    /// The media type of the text part, `None` for the `text/plain` of
    /// every message mimid sent before mimid could carry a mention. A
    /// Markdown part is `mimi_content::MARKDOWN_CONTENT_TYPE`
    /// (mimi-content-10 §5.4, §8.3). It is used for the text part of a
    /// send ([`Agent::send_text`], [`Agent::send_message_with`],
    /// [`Agent::send_uploaded_with`]) and of an edit
    /// ([`Agent::send_edit_with`]); never for a call signal's or a
    /// session's own parts.
    pub text_content_type: Option<String>,
    /// The message's `topicId` (mimi-content-10 §4.1, §5.11), empty for
    /// none. An edit carries the one of the message it edits (§9.3).
    pub topic_id: Vec<u8>,
    /// The message's `expires`.
    pub expires: Option<Expiration>,
    /// The message's `inReplyTo` (mimi-content-10 §4.1, §5.2): the
    /// message it replies to. An edit carries the one of the message it
    /// edits (§9.3: an edit changes only the NestedPart).
    pub in_reply_to: Option<MessageId>,
    /// Further extensions; keys 1 and 2 are refused by the encoder.
    pub extensions: BTreeMap<ExtensionKey, RawValue>,
    /// Sends a message with attachments as a MIMI media reaction
    /// (mimi-content-10 §5.3; draft-atwood-jmap-chat-mimi-00
    /// §Reactions): the text part, every media part and the root
    /// MultiPart (or the one part) carry disposition `reaction`. The
    /// default is false, which keeps the ordinary render/attachment
    /// dispositions.
    pub media_reaction: bool,
}

impl ContentOptions {
    /// Neither a text content type, `topicId`, `expires`, `inReplyTo`,
    /// a media reaction nor further extensions.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The one-part body of `text` of this message's text media type:
    /// `text_content_type`, or `text/plain;charset=utf-8` without it, the
    /// type every plain message has always had.
    fn text_part(&self, text: &str) -> Part {
        Part::Single {
            content_type: self
                .text_content_type
                .clone()
                .unwrap_or_else(|| TEXT_PLAIN.to_owned()),
            content: text.as_bytes().to_vec(),
        }
    }

    /// Sets `content`'s `topicId`, `expires` and `inReplyTo` and adds
    /// the extensions.
    fn apply(&self, content: &mut MimiContent) {
        content.topic_id.clone_from(&self.topic_id);
        content.expires = self.expires;
        content.in_reply_to = self.in_reply_to;
        content
            .mimi_extensions
            .other
            .extend(self.extensions.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
}

/// A message this agent sent: its MIMI message ID and the hub's
/// acceptance time in milliseconds (the SubmitMessageResponse's
/// `accepted_timestamp`, protocol-07 §5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent {
    /// The MIMI message ID (mimi-content-10 §3.3).
    pub message_id: MessageId,
    /// The hub's acceptance time, milliseconds since the epoch.
    pub accepted_at: u64,
}

/// What [`Agent::use_did_webvh_credential`] did with a log
/// (bead mimid-1wgh.4.81.28).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DidWebvhApplied {
    /// The version number of the log's last entry.
    pub version: u64,
    /// The log is the credential the agent already holds; nothing was
    /// done.
    pub unchanged: bool,
    /// The active rooms where this device committed the new credential.
    pub committed: Vec<String>,
    /// The active rooms where the Commit could not be built, so the
    /// credential was sent as an Update proposal for another member to
    /// commit (`Member::propose_credential_update`).
    pub proposed: Vec<String>,
    /// The active rooms where neither worked, with why. Each is also an
    /// [`Event::Problem`].
    pub failed: Vec<(String, String)>,
}

/// How [`Agent::offer_credential`] offered a new credential to a room.
enum Offered {
    Committed,
    Proposed,
}

/// The user a moderation operation acts on, in one room.
struct Target {
    /// Its index in the participant list.
    index: u32,
    /// Its role.
    role_index: u32,
    /// Its leaves in the group.
    leaves: Vec<u32>,
}

/// What [`Agent::join_own_rooms`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OwnRoomsJoined {
    /// The rooms joined by external Commit.
    pub joined: Vec<String>,
    /// The rooms not joined because of an error, with why.
    pub failed: Vec<(String, String)>,
    /// The rooms not this device's to join, with why: no device of the
    /// user accepted the room's invite, the server keeps no record of
    /// accepted rooms, the hub does not let the user in, the group holds
    /// no client of the user, or this device has a pending invite to the
    /// room. A room not accepted is looked at again at the next call; the
    /// others not until the agent is opened again.
    pub skipped: Vec<(String, String)>,
    /// The self room this call made ([`Agent::set_self_room_enabled`];
    /// docs/design/self-room.md §4.1), if it made one.
    pub self_room_created: Option<String>,
}

/// Why a room of [`Agent::join_own_rooms`] was not joined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotJoined {
    /// It may work later: tried again at the next call.
    Later,
    /// An error that will not pass.
    Never,
    /// Not this device's to join.
    Skip,
    /// A rejoin of a room whose tree no longer holds this device's leaf:
    /// it was removed in what it missed (decision mimid-1wgh.364).
    Removed {
        /// Another client of the user is still in the group.
        account_remains: bool,
    },
    /// A rejoin whose external Commit was refused: the room is out of
    /// sync with no group, and the refusal is reported
    /// (`Agent::rejoin_refused`; bead mimid-1wgh.138.23).
    RejoinRefused,
}

/// What this device joins a room as by external Commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JoinAs {
    /// A new client of a participant (room-policy-04 §8.1.1
    /// `canAddOwnClient`): a room of the user's own
    /// ([`Agent::join_own_rooms`]), or, with `rejoin`, one whose group
    /// fell behind ([`Agent::recover_gaps`]).
    OwnClient {
        /// The group this device has for the room is replaced.
        rejoin: bool,
    },
    /// A new client of a participant who has none in the group, because
    /// this device removed them all ([`Agent::rejoin_unplugged`]; §8.1.1
    /// `canAddOwnClient`).
    Unplugged,
    /// A new client of a participant, on the user's explicit request of
    /// this one room ([`Agent::join_open`]; §8.1.1 `canAddOwnClient`).
    /// The group need hold no client of the user: one whose clients were
    /// all kicked "is allowed to re-enter the room at any time"
    /// (room-policy-04 §2.1), and does so by asking, never by itself
    /// (decision mimid-1wgh.364; bead mimid-1wgh.138.26).
    Requested,
    /// A user not in the participant list, who adds itself to it in
    /// `role` (§8.1.1 `canOpenJoin`; [`Agent::join_open`]).
    Open {
        /// The target role, from role 0's entry from role 0.
        role: u32,
    },
}

/// What [`Agent::poll`] (and [`Agent::join`]'s replay of held messages)
/// found, for the caller to turn into its own objects.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A Welcome arrived; [`Agent::join`] with `number` accepts it.
    InviteArrived {
        /// The invite's number.
        number: u64,
    },
    /// A message (boxed: it is far larger than the other events).
    Message(Box<ReceivedMessage>),
    /// A message this device sent, which the hub accepted: its plaintext,
    /// as it would read had another member sent it, `sender` this user.
    /// Journaled in the transaction that ends its outbox entry (module
    /// `outbox`), so a caller that records sent messages gets it after a
    /// crash too; one that recorded it already skips it.
    Sent(Box<ReceivedMessage>),
    /// A message this device sent, which a send left queued
    /// ([`AgentError::Queued`]), was refused by the hub when the outbox
    /// sent it again: it will not be sent. An [`Event::Problem`] after it
    /// says why (bead mimid-7n7n.19). An edit, reaction or retraction
    /// queued and refused so is reported the same way, under its own
    /// message ID.
    Unsent {
        /// The room URI.
        room: String,
        /// The message's MIMI message ID.
        message_id: MessageId,
    },
    /// A Commit changed the room; `participants` is the participant list
    /// after it.
    MembersChanged {
        /// The room URI.
        room: String,
        /// The epoch after the Commit.
        epoch: u64,
        /// The participants' user URIs.
        participants: Vec<String>,
        /// The user URI of the Commit's sender: the user of the leaf that
        /// sent it, as that leaf named it before the Commit, or for an
        /// external Commit (RFC 9420 §12.4.3.2) the joiner; this user's
        /// own URI for a Commit of this device. The hub is never the
        /// committer: RFC 9420 §6.1 lets an external sender send only
        /// proposals, so a hub proposal is committed by a member, who is
        /// then the committer. `None` when not known: a leaf whose
        /// credential names no user, or an event journaled before the
        /// committer was recorded (bead mimid-cqof).
        committer: Option<String>,
    },
    /// A Commit changed the room's `room_metadata` (protocol-07 §7.6):
    /// its name, subject or another field. Follows the Commit's
    /// [`Event::MembersChanged`]; [`Agent::room_name`] and
    /// [`Agent::room_subject`] give the new values.
    RoomMetadataChanged {
        /// The room URI.
        room: String,
        /// The Commit's sender, as [`Event::MembersChanged`] names it.
        committer: Option<String>,
        /// The hub's acceptance time of the Commit, in milliseconds since
        /// the epoch (the FanoutMessage `timestamp`, protocol-07 §5.5, or
        /// the `accepted_timestamp` of this device's own Commit, §5.3).
        accepted_at: u64,
    },
    /// A Commit changed the room's access (docs/design/room-catalogue.md
    /// §7.2; decision mimid-1wgh.328, INVENTED, NOT FROM SPEC): whether
    /// its `base_room_policy` has `discoverable` true (room-policy-04 §5)
    /// or whether role 0 holds `canOpenJoin` (§8.1.1), or both. Reported
    /// for a Commit of any member, this device's included, and whatever
    /// implementation built it; follows the Commit's
    /// [`Event::MembersChanged`] and [`Event::RoomMetadataChanged`].
    RoomAccessChanged {
        /// The room URI.
        room: String,
        /// `discoverable` after the Commit ([`Agent::is_discoverable`]).
        discoverable: bool,
        /// Whether role 0 holds `canOpenJoin` after the Commit
        /// ([`Agent::is_open_join`]).
        open_join: bool,
        /// The Commit's sender, as [`Event::MembersChanged`] names its
        /// committer: the authenticated MLS sender, never a field of the
        /// update.
        by: Option<String>,
        /// The hub's acceptance time of the Commit (decision
        /// mimid-1wgh.342 item 4), as
        /// [`Event::RoomMetadataChanged`] has it.
        accepted_at: u64,
    },
    /// Another member proposed something (protocol-07 §3.5: a leave).
    Proposal {
        /// The room URI.
        room: String,
        /// The proposer's user URI, or `None` for an external sender.
        sender: Option<String>,
    },
    /// This user is out of the room.
    Left {
        /// The room URI.
        room: String,
    },
    /// The hub accepted the external Commit of an [`Agent::join_open`]:
    /// the room the user asked to join is joined (bead
    /// mimid-7n7n.41.20; INVENTED, NOT FROM SPEC). Follows the join's
    /// [`Event::MembersChanged`]. Reported whether the call saw the
    /// answer or a later [`Agent::receive`] did, after the call ended
    /// [`AgentError::UpdateQueued`] or the agent stopped; the outbox entry
    /// keeps that the join was requested, so a restart in between does
    /// not lose it. A refused join reports nothing of this kind.
    JoinOpenAccepted {
        /// The room URI.
        room: String,
    },
    /// draft-atwood-mls-didwebvh-credential-01 §Reference Identifiers: a
    /// leaf in a room presents another SCID for a contact than the one
    /// pinned for it, or a BasicCredential for a contact pinned to an SCID
    /// (decision mimid-1wgh.4.81.21). The draft's "MUST alert the user".
    /// The pin is kept.
    IdentityChanged {
        /// The room URI.
        room: String,
        /// The contact's user URI.
        user: String,
        /// The SCID pinned for the contact.
        pinned: String,
        /// The SCID the leaf presents, or `None` for a BasicCredential.
        presented: Option<String>,
    },
    /// RFC 9420 §5.3: a leaf in a room carries an `x509` credential whose
    /// chain does not validate against this agent's anchors now, because
    /// it expired since it was seen (decision mimid-1wgh.189) or never
    /// validated here (decision mimid-1wgh.190). The member stays; this
    /// tells the user, as [`Event::IdentityChanged`] does for `did_webvh`
    /// (module [`crate::x509`]). Repeated with every check while it lasts.
    CertificateUnverified {
        /// The room URI.
        room: String,
        /// The user URI the certificate presents (its one user URI SAN,
        /// decision mimid-1wgh.187), unverified; empty if it names none.
        user: String,
        /// The SHA-256 of the end-entity certificate's DER, lowercase hex.
        certificate: String,
        /// Whether the problem is that a certificate of the path expired.
        expired: bool,
        /// Why the chain does not validate, in English.
        problem: String,
    },
    /// A Commit that changed the `did_webvh` record removed a client of
    /// `user` because its leaf lacks the AppDataUpdate proposal type
    /// (mls-extensions-11 §4.7; decision mimid-1wgh.4.81.37; bead
    /// mimid-4lp4.4): its app could not take part in the update, and it
    /// can rejoin. Reported for Commits of other members and of this
    /// device, once per removed client.
    RemovedWithoutAppDataUpdate {
        /// The room URI.
        room: String,
        /// The removed client's user URI, empty if its leaf names none.
        user: String,
        /// The epoch the Commit made.
        epoch: u64,
    },
    /// Messages of `room` could not be delivered: the group missed
    /// Commits that the provider no longer has (deleted after its
    /// `messageRetention`, or by its operator; docs/design/binary-live-stream.md
    /// §6.6; decision mimid-1wgh.83), so the application messages
    /// between `from` and `to` (hub acceptance times, milliseconds since
    /// the UNIX epoch; `from` is `None` when nothing came before) are lost
    /// to this device. Reported once per gap, when the device has rejoined
    /// the room by external Commit, or failed to and left it as needing a
    /// new invite (with an [`Event::Problem`]).
    MessagesLost {
        /// The room URI.
        room: String,
        /// The last message taken in before the gap, if any.
        from: Option<u64>,
        /// The last message that could not be taken in.
        to: u64,
    },
    /// An item could not be handled; it is dropped. Polling goes on.
    Problem {
        /// The room, when known.
        room: Option<String>,
        /// What went wrong, with any causes beneath it.
        description: String,
    },
}

/// One of the user's clients as the server lists it: a signature key
/// bound to the account (docs/design/binary-live-stream.md §10).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Device {
    /// The Client record's id.
    pub id: String,
    /// The client's signature key (the SignaturePublicKey's octets).
    pub signature_key: Vec<u8>,
    /// Whether it is this device.
    pub this_device: bool,
}

/// What [`Agent::forget_device`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ForgottenDevice {
    /// The rooms the device's leaves were removed from, by Commit.
    pub removed_from: Vec<String>,
    /// The rooms where they could not be removed, and why.
    pub failed: Vec<(String, String)>,
}

/// What [`Agent::decline_invite`] did (decision mimid-1wgh.358).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Declined {
    /// The user leaves the room, as with [`Agent::leave`]: proposals that
    /// take the user off the participant list and every device of theirs
    /// out of the group (protocol-07 §3.5), which a client of another
    /// user commits.
    Leaving {
        /// The room URI.
        room: String,
        /// The proposals wait in the outbox for the provider, and leave
        /// at the next sync that reaches it.
        queued: bool,
    },
    /// The room is a fixed-membership room the user cannot leave
    /// (room-policy-04 §5): every device of theirs leaves the group, as
    /// with [`Agent::remove_own_clients`], and the participant list still
    /// names the user.
    Unplugging {
        /// The room URI.
        room: String,
        /// As for [`Declined::Leaving`].
        queued: bool,
    },
    /// Another device of the user accepted the room (decision
    /// mimid-1wgh.63), so the user stays in it on that device: only this
    /// device leaves the group, by a Remove of its own leaf
    /// (room-policy-04 §8.1.2 `canRemoveOwnClient`), which a client of
    /// another user commits. The participant list and the user's other
    /// devices do not change (bead mimid-1wgh.138.25).
    RemovingThisDevice {
        /// The room URI.
        room: String,
        /// As for [`Declined::Leaving`].
        queued: bool,
    },
    /// A Commit held for the room had removed this device already, so
    /// nothing was sent.
    Out {
        /// The room URI.
        room: String,
    },
    /// Only the invite here was dropped; nothing was sent. This device's
    /// leaf stays in the group, and the participant list still names the
    /// user.
    Kept {
        /// The room URI, when known.
        room: Option<String>,
        /// Why nothing was sent.
        why: NotSent,
    },
}

/// Why [`Agent::decline_invite`] sent nothing ([`Declined::Kept`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotSent {
    /// The Welcome could not be joined, so this device cannot send in the
    /// group; the error.
    Unusable(String),
    /// The provider or the hub refused the proposals (the room policy);
    /// the refusal.
    Refused(String),
}

/// What the transaction of [`Agent::decline_invite`] did.
enum JoinedDecline {
    /// The Welcome was refused after the MLS join (bead mimid-hehk.114),
    /// so there is no group to leave.
    Refused(Declined),
    /// The group was joined, and its leave is queued in the same
    /// transaction unless the result is [`DeclinedAfterJoin::Done`].
    Joined(DeclinedAfterJoin),
}

/// What to do after the transaction of [`Agent::decline_invite`] joined
/// the room.
enum DeclinedAfterJoin {
    /// Send the leave this transaction queued.
    Send { room: String, unplug: bool },
    /// Nothing to send: the answer is ready.
    Done(Declined),
}

/// The room an event is of, if any; [`Event::Problem`] counts as of none,
/// so that it is always delivered.
fn event_room(event: &Event) -> Option<&str> {
    match event {
        Event::Message(message) | Event::Sent(message) => Some(&message.room),
        Event::Unsent { room, .. }
        | Event::MembersChanged { room, .. }
        | Event::RoomMetadataChanged { room, .. }
        | Event::RoomAccessChanged { room, .. }
        | Event::Proposal { room, .. }
        | Event::Left { room }
        | Event::JoinOpenAccepted { room }
        | Event::IdentityChanged { room, .. }
        | Event::CertificateUnverified { room, .. }
        | Event::RemovedWithoutAppDataUpdate { room, .. }
        | Event::MessagesLost { room, .. } => Some(room),
        Event::InviteArrived { .. } | Event::Problem { .. } => None,
    }
}

/// One user's MIMI client: its MLS groups and the live stream to its
/// server. See the crate documentation.
pub struct Agent {
    /// The server URL configured, which a saved hello is of
    /// ([`crate::hello`]).
    server_url: String,
    me: String,
    /// The user this agent was opened for (docs/design/multi-user-agent.md
    /// §3): every per-user query of the database is made through it
    /// ([`Agent::db`]).
    tenant: crate::Tenant,
    identity: Identity,
    state: State,
    dir: StateDir,
    /// The database file's write gate (crate::write_gate; bead
    /// mimid-vc8m.9): every write of the agent's is made under a turn.
    gate: std::sync::Arc<crate::write_gate::WriteGate>,
    /// The provider client.
    provider: Provider,
    members: BTreeMap<String, Member>,
    /// [`AgentConfig::full_tree_hubs`], lowercase.
    full_tree_hubs: std::collections::BTreeSet<String>,
    /// Each sender domain's franking posture and the log of what they do
    /// ([`crate::peers`]; [`Agent::set_franking`]).
    peers: crate::peers::Peers,
    /// A room whose proposals from another member or the hub are stored
    /// and not yet committed ([`Agent::maybe_commit_waiting`]).
    deferred_commit: Option<String>,
    /// Per room with proposals waiting for another member's Commit, when
    /// this device commits them if nobody has (decision mimid-1wgh.214).
    /// In memory: after a restart the wait starts again.
    commit_waits: BTreeMap<String, CommitWait>,
    /// [`LEAVE_COMMIT_STAGGER`], shorter in tests
    /// ([`Agent::set_leave_commit_stagger`]).
    leave_commit_stagger: std::time::Duration,
    /// How long a legacy room stays in [`State::creating`] after its
    /// Room/create outbox entry is gone before it is given up against a
    /// freshly fetched Chat list with no bound Chat for it when it has no
    /// activity ([`DEFAULT_CREATING_EXPIRY`];
    /// [`Agent::set_creating_expiry`]). A retryable Room/create is not
    /// subject to this timer.
    creating_expiry: std::time::Duration,
    /// [`AgentConfig::did_webvh`].
    did_webvh: DidWebvhConfig,
    /// Rooms [`Agent::join_own_rooms`] does not try again until a restart
    /// (decision mimid-1wgh.61 item 5).
    not_joinable: std::collections::BTreeSet<String>,
    /// The account's Chats as last given to [`Agent::set_chats`] or fetched
    /// during a join pass, which [`Agent::join_known_own_rooms`] works
    /// from. In memory only.
    chats: Option<ChatList>,
    /// Whether [`Agent::chats`] was fetched for the current join pass,
    /// so it may take up a hosted room being created and expire a legacy
    /// creating room. One-shot: [`Agent::join_known_own_rooms`] consumes
    /// it, and the store's sync clears it before it conditionally
    /// supplies a new list. Joining, acceptance and self-room creation
    /// also use a cached list (bead mimid-hehk.269).
    chats_fresh: bool,
    /// The [`crate::PublishedKeyPackage::sequence`] of each KeyPackage
    /// recorded since the agent was opened ([`Agent::record_published`]),
    /// so a list asked for before it was answered does not drop it
    /// (bead mimid-1wgh.177.1.40, invariant I3). A KeyPackage not here
    /// was recorded before any list this agent can still be given. In
    /// memory only.
    key_package_sequences: BTreeMap<String, u64>,
    /// KeyPackages [`Agent::mint_key_packages`] gave whose publish got
    /// no answer ([`Agent::key_package_not_published`]): the provider may
    /// hold one, so its keys stay, and the next mint gives it again rather
    /// than a new one (bead mimid-hehk.176). In memory only.
    unsent_key_packages: Vec<Vec<u8>>,
    /// The KeyPackage the last mint gave again from `unsent_key_packages`,
    /// so a refusal of it is known for the refusal of a resend.
    resent_key_package: Option<Vec<u8>>,
    /// The `roomId` of each Chat a Message came from, `None` for a Chat
    /// without one (docs/design/binary-live-stream.md §8.1), so that
    /// a Welcome is known by the room it was stored for (bead
    /// mimid-6vsz). Read with Chat/get when a Message comes from a Chat
    /// not in it.
    chat_rooms: BTreeMap<String, Option<String>>,
    /// Events delivered since the last save, which the next save appends
    /// to the journal with the state.
    undelivered: Vec<Journaled>,
    /// The media secret of each room it has been asked for, for the epoch
    /// it was exported in (`crate::media`). In memory only: never
    /// written to the database, and dropped with the agent. mls-extensions-11
    /// §4.4's exporter can be read only once per epoch, so this is what
    /// makes [`Agent::media_secret`] answerable more than once.
    media_secrets: BTreeMap<String, MediaSecret>,
    /// [`Agent::fail_next`].
    #[cfg(feature = "fail-points")]
    fail_point: Option<FailPoint>,
    /// Test only: how many acknowledgements
    /// [`Agent::fail_acknowledge_after`] lets pass before
    /// [`FailPoint::Acknowledge`] fires.
    #[cfg(feature = "fail-points")]
    acknowledge_pass: usize,
    /// Test only: called after each whole delivery [`Agent::receive`]
    /// applies, with the turn held ([`Agent::after_each_delivery`]).
    #[cfg(feature = "fail-points")]
    delivery_hook: Option<DeliveryHook>,
    /// Test only: the whole deliveries [`Agent::receive`] has applied.
    #[cfg(feature = "fail-points")]
    deliveries: usize,
    /// Test only: the Welcomes [`Agent::invite_details`] has staged
    /// ([`Agent::welcome_stagings`]).
    #[cfg(feature = "fail-points")]
    welcome_stagings: usize,
    /// Test only: building a credential-update Commit fails, to exercise
    /// the fallback of [`Agent::use_did_webvh_credential`] through a real
    /// hub.
    #[cfg(test)]
    fail_credential_commits: bool,
    /// When [`Agent::receive`] last checked every room's `x509` leaves,
    /// in seconds since the UNIX epoch (module [`crate::x509`]). In memory
    /// only.
    x509_checked_at: u64,
    /// Each room's leaves and `x509` checks at its current epoch, from
    /// which a received message's sender binding is read (module
    /// [`crate::binding`]). In memory only.
    leaf_cache: LeafCache,
    /// What one staging of each pending invite's Welcome gave
    /// [`Agent::invite_details`], by invite number, with whether the
    /// invite had its ratchet tree then (bead mimid-hehk.9). In memory
    /// only.
    staged_invites: BTreeMap<u64, StagedInvite>,
    /// The users [`Agent::set_contacts`] last gave, normalized: those the
    /// user has shared a room with, as the caller's records keep them. In
    /// memory only; empty until set.
    contacts: BTreeSet<String>,
    /// [`Agent::binding_generation`]. In memory only.
    binding_generation: u64,
    /// [`Agent::set_self_room_enabled`]: the daemon's `[self_room]
    /// enabled`. In memory only; false until set.
    self_room_enabled: bool,
    /// [`Agent::messages_fetched`]. In memory only.
    messages_fetched: u64,
    /// Messages one `receive` fetched from the provider and a bounded
    /// [`Agent::receive_bounded`] has not handled yet, in the order they
    /// came. In memory only: a crash loses them, the position stays before
    /// them, and the next receive reads them again.
    pending: VecDeque<Fetched>,
    /// The provider position that covers `pending`, applied to
    /// [`State::message_state`] once they are all handled.
    pending_state: Option<String>,
    /// Per room whose outbox entry the provider answered `rateLimited`
    /// with a `retryAfter` the stream did not wait out, when its entries
    /// may be sent again ([`Agent::finish_outbox`];
    /// docs/design/binary-live-stream.md §5.6; bead mimid-xqh1). In
    /// memory only: after a restart the entries go at the first sync,
    /// and a provider still limiting answers `rateLimited` again.
    outbox_not_before: BTreeMap<String, tokio::time::Instant>,
    /// How many times in a row the self room could not be made, and when
    /// it may be tried again ([`SELF_ROOM_RETRY`], on the clock of
    /// [`Agent::now`]); none after it was made or before it was tried.
    // ponytail: in memory only, so a restart tries at once and starts
    // the wait over; one Room/create per restart is the ceiling. Keep
    // it in State if restarts ever come often enough to matter.
    self_room_retry: Option<(u32, tokio::time::Instant)>,
    /// Per room whose accepted Commit could not be merged, its automatic
    /// [`Agent::resync`] ([`RESYNC_RETRY`]). In memory only.
    resync_retries: BTreeMap<String, ResyncRetry>,
    /// What [`crate::backlog::BacklogReader`] reads of the agent's
    /// memory: the not-before times above and how often each outbox
    /// entry was sent again. Locked only to update or copy it.
    published: Arc<std::sync::Mutex<crate::backlog::Published>>,
    /// Test only: how far [`Agent::now`] is ahead of the runtime's clock
    /// ([`Agent::advance_clock`]).
    #[cfg(feature = "fail-points")]
    clock_ahead: std::time::Duration,
}

/// A room's automatic [`Agent::resync`] after its accepted Commit could
/// not be merged (bead mimid-hehk.272). The failure count and the next
/// try are in memory; the room's `auto_resync` mark is in the state, so
/// a restart starts the wait again from one minute.
#[derive(Debug, Clone)]
struct ResyncRetry {
    /// Failures in a row, including the accepted Commit's.
    failures: u32,
    /// The next try, on [`Agent::now`]'s clock.
    not_before: tokio::time::Instant,
    /// The out-of-sync mark this retry is for: another mark, or a manual
    /// resync's outcome, ends it.
    mark: (u64, String),
    /// Whether an [`Event::Problem`] has been delivered for this run of
    /// failures, so a persistent failure is reported once.
    told: bool,
}

/// A pending invite's Welcome as [`Agent::invite_details`] staged it.
#[derive(Debug)]
struct StagedInvite {
    /// Whether the invite had its ratchet tree when it was staged: a
    /// tree that arrives later ([`Agent::add_invite`]) is new input, so
    /// the Welcome is staged again.
    has_ratchet_tree: bool,
    details: WelcomeDetails,
}

/// Test only: a step of the agent that [`Agent::fail_next`] makes fail
/// (feature `fail-points`).
#[cfg(feature = "fail-points")]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FailPoint {
    /// After a server Message is handled (its MLS secrets consumed),
    /// before its events are written to the journal and the transaction
    /// commits.
    BeforeJournal,
    /// In [`Agent::acknowledge_in`], before the journal entries are
    /// removed in the caller's transaction; a receipt that names none
    /// passes.
    Acknowledge,
    /// After an outgoing message, Commit, proposals or external Commit is
    /// in the outbox, before it is sent: as a crash before the provider
    /// has it.
    BeforeSend,
    /// After the provider accepted an outgoing message, Commit, proposals,
    /// external Commit or Room/create, before its answer is handled: as a
    /// crash that loses the answer.
    AfterAccepted,
    /// In [`Agent::invite_details`], before the Welcome is staged: as a
    /// Welcome that cannot be read.
    ReadInvite,
    /// In [`Agent::join`], before the Welcome is used: as a Welcome that
    /// cannot be joined from, for good.
    JoinWelcome,
    /// In [`Agent::decline_invite`], after the transaction that joins the
    /// declined invite's group, and queues its leave, has committed,
    /// before the leave is sent: as a crash after the join's transaction
    /// (bead mimid-hehk.157).
    DeclineJoined,
    /// In [`Agent::host_room`]'s transaction, after the MLS group is
    /// created and before its first Commit: as a crash in the middle of
    /// building a new room's group.
    FirstCommit,
    /// In [`Agent::set_room_access`], the user's role is not checked: as
    /// an agent that does not check, so that the hub's refusal is seen.
    RoleCheck,
    /// In [`Agent::receive`], after this many whole deliveries of a batch
    /// are applied and before the next: the batch's transaction is
    /// rolled back whole and the call fails, as the process dying with
    /// the batch uncommitted (bead mimid-vc8m.9).
    BatchCrash(usize),
    /// In [`Agent::receive`], the delivery after this many whole
    /// deliveries of a batch fails before it is journaled: it is rolled
    /// back alone, and the ones before it commit (bead mimid-vc8m.9).
    BatchFailure(usize),
    /// In [`Agent::save_now`], before its write, after this many
    /// `save_now` calls since [`Agent::fail_next`] (0: the next one): as
    /// a database that cannot be written (bead mimid-hehk.190).
    Save(usize),
    /// The next message sent in a franked room leaves its `frank_aad`
    /// Safe AAD item out, as [`FailPoint::RoleCheck`] leaves out a
    /// check: not a failure here, but a peer whose agent does not frank,
    /// so that a hub configured to take it and the receiving agent's
    /// franking posture are seen (docs/design/peer-posture.md §4, §8).
    ///
    /// Nothing else in the repository sends an unfranked message into a
    /// franked room, which is why the posture's learn, pin and downgrade
    /// path had no end-to-end test (bead mimid-nako).
    NoFrankAad,
}

/// Test only: what [`Agent::after_each_delivery`] calls.
#[cfg(feature = "fail-points")]
#[doc(hidden)]
pub type DeliveryHook = Box<dyn FnMut(usize) + Send>;

/// Where [`Agent::handle_fetched`] stopped.
enum Fetching {
    /// At the end of the Messages.
    Done,
    /// After a batch it committed, at a cap or for a writer that waits:
    /// the caller waits for a new turn and calls again.
    Again,
    /// Where the proposals of the room named may make this agent commit
    /// them, with that many FanoutMessages of the current Message
    /// handled.
    Paused(String, usize),
}

/// A batch of deliveries ([`Agent::receive`]): the write gate's turn,
/// held while its one transaction is open, and what it has applied.
struct Batch {
    _turn: write_gate::Turn,
    deliveries: usize,
    octets: usize,
}

impl std::fmt::Debug for Agent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Agent")
            .field("user", &self.me)
            .field("rooms", &self.state.rooms.len())
            .finish_non_exhaustive()
    }
}

/// The `room_gap_found` line: a message for a later epoch than the
/// group's, rate limited to one line per window because a room member
/// can send any number of them (bead mimid-hehk.199).
fn log_room_gap(user: &str, room: &str, epoch: Option<u64>) {
    if let Some(suppressed) = Refusal::RoomGapFound.count() {
        tracing::info!(
            name: "room_gap_found",
            user = %user,
            room_id = %room,
            epoch,
            suppressed,
            "a message for a later epoch than the group's: Commits were missed"
        );
    }
}

/// How many Messages of `pending` one bounded receive handles: at most
/// `max_deliveries`, and at most `max_octets` of their bodies, except
/// that the first Message is always handled whole. Both limits are
/// raised to at least one.
fn bounded_take(pending: &VecDeque<Fetched>, max_deliveries: usize, max_octets: usize) -> usize {
    let max_deliveries = max_deliveries.max(1);
    let max_octets = max_octets.max(1);
    let mut take = 0;
    let mut octets = 0usize;
    for message in pending {
        if take >= max_deliveries {
            break;
        }
        let len = message.body.len();
        if take > 0 && octets.saturating_add(len) > max_octets {
            break;
        }
        take += 1;
        octets = octets.saturating_add(len);
    }
    take
}

/// What the consent records say about inviting one user to one room,
/// before the KeyMaterial request (decision mimid-1wgh.369).
enum InviteConsent {
    /// A matching room or any-room grant makes a request unnecessary.
    NotNeeded,
    /// An explicit revoke decides the invite without a request or a
    /// KeyMaterial/fetch.
    Refused(KeyMaterialUserCode),
    /// A request is pending, newly sent or already there.
    Pending { already_pending: bool },
    /// The request could not be delivered; keyMaterial is still tried.
    Failed(AgentError),
}

impl Agent {
    /// Takes the state directory's lock ([`crate::StateLock`]), connects
    /// to the server (the live stream's hello),
    /// checks that the server's account is `user_uri`'s, then opens the
    /// state (minting an identity on first use). Nothing is written to
    /// the directory before the server's account is checked.
    ///
    /// When the server cannot be reached ([`AgentError::Stream`]), the
    /// agent opens from the hello it saved on its last start that reached
    /// it (module `hello`; bead mimid-7n7n.18), with no connection yet,
    /// and is read-only until a sync reaches the provider
    /// ([`Agent::provider_reached`]). The first connection's hello is
    /// then checked for the user as at a start.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] if `user_uri` is not a user URI,
    /// [`AgentError::Locked`] if another agent holds the directory,
    /// [`AgentError::State`] if the state directory cannot be used, is
    /// another user's, holds a database of another schema version or the
    /// files of the older layout, [`AgentError::Database`] if its database
    /// fails, [`AgentError::StreamOff`] if the server does not serve the
    /// live stream, [`AgentError::WrongUser`] if the token is another
    /// user's, [`AgentError::CannotStartOffline`] if the server cannot be
    /// reached and there is no saved hello to open from (a first start)
    /// or it does not fit, and the other errors of the hello.
    pub async fn open(config: AgentConfig) -> Result<Self, AgentError> {
        Self::open_as(config, None, None).await
    }

    /// [`Agent::open`] for `tenant`, a user of the database whose row a
    /// caller has already made or read ([`crate::users`]), rather than the
    /// database's one user: built for that one [`crate::Tenant`], which it
    /// keeps (docs/design/multi-user-agent.md §3). The row's `user_uri`
    /// must be `config.user_uri`, and other users' rows in the database
    /// are left alone. The live-stream token is `config.token`; the row's
    /// is not changed.
    ///
    /// # Errors
    ///
    /// Those of [`Agent::open`], and [`AgentError::State`] if the database
    /// has no row of `tenant`'s or it is another user URI's.
    pub async fn open_for(config: AgentConfig, tenant: &crate::Tenant) -> Result<Self, AgentError> {
        Self::open_as(config, Some(tenant), None).await
    }

    /// [`Agent::open_for`] under `lock`, the state directory's lock the
    /// caller already holds ([`crate::StateLock::take_dir`]), rather than
    /// taking it: how one process opens several users' agents in one
    /// state directory, which has one lock (docs/design/multi-user-agent.md
    /// §5; bead mimid-vc8m.6). Each agent keeps a clone of `lock`.
    ///
    /// # Errors
    ///
    /// Those of [`Agent::open_for`], and [`AgentError::State`] if `lock`
    /// is not `config.state_dir`'s.
    pub async fn open_for_held(
        config: AgentConfig,
        tenant: &crate::Tenant,
        lock: Arc<crate::StateLock>,
    ) -> Result<Self, AgentError> {
        Self::open_as(config, Some(tenant), Some(lock)).await
    }

    async fn open_as(
        config: AgentConfig,
        tenant: Option<&crate::Tenant>,
        lock: Option<Arc<crate::StateLock>>,
    ) -> Result<Self, AgentError> {
        if user_uri_domain(&config.user_uri).is_none() {
            return Err(AgentError::Invalid(format!(
                "{} is not a mimi://<domain>/u/<id> user URI",
                config.user_uri
            )));
        }
        let tls = crate::ServerTls::new(&config.server_roots)?;
        let dir = match lock {
            Some(lock) => StateDir::open_held(&config.state_dir, config.world_access, lock)?,
            None => StateDir::open_with_access(&config.state_dir, config.world_access)?,
        };
        let provider = match Provider::open(&config.server_url, &config.token, &tls).await {
            Ok(provider) => provider,
            // Bead mimid-7n7n.18 (Mark, 2026-12-02; decision
            // mimid-1wgh.211): out of reach, the agent opens from the
            // hello it saved, read-only until the provider is reached. A
            // provider that answered and refused (a revoked token, no
            // live stream) is not out of reach.
            Err(cause @ AgentError::Stream { .. }) => {
                let saved = dir.saved_hello(&config.user_uri)?;
                let saved = match SavedHello::usable(
                    saved.as_ref(),
                    &config.server_url,
                    &config.user_uri,
                ) {
                    Ok(saved) => saved,
                    Err(reason) => {
                        return Err(AgentError::CannotStartOffline {
                            cause: Box::new(cause),
                            reason,
                        });
                    }
                };
                tracing::warn!(
                    name: "agent_offline_start",
                    error = &cause as &dyn std::error::Error,
                    "the provider cannot be reached; starting from the saved ProviderHello, \
                     read-only until it is reached"
                );
                Provider::offline(&config.server_url, &config.token, &saved, &tls)?
            }
            Err(error) => return Err(error),
        };
        // docs/design/purple-mimi.md §7.2: another user's token would run
        // that user's rooms under this state. At an offline start this is
        // the saved hello's user, which `SavedHello::usable` checked; the
        // first connection's hello is checked by the stream.
        if normalized_uri(&provider.user_uri()) != normalized_uri(&config.user_uri) {
            let error = AgentError::WrongUser {
                configured: config.user_uri.clone(),
                provider: provider.user_uri(),
            };
            provider.close().await;
            return Err(error);
        }
        let whose = match tenant {
            Some(tenant) => crate::state::Whose::Tenant(tenant),
            None => crate::state::Whose::Single {
                live_token: &config.token,
            },
        };
        // The schema, OpenMLS's migrations, a new identity and the peer
        // table are written under one turn, waited for without blocking.
        let gate = dir.gate();
        let turn = gate.turn().await;
        let (identity, state, tenant) =
            dir.load_or_create(&config.user_uri, whose, &config.did_webvh)?;
        let peers = crate::peers::Peers::open(tenant.on(identity.store().connection()))
            .map_err(|e| dir.refused(e))?;
        drop(turn);
        provider.restore_sent(&state.sent);
        let mut agent = Self {
            gate,
            me: config.user_uri,
            tenant,
            server_url: config.server_url.clone(),
            identity,
            state,
            dir,
            provider,
            members: BTreeMap::new(),
            media_secrets: BTreeMap::new(),
            full_tree_hubs: config
                .full_tree_hubs
                .iter()
                .map(|d| d.to_ascii_lowercase())
                .collect(),
            peers,
            deferred_commit: None,
            commit_waits: BTreeMap::new(),
            leave_commit_stagger: LEAVE_COMMIT_STAGGER,
            creating_expiry: DEFAULT_CREATING_EXPIRY,
            did_webvh: config.did_webvh.clone(),
            not_joinable: std::collections::BTreeSet::new(),
            chats: None,
            chats_fresh: false,
            key_package_sequences: BTreeMap::new(),
            unsent_key_packages: Vec::new(),
            resent_key_package: None,
            chat_rooms: BTreeMap::new(),
            undelivered: Vec::new(),
            messages_fetched: 0,
            pending: VecDeque::new(),
            pending_state: None,
            #[cfg(feature = "fail-points")]
            fail_point: None,
            #[cfg(feature = "fail-points")]
            acknowledge_pass: 0,
            #[cfg(feature = "fail-points")]
            delivery_hook: None,
            #[cfg(feature = "fail-points")]
            deliveries: 0,
            #[cfg(feature = "fail-points")]
            welcome_stagings: 0,
            #[cfg(test)]
            fail_credential_commits: false,
            x509_checked_at: 0,
            leaf_cache: LeafCache::default(),
            staged_invites: BTreeMap::new(),
            contacts: BTreeSet::new(),
            binding_generation: 0,
            self_room_enabled: false,
            outbox_not_before: BTreeMap::new(),
            self_room_retry: None,
            resync_retries: BTreeMap::new(),
            published: Arc::default(),
            #[cfg(feature = "fail-points")]
            clock_ahead: std::time::Duration::ZERO,
        };
        agent.load_members();
        agent.resume_resyncs();
        agent.learn_welcome_groups();
        agent.transaction(Self::sweep_unnamed_groups).await?;
        agent.save_hello().await?;
        if let Some(path) = config.did_webvh.log_file.as_deref() {
            let credential = read_did_webvh_files(path, config.did_webvh.witness_file.as_deref())?;
            // A file older than the log the agent holds (one handed to the
            // running agent since, bead mimid-1wgh.4.81.28) is not an
            // error at start: the agent keeps the newer one.
            let older = match (
                agent.identity.did_webvh_log(),
                mimi_mls::mls_didwebvh::verify_credential(&credential),
            ) {
                (Some(current), Ok(file)) => {
                    file.is_prefix_of(current)
                        && file.head_version_number() < current.head_version_number()
                }
                _ => false,
            };
            if older {
                tracing::warn!(
                    name: "did_webvh_log_file_older",
                    "the did_webvh log file is older than the log the agent holds; keeping that"
                );
            } else {
                agent.use_did_webvh_credential(credential).await?;
            }
        }
        Ok(agent)
    }

    /// Loads the MLS group of every room the state names and this user
    /// has not left; a group that cannot be loaded is an
    /// [`Event::Problem`].
    fn load_members(&mut self) {
        self.members.clear();
        let rooms: Vec<(String, Room)> = self
            .state
            .rooms
            .iter()
            .filter(|(_, room)| room.status != RoomStatus::Left)
            .map(|(uri, room)| (uri.clone(), room.clone()))
            .collect();
        for (uri, room) in rooms {
            let group_id = self
                .state
                .group_rooms
                .iter()
                .find(|(_, r)| **r == uri)
                .and_then(|(hex_id, _)| hex::decode(hex_id).ok())
                .unwrap_or_else(|| uri.as_bytes().to_vec());
            match Member::load(&self.identity, &group_id) {
                Ok(mut member) => {
                    if let Some((epoch, reason)) = room.out_of_sync {
                        member.restore_out_of_sync(OutOfSync::new(epoch, reason));
                    }
                    self.members.insert(uri, member);
                }
                // A room whose rejoin was refused has no group, and waits
                // for Agent::resync as it is (Agent::rejoin_refused); that
                // is reported when it happens, not at every start.
                Err(e) if room.out_of_sync.is_some() => tracing::info!(
                    name: "out_of_sync_room_without_group",
                    room_id = uri.as_str(),
                    error = &e as &dyn std::error::Error,
                    "a room marked out of sync has no group to load; it waits for a resync"
                ),
                Err(e) => self.deliver(vec![Event::Problem {
                    room: Some(uri.clone()),
                    description: format!("cannot reload the MLS group: {}", with_causes(&e)),
                }]),
            }
        }
    }

    /// Deletes, once at open, the state of every MLS group of this user
    /// that nothing of the agent's names (bead mimid-hehk.107): no room,
    /// past or present (`group_rooms`, and a room's URI, the group ID of
    /// a state from before `group_rooms`), no Room/create waiting for its
    /// answer (`creating`), no external Commit or Room/create in the outbox,
    /// no pending invite or Welcome. Such a group is never read again: a failed
    /// Room/create left one behind before this bead, at every sync. A
    /// group that cannot be loaded is left as it is, and nothing is
    /// deleted if any record naming a group cannot be read.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the outbox cannot be read, and
    /// [`AgentError::Mls`] if the groups cannot be listed.
    fn sweep_unnamed_groups(&mut self) -> Result<(), AgentError> {
        let stored = self
            .identity
            .store()
            .group_ids()
            .map_err(|e| AgentError::mls("listing the stored groups", e))?;
        if stored.is_empty() {
            return Ok(());
        }
        let outbox =
            outbox::all(self.db()).map_err(|e| self.dir.database_error("reading the outbox", e))?;
        let hex_named = self
            .state
            .group_rooms
            .keys()
            .chain(self.state.creating.values())
            .chain(outbox.iter().filter_map(|entry| match &entry.finish {
                Some(outbox::Finish::Join { group_id, .. })
                | Some(outbox::Finish::CreateRoom { group_id }) => Some(group_id),
                _ => None,
            }))
            .map(hex::decode)
            .collect::<Result<Vec<_>, _>>();
        let Ok(mut named) = hex_named.map(std::collections::BTreeSet::from_iter) else {
            tracing::warn!(
                name: "group_sweep_skipped",
                "a record naming an MLS group is not hex; no group is deleted"
            );
            return Ok(());
        };
        named.extend(self.state.rooms.keys().map(|room| room.as_bytes().to_vec()));
        named.extend(
            self.members
                .values()
                .map(|member| member.group_id().to_vec()),
        );
        // ponytail: an invite holds no group until it is joined, which
        // records the room in the same transaction; named anyway.
        named.extend(self.invited_groups());
        let mut deleted = 0_usize;
        for group_id in stored.into_iter().filter(|id| !named.contains(id)) {
            match Member::load(&self.identity, &group_id) {
                Ok(member) => {
                    forget_group(&self.identity, member, &self.me, None);
                    deleted += 1;
                }
                Err(error) => tracing::warn!(
                    name: "unnamed_group_kept",
                    error = &error as &dyn std::error::Error,
                    "an MLS group nothing names cannot be loaded; it is kept"
                ),
            }
        }
        if deleted > 0 {
            tracing::info!(
                name: "unnamed_groups_deleted",
                count = deleted,
                "deleted the state of MLS groups nothing names"
            );
        }
        Ok(())
    }

    /// The state directory's lock, held as long as this agent and every
    /// clone of the returned handle. A caller that keeps its own
    /// connection to [`Agent::database_path`] holds a clone until that
    /// connection is closed, so the lock is released last
    /// (docs/design/purple-mimi.md §6.2). [`crate::StateLock::intact`]
    /// tells whether the lock file was replaced under it (§6.5), and
    /// [`crate::StateLock::release`] lets a caller that has stopped free
    /// the directory without waiting for the last clone to drop.
    #[must_use]
    pub fn state_lock(&self) -> Arc<crate::StateLock> {
        Arc::clone(self.dir.lock())
    }

    /// Ends the connection to the server: on the live stream, closes it
    /// and waits for its reader and writer tasks to end, so nothing more
    /// arrives for this agent (docs/design/purple-mimi.md §6.4). Every
    /// later call that needs the stream fails. The state is saved as it
    /// is after each operation; dropping the agent after this releases
    /// the state directory.
    pub async fn close(&mut self) {
        self.provider.close().await;
        tracing::debug!("the agent's connection to its server is closed");
    }

    /// Whether the agent has reached its provider since it opened. Not
    /// yet when it opened from its saved hello with the provider out of
    /// reach (bead mimid-7n7n.18): until then it is read-only. Reads of
    /// the local state work; a message sent is queued in the outbox
    /// ([`AgentError::Queued`]) and leaves at the first sync that
    /// reaches the provider; what changes a group or needs an answer
    /// from the provider first is refused with
    /// [`AgentError::NotReached`].
    #[must_use]
    pub fn provider_reached(&self) -> bool {
        self.provider.reached()
    }

    /// How many Messages [`Agent::receive`] has fetched from the provider
    /// since the agent was opened, whatever they held (an application
    /// message, a Commit, a Welcome) and whether or not they were handled
    /// already. A caller compares two readings to tell whether the
    /// receives between them read anything. In memory only.
    #[must_use]
    pub fn messages_fetched(&self) -> u64 {
        self.messages_fetched
    }

    /// [`AgentError::NotReached`] for `what` while the provider has not
    /// been reached since an offline start ([`Agent::provider_reached`]).
    /// A group's state there may be days behind its hub: a Commit or
    /// proposal built on it, or a join, waits until the agent has caught
    /// up rather than sit in the outbox on a stale epoch.
    fn require_provider(&self, what: &str) -> Result<(), AgentError> {
        if self.provider.reached() {
            Ok(())
        } else {
            Err(AgentError::NotReached {
                what: what.to_owned(),
            })
        }
    }

    /// Keeps what the provider's hello says in the state, for the next
    /// start with the provider out of reach ([`crate::hello`]), when it
    /// differs from what is kept. Nothing before the provider is reached:
    /// until then the stream's hello is the saved one.
    async fn save_hello(&mut self) -> Result<(), AgentError> {
        if !self.provider.reached() {
            return Ok(());
        }
        let hello = Some(self.provider.saved_hello(&self.server_url).to_value());
        if self.state.provider_hello != hello {
            self.state.provider_hello = hello;
            self.save_now().await?;
        }
        Ok(())
    }

    /// Declines pending invite `number` (decision mimid-1wgh.358): the
    /// user leaves the room the inviter's Commit added them to, as
    /// draft-ietf-mimi-arch-03 §2 has it ("can accept (join) or reject
    /// (leave)"). The invite is no longer pending, and its Welcome is not
    /// taken again if the server delivers it again; a later invite to the
    /// room is a new Welcome.
    ///
    /// This device joins the group from the Welcome without showing it:
    /// the messages held for the room are read only to reach its current
    /// epoch, no event of the room is delivered, [`Agent::rooms`] does
    /// not list it, and the user's acceptance is not recorded. It then
    /// sends the proposals [`Agent::leave`] sends, or, in a
    /// fixed-membership room the user cannot leave (room-policy-04 §5),
    /// those of [`Agent::remove_own_clients`]; a client of another user
    /// commits them (decision mimid-1wgh.214), and the other members see
    /// it as a leave or an unplug. The join and the queueing of those
    /// proposals are one transaction of the agent's database (bead
    /// mimid-hehk.157), so a crash after the join cannot leave the room
    /// joined with no leave to send: the next [`Agent::receive`] sends
    /// the queued proposals. When a device of the user accepted the
    /// room already (the account's Chats as last listed; decision
    /// mimid-1wgh.63), the user stays in it on that device: this device
    /// sends a Remove of its own leaf only (room-policy-04 §8.1.2
    /// `canRemoveOwnClient`; [`Declined::RemovingThisDevice`]; bead
    /// mimid-1wgh.138.25), the other members see one device of the user's
    /// go, and no unplug is recorded, so [`Agent::rejoin_unplugged`] does
    /// not bring it back.
    ///
    /// Nothing is sent, and only the invite here is dropped
    /// ([`Declined::Kept`]), when the Welcome cannot be joined or is
    /// refused as [`Agent::join`] refuses it, and when
    /// the provider or the hub refuses the proposals (a room whose roles
    /// lack the capability); then this device's leaf stays in the group
    /// and the participant list still names the user.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchInvite`], [`AgentError::NotReached`] while the
    /// provider has not been reached since an offline start (the invite
    /// stays pending), and the errors of saving the state.
    pub async fn decline_invite(&mut self, number: u64) -> Result<Declined, AgentError> {
        let chat_room = self
            .state
            .invites
            .iter()
            .find(|i| i.number == number)
            .ok_or(AgentError::NoSuchInvite(number))?
            .room
            .clone();
        // Leaving would take the user out of a room another device of
        // theirs accepted and still has a bound Chat for, so only this
        // device goes (INVENTED, NOT FROM SPEC; decision mimid-1wgh.358
        // as revised, bead mimid-1wgh.138.25).
        let accepted = chat_room.as_deref().is_some_and(|room| {
            self.chats.as_ref().is_some_and(|chats| {
                chats
                    .all()
                    .iter()
                    .any(|c| c.room == room && c.bound && c.accepted)
            })
        });
        self.require_provider("declining an invite")?;
        // One transaction: the join and the leave it makes are durable
        // together, so a crash cannot leave an Active room the user
        // declined with no leave in the outbox (bead mimid-hehk.157).
        let refused_room = chat_room.clone();
        let joined = self
            .transaction(|agent| {
                match agent.join_now(number, true)? {
                    Ok(room) => {
                        tracing::info!(
                            name: "invite_declining",
                            number,
                            room_id = room.as_str(),
                            "joined a declined invite's group to leave it"
                        );
                        Ok(JoinedDecline::Joined(
                            agent.queue_declined_leave(room, accepted)?,
                        ))
                    }
                    // Refused (bead mimid-hehk.114): the invite is
                    // dropped already.
                    Err(why) => Ok(JoinedDecline::Refused(Declined::Kept {
                        room: refused_room,
                        why: NotSent::Unusable(why),
                    })),
                }
            })
            .await;
        // A failed join is rolled back whole; the invite is dropped after.
        let joined = match joined {
            Ok(joined) => joined,
            Err(
                error @ (AgentError::Mls { .. }
                | AgentError::Encoding { .. }
                | AgentError::Invalid(_)),
            ) => {
                self.transaction(|agent| agent.drop_invite(number)).await?;
                return Ok(Declined::Kept {
                    room: chat_room,
                    why: NotSent::Unusable(with_causes(&error)),
                });
            }
            Err(error) => return Err(error),
        };
        let after = match joined {
            JoinedDecline::Refused(done) => return Ok(done),
            JoinedDecline::Joined(after) => after,
        };
        #[cfg(feature = "fail-points")]
        self.fail_at(FailPoint::DeclineJoined)?;
        let (room, unplug) = match after {
            DeclinedAfterJoin::Done(done) => return Ok(done),
            DeclinedAfterJoin::Send { room, unplug } => (room, unplug),
        };
        let sent = if accepted {
            self.remove_clients(&room, outbox::Finish::RemoveThisClient, true)
                .await
        } else if unplug {
            self.remove_own_clients(&room).await
        } else {
            self.leave(&room).await
        };
        let queued = match sent {
            Ok(()) => false,
            Err(AgentError::UpdateQueued { .. }) => true,
            // Sent, and waiting for an answer in the outbox: queued too.
            Err(_) if self.waiting_departure(&room)?.is_some() => true,
            Err(error) => {
                self.transaction(|agent| {
                    agent.finish_leaving(&room)?;
                    agent.save()
                })
                .await?;
                return Ok(Declined::Kept {
                    room: Some(room),
                    why: NotSent::Refused(with_causes(&error)),
                });
            }
        };
        Ok(if accepted {
            Declined::RemovingThisDevice { room, queued }
        } else if unplug {
            Declined::Unplugging { room, queued }
        } else {
            Declined::Leaving { room, queued }
        })
    }

    /// Inside the transaction that joined a declined invite's room:
    /// queues the leave (or the unplug, or the removal of this device's
    /// own leaf) in that same transaction, so the join cannot be durable
    /// without it (bead mimid-hehk.157). `accepted` is whether another
    /// device of the user accepted the room.
    ///
    /// A refusal that sends nothing drops the group here, in this
    /// transaction too, and is [`Declined::Kept`]; a Commit that already
    /// removed this device is [`Declined::Out`].
    fn queue_declined_leave(
        &mut self,
        room: String,
        accepted: bool,
    ) -> Result<DeclinedAfterJoin, AgentError> {
        // A Commit held for the room may have removed this device already.
        if self.state.rooms.get(&room).map(|r| r.status) != Some(RoomStatus::Active) {
            return Ok(DeclinedAfterJoin::Done(Declined::Out { room }));
        }
        let list = participants(self.member(&room)?)?;
        let alone = list.len() <= 1;
        let unplug = !accepted && !alone && self.is_fixed_membership(&room)?;
        // A leave of an earlier join of this room may still be waiting.
        // It is sent (or reported) as before, never queued twice.
        if self.waiting_departure(&room)?.is_some() {
            return Ok(DeclinedAfterJoin::Send { room, unplug });
        }
        let (finish, index, siblings) = if accepted {
            (outbox::Finish::RemoveThisClient, None, false)
        } else if unplug {
            (outbox::Finish::RemoveOwnClients, None, true)
        } else {
            let index = list
                .iter()
                .position(|u| *u == self.me)
                .ok_or_else(|| AgentError::Invalid(format!("not in {room}'s participant list")))
                .and_then(|index| {
                    u32::try_from(index)
                        .map_err(|_| AgentError::Invalid("participant index".to_owned()))
                });
            let index = match index {
                Ok(index) => Some(index),
                Err(error) => return self.decline_kept(room, error),
            };
            (outbox::Finish::Leave { alone }, index, true)
        };
        // RFC 9420 §12.2: no client of this user can commit the Removes,
        // so a client of another user must be there to (room-policy-04
        // §8.1.2). As `remove_clients` refuses it.
        if accepted || unplug {
            match self.has_other_users_client(&room) {
                Ok(true) => {}
                Ok(false) => {
                    let error = AgentError::Invalid(format!(
                        "no client of another user is in {room} to commit the removal of yours"
                    ));
                    return self.decline_kept(room, error);
                }
                Err(error) => return self.decline_kept(room, error),
            }
        }
        let request = match self.leave_request(&room, index, siblings) {
            Ok(request) => request,
            Err(error) => return self.decline_kept(room, error),
        };
        match self.queue_update(&room, outbox::Kind::Proposals, &request, Some(&finish)) {
            Ok(_) => Ok(DeclinedAfterJoin::Send { room, unplug }),
            Err(error) => self.decline_kept(room, error),
        }
    }

    /// Inside [`Agent::queue_declined_leave`]'s transaction: drops the
    /// joined group locally and answers [`Declined::Kept`] with `error`,
    /// as a leave or removal the provider or hub refused does (decision
    /// mimid-1wgh.358).
    fn decline_kept(
        &mut self,
        room: String,
        error: AgentError,
    ) -> Result<DeclinedAfterJoin, AgentError> {
        self.finish_leaving(&room)?;
        Ok(DeclinedAfterJoin::Done(Declined::Kept {
            room: Some(room),
            why: NotSent::Refused(with_causes(&error)),
        }))
    }

    /// Inside a transaction: pending invite `number` is no longer
    /// pending, and its Welcome is not taken again; nothing is sent.
    fn drop_invite(&mut self, number: u64) -> Result<(), AgentError> {
        let index = self
            .state
            .invites
            .iter()
            .position(|i| i.number == number)
            .ok_or(AgentError::NoSuchInvite(number))?;
        let welcome = self
            .invite_material(number)
            .ok()
            .map(|(welcome, _)| welcome);
        let declined = self.state.invites.remove(index);
        self.drop_held_of_welcome(welcome.as_deref());
        self.state.consume_welcome(declined.digest);
        self.save()?;
        tracing::info!(
            name: "invite_dropped",
            number,
            "a declined invite was dropped here only"
        );
        Ok(())
    }

    /// Inside a transaction: pending invite `number`, whose Welcome
    /// failed staging for good with `why`, is no longer pending, its
    /// Welcome is not taken again, and the user is told; nothing is sent
    /// (bead mimid-hehk.279). Its place under [`MAX_PENDING_INVITES`]
    /// is free again.
    ///
    /// [`MAX_PENDING_INVITES`]: crate::state::MAX_PENDING_INVITES
    fn discard_invite(&mut self, number: u64, why: &MemberError) -> Result<(), AgentError> {
        let index = self
            .state
            .invites
            .iter()
            .position(|i| i.number == number)
            .ok_or(AgentError::NoSuchInvite(number))?;
        let welcome = self
            .invite_material(number)
            .ok()
            .map(|(welcome, _)| welcome);
        let discarded = self.state.invites.remove(index);
        self.drop_held_of_welcome(welcome.as_deref());
        self.state.consume_welcome(discarded.digest);
        // The whole chain: MemberError::Join alone says only "cannot
        // join the group".
        let why = with_causes(why);
        tracing::warn!(
            name: "agent_invite_discarded",
            number,
            error = %why,
            "a pending invite's Welcome failed staging for good; the invite was discarded"
        );
        self.deliver(vec![Event::Problem {
            room: discarded.room,
            description: format!("an invite could not be verified and was discarded: {why}"),
        }]);
        self.save()
    }

    /// Inside a transaction, for `welcome` (the MLSMessage, or `None`
    /// when it could not be read), a Welcome no longer kept as an invite
    /// or waiting for its tree: drops the messages held for its group,
    /// which no join will replay, unless another Welcome kept is for the
    /// same group (bead mimid-hehk.284). A Welcome this device cannot
    /// open names no group; then the held messages are only held to the
    /// smaller budget ([`crate::state::State::trim_held`]). The other
    /// Welcomes are read from their rows for it (bead mimid-hehk.319).
    fn drop_held_of_welcome(&mut self, welcome: Option<&[u8]>) {
        let Some(group_id) = welcome.and_then(|welcome| {
            Member::welcome_group(&self.identity, welcome)
                .ok()
                .map(|group| group.group_id)
        }) else {
            self.state.trim_held();
            return;
        };
        if self.invited_groups().contains(&group_id) {
            self.state.trim_held();
        } else {
            self.state.drop_held(&held_keys(&group_id));
        }
    }

    /// Whether `room` is one this device joined only to leave it, because
    /// the user declined its invite ([`Agent::decline_invite`]).
    fn is_declining(&self, room: &str) -> bool {
        self.state.declining.iter().any(|r| r == room)
    }

    /// The agent's database, `mimid.sqlite` in the state directory
    /// ([`crate::DATABASE_FILE`]): OpenMLS's state, the agent's state and
    /// the delivery journal. A caller may keep its own tables there, on a
    /// connection of its own, and acknowledge in the transaction that
    /// stores what it received ([`Agent::acknowledge_in`]).
    #[must_use]
    pub fn database_path(&self) -> &Path {
        self.dir.path()
    }

    /// The write gate of the agent's database
    /// ([`crate::write_gate::WriteGate`]): a caller writing to the file
    /// on a connection of its own waits for a turn at it
    /// ([`crate::write_gate::WriteGate::turn`]) before it writes.
    #[must_use]
    pub fn write_gate(&self) -> &Arc<crate::write_gate::WriteGate> {
        &self.gate
    }

    /// The user this agent was opened for ([`crate::Tenant`]): what a
    /// caller that keeps per-user rows in the agent's database
    /// ([`Agent::database_path`]) opens them with.
    #[must_use]
    pub fn tenant(&self) -> &crate::Tenant {
        &self.tenant
    }

    /// The user's row in the database's `users` table
    /// ([`Agent::tenant`]'s).
    #[must_use]
    pub fn user_id(&self) -> crate::UserId {
        self.tenant.user_id()
    }

    /// This device's Ed25519 signature public key: what the user's
    /// controller lists as an authorized key in the did:webvh log to give
    /// this device a `did_webvh` credential (draft-atwood-mls-didwebvh-
    /// credential-01 §Adding a Device, step 1).
    pub fn signature_public_key(&self) -> &[u8] {
        self.identity.signature_public_key()
    }

    /// The SCID of this device's `did_webvh` credential, or `None` with a
    /// BasicCredential.
    pub fn did_webvh_scid(&self) -> Option<&str> {
        self.identity.did_webvh_log().map(|log| log.scid())
    }

    /// The code points under which this device reads `did_webvh` leaves:
    /// its credential's, else those of `DidWebvhConfig::code_points` when
    /// `support` is on, or `None` for a BasicCredential identity without
    /// support, which reads no leaf's SCID or DID ([`Agent::clients`]).
    /// A caller that keeps [`Agent::clients`] keys it by this as well.
    pub fn did_webvh_code_points(&self) -> Option<mimi_mls::mls_didwebvh::CodePoints> {
        self.identity.did_webvh_code_points()
    }

    /// The SCID pinned for `user` (draft-atwood-mls-didwebvh-credential-01
    /// §Reference Identifiers), if any.
    pub fn pinned_scid(&self, user: &str) -> Option<&str> {
        self.state
            .pinned_scids
            .get(normalized_uri(user).as_ref())
            .map(String::as_str)
    }

    /// The SCID `user` last presented against its pin, in a room or in a
    /// refused invite, and not accepted yet: what
    /// [`Agent::accept_identity`] can re-pin to
    /// (docs/design/identity-trust.md §4.2).
    pub fn presented_scid(&self, user: &str) -> Option<&str> {
        self.state.presented_scid(normalized_uri(user).as_ref())
    }

    /// Accepts a changed `did_webvh` identity for contact `user`
    /// (docs/design/identity-trust.md §4.3; decision mimid-1wgh.210).
    /// INVENTED, NOT FROM SPEC: draft-atwood-mls-didwebvh-credential-01
    /// §Reference Identifiers says to alert the user to a change, not how
    /// the user answers.
    ///
    /// - `Some(scid)` pins `user` to `scid`, which must be the SCID
    ///   [`Agent::presented_scid`] names for `user` or one a leaf of
    ///   `user`'s presents in a room this agent is in, so no one can pin
    ///   an SCID nobody presented.
    /// - `None` is the downgrade: the pin is removed, so a BasicCredential
    ///   device of `user`'s can be added and its leaves are no longer
    ///   reported as a change. That is the provider impersonation the pin
    ///   guards against (decision mimid-1wgh.4.81.21); the caller warns
    ///   the user, and [`IdentityAccepted::is_downgrade`] says when to.
    ///
    /// The SCID kept as presented is forgotten, and the state is saved.
    /// It records that the user said yes, not that anyone compared
    /// anything.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] for an SCID `user` has not presented, for
    /// a downgrade of a user with no pin, or for the agent's own user;
    /// a database error if the state cannot be saved.
    pub async fn accept_identity(
        &mut self,
        user: &str,
        presented: Option<&str>,
    ) -> Result<IdentityAccepted, AgentError> {
        let _turn = self.turn().await;
        let contact = normalized_uri(user).into_owned();
        if contact == normalized_uri(&self.me) {
            return Err(AgentError::Invalid(
                "the agent's own identity is not a contact's to accept".to_owned(),
            ));
        }
        let previous = self.state.pinned_scids.get(&contact).cloned();
        match presented {
            Some(scid) => {
                if self.state.presented_scid(&contact) != Some(scid)
                    && !self.a_leaf_presents(&contact, scid)
                {
                    return Err(AgentError::Invalid(format!(
                        "{user} has not presented SCID {scid}"
                    )));
                }
                self.state
                    .pinned_scids
                    .insert(contact.clone(), scid.to_owned());
            }
            None => {
                if previous.is_none() {
                    return Err(AgentError::Invalid(format!(
                        "{user} is not pinned to an SCID"
                    )));
                }
                self.state.pinned_scids.remove(&contact);
            }
        }
        self.state.forget_presented_scid(&contact);
        self.binding_generation += 1;
        self.save()?;
        tracing::info!(
            name: "did_webvh_identity_accepted",
            downgrade = presented.is_none(),
            "a contact's changed identity was accepted"
        );
        Ok(IdentityAccepted {
            user: user.to_owned(),
            previous,
            accepted: presented.map(str::to_owned),
        })
    }

    /// Whether a leaf of `user` (a normalized user URI) presents `scid`
    /// in a room this agent is in now.
    fn a_leaf_presents(&mut self, user: &str, scid: &str) -> bool {
        let rooms: Vec<String> = self.members.keys().cloned().collect();
        rooms.iter().any(|room| {
            self.room_leaves(room).is_some_and(|leaves| {
                leaves.leaves.iter().any(|leaf| {
                    leaf.scid.as_deref() == Some(scid)
                        && normalized_uri(&String::from_utf8_lossy(&leaf.identity)) == user
                })
            })
        })
    }

    /// Takes `credential`, a `did_webvh` credential from the user's
    /// controller (draft-atwood-mls-didwebvh-credential-01), and offers it
    /// to every active room. This is the one check-and-apply path for a
    /// new log, whether it comes from [`Agent::open`]'s log file, the
    /// daemon's endpoint or its watch of that file (bead
    /// mimid-1wgh.4.81.28).
    ///
    /// A log equal to the credential the agent holds changes nothing
    /// ([`DidWebvhApplied::unchanged`]). Otherwise the log must verify,
    /// authorize this device's signature key, and name this user's URI in
    /// `alsoKnownAs` (decision mimid-1wgh.4.81.21). The first credential
    /// may be taken only by a fresh identity, before any KeyPackage or
    /// room (see [`crate::didwebvh`]). A later one must extend the current
    /// log (§Successor Credentials). Each active room then gets a Commit
    /// whose UpdatePath carries it, with the record change and the Removes
    /// of devices the new log no longer lists (§Revoking a Device). Where
    /// that Commit cannot be built, the credential is sent instead as an
    /// Update proposal (`Member::propose_credential_update`) for another
    /// member to commit (§Rules). The record is an `app_data_dictionary`
    /// component (decision mimid-1wgh.4.81.33), so another party's pending
    /// GroupContextExtensions proposal does not stop the Commit (the
    /// draft's Open Issue 5). A room where
    /// neither works is in [`DidWebvhApplied::failed`] and reported as an
    /// [`Event::Problem`] at the next [`Agent::poll`]. A device the new log
    /// revokes cannot take it at all.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] if the log names another user or the
    /// identity is not fresh, and [`AgentError::Mls`] if the credential
    /// does not verify, authorize this device, or extend the current one.
    /// Nothing is changed in those cases. [`AgentError::Database`] if the
    /// state cannot be saved: a failure of the first save puts the
    /// identity and the state back as they were, so a later call with the
    /// same log is not [`DidWebvhApplied::unchanged`] and offers it. A
    /// failure of the save after the rooms were offered leaves the saved
    /// credential and the Commits or proposals already sent in place;
    /// this call's events stay in memory for the next save, and a restart
    /// before it loses them (bead mimid-hehk.190).
    pub async fn use_did_webvh_credential(
        &mut self,
        credential: mimi_mls::mls_didwebvh::DidWebvhCredential,
    ) -> Result<DidWebvhApplied, AgentError> {
        let log = mimi_mls::mls_didwebvh::verify_credential(&credential)
            .map_err(|e| AgentError::mls("verifying the did_webvh log", e))?;
        if self.identity.did_webvh_credential() == Some(&credential) {
            return Ok(DidWebvhApplied {
                version: log.head_version_number(),
                unchanged: true,
                ..DidWebvhApplied::default()
            });
        }
        let named = mimi_mls::didwebvh::mimi_user_uri(&log).map(normalized_uri);
        if named != Some(normalized_uri(&self.me)) {
            return Err(AgentError::Invalid(format!(
                "the did_webvh log does not name {} in alsoKnownAs",
                self.me
            )));
        }
        let first = self.identity.did_webvh_credential().is_none();
        if first && (self.state.signature_key_bound || !self.state.rooms.is_empty()) {
            return Err(AgentError::Invalid(
                "a BasicCredential identity that published a KeyPackage or joined a room cannot \
                 switch to did_webvh"
                    .to_owned(),
            ));
        }
        let encoded = credential
            .encode()
            .map_err(|e| AgentError::encoding("the did_webvh credential", e))?;
        // The save below may fail. The identity and the state then go
        // back to what they were, so a retry with the same log is not
        // `unchanged` and offers it (bead mimid-hehk.190).
        let previous_credential = self.identity.credential_snapshot();
        let previous_state = self.state.did_webvh_credential.clone();
        self.identity
            .set_did_webvh_credential(self.did_webvh.code_points, credential)
            .map_err(|e| AgentError::mls("taking the did_webvh credential", e))?;
        self.state.did_webvh_credential = Some(hex::encode(encoded));
        if let Err(error) = self.save_now().await {
            self.identity.restore_credential(previous_credential);
            self.state.did_webvh_credential = previous_state;
            return Err(error);
        }
        tracing::info!(
            name: "did_webvh_credential_taken",
            version = log.head_version_number(),
            "did_webvh credential taken"
        );
        let rooms: Vec<String> = self
            .state
            .rooms
            .iter()
            .filter(|(_, room)| room.status == RoomStatus::Active)
            .map(|(uri, _)| uri.clone())
            .collect();
        let mut applied = DidWebvhApplied {
            version: log.head_version_number(),
            ..DidWebvhApplied::default()
        };
        let mut events = Vec::new();
        for room in rooms {
            match self.offer_credential(&room).await {
                Ok(Offered::Committed) => {
                    events.push(Event::MembersChanged {
                        committer: Some(self.me.clone()),
                        epoch: self.members.get(&room).map_or(0, Member::epoch),
                        participants: self
                            .members
                            .get(&room)
                            .map(participants)
                            .transpose()
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                        room: room.clone(),
                    });
                    applied.committed.push(room);
                }
                Ok(Offered::Proposed) => applied.proposed.push(room),
                Err(e) => {
                    let description =
                        format!("offering the new did_webvh credential: {}", with_causes(&e));
                    events.push(Event::Problem {
                        room: Some(room.clone()),
                        description: description.clone(),
                    });
                    applied.failed.push((room, description));
                }
            }
        }
        tracing::info!(
            name: "did_webvh_credential_offered",
            committed = applied.committed.len(),
            proposed = applied.proposed.len(),
            failed = applied.failed.len(),
            "did_webvh credential offered to the rooms"
        );
        self.deliver(events);
        self.save_now().await?;
        Ok(applied)
    }

    /// Offers the identity's new credential to `room`: a Commit, or, when
    /// that Commit cannot be built, an Update proposal (bead
    /// mimid-1wgh.4.81.28 (c)). A Commit the hub refuses is not retried as
    /// a proposal: the refusal is the answer.
    async fn offer_credential(&mut self, room: &str) -> Result<Offered, AgentError> {
        const WHAT: &str = "credential update";
        let turn = self.turn().await;
        #[cfg(test)]
        let built = if self.fail_credential_commits {
            Err(AgentError::mls(
                format!("building the {WHAT} Commit"),
                mimi_mls::member::MemberError::Commit("injected by the test".into()),
            ))
        } else {
            self.build_commit(room, &[], &[], &[], WHAT, None)
        };
        #[cfg(not(test))]
        let built = self.build_commit(room, &[], &[], &[], WHAT, None);
        drop(turn);
        match built {
            Ok(entry) => {
                self.send_update(&entry, WHAT, false).await?;
                Ok(Offered::Committed)
            }
            Err(error) => {
                tracing::info!(
                    name: "did_webvh_update_proposed",
                    error = &error as &dyn std::error::Error,
                    "the credential-update Commit cannot be built; proposing an Update instead"
                );
                // One transaction: the proposal OpenMLS stores and its
                // outbox entry (module outbox).
                let entry = self
                    .transaction(|agent| {
                        let member = agent
                            .members
                            .get_mut(room)
                            .ok_or_else(|| AgentError::NoSuchRoom(room.to_owned()))?;
                        let proposal =
                            member
                                .propose_credential_update(&agent.identity)
                                .map_err(|e| {
                                    AgentError::mls("building the credential Update proposal", e)
                                })?;
                        let request = UpdateRequest {
                            bundle: HandshakeBundle::Proposal {
                                proposal_or_commit: MLSMessage::tls_deserialize_exact(
                                    &proposal[..],
                                )
                                .map_err(|e| AgentError::encoding("own Update proposal", e))?,
                                more_proposals: vec![],
                            },
                        };
                        agent.queue_update(room, outbox::Kind::Proposals, &request, None)
                    })
                    .await?;
                self.send_update(&entry, "credential Update proposal", false)
                    .await?;
                Ok(Offered::Proposed)
            }
        }
    }

    /// The leaves of an active room: each one's user, its signature key,
    /// for a `did_webvh` leaf its SCID
    /// (draft-atwood-mls-didwebvh-credential-01 §Negotiation:
    /// "Applications SHOULD indicate to users which members are
    /// authenticated by a did_webvh credential"), its DID and the
    /// `did:key` names its log publishes, and its binding now
    /// (module [`crate::binding`]).
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn clients(&self, room: &str) -> Result<Vec<RoomClient>, AgentError> {
        let member = self.member(room)?;
        let leaves = match self.leaf_cache.get(room, member) {
            Some(cached) => cached.clone(),
            None => RoomLeaves::read(member, &self.identity, unix_now()),
        };
        let me = normalized_uri(&self.me);
        Ok(leaves
            .leaves
            .iter()
            .map(|leaf| RoomClient {
                leaf: leaf.leaf,
                user: String::from_utf8_lossy(&leaf.identity).into_owned(),
                scid: leaf.scid.clone(),
                did: leaf.did.clone(),
                did_keys: leaf.did_keys.clone(),
                signature_key: leaf.signature_key.clone(),
                binding: leaf_binding(leaf, &leaves.x509, &self.state.pinned_scids, &me),
            })
            .collect())
    }

    /// A number that moves whenever the binding of a leaf
    /// ([`RoomClient::binding`]) may have changed without its room's epoch
    /// moving: a contact pinned or a pin accepted
    /// ([`Agent::accept_identity`]), or an `x509` check that came out
    /// otherwise than the last (module [`crate::binding`]). A caller that
    /// keeps [`Agent::clients`] per room and epoch, as mimid-agent-store
    /// does, keys it by this as well. In memory only: it starts at 0 when
    /// the agent is opened.
    pub fn binding_generation(&self) -> u64 {
        self.binding_generation
    }

    /// The signature key and binding of leaf `leaf` of `room` now
    /// (docs/design/identity-trust.md §4.1), or `None` if the room has no
    /// such leaf.
    fn sender_of(&mut self, room: &str, leaf: u32) -> Option<(Vec<u8>, SenderBinding)> {
        let leaves = self.room_leaves(room)?;
        let found = leaves.leaf(leaf)?;
        let me = normalized_uri(&self.me);
        let binding = leaf_binding(found, &leaves.x509, &self.state.pinned_scids, &me);
        Some((found.signature_key.clone(), binding))
    }

    /// `room`'s leaves at its current epoch, from the cache or read now
    /// and cached (module [`crate::binding`]); `None` for a room this
    /// agent is not a member of.
    fn room_leaves(&mut self, room: &str) -> Option<RoomLeaves> {
        let member = self.members.get(room)?;
        if let Some(cached) = self.leaf_cache.get(room, member) {
            return Some(cached.clone());
        }
        let read = RoomLeaves::read(member, &self.identity, unix_now());
        self.leaf_cache.insert(room, read.clone());
        Some(read)
    }

    /// The user's clients as the server lists them, this device among
    /// them once it has published a KeyPackage
    /// (docs/design/binary-live-stream.md §10.1).
    ///
    /// # Errors
    ///
    /// The errors of reaching the server.
    pub async fn devices(&mut self) -> Result<Vec<Device>, AgentError> {
        let own = self.identity.signature_public_key().to_vec();
        self.provider.handle().devices(&own).await
    }

    /// Forgets another client of this user, such as a lost device: its
    /// Client record is destroyed, which unbinds its key and destroys its
    /// KeyPackages, and then its leaves are removed by Commit from every
    /// room this device shares with it (docs/design/binary-live-stream.md
    /// §10.2: "A client that destroys the record of another of the user's
    /// clients, such as a lost device, removes that client's leaves with
    /// `Update` from the rooms they share"). The user stays a participant
    /// of each room. A room whose
    /// Commit fails is in [`ForgottenDevice::failed`], not an error; the
    /// leaves can be removed later by another Commit.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] for this device or an id the server does
    /// not list, and the errors of reaching the server.
    pub async fn forget_device(&mut self, id: &str) -> Result<ForgottenDevice, AgentError> {
        let devices = self.devices().await?;
        let device = devices
            .into_iter()
            .find(|d| d.id == id)
            .ok_or_else(|| AgentError::Invalid(format!("no device {id} of this user")))?;
        if device.this_device {
            return Err(AgentError::Invalid(
                "this is this device; forget it from another one".to_owned(),
            ));
        }
        self.provider.destroy_client(id).await?;
        let mut outcome = ForgottenDevice::default();
        let rooms: Vec<String> = self
            .state
            .rooms
            .iter()
            .filter(|(_, r)| r.status == RoomStatus::Active)
            .map(|(room, _)| room.clone())
            .collect();
        for room in rooms {
            let Some(member) = self.members.get(&room) else {
                continue;
            };
            let leaves: Vec<u32> = member
                .member_signature_keys()
                .into_iter()
                .filter(|(_, key)| *key == device.signature_key)
                .map(|(leaf, _)| leaf)
                .collect();
            if leaves.is_empty() {
                continue;
            }
            match self.moderate(&room, &leaves, &[], "forget device").await {
                Ok(()) => outcome.removed_from.push(room),
                Err(error) => outcome.failed.push((room, with_causes(&error))),
            }
        }
        tracing::info!(
            name: "device_forgotten",
            removed = outcome.removed_from.len(),
            failed = outcome.failed.len(),
            "a device of this user was forgotten"
        );
        Ok(outcome)
    }

    /// Has this agent support the `x509` credential of RFC 9420 §5.3,
    /// validating other members' chains against `trust` (module
    /// [`crate::x509`]): every leaf it builds from now on lists `x509`, an
    /// invited user's `x509` KeyPackage must validate, and other members'
    /// certificates that do not are reported as
    /// [`Event::CertificateUnverified`]. Call it right after
    /// [`Agent::open`], before KeyPackages are published, as the daemon
    /// does with its `[x509]` anchors. Not stored.
    pub fn support_x509(&mut self, trust: mimi_mls::x509::TrustStore) {
        self.identity.support_x509(trust);
    }

    /// The [`Event::CertificateUnverified`] of every active room, when
    /// [`crate::x509::RECHECK_SECONDS`] have passed since the last such
    /// check, so that a certificate that expires in a quiet room is
    /// reported.
    fn recheck_certificates(&mut self) -> Vec<Event> {
        if self.identity.x509_trust().is_none() {
            return Vec::new();
        }
        let now = unix_now();
        if now.saturating_sub(self.x509_checked_at) < crate::x509::RECHECK_SECONDS {
            return Vec::new();
        }
        self.x509_checked_at = now;
        let mut events = Vec::new();
        for (room, member) in &self.members {
            let checks = crate::x509::check_leaves(member, &self.identity, now);
            events.extend(crate::x509::certificate_events(room, &checks));
            if self.leaf_cache.set_x509(room, member, checks) {
                self.binding_generation += 1;
            }
        }
        events
    }

    /// Checks every leaf of `room` against the contact pins, pinning new
    /// SCIDs, and returns an [`Event::IdentityChanged`] per mismatch; and
    /// an [`Event::CertificateUnverified`] per `x509` leaf whose chain
    /// does not validate (module [`crate::x509`]).
    fn check_contacts(&mut self, room: &str) -> Vec<Event> {
        // The leaves at the room's epoch now: after a Commit or a join, a
        // new entry, whose `x509` checks are made now.
        let Some(leaves) = self.room_leaves(room) else {
            return Vec::new();
        };
        let me = normalized_uri(&self.me);
        let mut events = crate::x509::certificate_events(room, &leaves.x509);
        // The users pinned here for the first time, with their SCIDs.
        let mut new_pins: Vec<(String, String)> = Vec::new();
        for leaf in leaves.leaves.iter() {
            let user_uri = String::from_utf8_lossy(&leaf.identity);
            let user = normalized_uri(&user_uri);
            if user_uri.is_empty() || user == me {
                continue;
            }
            let had_pin = self.state.pinned_scids.contains_key(user.as_ref());
            let pin = check_pin(&mut self.state.pinned_scids, &user, leaf.scid.as_deref());
            if !had_pin && let Some(scid) = self.state.pinned_scids.get(user.as_ref()) {
                new_pins.push((user.clone().into_owned(), scid.clone()));
            }
            if let Pin::Changed { pinned, presented } = pin {
                // What Agent::accept_identity may re-pin to
                // (docs/design/identity-trust.md §4.2).
                if let Some(scid) = &presented {
                    self.state.record_presented_scid(&user, scid);
                }
                tracing::warn!(
                    name: "did_webvh_scid_changed",
                    room_id = %room,
                    user = %user,
                    leaf = leaf.leaf,
                    "a contact's leaf presents another SCID than the pinned one"
                );
                events.push(Event::IdentityChanged {
                    room: room.to_owned(),
                    user: user_uri.into_owned(),
                    pinned,
                    presented,
                });
            }
        }
        // A new pin breaks the binding of a leaf of that user with
        // another SCID, or none, in another room whose epoch did not move.
        if new_pins
            .iter()
            .any(|(user, scid)| self.pin_rebinds_elsewhere(room, user, scid))
        {
            self.binding_generation += 1;
        }
        events
    }

    /// Whether pinning `user` (normalized) to `scid` changes the binding
    /// of a leaf of theirs in a room other than `room`: one presents
    /// another SCID or none, or a room's leaves at its current epoch are
    /// not in the cache to tell.
    fn pin_rebinds_elsewhere(&self, room: &str, user: &str, scid: &str) -> bool {
        self.members
            .iter()
            .filter(|(other, _)| other.as_str() != room)
            .any(|(other, member)| match self.leaf_cache.get(other, member) {
                Some(entry) => entry.leaves.iter().any(|leaf| {
                    leaf.scid.as_deref() != Some(scid)
                        && normalized_uri(&String::from_utf8_lossy(&leaf.identity)) == user
                }),
                None => true,
            })
    }

    /// The user's URI.
    pub fn user(&self) -> &str {
        &self.me
    }

    /// The rooms this agent knows, including left ones.
    pub fn rooms(&self) -> Vec<RoomInfo> {
        self.state
            .rooms
            .iter()
            .filter(|(uri, _)| !self.is_declining(uri))
            .map(|(uri, room)| RoomInfo {
                uri: uri.clone(),
                status: room.status,
            })
            .collect()
    }

    /// The participant list (protocol-07 §7.5) of an active room.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`], or [`AgentError::Encoding`] if the list
    /// does not decode.
    pub fn participants(&self, room: &str) -> Result<Vec<String>, AgentError> {
        participants(self.member(room)?)
    }

    /// The users a waiting Commit of `room` adds, each once, as user
    /// URIs: the member identities of its Add proposals, read from the
    /// Commit when it was staged (`added_users`) and kept in its
    /// outbox entry. Empty if no Commit of `room` is waiting.
    ///
    /// The entry is the source, not the group, because a pending Commit
    /// need not survive a reload (decision mimid-1wgh.391): after a
    /// restart the group may hold nothing pending, since the agent
    /// reaches the Commit's epoch from the hub's echo instead. The
    /// outbox does survive, and is written in the same transaction that
    /// stages the Commit, so this still names them after a restart
    /// (bead mimid-hehk.257).
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`] if the agent holds no group for
    /// `room`, and [`AgentError::Database`] if the outbox cannot be
    /// read.
    pub fn pending_commit_users(&self, room: &str) -> Result<Vec<String>, AgentError> {
        // Still a room this agent is in: the caller distinguishes "no
        // such room" from "nothing waiting", as it did when the answer
        // came from the group.
        self.member(room)?;
        let mut users: Vec<String> = Vec::new();
        for entry in outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .filter(|entry| entry.room == room)
        {
            for user in entry.added {
                if !users.contains(&user) {
                    users.push(user);
                }
            }
        }
        Ok(users)
    }

    /// The `room_name` of an active room's `room_metadata` (protocol-07
    /// §7.6), or `None` if the room has no metadata or it does not decode.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn room_name(&self, room: &str) -> Result<Option<String>, AgentError> {
        Ok(self
            .member(room)?
            .component(ROOM_METADATA)
            .and_then(|data| RoomMetaData::tls_deserialize_exact(data).ok())
            .map(|metadata| metadata.room_name.as_str().to_owned()))
    }

    /// The `room_subject` of an active room's `room_metadata`
    /// (protocol-07 §7.6), or `None` if the room has no metadata or it
    /// does not decode. An empty subject is `Some("")`.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn room_subject(&self, room: &str) -> Result<Option<String>, AgentError> {
        Ok(self
            .member(room)?
            .component(ROOM_METADATA)
            .and_then(|data| RoomMetaData::tls_deserialize_exact(data).ok())
            .map(|metadata| metadata.room_subject.as_str().to_owned()))
    }

    /// Sets the `room_subject` of `room`'s `room_metadata` (protocol-07
    /// §7.6) to `subject`, and its `room_uri` to `room` (decision
    /// mimid-1wgh.351), every other field unchanged, in a Commit with
    /// that one update (a Commit carries at most one `room_metadata`
    /// update, decision mimid-1wgh.64). The hub checks room-policy-04
    /// §8.2 `canChangeRoomSubject`; so does this method first, against
    /// the room's `roles_list`, so that a missing capability is told
    /// apart from the hub's other refusals. Once the hub accepts, an
    /// [`Event::RoomMetadataChanged`].
    ///
    /// # Errors
    ///
    /// [`AgentError::NotReached`] if the provider has not been reached since
    /// the agent started without it, [`AgentError::NoSuchRoom`],
    /// [`AgentError::Invalid`] for a room without `room_metadata` or a
    /// subject that is no `Utf8String`, [`AgentError::NotPermitted`] if
    /// the user's role lacks `canChangeRoomSubject`,
    /// [`AgentError::Refused`] if the hub refuses,
    /// [`AgentError::UpdateQueued`] if the Commit is queued, and the
    /// errors of building it.
    pub async fn set_room_subject(&mut self, room: &str, subject: &str) -> Result<(), AgentError> {
        if self.state.rooms.get(room).map(|r| r.status) != Some(RoomStatus::Active) {
            return Err(AgentError::NoSuchRoom(room.to_owned()));
        }
        let member = self.member(room)?;
        let mut metadata = member
            .component(ROOM_METADATA)
            .map(RoomMetaData::tls_deserialize_exact)
            .transpose()
            .map_err(|e| AgentError::encoding("the room metadata", e))?
            .ok_or_else(|| {
                AgentError::Invalid(format!(
                    "{room} has no room metadata, so it has no subject to set"
                ))
            })?;
        // An open room has no roles_list, and the hub checks nothing.
        if let Some(roles) = member
            .component(ROLES_LIST)
            .and_then(|data| RoleData::tls_deserialize_exact(data).ok())
        {
            let me = normalized_uri(&self.me);
            let role = participant_list_of(member)?
                .participants
                .iter()
                .find(|p| normalized_uri(&String::from_utf8_lossy(&p.user)) == me)
                .map_or(0, |p| p.role_index);
            if roles
                .authorize_capability(role, Capability::CAN_CHANGE_ROOM_SUBJECT)
                .is_err()
            {
                return Err(AgentError::NotPermitted {
                    room: room.to_owned(),
                    capability: "canChangeRoomSubject",
                });
            }
        }
        metadata.room_subject = Utf8String::new(subject.to_owned())
            .map_err(|e| AgentError::Invalid(format!("the subject: {e:?}")))?;
        // The hub refuses an update whose room_uri is not the room's ID,
        // so it is written, not copied (decision mimid-1wgh.351).
        metadata.room_uri = identifier(room)?;
        let update = AppDataUpdate::Update {
            component_id: ROOM_METADATA,
            update: encode(&metadata)?,
        };
        self.commit(room, &[], &[], &[update], "subject change")
            .await?;
        tracing::info!(name: "room_subject_changed", "subject change Commit accepted");
        self.save_now().await
    }

    /// Changes `room`'s access (docs/design/room-catalogue.md §7.2):
    /// `discoverable`, if given, sets `base_room_policy.discoverable`
    /// (room-policy-04 §5), every other field unchanged; `open_join`, if
    /// given, opens or closes the room to users who add themselves
    /// (§8.1.1 `canOpenJoin` on role 0), every role but role 0 unchanged.
    /// Each changed component is an AppDataUpdate carrying it whole (§3:
    /// the update "completely replaces" the data), in one Commit with
    /// nothing else, since §3 makes a `roles_list` update in a Commit
    /// with any participant list change invalid (decision mimid-1wgh.326).
    ///
    /// Opening gives role 0 `canOpenJoin` by the rule
    /// [`HostOptions::open_join`] hosts with (decision mimid-1wgh.341,
    /// reading (c)): a user who joins takes the role of the room's own
    /// `authorized_role_changes` entry from 0 on role 0, and only this
    /// agent's default roles gain that entry, from 0 to the member role
    /// (2), when they have none (decision mimid-1wgh.321); closing takes
    /// away both, and role 0 too when nothing else is left
    /// in it, so a closed room's roles are what they were before it was
    /// opened. Members who joined while the room was open stay (decision
    /// mimid-1wgh.327). A flag that already has the value asked for is
    /// not sent; if neither changes, no Commit is sent at all.
    ///
    /// The user's role is checked first, against the room's own
    /// `roles_list`, for the capability each changed component needs
    /// (§8.6; decision mimid-1wgh.325), as the hub checks it again:
    /// `canChangeRoomMembershipStyle` for `discoverable`,
    /// `canChangeRoleDefinitions` for open join. Once the hub accepts, an
    /// [`Event::RoomAccessChanged`] for the next [`Agent::poll`].
    ///
    /// # Errors
    ///
    /// [`AgentError::NotReached`] if the provider has not been reached since
    /// the agent started without it; [`AgentError::NoSuchRoom`];
    /// [`AgentError::Invalid`] if neither flag is given, for a self room, a
    /// one-to-one room or a call (decision mimid-1wgh.320), for a room
    /// without the component the change is in (an open room has neither),
    /// and for opening a room whose role 0 has no entry from role 0 to a
    /// non-zero role, unless the other roles are this agent's default roles
    /// and role 0 has no entry from role 0 at all (decisions
    /// mimid-1wgh.326, mimid-1wgh.341);
    /// [`AgentError::NotPermitted`] naming the missing capability, with
    /// nothing sent; [`AgentError::Refused`] if the hub refuses;
    /// [`AgentError::UpdateQueued`] if the Commit is queued; and the
    /// errors of building it.
    pub async fn set_room_access(
        &mut self,
        room: &str,
        discoverable: Option<bool>,
        open_join: Option<bool>,
    ) -> Result<(), AgentError> {
        if discoverable.is_none() && open_join.is_none() {
            return Err(AgentError::Invalid(
                "an access change names discoverable, open join or both".to_owned(),
            ));
        }
        if self.state.rooms.get(room).map(|r| r.status) != Some(RoomStatus::Active) {
            return Err(AgentError::NoSuchRoom(room.to_owned()));
        }
        // decision mimid-1wgh.320, as host_room refuses them (decision
        // mimid-1wgh.342 item 1).
        let refusal = if self.is_self_room(room)? {
            Some("a self room is its user's alone")
        } else if self.is_direct(room)? {
            Some("a one-to-one room has fixed membership")
        } else if self.is_call_room(room)? {
            Some("a call's room is for the people of its parent room")
        } else {
            None
        };
        if let Some(refusal) = refusal {
            return Err(AgentError::Invalid(format!(
                "{refusal}; its access cannot change"
            )));
        }
        let mut changes: Vec<(AppDataUpdate, Capability, &'static str)> = Vec::new();
        if let Some(wanted) = discoverable {
            let mut base = self.base_room_policy(room)?.ok_or_else(|| {
                AgentError::Invalid(format!(
                    "{room} has no base_room_policy, so it cannot be made discoverable or not"
                ))
            })?;
            if bool::from(base.discoverable) != wanted {
                base.discoverable = if wanted { Bool::True } else { Bool::False };
                changes.push((
                    AppDataUpdate::Update {
                        component_id: BASE_ROOM_POLICY,
                        update: encode(&base)?,
                    },
                    Capability::CAN_CHANGE_ROOM_MEMBERSHIP_STYLE,
                    "canChangeRoomMembershipStyle",
                ));
            }
        }
        let roles = self
            .member(room)?
            .component(ROLES_LIST)
            .and_then(|data| RoleData::tls_deserialize_exact(data).ok());
        if let Some(wanted) = open_join {
            let current = roles.as_ref().ok_or_else(|| {
                AgentError::Invalid(format!(
                    "{room} has no roles_list, so it cannot be opened or closed to join"
                ))
            })?;
            let changed = if wanted {
                opened(current).map_err(|why| AgentError::Invalid(format!("{room}: {why}")))?
            } else {
                closed(current)
            };
            if let Some(changed) = changed {
                changes.push((
                    AppDataUpdate::Update {
                        component_id: ROLES_LIST,
                        update: encode(&changed)?,
                    },
                    Capability::CAN_CHANGE_ROLE_DEFINITIONS,
                    "canChangeRoleDefinitions",
                ));
            }
        }
        // Nothing to change: no Commit (decision mimid-1wgh.342 item 2).
        if changes.is_empty() {
            return Ok(());
        }
        #[cfg(feature = "fail-points")]
        let check = self.fail_at(FailPoint::RoleCheck).is_ok();
        #[cfg(not(feature = "fail-points"))]
        let check = true;
        // A room with a base_room_policy and no roles_list has no roles to
        // hold the capability; the hub decides then.
        if let (true, Some(roles)) = (check, roles.as_ref()) {
            let me = normalized_uri(&self.me);
            let role = participant_list_of(self.member(room)?)?
                .participants
                .iter()
                .find(|p| normalized_uri(&String::from_utf8_lossy(&p.user)) == me)
                .map_or(0, |p| p.role_index);
            for (_, capability, name) in &changes {
                if roles.authorize_capability(role, *capability).is_err() {
                    return Err(AgentError::NotPermitted {
                        room: room.to_owned(),
                        capability: name,
                    });
                }
            }
        }
        let updates: Vec<AppDataUpdate> = changes.into_iter().map(|(update, ..)| update).collect();
        self.commit(room, &[], &[], &updates, "access change")
            .await?;
        tracing::info!(name: "room_access_changed", "access change Commit accepted");
        self.save_now().await
    }

    /// Whether role 0 of an active room's `roles_list` holds
    /// `canOpenJoin` (room-policy-04 §8.1.1): whether a user not in the
    /// participant list may add itself. False for a room without a
    /// `roles_list` (an open room), or one that does not decode.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn is_open_join(&self, room: &str) -> Result<bool, AgentError> {
        Ok(room_access(self.member(room)?).1)
    }

    /// The Welcomes waiting for [`Agent::join`], at most
    /// [`crate::MAX_PENDING_INVITES`] with the Welcomes waiting for their
    /// tree: past it a new one evicts the oldest from a non-contact, or is
    /// refused when every one is a contact's, either with an
    /// [`Event::Problem`] (bead mimid-hehk.318).
    pub fn invites(&self) -> Vec<PendingInvite> {
        self.state
            .invites
            .iter()
            .map(|i| PendingInvite {
                number: i.number,
                has_ratchet_tree: i.ratchet_tree.is_some(),
            })
            .collect()
    }

    /// The TLS-encoded ratchet tree (RFC 9420 §12.4.3.3) of an active
    /// room in the current epoch: public group state, for diagnostics and
    /// for checking that members agree.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`], and the MLS error of exporting it.
    pub fn ratchet_tree(&self, room: &str) -> Result<Vec<u8>, AgentError> {
        self.member(room)?
            .ratchet_tree()
            .map_err(|e| AgentError::mls("exporting the ratchet tree", e))
    }

    /// The MLS epoch authenticator (RFC 9420 §8.7) of an active room, for
    /// checking that members agree.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn epoch_authenticator(&self, room: &str) -> Result<Vec<u8>, AgentError> {
        Ok(self.member(room)?.epoch_authenticator().to_vec())
    }

    /// The MLS epoch of an active room.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn epoch(&self, room: &str) -> Result<u64, AgentError> {
        Ok(self.member(room)?.epoch())
    }

    /// How many of the KeyPackages this device published are still on the
    /// server, as of the last [`Agent::refresh_key_packages`] (findings
    /// log F9) and the publishing since.
    pub fn key_packages_outstanding(&self) -> u32 {
        u32::try_from(self.state.key_packages.len()).unwrap_or(u32::MAX)
    }

    /// Learns which of this device's KeyPackages the server still holds:
    /// every KeyPackage of the account (`ListKeyPackages`), so the ones
    /// handed out are gone from it (findings log F9). Returns how many are left
    /// ([`Agent::key_packages_outstanding`]).
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and [`AgentError::Database`] if
    /// the state cannot be written.
    pub async fn refresh_key_packages(&mut self) -> Result<u32, AgentError> {
        let list = self.provider.handle().key_package_ids().await?;
        self.apply_key_package_list(list).await
    }

    /// The part of [`Agent::refresh_key_packages`] after the list: learns
    /// from `list`, which [`ProviderHandle::key_package_ids`] gave with or
    /// without this agent's lock, which of this device's KeyPackages the
    /// server still holds. A KeyPackage missing from the list is dropped
    /// only if it was recorded ([`Agent::record_published`]) before the
    /// list was asked for: one published while the list was on its way
    /// may be missing only because the provider answered the list first
    /// (bead mimid-1wgh.177.1.40, invariant I3). Returns how many are left
    /// ([`Agent::key_packages_outstanding`]).
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the state cannot be written.
    pub async fn apply_key_package_list(
        &mut self,
        list: KeyPackageList,
    ) -> Result<u32, AgentError> {
        let sequences = &self.key_package_sequences;
        self.state.key_packages.retain(|id| {
            list.ids.contains(id)
                || sequences
                    .get(id)
                    .is_some_and(|sequence| *sequence > list.published_before)
        });
        let kept = &self.state.key_packages;
        self.key_package_sequences.retain(|id, _| kept.contains(id));
        self.state.key_package_state = Some(list.state);
        self.save_now().await?;
        Ok(self.key_packages_outstanding())
    }

    /// The credential type (RFC 9420 §17.5) of this identity's leaves:
    /// its `did_webvh` credential's, or basic.
    pub fn credential_type(&self) -> u16 {
        match (
            self.identity.did_webvh_credential(),
            self.identity.did_webvh_code_points(),
        ) {
            (Some(_), Some(code_points)) => code_points.credential_type(),
            _ => BASIC_CREDENTIAL_TYPE,
        }
    }

    /// Publishes `n` one-time KeyPackages (KeyPackage/set).
    ///
    /// When the provider's hello listed the credential types it accepts
    /// (`credentialTypes`) and this identity's is not among them, nothing
    /// is minted or sent (bead mimid-1wgh.177.1.6). When it listed none,
    /// the provider's answer to the first one tells.
    ///
    /// # Errors
    ///
    /// [`AgentError::NotReached`] when `n` is not 0 and the provider has not
    /// been reached since the agent started without it,
    /// [`AgentError::CredentialTypeNotAccepted`] as above, before anything
    /// is published; otherwise the first failure, those published before
    /// it staying published.
    pub async fn publish_key_packages(&mut self, n: u32) -> Result<(), AgentError> {
        if n > 0 {
            self.check_credential_type()?;
        }
        for _ in 0..n {
            for bytes in self.mint_key_packages(1).await? {
                let published = match self.provider.handle().publish_key_package(&bytes).await {
                    Ok(published) => published,
                    Err(error) => {
                        self.key_package_not_published(bytes, &error).await;
                        return Err(error);
                    }
                };
                self.record_published(published.id, published.sequence)
                    .await?;
            }
        }
        Ok(())
    }

    /// Mints `n` one-time KeyPackages for
    /// [`ProviderHandle::publish_key_package`], each then recorded with
    /// [`Agent::record_published`]: the first part of
    /// [`Agent::publish_key_packages`]. Their private keys are in the
    /// agent's database from now on; a caller whose publish of one fails
    /// hands it to [`Agent::key_package_not_published`].
    ///
    /// The first are the KeyPackages whose publishes got no answer
    /// ([`Agent::key_package_not_published`]), if any, rather than new
    /// ones, so a provider that cannot be reached does not cost a set of
    /// private keys per attempt (bead mimid-hehk.176).
    ///
    /// # Errors
    ///
    /// [`AgentError::NotReached`] when `n` is not 0 and the provider has not
    /// been reached since the agent started without it,
    /// [`AgentError::CredentialTypeNotAccepted`] when `n` is not 0 and the
    /// provider does not accept this identity's credential type (see
    /// [`Agent::publish_key_packages`]), before anything is minted, and
    /// [`AgentError::Mls`] if minting fails.
    pub async fn mint_key_packages(&mut self, n: u32) -> Result<Vec<Vec<u8>>, AgentError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        self.require_provider("publishing KeyPackages")?;
        self.check_credential_type()?;
        // The KeyPackages whose publishes got no answer first, oldest
        // first, then new ones (bead mimid-hehk.176).
        let take = (n as usize).min(self.unsent_key_packages.len());
        let mut minted: Vec<_> = self.unsent_key_packages.drain(..take).collect();
        if let Some(unsent) = minted.first() {
            self.resent_key_package = Some(unsent.clone());
        }
        // OpenMLS writes each KeyPackage's keys, a statement at a time.
        let _turn = self.turn().await;
        while minted.len() < n as usize {
            minted.push(
                self.identity
                    .key_package(KeyPackageKind::OneTime)
                    .map_err(|e| AgentError::mls("minting a KeyPackage", e))?,
            );
        }
        Ok(minted)
    }

    /// Settles a KeyPackage [`Agent::mint_key_packages`] gave whose
    /// publish failed with `error`, so that failing publishes do not pile
    /// up private keys (bead mimid-hehk.176):
    ///
    /// - answered by the provider with a refusal or a "later"
    ///   ([`AgentError::request_outcome`] not
    ///   [`RequestOutcome::Unknown`]; decision mimid-1wgh.349), a
    ///   KeyPackage sent for the first time is not held there, and its
    ///   private keys are deleted;
    /// - refused when it was sent again, its keys stay: the provider may
    ///   have taken the first send, whose answer was lost, and refused this
    ///   one as a duplicate;
    /// - an `Unknown` outcome (the stream, `serverFail`, a malformed
    ///   answer) leaves it unknown whether the provider took it, so its
    ///   keys stay and the next [`Agent::mint_key_packages`] gives it
    ///   again.
    ///
    /// A deletion that fails is logged; the keys then go at the
    /// KeyPackage's expiry ([`Agent::forget_expired_key_packages`]).
    pub async fn key_package_not_published(&mut self, key_package: Vec<u8>, error: &AgentError) {
        let resent = self
            .resent_key_package
            .take()
            .is_some_and(|resent| resent == key_package);
        if error.request_outcome() == RequestOutcome::Unknown {
            if !self.unsent_key_packages.contains(&key_package) {
                self.unsent_key_packages.push(key_package);
            }
            return;
        }
        if resent {
            return;
        }
        if let Err(error) = self.forget_key_package(&key_package).await {
            tracing::warn!(
                name: "agent_key_package_keys_kept",
                error = &error as &dyn std::error::Error,
                "the private keys of a refused KeyPackage could not be deleted; \
                 they go at its expiry"
            );
        }
    }

    /// Deletes the private keys of this device's KeyPackage `key_package`
    /// (its bytes, as minted).
    async fn forget_key_package(&mut self, key_package: &[u8]) -> Result<(), AgentError> {
        let verified = mimi_mls::wire::KeyPackage::tls_deserialize_exact(key_package)
            .map_err(|e| AgentError::mls("decoding a minted KeyPackage", e))?
            .verify(SystemTime::now())
            .map_err(|e| AgentError::mls("reading a minted KeyPackage", e))?;
        // OpenMLS deletes the keys a statement at a time.
        let _turn = self.turn().await;
        self.identity
            .store()
            .delete_key_package(verified.reference())
            .map_err(|e| AgentError::mls("deleting a refused KeyPackage", e))
    }

    /// Records that the provider took this device's KeyPackage `id`, its
    /// publish number `sequence` ([`crate::PublishedKeyPackage`]): it
    /// counts as outstanding, and the signature key as bound to the
    /// account. The last part of [`Agent::publish_key_packages`].
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the state cannot be written.
    pub async fn record_published(&mut self, id: String, sequence: u64) -> Result<(), AgentError> {
        self.key_package_sequences.insert(id.clone(), sequence);
        self.state.key_packages.push(id);
        self.state.signature_key_bound = true;
        self.save_now().await
    }

    /// The ids of this device's outstanding KeyPackages
    /// ([`Agent::key_packages_outstanding`]) whose lifetime ends within
    /// `lead` of `now` (seconds since the Unix epoch), to be destroyed at
    /// the provider ([`ProviderHandle::destroy_key_package`], then
    /// [`Agent::record_destroyed`]) and replaced before they expire (bead
    /// mimid-hehk.320). Once destroyed, the provider no longer hands them
    /// out near their end, when an adder whose clock runs ahead would
    /// refuse them, nor counts them against `maxKeyPackages`, so the
    /// replacements fit. Their private keys stay until
    /// [`Agent::forget_expired_key_packages`], for a Welcome to one handed
    /// out before.
    ///
    /// The lead used for a KeyPackage is at most half its lifetime, so a
    /// lead as long as the lifetime cannot retire each replacement as soon
    /// as it is published. INVENTED, NOT FROM SPEC: the half; with it a
    /// KeyPackage serves on the provider for at least half its lifetime,
    /// and is renewed at most twice per lifetime.
    ///
    /// # Errors
    ///
    /// [`AgentError::Mls`] if the KeyPackages held cannot be read.
    pub fn key_packages_expiring(
        &self,
        now: u64,
        lead: std::time::Duration,
    ) -> Result<Vec<String>, AgentError> {
        let held = self
            .identity
            .store()
            .key_packages()
            .map_err(|e| AgentError::mls("listing the KeyPackages held", e))?;
        Ok(held
            .into_iter()
            .filter(|held| {
                let half_lifetime = held.not_after.saturating_sub(held.not_before) / 2;
                let lead = lead.as_secs().min(half_lifetime);
                held.not_after < now.saturating_add(lead)
            })
            .map(|held| {
                use base64::Engine as _;
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(held.reference.as_bytes())
            })
            .filter(|id| self.state.key_packages.contains(id))
            .collect())
    }

    /// Records that this device's KeyPackage `id` is no longer on the
    /// provider: destroyed by [`ProviderHandle::destroy_key_package`], or
    /// not found there. It no longer counts as outstanding. Its private
    /// keys stay ([`Agent::key_packages_expiring`]).
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the state cannot be written.
    pub async fn record_destroyed(&mut self, id: &str) -> Result<(), AgentError> {
        self.state.key_packages.retain(|kept| kept != id);
        self.key_package_sequences.remove(id);
        self.save_now().await
    }

    /// Deletes the private keys of this device's KeyPackages that no
    /// Welcome can use any more (RFC 9420 §16.8; bead mimid-hehk.285):
    /// those whose lifetime ended ([`KEY_PACKAGE_EXPIRY_MARGIN`] before
    /// `caught_up_at`) and that no pending invite's Welcome names. Every
    /// KeyPackage the identity holds is weighed, published or not, handed
    /// out or not, last-resort or not: a member must check the lifetime
    /// of a KeyPackage it adds (RFC 9420 §7.3), so none is added after its
    /// `not_after`. Returns how many were deleted.
    ///
    /// `caught_up_at` is when, in seconds since the Unix epoch, the last
    /// sync that succeeded began: a Welcome the hub took before then has
    /// been received and is a pending invite, or joined, or refused, so
    /// one made while its KeyPackage was valid is not lost by deleting.
    ///
    /// # Errors
    ///
    /// [`AgentError::Mls`] if the KeyPackages cannot be read or one cannot
    /// be deleted; those deleted before it stay deleted.
    pub async fn forget_expired_key_packages(
        &mut self,
        caught_up_at: u64,
    ) -> Result<u32, AgentError> {
        // OpenMLS writes and deletes the keys a statement at a time.
        let _turn = self.turn().await;
        let store = self.identity.store();
        // RFC 9420 §7.2: the lifetime includes its not_after second.
        let expired: Vec<_> = store
            .key_packages()
            .map_err(|e| AgentError::mls("listing the KeyPackages held", e))?
            .into_iter()
            .filter(|held| {
                held.not_after
                    .saturating_add(KEY_PACKAGE_EXPIRY_MARGIN.as_secs())
                    < caught_up_at
            })
            .collect();
        if expired.is_empty() {
            return Ok(0);
        }
        // A Welcome that does not decode cannot be joined, so it keeps
        // nothing.
        let invited: Vec<_> = self
            .state
            .invites
            .iter()
            .filter_map(|invite| {
                let (bytes, _) = self.invite_material(invite.number).ok()?;
                let bare = bytes.strip_prefix(&WELCOME_HEADER)?;
                Welcome::tls_deserialize_exact(bare).ok()
            })
            .flat_map(|welcome| welcome.new_member_refs().to_vec())
            .collect();
        let mut deleted = 0;
        for held in expired
            .iter()
            .filter(|held| !invited.contains(&held.reference))
        {
            store
                .delete_key_package(&held.reference)
                .map_err(|e| AgentError::mls("deleting an expired KeyPackage", e))?;
            deleted += 1;
        }
        Ok(deleted)
    }

    /// [`AgentError::CredentialTypeNotAccepted`] if the provider listed
    /// the credential types it accepts and this identity's is not one.
    fn check_credential_type(&self) -> Result<(), AgentError> {
        let credential_type = self.credential_type();
        match self.provider.credential_types() {
            Some(accepted) if !accepted.contains(&credential_type) => {
                Err(AgentError::CredentialTypeNotAccepted {
                    credential_type,
                    accepted: accepted.to_vec(),
                })
            }
            _ => Ok(()),
        }
    }

    /// Has the server host a new room (Room/create) with this user as its
    /// only participant, and returns the room URI. The room ID is the
    /// server's `roomIdPrefix` and the base32 of 16 random octets, the MLS
    /// group ID 16 more random octets (docs/design/binary-live-stream.md
    /// §8.4). The server accepts the room only from a signature key
    /// bound to the account, which the first KeyPackage/set does; if this
    /// identity never published one, one is published first.
    ///
    /// The group, its first Commit and the merge commit together, in one
    /// transaction with the Room/create outbox entry and a record that
    /// the room waits for its answer. The entry carries the exact
    /// request bytes: a refusal deletes the group, the record and the
    /// entry, while no answer, or one asking for it later, leaves them
    /// for the next sync, which sends the same bytes again (bead
    /// mimid-hehk.269). The server answers an accepted one from its
    /// record; the room is then taken up. A room whose bound Chat appears is
    /// taken up by [`Agent::join_own_rooms`] instead, and one that never
    /// does, with nothing in it, is given up after the wait
    /// [`Agent::set_creating_expiry`] sets. The outbox entry is
    /// authoritative while it exists: a retryable Room/create is never
    /// expired by that timer. Only a legacy creating record whose entry
    /// is gone can expire, against a Chat list fetched in the same pass
    /// (bead mimid-hehk.269).
    ///
    /// # Errors
    ///
    /// [`AgentError::NotReached`] if the provider has not been reached since
    /// the agent started without it,
    /// [`AgentError::CredentialTypeNotAccepted`] if the first KeyPackage
    /// must be published and the provider does not accept this identity's
    /// credential type, [`AgentError::Invalid`] for a name of more than
    /// 255 octets or for options that contradict each other (each field of
    /// [`HostOptions`] says which it is refused with), the errors of
    /// building the group, and the server's refusal.
    #[tracing::instrument(
        level = "debug",
        name = "agent_host_room",
        skip_all,
        fields(room_id = tracing::field::Empty)
    )]
    pub async fn host_room(&mut self, options: &HostOptions) -> Result<String, AgentError> {
        self.require_provider("making a room")?;
        if options.name.len() > 255 {
            return Err(AgentError::Invalid(
                "a room name is at most 255 octets".to_owned(),
            ));
        }
        if options.direct && options.open {
            return Err(AgentError::Invalid(
                "a one-to-one room has a room policy; it cannot be open".to_owned(),
            ));
        }
        // decision mimid-1wgh.320: an open room has no policy to say either
        // flag in; a one-to-one room, a self room and a call are for the
        // people they were made with.
        for (flag, word) in [
            (options.discoverable, "discoverable"),
            (options.open_join, "open to join"),
        ] {
            if !flag {
                continue;
            }
            let refusal = if options.open {
                "an open room has no room policy"
            } else if options.direct {
                "a one-to-one room has fixed membership"
            } else if options.self_room {
                "a self room is its user's alone"
            } else if options.call {
                "a call's room is for the people of its parent room"
            } else {
                continue;
            };
            return Err(AgentError::Invalid(format!(
                "{refusal}; it cannot be {word}"
            )));
        }
        if options.call && options.parent.is_none() {
            return Err(AgentError::Invalid(
                "a call's room is a parent-dependent room; it needs a parent".to_owned(),
            ));
        }
        // self-room.md §3.3: one policy, no metadata; anything else would
        // make a room that crate::self_room does not recognize.
        if options.self_room && *options != HostOptions::self_room() {
            return Err(AgentError::Invalid(
                "a self room takes no name, metadata, roles, parent or other kind".to_owned(),
            ));
        }
        if let Some(parent) = &options.parent {
            if options.open {
                return Err(AgentError::Invalid(
                    "a parent-dependent room has a room policy; it cannot be open".to_owned(),
                ));
            }
            // room-policy-04 §5 puts the two rooms on one hub, and the
            // hub checks the subset rule against a parent it hosts, so a
            // parent this agent is not in is one it cannot keep to.
            if !self.state.rooms.contains_key(parent) {
                return Err(AgentError::Invalid(format!(
                    "{parent} is not a room of this agent, so it cannot be a parent room"
                )));
            }
            if !parent.starts_with(&self.provider.room_id_prefix()) {
                return Err(AgentError::Invalid(format!(
                    "{parent} is not hosted by this provider, which room-policy-04 §5 requires \
                     of a parent room"
                )));
            }
        }
        // The roles_list of a room with a room policy. Open join is
        // given by the rule set_room_access opens a room by, so creation
        // and change cannot differ (decision mimid-1wgh.341, reading
        // (c)); open_join is refused above for the rooms that take
        // direct_roles or no roles_list.
        let roles_list = options.roles.clone().unwrap_or_else(|| {
            if options.direct {
                direct_roles()
            } else {
                default_roles()
            }
        });
        let roles_list = if options.open_join {
            opened(&roles_list)
                .map_err(|why| AgentError::Invalid(format!("an open-join room: {why}")))?
                .unwrap_or(roles_list)
        } else {
            roles_list
        };
        if !self.state.signature_key_bound {
            self.publish_key_packages(1).await?;
        }
        let room = format!(
            "{}{}",
            self.provider.room_id_prefix(),
            base32(&random::<16>()?)
        );
        let group_id = random::<16>()?.to_vec();
        let sender = self.provider.hub_sender()?;
        let mut components: Vec<(u16, Vec<u8>)> = if options.self_room {
            self_room_components(&self.me)?
        } else if options.open {
            vec![
                (APP_COMPONENTS, vec![0x02, 0x00, 0x22]),
                // An open room has no roles_list: any non-zero role.
                (PARTICIPANT_LIST, participant_list(&self.me, ROLE)?),
            ]
        } else {
            let mut franking_key = vec![0x20];
            franking_key.extend_from_slice(&sender.signature_key);
            let franking_credential = [
                vec![0x00, 0x01], // CredentialType basic
                encode(&VLBytes::new(sender.identity.as_bytes().to_vec()))?,
            ]
            .concat();
            let franking_agent = encode(&FrankingAgentData {
                franking_signature_key: SignaturePublicKey::tls_deserialize_exact(
                    &franking_key[..],
                )
                .map_err(|e| AgentError::encoding("the hub's signature key", e))?,
                credential: Credential::tls_deserialize_exact(&franking_credential[..])
                    .map_err(|e| AgentError::encoding("the hub's credential", e))?,
            })?;
            vec![
                // app_components: frank_aad, franking_agent,
                // participant_list, roles_list, base_room_policy; every
                // member's leaf must list them. frank_aad uses Safe AAD, so
                // it is in safe_aad too: "A component that uses Safe AAD is
                // listed in both app_components and safe_aad"
                // (mls-extensions-11 §5; bead mimid-hpg8).
                (
                    APP_COMPONENTS,
                    vec![
                        0x0a, 0x00, 0x20, 0x00, 0x21, 0x00, 0x22, 0x00, 0x25, 0x00, 0x27,
                    ],
                ),
                (SAFE_AAD, vec![0x02, 0x00, 0x20]),
                (FRANKING_AGENT, franking_agent),
                // The creator is the room's admin (decision
                // mimid-1wgh.56); in a one-to-one room, a member like the
                // other user.
                (
                    PARTICIPANT_LIST,
                    participant_list(&self.me, if options.direct { ROLE } else { ADMIN_ROLE })?,
                ),
                (ROLES_LIST, encode(&roles_list)?),
                (BASE_ROOM_POLICY, encode(&base_policy(options)?)?),
            ]
        };
        // decision mimid-1wgh.205: the call marker, empty, set once here.
        // A GroupContext component must be required (mls-extensions-11
        // §5), so it joins app_components too. 0xF022 sorts after every
        // other id here, so it goes last.
        if options.call {
            components.push((CALL_ROOM, Vec::new()));
            if let Some((_, list)) = components.iter_mut().find(|(id, _)| *id == APP_COMPONENTS) {
                *list = add_component_id(list, CALL_ROOM)?;
            }
        }
        // An open room has no base_room_policy to list the component in
        // (room-policy-04 §5), so it carries no status_notification_policy.
        if let Some(policy) = &options.status_notifications
            && !options.open
        {
            let data = encode(policy)?;
            let at = components
                .iter()
                .position(|(id, _)| *id > STATUS_NOTIFICATION_POLICY)
                .unwrap_or(components.len());
            components.insert(at, (STATUS_NOTIFICATION_POLICY, data));
            if let Some((_, list)) = components.iter_mut().find(|(id, _)| *id == APP_COMPONENTS) {
                *list = add_component_id(list, STATUS_NOTIFICATION_POLICY)?;
            }
        }
        if options.metadata {
            let metadata = room_metadata(&room, &options.name)?;
            let at = components
                .iter()
                .position(|(id, _)| *id > ROOM_METADATA)
                .unwrap_or(components.len());
            components.insert(at, (ROOM_METADATA, metadata));
            if let Some((_, list)) = components.iter_mut().find(|(id, _)| *id == APP_COMPONENTS) {
                *list = add_component_id(list, ROOM_METADATA)?;
            }
        }
        let senders = [ExternalSender {
            signature_key: sender.signature_key.to_vec(),
            identity: sender.identity.into_bytes(),
        }];
        // The group, its first Commit and the merge in one transaction,
        // as `Agent::build_commit` does for every later Commit. OpenMLS
        // writes each piece of a new group to the store as it goes, and a
        // write with no transaction open is a transaction of its own: 28
        // of them for one room, 112 of the 145 fsyncs a first private
        // message costs, with the caller holding the agent mutex across
        // all of them (beads mimid-604m.2, mimid-604m.6). Every step here
        // is synchronous, so the transaction closes before Room/create.
        let timed = crate::latency::MLS_CREATE_GROUP.start();
        let queued_at = self.wall_now_ms();
        let group_hex = hex::encode(&group_id);
        let entry = self
            .transaction(|agent| {
                // self-room.md §3.4: the marker is required of every leaf in
                // this group, and listed in this group's leaf alone.
                let leaf_components: &[u16] = if options.self_room {
                    &[MIMID_SELF_ROOM]
                } else {
                    &[]
                };
                let mut member = Member::create_with_leaf_components(
                    &agent.identity,
                    &group_id,
                    &senders,
                    &components,
                    leaf_components,
                )
                .map_err(|e| AgentError::mls("creating the MLS group", e))?;
                #[cfg(feature = "fail-points")]
                agent.fail_at(FailPoint::FirstCommit)?;
                let bundle = member
                    .commit(&agent.identity, &[], &[], &[], apply_commit_op)
                    .map_err(|e| AgentError::mls("the first Commit", e))?;
                member
                    .merge_pending_commit(&agent.identity)
                    .map_err(|e| AgentError::mls("merging the first Commit", e))?;
                let tree = member
                    .ratchet_tree()
                    .map_err(|e| AgentError::mls("the ratchet tree", e))?;
                // Bead mimid-hehk.107: the group is recorded with the room
                // it is for until the answer is handled, so a lost answer
                // or a crash leaves it named. Bead mimid-hehk.269: its
                // Room/create goes in the outbox in the same transaction,
                // so the next sync can send the same bytes again, and the
                // time of it starts the expiry.
                let wire = outbox::create_wire(&bundle.group_info, &tree).ok_or_else(|| {
                    AgentError::Invalid("the Room/create request is too large".to_owned())
                })?;
                let finish = outbox::Finish::CreateRoom {
                    group_id: group_hex.clone(),
                };
                agent.state.creating.insert(room.clone(), group_hex.clone());
                agent.state.creating_at.insert(room.clone(), queued_at);
                let id = outbox::insert(
                    agent.db(),
                    &room,
                    outbox::Kind::CreateRoom,
                    &wire,
                    None,
                    &[],
                    &[],
                    Some(&finish),
                    queued_at,
                )
                .map_err(|e| agent.dir.database_error("writing the outbox", e))?;
                Ok(outbox::Pending {
                    id,
                    room: room.clone(),
                    kind: outbox::Kind::CreateRoom,
                    wire,
                    content: None,
                    removed: Vec::new(),
                    added: Vec::new(),
                    finish: Some(finish),
                    queued_at,
                    retry_at: 0,
                    failures: 0,
                    sent: false,
                })
            })
            .await?;
        drop(timed);
        // Sent through the outbox: a success takes the room up and ends
        // the entry; a refusal removes the group, the creating record
        // and the entry; no answer leaves the entry, and the next sync
        // sends these same bytes again (bead mimid-hehk.269).
        self.send_create_room(&entry, false).await?;
        tracing::Span::current().record("room_id", room.as_str());
        Ok(room)
    }

    /// Records `room`, hosted by its hub with this device's group
    /// `member`, whose ID is `group_id` (hex), as a room this device is
    /// in, and no longer as one whose Room/create waits for its answer.
    /// The caller saves.
    fn take_up_room(&mut self, room: &str, group_id: String, member: Member) {
        self.state.creating.remove(room);
        self.state.creating_at.remove(room);
        self.state.group_rooms.insert(group_id, room.to_owned());
        self.members.insert(room.to_owned(), member);
        self.state.rooms.insert(
            room.to_owned(),
            Room {
                status: RoomStatus::Active,
                out_of_sync: None,
                auto_resync: false,
                joined_epoch: None,
                left_self_room: false,
            },
        );
    }

    /// Sends outbox entry `entry`, a Room/create, with its stored bytes
    /// (bead mimid-hehk.269). A success takes the room up and ends the
    /// entry ([`Agent::create_accepted`]); a refusal removes the group
    /// and the creating record with it. No answer, or one that asks for
    /// the request later, leaves the entry for the next sync, with the
    /// existing backoff or `retryAfter`. `again` is for an entry an
    /// earlier attempt left: a refusal is then reported as an
    /// [`Event::Problem`], and the fail point of the first call does not
    /// fire.
    async fn send_create_room(
        &mut self,
        entry: &outbox::Pending,
        again: bool,
    ) -> Result<(), AgentError> {
        let Some(outbox::Finish::CreateRoom { group_id }) = &entry.finish else {
            let why = "its outbox record is not a Room/create";
            self.transaction(|agent| agent.create_refused(entry, again, why))
                .await?;
            return if again {
                Ok(())
            } else {
                Err(AgentError::Invalid(format!(
                    "outbox entry {} is not a Room/create",
                    entry.id
                )))
            };
        };
        let Some((group_info, ratchet_tree)) = outbox::create_parts(&entry.wire) else {
            let why = "its Room/create request does not decode";
            self.transaction(|agent| agent.create_refused(entry, again, why))
                .await?;
            return if again {
                Ok(())
            } else {
                Err(AgentError::Invalid(format!(
                    "outbox entry {}'s Room/create request does not decode",
                    entry.id
                )))
            };
        };
        // The request is about to leave: mark it before the send so a
        // crash after this is ambiguous (decision mimid-1wgh.369).
        self.transaction(|agent| {
            outbox::mark_sent(agent.db(), entry.id)
                .map_err(|e| agent.dir.database_error("writing the outbox", e))
        })
        .await?;
        let sent = self
            .provider
            .create_room(&entry.room, group_info, ratchet_tree)
            .await;
        #[cfg(feature = "fail-points")]
        let sent = match sent {
            Ok(()) if !again => self.fail_at(FailPoint::AfterAccepted),
            other => other,
        };
        match sent {
            Ok(()) => {
                self.transaction(|agent| agent.create_accepted(entry, group_id))
                    .await
            }
            // The provider's or the hub's refusal: the request was not
            // applied, and making it again does not help (decision
            // mimid-1wgh.349). The group is of no use.
            Err(error) if error.request_outcome() == RequestOutcome::Refused => {
                let why = format!("the provider refused it: {error}");
                self.transaction(|agent| agent.create_refused(entry, again, &why))
                    .await?;
                if again { Ok(()) } else { Err(error) }
            }
            // Lost answer, serverFail, serverUnavailable, unauthorized or
            // rateLimited: the hub may have it, or it may pass later.
            // The entry stays, with the bytes; a later sync sends it
            // again, and the server answers an accepted one from its
            // record (bead mimid-hehk.269).
            Err(error) => {
                self.hold_for_retry_after(&entry.room, &error);
                self.back_off_outbox(entry, &error).await;
                tracing::info!(
                    name: "room_create_unanswered",
                    room_id = entry.room.as_str(),
                    error = &error as &dyn std::error::Error,
                    "Room/create got no answer or was asked for later; it is kept in the \
                     outbox and sent again at the next sync"
                );
                Err(error)
            }
        }
    }

    /// Inside a transaction: the hub accepted the Room/create of outbox
    /// entry `entry`, whose group has `group_id`. The room is taken up
    /// and the entry ends. If the account's Chats already took it up
    /// ([`Agent::take_up_created`]), only the entry is left to end
    /// (bead mimid-hehk.269).
    fn create_accepted(
        &mut self,
        entry: &outbox::Pending,
        group_id: &str,
    ) -> Result<(), AgentError> {
        if self.state.rooms.contains_key(&entry.room) {
            self.state.creating.remove(&entry.room);
            self.state.creating_at.remove(&entry.room);
            return self.drop_outbox(entry.id);
        }
        let member = hex::decode(group_id)
            .map_err(|e| with_causes(&e))
            .and_then(|id| Member::load(&self.identity, &id).map_err(|e| with_causes(&e)));
        match member {
            Ok(member) => {
                tracing::info!(
                    name: "created_room_taken_up",
                    room_id = entry.room.as_str(),
                    "a room whose Room/create is hosted; taken up"
                );
                self.take_up_room(&entry.room, group_id.to_owned(), member);
                self.drop_outbox(entry.id)
            }
            // Accepted, but the group this device made is gone. There is
            // no room to take up or mark out of sync; the user is told,
            // and the entry does not hold every later sync (AGENTS.md).
            Err(error) => {
                self.state.creating.remove(&entry.room);
                self.state.creating_at.remove(&entry.room);
                self.drop_outbox(entry.id)?;
                self.deliver(vec![Event::Problem {
                    room: Some(entry.room.clone()),
                    description: format!(
                        "the server accepted the new room, but this device cannot load its \
                         group: {error}"
                    ),
                }]);
                Ok(())
            }
        }
    }

    /// Inside a transaction: the Room/create of outbox entry `entry` was
    /// refused, or cannot be used, for `why`. The room's group, its
    /// creating record and its create entry are removed. `again` is for
    /// an entry an earlier attempt left, so the user is told
    /// (bead mimid-hehk.269).
    fn create_refused(
        &mut self,
        entry: &outbox::Pending,
        again: bool,
        why: &str,
    ) -> Result<(), AgentError> {
        let group_id = match &entry.finish {
            Some(outbox::Finish::CreateRoom { group_id }) => Some(group_id.as_str()),
            _ => None,
        };
        self.clear_creating(&entry.room, group_id)?;
        tracing::info!(
            name: "room_create_refused",
            room_id = entry.room.as_str(),
            reason = why,
            "Room/create was refused; the room's group and record are removed"
        );
        if again {
            self.deliver(vec![Event::Problem {
                room: Some(entry.room.clone()),
                description: format!("the new room was not made: {why}"),
            }]);
        }
        Ok(())
    }

    /// Removes the room's group, its [`State::creating`] and
    /// [`State::creating_at`] records and its Room/create outbox entry.
    /// `group_id` is the one the entry names, or the creating record's
    /// when it names none. A group that cannot be loaded is left for the
    /// sweep, which logs it, rather than holding up the records.
    fn clear_creating(&mut self, room: &str, group_id: Option<&str>) -> Result<(), AgentError> {
        let group_id = group_id
            .map(str::to_owned)
            .or_else(|| self.state.creating.get(room).cloned());
        // A room already taken up from the account's Chats is in use:
        // only its leftover create entry goes, never its group.
        if !self.state.rooms.contains_key(room)
            && let Some(group_id) = group_id
        {
            let member = hex::decode(&group_id)
                .map_err(|e| with_causes(&e))
                .and_then(|id| Member::load(&self.identity, &id).map_err(|e| with_causes(&e)));
            match member {
                Ok(member) => forget_group(&self.identity, member, &self.me, Some(room)),
                Err(error) => tracing::warn!(
                    name: "created_room_group_not_loaded",
                    room_id = room,
                    error = error.as_str(),
                    "the group of a Room/create that is being removed cannot be loaded"
                ),
            }
        }
        self.state.creating.remove(room);
        self.state.creating_at.remove(room);
        outbox::remove_room_kind(self.db(), room, outbox::Kind::CreateRoom)
            .map_err(|e| self.dir.database_error("writing the outbox", e))
    }

    /// Whether a legacy room still being created, with no Room/create
    /// outbox entry to retry, has anything that must keep it: any other
    /// outbox entry, or a message held or journaled for it
    /// (bead mimid-hehk.269).
    fn creating_has_activity(&self, room: &str, group_id: &str) -> Result<bool, AgentError> {
        let entries =
            outbox::all(self.db()).map_err(|e| self.dir.database_error("reading the outbox", e))?;
        if entries
            .iter()
            .any(|entry| entry.room == room && entry.kind != outbox::Kind::CreateRoom)
        {
            return Ok(true);
        }
        let held_room = format!("group:{group_id}");
        if self
            .state
            .held
            .iter()
            .any(|held| held.room == room || held.room == held_room)
        {
            return Ok(true);
        }
        crate::journal::has_message(self.db(), room)
            .map_err(|e| self.dir.database_error("reading the journal", e))
    }

    /// Takes up each room whose Room/create got no answer
    /// ([`State::creating`]) that `chats`, the account's Chats, list
    /// with a bound Chat: the provider makes a room's Chat when it hosts
    /// it (docs/design/binary-live-stream.md §8.4), so the hub has it,
    /// with the group this device made (bead mimid-hehk.107). A Chat
    /// left unbound by a leave or removal is no evidence of a live room
    /// (bead mimid-hehk.269). One whose group cannot be loaded is
    /// forgotten, and its Room/create entry with it. Hosted rooms are
    /// taken up first, from a fresh list or a cached one.
    ///
    /// A creating room whose Room/create outbox entry still exists is
    /// retryable: it is never expired here. The outbox retry is
    /// authoritative, and the server either takes it up, refuses it or
    /// leaves it for later (bead mimid-hehk.269).
    ///
    /// Hosted take-up happens only when `fresh` says `chats` was fetched
    /// for this pass. A cached list may start a missing `creating_at`,
    /// but it must not take up a room or drop its Room/create entry.
    /// A creating room with no Room/create outbox entry is a legacy
    /// record (or one whose entry was lost). Only when `fresh` is true,
    /// so `chats` can say which rooms are absent, and once it has been
    /// creating for the wait [`Agent::set_creating_expiry`] sets, with
    /// no messages and no other outbox entries, are its group and
    /// records removed. A state saved before `creating_at` existed gets
    /// its time at the first pass that sees it, even a cached one, so
    /// the upgrade does not expire it at once (bead mimid-hehk.269).
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the state or the outbox cannot be
    /// written or read.
    async fn take_up_created(
        &mut self,
        chats: &[crate::provider::OwnChat],
        fresh: bool,
    ) -> Result<(), AgentError> {
        if self.state.creating.is_empty() {
            return Ok(());
        }
        let now = self.wall_now_ms();
        let expiry = u64::try_from(self.creating_expiry.as_millis()).unwrap_or(u64::MAX);
        // The state, the groups and the outbox entries this changes are
        // one transaction, and the outbox writes take the write gate's
        // turn with them (bead mimid-hehk.269).
        self.transaction(|agent| {
            if fresh {
                let hosted: Vec<(String, String)> = agent
                    .state
                    .creating
                    .iter()
                    .filter(|(room, _)| chats.iter().any(|chat| chat.room == **room && chat.bound))
                    .map(|(room, group_id)| (room.clone(), group_id.clone()))
                    .collect();
                for (room, group_id) in hosted {
                    let member = hex::decode(&group_id)
                        .map_err(|e| with_causes(&e))
                        .and_then(|id| {
                            Member::load(&agent.identity, &id).map_err(|e| with_causes(&e))
                        });
                    match member {
                        Ok(member) => {
                            tracing::info!(
                                name: "created_room_taken_up",
                                room_id = room.as_str(),
                                "a room whose Room/create got no answer is hosted; taken up"
                            );
                            agent.take_up_room(&room, group_id, member);
                            // The hub has the room; sending the request again is
                            // not needed, and the entry must not wait for it.
                            outbox::remove_room_kind(agent.db(), &room, outbox::Kind::CreateRoom)
                                .map_err(|e| agent.dir.database_error("writing the outbox", e))?;
                        }
                        Err(error) => {
                            tracing::warn!(
                                name: "created_room_not_taken_up",
                                room_id = room.as_str(),
                                error = error.as_str(),
                                "a room whose Room/create got no answer is hosted, but its group \
                                 cannot be loaded"
                            );
                            agent.state.creating.remove(&room);
                            agent.state.creating_at.remove(&room);
                            outbox::remove_room_kind(agent.db(), &room, outbox::Kind::CreateRoom)
                                .map_err(|e| agent.dir.database_error("writing the outbox", e))?;
                        }
                    }
                }
            }

            // A state written before creating_at existed starts its clock
            // now, not at the epoch, and is not expired in this pass. A
            // cached list may start it too: starting a clock does not
            // claim that the room is absent (bead mimid-hehk.269).
            let observed: std::collections::BTreeSet<String> = agent
                .state
                .creating
                .keys()
                .filter(|room| !agent.state.creating_at.contains_key(*room))
                .cloned()
                .collect();
            for room in &observed {
                agent.state.creating_at.insert(room.clone(), now);
            }
            if !fresh {
                return Ok(());
            }

            // A Room/create outbox entry is authoritative: while it is
            // there, only its answer or the hosted Chat may end the
            // creating record. A legacy record has no such entry and may
            // be expired against this fresh list.
            let entries = outbox::all(agent.db())
                .map_err(|e| agent.dir.database_error("reading the outbox", e))?;
            let retryable: std::collections::BTreeSet<&str> = entries
                .iter()
                .filter(|entry| entry.kind == outbox::Kind::CreateRoom)
                .map(|entry| entry.room.as_str())
                .collect();
            let mut expired = Vec::new();
            for (room, group_id) in &agent.state.creating {
                if observed.contains(room) || retryable.contains(room.as_str()) {
                    continue;
                }
                if let Some(at) = agent.state.creating_at.get(room)
                    && now >= *at
                    && now - *at >= expiry
                {
                    expired.push((room.clone(), group_id.clone()));
                }
            }
            for (room, group_id) in expired {
                if agent.creating_has_activity(&room, &group_id)? {
                    continue;
                }
                tracing::info!(
                    name: "creating_room_expired",
                    room_id = room.as_str(),
                    "a legacy creating room with no Room/create outbox entry, with no bound Chat \
                     in a fresh Chat list and no messages or other outbox entries, is given up"
                );
                agent.clear_creating(&room, Some(&group_id))?;
            }
            Ok(())
        })
        .await
    }

    /// Whether this agent's own role in `room` holds
    /// `canAddParticipant` (room-policy-04 §3), or the room has no role
    /// list to say otherwise. A refusal of keyMaterial for want of this
    /// capability is the room's, not the target's, so it is not a
    /// consent request (decision mimid-1wgh.369).
    fn may_add_participant(&self, room: &str) -> bool {
        // A self room is fixed at one user, whatever its roles say.
        if self.is_self_room(room).unwrap_or(false) {
            return false;
        }
        let (Ok(participants), Ok(capabilities)) =
            (self.participant_roles(room), self.role_capabilities(room))
        else {
            return true;
        };
        let me = normalized_uri(&self.me);
        // A fixed-membership room's creator names the other participants
        // in its first Commit, while it is the only one (room-policy-04
        // §5; decision mimid-1wgh.89).
        if self.is_fixed_membership(room).unwrap_or(false) {
            return participants.len() == 1
                && participants
                    .first()
                    .is_some_and(|(user, _)| normalized_uri(user) == me);
        }
        let Some((_, role)) = participants
            .iter()
            .find(|(user, _)| normalized_uri(user) == me)
        else {
            return true;
        };
        let Some((_, capabilities)) = capabilities.iter().find(|(index, _)| index == role) else {
            return true;
        };
        capabilities.contains(&Capability::CAN_ADD_PARTICIPANT)
    }

    /// What the consent records say about inviting `user` to `room`, and
    /// the request that then exists there (decision mimid-1wgh.369).
    ///
    /// A room grant, or an any-room grant without a room revoke, needs
    /// no request. A room revoke, or an any-room revoke without a room
    /// grant, refuses the invite without one. Otherwise the request is
    /// made at the room's scope unless one is already pending there or
    /// for any room. A request-endpoint failure is returned as
    /// [`InviteConsent::Failed`], so the caller can still try
    /// KeyMaterial once.
    async fn invite_consent(
        &mut self,
        user: &str,
        room: &str,
    ) -> Result<InviteConsent, AgentError> {
        let requester = normalized_uri(&self.me).into_owned();
        let target = normalized_uri(user).into_owned();
        let room = normalized_uri(room).into_owned();
        let records = self.provider.handle().consents().await?;
        let mut room_decision = None;
        let mut any_decision = None;
        let mut room_requested = false;
        let mut any_requested = false;
        for record in records {
            if normalized_uri(&record.requester) != requester
                || normalized_uri(&record.target) != target
            {
                continue;
            }
            match record.room.as_deref().map(normalized_uri) {
                Some(scope) if scope == room => {
                    room_decision = record.decision;
                    room_requested = record.requested;
                }
                None => {
                    any_decision = record.decision;
                    any_requested = record.requested;
                }
                _ => {}
            }
        }
        if room_decision.as_deref() == Some("grant") {
            return Ok(InviteConsent::NotNeeded);
        }
        if room_decision.as_deref() == Some("revoke") {
            return Ok(InviteConsent::Refused(
                KeyMaterialUserCode::NoConsentForThisRoom,
            ));
        }
        if any_decision.as_deref() == Some("grant") {
            return Ok(InviteConsent::NotNeeded);
        }
        if any_decision.as_deref() == Some("revoke") {
            return Ok(InviteConsent::Refused(KeyMaterialUserCode::NoConsent));
        }
        if room_requested || any_requested {
            return Ok(InviteConsent::Pending {
                already_pending: true,
            });
        }
        let create_error = match self
            .provider
            .create_consent_in_room(&self.me, user, room.as_ref(), None)
            .await
        {
            Ok(()) => {
                return Ok(InviteConsent::Pending {
                    already_pending: false,
                });
            }
            Err(error) => error,
        };
        // The create may have lost a race, or its answer may have been
        // lost: look at the scope again before making a second record or
        // reporting the request undelivered.
        let Ok(records) = self.provider.handle().consents().await else {
            return Ok(InviteConsent::Failed(create_error));
        };
        let existing = records.into_iter().find(|record| {
            normalized_uri(&record.requester) == requester
                && normalized_uri(&record.target) == target
                && record.room.as_deref().map(normalized_uri).as_deref() == Some(room.as_str())
        });
        let Some(existing) = existing else {
            return Ok(InviteConsent::Failed(create_error));
        };
        if existing.requested {
            return Ok(InviteConsent::Pending {
                already_pending: true,
            });
        }
        match existing.decision.as_deref() {
            Some("grant") => return Ok(InviteConsent::NotNeeded),
            Some("revoke") => {
                return Ok(InviteConsent::Refused(
                    KeyMaterialUserCode::NoConsentForThisRoom,
                ));
            }
            _ => {}
        }
        match self
            .provider
            .update_consent(&existing.id, Some(true), None)
            .await
        {
            Ok(()) => Ok(InviteConsent::Pending {
                already_pending: false,
            }),
            Err(error) => Ok(InviteConsent::Failed(error)),
        }
    }

    /// The automatic reciprocal grant `grant` owes, from the records
    /// this account holds: whether the invitee has already granted or
    /// revoked this user at the room's scope or at any scope (decision
    /// mimid-1wgh.369). A room revoke wins over an any-room grant, and a
    /// room grant over an any-room revoke, as the consent decision does.
    fn reciprocal_decision(
        records: &[ConsentRecord],
        me: &str,
        invitee: &str,
        room: &str,
    ) -> ReciprocalDecision {
        let me = normalized_uri(me);
        let invitee = normalized_uri(invitee);
        let room = normalized_uri(room);
        let mut exact = None;
        let mut any_room = None;
        for record in records {
            if normalized_uri(&record.requester) != invitee || normalized_uri(&record.target) != me
            {
                continue;
            }
            match record.room.as_deref().map(normalized_uri) {
                Some(record_room) if record_room == room => exact = record.decision.clone(),
                None => any_room = record.decision.clone(),
                _ => {}
            }
        }
        if exact.as_deref() == Some("revoke") {
            ReciprocalDecision::Revoked
        } else if exact.as_deref() == Some("grant") {
            ReciprocalDecision::Satisfied
        } else if any_room.as_deref() == Some("revoke") {
            ReciprocalDecision::Revoked
        } else if any_room.as_deref() == Some("grant") {
            ReciprocalDecision::Satisfied
        } else {
            ReciprocalDecision::Grant
        }
    }

    /// The id of the exact room record for `invitee` and `room` in
    /// `records`, if there is one: the record an automatic grant updates
    /// rather than creates (decision mimid-1wgh.369).
    fn reciprocal_record_id(
        records: &[ConsentRecord],
        me: &str,
        invitee: &str,
        room: &str,
    ) -> Option<String> {
        let me = normalized_uri(me);
        let invitee = normalized_uri(invitee);
        let room = normalized_uri(room);
        records
            .iter()
            .find(|record| {
                normalized_uri(&record.requester) == invitee
                    && normalized_uri(&record.target) == me
                    && record.room.as_deref().map(normalized_uri).as_deref() == Some(room.as_ref())
            })
            .map(|record| record.id.clone())
    }

    fn is_already_exists(error: &AgentError) -> bool {
        matches!(error, AgentError::Method { kind, .. } if kind == "alreadyExists")
    }

    /// How an automatic grant attempt that failed for `error` ends: a
    /// refusal ends it, anything else is retried (decision
    /// mimid-1wgh.369).
    fn reciprocal_refusal(grant: &ReciprocalGrant, error: AgentError) -> ReciprocalAttempt {
        let description = format!(
            "the reciprocal consent grant for {} in {} failed: {}",
            grant.invitee,
            grant.room,
            with_causes(&error)
        );
        match error.request_outcome() {
            RequestOutcome::Refused => ReciprocalAttempt::Ended(description),
            RequestOutcome::Unknown | RequestOutcome::RetryLater => {
                ReciprocalAttempt::Retry(description)
            }
        }
    }

    /// The account's consent records, for an automatic grant's decision
    /// (decision mimid-1wgh.369). Kept as a small future of its own so
    /// the flush's loop does not carry the whole live-stream call in its
    /// state machine (AGENTS.md's stack note).
    fn reciprocal_records(
        &self,
    ) -> impl Future<Output = Result<Vec<ConsentRecord>, AgentError>> + Send {
        let provider = self.provider.handle();
        async move { provider.consents().await }
    }

    /// Creates or updates the exact-scope grant of `grant`: the
    /// operation [`Agent::allow_in_room`] performs, called directly so
    /// its future is small. `exact` is the existing record's id, if any.
    async fn write_reciprocal_grant(
        &mut self,
        grant: &ReciprocalGrant,
        exact: Option<String>,
    ) -> Result<(), AgentError> {
        let me = normalized_uri(&self.me).into_owned();
        match exact {
            Some(id) => self.provider.update_consent(&id, None, Some("grant")).await,
            None => {
                self.provider
                    .create_consent_in_room(&grant.invitee, &me, &grant.room, Some("grant"))
                    .await
            }
        }
    }

    /// Whether `grant`'s retry deadline has passed on this device's
    /// clock. The deadline runs from when it became ready, so an invite
    /// that waited in the outbox for acceptance keeps its full window
    /// (decision mimid-1wgh.369).
    fn reciprocal_deadline_passed(&self, grant: &ReciprocalGrant) -> bool {
        let ready_at = grant.ready_ms.unwrap_or(grant.created_ms);
        let deadline_ms =
            u64::try_from(RECIPROCAL_GRANT_RETRY_DEADLINE.as_millis()).unwrap_or(u64::MAX);
        self.wall_now_ms().saturating_sub(ready_at) >= deadline_ms
    }

    /// The deadline warning's text for `grant` (decision
    /// mimid-1wgh.369).
    fn reciprocal_deadline_detail(grant: &ReciprocalGrant) -> String {
        let detail = grant
            .last_error
            .clone()
            .unwrap_or_else(|| "no acknowledgement was received".to_owned());
        format!(
            "the reciprocal consent grant for {} in {} was not confirmed \
             within the retry deadline: {detail}",
            grant.invitee, grant.room
        )
    }

    /// Removes `grant`, past its retry deadline, and returns the warning
    /// that says so (decision mimid-1wgh.369).
    fn expire_reciprocal_grant(
        &mut self,
        id: i64,
        grant: &ReciprocalGrant,
    ) -> ReciprocalGrantWarning {
        self.state.reciprocal_grants.remove(&id);
        ReciprocalGrantWarning {
            room: grant.room.clone(),
            invitee: grant.invitee.clone(),
            description: Self::reciprocal_deadline_detail(grant),
        }
    }

    /// One flush of one due reciprocal grant (decision mimid-1wgh.369):
    /// whether it changed the map, and a warning to show, if any.
    async fn flush_reciprocal_grant_one(
        &mut self,
        id: i64,
        grant: ReciprocalGrant,
    ) -> (bool, Option<ReciprocalGrantWarning>) {
        if self.reciprocal_deadline_passed(&grant) {
            return (true, Some(self.expire_reciprocal_grant(id, &grant)));
        }
        // The same exact-scope operation as Agent::allow_in_room. It is
        // done here rather than by calling it so the grant's network
        // calls are not nested inside another large future: this runs
        // under a front end's request, where the stack is the runtime's
        // worker stack (AGENTS.md's stack note).
        let outcome = match self.reciprocal_records().await {
            Err(error) => ReciprocalAttempt::Retry(format!(
                "the consent records could not be read: {}",
                with_causes(&error)
            )),
            Ok(records) => {
                if self.reciprocal_deadline_passed(&grant) {
                    return (true, Some(self.expire_reciprocal_grant(id, &grant)));
                }
                let decision =
                    Self::reciprocal_decision(&records, &self.me, &grant.invitee, &grant.room);
                match decision {
                    ReciprocalDecision::Satisfied => ReciprocalAttempt::Satisfied,
                    ReciprocalDecision::Revoked => ReciprocalAttempt::Ended(format!(
                        "{} has revoked consent for this room; no automatic grant was made",
                        grant.invitee
                    )),
                    ReciprocalDecision::Grant => {
                        let exact = Self::reciprocal_record_id(
                            &records,
                            &self.me,
                            &grant.invitee,
                            &grant.room,
                        );
                        if self.reciprocal_deadline_passed(&grant) {
                            ReciprocalAttempt::Ended(Self::reciprocal_deadline_detail(&grant))
                        } else {
                            match self.write_reciprocal_grant(&grant, exact).await {
                                Ok(()) => ReciprocalAttempt::Granted,
                                Err(error) if Self::is_already_exists(&error) => {
                                    // The create may have lost a race, or its
                                    // answer may have been lost after the
                                    // server wrote it. Read the scope again
                                    // and make the same grant.
                                    match self.reciprocal_records().await {
                                        Err(error) => ReciprocalAttempt::Retry(format!(
                                            "the consent record could not be read after \
                                             alreadyExists: {}",
                                            with_causes(&error)
                                        )),
                                        Ok(records) => {
                                            if self.reciprocal_deadline_passed(&grant) {
                                                ReciprocalAttempt::Ended(
                                                    Self::reciprocal_deadline_detail(&grant),
                                                )
                                            } else {
                                                let decision = Self::reciprocal_decision(
                                                    &records,
                                                    &self.me,
                                                    &grant.invitee,
                                                    &grant.room,
                                                );
                                                match decision {
                                                    ReciprocalDecision::Satisfied => {
                                                        ReciprocalAttempt::Satisfied
                                                    }
                                                    ReciprocalDecision::Revoked => {
                                                        ReciprocalAttempt::Ended(format!(
                                                            "{} has revoked consent for this room; \
                                                             no automatic grant was made",
                                                            grant.invitee
                                                        ))
                                                    }
                                                    ReciprocalDecision::Grant => {
                                                        let exact = Self::reciprocal_record_id(
                                                            &records,
                                                            &self.me,
                                                            &grant.invitee,
                                                            &grant.room,
                                                        );
                                                        if exact.is_none() {
                                                            ReciprocalAttempt::Retry(
                                                                "the consent record exists but could not \
                                                                 be read again"
                                                                    .to_owned(),
                                                            )
                                                        } else if self
                                                            .reciprocal_deadline_passed(&grant)
                                                        {
                                                            ReciprocalAttempt::Ended(
                                                                Self::reciprocal_deadline_detail(
                                                                    &grant,
                                                                ),
                                                            )
                                                        } else {
                                                            match self
                                                                .write_reciprocal_grant(
                                                                    &grant, exact,
                                                                )
                                                                .await
                                                            {
                                                                Ok(()) => {
                                                                    ReciprocalAttempt::Granted
                                                                }
                                                                Err(error) => {
                                                                    Self::reciprocal_refusal(
                                                                        &grant, error,
                                                                    )
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(error) => Self::reciprocal_refusal(&grant, error),
                            }
                        }
                    }
                }
            }
        };
        match outcome {
            ReciprocalAttempt::Satisfied | ReciprocalAttempt::Granted => {
                self.state.reciprocal_grants.remove(&id);
                (true, None)
            }
            ReciprocalAttempt::Retry(detail) => {
                if self.reciprocal_deadline_passed(&grant) {
                    let mut overdue = grant.clone();
                    overdue.last_error = Some(detail);
                    return (true, Some(self.expire_reciprocal_grant(id, &overdue)));
                }
                let now = self.wall_now_ms();
                let Some(entry) = self.state.reciprocal_grants.get_mut(&id) else {
                    return (false, None);
                };
                let first = entry.last_error.is_none();
                entry.failures = entry.failures.saturating_add(1);
                let wait = outbox::RETRY.delay(entry.failures, None);
                entry.retry_at =
                    now.saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
                entry.last_error = Some(detail.clone());
                if !first {
                    return (true, None);
                }
                (
                    true,
                    Some(ReciprocalGrantWarning {
                        room: grant.room.clone(),
                        invitee: grant.invitee.clone(),
                        description: format!(
                            "the reciprocal consent grant for {} in {} is pending: {detail}",
                            grant.invitee, grant.room
                        ),
                    }),
                )
            }
            ReciprocalAttempt::Ended(detail) => {
                self.state.reciprocal_grants.remove(&id);
                (
                    true,
                    Some(ReciprocalGrantWarning {
                        room: grant.room.clone(),
                        invitee: grant.invitee.clone(),
                        description: detail,
                    }),
                )
            }
        }
    }

    /// Flushes the automatic reciprocal grants whose invite Commits have
    /// been accepted (decision mimid-1wgh.369), outside any database
    /// transaction. A grant is cleared only after the server's Ack, which
    /// follows its local write; an ambiguous answer leaves it for the
    /// next sync, which repeats the same idempotent create or update.
    /// Returns the warnings to show.
    async fn flush_reciprocal_grants(&mut self) -> Vec<ReciprocalGrantWarning> {
        let ready: Vec<(i64, ReciprocalGrant)> = self
            .state
            .reciprocal_grants
            .iter()
            .filter(|(_, grant)| grant.state == ReciprocalGrantState::ReadyToGrant)
            .map(|(id, grant)| (*id, grant.clone()))
            .collect();
        let mut warnings = Vec::new();
        let mut changed = false;
        for (id, grant) in ready {
            if !self.state.reciprocal_grants.contains_key(&id) {
                continue;
            }
            // The deadline is checked before any network write: an
            // overdue obligation ends with a warning, and a success
            // after the deadline is not allowed to make the grant.
            if self.reciprocal_deadline_passed(&grant) {
                warnings.push(self.expire_reciprocal_grant(id, &grant));
                changed = true;
                continue;
            }
            if grant.retry_at > self.wall_now_ms() {
                continue;
            }
            let (changed_one, warning) = self.flush_reciprocal_grant_one(id, grant).await;
            changed |= changed_one;
            warnings.extend(warning);
        }
        if !warnings.is_empty() {
            self.deliver(
                warnings
                    .iter()
                    .map(|warning| Event::Problem {
                        room: Some(warning.room.clone()),
                        description: warning.description.clone(),
                    })
                    .collect(),
            );
        }
        if changed && let Err(error) = self.save_now().await {
            tracing::warn!(
                name: "agent_reciprocal_grants_not_saved",
                error = &error as &dyn std::error::Error,
                "the reciprocal consent grants could not be saved; the next sync tries again"
            );
        }
        warnings
    }

    /// The automatic reciprocal grants this agent still owes, for a
    /// front end's `consents` listing (decision mimid-1wgh.369).
    #[must_use]
    pub fn reciprocal_grant_status(&self) -> Vec<crate::ReciprocalGrantStatus> {
        self.state
            .reciprocal_grants
            .values()
            .map(|grant| crate::ReciprocalGrantStatus {
                invitee: grant.invitee.clone(),
                room: grant.room.clone(),
                phase: match grant.state {
                    ReciprocalGrantState::AwaitingAcceptance => {
                        crate::ReciprocalGrantPhase::AwaitingAcceptance
                    }
                    ReciprocalGrantState::ReadyToGrant => crate::ReciprocalGrantPhase::ReadyToGrant,
                },
                created_ms: grant.created_ms,
                ready_ms: grant.ready_ms,
                retry_at: grant.retry_at,
                last_error: grant.last_error.clone(),
            })
            .collect()
    }

    /// The warning of a pending reciprocal grant for `invitee` in
    /// `room`, if there is one, for [`Agent::invite`]'s outcome.
    fn reciprocal_warning(&self, room: &str, invitee: &str) -> Option<String> {
        let invitee = normalized_uri(invitee);
        self.state
            .reciprocal_grants
            .values()
            .find(|grant| grant.room == room && normalized_uri(&grant.invitee) == invitee)
            .map(|grant| {
                grant.last_error.clone().unwrap_or_else(|| {
                    format!(
                        "the reciprocal consent grant for {} in {room} is pending",
                        grant.invitee
                    )
                })
            })
    }

    /// Marks the reciprocal grant of outbox entry `entry` ready to
    /// flush, when it has one, and stamps when it became ready so its
    /// retry deadline starts then (decision mimid-1wgh.369).
    fn mark_reciprocal_ready(&mut self, entry: i64) {
        let now = self.wall_now_ms();
        if let Some(grant) = self.state.reciprocal_grants.get_mut(&entry) {
            if grant.state != ReciprocalGrantState::ReadyToGrant {
                grant.state = ReciprocalGrantState::ReadyToGrant;
                grant.ready_ms = Some(now);
            } else if grant.ready_ms.is_none() {
                grant.ready_ms = Some(now);
            }
        }
    }

    /// Settles the reciprocal grant of outbox entry `entry` when the
    /// entry itself is going away without a definite answer. A sent
    /// entry is ambiguous, so its grant stays ready; one definitely
    /// never sent, such as an invite held behind another entry until it
    /// expired, takes its obligation with it (decision mimid-1wgh.369).
    fn settle_reciprocal_after_outbox_loss(&mut self, entry: &outbox::Pending) {
        let Some(grant) = self.state.reciprocal_grants.get(&entry.id) else {
            return;
        };
        if grant.state == ReciprocalGrantState::ReadyToGrant {
            return;
        }
        if entry.sent {
            self.mark_reciprocal_ready(entry.id);
        } else {
            self.state.reciprocal_grants.remove(&entry.id);
        }
    }

    /// Drops the reciprocal grant of outbox entry `entry`, when it has
    /// one: the invite was definitely refused, or the entry is known
    /// never to have been sent (decision mimid-1wgh.369).
    fn drop_reciprocal(&mut self, entry: i64) {
        self.state.reciprocal_grants.remove(&entry);
    }

    /// Adds `user` to `room`: their KeyPackages through KeyMaterial/fetch
    /// (protocol-07 §5.2), then one Commit with the Adds and one
    /// ParticipantListUpdate (§3.2). The server fans the Commit and the
    /// Welcome out.
    ///
    /// If key material is refused for want of consent, a room-scoped
    /// request is made first and the result is
    /// [`InviteOutcome::ConsentRequested`], without consuming a
    /// KeyPackage (decision mimid-1wgh.369). An explicit revoke makes no
    /// request and no KeyMaterial/fetch.
    ///
    /// # Errors
    ///
    /// [`AgentError::NotReached`] if the provider has not been reached since
    /// the agent started without it; [`AgentError::Invalid`] for a `user`
    /// that is not a user URI or is already a participant, for an X.509
    /// KeyPackage that does not validate, for a KeyPackage that presents
    /// another SCID than the one `user` is pinned to, or none where one is
    /// pinned (a security refusal a front end should show), and, before
    /// any KeyPackage is fetched, while an entry of `room` waits in the
    /// outbox (bead mimid-hehk.90);
    /// [`AgentError::NoKeyMaterial`] if the user has not consented or has
    /// no usable KeyPackage, [`AgentError::Refused`] if the hub refuses the
    /// Commit, [`AgentError::UpdateQueued`] if it is queued, and the
    /// errors of building it.
    #[tracing::instrument(
        level = "debug",
        name = "agent_invite",
        skip_all,
        fields(room_id = %room, user = %user)
    )]
    pub async fn invite(&mut self, room: &str, user: &str) -> Result<InviteOutcome, AgentError> {
        let (outcome, target) = self.invite_inner(room, user).await?;
        if !matches!(outcome, InviteOutcome::Invited { .. }) {
            return Ok(outcome);
        }
        // The Commit was accepted. Flush its reciprocal grant here, so a
        // caller that is not polling learns at once when it is still
        // pending; the membership stays regardless (decision
        // mimid-1wgh.369). This is outside `invite_inner`'s future so
        // that large state machine is not on the stack while the
        // provider is called (AGENTS.md's stack note).
        let warnings = Box::pin(self.flush_reciprocal_grants()).await;
        let warning = self.reciprocal_warning(room, &target).or_else(|| {
            warnings
                .into_iter()
                .find(|warning| {
                    warning.room == room
                        && normalized_uri(&warning.invitee) == normalized_uri(&target)
                })
                .map(|warning| warning.description)
        });
        Ok(InviteOutcome::Invited { warning })
    }

    /// [`Agent::invite`] up to and including the invite's Commit, with
    /// the verified identity of the invitee for the reciprocal grant.
    async fn invite_inner(
        &mut self,
        room: &str,
        user: &str,
    ) -> Result<(InviteOutcome, String), AgentError> {
        self.require_provider("inviting a user")?;
        if user_uri_domain(user).is_none() {
            return Err(AgentError::Invalid(format!("{user} is not a user URI")));
        }
        let before = participants(self.member(room)?)?;
        if before
            .iter()
            .any(|u| normalized_uri(u) == normalized_uri(user))
        {
            return Err(AgentError::Invalid(format!(
                "{user} is already a participant"
            )));
        }
        let did_webvh_room = self
            .member(room)?
            .did_webvh_heads(&self.identity)
            .ok()
            .flatten()
            .and(self.identity.did_webvh_code_points());
        let required = required_capabilities(did_webvh_room);
        let request_required = RequiredCapabilities::tls_deserialize_exact(&required)
            .map_err(|e| AgentError::encoding("own RequiredCapabilities", e))?;
        // Before the KeyPackages are fetched, so a Commit that could not
        // be built uses up none of them, and before a consent request is
        // made: at the cap the automatic invitation is refused with no
        // side effect (decision mimid-1wgh.369).
        self.nothing_waits(room)?;
        self.check_reciprocal_grant_capacity()?;
        let may_add = self.may_add_participant(room);
        // Boxed: the state machine (record lookup, create, refresh) is
        // large enough to overflow a worker's stack when it is inlined
        // into every invite's future (AGENTS.md's stack note).
        let consent = Box::pin(self.invite_consent(user, room)).await?;
        let (request_pending, request_error) = match consent {
            InviteConsent::NotNeeded => (None, None),
            InviteConsent::Refused(code) => {
                return Err(AgentError::NoKeyMaterial {
                    user: user.to_owned(),
                    code: code.name().to_owned(),
                    request_error: None,
                });
            }
            InviteConsent::Pending { already_pending } => (Some(already_pending), None),
            InviteConsent::Failed(error) => (None, Some(Box::new(error))),
        };
        let request = key_material_request(&self.me, user, room, &required)?;
        let response = self.provider.key_material(&request).await?;
        match response.user_status {
            KeyMaterialUserCode::Success | KeyMaterialUserCode::PartialSuccess => {}
            KeyMaterialUserCode::NoConsent | KeyMaterialUserCode::NoConsentForThisRoom => {
                if let Some(already_pending) = request_pending.filter(|_| may_add) {
                    return Ok((
                        InviteOutcome::ConsentRequested {
                            user: user.to_owned(),
                            room: room.to_owned(),
                            already_pending,
                        },
                        user.to_owned(),
                    ));
                }
                return Err(AgentError::NoKeyMaterial {
                    user: user.to_owned(),
                    code: response.user_status.name().to_owned(),
                    request_error,
                });
            }
            code => {
                return Err(AgentError::NoKeyMaterial {
                    user: user.to_owned(),
                    code: code.name().to_owned(),
                    request_error,
                });
            }
        }
        let mut target = user.to_owned();
        let mut key_packages = Vec::new();
        for client in &response.clients {
            if let ClientKeyMaterial::Success { key_package, .. } = client {
                let info = key_package
                    .verify(SystemTime::now())
                    .map_err(|e| AgentError::encoding("a KeyPackage does not verify", e))?;
                // In a did_webvh room the KeyPackage must also list the
                // record component, which the request could not ask for
                // (decision mimid-1wgh.4.81.36); one that does not could
                // not be added, so it is not used.
                if let Some(code_points) = did_webvh_room
                    && !mimi_mls::didwebvh::key_package_lists_record(
                        &info,
                        &request_required,
                        code_points,
                    )
                {
                    tracing::info!(
                        name: "key_package_without_did_webvh_record",
                        "a KeyPackage from a did_webvh room's keyMaterial request does not list \
                         the record component; not used"
                    );
                    continue;
                }
                // An x509 KeyPackage must validate against this agent's
                // anchors now: refused here, where the agent adds the
                // user itself, though only reported for a member already
                // in a room (decision mimid-1wgh.190; module crate::x509).
                let x509 = match self.identity.x509_trust() {
                    Some(trust) => info.x509(trust, unix_now()).map_err(|e| {
                        AgentError::Invalid(format!(
                            "an X.509 KeyPackage for {user} does not validate: {}",
                            with_causes(&e)
                        ))
                    })?,
                    None => None,
                };
                let x509_user = x509.as_ref().and_then(|x509| x509.user_uri());
                // A did_webvh KeyPackage names its user in its verified log
                // (decision mimid-1wgh.4.81.21).
                let did_webvh = match self.identity.did_webvh_code_points() {
                    Some(code_points) => info.did_webvh(code_points).map_err(|e| {
                        AgentError::malformed(
                            "KeyMaterial/fetch",
                            format!(
                                "a did_webvh KeyPackage does not verify: {}",
                                with_causes(&e)
                            ),
                        )
                    })?,
                    None => None,
                };
                // The URI as given may be another spelling of the one in
                // the credential (RFC 3986 §6.2.2; decision mimid-1wgh.52):
                // compare normal forms, then use the credential's bytes.
                // An x509 KeyPackage names its user in its one user URI SAN
                // (decision mimid-1wgh.187).
                let identity = match (&did_webvh, &x509_user) {
                    (Some(log), _) => mimi_mls::didwebvh::mimi_user_uri(log),
                    (None, Some(uri)) => Some(uri.as_str()),
                    (None, None) => info
                        .identity()
                        .and_then(|bytes| std::str::from_utf8(bytes).ok()),
                }
                .ok_or_else(|| {
                    AgentError::malformed("KeyMaterial/fetch", "a KeyPackage names no user")
                })?;
                if normalized_uri(identity) != normalized_uri(user) {
                    return Err(AgentError::malformed(
                        "KeyMaterial/fetch",
                        format!("a KeyPackage for another identity ({identity})"),
                    ));
                }
                // draft-atwood-mls-didwebvh-credential-01 §Reference
                // Identifiers: the SCID pinned for this contact.
                let mut pins = self.state.pinned_scids.clone();
                if let Pin::Changed { pinned, presented } = check_pin(
                    &mut pins,
                    &normalized_uri(identity),
                    did_webvh.as_ref().map(|log| log.scid()),
                ) {
                    // Kept for Agent::accept_identity: the contact has no
                    // leaf in a room this agent shares to read it from
                    // again (docs/design/identity-trust.md §4.2). The
                    // refusal stands if it cannot be kept.
                    if let Some(scid) = &presented {
                        self.state
                            .record_presented_scid(&normalized_uri(identity), scid);
                        if let Err(e) = self.save_now().await {
                            tracing::warn!(
                                name: "presented_scid_not_saved",
                                error = &e as &dyn std::error::Error,
                                "the SCID a refused KeyPackage presented was not saved"
                            );
                        }
                    }
                    return Err(AgentError::Invalid(format!(
                        "{identity} is pinned to SCID {pinned}, and a KeyPackage presents {}",
                        presented.as_deref().unwrap_or("a BasicCredential")
                    )));
                }
                self.state.pinned_scids = pins;
                target = identity.to_owned();
                key_packages.push(encode(key_package)?);
            }
        }
        if key_packages.is_empty() {
            return Err(AgentError::NoKeyMaterial {
                user: user.to_owned(),
                code: "no usable KeyPackage".to_owned(),
                request_error,
            });
        }
        let adds: Vec<&[u8]> = key_packages.iter().map(Vec::as_slice).collect();
        let role = self.member_role(room)?;
        let update = list_change(vec![], &[target.as_str()], role)?;
        let grant = outbox::Finish::ReciprocalGrant {
            invitee: target.clone(),
        };
        self.commit_with_finish(room, &adds, &[], &[update], "invite", Some(&grant))
            .await?;
        Ok((InviteOutcome::Invited { warning: None }, target))
    }

    /// The user URI of the member that sent pending invite `number`: the
    /// identity in the credential of the leaf that signed the Welcome's
    /// GroupInfo (RFC 9420 §12.4.3.1). Read without joining; the invite
    /// stays pending and its KeyPackage unused, so a caller can decide
    /// from it whether to [`Agent::join`].
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchInvite`], or the MLS error of staging the
    /// Welcome.
    pub fn inviter(&self, number: u64) -> Result<String, AgentError> {
        let (welcome, tree) = self.invite_material(number)?;
        let identity = Member::welcome_sender(&self.identity, &welcome, tree.as_deref())
            .map_err(|e| AgentError::mls("reading the Welcome", e))?;
        Ok(String::from_utf8_lossy(&identity).into_owned())
    }

    /// The inviter, room URI and room name of pending invite `number`,
    /// from one staging of its Welcome (RFC 9420 §12.4.3.1), checked as
    /// [`Member::welcome_details`] checks it: the GroupInfo signature, the
    /// tree, and the inviter's credential bound to its leaf; the rest of
    /// what [`Agent::join`] checks is left to the join. Read without joining, as
    /// [`Agent::inviter`] is: OpenMLS consumes the KeyPackage only when a
    /// staged Welcome becomes a group, so the invite stays pending and
    /// [`Agent::join`] can still use it.
    ///
    /// The staging is done once per invite, and once more when its ratchet
    /// tree arrives: a later call answers from what it gave (bead
    /// mimid-hehk.9), since nothing it verified can change while the
    /// invite is pending. [`Agent::join`] stages the Welcome again
    /// whatever this kept.
    ///
    /// A staging that fails for good, because of the Welcome itself
    /// (malformed, failing verification, or for none of this device's
    /// KeyPackages), discards the invite in one transaction: it leaves
    /// [`Agent::invites`] and the `pending_invite` table, its Welcome is
    /// not taken again if delivered again, and an [`Event::Problem`]
    /// tells the user (bead mimid-hehk.279, Mark 2026-12-12). One that
    /// fails in this device's storage keeps the invite, and the next call
    /// stages it again.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchInvite`]; [`AgentError::InviteDiscarded`] when
    /// the invite was discarded; the MLS error of a staging that may pass
    /// later; and the errors of saving the state.
    pub async fn invite_details(&mut self, number: u64) -> Result<InviteDetails, AgentError> {
        #[cfg(feature = "fail-points")]
        self.fail_at(FailPoint::ReadInvite)?;
        // An invite gone (joined or declined) leaves the cache here, the
        // one place that reads it.
        let invites = &self.state.invites;
        self.staged_invites
            .retain(|n, _| invites.iter().any(|i| i.number == *n));
        let has_ratchet_tree = invites
            .iter()
            .find(|i| i.number == number)
            .ok_or(AgentError::NoSuchInvite(number))?
            .ratchet_tree
            .is_some();
        // The staging is a function of the Welcome, the tree and this
        // device's KeyPackage keys, none of which changes while the
        // invite is pending under this number but the tree, which only
        // arrives (bead mimid-hehk.9). Only a staging that succeeded is
        // kept: one that failed for good discards the invite, and one
        // that failed in storage is tried again at the next call (bead
        // mimid-hehk.279).
        let cached = self
            .staged_invites
            .get(&number)
            .filter(|staged| staged.has_ratchet_tree == has_ratchet_tree);
        let details = match cached {
            Some(staged) => staged.details.clone(),
            None => {
                let (welcome, tree) = self.invite_material(number)?;
                #[cfg(feature = "fail-points")]
                {
                    self.welcome_stagings += 1;
                }
                let details =
                    match Member::welcome_details(&self.identity, &welcome, tree.as_deref()) {
                        Ok(details) => details,
                        Err(e) if welcome_fails_for_good(&e) => {
                            self.transaction(|agent| agent.discard_invite(number, &e))
                                .await?;
                            return Err(AgentError::InviteDiscarded {
                                number,
                                source: e.into(),
                            });
                        }
                        Err(e) => return Err(AgentError::mls("reading the Welcome", e)),
                    };
                self.staged_invites.insert(
                    number,
                    StagedInvite {
                        has_ratchet_tree,
                        details: details.clone(),
                    },
                );
                details
            }
        };
        let metadata = details.group.components.get(&ROOM_METADATA);
        // room-policy-04 §5, as `Agent::base_room_policy` reads it from
        // a joined room: the Welcome carries the same component.
        let parent = details
            .group
            .components
            .get(&BASE_ROOM_POLICY)
            .and_then(|data| BaseRoomPolicy::tls_deserialize_exact(data).ok())
            .and_then(|base| {
                bool::from(base.parent_dependant)
                    .then(|| base.parent_room.first().map(|uri| uri.as_str().to_owned()))
                    .flatten()
            });
        let chat_room = self
            .state
            .invites
            .iter()
            .find(|i| i.number == number)
            .and_then(|i| i.room.as_deref());
        let call = details.group.components.contains_key(&CALL_ROOM);
        Ok(InviteDetails {
            inviter: String::from_utf8_lossy(&details.sender).into_owned(),
            room: room_of_group(
                &details.group.group_id,
                metadata.map(Vec::as_slice),
                chat_room,
            ),
            room_name: metadata
                .and_then(|data| RoomMetaData::tls_deserialize_exact(data).ok())
                .map(|metadata| metadata.room_name.as_str().to_owned()),
            parent,
            call,
        })
    }

    /// The Welcome and ratchet tree (if any) of pending invite `number`,
    /// each read from its row once saved (beads mimid-hehk.274,
    /// mimid-hehk.319).
    fn invite_material(&self, number: u64) -> Result<(Vec<u8>, Option<Vec<u8>>), AgentError> {
        use crate::state::Octets;
        let invite = self
            .state
            .invites
            .iter()
            .find(|i| i.number == number)
            .ok_or(AgentError::NoSuchInvite(number))?;
        let not_in_row = |what: &str| AgentError::State {
            path: self.dir.path().to_owned(),
            detail: format!("{what} of invite {number} is not in its row"),
            source: None,
        };
        let row = if invite.welcome == Octets::Stored || invite.ratchet_tree == Some(Octets::Stored)
        {
            crate::state::invite_octets(self.db(), number)
                .map_err(|e| self.dir.database_error("reading an invite's Welcome", e))?
        } else {
            None
        };
        let welcome = match &invite.welcome {
            Octets::Unsaved(welcome) => welcome.clone(),
            Octets::Stored => row
                .as_ref()
                .map(|(welcome, _)| welcome.clone())
                .ok_or_else(|| not_in_row("the Welcome"))?,
        };
        let tree = match &invite.ratchet_tree {
            None => None,
            Some(Octets::Unsaved(tree)) => Some(tree.clone()),
            Some(Octets::Stored) => Some(
                row.and_then(|(_, tree)| tree)
                    .ok_or_else(|| not_in_row("the ratchet tree"))?,
            ),
        };
        Ok((welcome, tree))
    }

    /// Joins the room of pending invite `number` from its Welcome, and
    /// returns the room URI. Messages for the room that arrived before the
    /// join are processed; their events come with the next
    /// [`Agent::poll`]. A message of an epoch before the one the Welcome
    /// puts this device in, now or later, is skipped without an event:
    /// the device holds no secret to read it with (decision
    /// mimid-1wgh.181).
    ///
    /// A Welcome whose group's `room_metadata.room_uri` is not the room of
    /// the Chat it came in (decision mimid-1wgh.351), or that names a room
    /// this device holds under another group, is refused (bead
    /// mimid-hehk.114): the invite is dropped, nothing is joined, and an
    /// [`Event::Problem`] says why at the next [`Agent::poll`].
    ///
    /// # Errors
    ///
    /// [`AgentError::NotReached`] if the provider has not been reached since
    /// the agent started without it, [`AgentError::NoSuchInvite`], the MLS
    /// error of joining (the invite stays pending), or
    /// [`AgentError::Invalid`] for a refused Welcome.
    pub async fn join(&mut self, number: u64) -> Result<String, AgentError> {
        self.require_provider("joining a room")?;
        // One transaction: the held messages the join decrypts leave the
        // state as their events enter the journal.
        self.transaction(|agent| agent.join_now(number, false))
            .await?
            .map_err(|why| AgentError::Invalid(format!("the invite was refused: {why}")))
    }

    /// Inside a transaction: joins the group of pending invite `number`
    /// from its Welcome, and returns the room URI. With `declining`, for
    /// [`Agent::decline_invite`]: the room is noted in the state's
    /// `declining` list first, so no event of it is delivered, and the
    /// contacts of its members are not checked.
    ///
    /// `Ok(Err(why))` is a Welcome refused after the MLS join (bead
    /// mimid-hehk.114): its group's `room_uri` is not the room of the Chat
    /// it came in (decision mimid-1wgh.351 has the two equal, byte for
    /// byte), or the room it names is one this device holds under another
    /// group. The invite is dropped, the new group's state deleted and an
    /// [`Event::Problem`] delivered; nothing else changes, and the caller
    /// lets the transaction commit.
    fn join_now(
        &mut self,
        number: u64,
        declining: bool,
    ) -> Result<Result<String, String>, AgentError> {
        let index = self
            .state
            .invites
            .iter()
            .position(|i| i.number == number)
            .ok_or(AgentError::NoSuchInvite(number))?;
        #[cfg(feature = "fail-points")]
        self.fail_at(FailPoint::JoinWelcome)?;
        let (welcome, tree) = self.invite_material(number)?;
        // A group this device left before, perhaps under an earlier
        // version that kept its state: OpenMLS refuses the Welcome while
        // the state is there.
        if let Ok(group_id) = Member::welcome_group_id(&self.identity, &welcome, tree.as_deref())
            && !self.members.values().any(|m| m.group_id() == group_id)
            && let Ok(stale) = Member::load(&self.identity, &group_id)
        {
            forget_group(&self.identity, stale, &self.me, None);
        }
        let timed = crate::latency::MLS_WELCOME.start();
        let member = Member::join_welcome(&self.identity, &welcome, tree.as_deref())
            .map_err(|e| AgentError::mls("joining from the Welcome", e))?
            .member;
        drop(timed);
        let used = self.state.invites.remove(index);
        let chat_room = used.room;
        self.state.consume_welcome(used.digest);
        // The room is the room metadata's room_uri when the group has one,
        // else the roomId of the Chat the Welcome came in (a Room/create
        // room, whose group ID is random; bead mimid-6vsz), else the group
        // ID.
        let room = room_of_group(
            member.group_id(),
            member.component(ROOM_METADATA),
            chat_room.as_deref(),
        )
        .ok_or_else(|| AgentError::Invalid("the group has no room URI".to_owned()))?;
        // Bead mimid-hehk.114: a hostile provider or peer must not put a
        // group of its own in place of a room the user is in. A room the
        // user has left holds no group (Agent::finish_leaving), so an
        // invite back into it still joins.
        let room_uri = member
            .component(ROOM_METADATA)
            .and_then(|data| RoomMetaData::tls_deserialize_exact(data).ok())
            .map(|metadata| metadata.room_uri.as_str().to_owned());
        let refusal = match (&room_uri, &chat_room) {
            (Some(uri), Some(chat)) if uri != chat => Some(format!(
                "its group's room_uri {uri} is not {chat}, the room it was stored for"
            )),
            _ if self
                .members
                .get(&room)
                .is_some_and(|held| held.group_id() != member.group_id()) =>
            {
                Some(format!(
                    "it names {room}, which this device holds under another group"
                ))
            }
            _ => None,
        };
        if let Some(why) = refusal {
            tracing::warn!(
                name: "welcome_refused",
                number,
                room_id = room.as_str(),
                reason = why.as_str(),
                "a Welcome naming a room it cannot be for was refused"
            );
            // Its held messages are of a group this device no longer has
            // (bead mimid-hehk.284); those under `room` are not, `room`
            // being one the forged Welcome only claims.
            let keys = held_keys(member.group_id());
            forget_group(&self.identity, member, &self.me, Some(&room));
            self.state.drop_held(&keys);
            self.deliver(vec![Event::Problem {
                room: None,
                description: format!("an invite was refused: {why}"),
            }]);
            self.save()?;
            return Ok(Err(why));
        }
        self.state
            .group_rooms
            .insert(hex::encode(member.group_id()), room.clone());
        let held_key = format!("group:{}", hex::encode(member.group_id()));
        // The epoch the Welcome put this device in: an event of an earlier
        // one, which the server may show a joiner (decision
        // mimid-1wgh.181), is skipped as from before the join.
        let epoch = member.epoch();
        self.members.insert(room.clone(), member);
        self.state.rooms.insert(
            room.clone(),
            Room {
                status: RoomStatus::Active,
                out_of_sync: None,
                auto_resync: false,
                joined_epoch: Some(epoch),
                left_self_room: false,
            },
        );
        let (replay, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.state.held)
            .into_iter()
            .partition(|held| held.room == room || held.room == held_key);
        self.state.held = keep;
        // Read before a save deletes their rows.
        let replay = crate::state::held_octets(self.db(), replay)
            .map_err(|e| self.dir.database_error("reading the held messages", e))?;
        self.state.declining.retain(|r| *r != room);
        let mut events = Vec::new();
        if declining {
            self.note_declining(&room);
        } else {
            events = self.check_contacts(&room);
        }
        self.save()?;
        self.replay(&room, replay, &mut events)?;
        self.deliver(events);
        self.save()?;
        Ok(Ok(room))
    }

    /// Adds `room` to the state's `declining` list, which keeps at most
    /// [`MAX_DECLINING`] rooms: past that, the oldest this device is out
    /// of goes.
    fn note_declining(&mut self, room: &str) {
        self.state.declining.push(room.to_owned());
        while self.state.declining.len() > MAX_DECLINING {
            let out = self.state.declining.iter().position(|r| {
                self.state
                    .rooms
                    .get(r)
                    .is_none_or(|room| room.status == RoomStatus::Left)
            });
            match out {
                Some(index) => {
                    self.state.declining.remove(index);
                }
                None => break,
            }
        }
    }

    /// Processes `held`, messages stored for `room` before this device
    /// joined it, in order, each with its octets
    /// ([`crate::state::held_octets`]).
    fn replay(
        &mut self,
        room: &str,
        held: Vec<(Held, Option<HeldOctets>)>,
        events: &mut Vec<Event>,
    ) -> Result<(), AgentError> {
        for (held, octets) in held {
            let Some(octets) = octets else {
                events.push(Event::Problem {
                    room: Some(room.to_owned()),
                    description: "a held message is no longer stored".to_owned(),
                });
                continue;
            };
            let frank = match octets
                .frank
                .as_deref()
                .map(|f| Frank::tls_deserialize_exact(f).ok())
            {
                None => None,
                Some(Some(frank)) => Some(frank),
                Some(None) => {
                    events.push(Event::Problem {
                        room: Some(room.to_owned()),
                        description: "a held message's frank no longer decodes".to_owned(),
                    });
                    continue;
                }
            };
            match MLSMessage::tls_deserialize_exact(&octets.message[..]) {
                Ok(message) => {
                    self.incoming_mls(&message, held.accepted_at, frank.as_ref(), events)?;
                }
                Err(_) => events.push(Event::Problem {
                    room: Some(room.to_owned()),
                    description: "a held message no longer decodes".to_owned(),
                }),
            }
        }
        Ok(())
    }

    /// Joins, by external Commit, every room of this user that this
    /// device is not in (decision mimid-1wgh.61): a new device of a user
    /// ends up in the user's rooms (protocol-07 §3.6). The rooms are the
    /// `roomId`s of the account's Chats (docs/design/binary-live-stream.md
    /// §8.1, §8.2); each one this device does not know gets
    /// GroupInfo/fetch (protocol-07 §5.6) and an external Commit through
    /// Room/update. A room joins only if a device of the user accepted it
    /// (bead mimid-f2rn; decision mimid-1wgh.63): its Chat's
    /// `privateMetadata` holds `{"accepted": true}` in
    /// [`crate::ACCEPTED_NAMESPACE`]. Being added by another
    /// user's Add is not acceptance: the invite policy, or the user, of a
    /// device that got the Welcome decides that ([`Agent::join`]). A room
    /// also joins only if the group already holds a client of this user,
    /// so a participant whose clients were all kicked does not come back
    /// this way, only by asking ([`Agent::join_open`]; decision
    /// mimid-1wgh.364), and never if this device has a pending invite to
    /// it. A room this device has a record of, one it left or was removed
    /// from included, is not joined either. The
    /// hub's room policy decides (room-policy-04 §8.1.1 `canAddOwnClient`).
    ///
    /// First, it records each room this device is an active member of as
    /// accepted (so a Welcome joined with [`Agent::join`], a room made
    /// with [`Agent::host_room`] and a room joined this way are all
    /// accepted, and so are rooms joined before acceptance was recorded),
    /// and removes the record of each room this device left or was
    /// removed from since the last call. Another device still in such a
    /// room records it again.
    ///
    /// A room whose GroupInfo the hub refuses, or that fails the checks,
    /// is not tried again until the agent is opened again, and the group
    /// state of a room not joined is deleted. A room with
    /// pending proposals is tried again at the next call. Each joined room
    /// gets an [`Event::MembersChanged`] at the next [`Agent::poll`];
    /// messages from before the join are skipped.
    ///
    /// # Errors
    ///
    /// The errors of reading the account's Chats, and
    /// [`AgentError::Database`] if the state cannot be saved. A room that
    /// is not joined is in [`OwnRoomsJoined::failed`] or
    /// [`OwnRoomsJoined::skipped`], not an error.
    pub async fn join_own_rooms(&mut self) -> Result<OwnRoomsJoined, AgentError> {
        let chats = self.provider.handle().chats().await?;
        self.set_chats(chats);
        // This list was fetched in this pass, so it can drive positive
        // actions; the one-shot marker is consumed here
        // (bead mimid-hehk.269).
        self.invalidate_chats();
        self.join_chats_pass(true).await
    }

    /// Keeps `chats`, the account's Chats as
    /// [`ProviderHandle::chats`] gave them with or without this agent's
    /// lock, for [`Agent::join_known_own_rooms`]. Nothing is checked
    /// here: that call applies the list against the agent's state as it
    /// is then (bead mimid-1wgh.177.1.40, invariant I3). Marks the list
    /// fresh for one join pass; [`Agent::join_known_own_rooms`] consumes
    /// that marker.
    pub fn set_chats(&mut self, chats: ChatList) {
        self.chats = Some(chats);
        self.chats_fresh = true;
    }

    /// Clears the one-shot freshness marker of the Chats
    /// [`Agent::set_chats`] supplied, keeping the list itself. The next
    /// [`Agent::join_known_own_rooms`] then treats it as a cached
    /// snapshot for creating-room take-up and expiry: it may start a
    /// missing creating-room clock, but it takes up no room and expires
    /// nothing. It may still join rooms, record acceptance and make the
    /// self room, as a cached list always could (bead mimid-hehk.269).
    /// The store's sync calls this before it conditionally supplies a
    /// newly fetched list, so a list left by a sync that failed before
    /// its join pass is not treated as fresh by the next one.
    pub fn invalidate_chats(&mut self) {
        self.chats_fresh = false;
    }

    /// Keeps `users`, everyone the user has ever shared a room with as
    /// the caller's records hold them, as contacts for a full invite
    /// list's eviction (`Agent::evict_invite`; Mark 2026-12-13, bead
    /// mimid-hehk.324): their invites are kept over a stranger's. The
    /// agent keeps no such list of its own, since its rooms are only
    /// those of now; the users in those are contacts whether given here
    /// or not. Replaces the set given before.
    pub fn set_contacts(&mut self, users: impl IntoIterator<Item = String>) {
        self.contacts = users
            .into_iter()
            .map(|user| normalized_uri(&user).into_owned())
            .collect();
    }

    /// [`Agent::join_own_rooms`] from the Chats last given to
    /// [`Agent::set_chats`] or fetched, normally without asking the
    /// provider for them again: rooms this device is in, cannot join or
    /// has an external Commit waiting for are skipped, and acceptance is
    /// worked out from the state as it is now. A list supplied for this
    /// pass is fresh only once, when [`Agent::set_chats`] or
    /// [`Agent::join_own_rooms`] supplied it; afterwards it is a cached
    /// snapshot and drives no creating-room take-up or expiry. It may
    /// still join rooms, record acceptance and make the self room.
    /// Before any list was given, and with no legacy room due for
    /// expiry, it does nothing.
    ///
    /// A creating room whose Room/create outbox entry is gone is legacy:
    /// nothing retries it, so once its `creating_at` has reached
    /// [`Agent::set_creating_expiry`], a pass without a fresh list
    /// fetches one (best effort) and may expire it against that list.
    /// The fetch's failure is logged and the pass continues from the
    /// cached list without expiring. A missing `creating_at` does not
    /// fetch: a cached list can safely start that clock
    /// (bead mimid-hehk.269).
    ///
    /// # Errors
    ///
    /// As [`Agent::join_own_rooms`], less the errors of reading the
    /// Chats, except that a fresh list needed for a legacy expiry is
    /// best effort and does not fail the pass.
    pub async fn join_known_own_rooms(&mut self) -> Result<OwnRoomsJoined, AgentError> {
        // The freshness marker is one-shot: only the sync that supplied
        // the list may use it for creating-room take-up and expiry.
        let mut fresh = self.chats_fresh;
        self.chats_fresh = false;
        if !fresh && self.legacy_creating_due()? {
            match self.provider.handle().chats().await {
                Ok(chats) => {
                    // Fresh for this pass only: do not leave the
                    // one-shot marker set for the next caller.
                    self.chats = Some(chats);
                    fresh = true;
                }
                Err(error) => {
                    tracing::warn!(
                        name: "creating_expiry_chats_unavailable",
                        error = &error as &dyn std::error::Error,
                        "a legacy creating room is due for expiry, but its fresh Chat list \
                         could not be read; this pass does not expire it"
                    );
                }
            }
        }
        self.join_chats_pass(fresh).await
    }

    /// Runs one join pass over the Chats [`Agent::set_chats`] holds.
    /// `fresh` says whether that list was fetched for this pass: only
    /// [`Agent::take_up_created`] uses it, so only a fresh list may take
    /// up a hosted creating room or expire a legacy one. A cached list
    /// may still start a missing creating-room clock, join rooms,
    /// record acceptance and make the self room (bead mimid-hehk.269).
    async fn join_chats_pass(&mut self, fresh: bool) -> Result<OwnRoomsJoined, AgentError> {
        let mut outcome = OwnRoomsJoined::default();
        let Some(chats) = self.chats.as_ref().map(ChatList::own) else {
            return Ok(outcome);
        };
        self.join_chats(chats, fresh, &mut outcome).await?;
        if self.self_room_enabled {
            self.make_self_room(&mut outcome).await?;
        }
        Ok(outcome)
    }

    /// Whether a creating room with no Room/create outbox entry has
    /// reached the age at which only a Chat list fetched in this pass can
    /// expire it (bead mimid-hehk.269). A missing `creating_at` is not
    /// due: it starts at the first pass that sees it, even a cached one.
    fn legacy_creating_due(&self) -> Result<bool, AgentError> {
        let now = self.wall_now_ms();
        let expiry = u64::try_from(self.creating_expiry.as_millis()).unwrap_or(u64::MAX);
        let due: Vec<&String> = self
            .state
            .creating
            .keys()
            .filter(|room| {
                self.state
                    .creating_at
                    .get(*room)
                    .is_some_and(|at| now >= *at && now - *at >= expiry)
            })
            .collect();
        if due.is_empty() {
            return Ok(false);
        }
        let entries =
            outbox::all(self.db()).map_err(|e| self.dir.database_error("reading the outbox", e))?;
        let retryable: std::collections::BTreeSet<&str> = entries
            .iter()
            .filter(|entry| entry.kind == outbox::Kind::CreateRoom)
            .map(|entry| entry.room.as_str())
            .collect();
        Ok(due
            .into_iter()
            .any(|room| !retryable.contains(room.as_str())))
    }

    /// The pass of [`Agent::join_known_own_rooms`] over `chats`, the
    /// account's Chats, with what it did in `outcome`. `fresh` is passed
    /// to [`Agent::take_up_created`]: a cached snapshot may still join
    /// rooms and record acceptance, but it does not take up a hosted
    /// creating room or expire a legacy one (bead mimid-hehk.269).
    async fn join_chats(
        &mut self,
        chats: Vec<crate::provider::OwnChat>,
        fresh: bool,
        outcome: &mut OwnRoomsJoined,
    ) -> Result<(), AgentError> {
        self.take_up_created(&chats, fresh).await?;
        self.record_acceptance(&chats).await?;
        // A room whose external Commit is waiting in the outbox for an
        // answer is finished by the next Agent::receive, never joined again.
        let waiting: std::collections::BTreeSet<String> = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .filter(|entry| entry.kind == outbox::Kind::ExternalCommit)
            .map(|entry| entry.room)
            .collect();
        let mut rooms = Vec::new();
        for chat in chats {
            // An unbound Chat is history: the user left or was removed,
            // so it is not a room this device should join
            // (bead mimid-hehk.269).
            if !chat.bound {
                continue;
            }
            if self.state.rooms.contains_key(&chat.room)
                || self.not_joinable.contains(&chat.room)
                || waiting.contains(&chat.room)
            {
                continue;
            }
            // Decision mimid-1wgh.63; bead mimid-f2rn.
            if !self.provider.chat_metadata() {
                self.not_joinable.insert(chat.room.clone());
                outcome.skipped.push((
                    chat.room,
                    "the server keeps no record of the rooms this user accepted \
                     (Chat privateMetadata, draft-ietf-jmap-metadata-05)"
                        .to_owned(),
                ));
            } else if !chat.accepted {
                outcome.skipped.push((
                    chat.room,
                    "no device of this user has accepted the room's invite".to_owned(),
                ));
            } else {
                rooms.push(chat.room);
            }
        }
        if rooms.is_empty() {
            return Ok(());
        }
        // Joining a group this device has a pending invite to is the
        // invite's business (Agent::join), not this.
        let invited = self.invited_groups();
        // self-room.md §4.3: of the user's self rooms, only the one they
        // converge on is joined (bead mimid-36b2). In octet order, the
        // first self room of the pass is the smallest of those listed.
        rooms.sort();
        let mut kept = self.self_room();
        for room in rooms {
            match self.join_external(&room, &invited, false, &mut kept).await {
                Ok(()) => {
                    tracing::info!(
                        name: "own_room_joined",
                        room_id = room.as_str(),
                        "joined a room of this user by external Commit"
                    );
                    outcome.joined.push(room);
                }
                Err((error, why)) => {
                    tracing::info!(
                        name: "own_room_not_joined",
                        room_id = room.as_str(),
                        error = &error as &dyn std::error::Error,
                        reason = ?why,
                        "a room of this user not joined by external Commit"
                    );
                    if why != NotJoined::Later {
                        self.not_joinable.insert(room.clone());
                    }
                    if why == NotJoined::Skip {
                        outcome.skipped.push((room, with_causes(&error)));
                    } else {
                        outcome.failed.push((room, with_causes(&error)));
                    }
                }
            }
        }
        Ok(())
    }

    /// Makes the user's self room (docs/design/self-room.md §4.1) after a
    /// pass of [`Agent::join_known_own_rooms`] that left this device in
    /// none: one in which no room failed, no external Commit waits for its
    /// answer, and no Room/create of this agent's is still being made, so
    /// that a self room another device made, which this device could not
    /// join this time, is not made twice (bead mimid-hehk.269). The provider
    /// must keep the record of accepted rooms (decision mimid-1wgh.63),
    /// which is how the user's other devices find the room (§4.2); it is
    /// recorded for this room by the next pass, as for every room this
    /// device makes (`record_acceptance`). A room that cannot be made is
    /// logged and tried again at the first pass after a wait
    /// ([`SELF_ROOM_RETRY`]) that doubles with each failure in a row
    /// (bead mimid-hehk.107).
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the outbox cannot be read.
    async fn make_self_room(&mut self, outcome: &mut OwnRoomsJoined) -> Result<(), AgentError> {
        if !outcome.failed.is_empty()
            || !self.provider.chat_metadata()
            || self.self_room().is_some()
        {
            return Ok(());
        }
        let waiting = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .any(|entry| {
                matches!(
                    entry.kind,
                    outbox::Kind::ExternalCommit | outbox::Kind::CreateRoom
                )
            });
        // A Room/create of this agent's is still waiting, or a state
        // from before bead mimid-hehk.269 has one without an outbox
        // entry: making another room now could make a second self room.
        if waiting || !self.state.creating.is_empty() {
            return Ok(());
        }
        if let Some((_, not_before)) = self.self_room_retry
            && self.now() < not_before
        {
            return Ok(());
        }
        match self.host_room(&HostOptions::self_room()).await {
            Ok(room) => {
                tracing::info!(
                    name: "self_room_created",
                    room_id = room.as_str(),
                    "made this user's self room"
                );
                self.self_room_retry = None;
                outcome.self_room_created = Some(room);
            }
            Err(error) => {
                let failures = self.self_room_retry.map_or(0, |(n, _)| n).saturating_add(1);
                let wait = SELF_ROOM_RETRY.delay(failures, None);
                self.self_room_retry = Some((failures, self.now() + wait));
                tracing::warn!(
                    name: "self_room_not_created",
                    error = &error as &dyn std::error::Error,
                    failures,
                    wait_s = wait.as_secs(),
                    "could not make this user's self room; trying again after the wait"
                );
            }
        }
        Ok(())
    }

    /// Records in the account's Chats (decision mimid-1wgh.63 item 6) that
    /// the user accepted each room this device is an active member of
    /// with a bound Chat, and removes the record of each room in
    /// `withdrawn` this device is no longer in. An unbound Chat is not
    /// marked accepted: it is left by a leave or removal. A write the
    /// server refuses is logged and tried again at the next call.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the state cannot be saved.
    async fn record_acceptance(
        &mut self,
        chats: &[crate::provider::OwnChat],
    ) -> Result<(), AgentError> {
        if !self.provider.chat_metadata() {
            return Ok(());
        }
        let withdrawn = std::mem::take(&mut self.state.withdrawn);
        let mut keep = Vec::new();
        for chat in chats {
            // A room joined only to be left was not accepted (decision
            // mimid-1wgh.358).
            let active = chat.bound
                && self
                    .state
                    .rooms
                    .get(&chat.room)
                    .is_some_and(|r| r.status == RoomStatus::Active)
                && !self.is_declining(&chat.room);
            let accepted = if active && !chat.accepted {
                true
            } else if !active && chat.accepted && withdrawn.contains(&chat.room) {
                false
            } else {
                continue;
            };
            match self.provider.set_accepted(&chat.id, accepted).await {
                Ok(()) => {
                    // The list is kept until the provider says the Chats
                    // changed (Agent::set_chats), so it learns this here.
                    if let Some(list) = self.chats.as_mut() {
                        list.set_accepted(&chat.id, accepted);
                    }
                    tracing::info!(
                        name: "room_acceptance_recorded",
                        room_id = chat.room.as_str(),
                        accepted,
                        "recorded whether this user accepted a room"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        name: "room_acceptance_not_recorded",
                        room_id = chat.room.as_str(),
                        accepted,
                        error = &error as &dyn std::error::Error,
                        "could not record whether this user accepted a room; trying again later"
                    );
                    if !accepted {
                        keep.push(chat.room.clone());
                    }
                }
            }
        }
        // A withdrawn room this device is back in, or whose Chat is
        // already unmarked, needs nothing more.
        if !withdrawn.is_empty() || !keep.is_empty() {
            self.state.withdrawn = keep;
            self.save_now().await?;
        }
        Ok(())
    }

    /// Sends `Unbind` for each room in the state's `unbind` list: a Commit
    /// this device processed removed the last of the account's clients
    /// from its group, or the user left it as its last participant
    /// (binary-live-stream.md Sections 8.1, 8.7). A room
    /// the server does not answer for stays on the list for the next
    /// [`Agent::receive`]; `Unbind` of an unbound Chat is answered the
    /// same way, so sending it again, or from each of the account's
    /// devices, is harmless. A room this device is a member of again (a
    /// later Welcome bound the Chat again) is dropped from the list
    /// without a request.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the state cannot be saved.
    async fn send_unbinds(&mut self) -> Result<(), AgentError> {
        if self.state.unbind.is_empty() {
            return Ok(());
        }
        let rooms = std::mem::take(&mut self.state.unbind);
        let mut keep = Vec::new();
        for room in rooms {
            if self
                .state
                .rooms
                .get(&room)
                .is_some_and(|r| r.status == RoomStatus::Active)
            {
                continue;
            }
            match self.provider.unbind(&room).await {
                Ok(()) => tracing::info!(
                    name: "chat_unbound",
                    room_id = room.as_str(),
                    "unbound the Chat of a room the account's last client left"
                ),
                // Section 8.7: the account has no Chat for the room, so
                // there is nothing to unbind and nothing to try again.
                Err(AgentError::Method { kind, .. })
                    if kind == mimid_live::code::INVALID_ARGUMENTS =>
                {
                    tracing::warn!(
                        name: "chat_unbind_refused",
                        room_id = room.as_str(),
                        "the server has no Chat to unbind for a room the account left"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        name: "chat_not_unbound",
                        room_id = room.as_str(),
                        error = &error as &dyn std::error::Error,
                        "could not unbind the Chat of a room the account left; trying again later"
                    );
                    keep.push(room);
                }
            }
        }
        self.state.unbind = keep;
        self.save_now().await
    }

    /// Queues `room`'s record of the user's acceptance for removal by the
    /// next [`Agent::join_own_rooms`] (decision mimid-1wgh.63 item 6).
    fn withdraw(&mut self, room: &str) {
        if !self.state.withdrawn.iter().any(|r| r == room) {
            self.state.withdrawn.push(room.to_owned());
        }
    }

    /// One room of [`Agent::join_own_rooms`], or with `rejoin` the rejoin
    /// of a room whose group fell behind ([`Agent::recover_gaps`]): the
    /// group this device has for it is deleted in the transaction that
    /// makes the new one, and the external Commit removes this device's
    /// old leaf (a resync, RFC 9420 §12.4.3.2). `kept` is as for
    /// [`Agent::join_opened`]. The error comes with what it means for the
    /// room.
    async fn join_external(
        &mut self,
        room: &str,
        invited: &std::collections::BTreeSet<Vec<u8>>,
        rejoin: bool,
        kept: &mut Option<String>,
    ) -> Result<(), (AgentError, NotJoined)> {
        // A key of its own: the request is for a group this device is not
        // in, and needs no tie to its leaves.
        let opened = self
            .fetch_group_info(room, RequestKey::Fresh)
            .await
            .map_err(|failure| match failure {
                FetchFailure::Request(e)
                | FetchFailure::Provider(e)
                | FetchFailure::Undecodable(e) => (e, NotJoined::Later),
                FetchFailure::Refused(_, e) => (e, NotJoined::Skip),
                FetchFailure::Invalid(e) => (e, NotJoined::Never),
            })?;
        self.join_opened(
            room,
            opened,
            invited,
            JoinAs::OwnClient { rejoin },
            false,
            kept,
        )
        .await
    }

    /// Joins `room`, a room the user found in the room catalogue
    /// (docs/design/room-catalogue.md §5.3, §9 step 6; bead
    /// mimid-7n7n.41.6), by external Commit (protocol-07 §5.6, then §5.3).
    ///
    /// The room's GroupInfo is asked for as a look-up asks
    /// ([`Agent::room_details`]: a fresh signature key, the answer
    /// verified against its tree, the hub one of the group's external
    /// senders, `room_metadata` naming the room). A user not in its
    /// participant list adds itself to it in the same Commit (an
    /// AppDataUpdate inline in the external Commit, mls-extensions-11
    /// §4.7), in the first non-zero target of role 0's entry from role 0
    /// (room-policy-04 §8.1.1 `canOpenJoin`; decision mimid-1wgh.322). A
    /// user already in it joins as a new client of its own, with no
    /// change to the list (§8.1.1 `canAddOwnClient`), as
    /// [`Agent::join_own_rooms`] does (decision mimid-1wgh.339 item 1),
    /// but whether or not the group holds another client of the user's:
    /// a participant whose clients were all kicked "is allowed to re-enter
    /// the room at any time" (room-policy-04 §2.1), and this call, the
    /// user's own request, is how mimid's agent does so, never by itself
    /// (decision mimid-1wgh.364; bead mimid-1wgh.138.26). The others see
    /// the Commit that adds this device. A user removed from the list, or
    /// banned in it (a role without `canAddOwnClient`), is refused the
    /// GroupInfo by the hub unless, removed, the room is open.
    /// A user not in it, of a room whose role 0 does not hold
    /// `canOpenJoin`, is refused before any Commit is made (item 2). The
    /// Commit goes through the outbox as every external Commit does, and
    /// the room is joined when the hub accepts it: [`Event::MembersChanged`]
    /// and then [`Event::JoinOpenAccepted`] follow, the provider binds a
    /// Chat for the room, and the next [`Agent::join_own_rooms`] marks it
    /// accepted so the user's other devices join it too.
    ///
    /// No confirmation is asked (decision mimid-1wgh.317): the call is the
    /// user's request. Every member sees the user arrive, the hub records
    /// it, and the user's provider binds the room to the account (§5.3).
    ///
    /// # Errors
    ///
    /// Before anything is sent: [`AgentError::NotReached`] without the
    /// provider; [`AgentError::Invalid`] for a room this device is in or
    /// leaving, or whose external Commit is already waiting in the outbox.
    /// After the GroupInfo request, with nothing joined and nothing in the
    /// outbox: [`AgentError::Refused`] for the hub's `notAuthorized` or
    /// `noSuchRoom`; the provider's errors ([`AgentError::Method`] for a
    /// room it cannot reach); [`AgentError::Malformed`],
    /// [`AgentError::Mls`] or [`AgentError::Encoding`] for an answer that
    /// fails a check, [`AgentError::Malformed`] among them for a group ID
    /// that is another room's this device holds (bead mimid-hehk.122);
    /// [`AgentError::NotPermitted`] naming `canOpenJoin`
    /// when the user is not a participant and role 0 does not hold it, or
    /// names no non-zero target role; [`AgentError::Invalid`] for pending
    /// proposals in the room, or a pending invite of this device to its
    /// group. After the Commit is sent: [`AgentError::Refused`] if the
    /// hub refuses it, or the provider's [`AgentError::Method`] if it
    /// refuses it ([`RequestOutcome::Refused`]), and its group is then
    /// deleted and the outbox entry dropped; [`AgentError::UpdateQueued`]
    /// if its answer was lost or the provider asked for it later, and the
    /// next [`Agent::receive`] sends it again (decision mimid-1wgh.349).
    #[tracing::instrument(
        level = "debug",
        name = "agent_join_open",
        skip_all,
        fields(room_id = room)
    )]
    pub async fn join_open(&mut self, room: &str) -> Result<(), AgentError> {
        self.require_provider("joining a room")?;
        if let Some(status) = self.state.rooms.get(room).map(|r| r.status)
            && status != RoomStatus::Left
        {
            return Err(AgentError::Invalid(format!(
                "this device is in {room} already"
            )));
        }
        let waiting = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .any(|entry| entry.kind == outbox::Kind::ExternalCommit && entry.room == room);
        if waiting {
            return Err(AgentError::Invalid(format!(
                "a join of {room} is waiting for its answer"
            )));
        }
        let opened = self
            .fetch_group_info(room, RequestKey::Fresh)
            .await
            .map_err(FetchFailure::into_error)?;
        let (details, participants) = crate::lookup::verified(room, &opened)?;
        let me = normalized_uri(&self.me);
        let participant = participants
            .iter()
            .any(|pair| normalized_uri(&String::from_utf8_lossy(&pair.user)) == me);
        // Decision mimid-1wgh.339 items 1 and 2; a participant with no
        // client in the group, kicked, comes back this way on request
        // (decision mimid-1wgh.364; bead mimid-1wgh.138.26).
        let join_as = if participant {
            JoinAs::Requested
        } else {
            let role = details
                .roles_list
                .as_ref()
                .and_then(crate::lookup::open_join_target)
                .ok_or_else(|| AgentError::NotPermitted {
                    room: room.to_owned(),
                    capability: "canOpenJoin",
                })?;
            JoinAs::Open { role }
        };
        let invited = self.invited_groups();
        let mut kept = self.self_room();
        let joined = self
            .join_opened(room, opened, &invited, join_as, true, &mut kept)
            .await
            .map_err(|(error, _)| error);
        match &joined {
            Ok(()) => tracing::info!(
                name: "catalogue_room_joined",
                room_id = room,
                open = matches!(join_as, JoinAs::Open { .. }),
                "joined a room from the catalogue by external Commit"
            ),
            Err(error) => tracing::info!(
                name: "catalogue_room_not_joined",
                room_id = room,
                error = error as &dyn std::error::Error,
                "a room from the catalogue was not joined"
            ),
        }
        joined
    }

    /// Brings this device back into `room` after
    /// [`Agent::remove_own_clients`] on it took every client of the user
    /// out (bead mimid-1wgh.138.17; INVENTED, NOT FROM SPEC as a
    /// request): an external Commit adding this client, the user still a
    /// participant (room-policy-04 §8.1.1 `canAddOwnClient`, which the
    /// default and the one-to-one member roles hold), with no change to
    /// the participant list. The other members see it as the Commit that
    /// adds this device. It goes through the outbox as every external
    /// Commit does, and the room is joined when the hub accepts it, as
    /// [`Agent::join_open`] joins one; that acceptance clears the record
    /// of the unplug, and the next [`Agent::join_own_rooms`] marks the
    /// room accepted again, so a new device of the user joins it too. The
    /// user's other devices that the unplug took out do not: they hold
    /// the room as left, which [`Agent::join_own_rooms`] skips, and have
    /// no record of the unplug (bead mimid-1wgh.138.19).
    ///
    /// Only the device that unplugged the room may: a user whom another
    /// member kicked is also listed with no client, and
    /// [`Agent::join_own_rooms`] keeps that user out (decision
    /// mimid-1wgh.61 item 3), who comes back only by asking
    /// ([`Agent::join_open`]; decision mimid-1wgh.364). This device's own
    /// record of the unplug is what tells the two apart.
    ///
    /// # Errors
    ///
    /// Before anything is sent: [`AgentError::NotReached`] without the
    /// provider; [`AgentError::Invalid`] for a room this device is in, or
    /// whose removal it has not seen committed yet, or that it did not
    /// unplug, or whose external Commit is already waiting in the outbox.
    /// After the GroupInfo request, as [`Agent::join_open`], and
    /// [`AgentError::Invalid`] if the user is no longer a participant.
    #[tracing::instrument(
        level = "debug",
        name = "agent_rejoin_unplugged",
        skip_all,
        fields(room_id = room)
    )]
    pub async fn rejoin_unplugged(&mut self, room: &str) -> Result<(), AgentError> {
        self.require_provider("rejoining a room")?;
        match self.state.rooms.get(room).map(|r| r.status) {
            Some(RoomStatus::Active) => {
                return Err(AgentError::Invalid(format!(
                    "this device is in {room} already"
                )));
            }
            Some(RoomStatus::Leaving) => {
                return Err(AgentError::Invalid(format!(
                    "the removal of this user's devices from {room} is not committed yet"
                )));
            }
            Some(RoomStatus::Left) | None => {}
        }
        if !self.state.unplugged.iter().any(|r| r == room) {
            return Err(AgentError::Invalid(format!(
                "this device did not unplug {room}: only the device that unplugged a room \
                 can plug it back in, and devices another member removed do not come back so"
            )));
        }
        let waiting = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .any(|entry| entry.kind == outbox::Kind::ExternalCommit && entry.room == room);
        if waiting {
            return Err(AgentError::Invalid(format!(
                "a join of {room} is waiting for its answer"
            )));
        }
        let opened = self
            .fetch_group_info(room, RequestKey::Fresh)
            .await
            .map_err(FetchFailure::into_error)?;
        let (_, participants) = crate::lookup::verified(room, &opened)?;
        let me = normalized_uri(&self.me);
        if !participants
            .iter()
            .any(|pair| normalized_uri(&String::from_utf8_lossy(&pair.user)) == me)
        {
            return Err(AgentError::Invalid(format!(
                "{} is no longer a participant of {room}",
                self.me
            )));
        }
        let invited = self.invited_groups();
        let mut kept = self.self_room();
        let joined = self
            .join_opened(room, opened, &invited, JoinAs::Unplugged, false, &mut kept)
            .await
            .map_err(|(error, _)| error);
        match &joined {
            Ok(()) => tracing::info!(
                name: "unplugged_room_rejoined",
                room_id = room,
                "rejoined a room this device had unplugged, by external Commit"
            ),
            Err(error) => tracing::info!(
                name: "unplugged_room_not_rejoined",
                room_id = room,
                error = error as &dyn std::error::Error,
                "a room this device had unplugged was not rejoined"
            ),
        }
        joined
    }

    /// Starts the automatic resyncs the state says were in progress when
    /// the agent was opened (bead mimid-hehk.272). The failure count starts
    /// again: the backoff is in memory.
    fn resume_resyncs(&mut self) {
        let marked: Vec<(String, u64, String)> = self
            .state
            .rooms
            .iter()
            .filter(|(_, room)| {
                room.status == RoomStatus::Active && room.auto_resync && room.out_of_sync.is_some()
            })
            .filter_map(|(uri, room)| {
                room.out_of_sync
                    .clone()
                    .map(|(epoch, reason)| (uri.clone(), epoch, reason))
            })
            .collect();
        for (room, epoch, reason) in marked {
            self.schedule_resync(&room, epoch, reason);
        }
    }

    /// Starts the automatic [`Agent::resync`] of `room`, whose accepted
    /// Commit could not be merged, after the first wait of
    /// [`RESYNC_RETRY`]. Nothing is reported: the room gets its chance to
    /// come back first (bead mimid-hehk.272; Mark 2026-12-12).
    fn schedule_resync(&mut self, room: &str, epoch: u64, reason: String) {
        let failures = 1;
        let wait = RESYNC_RETRY.delay(failures, None);
        self.resync_retries.insert(
            room.to_owned(),
            ResyncRetry {
                failures,
                not_before: self.now() + wait,
                mark: (epoch, reason),
                told: false,
            },
        );
    }

    /// Tries the automatic [`Agent::resync`] of every room whose wait has
    /// run out. A success removes its retry and says nothing: the room was
    /// marked because its Commit could not be applied, not because the
    /// user needs to act. A failure backs off again ([`RESYNC_RETRY`]) and
    /// delivers one [`Event::Problem`] for the run of failures, not one
    /// per try (bead mimid-hehk.272). A resync whose external Commit is
    /// queued is left to the outbox, which sends its bytes again.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the outbox cannot be read. The
    /// resync's own failures are reported and retried, not returned.
    async fn resync_out_of_sync(&mut self) -> Result<(), AgentError> {
        let now = self.now();
        let due: Vec<String> = self
            .resync_retries
            .iter()
            .filter(|(_, retry)| retry.not_before <= now)
            .map(|(room, _)| room.clone())
            .collect();
        for room in due {
            let Some(retry) = self.resync_retries.get(&room).cloned() else {
                continue;
            };
            let marked = self
                .state
                .rooms
                .get(&room)
                .filter(|r| r.status == RoomStatus::Active)
                .and_then(|r| r.out_of_sync.clone());
            if marked.as_ref() != Some(&retry.mark) {
                self.resync_retries.remove(&room);
                if let Some(held) = self.state.rooms.get_mut(&room) {
                    held.auto_resync = false;
                }
                continue;
            }
            // An entry of the room's own goes first: `resync` refuses
            // while one waits, and the outbox is already sending it.
            let waiting = outbox::all(self.db())
                .map_err(|e| self.dir.database_error("reading the outbox", e))?
                .iter()
                .any(|entry| entry.room == room);
            if waiting {
                continue;
            }
            match self.resync(&room).await {
                Ok(()) => {
                    self.resync_retries.remove(&room);
                    tracing::info!(
                        name: "room_resynced_automatically",
                        room_id = room,
                        "a room whose accepted Commit could not be merged resynced itself"
                    );
                }
                Err(AgentError::UpdateQueued { .. }) => {
                    // The resync's external Commit is in the outbox, which
                    // sends the same bytes again until it is answered.
                    self.resync_retries.remove(&room);
                    if let Some(held) = self.state.rooms.get_mut(&room) {
                        held.auto_resync = false;
                    }
                }
                Err(error) => {
                    let still = self
                        .state
                        .rooms
                        .get(&room)
                        .filter(|r| r.status == RoomStatus::Active)
                        .and_then(|r| r.out_of_sync.clone());
                    if still.as_ref() != Some(&retry.mark) {
                        // The failed attempt ended the room, or left it
                        // with a different mark, and reported it itself.
                        self.resync_retries.remove(&room);
                        if let Some(held) = self.state.rooms.get_mut(&room) {
                            held.auto_resync = false;
                        }
                        continue;
                    }
                    let failures = retry.failures.saturating_add(1);
                    let wait = RESYNC_RETRY.delay(failures, None);
                    let tell = !retry.told;
                    let not_before = self.now() + wait;
                    if let Some(scheduled) = self.resync_retries.get_mut(&room) {
                        scheduled.failures = failures;
                        scheduled.not_before = not_before;
                        scheduled.told = true;
                    }
                    if tell {
                        self.deliver(vec![Event::Problem {
                            room: Some(room.clone()),
                            description: format!(
                                "the room is out of sync after a Commit this device sent was \
                                 accepted, and its automatic resync failed ({}); it will try again \
                                 with backoff",
                                with_causes(&error)
                            ),
                        }]);
                    }
                    tracing::warn!(
                        name: "room_automatic_resync_failed",
                        room_id = room,
                        error = &error as &dyn std::error::Error,
                        failures,
                        wait_s = wait.as_secs(),
                        "the room's automatic resync failed; trying again after the wait"
                    );
                }
            }
        }
        Ok(())
    }

    /// Rejoins `room` by external Commit now, on the user's request
    /// (bead mimid-1wgh.138.11; INVENTED, NOT FROM SPEC as a request): a
    /// room whose group this device holds out of sync (decision
    /// mimid-1wgh.4.61) or that is behind a gap (decision mimid-1wgh.83).
    ///
    /// The recovery is the one decision mimid-1wgh.4.60 names for a member
    /// out of sync, "a fresh Member via join_external or join_welcome",
    /// and the one `Agent::recover_gaps` makes for a gap: an external
    /// Commit that adds this device at the room's current epoch and
    /// removes its old leaf (a resync, RFC 9420 §12.4.3.2), which every
    /// member sees. It goes through the outbox as every external Commit
    /// does, and the room is joined when the hub accepts it
    /// (`Agent::joined_externally` clears the out-of-sync mark and the
    /// gap, and reports the messages a gap lost). The old group is
    /// replaced by the new one in the transaction that queues the Commit,
    /// as for the gap's rejoin, and kept if the Commit cannot be made.
    ///
    /// Unlike `Agent::recover_gaps`, a failure does not leave a room whose
    /// group this device holds: it is the answer to the user. One before
    /// the Commit is made (no GroupInfo, pending proposals) leaves the
    /// group as it was, and a gap is tried again by the next sync, as
    /// before. A Commit the hub refuses, now or when the outbox sends it
    /// again, leaves the room marked out of sync with no group, and this
    /// is how it is tried again, from the room's GroupInfo as it is then
    /// (bead mimid-1wgh.138.23; decision mimid-1wgh.368). Such a room is
    /// left, as `Agent::recover_gaps` leaves one, if the hub refuses its
    /// GroupInfo or the tree no longer holds this device's leaf.
    ///
    /// # Errors
    ///
    /// Before anything is sent: [`AgentError::NotReached`] without the
    /// provider; [`AgentError::NoSuchRoom`] for a room this device is not
    /// in; [`AgentError::Invalid`] for a group in sync and not behind a
    /// gap, or a room with entries in the outbox, which go first. After
    /// the GroupInfo request, as [`Agent::join_open`], and
    /// [`AgentError::Invalid`] if the room's tree no longer holds this
    /// device's leaf: a Commit it could not read removed it, and a rejoin
    /// would undo that (decision mimid-1wgh.364). The group is kept as it
    /// was then too, where there is one. After the Commit is sent:
    /// [`AgentError::Refused`] or the provider's [`AgentError::Method`]
    /// if it is refused, the room then out of sync with no group;
    /// [`AgentError::UpdateQueued`] if its answer was lost.
    #[tracing::instrument(level = "debug", name = "agent_resync", skip_all, fields(room_id = room))]
    pub async fn resync(&mut self, room: &str) -> Result<(), AgentError> {
        self.require_provider("resyncing a room")?;
        if self.state.rooms.get(room).map(|r| r.status) != Some(RoomStatus::Active) {
            return Err(AgentError::NoSuchRoom(room.to_owned()));
        }
        let marked = self
            .state
            .rooms
            .get(room)
            .is_some_and(|r| r.out_of_sync.is_some());
        // A room whose rejoin was refused has no group, and is marked
        // (Agent::rejoin_refused; bead mimid-1wgh.138.23).
        let groupless = !self.members.contains_key(room);
        if groupless && !marked {
            return Err(AgentError::NoSuchRoom(room.to_owned()));
        }
        if let Some(member) = self.members.get(room)
            && !marked
            && member.out_of_sync().is_none()
            && !self.state.gaps.contains_key(room)
        {
            return Err(AgentError::Invalid(format!(
                "the group of {room} is in sync at epoch {} and not behind a gap",
                member.epoch()
            )));
        }
        let waiting = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .any(|entry| entry.room == room);
        if waiting {
            return Err(AgentError::Invalid(format!(
                "entries for {room} wait in the outbox and are sent first"
            )));
        }
        let invited = self.invited_groups();
        let mut kept = self.self_room();
        let joined = match self.join_external(room, &invited, true, &mut kept).await {
            Ok(()) => Ok(()),
            // With no group to keep, a room this device was removed from
            // in what it missed (decision mimid-1wgh.364), or whose
            // GroupInfo the hub no longer gives it, is left, as
            // Agent::recover_gaps leaves one.
            Err((error, why))
                if groupless
                    && (matches!(why, NotJoined::Removed { .. })
                        || (why == NotJoined::Skip
                            && matches!(error, AgentError::Refused { .. }))) =>
            {
                let _turn = self.turn().await;
                self.rejoin_failed(room, &error, why)?;
                Err(error)
            }
            Err((error, _)) => Err(error),
        };
        match &joined {
            Ok(()) => tracing::info!(
                name: "room_resynced",
                room_id = room,
                "rejoined a room by external Commit on the user's request"
            ),
            Err(error) => tracing::info!(
                name: "room_not_resynced",
                room_id = room,
                error = error as &dyn std::error::Error,
                "a room was not rejoined on the user's request"
            ),
        }
        joined
    }

    /// Reads the `did_webvh` log and witness files of
    /// [`crate::DidWebvhConfig::log_file`] now and takes them as
    /// [`Agent::open`] and the daemon's watch of the files do
    /// ([`Agent::use_did_webvh_credential`]; bead mimid-1wgh.138.11).
    /// `None` when no log file is configured. A file older than the log
    /// the agent holds is refused, and the agent keeps that log, as at
    /// [`Agent::open`].
    ///
    /// # Errors
    ///
    /// [`AgentError::State`] if a file cannot be read or is not a
    /// did:webvh log, [`AgentError::Invalid`] for a log older than the
    /// one held, and the errors of [`Agent::use_did_webvh_credential`].
    /// A file error changes nothing; a save failure has the effects
    /// documented there.
    pub async fn refresh_did_webvh_log(&mut self) -> Result<Option<DidWebvhApplied>, AgentError> {
        let Some(path) = self.did_webvh.log_file.clone() else {
            return Ok(None);
        };
        let credential = read_did_webvh_files(&path, self.did_webvh.witness_file.as_deref())?;
        if let (Some(current), Ok(file)) = (
            self.identity.did_webvh_log(),
            mimi_mls::mls_didwebvh::verify_credential(&credential),
        ) && file.is_prefix_of(current)
            && file.head_version_number() < current.head_version_number()
        {
            return Err(AgentError::Invalid(format!(
                "the log file holds version {}, older than version {} the agent holds; keeping \
                 that",
                file.head_version_number(),
                current.head_version_number()
            )));
        }
        self.use_did_webvh_credential(credential).await.map(Some)
    }

    /// The MLS group IDs of this device's pending invites, and of the
    /// Welcomes waiting for their tree.
    fn invited_groups(&self) -> std::collections::BTreeSet<Vec<u8>> {
        self.state
            .invites
            .iter()
            .filter_map(|invite| {
                let (welcome, tree) = self.invite_material(invite.number).ok()?;
                Member::welcome_group_id(&self.identity, &welcome, tree.as_deref()).ok()
            })
            .chain(self.state.awaiting.iter().filter_map(|awaiting| {
                let welcome = crate::state::awaiting_welcome(self.db(), awaiting).ok()??;
                Member::welcome_group(&self.identity, &welcome)
                    .ok()
                    .map(|group| group.group_id)
            }))
            .collect()
    }

    /// The external Commit of [`Agent::join_external`] and
    /// [`Agent::join_open`], from the answer `opened` to their GroupInfo
    /// request: made, kept in the outbox and sent. `requested` is for
    /// [`Agent::join_open`]: the outbox entry says so, and its acceptance
    /// is reported with [`Event::JoinOpenAccepted`]. `kept` is the self
    /// room of the user's the caller knows the devices converge on, this
    /// device's [`Agent::self_room`] or one an earlier join of the same
    /// pass tried: a self room the comparison of self-room.md §4.3 does
    /// not keep over it is not joined (bead mimid-36b2), and one it keeps
    /// becomes `kept`. A rejoin is of a room this device is in, and is
    /// never passed over. A GroupInfo whose group ID is that of another
    /// room this device holds, or that a join waiting in the outbox makes,
    /// is refused before anything is stored or queued (bead
    /// mimid-hehk.122). The error comes with what it means for the room.
    async fn join_opened(
        &mut self,
        room: &str,
        opened: Opened,
        invited: &std::collections::BTreeSet<Vec<u8>>,
        join_as: JoinAs,
        requested: bool,
        kept: &mut Option<String>,
    ) -> Result<(), (AgentError, NotJoined)> {
        let later = |e: AgentError| (e, NotJoined::Later);
        let never = |e: AgentError| (e, NotJoined::Never);
        let skip = |e: AgentError| (e, NotJoined::Skip);
        let Opened { tbe, hub_sender } = opened;
        let rejoin = join_as == JoinAs::OwnClient { rejoin: true };
        // The hub refuses an external Commit while proposals are pending.
        if !tbe.pending_proposals.is_empty() {
            return Err(later(AgentError::Invalid(format!(
                "{room} has pending proposals; joining later"
            ))));
        }
        let group_info = encode(&tbe.group_info).map_err(never)?;
        let group_id = group_info_group_id(&group_info).map_err(never)?;
        // Checked before joining, so a pending invite's group gets no
        // state from this.
        if invited.contains(&group_id) {
            return Err(skip(AgentError::Invalid(format!(
                "this device has a pending invite to {room}"
            ))));
        }
        // Bead mimid-hehk.122: the hub writes the GroupInfo, and another
        // room's group ID is in the clear in its MLS framing. Joined, that
        // group would be written over, deleted if the hub refused the
        // Commit and mapped to this room if it accepted it; so it is
        // refused before anything is stored or queued. A rejoin's group
        // is this room's.
        let hex_id = hex::encode(&group_id);
        let mut elsewhere = self
            .members
            .iter()
            .find(|(held, member)| held.as_str() != room && member.group_id() == group_id)
            .map(|(held, _)| held.clone())
            .or_else(|| {
                self.state
                    .group_rooms
                    .get(&hex_id)
                    .filter(|held| held.as_str() != room)
                    .cloned()
            });
        if elsewhere.is_none() {
            elsewhere = outbox::all(self.db())
                .map_err(|e| later(self.dir.database_error("reading the outbox", e)))?
                .into_iter()
                .find(|entry| {
                    entry.room != room
                        && matches!(&entry.finish,
                            Some(outbox::Finish::Join { group_id, .. }) if *group_id == hex_id)
                })
                .map(|entry| entry.room);
        }
        if let Some(held) = elsewhere {
            tracing::warn!(
                name: "external_join_refused",
                room_id = room,
                held = held.as_str(),
                "a GroupInfo carrying the group ID of another room this device holds was refused"
            );
            return Err(never(AgentError::malformed(
                "GroupInfo/fetch",
                format!("the group is that of {held}, another room this device holds"),
            )));
        }
        let group_info = [GROUP_INFO_HEADER.as_slice(), &group_info].concat();
        // self-room.md §4.2: a self room requires its marker of every leaf
        // (§3.4), and this device's KeyPackages do not list it, so the
        // leaf of the external Commit lists it for this group alone.
        let self_room = Member::group_info_app_components(&group_info)
            .map_err(|e| never(AgentError::mls("the GroupInfo's app_components", e)))?
            .contains(&MIMID_SELF_ROOM);
        // Off means off (decision mimid-1wgh.245): a device with
        // [self_room] enabled false takes no part in a self room another
        // device made. A rejoin is of a room it is in already.
        if self_room && !rejoin && !self.self_room_enabled {
            return Err(skip(AgentError::Invalid(format!(
                "{room} is this user's self room, and [self_room] enabled is false"
            ))));
        }
        // self-room.md §4.3: the user's devices are leaving a self room
        // that is not the kept one, and its Chat is unbound once they
        // have, so a join of it would be refused or left at once.
        if self_room && !rejoin {
            if let Some(other) = kept.as_deref()
                && crate::self_room::kept([other, room]) != Some(room)
            {
                return Err(skip(AgentError::Invalid(format!(
                    "{room} is a self room of this user's that its devices leave \
                     for {other}, the one with the smaller URI"
                ))));
            }
            *kept = Some(room.to_owned());
        }
        let leaf_components: &[u16] = if self_room { &[MIMID_SELF_ROOM] } else { &[] };
        // room-policy-04 §8.1.1 canOpenJoin: the joiner "can add itself",
        // which it does in its own external Commit (bead mimid-1wgh.4.80).
        let app_updates = match join_as {
            JoinAs::OwnClient { .. } | JoinAs::Unplugged | JoinAs::Requested => Vec::new(),
            JoinAs::Open { role } => {
                vec![list_change(vec![], &[self.me.as_str()], role).map_err(never)?]
            }
        };
        // One transaction: the group OpenMLS makes and keeps, and the
        // outbox entry with the external Commit and the room it joins
        // (module outbox). On an error it is rolled back, so nothing of the
        // group is kept and a later join (a Welcome, or this again) can be
        // made.
        let mut why = NotJoined::Never;
        let timed = crate::latency::MLS_EXTERNAL_JOIN.start();
        let entry = self
            .transaction(|agent| {
                // A rollback reads the groups again, the old one included.
                if rejoin && let Some(old) = agent.members.remove(room) {
                    forget_group(&agent.identity, old, &agent.me, Some(room));
                    agent.media_secrets.remove(room);
                }
                let joined = Member::join_external_with_leaf_components(
                    &agent.identity,
                    &group_info,
                    tbe.ratchet_tree_option.ratchet_tree(),
                    &app_updates,
                    leaf_components,
                    apply_commit_op,
                )
                .map_err(|e| AgentError::mls("joining by external Commit", e))?;
                let tree = agent
                    .check_external_join(
                        room,
                        &joined.member,
                        joined.resync_removed,
                        &hub_sender,
                        join_as,
                    )
                    .map_err(|(e, reason)| {
                        why = reason;
                        e
                    })?;
                let request = commit_request(&joined.commit_bundle, tree.as_deref())?;
                let finish = outbox::Finish::Join {
                    group_id: hex::encode(joined.member.group_id()),
                    requested,
                };
                agent.queue_update(room, outbox::Kind::ExternalCommit, &request, Some(&finish))
            })
            .await
            .map_err(|e| (e, why))?;
        drop(timed);
        // The room is joined in the transaction that handles the answer
        // (Agent::joined_externally); without an answer the entry stays
        // and the next sync sends the same Commit again.
        self.send_update(&entry, "external join", false)
            .await
            .map_err(|e| {
                if rejoin && e.request_outcome() == RequestOutcome::Refused {
                    (e, NotJoined::RejoinRefused)
                } else {
                    later(e)
                }
            })
    }

    /// Rejoins, by external Commit, each room whose group fell behind
    /// (decision mimid-1wgh.83; docs/design/binary-live-stream.md §6.6:
    /// such a client "MAY rejoin the room by external Commit"). A room the
    /// hub lets back in is joined at its
    /// current epoch ([`Agent::joined_externally`] reports the lost
    /// messages). One whose external Commit the hub refuses is marked out
    /// of sync with no group ([`Agent::update_refused`]): a lost race for
    /// the epoch is tried again by the next call, any other refusal waits
    /// for [`Agent::resync`] (bead mimid-1wgh.138.23; decision
    /// mimid-1wgh.368). One whose GroupInfo the hub refuses, or that
    /// cannot be joined, is left, with an [`Event::Problem`] saying it
    /// needs a new invite and an [`Event::MessagesLost`]. One whose tree
    /// no longer holds this device's leaf is left the same way, the
    /// problem saying the missed changes removed it: rejoining would undo
    /// a kick or a removal
    /// (decision mimid-1wgh.364). A room with something in the outbox, or
    /// that the server cannot be asked about now, waits for the next
    /// [`Agent::receive`].
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] or [`AgentError::State`] if the outcome
    /// cannot be written.
    async fn recover_gaps(&mut self) -> Result<(), AgentError> {
        if self.state.gaps.is_empty() {
            return Ok(());
        }
        let waiting: std::collections::BTreeSet<String> = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .map(|entry| entry.room)
            .collect();
        let rooms: Vec<String> = self.state.gaps.keys().cloned().collect();
        for room in rooms {
            if waiting.contains(&room) {
                continue;
            }
            if self.state.rooms.get(&room).map(|r| r.status) != Some(RoomStatus::Active) {
                self.state.gaps.remove(&room);
                self.save_now().await?;
                continue;
            }
            match self
                .join_external(&room, &std::collections::BTreeSet::new(), true, &mut None)
                .await
            {
                Ok(()) => tracing::info!(
                    name: "room_rejoined",
                    room_id = room.as_str(),
                    "rejoined a room whose group fell behind, by external Commit"
                ),
                // Marked out of sync and reported (Agent::rejoin_refused).
                Err((_, NotJoined::RejoinRefused)) => {}
                Err((error, NotJoined::Later)) => {
                    tracing::info!(
                        name: "room_rejoin_deferred",
                        room_id = room.as_str(),
                        error = &error as &dyn std::error::Error,
                        "a room whose group fell behind is not rejoined yet; trying again later"
                    );
                }
                Err((error, why)) => {
                    let _turn = self.turn().await;
                    self.rejoin_failed(&room, &error, why)?;
                }
            }
        }
        Ok(())
    }

    /// A rejoin of `room` ([`Agent::recover_gaps`], or [`Agent::resync`]
    /// of a room with no group) that failed with `error` before its
    /// Commit was sent, for a reason `why` that does not pass: the room is
    /// left, with [`Event::Left`], the [`Event::MessagesLost`] of its gap
    /// if it is behind one, and an [`Event::Problem`] saying it was
    /// removed in what it missed ([`NotJoined::Removed`], decision
    /// mimid-1wgh.364) or needs a new invite.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] or [`AgentError::State`] if the outcome
    /// cannot be written.
    fn rejoin_failed(
        &mut self,
        room: &str,
        error: &AgentError,
        why: NotJoined,
    ) -> Result<(), AgentError> {
        // Decision mimid-1wgh.364 item 2: removed in the gap.
        let removed = match why {
            NotJoined::Removed { account_remains } => Some(account_remains),
            _ => None,
        };
        tracing::warn!(
            name: "room_rejoin_failed",
            room_id = room,
            error = error as &dyn std::error::Error,
            removed = removed.is_some(),
            "a room whose group fell behind cannot be rejoined"
        );
        self.in_transaction(|agent| {
            let gap = agent.state.gaps.remove(room);
            agent.finish_leaving(room)?;
            // binary-live-stream.md Section 8.1, as for a Commit that
            // removed the account's last client.
            if removed == Some(false) && !agent.state.unbind.iter().any(|r| r == room) {
                agent.state.unbind.push(room.to_owned());
            }
            let mut events = vec![Event::Left {
                room: room.to_owned(),
            }];
            if let Some(gap) = gap {
                events.push(Event::MessagesLost {
                    room: room.to_owned(),
                    from: gap.from,
                    to: gap.to,
                });
            }
            let description = if removed.is_some() {
                format!(
                    "this device missed changes to the room, and they removed it ({})",
                    with_causes(error)
                )
            } else {
                format!(
                    "this device missed changes to the room and could not rejoin it ({}); \
                     it needs a new invite",
                    with_causes(error)
                )
            };
            events.push(Event::Problem {
                room: Some(room.to_owned()),
                description,
            });
            agent.deliver(events);
            Ok(())
        })
    }

    /// Inside a transaction: the hub accepted the external Commit that
    /// made group `group_id` (hex) for `room`. The room is joined: the
    /// group is loaded, the room is active from its epoch on, the messages
    /// held for it are replayed, and its membership is journaled.
    fn joined_externally(&mut self, room: &str, group_id: &str) -> Result<(), AgentError> {
        let id = hex::decode(group_id)
            .map_err(|_| AgentError::Invalid(format!("outbox group ID {group_id}")))?;
        let member = Member::load(&self.identity, &id)
            .map_err(|e| AgentError::mls("loading the group joined by external Commit", e))?;
        let epoch = member.epoch();
        self.state
            .group_rooms
            .insert(group_id.to_owned(), room.to_owned());
        self.members.insert(room.to_owned(), member);
        // Back in: the next unplug records it again, and the record of
        // the user's acceptance is set by the next Agent::join_own_rooms
        // (record_acceptance), not removed.
        self.state.unplugged.retain(|r| r != room);
        self.state.withdrawn.retain(|r| r != room);
        self.state.declining.retain(|r| r != room);
        self.state.rooms.insert(
            room.to_owned(),
            Room {
                status: RoomStatus::Active,
                out_of_sync: None,
                auto_resync: false,
                joined_epoch: Some(epoch),
                left_self_room: false,
            },
        );
        let held_key = format!("group:{group_id}");
        let (replay, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.state.held)
            .into_iter()
            .partition(|held| held.room == room || held.room == held_key);
        self.state.held = keep;
        // Read before a save deletes their rows.
        let replay = crate::state::held_octets(self.db(), replay)
            .map_err(|e| self.dir.database_error("reading the held messages", e))?;
        let mut events = self.check_contacts(room);
        events.push(Event::MembersChanged {
            room: room.to_owned(),
            epoch,
            committer: Some(self.me.clone()),
            participants: self
                .members
                .get(room)
                .map(participants)
                .transpose()
                .ok()
                .flatten()
                .unwrap_or_default(),
        });
        self.replay(room, replay, &mut events)?;
        // A rejoin after missed Commits (Agent::recover_gaps).
        if let Some(gap) = self.state.gaps.remove(room) {
            events.push(Event::MessagesLost {
                room: room.to_owned(),
                from: gap.from,
                to: gap.to,
            });
        }
        self.deliver(events);
        Ok(())
    }

    /// The checks of decision mimid-1wgh.61 item 3 on a group joined by
    /// external Commit, before the Commit is sent; the tree to send with
    /// it, if the hub wants it.
    fn check_external_join(
        &self,
        room: &str,
        member: &Member,
        old_leaf: Option<u32>,
        hub_sender: &mimi_mls::wire::ExternalSender,
        join_as: JoinAs,
    ) -> Result<Option<Vec<u8>>, (AgentError, NotJoined)> {
        let never = |e: AgentError| (e, NotJoined::Never);
        let skip = |e: AgentError| (e, NotJoined::Skip);
        let hub_sender = encode(hub_sender).map_err(never)?;
        if !member
            .external_senders()
            .map_err(|e| never(AgentError::mls("the external senders", e)))?
            .contains(&hub_sender)
        {
            return Err(never(AgentError::malformed(
                "GroupInfo/fetch",
                "the hub that answered is not the room's external sender",
            )));
        }
        if let Some(metadata) = member
            .component(ROOM_METADATA)
            .and_then(|data| RoomMetaData::tls_deserialize_exact(data).ok())
            && metadata.room_uri.as_str() != room
        {
            return Err(never(AgentError::malformed(
                "GroupInfo/fetch",
                "the group's room_uri is another room",
            )));
        }
        // Decision mimid-1wgh.61 item 3: another client of this user is
        // in the group. A rejoin replaces this device's own leaf, an open
        // join adds a user who has no client in it yet, a rejoin after an
        // unplug one whose clients this device removed (bead
        // mimid-1wgh.138.17), and a join the user asked for may bring
        // back a participant whose clients were all kicked (decision
        // mimid-1wgh.364; bead mimid-1wgh.138.26): only the automatic
        // join of JoinAs::OwnClient is held to it.
        let me = normalized_uri(&self.me);
        let own_leaf = member.own_leaf_index();
        // Decision mimid-1wgh.364 item 2: a rejoin replaces this device's
        // leaf, so the tree must still hold it. If it does not, a Commit
        // this device missed removed it (a kick, a removal, or the user's
        // own removal of this device), and rejoining would undo that.
        if join_as == (JoinAs::OwnClient { rejoin: true }) && old_leaf.is_none() {
            let account_remains = member.members().iter().any(|(leaf, user)| {
                *leaf != own_leaf && normalized_uri(&String::from_utf8_lossy(user)) == me
            });
            return Err((
                AgentError::Invalid(format!(
                    "this device was removed from {room} by a change it missed"
                )),
                NotJoined::Removed { account_remains },
            ));
        }
        if join_as == (JoinAs::OwnClient { rejoin: false })
            && !member.members().iter().any(|(leaf, user)| {
                *leaf != own_leaf && normalized_uri(&String::from_utf8_lossy(user)) == me
            })
        {
            return Err(skip(AgentError::Invalid(format!(
                "no client of {} is in {room}",
                self.me
            ))));
        }
        let tree = if wants_full_tree(&self.full_tree_hubs, room) {
            Some(
                member
                    .ratchet_tree()
                    .map_err(|e| never(AgentError::mls("the external Commit's tree", e)))?,
            )
        } else {
            None
        };
        Ok(tree)
    }

    /// Sends `text` as a one-part `text/plain` message to `room`, and
    /// returns its MIMI message ID and the hub's acceptance time.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] for text over [`MAX_TEXT_LEN`] octets, and
    /// the errors of [`Agent::send_content`].
    pub async fn send_text(&mut self, room: &str, text: &str) -> Result<Sent, AgentError> {
        self.send_text_with(room, text, &ContentOptions::default())
            .await
    }

    /// [`Agent::send_text`], carrying `options`.
    async fn send_text_with(
        &mut self,
        room: &str,
        text: &str,
        options: &ContentOptions,
    ) -> Result<Sent, AgentError> {
        if text.len() > MAX_TEXT_LEN {
            return Err(AgentError::Invalid("message too long".to_owned()));
        }
        let mut content = MimiContent {
            salt: random()?,
            replaces: None,
            topic_id: vec![],
            expires: None,
            in_reply_to: None,
            mimi_extensions: Extensions {
                sender_uri: Some(self.me.clone()),
                room_uri: Some(room.to_owned()),
                other: BTreeMap::new(),
            },
            nested_part: NestedPart {
                disposition: Disposition::RENDER,
                language: String::new(),
                part: options.text_part(text),
            },
        };
        options.apply(&mut content);
        self.send_content(room, &content).await
    }

    /// Sends one call signal in `room`: a message whose body is an
    /// inline `session` part carrying `signal`'s SDP, with the kind of
    /// signal in one extension key (`crate::call_signal`;
    /// draft-atwood-jmap-chat-mimi-00 §Calls).
    ///
    /// The room is the call's own room, so the signal reaches exactly
    /// its members, in the order the hub accepted them, from an
    /// authenticated MLS sender. Nothing checks here that `room` IS a
    /// call room: a caller that signals in a chat has told its members
    /// about a call they are not in, which is a mistake rather than a
    /// breach.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] if the SDP is empty or over
    /// [`call_signal::MAX_SDP_LEN`](crate::call_signal::MAX_SDP_LEN),
    /// and the errors of [`Agent::send_content`].
    pub async fn send_call_signal(
        &mut self,
        room: &str,
        signal: &CallSignal,
    ) -> Result<Sent, AgentError> {
        let (extensions, nested_part) = signal.to_content()?;
        let content = MimiContent {
            salt: random()?,
            replaces: None,
            topic_id: vec![],
            expires: None,
            in_reply_to: None,
            mimi_extensions: Extensions {
                sender_uri: Some(self.me.clone()),
                room_uri: Some(room.to_owned()),
                other: extensions,
            },
            nested_part,
        };
        self.send_content(room, &content).await
    }

    /// Sends an edit of this user's message `replaces` in `room`: a
    /// message whose `replaces` is `replaces` and whose body is `text` as
    /// one `text/plain` part (mimi-content-10 §5.5). `replaces` names the
    /// first version of the message, however often it was edited. The
    /// edit has no `inReplyTo` or `topicId` (§9.3: an edit changes only
    /// the NestedPart); [`Agent::send_edit_with`] gives an edit of a reply
    /// its `inReplyTo`.
    /// With `silent`, it goes with Room/send `silent`: recipients need it
    /// but need not be woken for it (docs/design/binary-live-stream.md
    /// §8.6).
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] for text over [`MAX_TEXT_LEN`] octets, and
    /// the errors of [`Agent::send_content`].
    pub async fn send_edit(
        &mut self,
        room: &str,
        replaces: &MessageId,
        text: &str,
        silent: bool,
    ) -> Result<Sent, AgentError> {
        self.send_edit_with(room, replaces, text, &ContentOptions::default(), silent)
            .await
    }

    /// [`Agent::send_edit`], the edit carrying `options`: mimid sends an
    /// edit with the `expires` and extensions of the message it edits
    /// (docs/design/agent-frontends.md §7.20). `silent` as for
    /// [`Agent::send_edit`].
    ///
    /// # Errors
    ///
    /// As [`Agent::send_edit`].
    pub async fn send_edit_with(
        &mut self,
        room: &str,
        replaces: &MessageId,
        text: &str,
        options: &ContentOptions,
        silent: bool,
    ) -> Result<Sent, AgentError> {
        if text.len() > MAX_TEXT_LEN {
            return Err(AgentError::Invalid("message too long".to_owned()));
        }
        let part = options.text_part(text);
        let mut content = self.replacement(room, replaces, part)?;
        options.apply(&mut content);
        self.send_content_with(room, &content, silent).await
    }

    /// Sends a retraction of this user's message `replaces` in `room`: a
    /// message whose `replaces` is `replaces` and whose body is a NullPart
    /// (mimi-content-10 §5.6). `replaces` names the first version.
    /// `silent` as for [`Agent::send_edit`].
    ///
    /// # Errors
    ///
    /// The errors of [`Agent::send_content`].
    pub async fn send_retraction(
        &mut self,
        room: &str,
        replaces: &MessageId,
        silent: bool,
    ) -> Result<Sent, AgentError> {
        let content = self.replacement(room, replaces, Part::Null)?;
        self.send_content_with(room, &content, silent).await
    }

    /// Sends a reaction to the message `in_reply_to` in `room`
    /// (mimi-content-10 §5.3): `inReplyTo` names the message, and the
    /// body is `reaction` as one `text/plain;charset=utf-8` part of
    /// disposition `reaction`, as in the §5.3 example. One reaction per
    /// message (§5.3: several are never one text part).
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] for an empty reaction or one over
    /// [`MAX_REACTION_LEN`] octets, and the errors of
    /// [`Agent::send_content`].
    pub async fn send_reaction(
        &mut self,
        room: &str,
        in_reply_to: &MessageId,
        reaction: &str,
    ) -> Result<Sent, AgentError> {
        if reaction.is_empty() || reaction.len() > MAX_REACTION_LEN {
            return Err(AgentError::Invalid(format!(
                "a reaction is 1 to {MAX_REACTION_LEN} octets"
            )));
        }
        let content = MimiContent {
            salt: random()?,
            replaces: None,
            topic_id: vec![],
            expires: None,
            in_reply_to: Some(*in_reply_to),
            mimi_extensions: Extensions {
                sender_uri: Some(self.me.clone()),
                room_uri: Some(room.to_owned()),
                other: BTreeMap::new(),
            },
            nested_part: NestedPart {
                disposition: Disposition::REACTION,
                language: String::new(),
                part: Part::Single {
                    content_type: REACTION_CONTENT_TYPE.to_owned(),
                    content: reaction.as_bytes().to_vec(),
                },
            },
        };
        self.send_content(room, &content).await
    }

    /// Takes back this user's reaction `reaction` to the message
    /// `in_reply_to` in `room` (mimi-content-10 §5.7, "Unlike"): a message
    /// whose `replaces` is the reaction, whose `inReplyTo` is the message
    /// reacted to, and whose body is a NullPart of disposition
    /// `reaction`, as in the §5.7 example. `silent` as for
    /// [`Agent::send_edit`].
    ///
    /// # Errors
    ///
    /// The errors of [`Agent::send_content`].
    pub async fn send_unreaction(
        &mut self,
        room: &str,
        reaction: &MessageId,
        in_reply_to: &MessageId,
        silent: bool,
    ) -> Result<Sent, AgentError> {
        let mut content = self.replacement(room, reaction, Part::Null)?;
        content.in_reply_to = Some(*in_reply_to);
        content.nested_part.disposition = Disposition::REACTION;
        self.send_content_with(room, &content, silent).await
    }

    /// The content replacing `replaces` in `room` with body `part`, with
    /// disposition `render`.
    fn replacement(
        &self,
        room: &str,
        replaces: &MessageId,
        part: Part,
    ) -> Result<MimiContent, AgentError> {
        Ok(MimiContent {
            salt: random()?,
            replaces: Some(*replaces),
            topic_id: vec![],
            expires: None,
            in_reply_to: None,
            mimi_extensions: Extensions {
                sender_uri: Some(self.me.clone()),
                room_uri: Some(room.to_owned()),
                other: BTreeMap::new(),
            },
            nested_part: NestedPart {
                disposition: Disposition::RENDER,
                language: String::new(),
                part,
            },
        })
    }

    /// Sends `text` with `attachments` to `room`. Each attachment is
    /// encrypted under its own key ([`crate::asset::seal`]), uploaded to
    /// this user's server, and sent as an ExternalPart with disposition
    /// `attachment`; the text and the attachments go in a `processAll`
    /// MultiPart (mimi-content-10 §4.5), or one attachment without text on
    /// its own. Each part's `expires` is the upload time plus the server's
    /// `assetLifetime`, or 0 (never) if the server states none
    /// ([`crate::asset::expiry`]). Without attachments this is [`Agent::send_text`]; empty
    /// text is left out.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] for text over [`MAX_TEXT_LEN`] or nothing to
    /// send, the upload's errors, and those of [`Agent::send_content`].
    pub async fn send_message(
        &mut self,
        room: &str,
        text: &str,
        attachments: &[OutgoingAttachment],
    ) -> Result<Sent, AgentError> {
        self.send_message_with(room, text, attachments, &ContentOptions::default())
            .await
    }

    /// [`Agent::send_message`], the message carrying `options`: an
    /// `expires` and further extensions (mimi-content-10 §4.1, §4.3).
    ///
    /// The uploads hold `self` the whole time. A caller that shares the
    /// agent behind a lock uploads first, without it
    /// ([`ProviderHandle::upload_attachment`]), and sends with
    /// [`Agent::send_uploaded_with`] (bead mimid-1wgh.177.1.40.11).
    ///
    /// # Errors
    ///
    /// As [`Agent::send_message`]; an extension key the encoder refuses
    /// is an encoding error.
    pub async fn send_message_with(
        &mut self,
        room: &str,
        text: &str,
        attachments: &[OutgoingAttachment],
        options: &ContentOptions,
    ) -> Result<Sent, AgentError> {
        if attachments.is_empty() {
            return self.send_text_with(room, text, options).await;
        }
        if text.len() > MAX_TEXT_LEN {
            return Err(AgentError::Invalid("message too long".to_owned()));
        }
        // Before any upload: an unknown room uploads nothing.
        self.member(room)?;
        let provider = self.provider.handle().clone();
        let mut uploaded = Vec::with_capacity(attachments.len());
        for attachment in attachments {
            uploaded.push(provider.upload_attachment(attachment).await?);
        }
        self.send_uploaded_with(room, text, &uploaded, options)
            .await
    }

    /// [`Agent::send_message_with`] with attachments already uploaded
    /// ([`ProviderHandle::upload_attachment`]), which a caller does
    /// without holding the agent, so that an upload keeps no other send
    /// waiting (decision mimid-1wgh.184). Without attachments it sends
    /// the text alone, as [`Agent::send_text`] does.
    ///
    /// # Errors
    ///
    /// As [`Agent::send_message_with`], without the upload's.
    pub async fn send_uploaded_with(
        &mut self,
        room: &str,
        text: &str,
        attachments: &[UploadedAttachment],
        options: &ContentOptions,
    ) -> Result<Sent, AgentError> {
        if attachments.is_empty() {
            return self.send_text_with(room, text, options).await;
        }
        if text.len() > MAX_TEXT_LEN {
            return Err(AgentError::Invalid("message too long".to_owned()));
        }
        self.member(room)?;
        let reaction = options.media_reaction;
        let mut parts = Vec::with_capacity(attachments.len() + 1);
        if !text.is_empty() {
            parts.push(NestedPart {
                disposition: if reaction {
                    Disposition::REACTION
                } else {
                    Disposition::RENDER
                },
                language: String::new(),
                part: options.text_part(text),
            });
        }
        for attachment in attachments {
            parts.push(NestedPart {
                disposition: if reaction {
                    Disposition::REACTION
                } else {
                    Disposition::ATTACHMENT
                },
                language: String::new(),
                part: Part::External(attachment.part.clone()),
            });
        }
        let mut content = MimiContent {
            salt: random()?,
            replaces: None,
            topic_id: vec![],
            expires: None,
            in_reply_to: None,
            mimi_extensions: Extensions {
                sender_uri: Some(self.me.clone()),
                room_uri: Some(room.to_owned()),
                other: BTreeMap::new(),
            },
            // A MultiPart has at least two parts (mimi-content-10 §4.5), so
            // one attachment without text is sent on its own.
            nested_part: if parts.len() == 1 {
                parts.remove(0)
            } else {
                NestedPart {
                    disposition: if reaction {
                        Disposition::REACTION
                    } else {
                        Disposition::RENDER
                    },
                    language: String::new(),
                    part: Part::Multi {
                        part_semantics: PartSemantics::ProcessAll,
                        parts,
                    },
                }
            },
        };
        options.apply(&mut content);
        self.send_content(room, &content).await
    }

    /// Sends a call to join (mimi-content-10 §5.10) to `room`: `url` as
    /// an unencrypted ExternalPart of disposition `session`, with
    /// `description` and `expires` (seconds since the UNIX epoch, or 0),
    /// as the §5.10 example has it (no content type, size, key or hash),
    /// after `text` as a `text/plain` part in a `processAll` MultiPart if
    /// `text` is not empty. Nothing is uploaded; that the URL is one to
    /// send is the caller's to check.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] for text over [`MAX_TEXT_LEN`] octets or an
    /// empty `url`, and the errors of [`Agent::send_content`].
    pub async fn send_session_link(
        &mut self,
        room: &str,
        text: &str,
        url: &str,
        description: &str,
        expires: u32,
        options: &ContentOptions,
    ) -> Result<Sent, AgentError> {
        if text.len() > MAX_TEXT_LEN {
            return Err(AgentError::Invalid("message too long".to_owned()));
        }
        if url.is_empty() {
            return Err(AgentError::Invalid("a call needs a URL".to_owned()));
        }
        let session = NestedPart {
            disposition: Disposition::SESSION,
            language: String::new(),
            part: Part::External(ExternalPart {
                content_type: String::new(),
                url: url.to_owned(),
                expires,
                size: 0,
                enc_alg: 0,
                key: Vec::new(),
                nonce: Vec::new(),
                aad: Vec::new(),
                hash_alg: 0,
                content_hash: Vec::new(),
                description: description.to_owned(),
                filename: String::new(),
            }),
        };
        let nested_part = if text.is_empty() {
            session
        } else {
            NestedPart {
                disposition: Disposition::RENDER,
                language: String::new(),
                part: Part::Multi {
                    part_semantics: PartSemantics::ProcessAll,
                    parts: vec![
                        NestedPart {
                            disposition: Disposition::RENDER,
                            language: String::new(),
                            part: Part::Single {
                                content_type: TEXT_PLAIN.to_owned(),
                                content: text.as_bytes().to_vec(),
                            },
                        },
                        session,
                    ],
                },
            }
        };
        let mut content = MimiContent {
            salt: random()?,
            replaces: None,
            topic_id: vec![],
            expires: None,
            in_reply_to: None,
            mimi_extensions: Extensions {
                sender_uri: Some(self.me.clone()),
                room_uri: Some(room.to_owned()),
                other: BTreeMap::new(),
            },
            nested_part,
        };
        options.apply(&mut content);
        self.send_content(room, &content).await
    }

    /// Fetches attachment `part` of a message in `room` through this
    /// user's server, checks it against its contentHash, and decrypts it
    /// ([`crate::asset::open`]). An expired part (mimi-content-10 §4.5
    /// `expires`) is not fetched.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] for an expired part, the fetch's errors,
    /// and [`AgentError::Asset`] if the content does not open.
    pub fn fetch_attachment<'a>(
        &'a self,
        room: &'a str,
        part: &'a ExternalPart,
    ) -> impl Future<Output = Result<Vec<u8>, AgentError>> + Send + 'a {
        // Only the provider handle is held across the await, so the future
        // is Send (see Agent::consents).
        let provider = self.provider.handle();
        async move { provider.fetch_part(room, part).await }
    }

    /// Sends `content` to `room` (Room/send), with a `frank_aad` item when
    /// the room's Safe AAD requires it (protocol-07 §5.4.1), and returns its
    /// MIMI message ID and the hub's acceptance time. The caller makes the
    /// salt random and sets
    /// `senderUri`/`roomUri` if it wants them.
    ///
    /// The encrypted message is in the outbox before it leaves, and on the
    /// hub's acceptance it goes to the journal as this user's own
    /// [`Event::Sent`], in the transaction that ends the outbox entry
    /// (module `outbox`; docs/design/agent-frontends.md §3 step 10): a
    /// caller that records the message itself must hold the agent until
    /// it has, and take the journal's copy as one it has.
    ///
    /// # Errors
    ///
    /// - [`AgentError::Queued`] if the provider was not reached, its answer
    ///   was lost or it asked for the message later, or while an earlier
    ///   outbox entry of `room` waits, or the provider's `retryAfter` holds
    ///   the room. The message is in the outbox and the next
    ///   [`Agent::receive`] sends it: do not send it again. When an earlier
    ///   entry holds it, `cause` is [`AgentError::HeldBehind`]; the sync
    ///   that sends that entry encrypts this message then, in the epoch an
    ///   accepted Commit among those entries has made (decision
    ///   mimid-1wgh.349; beads mimid-hehk.314, mimid-hehk.185).
    /// - [`AgentError::NoSuchRoom`], an encoding or MLS error, or the
    ///   provider's or hub's refusal: the message is not sent.
    pub async fn send_content(
        &mut self,
        room: &str,
        content: &MimiContent,
    ) -> Result<Sent, AgentError> {
        self.send_content_with(room, content, false).await
    }

    /// [`Agent::send_content`], with Room/send `silent` when `silent`: the
    /// server may skip push notifications for it
    /// (docs/design/binary-live-stream.md §8.6), as for a message the
    /// recipients need but need not be woken for, such as an edit.
    ///
    /// # Errors
    ///
    /// As [`Agent::send_content`].
    #[tracing::instrument(
        level = "debug",
        name = "agent_send_content",
        skip_all,
        fields(room_id = %room, silent = silent, msgid = tracing::field::Empty)
    )]
    pub async fn send_content_with(
        &mut self,
        room: &str,
        content: &MimiContent,
        silent: bool,
    ) -> Result<Sent, AgentError> {
        let _whole = crate::latency::ROUND_TRIP_SEND.start();
        let bytes = content
            .encode()
            .map_err(|e| AgentError::encoding("encoding mimi-content", e))?;
        let message_id = MessageId::compute(&self.me, room, &bytes, &content.salt)
            .map_err(|e| AgentError::encoding("the message ID", e))?;
        // Every event and span under this one now names the message, so
        // one message's path through both binaries can be read off the
        // logs (bead mimid-604m). Rendered only when something is
        // listening: the hex of 32 octets is an allocation per send.
        let span = tracing::Span::current();
        if !span.is_disabled() {
            span.record("msgid", hex(&message_id.0).as_str());
        }
        // The self room's messages are padded, and no other room's
        // (self-room.md §7.2; decisions mimid-1wgh.236, mimid-1wgh.254
        // item 4). Set on the group,
        // where it stays; a no-op once set.
        let padding = self.message_padding(room);
        // The user's order holds within a room: a message made while an
        // earlier outbox entry of its room waits, or while the provider
        // asked for the room's requests later, is kept as plaintext
        // behind that entry and is not sent now. It is encrypted when its
        // turn comes, in the epoch an accepted Commit of that entry has
        // made by then, so it cannot go out in the epoch before it
        // (decision mimid-1wgh.349; beads mimid-hehk.314,
        // mimid-hehk.185). The sync that sends the earlier entry sends
        // it next.
        if self.fresh_send_held(room)? {
            let turn = self.turn().await;
            self.in_transaction(|agent| {
                if !agent.members.contains_key(room) {
                    return Err(AgentError::NoSuchRoom(room.to_owned()));
                }
                let entry = outbox::insert(
                    agent.db(),
                    room,
                    outbox::Kind::Message,
                    &[],
                    Some(&bytes),
                    &[],
                    &[],
                    None,
                    agent.wall_now_ms(),
                )
                .map_err(|e| agent.dir.database_error("writing the outbox", e))?;
                if silent {
                    outbox::mark_silent(agent.db(), entry)
                        .map_err(|e| agent.dir.database_error("writing the outbox", e))?;
                }
                Ok(entry)
            })?;
            drop(turn);
            return Err(AgentError::Queued {
                message_id,
                cause: Box::new(AgentError::HeldBehind {
                    room: room.to_owned(),
                }),
            });
        }
        // One transaction: the ratchet generation the encryption uses, the
        // message's digest and its outbox entry (module outbox).
        //
        // Its own span: this is MLS encryption and two SQLite writes, and
        // the submit below is a network call. A send that took seconds
        // says here which of the two it was.
        // The turn first: the span is entered only across synchronous
        // code.
        let turn = self.turn().await;
        let staged = tracing::debug_span!("mls_encrypt_and_stage").entered();
        let timed = crate::latency::MLS_ENCRYPT.start();
        let (message, entry) = self.in_transaction(|agent| {
            agent.encrypt_and_stage(room, &bytes, &content.salt, padding, silent)
        })?;
        drop(timed);
        drop(staged);
        drop(turn);
        #[cfg(feature = "fail-points")]
        self.fail_at(FailPoint::BeforeSend)?;
        self.transaction(|agent| {
            outbox::mark_sent(agent.db(), entry)
                .map_err(|e| agent.dir.database_error("writing the outbox", e))
        })
        .await?;
        let submit = tracing::debug_span!("provider_submit");
        let timed = crate::latency::ROUND_TRIP_SUBMIT.start();
        let sent = self
            .provider
            .send(room, &message, silent)
            .instrument(submit)
            .await;
        drop(timed);
        let accepted = match sent {
            Ok(accepted) => accepted,
            // The hub's refusal, or the provider's: not applied, and final
            // (decision mimid-1wgh.349).
            Err(refused) if refused.request_outcome() == RequestOutcome::Refused => {
                self.transaction(|agent| agent.drop_outbox(entry)).await?;
                return Err(refused);
            }
            // The outcome is unknown, or the provider asks for the message
            // later: the entry stays, and the next sync sends the same
            // bytes again (module outbox; decision mimid-1wgh.349).
            // Queued, not failed, so a caller does not have the user send
            // it twice (bead mimid-7n7n.19).
            Err(e) => {
                self.hold_for_retry_after(room, &e);
                self.back_off_outbox_id(entry, &e).await;
                return Err(AgentError::Queued {
                    message_id,
                    cause: Box::new(e),
                });
            }
        };
        #[cfg(feature = "fail-points")]
        self.fail_at(FailPoint::AfterAccepted)?;
        self.transaction(|agent| agent.message_accepted(entry, room, &bytes, &accepted))
            .await?;
        Ok(Sent {
            message_id,
            accepted_at: accepted.accepted_at,
        })
    }

    /// Starts leaving `room` (protocol-07 §3.5): a Remove of this client,
    /// a Remove of each other client of this user (room-policy-04 §8.1.2
    /// `canRemoveSelf`: "MUST simultaneously propose to remove all of its
    /// remaining clients"; bead mimid-pv2k), and the participant-list
    /// update removing this user, sent together as proposals. The user
    /// leaves on every device. The proposals are RFC 9420 Removes, as
    /// protocol-07 §3.5 says, not mls-extensions-11 §6.3 SelfRemoves. The
    /// room is `Leaving` until another user's member commits them
    /// ([`Event::Left`]; decision mimid-1wgh.214 says which member, and
    /// when). From the hub's acceptance on, this device cannot follow the
    /// group into a later epoch (bead mimid-1wgh.198;
    /// [`Member::forget_later_epochs`]): the leave is real then, and only
    /// the Commit that removes it can still be read. If this user is the last
    /// participant the room is left at once, and, since no Commit will
    /// ever remove the account, its Chat is unbound then
    /// (binary-live-stream.md Section 8.1; a failed `Unbind` is sent
    /// again by the next [`Agent::receive`]).
    ///
    /// The proposals go through the outbox (module outbox): they are
    /// stored in the group and written there with the leave in one
    /// transaction, and the room goes `Leaving` in the transaction that
    /// handles the hub's answer. Without an answer the room stays active
    /// and the next [`Agent::receive`], or the next call of this, sends the
    /// same proposals again. A refusal leaves the room active and removes
    /// this device's proposals from its group, so the user can write in
    /// the room again (bead mimid-hehk.167).
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`] if the room is not active;
    /// [`AgentError::Invalid`] if a removal of your clients from `room` is
    /// still being sent, the user is not in the room's participant list,
    /// or the room has fixed membership and another participant
    /// (room-policy-04 §5); [`AgentError::NotReached`] if a new leave
    /// needs the provider and it has not been reached since the agent
    /// started without it; the hub's refusal;
    /// [`AgentError::UpdateQueued`] if the proposals are queued (the room
    /// stays active until they are sent), and the errors of reaching the
    /// server.
    pub async fn leave(&mut self, room: &str) -> Result<(), AgentError> {
        if self.state.rooms.get(room).map(|r| r.status) != Some(RoomStatus::Active) {
            return Err(AgentError::NoSuchRoom(room.to_owned()));
        }
        // A leave an earlier call left without an answer is sent again,
        // not built again.
        match self.waiting_departure(room)? {
            Some(entry) if matches!(entry.finish, Some(outbox::Finish::Leave { .. })) => {
                self.send_update(&entry, "leave", false).await?;
                return self.send_unbinds().await;
            }
            Some(_) => {
                return Err(AgentError::Invalid(format!(
                    "the removal of your clients from {room} is still being sent"
                )));
            }
            None => {}
        }
        let list = participants(self.member(room)?)?;
        let index = list
            .iter()
            .position(|u| *u == self.me)
            .ok_or_else(|| AgentError::Invalid(format!("not in {room}'s participant list")))?;
        let alone = list.len() == 1;
        // room-policy-04 §5: "Ordinary users cannot leave or be removed"
        // from a fixed-membership room. Its creator alone, before the
        // first Commit names the other participants, may abandon it
        // (decision mimid-1wgh.89).
        if !alone && self.is_fixed_membership(room)? {
            return Err(AgentError::Invalid(format!(
                "{room} is a fixed-membership room: a participant cannot leave it \
                 (room-policy-04 §5)"
            )));
        }
        let index = u32::try_from(index)
            .map_err(|_| AgentError::Invalid("participant index".to_owned()))?;
        // One transaction: the proposals OpenMLS stores and the outbox
        // entry with the leave.
        let entry = self
            .transaction(|agent| {
                let request = agent.leave_request(room, Some(index), true)?;
                agent.queue_update(
                    room,
                    outbox::Kind::Proposals,
                    &request,
                    Some(&outbox::Finish::Leave { alone }),
                )
            })
            .await?;
        self.send_update(&entry, "leave", false).await?;
        // A last participant's leave queued its room for Unbind.
        self.send_unbinds().await
    }

    /// Starts removing every client of this user from `room` while the
    /// user stays a participant: room-policy-04 §5, "a user can remove
    /// all its clients from the associated MLS group", which is the only
    /// way out of a fixed-membership room, a one-to-one room among them;
    /// in any room it is §8.1.2 `canRemoveOwnClient`. A Remove of this
    /// client and of each other client of this user, sent together as
    /// proposals, as [`Agent::leave`] sends them but without the
    /// participant-list update: the participant list does not change.
    /// [`Agent::kick`] does the same to another user's clients.
    ///
    /// The rest is as for [`Agent::leave`]: the proposals go through the
    /// outbox, the room is `Leaving` from the hub's acceptance, when this
    /// device stops following later epochs, until a client of another
    /// user commits them ([`Event::Left`]; decision mimid-1wgh.214). A
    /// refusal removes them from this device's group, so it can write in
    /// the room again (bead mimid-hehk.167). From
    /// that acceptance the room is withdrawn from the record of the
    /// user's acceptance (decision mimid-1wgh.63 item 6), so
    /// [`Agent::join_own_rooms`] on no device of the user brings it back,
    /// and this device records the unplug, so [`Agent::rejoin_unplugged`]
    /// here can (bead mimid-1wgh.138.17).
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`] if the room is not active,
    /// [`AgentError::Invalid`] if no client of another user is in the
    /// group to commit the removal, or a leave of the room is still being
    /// sent, [`AgentError::NotReached`] if a new removal needs the
    /// provider and it has not been reached since the agent started
    /// without it, the hub's refusal (the room policy),
    /// [`AgentError::UpdateQueued`] if the proposals are queued, and the
    /// errors of reaching the server.
    pub async fn remove_own_clients(&mut self, room: &str) -> Result<(), AgentError> {
        self.remove_clients(room, outbox::Finish::RemoveOwnClients, true)
            .await
    }

    /// Takes the user out of `room` for good, whatever kind of room it is,
    /// for an operator removing the user (docs/design/multi-user-agent.md
    /// §6.1; bead mimid-vc8m.7.3): [`Agent::leave`], or, in a
    /// fixed-membership room with another participant, which nobody can
    /// leave, and in the user's self room, whose one role lacks
    /// `canRemoveSelf` (docs/design/self-room.md §3),
    /// [`Agent::remove_own_clients`] (room-policy-04 §5). Unlike
    /// the latter it does so with no client of another user left to commit
    /// the Removes too: the hub then holds a room whose pending proposals
    /// remove every member, which its operator closes.
    ///
    /// `Ok` means that the hub has accepted the proposals; the room is
    /// then `Leaving` or `Left` and this is not called for it again.
    /// Proposals an earlier call left without an answer are sent again
    /// with the same bytes, as [`Agent::leave`] says. Returns whether a
    /// client of another user was in the group to commit them, by this
    /// device's state of it: the caller calls [`Agent::receive`] first.
    ///
    /// # Errors
    ///
    /// As [`Agent::leave`] and [`Agent::remove_own_clients`].
    pub async fn depart(&mut self, room: &str) -> Result<bool, AgentError> {
        let others = self.has_other_users_client(room)?;
        let cannot_leave = self.is_self_room(room)?
            || (self.is_fixed_membership(room)? && participants(self.member(room)?)?.len() > 1);
        if cannot_leave {
            self.remove_clients(room, outbox::Finish::RemoveOwnClients, false)
                .await?;
        } else {
            self.leave(room).await?;
        }
        Ok(others)
    }

    /// Whether a client of another user is in `room`'s group.
    fn has_other_users_client(&self, room: &str) -> Result<bool, AgentError> {
        let me = normalized_uri(&self.me);
        Ok(leaf_users(self.member(room)?)
            .iter()
            .any(|client| normalized_uri(&client.user) != me))
    }

    /// [`Agent::remove_own_clients`] with `finish`
    /// [`outbox::Finish::RemoveOwnClients`], or with
    /// [`outbox::Finish::RemoveThisClient`] the same for this client
    /// alone: a Remove of its own leaf, the user's other clients staying
    /// (room-policy-04 §8.1.2 `canRemoveOwnClient`; a declined invite
    /// another device of the user accepted, bead mimid-1wgh.138.25).
    /// With `committer`, refused while no client of another user is in the
    /// group to commit it; without ([`Agent::depart`]), sent anyway.
    async fn remove_clients(
        &mut self,
        room: &str,
        finish: outbox::Finish,
        committer: bool,
    ) -> Result<(), AgentError> {
        if self.state.rooms.get(room).map(|r| r.status) != Some(RoomStatus::Active) {
            return Err(AgentError::NoSuchRoom(room.to_owned()));
        }
        let all = finish == outbox::Finish::RemoveOwnClients;
        let what = if all {
            "removal of own clients"
        } else {
            "removal of this client"
        };
        match self.waiting_departure(room)? {
            Some(entry) if entry.finish.as_ref() == Some(&finish) => {
                return self.send_update(&entry, what, false).await;
            }
            Some(_) => {
                return Err(AgentError::Invalid(format!(
                    "a leave of {room} is still being sent"
                )));
            }
            None => {}
        }
        // RFC 9420 §12.2: no client of this user can commit the Removes,
        // so a client of another user must be there to (room-policy-04
        // §8.1.2: "this action cannot be committed by the leaving user").
        if committer && !self.has_other_users_client(room)? {
            return Err(AgentError::Invalid(format!(
                "no client of another user is in {room} to commit the removal of yours"
            )));
        }
        let entry = self
            .transaction(|agent| {
                let request = agent.leave_request(room, None, all)?;
                agent.queue_update(room, outbox::Kind::Proposals, &request, Some(&finish))
            })
            .await?;
        self.send_update(&entry, what, false).await
    }

    /// The outbox entry of a leave or a removal of this user's clients of
    /// `room` that an earlier call left without an answer, if any.
    fn waiting_departure(&self, room: &str) -> Result<Option<outbox::Pending>, AgentError> {
        Ok(outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .find(|entry| {
                entry.room == room
                    && matches!(
                        entry.finish,
                        Some(
                            outbox::Finish::Leave { .. }
                                | outbox::Finish::RemoveOwnClients
                                | outbox::Finish::RemoveThisClient
                        )
                    )
            }))
    }

    /// The UpdateRequest of a leave of `room` (see [`Agent::leave`]), the
    /// user at `index` in its participant list, or with `None` of a
    /// removal of this user's clients ([`Agent::remove_own_clients`]), or
    /// with `None` and not `siblings` of this client alone (a declined
    /// invite another device of the user accepted; bead
    /// mimid-1wgh.138.25); the proposals are stored in the group.
    fn leave_request(
        &mut self,
        room: &str,
        index: Option<u32>,
        siblings: bool,
    ) -> Result<UpdateRequest, AgentError> {
        let member = self
            .members
            .get_mut(room)
            .ok_or_else(|| AgentError::NoSuchRoom(room.to_owned()))?;
        let own_leaf = member.own_leaf_index();
        let me = normalized_uri(&self.me);
        let siblings: Vec<u32> = if siblings {
            leaf_users(member)
                .into_iter()
                .filter(|client| client.leaf != own_leaf && normalized_uri(&client.user) == me)
                .map(|client| client.leaf)
                .collect()
        } else {
            Vec::new()
        };
        let remove = member
            .propose_self_remove(&self.identity)
            .map_err(|e| AgentError::mls("building the Remove proposal", e))?;
        let mut more = Vec::with_capacity(siblings.len() + 1);
        for leaf in siblings {
            more.push(
                member
                    .propose_remove(&self.identity, leaf)
                    .map_err(|e| AgentError::mls("building a Remove of another own client", e))?,
            );
        }
        if let Some(index) = index {
            more.push(
                member
                    .propose_app_data_update(&self.identity, &list_change(vec![index], &[], ROLE)?)
                    .map_err(|e| AgentError::mls("building the leave proposal", e))?,
            );
        }
        let request = UpdateRequest {
            bundle: HandshakeBundle::Proposal {
                proposal_or_commit: MLSMessage::tls_deserialize_exact(&remove[..])
                    .map_err(|e| AgentError::encoding("own Remove proposal", e))?,
                more_proposals: more
                    .iter()
                    .map(|bytes| MLSMessage::tls_deserialize_exact(&bytes[..]))
                    .collect::<Result<_, _>>()
                    .map_err(|e| AgentError::encoding("own proposal", e))?,
            },
        };
        Ok(request)
    }

    /// The participant list of an active room with each participant's
    /// role index (protocol-07 §7.5).
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`], or [`AgentError::Encoding`] if the list
    /// does not decode.
    pub fn participant_roles(&self, room: &str) -> Result<Vec<(String, u32)>, AgentError> {
        Ok(participant_list_of(self.member(room)?)?
            .participants
            .into_iter()
            .map(|p| (String::from_utf8_lossy(&p.user).into_owned(), p.role_index))
            .collect())
    }

    /// The roles of an active room's `roles_list` (room-policy-04 §3) as
    /// (`role_index`, `role_name`); empty for a room without one (an open
    /// room) or whose list does not decode.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn roles(&self, room: &str) -> Result<Vec<(u32, String)>, AgentError> {
        Ok(self
            .member(room)?
            .component(ROLES_LIST)
            .and_then(|data| RoleData::tls_deserialize_exact(data).ok())
            .map(|roles| {
                roles
                    .roles
                    .into_iter()
                    .map(|r| (r.role_index, r.role_name))
                    .collect()
            })
            .unwrap_or_default())
    }

    /// The capabilities of each role of an active room's `roles_list`
    /// (room-policy-04 §3 `role_capabilities`) as (`role_index`,
    /// capabilities); empty as [`Agent::roles`] is.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn role_capabilities(&self, room: &str) -> Result<Vec<(u32, Vec<Capability>)>, AgentError> {
        Ok(self
            .member(room)?
            .component(ROLES_LIST)
            .and_then(|data| RoleData::tls_deserialize_exact(data).ok())
            .map(|roles| {
                roles
                    .roles
                    .into_iter()
                    .map(|r| (r.role_index, r.role_capabilities))
                    .collect()
            })
            .unwrap_or_default())
    }

    /// The index of `room`'s role named "member", matched octet for octet
    /// against `role_name` in its `roles_list` (draft-atwood-jmap-chat-mimi-00
    /// §Moderation; clean-room finding C8): the role this agent gives the
    /// users it adds and unbans. In a room without a `roles_list`, an open
    /// room, it is 2, the index of "member" in the roles of the rooms this agent hosts.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`], and [`AgentError::Invalid`] if the room
    /// has roles but none named "member".
    pub fn member_role(&self, room: &str) -> Result<u32, AgentError> {
        let roles = self.roles(room)?;
        if roles.is_empty() {
            return Ok(ROLE);
        }
        roles
            .into_iter()
            .find(|(_, name)| name.as_bytes() == MEMBER_ROLE_NAME.as_bytes())
            .map(|(index, _)| index)
            .ok_or_else(|| {
                AgentError::Invalid(format!("{room} has no role named \"{MEMBER_ROLE_NAME}\""))
            })
    }

    /// Whether `room` is a fixed-membership room: its `base_room_policy`
    /// has `fixed_membership` true (room-policy-04 §5). False for a room
    /// without one, an open room, or one whose policy does not decode.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn is_fixed_membership(&self, room: &str) -> Result<bool, AgentError> {
        Ok(self
            .base_room_policy(room)?
            .is_some_and(|base| bool::from(base.fixed_membership)))
    }

    /// Whether `room` is a one-to-one room as [`HostOptions::direct`]
    /// makes them: `fixed_membership` with `max_users` 2 (room-policy-04
    /// §5; decision mimid-1wgh.87 as revised).
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn is_direct(&self, room: &str) -> Result<bool, AgentError> {
        Ok(self
            .base_room_policy(room)?
            .is_some_and(|base| bool::from(base.fixed_membership) && base.max_users == Some(2)))
    }

    /// Whether `room` is discoverable: its `base_room_policy` has
    /// `discoverable` true (room-policy-04 §5: "the room is searchable in
    /// some way"). False for a room without one, an open room, or one
    /// whose policy does not decode. The room catalogue keeps such a room
    /// the user is in (docs/design/room-catalogue.md §3.1).
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn is_discoverable(&self, room: &str) -> Result<bool, AgentError> {
        Ok(self
            .base_room_policy(room)?
            .is_some_and(|base| bool::from(base.discoverable)))
    }

    /// The target roles of role 0's `authorized_role_changes` entry from
    /// role 0 itself, in an active room's `roles_list` (room-policy-04 §3,
    /// §8.1.1: the roles a user who adds itself by `canOpenJoin` may take),
    /// in the order the entry lists them; empty for a room without a
    /// `roles_list`, without role 0, or without that entry.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn open_join_targets(&self, room: &str) -> Result<Vec<u32>, AgentError> {
        Ok(self
            .member(room)?
            .component(ROLES_LIST)
            .and_then(|data| RoleData::tls_deserialize_exact(data).ok())
            .map(|roles| crate::lookup::open_join_targets(&roles))
            .unwrap_or_default())
    }

    /// The room's `status_notification_policy` (room-policy-04 §6.1),
    /// or `None` when the room has no such component or it does not
    /// decode. A receiver treats `None` as optional for both delivery
    /// notifications and read receipts (decision mimid-1wgh.11.11.4).
    /// A room the agent does not know also reads as no policy.
    #[must_use]
    pub fn status_notification_policy(&self, room: &str) -> Option<StatusNotificationPolicy> {
        self.member(room)
            .ok()?
            .component(STATUS_NOTIFICATION_POLICY)
            .and_then(|data| StatusNotificationPolicy::tls_deserialize_exact(data).ok())
    }

    /// The first of an active room's `room_descriptions` (protocol-07
    /// §7.6) that is plain text: its `media_type` empty (which §7.6 makes
    /// `text/plain;charset=utf-8`) or `text/plain` with any parameters,
    /// compared without ASCII case, and its content UTF-8. `None` if there
    /// is none, or the room has no `room_metadata` or it does not decode.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn room_description(&self, room: &str) -> Result<Option<String>, AgentError> {
        Ok(self
            .member(room)?
            .component(ROOM_METADATA)
            .and_then(|data| RoomMetaData::tls_deserialize_exact(data).ok())
            .and_then(|metadata| crate::lookup::plain_description(&metadata)))
    }

    /// The room URI of `room`'s parent room, if `room` is a
    /// parent-dependent room (room-policy-04 §5 `parent_room`); `None`
    /// for any other room, one without a `base_room_policy`, or one whose
    /// policy does not decode.
    ///
    /// A call room made by [`HostOptions::call_in`] names the chat it
    /// belongs to here; [`Agent::is_call_room`] is what says it is a call.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn parent_room(&self, room: &str) -> Result<Option<String>, AgentError> {
        Ok(self.base_room_policy(room)?.and_then(|base| {
            bool::from(base.parent_dependant)
                .then(|| base.parent_room.first().map(|uri| uri.as_str().to_owned()))
                .flatten()
        }))
    }

    /// Whether `room` is a call's own room: its GroupContext carries the
    /// `call_room` component ([`HostOptions::call`]; INVENTED, NOT FROM
    /// SPEC, decision mimid-1wgh.205). A parent-dependent room without it
    /// is an ordinary room (bead mimid-7n7n.12).
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn is_call_room(&self, room: &str) -> Result<bool, AgentError> {
        Ok(self.member(room)?.component(CALL_ROOM).is_some())
    }

    /// Whether `room` is this user's self room ([`HostOptions::self_room`]):
    /// `Ok(())` if it meets the four conditions of decision
    /// mimid-1wgh.229 now, else the first it fails ([`crate::self_room`]).
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn self_room_check(
        &self,
        room: &str,
    ) -> Result<Result<(), crate::self_room::NotSelfRoom>, AgentError> {
        let member = self.member(room)?;
        let leaves = match self.leaf_cache.get(room, member) {
            Some(cached) => cached.leaves.clone(),
            None => member.leaves(&self.identity).into(),
        };
        let facts = crate::self_room::Facts::of(member, &leaves);
        Ok(crate::self_room::recognize(&facts, self.me.as_bytes()))
    }

    /// Whether `room` is this user's self room: [`Agent::self_room_check`]
    /// passes.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn is_self_room(&self, room: &str) -> Result<bool, AgentError> {
        Ok(self.self_room_check(room)?.is_ok())
    }

    /// Whether `room` is a self room of this user's that this device left
    /// for the kept one ([`Agent::abandon_self_room`]) and has not been
    /// in since. [`Agent::is_self_room`] reads the group state, which
    /// leaving deleted, so it cannot say; events of the room from before
    /// it was left can still be delivered after (bead mimid-z4hm).
    #[must_use]
    pub fn left_self_room(&self, room: &str) -> bool {
        self.state
            .rooms
            .get(room)
            .is_some_and(|r| r.status == RoomStatus::Left && r.left_self_room)
    }

    /// Every room this device is active in that is its user's self room
    /// ([`Agent::is_self_room`]), in octet order of their URIs. More than
    /// one is two devices that each made one (docs/design/self-room.md
    /// §4.3).
    pub fn self_rooms(&self) -> Vec<String> {
        // BTreeMap keys: already in octet order.
        self.state
            .rooms
            .iter()
            .filter(|(_, r)| r.status == RoomStatus::Active)
            .map(|(room, _)| room)
            .filter(|room| self.is_self_room(room).unwrap_or(false))
            .cloned()
            .collect()
    }

    /// The user's self room on this device: of [`Agent::self_rooms`], the
    /// one with the smallest URI compared as octets (self-room.md §4.3;
    /// decision mimid-1wgh.232; `self_room::kept`), or `None` if this
    /// device is in none. The
    /// others are folded into it and left by the store's sync
    /// ([`Agent::abandon_self_room`]; bead mimid-7n7n.23.8).
    pub fn self_room(&self) -> Option<String> {
        let rooms = self.self_rooms();
        crate::self_room::kept(rooms.iter().map(String::as_str)).map(str::to_owned)
    }

    /// Leaves `room`, a self room of this user's that is not
    /// [`Agent::self_room`], as self-room.md §4.3 says a device leaves
    /// the losing one of two: its group state is deleted at once and the
    /// room is `Left`, its Chat's acceptance is cleared by the next
    /// [`Agent::join_own_rooms`] (`SetChatAccepted` false, as for every
    /// room left), and its Chat is unbound (`Unbind`,
    /// binary-live-stream.md §8.7; one the server does not answer for is
    /// sent again by the next [`Agent::receive`]). No Commit is sent:
    /// every device of the user leaves the room the same way, and none is
    /// left in it to process one (decision mimid-1wgh.250 item 6). The
    /// caller sends the snapshot that carries this device's state into the
    /// kept room first.
    ///
    /// Returns `false`, and changes nothing, while the outbox holds
    /// something for `room`: what is in flight there is finished first.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`] if `room` is not active,
    /// [`AgentError::Invalid`] if it is not a self room or is the kept
    /// one, the errors of reading the outbox, and [`AgentError::Database`]
    /// if the state cannot be saved.
    pub async fn abandon_self_room(&mut self, room: &str) -> Result<bool, AgentError> {
        if self.state.rooms.get(room).map(|r| r.status) != Some(RoomStatus::Active) {
            return Err(AgentError::NoSuchRoom(room.to_owned()));
        }
        if !self.is_self_room(room)? || self.self_room().as_deref() == Some(room) {
            return Err(AgentError::Invalid(format!(
                "{room} is not a self room this device may leave"
            )));
        }
        let busy = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .any(|entry| entry.room == room);
        if busy {
            return Ok(false);
        }
        self.transaction(|agent| {
            agent.finish_leaving(room)?;
            if let Some(r) = agent.state.rooms.get_mut(room) {
                r.left_self_room = true;
            }
            if !agent.state.unbind.iter().any(|r| r == room) {
                agent.state.unbind.push(room.to_owned());
            }
            Ok(())
        })
        .await?;
        tracing::info!(
            name: "self_room_abandoned",
            room_id = room,
            "left the user's other self room for the one with the smaller URI"
        );
        self.send_unbinds().await?;
        Ok(true)
    }

    /// The HPKE encryption keys of the leaves of an active room other than
    /// this device's own (RFC 9420 §7.2). A key not seen before is a leaf
    /// that joined, rejoined or was updated since; the store's self room
    /// snapshots go by it (docs/design/self-room.md §4.5; decision
    /// mimid-1wgh.250 item 1).
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`].
    pub fn other_leaf_encryption_keys(&self, room: &str) -> Result<Vec<Vec<u8>>, AgentError> {
        let member = self.member(room)?;
        let own = member.own_leaf_index();
        Ok(member
            .member_encryption_keys()
            .into_iter()
            .filter(|(leaf, _)| *leaf != own)
            .map(|(_, key)| key)
            .collect())
    }

    /// The provider's `messageRetention`, seconds, as its hello in this
    /// run said, or `None` (binary-live-stream.md §4.2).
    pub fn message_retention(&self) -> Option<u64> {
        self.provider.message_retention()
    }

    /// The provider's `maxMlsObjectSize`, octets, as its hello in this run
    /// said, or `None` (binary-live-stream.md §3.5).
    pub fn max_mls_object_size(&self) -> Option<u64> {
        self.provider.max_mls_object_size()
    }

    /// Whether this device makes and joins its user's self room
    /// (docs/design/self-room.md §4.1, §4.2): the daemon's `[self_room]
    /// enabled` (decision mimid-1wgh.237), false until set. Off, no self
    /// room is made, and one another device made is not joined by
    /// [`Agent::join_own_rooms`]; a self room this device is already in
    /// stays, and is still recognized ([`Agent::is_self_room`]). Not
    /// stored: set it right after [`Agent::open`].
    pub fn set_self_room_enabled(&mut self, enabled: bool) {
        self.self_room_enabled = enabled;
    }

    /// Sets how long a legacy room with no Room/create outbox entry is
    /// kept before it is given up, when a Chat list fetched in the same
    /// pass has no bound Chat for it and nothing else happened in it
    /// (bead mimid-hehk.269). [`DEFAULT_CREATING_EXPIRY`] (24 hours)
    /// until this is called. Not stored: set it right after
    /// [`Agent::open`], as the daemon does from `creating_expiry_secs`;
    /// a zero duration expires such a room at the first pass after its
    /// creating time is known. A Room/create whose outbox entry still
    /// exists is retried and is never expired by this timer. INVENTED,
    /// NOT FROM SPEC.
    pub fn set_creating_expiry(&mut self, expiry: std::time::Duration) {
        self.creating_expiry = expiry;
    }

    /// Sets each sender domain's franking mode (docs/design/peer-posture.md
    /// §4; decision mimid-1wgh.371): an unfranked message in a room that
    /// requires franking is shown, unverified, or discarded by the mode of
    /// its authenticated MLS sender's domain and whether that domain was
    /// seen franking. Each of `legacy_allow` (`unfranked_from`, bead
    /// mimid-dcha) is `allow` unless `settings` names it. Domains are
    /// compared without regard to ASCII case. Not stored: set it right
    /// after [`Agent::open`]; until then every domain is `learn`.
    /// INVENTED, NOT FROM SPEC.
    pub fn set_franking(
        &mut self,
        mut settings: crate::peers::FrankingSettings,
        legacy_allow: &[String],
    ) {
        settings.peers = settings
            .peers
            .into_iter()
            .map(|(domain, mode)| (domain.to_ascii_lowercase(), mode))
            .collect();
        for domain in legacy_allow {
            settings
                .peers
                .entry(domain.to_ascii_lowercase())
                .or_insert(crate::peers::FrankingMode::Allow);
        }
        self.peers.set_settings(settings);
    }

    /// Every sender domain with an observation, a configured franking mode
    /// or a pin, with its mode and rows (`do peers`;
    /// docs/design/peer-posture.md §5.5).
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the table cannot be read.
    pub fn peers(&self) -> Result<Vec<crate::peers::PeerView>, AgentError> {
        self.peers
            .view(self.connection())
            .map_err(|e| self.dir.database_error("reading the peer table", e))
    }

    /// Clears `domain`'s rows of `kind`, or all of them, a pin included
    /// (`do peers forget`); returns how many went.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the table cannot be written.
    pub async fn forget_peer(
        &mut self,
        domain: &str,
        kind: Option<&str>,
    ) -> Result<u64, AgentError> {
        let _turn = self.turn().await;
        let connection = self.identity.store().connection();
        let removed = self
            .peers
            .forget(connection, domain, kind)
            .map_err(|e| self.dir.database_error("clearing the peer table", e))?;
        tracing::info!(
            name: "peer_forgotten",
            peer = domain,
            kind = kind.unwrap_or("*"),
            removed,
            "peer observations forgotten"
        );
        Ok(removed)
    }

    /// [`Agent::set_self_room_enabled`] as last set.
    pub fn self_room_enabled(&self) -> bool {
        self.self_room_enabled
    }

    /// The `base_room_policy` of an active room, `None` if it has none or
    /// it does not decode.
    fn base_room_policy(&self, room: &str) -> Result<Option<BaseRoomPolicy>, AgentError> {
        Ok(self
            .member(room)?
            .component(BASE_ROOM_POLICY)
            .and_then(|data| BaseRoomPolicy::tls_deserialize_exact(data).ok()))
    }

    /// Removes every client of `user` from `room` without changing the
    /// participant list: room-policy-04 §8.1.2 `canKick`. The user stays a
    /// participant (protocol-07 §7.5: "temporarily kicked").
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`] if the room is not active,
    /// [`AgentError::Invalid`] for this user itself, a user not in the
    /// participant list or one with no client in the group,
    /// [`AgentError::NotReached`] if the provider has not been reached
    /// since the agent started without it, [`AgentError::Refused`] if the
    /// hub refuses (the room policy), [`AgentError::UpdateQueued`] if the
    /// Commit is queued, and the errors of building it.
    pub async fn kick(&mut self, room: &str, user: &str) -> Result<(), AgentError> {
        let target = self.moderation_target(room, user)?;
        if target.leaves.is_empty() {
            return Err(AgentError::Invalid(format!(
                "{user} has no client in {room}"
            )));
        }
        self.moderate(room, &target.leaves, &[], "kick").await
    }

    /// Removes `user` from `room`'s participant list and all its clients
    /// from the group, in one Commit: room-policy-04 §8.1.2
    /// `canRemoveParticipant`.
    ///
    /// # Errors
    ///
    /// As [`Agent::kick`], except that a user with no client can be
    /// removed.
    pub async fn remove(&mut self, room: &str, user: &str) -> Result<(), AgentError> {
        let target = self.moderation_target(room, user)?;
        let update = participant_change(vec![], vec![target.index])?;
        self.moderate(room, &target.leaves, &[update], "remove")
            .await
    }

    /// Bans `user` from `room`: its role becomes 1, "banned", and all its
    /// clients are removed, in one Commit (room-policy-04 §8.1.3
    /// `canBan`). A banned user stays in the participant list, so it
    /// cannot be invited again until it is unbanned.
    ///
    /// # Errors
    ///
    /// As [`Agent::remove`], and [`AgentError::Invalid`] if the user is
    /// banned already or the room has no role 1 named "banned".
    pub async fn ban(&mut self, room: &str, user: &str) -> Result<(), AgentError> {
        let target = self.moderation_target(room, user)?;
        if !self
            .roles(room)?
            .iter()
            .any(|(index, name)| *index == BANNED_ROLE_INDEX && name == BANNED_ROLE_NAME)
        {
            return Err(AgentError::Invalid(format!(
                "{room} has no \"banned\" role"
            )));
        }
        if target.role_index == BANNED_ROLE_INDEX {
            return Err(AgentError::Invalid(format!("{user} is banned already")));
        }
        let update = participant_change(
            vec![UserindexRolePair {
                user_index: target.index,
                role_index: BANNED_ROLE_INDEX,
            }],
            vec![],
        )?;
        self.moderate(room, &target.leaves, &[update], "ban").await
    }

    /// Unbans `user` in `room`: its role goes from 1, "banned", to the
    /// room's role named "member" ([`Agent::member_role`];
    /// room-policy-04 §8.1.3 `canUnban`; decision mimid-1wgh.62 item 4;
    /// draft-atwood-jmap-chat-mimi-00 §Moderation). No client is added.
    ///
    /// # Errors
    ///
    /// As [`Agent::remove`], and [`AgentError::Invalid`] if the user is
    /// not banned or the room has no role named "member".
    pub async fn unban(&mut self, room: &str, user: &str) -> Result<(), AgentError> {
        let target = self.moderation_target(room, user)?;
        if target.role_index != BANNED_ROLE_INDEX {
            return Err(AgentError::Invalid(format!("{user} is not banned")));
        }
        let member = self.member_role(room)?;
        self.set_role(room, &target, member, "unban").await
    }

    /// Gives `user` role `role_index` in `room` (room-policy-04 §8.1.3
    /// `canChangeUserRole`). Banning is [`Agent::ban`], which also removes
    /// the user's clients, so role 1 is refused here, as is role 0
    /// (removal is [`Agent::remove`]).
    ///
    /// # Errors
    ///
    /// As [`Agent::remove`], and [`AgentError::Invalid`] for role 0 or 1
    /// or a user that has the role already.
    pub async fn change_role(
        &mut self,
        room: &str,
        user: &str,
        role_index: u32,
    ) -> Result<(), AgentError> {
        if role_index == 0 || role_index == BANNED_ROLE_INDEX {
            return Err(AgentError::Invalid(format!(
                "role {role_index} is not set by a role change; use remove or ban"
            )));
        }
        let target = self.moderation_target(room, user)?;
        if target.role_index == role_index {
            return Err(AgentError::Invalid(format!(
                "{user} has role {role_index} already"
            )));
        }
        self.set_role(room, &target, role_index, "role change")
            .await
    }

    async fn set_role(
        &mut self,
        room: &str,
        target: &Target,
        role_index: u32,
        what: &str,
    ) -> Result<(), AgentError> {
        let update = participant_change(
            vec![UserindexRolePair {
                user_index: target.index,
                role_index,
            }],
            vec![],
        )?;
        self.moderate(room, &[], &[update], what).await
    }

    /// A moderation Commit with `removes` and `updates`; once the hub has
    /// accepted it, an [`Event::MembersChanged`] for the next
    /// [`Agent::poll`], as for a Commit received, so the caller's view of
    /// the room follows this device's own change too.
    async fn moderate(
        &mut self,
        room: &str,
        removes: &[u32],
        updates: &[AppDataUpdate],
        what: &str,
    ) -> Result<(), AgentError> {
        self.commit(room, &[], removes, updates, what).await?;
        let member = self.member(room)?;
        let event = Event::MembersChanged {
            room: room.to_owned(),
            epoch: member.epoch(),
            participants: participants(member)?,
            committer: Some(self.me.clone()),
        };
        tracing::info!(name: "room_moderated", action = what, "moderation Commit accepted");
        self.deliver(vec![event]);
        self.save_now().await
    }

    /// Where `user` is in `room`: its participant-list index, its role and
    /// its leaves. Moderation acts on another user only (room-policy-04
    /// §8.1.2, §8.1.3).
    fn moderation_target(&self, room: &str, user: &str) -> Result<Target, AgentError> {
        if self.state.rooms.get(room).map(|r| r.status) != Some(RoomStatus::Active) {
            return Err(AgentError::NoSuchRoom(room.to_owned()));
        }
        let wanted = normalized_uri(user);
        if wanted == normalized_uri(&self.me) {
            return Err(AgentError::Invalid(
                "moderation acts on another user, not on this one".to_owned(),
            ));
        }
        let member = self.member(room)?;
        let list = participant_list_of(member)?;
        let (index, entry) = list
            .participants
            .iter()
            .enumerate()
            .find(|(_, p)| normalized_uri(&String::from_utf8_lossy(&p.user)) == wanted)
            .ok_or_else(|| AgentError::Invalid(format!("{user} is not a participant of {room}")))?;
        let leaves = member
            .members()
            .into_iter()
            .filter(|(_, id)| normalized_uri(&String::from_utf8_lossy(id)) == wanted)
            .map(|(leaf, _)| leaf)
            .collect();
        Ok(Target {
            index: u32::try_from(index)
                .map_err(|_| AgentError::Invalid("participant index".to_owned()))?,
            role_index: entry.role_index,
            leaves,
        })
    }

    /// Lets `requester` fetch this user's KeyPackages for any room
    /// (Consent/set `grant`; the server tells the requester's provider).
    ///
    /// If `requester` has outstanding requests, each is answered at its
    /// own scope instead (decision mimid-1wgh.369), so accepting a
    /// room request does not create an any-room grant.
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal.
    pub async fn allow(&mut self, requester: &str) -> Result<(), AgentError> {
        self.decide(requester, "grant").await
    }

    /// Lets `requester` fetch this user's KeyPackages for `room` only
    /// (decision mimid-1wgh.369). The record keeps that scope; an
    /// existing record of the same scope is updated.
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal.
    pub async fn allow_in_room(&mut self, requester: &str, room: &str) -> Result<(), AgentError> {
        self.decide_in_room(requester, room, "grant").await
    }

    /// Refuses `requester` (Consent/set `revoke`), at each scope they
    /// have an outstanding request, or for any room when there is none.
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal.
    pub async fn deny(&mut self, requester: &str) -> Result<(), AgentError> {
        self.decide(requester, "revoke").await
    }

    /// Refuses `requester` for `room` only (Consent/set `revoke`;
    /// decision mimid-1wgh.369).
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal.
    pub async fn deny_in_room(&mut self, requester: &str, room: &str) -> Result<(), AgentError> {
        self.decide_in_room(requester, room, "revoke").await
    }

    /// Asks `target` for consent to fetch their KeyPackages for any room
    /// (Consent/set; the server sends protocol-07 §5.7 requestConsent).
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal.
    pub async fn request_consent(&mut self, target: &str) -> Result<(), AgentError> {
        self.request_consent_at(target, None).await
    }

    /// Asks `target` for consent to fetch their KeyPackages for `room`
    /// only (decision mimid-1wgh.369).
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal.
    pub async fn request_consent_in_room(
        &mut self,
        target: &str,
        room: &str,
    ) -> Result<(), AgentError> {
        self.request_consent_at(target, Some(room)).await
    }

    async fn request_consent_at(
        &mut self,
        target: &str,
        room: Option<&str>,
    ) -> Result<(), AgentError> {
        match Self::consent_id(&self.provider, &self.me, target, room).await? {
            Some(id) => self.provider.update_consent(&id, Some(true), None).await,
            None => match room {
                Some(room) => {
                    self.provider
                        .create_consent_in_room(&self.me, target, room, None)
                        .await
                }
                None => self.provider.create_consent(&self.me, target, None).await,
            },
        }
    }

    /// Withdraws a consent request to `target`.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] if there is none, the errors of reaching the
    /// server, and its refusal.
    pub async fn cancel_consent(&mut self, target: &str) -> Result<(), AgentError> {
        let id = Self::consent_id(&self.provider, &self.me, target, None)
            .await?
            .ok_or_else(|| AgentError::Invalid(format!("no consent request to {target}")))?;
        self.provider.update_consent(&id, Some(false), None).await
    }

    /// Waits until every Message the provider stored before this call has
    /// reached this agent's live stream, so that the next
    /// [`Agent::receive`] handles it: a `Barrier` on the subscribed
    /// connection (docs/design/binary-live-stream.md §6.8; decision
    /// mimid-1wgh.183). Before the first receive, and after a lost
    /// connection, it sends nothing: that receive subscribes, and the
    /// `Subscribe`'s answer is such a point already.
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and its refusal.
    pub async fn barrier(&self) -> Result<(), AgentError> {
        self.provider.handle().barrier().await
    }

    /// The requests to the provider that need no agent
    /// ([`ProviderHandle`]): a clone over this agent's live stream, for a
    /// caller to use without holding the agent. It stops working when
    /// the agent is closed ([`Agent::close`]).
    #[must_use]
    pub fn provider_handle(&self) -> ProviderHandle {
        self.provider.handle().clone()
    }

    /// The live stream's wake-up: notified when the stream has received
    /// something for [`Agent::receive`], and, while its connection is
    /// down, each time the reconnection delay runs out (doubling from
    /// [`crate::RETRY_MIN`] to [`crate::RETRY_MAX`]), so that the
    /// caller's next receive opens it again. A caller
    /// wakes its sync with it; it never receives by itself. It holds no
    /// agent state, so it can be waited on while the agent is in use.
    pub fn stream_wake(&self) -> std::sync::Arc<tokio::sync::Notify> {
        self.provider.wake()
    }

    /// The account's Consent records.
    ///
    /// The future borrows only the provider client, not the whole agent, so it
    /// is `Send`: an `Agent` is not `Sync` (its SQLite connection), and a
    /// future holding `&Agent` across an await is not `Send`.
    ///
    /// # Errors
    ///
    /// The server's refusal.
    pub fn consents(
        &self,
    ) -> impl Future<Output = Result<Vec<ConsentRecord>, AgentError>> + Send + '_ {
        let provider = self.provider.handle();
        async move { provider.consents().await }
    }

    /// Reports `messages`, received in `room`, as abusive to the room's hub
    /// (protocol-07 §5.9) through the user's server (`Room/reportAbuse`,
    /// INVENTED, NOT FROM SPEC; decisions mimid-1wgh.58, mimid-1wgh.59).
    /// Take each message from [`ReceivedMessage::reported_message`], now or
    /// from where the caller kept it.
    ///
    /// The AbuseReport has this user as `reportingUser`, the one sender of
    /// the messages (their content's `senderUri`) as `allegedAbuserUri`,
    /// `reason` as `reasonCode` and `note` as `note`. Franked messages go
    /// in `messages`; unfranked ones in `abuse_extensions`, under mimid's
    /// component 0xF020, unverified (INVENTED, NOT FROM SPEC; decision
    /// mimid-1wgh.60), and the component is left out when there are none.
    /// The order between the two kinds is not kept. The franks are not
    /// checked again: the agent verified them on receipt (protocol-07
    /// §5.4.1.3) and the hub verifies them now. The hub's room policy
    /// decides whether this user may report (room-policy-04 §8.3
    /// `canReportAbuse`).
    ///
    /// The future borrows only the provider client, as [`Agent::consents`]
    /// does, so it is `Send`.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`] for a room this agent never knew;
    /// [`AgentError::Invalid`] for no messages or more than
    /// [`MAX_REPORTED_MESSAGES`], a `note` over [`MAX_NOTE_LEN`] octets, or
    /// a message whose content does not decode, has no `senderUri`, names
    /// another sender than the first message or another room than `room`;
    /// and the server's errors. A refusal by the hub is not an error but a
    /// [`ReportOutcome`].
    pub fn report_abuse<'a>(
        &'a self,
        room: &str,
        messages: &[ReportedMessage],
        reason: AbuseType,
        note: &str,
    ) -> impl Future<Output = Result<ReportOutcome, AgentError>> + Send + 'a {
        let report = self.abuse_report(room, messages, reason, note);
        let room = room.to_owned();
        let provider = &self.provider;
        async move {
            let report = report?;
            provider.report_abuse(&room, &report).await
        }
    }

    /// The encoded AbuseReport of [`Agent::report_abuse`].
    fn abuse_report(
        &self,
        room: &str,
        messages: &[ReportedMessage],
        reason: AbuseType,
        note: &str,
    ) -> Result<Vec<u8>, AgentError> {
        if !self.state.rooms.contains_key(room) {
            return Err(AgentError::NoSuchRoom(room.to_owned()));
        }
        if messages.is_empty() || messages.len() > MAX_REPORTED_MESSAGES {
            return Err(AgentError::Invalid(format!(
                "a report carries 1 to {MAX_REPORTED_MESSAGES} messages, not {}",
                messages.len()
            )));
        }
        if note.len() > MAX_NOTE_LEN {
            return Err(AgentError::Invalid(format!(
                "the note is over {MAX_NOTE_LEN} octets"
            )));
        }
        let mut alleged_abuser: Option<String> = None;
        for (index, message) in messages.iter().enumerate() {
            let content = MimiContent::decode(message.message_content()).map_err(|e| {
                AgentError::Invalid(format!("reported message {index} is not mimi-content: {e}"))
            })?;
            let extensions = content.mimi_extensions;
            if extensions.room_uri.as_deref() != Some(room) {
                return Err(AgentError::Invalid(format!(
                    "reported message {index} is not from the room {room}"
                )));
            }
            let sender = extensions.sender_uri.ok_or_else(|| {
                AgentError::Invalid(format!("reported message {index} has no senderUri"))
            })?;
            match &alleged_abuser {
                None => alleged_abuser = Some(sender),
                Some(first) if *first == sender => {}
                Some(_) => {
                    return Err(AgentError::Invalid(format!(
                        "reported message {index} has another sender than the first: \
                         a report names one alleged abuser"
                    )));
                }
            }
        }
        let uri = |value: &str, what: &str| {
            IdentifierUri::new(value)
                .map_err(|e| AgentError::Invalid(format!("{what} is not a MIMI URI: {e}")))
        };
        let alleged_abuser = alleged_abuser.unwrap_or_default();
        let mut franked = Vec::new();
        let mut unfranked = Vec::new();
        for message in messages {
            match message {
                ReportedMessage::Franked(message) => franked.push(message.clone()),
                ReportedMessage::Unfranked(message) => unfranked.push(message.clone()),
            }
        }
        // Decision mimid-1wgh.60; MAX_REPORTED_MESSAGES is below
        // MAX_UNVERIFIED_ABUSIVE_MESSAGES, so the list always encodes.
        let abuse_extensions = if unfranked.is_empty() {
            AppDataDictionary::default()
        } else {
            UnverifiedAbusiveMessages {
                messages: unfranked,
            }
            .to_extensions()
            .map_err(|e| AgentError::encoding("the unverified messages", e))?
        };
        encode(&AbuseReport {
            reporting_user: uri(&self.me, "this user")?,
            alleged_abuser_uri: uri(&alleged_abuser, "the senderUri")?,
            reason_code: reason,
            note: note.as_bytes().to_vec(),
            messages: franked,
            abuse_extensions,
        })
    }

    /// Reads what the server stored since the last poll and handles it:
    /// Welcomes become invites, Commits and proposals change the groups,
    /// application messages are decrypted. A member's leave proposals, or
    /// the hub's, are committed by the remaining member with the lowest
    /// leaf index at once, or by the next one after
    /// [`LEAVE_COMMIT_STAGGER`] per rank if nobody has (decision
    /// mimid-1wgh.214). A
    /// Welcome that came without its ratchet tree (`distributionService`)
    /// becomes an invite once the tree is fetched from the room's hub,
    /// after the Messages are handled (decision mimid-1wgh.81).
    ///
    /// First it sends again what an earlier attempt left in the outbox
    /// (module `outbox`). An entry that cannot be sent now holds back its
    /// own room only (decision mimid-1wgh.349): that room's later entries
    /// and the Messages of its Chat wait for a later call, which reads
    /// them again from the position before them, and every other room
    /// goes on. Messages this device sent are skipped, by the
    /// ids the provider named for them (findings log F18) or by digest,
    /// and so are Messages of a Chat up to the last one handled there.
    /// When the provider cannot give the changes since the last poll, it
    /// gives the Messages after the last one handled in each Chat
    /// (findings log F12).
    ///
    /// Returns every event not yet acknowledged, oldest first: those of
    /// earlier calls (and of [`Agent::join`] and [`Agent::leave`]) and the
    /// new ones. They are in the journal of the agent's database before
    /// they are returned and stay there until [`Agent::acknowledge`] or
    /// [`Agent::acknowledge_in`] with the [`Receipt`], so a caller that
    /// crashes before storing them gets them again (the module
    /// `journal`). Each server Message is handled in one transaction: the
    /// MLS secrets it consumes, its events in the journal and that it was
    /// handled commit together, or none of them does and it is handled
    /// again. [`Agent::poll`] acknowledges at once.
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and [`AgentError::Database`] if
    /// the database cannot be written; what the failed transaction did is
    /// rolled back, and the agent reads its state and groups again from
    /// the database. An item that cannot be handled is an
    /// [`Event::Problem`], not an error.
    pub async fn receive(&mut self) -> Result<(Vec<Event>, Receipt), AgentError> {
        let (events, receipt, more) = self.receive_inner(None).await?;
        debug_assert!(!more, "an unbounded receive left fetched messages");
        Ok((events, receipt))
    }

    /// [`Agent::receive`] of at most `max_deliveries` of the Messages one
    /// fetch brought, or `max_octets` of their bodies, whichever comes
    /// first; a single Message larger than `max_octets` is still handled
    /// whole. The third result says whether fetched Messages are still
    /// waiting: call again for the next batch, or use [`Agent::receive`]
    /// to take them all.
    ///
    /// The store uses this to bound the transaction that writes a
    /// catch-up round's records and acknowledges them
    /// (docs/design/multi-user-agent.md §5.2): each call returns the
    /// journal as it is then, with the receipt for it, so the caller can
    /// commit one batch's records with its acknowledgement before the
    /// next. A crash loses only what is in memory; the position is not
    /// advanced until the whole fetch is handled, so the rest comes again.
    ///
    /// `max_deliveries` and `max_octets` are raised to at least one.
    ///
    /// # Errors
    ///
    /// Those of [`Agent::receive`].
    pub async fn receive_bounded(
        &mut self,
        max_deliveries: usize,
        max_octets: usize,
    ) -> Result<(Vec<Event>, Receipt, bool), AgentError> {
        self.receive_inner(Some((max_deliveries.max(1), max_octets.max(1))))
            .await
    }

    /// [`Agent::receive`], or one bounded batch of it. `None` takes every
    /// Message of the fetch; `Some((deliveries, octets))` takes at most
    /// that many and leaves the rest in [`Agent::pending`].
    #[tracing::instrument(
        level = "debug",
        name = "agent_receive",
        skip_all,
        fields(fetched = tracing::field::Empty)
    )]
    async fn receive_inner(
        &mut self,
        limit: Option<(usize, usize)>,
    ) -> Result<(Vec<Event>, Receipt, bool), AgentError> {
        let _whole = crate::latency::ROUND_TRIP_RECEIVE.start();
        // What a crash or a lost answer left in the outbox goes first, so
        // a Commit of this device is merged before later Messages need its
        // epoch.
        let timed = crate::latency::ROUND_TRIP_FINISH_OUTBOX.start();
        let finished = self
            .finish_outbox()
            .instrument(tracing::debug_span!("finish_outbox"))
            .await;
        drop(timed);
        let mut held = match finished {
            Ok(held) => held,
            Err(error) => {
                // An accepted invite may already owe its grant even when
                // another entry could not be finished (decision
                // mimid-1wgh.369).
                Box::pin(self.flush_reciprocal_grants()).await;
                return Err(error);
            }
        };
        // Accepted invite Commits left their reciprocal grants ready in
        // their outbox transactions; this sends them now, outside any
        // transaction, and retries earlier ones whose answers were lost.
        Box::pin(self.flush_reciprocal_grants()).await;
        let recheck = self.recheck_certificates();
        if !recheck.is_empty() {
            self.deliver(recheck);
            self.save_now().await?;
        }
        // One fetch at a time: a bounded batch leaves the rest here, and
        // the next call handles it before fetching anything newer.
        let mut fetched = None;
        if self.pending.is_empty() {
            let since = self.state.message_state.clone();
            // A device that has never received and whose key nothing names
            // yet starts at the account's current position: what is stored
            // before it is the account's other devices' and rooms', which it
            // cannot open (`fromNow`, binary-live-stream.md §6.2; bead
            // mimid-1wgh.177.1.38).
            let from_now = self.state.is_fresh();
            // The fetch and the handling below are separate spans for the
            // same reason as the send's two halves: one is the provider's
            // answer, the other this agent's decryption and writes (bead
            // mimid-604m).
            let timed = crate::latency::ROUND_TRIP_FETCH.start();
            let fetched_now = self
                .provider
                .messages_since(since.as_deref(), &self.state.last_handled, from_now)
                .instrument(tracing::debug_span!("provider_fetch"))
                .await;
            drop(timed);
            let (state, messages) = fetched_now?;
            tracing::Span::current().record("fetched", messages.len());
            self.messages_fetched = self
                .messages_fetched
                .saturating_add(u64::try_from(messages.len()).unwrap_or(u64::MAX));
            fetched = Some((state, messages));
        }
        self.save_hello().await?;
        if let Some((state, messages)) = fetched {
            if messages
                .iter()
                .any(|message| !self.chat_rooms.contains_key(&message.chat))
            {
                self.read_chat_rooms(&messages).await?;
            }
            self.pending = messages.into();
            self.pending_state = Some(state);
        }
        let take = match limit {
            None => self.pending.len(),
            Some((max_deliveries, max_octets)) => {
                bounded_take(&self.pending, max_deliveries, max_octets)
            }
        };
        let messages: Vec<Fetched> = self.pending.iter().take(take).cloned().collect();
        // The Messages are handled in batches under the write gate
        // (`Agent::handle_fetched`), which stops before anything that
        // awaits: a leave Commit goes to the server between two
        // transactions, never inside one, and under no turn.
        let mut deferred = false;
        let mut next = 0;
        let mut resume = None;
        loop {
            // Each batch waits for its turn without blocking the thread.
            let turn = self.turn().await;
            match self.handle_fetched(
                turn,
                &messages,
                &mut next,
                resume.take(),
                &held,
                &mut deferred,
            )? {
                Fetching::Done => break,
                Fetching::Again => {}
                Fetching::Paused(room, handled) => {
                    let mut events = Vec::new();
                    self.maybe_commit_waiting(&room, &mut events).await;
                    // The room's Commit may have been left in the outbox
                    // by a lost answer. The held set was made before the
                    // batch, so add it now: later Messages of this fetch
                    // may need the epoch that Commit makes (bead
                    // mimid-hehk.272).
                    let queued = outbox::all(self.db())
                        .map_err(|e| self.dir.database_error("reading the outbox", e))?
                        .iter()
                        .any(|entry| entry.room == room);
                    if queued {
                        held.insert(room);
                    }
                    self.deliver(events);
                    self.save_now().await?;
                    resume = Some(handled);
                }
            }
        }
        // A leave stored outside a proposal bundle (a join's replay).
        if let Some(room) = self.deferred_commit.take() {
            let mut events = Vec::new();
            self.maybe_commit_waiting(&room, &mut events).await;
            self.deliver(events);
        }
        // Proposals the member ranked before this one has not committed
        // (decision mimid-1wgh.214).
        let mut events = Vec::new();
        self.commit_overdue(&mut events).await;
        if !events.is_empty() {
            self.deliver(events);
            self.save_now().await?;
        }
        self.send_unbinds().await?;
        self.fetch_trees().await?;
        self.recover_gaps().await?;
        // A room whose accepted Commit could not be merged tries to
        // resync itself once its backoff has run out (bead
        // mimid-hehk.272).
        self.resync_out_of_sync().await?;
        // With Messages left for a held room, the position stays before
        // them; those handled meanwhile are skipped when they come again
        // (`State::handled`, `State::last_handled`). A bounded batch also
        // leaves the position before the Messages still in `pending`.
        let finishing = take == self.pending.len();
        if !deferred && finishing {
            if let Some(state) = self.pending_state.take() {
                self.state.message_state = Some(state);
            }
            self.state.handled.clear();
        }
        let _turn = self.turn().await;
        self.remember_sent()?;
        let (events, receipt) = journal::read(self.db())
            .map_err(|e| self.dir.database_error("reading the journal", e))?;
        self.pending.drain(..take);
        if self.pending.is_empty() {
            self.pending_state = None;
        }
        Ok((events, receipt, !self.pending.is_empty()))
    }

    /// Reads the `roomId` of every Chat of the account into
    /// [`Agent::chat_rooms`], and records the Chats of `messages` that
    /// have none.
    async fn read_chat_rooms(&mut self, messages: &[Fetched]) -> Result<(), AgentError> {
        let chats = self.provider.handle().chats().await?;
        for chat in chats.all() {
            self.chat_rooms
                .insert(chat.id.clone(), Some(chat.room.clone()));
        }
        for message in messages {
            self.chat_rooms.entry(message.chat.clone()).or_insert(None);
        }
        Ok(())
    }

    /// Handles `messages` from `*next` on, the first of them from its
    /// FanoutMessage number `resume` if given, each one whole delivery,
    /// one batch of them to a transaction (module `write_gate`; bead
    /// mimid-vc8m.9), under `turn`, the write gate's turn the caller
    /// waited for. The batch is committed and the turn let go when
    /// [`write_gate::MAX_BATCH_DELIVERIES`] or
    /// [`write_gate::MAX_BATCH_OCTETS`] is reached, or when another
    /// writer waits for the gate (after the delivery under way, so only
    /// whole deliveries commit), and it returns [`Fetching::Again`]: the
    /// caller waits for a new turn, behind that writer, and calls again.
    /// It stops, the batch committed, at the end of `messages`
    /// ([`Fetching::Done`]), and where a Message's proposals may make
    /// this agent commit them: it returns that room and how many
    /// FanoutMessages of `messages[*next]` are handled
    /// ([`Fetching::Paused`]), for the caller to commit them, with no
    /// turn held and no transaction open, then call again.
    ///
    /// Each delivery is a savepoint within the batch: one that fails is
    /// rolled back alone, as a transaction of its own was before batches,
    /// the ones before it commit, and the error is returned. The
    /// Messages of a room in `held` are skipped, and `*deferred` set
    /// (decision mimid-1wgh.349).
    fn handle_fetched(
        &mut self,
        turn: write_gate::Turn,
        messages: &[Fetched],
        next: &mut usize,
        mut resume: Option<usize>,
        held: &std::collections::BTreeSet<String>,
        deferred: &mut bool,
    ) -> Result<Fetching, AgentError> {
        let mut turn = Some(turn);
        let mut batch: Option<Batch> = None;
        while let Some(Fetched { id, chat, body }) = messages.get(*next) {
            let from = resume.take();
            // Handled already: in this round, or in a Chat whose Messages
            // up to a later id are (Message ids sort in the order they
            // were stored, findings log F2), as when Messages come again
            // after cannotCalculateChanges (F12).
            if from.is_none()
                && (self.state.was_handled(chat, id)
                    || self
                        .state
                        .last_handled
                        .get(chat)
                        .is_some_and(|last| id <= last))
            {
                *next += 1;
                continue;
            }
            // The room of an outbox entry that could not be sent: its
            // Messages may need the epoch that entry's Commit makes, so
            // they wait for it, and this call's position is not kept, so
            // that a later call reads them again (decision
            // mimid-1wgh.349).
            if self
                .chat_rooms
                .get(chat)
                .and_then(Option::as_deref)
                .is_some_and(|room| held.contains(room))
            {
                *deferred = true;
                *next += 1;
                continue;
            }
            let from = from.unwrap_or(match &self.state.in_progress {
                Some((message, handled)) if message == id => *handled,
                _ => 0,
            });
            let mut open = match (batch.take(), turn.take()) {
                (Some(open), _) => open,
                (None, Some(turn)) => self.begin_batch(turn)?,
                // One batch to a call: the turn went with the first.
                (None, None) => return Ok(Fetching::Again),
            };
            #[cfg(feature = "fail-points")]
            if self.fail_point == Some(FailPoint::BatchCrash(open.deliveries)) {
                self.fail_point = None;
                // Nothing of the batch commits, as when the process dies.
                self.roll_back();
                return Err(AgentError::Invalid(format!(
                    "fail point: a crash after {} deliveries of a batch",
                    open.deliveries
                )));
            }
            // Scoped to the delivery, not the batch: a span entered across
            // the next delivery would time both.
            let handling = tracing::debug_span!("handle_message", message = %id);
            let handled = handling.in_scope(|| {
                let _timed = crate::latency::MLS_HANDLE.start();
                self.batch_step(|agent| {
                    #[cfg(feature = "fail-points")]
                    if agent.fail_point == Some(FailPoint::BatchFailure(open.deliveries)) {
                        agent.fail_point = None;
                        return Err(AgentError::Invalid(format!(
                            "fail point: delivery {} of a batch",
                            open.deliveries + 1
                        )));
                    }
                    agent.handle_message(id, chat, body, from)
                })
            });
            match handled {
                Err(error) => {
                    // The deliveries before this one stand.
                    self.end_batch(open)?;
                    return Err(error);
                }
                Ok(Some((room, handled))) => {
                    self.end_batch(open)?;
                    return Ok(Fetching::Paused(room, handled));
                }
                Ok(None) => {
                    *next += 1;
                    open.deliveries += 1;
                    open.octets = open.octets.saturating_add(body.len());
                    #[cfg(feature = "fail-points")]
                    {
                        self.deliveries += 1;
                        if let Some(hook) = self.delivery_hook.as_mut() {
                            hook(self.deliveries);
                        }
                    }
                    if open.deliveries >= write_gate::MAX_BATCH_DELIVERIES
                        || open.octets >= write_gate::MAX_BATCH_OCTETS
                        || self.gate.others_waiting()
                    {
                        self.end_batch(open)?;
                        if *next < messages.len() {
                            return Ok(Fetching::Again);
                        }
                    } else {
                        batch = Some(open);
                    }
                }
            }
        }
        if let Some(open) = batch {
            self.end_batch(open)?;
        }
        Ok(Fetching::Done)
    }

    /// Opens a batch's transaction under `turn`, as
    /// [`Agent::in_transaction`] opens one, its pre-save included.
    fn begin_batch(&mut self, turn: write_gate::Turn) -> Result<Batch, AgentError> {
        if !self.undelivered.is_empty() || !crate::state::is_saved(self.db(), &self.state) {
            self.save()?;
        }
        if !self.connection().is_autocommit() {
            // Left open by a step that panicked.
            self.roll_back();
        }
        self.connection()
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| self.dir.database_error("beginning a transaction", e))?;
        Ok(Batch {
            _turn: turn,
            deliveries: 0,
            octets: 0,
        })
    }

    /// Runs one delivery's `step` in a savepoint of the open batch, with
    /// a save after it. On an error the savepoint is rolled back and the
    /// state and groups are read again, as of the delivery before.
    fn batch_step<R>(
        &mut self,
        step: impl FnOnce(&mut Self) -> Result<R, AgentError>,
    ) -> Result<R, AgentError> {
        self.connection()
            .execute_batch("SAVEPOINT delivery")
            .map_err(|e| self.dir.database_error("beginning a delivery", e))?;
        let done = step(self).and_then(|value| {
            self.save()?;
            self.connection()
                .execute_batch("RELEASE delivery")
                .map_err(|e| self.dir.database_error("ending a delivery", e))?;
            Ok(value)
        });
        if done.is_err() {
            // A rollback that fails leaves the savepoint open and the
            // next write in a transaction it did not start, so it is
            // worth an event even though the caller already has the
            // error that got us here (bead mimid-hehk.224).
            if let Err(error) = self
                .connection()
                .execute_batch("ROLLBACK TO delivery; RELEASE delivery")
            {
                tracing::warn!(
                    name: "agent_delivery_rollback_failed",
                    error = &error as &dyn std::error::Error,
                    "a delivery could not be rolled back"
                );
            }
            self.reread();
        }
        done
    }

    /// Commits a batch's transaction, then lets the turn go; on a failure
    /// everything is rolled back and read again.
    fn end_batch(&mut self, batch: Batch) -> Result<(), AgentError> {
        let committed = self
            .connection()
            .execute_batch("COMMIT")
            .map_err(|e| self.dir.database_error("committing", e));
        if committed.is_err() {
            self.roll_back();
        }
        drop(batch);
        committed
    }

    /// Handles server Message `id` (`body`) from its FanoutMessage number
    /// `from` on, inside the caller's transaction: its events are
    /// delivered and it is marked handled, for [`Agent::batch_step`]'s
    /// save after it to write with the journal, once per delivery. When
    /// proposals may make this agent commit them, it stops there: the
    /// events so far are delivered, the position is kept in the state,
    /// and it returns the room and how many FanoutMessages are handled.
    fn handle_message(
        &mut self,
        id: &str,
        chat: &str,
        body: &[u8],
        from: usize,
    ) -> Result<Option<(String, usize)>, AgentError> {
        let mut events = Vec::new();
        // This device's own message or handshake: by the id the provider
        // named when it accepted it (findings log F18), in the Chat bound
        // to the room it was sent to (binary-live-stream.md §6.7), else by
        // digest.
        let chat_room = self.chat_rooms.get(chat).cloned().flatten();
        let own = self.state.is_own_id(chat_room.as_deref(), id) || self.provider.is_own(body);
        if !own {
            match FanoutMessage::decode_all(body) {
                Ok(fanouts) if !fanouts.is_empty() => {
                    for (i, fanout) in fanouts.into_iter().enumerate().skip(from) {
                        if let Some(room) = self.incoming(fanout, chat_room.clone(), &mut events)? {
                            self.deliver(events);
                            self.state.in_progress = Some((id.to_owned(), i + 1));
                            return Ok(Some((room, i + 1)));
                        }
                    }
                }
                _ => events.push(Event::Problem {
                    room: None,
                    description: format!(
                        "a stored Message of {} octets is not a FanoutMessage",
                        body.len()
                    ),
                }),
            }
        }
        #[cfg(feature = "fail-points")]
        if self.fail_point == Some(FailPoint::BeforeJournal) {
            self.fail_point = None;
            return Err(AgentError::Invalid(
                "fail point: after handling a Message, before its journal entries".to_owned(),
            ));
        }
        // Its events and that it was handled: by its Chat's last handled
        // id, which `handle_fetched` skips anything at or below, so a
        // catch-up does not grow a list of every Message it handled
        // (bead mimid-hehk.7). Only a Message of no Chat goes in
        // `handled`.
        // ponytail: a provider that names no Chat for its Messages (none
        // does that keeps to binary-live-stream.md §6.1, where `chatId`
        // names one) still grows `handled` by one per Message until the
        // end of the receive, so its catch-up stays quadratic; the
        // upgrade is a table row per handled id.
        self.deliver(events);
        if chat.is_empty() {
            self.state.mark_handled(chat, id);
        } else if self
            .state
            .last_handled
            .get(chat)
            .is_none_or(|last| id > last.as_str())
        {
            self.state
                .last_handled
                .insert(chat.to_owned(), id.to_owned());
        }
        self.state.in_progress = None;
        Ok(None)
    }

    /// Drops the events `receipt` delivered from the journal: the caller
    /// has stored them. Events found since stay.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the journal cannot be written; the
    /// events then come again.
    pub async fn acknowledge(&mut self, receipt: Receipt) -> Result<(), AgentError> {
        let _turn = self.turn().await;
        journal::remove(self.db(), &receipt)
            .map_err(|e| self.dir.database_error("acknowledging", e))
    }

    /// [`Agent::acknowledge`] inside `transaction`, which the caller has
    /// open on a connection of its own to the agent's database
    /// ([`Agent::database_path`]): the events leave the journal in the
    /// commit that stores them, and stay to come again if it rolls back.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] if `transaction` is not on the agent's
    /// database, and [`AgentError::Database`] if the journal cannot be
    /// written.
    pub fn acknowledge_in(
        &mut self,
        receipt: Receipt,
        transaction: &rusqlite::Transaction<'_>,
    ) -> Result<(), AgentError> {
        if transaction.path().is_none() || transaction.path() != self.connection().path() {
            return Err(AgentError::Invalid(format!(
                "acknowledging in a transaction on {:?}, not on the agent's database",
                transaction.path()
            )));
        }
        // Only a receipt that names journal entries: a round that
        // delivered nothing, as when a sync runs before the live stream
        // has brought the message a test sent, has nothing to lose.
        #[cfg(feature = "fail-points")]
        if self.fail_point == Some(FailPoint::Acknowledge) && receipt.through > 0 {
            if self.acknowledge_pass > 0 {
                self.acknowledge_pass -= 1;
            } else {
                self.fail_point = None;
                return Err(AgentError::Invalid(
                    "fail point: acknowledging in the caller's transaction".to_owned(),
                ));
            }
        }
        journal::remove(self.tenant.on(transaction), &receipt)
            .map_err(|e| self.dir.database_error("acknowledging", e))
    }

    /// [`Agent::receive`] and [`Agent::acknowledge`] together, for a
    /// caller that keeps nothing it could lose: a crash after this returns
    /// loses the events.
    ///
    /// # Errors
    ///
    /// Those of [`Agent::receive`] and [`Agent::acknowledge`].
    pub async fn poll(&mut self) -> Result<Vec<Event>, AgentError> {
        let (events, receipt) = self.receive().await?;
        self.acknowledge(receipt).await?;
        Ok(events)
    }

    /// Test only: makes the next pass through `point` fail with
    /// [`AgentError::Invalid`], for the crash tests of the agent and its
    /// callers (feature `fail-points`).
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    pub fn fail_next(&mut self, point: FailPoint) {
        self.fail_point = Some(point);
        self.acknowledge_pass = 0;
    }

    /// Whether this send leaves the `frank_aad` item out
    /// ([`FailPoint::NoFrankAad`]). Always false without the
    /// `fail-points` feature.
    fn no_frank_aad(&self) -> bool {
        #[cfg(feature = "fail-points")]
        {
            self.fail_point == Some(FailPoint::NoFrankAad)
        }
        #[cfg(not(feature = "fail-points"))]
        {
            false
        }
    }

    /// Clears [`FailPoint::NoFrankAad`], a send having used it, so that
    /// it stands for one message as the other fail points do.
    fn used_no_frank_aad(&mut self) {
        #[cfg(feature = "fail-points")]
        if self.fail_point == Some(FailPoint::NoFrankAad) {
            self.fail_point = None;
        }
    }

    /// Test only: lets `successful` acknowledgements with journal entries
    /// pass, then makes the next one fail at [`FailPoint::Acknowledge`]
    /// (feature `fail-points`), for a test that fails the acknowledgement
    /// of a batch after earlier batches committed.
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    pub fn fail_acknowledge_after(&mut self, successful: usize) {
        self.fail_point = Some(FailPoint::Acknowledge);
        self.acknowledge_pass = successful;
    }

    /// Test only: `hook` is called after each whole delivery
    /// [`Agent::receive`] applies from now on, in its batch, with the
    /// write gate's turn held, and given how many this agent has applied
    /// (feature `fail-points`; bead mimid-vc8m.9). For a test that starts
    /// another writer at a known point of a backlog.
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    pub fn after_each_delivery(&mut self, hook: Option<DeliveryHook>) {
        self.delivery_hook = hook;
    }

    /// Test only: how many Welcomes [`Agent::invite_details`] has staged
    /// since the agent was opened, rather than answered from what an
    /// earlier staging gave (feature `fail-points`; bead mimid-hehk.9).
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    #[must_use]
    pub fn welcome_stagings(&self) -> usize {
        self.welcome_stagings
    }

    /// Test only: moves the clock the outbox's not-before times are read
    /// against ([`Agent::now`]) forward by `by`, so a test reaches a
    /// `retryAfter` without waiting it out (feature `fail-points`).
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    pub fn advance_clock(&mut self, by: std::time::Duration) {
        self.clock_ahead = self.clock_ahead.saturating_add(by);
    }

    /// Test only: when `room`'s outbox entries may be sent again after a
    /// `rateLimited` with `retryAfter` (bead mimid-xqh1), on the clock
    /// of [`Agent::now`]; `None` if they are not held back so (feature
    /// `fail-points`).
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    pub fn outbox_not_before(&self, room: &str) -> Option<tokio::time::Instant> {
        self.outbox_not_before.get(room).copied()
    }

    /// Test only: when `room`'s automatic resync is next tried
    /// ([`RESYNC_RETRY`]), on the clock of [`Agent::now`]; `None` if no
    /// automatic resync is scheduled (feature `fail-points`).
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    #[must_use]
    pub fn automatic_resync_not_before(&self, room: &str) -> Option<tokio::time::Instant> {
        self.resync_retries.get(room).map(|retry| retry.not_before)
    }

    /// Test only: when [`Agent::join_known_own_rooms`] may next try to
    /// make the self room after it could not ([`SELF_ROOM_RETRY`]), on
    /// the clock of [`Agent::now`]; `None` if nothing holds it back
    /// (feature `fail-points`).
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    #[must_use]
    pub fn self_room_not_before(&self) -> Option<tokio::time::Instant> {
        self.self_room_retry.map(|(_, at)| at)
    }

    /// Test only: [`Agent::now`], the clock the outbox's not-before times
    /// are kept on (feature `fail-points`).
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    #[must_use]
    pub fn clock_now(&self) -> tokio::time::Instant {
        self.now()
    }

    /// The clock the outbox's not-before times are kept on: the runtime's
    /// clock, ahead by what `Agent::advance_clock` added in a test.
    fn now(&self) -> tokio::time::Instant {
        let now = tokio::time::Instant::now();
        #[cfg(feature = "fail-points")]
        {
            now + self.clock_ahead
        }
        #[cfg(not(feature = "fail-points"))]
        {
            now
        }
    }

    /// The wall clock the outbox's `queued_at` and retry times are kept on,
    /// in milliseconds since the Unix epoch: the system clock, ahead by what
    /// [`Agent::advance_clock`] added in a test, as [`Agent::now`] is. A
    /// system clock before the epoch is 0.
    fn wall_now_ms(&self) -> u64 {
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let now = u64::try_from(now).unwrap_or(u64::MAX);
        #[cfg(feature = "fail-points")]
        {
            now.saturating_add(u64::try_from(self.clock_ahead.as_millis()).unwrap_or(u64::MAX))
        }
        #[cfg(not(feature = "fail-points"))]
        {
            now
        }
    }

    /// Test only: sets the stagger between the members that commit a
    /// leave in turn, [`LEAVE_COMMIT_STAGGER`] by default (decision
    /// mimid-1wgh.214), so a test need not wait 10 s (feature
    /// `fail-points`).
    #[cfg(feature = "fail-points")]
    #[doc(hidden)]
    pub fn set_leave_commit_stagger(&mut self, stagger: std::time::Duration) {
        self.leave_commit_stagger = stagger;
    }

    /// The media secret of room `room` for the epoch its MLS group is in:
    /// `SafeExportSecret(media_keys)` (mls-extensions-11 §4.4;
    /// [`mimi_protocol::component_id::MEDIA_KEYS`];
    /// draft-atwood-mimi-calls §4.2). Every member of that epoch derives
    /// the same bytes without anything being sent, which is how a call
    /// gets its key; see [`crate::media`] for what the secret is and is
    /// not.
    ///
    /// §4.4's exporter can be read only once per epoch, so the agent
    /// keeps what it read: asking again in the same epoch gives the same
    /// secret, and the first ask in a new epoch gives a new one. The
    /// secret is held in memory and never written to the database.
    ///
    /// Any room the agent is in can be asked. Keeping the media to the
    /// people in a call is a matter of which room the call is in, since
    /// the whole group derives this ([`HostOptions::parent`], decision
    /// mimid-1wgh.113); it is not something this call can do.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`] if the agent holds no group for `room`,
    /// and [`AgentError::Mls`] if the export fails: in a room the agent
    /// has been removed from, one whose group does not carry the Exporter
    /// Tree extension, which a room made by another implementation may
    /// not.
    ///
    /// [`AgentError::SecretConsumed`] if this agent already read this
    /// epoch's secret and no longer holds it, which is what a restart
    /// inside an epoch leaves behind: the puncture is in the store and
    /// the secret was not. It is its own variant because it is the one
    /// failure here a caller can act on -- [`Agent::rekey`] moves the
    /// epoch and the next export succeeds (bead mimid-1wgh.129).
    pub async fn media_secret(&mut self, room: &str) -> Result<MediaSecret, AgentError> {
        let member = self
            .members
            .get_mut(room)
            .ok_or_else(|| AgentError::NoSuchRoom(room.to_owned()))?;
        let epoch = member.epoch();
        if let Some(held) = self.media_secrets.get(room)
            && held.epoch() == epoch
        {
            return Ok(held.clone());
        }
        // The export punctures the epoch's secret tree in the database.
        let _turn = self.gate.turn().await;
        let secret = member
            .safe_export_secret(&self.identity, MEDIA_KEYS)
            .map_err(|e| match e {
                // The one export failure a caller can act on: a new
                // epoch has an unread leaf (bead mimid-1wgh.129).
                mimi_mls::member::MemberError::SecretConsumed => AgentError::SecretConsumed {
                    room: room.to_owned(),
                    epoch,
                },
                other => AgentError::mls("exporting the media secret", other),
            })?;
        let secret = MediaSecret::new(secret, epoch);
        self.media_secrets.insert(room.to_owned(), secret.clone());
        Ok(secret)
    }

    /// Moves `room` to a new epoch with an empty Commit, so every member
    /// derives a fresh media secret (bead mimid-1wgh.129).
    ///
    /// This is the recovery from [`AgentError::SecretConsumed`]: a
    /// restart inside an epoch loses the media secret for good, because
    /// mls-extensions-11 §4.4's exporter gives it once and the puncture
    /// is in the store while the secret was only in memory. A new epoch
    /// has an unread leaf, and a media key rolling when the room's epoch
    /// moves is already the designed behaviour
    /// ([`media`](crate::media)).
    ///
    /// It is an ordinary Commit, so every member sees it and rekeys. Two
    /// members recovering at once both commit; MLS takes the first valid
    /// Commit per epoch in hub order and the loser rekeys from the epoch
    /// that lands, one round trip later.
    ///
    /// Nothing calls this on a timer. A caller that gets an error from it
    /// tells the user the call cannot continue rather than retrying,
    /// because a restart loop must not become a Commit loop.
    ///
    /// # Errors
    ///
    /// [`AgentError::NoSuchRoom`] if the agent holds no group for `room`,
    /// [`AgentError::NotReached`] if the provider has not been reached
    /// since the agent started without it,
    /// [`AgentError::UpdateQueued`] if the Commit is queued, and the
    /// errors of any Commit: the room's policy may not let this member
    /// commit, and the hub may refuse or race it.
    pub async fn rekey(&mut self, room: &str) -> Result<(), AgentError> {
        // Checked first so a room this agent does not hold is not a
        // Commit attempt.
        self.member(room)?;
        self.commit(room, &[], &[], &[], "rekey").await
    }

    // ---- internals ----

    fn member(&self, room: &str) -> Result<&Member, AgentError> {
        self.members
            .get(room)
            .ok_or_else(|| AgentError::NoSuchRoom(room.to_owned()))
    }

    /// The connection to the agent's database, OpenMLS's own.
    fn connection(&self) -> &rusqlite::Connection {
        self.identity.store().connection()
    }

    /// The connection, scoped to this agent's user: what every per-user
    /// query of this crate's is given.
    fn db(&self) -> crate::users::tenant::Db<'_> {
        self.tenant.on(self.connection())
    }

    /// Writes the state, and appends the events delivered since the last
    /// save to the journal: both, or neither and the events wait for the
    /// next save. Inside [`Agent::in_transaction`] they commit with it.
    fn save(&mut self) -> Result<(), AgentError> {
        self.save_inner(false)
    }

    /// [`Agent::save`], with `direct` set when [`Agent::save_now`] asks
    /// for it: the save fail point fires only there, so the saves inside
    /// a transaction do not consume it (bead mimid-hehk.190).
    fn save_inner(&mut self, _direct: bool) -> Result<(), AgentError> {
        // Within a transaction the turn is already this thread's, and
        // this is a turn within it.
        let _turn = self.gate.enter();
        #[cfg(feature = "fail-points")]
        if _direct && let Some(FailPoint::Save(later)) = self.fail_point {
            if later == 0 {
                self.fail_point = None;
                return Err(self
                    .dir
                    .database_error("writing the state", rusqlite::Error::InvalidQuery));
            }
            self.fail_point = Some(FailPoint::Save(later - 1));
        }
        let db = self.tenant.on(self.identity.store().connection());
        crate::state::save(db, &mut self.state, &self.undelivered)
            .map_err(|e| self.dir.database_error("writing the state", e))?;
        self.undelivered.clear();
        Ok(())
    }

    /// The write gate's turn for the synchronous writes the caller makes
    /// next, waited for without blocking the thread
    /// ([`crate::write_gate::WriteGate::turn`]); the writes under it
    /// ([`Agent::save`], [`Agent::in_transaction`]) take a turn within
    /// it. Dropped before the caller's next `.await`.
    fn turn(&self) -> write_gate::Waiting {
        self.gate.turn()
    }

    /// [`Agent::save`] once the turn has come ([`Agent::turn`]).
    async fn save_now(&mut self) -> Result<(), AgentError> {
        let _turn = self.turn().await;
        self.save_inner(true)
    }

    /// [`Agent::in_transaction`] once the turn has come
    /// ([`Agent::turn`]).
    async fn transaction<R>(
        &mut self,
        step: impl FnOnce(&mut Self) -> Result<R, AgentError>,
    ) -> Result<R, AgentError> {
        let _turn = self.turn().await;
        self.in_transaction(step)
    }

    /// Runs `step` in one transaction of the agent's database, with a
    /// save after it: OpenMLS's writes, the state and the journal commit
    /// together. On an error the transaction is rolled back and the state
    /// and groups are read again from the database, since what is in
    /// memory went past it. `step` is synchronous, so no transaction is
    /// open across an await: another connection to the database (the
    /// store's) waits for it.
    ///
    /// The save after the step is unconditional, and stays so. It writes
    /// nothing when the step already saved, which is one no-op UPDATE of
    /// a page in a transaction that is committing anyway: no extra
    /// commit and no extra fsync (bead mimid-604m.9). Six steps depend
    /// on it, which is why it cannot take the pre-save's condition:
    ///
    /// - [`Agent::queue_update`] sets `state.sent`, which lives in the
    ///   `agent_state` row and nowhere else, beside an outbox row that
    ///   this transaction does persist;
    /// - [`Agent::finish_leaving`] and [`Agent::update_accepted`] set a
    ///   room's `status`;
    /// - [`Agent::give_up`] and [`Agent::message_accepted`] call
    ///   [`Agent::deliver`], and only a save appends the journal;
    /// - [`Agent::deliver`] itself only adds to `undelivered`.
    ///
    /// The pre-save's condition would not do here even where it holds.
    /// It is read before `step` runs, and these steps change the state
    /// after that, so what it saw says nothing about what is now in
    /// memory. Re-reading the row after the step would cost a SELECT to
    /// avoid dirtying one page, which is the worse trade.
    ///
    /// Dropping this save loses `state.sent` and a room's `status` on a
    /// crash after a transaction whose other writes are durable. No test
    /// in `tests/state_writes.rs` catches that: one asserts only that
    /// the first write of a poll changed the record, and the other
    /// asserts a difference between two counts that both lose the same
    /// write. A test for it would need a fail point after the commit and
    /// a reopen: neither existing test fails if this save is removed.
    fn in_transaction<R>(
        &mut self,
        step: impl FnOnce(&mut Self) -> Result<R, AgentError>,
    ) -> Result<R, AgentError> {
        // The turn first, and held to the commit or the rollback: the
        // pre-save, the step and the save after it are all writes.
        let _turn = self.gate.enter();
        // What was delivered before is saved on its own first, unless
        // the row already holds it: `roll_back` replaces `self.state`
        // from the `agent_state` row, so when the record equals that row
        // and the journal is empty, the row is the in-memory state and
        // the recovery point is unchanged (bead mimid-604m.7). Both
        // halves, because `roll_back` clears `undelivered`: an entry
        // durable before an attempt must not become one the attempt
        // drops.
        if !self.undelivered.is_empty() || !crate::state::is_saved(self.db(), &self.state) {
            self.save()?;
        }
        if !self.connection().is_autocommit() {
            // Left open by a step that panicked.
            self.roll_back();
        }
        self.connection()
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| self.dir.database_error("beginning a transaction", e))?;
        let done = step(self).and_then(|value| {
            self.save()?;
            self.connection()
                .execute_batch("COMMIT")
                .map_err(|e| self.dir.database_error("committing", e))?;
            Ok(value)
        });
        if done.is_err() {
            self.roll_back();
        }
        done
    }

    /// Rolls back the open transaction and reads the state and groups
    /// again from the database.
    fn roll_back(&mut self) {
        // The state is read again below whatever happened, so a failed
        // rollback does not stop anything here; it is logged because a
        // transaction still open changes what the next write means
        // (bead mimid-hehk.224).
        if let Err(error) = self.connection().execute_batch("ROLLBACK") {
            tracing::warn!(
                name: "agent_rollback_failed",
                error = &error as &dyn std::error::Error,
                "an open transaction could not be rolled back"
            );
        }
        self.reread();
    }

    /// Reads the state and groups again from the database, after a
    /// rollback of the transaction or of a savepoint in it.
    fn reread(&mut self) {
        // A pin written in the transaction is gone with it.
        self.peers.reload(self.identity.store().connection());
        self.undelivered.clear();
        self.deferred_commit = None;
        // The invite counter goes back with the state, so a number may
        // name another Welcome after this.
        self.staged_invites.clear();
        match crate::state::read(self.db(), &self.me) {
            Ok(state) => self.state = state,
            Err(why) => {
                // What the invite and held tables hold is no longer known:
                // the next save reads them and writes what it can.
                self.state.stored_invites = None;
                self.state.stored_held = None;
                self.state.stored_awaiting = None;
                self.state.stored_consumed = None;
                tracing::error!(
                    name: "agent_state_not_reread",
                    reason = why,
                    "after a rollback the agent state could not be read again"
                );
            }
        }
        self.load_members();
    }

    /// Keeps `events` for the journal; the next save appends them.
    ///
    /// Events of a room in the state's `declining` list are dropped, save
    /// [`Event::Problem`]: the user declined it, so no front end shows it
    /// (decision mimid-1wgh.358).
    fn deliver(&mut self, events: Vec<Event>) {
        let declining = &self.state.declining;
        self.undelivered.extend(
            events
                .into_iter()
                .filter(|event| {
                    declining.is_empty()
                        || !event_room(event)
                            .is_some_and(|room| declining.iter().any(|r| r == room))
                })
                .map(Journaled::of),
        );
    }

    /// Saves the sent-message digests with the state.
    fn remember_sent(&mut self) -> Result<(), AgentError> {
        self.state.sent = self.provider.sent_digests();
        self.save()
    }

    /// The id of the Consent record from `requester` to `target` at
    /// exactly `room` (`None` for any room), comparing URIs in RFC 3986
    /// normal form. It takes the provider client, not `&self`, so the
    /// futures of its callers stay `Send` (see [`Agent::consents`]).
    async fn consent_id(
        provider: &Provider,
        requester: &str,
        target: &str,
        room: Option<&str>,
    ) -> Result<Option<String>, AgentError> {
        let requester = normalized_uri(requester);
        let target = normalized_uri(target);
        let room = room.map(normalized_uri);
        Ok(provider
            .handle()
            .consents()
            .await?
            .into_iter()
            .find(|record| {
                let same_room = match (record.room.as_deref(), room.as_deref()) {
                    (None, None) => true,
                    (Some(record_room), Some(room)) => normalized_uri(record_room) == room,
                    _ => false,
                };
                normalized_uri(&record.requester) == requester.as_ref()
                    && normalized_uri(&record.target) == target.as_ref()
                    && same_room
            })
            .map(|r| r.id))
    }

    /// Answers `requester` at every scope where they have an outstanding
    /// request; with none, keeps the old any-room behaviour (decision
    /// mimid-1wgh.369).
    async fn decide(&mut self, requester: &str, decision: &str) -> Result<(), AgentError> {
        let me = normalized_uri(&self.me).into_owned();
        let requester = normalized_uri(requester).into_owned();
        let outstanding: Vec<_> = self
            .provider
            .handle()
            .consents()
            .await?
            .into_iter()
            .filter(|record| {
                record.requested
                    && normalized_uri(&record.target) == me
                    && normalized_uri(&record.requester) == requester
            })
            .collect();
        if outstanding.is_empty() {
            return match Self::consent_id(&self.provider, &requester, &me, None).await? {
                Some(id) => {
                    self.provider
                        .update_consent(&id, None, Some(decision))
                        .await
                }
                None => {
                    self.provider
                        .create_consent(&requester, &me, Some(decision))
                        .await
                }
            };
        }
        for record in outstanding {
            self.provider
                .update_consent(&record.id, None, Some(decision))
                .await?;
        }
        Ok(())
    }

    /// Answers `requester` at exactly `room`, creating its record when
    /// there is none (decision mimid-1wgh.369).
    async fn decide_in_room(
        &mut self,
        requester: &str,
        room: &str,
        decision: &str,
    ) -> Result<(), AgentError> {
        let me = normalized_uri(&self.me).into_owned();
        let requester = normalized_uri(requester).into_owned();
        match Self::consent_id(&self.provider, &requester, &me, Some(room)).await? {
            Some(id) => {
                self.provider
                    .update_consent(&id, None, Some(decision))
                    .await
            }
            None => {
                self.provider
                    .create_consent_in_room(&requester, &me, room, Some(decision))
                    .await
            }
        }
    }

    /// Puts `request`, proposals or an external Commit of this device
    /// (`kind`), in the outbox inside the caller's transaction, with what
    /// to record once the hub has it (module outbox). Its digests are kept
    /// with the state, so its stored copy is skipped.
    fn queue_update(
        &mut self,
        room: &str,
        kind: outbox::Kind,
        request: &UpdateRequest,
        finish: Option<&outbox::Finish>,
    ) -> Result<outbox::Pending, AgentError> {
        self.require_provider("sending proposals or joining by external Commit")?;
        let wire = encode(request)?;
        self.remember_request(request);
        self.state.sent = self.provider.sent_digests();
        let queued_at = self.wall_now_ms();
        let id = outbox::insert(
            self.db(),
            room,
            kind,
            &wire,
            None,
            &[],
            &[],
            finish,
            queued_at,
        )
        .map_err(|e| self.dir.database_error("writing the outbox", e))?;
        Ok(outbox::Pending {
            id,
            room: room.to_owned(),
            kind,
            wire,
            content: None,
            removed: Vec::new(),
            added: Vec::new(),
            finish: finish.cloned(),
            queued_at,
            retry_at: 0,
            failures: 0,
            sent: false,
        })
    }

    /// A Commit with `adds`, `removes` and `updates`, sent and merged; on a
    /// refusal the pending Commit is cleared.
    async fn commit(
        &mut self,
        room: &str,
        adds: &[&[u8]],
        removes: &[u32],
        updates: &[AppDataUpdate],
        what: &str,
    ) -> Result<(), AgentError> {
        self.commit_with_finish(room, adds, removes, updates, what, None)
            .await
    }

    /// [`Agent::commit`] with what to record once the hub accepts it.
    async fn commit_with_finish(
        &mut self,
        room: &str,
        adds: &[&[u8]],
        removes: &[u32],
        updates: &[AppDataUpdate],
        what: &str,
        finish: Option<&outbox::Finish>,
    ) -> Result<(), AgentError> {
        let entry = {
            let _turn = self.turn().await;
            self.build_commit(room, adds, removes, updates, what, finish)?
        };
        self.send_update(&entry, what, false).await
    }

    /// The padding of a message sent in `room`: the self room's messages
    /// are padded, and no other room's (self-room.md §7.2; decisions
    /// mimid-1wgh.236, mimid-1wgh.254 item 4). Set on the group, where it
    /// stays; a no-op once set.
    fn message_padding(&self, room: &str) -> usize {
        if self.is_self_room(room).unwrap_or(false) {
            crate::self_room::SELF_STATE_PAD_BUCKET
        } else {
            0
        }
    }

    /// Whether a fresh send in `room` must wait behind what the room
    /// already has: an outbox entry, or the not-before a `rateLimited`
    /// with `retryAfter` left (decision mimid-1wgh.349; beads
    /// mimid-hehk.314, mimid-hehk.185). The caller writes the message
    /// behind it as plaintext, and the sync that sends the earlier entry
    /// encrypts and sends it then.
    fn fresh_send_held(&self, room: &str) -> Result<bool, AgentError> {
        if self.retry_after_holds(room) {
            return Ok(true);
        }
        Ok(outbox::summary(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .iter()
            .any(|(_, r, _)| r == room))
    }

    /// Whether `room`'s entries may not be sent yet because the provider
    /// answered `rateLimited` with a `retryAfter` the stream did not wait
    /// out (binary-live-stream.md §5.6; bead mimid-xqh1).
    fn retry_after_holds(&self, room: &str) -> bool {
        let now = self.now();
        self.outbox_not_before
            .get(room)
            .is_some_and(|not_before| *not_before > now)
    }

    /// Encrypts `bytes`, records its digest and writes its outbox entry,
    /// in the caller's transaction: the direct send path. Returns the
    /// MLSMessage to send and the entry.
    fn encrypt_and_stage(
        &mut self,
        room: &str,
        bytes: &[u8],
        salt: &[u8; 16],
        padding: usize,
        silent: bool,
    ) -> Result<(MLSMessage, i64), AgentError> {
        let no_frank_aad = self.no_frank_aad();
        let member = self
            .members
            .get_mut(room)
            .ok_or_else(|| AgentError::NoSuchRoom(room.to_owned()))?;
        member
            .set_padding(&self.identity, padding)
            .map_err(|e| AgentError::mls("setting the padding", e))?;
        let safe_aad = if no_frank_aad {
            Vec::new()
        } else {
            frank_aad_items(member, salt, bytes)
        };
        let ciphertext = member
            .send(&self.identity, bytes, &safe_aad)
            .map_err(|e| AgentError::mls("encrypting", e))?;
        self.used_no_frank_aad();
        let message = MLSMessage::tls_deserialize_exact(&ciphertext[..])
            .map_err(|e| AgentError::encoding("own message", e))?;
        self.provider.remember_sent(&message);
        self.state.sent = self.provider.sent_digests();
        let entry = outbox::insert(
            self.db(),
            room,
            outbox::Kind::Message,
            &ciphertext,
            Some(bytes),
            &[],
            &[],
            None,
            self.wall_now_ms(),
        )
        .map_err(|e| self.dir.database_error("writing the outbox", e))?;
        if silent {
            outbox::mark_silent(self.db(), entry)
                .map_err(|e| self.dir.database_error("writing the outbox", e))?;
        }
        Ok((message, entry))
    }

    /// Encrypts deferred outbox entry `entry`, whose plaintext was kept
    /// when it was made behind an earlier entry of its room (bead
    /// mimid-hehk.185), and writes the bytes to send, in the caller's
    /// transaction. The earlier entry may have been an accepted Commit:
    /// this is the first encryption of these bytes, so it uses the epoch
    /// that Commit made, and no ratchet generation is used twice.
    fn encrypt_deferred(&mut self, entry: &outbox::Pending) -> Result<MLSMessage, AgentError> {
        let content = entry.content.as_deref().ok_or_else(|| {
            AgentError::Invalid(format!("outbox entry {} has no content", entry.id))
        })?;
        let decoded = MimiContent::decode(content)
            .map_err(|e| AgentError::encoding("decoding a queued message", e))?;
        let padding = self.message_padding(&entry.room);
        let no_frank_aad = self.no_frank_aad();
        let member = self
            .members
            .get_mut(&entry.room)
            .ok_or_else(|| AgentError::NoSuchRoom(entry.room.clone()))?;
        member
            .set_padding(&self.identity, padding)
            .map_err(|e| AgentError::mls("setting the padding", e))?;
        let safe_aad = if no_frank_aad {
            Vec::new()
        } else {
            frank_aad_items(member, &decoded.salt, content)
        };
        let ciphertext = member
            .send(&self.identity, content, &safe_aad)
            .map_err(|e| AgentError::mls("encrypting", e))?;
        self.used_no_frank_aad();
        let message = MLSMessage::tls_deserialize_exact(&ciphertext[..])
            .map_err(|e| AgentError::encoding("own message", e))?;
        self.provider.remember_sent(&message);
        self.state.sent = self.provider.sent_digests();
        outbox::set_wire(self.db(), entry.id, &ciphertext)
            .map_err(|e| self.dir.database_error("writing the outbox", e))?;
        Ok(message)
    }

    /// Whether an outbox entry of `room` older than entry `id` waits: a
    /// send made now then stays in the outbox behind it, and the sync
    /// that sends the older one sends it after, so peers see a room's
    /// messages and changes in the order the user made them (decision
    /// mimid-1wgh.349 as amended for bead mimid-hehk.314). Every entry
    /// older than a fresh one is held: the agent sends one at a time.
    fn held_behind(&self, room: &str, id: i64) -> Result<bool, AgentError> {
        Ok(outbox::summary(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .iter()
            .any(|(earlier, r, _)| r == room && *earlier < id))
    }

    /// Refuses a new automatic reciprocal grant when the map is at its
    /// bound, rather than evicting an obligation (decision
    /// mimid-1wgh.369).
    fn check_reciprocal_grant_capacity(&self) -> Result<(), AgentError> {
        if self.state.reciprocal_grants.len() >= crate::state::MAX_RECIPROCAL_GRANTS {
            return Err(AgentError::Invalid(format!(
                "{} reciprocal consent grants are still waiting; the invite is not made",
                crate::state::MAX_RECIPROCAL_GRANTS
            )));
        }
        Ok(())
    }

    /// Refuses with [`AgentError::Invalid`] while an entry of `room` waits
    /// in the outbox, for a new Commit, which would go ahead of it while a
    /// Commit of this device's may still be pending in the group (bead
    /// mimid-hehk.90).
    fn nothing_waits(&self, room: &str) -> Result<(), AgentError> {
        let waiting = outbox::all(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .into_iter()
            .any(|entry| entry.room == room);
        if waiting {
            return Err(AgentError::Invalid(format!(
                "entries for {room} wait in the outbox and are sent first"
            )));
        }
        Ok(())
    }

    /// Builds a Commit with `adds`, `removes` and `updates`, left pending,
    /// as the UpdateRequest that carries it, and puts it in the outbox, in
    /// one transaction (module outbox); returns the outbox entry. It
    /// changes nothing on an error.
    ///
    /// While an entry of `room` waits in the outbox it refuses with
    /// [`AgentError::Invalid`]: the entries of a room go in order, and
    /// one may be a Commit the hub accepted whose answer was lost, still
    /// pending in the group (bead mimid-hehk.90).
    fn build_commit(
        &mut self,
        room: &str,
        adds: &[&[u8]],
        removes: &[u32],
        updates: &[AppDataUpdate],
        what: &str,
        finish: Option<&outbox::Finish>,
    ) -> Result<outbox::Pending, AgentError> {
        self.require_provider(&format!("the {what} Commit"))?;
        self.nothing_waits(room)?;
        let _timed = crate::latency::MLS_COMMIT.start();
        let finish = finish.cloned();
        let reciprocal = match &finish {
            Some(outbox::Finish::ReciprocalGrant { invitee }) => Some(invitee.clone()),
            _ => None,
        };
        if reciprocal.is_some() {
            self.check_reciprocal_grant_capacity()?;
        }
        self.in_transaction(|agent| {
            let member = agent
                .members
                .get_mut(room)
                .ok_or_else(|| AgentError::NoSuchRoom(room.to_owned()))?;
            let before = leaf_users(member);
            let bundle = member
                .commit(&agent.identity, adds, removes, updates, apply_commit_op)
                .map_err(|e| AgentError::mls(format!("building the {what} Commit"), e))?;
            let removed = users_of(&before, &bundle.removed_without_app_data_update);
            // Read here, while the Commit is pending in the group:
            // after a reload it need not be, and the entry written
            // below is what names them then (decision mimid-1wgh.391).
            let added = added_users(member);
            let tree = if wants_full_tree(&agent.full_tree_hubs, room) {
                Some(
                    member
                        .pending_ratchet_tree(&agent.identity)
                        .map_err(|e| AgentError::mls(format!("the {what} Commit's tree"), e))?,
                )
            } else {
                None
            };
            let request = commit_request(&bundle, tree.as_deref())?;
            let wire = encode(&request)?;
            agent.remember_request(&request);
            agent.state.sent = agent.provider.sent_digests();
            let queued_at = agent.wall_now_ms();
            let id = outbox::insert(
                agent.db(),
                room,
                outbox::Kind::Commit,
                &wire,
                None,
                &removed,
                &added,
                finish.as_ref(),
                queued_at,
            )
            .map_err(|e| agent.dir.database_error("writing the outbox", e))?;
            if let Some(invitee) = &reciprocal {
                agent.state.reciprocal_grants.insert(
                    id,
                    ReciprocalGrant {
                        invitee: invitee.clone(),
                        room: room.to_owned(),
                        state: ReciprocalGrantState::AwaitingAcceptance,
                        created_ms: queued_at,
                        ready_ms: None,
                        retry_at: 0,
                        failures: 0,
                        last_error: None,
                    },
                );
            }
            Ok(outbox::Pending {
                id,
                room: room.to_owned(),
                kind: outbox::Kind::Commit,
                wire,
                content: None,
                removed,
                added,
                finish: finish.clone(),
                queued_at,
                retry_at: 0,
                failures: 0,
                sent: false,
            })
        })
    }

    /// Sends outbox entry `entry`, a Room/update (a Commit, proposals or
    /// an external Commit of this device), and ends it as the hub answers,
    /// in one transaction: [`Agent::update_accepted`], or
    /// [`Agent::update_refused`] on a refusal, the hub's or the provider's
    /// ([`RequestOutcome::Refused`]). Without an answer, or with one that
    /// asks for the request later (`serverUnavailable`, `rateLimited`),
    /// the entry stays, with what it left in the group, and the next sync
    /// sends the same bytes again ([`Agent::finish_outbox`]); the error is
    /// then [`AgentError::UpdateQueued`] (decision mimid-1wgh.349).
    /// `again` is for an entry an earlier attempt left: a refusal is then
    /// an [`Event::Problem`], not an error, and a finished Commit's new
    /// membership is journaled, since no caller is left to report it.
    async fn send_update(
        &mut self,
        entry: &outbox::Pending,
        what: &str,
        again: bool,
    ) -> Result<(), AgentError> {
        let Ok(request) = UpdateRequest::tls_deserialize_exact(&entry.wire[..]) else {
            return self
                .transaction(|agent| {
                    if agent.update_refused(entry, false, "it does not decode")? {
                        return Ok(());
                    }
                    agent.give_up(entry.id, &entry.room, "it does not decode")
                })
                .await;
        };
        // A fresh request waits behind a held entry of its room, or the
        // not-before of a `retryAfter`, as a message does (decision
        // mimid-1wgh.349; beads mimid-hehk.314, mimid-hehk.185).
        if !again
            && (self.held_behind(&entry.room, entry.id)? || self.retry_after_holds(&entry.room))
        {
            return Err(AgentError::UpdateQueued {
                what: format!("{what} in {}", entry.room),
                cause: Box::new(AgentError::HeldBehind {
                    room: entry.room.clone(),
                }),
            });
        }
        #[cfg(feature = "fail-points")]
        if !again {
            self.fail_at(FailPoint::BeforeSend)?;
        }
        let timed = crate::latency::ROUND_TRIP_UPDATE.start();
        // The bytes are about to leave: a crash from here on is
        // ambiguous, not "never sent" (decision mimid-1wgh.369).
        self.transaction(|agent| {
            outbox::mark_sent(agent.db(), entry.id)
                .map_err(|e| agent.dir.database_error("writing the outbox", e))
        })
        .await?;
        let updated = self.provider.update(&entry.room, &request).await;
        drop(timed);
        let (response, ids) = match updated {
            Ok(answer) => answer,
            // The provider's own refusal: the request was not applied, and
            // sending it again would be refused again. The entry ends as a
            // hub's refusal does (decision mimid-1wgh.349).
            Err(e) if e.request_outcome() == RequestOutcome::Refused => {
                let why = format!("the provider refused it: {e}");
                self.transaction(|agent| {
                    let rejoin = agent.update_refused(entry, false, &why)?;
                    if again && !rejoin {
                        agent.give_up(entry.id, &entry.room, &why)
                    } else {
                        Ok(())
                    }
                })
                .await?;
                return if again { Ok(()) } else { Err(e) };
            }
            // No answer, or one that asks for the request later: the entry
            // stays, and a later sync sends the same bytes again. Queued,
            // not failed, so a caller does not have the user make the
            // change twice (bead mimid-7n7n.26; decision mimid-1wgh.349).
            Err(e) => {
                self.hold_for_retry_after(&entry.room, &e);
                self.back_off_outbox(entry, &e).await;
                return Err(AgentError::UpdateQueued {
                    what: format!("{what} in {}", entry.room),
                    cause: Box::new(e),
                });
            }
        };
        #[cfg(feature = "fail-points")]
        if !again {
            self.fail_at(FailPoint::AfterAccepted)?;
        }
        if let UpdateResult::Success { accepted_timestamp } = &response.result {
            let accepted_at = *accepted_timestamp;
            return self
                .transaction(|agent| agent.update_accepted(entry, &ids, again, accepted_at))
                .await;
        }
        // protocol-07 §5.3: the response code names the refusal, and
        // `errorDescription` is whatever the hub added. They are kept
        // apart so a caller can compare the code (bead mimid-hehk.187).
        let code = response.result.response_code().name().to_owned();
        let description = Some(response.error_description.as_str())
            .filter(|text| !text.is_empty())
            .map(str::to_owned);
        // protocol-07 §5.3: another Commit took the epoch first.
        let lost_race = matches!(response.result, UpdateResult::WrongEpoch { .. });
        let why = match &description {
            Some(text) => format!("the hub refused it: {code}: {text}"),
            None => format!("the hub refused it: {code}"),
        };
        self.transaction(|agent| {
            let rejoin = agent.update_refused(entry, lost_race, &why)?;
            if again && !rejoin {
                agent.give_up(entry.id, &entry.room, &why)
            } else {
                Ok(())
            }
        })
        .await?;
        if entry.kind == outbox::Kind::Commit && !lost_race {
            self.discard_dropped_proposals(&entry.room).await;
        }
        if again {
            Ok(())
        } else {
            Err(AgentError::Refused {
                what: format!("{what} in {}", entry.room),
                code,
                description,
            })
        }
    }

    /// After the hub refused a Commit of `room` other than for its epoch:
    /// if proposals are stored, asks the hub for the epoch's pending
    /// proposals (protocol-07 §5.6, signed with the identity's key, which
    /// a member's leaf entitles to the answer) and discards the stored
    /// ones it does not list ([`Member::discard_proposals_not_held`]), so
    /// the next Commit does not include by reference one an operator
    /// dropped at the hub (decisions mimid-1wgh.378 and
    /// mimid-1wgh.379). The refusal itself is not read for this: what is
    /// discarded is what the hub's list leaves out, nothing else. Best
    /// effort: a failure is logged and the proposals kept.
    ///
    /// ponytail: the refused change is not retried; the user's next one
    /// goes without the dropped proposals. Upgrade path: build the Commit
    /// again in [`Agent::commit`] when this discarded any.
    async fn discard_dropped_proposals(&mut self, room: &str) {
        let Some(member) = self.members.get(room) else {
            return;
        };
        if member.pending_proposals().map_or(true, |p| p.is_empty()) {
            return;
        }
        let (group_id, epoch) = (member.group_id().to_vec(), member.epoch());
        let held = match self.fetch_group_info(room, RequestKey::Identity).await {
            Ok(Opened { tbe, .. }) => {
                let same = encode(&tbe.group_info).is_ok_and(|info| {
                    group_info_group_id(&info).is_ok_and(|id| id == group_id)
                        && group_info_epoch(&info).is_ok_and(|e| e == epoch)
                });
                // Another epoch's list says nothing of this one's: a
                // Commit that moved the room on clears the proposals
                // when it is read.
                if !same {
                    return;
                }
                tbe.pending_proposals
            }
            Err(failure) => {
                let error = failure.into_error();
                tracing::debug!(
                    room_id = room,
                    error = &error as &dyn std::error::Error,
                    "the hub's pending proposals could not be fetched; the stored ones are kept"
                );
                return;
            }
        };
        let held: Vec<&[u8]> = held.iter().map(|p| p.proposal.as_bytes()).collect();
        let discarded = self
            .transaction(|agent| {
                let member = agent
                    .members
                    .get_mut(room)
                    .ok_or_else(|| AgentError::NoSuchRoom(room.to_owned()))?;
                member
                    .discard_proposals_not_held(&agent.identity, &held)
                    .map_err(|e| AgentError::mls("discarding dropped proposals", e))
            })
            .await;
        match discarded {
            Ok(0) => {}
            Ok(count) => tracing::info!(
                name: "agent_dropped_proposals_discarded",
                room_id = room,
                epoch,
                count,
                "stored proposals the hub no longer holds were discarded"
            ),
            Err(error) => tracing::debug!(
                room_id = room,
                error = &error as &dyn std::error::Error,
                "the hub's pending proposals could not be read; the stored ones are kept"
            ),
        }
    }

    /// Sends again, with the same bytes, every outbox entry an earlier
    /// attempt left (a crash, or no answer), oldest first, and ends each
    /// as its answer says (module outbox). The provider answers a request
    /// its hub already accepted with the earlier answer (findings log F11).
    ///
    /// An entry that cannot finish now (no answer, or `serverFail`,
    /// `serverUnavailable`, `rateLimited` or `unauthorized`:
    /// [`RequestOutcome::Unknown`] and [`RequestOutcome::RetryLater`])
    /// stays, and holds back only its own room's later entries: order
    /// matters within a room, whose epochs they follow, and not across
    /// rooms (decision mimid-1wgh.349). One answered `serverFail`,
    /// `serverUnavailable` or `unauthorized` is sent again once its
    /// per-room backoff has passed ([`outbox::RETRY`]); one whose answer
    /// was lost is sent again at the next sync, and one answered
    /// `rateLimited` is held by its `retryAfter` as below. A room whose
    /// entry was answered `rateLimited`
    /// with a `retryAfter` the stream did not wait out is not sent to
    /// until that has passed ([`Agent::hold_for_retry_after`]): its
    /// entries are skipped, and it is held back as well. An entry
    /// other than a Room/create that is older than the provider's
    /// retention is given up instead ([`Agent::expire_outbox`]). A
    /// Room/create is retried until it is taken up or refused, and is
    /// never removed by the local creating timer while its outbox entry
    /// exists (bead mimid-hehk.269).
    /// Returns the rooms held back so. A Room/update the hub accepted
    /// that the agent cannot end is given
    /// up and its room marked out of sync
    /// ([`Agent::accepted_unfinished`]; bead mimid-hehk.130), and the
    /// rest goes on. For a Commit of this device's, the room then
    /// resyncs itself after a backoff, with no Problem unless that fails
    /// (bead mimid-hehk.272).
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`], and the agent's own errors in ending a
    /// message, or in ending a Room/update other than those above.
    async fn finish_outbox(&mut self) -> Result<BTreeSet<String>, AgentError> {
        let pending =
            outbox::all(self.db()).map_err(|e| self.dir.database_error("reading the outbox", e))?;
        let mut held = BTreeSet::new();
        // A not-before that has passed, or whose room has no entry left,
        // is done with.
        let now = self.now();
        // The outbox's times are on the wall clock, so they survive a
        // restart; an entry past the provider's retention is given up
        // below rather than sent again (module outbox).
        let now_ms = self.wall_now_ms();
        let retention = outbox::retention(self.provider.message_retention());
        let rooms: BTreeSet<&str> = pending.iter().map(|entry| entry.room.as_str()).collect();
        self.outbox_not_before
            .retain(|room, not_before| *not_before > now && rooms.contains(room.as_str()));
        self.publish_not_before();
        {
            let ids: BTreeSet<i64> = pending.iter().map(|entry| entry.id).collect();
            let mut published = crate::backlog::lock(&self.published);
            published.sent_again.retain(|id, _| ids.contains(id));
        }
        for entry in pending {
            // A room this device has left keeps nothing to send: its
            // group and its outbox entries went with it
            // (`Agent::finish_leaving`). An entry left by an earlier
            // version, or written after it, is dropped without being
            // sent (bead mimid-hehk.272).
            if self
                .state
                .rooms
                .get(&entry.room)
                .is_some_and(|room| room.status == RoomStatus::Left)
            {
                let id = entry.id;
                self.transaction(|agent| {
                    agent.settle_reciprocal_after_outbox_loss(&entry);
                    agent.drop_outbox(id)
                })
                .await?;
                continue;
            }
            // Past the provider's retention a repeat is no longer
            // answered from its record: the entry is given up, and the
            // room marked out of sync, instead of being sent into a hub
            // that may have applied it (module outbox; bead
            // mimid-hehk.286). A Room/create is not aged out here: the
            // hub's RoomExists makes a late repeat unable to create a
            // second room, and the server answers one whose accepted
            // row is gone from the room it stored (bead mimid-hehk.269).
            // It is retried until it is taken up or refused; only a legacy
            // creating record whose entry is gone can expire locally.
            if entry.kind != outbox::Kind::CreateRoom
                && outbox::expired(entry.queued_at, now_ms, retention)
            {
                self.transaction(|agent| agent.expire_outbox(&entry))
                    .await?;
                held.insert(entry.room);
                continue;
            }
            // An earlier entry of this room is still waiting (decision
            // mimid-1wgh.349).
            if held.contains(&entry.room) {
                continue;
            }
            // A retryable failure held this room's entries until the
            // per-room backoff has passed (module outbox; bead
            // mimid-hehk.286). The time is kept with the entry, so a
            // restart does not start it again.
            if entry.retry_at > now_ms {
                tracing::debug!(
                    room_id = entry.room,
                    retry_at = entry.retry_at,
                    "the room's outbox entry waits for its backoff"
                );
                held.insert(entry.room);
                continue;
            }
            // The provider asked for this room's requests no sooner
            // (binary-live-stream.md §5.6; bead mimid-xqh1).
            if self.outbox_not_before.contains_key(&entry.room) {
                tracing::debug!(
                    room_id = entry.room,
                    "the room's outbox entries wait for the provider's retryAfter"
                );
                held.insert(entry.room);
                continue;
            }
            let id = entry.id;
            {
                let mut published = crate::backlog::lock(&self.published);
                let count = published.sent_again.entry(id).or_insert(0);
                *count = count.saturating_add(1);
            }
            let kept = match entry.kind {
                outbox::Kind::Message => {
                    // A message made behind an earlier entry of its
                    // room was not encrypted then: an accepted Commit
                    // among those entries makes the epoch it must use.
                    // Encrypt it now, at its turn, and keep the bytes:
                    // they were never sent, so this cannot use a ratchet
                    // generation twice (bead mimid-hehk.185).
                    let message = if entry.is_deferred() {
                        if entry.content.is_none() {
                            self.transaction(|agent| {
                                agent.give_up_deferred(&entry, "it has no plaintext")
                            })
                            .await?;
                            continue;
                        }
                        match self
                            .transaction(|agent| agent.encrypt_deferred(&entry))
                            .await
                        {
                            Ok(message) => message,
                            // Its room is gone, or its kept plaintext is
                            // not the content this agent encoded: sending
                            // it again cannot help.
                            Err(AgentError::NoSuchRoom(_)) => {
                                self.transaction(|agent| {
                                    agent.give_up_deferred(&entry, "its room is gone")
                                })
                                .await?;
                                continue;
                            }
                            Err(AgentError::Encoding { .. } | AgentError::Invalid(_)) => {
                                self.transaction(|agent| {
                                    agent.give_up_deferred(&entry, "it cannot be encrypted")
                                })
                                .await?;
                                continue;
                            }
                            // The group cannot encrypt now, as with
                            // proposals of this device still waiting to
                            // be committed: keep the entry, and hold its
                            // room, for a later sync. The message may
                            // still go, in the epoch that Commit makes.
                            Err(AgentError::Mls { .. }) => {
                                tracing::warn!(
                                    name: "agent_outbox_held",
                                    room_id = entry.room,
                                    "a queued message cannot be encrypted yet; it and the room's \
                                     later ones wait for the next sync"
                                );
                                held.insert(entry.room.clone());
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    } else {
                        let Ok(message) = MLSMessage::tls_deserialize_exact(&entry.wire[..]) else {
                            self.transaction(|agent| {
                                agent.give_up(id, &entry.room, "it does not decode")
                            })
                            .await?;
                            continue;
                        };
                        message
                    };
                    let silent = outbox::is_silent(self.db(), id)
                        .map_err(|e| self.dir.database_error("reading the outbox", e))?;
                    self.transaction(|agent| {
                        outbox::mark_sent(agent.db(), id)
                            .map_err(|e| agent.dir.database_error("writing the outbox", e))
                    })
                    .await?;
                    let timed = crate::latency::ROUND_TRIP_SUBMIT.start();
                    let sent = self.provider.send(&entry.room, &message, silent).await;
                    drop(timed);
                    match sent {
                        Ok(accepted) => {
                            let content = entry.content.clone().unwrap_or_default();
                            self.transaction(|agent| {
                                agent.message_accepted(id, &entry.room, &content, &accepted)
                            })
                            .await?;
                            None
                        }
                        // The hub's refusal, or the provider's: not
                        // applied, and final (decision mimid-1wgh.349).
                        Err(e) if e.request_outcome() == RequestOutcome::Refused => {
                            let why = match e {
                                AgentError::Refused {
                                    code, description, ..
                                } => match description {
                                    Some(text) => {
                                        format!("the hub refused it: {code}: {text}")
                                    }
                                    None => format!("the hub refused it: {code}"),
                                },
                                e => format!("the provider refused it: {e}"),
                            };
                            let content = entry.content.clone().unwrap_or_default();
                            self.transaction(|agent| {
                                // A caller that recorded it as queued
                                // learns it will not be sent (bead
                                // mimid-7n7n.19).
                                if let Ok(message) = received(&content, &agent.me, &entry.room, 0) {
                                    agent.deliver(vec![Event::Unsent {
                                        room: entry.room.clone(),
                                        message_id: message.message_id,
                                    }]);
                                }
                                agent.give_up(id, &entry.room, &why)
                            })
                            .await?;
                            None
                        }
                        Err(e) => {
                            self.hold_for_retry_after(&entry.room, &e);
                            self.back_off_outbox(&entry, &e).await;
                            Some(e)
                        }
                    }
                }
                outbox::Kind::Commit | outbox::Kind::Proposals | outbox::Kind::ExternalCommit => {
                    match self.send_update(&entry, "a Room/update", true).await {
                        Ok(()) => None,
                        Err(AgentError::UpdateQueued { cause, .. }) => Some(*cause),
                        // Accepted, but ending it failed in the agent
                        // (only update_accepted returns these): the room
                        // goes out of sync, the rest of the sync goes on
                        // (bead mimid-hehk.130; decision mimid-1wgh.349).
                        Err(
                            error @ (AgentError::Mls { .. }
                            | AgentError::NoSuchRoom(_)
                            | AgentError::Invalid(_)
                            | AgentError::Encoding { .. }),
                        ) => {
                            self.transaction(|agent| agent.accepted_unfinished(&entry, &error))
                                .await?;
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                outbox::Kind::CreateRoom => self.send_create_room(&entry, true).await.err(),
            };
            if let Some(error) = kept {
                tracing::warn!(
                    name: "agent_outbox_held",
                    room_id = entry.room,
                    error = &error as &dyn std::error::Error,
                    "an outbox entry left by an earlier attempt could not be \
                     sent again; it and the room's later ones wait for the next sync"
                );
                held.insert(entry.room);
                continue;
            }
            tracing::info!(
                name: "agent_outbox_finished",
                room_id = entry.room,
                "an outbox entry left by an earlier attempt was sent again"
            );
        }
        Ok(held)
    }

    /// Whether an answer to an outbox entry is one the room backs off
    /// for: `serverFail` (which may have had an effect), and the
    /// `RetryLater` errors `serverUnavailable` and `unauthorized`. Other
    /// `Unknown` errors (a lost answer) are not: the next sync is how the
    /// agent learns what happened to such a request. A `rateLimited`
    /// keeps its own `retryAfter` handling.
    fn backs_off(error: &AgentError) -> bool {
        matches!(
            error,
            AgentError::Method { kind, .. }
                if matches!(
                    kind.as_str(),
                    mimid_live::code::SERVER_FAIL
                        | mimid_live::code::SERVER_UNAVAILABLE
                        | mimid_live::code::UNAUTHORIZED
                )
        )
    }

    /// Records the next attempt of the room of outbox entry `entry`,
    /// answered by `error`: the room's backoff, one more failure
    /// ([`outbox::RETRY`]). Entries that answer otherwise keep no
    /// schedule of their own; a `rateLimited` is held by
    /// [`Agent::hold_for_retry_after`].
    async fn back_off_outbox(&mut self, entry: &outbox::Pending, error: &AgentError) {
        if !Self::backs_off(error) {
            return;
        }
        let failures = entry.failures.saturating_add(1);
        let wait = outbox::RETRY.delay(failures, None);
        let retry_at = self
            .wall_now_ms()
            .saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
        // A write of the agent's database goes under the write gate's
        // turn: a direct statement is rolled back in a debug build.
        let written = self
            .transaction(|agent| {
                outbox::schedule_retry(agent.db(), entry.id, failures, retry_at)
                    .map_err(|e| agent.dir.database_error("writing the outbox retry", e))
            })
            .await;
        if let Err(error) = written {
            tracing::warn!(
                name: "agent_outbox_backoff_not_saved",
                room_id = entry.room,
                error = &error as &dyn std::error::Error,
                "the outbox entry's retry time could not be written; it is tried at the next sync"
            );
        }
    }

    /// [`Agent::back_off_outbox`] for an entry only its number names
    /// (a message sent straight from [`Agent::send_text`]).
    async fn back_off_outbox_id(&mut self, entry: i64, error: &AgentError) {
        if !Self::backs_off(error) {
            return;
        }
        match outbox::get(self.db(), entry) {
            Ok(Some(entry)) => self.back_off_outbox(&entry, error).await,
            Ok(None) => {}
            Err(error) => tracing::warn!(
                name: "agent_outbox_backoff_unreadable",
                error = &error as &dyn std::error::Error,
                "the outbox entry's retry time could not be read; it is tried at the next sync"
            ),
        }
    }

    /// Holds back `room`'s outbox entries for the `retryAfter` of `error`,
    /// when it is a `rateLimited` that carries one: the stream waits out a
    /// short one itself and gives up on a longer one, or after three, and
    /// a later sync must still not send before it (docs/design/binary-live-stream.md
    /// §5.6: "at least `retryAfter` seconds"; bead mimid-xqh1). The wait
    /// is [`crate::provider::held_wait`], from [`Agent::now`].
    fn hold_for_retry_after(&mut self, room: &str, error: &AgentError) {
        let AgentError::Method {
            kind,
            retry_after: Some(retry_after),
            ..
        } = error
        else {
            return;
        };
        if kind != mimid_live::code::RATE_LIMITED {
            return;
        }
        let not_before = self.now() + crate::provider::held_wait(*retry_after);
        self.outbox_not_before.insert(room.to_owned(), not_before);
        self.publish_not_before();
    }

    /// Copies [`Agent::outbox_not_before`]'s times into what a
    /// [`crate::backlog::BacklogReader`] reads, moved from the agent's
    /// clock ([`Agent::now`]) to the runtime's.
    fn publish_not_before(&self) {
        let ahead = self.now() - tokio::time::Instant::now();
        let times = self
            .outbox_not_before
            .iter()
            .map(|(room, at)| (room.clone(), *at - ahead))
            .collect();
        crate::backlog::lock(&self.published).not_before = times;
    }

    /// What is waiting in the outbox and which groups are out of sync or
    /// behind a gap, read under the caller's hold of the agent (module
    /// [`crate::backlog`]; bead mimid-1wgh.138.6). A caller that must not
    /// wait for the agent reads [`Agent::backlog_reader`]'s instead.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the outbox cannot be read.
    pub fn backlog(&self) -> Result<crate::backlog::Backlog, AgentError> {
        let entries = outbox::summary(self.db())
            .map_err(|e| self.dir.database_error("reading the outbox", e))?;
        Ok(crate::backlog::build(
            &entries,
            &self.state,
            &crate::backlog::lock(&self.published),
        ))
    }

    /// A reader of [`Agent::backlog`] that does not need the agent: it
    /// opens a connection of its own for each read and copies what the
    /// agent keeps in memory from what the agent publishes (module
    /// [`crate::backlog`]).
    #[must_use]
    pub fn backlog_reader(&self) -> crate::backlog::BacklogReader {
        crate::backlog::BacklogReader {
            path: self.dir.path().to_path_buf(),
            user: self.me.clone(),
            tenant: self.tenant.clone(),
            published: Arc::clone(&self.published),
        }
    }

    /// Inside a transaction: the hub accepted outbox entry `entry`, the
    /// message with mimi-content `content` in `room`. Its plaintext goes to
    /// the journal as this user's own message, the ids of its stored copies
    /// are kept (findings log F18), and the entry leaves the outbox.
    fn message_accepted(
        &mut self,
        entry: i64,
        room: &str,
        content: &[u8],
        accepted: &Accepted,
    ) -> Result<(), AgentError> {
        match received(content, &self.me, room, accepted.accepted_at) {
            Ok(message) => self.deliver(vec![Event::Sent(Box::new(message))]),
            Err(why) => self.deliver(vec![Event::Problem {
                room: Some(room.to_owned()),
                description: format!("a message this device sent cannot be read back: {why}"),
            }]),
        }
        self.remember_ids(room, &accepted.message_ids);
        self.drop_outbox(entry)
    }

    /// Inside a transaction: the hub accepted the Commit of outbox entry
    /// `entry`, whose stored copies have `ids`. It is merged, its events
    /// journaled, and the entry leaves the outbox. `again` is for an entry
    /// an earlier attempt left: no caller is there to report the new
    /// membership, so a [`Event::MembersChanged`] is journaled too.
    ///
    /// A Commit already merged ([`merged_already`]) only leaves the
    /// outbox. One neither pending nor merged is an error: the group
    /// holds no Commit to merge, and success would leave the device in
    /// the old epoch (bead mimid-hehk.90).
    fn commit_accepted(
        &mut self,
        entry: i64,
        ids: &[String],
        again: bool,
        accepted_at: u64,
    ) -> Result<(), AgentError> {
        let pending = outbox::get(self.db(), entry)
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .ok_or_else(|| AgentError::Invalid(format!("outbox entry {entry} is gone")))?;
        // The hub accepted the invite: the reciprocal grant is owed.
        // This is in the same transaction as the Commit's merge and the
        // outbox removal (decision mimid-1wgh.369).
        self.mark_reciprocal_ready(entry);
        let room = pending.room.as_str();
        let member = self
            .members
            .get_mut(room)
            .ok_or_else(|| AgentError::NoSuchRoom(room.to_owned()))?;
        if merged_already(
            member.has_pending_commit(),
            member.epoch(),
            commit_epoch(&pending.wire),
        ) {
            // Its stored copy, not recognised as this device's, went
            // through `Member::process`, which merged it and journaled
            // its events (bead mimid-hehk.90).
            tracing::info!(
                name: "agent_commit_merged_already",
                room_id = room,
                "the hub accepted a Commit of this device's that its stored copy had merged"
            );
            self.remember_ids(room, ids);
            return self.drop_outbox(entry);
        }
        let metadata = member.component(ROOM_METADATA).map(<[u8]>::to_vec);
        let access = room_access(member);
        member
            .merge_pending_commit(&self.identity)
            .map_err(|e| AgentError::mls("merging this device's Commit", e))?;
        let epoch = member.epoch();
        // As in `incoming_mls`: the secret of the epoch this Commit
        // ended is of no further use (`crate::media`).
        if self
            .media_secrets
            .get(room)
            .is_some_and(|held| held.epoch() != epoch)
        {
            self.media_secrets.remove(room);
        }
        let mut events = removed_events(room, pending.removed, epoch);
        if again {
            events.push(Event::MembersChanged {
                room: room.to_owned(),
                epoch,
                participants: participants(member)?,
                committer: Some(self.me.clone()),
            });
        }
        if member.component(ROOM_METADATA) != metadata.as_deref() {
            events.push(Event::RoomMetadataChanged {
                room: room.to_owned(),
                committer: Some(self.me.clone()),
                accepted_at,
            });
        }
        let (discoverable, open_join) = room_access(member);
        if (discoverable, open_join) != access {
            events.push(Event::RoomAccessChanged {
                room: room.to_owned(),
                discoverable,
                open_join,
                by: Some(self.me.clone()),
                accepted_at,
            });
        }
        self.deliver(events);
        self.remember_ids(room, ids);
        self.drop_outbox(entry)
    }

    /// Inside a transaction: the hub accepted the Room/update of outbox
    /// entry `entry`, whose stored copies have `ids`. A Commit is merged
    /// ([`Agent::commit_accepted`]); after a leave's proposals the room is
    /// being left, or left at once if the user was its last participant;
    /// after an external Commit the room is joined
    /// ([`Agent::joined_externally`]). The entry leaves the outbox.
    /// `accepted_at` is the hub's `accepted_timestamp` (protocol-07 §5.3).
    fn update_accepted(
        &mut self,
        entry: &outbox::Pending,
        ids: &[String],
        again: bool,
        accepted_at: u64,
    ) -> Result<(), AgentError> {
        let room = entry.room.as_str();
        match (entry.kind, &entry.finish) {
            (outbox::Kind::Commit, _) => {
                return self.commit_accepted(entry.id, ids, again, accepted_at);
            }
            (
                outbox::Kind::Proposals,
                Some(
                    finish @ (outbox::Finish::Leave { .. }
                    | outbox::Finish::RemoveOwnClients
                    | outbox::Finish::RemoveThisClient),
                ),
            ) => {
                // A removal of this user's clients needs another user's
                // client to commit it, as a leave by a user who is not
                // the last participant does.
                let alone = matches!(finish, outbox::Finish::Leave { alone: true });
                if let Some(r) = self.state.rooms.get_mut(room)
                    && r.status == RoomStatus::Active
                {
                    r.status = RoomStatus::Leaving;
                    // The user stays in the room on the device that
                    // accepted it, so its record stands (bead
                    // mimid-1wgh.138.25).
                    if *finish != outbox::Finish::RemoveThisClient {
                        self.withdraw(room);
                    }
                    // Bead mimid-1wgh.138.17: what Agent::rejoin_unplugged
                    // asks for.
                    // A declined room is not one to plug back in.
                    if *finish == outbox::Finish::RemoveOwnClients
                        && !self.is_declining(room)
                        && !self.state.unplugged.iter().any(|r| r == room)
                    {
                        self.state.unplugged.push(room.to_owned());
                    }
                    self.commit_waits.remove(room);
                    // The leave is real now, not when a member commits it
                    // (bead mimid-1wgh.198): this device forgets what
                    // would let it follow the group into a later epoch, in
                    // this transaction. It keeps what processing the
                    // Commit that removes it needs (Member::
                    // forget_later_epochs). Not before the hub's answer: a
                    // refused leave leaves the room active, and a device
                    // that had forgotten could no longer follow it. No
                    // Commit of this device's can be pending (OpenMLS
                    // refuses proposals while one is), so the outbox
                    // holds nothing that needs the next epoch.
                    if !alone && let Some(member) = self.members.get_mut(room) {
                        member
                            .forget_later_epochs(&self.identity)
                            .map_err(|e| AgentError::mls("forgetting the later epochs", e))?;
                    }
                    if alone {
                        self.finish_leaving(room)?;
                        // binary-live-stream.md Section 8.1: no member is
                        // left to commit the Remove, so no Commit will
                        // ever show that the account left. Its group is
                        // over for it, and this device unbinds the Chat
                        // after the transaction (bead mimid-1wgh.177.1.20).
                        if !self.state.unbind.iter().any(|r| r == room) {
                            self.state.unbind.push(room.to_owned());
                        }
                        self.deliver(vec![Event::Left {
                            room: room.to_owned(),
                        }]);
                    }
                }
            }
            (
                outbox::Kind::ExternalCommit,
                Some(outbox::Finish::Join {
                    group_id,
                    requested,
                }),
            ) => {
                self.joined_externally(room, group_id)?;
                if *requested {
                    self.deliver(vec![Event::JoinOpenAccepted {
                        room: room.to_owned(),
                    }]);
                }
            }
            // A credential Update proposal: nothing more to record.
            (outbox::Kind::Proposals, _) => {}
            (kind, finish) => {
                return Err(AgentError::Invalid(format!(
                    "outbox entry {} is {kind:?} with {finish:?}",
                    entry.id
                )));
            }
        }
        self.remember_ids(room, ids);
        self.drop_outbox(entry.id)
    }

    /// Inside a transaction: the hub refused the Room/update of outbox
    /// entry `entry`, or it cannot be sent, for `reason`. A Commit is
    /// cleared from its group, and the group an external Commit made is
    /// deleted; the proposals of a refused proposals entry that this
    /// device stored for it are removed from the group, except those
    /// another outbox entry still waits on (bead mimid-hehk.167). No other
    /// member has them, so no Commit would ever cover them, and OpenMLS
    /// refuses to send while one is stored. The entry leaves the outbox.
    /// That group is the one the join made: the external join refuses a
    /// group ID the MLS store holds, and a rejoin deletes its room's old
    /// group first (bead mimid-hehk.122).
    ///
    /// The external Commit of a rejoin ([`Agent::resync`],
    /// [`Agent::recover_gaps`]) replaced the room's old group when it was
    /// queued, so the room is left with none: it is marked out of sync,
    /// and a later rejoin is made from the room's GroupInfo as it is then
    /// (bead mimid-1wgh.138.23; decision mimid-1wgh.368). A refusal that
    /// `lost_race` (`wrongEpoch`: another Commit took the epoch) of a room
    /// behind a gap keeps the gap, and the next sync rejoins it; any other
    /// waits for [`Agent::resync`], with an [`Event::Problem`] saying so,
    /// and the messages the gap lost are reported now. Returns whether the
    /// entry was such a rejoin, whose refusal has been reported here.
    fn update_refused(
        &mut self,
        entry: &outbox::Pending,
        lost_race: bool,
        reason: &str,
    ) -> Result<bool, AgentError> {
        // A wrongEpoch after a lost answer is ambiguous: the hub may
        // have accepted the invite, so its reciprocal grant stays and is
        // retried. Any other refusal was not applied, so its obligation
        // ends with the outbox entry (decision mimid-1wgh.369).
        if lost_race {
            self.mark_reciprocal_ready(entry.id);
        } else {
            self.drop_reciprocal(entry.id);
        }
        let mut rejoin = false;
        match (entry.kind, &entry.finish) {
            (outbox::Kind::Commit, _) => {
                if let Some(member) = self.members.get_mut(&entry.room)
                    && let Err(error) = member.clear_pending_commit(&self.identity)
                {
                    // The group keeps a Commit that will never be sent:
                    // the next one is refused until it is cleared, so
                    // the room stops moving and the log is the only
                    // sign of why (bead mimid-hehk.224).
                    tracing::warn!(
                        name: "agent_pending_commit_not_cleared",
                        room_id = entry.room.as_str(),
                        error = &error as &dyn std::error::Error,
                        "an abandoned Commit was left pending on the group"
                    );
                }
            }
            (outbox::Kind::ExternalCommit, Some(outbox::Finish::Join { group_id, .. })) => {
                // ExternalJoin::member is in the new epoch already.
                let mut epoch = None;
                if let Ok(id) = hex::decode(group_id)
                    && let Ok(member) = Member::load(&self.identity, &id)
                {
                    epoch = Some(member.epoch().saturating_sub(1));
                    forget_group(&self.identity, member, &self.me, Some(&entry.room));
                }
                // Only a rejoin is of a room this device is in: the other
                // joins are of a room it has not joined or has left.
                if self.state.rooms.get(&entry.room).map(|r| r.status) == Some(RoomStatus::Active) {
                    rejoin = true;
                    self.rejoin_refused(&entry.room, epoch, lost_race, reason);
                }
            }
            // A declined invite's room whose leave was refused: this
            // device stops following it, its leaf left in the group
            // (decision mimid-1wgh.358).
            (
                outbox::Kind::Proposals,
                Some(
                    outbox::Finish::Leave { .. }
                    | outbox::Finish::RemoveOwnClients
                    | outbox::Finish::RemoveThisClient,
                ),
            ) if self.is_declining(&entry.room) => {
                self.finish_leaving(&entry.room)?;
            }
            (outbox::Kind::Proposals, _) => {
                self.discard_refused_proposals(entry);
            }
            _ => {}
        }
        self.drop_outbox(entry.id)?;
        Ok(rejoin)
    }

    /// Removes this device's stored proposals of the refused proposals
    /// entry `entry` from its room's group, so that they do not stop the
    /// user's next message (bead mimid-hehk.167; [`Member::
    /// discard_own_proposals`]). A proposal another outbox entry of the
    /// room still carries is left for that entry. Best effort: the
    /// refusal already ends the entry, and a group that cannot be
    /// written is not made to hold up the outbox.
    fn discard_refused_proposals(&mut self, entry: &outbox::Pending) {
        let room = entry.room.as_str();
        let Some(sent) = proposal_wires(entry) else {
            tracing::warn!(
                name: "agent_refused_proposals_unreadable",
                room_id = room,
                "the refused proposals cannot be read; their stored copies are kept"
            );
            return;
        };
        let mut still_pending = Vec::new();
        let entries = match outbox::all(self.db()) {
            Ok(entries) => entries,
            Err(e) => {
                tracing::warn!(
                    name: "agent_refused_proposals_unknown",
                    room_id = room,
                    error = &e as &dyn std::error::Error,
                    "the outbox cannot be read; the refused proposals' stored copies are kept"
                );
                return;
            }
        };
        for other in entries
            .iter()
            .filter(|other| other.id != entry.id && other.room == entry.room)
        {
            if other.kind != outbox::Kind::Proposals {
                continue;
            }
            let Some(wires) = proposal_wires(other) else {
                tracing::warn!(
                    name: "agent_refused_proposals_unreadable",
                    room_id = room,
                    "another outbox entry's proposals cannot be read; the refused proposals' \
                     stored copies are kept"
                );
                return;
            };
            still_pending.extend(wires);
        }
        let Some(member) = self.members.get_mut(room) else {
            return;
        };
        let sent: Vec<&[u8]> = sent.iter().map(Vec::as_slice).collect();
        let still_pending: Vec<&[u8]> = still_pending.iter().map(Vec::as_slice).collect();
        match member.discard_own_proposals(&self.identity, &sent, &still_pending) {
            Ok(0) => {}
            Ok(removed) => tracing::debug!(
                room_id = room,
                count = removed,
                "this device's refused proposals were removed from the group"
            ),
            Err(e) => tracing::warn!(
                name: "agent_refused_proposals_kept",
                room_id = room,
                error = &e as &dyn std::error::Error,
                "this device's refused proposals could not be removed from the group"
            ),
        }
    }

    /// Inside a transaction: the external Commit of a rejoin of `room`,
    /// made from the GroupInfo of `epoch`, was refused for `reason`
    /// ([`Agent::update_refused`]). Its old group was replaced when the
    /// Commit was queued and the new one is deleted, so the room has no
    /// group: it stays active and is marked out of sync, and nothing of
    /// it is read until a rejoin. Never left for this: whether this
    /// device may come back is asked again of the room's GroupInfo by
    /// that rejoin, which leaves the room if the hub refuses it or its
    /// tree no longer holds this device (decision mimid-1wgh.364).
    fn rejoin_refused(&mut self, room: &str, epoch: Option<u64>, lost_race: bool, reason: &str) {
        let retried = lost_race && self.state.gaps.contains_key(room);
        tracing::warn!(
            name: "room_rejoin_refused",
            room_id = room,
            reason,
            retried,
            "the external Commit of a rejoin was refused; the room is out of sync"
        );
        if let Some(member) = self.members.remove(room) {
            forget_group(&self.identity, member, &self.me, Some(room));
        }
        self.media_secrets.remove(room);
        self.leaf_cache.remove(room);
        if let Some(held) = self.state.rooms.get_mut(room) {
            let epoch = epoch
                .or(held.out_of_sync.as_ref().map(|(epoch, _)| *epoch))
                .unwrap_or_default();
            held.out_of_sync = Some((epoch, format!("its rejoin was refused: {reason}")));
            // The refusal is reported here; an automatic retry would be
            // another one, and the room has no group to retry with.
            held.auto_resync = false;
        }
        // A lost race is tried again from the next GroupInfo by the next
        // sync's Agent::recover_gaps, which reports the gap then.
        if retried {
            return;
        }
        let mut events = Vec::new();
        if let Some(gap) = self.state.gaps.remove(room) {
            events.push(Event::MessagesLost {
                room: room.to_owned(),
                from: gap.from,
                to: gap.to,
            });
        }
        events.push(Event::Problem {
            room: Some(room.to_owned()),
            description: format!(
                "this device's rejoin of the room was refused ({reason}); the room is out of \
                 sync, with no group, until resync rejoins it"
            ),
        });
        self.deliver(events);
    }

    /// Inside a transaction: the hub accepted outbox entry `entry`, sent
    /// again by [`Agent::finish_outbox`], and ending it failed with
    /// `error`, rolled back: the group refuses to merge the Commit (it is
    /// out of sync), the room's group is gone (left meanwhile), or the
    /// group an external Commit made does not load. Kept, that entry
    /// would fail every later sync at its first step, every room's
    /// (bead mimid-hehk.130). The entry is given up and the room's group,
    /// kept as it is, is marked out of sync if it is not already
    /// (AGENTS.md: mark the group out of sync and wait).
    ///
    /// A Commit of this device's is the case the room can recover from by
    /// itself: it is dropped without an [`Event::Problem`] and the room is
    /// scheduled for an automatic [`Agent::resync`] ([`RESYNC_RETRY`]);
    /// only a resync that keeps failing is reported (bead
    /// mimid-hehk.272; Mark 2026-12-12). Any other entry is given up with
    /// a Problem. A rejoin's external Commit ends as a refused one
    /// ([`Agent::update_refused`]): its room has no group to mark, and is
    /// marked out of sync with none.
    fn accepted_unfinished(
        &mut self,
        entry: &outbox::Pending,
        error: &AgentError,
    ) -> Result<(), AgentError> {
        // The hub accepted it: even though this device cannot apply it,
        // the reciprocal grant it earned is still owed (decision
        // mimid-1wgh.369).
        self.mark_reciprocal_ready(entry.id);
        let why = format!(
            "the hub accepted it, but this device cannot apply it: {}",
            with_causes(error)
        );
        if entry.kind == outbox::Kind::ExternalCommit {
            if self.update_refused(entry, false, &why)? {
                return Ok(());
            }
        } else if let Some(member) = self.members.get_mut(&entry.room) {
            let epoch = member.epoch();
            if member.out_of_sync().is_none() {
                member.restore_out_of_sync(OutOfSync::new(epoch, why.clone()));
            }
            let mut marked = member
                .out_of_sync()
                .map(|out| (out.epoch, out.reason.clone()));
            if let Some(room) = self.state.rooms.get_mut(&entry.room) {
                if room.out_of_sync.is_none() {
                    room.out_of_sync = Some((epoch, why.clone()));
                }
                if entry.kind == outbox::Kind::Commit {
                    room.auto_resync = true;
                }
                marked = room.out_of_sync.clone();
            }
            if entry.kind == outbox::Kind::Commit
                && let Some((epoch, reason)) = marked
            {
                self.schedule_resync(&entry.room, epoch, reason);
                tracing::warn!(
                    name: "agent_accepted_commit_unfinished",
                    room_id = entry.room,
                    reason = why,
                    "an accepted Commit could not be merged; the room resyncs itself"
                );
                return self.drop_outbox(entry.id);
            }
        }
        self.give_up(entry.id, &entry.room, &why)
    }

    /// Inside a transaction: outbox entry `entry`, other than a
    /// Room/create, is older than the provider's retention, so sending
    /// it again could reach the hub as a new request rather than be
    /// answered from the provider's record (module outbox; bead
    /// mimid-hehk.286). It is given up: a message's
    /// caller is told [`Event::Unsent`] as for a refusal, every entry
    /// gets an [`Event::Problem`], and the room's group is marked out of
    /// sync (AGENTS.md), since whether the hub took it is not known.
    /// The mark waits for the user's resync rather than retrying by
    /// itself: the entry is gone, and an automatic rejoin would hide
    /// that the room's state is not known.
    fn expire_outbox(&mut self, entry: &outbox::Pending) -> Result<(), AgentError> {
        // A sent entry is ambiguous, so its reciprocal grant stays
        // ready; one that was never sent, held behind another entry, is
        // dropped with it (decision mimid-1wgh.369).
        self.settle_reciprocal_after_outbox_loss(entry);
        let what = match entry.kind {
            outbox::Kind::Message => "a message",
            outbox::Kind::Commit => "a Commit",
            outbox::Kind::Proposals => "proposals",
            outbox::Kind::ExternalCommit => "an external Commit",
            outbox::Kind::CreateRoom => "a Room/create",
        };
        let reason = format!(
            "{what} this device queued is older than the provider's retention; \
             sending it again may not be answered from the provider's record"
        );
        tracing::warn!(
            name: "agent_outbox_expired",
            room_id = entry.room,
            kind = ?entry.kind,
            queued_at = entry.queued_at,
            "an outbox entry is past the provider's retention; it is given up and its room \
             marked out of sync"
        );
        if entry.kind == outbox::Kind::Message
            && let Some(content) = &entry.content
            && let Ok(message) = received(content, &self.me, &entry.room, 0)
        {
            self.deliver(vec![Event::Unsent {
                room: entry.room.clone(),
                message_id: message.message_id,
            }]);
        }
        let mut epoch = None;
        if let Some(member) = self.members.get_mut(&entry.room) {
            let at = member.epoch();
            if let Some(stuck) = member.out_of_sync() {
                epoch = Some(stuck.epoch);
            } else {
                member.restore_out_of_sync(OutOfSync::new(at, reason.clone()));
                epoch = Some(at);
            }
        }
        if let Some(room) = self.state.rooms.get_mut(&entry.room) {
            if room.out_of_sync.is_none() {
                room.out_of_sync = Some((
                    epoch.or(room.joined_epoch).unwrap_or_default(),
                    reason.clone(),
                ));
            }
            // The user's resync is the recovery: an automatic one would
            // make a fresh group without saying the entry was lost.
            room.auto_resync = false;
        }
        self.deliver(vec![Event::Problem {
            room: Some(entry.room.clone()),
            description: format!("{reason}; the room is marked out of sync"),
        }]);
        self.drop_outbox(entry.id)
    }

    /// Inside a transaction: outbox entry `entry` of `room` is given up,
    /// with an [`Event::Problem`] saying `why`.
    fn give_up(&mut self, entry: i64, room: &str, why: &str) -> Result<(), AgentError> {
        tracing::warn!(
            name: "agent_outbox_given_up",
            room_id = room,
            reason = why,
            "a message or Commit left by an earlier attempt is given up"
        );
        self.deliver(vec![Event::Problem {
            room: Some(room.to_owned()),
            description: format!("a message or Commit this device sent is given up: {why}"),
        }]);
        self.drop_outbox(entry)
    }

    /// Inside a transaction: gives up a message that was queued behind
    /// an earlier entry (bead mimid-hehk.185), first telling a caller
    /// that recorded it as queued that it will not be sent. The message
    /// ID is computed from the plaintext kept with the entry, as
    /// [`Agent::finish_outbox`] does for one the hub refused.
    fn give_up_deferred(&mut self, entry: &outbox::Pending, why: &str) -> Result<(), AgentError> {
        if let Some(content) = &entry.content
            && let Ok(message) = received(content, &self.me, &entry.room, 0)
        {
            self.deliver(vec![Event::Unsent {
                room: entry.room.clone(),
                message_id: message.message_id,
            }]);
        }
        self.give_up(entry.id, &entry.room, why)
    }

    /// Removes outbox entry `entry`.
    fn drop_outbox(&mut self, entry: i64) -> Result<(), AgentError> {
        outbox::remove(self.db(), entry)
            .map_err(|e| self.dir.database_error("writing the outbox", e))
    }

    /// Keeps the digests of the MLSMessages `request` carries, which this
    /// agent is about to send.
    fn remember_request(&self, request: &UpdateRequest) {
        match &request.bundle {
            HandshakeBundle::Commit {
                proposal_or_commit, ..
            } => self.provider.remember_sent(proposal_or_commit),
            HandshakeBundle::Proposal {
                proposal_or_commit,
                more_proposals,
            } => {
                self.provider.remember_sent(proposal_or_commit);
                for proposal in more_proposals {
                    self.provider.remember_sent(proposal);
                }
            }
        }
    }

    /// Keeps `ids`, the Messages the provider stored for something this
    /// device sent to `room` (findings log F18), so that receiving skips
    /// them in the Chat bound to `room`; the newest
    /// [`MAX_SENT`](crate::provider::MAX_SENT) are kept.
    fn remember_ids(&mut self, room: &str, ids: &[String]) {
        self.state.remember_own_ids(room, ids);
    }

    /// Fails once at `point` if [`Agent::fail_next`] asked for it.
    #[cfg(feature = "fail-points")]
    fn fail_at(&mut self, point: FailPoint) -> Result<(), AgentError> {
        if self.fail_point == Some(point) {
            self.fail_point = None;
            return Err(AgentError::Invalid(format!("fail point: {point:?}")));
        }
        Ok(())
    }

    fn finish_leaving(&mut self, room: &str) -> Result<(), AgentError> {
        // Nothing queued for a room this device leaves can be sent: its
        // group is going away with it. In particular, a Commit left queued
        // by receive's paused path must not be answered after the removal
        // Commit that ends the room (bead mimid-hehk.272). A grant already
        // made is an ordinary Consent record and is not revoked here
        // (decision mimid-1wgh.369). For one still owed, an entry that
        // was sent is ambiguous and stays ready; one never sent takes
        // its obligation with it.
        let entries =
            outbox::all(self.db()).map_err(|e| self.dir.database_error("reading the outbox", e))?;
        for entry in entries.iter().filter(|entry| entry.room == room) {
            self.settle_reciprocal_after_outbox_loss(entry);
        }
        self.state.reciprocal_grants.retain(|_, grant| {
            grant.room != room || grant.state == ReciprocalGrantState::ReadyToGrant
        });
        outbox::remove_room(self.db(), room)
            .map_err(|e| self.dir.database_error("dropping a left room's outbox", e))?;
        self.outbox_not_before.remove(room);
        // The group state is of no more use, and OpenMLS refuses a Welcome
        // back into a group it holds.
        if let Some(member) = self.members.remove(room) {
            forget_group(&self.identity, member, &self.me, Some(room));
        }
        self.media_secrets.remove(room);
        self.leaf_cache.remove(room);
        if let Some(r) = self.state.rooms.get_mut(room) {
            r.status = RoomStatus::Left;
            // No group is left to be out of sync.
            r.out_of_sync = None;
            r.auto_resync = false;
        }
        // A declined room's record of the user's acceptance, if any, is
        // another device's, which is still in it (bead mimid-1wgh.138.25).
        if !self.is_declining(room) {
            self.withdraw(room);
        }
        Ok(())
    }

    /// Handles one FanoutMessage, stored in a Chat bound to `chat_room`
    /// if the server named one. Returns the room whose stored proposals
    /// this agent may have to commit, after a Proposal fanout
    /// ([`Agent::maybe_commit_waiting`]): the caller sends that Commit
    /// outside its transaction.
    fn incoming(
        &mut self,
        fanout: FanoutMessage,
        chat_room: Option<String>,
        events: &mut Vec<Event>,
    ) -> Result<Option<String>, AgentError> {
        match fanout.event {
            FanoutEvent::Application { message, frank } => {
                self.incoming_mls(&message, fanout.timestamp, frank.as_ref(), events)?;
            }
            FanoutEvent::Commit { message, .. } => {
                self.incoming_mls(&message, fanout.timestamp, None, events)?;
            }
            FanoutEvent::Proposal {
                message,
                more_proposals,
            } => {
                self.incoming_mls(&message, fanout.timestamp, None, events)?;
                for proposal in &more_proposals {
                    self.incoming_mls(proposal, fanout.timestamp, None, events)?;
                }
                return Ok(self.deferred_commit.take());
            }
            FanoutEvent::Welcome {
                message,
                ratchet_tree_option,
            } => match encode(&message) {
                // Decision mimid-1wgh.81: the tree is fetched from the hub
                // (Agent::fetch_trees) before the invite is made.
                Ok(welcome)
                    if ratchet_tree_option.representation()
                        == RatchetTreeRepresentation::DistributionService =>
                {
                    self.await_tree(welcome, chat_room, events);
                }
                Ok(welcome) => self.add_invite(
                    welcome,
                    ratchet_tree_option.ratchet_tree().map(<[u8]>::to_vec),
                    chat_room,
                    events,
                ),
                Err(e) => events.push(Event::Problem {
                    room: None,
                    description: format!("a Welcome: {}", with_causes(&e)),
                }),
            },
        }
        Ok(None)
    }

    /// Keeps `welcome`, which came without its ratchet tree, and the
    /// `roomId` of its Chat, for [`Agent::fetch_trees`], unless it is known
    /// already.
    fn await_tree(&mut self, welcome: Vec<u8>, chat_room: Option<String>, events: &mut Vec<Event>) {
        if self
            .state
            .knows_welcome(&crate::state::welcome_digest(&welcome))
        {
            return;
        }
        let evicted = if self.state.invites_full() {
            let Some(evicted) = self.evict_invite(events) else {
                events.push(invites_full_problem(chat_room));
                return;
            };
            Some(evicted)
        } else {
            None
        };
        let group = self.welcome_group_hex(&welcome);
        let key_package_not_after = self.welcome_key_package_not_after(&welcome);
        self.state.await_tree(welcome, chat_room, group);
        if let Some(awaiting) = self.state.awaiting.last_mut() {
            awaiting.key_package_not_after = key_package_not_after;
        }
        if let Some(evicted) = evicted {
            self.drop_held_of_welcome(evicted.as_deref());
        }
    }

    /// The last second at which the KeyPackage `welcome` (an MLSMessage)
    /// names for this device may be added (RFC 9420 §7.2), from the
    /// KeyPackages the identity holds. A Welcome names the KeyPackages
    /// of all its recipients; this device's is the one whose reference is
    /// among the Welcome's `new_member` refs. The greatest `not_after`
    /// is used when more than one is this device's, so no valid one is
    /// dropped early. `None` if the Welcome does not decode or no such
    /// KeyPackage is held any more.
    fn welcome_key_package_not_after(&self, welcome: &[u8]) -> Option<u64> {
        let bare = welcome.strip_prefix(&WELCOME_HEADER)?;
        let welcome = Welcome::tls_deserialize_exact(bare).ok()?;
        let refs = welcome.new_member_refs();
        self.identity
            .store()
            .key_packages()
            .ok()?
            .iter()
            .filter(|held| refs.contains(&held.reference))
            .map(|held| held.not_after)
            .max()
    }

    /// With [`MAX_PENDING_INVITES`] kept, makes room for a new Welcome:
    /// the oldest Welcome waiting for its tree, else the oldest pending
    /// invite whose inviter is not a contact, is no longer kept, its
    /// Welcome is not taken again, and an [`Event::Problem`] in `events`
    /// says which (Mark 2026-12-12 on bead mimid-hehk.274; bead
    /// mimid-hehk.318). Returns its Welcome (`Some(None)` when it could
    /// not be read from its row), whose held messages the
    /// caller drops ([`Agent::drop_held_of_welcome`]) once the new
    /// Welcome is kept, so that one for the same group keeps them; all of
    /// it lands in the caller's save. `None` when every pending invite is
    /// a contact's: a contact's invite is never evicted, and the new one
    /// is refused instead.
    ///
    /// A contact is anyone the user has ever shared a room with (Mark
    /// 2026-12-13, bead mimid-hehk.324): a user in the participant list
    /// of a room this device is in, the user included, or one given to
    /// [`Agent::set_contacts`], as the Welcome's verified signer names
    /// them ([`Member::welcome_details`]). An inviter that cannot be read
    /// (a Welcome that does not stage) is no contact.
    ///
    /// [`MAX_PENDING_INVITES`]: crate::state::MAX_PENDING_INVITES
    // ponytail: a Welcome waiting for its tree goes first, since its
    // inviter cannot be read until the tree comes, and one still waiting
    // is one whose hub has not answered; a contact's tree-less Welcome
    // in the same delivery can go that way. Naming its inviter needs the
    // tree. Reading the inviters stages each pending Welcome once, kept
    // for `invite_details`.
    fn evict_invite(&mut self, events: &mut Vec<Event>) -> Option<Option<Vec<u8>>> {
        if let Some(oldest) = self.state.awaiting.first() {
            let welcome = crate::state::awaiting_welcome(self.db(), oldest)
                .ok()
                .flatten();
            let evicted = self.state.awaiting.remove(0);
            self.report_eviction(
                "a Welcome waiting for its ratchet tree".to_owned(),
                evicted.room,
                events,
            );
            self.state.consume_welcome(evicted.digest);
            return Some(welcome);
        }
        let mut contacts: BTreeSet<String> = self
            .state
            .rooms
            .keys()
            .filter(|room| !self.is_declining(room))
            .filter_map(|room| self.participants(room).ok())
            .flatten()
            .map(|user| normalized_uri(&user).into_owned())
            .collect();
        contacts.extend(self.contacts.iter().cloned());
        let mut numbers: Vec<u64> = self.state.invites.iter().map(|i| i.number).collect();
        numbers.sort_unstable();
        let (number, inviter) = numbers.into_iter().find_map(|number| {
            let inviter = self.staged_inviter(number);
            let contact = inviter
                .as_deref()
                .is_some_and(|user| contacts.contains(normalized_uri(user).as_ref()));
            (!contact).then_some((number, inviter))
        })?;
        let index = self.state.invites.iter().position(|i| i.number == number)?;
        let welcome = self
            .invite_material(number)
            .ok()
            .map(|(welcome, _)| welcome);
        let evicted = self.state.invites.remove(index);
        self.staged_invites.remove(&number);
        let from = inviter.map_or_else(String::new, |user| format!(" from {user}"));
        self.report_eviction(format!("invite {number}{from}"), evicted.room, events);
        self.state.consume_welcome(evicted.digest);
        Some(welcome)
    }

    /// Logs and puts in `events` the [`Event::Problem`] of `what`, evicted
    /// by [`Agent::evict_invite`], in `room`, its Chat.
    fn report_eviction(&self, what: String, room: Option<String>, events: &mut Vec<Event>) {
        tracing::warn!(
            name: "agent_invite_evicted",
            limit = crate::state::MAX_PENDING_INVITES,
            evicted = %what,
            "a pending invite from a non-contact was dropped to keep a new one"
        );
        events.push(Event::Problem {
            room,
            description: format!(
                "{what} was dropped to make room for a new invite: {} pending invites are \
                 kept at most, and it was the oldest from someone you have shared no room with",
                crate::state::MAX_PENDING_INVITES
            ),
        });
    }

    /// The inviter of pending invite `number`, as [`Agent::invite_details`]
    /// reads it, from its kept staging or from one done here and kept;
    /// `None` if the Welcome does not stage.
    fn staged_inviter(&mut self, number: u64) -> Option<String> {
        let has_ratchet_tree = self
            .state
            .invites
            .iter()
            .find(|i| i.number == number)?
            .ratchet_tree
            .is_some();
        let cached = self
            .staged_invites
            .get(&number)
            .filter(|staged| staged.has_ratchet_tree == has_ratchet_tree);
        let details = match cached {
            Some(staged) => staged.details.clone(),
            None => {
                let (welcome, tree) = self.invite_material(number).ok()?;
                let details =
                    Member::welcome_details(&self.identity, &welcome, tree.as_deref()).ok()?;
                self.staged_invites.insert(
                    number,
                    StagedInvite {
                        has_ratchet_tree,
                        details: details.clone(),
                    },
                );
                details
            }
        };
        Some(String::from_utf8_lossy(&details.sender).into_owned())
    }

    /// For each Welcome that came with the RatchetTreeOption
    /// `distributionService` (decision mimid-1wgh.81): fetches the room's
    /// GroupInfo and ratchet tree from its hub with a groupInfo request
    /// signed with this device's leaf key, which the hub answers because
    /// the Commit that made the leaf is merged (`group_info.rs` step 4 of
    /// mimid-server's hub), and makes the Welcome an invite with that tree,
    /// with an [`Event::InviteArrived`]. A Welcome whose fetch may pass
    /// later (no answer, or one whose [`AgentError::request_outcome`] is
    /// not [`RequestOutcome::Refused`]) waits for a later
    /// [`Agent::receive`], backed off per Welcome ([`TREE_FETCH_RETRY`]);
    /// one that cannot be used becomes an [`Event::Problem`] and is
    /// dropped. Once the KeyPackage it was encrypted to is past its
    /// `not_after` it is dropped the same way, so it cannot hold a
    /// pending-invite slot for good (bead mimid-hehk.286).
    async fn fetch_trees(&mut self) -> Result<(), AgentError> {
        let waiting = self.state.awaiting.clone();
        for awaiting in waiting {
            let chat_room = awaiting.room.clone();
            let welcome = crate::state::awaiting_welcome(self.db(), &awaiting).map_err(|e| {
                self.dir
                    .database_error("reading a Welcome waiting for its tree", e)
            })?;
            let now_ms = self.wall_now_ms();
            // A state saved before bead mimid-hehk.286 has no expiry:
            // learn it while the KeyPackage is still held.
            let mut key_package_not_after = awaiting.key_package_not_after;
            if key_package_not_after.is_none()
                && let Some(welcome) = &welcome
            {
                key_package_not_after = self.welcome_key_package_not_after(welcome);
                if key_package_not_after.is_some()
                    && let Some(kept) = self
                        .state
                        .awaiting
                        .iter_mut()
                        .find(|a| a.number == awaiting.number)
                {
                    kept.key_package_not_after = key_package_not_after;
                    self.save_now().await?;
                }
            }
            // RFC 9420 §7.2: the lifetime includes its not_after second.
            if let Some(not_after) = key_package_not_after
                && now_ms / 1000 > not_after
            {
                tracing::warn!(
                    name: "agent_tree_fetch_expired",
                    user = %self.me,
                    room_id = chat_room.as_deref(),
                    not_after,
                    "the KeyPackage a Welcome waiting for its ratchet tree used is past \
                     not_after; the Welcome is dropped"
                );
                let events = vec![Event::Problem {
                    room: chat_room.clone(),
                    description: format!(
                        "a Welcome waiting for its ratchet tree was dropped: its KeyPackage's \
                         not_after ({not_after}) has passed"
                    ),
                }];
                self.state.awaiting.retain(|a| a.number != awaiting.number);
                self.state.consume_welcome(awaiting.digest);
                if !self
                    .state
                    .invites
                    .iter()
                    .any(|i| i.digest == awaiting.digest)
                {
                    self.drop_held_of_welcome(welcome.as_deref());
                }
                self.deliver(events);
                self.save_now().await?;
                continue;
            }
            // A failure backs the fetch off; the next try is kept in the
            // state, so a restart does not begin it again.
            if awaiting.retry_at > now_ms {
                tracing::debug!(
                    room_id = chat_room.as_deref(),
                    retry_at = awaiting.retry_at,
                    "a Welcome's ratchet tree is fetched after its backoff"
                );
                continue;
            }
            let fetched = match &welcome {
                Some(welcome) => self.fetch_tree(welcome, chat_room.as_deref()).await,
                None => Err((
                    AgentError::Invalid("a stored Welcome is not in its row".to_owned()),
                    false,
                )),
            };
            let mut events = Vec::new();
            match (fetched, &welcome) {
                (Ok(tree), Some(welcome)) => {
                    let number = self.state.push_invite(
                        welcome.clone(),
                        Some(tree.to_vec()),
                        chat_room,
                        awaiting.group.clone(),
                    );
                    events.push(Event::InviteArrived { number });
                }
                (Ok(_), None) => unreachable!("no tree is fetched without a Welcome"),
                (Err((error, true)), _) => {
                    let failures = awaiting.failures.saturating_add(1);
                    let wait = TREE_FETCH_RETRY.delay(failures, None);
                    let retry_at = self
                        .wall_now_ms()
                        .saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
                    if let Some(kept) = self
                        .state
                        .awaiting
                        .iter_mut()
                        .find(|a| a.number == awaiting.number)
                    {
                        kept.failures = failures;
                        kept.retry_at = retry_at;
                    }
                    tracing::info!(
                        name: "agent_tree_fetch_deferred",
                        user = %self.me,
                        room_id = chat_room.as_deref(),
                        error = &error as &dyn std::error::Error,
                        failures,
                        retry_in_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                        "the ratchet tree of a Welcome could not be fetched; trying again later"
                    );
                    self.save_now().await?;
                    continue;
                }
                (Err((error, false)), _) => {
                    tracing::warn!(
                        name: "agent_tree_fetch_failed",
                        user = %self.me,
                        room_id = chat_room.as_deref(),
                        error = &error as &dyn std::error::Error,
                        "the ratchet tree of a Welcome could not be fetched; the Welcome is dropped"
                    );
                    events.push(Event::Problem {
                        room: None,
                        description: format!(
                            "a Welcome came without its ratchet tree, and the tree \
                             could not be fetched from the room's hub: {}",
                            with_causes(&error)
                        ),
                    });
                }
            }
            self.state.awaiting.retain(|a| a.number != awaiting.number);
            if !self
                .state
                .invites
                .iter()
                .any(|i| i.digest == awaiting.digest)
            {
                self.drop_held_of_welcome(welcome.as_deref());
            }
            self.deliver(events);
            self.save_now().await?;
        }
        Ok(())
    }

    /// The ratchet tree for `welcome` (decision mimid-1wgh.81), stored in
    /// a Chat bound to `chat_room` if the server named one, or the error
    /// and whether it may pass if asked again ([`Agent::fetch_trees`]).
    ///
    /// `&mut self`, though it changes nothing: the agent is not `Sync`, so
    /// only a unique borrow may be held across the request's await.
    async fn fetch_tree(
        &mut self,
        welcome: &[u8],
        chat_room: Option<&str>,
    ) -> Result<Vec<u8>, (AgentError, bool)> {
        let never = |e: AgentError| (e, false);
        let group = Member::welcome_group(&self.identity, welcome)
            .map_err(|e| never(AgentError::mls("reading the Welcome", e)))?;
        let room = room_of_group(
            &group.group_id,
            group.components.get(&ROOM_METADATA).map(Vec::as_slice),
            chat_room,
        )
        .ok_or_else(|| never(AgentError::Invalid("the group has no room URI".to_owned())))?;
        // Signed with the identity's key, which is the new leaf's: that is
        // what entitles this device to the tree.
        let Opened { tbe, .. } = self
            .fetch_group_info(&room, RequestKey::Identity)
            .await
            .map_err(|failure| match failure {
                // Only a definite refusal drops the Welcome here: no
                // answer, `serverFail`, `serverUnavailable`,
                // `rateLimited` and `unauthorized` may pass later
                // (decision mimid-1wgh.349; bead mimid-hehk.116). They
                // are backed off per Welcome, and past the KeyPackage's
                // not_after the Welcome is dropped (bead
                // mimid-hehk.286).
                FetchFailure::Provider(e) => {
                    let passing = e.request_outcome() != RequestOutcome::Refused;
                    (e, passing)
                }
                other => never(other.into_error()),
            })?;
        // The tree must be the one of the Welcome's group and epoch; the
        // join checks it against the Welcome's tree hash in any case.
        let group_info = encode(&tbe.group_info).map_err(never)?;
        if group_info_group_id(&group_info).map_err(never)? != group.group_id {
            return Err(never(AgentError::malformed(
                "GroupInfo/fetch",
                "the GroupInfo is for another group",
            )));
        }
        let epoch = group_info_epoch(&group_info).map_err(never)?;
        if epoch != group.epoch {
            return Err(never(AgentError::Invalid(format!(
                "{room} is at epoch {epoch}, past the Welcome's epoch {}; \
                 the Welcome cannot be used, and an invite has to be sent again",
                group.epoch
            ))));
        }
        tbe.ratchet_tree_option
            .ratchet_tree()
            .map(<[u8]>::to_vec)
            .ok_or_else(|| {
                never(AgentError::malformed(
                    "GroupInfo/fetch",
                    "the response does not carry the full ratchet tree",
                ))
            })
    }

    /// Asks `room`'s hub for its GroupInfo and ratchet tree (protocol-07
    /// §5.6), through this agent's provider, with a fresh HPKE key and the
    /// request signed with `key`, and checks the answer
    /// ([`crate::lookup`]): what [`Agent::join_external`],
    /// [`Agent::fetch_tree`] and [`Agent::room_details`] share. The
    /// failure says where it failed, for each caller to judge.
    ///
    /// `&mut self`, though it changes nothing: the agent is not `Sync`, so
    /// only a unique borrow may be held across the request's await.
    async fn fetch_group_info(
        &mut self,
        room: &str,
        key: RequestKey,
    ) -> Result<Opened, FetchFailure> {
        let (hpke_key, hpke_public) = mimi_mls::label::HpkePrivateKey::generate()
            .map_err(|e| FetchFailure::Request(AgentError::mls("the groupInfoPublicKey", e)))?;
        let request = match key {
            RequestKey::Fresh => {
                let pair = mimi_mls::label::SignatureKeyPair::generate()
                    .map_err(|e| FetchFailure::Request(AgentError::mls("the request key", e)))?;
                group_info_request(&self.me, &hpke_public, &pair)
            }
            RequestKey::Identity => group_info_request(&self.me, &hpke_public, &self.identity),
        }
        .map_err(FetchFailure::Request)?;
        let response = self
            .provider
            .group_info(room, &request)
            .await
            .map_err(FetchFailure::Provider)?;
        crate::lookup::open_response(room, &hpke_key, &response)
    }

    /// Looks `room` up without joining it (docs/design/room-catalogue.md
    /// §5; bead mimid-7n7n.41.5): asks its hub for the GroupInfo and
    /// ratchet tree (protocol-07 §5.6) as a join would, with a fresh
    /// signature key, and reads what they say of the room once they are
    /// verified ([`crate::lookup`]). Nothing is joined or kept, and no
    /// group state is made.
    ///
    /// The request tells this user's provider and the room's hub that
    /// this user asked about the room (the note's §5.2), so it is for an
    /// explicit request of the user's, naming this one room, and nothing
    /// else (decision mimid-1wgh.314).
    ///
    /// # Errors
    ///
    /// [`AgentError::NotReached`] without the provider; the provider's
    /// errors, other than the refusals [`RoomLookup::Refused`] reports;
    /// and [`AgentError::Malformed`], [`AgentError::Mls`] or
    /// [`AgentError::Encoding`] for an answer that fails a check (a
    /// hostile or broken hub).
    #[tracing::instrument(
        level = "debug",
        name = "agent_room_details",
        skip_all,
        fields(room_id = room)
    )]
    pub async fn room_details(&mut self, room: &str) -> Result<RoomLookup, AgentError> {
        self.require_provider("looking a room up")?;
        let opened = match self.fetch_group_info(room, RequestKey::Fresh).await {
            Ok(opened) => opened,
            Err(failure) => {
                return match crate::lookup::refusal(&failure) {
                    Some(refusal) => Ok(RoomLookup::Refused(refusal)),
                    None => Err(failure.into_error()),
                };
            }
        };
        crate::lookup::details_of(room, &opened).map(|details| RoomLookup::Room(Box::new(details)))
    }

    /// The MLS group ID (hex) `welcome` names, unverified
    /// ([`Member::welcome_group`]), for [`crate::state::Invite::group`];
    /// `None` if this device cannot open it.
    fn welcome_group_hex(&self, welcome: &[u8]) -> Option<String> {
        Member::welcome_group(&self.identity, welcome)
            .ok()
            .map(|group| hex::encode(group.group_id))
    }

    /// Reads [`crate::state::Invite::group`] for each pending invite and
    /// Welcome waiting for its tree a state saved before bead
    /// mimid-hehk.325 keeps without it, or whose Welcome could not be
    /// opened before, so that [`crate::state::State::trim_held`] gives
    /// its group a share.
    fn learn_welcome_groups(&mut self) {
        for index in 0..self.state.invites.len() {
            let invite = &self.state.invites[index];
            if invite.group.is_none()
                && let Ok((welcome, _)) = self.invite_material(invite.number)
            {
                self.state.invites[index].group = self.welcome_group_hex(&welcome);
            }
        }
        for index in 0..self.state.awaiting.len() {
            let awaiting = &self.state.awaiting[index];
            if awaiting.group.is_none()
                && let Ok(Some(welcome)) = crate::state::awaiting_welcome(self.db(), awaiting)
            {
                self.state.awaiting[index].group = self.welcome_group_hex(&welcome);
            }
        }
    }

    fn add_invite(
        &mut self,
        welcome: Vec<u8>,
        tree: Option<Vec<u8>>,
        chat_room: Option<String>,
        events: &mut Vec<Event>,
    ) {
        let digest = crate::state::welcome_digest(&welcome);
        if let Some(existing) = self.state.invites.iter_mut().find(|i| i.digest == digest) {
            if existing.ratchet_tree.is_none() {
                existing.ratchet_tree = tree.map(crate::state::Octets::Unsaved);
            }
            if existing.room.is_none() {
                existing.room = chat_room;
            }
            return;
        }
        if self.state.knows_welcome(&digest) {
            return;
        }
        let evicted = if self.state.invites_full() {
            let Some(evicted) = self.evict_invite(events) else {
                events.push(invites_full_problem(chat_room));
                return;
            };
            Some(evicted)
        } else {
            None
        };
        let group = self.welcome_group_hex(&welcome);
        let number = self.state.push_invite(welcome, tree, chat_room, group);
        events.push(Event::InviteArrived { number });
        if let Some(evicted) = evicted {
            self.drop_held_of_welcome(evicted.as_deref());
        }
    }

    fn incoming_mls(
        &mut self,
        message: &MLSMessage,
        accepted_at: u64,
        frank: Option<&Frank>,
        events: &mut Vec<Event>,
    ) -> Result<(), AgentError> {
        // The room of the group; for a group not known yet whose ID is not a
        // room URI (a Room/create room still to be joined), `group:<hex>`,
        // so the message is held and replayed at the join.
        let Some(room) = message.group_id().map(|g| self.state.held_room(g)) else {
            events.push(Event::Problem {
                room: None,
                description: "an MLS message that is not for a group".to_owned(),
            });
            return Ok(());
        };
        let bytes = match encode(message) {
            Ok(b) => b,
            Err(e) => {
                events.push(Event::Problem {
                    room: Some(room),
                    description: with_causes(&e),
                });
                return Ok(());
            }
        };
        match self.state.rooms.get(&room).map(|r| r.status) {
            None => {
                let frank = match frank.map(encode).transpose() {
                    Ok(frank) => frank,
                    Err(e) => {
                        events.push(Event::Problem {
                            room: Some(room),
                            description: with_causes(&e),
                        });
                        return Ok(());
                    }
                };
                self.state.hold(Held::new(room, accepted_at, bytes, frank));
                return Ok(());
            }
            Some(RoomStatus::Left) => return Ok(()),
            Some(_) => {}
        }
        // Decision mimid-1wgh.61 item 6: from before this device joined,
        // by external Commit or by Welcome (decision mimid-1wgh.181).
        if let (Some(joined), Some(epoch)) = (
            self.state.rooms.get(&room).and_then(|r| r.joined_epoch),
            message.epoch(),
        ) && epoch < joined
        {
            tracing::debug!(
                epoch,
                joined,
                "skipping a message from before this device joined the room"
            );
            return Ok(());
        }
        let Some(member) = self.members.get_mut(&room) else {
            return Ok(());
        };
        // Decision mimid-1wgh.83: a message of a later epoch than the
        // group's means Commits were missed, deleted at the provider; the
        // room waits for a rejoin (Agent::recover_gaps), and nothing of it
        // is taken in until then. A group out of sync waits as it is
        // (decision mimid-1wgh.4.61): its Commit is there but failed.
        let behind = message.epoch().is_some_and(|epoch| epoch > member.epoch())
            && member.out_of_sync().is_none();
        if behind || self.state.gaps.contains_key(&room) {
            let from = self.state.last_seen.get(&room).copied();
            let gap = self
                .state
                .gaps
                .entry(room.clone())
                .or_insert(crate::state::Gap {
                    from,
                    to: accepted_at,
                });
            gap.to = gap.to.max(accepted_at);
            log_room_gap(&self.me, &room, message.epoch());
            return Ok(());
        }
        self.state.last_seen.insert(room.clone(), accepted_at);
        // The leaves before a Commit, to name the clients it removes, and
        // its room metadata, to tell whether it changed.
        // And its access (decision mimid-1wgh.328).
        let (before, metadata_before, access_before) =
            if message.content_type() == Some(ContentType::Commit) {
                (
                    leaf_users(member),
                    member.component(ROOM_METADATA).map(<[u8]>::to_vec),
                    room_access(member),
                )
            } else {
                (Vec::new(), None, (false, false))
            };
        let own_leaf = member.own_leaf_index();
        let result = member.process(&self.identity, &bytes, apply_commit_op);
        let out_of_sync = member.out_of_sync().map(|o| (o.epoch, o.reason.clone()));
        if let Some(r) = self.state.rooms.get_mut(&room) {
            r.out_of_sync = out_of_sync;
        }
        // A Commit moves the epoch, and leaves a secret of an epoch that
        // is over (`crate::media`). The current epoch's is kept:
        // mls-extensions-11 §4.4 cannot be asked for it twice.
        let epoch_now = member.epoch();
        if self
            .media_secrets
            .get(&room)
            .is_some_and(|held| held.epoch() != epoch_now)
        {
            self.media_secrets.remove(&room);
        }
        match result {
            Ok(Incoming::Application {
                sender: sender_leaf,
                sender_identity,
                data,
                safe_aad,
                ..
            }) => {
                let sender = String::from_utf8_lossy(&sender_identity).into_owned();
                // The sending leaf in the epoch the message was decrypted
                // in: an application message moves no epoch, and the
                // group decrypts none of an earlier one.
                let (sender_key, sender_binding) = self
                    .sender_of(&room, sender_leaf)
                    .map_or((Vec::new(), None), |(key, binding)| (key, Some(binding)));
                // docs/design/peer-posture.md §4; decision mimid-1wgh.371.
                let domain = frank::uri_domain(&sender)
                    .map(str::to_ascii_lowercase)
                    .unwrap_or_default();
                let posture = self.peers.unfranked(&domain);
                let allow_unfranked = posture.accepted;
                let Some(member) = self.members.get(&room) else {
                    return Ok(());
                };
                let franked_room = frank::requires_frank(member);
                let checked =
                    received(&data, &sender, &room, accepted_at).and_then(|mut message| {
                        message.sender_key = sender_key;
                        message.sender_binding = sender_binding;
                        // protocol-07 §5.4.1.3; mimi-protocol#159 (bead
                        // mimid-1wgh.13.6).
                        message.frank = frank::check(&frank::Received {
                            member,
                            room: &room,
                            sender: &sender,
                            data: &data,
                            content: &message.content,
                            safe_aad: &safe_aad,
                            frank,
                            accepted_at,
                            allow_unfranked,
                        })?;
                        Ok(message)
                    });
                let unfranked = match &checked {
                    Ok(message) => franked_room && message.frank.is_none(),
                    Err(description) => description == frank::NO_FRANK,
                };
                if !domain.is_empty() {
                    let connection = self.identity.store().connection();
                    if checked
                        .as_ref()
                        .is_ok_and(|message| message.frank.is_some())
                    {
                        self.peers.pin(connection, &domain);
                    }
                    if unfranked {
                        self.peers.observe(
                            connection,
                            &domain,
                            mimid_telemetry::peer_deviation::Kind::UnfrankedInFrankedRoom,
                            posture.class,
                            &room,
                        );
                    }
                }
                match checked {
                    Ok(message) => events.push(Event::Message(Box::new(message))),
                    Err(description) => events.push(Event::Problem {
                        room: Some(room),
                        description,
                    }),
                }
            }
            Ok(Incoming::Proposal { sender }) => {
                let name = self.leaf_user(&room, sender);
                events.push(Event::Proposal {
                    room: room.clone(),
                    sender: name,
                });
                if matches!(sender, Sender::Member(_) | Sender::External(_)) {
                    // The proposals a member sends here are a §3.5 leave
                    // (its Removes and participant-list update) or an
                    // Update carrying a new did_webvh credential it could
                    // not commit (bead mimid-1wgh.4.81.28); the hub's are
                    // an operator's removal or room-policy-04 §5's cascade
                    // (decision mimid-1wgh.111). Either way the first
                    // eligible member commits them, once the
                    // FanoutMessage's proposals are all stored or at the
                    // end of the poll (decision mimid-1wgh.214).
                    self.deferred_commit = Some(room);
                }
            }
            Ok(Incoming::Commit(summary)) => {
                // Bead mimid-4lp4.4: other clients removed for lacking
                // AppDataUpdate; this device's own removal is Event::Left.
                let removed: Vec<u32> = summary
                    .removed_without_app_data_update
                    .iter()
                    .copied()
                    .filter(|leaf| *leaf != own_leaf)
                    .collect();
                events.extend(removed_events(
                    &room,
                    users_of(&before, &removed),
                    summary.epoch,
                ));
                // binary-live-stream.md Section 8.1: the Commit removed
                // the last of the account's clients, so this device
                // unbinds the account's Chat, after the transaction.
                if !account_remains(&self.me, &before, &summary)
                    && !self.state.unbind.contains(&room)
                {
                    self.state.unbind.push(room.clone());
                }
                if summary.self_removed {
                    self.finish_leaving(&room)?;
                    events.push(Event::Left { room });
                } else {
                    let participants = self
                        .members
                        .get(&room)
                        .map(participants)
                        .transpose()
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    let alerts = self.check_contacts(&room);
                    let committer = summary
                        .committer_identity
                        .filter(|identity| !identity.is_empty())
                        .map(|identity| String::from_utf8_lossy(&identity).into_owned());
                    let metadata_changed = self
                        .members
                        .get(&room)
                        .is_some_and(|m| m.component(ROOM_METADATA) != metadata_before.as_deref());
                    let access = self
                        .members
                        .get(&room)
                        .map(room_access)
                        .filter(|access| *access != access_before);
                    events.push(Event::MembersChanged {
                        room: room.clone(),
                        epoch: summary.epoch,
                        participants,
                        committer: committer.clone(),
                    });
                    if metadata_changed {
                        events.push(Event::RoomMetadataChanged {
                            room: room.clone(),
                            committer: committer.clone(),
                            accepted_at,
                        });
                    }
                    if let Some((discoverable, open_join)) = access {
                        events.push(Event::RoomAccessChanged {
                            room,
                            discoverable,
                            open_join,
                            by: committer,
                            accepted_at,
                        });
                    }
                    events.extend(alerts);
                }
            }
            Ok(_) => {}
            Err(e) => events.push(Event::Problem {
                room: Some(room),
                description: format!("cannot process a message: {}", with_causes(&e)),
            }),
        }
        Ok(())
    }

    fn leaf_user(&self, room: &str, sender: Sender) -> Option<String> {
        let Sender::Member(leaf) = sender else {
            return None;
        };
        self.members.get(room).and_then(|m| {
            m.members()
                .into_iter()
                .find(|(l, _)| *l == leaf)
                .map(|(_, id)| String::from_utf8_lossy(&id).into_owned())
        })
    }

    /// Commits `room`'s stored proposals from another member or the hub at
    /// once if this device is the first eligible committer
    /// ([`commit_rank`]); a later one waits for [`Agent::commit_overdue`]
    /// (decision mimid-1wgh.214).
    async fn maybe_commit_waiting(&mut self, room: &str, events: &mut Vec<Event>) {
        if let Some((0, eligible)) = self.waiting_rank(room) {
            self.commit_waiting(room, eligible, events).await;
        }
    }

    /// Commits the stored proposals of each room whose turn has come for
    /// this device: the proposals have waited its rank times
    /// [`LEAVE_COMMIT_STAGGER`] since it first saw them in this epoch, and
    /// nobody has committed them (decision mimid-1wgh.214). The wait is
    /// kept in memory and starts again after a restart.
    async fn commit_overdue(&mut self, events: &mut Vec<Event>) {
        let rooms: Vec<String> = self.members.keys().cloned().collect();
        let now = std::time::Instant::now();
        for room in rooms {
            let (Some((rank, eligible)), Some(epoch)) = (
                self.waiting_rank(&room),
                self.members.get(&room).map(Member::epoch),
            ) else {
                self.commit_waits.remove(&room);
                continue;
            };
            let stagger = self.leave_commit_stagger;
            let wait = self
                .commit_waits
                .entry(room.clone())
                .and_modify(|wait| {
                    if wait.epoch != epoch {
                        *wait = CommitWait::new(epoch, now, stagger, rank);
                    }
                })
                .or_insert_with(|| CommitWait::new(epoch, now, stagger, rank));
            if now >= wait.due {
                self.commit_waiting(&room, eligible, events).await;
            }
        }
        let members = &self.members;
        self.commit_waits
            .retain(|room, _| members.contains_key(room));
    }

    /// This device's rank among the eligible committers of `room`'s stored
    /// proposals and how many there are ([`commit_rank`]); `None` when it
    /// is not to commit them: no proposals, not eligible, the room not
    /// active (a member whose leave is accepted never commits again; bead
    /// mimid-1wgh.198), the group out of sync, or an update of this
    /// device's for the room still in the outbox.
    fn waiting_rank(&self, room: &str) -> Option<(usize, usize)> {
        if self.state.rooms.get(room).map(|r| r.status) != Some(RoomStatus::Active) {
            return None;
        }
        let member = self.members.get(room)?;
        if member.out_of_sync().is_some() {
            return None;
        }
        let rank = commit_rank(member)?;
        let queued = outbox::all(self.db())
            .map(|entries| entries.iter().any(|entry| entry.room == room))
            .unwrap_or(true);
        (!queued).then_some(rank)
    }

    /// Commits `room`'s stored proposals by reference, adding nothing of
    /// its own (a hub may count a change of the committer's as a second
    /// change). After a failure this device waits a full round, `eligible`
    /// times the stagger, before it tries again.
    async fn commit_waiting(&mut self, room: &str, eligible: usize, events: &mut Vec<Event>) {
        let epoch = self.members.get(room).map_or(0, Member::epoch);
        match self.commit(room, &[], &[], &[], "leave").await {
            Ok(()) => {
                self.commit_waits.remove(room);
                let participants = self
                    .members
                    .get(room)
                    .map(participants)
                    .transpose()
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let epoch = self.members.get(room).map_or(0, Member::epoch);
                events.push(Event::MembersChanged {
                    room: room.to_owned(),
                    epoch,
                    participants,
                    committer: Some(self.me.clone()),
                });
            }
            Err(e) => {
                self.commit_waits.insert(
                    room.to_owned(),
                    CommitWait::new(
                        epoch,
                        std::time::Instant::now(),
                        self.leave_commit_stagger,
                        eligible,
                    ),
                );
                // A refusal is what a member back from away gets when one
                // ranked after it committed first, and the Commit that did
                // is among the Messages it has yet to read: nothing for
                // the user.
                if matches!(e, AgentError::Refused { .. }) {
                    tracing::info!(
                        name: "leave_commit_refused",
                        room_id = room,
                        error = &e as &dyn std::error::Error,
                        "the hub refused a Commit of waiting proposals; trying again later"
                    );
                } else {
                    events.push(Event::Problem {
                        room: Some(room.to_owned()),
                        description: format!("committing a leave: {}", with_causes(&e)),
                    });
                }
            }
        }
    }
}

/// When this device commits a room's waiting proposals if nobody has
/// ([`Agent::commit_overdue`]).
#[derive(Debug, Clone, Copy)]
struct CommitWait {
    /// The epoch the proposals are for; a Commit moves it, and the wait
    /// starts again for whatever is stored then.
    epoch: u64,
    due: std::time::Instant,
}

impl CommitWait {
    /// Due `turns` times `stagger` after `now`.
    fn new(
        epoch: u64,
        now: std::time::Instant,
        stagger: std::time::Duration,
        turns: usize,
    ) -> Self {
        let turns = u32::try_from(turns).unwrap_or(u32::MAX);
        Self {
            epoch,
            due: now + stagger.saturating_mul(turns),
        }
    }
}

/// This client's rank among the members eligible to commit `member`'s
/// stored proposals, by leaf index, and how many are eligible; `None` if
/// none are stored or this client is not eligible (decision
/// mimid-1wgh.214). Not eligible: a leaf a stored Remove or SelfRemove
/// removes (RFC 9420 §12.2: a Commit cannot remove its committer), and
/// every client of a user who sent a stored proposal (§12.2: nor carry
/// the committer's own Update; protocol-07 §3.5 removes all of a
/// leaver's clients, bead mimid-pv2k).
fn commit_rank(member: &Member) -> Option<(usize, usize)> {
    let pending = member.pending_proposals().ok()?;
    if pending.is_empty() {
        return None;
    }
    let clients = leaf_users(member);
    let user_of = |leaf: u32| {
        clients
            .iter()
            .find(|client| client.leaf == leaf)
            .map(|client| normalized_uri(&client.user).into_owned())
    };
    let proposers: std::collections::BTreeSet<String> = pending
        .iter()
        .filter_map(|proposal| match proposal.sender {
            Sender::Member(leaf) => user_of(leaf),
            _ => None,
        })
        .collect();
    let removed: std::collections::BTreeSet<u32> = pending
        .iter()
        .filter_map(|proposal| proposal.removes)
        .collect();
    let mut eligible: Vec<u32> = clients
        .iter()
        .filter(|client| {
            !removed.contains(&client.leaf)
                && !proposers.contains(normalized_uri(&client.user).as_ref())
        })
        .map(|client| client.leaf)
        .collect();
    eligible.sort_unstable();
    let own = member.own_leaf_index();
    let rank = eligible.iter().position(|leaf| *leaf == own)?;
    Some((rank, eligible.len()))
}

/// The user of each leaf in `leaves`, from `clients` (the leaves before
/// the Commit that removed them); empty for a leaf not among them.
/// The users the Commit pending in `member` adds, each once, as user
/// URIs. Empty if none is pending.
///
/// Read when the Commit is staged and kept in its outbox entry, since a
/// backend need not keep a pending Commit across a reload (decision
/// mimid-1wgh.391).
fn added_users(member: &Member) -> Vec<String> {
    let mut users: Vec<String> = Vec::new();
    for identity in member.pending_commit_added() {
        let user = String::from_utf8_lossy(&identity).into_owned();
        if !users.contains(&user) {
            users.push(user);
        }
    }
    users
}

fn users_of(clients: &[LeafUser], leaves: &[u32]) -> Vec<String> {
    leaves
        .iter()
        .map(|leaf| {
            clients
                .iter()
                .find(|c| c.leaf == *leaf)
                .map(|c| c.user.clone())
                .unwrap_or_default()
        })
        .collect()
}

/// Whether a client of user `me` is in the group after the Commit
/// `summary` describes: a leaf of `before` (the leaves before the Commit)
/// whose identity is `me` and that the Commit does not remove, a member
/// it adds, or the joiner of an external Commit (binary-live-stream.md
/// Section 8.1).
fn account_remains(me: &str, before: &[LeafUser], summary: &CommitSummary) -> bool {
    let me = normalized_uri(me);
    let is_me = |identity: &[u8]| normalized_uri(&String::from_utf8_lossy(identity)) == me;
    before
        .iter()
        .any(|client| normalized_uri(&client.user) == me && !summary.removed.contains(&client.leaf))
        || summary.added.iter().any(|identity| is_me(identity))
        || (summary.committer == Sender::NewMemberCommit
            && summary.committer_identity.as_deref().is_some_and(is_me))
}

/// An [`Event::RemovedWithoutAppDataUpdate`] per user in `users`.
fn removed_events(room: &str, users: Vec<String>, epoch: u64) -> Vec<Event> {
    users
        .into_iter()
        .map(|user| {
            tracing::info!(
                name: "member_removed_without_app_data_update",
                room_id = %room,
                user = %user,
                epoch,
                "a client lacking AppDataUpdate was removed by a did_webvh record update"
            );
            Event::RemovedWithoutAppDataUpdate {
                room: room.to_owned(),
                user,
                epoch,
            }
        })
        .collect()
}

/// A received application message: decoded, its `senderUri` and `roomUri`
/// checked against the authenticated sender and room (mimi-content-10
/// §3.3), and its message ID computed from the bytes as received.
fn received(
    data: &[u8],
    sender: &str,
    room: &str,
    accepted_at: u64,
) -> Result<ReceivedMessage, String> {
    let mut content = MimiContent::decode(data).map_err(|e| format!("not mimi-content: {e}"))?;
    if let Some(claimed) = &content.mimi_extensions.sender_uri
        && claimed != sender
    {
        // The claimed URI is the sender's own text, of any length: it is
        // not repeated into the problem, which reaches the log (bead
        // mimid-hehk.168).
        return Err(format!(
            "the senderUri does not match the MLS sender {sender}"
        ));
    }
    if let Some(claimed) = &content.mimi_extensions.room_uri
        && claimed != room
    {
        return Err(format!("the roomUri does not match the room {room}"));
    }
    let message_id = MessageId::compute(sender, room, data, &content.salt)
        .map_err(|e| format!("the message ID: {e}"))?;
    // A text past the receive limit is never cut, and is not copied into
    // the message, nor kept in the content, nor in application_data:
    // only its size is (decision mimid-1wgh.381; bead mimid-hehk.308).
    // The length is measured as `String::from_utf8_lossy` measures it,
    // which is what the store's limit means, without making the string.
    let withheld = received_text(&content.nested_part)
        .map(utf8_lossy_len)
        .filter(|&len| len > MAX_RECEIVED_TEXT_LEN)
        .map(|len| len as u64);
    if let Some(octets) = withheld {
        if let Some(text) = received_text_mut(&mut content.nested_part) {
            *text = Vec::new();
        }
        return Ok(ReceivedMessage {
            room: room.to_owned(),
            sender: sender.to_owned(),
            message_id,
            accepted_at,
            content,
            application_data: Vec::new(),
            text: None,
            withheld: Some(octets),
            frank: None,
            sender_key: Vec::new(),
            sender_binding: None,
        });
    }
    // The one text part, or the first text part of a top-level processAll
    // MultiPart that is not an attachment (a message with attachments,
    // Agent::send_message) or a call (ReceivedMessage::session_parts).
    let text = received_text(&content.nested_part)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
    Ok(ReceivedMessage {
        room: room.to_owned(),
        sender: sender.to_owned(),
        message_id,
        accepted_at,
        content,
        application_data: data.to_vec(),
        text,
        withheld: None,
        frank: None,
        sender_key: Vec::new(),
        sender_binding: None,
    })
}

/// The text a received message keeps: the one text part, or the first
/// text part of a top-level `processAll` MultiPart, that is not an
/// attachment or a call, as [`received`] selects it. Borrowed, so its
/// length is checked before it is copied.
fn received_text(part: &NestedPart) -> Option<&[u8]> {
    top_level_parts(part).find_map(|part| match &part.part {
        Part::Single {
            content_type,
            content,
        } if content_type.to_ascii_lowercase().starts_with("text/")
            && part.disposition != Disposition::ATTACHMENT
            && part.disposition != Disposition::SESSION =>
        {
            Some(content.as_slice())
        }
        _ => None,
    })
}

/// [`received_text`] mutably, to drop the octets of a text too long to
/// keep.
fn received_text_mut(part: &mut NestedPart) -> Option<&mut Vec<u8>> {
    top_level_parts_mut(part)
        .iter_mut()
        .find_map(|part| match &mut part.part {
            Part::Single {
                content_type,
                content,
            } if content_type.to_ascii_lowercase().starts_with("text/")
                && part.disposition != Disposition::ATTACHMENT
                && part.disposition != Disposition::SESSION =>
            {
                Some(content)
            }
            _ => None,
        })
}

/// The length `String::from_utf8_lossy(bytes)` would have, without making
/// it: valid UTF-8 counts its octets, each invalid sequence the three of
/// the U+FFFD that replaces it. `received` measures a text with the
/// store's measure before it copies anything (bead mimid-hehk.308).
fn utf8_lossy_len(bytes: &[u8]) -> usize {
    let mut len = 0;
    let mut rest = bytes;
    while let Err(error) = std::str::from_utf8(rest) {
        len += error.valid_up_to() + 3;
        match error.error_len() {
            Some(invalid) => rest = &rest[error.valid_up_to() + invalid..],
            None => return len,
        }
    }
    len + rest.len()
}

/// The TLS-encoded `MLSMessage`s of the proposal bundle of outbox entry
/// `entry`, or `None` if it is not a proposals entry or does not decode.
fn proposal_wires(entry: &outbox::Pending) -> Option<Vec<Vec<u8>>> {
    if entry.kind != outbox::Kind::Proposals {
        return None;
    }
    let request = UpdateRequest::tls_deserialize_exact(&entry.wire[..]).ok()?;
    let HandshakeBundle::Proposal {
        proposal_or_commit,
        more_proposals,
    } = request.bundle
    else {
        return None;
    };
    let mut messages = vec![proposal_or_commit];
    messages.extend(more_proposals);
    messages
        .into_iter()
        .map(|message| encode(&message).ok())
        .collect()
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, AgentError> {
    value
        .tls_serialize_detached()
        .map_err(|e| AgentError::encoding("encoding", e))
}

fn identifier(uri: &str) -> Result<IdentifierUri, AgentError> {
    IdentifierUri::new(uri).map_err(|e| AgentError::Invalid(format!("{uri:?} is not a URI: {e:?}")))
}

fn pairs(users: &[&str], role_index: u32) -> Vec<UserRolePair> {
    users
        .iter()
        .map(|u| UserRolePair {
            user: u.as_bytes().to_vec(),
            role_index,
        })
        .collect()
}

/// A new room's participant list: its creator alone, with `role_index`.
fn participant_list(creator: &str, role_index: u32) -> Result<Vec<u8>, AgentError> {
    encode(&ParticipantListData {
        participants: vec![UserRolePair {
            user: creator.as_bytes().to_vec(),
            role_index,
        }],
    })
}

/// Deletes `member`'s group state from the MLS store
/// ([`Member::delete`]); a failure is logged, and leaves a later join of
/// the same group to fail.
fn forget_group(identity: &Identity, member: Member, user: &str, room_id: Option<&str>) {
    let group_id = hex::encode(member.group_id());
    if let Err(error) = member.delete(identity) {
        tracing::warn!(
            name: "group_state_not_deleted",
            user = %user,
            room_id,
            group_id = %group_id,
            error = &error as &dyn std::error::Error,
            "the state of a group no longer used cannot be deleted"
        );
    }
}

/// A participant-list change (protocol-07 §7.5) that changes roles and
/// removes users, all indexing the list at the start of the epoch.
fn participant_change(
    changed_role_participants: Vec<UserindexRolePair>,
    removed_indices: Vec<u32>,
) -> Result<AppDataUpdate, AgentError> {
    Ok(AppDataUpdate::Update {
        component_id: PARTICIPANT_LIST,
        update: encode(&ParticipantListUpdate {
            changed_role_participants,
            removed_indices,
            added_participants: vec![],
        })?,
    })
}

/// The participant list (protocol-07 §7.5) of `member`'s group, empty if
/// it has none.
fn participant_list_of(member: &Member) -> Result<ParticipantListData, AgentError> {
    match member.component(PARTICIPANT_LIST) {
        None => Ok(ParticipantListData {
            participants: vec![],
        }),
        Some(data) => ParticipantListData::tls_deserialize_exact(data)
            .map_err(|e| AgentError::encoding("the participant list", e)),
    }
}

fn list_change(
    removed_indices: Vec<u32>,
    added: &[&str],
    role_index: u32,
) -> Result<AppDataUpdate, AgentError> {
    Ok(AppDataUpdate::Update {
        component_id: PARTICIPANT_LIST,
        update: encode(&ParticipantListUpdate {
            changed_role_participants: vec![],
            removed_indices,
            added_participants: pairs(added, role_index),
        })?,
    })
}

/// The system clock in seconds since the UNIX epoch, the time `x509`
/// chains are judged at; 0 before the epoch.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The participant list (protocol-07 §7.5) of `member`'s group.
/// One leaf's index and user, for the agent's own bookkeeping of who a
/// Commit removes or who commits a leave.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LeafUser {
    leaf: u32,
    user: String,
}

/// The leaves of `member`'s group with their users, as
/// [`Member::members`] gives them.
fn leaf_users(member: &Member) -> Vec<LeafUser> {
    member
        .members()
        .into_iter()
        .map(|(leaf, identity)| LeafUser {
            leaf,
            user: String::from_utf8_lossy(&identity).into_owned(),
        })
        .collect()
}

/// Reads a `did_webvh` credential from the controller's `did.jsonl` and,
/// if given, `did-witness.json`.
fn read_did_webvh_files(
    log: &std::path::Path,
    witness: Option<&std::path::Path>,
) -> Result<mimi_mls::mls_didwebvh::DidWebvhCredential, AgentError> {
    let read = |path: &std::path::Path| {
        std::fs::read(path).map_err(|e| AgentError::State {
            path: path.to_path_buf(),
            detail: "cannot be read".to_owned(),
            source: Some(e),
        })
    };
    let did_log = read(log)?;
    let witness_file = witness.map(read).transpose()?.unwrap_or_default();
    mimi_mls::mls_didwebvh::DidWebvhCredential::new(did_log, witness_file).map_err(|e| {
        AgentError::State {
            path: log.to_path_buf(),
            detail: format!("is not a usable did:webvh log: {e}"),
            source: None,
        }
    })
}

fn participants(member: &Member) -> Result<Vec<String>, AgentError> {
    let Some(data) = member.component(PARTICIPANT_LIST) else {
        return Ok(vec![]);
    };
    let list = ParticipantListData::tls_deserialize_exact(data)
        .map_err(|e| AgentError::encoding("the participant list", e))?;
    Ok(list
        .participants
        .into_iter()
        .map(|p| String::from_utf8_lossy(&p.user).into_owned())
        .collect())
}

/// The roles a hosted room starts with (decision mimid-1wgh.56):
///
/// - 1 "banned" (room-policy-04 §8.1.3), no capabilities;
/// - 2 "member", which every added participant gets: send, receive,
///   reply, react and report abuse (§8.3), add participants and own
///   clients (§8.1.1; decision mimid-1wgh.61), leave and remove an own
///   client (§8.1.2); nothing of §8.2 or §8.6
///   (bug mimid-y2hi);
/// - 3 "admin", which the room's creator gets: everything a member holds,
///   and kick, remove, ban, unban and change other users' roles (§8.1.2,
///   §8.1.3), change the room metadata (§8.2), and change the role list,
///   the preauthorization list and the membership style (§8.6). Its
///   transitions are those of room-policy-04 Appendix A.1's
///   `group_admin` over roles 0 to 3.
fn default_roles() -> RoleData {
    let role = |role_index: u32,
                name: &str,
                role_capabilities: Vec<Capability>,
                authorized_role_changes: Vec<SingleSourceRoleChangeTargets>| Role {
        role_index,
        role_name: name.to_owned(),
        role_description: String::new(),
        role_capabilities,
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes,
    };
    let changes = |entries: &[(u32, &[u32])]| {
        entries
            .iter()
            .map(|(from, targets)| SingleSourceRoleChangeTargets {
                from_role_index: *from,
                target_role_indexes: targets.to_vec(),
            })
            .collect::<Vec<_>>()
    };
    let ordinary = [
        Capability::CAN_ADD_PARTICIPANT,
        // A new device of a participant joins by external Commit
        // (§8.1.1; decision mimid-1wgh.61 item 8).
        Capability::CAN_ADD_OWN_CLIENT,
        Capability::CAN_REMOVE_SELF,
        // A revoked did_webvh device is removed by another
        // device of its user (decision mimid-1wgh.4.81.25).
        Capability::CAN_REMOVE_OWN_CLIENT,
        Capability::CAN_SEND_MESSAGE,
        Capability::CAN_RECEIVE_MESSAGE,
        Capability::CAN_REPLY_TO_MESSAGE,
        Capability::CAN_REACT_TO_MESSAGE,
        // Bead mimid-14bu: the hub checks it on reportAbuse.
        Capability::CAN_REPORT_ABUSE,
    ];
    // Bug mimid-y2hi: no canChangeRoleDefinitions, which would let any
    // member give the member role any capability in one Commit.
    let member = ordinary.to_vec();
    let mut admin = ordinary.to_vec();
    admin.extend([
        Capability::CAN_REMOVE_PARTICIPANT,
        Capability::CAN_KICK,
        Capability::CAN_BAN,
        Capability::CAN_UN_BAN,
        Capability::CAN_CHANGE_USER_ROLE,
        Capability::CAN_CHANGE_ROOM_NAME,
        Capability::CAN_CHANGE_ROOM_DESCRIPTION,
        Capability::CAN_CHANGE_ROOM_AVATAR,
        Capability::CAN_CHANGE_ROOM_SUBJECT,
        Capability::CAN_CHANGE_ROOM_MOOD,
        Capability::CAN_CHANGE_ROOM_MEMBERSHIP_STYLE,
        Capability::CAN_CHANGE_ROLE_DEFINITIONS,
        Capability::CAN_CHANGE_PREAUTHORIZED_USER_LIST,
    ]);
    RoleData {
        roles: vec![
            role(BANNED_ROLE_INDEX, "banned", vec![], vec![]),
            // §8.1: adding moves a user from role 0 to a member role,
            // leaving moves the leaver back to 0.
            role(
                ROLE,
                "member",
                member,
                changes(&[(0, &[ROLE]), (ROLE, &[0])]),
            ),
            // Appendix A.1 group_admin: add, remove, ban, unban, promote
            // and demote among roles 0 to 3.
            role(
                ADMIN_ROLE,
                "admin",
                admin,
                changes(&[
                    (0, &[BANNED_ROLE_INDEX, ROLE, ADMIN_ROLE]),
                    (BANNED_ROLE_INDEX, &[0, ROLE, ADMIN_ROLE]),
                    (ROLE, &[0, BANNED_ROLE_INDEX, ADMIN_ROLE]),
                    (ADMIN_ROLE, &[0, BANNED_ROLE_INDEX, ROLE]),
                ]),
            ),
        ],
    }
}

/// The role 0 entry of an open-join room ([`HostOptions::open_join`];
/// decision mimid-1wgh.321): "no_role", the name room-policy-04
/// Appendix A gives role 0, holding `canOpenJoin` only, with no
/// constraints and one `authorized_role_changes` entry, from 0 to the
/// member role [`ROLE`], so a user who adds itself joins as a member and
/// nothing more (§8.1.1).
fn open_join_role() -> Role {
    Role {
        role_index: NO_ROLE_INDEX,
        role_name: "no_role".to_owned(),
        role_description: String::new(),
        role_capabilities: vec![Capability::CAN_OPEN_JOIN],
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: vec![SingleSourceRoleChangeTargets {
            from_role_index: NO_ROLE_INDEX,
            target_role_indexes: vec![ROLE],
        }],
    }
}

/// A room's access as its GroupContext says it (decision
/// mimid-1wgh.328): whether its `base_room_policy` has `discoverable`
/// true (room-policy-04 §5), and whether role 0 of its `roles_list` holds
/// `canOpenJoin` (§8.1.1). Either is false when its component is absent
/// or does not decode.
fn room_access(member: &Member) -> (bool, bool) {
    let discoverable = member
        .component(BASE_ROOM_POLICY)
        .and_then(|data| BaseRoomPolicy::tls_deserialize_exact(data).ok())
        .is_some_and(|base| bool::from(base.discoverable));
    let open_join = member
        .component(ROLES_LIST)
        .and_then(|data| RoleData::tls_deserialize_exact(data).ok())
        .is_some_and(|roles| holds_open_join(&roles));
    (discoverable, open_join)
}

/// Whether role 0 of `roles` holds `canOpenJoin` (room-policy-04 §8.1.1).
fn holds_open_join(roles: &RoleData) -> bool {
    roles.roles.iter().any(|role| {
        role.role_index == NO_ROLE_INDEX
            && role.role_capabilities.contains(&Capability::CAN_OPEN_JOIN)
    })
}

/// Whether `roles`, role 0 left out, are [`default_roles`]: the roles of
/// a room this agent hosts without roles of the caller's own.
fn is_default_roles(roles: &RoleData) -> bool {
    roles
        .roles
        .iter()
        .filter(|role| role.role_index != NO_ROLE_INDEX)
        .eq(default_roles().roles.iter())
}

/// `roles` opened to join, by the one rule [`Agent::set_room_access`]
/// and [`HostOptions::open_join`] both apply (decisions mimid-1wgh.326,
/// mimid-1wgh.341 reading (c)): role 0 is given `canOpenJoin`, and what a
/// user who joins becomes is the room's own `authorized_role_changes`
/// entry from 0 on role 0, as [`crate::lookup::open_join_target`] reads
/// it, never a role guessed here. The one exception is this agent's own
/// [`default_roles`], which carry the entry from 0 to the member role
/// [`ROLE`] built in: given them, a role 0 without an entry from 0 gains
/// that entry, and roles without a role 0 get [`open_join_role`] first.
/// `None` if role 0 holds `canOpenJoin` already.
///
/// # Errors
///
/// Why not, in English, naming the missing entry: role 0 has no entry
/// from 0 to a non-zero role, and either the roles are not
/// [`default_roles`] or role 0 has an entry from 0 that names no
/// non-zero role.
fn opened(roles: &RoleData) -> Result<Option<RoleData>, String> {
    if holds_open_join(roles) {
        return Ok(None);
    }
    let mut roles = roles.clone();
    let zero = roles
        .roles
        .iter()
        .position(|role| role.role_index == NO_ROLE_INDEX);
    let declared = crate::lookup::open_join_targets(&roles)
        .iter()
        .any(|target| *target != NO_ROLE_INDEX);
    let any_entry = zero.is_some_and(|at| {
        roles.roles[at]
            .authorized_role_changes
            .iter()
            .any(|change| change.from_role_index == NO_ROLE_INDEX)
    });
    if !declared && any_entry {
        return Err(
            "role 0 has no entry from role 0 to a non-zero role: its entry from role 0 names \
             no role a user who joins would take"
                .to_owned(),
        );
    }
    if !declared && !is_default_roles(&roles) {
        return Err("role 0 has no entry from role 0 to a non-zero role in its \
             authorized_role_changes, and the roles are not this agent's default ones, so the \
             role a user who joins would take is not known"
            .to_owned());
    }
    match zero {
        Some(at) => {
            let zero = &mut roles.roles[at];
            zero.role_capabilities.push(Capability::CAN_OPEN_JOIN);
            if !declared {
                zero.authorized_role_changes
                    .push(SingleSourceRoleChangeTargets {
                        from_role_index: NO_ROLE_INDEX,
                        target_role_indexes: vec![ROLE],
                    });
            }
        }
        None => roles.roles.insert(0, open_join_role()),
    }
    Ok(Some(roles))
}

/// `roles` closed to join ([`Agent::set_room_access`]; decision
/// mimid-1wgh.326): role 0 without `canOpenJoin` and without its entries
/// from role 0, and gone altogether if that leaves it [`open_join_role`]
/// with neither, since a room this agent hosts closed has no role 0
/// (decision mimid-1wgh.342 item 3).
/// `None` if role 0 does not hold `canOpenJoin`.
fn closed(roles: &RoleData) -> Option<RoleData> {
    if !holds_open_join(roles) {
        return None;
    }
    let mut roles = roles.clone();
    let mut bare = open_join_role();
    bare.role_capabilities.clear();
    bare.authorized_role_changes.clear();
    roles.roles.retain_mut(|role| {
        if role.role_index != NO_ROLE_INDEX {
            return true;
        }
        role.role_capabilities
            .retain(|capability| *capability != Capability::CAN_OPEN_JOIN);
        role.authorized_role_changes
            .retain(|change| change.from_role_index != NO_ROLE_INDEX);
        *role != bare
    });
    Some(roles)
}

/// The base_room_policy a hosted room starts with: open membership,
/// several devices, no limits, persistent (room-policy-04 §5).
fn default_base_policy() -> BaseRoomPolicy {
    BaseRoomPolicy {
        fixed_membership: Bool::False,
        parent_dependant: Bool::False,
        parent_room: vec![],
        multi_device: Bool::True,
        max_clients: None,
        max_users: None,
        pseudonyms_allowed: Bool::False,
        persistent_room: Bool::True,
        discoverable: Bool::False,
        // The other policy components of the room: its roles_list
        // (room-policy-04 §5; bead mimid-hpg8).
        policy_component_ids: vec![ROLES_LIST],
    }
}

/// The base_room_policy of a room [`Agent::host_room`] is making:
/// [`direct_base_policy`] or [`default_base_policy`], and
/// `parent_dependant` with the parent named if the caller asked for one
/// (room-policy-04 §5).
///
/// # Errors
///
/// [`AgentError::Invalid`] if the parent's room URI is not an RFC 3986
/// URI, which §5's `parent_room` must hold.
fn base_policy(options: &HostOptions) -> Result<BaseRoomPolicy, AgentError> {
    let mut base = if options.direct {
        direct_base_policy()
    } else {
        default_base_policy()
    };
    base.discoverable = Bool::from(options.discoverable);
    if let Some(parent) = &options.parent {
        base.parent_dependant = Bool::True;
        base.parent_room = vec![
            Uri::new(parent)
                .map_err(|_| AgentError::Invalid(format!("{parent} is not a room URI")))?,
        ];
    }
    // room-policy-04 §5: a status_notification_policy component is
    // listed among the room's other policy components, sorted and
    // unique (decision mimid-1wgh.11.11.5).
    if options.status_notifications.is_some()
        && !base
            .policy_component_ids
            .contains(&STATUS_NOTIFICATION_POLICY)
    {
        base.policy_component_ids.push(STATUS_NOTIFICATION_POLICY);
        base.policy_component_ids.sort_unstable();
    }
    Ok(base)
}

/// The base_room_policy of a one-to-one room ([`HostOptions::direct`]):
/// room-policy-04 §5 `fixed_membership` with `max_users` 2, otherwise as
/// [`default_base_policy`]. `persistent_room` stays true: mimid never
/// makes a new MLS group for a room (decision mimid-1wgh.89).
fn direct_base_policy() -> BaseRoomPolicy {
    BaseRoomPolicy {
        fixed_membership: Bool::True,
        max_users: Some(2),
        ..default_base_policy()
    }
}

/// The roles of a one-to-one room ([`HostOptions::direct`]), valid for
/// room-policy-04 §5 `fixed_membership` ("none of its non-zero,
/// non-banned roles can contain the canAddParticipant capability"):
///
/// - 1 "banned", no capabilities;
/// - 2 "member", both users': send, receive, reply, react and report
///   abuse (§8.3), add and remove an own client (§8.1.1, §8.1.2), so a
///   user's new device joins and a user can take all its clients out of
///   the group, which §5 allows. No `canAddParticipant`,
///   `canRemoveSelf`, `canRemoveParticipant`, role changes, metadata or
///   policy changes, and no role transitions.
fn direct_roles() -> RoleData {
    let role = |role_index: u32, name: &str, role_capabilities: Vec<Capability>| Role {
        role_index,
        role_name: name.to_owned(),
        role_description: String::new(),
        role_capabilities,
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: Vec::new(),
    };
    RoleData {
        roles: vec![
            role(BANNED_ROLE_INDEX, "banned", vec![]),
            role(
                ROLE,
                MEMBER_ROLE_NAME,
                vec![
                    Capability::CAN_ADD_OWN_CLIENT,
                    Capability::CAN_REMOVE_OWN_CLIENT,
                    Capability::CAN_SEND_MESSAGE,
                    Capability::CAN_RECEIVE_MESSAGE,
                    Capability::CAN_REPLY_TO_MESSAGE,
                    Capability::CAN_REACT_TO_MESSAGE,
                    Capability::CAN_REPORT_ABUSE,
                ],
            ),
        ],
    }
}

/// The GroupContext components of a self room ([`HostOptions::self_room`])
/// whose one user is `me` (docs/design/self-room.md §3.3, §3.4):
/// `app_components` listing `participant_list`, `roles_list`,
/// `base_room_policy` and `mimid_self_room`, then each of them in id
/// order. The marker is required like the rest (mls-extensions-11 §5).
pub(crate) fn self_room_components(me: &str) -> Result<Vec<(u16, Vec<u8>)>, AgentError> {
    Ok(vec![
        (
            APP_COMPONENTS,
            vec![0x08, 0x00, 0x22, 0x00, 0x25, 0x00, 0x27, 0xf0, 0x23],
        ),
        (PARTICIPANT_LIST, participant_list(me, ROLE)?),
        (ROLES_LIST, encode(&self_roles())?),
        (BASE_ROOM_POLICY, encode(&self_base_policy())?),
        // decision mimid-1wgh.229: set once here, never updated.
        (
            MIMID_SELF_ROOM,
            encode(&mimi_protocol::MimidSelfRoom::new())?,
        ),
    ])
}

/// The base_room_policy of a self room ([`HostOptions::self_room`];
/// docs/design/self-room.md §3.3, decision mimid-1wgh.230): not
/// `fixed_membership`, so it does not take the one fixed-membership room
/// the set {user} may have (room-policy-04 §5); `max_users` 1, which with
/// [`self_roles`] keeps the membership fixed; otherwise as
/// [`default_base_policy`]: several devices, no `max_clients`, no
/// pseudonyms, persistent, not discoverable.
fn self_base_policy() -> BaseRoomPolicy {
    BaseRoomPolicy {
        fixed_membership: Bool::False,
        max_users: Some(1),
        ..default_base_policy()
    }
}

/// The roles of a self room ([`HostOptions::self_room`]; decision
/// mimid-1wgh.230):
///
/// - 1 "banned", no capabilities, as in every mimid room;
/// - 2 "self", the user's own: add and remove an own client (room-policy-04
///   §8.1.1, §8.1.2), so its devices join and leave, and send and receive
///   (§8.3). No `canAddParticipant`, `canOpenJoin`,
///   `canJoinIfPreauthorized`, `canUseJoinCode`, `canRemoveSelf` or §8.1.3
///   role change, and no role transitions.
fn self_roles() -> RoleData {
    let role = |role_index: u32, name: &str, role_capabilities: Vec<Capability>| Role {
        role_index,
        role_name: name.to_owned(),
        role_description: String::new(),
        role_capabilities,
        minimum_participants_constraint: 0,
        maximum_participants_constraint: None,
        minimum_active_participants_constraint: 0,
        maximum_active_participants_constraint: None,
        authorized_role_changes: Vec::new(),
    };
    RoleData {
        roles: vec![
            role(BANNED_ROLE_INDEX, BANNED_ROLE_NAME, vec![]),
            role(
                ROLE,
                SELF_ROLE_NAME,
                vec![
                    Capability::CAN_ADD_OWN_CLIENT,
                    Capability::CAN_REMOVE_OWN_CLIENT,
                    Capability::CAN_SEND_MESSAGE,
                    Capability::CAN_RECEIVE_MESSAGE,
                ],
            ),
        ],
    }
}

/// The Safe AAD items for a message: a `frank_aad` item with the
/// message's franking tag (protocol-07 §5.4.1) when the room's `safe_aad`
/// list requires frank_aad, and none otherwise.
fn frank_aad_items(member: &Member, salt: &[u8; 16], content: &[u8]) -> Vec<(u16, Vec<u8>)> {
    if frank::requires_frank(member) {
        vec![(FRANK_AAD, franking_tag(salt, content).to_vec())]
    } else {
        vec![]
    }
}

/// Whether Commits in `room` carry the full tree: its hub's domain is in
/// `hubs` ([`AgentConfig::full_tree_hubs`], lowercase).
fn wants_full_tree(hubs: &std::collections::BTreeSet<String>, room: &str) -> bool {
    crate::uri::room_uri_domain(room).is_some_and(|d| hubs.contains(&d.to_ascii_lowercase()))
}

/// protocol-07 §5.3 UpdateRequest around a CommitBundle. The
/// RatchetTreeOption is `full` with `tree`, the next epoch's ratchet tree,
/// when given ([`AgentConfig::full_tree_hubs`]), else `distributionService`
/// (ratchet-tree-options-02 §3; beads mimid-1wgh.13.7, mimid-1wgh.46.20.7):
/// a mimid hub rebuilds the tree from the Commits it accepts and attaches
/// its own to the Welcomes it fans out.
/// The epoch the Commit in UpdateRequest `wire` was built in, or `None`
/// if `wire` is not one carrying a Commit.
fn commit_epoch(wire: &[u8]) -> Option<u64> {
    match UpdateRequest::tls_deserialize_exact(wire).ok()?.bundle {
        HandshakeBundle::Commit {
            proposal_or_commit, ..
        } => proposal_or_commit.epoch(),
        _ => None,
    }
}

/// Whether this device's Commit, built in epoch `built_in`, is merged
/// already: the group holds no pending Commit (`pending` false) and is
/// past that epoch (`epoch`). That is so when its stored copy went
/// through `Member::process`, not recognised as this device's (its id
/// unknown after a lost answer, its digest past `MAX_SENT`). Nothing
/// pending in the epoch it was built in is not merged: the Commit was
/// lost from the group (bead mimid-hehk.90).
///
/// ponytail: past the epoch, not at `built_in + 1`, and not checked to be
/// this Commit: the epoch can only have moved by this Commit or by
/// another member's that won the epoch, and the hub's acceptance says
/// this one did.
fn merged_already(pending: bool, epoch: u64, built_in: Option<u64>) -> bool {
    !pending && built_in.is_some_and(|built| epoch > built)
}

fn commit_request(bundle: &CommitBundle, tree: Option<&[u8]>) -> Result<UpdateRequest, AgentError> {
    let welcome = bundle
        .welcome
        .as_ref()
        .map(|w| {
            let bare = w.strip_prefix(&WELCOME_HEADER).ok_or_else(|| {
                AgentError::Invalid("the Welcome is not an mls_welcome".to_owned())
            })?;
            Welcome::tls_deserialize_exact(bare).map_err(|e| AgentError::encoding("own Welcome", e))
        })
        .transpose()?;
    let group_info = bundle
        .group_info
        .strip_prefix(&GROUP_INFO_HEADER)
        .ok_or_else(|| AgentError::Invalid("the GroupInfo is not an mls_group_info".to_owned()))?;
    Ok(UpdateRequest {
        bundle: HandshakeBundle::Commit {
            proposal_or_commit: MLSMessage::tls_deserialize_exact(&bundle.commit[..])
                .map_err(|e| AgentError::encoding("own Commit", e))?,
            welcome,
            group_info_option: GroupInfoOption::Full {
                group_info: GroupInfo::tls_deserialize_exact(group_info)
                    .map_err(|e| AgentError::encoding("own GroupInfo", e))?,
            },
            ratchet_tree_option: match tree {
                Some(tree) => RatchetTreeOption::full(tree)
                    .map_err(|e| AgentError::encoding("own ratchet tree", e))?,
                None => RatchetTreeOption::distribution_service(),
            },
        },
    })
}

/// A signed protocol-07 §5.2 KeyMaterialRequest, with a fresh Ed25519 key
/// per request: [`Identity`] does not hand out the MLS signing key.
fn key_material_request(
    requester: &str,
    target: &str,
    room: &str,
    required: &[u8],
) -> Result<Vec<u8>, AgentError> {
    let pair = mimi_mls::label::SignatureKeyPair::generate()
        .map_err(|e| AgentError::mls("the request key", e))?;
    let key = encode(&VLBytes::new(pair.verification_key().to_vec()))?;
    let credential = [
        vec![0x00, 0x01], // CredentialType basic
        encode(&VLBytes::new(requester.as_bytes().to_vec()))?,
    ]
    .concat();
    let request = KeyMaterialRequestTbs {
        protocol: Protocol::Mls10,
        requesting_user: identifier(requester)?,
        target_user: identifier(target)?,
        room_id: identifier(room)?,
        acceptable_ciphersuites: vec![
            CipherSuite::tls_deserialize_exact([0x00, 0x01])
                .map_err(|e| AgentError::encoding("cipher suite", e))?,
        ],
        required_capabilities: RequiredCapabilities::tls_deserialize_exact(required)
            .map_err(|e| AgentError::encoding("required capabilities", e))?,
        requester_signature_key: SignaturePublicKey::tls_deserialize_exact(&key)
            .map_err(|e| AgentError::encoding("the request key", e))?,
        requester_credential: Credential::tls_deserialize_exact(&credential)
            .map_err(|e| AgentError::encoding("the request credential", e))?,
    }
    .sign(&pair)
    .map_err(|e| AgentError::encoding("signing the keyMaterial request", e))?;
    encode(&request)
}

/// The key a GroupInfo request ([`Agent::fetch_group_info`]) is signed
/// with.
#[derive(Debug, Clone, Copy)]
enum RequestKey {
    /// A fresh Ed25519 key of its own: for a group this device is not in
    /// (decision mimid-1wgh.61 item 2).
    Fresh,
    /// The identity's, which is this device's new leaf's: what entitles
    /// it to the tree of a Welcome's group (decision mimid-1wgh.81).
    Identity,
}

/// A signed protocol-07 §5.6 GroupInfoRequest from `requester` asking
/// for the answer to be encrypted to `group_info_public_key`, with a fresh
/// Ed25519 key, as [`key_material_request`] (decision mimid-1wgh.61 item
/// 2), and no joining code.
fn group_info_request(
    requester: &str,
    group_info_public_key: &[u8],
    signer: &impl LabelSigner,
) -> Result<Vec<u8>, AgentError> {
    let key = encode(&VLBytes::new(signer.verification_key().to_vec()))?;
    let credential = [
        vec![0x00, 0x01], // CredentialType basic
        encode(&VLBytes::new(requester.as_bytes().to_vec()))?,
    ]
    .concat();
    let hpke = encode(&VLBytes::new(group_info_public_key.to_vec()))?;
    let request = GroupInfoRequestTbs {
        protocol: Protocol::Mls10,
        cipher_suite: CipherSuite::tls_deserialize_exact([0x00, 0x01])
            .map_err(|e| AgentError::encoding("cipher suite", e))?,
        requesting_signature_key: SignaturePublicKey::tls_deserialize_exact(&key)
            .map_err(|e| AgentError::encoding("the request key", e))?,
        requesting_credential: Credential::tls_deserialize_exact(&credential)
            .map_err(|e| AgentError::encoding("the request credential", e))?,
        group_info_public_key: HPKEPublicKey::tls_deserialize_exact(&hpke)
            .map_err(|e| AgentError::encoding("the groupInfoPublicKey", e))?,
        joining_code: None,
    }
    .sign(signer)
    .map_err(|e| AgentError::encoding("signing the GroupInfo request", e))?;
    encode(&request)
}

/// The room of the MLS group `group_id` with the `room_metadata` component
/// `metadata`, whose Welcome the server stored in a Chat bound to
/// `chat_room`: the metadata's room_uri when the group has one, else
/// `chat_room` (docs/design/binary-live-stream.md §6.1 rule 2; room
/// metadata is optional, §8.4, and a `CreateRoom` room's group ID
/// is random; bead mimid-6vsz), else the group ID if it is a URI.
fn room_of_group(
    group_id: &[u8],
    metadata: Option<&[u8]>,
    chat_room: Option<&str>,
) -> Option<String> {
    metadata
        .and_then(|data| RoomMetaData::tls_deserialize_exact(data).ok())
        .map(|metadata| metadata.room_uri.as_str().to_owned())
        .or_else(|| chat_room.map(str::to_owned))
        .or_else(|| {
            String::from_utf8(group_id.to_vec())
                .ok()
                .filter(|r| IdentifierUri::new(r).is_ok())
        })
}

/// The epoch of a TLS-encoded GroupInfo: its GroupContext (RFC 9420 §8.1)
/// goes on from the group_id ([`group_info_group_id`]) with `uint64
/// epoch`. The GroupInfo decoded already, so this only reads the field.
fn group_info_epoch(group_info: &[u8]) -> Result<u64, AgentError> {
    let mut rest = group_info
        .get(4..)
        .ok_or_else(|| AgentError::malformed("GroupInfo/fetch", "a GroupInfo too short"))?;
    VLBytes::tls_deserialize(&mut rest)
        .map_err(|e| AgentError::encoding("the GroupInfo's group_id", e))?;
    u64::tls_deserialize(&mut rest).map_err(|e| AgentError::encoding("the GroupInfo's epoch", e))
}

/// The group ID of a TLS-encoded GroupInfo: RFC 9420 §12.4.3 GroupInfo
/// starts with its GroupContext (§8.1): `ProtocolVersion version`
/// (uint16), `CipherSuite cipher_suite` (uint16), `opaque group_id<V>`.
/// The GroupInfo decoded already, so this only reads the field.
fn group_info_group_id(group_info: &[u8]) -> Result<Vec<u8>, AgentError> {
    let mut rest = group_info
        .get(4..)
        .ok_or_else(|| AgentError::malformed("GroupInfo/fetch", "a GroupInfo too short"))?;
    VLBytes::tls_deserialize(&mut rest)
        .map(|id| id.as_slice().to_vec())
        .map_err(|e| AgentError::encoding("the GroupInfo's group_id", e))
}

/// Unpadded lowercase RFC 4648 §6 base32.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// `RoomMetaData` (protocol-07 §7.6) for `room` named `name`; its
/// `room_uri` is `room`, which the hub requires (decision
/// mimid-1wgh.351).
fn room_metadata(room: &str, name: &str) -> Result<Vec<u8>, AgentError> {
    let uri = identifier(room)?;
    let text =
        |t: &str| Utf8String::new(t.to_owned()).map_err(|e| AgentError::Invalid(format!("{e:?}")));
    encode(&RoomMetaData {
        room_uri: uri,
        room_name: text(name)?,
        room_descriptions: vec![],
        // No avatar unless the user sets one: room_avatar is "an https URI
        // resolving to an avatar image" (protocol-07 §7.6), and an empty
        // Uri is none (bead mimid-hpg8).
        room_avatar: IdentifierUri::default(),
        room_subject: text("")?,
        room_mood: text("")?,
    })
}

/// An app_components ComponentsList (mls-extensions-11 §5) with
/// `component` added in ascending order.
fn add_component_id(list: &[u8], component: u16) -> Result<Vec<u8>, AgentError> {
    let bad = || AgentError::Invalid("unexpected app_components list".to_owned());
    let (&len, ids) = list.split_first().ok_or_else(bad)?;
    if usize::from(len) != ids.len() || len >= 0x3e || ids.len() % 2 != 0 {
        return Err(bad());
    }
    let mut ids: Vec<u16> = ids
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect();
    if !ids.contains(&component) {
        ids.push(component);
        ids.sort_unstable();
    }
    let mut out = vec![u8::try_from(ids.len() * 2).map_err(|_| bad())?];
    for id in ids {
        out.extend(id.to_be_bytes());
    }
    Ok(out)
}

fn random<const N: usize>() -> Result<[u8; N], AgentError> {
    mimi_mls::label::random_array::<N>().map_err(|e| AgentError::mls("random bytes", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Oracle: AGENTS.md's "secrets never reach logs": an
    /// [`AgentConfig`] can be formatted without its live-stream bearer
    /// token, while the settings a reader needs stay visible.
    #[test]
    fn agent_config_debug_redacts_the_live_stream_token() {
        let token = "live-stream-token-that-must-not-be-printed";
        let config = AgentConfig {
            server_url: "https://mimi.example".to_owned(),
            token: token.to_owned(),
            user_uri: "mimi://mimi.example/u/alice".to_owned(),
            state_dir: PathBuf::from("/var/lib/mimid/alice"),
            full_tree_hubs: vec!["hub.example".to_owned()],
            did_webvh: DidWebvhConfig::default(),
            world_access: Default::default(),
            server_roots: vec![vec![1, 2, 3]],
        };
        let printed = format!("{config:?}");
        assert!(!printed.contains(token), "{printed}");
        assert!(printed.contains("token: \"<redacted>\""), "{printed}");
        for field in [
            "server_url",
            "user_uri",
            "state_dir",
            "full_tree_hubs",
            "did_webvh",
            "world_access",
            "server_roots",
        ] {
            assert!(printed.contains(field), "{field} is missing: {printed}");
        }
        assert!(printed.contains("mimi.example"), "{printed}");
    }

    fn fetched(body_octets: usize) -> Fetched {
        Fetched {
            id: String::new(),
            chat: String::new(),
            body: vec![0; body_octets],
        }
    }

    /// [`bounded_take`] takes a prefix: the count cap, the octet cap
    /// (an exact fit included), a first Message larger than the octet
    /// cap whole, and limits below one raised to one.
    #[test]
    fn a_bounded_receive_takes_a_prefix_by_count_and_octets() {
        let pending = VecDeque::from([fetched(400), fetched(400), fetched(400)]);
        assert_eq!(bounded_take(&pending, 2, 10_000), 2);
        assert_eq!(bounded_take(&pending, 10, 800), 2, "an exact fit");
        assert_eq!(bounded_take(&pending, 10, 799), 1);
        assert_eq!(bounded_take(&pending, 0, 0), 1, "limits below one");
        assert_eq!(bounded_take(&VecDeque::new(), 10, 10), 0);

        let oversized = VecDeque::from([fetched(2 * crate::write_gate::MAX_BATCH_OCTETS)]);
        assert_eq!(
            bounded_take(&oversized, 10, crate::write_gate::MAX_BATCH_OCTETS),
            1,
            "the first Message is handled whole"
        );

        let many: VecDeque<Fetched> = (0..=crate::write_gate::MAX_BATCH_DELIVERIES)
            .map(|_| fetched(1))
            .collect();
        assert_eq!(
            bounded_take(&many, crate::write_gate::MAX_BATCH_DELIVERIES, usize::MAX),
            crate::write_gate::MAX_BATCH_DELIVERIES
        );
    }

    /// Bead mimid-hehk.203: a group-state deletion failure names the agent's
    /// user, the room when there is one, and the group.
    #[test]
    fn a_group_state_deletion_failure_names_its_context() {
        let user = "mimi://a.example/u/alice";
        let room = "mimi://a.example/r/one";
        let member = Member::create(
            &Identity::generate(b"alice", mimi_mls::Store::open_in_memory().unwrap()).unwrap(),
            b"group",
            &[],
            &[],
        )
        .unwrap();
        // A different identity's store has no such group, so the delete
        // fails.
        let other =
            Identity::generate(b"alice", mimi_mls::Store::open_in_memory().unwrap()).unwrap();
        let token = "a-live-stream-token-that-must-not-be-logged";
        let captured = mimid_telemetry::logging::testing::lines(|| {
            forget_group(&other, member, user, Some(room));
        });
        assert_eq!(captured.len(), 1, "{captured:?}");
        let line = &captured[0];
        assert_eq!(line["event"], "group_state_not_deleted");
        assert_eq!(line["fields"]["user"], user);
        assert_eq!(line["fields"]["room_id"], room);
        assert!(line["fields"]["group_id"].is_string(), "{line}");
        let rendered = serde_json::to_string(&captured).unwrap();
        assert!(!rendered.contains(token), "{rendered}");
    }

    /// Bead mimid-hehk.203: the event for a removed member names the room
    /// and the user whose client lacked AppDataUpdate.
    #[test]
    fn a_removed_member_event_names_its_room_and_user() {
        let captured = mimid_telemetry::logging::testing::lines(|| {
            let events = removed_events(
                "mimi://a.example/r/one",
                vec!["mimi://b.example/u/bob".to_owned()],
                7,
            );
            assert_eq!(events.len(), 1);
        });
        assert_eq!(captured.len(), 1, "{captured:?}");
        let line = &captured[0];
        assert_eq!(line["event"], "member_removed_without_app_data_update");
        assert_eq!(line["fields"]["room_id"], "mimi://a.example/r/one");
        assert_eq!(line["fields"]["user"], "mimi://b.example/u/bob");
        assert_eq!(line["fields"]["epoch"], 7);
    }

    /// A burst of later-epoch messages writes one line, the first, and
    /// counts every one; the line after the window carries the
    /// suppressed count (bead mimid-hehk.199). The window is
    /// process-global, so this is the only test in this binary that
    /// provokes it, as nextest runs it.
    #[test]
    fn room_gaps_are_one_line_per_window() {
        let before = Refusal::RoomGapFound.total();
        mimid_telemetry::refusals::reset_test_clock();
        let captured = mimid_telemetry::logging::testing::lines(|| {
            for _ in 0..1_000 {
                log_room_gap(
                    "mimi://a.example/u/alice",
                    "mimi://a.example/r/one",
                    Some(3),
                );
            }
            mimid_telemetry::refusals::advance_test_clock(mimid_telemetry::refusals::WINDOW);
            log_room_gap(
                "mimi://a.example/u/alice",
                "mimi://a.example/r/one",
                Some(3),
            );
        });
        mimid_telemetry::refusals::reset_test_clock();
        assert_eq!(Refusal::RoomGapFound.total() - before, 1_001);
        assert_eq!(captured.len(), 2, "{captured:#?}");
        assert_eq!(captured[0]["level"], "INFO");
        assert_eq!(captured[0]["event"], "room_gap_found");
        assert_eq!(captured[0]["fields"]["user"], "mimi://a.example/u/alice");
        assert_eq!(captured[0]["fields"]["suppressed"], 0);
        assert_eq!(captured[1]["fields"]["suppressed"], 999);
    }

    /// Regression test for bead mimid-hehk.90: the hub's acceptance of a
    /// Commit whose stored copy `Member::process` merged first is done,
    /// not an error; nothing pending in the epoch it was built in is not
    /// merged. The states are a real group's: the Commit pending, merged
    /// by processing its own copy (RFC 9420 §12.4.2: a member's own
    /// Commit comes back), and cleared.
    #[test]
    fn a_commit_its_copy_merged_is_merged_already() {
        let identity =
            Identity::generate(b"alice", mimi_mls::Store::open_in_memory().unwrap()).unwrap();
        let mut member = Member::create(&identity, b"merged already", &[], &[]).unwrap();
        member
            .commit(&identity, &[], &[], &[], apply_commit_op)
            .unwrap();
        member.merge_pending_commit(&identity).unwrap();
        let built_in = member.epoch();
        let bundle = member
            .commit(&identity, &[], &[], &[], apply_commit_op)
            .unwrap();
        let wire = encode(&commit_request(&bundle, None).unwrap()).unwrap();
        assert_eq!(commit_epoch(&wire), Some(built_in));
        assert!(!merged_already(true, member.epoch(), commit_epoch(&wire)));

        member
            .process(&identity, &bundle.commit, apply_commit_op)
            .unwrap();
        assert!(!member.has_pending_commit());
        assert_eq!(member.epoch(), built_in + 1);
        assert!(merged_already(
            member.has_pending_commit(),
            member.epoch(),
            commit_epoch(&wire)
        ));

        // Cleared, not merged: the epoch has not moved.
        let bundle = member
            .commit(&identity, &[], &[], &[], apply_commit_op)
            .unwrap();
        let wire = encode(&commit_request(&bundle, None).unwrap()).unwrap();
        member.clear_pending_commit(&identity).unwrap();
        assert!(!merged_already(
            member.has_pending_commit(),
            member.epoch(),
            commit_epoch(&wire)
        ));
        assert_eq!(commit_epoch(b"not an UpdateRequest"), None);
    }

    /// A WG example of mimi-content-10 (crates/mimi-content/tests/
    /// fixtures/wg-10, with its PROVENANCE), as received from `sender`.
    fn wg_example(name: &str, sender: &str) -> ReceivedMessage {
        let path = format!(
            "{}/../mimi-content/tests/fixtures/wg-10/{name}.cbor",
            env!("CARGO_MANIFEST_DIR")
        );
        received(
            &std::fs::read(path).unwrap(),
            sender,
            "mimi://example.com/r/engineering_team",
            0,
        )
        .unwrap()
    }

    /// Oracle: mimi-content-10 §4.1's `contentType` of a SinglePart: the
    /// text part of a send or edit keeps the type the caller gave, and a
    /// caller that gives none keeps the `text/plain;charset=utf-8` every
    /// plain message had before mentions.
    #[test]
    fn a_text_part_uses_the_content_type_it_is_given() {
        let mut options = ContentOptions::new();
        assert_eq!(
            options.text_part("hello"),
            Part::Single {
                content_type: TEXT_PLAIN.to_owned(),
                content: b"hello".to_vec(),
            }
        );
        options.text_content_type = Some(mimi_content::MARKDOWN_CONTENT_TYPE.to_owned());
        assert_eq!(
            options.text_part("hello"),
            Part::Single {
                content_type: "text/markdown;variant=GFM-MIMI".to_owned(),
                content: b"hello".to_vec(),
            }
        );
    }

    /// A message of one `text/plain` part holding `text`, which need not
    /// be valid UTF-8.
    fn text_message(text: Vec<u8>) -> MimiContent {
        MimiContent {
            salt: [3; 16],
            replaces: None,
            topic_id: vec![],
            expires: None,
            in_reply_to: None,
            mimi_extensions: Extensions {
                sender_uri: Some("mimi://a.example/u/alice".to_owned()),
                room_uri: Some("mimi://a.example/r/x".to_owned()),
                other: BTreeMap::new(),
            },
            nested_part: NestedPart {
                disposition: Disposition::RENDER,
                language: String::new(),
                part: Part::Single {
                    content_type: TEXT_PLAIN.to_owned(),
                    content: text,
                },
            },
        }
    }

    fn decode_text_message(text: Vec<u8>) -> ReceivedMessage {
        received(
            &text_message(text).encode().unwrap(),
            "mimi://a.example/u/alice",
            "mimi://a.example/r/x",
            0,
        )
        .unwrap()
    }

    /// Oracle: mimi-content-10 §5.3 (the REACTION example is one reaction,
    /// U+2764), §5.7 (the UNLIKE example replaces the reaction: no new
    /// reaction), §5.2 (a reply is no reaction), Appendix B.2 (the
    /// multiple-reactions example names no message in `inReplyTo`, so
    /// there is nothing to react to).
    #[test]
    fn reactions_are_read_from_the_wg_examples() {
        let cathy = "mimi://example.com/u/cathy-washington";
        assert_eq!(
            wg_example("reaction", cathy).reactions(),
            Some(vec!["\u{2764}".to_owned()])
        );
        assert_eq!(wg_example("unlike", cathy).reactions(), None);
        assert_eq!(
            wg_example("reply", "mimi://example.com/u/bob-jones").reactions(),
            None
        );
        let multi = wg_example("multipart-2", "mimi://example.com/u/alice-smith");
        assert_eq!(multi.reactions(), None);
        // The same parts naming a message are three reactions.
        let mut content = multi.content.clone();
        content.in_reply_to = Some(MessageId([1; 32]));
        let again = received(
            &content.encode().unwrap(),
            "mimi://example.com/u/alice-smith",
            "mimi://example.com/r/engineering_team",
            0,
        )
        .unwrap();
        assert_eq!(
            again.reactions(),
            Some(vec![
                "\u{2764}".to_owned(),
                "\u{1f973}".to_owned(),
                "\u{1f91e}".to_owned()
            ])
        );
        // Over MAX_REACTION_LEN, or not text: a message, not a reaction.
        let mut long = multi.content;
        long.in_reply_to = Some(MessageId([1; 32]));
        long.nested_part = NestedPart {
            disposition: Disposition::REACTION,
            language: String::new(),
            part: Part::Single {
                content_type: "text/plain".to_owned(),
                content: vec![b'x'; MAX_REACTION_LEN + 1],
            },
        };
        let long = received(
            &long.encode().unwrap(),
            "mimi://example.com/u/alice-smith",
            "mimi://example.com/r/engineering_team",
            0,
        )
        .unwrap();
        assert_eq!(long.reactions(), None);
    }

    // Bead mimid-4lp4.4: the removed leaves are named from the leaves
    // before the Commit, and each becomes one event that survives the
    // journal (a replay delivers the same event, so the JMAP notice key is
    // the same).
    #[test]
    fn removed_leaves_are_named_from_the_tree_before_the_commit() {
        let client = |leaf: u32, user: &str| LeafUser {
            leaf,
            user: user.to_owned(),
        };
        let before = [
            client(0, "mimi://a.example/u/alice"),
            client(1, "mimi://b.example/u/erin"),
            client(3, "mimi://a.example/u/dave"),
        ];
        assert_eq!(
            users_of(&before, &[3, 1, 7]),
            ["mimi://a.example/u/dave", "mimi://b.example/u/erin", ""]
        );
        let events = removed_events("mimi://a.example/r/one", users_of(&before, &[1]), 5);
        assert_eq!(
            events,
            [Event::RemovedWithoutAppDataUpdate {
                room: "mimi://a.example/r/one".to_owned(),
                user: "mimi://b.example/u/erin".to_owned(),
                epoch: 5,
            }]
        );
        let replayed: Vec<Event> = events
            .iter()
            .cloned()
            .map(|e| Journaled::of(e).event())
            .collect();
        assert_eq!(replayed, events);
        assert!(removed_events("r", Vec::new(), 5).is_empty());
    }

    /// A daemon drives an agent from spawned tasks, which need `Send`
    /// futures; `Agent` is not `Sync`, so a future that holds `&Agent`
    /// across an await is not `Send`. A compile-time check of the public
    /// async methods.
    #[test]
    fn the_public_futures_are_send() {
        fn send<T: Send>(_: &T) {}
        async fn all(agent: &mut Agent) {
            send(&agent.consents());
            send(&agent.poll());
            send(&agent.publish_key_packages(1));
            send(&agent.host_room(&HostOptions::named("n")));
            send(&agent.invite("r", "u"));
            send(&agent.send_text("r", "t"));
            send(&agent.send_message("r", "t", &[]));
            let part = ExternalPart {
                content_type: String::new(),
                url: String::new(),
                expires: 0,
                size: 0,
                enc_alg: 0,
                key: vec![],
                nonce: vec![],
                aad: vec![],
                hash_alg: 0,
                content_hash: vec![],
                description: String::new(),
                filename: String::new(),
            };
            send(&agent.fetch_attachment("r", &part));
            send(&agent.leave("r"));
            send(&agent.allow("u"));
            send(&agent.allow_in_room("u", "r"));
            send(&agent.deny("u"));
            send(&agent.deny_in_room("u", "r"));
            send(&agent.request_consent("u"));
            send(&agent.request_consent_in_room("u", "r"));
            send(&agent.cancel_consent("u"));
        }
        let _ = all;
    }

    #[test]
    fn base32_is_rfc4648_lowercase_unpadded() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "my");
        assert_eq!(base32(b"foobar"), "mzxw6ytboi");
        assert_eq!(base32(&[0; 16]).len(), 26);
    }

    #[test]
    fn room_metadata_is_added_to_app_components_in_order() {
        let list = vec![0x08, 0x00, 0x21, 0x00, 0x22, 0x00, 0x25, 0x00, 0x27];
        assert_eq!(
            add_component_id(&list, ROOM_METADATA).unwrap(),
            [
                0x0a, 0x00, 0x21, 0x00, 0x22, 0x00, 0x23, 0x00, 0x25, 0x00, 0x27
            ]
        );
        assert_eq!(add_component_id(&list, 0x0022).unwrap(), list);
        assert!(add_component_id(&[0x03, 0, 0, 0], 1).is_err());
    }

    /// A message from Agent::send_message: its text is the text part and
    /// its attachments the ExternalParts; an attachment-only message has no
    /// text, and a text/plain part marked as an attachment is not the text.
    #[test]
    fn received_reads_text_and_attachments_of_a_process_all_message() {
        let external = |name: &str| NestedPart {
            disposition: Disposition::ATTACHMENT,
            language: String::new(),
            part: Part::External(crate::asset::seal(name.as_bytes()).unwrap().part(
                format!("https://a.example/assets/{name}"),
                "image/png".into(),
                name.into(),
                String::new(),
                0,
            )),
        };
        let text = |body: &str, disposition| NestedPart {
            disposition,
            language: String::new(),
            part: Part::Single {
                content_type: TEXT_PLAIN.to_owned(),
                content: body.as_bytes().to_vec(),
            },
        };
        let message_of = |parts: Vec<NestedPart>| {
            let content = MimiContent {
                salt: [1; 16],
                replaces: None,
                topic_id: vec![],
                expires: None,
                in_reply_to: None,
                mimi_extensions: Extensions::default(),
                nested_part: NestedPart {
                    disposition: Disposition::RENDER,
                    language: String::new(),
                    part: Part::Multi {
                        part_semantics: PartSemantics::ProcessAll,
                        parts,
                    },
                },
            };
            received(
                &content.encode().unwrap(),
                "mimi://a.example/u/a",
                "mimi://a.example/r/x",
                0,
            )
            .unwrap()
        };
        let both = message_of(vec![
            text("look", Disposition::RENDER),
            external("a.png"),
            external("b.png"),
        ]);
        assert_eq!(both.text.as_deref(), Some("look"));
        assert_eq!(
            both.attachments()
                .iter()
                .map(|p| p.filename.as_str())
                .collect::<Vec<_>>(),
            ["a.png", "b.png"]
        );
        let only = message_of(vec![
            text("notes", Disposition::ATTACHMENT),
            external("c.png"),
        ]);
        assert_eq!(only.text, None);
        assert_eq!(only.attachments().len(), 1);
    }

    /// Oracle: content-10 §4.4's depth-first part index, which AV metadata
    /// uses to name a part (draft-mahy-mimi-av-metadata-02 §3). A root
    /// processAll's leaf children are 1, 2, ...; a nested child's whole
    /// subtree counts before the next sibling.
    #[test]
    fn attachments_carry_their_depth_first_part_indices() {
        let external = |name: &str| NestedPart {
            disposition: Disposition::ATTACHMENT,
            language: String::new(),
            part: Part::External(crate::asset::seal(name.as_bytes()).unwrap().part(
                format!("https://a.example/assets/{name}"),
                "image/png".into(),
                name.into(),
                String::new(),
                0,
            )),
        };
        let text = |body: &str| NestedPart {
            disposition: Disposition::RENDER,
            language: String::new(),
            part: Part::Single {
                content_type: TEXT_PLAIN.to_owned(),
                content: body.as_bytes().to_vec(),
            },
        };
        let message_of = |nested_part| {
            let content = MimiContent {
                salt: [1; 16],
                replaces: None,
                topic_id: vec![],
                expires: None,
                in_reply_to: None,
                mimi_extensions: Extensions::default(),
                nested_part,
            };
            received(
                &content.encode().unwrap(),
                "mimi://a.example/u/a",
                "mimi://a.example/r/x",
                0,
            )
            .unwrap()
        };
        let flat = message_of(NestedPart {
            disposition: Disposition::RENDER,
            language: String::new(),
            part: Part::Multi {
                part_semantics: PartSemantics::ProcessAll,
                parts: vec![text("look"), external("a.png"), external("b.png")],
            },
        });
        let indexed = flat.attachments_with_indices();
        assert_eq!(
            indexed
                .iter()
                .map(|(index, part)| (*index, part.filename.as_str()))
                .collect::<Vec<_>>(),
            [(2, "a.png"), (3, "b.png")]
        );
        assert_eq!(
            flat.attachments()
                .iter()
                .map(|part| part.filename.as_str())
                .collect::<Vec<_>>(),
            ["a.png", "b.png"]
        );

        // The nested MultiPart is 1, its children are 2 and 3, so the
        // external sibling after it is 4, not 2. Only the top-level
        // external part is an attachment.
        let nested = message_of(NestedPart {
            disposition: Disposition::RENDER,
            language: String::new(),
            part: Part::Multi {
                part_semantics: PartSemantics::ProcessAll,
                parts: vec![
                    NestedPart {
                        disposition: Disposition::RENDER,
                        language: String::new(),
                        part: Part::Multi {
                            part_semantics: PartSemantics::ProcessAll,
                            parts: vec![text("nested"), external("nested.png")],
                        },
                    },
                    external("top.png"),
                ],
            },
        });
        let indexed = nested.attachments_with_indices();
        assert_eq!(indexed.len(), 1);
        assert_eq!(indexed[0].0, 4);
        assert_eq!(indexed[0].1.filename, "top.png");
        assert_eq!(nested.attachments().len(), 1);

        // One external part on its own is the root, part 0.
        let lone = message_of(external("only.png"));
        let indexed = lone.attachments_with_indices();
        assert_eq!(indexed.len(), 1);
        assert_eq!(indexed[0].0, 0);
        assert_eq!(indexed[0].1.filename, "only.png");
    }

    #[test]
    fn received_checks_sender_and_room_and_computes_the_id() {
        let content = MimiContent {
            salt: [7; 16],
            replaces: None,
            topic_id: vec![],
            expires: None,
            in_reply_to: None,
            mimi_extensions: Extensions {
                sender_uri: Some("mimi://a.example/u/alice".to_owned()),
                room_uri: Some("mimi://a.example/r/x".to_owned()),
                other: BTreeMap::new(),
            },
            nested_part: NestedPart {
                disposition: Disposition::RENDER,
                language: String::new(),
                part: Part::Single {
                    content_type: TEXT_PLAIN.to_owned(),
                    content: b"hi".to_vec(),
                },
            },
        };
        let bytes = content.encode().unwrap();
        let message = received(
            &bytes,
            "mimi://a.example/u/alice",
            "mimi://a.example/r/x",
            0,
        )
        .unwrap();
        assert_eq!(message.text.as_deref(), Some("hi"));
        assert_eq!(
            message.message_id,
            MessageId::compute(
                "mimi://a.example/u/alice",
                "mimi://a.example/r/x",
                &bytes,
                &[7; 16]
            )
            .unwrap()
        );
        // The claimed URIs are the sender's text, so the problem, which
        // reaches the log, does not repeat them (bead mimid-hehk.168).
        let wrong_sender =
            received(&bytes, "mimi://a.example/u/eve", "mimi://a.example/r/x", 0).unwrap_err();
        assert!(!wrong_sender.contains("u/alice"), "{wrong_sender}");
        let wrong_room = received(
            &bytes,
            "mimi://a.example/u/alice",
            "mimi://a.example/r/y",
            0,
        )
        .unwrap_err();
        assert!(!wrong_room.contains("r/x"), "{wrong_room}");
    }

    /// Bead mimid-hehk.308: a text past the receive limit is measured
    /// where `received` decodes it, and only its size is kept: no text,
    /// no `application_data`, and the content's text part emptied. The
    /// message ID still covers the bytes as received.
    #[test]
    fn an_oversized_received_text_is_withheld_before_it_is_copied() {
        let text = vec![b'a'; MAX_RECEIVED_TEXT_LEN + 1];
        let bytes = text_message(text).encode().unwrap();
        let message = received(
            &bytes,
            "mimi://a.example/u/alice",
            "mimi://a.example/r/x",
            0,
        )
        .unwrap();
        assert_eq!(
            message.withheld,
            Some(MAX_RECEIVED_TEXT_LEN as u64 + 1),
            "the size is what the store stubs"
        );
        assert_eq!(message.text, None);
        assert!(message.application_data.is_empty());
        let Part::Single { content, .. } = &message.content.nested_part.part else {
            panic!("the text part is still there: {:?}", message.content);
        };
        assert!(content.is_empty(), "the decoded copy is dropped too");
        assert_eq!(
            message.message_id,
            MessageId::compute(
                "mimi://a.example/u/alice",
                "mimi://a.example/r/x",
                &bytes,
                &[3; 16]
            )
            .unwrap()
        );
    }

    /// At the limit a text is kept whole, with the bytes as received;
    /// the limit changes nothing below it.
    #[test]
    fn a_received_text_at_the_limit_is_unchanged() {
        let text = "a".repeat(MAX_RECEIVED_TEXT_LEN);
        let bytes = text_message(text.as_bytes().to_vec()).encode().unwrap();
        let message = received(
            &bytes,
            "mimi://a.example/u/alice",
            "mimi://a.example/r/x",
            0,
        )
        .unwrap();
        assert_eq!(message.withheld, None);
        assert_eq!(message.text.as_deref(), Some(text.as_str()));
        assert_eq!(message.application_data, bytes);
        let Part::Single { content, .. } = &message.content.nested_part.part else {
            panic!("the text part: {:?}", message.content);
        };
        assert_eq!(content, text.as_bytes());
    }

    /// The length is the store's measure, the octets of the text's
    /// UTF-8 as `String::from_utf8_lossy` makes it, not the raw octets:
    /// invalid UTF-8 that would grow past the limit on decoding is
    /// withheld too.
    #[test]
    fn an_oversized_text_is_measured_as_lossy_utf8() {
        let raw = vec![0xff; MAX_RECEIVED_TEXT_LEN / 3 + 1];
        assert!(raw.len() < MAX_RECEIVED_TEXT_LEN);
        let message = decode_text_message(raw);
        assert_eq!(
            message.withheld,
            Some((MAX_RECEIVED_TEXT_LEN as u64 / 3 + 1) * 3)
        );
        assert_eq!(message.text, None);
        assert!(message.application_data.is_empty());
    }

    /// `utf8_lossy_len` is exactly the length of the string
    /// `String::from_utf8_lossy` would make (the store's measure), for
    /// valid and invalid sequences.
    #[test]
    fn the_lossy_utf8_length_matches_the_standard_library() {
        let cases: &[&[u8]] = &[
            b"",
            b"ascii",
            "\u{e9}\u{20ac}\u{1f600}".as_bytes(),
            b"\xff",
            b"\xff\xff",
            b"\xe2\x82",
            b"\xe2\x82\xac",
            b"\xf0\x9f\x98\x80",
            b"\xed\xa0\x80",
            b"\xc0\xaf",
            b"\xf4\x90\x80\x80",
            b"a\xffb\xe2\x82c",
        ];
        for case in cases {
            assert_eq!(
                utf8_lossy_len(case),
                String::from_utf8_lossy(case).len(),
                "{case:?}"
            );
        }
        for first in 0..=u8::MAX {
            for second in 0..=u8::MAX {
                let case = [first, second];
                assert_eq!(
                    utf8_lossy_len(&case),
                    String::from_utf8_lossy(&case).len(),
                    "{case:?}"
                );
            }
        }
    }

    /// The journal entry of a withheld text holds the content with its
    /// text part emptied, and not the text or `application_data`, so the
    /// journal does not keep what the message does not (bead
    /// mimid-hehk.308). Replaying it gives the same withheld message.
    #[test]
    fn a_withheld_received_text_is_not_journaled() {
        let message = decode_text_message(vec![b'a'; MAX_RECEIVED_TEXT_LEN + 1]);
        let journaled = Journaled::of(Event::Message(Box::new(message.clone())));
        let encoded = serde_json::to_string(&journaled).unwrap();
        assert!(
            encoded.len() < MAX_RECEIVED_TEXT_LEN,
            "the entry holds no text: {} octets",
            encoded.len()
        );
        assert!(!encoded.contains(&"a".repeat(1024)), "{encoded:.200}");
        let Event::Message(replayed) = journaled.event() else {
            panic!("a message comes back: {encoded:.200}");
        };
        assert_eq!(replayed.withheld, Some(MAX_RECEIVED_TEXT_LEN as u64 + 1));
        assert_eq!(replayed.text, None);
        assert!(replayed.application_data.is_empty());
        assert_eq!(replayed.content, message.content);
        assert_eq!(replayed.message_id, message.message_id);
    }
}

#[cfg(test)]
#[path = "agent_didwebvh_tests.rs"]
mod didwebvh_tests;

#[cfg(test)]
#[path = "agent_policy_tests.rs"]
mod policy_tests;

#[cfg(test)]
#[path = "agent_lookup_tests.rs"]
mod lookup_tests;

#[cfg(all(test, feature = "fail-points"))]
mod reciprocal_grant_tests;
