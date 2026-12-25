//! The store's records (docs/design/agent-frontends.md §2, "Data model"):
//! what the agent keeps in plaintext, in terms of no one front end.
//!
//! Every record is named by a store key ([`Key`]): a ULID minted by the
//! store, the same form as crate-jmap's `MemoryBackend` ids, so a key is
//! a valid RFC 8620 Id. A record a front end's write made may have that
//! front end's id as its key instead (a JMAP write keeps its JMAP id;
//! [`crate::action`]). Users are named by their MIMI user URI everywhere,
//! never by a key, so a record never needs another to say who it means.
//!
//! Room, SystemChat, Message, Person, Client, Ban and ReadPosition records carry an
//! [`Ext`] map, keyed by front end (`"jmap"`, `"irc"`): the store saves
//! it with the record and never reads it.
//!
//! # Limitations
//!
//! - Times are milliseconds since the UNIX epoch; a finer time in a JMAP
//!   object is cut to the millisecond (the JMAP front end keeps its text,
//!   in `ext["jmap"]`).
//! - A participant whose role the agent could not read has no role index
//!   ([`Participant::role`] is `None`) until the next sync sets it.
//! - A read position may name a room the store does not hold: one a
//!   client named. A room deleted here ([`crate::Store::forget_room`])
//!   takes its messages, bans and read positions with it.

use std::collections::BTreeMap;

use mimi_room_policy::{BANNED_ROLE_INDEX, Capability};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::content::BodyType;
use crate::report::KeptFrank;

/// A store key (see the module documentation).
pub type Key = String;

/// Front-end extensions of a record: front-end name to that front end's
/// JSON. The store keeps and saves it and never reads it.
pub type Ext = BTreeMap<String, serde_json::Value>;

/// `N` octets, written as lowercase hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Octets<const N: usize>(pub [u8; N]);

impl Octets<32> {
    /// The reference octets of this MIMI message ID
    /// ([`crate::convert::message_ref`]).
    #[must_use]
    pub fn reference(&self) -> crate::convert::MessageRef {
        crate::convert::message_ref(&mimi_content::MessageId(self.0))
    }
}

impl<const N: usize> Serialize for Octets<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&crate::blobs::hex(&self.0))
    }
}

impl<'de, const N: usize> Deserialize<'de> for Octets<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Octets::from_hex(&text).ok_or_else(|| {
            serde::de::Error::custom(format!("not {N} octets of lowercase hex: {text:?}"))
        })
    }
}

impl<const N: usize> Octets<N> {
    /// `text` as `N` octets, or `None` unless it is exactly `2N` lowercase
    /// hex digits.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        let digits = text.as_bytes();
        if digits.len() != 2 * N {
            return None;
        }
        let value = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        let mut out = [0u8; N];
        let (pairs, _) = digits.as_chunks::<2>();
        for (octet, [high, low]) in out.iter_mut().zip(pairs) {
            *octet = value(*high)? << 4 | value(*low)?;
        }
        Some(Self(out))
    }
}

/// Where a room stands for this user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum RoomStatus {
    /// The user is in the room.
    Active,
    /// The user asked to leave and the hub has not yet removed them.
    Leaving,
    /// The user is out of the room.
    Left,
}

/// A participant of a room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Participant {
    /// The user URI.
    pub user: String,
    /// The room-policy-04 role index, or `None` until a sync sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<u32>,
}

/// One MIMI room the user is or was in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Room {
    /// The store key.
    pub key: Key,
    /// The room URI.
    pub uri: String,
    /// The room's `room_name`, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The room's `room_subject` (protocol-07 §7.6), if it has room
    /// metadata; empty when no subject is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Who last changed the subject, and when, if a change was seen;
    /// `None` for a subject the room had when the record was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_set: Option<SubjectSet>,
    /// Where the room stands.
    pub status: RoomStatus,
    /// The participants, banned ones included, with their roles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub participants: Vec<Participant>,
    /// The room's role names by index.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub role_names: BTreeMap<u32, String>,
    /// The room's role capabilities by role index: each role's
    /// room-policy-04 §3 `role_capabilities`, as their §10.2 registry
    /// values. What a participant may do is read from here, not from the
    /// role's name ([`Room::is_moderator`], [`Room::may_send`]; decision
    /// mimid-1wgh.203). Empty for a room without a `roles_list`, and in a
    /// record written before they were kept, which a sync fills from the
    /// group of an active room.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub role_capabilities: BTreeMap<u32, Vec<u16>>,
    /// The user's local expiry policy for the room, in seconds
    /// (draft-atwood-jmap-chat-00 §Chat `messageExpirySeconds`): a
    /// message older than this, counted from its arrival here
    /// ([`Message::received_at`]), is deleted ([`crate::expiry`]). `None`
    /// or 0: none. Not sent to anyone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_expiry_seconds: Option<u64>,
    /// A one-to-one room (docs/design/client-survey.md §10 S2;
    /// docs/design/agent-frontends.md §7.29): a room-policy-04 §5
    /// `fixed_membership` room with `max_users` 2, as
    /// [`crate::Store::open_direct`] makes them, read from the room's
    /// policy when the room is first seen (`Agent::is_direct`);
    /// [`Room::direct_peer`] says whom it is with.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct: bool,
    /// For a one-to-one room whose first invite is waiting for the
    /// other user's consent, that user (decision mimid-1wgh.369). Kept
    /// so [`crate::Store::open_direct`] finds the same room after a
    /// restart instead of making a second one; cleared as soon as the
    /// user is in the participant list, and never reported as the
    /// peer once they have been removed or banned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_direct_peer: Option<String>,
    /// The URI of this room's parent room, if it is a parent-dependent
    /// room (room-policy-04 §5 `parent_room`; `Agent::parent_room`), read
    /// from the room's policy when the record is made. A call made by
    /// [`crate::Store::start_call`] is such a room, with the chat it was
    /// started from as its parent; so is any other sub-room, which
    /// [`Room::call`] tells apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// A call's own room, as [`crate::Store::start_call`] makes them: the
    /// room carries the call marker (`Agent::is_call_room`; INVENTED, NOT
    /// FROM SPEC, decision mimid-1wgh.205), read when the record is made.
    /// This, not [`Room::parent`], is how a front end tells a call from a
    /// chat (bead mimid-7n7n.12).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub call: bool,
    /// The room is discoverable: its `base_room_policy` has
    /// `discoverable` true (room-policy-04 §5; `Agent::is_discoverable`).
    /// Read when the record is made and kept at every sync that sees it
    /// change (decision mimid-1wgh.328); a record written before it was
    /// kept has it false until the next sync of an active room.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub discoverable: bool,
    /// The room is open to join: role 0 holds `canOpenJoin`
    /// (room-policy-04 §8.1.1; `Agent::is_open_join`), so a user not in
    /// it may add themselves. Kept as [`Room::discoverable`] is.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub open_join: bool,
    /// Who last changed [`Room::discoverable`] or [`Room::open_join`],
    /// and when, if a change was seen (`Event::RoomAccessChanged`);
    /// `None` for the access the room had when the record was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_set: Option<SubjectSet>,
    /// Front-end extensions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ext: Ext,
}

impl Room {
    /// The other user of a one-to-one room: for a [`Room::direct`] room
    /// whose participants, the banned left out, are `user` and one other,
    /// that other's URI. While the other has not joined yet, the
    /// [`Room::pending_direct_peer`] their invite is waiting for. `None`
    /// for any other room, for a direct one whose other participant has
    /// not been added without a pending invite, and for one whose other
    /// participant has since been removed or banned.
    #[must_use]
    pub fn direct_peer(&self, user: &str) -> Option<&str> {
        if !self.direct {
            return None;
        }
        match self.others(user)[..] {
            [other] => return Some(other),
            [] => {}
            _ => return None,
        }
        // A banned participant is left out of `others`; a participant
        // who has been here is not the pending invite's, even after
        // being removed.
        if self.participants.iter().any(|p| p.user != user) {
            return None;
        }
        self.pending_direct_peer.as_deref()
    }

    /// Clears [`Room::pending_direct_peer`] once that user is in the
    /// participant list (decision mimid-1wgh.369).
    pub fn clear_pending_direct_peer_if_joined(&mut self) {
        if let Some(peer) = &self.pending_direct_peer
            && self.participants.iter().any(|p| &p.user == peer)
        {
            self.pending_direct_peer = None;
        }
    }

    /// The room's participants other than `user`, the banned left out, in
    /// the order the record lists them: who a call started from this room
    /// is among ([`crate::Store::start_call`]).
    #[must_use]
    pub fn others(&self, user: &str) -> Vec<&str> {
        self.participants
            .iter()
            .filter(|p| p.user != user && !self.is_banned(p))
            .map(|p| p.user.as_str())
            .collect()
    }

    /// Whether `participant` is banned: holds role 1, and role 1 is named
    /// "banned" (room-policy-04 §8.1.3 fixes both). A role named "banned"
    /// at another index is an ordinary role.
    #[must_use]
    pub fn is_banned(&self, participant: &Participant) -> bool {
        participant.role == Some(BANNED_ROLE_INDEX)
            && self
                .role_names
                .get(&BANNED_ROLE_INDEX)
                .is_some_and(|name| name == "banned")
    }

    /// Whether `participant`'s role holds any of the capabilities in
    /// [`MODERATION`] (room-policy-04 §8.1.2, §8.1.3): who an IRC channel
    /// operator or a JMAP Chat admin is (decision mimid-1wgh.203 item 3).
    /// Never a banned participant. A record without
    /// [`Room::role_capabilities`] goes by the role's name, "admin", as
    /// before they were kept.
    #[must_use]
    pub fn is_moderator(&self, participant: &Participant) -> bool {
        let Some(role) = participant.role else {
            return false;
        };
        if self.is_banned(participant) {
            return false;
        }
        if self.role_capabilities.is_empty() {
            return self.role_names.get(&role).is_some_and(|n| n == "admin");
        }
        self.role_capabilities
            .get(&role)
            .is_some_and(|caps| is_moderation(caps))
    }

    /// Whether `user` may send messages to the room: their role holds
    /// `canSendMessage` (room-policy-04 §8.3). A front end can show a
    /// room the user may only read, and refuse at once a send the hub
    /// would refuse (decision mimid-1wgh.203 items 4 and 5). A banned
    /// user may not. True when it cannot be told: a room without a
    /// `roles_list`, a record without [`Room::role_capabilities`], or a
    /// user who is not listed or whose role is not known yet; the hub
    /// decides then.
    #[must_use]
    pub fn may_send(&self, user: &str) -> bool {
        let Some(participant) = self.participants.iter().find(|p| p.user == user) else {
            return true;
        };
        if self.is_banned(participant) {
            return false;
        }
        let Some(role) = participant.role else {
            return true;
        };
        if self.role_capabilities.is_empty() {
            return true;
        }
        self.role_capabilities
            .get(&role)
            .is_some_and(|caps| caps.contains(&Capability::CAN_SEND_MESSAGE.0))
    }
}

/// The capabilities any one of which makes a role's holders moderators
/// ([`Room::is_moderator`]): what an IRC channel operator can do, KICK,
/// `+b` and `+o` (room-policy-04 §8.1.2, §8.1.3; decision mimid-1wgh.203
/// item 3).
pub const MODERATION: [Capability; 5] = [
    Capability::CAN_KICK,
    Capability::CAN_REMOVE_PARTICIPANT,
    Capability::CAN_BAN,
    Capability::CAN_UN_BAN,
    Capability::CAN_CHANGE_USER_ROLE,
];

/// Whether `capabilities`, room-policy-04 §10.2 values, hold any of
/// [`MODERATION`].
#[must_use]
pub fn is_moderation(capabilities: &[u16]) -> bool {
    MODERATION.iter().any(|c| capabilities.contains(&c.0))
}

/// A change of a room's subject ([`Room::subject_set`]) or access
/// ([`Room::access_set`]): the Commit that made it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubjectSet {
    /// The user URI of the Commit's sender, if known
    /// (`Event::MembersChanged`'s `committer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// The hub's acceptance time of the Commit, in milliseconds since the
    /// epoch.
    pub at: u64,
}

/// Who sent a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum Sender {
    /// A user, by URI: the authenticated MLS sender, or the user for
    /// their own messages.
    User(String),
    /// The agent itself: a notice ([`Message::notice`]).
    Agent,
}

/// What a message replies to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum Reply {
    /// A stored message, by key.
    Message(Key),
    /// A message not stored here, by the reference octets of its MIMI
    /// message ID.
    Reference(Octets<10>),
}

/// An attachment of a message whose content is in the blob store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Attachment {
    /// The blob id (`s` and the SHA-256 hex of the content).
    pub blob_id: String,
    /// The file name, made safe ([`crate::content::safe_filename`]).
    pub file_name: String,
    /// The media type.
    pub media_type: String,
    /// The content's length in octets.
    pub size: u64,
    /// The content's SHA-256, as hex.
    pub sha256: String,
    /// AV metadata hint: the image or video width in pixels, as the
    /// sender claimed it (draft-mahy-mimi-av-metadata-02 §3). `None`
    /// when the message carried no such hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u64>,
    /// AV metadata hint: the image or video height in pixels, as the
    /// sender claimed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u64>,
    /// AV metadata hint: the audio or video duration in milliseconds,
    /// as the sender claimed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration: Option<u64>,
    /// AV metadata hint: the accessibility text for the media, as the
    /// sender claimed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt: Option<String>,
}

/// A call to join that a message carries: a part of disposition
/// `session` (mimi-content-10 §4.4, §5.10; docs/design/agent-frontends.md
/// §7.24). Never fetched; the front ends show it as a link only if
/// [`Call::is_link`], and otherwise as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Call {
    /// The URL, as received, cut to
    /// [`crate::content::MAX_CALL_URL_LEN`] octets.
    pub url: String,
    /// The part's description, as received, cut to
    /// [`crate::content::MAX_CALL_DESCRIPTION_CHARS`]; empty if none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// The part's `expires`, in seconds since the UNIX epoch, or `None`
    /// for an inline part or an `expires` of 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<u32>,
}

impl Call {
    /// Whether the URL may be shown as a link
    /// ([`crate::content::is_call_link`]).
    #[must_use]
    pub fn is_link(&self) -> bool {
        crate::content::is_call_link(&self.url)
    }

    /// The call as one line of text, as the front ends show it where they
    /// show text (docs/design/agent-frontends.md §7.24): `call:
    /// <description> <<url>>` for a link, `call: <description> (not a web
    /// link: <url>)` otherwise, the description left out when empty, and
    /// every control character a space.
    #[must_use]
    pub fn text(&self) -> String {
        let one_line = |text: &str| -> String {
            text.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect()
        };
        let mut line = "call:".to_owned();
        let description = one_line(&self.description);
        if !description.trim().is_empty() {
            line.push(' ');
            line.push_str(description.trim());
        }
        let url = one_line(&self.url);
        if self.is_link() {
            line.push_str(&format!(" <{url}>"));
        } else {
            line.push_str(&format!(" (not a web link: {url})"));
        }
        line
    }
}

/// A reaction to a message (mimi-content-10 §5.3): one reaction part of
/// a message of disposition `reaction` whose `inReplyTo` names the
/// message it is kept on. Taken back by a message that replaces the
/// reaction's message (§5.7, "Unlike").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Reaction {
    /// Its key among the message's reactions: for one received, the
    /// `senderMsgId` of the reaction's message (with `-<n>` after it for
    /// its part `n` past the first, Appendix B.2); for one the user sent,
    /// the key the front end gave ([`crate::Store::react`]), so a JMAP
    /// client's `senderReactionId` is kept.
    pub key: Key,
    /// The user URI of who reacted: the authenticated MLS sender.
    pub sender: String,
    /// The reaction, as received: an emoji sequence, typically.
    pub reaction: String,
    /// The MIMI message ID of the reaction's message, all 32 octets,
    /// which an unlike replaces.
    pub mimi_id: Octets<32>,
    /// The reaction's `inReplyTo`, all 32 octets: the version of the
    /// message it reacts to, which an unlike sends again
    /// (mimi-content-10 §9.3).
    pub in_reply_to: Octets<32>,
    /// The hub's acceptance time of the reaction's message, in
    /// milliseconds.
    pub accepted_at: u64,
    /// The device that sent the reaction, a [`Client`] key
    /// ([`mimid_agent_core::fingerprint::client_id`] of the reacting
    /// leaf's key), as [`Message::sender_client`] is for a message; `None`
    /// for one this device sent, and for one journaled before the key
    /// was kept (docs/design/identity-trust.md §5.3; decision
    /// mimid-islt). JMAP projects it as `Reaction.senderDeviceId`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_client: Option<Key>,
    /// What the store knew of the device that sent the reaction when it
    /// arrived, as [`Message::sender_trust`] is for a message
    /// (docs/design/identity-trust.md §5.3; bead mimid-hehk.126): a
    /// snapshot, never rewritten by a later verification or by the
    /// Message's edits or retractions (decision mimid-islt). JMAP
    /// projects it as `Reaction.senderTrust`. `None` for one this device
    /// sent, and for one whose sender's binding was not kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_trust: Option<SenderTrust>,
}

/// The key of an extension a message carries (mimi-content-10 §4.3
/// `name = int / tstr`), as [`mimi_content::ExtensionKey`] has it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ExtensionName {
    /// A non-negative integer key.
    Uint(u64),
    /// A negative integer key, by its CBOR argument `n`: the key is
    /// `-1 - n`.
    Nint(u64),
    /// A text key, for private use.
    Text(String),
}

impl ExtensionName {
    /// `key` as kept.
    #[must_use]
    pub fn of(key: &mimi_content::ExtensionKey) -> Self {
        match key {
            mimi_content::ExtensionKey::Uint(n) => Self::Uint(*n),
            mimi_content::ExtensionKey::Nint(n) => Self::Nint(*n),
            mimi_content::ExtensionKey::Text(t) => Self::Text(t.clone()),
        }
    }

    /// The key as mimi-content has it.
    #[must_use]
    pub fn key(&self) -> mimi_content::ExtensionKey {
        match self {
            Self::Uint(n) => mimi_content::ExtensionKey::Uint(*n),
            Self::Nint(n) => mimi_content::ExtensionKey::Nint(*n),
            Self::Text(t) => mimi_content::ExtensionKey::Text(t.clone()),
        }
    }
}

/// An extension a message carries beside `senderUri` and `roomUri`
/// (mimi-content-10 §4.3 `mimiExtensions`), its value exactly as received
/// or sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Extension {
    /// Its key.
    pub name: ExtensionName,
    /// Its value: one deterministically encoded CBOR item, as hex.
    pub value: String,
}

impl Extension {
    /// The value's CBOR octets, if `value` is hex.
    #[must_use]
    pub fn octets(&self) -> Option<Vec<u8>> {
        crate::content::unhex(&self.value)
    }
}

/// The `mimid-on-behalf-of` extension of a message
/// ([`ON_BEHALF_OF_KEY`]; docs/design/marmot-bridge.md §3.2): whom a
/// bridge or another relay sent the message for. Never authenticated: the
/// sender is the MLS sender, and this is what they say.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OnBehalfOf {
    /// The person's URI on their own network (`nostr:npub1...`).
    pub uri: String,
    /// Their display name, if one was given.
    pub name: Option<String>,
    /// The id of the original message on its network, if given.
    pub src: Option<String>,
}

/// The text key of mimid's private on-behalf-of extension
/// (docs/design/marmot-bridge.md §3.2; nostr-comparison.md N7):
/// INVENTED, NOT FROM SPEC, a private-use text key (mimi-content-10
/// §4.3, §8.2.1). Its value is a CBOR map with text keys `uri`, `name`
/// (text or null) and `src`.
pub const ON_BEHALF_OF_KEY: &str = "mimid-on-behalf-of";

/// An earlier version of an edited message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Revision {
    /// Its body.
    pub body: String,
    /// Its body type.
    pub body_type: BodyType,
    /// When it was replaced, in milliseconds.
    pub edited_at: u64,
}

/// A deleted message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Deletion {
    /// When, in milliseconds.
    pub at: u64,
    /// Retracted by its sender for everyone (mimi-content-10 §5.6), not
    /// only hidden here.
    pub for_all: bool,
}

/// What a notice of the agent's says ([`crate::notice`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum NoticeKind {
    /// A contact's did:webvh identity changed (`Event::IdentityChanged`).
    #[serde(rename_all = "camelCase")]
    IdentityChanged {
        /// The contact's user URI.
        user: String,
        /// The SCID first seen for them.
        pinned: String,
        /// The SCID now presented, or `None` for a BasicCredential.
        presented: Option<String>,
    },
    /// A member's X.509 certificate does not validate against the agent's
    /// anchors; the member stays (`Event::CertificateUnverified`;
    /// decisions mimid-1wgh.189, mimid-1wgh.190).
    #[serde(rename_all = "camelCase")]
    CertificateUnverified {
        /// The user URI the certificate presents, unverified; empty if it
        /// names none.
        user: String,
        /// The SHA-256 of the end-entity certificate, lowercase hex.
        certificate: String,
        /// Whether a certificate of the path expired.
        expired: bool,
        /// Why it does not validate, in English.
        problem: String,
    },
    /// A client of a member was removed for lacking AppDataUpdate
    /// (`Event::RemovedWithoutAppDataUpdate`).
    #[serde(rename_all = "camelCase")]
    RemovedWithoutAppDataUpdate {
        /// The member's user URI, empty if the leaf named none.
        user: String,
        /// The epoch of the removing Commit.
        epoch: u64,
    },
    /// Messages of the room could not be delivered: the provider no
    /// longer had what this device missed (`Event::MessagesLost`;
    /// decision mimid-1wgh.83).
    #[serde(rename_all = "camelCase")]
    MessagesLost {
        /// The hub acceptance time of the last message before the gap, in
        /// milliseconds since the UNIX epoch, if there was one.
        from: Option<u64>,
        /// That of the last message lost.
        to: u64,
    },
    /// The provider cannot be reached: syncs fail, and messages the user
    /// sends are queued (bead mimid-7n7n.20; [`crate::reachability`]).
    ProviderUnreachable,
    /// The provider can be reached again, after a
    /// [`NoticeKind::ProviderUnreachable`].
    ProviderReachable,
    /// A device not seen before appeared for a person who already had
    /// one, or for the user (docs/design/identity-trust.md §5.4; decision
    /// mimid-1wgh.209). INVENTED, NOT FROM SPEC.
    #[serde(rename_all = "camelCase")]
    NewDevice {
        /// The device's user URI, normalized; the user's own for one of
        /// theirs.
        user: String,
        /// The device's [`Client`] key.
        client: Key,
        /// Its fingerprint ([`Client::fingerprint`]), if it has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<String>,
        /// For one of the user's own: how many devices of the user's are
        /// leaves of the rooms this device is in, it and this device
        /// included, when the notice was made (docs/design/self-room.md
        /// §8.2; decision mimid-1wgh.249). `None` for a contact's.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        devices: Option<u32>,
    },
    /// The user accepted a contact's changed did:webvh identity
    /// ([`crate::Store::accept_identity`]; docs/design/identity-trust.md
    /// §4.3; decision mimid-1wgh.210). INVENTED, NOT FROM SPEC.
    #[serde(rename_all = "camelCase")]
    IdentityAccepted {
        /// The contact's user URI, normalized.
        user: String,
        /// The SCID they were pinned to before, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous: Option<String>,
        /// The SCID they are pinned to now; `None` for the downgrade,
        /// which removed the pin, and whose text warns of it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scid: Option<String>,
    },
    /// The user verified or unverified a person, or one device
    /// (docs/design/identity-trust.md §5.1, §5.2; decision
    /// mimid-1wgh.207). INVENTED, NOT FROM SPEC.
    #[serde(rename_all = "camelCase")]
    VerificationChanged {
        /// The person's user URI, normalized.
        user: String,
        /// The device's [`Client`] key; `None` for the person's
        /// did:webvh identity ([`Person::verified_scid`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client: Option<Key>,
        /// Verified (`true`) or unverified.
        verified: bool,
    },
    /// A change of the user's to a message that the agent queued was
    /// refused by the hub when the agent sent it again, and is undone
    /// here ([`crate::queued`]; bead mimid-7n7n.30). INVENTED, NOT FROM
    /// SPEC.
    #[serde(rename_all = "camelCase")]
    ChangeRefused {
        /// What the change was.
        change: RefusedChange,
        /// The key of the message it changed.
        message: Key,
    },
    /// The agent's answer to a command the owner wrote in the system
    /// Chat ([`crate::service`]; bead mimid-7n7n.31; decision
    /// mimid-1wgh.222). INVENTED, NOT FROM SPEC.
    CommandAnswer,
    /// A leaf of the user's own in their self room does not carry this
    /// device's did:webvh SCID, so its operations on the user's shared
    /// state are ignored (docs/design/self-room.md §8.1; decision
    /// mimid-1wgh.249): the downgrade notice of
    /// [`NoticeKind::IdentityChanged`], for the user's own account.
    /// INVENTED, NOT FROM SPEC.
    #[serde(rename_all = "camelCase")]
    OwnIdentityChanged {
        /// The user's own URI, normalized.
        user: String,
        /// The device's [`Client`] key.
        client: Key,
        /// This device's SCID.
        scid: String,
        /// The SCID the leaf presents, or `None` for another credential.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        presented: Option<String>,
    },
    /// Self-state entries from the user's other devices were refused
    /// because the self-state table is full and none of it can be evicted
    /// ([`crate::self_state::apply`]; decisions mimid-1wgh.242 item 6, mimid-1wgh.247).
    /// INVENTED, NOT FROM SPEC.
    SelfStateFull,
    /// A contact name this device gave and sent into the self room when
    /// it migrated was replaced by another device's name for the same
    /// contact (docs/design/self-room.md §9; [`crate::self_state::migrate`];
    /// decisions mimid-1wgh.238, mimid-1wgh.256), or a name this device
    /// showed was replaced by a rename made without seeing it (§5.2;
    /// [`crate::self_state::apply`]; decision mimid-1wgh.350). INVENTED,
    /// NOT FROM SPEC.
    #[serde(rename_all = "camelCase")]
    NameReplaced {
        /// The contact's user URI, normalized.
        user: String,
        /// The name this device gave or showed, which lost.
        replaced: String,
        /// The name that replaced it.
        by: String,
    },
    /// A received message's text, or its edit's, was longer than
    /// [`crate::content::MAX_RECEIVED_TEXT_LEN`] and was not kept: the
    /// message is shown without it ([`Message::withheld`]). INVENTED,
    /// NOT FROM SPEC; decision mimid-1wgh.381.
    #[serde(rename_all = "camelCase")]
    TextTooLong {
        /// The key of the message kept without its text.
        message: Key,
        /// The text's size in octets.
        octets: u64,
    },
}

/// What a change named by [`NoticeKind::ChangeRefused`] was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum RefusedChange {
    /// An edit of the user's message.
    Edit,
    /// The retraction of the user's message.
    Retraction,
    /// A reaction to a message.
    Reaction,
    /// The take-back of a reaction.
    Unreaction,
}

impl NoticeKind {
    /// Whether the notice is about the account, this agent or a person,
    /// and not about one room (bead mimid-7n7n.28; decision
    /// mimid-1wgh.202, Mark's B). Such a notice is stored once, in the
    /// [`SystemChat`], keyed without a room; IRC shows it as a NOTICE
    /// from the `*mimid` service nick. INVENTED, NOT FROM SPEC.
    ///
    /// Room-level: a removal from this room
    /// ([`NoticeKind::RemovedWithoutAppDataUpdate`]), this room's
    /// lost messages ([`NoticeKind::MessagesLost`]), a change to one of
    /// its messages the room refused ([`NoticeKind::ChangeRefused`]) and
    /// a text too long to keep ([`NoticeKind::TextTooLong`]).
    /// Every other kind is
    /// account-level: the provider's reachability is a fact about this
    /// device; a changed or accepted identity, a new device, a
    /// certificate that does not validate and a verification are facts
    /// about a person, the same in every room they share.
    #[must_use]
    pub fn is_account_level(&self) -> bool {
        match self {
            Self::RemovedWithoutAppDataUpdate { .. }
            | Self::MessagesLost { .. }
            | Self::ChangeRefused { .. }
            | Self::TextTooLong { .. } => false,
            Self::IdentityChanged { .. }
            | Self::CertificateUnverified { .. }
            | Self::ProviderUnreachable
            | Self::ProviderReachable
            | Self::NewDevice { .. }
            | Self::IdentityAccepted { .. }
            | Self::VerificationChanged { .. }
            | Self::CommandAnswer
            | Self::OwnIdentityChanged { .. }
            | Self::SelfStateFull
            | Self::NameReplaced { .. } => true,
        }
    }
}

/// What the store knew of the device that sent a received message when
/// it arrived: the one value a front end renders
/// (docs/design/identity-trust.md §2.3; decision mimid-1wgh.207).
/// INVENTED, NOT FROM SPEC, names and order both. [`SenderTrust::of`]
/// computes it; the first rule that applies wins, in the order of the
/// variants.
///
/// Front ends mark only [`SenderTrust::Changed`],
/// [`SenderTrust::CertificateUnverified`] and [`SenderTrust::Unverified`]
/// ([`SenderTrust::is_marked`]): those contradict a pin, the anchors, or
/// the user's own verification of the person. A BasicCredential device
/// is not marked, or the mark would be on everything and mean nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum SenderTrust {
    /// The leaf breaks the person's pinned SCID: another SCID, or
    /// another credential (binding `didWebvhChanged`).
    Changed,
    /// An `x509` leaf whose chain did not validate (binding
    /// `x509Unverified`).
    CertificateUnverified,
    /// The user verified this device, or verified the person's SCID
    /// ([`Person::verified_scid`]) and the leaf presents it.
    Verified,
    /// The user verified this person, by SCID or by one of their devices,
    /// and nothing they verified covers this device: the device that
    /// turns up after the user compared fingerprints with the real ones.
    Unverified,
    /// A did:webvh leaf of the pinned SCID; nothing compared.
    Pinned,
    /// An `x509` leaf whose chain validated; nothing compared.
    Certified,
    /// A BasicCredential leaf; the provider's word only.
    Provider,
}

impl SenderTrust {
    /// The sender trust of a device bound by `binding`, given whether the
    /// user verified the device itself (`device_verified`, its
    /// [`Client::verified_at`]), the SCID the user verified for its
    /// person (`verified_scid`, [`Person::verified_scid`]), and whether
    /// the user verified any device of that person
    /// (`person_has_verified_device`): docs/design/identity-trust.md
    /// §2.3, the first row that applies.
    #[must_use]
    pub fn of(
        binding: &mimid_agent_core::SenderBinding,
        device_verified: bool,
        verified_scid: Option<&str>,
        person_has_verified_device: bool,
    ) -> Self {
        use mimid_agent_core::SenderBinding as B;
        match binding {
            B::DidWebvhChanged { .. } => return Self::Changed,
            B::X509Unverified { .. } => return Self::CertificateUnverified,
            _ => {}
        }
        let scid_verified = matches!(
            binding,
            B::DidWebvh { scid, .. } if Some(scid.as_str()) == verified_scid
        );
        if device_verified || scid_verified {
            return Self::Verified;
        }
        if verified_scid.is_some() || person_has_verified_device {
            return Self::Unverified;
        }
        match binding {
            B::DidWebvh { .. } => Self::Pinned,
            B::X509 { .. } => Self::Certified,
            _ => Self::Provider,
        }
    }

    /// Whether a front end marks a message of this trust, because it
    /// contradicts something (docs/design/identity-trust.md §2.3).
    #[must_use]
    pub fn is_marked(self) -> bool {
        matches!(
            self,
            Self::Changed | Self::CertificateUnverified | Self::Unverified
        )
    }
}

/// What one other member has acknowledged of a message the user sent
/// (draft-atwood-jmap-chat-mimi-00 §Message Status): the member is the
/// key in [`Message::delivery_receipts`], the [`Person`] key that is
/// their ChatContact id. Times are milliseconds since the UNIX epoch,
/// when the report arrived here (the report carries none).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeliveryReceipt {
    /// When a client of the member received the message, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<u64>,
    /// When the member read it, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at: Option<u64>,
    /// Why it was read, as the member's client reported; JMAP's
    /// `readDisposition`, `"displayed"` for a MIMI read report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_disposition: Option<String>,
}

/// A message in a room: received, sent by the user, or a notice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Message {
    /// The store key.
    pub key: Key,
    /// The room's key.
    pub room: Key,
    /// The store's sequence number, given when stored. History is ordered
    /// by (`accepted_at`, `seq`); it is local only.
    pub seq: u64,
    /// Who sent it.
    pub sender: Sender,
    /// The first version's MIMI message ID, all 32 octets; `None` for a
    /// notice, and for a message stored before these were kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mimi_id: Option<Octets<32>>,
    /// The MIMI message IDs of its later versions (its edits and its
    /// retraction), all 32 octets, oldest first, so that a reply or
    /// reaction can name the latest version (mimi-content-10 §4.1;
    /// [`Message::latest_mimi_id`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<Octets<32>>,
    /// The hub's acceptance time in milliseconds (for a notice, when it
    /// was made).
    pub accepted_at: u64,
    /// When it arrived here, in milliseconds (docs/design/agent-frontends.md
    /// §7.18): when this store stored a message received from the hub;
    /// for one this device sent, the hub's acceptance time
    /// (`accepted_at`), which is also when it reached the provider and
    /// stays the same when the outbox finishes the send after a crash
    /// (§3 step 10); for a notice, when it was made.
    pub received_at: u64,
    /// The stable id every front end shows it under
    /// ([`crate::convert::sender_msg_id`]); its random part is the
    /// message's reference octets.
    pub sender_msg_id: String,
    /// The text; empty when retracted, or for attachments or calls
    /// without text.
    pub body: String,
    /// The text's type.
    pub body_type: BodyType,
    /// What it replies to, resolved in its room when stored
    /// (draft-atwood-jmap-chat-mimi-00 §Message Identifiers): the stored
    /// message whose first version or alias the reference octets of
    /// [`Message::in_reply_to_id`] name, else those octets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<Reply>,
    /// The message's mimi-content-10 `inReplyTo` exactly, all 32 octets,
    /// as received or sent: the version replied or reacted to (§5.2,
    /// §5.5), which an edit of this message sends again (§9.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to_id: Option<Octets<32>>,
    /// The MIMI `topicId`: as received ([`crate::convert::topic_id`]),
    /// or as sent ([`crate::action::SendOptions::topic`]), which an edit
    /// of this message sends again (§9.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic_id: Option<String>,
    /// Its attachments in the blob store.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    /// Its reactions ([`Reaction`]), in the order they came;
    /// [`Message::reaction_counts`] adds them up.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reactions: Vec<Reaction>,
    /// Its mimiExtensions beside `senderUri` and `roomUri`
    /// (mimi-content-10 §4.3), each as received or sent, in key order:
    /// what a relay that copies messages checks (its own
    /// [`ON_BEHALF_OF_KEY`], [`Message::on_behalf_of`]), and what an
    /// edit sends again (§9.3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<Extension>,
    /// The calls to join it carries ([`Call`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<Call>,
    /// Earlier versions, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edit_history: Vec<Revision>,
    /// When it was last edited, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited_at: Option<u64>,
    /// Its deletion, if deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted: Option<Deletion>,
    /// What a report of it needs, for a received message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_frank: Option<KeptFrank>,
    /// The device that sent it, a [`Client`] key
    /// ([`mimid_agent_core::fingerprint::client_id`] of the sending
    /// leaf's key), for a received message, or the device of an edit or
    /// retraction whose trust it took ([`Message::sender_trust`]); `None` for one this device
    /// sent, a notice, and one journaled before the key was kept
    /// (docs/design/identity-trust.md §5.1). That record holds the
    /// device's trust now, which a front end should prefer for display
    /// (decision mimid-1wgh.208).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_client: Option<Key>,
    /// What the store knew of that device when the message arrived
    /// ([`SenderTrust::of`]): a snapshot, never rewritten by a
    /// verification, so a message from a changed device stays marked
    /// after the user accepts or verifies (docs/design/identity-trust.md
    /// §5.3; decision mimid-1wgh.208). A received edit or retraction
    /// from another device puts its own snapshot here unless this one is
    /// marked worse, so editing never escapes the mark (bead
    /// mimid-hehk.126). `None` where [`Message::sender_client`] is, and
    /// for a message journaled before its sender's binding was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_trust: Option<SenderTrust>,
    /// What a notice says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<NoticeKind>,
    /// For a received message whose text, or whose latest edit's text,
    /// was longer than [`crate::content::MAX_RECEIVED_TEXT_LEN`]: that
    /// text's size in octets. Such a text is not kept, never cut, so
    /// [`Message::body`] is empty, and the room has a
    /// [`NoticeKind::TextTooLong`] saying so. INVENTED, NOT FROM SPEC;
    /// decision mimid-1wgh.381.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld: Option<u64>,
    /// When it is to be deleted, as its sender asked ([`crate::expiry`]).
    #[serde(default, skip_serializing_if = "MessageExpiry::is_none")]
    pub expiry: MessageExpiry,
    /// When the user first read it, in milliseconds: kept for every
    /// received message ([`crate::Store::mark_read`]), not only one whose
    /// [`MessageExpiry`] counts from the read. On this device, or with
    /// `[self_room] share_reads` on another of the user's, at the time it
    /// was read there ([`crate::expiry`]), or when another of the user's
    /// clients' MIMI read report arrived here (decision
    /// mimid-1wgh.11.11.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at: Option<u64>,
    /// Why the user read it (draft-atwood-jmap-chat-00 §Message
    /// `readDisposition`): `"displayed"` unless a JMAP client supplied
    /// another value beside `readAt`, or an own client's MIMI read
    /// report set it. Absent until `read_at` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_disposition: Option<String>,
    /// Whether the hub has it, for a message this device sent
    /// ([`Delivery`]); [`Delivery::Delivered`] for every other.
    #[serde(default, skip_serializing_if = "Delivery::is_delivered")]
    pub delivery: Delivery,
    /// What other members have acknowledged of a message the user sent
    /// (draft-atwood-jmap-chat-mimi-00 §Message Status), keyed by the
    /// reporter's [`Person`] key, which is their ChatContact id. Empty
    /// for a received message and until someone reports.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub delivery_receipts: BTreeMap<Key, DeliveryReceipt>,
    /// Front-end extensions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ext: Ext,
}

/// Whether a message this device sent has reached the hub (bead
/// mimid-7n7n.19). A send whose outcome is unknown, because the provider
/// could not be reached or its answer was lost, is not a failure: the
/// agent keeps the message in its outbox and sends the same bytes again
/// at a later sync (`mimid_agent_core::AgentError::Queued`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum Delivery {
    /// The hub accepted it, or it was received. Its `accepted_at` and
    /// `sender_msg_id` are the hub's.
    #[default]
    Delivered,
    /// Queued in the agent's outbox, not yet accepted. Its `accepted_at`,
    /// `received_at` and `sender_msg_id` are from when it was queued,
    /// and become the hub's when it is accepted, under the same key.
    Pending,
    /// Queued, then refused by the hub when it was sent again: it will
    /// not be sent.
    Failed,
}

impl Delivery {
    /// Whether it is [`Delivery::Delivered`].
    #[must_use]
    pub fn is_delivered(&self) -> bool {
        *self == Self::Delivered
    }
}

impl Message {
    /// The MIMI message ID of its latest version: its last alias, else
    /// its first version; `None` for a notice. mimi-content-10 §4.1: a
    /// reply "SHOULD refer to the most current version at the time the
    /// reply is sent".
    #[must_use]
    pub fn latest_mimi_id(&self) -> Option<Octets<32>> {
        self.mimi_id
            .map(|first| *self.aliases.last().unwrap_or(&first))
    }

    /// The MIMI message ID of its version whose reference octets are
    /// `reference` (draft-atwood-jmap-chat-mimi-00 §Message
    /// Identifiers): the first version or an alias. `None` if no version
    /// has them.
    #[must_use]
    pub fn version_of_ref(&self, reference: &crate::convert::MessageRef) -> Option<Octets<32>> {
        self.mimi_id
            .into_iter()
            .chain(self.aliases.iter().copied())
            .find(|id| id.reference() == *reference)
    }

    /// Its `mimid-on-behalf-of` extension ([`ON_BEHALF_OF_KEY`]), if it
    /// has one whose value is a map with a text `uri`; `name` and `src`
    /// are kept when they are text. Other entries are ignored.
    #[must_use]
    pub fn on_behalf_of(&self) -> Option<OnBehalfOf> {
        let value = self
            .extensions
            .iter()
            .find(|e| e.name == ExtensionName::Text(ON_BEHALF_OF_KEY.to_owned()))?
            .octets()?;
        crate::content::on_behalf_of(&value)
    }

    /// Its reactions added up: each distinct reaction, in the order first
    /// seen, with who sent it, each user once, in the order they did.
    #[must_use]
    pub fn reaction_counts(&self) -> Vec<(String, Vec<String>)> {
        let mut counts: Vec<(String, Vec<String>)> = Vec::new();
        for r in &self.reactions {
            let at = match counts.iter().position(|(text, _)| *text == r.reaction) {
                Some(at) => at,
                None => {
                    counts.push((r.reaction.clone(), Vec::new()));
                    counts.len() - 1
                }
            };
            if !counts[at].1.contains(&r.sender) {
                counts[at].1.push(r.sender.clone());
            }
        }
        counts
    }
}

/// When a message is to be deleted, as its sender asked
/// (docs/design/agent-frontends.md §7.20; [`crate::expiry`]). The names
/// are those of draft-atwood-jmap-chat-00 §Message. Fixed when the
/// message is stored: an edit does not change it (mimi-content-10 §9.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MessageExpiry {
    /// When every copy is deleted, the sender's own included, in
    /// milliseconds (a whole second): mimi-content-10 §4.1 `expires`,
    /// absolute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_expires_at: Option<u64>,
    /// A receiver's copy is deleted as soon as the user reads it; the
    /// sender's copy is not.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub burn_on_read: bool,
    /// A receiver's copy is deleted this many seconds after the user
    /// reads it; the sender's copy is not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_after_read_seconds: Option<u32>,
}

impl MessageExpiry {
    /// Whether it asks for nothing.
    #[must_use]
    pub fn is_none(&self) -> bool {
        *self == Self::default()
    }

    /// Whether a receiver's copy is deleted on or after the user's read.
    #[must_use]
    pub fn counts_from_read(&self) -> bool {
        self.burn_on_read || self.expires_after_read_seconds.is_some()
    }
}

/// A user the agent has seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Person {
    /// The store key.
    pub key: Key,
    /// The user URI.
    pub user: String,
    /// The user's name for them. Set on any of the user's devices: with
    /// `[self_room] enabled`, a name set here goes to the user's other
    /// devices through the self room, and one set there comes here
    /// (docs/design/self-room.md §2.1, §5; [`crate::self_state`]).
    /// Without it, the name stays on the device that set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Their did:webvh DID, from their leaves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did: Option<String>,
    /// The `did:key` entries the head DID document of the log that
    /// carries [`Person::did`] lists in its `alsoKnownAs`, in document
    /// order, as mimi-mls's `didwebvh::did_keys` reads them. Empty when
    /// [`Person::did`] is `None`, when the log lists none, and until a
    /// sync has read the leaves.
    ///
    /// Display names only: the did:webvh log is the person's only
    /// authority, and a `did:key` here conveys no MLS authority
    /// (decision mimid-1wgh.97). Kept on the record so a front end can
    /// show it without verifying the log again (bead
    /// mimid-1wgh.4.81.38).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub did_keys: Vec<String>,
    /// When their DID last changed, in milliseconds: absent until a DID
    /// bound to them is replaced or cleared, a first binding being no
    /// change (decision mimid-1wgh.289).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did_changed_at: Option<u64>,
    /// How many of this user's clients are leaves of the MLS group of a
    /// room this user shares with them, as of the last sync
    /// (`crate::sync`'s `refresh_clients`): reachability, not
    /// availability. `Some(0)` says nothing of theirs is in any shared
    /// group, so nothing sent reaches them -- the state room-policy-04
    /// §5 leaves a user in who removed their devices, and the state a
    /// kick leaves a participant in. It does not say they are away, and a
    /// non-zero count does not say anyone is reading. A user who shares
    /// no room is `Some(0)`. `None` means no sync has counted yet, and is
    /// read as nothing known rather than as zero. A client is counted
    /// once, by its leaf's signature key, however many shared groups it
    /// is a leaf of (bead mimid-1wgh.151).
    ///
    /// Both front ends read it: the IRC front end as MONITOR's 730 and
    /// 731, and the JMAP front end as `ChatContact.reachable`, `true` for
    /// a count above zero and `false` otherwise, `None` included
    /// (draft-atwood-jmap-chat-00 §ChatContact). Neither puts the count
    /// itself on the wire.
    ///
    /// A projection of MLS state, as [`Person::did`] is, and no fresher
    /// than the last sync: between a Commit elsewhere and that sync the
    /// count is the one before it. Every leaf added or removed moves the
    /// room's epoch, which is what the sync refreshes on, and the first
    /// sync of each process counts every record again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clients: Option<u32>,
    /// When first seen, in milliseconds.
    pub first_seen: u64,
    /// The user blocks this person: nothing this person sends becomes a
    /// record here, in any room (`crate::sync`'s `store_message`; bead
    /// mimid-1wgh.155).
    ///
    /// One-sided, and the user's own: no peer learns of it, because MIMI
    /// has nothing to carry it: the word does not appear in
    /// protocol-07, content-10, room-policy-04 or arch-03, whose
    /// `consent` is the gate on receiving from a provider at all and
    /// whose `ban` is a room's own policy. So a blocked person is still
    /// a participant of every room they share, their clients still
    /// count in [`Person::clients`], and they are told nothing. With
    /// `[self_room] enabled`, a block set here goes, end-to-end encrypted,
    /// to the user's other devices through the self room, and one set
    /// there comes here (docs/design/self-room.md §2.1, §5;
    /// [`crate::self_state`]); each device drops that person's messages
    /// from when the block reaches it. Without it, the block stays on the
    /// device that set it.
    ///
    /// Forgetting the person ([`crate::Store::forget_person`]) does not
    /// lift it (decision mimid-1wgh.251): the record goes, and the block
    /// moves to [`crate::State::forgotten_blocks`], which is no contact
    /// and which no front end shows. A record made for the user again
    /// takes it back from there, blocked, until an explicit unblock.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blocked: bool,
    /// The did:webvh SCID whose comparison code the user compared with
    /// this person and confirmed ([`crate::Store::verify_person`];
    /// docs/design/identity-trust.md §2.2). It covers every device that
    /// SCID's log authorizes, now and later. Cleared when the user
    /// accepts another SCID for them, since what was compared is no
    /// longer the pin. Local to this device. INVENTED, NOT FROM SPEC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_scid: Option<String>,
    /// When [`Person::verified_scid`] was set, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<u64>,
    /// Front-end extensions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ext: Ext,
}

/// A device: one signature key seen as a leaf of a room this device is in,
/// a contact's or one of the user's own (docs/design/identity-trust.md
/// §5.1). INVENTED, NOT FROM SPEC, all of it (decision mimid-1wgh.207).
///
/// Kept after its leaf is gone, because whether a key was ever seen
/// before is what the new-device notice turns on (§5.4); it goes with its
/// person ([`crate::Store::forget_person`]). Written by each sync that
/// reads the rooms' leaves (`crate::sync`'s `refresh_clients`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Client {
    /// The store key: the key's `clientId`
    /// ([`mimid_agent_core::fingerprint::client_id`]), not a minted key,
    /// so the same key is the same record wherever it is seen.
    pub key: Key,
    /// The user URI its leaf presents, in RFC 3986 normal form
    /// ([`mimid_agent_core::uri::normalized_uri`]): not proven unless
    /// [`Client::binding`] proves it.
    pub user: String,
    /// The leaf's SignaturePublicKey octets, without the length prefix,
    /// as lowercase hex.
    pub signature_key: String,
    /// The device fingerprint, 30 digits
    /// ([`mimid_agent_core::fingerprint::device_fingerprint`] over the
    /// key and `user`); `None` for a key that function refuses (empty, or
    /// over its length limit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// How its key is bound to `user`, as of the last refresh that found
    /// it a leaf.
    pub binding: mimid_agent_core::SenderBinding,
    /// When the store first saw it, in milliseconds.
    pub first_seen: u64,
    /// When a refresh last found it a leaf of a room this device is in,
    /// in milliseconds.
    pub last_seen: u64,
    /// When the user verified it by comparing its fingerprint
    /// ([`crate::Store::verify_client`]; docs/design/identity-trust.md
    /// §2.2), or `None`. For a BasicCredential or `x509` contact this is
    /// the only verification there is. A key seen for another user is a
    /// new record, unverified. Local to this device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<u64>,
    /// When a refresh first found its key a leaf of no room this device
    /// is in, in milliseconds; `None` while it is one. A front end lists
    /// only the devices without it as a person's devices now
    /// ([`crate::identity_view`]; draft-atwood-jmap-chat-00
    /// §ChatContact `devices`: "A device that leaves every Chat shared
    /// with the owner is removed"; decision mimid-1wgh.283). A record
    /// from before it was kept reads as a leaf until the next refresh.
    /// INVENTED, NOT FROM SPEC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_at: Option<u64>,
    /// Front-end extensions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ext: Ext,
}

/// A user a room holds in its "banned" role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ban {
    /// The store key.
    pub key: Key,
    /// The room's key.
    pub room: Key,
    /// The banned user's URI.
    pub user: String,
    /// The URI of the user who banned them: the user's own for a ban made
    /// here or by a committer not known ([`crate::sync::bans`]).
    pub banned_by: String,
    /// The reason, local.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// When the ban is lifted, in milliseconds; local.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Front-end extensions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ext: Ext,
}

/// The system Chat: the local home of the agent's account-level notices
/// ([`NoticeKind::is_account_level`]; bead mimid-7n7n.28, step 2), what
/// draft-atwood-jmap-chat-00 §The System Chat calls "the place for
/// notices about the account and its server". It is never an MLS room,
/// nothing in it is ever sent, and it is made when the first such
/// notice is stored (`Store::store_account_notice`). Its
/// messages are [`Message`] records whose [`Message::room`] is
/// [`SystemChat::key`]. The user may delete it
/// ([`crate::Store::forget_system_chat`]); the next notice makes a new
/// one, under new keys (Mark, 2026-12-03, 4A).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SystemChat {
    /// The store key: the system Chat's JMAP id.
    pub key: Key,
    /// The key of the contact that stands for the agent in it: the
    /// `contactId` of the JMAP Chat, never a [`Person`].
    pub contact: Key,
    /// When it was made, in milliseconds.
    pub created_at: u64,
    /// Front-end extensions of the Chat.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ext: Ext,
    /// Front-end extensions of its contact.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub contact_ext: Ext,
}

/// A read receipt waiting for [`crate::Store::sync`] to send it
/// (decision mimid-1wgh.11.11.4): the room's URI, the message's MIMI
/// ID, the status value to report and a random salt for the report
/// message. Persisted as the `pendingReceipts` meta row, so a receipt
/// read before a restart is still sent after it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PendingReceipt {
    /// The room URI.
    pub room: String,
    /// The MIMI message ID of the message the status is about.
    pub message: Octets<32>,
    /// The status to report: 2 (read) in this milestone.
    pub status: u8,
    /// The random salt the report message is to carry.
    pub salt: Octets<16>,
}

/// How far the user has read in a room.
///
/// Set on this device by its front ends ([`crate::Store::set_read_position`]),
/// and with `[self_room] share_reads` also moved forward by a read made
/// on another of the user's devices, which never moves it back
/// (docs/design/self-room.md §2.1, §5.2; [`crate::self_state::apply`]).
/// Without it, each device has its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReadPosition {
    /// The store key.
    pub key: Key,
    /// The room's key.
    pub room: Key,
    /// The last message read, by key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Key>,
    /// When, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
    /// Front-end extensions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ext: Ext,
}

/// What is left of something deleted here, so that the journal
/// delivering it again does not store it again
/// (docs/design/agent-frontends.md §2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub enum Tombstone {
    /// One version of a message deleted here.
    #[serde(rename_all = "camelCase")]
    Message {
        /// The room's key.
        room: Key,
        /// The reference octets of the message's first version or of a
        /// later one.
        reference: Octets<10>,
        /// Its [`crate::State::tombstone_generation`]; 0 in one saved
        /// before tombstones had generations, which the next sync round
        /// clears as it cleared every message tombstone then.
        #[serde(default)]
        generation: u64,
    },
    /// A room deleted here with everything in it
    /// ([`crate::State::remove_room`]; docs/design/agent-frontends.md
    /// §7.9), kept while the agent may still deliver its events.
    #[serde(rename_all = "camelCase")]
    Room {
        /// The room's key.
        key: Key,
        /// The room URI, which a record made for it again would share.
        uri: String,
    },
    /// A one-to-one room hidden here (destroyed as a JMAP Chat) while the
    /// agent stays in it ([`crate::State::hide_room`]; bead mimid-2vcw,
    /// option B; docs/design/agent-frontends.md §7.29): no record is made
    /// for it until a new message accepted after `after` arrives, which
    /// makes it a new record ([`crate::State::reveal_hidden_room`]).
    #[serde(rename_all = "camelCase")]
    HiddenRoom {
        /// The key of the record it had.
        key: Key,
        /// The room URI.
        uri: String,
        /// The hub's acceptance time, in milliseconds, of the newest
        /// message the record held, or 0: a message the journal delivers
        /// again is no newer, so it does not bring the room back.
        after: u64,
    },
}

/// A pending invite, as the agent holds it. Not saved: it is read from
/// the agent at each sync. Serialized only for a front end outside the
/// agent's process ([`crate::projection`]; decision mimid-1wgh.261, D1),
/// and read back by one (mimid-frontend-client's mirror of the records).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Invite {
    /// The agent's invite number.
    pub number: u64,
    /// The inviter's user URI, if the Welcome names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inviter: Option<String>,
    /// The room's URI, if the Welcome could be read
    /// (`Agent::invite_details`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    /// The room's name from the Welcome's room metadata, if it could be
    /// read and has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_name: Option<String>,
    /// The URI of the room's parent, if the invite is to a
    /// parent-dependent room (room-policy-04 §5 `parent_room`), read
    /// from the Welcome before joining (`Agent::invite_details`).
    ///
    /// A call's own room is such a room, with the chat it belongs to as
    /// its parent ([`Store::start_call`](crate::Store::start_call)), and
    /// so is any other sub-room. `None` for a room with no parent, and
    /// for an invite whose Welcome could not be read.
    ///
    /// [`crate::Store::sync`] joins an invite to a CALL whose parent is a
    /// room this user is in whatever the invite policy says (decision on
    /// bead mimid-1wgh.114.16), so a call's invite is joined before it
    /// is shown. Any other sub-room's invite waits under the policy (bead
    /// mimid-7n7n.12), and so does a call's whose parent this agent is
    /// not in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// The invite policy refused it.
    pub refused: bool,
}

/// The key of an object a front end shows for pending invite `number`,
/// and of the room record its acceptance makes
/// ([`Store::accept_invite_as`](crate::Store::accept_invite_as)): a ULID
/// with timestamp 0 and `number` as its random part. Invite numbers are
/// never reused, so the key is stable across restarts, and no key
/// [`Store::new_key`](crate::Store::new_key) mints has timestamp 0, so
/// it is no other record's. INVENTED, NOT FROM SPEC: decision
/// mimid-1wgh.333.
#[must_use]
pub fn invite_key(number: u64) -> Key {
    ulid::Ulid::from_parts(0, u128::from(number)).to_string()
}

/// The invite number of `key`, if it is an [`invite_key`].
#[must_use]
pub fn invite_number(key: &str) -> Option<u64> {
    let ulid = ulid::Ulid::from_string(key).ok()?;
    if ulid.timestamp_ms() != 0 {
        return None;
    }
    u64::try_from(ulid.random()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bead mimid-1wgh.4.81.38: a person record written before
    /// `did_keys` existed reads with none, and the field round-trips.
    #[test]
    fn person_did_keys_default_and_round_trip() {
        let old: Person = serde_json::from_value(serde_json::json!({
            "key": "P1",
            "user": "mimi://a.example/u/alice",
            "firstSeen": 0,
        }))
        .unwrap();
        assert!(old.did_keys.is_empty());

        let mut person = old;
        person.did = Some("did:webvh:QmX:a.example".to_owned());
        person.did_keys = vec![
            "did:key:z6MkFirst".to_owned(),
            "did:key:z6MkSecond".to_owned(),
        ];
        let encoded = serde_json::to_value(&person).unwrap();
        assert_eq!(
            encoded["didKeys"],
            serde_json::json!(["did:key:z6MkFirst", "did:key:z6MkSecond"])
        );
        let decoded: Person = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, person);
    }

    /// Oracle: Crockford base32 of the 128-bit value by hand: 1 is 25
    /// zeros and a 1; 32 is "10" in the last two places.
    #[test]
    fn invite_keys_have_timestamp_zero_and_round_trip() {
        assert_eq!(invite_key(1), "00000000000000000000000001");
        assert_eq!(invite_key(32), "00000000000000000000000010");
        assert_eq!(invite_number(&invite_key(u64::MAX)), Some(u64::MAX));
        assert_eq!(invite_number("00000000000000000000000001"), Some(1));
        // A minted key has a timestamp; nonsense is not a key.
        assert_eq!(invite_number("01HF7YAT01041061050R3GG28A"), None);
        assert_eq!(invite_number("invite-1"), None);
    }

    /// docs/design/identity-trust.md §2.3, the table row by row, each
    /// row first where it applies and beaten by the rows above it. The
    /// oracle is the table: the first rule that applies wins.
    #[test]
    fn sender_trust_follows_the_precedence_table_row_by_row() {
        use mimid_agent_core::SenderBinding as B;
        const PIN: &str = "QmPinned";
        let pinned = B::DidWebvh {
            scid: PIN.to_owned(),
            did: None,
        };
        let changed = B::DidWebvhChanged {
            scid: Some("QmOther".to_owned()),
            pinned: PIN.to_owned(),
        };
        let downgraded = B::DidWebvhChanged {
            scid: None,
            pinned: PIN.to_owned(),
        };
        let x509 = B::X509 {
            certificate: "00ff".to_owned(),
        };
        let unvalidated = B::X509Unverified {
            certificate: "00ff".to_owned(),
            expired: true,
            problem: "expired".to_owned(),
        };
        let of = SenderTrust::of;
        use SenderTrust::*;

        // changed: always, whatever the user verified.
        assert_eq!(of(&changed, false, None, false), Changed);
        assert_eq!(of(&downgraded, true, Some(PIN), true), Changed);
        assert_eq!(of(&changed, true, Some("QmOther"), true), Changed);
        // certificateUnverified: always, a verified device included.
        assert_eq!(of(&unvalidated, false, None, false), CertificateUnverified);
        assert_eq!(of(&unvalidated, true, None, true), CertificateUnverified);
        // verified: the device itself, any binding left...
        assert_eq!(of(&B::Basic, true, None, true), Verified);
        assert_eq!(of(&x509, true, None, true), Verified);
        assert_eq!(of(&pinned, true, Some("QmElse"), true), Verified);
        // ...or the person's SCID, which the leaf presents.
        assert_eq!(of(&pinned, false, Some(PIN), false), Verified);
        // unverified: the person is verified, this device is not covered.
        assert_eq!(of(&B::Basic, false, Some(PIN), false), Unverified);
        assert_eq!(of(&B::Basic, false, None, true), Unverified);
        assert_eq!(of(&x509, false, None, true), Unverified);
        assert_eq!(of(&pinned, false, Some("QmElse"), false), Unverified);
        assert_eq!(of(&pinned, false, None, true), Unverified);
        // pinned, certified, provider: nothing compared.
        assert_eq!(of(&pinned, false, None, false), Pinned);
        assert_eq!(of(&x509, false, None, false), Certified);
        assert_eq!(of(&B::Basic, false, None, false), Provider);

        let marked: Vec<SenderTrust> = [
            Changed,
            CertificateUnverified,
            Verified,
            Unverified,
            Pinned,
            Certified,
            Provider,
        ]
        .into_iter()
        .filter(|t| t.is_marked())
        .collect();
        assert_eq!(marked, [Changed, CertificateUnverified, Unverified]);
    }

    /// The names a front end and the database see.
    #[test]
    fn sender_trust_serializes_in_camel_case() {
        assert_eq!(
            serde_json::to_value(SenderTrust::CertificateUnverified).unwrap(),
            "certificateUnverified"
        );
        assert_eq!(
            serde_json::from_value::<SenderTrust>("provider".into()).unwrap(),
            SenderTrust::Provider
        );
    }

    const MODERATOR: &str = "mimi://a.example/u/moderator";
    const READER: &str = "mimi://a.example/u/reader";
    const MEMBER: &str = "mimi://a.example/u/member";
    const BANNED: &str = "mimi://a.example/u/banned";
    const FIGUREHEAD: &str = "mimi://a.example/u/figurehead";
    const NAMED_BANNED: &str = "mimi://a.example/u/named-banned";

    /// Roles 1 "banned", 2 "member", 3 "moderator" (canKick, canBan),
    /// 4 "reader", 5 "admin" (no moderation), 6 "banned" (not index 1),
    /// one participant in each. canBan 0x000a, canKick 0x000c,
    /// canSendMessage 0x0100, canReceiveMessage 0x0101 (room-policy-04
    /// §10.2).
    fn room() -> Room {
        serde_json::from_value(serde_json::json!({
            "key": "R", "uri": "mimi://a.example/r/x", "status": "active",
            "participants": [
                {"user": BANNED, "role": 1},
                {"user": MEMBER, "role": 2},
                {"user": MODERATOR, "role": 3},
                {"user": READER, "role": 4},
                {"user": FIGUREHEAD, "role": 5},
                {"user": NAMED_BANNED, "role": 6},
            ],
            "roleNames": {"1": "banned", "2": "member", "3": "moderator",
                          "4": "reader", "5": "admin", "6": "banned"},
            "roleCapabilities": {"1": [], "2": [256, 257], "3": [10, 12, 256, 257],
                                 "4": [257], "5": [256, 257], "6": [256, 257]},
        }))
        .unwrap()
    }

    fn participant<'a>(room: &'a Room, user: &str) -> &'a Participant {
        room.participants.iter().find(|p| p.user == user).unwrap()
    }
    /// A direct room remembers the peer its first invite waits for,
    /// but only until that peer has joined: a later removal or ban is
    /// not reported as the pending peer (decision mimid-1wgh.369).
    #[test]
    fn a_pending_direct_peer_is_only_reported_until_they_join() {
        let alice = "mimi://a.example/u/alice";
        let bob = "mimi://a.example/u/bob";
        let mut room: Room = serde_json::from_value(serde_json::json!({
            "key": "D",
            "uri": "mimi://a.example/r/direct",
            "status": "active",
            "direct": true,
            "participants": [{"user": alice, "role": 2}],
            "pendingDirectPeer": bob,
        }))
        .unwrap();
        assert_eq!(room.direct_peer(alice), Some(bob));

        room.participants.push(Participant {
            user: bob.to_owned(),
            role: Some(2),
        });
        room.clear_pending_direct_peer_if_joined();
        assert_eq!(room.pending_direct_peer, None);
        assert_eq!(room.direct_peer(alice), Some(bob));

        room.participants.retain(|p| p.user != bob);
        assert_eq!(room.direct_peer(alice), None);

        let banned: Room = serde_json::from_value(serde_json::json!({
            "key": "D",
            "uri": "mimi://a.example/r/direct",
            "status": "active",
            "direct": true,
            "participants": [
                {"user": alice, "role": 2},
                {"user": bob, "role": 1},
            ],
            "roleNames": {"1": "banned", "2": "member"},
            "pendingDirectPeer": bob,
        }))
        .unwrap();
        assert_eq!(banned.direct_peer(alice), None);
    }

    /// Oracle: room-policy-04 §8.1.2, §8.1.3 and §8.3 by hand (bug
    /// mimid-7n7n.13).
    #[test]
    fn authority_is_read_from_capabilities() {
        let room = room();
        let moderators: Vec<&str> = room
            .participants
            .iter()
            .filter(|p| room.is_moderator(p))
            .map(|p| p.user.as_str())
            .collect();
        assert_eq!(moderators, [MODERATOR]);
        let banned: Vec<&str> = room
            .participants
            .iter()
            .filter(|p| room.is_banned(p))
            .map(|p| p.user.as_str())
            .collect();
        assert_eq!(banned, [BANNED]);
        for (user, may) in [
            (BANNED, false),
            (MEMBER, true),
            (MODERATOR, true),
            (READER, false),
            (FIGUREHEAD, true),
            (NAMED_BANNED, true),
            ("mimi://a.example/u/stranger", true),
        ] {
            assert_eq!(room.may_send(user), may, "{user}");
        }
        assert_eq!(room.others(MODERATOR).len(), 4);
    }

    /// Role 1 under another name is not the banned role (§8.1.3: "the
    /// role needs to exist exactly as described").
    #[test]
    fn role_one_is_banned_only_by_that_name() {
        let mut room = room();
        room.role_names.insert(1, "guest".to_owned());
        assert!(!room.is_banned(participant(&room, BANNED)));
    }

    /// A record from before role capabilities were kept: authority by
    /// name, as it was, and everyone not banned may send (decision
    /// mimid-1wgh.203 item 1).
    #[test]
    fn a_record_without_capabilities_goes_by_names() {
        let mut room = room();
        room.role_capabilities.clear();
        let text = serde_json::to_value(&room).unwrap();
        assert!(text.get("roleCapabilities").is_none(), "{text}");
        let room: Room = serde_json::from_value(text).unwrap();
        assert!(room.is_moderator(participant(&room, FIGUREHEAD)));
        assert!(!room.is_moderator(participant(&room, MODERATOR)));
        assert!(room.may_send(READER));
        assert!(!room.may_send(BANNED));
    }
}

/// How a catalogue room was met (docs/design/room-catalogue.md §3, §4.1):
/// the kind of a [`Sighting`], stored as its number
/// ([`SightingKind::number`]). INVENTED, NOT FROM SPEC: decisions
/// mimid-1wgh.323 and, for [`SightingKind::Requested`], mimid-1wgh.338.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum SightingKind {
    /// The user is in the room and its `base_room_policy` has
    /// `discoverable` true (§3.1). Number 1.
    Member,
    /// A received message named the room (§3.2). Number 2.
    Message,
    /// The user declined an invite to the room (§3.3). Number 3.
    Declined,
    /// An invite to the room left the agent without being accepted or
    /// declined (§3.3). Number 4.
    Lapsed,
    /// Reserved for a provider directory's listing (§3.4,
    /// mimid-1wgh.288); no source makes it yet. Number 5.
    Directory,
    /// The user looked up a room the catalogue did not hold and got its
    /// details ([`crate::Store::lookup_room`], §5.1), or joined it
    /// ([`crate::Store::join_catalogue_room`], §5.3). Number 6.
    Requested,
}

impl SightingKind {
    /// The number `catalogue_sightings.kind` stores.
    #[must_use]
    pub fn number(self) -> u8 {
        match self {
            Self::Member => 1,
            Self::Message => 2,
            Self::Declined => 3,
            Self::Lapsed => 4,
            Self::Directory => 5,
            Self::Requested => 6,
        }
    }

    /// The kind stored as `number`, or `None` for any other.
    #[must_use]
    pub fn from_number(number: i64) -> Option<Self> {
        Some(match number {
            1 => Self::Member,
            2 => Self::Message,
            3 => Self::Declined,
            4 => Self::Lapsed,
            5 => Self::Directory,
            6 => Self::Requested,
            _ => return None,
        })
    }
}

/// One room of the catalogue (docs/design/room-catalogue.md §4.1): a row
/// of `catalogue_rooms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogueRoom {
    /// The room URI, in the form [`crate::catalogue::scan::room_uri`]
    /// gives.
    pub uri: String,
    /// The time of its earliest sighting, in seconds since the UNIX
    /// epoch.
    pub first_met: u64,
    /// The time of its latest sighting, in seconds.
    pub last_met: u64,
    /// Front-end extensions (IRC keeps the channel name it gave the room).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ext: Ext,
}

/// One time a catalogue room was met (docs/design/room-catalogue.md
/// §4.1): a row of `catalogue_sightings`. Never changed once written;
/// only the bound and [`crate::Store::forget_catalogue_room`] delete one
/// (decision mimid-1wgh.312).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Sighting {
    /// The row id, unique in the catalogue.
    pub id: u64,
    /// The room URI.
    pub uri: String,
    /// How the room was met.
    pub kind: SightingKind,
    /// When, in seconds since the UNIX epoch.
    pub at: u64,
    /// The user URI who showed the room to the user: the authenticated
    /// MLS sender of a message, the inviter of an invite; `None` for
    /// [`SightingKind::Member`] and [`SightingKind::Requested`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// The store key of the message, for [`SightingKind::Message`]. The
    /// message may be gone since: its deletion leaves the sighting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Key>,
    /// The room name the source carried, at most
    /// [`crate::catalogue::MAX_CATALOGUE_NAME`] octets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Where a catalogue room's details came from: stored as its number in
/// `catalogue_details.source`. INVENTED, NOT FROM SPEC: decision
/// mimid-1wgh.331.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum DetailsSource {
    /// A sync of the room while the user was in it. Number 1.
    Member,
    /// A look-up the user asked for. Number 2.
    Fetched,
}

impl DetailsSource {
    /// The number `catalogue_details.source` stores.
    #[must_use]
    pub fn number(self) -> u8 {
        match self {
            Self::Member => 1,
            Self::Fetched => 2,
        }
    }

    /// The source stored as `number`, or `None` for any other.
    #[must_use]
    pub fn from_number(number: i64) -> Option<Self> {
        match number {
            1 => Some(Self::Member),
            2 => Some(Self::Fetched),
            _ => None,
        }
    }
}

/// Why the hub would not show a room that was looked up
/// (docs/design/room-catalogue.md §4.1). INVENTED, NOT FROM SPEC:
/// decision mimid-1wgh.331.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum LookupRefusal {
    /// protocol-07 §5.6 `notAuthorized`: the room does not let outsiders
    /// in.
    NotAuthorized,
    /// The hub holds no such room.
    NoSuchRoom,
    /// The answer would be larger than mimid takes (decision
    /// mimid-1wgh.81).
    TooLarge,
}

/// What one GroupInfo, or one sync of a room the user is in, said about a
/// catalogue room at one epoch, or the hub's refusal to say: the
/// `record` of a `catalogue_details` row. Counts, never the participants
/// (decision mimid-1wgh.313).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, tag = "outcome")]
#[non_exhaustive]
pub enum DetailsRecord {
    /// The hub refused the look-up; the row's epoch is 0.
    Refused {
        /// Why.
        refusal: LookupRefusal,
    },
    /// What the room said.
    Room(RoomFacts),
}

/// What a room said about itself at one epoch (docs/design/room-catalogue.md
/// §4.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoomFacts {
    /// `room_name` (protocol-07 §7.6), at most
    /// [`crate::catalogue::MAX_CATALOGUE_NAME`] octets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_name: Option<String>,
    /// `room_subject`, at most [`crate::catalogue::MAX_CATALOGUE_TEXT`]
    /// octets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_subject: Option<String>,
    /// The first `room_descriptions` entry whose media type is empty or
    /// `text/plain`, at most [`crate::catalogue::MAX_CATALOGUE_TEXT`]
    /// octets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// How many users the participant list holds (protocol-07 §7.5).
    pub users: u64,
    /// How many leaves the ratchet tree holds.
    pub leaves: u64,
    /// room-policy-04 §5 `discoverable`.
    pub discoverable: bool,
    /// Whether role 0 holds `canOpenJoin`.
    pub open_join: bool,
    /// Role 0's target roles, at most
    /// [`crate::catalogue::MAX_CATALOGUE_TARGET_ROLES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_join_targets: Vec<u32>,
    /// Whether the room has room policy at all (an open room has none,
    /// decision mimid-1wgh.52).
    pub room_policy: bool,
}

/// A catalogue room's details (docs/design/room-catalogue.md §4.1, §4.2):
/// a row of `catalogue_details`, at most
/// [`crate::catalogue::MAX_DETAILS_PER_ROOM`] per room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogueDetails {
    /// The room URI.
    pub uri: String,
    /// The MLS epoch the details are of; 0 for a refusal.
    pub epoch: u64,
    /// When they were read, in seconds since the UNIX epoch.
    pub fetched_at: u64,
    /// Where they came from.
    pub source: DetailsSource,
    /// What they say.
    pub record: DetailsRecord,
}
