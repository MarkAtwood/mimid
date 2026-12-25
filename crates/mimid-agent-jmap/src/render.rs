//! How the JMAP front end keeps its objects in the store's database
//! (docs/design/agent-frontends.md §3 step 4): each record is rendered as
//! a JMAP object from what the record holds ([`Render`]), and the record's
//! `ext["jmap"]` holds every property of the object as the backend has it
//! that the rendering does not give exactly ([`not_rendered`]). Rendering
//! a record and laying its `ext["jmap"]` over it ([`laid_over`]) gives the
//! object back as it was saved, octet for octet once serialized, so a
//! restart changes nothing a client reads.
//!
//! `ext["jmap"]` is rebuilt from the backend's objects at each save
//! (`AgentChat::save`), not kept current between saves: the backend
//! changes JMAP-only properties itself (`unreadCount`), and the save is
//! the one place that sees every object. A group Chat's `members` is the
//! room's, and is re-derived from it at each start
//! (docs/design/agent-frontends.md §7.11), since membership and roles
//! can change while JMAP is off.
//!
//! A record without `ext["jmap"]` was made while no JMAP front end was
//! registered on the store (JMAP off, an IRC-only run). It is shown as a
//! new object, made as the projection makes one when a sync brings the
//! record ([`Render::new_chat`], [`Render::new_message`],
//! [`Render::new_ban`]; a person and a read position as they render),
//! and the next save keeps it in `ext["jmap"]`
//! (docs/design/agent-frontends.md §7.11).
//!
//! What a rendering cannot know comes from `ext["jmap"]`: a Chat's
//! `createdAt` and the other JMAP-only properties, the date texts a
//! client wrote with more or fewer digits than the store keeps, and the
//! JMAP id of a user who has no ChatContact (one a client destroyed). A
//! group Chat's `members` is the exception: it is rendered from the room
//! when the Chat is made new, and re-derived from the room at every
//! start, so a membership or role change made while JMAP was off is not
//! hidden by `ext["jmap"]`. A rendering fills the rest deterministically
//! ([`EPOCH`], [`UNKNOWN_ID`]), so the same record always renders the
//! same. A Message's `receivedAt` is the record's `received_at`, its
//! arrival here (docs/design/agent-frontends.md §7.18).
//!
//! # Limitations
//!
//! - In `ext["jmap"]`, null stands for a property the object lacks. An
//!   object holding an explicit null in a property its type does not name
//!   (crate-jmap's `extra`) comes back without it; `AgentChat::save`
//!   warns of any object it could not keep exactly.

use jmap_chat_types::{
    BodyType, Chat, ChatBan, ChatContact, ChatKind, ChatMember, ChatMemberRole, DeliveryState,
    HistoryVisibility, Membership, Message, RECOMMENDED_CHAT_MEMBER_ROLES, ReadPosition,
    SenderAssignedId,
};
use jmap_server::{Id, UTCDate};
use mimid_agent_store::State;
use mimid_agent_store::convert::utc_date;
use mimid_agent_store::record::{self, Reply, RoomStatus, Sender};
use serde_json::{Map, Value, json};

use crate::project::{message_content, shown_content};

/// The Message property that carries a message's `mimid-on-behalf-of`
/// extension ([`Render::on_behalf_of`]): a vendor property, named with a
/// domain and a colon as RFC 8620 §1.8 asks of extensions not
/// registered. INVENTED, NOT FROM SPEC.
pub(crate) const ON_BEHALF_OF: &str = "mimid.invalid:onBehalfOf";

/// The front-end name the JMAP front end keeps its properties under in a
/// record's `ext`.
pub(crate) const JMAP: &str = "jmap";

/// A date a rendering needs and the record does not hold (a Chat's or a
/// ChatBan's `createdAt`); the object's own is in `ext["jmap"]`.
pub(crate) const EPOCH: &str = "1970-01-01T00:00:00Z";

/// The JMAP id a rendering gives a user who has no ChatContact; the
/// object's own is in `ext["jmap"]`.
pub(crate) const UNKNOWN_ID: &str = "unknown";

/// `value` through the JMAP type `T`, as the backend serializes it.
fn normal<T: serde::de::DeserializeOwned + serde::Serialize>(
    value: Value,
) -> Result<Value, String> {
    let typed: T = serde_json::from_value(value).map_err(|e| e.to_string())?;
    serde_json::to_value(typed).map_err(|e| e.to_string())
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

/// A ChatContact's `reachable` (draft-atwood-jmap-chat-00
/// §ChatContact): a device of the person's is a leaf of the MLS group of
/// a room the user shares with them ([`record::Person::clients`] above
/// zero). A count no sync has taken yet is nothing known, which the
/// draft makes `false`. Neither presence nor a count reaches the client.
pub(crate) fn reachable(person: &record::Person) -> bool {
    person.clients.is_some_and(|n| n > 0)
}

/// A group Chat's `historyVisibility` (draft-atwood-jmap-chat-00 §Chat;
/// bead mimid-1wgh.294): `joined`. A new member of an MLS group gets no
/// key to the epochs before its Welcome, and the agent keeps only what it
/// decrypted, so it gives a member only the Messages from its joining
/// onwards (decision mimid-1wgh.19).
pub(crate) const HISTORY_VISIBILITY: HistoryVisibility = HistoryVisibility::Joined;

/// The ChatMember `role` of `participant` of `room` (decision
/// mimid-1wgh.332; draft-atwood-jmap-chat-00 §ChatMember `role`): the
/// room-policy-04 §3 `role_name` of their role when it is one of the
/// draft's recommended names other than `banned` and the admin authority
/// crate-jmap reads in it (`owner`, `admin`) agrees with the room's
/// (`Room::is_moderator`: a moderation capability, decision
/// mimid-1wgh.203 item 3); otherwise `admin` for a moderator and `member`
/// for anyone else, as before. So a role named "owner" that may moderate
/// is `owner`, one named "visitor" that may not is `visitor`, and one
/// named "moderator" that may is `admin`, since crate-jmap gives
/// `moderator` no admin authority.
pub(crate) fn member_role(
    room: &record::Room,
    participant: &record::Participant,
) -> ChatMemberRole {
    let moderator = room.is_moderator(participant);
    let named = participant
        .role
        .and_then(|index| room.role_names.get(&index))
        .filter(|name| *name != "banned" && RECOMMENDED_CHAT_MEMBER_ROLES.contains(&name.as_str()))
        .and_then(|name| serde_json::from_value::<ChatMemberRole>(json!(name)).ok())
        .filter(|role| role.has_admin_authority() == moderator);
    named.unwrap_or(if moderator {
        ChatMemberRole::Admin
    } else {
        ChatMemberRole::Member
    })
}

/// A stored `senderMsgId` as the JMAP type (draft-atwood-jmap-chat-00
/// §Message IDs: an opaque string of 1 to 255 octets). The store's ids
/// are the MIMI derivation or a front end's own, so one outside the
/// bounds is a fault, reported rather than truncated.
pub(crate) fn sender_assigned_id(id: &str) -> Result<SenderAssignedId, String> {
    SenderAssignedId::new(id).map_err(|e| format!("senderMsgId {id:?}: {e}"))
}

fn date(ms: u64) -> UTCDate {
    UTCDate::from(utc_date(ms).as_str())
}

/// A message's expiry as draft-atwood-jmap-chat-00 §Message names it
/// (docs/design/agent-frontends.md §7.20, §7.22): `senderExpiresAt`,
/// `burnOnRead` and `expiresAfterReadSeconds`, null where it asks nothing.
pub(crate) fn expiry_props(message: &record::Message) -> Map<String, Value> {
    let expiry = &message.expiry;
    let mut fields = Map::new();
    fields.insert(
        "senderExpiresAt".to_owned(),
        expiry
            .sender_expires_at
            .map_or(Value::Null, |at| json!(utc_date(at))),
    );
    fields.insert(
        "burnOnRead".to_owned(),
        if expiry.burn_on_read {
            json!(true)
        } else {
            Value::Null
        },
    );
    fields.insert(
        "expiresAfterReadSeconds".to_owned(),
        json!(expiry.expires_after_read_seconds),
    );
    fields
}

/// Renders records as JMAP objects, naming users as the backend does: the
/// accountId for the user, else the ChatContact of their person record.
pub(crate) struct Render<'a> {
    pub(crate) state: &'a State,
    pub(crate) account: &'a Id,
    pub(crate) user: &'a str,
}

/// The `identity` of the system Chat's contact (draft-atwood-jmap-chat-00
/// §The System Chat: "the server's own URI, which no user's identity can
/// equal"): the user's provider as protocol-07 §3 writes a provider
/// identifier, `mimi://<domain>` with no path, which no user URI
/// (`mimi://<domain>/u/<id>`) equals (decision mimid-1wgh.216).
pub(crate) fn server_uri(user: &str) -> String {
    let domain = mimid_agent_core::uri::user_uri_domain(user).unwrap_or("localhost");
    format!("mimi://{domain}")
}

impl Render<'_> {
    /// The system Chat ([`record::SystemChat`]) as its Chat: a direct Chat
    /// whose `contactId` is its contact, created when the record was
    /// made, bound to no room (draft-atwood-jmap-chat-00
    /// §The System Chat; bead mimid-7n7n.28).
    pub(crate) fn system_chat(
        &self,
        chat: &record::SystemChat,
    ) -> Result<Map<String, Value>, String> {
        let mut jmap = Chat::new(
            Id::from(chat.key.as_str()),
            ChatKind::Direct,
            date(chat.created_at),
            0,
            vec![],
            false,
            true,
        );
        jmap.contact_id = Some(Id::from(chat.contact.as_str()));
        Ok(object(normal::<Chat>(
            serde_json::to_value(jmap).map_err(|e| e.to_string())?,
        )?))
    }

    /// The system Chat's contact as its ChatContact: `identity` and
    /// `login` the server's own URI ([`server_uri`]), `reachable` false
    /// and no `presence`, "since it is not a user"
    /// (draft-atwood-jmap-chat-00 §The System Chat).
    pub(crate) fn system_contact(
        &self,
        chat: &record::SystemChat,
    ) -> Result<Map<String, Value>, String> {
        let uri = server_uri(self.user);
        let made = date(chat.created_at);
        let mut contact = ChatContact::new(
            Id::from(chat.contact.as_str()),
            uri.clone(),
            uri,
            made.clone(),
            made,
            false,
        );
        contact.reachable = Some(false);
        Ok(object(normal::<ChatContact>(
            serde_json::to_value(contact).map_err(|e| e.to_string())?,
        )?))
    }

    /// The JMAP id of a message's sender: the user's, or for a notice of
    /// the agent's the account's, except in the system Chat, where it is
    /// the Chat's contact, the server, and never a person
    /// (draft-atwood-jmap-chat-00 §The System Chat).
    fn sender_of(&self, message: &record::Message) -> Id {
        match &message.sender {
            Sender::User(user) => self.id_of(user),
            // A notice is the account's (bead mimid-1wgh.4.81.27), or the
            // system Chat's contact's; Sender is #[non_exhaustive].
            _ => match &self.state.system_chat {
                Some(chat) if chat.key == message.room => Id::from(chat.contact.as_str()),
                _ => self.account.clone(),
            },
        }
    }

    /// The JMAP id that names `user`: the accountId for the user, else the
    /// ChatContact of their person record, if they have one.
    pub(crate) fn known_id(&self, user: &str) -> Option<Id> {
        if user == self.user {
            return Some(self.account.clone());
        }
        self.state
            .person_of_user(user)
            .map(|key| Id::from(key.as_str()))
    }

    fn id_of(&self, user: &str) -> Id {
        self.known_id(user).unwrap_or_else(|| Id::from(UNKNOWN_ID))
    }

    /// The ChatMembers of `room`, keeping the entries of `existing` for
    /// those already members; new entries are joined at `joined_at`. Each
    /// one's role is the room's ([`member_role`]); a banned participant
    /// (role 1, "banned") is not a member, and neither is a user with no
    /// ChatContact.
    pub(crate) fn members(
        &self,
        room: &record::Room,
        existing: &[ChatMember],
        joined_at: &UTCDate,
    ) -> Vec<ChatMember> {
        let mut members = Vec::with_capacity(room.participants.len());
        for participant in &room.participants {
            if room.is_banned(participant) {
                continue;
            }
            let role = member_role(room, participant);
            let Some(id) = self.known_id(&participant.user) else {
                continue;
            };
            members.push(match existing.iter().find(|m| m.id == id) {
                Some(m) => {
                    let mut m = m.clone();
                    m.role = role;
                    // A participant of the room has joined: an invited
                    // Chat whose invite was accepted (decision
                    // mimid-1wgh.333) loses the owner's `membership`.
                    m.membership = None;
                    m
                }
                None => ChatMember::new(id, role, joined_at.clone()),
            });
        }
        members
    }

    /// Whether `room` is a call's own room, which this front end does
    /// not show as a Chat: `kind` (draft-atwood-jmap-chat-00 §Chat) has
    /// no value describing a call, so a Chat for one appears among the
    /// user's conversations, where it is not one (decision
    /// mimid-1wgh.120 as corrected by bead mimid-1wgh.121).
    ///
    /// A Chat here is a projection of the record, so leaving one out
    /// loses nothing: the store keeps the room, and the call is reached
    /// through the VTC surface.
    ///
    /// A call is a room carrying the call marker ([`record::Room::call`];
    /// decision mimid-1wgh.205), not any parent-dependent room: a
    /// sub-room without it is an ordinary Chat (bead mimid-7n7n.12).
    #[must_use]
    pub(crate) fn is_call_room(room: &record::Room) -> bool {
        room.call
    }

    /// A call's own room AS the `VTCCall` for it: the call is the room,
    /// and this is derived on every read rather than stored (Mark
    /// 2026-11-25).
    ///
    /// There is no stored call object and so nothing to keep in step.
    /// The id is the room's store key, which is what makes that
    /// possible: a call created here and a call this agent was invited
    /// to get the same id by the same rule, so a read and a create
    /// cannot disagree and a restart loses nothing.
    ///
    /// `None` for a room that is not a call ([`Render::is_call_room`]),
    /// one with no parent, or one whose parent room this agent is not
    /// in: there would be no chat for a client to show the call against.
    /// Also `None` for a room the user is leaving or has left, which is
    /// how a call ends here: `VTCCall/set` maps `state: "ended"` and
    /// destroy to `Store::leave` of the call's room
    /// (`crate::vtc_backend`), so an ended call disappears from `/get`
    /// rather than being reported `"ended"`.
    ///
    /// # Limitations
    ///
    /// - `createdAt` is [`EPOCH`], because `record::Room` keeps no
    ///   creation time and a derived object must be the same on every
    ///   read. Answering `now()` instead would change the object each
    ///   time a client fetched it.
    /// - `endedAt` and `endReason` are absent. Nothing in the room says
    ///   why a call stopped, and a call that has stopped is a room the
    ///   user is no longer in, which this returns `None` for. The
    ///   `VTCCall/set` answer to ending one carries the handler's
    ///   `endedAt` and `endReason`, but no later read does.
    /// - `mediaTypes` is empty and `subject` absent: the room carries
    ///   neither, and the announcement that used to carry them is gone.
    ///   The SDP is what says which media a call carries.
    /// - `initiatorId` is the call room's first admin, as
    ///   [`Self::members`] judges one (the creator's role holds the
    ///   moderation capabilities), not a recorded "who pressed call".
    ///   With no admin it is the first participant.
    pub(crate) fn new_call(&self, room: &record::Room) -> Option<Value> {
        if room.status != RoomStatus::Active || !Self::is_call_room(room) {
            return None;
        }
        let parent = room.parent.as_deref()?;
        let chat = self.state.room_of_uri(parent)?;
        let initiator = room
            .participants
            .iter()
            .find(|p| room.is_moderator(p))
            .or_else(|| room.participants.first())
            .map(|p| p.user.clone())
            .unwrap_or_default();
        Some(json!({
            "id": room.key,
            "accountId": self.account,
            "callType": "room",
            "state": "active",
            "createdAt": EPOCH,
            "endedAt": Value::Null,
            "endReason": Value::Null,
            "initiatorId": initiator,
            "subject": Value::Null,
            "joinUri": "",
            "joinPassword": Value::Null,
            "mediaTypes": [],
            "activeParticipantCount": room.participants.len(),
            "parentCallId": Value::Null,
            "scheduledStartAt": Value::Null,
            "gatewayPin": Value::Null,
            "chatId": chat,
            crate::vtc_backend::MIMI_ROOM_ID: room.uri,
        }))
    }

    /// A room as the group Chat made for it when first shown, created and
    /// its members joined at `created_at`: named by the room's name (empty
    /// without one), `unreadCount` 0 (crate-jmap computes it at each
    /// `Chat/get`), no pins, not muted. The user is not a member of a room
    /// they are leaving or have left.
    pub(crate) fn new_chat(&self, room: &record::Room, created_at: UTCDate) -> Chat {
        let mut members = self.members(room, &[], &created_at);
        if room.status != RoomStatus::Active {
            members.retain(|m| m.id != *self.account);
        }
        let mut chat = Chat::new(
            Id::from(room.key.as_str()),
            self.kind(room),
            created_at,
            0,
            vec![],
            false,
            true,
        );
        if room.direct {
            chat.contact_id = self.contact_of(room);
        } else {
            chat.name = Some(room.name.clone().unwrap_or_default());
            chat.members = Some(members);
            chat.history_visibility = Some(HISTORY_VISIBILITY);
        }
        chat.message_expiry_seconds = room.message_expiry_seconds;
        chat
    }

    /// A message as the Message made for it when first shown: `sentAt` its
    /// acceptance time, `receivedAt` its arrival here, delivered, its
    /// content as shown (a message deleted here alone emptied); a notice
    /// is the account's.
    ///
    /// # Errors
    ///
    /// The JMAP type refuses the object it makes.
    pub(crate) fn new_message(&self, message: &record::Message) -> Result<Message, String> {
        let sender = self.sender_of(message);
        let mut jmap = Message::new(
            Id::from(message.key.as_str()),
            sender_assigned_id(&message.sender_msg_id)?,
            sender,
            Id::from(message.room.as_str()),
            String::new(),
            BodyType::Plain,
            date(message.accepted_at),
            date(message.received_at),
            DeliveryState::Delivered,
        );
        jmap.reply_to = match &message.in_reply_to {
            Some(Reply::Message(target)) => Some(Id::from(target.as_str())),
            _ => None,
        };
        jmap.topic_id.clone_from(&message.topic_id);
        let mut value = object(serde_json::to_value(jmap).map_err(|e| e.to_string())?);
        value.extend(shown_content(message));
        value.extend(expiry_props(message));
        value.extend(crate::trust::sender_props(message));
        value.insert("reactions".to_owned(), self.reactions(message));
        if let on_behalf_of @ Value::Object(_) = Self::on_behalf_of(message) {
            value.insert(ON_BEHALF_OF.to_owned(), on_behalf_of);
        }
        serde_json::from_value(Value::Object(value)).map_err(|e| e.to_string())
    }

    /// A message's reactions as JMAP Chat's `reactions` map
    /// (draft-atwood-jmap-chat-00 §Reaction): each under its key
    /// ([`record::Reaction::key`], the `senderReactionId`), with `emoji`
    /// the reaction, `senderId` the accountId or the reacting user's
    /// ChatContact, `sentAt` the hub's acceptance time, and
    /// `senderDeviceId`/`senderTrust` the reacting device's own snapshot
    /// when the trust capability's properties are projected
    /// ([`crate::trust::reaction_props`]; decision mimid-islt).
    pub(crate) fn reactions(&self, message: &record::Message) -> Value {
        let mut map = Map::new();
        for r in &message.reactions {
            let mut reaction = Map::new();
            reaction.insert("emoji".to_owned(), json!(r.reaction));
            reaction.insert("senderId".to_owned(), json!(self.id_of(&r.sender)));
            reaction.insert("sentAt".to_owned(), json!(utc_date(r.accepted_at)));
            reaction.extend(crate::trust::reaction_props(r));
            map.insert(r.key.clone(), Value::Object(reaction));
        }
        Value::Object(map)
    }

    /// The [`ON_BEHALF_OF`] property of a message: its
    /// `mimid-on-behalf-of` extension (docs/design/marmot-bridge.md §3.2)
    /// as `{"uri", "name", "src"}`, or null. Data for a client to show as
    /// "name (via sender)"; never a sender of its own.
    pub(crate) fn on_behalf_of(message: &record::Message) -> Value {
        match message.on_behalf_of() {
            Some(o) => json!({"uri": o.uri, "name": o.name, "src": o.src}),
            None => Value::Null,
        }
    }

    /// A ban as the ChatBan made for it when first shown, created at
    /// `created_at`, with the record's reason and expiry.
    pub(crate) fn new_ban(&self, ban: &record::Ban, created_at: UTCDate) -> ChatBan {
        let mut chat_ban = ChatBan::new(
            Id::from(ban.key.as_str()),
            Id::from(ban.room.as_str()),
            self.id_of(&ban.user),
            self.id_of(&ban.banned_by),
            created_at,
        );
        chat_ban.reason.clone_from(&ban.reason);
        chat_ban.expires_at = ban.expires_at.map(date);
        chat_ban
    }

    /// A person as a ChatContact.
    pub(crate) fn person(&self, person: &record::Person) -> Result<Map<String, Value>, String> {
        let seen = date(person.first_seen);
        let mut contact = ChatContact::new(
            Id::from(person.key.as_str()),
            person.user.clone(),
            person.user.clone(),
            seen.clone(),
            seen,
            person.blocked,
        );
        contact.reachable = Some(reachable(person));
        let mut value = object(serde_json::to_value(contact).map_err(|e| e.to_string())?);
        value.insert("displayName".to_owned(), json!(person.display_name));
        value.insert("did".to_owned(), json!(person.did));
        value.insert(
            "didChangedAt".to_owned(),
            json!(person.did_changed_at.map(utc_date)),
        );
        value.extend(crate::trust::contact_props(self.state, person));
        Ok(object(normal::<ChatContact>(Value::Object(value))?))
    }

    /// The kind of a room's Chat (draft-atwood-jmap-chat-00 §Chat):
    /// `direct` for a one-to-one room ([`record::Room::direct`]), else
    /// `group`.
    pub(crate) fn kind(&self, room: &record::Room) -> ChatKind {
        if room.direct {
            ChatKind::Direct
        } else {
            ChatKind::Group
        }
    }

    /// The `contactId` of a one-to-one room's Chat: the ChatContact of
    /// its other participant ([`record::Room::direct_peer`]), else of the
    /// first participant who is not the user.
    pub(crate) fn contact_of(&self, room: &record::Room) -> Option<Id> {
        let peer = room.direct_peer(self.user).or_else(|| {
            room.participants
                .iter()
                .map(|p| p.user.as_str())
                .find(|u| *u != self.user)
        })?;
        self.known_id(peer)
    }

    /// A pending invite as the Chat the invited owner sees
    /// (draft-atwood-jmap-chat-00 §Invitations; decision mimid-1wgh.333):
    /// a group Chat under [`record::invite_key`], named by the Welcome's
    /// room name (empty without one), whose only member is the owner,
    /// with `membership` `invited` and `invitedBy` the inviter's
    /// ChatContact when there is one. `None` for an invite this front
    /// end does not show: one whose Welcome names no room, or a
    /// sub-room's.
    pub(crate) fn invited_chat(
        &self,
        invite: &record::Invite,
        created_at: UTCDate,
    ) -> Option<Chat> {
        if invite.room.is_none() || invite.parent.is_some() {
            return None;
        }
        let mut owner = ChatMember::new(
            self.account.clone(),
            ChatMemberRole::Member,
            created_at.clone(),
        );
        owner.membership = Some(Membership::Invited);
        owner.invited_by = invite.inviter.as_deref().and_then(|u| self.known_id(u));
        let mut chat = Chat::new(
            Id::from(record::invite_key(invite.number)),
            ChatKind::Group,
            created_at,
            0,
            vec![],
            false,
            true,
        );
        chat.name = Some(invite.room_name.clone().unwrap_or_default());
        chat.members = Some(vec![owner]);
        chat.history_visibility = Some(HISTORY_VISIBILITY);
        Some(chat)
    }

    /// A room as a Chat, without the `members` of a group Chat.
    pub(crate) fn room(&self, room: &record::Room) -> Result<Map<String, Value>, String> {
        let mut chat = Chat::new(
            Id::from(room.key.as_str()),
            self.kind(room),
            UTCDate::from(EPOCH),
            0,
            vec![],
            false,
            true,
        );
        if room.direct {
            chat.contact_id = self.contact_of(room);
        } else {
            chat.name.clone_from(&room.name);
        }
        chat.message_expiry_seconds = room.message_expiry_seconds;
        Ok(object(normal::<Chat>(
            serde_json::to_value(chat).map_err(|e| e.to_string())?,
        )?))
    }

    /// A message as a Message, `sentAt` its acceptance time and
    /// `receivedAt` its arrival here; a notice is the account's.
    pub(crate) fn message(&self, message: &record::Message) -> Result<Map<String, Value>, String> {
        let sender = self.sender_of(message);
        let mut jmap = Message::new(
            Id::from(message.key.as_str()),
            sender_assigned_id(&message.sender_msg_id)?,
            sender,
            Id::from(message.room.as_str()),
            String::new(),
            BodyType::Plain,
            date(message.accepted_at),
            date(message.received_at),
            DeliveryState::Delivered,
        );
        jmap.reply_to = match &message.in_reply_to {
            Some(Reply::Message(target)) => Some(Id::from(target.as_str())),
            _ => None,
        };
        jmap.topic_id.clone_from(&message.topic_id);
        let mut value = object(serde_json::to_value(jmap).map_err(|e| e.to_string())?);
        value.extend(message_content(message));
        value.extend(expiry_props(message));
        value.extend(crate::trust::sender_props(message));
        value.insert("reactions".to_owned(), self.reactions(message));
        if let on_behalf_of @ Value::Object(_) = Self::on_behalf_of(message) {
            value.insert(ON_BEHALF_OF.to_owned(), on_behalf_of);
        }
        Ok(object(normal::<Message>(Value::Object(value))?))
    }

    /// A ban as a ChatBan.
    pub(crate) fn ban(&self, ban: &record::Ban) -> Result<Map<String, Value>, String> {
        let chat_ban = self.new_ban(ban, UTCDate::from(EPOCH));
        Ok(object(normal::<ChatBan>(
            serde_json::to_value(chat_ban).map_err(|e| e.to_string())?,
        )?))
    }

    /// A read position as a ReadPosition.
    pub(crate) fn read_position(
        &self,
        position: &record::ReadPosition,
    ) -> Result<Map<String, Value>, String> {
        let mut jmap = ReadPosition::new(
            Id::from(position.key.as_str()),
            Id::from(position.room.as_str()),
        );
        jmap.last_read_message_id = position.message.as_deref().map(Id::from);
        jmap.last_read_at = position.at.map(date);
        Ok(object(normal::<ReadPosition>(
            serde_json::to_value(jmap).map_err(|e| e.to_string())?,
        )?))
    }
}

/// The properties of `object` (as the backend serializes it) that
/// `rendered` does not give exactly, with null for each property
/// `rendered` has and `object` lacks: what `ext["jmap"]` keeps.
pub(crate) fn not_rendered(
    object: &Map<String, Value>,
    rendered: &Map<String, Value>,
) -> Map<String, Value> {
    let mut kept: Map<String, Value> = object
        .iter()
        .filter(|(k, v)| rendered.get(*k) != Some(*v))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for k in rendered.keys() {
        if !object.contains_key(k) {
            kept.insert(k.clone(), Value::Null);
        }
    }
    kept
}

/// `ext` laid over `rendered`: each property set, or taken out for null,
/// then through the JMAP type `T`.
pub(crate) fn laid_over<T: serde::de::DeserializeOwned + serde::Serialize>(
    mut rendered: Map<String, Value>,
    ext: &Map<String, Value>,
) -> Result<Map<String, Value>, String> {
    for (k, v) in ext {
        if v.is_null() {
            rendered.remove(k);
        } else {
            rendered.insert(k.clone(), v.clone());
        }
    }
    Ok(object(normal::<T>(Value::Object(rendered))?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::WITHHELD;
    use mimid_agent_store::content::BodyType as Body;
    use mimid_agent_store::convert::parse_utc_date;
    use mimid_agent_store::record::{
        Ban, Deletion, Message as MessageRecord, Participant, Person, ReadPosition as Position,
        Revision, Room,
    };
    use mimid_agent_store::{State, accepted_at_of};

    const BOB: &str = "mimi://a.example/u/bob";

    /// Objects as the backend holds them, with what the store cannot
    /// say: dates with `.000Z` and with six digits, a Chat's members and
    /// unread count, a sender whose ChatContact is gone, a local deletion.
    fn objects() -> Vec<(&'static str, Value)> {
        vec![
            (
                "ChatContact",
                json!({"id": "P1", "identity": "mimi://a.example/u/alice",
                "login": "mimi://a.example/u/alice", "firstSeenAt": "2026-11-20T01:45:00.000Z",
                "lastSeenAt": "2026-11-20T01:46:00Z", "blocked": false,
                "displayName": "Alice A.", "reachable": false}),
            ),
            (
                "Chat",
                json!({"id": "R1", "kind": "group", "createdAt": "2026-11-20T01:45:00.087Z",
                "unreadCount": 2, "pinnedMessageIds": [], "muted": false,
                "receiveTypingIndicators": true, "name": "kept",
                "members": [{"id": "P1", "role": "admin", "joinedAt": "2026-11-20T01:45:00Z"},
                            {"id": "bob", "role": "member",
                             "joinedAt": "2026-11-20T01:45:00Z"}]}),
            ),
            (
                "Message",
                json!({"id": "M1", "senderMsgId": "01M7VA1QTK2Y4V6ER4Z3A3V6QN",
                "senderId": "gone", "chatId": "R1", "body": "hello", "bodyType": "text/plain",
                "attachments": [],
                "sentAt": "2026-11-20T01:45:00.499Z", "receivedAt": "2026-11-20T01:45:00.937Z",
                "deliveryState": "delivered", "readAt": "2026-11-20T01:47:00.123456Z",
                "deletedAt": "2026-11-20T01:48:00.000Z"}),
            ),
            (
                "Message",
                json!({"id": "M2", "senderMsgId": "01M7VA1SH7BF44J3XAZZRD6RXZ",
                "senderId": "bob", "chatId": "R1", "body": "after", "bodyType": "text/plain",
                "attachments": [],
                "sentAt": "2026-11-16T12:00:00Z", "receivedAt": "2026-11-20T01:45:02.887Z",
                "deliveryState": "delivered", "editedAt": "2026-11-20T01:45:03.069Z",
                "editHistory": [{"body": "before", "bodyType": "text/plain",
                                 "editedAt": "2026-11-20T01:45:03.069Z"}]}),
            ),
            (
                "ChatBan",
                json!({"id": "B1", "chatId": "GONE", "userId": "P1", "bannedBy": "bob",
                "createdAt": "2026-11-20T01:45:14.237Z", "reason": "spam",
                "expiresAt": "2030-01-01T00:00:00.000Z"}),
            ),
            (
                "ReadPosition",
                json!({"id": "C1", "chatId": "R1", "lastReadMessageId": "M2",
                "lastReadAt": "2026-11-20T01:47:00.1Z"}),
            ),
        ]
    }

    fn typed(type_name: &str, value: Value) -> Map<String, Value> {
        object(
            match type_name {
                "ChatContact" => normal::<ChatContact>(value),
                "Chat" => normal::<Chat>(value),
                "ChatBan" => normal::<ChatBan>(value),
                "Message" => normal::<Message>(value),
                _ => normal::<ReadPosition>(value),
            }
            .unwrap(),
        )
    }

    fn ms(date: &str) -> u64 {
        parse_utc_date(date).unwrap()
    }

    /// The records of [`objects`], written out by hand: what the store
    /// holds of each, with users by URI. The sender of M1 ("gone") is a
    /// user whose person record a client destroyed.
    fn records() -> State {
        const ALICE: &str = "mimi://a.example/u/alice";
        const CAROL: &str = "mimi://a.example/u/carol";
        let mut state = State::new(BOB);
        state.insert_person(Person {
            key: "P1".into(),
            user: ALICE.into(),
            display_name: Some("Alice A.".into()),
            did: None,
            did_keys: Vec::new(),
            did_changed_at: None,
            clients: None,
            blocked: false,
            verified_scid: None,
            verified_at: None,
            first_seen: ms("2026-11-20T01:45:00.000Z"),
            ext: Default::default(),
        });
        state.insert_room(Room {
            key: "R1".into(),
            uri: "mimi://a.example/r/one".into(),
            name: Some("kept".into()),
            subject: None,
            subject_set: None,
            status: RoomStatus::Active,
            participants: [ALICE, BOB]
                .map(|user| Participant {
                    user: user.into(),
                    role: None,
                })
                .into(),
            role_names: Default::default(),
            role_capabilities: Default::default(),
            message_expiry_seconds: None,
            direct: false,
            pending_direct_peer: None,
            parent: None,
            call: false,
            discoverable: false,
            open_join: false,
            access_set: None,
            ext: Default::default(),
        });
        let message = |key: &str, seq, sender: &str, id: &str, body: &str| MessageRecord {
            key: key.into(),
            room: "R1".into(),
            seq,
            sender: Sender::User(sender.into()),
            mimi_id: None,
            aliases: Vec::new(),
            accepted_at: accepted_at_of(id).unwrap(),
            received_at: 0,
            sender_msg_id: id.into(),
            body: body.into(),
            body_type: Body::Plain,
            in_reply_to: None,
            in_reply_to_id: None,
            topic_id: None,
            attachments: Vec::new(),
            extensions: Vec::new(),
            reactions: Vec::new(),
            calls: Vec::new(),
            edit_history: Vec::new(),
            edited_at: None,
            deleted: None,
            kept_frank: None,
            sender_client: None,
            sender_trust: None,
            notice: None,
            withheld: None,
            expiry: Default::default(),
            read_at: None,
            read_disposition: None,
            delivery: Default::default(),
            delivery_receipts: Default::default(),
            ext: Default::default(),
        };
        let mut m1 = message("M1", 1, CAROL, "01M7VA1QTK2Y4V6ER4Z3A3V6QN", "hello");
        m1.received_at = ms("2026-11-20T01:45:00.937Z");
        m1.deleted = Some(Deletion {
            at: ms("2026-11-20T01:48:00.000Z"),
            for_all: false,
        });
        state.insert_message(m1);
        let mut m2 = message("M2", 2, BOB, "01M7VA1SH7BF44J3XAZZRD6RXZ", "after");
        m2.received_at = ms("2026-11-20T01:45:02.887Z");
        m2.edited_at = Some(ms("2026-11-20T01:45:03.069Z"));
        m2.edit_history = vec![Revision {
            body: "before".into(),
            body_type: Body::Plain,
            edited_at: ms("2026-11-20T01:45:03.069Z"),
        }];
        state.insert_message(m2);
        state.bans.insert(
            "B1".into(),
            Ban {
                key: "B1".into(),
                room: "GONE".into(),
                user: ALICE.into(),
                banned_by: BOB.into(),
                reason: Some("spam".into()),
                expires_at: Some(ms("2030-01-01T00:00:00.000Z")),
                ext: Default::default(),
            },
        );
        state.read_positions.insert(
            "C1".into(),
            Position {
                key: "C1".into(),
                room: "R1".into(),
                message: Some("M2".into()),
                at: Some(ms("2026-11-20T01:47:00.1Z")),
                ext: Default::default(),
            },
        );
        state
    }

    /// Each object renders back to itself from its record with what
    /// `ext["jmap"]` keeps, and the rest of what it says is the record's,
    /// not kept twice.
    #[test]
    fn every_object_renders_back_exactly() {
        let state = records();
        let objects: Vec<_> = objects()
            .into_iter()
            .map(|(t, v)| (t, typed(t, v)))
            .collect();
        let account = Id::from("bob");
        let render = Render {
            state: &state,
            account: &account,
            user: BOB,
        };
        for (type_name, object) in &objects {
            let id = object["id"].as_str().unwrap();
            let (rendered, back): (_, fn(_, &_) -> _) = match *type_name {
                "ChatContact" => (render.person(&state.people[id]), laid_over::<ChatContact>),
                "Chat" => (render.room(&state.rooms[id]), laid_over::<Chat>),
                "ChatBan" => (render.ban(&state.bans[id]), laid_over::<ChatBan>),
                "Message" => (render.message(&state.messages[id]), laid_over::<Message>),
                _ => (
                    render.read_position(&state.read_positions[id]),
                    laid_over::<ReadPosition>,
                ),
            };
            let rendered = rendered.unwrap();
            let kept = not_rendered(object, &rendered);
            assert_eq!(
                back(rendered, &kept).as_ref(),
                Ok(object),
                "{type_name} {id}"
            );
            for held in ["body", "identity", "chatId", "reason", "displayName"] {
                assert!(
                    !kept.contains_key(held),
                    "{type_name} {id} keeps {held} twice"
                );
            }
        }
        // What the store knows: the sender has no ChatContact, so the
        // rendering names none and ext["jmap"] keeps the object's; the
        // dates it holds are the same millisecond as the text kept beside
        // them.
        let m1 = render.message(&state.messages["M1"]).unwrap();
        assert_eq!(m1["senderId"], json!(UNKNOWN_ID));
        assert_eq!(not_rendered(&objects[2].1, &m1)["senderId"], json!("gone"));
        let m2 = render.message(&state.messages["M2"]).unwrap();
        assert!(
            not_rendered(&objects[3].1, &m2)
                .get("editHistory")
                .is_none()
        );
    }

    /// A withheld received text is projected as the placeholder and
    /// the vendor property with its octet count, in a rendered object
    /// and in a new Message; an ordinary message is unchanged and has
    /// no such property (decision mimid-1wgh.385).
    #[test]
    fn a_withheld_message_renders_its_placeholder_and_size() {
        let state = records();
        let account = Id::from("bob");
        let render = Render {
            state: &state,
            account: &account,
            user: BOB,
        };
        let octets = mimid_agent_store::content::MAX_RECEIVED_TEXT_LEN as u64 + 1;
        let mut record = state.messages["M2"].clone();
        record.body = String::new();
        record.withheld = Some(octets);
        let rendered = render.message(&record).unwrap();
        assert_eq!(rendered["body"], "[message too long to show: 257 KiB]");
        assert_eq!(rendered[WITHHELD], json!(octets));
        let new = serde_json::to_value(render.new_message(&record).unwrap()).unwrap();
        assert_eq!(new["body"], "[message too long to show: 257 KiB]");
        assert_eq!(new[WITHHELD], json!(octets));

        let ordinary = render.message(&state.messages["M2"]).unwrap();
        assert_eq!(ordinary["body"], "after");
        assert!(!ordinary.contains_key(WITHHELD), "{ordinary:?}");
        let new = serde_json::to_value(render.new_message(&state.messages["M2"]).unwrap()).unwrap();
        assert_eq!(new["body"], "after");
        assert!(!new.as_object().unwrap().contains_key(WITHHELD), "{new}");
    }

    /// A reaction renders the reacting device's own snapshot, and the
    /// pinned JMAP type keeps it through its `extra` map: the Message's
    /// own `senderDeviceId`/`senderTrust` do not stand in for the
    /// reaction's, and a reaction without a device key has neither
    /// property (decision mimid-islt; bead mimid-o4h5).
    #[test]
    fn a_reaction_renders_its_own_device_and_trust() {
        let state = records();
        let account = Id::from("bob");
        let render = Render {
            state: &state,
            account: &account,
            user: BOB,
        };
        let mut record = state.messages["M2"].clone();
        record.sender_client = Some("message-device".to_owned());
        record.sender_trust = Some(mimid_agent_store::record::SenderTrust::Verified);
        let reaction = |key: &str, sender_client: Option<&str>, sender_trust| {
            mimid_agent_store::record::Reaction {
                key: key.to_owned(),
                sender: BOB.to_owned(),
                reaction: "+1".to_owned(),
                mimi_id: mimid_agent_store::record::Octets([3; 32]),
                in_reply_to: mimid_agent_store::record::Octets([2; 32]),
                accepted_at: 1_764_000_000_000,
                sender_client: sender_client.map(str::to_owned),
                sender_trust,
            }
        };
        record.reactions = vec![
            reaction(
                "R1",
                Some("reacting-device"),
                Some(mimid_agent_store::record::SenderTrust::Unverified),
            ),
            // No key kept: no trust shown without it (§Reaction).
            reaction(
                "R2",
                None,
                Some(mimid_agent_store::record::SenderTrust::Verified),
            ),
        ];

        let rendered = render.message(&record).unwrap();
        assert_eq!(rendered["senderDeviceId"], json!("message-device"));
        assert_eq!(rendered["senderTrust"], json!("verified"));
        assert_eq!(
            rendered["reactions"]["R1"]["senderDeviceId"],
            json!("reacting-device")
        );
        assert_eq!(
            rendered["reactions"]["R1"]["senderTrust"],
            json!("unverified")
        );
        assert!(
            !rendered["reactions"]["R2"]
                .as_object()
                .unwrap()
                .contains_key("senderDeviceId")
        );
        assert!(
            !rendered["reactions"]["R2"]
                .as_object()
                .unwrap()
                .contains_key("senderTrust")
        );

        let made = serde_json::to_value(render.new_message(&record).unwrap()).unwrap();
        assert_eq!(
            made["reactions"]["R1"]["senderDeviceId"],
            json!("reacting-device")
        );
        assert_eq!(made["reactions"]["R1"]["senderTrust"], json!("unverified"));
    }

    /// A record with no `ext["jmap"]` is made as the projection makes a
    /// new object: members from the participants (the user out of a room
    /// left), a locally deleted message emptied, a ban with its terms, and
    /// the dates given.
    /// Oracle: room-policy-04 §5 makes a call one kind of
    /// parent-dependent room, and Mark's decision on bead mimid-7n7n.12
    /// makes only the call marker (decision mimid-1wgh.205) a call. A
    /// sub-room without it is a Chat and no VTCCall; before the fix it
    /// was left out of Chat and shown as a call.
    /// Decision mimid-1wgh.332, row by row. Oracle: the decision's text,
    /// and room-policy-04 §10.2 for the capability values written here
    /// by hand: canKick 0x000c (a moderation capability), canSendMessage
    /// 0x0100 (not one).
    #[test]
    fn room_roles_show_a_recommended_name_only_where_its_authority_agrees() {
        const KICK: u16 = 0x000c;
        const SEND: u16 = 0x0100;
        let mut room = records().rooms["R1"].clone();
        let roles: [(u32, &str, &[u16]); 8] = [
            (1, "banned", &[]),
            (2, "owner", &[KICK, SEND]),
            (3, "moderator", &[KICK, SEND]),
            (4, "visitor", &[]),
            (5, "owner", &[SEND]),
            (6, "Speaker", &[SEND]),
            (7, "Op", &[KICK]),
            (8, "member", &[KICK]),
        ];
        room.role_names = roles
            .iter()
            .map(|(i, n, _)| (*i, (*n).to_owned()))
            .collect();
        room.role_capabilities = roles.iter().map(|(i, _, c)| (*i, c.to_vec())).collect();
        let role = |index| {
            let participant = Participant {
                user: "mimi://a.example/u/alice".into(),
                role: Some(index),
            };
            serde_json::to_value(member_role(&room, &participant)).unwrap()
        };
        // A recommended name whose authority agrees: kept.
        assert_eq!(role(2), json!("owner"));
        assert_eq!(role(4), json!("visitor"));
        // `moderator` may moderate, which crate-jmap does not read in it.
        assert_eq!(role(3), json!("admin"));
        // `owner` without a moderation capability is not one here.
        assert_eq!(role(5), json!("member"));
        // Free-text names go by capability.
        assert_eq!(role(6), json!("member"));
        assert_eq!(role(7), json!("admin"));
        // `member` that may moderate is admin.
        assert_eq!(role(8), json!("admin"));
        // Role 1 named banned is never shown by name.
        assert_eq!(role(1), json!("member"));
    }

    #[test]
    fn a_sub_room_that_is_not_a_call_is_a_chat() {
        let mut state = records();
        let parent = state.rooms["R1"].uri.clone();
        let mut sub = state.rooms["R1"].clone();
        sub.key = "R2".into();
        sub.uri = "mimi://a.example/r/side".into();
        sub.name = Some("side".into());
        sub.parent = Some(parent.clone());
        state.insert_room(sub);
        let mut call = state.rooms["R2"].clone();
        call.key = "R3".into();
        call.uri = "mimi://a.example/r/call".into();
        call.name = None;
        call.call = true;
        state.insert_room(call);
        let account = Id::from("bob");
        let render = Render {
            state: &state,
            account: &account,
            user: BOB,
        };
        assert!(!Render::is_call_room(&state.rooms["R2"]));
        assert_eq!(render.new_call(&state.rooms["R2"]), None);
        let at = UTCDate::from("2026-11-21T00:00:00.000Z");
        let chat = serde_json::to_value(render.new_chat(&state.rooms["R2"], at)).unwrap();
        assert_eq!(chat["name"], json!("side"));
        assert!(chat.get("roomId").is_none(), "{chat}");
        // The marked one is the call, under the same parent.
        assert!(Render::is_call_room(&state.rooms["R3"]));
        let vtc = render.new_call(&state.rooms["R3"]).expect("a VTCCall");
        assert_eq!(vtc["chatId"], json!("R1"), "{vtc}");
        // A call ends by leaving its room, which is how `VTCCall/set`'s
        // state "ended" and destroy are served (vtc_backend).
        let mut ended = state.rooms["R3"].clone();
        ended.status = mimid_agent_store::record::RoomStatus::Leaving;
        assert_eq!(render.new_call(&ended), None);
        ended.status = mimid_agent_store::record::RoomStatus::Left;
        assert_eq!(render.new_call(&ended), None);
    }

    #[test]
    fn records_without_ext_are_made_as_new_objects() {
        let mut state = records();
        let account = Id::from("bob");
        let at = UTCDate::from("2026-11-21T00:00:00.000Z");
        let render = Render {
            state: &state,
            account: &account,
            user: BOB,
        };
        let chat = serde_json::to_value(render.new_chat(&state.rooms["R1"], at.clone())).unwrap();
        assert_eq!(
            chat,
            json!({"id": "R1", "kind": "group", "createdAt": at, "unreadCount": 0,
                   "historyVisibility": "joined",
                   "pinnedMessageIds": [], "muted": false, "receiveTypingIndicators": true,
                   "name": "kept",
                   "activeCallId": null, "activeCallAccountId": null,
                   "members": [{"id": "P1", "role": "member", "joinedAt": at},
                               {"id": "bob", "role": "member", "joinedAt": at}]})
        );
        let m1 = serde_json::to_value(render.new_message(&state.messages["M1"]).unwrap()).unwrap();
        assert_eq!(m1["senderId"], json!(UNKNOWN_ID));
        assert_eq!(m1["body"], json!(""));
        assert_eq!(m1["deletedAt"], json!("2026-11-20T01:48:00Z"));
        assert_eq!(m1["sentAt"], json!("2026-11-20T01:45:00.499Z"));
        assert_eq!(m1["receivedAt"], json!("2026-11-20T01:45:00.937Z"));
        let m2 = serde_json::to_value(render.new_message(&state.messages["M2"]).unwrap()).unwrap();
        assert_eq!(m2["senderId"], json!("bob"));
        assert_eq!(m2["body"], json!("after"));
        assert_eq!(m2["editHistory"][0]["body"], json!("before"));
        let ban = serde_json::to_value(render.new_ban(&state.bans["B1"], at.clone())).unwrap();
        assert_eq!(
            ban,
            json!({"id": "B1", "chatId": "GONE", "userId": "P1", "bannedBy": "bob",
                   "createdAt": at, "reason": "spam", "expiresAt": "2030-01-01T00:00:00Z"})
        );
        state.rooms.get_mut("R1").unwrap().status = RoomStatus::Leaving;
        let render = Render {
            state: &state,
            account: &account,
            user: BOB,
        };
        let left = render.new_chat(&state.rooms["R1"], at);
        let ids: Vec<_> = left.members.unwrap().into_iter().map(|m| m.id).collect();
        assert_eq!(ids, [Id::from("P1")]);
    }

    #[test]
    fn what_is_not_rendered_lays_back_to_the_object() {
        let object = json!({"id": "c1", "chatId": "r1", "lastReadAt": "2026-11-20T01:45:00.000Z",
                            "x": 1});
        let rendered = json!({"id": "c1", "chatId": "r1", "lastReadAt": "2026-11-20T01:45:00Z",
                              "lastReadMessageId": "m1"});
        let (object, rendered) = (super::object(object), super::object(rendered));
        let kept = not_rendered(&object, &rendered);
        assert_eq!(
            Value::Object(kept.clone()),
            json!({"lastReadAt": "2026-11-20T01:45:00.000Z", "x": 1, "lastReadMessageId": null})
        );
        assert_eq!(laid_over::<ReadPosition>(rendered, &kept).unwrap(), object);
    }
}
