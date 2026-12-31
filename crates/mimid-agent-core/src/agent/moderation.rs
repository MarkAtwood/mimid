//! Moderation: one Commit that acts on another user, and the role
//! readers a caller needs to decide what to ask for.
//!
//! The actions are room-policy-04 §8.1.2 and §8.1.3 as decision
//! mimid-1wgh.62 reads them, and each is a single Commit the room's hub
//! allows to the admin role: [`Agent::kick`] takes a user's clients out
//! of the group and leaves it a participant, [`Agent::remove`] takes it
//! off the participant list too, [`Agent::ban`] removes it and puts it
//! in the banned role so it cannot be added back, [`Agent::unban`]
//! returns it to the member role, and [`Agent::change_role`] moves it
//! between roles. All five reach the hub through
//! [`Agent::moderate`](Agent::moderate), which is also how
//! `Agent::forget_device` takes one of this user's own devices out.
//!
//! The readers above them answer what the actions are refused for:
//! which roles a room has, what each may do, and which role a given
//! participant holds.
//!
//! Split out of `agent.rs` under bead mimid-hehk.225. The methods are
//! unchanged; they are inherent methods of [`Agent`] wherever their
//! text lives, so this module adds nothing to the crate's surface and
//! rustdoc still shows them on the type.

use mimi_mls::member::AppDataUpdate;
use mimi_mls::tls_codec::Deserialize;
use mimi_protocol::UserindexRolePair;
use mimi_room_policy::component_id::ROLES_LIST;
use mimi_room_policy::{BANNED_ROLE_INDEX, Capability, RoleData};

use super::{
    Agent, BANNED_ROLE_NAME, Event, MEMBER_ROLE_NAME, ROLE, Target, participant_change,
    participant_list_of, participants,
};
use crate::AgentError;
use crate::state::RoomStatus;
use crate::uri::normalized_uri;

impl Agent {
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
    pub(super) async fn moderate(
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
}
