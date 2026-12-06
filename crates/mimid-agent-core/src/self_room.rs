//! Recognizing the user's self room (docs/design/self-room.md §3.4;
//! decisions mimid-1wgh.229, mimid-1wgh.243): the room its own devices
//! share user-level state in, which [`HostOptions::self_room`] makes.
//!
//! A one-user room is not thereby a self room, since a note-to-self chat
//! has the same shape. A device takes a room for its self room only if
//! all four of decision mimid-1wgh.229's conditions hold, and they are
//! checked here, in one function, and nowhere else:
//!
//! 1. the GroupContext has `mimid_self_room` with a version this device
//!    knows ([`mimi_protocol::MimidSelfRoom::is_known`]);
//! 2. the participant list is exactly one entry, this device's own user
//!    URI;
//! 3. `max_users` is 1, and no role holds `canAddParticipant`,
//!    `canOpenJoin`, `canJoinIfPreauthorized`, `canUseJoinCode`,
//!    `canRemoveSelf` or a room-policy-04 §8.1.3 role change
//!    (`canChangeUserRole`, `canChangeOwnRole`, `canBan`, `canUnban`);
//! 4. every leaf's credential names the user.
//!
//! User URIs are compared byte for byte, as MLS credentials and the
//! participant list are everywhere ([`crate::uri::normalized_uri`];
//! decision mimid-1wgh.243 item 4). A leaf is compared by the user its
//! credential names ([`Leaf::identity`]: a BasicCredential's identity, a
//! `did_webvh` credential's user URI), not by its credential's bytes, so
//! that per-device BasicCredential identities naming one user (bead
//! mimid-4lp4.1) can pass (self-room.md §8.3).
//!
//! # Who may write
//!
//! Under did:webvh, self-room.md §8.1 also asks every leaf of the self
//! room to carry this device's SCID. A leaf that does not (a
//! BasicCredential leaf naming the user, or another SCID) does not make
//! the room an ordinary one: its operations are ignored
//! ([`leaf_may_write`]) and the user is told, while the room stays the
//! self room, hidden from front ends, and keeps taking operations from
//! the user's other leaves (decision mimid-1wgh.249, which reconciles
//! self-room.md §8.1 with decision mimid-1wgh.243 item 5). With a
//! BasicCredential every leaf that names the user may write.
//!
//! # Limitations
//!
//! - The check reads the room's state now. A room that passes may fail
//!   later, when a leaf or a policy change breaks a condition; a caller
//!   checks again at each epoch.
//! - Under did:webvh a leaf without this device's SCID can still read
//!   what this device sends to the self room while it is a leaf, as it
//!   can read every other room the user is in; removing it is the
//!   user's (`forget-device`), which its notice says (decision
//!   mimid-1wgh.249).
//!
//! [`HostOptions::self_room`]: crate::HostOptions::self_room

use mimi_mls::member::{Leaf, Member};
use mimi_mls::tls_codec::Deserialize;
use mimi_protocol::component_id::{MIMID_SELF_ROOM, PARTICIPANT_LIST};
use mimi_protocol::{MimidSelfRoom, ParticipantListData};
use mimi_room_policy::component_id::{BASE_ROOM_POLICY, ROLES_LIST};
use mimi_room_policy::{BaseRoomPolicy, Capability, RoleData};

use crate::binding::SenderBinding;

/// The capabilities no role of a self room may hold (condition 3;
/// self-room.md §3.2): each would let the room gain a user, lose its one
/// user, or move a user between roles.
pub const FORBIDDEN_CAPABILITIES: [Capability; 9] = [
    Capability::CAN_ADD_PARTICIPANT,
    Capability::CAN_OPEN_JOIN,
    Capability::CAN_JOIN_IF_PREAUTHORIZED,
    Capability::CAN_USE_JOIN_CODE,
    Capability::CAN_REMOVE_SELF,
    // room-policy-04 §8.1.3; decision mimid-1wgh.243 item 3
    Capability::CAN_CHANGE_USER_ROLE,
    Capability::CAN_CHANGE_OWN_ROLE,
    Capability::CAN_BAN,
    Capability::CAN_UN_BAN,
];

/// The padding block of every PrivateMessage this device sends into its
/// self room, in octets (docs/design/self-room.md §7.2; INVENTED, NOT
/// FROM SPEC: decision mimid-1wgh.236). Each one's encrypted content is
/// padded with zero octets (RFC 9420 §6.3.1) to a multiple of it, so that
/// a read of one room and a read of ten, a block and a rename, look alike
/// on the wire. Messages into any other room are not padded.
///
/// RFC 9420 §15.1 asks that padding not take a message past a
/// deployment's limit: the store cuts its self-state messages so that,
/// padded, they stay under the provider's `maxMlsObjectSize`
/// (`mimid_agent_store::self_state::snapshot::snapshot_budget`).
pub const SELF_STATE_PAD_BUCKET: usize = 2048;

/// Which condition of decision mimid-1wgh.229 a room fails, the first in
/// the order of the module's list.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NotSelfRoom {
    /// Condition 1: the GroupContext has no `mimid_self_room`, or its data
    /// does not decode.
    #[error("the room has no self-room marker")]
    NoMarker,
    /// Condition 1: the marker's version is not one this device knows.
    #[error("the self-room marker has version {0}, which this device does not know")]
    UnknownVersion(u8),
    /// Condition 2: the participant list is absent, does not decode, or
    /// is not exactly one entry naming this device's user.
    #[error("the participant list is not this user alone")]
    Participants,
    /// Condition 3: the `base_room_policy` is absent, does not decode, or
    /// its `max_users` is not 1.
    #[error("max_users is not 1")]
    MaxUsers,
    /// Condition 3: the `roles_list` is absent or does not decode.
    #[error("the room has no roles_list")]
    NoRoles,
    /// Condition 3: a role holds one of [`FORBIDDEN_CAPABILITIES`].
    #[error("role {role_index} holds capability {capability:?}")]
    Capability {
        /// The role.
        role_index: u32,
        /// The capability.
        capability: Capability,
    },
    /// Condition 4: a leaf's credential names another user.
    #[error("leaf {0} is not this user's")]
    Leaf(u32),
}

/// What [`recognize`] reads of a room: its components' data, as the
/// GroupContext holds them, and its leaves.
#[derive(Debug, Clone)]
pub(crate) struct Facts<'a> {
    pub marker: Option<&'a [u8]>,
    pub participant_list: Option<&'a [u8]>,
    pub base_room_policy: Option<&'a [u8]>,
    pub roles_list: Option<&'a [u8]>,
    pub leaves: Vec<LeafFacts<'a>>,
}

/// What condition 4 reads of one leaf, as [`Member::leaves`] gives it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LeafFacts<'a> {
    /// The leaf index.
    pub leaf: u32,
    /// The user its credential names ([`Leaf::identity`]).
    pub user: &'a [u8],
}

impl<'a> Facts<'a> {
    /// `member`'s components now, with `leaves`, its leaves now
    /// ([`Member::leaves`]).
    pub fn of(member: &'a Member, leaves: &'a [Leaf]) -> Self {
        Self {
            marker: member.component(MIMID_SELF_ROOM),
            participant_list: member.component(PARTICIPANT_LIST),
            base_room_policy: member.component(BASE_ROOM_POLICY),
            roles_list: member.component(ROLES_LIST),
            leaves: leaves
                .iter()
                .map(|leaf| LeafFacts {
                    leaf: leaf.leaf,
                    user: &leaf.identity,
                })
                .collect(),
        }
    }
}

/// Whether the room `facts` describes is the self room of the user `me`:
/// `Ok` if all four conditions of the module hold, else the first that
/// fails.
///
/// # Errors
///
/// The [`NotSelfRoom`] condition the room fails.
pub(crate) fn recognize(facts: &Facts<'_>, me: &[u8]) -> Result<(), NotSelfRoom> {
    // 1. The marker, in a version this device knows.
    let marker = facts
        .marker
        .and_then(|data| MimidSelfRoom::tls_deserialize_exact(data).ok())
        .ok_or(NotSelfRoom::NoMarker)?;
    if !marker.is_known() {
        return Err(NotSelfRoom::UnknownVersion(marker.version()));
    }

    // 2. Exactly one participant: this user.
    let participants = facts
        .participant_list
        .and_then(|data| ParticipantListData::tls_deserialize_exact(data).ok())
        .ok_or(NotSelfRoom::Participants)?;
    match participants.participants.as_slice() {
        [only] if only.user == me => {}
        _ => return Err(NotSelfRoom::Participants),
    }

    // 3. max_users 1, and no role that could change who is in the room.
    let base = facts
        .base_room_policy
        .and_then(|data| BaseRoomPolicy::tls_deserialize_exact(data).ok())
        .ok_or(NotSelfRoom::MaxUsers)?;
    if base.max_users != Some(1) {
        return Err(NotSelfRoom::MaxUsers);
    }
    let roles = facts
        .roles_list
        .and_then(|data| RoleData::tls_deserialize_exact(data).ok())
        .ok_or(NotSelfRoom::NoRoles)?;
    for role in &roles.roles {
        if let Some(&capability) = role
            .role_capabilities
            .iter()
            .find(|capability| FORBIDDEN_CAPABILITIES.contains(capability))
        {
            return Err(NotSelfRoom::Capability {
                role_index: role.role_index,
                capability,
            });
        }
    }

    // 4. Every leaf names this user (self-room.md §8.3: the user, not the
    // credential's bytes). §8.1's SCID rule is leaf_may_write's.
    if let Some(leaf) = facts.leaves.iter().find(|leaf| leaf.user != me) {
        return Err(NotSelfRoom::Leaf(leaf.leaf));
    }
    Ok(())
}

/// Whether a leaf of the user's own, bound as `binding`, may change the
/// user's shared state through the self room, on a device whose
/// `did_webvh` credential has SCID `own_scid` (`None` for a
/// BasicCredential device): under did:webvh only a `did_webvh` leaf of
/// that SCID may; with a BasicCredential any leaf naming the user may
/// (self-room.md §6.3, §8.1; decision mimid-1wgh.249). An operation from
/// a leaf that may not is dropped unmerged and changes nothing.
///
/// The caller has checked that the leaf names the user. `binding` is the
/// leaf's [`SenderBinding`] as the agent computed it; for a message, the
/// one its sender had when it was decrypted
/// ([`crate::ReceivedMessage::sender_binding`]).
#[must_use]
pub fn leaf_may_write(own_scid: Option<&str>, binding: &SenderBinding) -> bool {
    let Some(own) = own_scid else {
        return true;
    };
    match binding {
        SenderBinding::DidWebvh { scid, .. } => scid == own,
        // The user's own leaves are never bound against a pin
        // (crate::binding's Limitations), so this is not met for them;
        // its SCID is read all the same.
        SenderBinding::DidWebvhChanged {
            scid: Some(scid), ..
        } => scid == own,
        _ => false,
    }
}

/// Of `rooms`, self rooms of the user's, the one the user's devices
/// converge on: the smallest room URI compared as octets (self-room.md
/// §4.3; decision mimid-1wgh.232). The one comparison both the kept room
/// of [`crate::Agent::self_room`] and the choice of which self room an
/// own-rooms pass joins go through (bead mimid-36b2).
pub(crate) fn kept<'a>(rooms: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    // `str`'s order is the octet order of its UTF-8.
    rooms.into_iter().min()
}

#[cfg(test)]
mod tests {
    //! Oracle: every component is hand-encoded below from its TLS
    //! presentation-language text (protocol-07 §7.5 `ParticipantListData`,
    //! room-policy-04 §3 `RoleData` and §5 `BaseRoomPolicy`, self-room.md
    //! §3.4 `MimidSelfRoom`), with RFC 9420 §2.1.2 length prefixes written
    //! out byte by byte; the values are self-room.md §3.3's and decision
    //! mimid-1wgh.230's. The base fixture is a self room; each failing
    //! case changes one thing in it.

    use super::*;

    const ME: &[u8] = b"mimi://a.example/u/me";
    const OTHER: &[u8] = b"mimi://b.example/u/other";
    const SCID: &str = "QmSelfScid";

    /// `MimidSelfRoom { version = 1 }`.
    const MARKER: &[u8] = &[0x01];

    /// `ParticipantListData` with `users` each in role 2.
    fn participant_list(users: &[&[u8]]) -> Vec<u8> {
        let mut entries = Vec::new();
        for user in users {
            entries.push(u8::try_from(user.len()).unwrap()); // user<V>, < 64 octets
            entries.extend_from_slice(user);
            entries.extend_from_slice(&[0x00, 0x00, 0x00, 0x02]); // uint32 role_index = 2
        }
        let mut list = vec![u8::try_from(entries.len()).unwrap()]; // participants<V>, < 64
        list.extend(entries);
        list
    }

    /// self-room.md §3.3 `base_room_policy`, with `max_users` as given.
    fn base_room_policy(max_users: Option<u32>) -> Vec<u8> {
        let mut base = vec![
            0x00, // fixed_membership = false
            0x00, // parent_dependant = false
            0x00, // parent_room<V>: empty
            0x01, // multi_device = true
            0x00, // max_clients: absent
        ];
        match max_users {
            None => base.push(0x00), // max_users: absent
            Some(n) => {
                base.push(0x01); // max_users: present
                base.extend_from_slice(&n.to_be_bytes());
            }
        }
        base.extend_from_slice(&[
            0x00, // pseudonyms_allowed = false
            0x01, // persistent_room = true
            0x00, // discoverable = false
            0x02, 0x00, 0x25, // policy_component_ids<V>: roles_list
        ]);
        base
    }

    /// One `Role` with no description, no constraints and no role
    /// changes.
    fn role(index: u8, name: &[u8], capabilities: &[[u8; 2]]) -> Vec<u8> {
        let mut role = vec![0x00, 0x00, 0x00, index]; // uint32 role_index
        role.push(u8::try_from(name.len()).unwrap()); // role_name<V>
        role.extend_from_slice(name);
        role.push(0x00); // role_description<V>: empty
        role.push(u8::try_from(capabilities.len() * 2).unwrap()); // role_capabilities<V>
        for capability in capabilities {
            role.extend_from_slice(capability); // CapabilityType, uint16
        }
        role.extend_from_slice(&[
            0x00, 0x00, 0x00, 0x00, // minimum_participants_constraint = 0
            0x00, // maximum_participants_constraint: absent
            0x00, 0x00, 0x00, 0x00, // minimum_active_participants_constraint = 0
            0x00, // maximum_active_participants_constraint: absent
            0x00, // authorized_role_changes<V>: empty
        ]);
        role
    }

    /// decision mimid-1wgh.230's `roles_list`, with `extra` capabilities
    /// on role 2.
    fn roles_list(extra: &[[u8; 2]]) -> Vec<u8> {
        let mut capabilities = vec![
            [0x00, 0x02], // canAddOwnClient
            [0x00, 0x03], // canRemoveOwnClient
            [0x01, 0x00], // canSendMessage
            [0x01, 0x01], // canReceiveMessage
        ];
        capabilities.extend_from_slice(extra);
        let roles = [role(1, b"banned", &[]), role(2, b"self", &capabilities)].concat();
        let mut list = vec![u8::try_from(roles.len()).unwrap()]; // roles<V>, < 64
        list.extend(roles);
        list
    }

    fn leaf(leaf: u32, user: &[u8]) -> LeafFacts<'_> {
        LeafFacts { leaf, user }
    }

    /// A self room's data, owned, so a case can change one part.
    struct Room {
        marker: Option<Vec<u8>>,
        participants: Option<Vec<u8>>,
        base: Option<Vec<u8>>,
        roles: Option<Vec<u8>>,
        leaves: Vec<LeafFacts<'static>>,
    }

    impl Room {
        fn self_room() -> Self {
            Self {
                marker: Some(MARKER.to_vec()),
                participants: Some(participant_list(&[ME])),
                base: Some(base_room_policy(Some(1))),
                roles: Some(roles_list(&[])),
                leaves: vec![leaf(0, ME), leaf(1, ME)],
            }
        }

        fn check(&self) -> Result<(), NotSelfRoom> {
            let facts = Facts {
                marker: self.marker.as_deref(),
                participant_list: self.participants.as_deref(),
                base_room_policy: self.base.as_deref(),
                roles_list: self.roles.as_deref(),
                leaves: self.leaves.clone(),
            };
            recognize(&facts, ME)
        }
    }

    #[test]
    fn a_self_room_is_recognized() {
        assert_eq!(Room::self_room().check(), Ok(()));
    }

    /// The fixtures are the bytes the agent itself writes, so the cases
    /// below test the room `HostOptions::self_room` makes.
    #[test]
    fn the_fixtures_are_what_host_room_writes() {
        use mimi_mls::tls_codec::Serialize;
        let me = std::str::from_utf8(ME).unwrap();
        let written: std::collections::BTreeMap<u16, Vec<u8>> =
            crate::agent::self_room_components(me)
                .unwrap()
                .into_iter()
                .collect();
        let room = Room::self_room();
        assert_eq!(written[&MIMID_SELF_ROOM], room.marker.unwrap());
        assert_eq!(written[&PARTICIPANT_LIST], room.participants.unwrap());
        assert_eq!(written[&BASE_ROOM_POLICY], room.base.unwrap());
        assert_eq!(written[&ROLES_LIST], room.roles.unwrap());
        // mls-extensions-11 §5 ComponentsList: component_ids<V> of
        // participant_list, roles_list, base_room_policy, the marker.
        assert_eq!(
            written[&0x0001],
            [0x08, 0x00, 0x22, 0x00, 0x25, 0x00, 0x27, 0xf0, 0x23]
        );
        assert_eq!(written.len(), 5, "no metadata, franking or history");
        assert_eq!(
            MimidSelfRoom::new().tls_serialize_detached().unwrap(),
            MARKER
        );
    }

    // --- Condition 1 ---

    #[test]
    fn a_one_user_room_without_the_marker_is_not_the_self_room() {
        let mut room = Room::self_room();
        room.marker = None;
        assert_eq!(room.check(), Err(NotSelfRoom::NoMarker));
    }

    #[test]
    fn a_marker_of_an_unknown_version_is_not_known() {
        let mut room = Room::self_room();
        room.marker = Some(vec![0x02]);
        assert_eq!(room.check(), Err(NotSelfRoom::UnknownVersion(2)));
        room.marker = Some(vec![0x00]);
        assert_eq!(room.check(), Err(NotSelfRoom::UnknownVersion(0)));
    }

    #[test]
    fn a_marker_that_does_not_decode_is_no_marker() {
        let mut room = Room::self_room();
        for data in [&[][..], &[0x01, 0x00]] {
            room.marker = Some(data.to_vec());
            assert_eq!(room.check(), Err(NotSelfRoom::NoMarker), "{data:02x?}");
        }
    }

    // --- Condition 2 ---

    #[test]
    fn a_room_with_the_marker_and_a_second_participant_is_not_the_self_room() {
        let mut room = Room::self_room();
        room.participants = Some(participant_list(&[ME, OTHER]));
        assert_eq!(room.check(), Err(NotSelfRoom::Participants));
        room.participants = Some(participant_list(&[OTHER, ME]));
        assert_eq!(room.check(), Err(NotSelfRoom::Participants));
    }

    #[test]
    fn a_room_of_another_user_alone_is_not_this_users_self_room() {
        let mut room = Room::self_room();
        room.participants = Some(participant_list(&[OTHER]));
        assert_eq!(room.check(), Err(NotSelfRoom::Participants));
    }

    #[test]
    fn an_empty_absent_or_malformed_participant_list_fails() {
        let mut room = Room::self_room();
        room.participants = Some(participant_list(&[]));
        assert_eq!(room.check(), Err(NotSelfRoom::Participants));
        room.participants = None;
        assert_eq!(room.check(), Err(NotSelfRoom::Participants));
        let mut trailing = participant_list(&[ME]);
        trailing.push(0x00);
        room.participants = Some(trailing);
        assert_eq!(room.check(), Err(NotSelfRoom::Participants));
    }

    #[test]
    fn a_user_uri_that_differs_only_in_case_is_another_user() {
        // decision mimid-1wgh.243 item 4: byte for byte.
        let mut room = Room::self_room();
        room.participants = Some(participant_list(&[b"MIMI://A.EXAMPLE/u/me"]));
        assert_eq!(room.check(), Err(NotSelfRoom::Participants));
    }

    // --- Condition 3 ---

    #[test]
    fn max_users_other_than_1_fails() {
        let mut room = Room::self_room();
        for max_users in [None, Some(0), Some(2)] {
            room.base = Some(base_room_policy(max_users));
            assert_eq!(room.check(), Err(NotSelfRoom::MaxUsers), "{max_users:?}");
        }
        room.base = None;
        assert_eq!(room.check(), Err(NotSelfRoom::MaxUsers));
    }

    #[test]
    fn each_forbidden_capability_fails_on_its_own() {
        let cases: [([u8; 2], Capability); 9] = [
            ([0x00, 0x00], Capability::CAN_ADD_PARTICIPANT),
            ([0x00, 0x04], Capability::CAN_OPEN_JOIN),
            ([0x00, 0x05], Capability::CAN_JOIN_IF_PREAUTHORIZED),
            ([0x00, 0x09], Capability::CAN_USE_JOIN_CODE),
            ([0x00, 0x06], Capability::CAN_REMOVE_SELF),
            ([0x00, 0x0a], Capability::CAN_BAN),
            ([0x00, 0x0b], Capability::CAN_UN_BAN),
            ([0x00, 0x0f], Capability::CAN_CHANGE_USER_ROLE),
            ([0x00, 0x10], Capability::CAN_CHANGE_OWN_ROLE),
        ];
        for (wire, capability) in cases {
            let mut room = Room::self_room();
            room.roles = Some(roles_list(&[wire]));
            assert_eq!(
                room.check(),
                Err(NotSelfRoom::Capability {
                    role_index: 2,
                    capability
                })
            );
        }
    }

    #[test]
    fn a_forbidden_capability_on_the_banned_role_fails_too() {
        let mut room = Room::self_room();
        let roles = [
            role(1, b"banned", &[[0x00, 0x00]]), // canAddParticipant
            role(2, b"self", &[[0x01, 0x00]]),
        ]
        .concat();
        room.roles = Some([vec![u8::try_from(roles.len()).unwrap()], roles].concat());
        assert_eq!(
            room.check(),
            Err(NotSelfRoom::Capability {
                role_index: 1,
                capability: Capability::CAN_ADD_PARTICIPANT
            })
        );
    }

    #[test]
    fn capabilities_outside_the_list_do_not_fail() {
        let mut room = Room::self_room();
        room.roles = Some(roles_list(&[
            [0x00, 0x01], // canRemoveParticipant
            [0x01, 0x02], // canCopyMessage
        ]));
        assert_eq!(room.check(), Ok(()));
    }

    #[test]
    fn an_absent_roles_list_fails() {
        let mut room = Room::self_room();
        room.roles = None;
        assert_eq!(room.check(), Err(NotSelfRoom::NoRoles));
    }

    // --- Condition 4 ---

    #[test]
    fn a_leaf_naming_another_user_fails() {
        let mut room = Room::self_room();
        room.leaves.push(leaf(2, OTHER));
        assert_eq!(room.check(), Err(NotSelfRoom::Leaf(2)));
    }

    #[test]
    fn a_leaf_is_compared_by_the_user_it_names_byte_for_byte() {
        // decision mimid-1wgh.243 item 4: no RFC 3986 normalization.
        let mut room = Room::self_room();
        room.leaves.push(leaf(2, b"MIMI://A.EXAMPLE/u/me"));
        assert_eq!(room.check(), Err(NotSelfRoom::Leaf(2)));
    }

    // --- Who may write (self-room.md §8.1; decision mimid-1wgh.249) ---

    fn did_webvh(scid: &str) -> SenderBinding {
        SenderBinding::DidWebvh {
            scid: scid.to_owned(),
            did: None,
        }
    }

    #[test]
    fn under_did_webvh_only_a_leaf_of_this_devices_scid_may_write() {
        assert!(leaf_may_write(Some(SCID), &did_webvh(SCID)));
        // A BasicCredential leaf naming the user (self-room.md §8.1).
        assert!(!leaf_may_write(Some(SCID), &SenderBinding::Basic));
        // Another SCID.
        assert!(!leaf_may_write(Some(SCID), &did_webvh("QmOtherScid")));
        assert!(!leaf_may_write(
            Some(SCID),
            &SenderBinding::DidWebvhChanged {
                scid: None,
                pinned: SCID.to_owned()
            }
        ));
        assert!(!leaf_may_write(
            Some(SCID),
            &SenderBinding::DidWebvhChanged {
                scid: Some("QmOtherScid".to_owned()),
                pinned: SCID.to_owned()
            }
        ));
        assert!(!leaf_may_write(
            Some(SCID),
            &SenderBinding::X509 {
                certificate: "00".to_owned()
            }
        ));
    }

    #[test]
    fn with_a_basic_credential_every_leaf_naming_the_user_may_write() {
        for binding in [
            SenderBinding::Basic,
            did_webvh(SCID),
            did_webvh("QmOtherScid"),
        ] {
            assert!(leaf_may_write(None, &binding), "{binding:?}");
        }
    }
}
