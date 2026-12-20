//! The mls-extensions-11 §4.7 application logic for the MLS application
//! components mimid rooms carry: `participant_list` (protocol-07 §7.5),
//! `room_metadata` (§7.6), `franking_agent` (§5.4.1) and the
//! room-policy-04 `roles_list` (§3), `preauth_list` (§4),
//! `base_room_policy` (§5) and `status_notification_policy` (§6.1;
//! decision mimid-1wgh.11.11.5), and mimid's own `mimid_self_room`
//! marker (docs/design/self-room.md §3.4; INVENTED, NOT FROM SPEC).
//!
//! mls-extensions-11 §4.7 hands the application, per component ID, the
//! `update` fields of a commit's AppDataUpdate proposals in commit order;
//! the application returns the new data or calls the update invalid. The
//! hub and every member must compute the same next GroupContext, so
//! mimid-server's hub and mimid-agent-core both use this module (bead
//! mimid-mxm5). [`apply_updates`] is that logic for the
//! [policy components](is_policy_component):
//!
//! - every `ParticipantListUpdate` of a commit is resolved against the
//!   list at the start of the epoch (protocol-07 §7.5; decision
//!   mimid-1wgh.6.75): all indices in every update refer to that list, and
//!   removals never shift other indices. Role changes are made in place,
//!   removed entries dropped, and additions appended in commit order. An
//!   out-of-range or repeated index, an addition of an already listed
//!   user, or a resulting duplicate user rejects the whole update. Across
//!   the commit, no user may be operated on more than once;
//! - a `RoleUpdate`, `PreAuthUpdate`, `BaseRoomUpdate` or
//!   `StatusNotificationPolicyUpdate` replaces the data entirely
//!   (room-policy-04 §3, §4, §5, §6.1; decision mimid-1wgh.3.20), so the
//!   new data is the last update's bytes once every update has decoded.
//!
//! Every update is decoded strictly: trailing bytes, non-minimal lengths
//! and invalid enum values are rejected.
//!
//! [`apply_commit_op`] wraps it as the `apply` function for every
//! component a Commit updates (decision mimid-1wgh.6.53), adding
//! `room_metadata` and `franking_agent`, and the logic of
//! `mimid_self_room`, which the creator sets once (mls-extensions-11 §4.6)
//! and which no update or remove may change (decision mimid-1wgh.243).
//!
//! # Limitations
//!
//! - A `roles_list` update is only decoded here. Its §3/§5 structural rules
//!   depend on the `base_room_policy` after the commit, so the hub's room
//!   policy check validates it.
//! - A `participant_list` entry with role 0 is accepted here; room policy
//!   denies an action that gives a user role 0 (room-policy-04 §3).
//! - [`apply_updates`] does not handle an AppDataUpdate `remove`;
//!   [`apply_commit_op`] passes it through and the hub's room policy
//!   refuses it for the policy components.
//! - Nothing here authorizes an update: the §8.2 capabilities of a
//!   `room_metadata` change, the `room_uri` rules and the refusal of any
//!   `franking_agent` change are the hub's room policy (decisions
//!   mimid-1wgh.64, mimid-1wgh.351, mimid-1wgh.6.42).
//! - AppDataUpdates for components other than these seven and the
//!   [`MLS_BUILT_IN`] ones are invalid, including the room-policy-04 §6
//!   and §7 components other than `status_notification_policy` (decision
//!   mimid-1wgh.6.53, narrowed by mimid-1wgh.11.11.5).
//!   `mimid_self_room` is not among the seven: [`is_known_component`]
//!   does not accept it, so a hub refuses a standalone AppDataUpdate
//!   naming it as it refuses any unknown component's.

use std::collections::{HashMap, HashSet};

use mimi_mls::member::ComponentOp;
use mimi_room_policy::component_id::{
    BASE_ROOM_POLICY, ComponentID, PREAUTH_LIST, ROLES_LIST, STATUS_NOTIFICATION_POLICY,
};
use mimi_room_policy::{BaseRoomPolicy, PreAuthData, RoleData, StatusNotificationPolicyUpdate};
use tls_codec::{Deserialize, Serialize};

use crate::component_id::{FRANKING_AGENT, MIMID_SELF_ROOM, PARTICIPANT_LIST, ROOM_METADATA};
use crate::{
    FrankingAgentUpdate, ParticipantListData, ParticipantListUpdate, RoomMetaUpdate, UserRolePair,
};

/// Why a component update is invalid (mls-extensions-11 §4.7: "the
/// application logic ... considers this update invalid").
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ComponentError {
    /// The update, or the current data, does not decode as the component's
    /// type.
    #[error("component {component_id:#06x} data does not decode")]
    Decode {
        /// The component.
        component_id: ComponentID,
        /// The decoding failure.
        #[source]
        source: tls_codec::Error,
    },
    /// The new participant list does not encode.
    #[error("participant list does not encode")]
    Encode(#[source] tls_codec::Error),
    /// A `user_index` or `removedIndices` entry is not an index into the
    /// list at the start of the epoch (protocol-07 §7.5; decision
    /// mimid-1wgh.6.75).
    #[error("participant list index {index} is out of range for {len} entries")]
    IndexOutOfRange {
        /// The index.
        index: u32,
        /// The length of the list at the start of the epoch.
        len: usize,
    },
    /// An index appears more than once in `changedRoleParticipants` or in
    /// `removedIndices`, or in both (protocol-07 §7.5).
    #[error("participant list index {0} appears more than once")]
    DuplicateIndex(u32),
    /// An `addedParticipants` user is already in the list at the start of
    /// the epoch (protocol-07 §7.5), or the list would hold a user more
    /// than once.
    #[error("the update leaves a user in the participant list more than once")]
    DuplicateUser,
    /// The commit operates on a user more than once (protocol-07 §7.5).
    #[error("the commit operates on a participant list user more than once")]
    UserChangedTwice,
    /// [`apply_updates`] was given no updates; mls-extensions-11 §4.7
    /// calls the application with one or more.
    #[error("no updates to apply")]
    NoUpdates,
    /// A Commit updates `room_metadata` more than once: "Only a single
    /// Room metadata update is valid per commit" (protocol-07 §7.6;
    /// decision mimid-1wgh.64).
    #[error("component {0:#06x} is updated more than once in the commit")]
    RepeatedUpdate(ComponentID),
    /// [`apply_updates`] was given a component that is not a
    /// [policy component](is_policy_component).
    #[error("component {0:#06x} is not a policy component")]
    NotPolicyComponent(ComponentID),
    /// The component is not one [`is_known_component`] accepts, so an
    /// AppDataUpdate for it is invalid (mls-extensions-11 §4.7; decision
    /// mimid-1wgh.6.53).
    #[error("component {0:#06x} is unknown")]
    UnknownComponent(ComponentID),
    /// The component's data is set once, by the group's creator
    /// (mls-extensions-11 §4.6), and its application logic calls every
    /// update or remove of it invalid (§4.7): `mimid_self_room`
    /// (INVENTED, NOT FROM SPEC; decision mimid-1wgh.243).
    #[error("component {0:#06x} cannot be changed")]
    Immutable(ComponentID),
}

/// One user's participant-list change, from the role at the start of the
/// epoch to the role after the commit. A `from_role_index` of 0 is an
/// addition and a `target_role_index` of 0 a removal (room-policy-04 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParticipantChange {
    /// The user.
    pub user: Vec<u8>,
    /// The user's role at the start of the epoch, 0 if it was not listed.
    pub from_role_index: u32,
    /// The user's role after the commit, 0 if it is removed.
    pub target_role_index: u32,
}

/// A commit's participant list updates, each resolved against the list at
/// the start of the epoch (protocol-07 §7.5; decision mimid-1wgh.6.75).
///
/// It remembers every user a previous update operated on, so a later
/// update in the same commit that operates on one again is rejected. As
/// each user is operated on at most once, the updates' order changes only
/// the order of the appended additions.
///
/// [`apply`](Self::apply) checks an update against an index of the
/// epoch-start users before changing anything, so its cost is that of the
/// update, not of the list; the list itself is built once, by
/// [`into_list`](Self::into_list) (bead mimid-hehk.12).
#[derive(Debug, Clone)]
pub struct ParticipantListCommit {
    start: ParticipantListData,
    /// How many epoch-start entries name each user.
    start_users: HashMap<Vec<u8>, usize>,
    /// Epoch-start entries not yet removed that repeat a user listed
    /// before them: the list after the updates so far holds a user more
    /// than once while this is above 0.
    repeats: usize,
    roles: Vec<u32>,
    removed: Vec<bool>,
    added: Vec<UserRolePair>,
    touched: HashSet<Vec<u8>>,
}

impl ParticipantListCommit {
    /// Starts a commit on the list at the start of the epoch.
    pub fn new(start: ParticipantListData) -> Self {
        let mut start_users = HashMap::with_capacity(start.participants.len());
        for entry in &start.participants {
            *start_users.entry(entry.user.clone()).or_insert(0) += 1;
        }
        Self {
            repeats: start.participants.len() - start_users.len(),
            start_users,
            roles: start
                .participants
                .iter()
                .map(|entry| entry.role_index)
                .collect(),
            removed: vec![false; start.participants.len()],
            added: Vec::new(),
            touched: HashSet::new(),
            start,
        }
    }

    /// Builds the list after the updates applied so far, copying every
    /// entry; [`into_list`](Self::into_list) builds the final one without
    /// copying.
    pub fn to_list(&self) -> ParticipantListData {
        self.clone().into_list()
    }

    /// Applies one update, its indices referring to the list at the start
    /// of the epoch, and returns its changes in the order role changes,
    /// removals, additions.
    ///
    /// # Errors
    ///
    /// The first rule the update breaks, checking its role changes, then
    /// its removals, then its additions, in order, and last whether the
    /// list would hold a user more than once. On error the list is
    /// unchanged: no part of the update is applied.
    pub fn apply(
        &mut self,
        update: &ParticipantListUpdate,
    ) -> Result<Vec<ParticipantChange>, ComponentError> {
        let start = &self.start.participants;
        let len = start.len();
        let position = |index: u32| {
            usize::try_from(index)
                .ok()
                .filter(|&position| position < len)
                .ok_or(ComponentError::IndexOutOfRange { index, len })
        };
        // Users this update operates on; merged into `self.touched` only
        // once the whole update is valid.
        let mut touched_now = HashSet::new();
        let previously_touched = &self.touched;
        let mut touch = |user: &[u8]| {
            if !previously_touched.contains(user) && touched_now.insert(user.to_vec()) {
                Ok(())
            } else {
                Err(ComponentError::UserChangedTwice)
            }
        };
        let mut changes = Vec::with_capacity(
            update.changed_role_participants.len()
                + update.removed_indices.len()
                + update.added_participants.len(),
        );
        let mut seen_indices = HashSet::new();
        let mut role_changes = Vec::with_capacity(update.changed_role_participants.len());
        for pair in &update.changed_role_participants {
            let position = position(pair.user_index)?;
            if !seen_indices.insert(position) {
                return Err(ComponentError::DuplicateIndex(pair.user_index));
            }
            visit();
            let entry = &start[position];
            touch(&entry.user)?;
            changes.push(ParticipantChange {
                user: entry.user.clone(),
                from_role_index: entry.role_index,
                target_role_index: pair.role_index,
            });
            role_changes.push((position, pair.role_index));
        }
        let mut removals = Vec::with_capacity(update.removed_indices.len());
        let mut repeats = self.repeats;
        for &removed_index in &update.removed_indices {
            let position = position(removed_index)?;
            if !seen_indices.insert(position) {
                return Err(ComponentError::DuplicateIndex(removed_index));
            }
            visit();
            let entry = &start[position];
            touch(&entry.user)?;
            // A user is operated on at most once per commit, so a repeated
            // user loses at most one entry, and each such removal leaves
            // one repeat fewer.
            if self
                .start_users
                .get(entry.user.as_slice())
                .is_some_and(|&count| count > 1)
            {
                repeats = repeats.saturating_sub(1);
            }
            changes.push(ParticipantChange {
                user: entry.user.clone(),
                from_role_index: entry.role_index,
                target_role_index: 0,
            });
            removals.push(position);
        }
        for addition in &update.added_participants {
            touch(&addition.user)?;
            visit();
            if self.start_users.contains_key(addition.user.as_slice()) {
                return Err(ComponentError::DuplicateUser);
            }
            changes.push(ParticipantChange {
                user: addition.user.clone(),
                from_role_index: 0,
                target_role_index: addition.role_index,
            });
        }
        // An addition is neither an epoch-start user nor another addition
        // (each user is operated on once), so only epoch-start entries
        // can repeat a user.
        if repeats > 0 {
            return Err(ComponentError::DuplicateUser);
        }
        for (position, role_index) in role_changes {
            self.roles[position] = role_index;
        }
        for position in removals {
            self.removed[position] = true;
        }
        self.added.extend(update.added_participants.iter().cloned());
        self.touched.extend(touched_now);
        self.repeats = repeats;
        Ok(changes)
    }

    /// The list after every update.
    pub fn into_list(self) -> ParticipantListData {
        let participants = self
            .start
            .participants
            .into_iter()
            .zip(self.roles)
            .zip(self.removed)
            .filter(|&(_, removed)| !removed)
            .map(|((entry, role_index), _)| UserRolePair {
                user: entry.user,
                role_index,
            })
            .chain(self.added)
            .collect();
        ParticipantListData { participants }
    }
}

// Counts the epoch-start entries `ParticipantListCommit::apply` visits
// (reads by index or looks up), so a test can bound its work without a
// clock (bead mimid-hehk.12). Outside tests `visit` does nothing.
#[cfg(test)]
thread_local! {
    static VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn visit() {
    #[cfg(test)]
    VISITS.with(|visits| visits.set(visits.get() + 1));
}

/// Decodes `bytes` as the data or update of `component_id`, rejecting
/// trailing bytes.
///
/// # Errors
///
/// [`ComponentError::Decode`] if `bytes` is not exactly one `T`.
pub fn decode<T: Deserialize>(
    component_id: ComponentID,
    bytes: &[u8],
) -> Result<T, ComponentError> {
    T::tls_deserialize_exact(bytes).map_err(|source| ComponentError::Decode {
        component_id,
        source,
    })
}

/// Encodes a participant list as component data.
///
/// # Errors
///
/// [`ComponentError::Encode`] if the list does not encode.
pub fn encode_participant_list(list: &ParticipantListData) -> Result<Vec<u8>, ComponentError> {
    list.tls_serialize_detached()
        .map_err(ComponentError::Encode)
}

/// Whether `component_id` is a policy component: `participant_list` or
/// the room-policy-04 `roles_list`, `preauth_list`, `base_room_policy` or
/// `status_notification_policy` (decision mimid-1wgh.11.11.5), the
/// components room policy is evaluated over and [`apply_updates`]
/// handles.
pub fn is_policy_component(component_id: ComponentID) -> bool {
    matches!(
        component_id,
        PARTICIPANT_LIST
            | ROLES_LIST
            | PREAUTH_LIST
            | BASE_ROOM_POLICY
            | STATUS_NOTIFICATION_POLICY
    )
}

/// mls-extensions-11 §5.1: the components whose AppDataUpdates mimi-mls
/// itself applies (app_components, safe_aad, content_media_types);
/// [`apply_commit_op`] is never asked about them.
pub const MLS_BUILT_IN: [ComponentID; 3] = [0x0001, 0x0002, 0x0003];

/// Whether an AppDataUpdate of `component_id` can be valid: the policy
/// components, `room_metadata` and `franking_agent`, which
/// [`apply_commit_op`] applies, and the [`MLS_BUILT_IN`] components, which
/// mimi-mls applies (decision mimid-1wgh.4.76.2). An AppDataUpdate of any
/// other component makes a Commit invalid, so the hub also refuses it as a
/// standalone proposal (bead mimid-1wgh.6.73).
pub fn is_known_component(component_id: ComponentID) -> bool {
    is_policy_component(component_id)
        || component_id == ROOM_METADATA
        || component_id == FRANKING_AGENT
        || MLS_BUILT_IN.contains(&component_id)
}

/// The mls-extensions-11 §4.7 application logic for a policy component: the new data after a commit's `updates` to it, in commit
/// order. Participant list updates all index the list in `current`
/// (protocol-07 §7.5; decision mimid-1wgh.6.75).
///
/// `current` is the component's data before the commit, or `None` if the
/// GroupContext has no entry for it; an absent participant list is empty.
/// `current` is ignored for the full-replacement components.
///
/// # Errors
///
/// [`ComponentError::NotPolicyComponent`], [`ComponentError::NoUpdates`], or
/// the first update that does not decode or apply.
pub fn apply_updates(
    component_id: ComponentID,
    current: Option<&[u8]>,
    updates: &[&[u8]],
) -> Result<Vec<u8>, ComponentError> {
    match component_id {
        PARTICIPANT_LIST => {
            if updates.is_empty() {
                return Err(ComponentError::NoUpdates);
            }
            let list = current
                .map(|bytes| decode::<ParticipantListData>(component_id, bytes))
                .transpose()?
                .unwrap_or_default();
            let mut commit = ParticipantListCommit::new(list);
            for update in updates {
                commit.apply(&decode::<ParticipantListUpdate>(component_id, update)?)?;
            }
            encode_participant_list(&commit.into_list())
        }
        ROLES_LIST => replace::<RoleData>(component_id, updates),
        PREAUTH_LIST => replace::<PreAuthData>(component_id, updates),
        BASE_ROOM_POLICY => replace::<BaseRoomPolicy>(component_id, updates),
        STATUS_NOTIFICATION_POLICY => {
            replace::<StatusNotificationPolicyUpdate>(component_id, updates)
        }
        other => Err(ComponentError::NotPolicyComponent(other)),
    }
}

/// The mls-extensions-11 §4.7 application logic for one component of a
/// Commit, as the `apply` function of the hub's
/// [`mimi_mls::observer::Observer::process`] and a member's
/// [`mimi_mls::member::Member::process`] and `commit` (decision
/// mimid-1wgh.6.53):
///
/// - the five policy components go through [`apply_updates`];
/// - `room_metadata` (protocol-07 §7.6) and `franking_agent` (§5.4.1)
///   updates are decoded strictly, and the last one replaces the data. A
///   Commit may update `room_metadata` only once (protocol-07 §7.6;
///   decision mimid-1wgh.64). Room policy checks the §8.2 capabilities of
///   a `room_metadata` change and refuses any `franking_agent` change
///   (decision mimid-1wgh.6.42);
/// - a `remove` of any of these components passes through; room policy
///   refuses it for the policy components, for `franking_agent` (decision
///   mimid-1wgh.6.42) and for `room_metadata`, whose removal would clear
///   its `room_uri` (decision mimid-1wgh.351);
/// - `mimid_self_room` (docs/design/self-room.md §3.4) is set once by the
///   creator, and an update or a remove of it is invalid (decision
///   mimid-1wgh.243): either would make a self room of an ordinary room
///   or an ordinary room of a self room;
/// - every other component is unknown, and its AppDataUpdate is invalid.
///
/// # Errors
///
/// [`ComponentError::Immutable`] for `mimid_self_room`,
/// [`ComponentError::UnknownComponent`] for any other component,
/// [`ComponentError::RepeatedUpdate`] for a second `room_metadata` update
/// in one Commit, and the errors of [`apply_updates`] or of decoding an
/// update.
pub fn apply_commit_op(
    component_id: ComponentID,
    current: Option<&[u8]>,
    op: ComponentOp<'_>,
) -> Result<Option<Vec<u8>>, ComponentError> {
    // mls-extensions-11 §4.7: "Applications can make more restrictive
    // validity rules"; decision mimid-1wgh.243.
    if component_id == MIMID_SELF_ROOM {
        return Err(ComponentError::Immutable(component_id));
    }
    if !is_known_component(component_id) {
        return Err(ComponentError::UnknownComponent(component_id));
    }
    let ComponentOp::Update(updates) = op else {
        return Ok(None);
    };
    match component_id {
        // protocol-07 §7.6; decision mimid-1wgh.64
        ROOM_METADATA if updates.len() > 1 => Err(ComponentError::RepeatedUpdate(component_id)),
        ROOM_METADATA => replace::<RoomMetaUpdate>(component_id, updates),
        FRANKING_AGENT => replace::<FrankingAgentUpdate>(component_id, updates),
        _ => apply_updates(component_id, current, updates),
    }
    .map(Some)
}

/// Full replacement (decision mimid-1wgh.3.20): every update must decode
/// as `T`, and the last one is the new data.
fn replace<T: Deserialize>(
    component_id: ComponentID,
    updates: &[&[u8]],
) -> Result<Vec<u8>, ComponentError> {
    for update in updates {
        decode::<T>(component_id, update)?;
    }
    updates
        .last()
        .map(|last| last.to_vec())
        .ok_or(ComponentError::NoUpdates)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(n: usize) -> Vec<u8> {
        format!("user{n}").into_bytes()
    }

    fn big_list(len: usize) -> ParticipantListData {
        ParticipantListData {
            participants: (0..len)
                .map(|n| UserRolePair {
                    user: user(n),
                    role_index: 2,
                })
                .collect(),
        }
    }

    /// The visits `f` makes.
    fn visits(f: impl FnOnce()) -> usize {
        VISITS.with(|visits| visits.set(0));
        f();
        VISITS.with(std::cell::Cell::get)
    }

    const LEN: usize = 10_000;
    const OPS: usize = 100;

    #[test]
    fn additions_cost_does_not_grow_with_the_list() {
        let mut commit = ParticipantListCommit::new(big_list(LEN));
        let update = ParticipantListUpdate {
            changed_role_participants: Vec::new(),
            removed_indices: Vec::new(),
            added_participants: (LEN..LEN + OPS)
                .map(|n| UserRolePair {
                    user: user(n),
                    role_index: 2,
                })
                .collect(),
        };
        let mut result = None;
        let work = visits(|| result = Some(commit.apply(&update)));
        assert_eq!(
            result.map(|changes| changes.map(|c| c.len())),
            Some(Ok(OPS))
        );
        // A quadratic scan makes LEN visits per addition.
        assert!(work <= 2 * OPS, "{work} visits for {OPS} additions");
        assert_eq!(commit.into_list().participants.len(), LEN + OPS);
    }

    #[test]
    fn many_small_updates_do_not_copy_the_list_each() {
        let mut commit = ParticipantListCommit::new(big_list(LEN));
        let work = visits(|| {
            for index in 0..OPS {
                let update = ParticipantListUpdate {
                    changed_role_participants: vec![crate::UserindexRolePair {
                        user_index: u32::try_from(index).unwrap(),
                        role_index: 3,
                    }],
                    removed_indices: Vec::new(),
                    added_participants: Vec::new(),
                };
                assert!(commit.apply(&update).is_ok());
            }
        });
        // Rebuilding the list per update makes LEN visits per update.
        assert!(work <= 2 * OPS, "{work} visits for {OPS} updates");
        let list = commit.into_list();
        assert_eq!(list.participants.len(), LEN);
        assert!(list.participants[..OPS].iter().all(|e| e.role_index == 3));
        assert!(list.participants[OPS..].iter().all(|e| e.role_index == 2));
    }
}
