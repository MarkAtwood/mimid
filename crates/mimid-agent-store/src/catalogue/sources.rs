//! What fills the catalogue (docs/design/room-catalogue.md §3.1 to §3.3;
//! bead mimid-7n7n.41.4): a sync's discoverable rooms, the room URIs in
//! the messages a sync stores and in their edits, and the invites the
//! user declines or that cannot be joined.
//!
//! Recording sends nothing (§5.1 rule 1): every source reads what the
//! agent already holds or decrypted, and nothing here asks the provider
//! for anything. A source that cannot keep its sighting because the
//! catalogue is full of rooms the user is in (decision mimid-1wgh.331
//! item 2) says so where its caller reports problems, and goes on.
//!
//! No deletion takes a sighting back (decision mimid-1wgh.312): nothing
//! here is called when a message is retracted, expires, burns or is
//! deleted, and nothing a deletion calls touches [`crate::State::catalogue`].
//! The readings these sources needed beyond the note are decision
//! mimid-1wgh.335.

use std::collections::BTreeMap;

use mimi_content::NestedPart;
use mimi_room_policy::Capability;
use mimid_agent_core::{Agent, AgentError, RoomStatus};

use super::{Added, NewSighting, Refused, scan};
use crate::change::Change;
use crate::record::{CatalogueDetails, DetailsRecord, DetailsSource, RoomFacts, SightingKind};
use crate::state::State;
use crate::store::Store;

/// Seconds since the UNIX epoch of `ms`, milliseconds since it.
pub(crate) fn seconds(ms: u64) -> u64 {
    ms / 1000
}

/// Adds `new` to `state`'s catalogue, pushing a
/// [`Change::CatalogueChanged`] for its room into `changes`, and for the
/// room evicted to make space, if one was: [`Store::record_sighting`] for
/// a caller that holds the state and gathers its changes.
pub(crate) fn sight(
    state: &mut State,
    new: NewSighting,
    changes: &mut Vec<Change>,
) -> Result<Added, Refused> {
    let added = state.add_sighting(new)?;
    match &added {
        Added::NewRoom { uri, evicted } => changes.extend(
            evicted
                .iter()
                .chain([uri])
                .map(|u| Change::CatalogueChanged(u.clone())),
        ),
        Added::Sighting { uri } => changes.push(Change::CatalogueChanged(uri.clone())),
        Added::Unchanged => {}
    }
    Ok(added)
}

/// The [`SightingKind::Message`] sightings of a message of room
/// `own_room` that the store keeps under `key`, sent by `sender` (the
/// authenticated MLS sender, never a field of the content), its text
/// `body` and its parts `part`, met `at` seconds (§3.2; decision
/// mimid-1wgh.305): one for each room [`scan::room_uris_of_message`]
/// finds. A refusal is pushed onto `problems`, once for the message.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sight_links(
    state: &mut State,
    own_room: &str,
    body: &str,
    part: &NestedPart,
    sender: &str,
    key: &str,
    at: u64,
    changes: &mut Vec<Change>,
    problems: &mut Vec<String>,
) {
    let mut refused = None;
    for uri in scan::room_uris_of_message(body, part, own_room) {
        let new = NewSighting {
            uri,
            kind: SightingKind::Message,
            at,
            by: Some(sender.to_owned()),
            message: Some(key.to_owned()),
            name: None,
        };
        if let Err(e) = sight(state, new, changes) {
            refused = Some(e);
        }
    }
    if let Some(e) = refused {
        problems.push(format!(
            "{own_room}: a room named in a message was not kept in the catalogue: {e}"
        ));
    }
}

/// Whether `error`, from `Agent::join`, means the invite's Welcome cannot
/// be joined from, whatever is tried again: the MLS join refused it, it
/// does not decode, it names no room (decision mimid-1wgh.335), or it
/// names a room it cannot be for (bead mimid-hehk.114). An
/// unreachable provider, a database or state failure, or no such invite
/// is not that.
pub(crate) fn welcome_unusable(error: &AgentError) -> bool {
    matches!(
        error,
        AgentError::Mls { .. } | AgentError::Encoding { .. } | AgentError::Invalid(_)
    )
}

impl Store {
    /// A [`SightingKind::Declined`] or [`SightingKind::Lapsed`] sighting
    /// of pending invite `number`, from its record (§3.3): the room URI
    /// and name its Welcome carried and its inviter, met now. Nothing for
    /// an invite with no record or no room URI (its Welcome could not be
    /// read), and no second [`SightingKind::Lapsed`] of the same room,
    /// inviter and name: a join tried again on the same invite fails
    /// again (decision mimid-1wgh.335). Nothing is sent.
    pub(crate) fn sight_invite(&self, number: u64, kind: SightingKind) {
        let mut changes = Vec::new();
        {
            let mut state = self.state();
            let Some(invite) = state.invites.iter().find(|i| i.number == number) else {
                return;
            };
            let Some(room) = invite.room.clone() else {
                return;
            };
            let new = NewSighting {
                uri: room,
                kind,
                at: seconds(crate::sync::now_ms()),
                by: invite.inviter.clone(),
                message: None,
                name: invite
                    .room_name
                    .clone()
                    .map(|n| super::cut(n, super::MAX_CATALOGUE_NAME)),
            };
            let again = kind == SightingKind::Lapsed
                && scan::room_uri(&new.uri)
                    .and_then(|uri| state.catalogue.sightings(&uri))
                    .is_some_and(|held| {
                        held.iter()
                            .any(|s| s.kind == kind && s.by == new.by && s.name == new.name)
                    });
            if again {
                return;
            }
            if let Err(e) = sight(&mut state, new, &mut changes) {
                tracing::debug!(
                    name: "catalogue_sighting_refused",
                    invite = number,
                    reason = %e,
                    "an invite's room was not kept in the catalogue"
                );
            }
        }
        self.record(changes);
    }

    /// The catalogue's part of a sync round (§3.1): for each room the
    /// agent is active in and the store has a record of, other than the
    /// self room, that is discoverable, a [`SightingKind::Member`]
    /// sighting with the room's name if the catalogue holds none for it;
    /// and for each such room, and each the catalogue holds already, a
    /// details row of source [`DetailsSource::Member`] at the room's
    /// epoch now, which replaces an older epoch's (decision
    /// mimid-1wgh.335). Called when some room's epoch moved, so a room's
    /// details are read once per epoch; nothing is sent.
    pub(crate) fn sight_member_rooms(
        &self,
        agent: &Agent,
        changes: &mut Vec<Change>,
        problems: &mut Vec<String>,
    ) {
        let now = seconds(crate::sync::now_ms());
        let mut leaves: Option<BTreeMap<String, usize>> = None;
        for room in agent.rooms() {
            // The self room has no record (room_for), so it is left out
            // below without reading its leaves again.
            if room.status != RoomStatus::Active {
                continue;
            }
            let uri = room.uri;
            let Ok(discoverable) = agent.is_discoverable(&uri) else {
                continue;
            };
            let Some(catalogued) = scan::room_uri(&uri) else {
                continue;
            };
            let (record, held) = {
                let state = self.state();
                let record = state
                    .room_of_uri(&uri)
                    .and_then(|key| state.rooms.get(key))
                    .map(|r| (r.name.clone(), r.subject.clone()));
                let held = state
                    .catalogue
                    .sightings(&catalogued)
                    .map(|held| held.iter().any(|s| s.kind == SightingKind::Member));
                (record, held)
            };
            let Some((name, subject)) = record else {
                continue;
            };
            if !discoverable && held.is_none() {
                continue;
            }
            if discoverable && held != Some(true) {
                let new = NewSighting {
                    uri: catalogued.clone(),
                    kind: SightingKind::Member,
                    at: now,
                    by: None,
                    message: None,
                    name: name.clone(),
                };
                if let Err(e) = sight(&mut self.state(), new, changes) {
                    problems.push(format!(
                        "{uri}: a discoverable room was not kept in the catalogue: {e}"
                    ));
                    continue;
                }
            }
            let Ok(epoch) = agent.epoch(&uri) else {
                continue;
            };
            let leaves = leaves.get_or_insert_with(|| {
                self.room_leaves(agent)
                    .into_iter()
                    .map(|(uri, leaves)| (uri, leaves.len()))
                    .collect()
            });
            let role_zero = agent
                .role_capabilities(&uri)
                .unwrap_or_default()
                .into_iter()
                .find(|(index, _)| *index == 0)
                .map(|(_, capabilities)| capabilities)
                .unwrap_or_default();
            let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
            let facts = RoomFacts {
                room_name: name,
                room_subject: subject,
                description: agent.room_description(&uri).ok().flatten(),
                users: count(agent.participants(&uri).map_or(0, |p| p.len())),
                leaves: count(leaves.get(&uri).copied().unwrap_or(0)),
                discoverable,
                open_join: role_zero.contains(&Capability::CAN_OPEN_JOIN),
                open_join_targets: agent.open_join_targets(&uri).unwrap_or_default(),
                // A room is discoverable only by its base_room_policy, and
                // an open room has none (decision mimid-1wgh.52).
                room_policy: !agent.roles(&uri).unwrap_or_default().is_empty() || discoverable,
            };
            let details = CatalogueDetails {
                uri: catalogued.clone(),
                epoch,
                fetched_at: now,
                source: DetailsSource::Member,
                record: DetailsRecord::Room(facts),
            };
            if self.state().catalogue.write_details(details) == Ok(true) {
                changes.push(Change::CatalogueChanged(catalogued));
            }
        }
    }
}
