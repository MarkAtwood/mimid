//! A room looked up on the user's explicit request
//! (docs/design/room-catalogue.md §5; beads mimid-7n7n.41.5,
//! mimid-7n7n.41.17, mimid-7n7n.41.18): [`crate::Store::lookup_room`]
//! applies §5.1's rules 3 and 4, asks the agent
//! ([`mimid_agent_core::Agent::room_details`]), and keeps what the room's
//! GroupInfo said, or the hub's refusal, as the room's details row, a
//! room the catalogue did not hold being recorded with a
//! [`SightingKind::Requested`] sighting (§3.5) only when its details come
//! back; and [`crate::Store::join_catalogue_room`] joins a room by
//! external Commit (§5.3; bead mimid-7n7n.41.6), recording a room it did
//! not hold the same way once the join succeeds, or, for a join left
//! queued, once the hub accepts it (bead mimid-7n7n.41.20).
//!
//! Nothing here runs unless a front end calls it for a user who asked
//! (§5.1 rule 2; decision mimid-1wgh.314): no sync, listing, sighting or
//! timer calls it.

use mimid_agent_core::lookup::{
    RoomDetails, RoomLookup, RoomRefusal, can_open_join, open_join_targets, plain_description,
};

use super::{CatalogueEntry, NewSighting, Refused, scan, sight};
use crate::action::ActionError;
use crate::change::Change;
use crate::record::{
    CatalogueDetails, DetailsRecord, DetailsSource, LookupRefusal, RoomFacts, SightingKind,
};
use crate::state::State;
use crate::store::Store;

/// Records room `room` (normalized) in `state` with a
/// [`SightingKind::Requested`] sighting, met now, if the catalogue does not
/// hold it (§3.5; decision mimid-1wgh.338 item 2); whether it did.
fn sight_requested(
    state: &mut State,
    room: &str,
    changes: &mut Vec<Change>,
) -> Result<bool, Refused> {
    if state.catalogue_entry(room).is_some() {
        return Ok(false);
    }
    let new = NewSighting {
        uri: room.to_owned(),
        kind: SightingKind::Requested,
        at: super::seconds(crate::sync::now_ms()),
        by: None,
        message: None,
        name: None,
    };
    sight(state, new, changes)?;
    Ok(true)
}

/// Whether `details`, a room's last details, keep it from being looked up
/// again without `again` (§5.1 rule 3): a refusal, or a room whose role 0
/// lacks `canOpenJoin` that the user is not in.
fn closed(details: Option<&CatalogueDetails>, joined: bool) -> bool {
    match details.map(|d| &d.record) {
        Some(DetailsRecord::Refused { .. }) => true,
        Some(DetailsRecord::Room(facts)) => !facts.open_join && !joined,
        _ => false,
    }
}

/// What `details` say, as a details row keeps it (§4.1; decisions
/// mimid-1wgh.313, mimid-1wgh.335 item 3, which this follows for the
/// fields a look-up reads from the GroupInfo instead of the room record).
/// An empty name or subject is none.
fn facts(details: &RoomDetails) -> RoomFacts {
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    let text = |t: &str| (!t.is_empty()).then(|| t.to_owned());
    let metadata = details.room_metadata.as_ref();
    RoomFacts {
        room_name: metadata.and_then(|m| text(m.room_name.as_str())),
        room_subject: metadata.and_then(|m| text(m.room_subject.as_str())),
        description: metadata.and_then(plain_description),
        users: count(details.users),
        leaves: count(details.leaves),
        discoverable: details
            .base_room_policy
            .as_ref()
            .is_some_and(|p| bool::from(p.discoverable)),
        open_join: details.roles_list.as_ref().is_some_and(can_open_join),
        open_join_targets: details
            .roles_list
            .as_ref()
            .map(open_join_targets)
            .unwrap_or_default(),
        // An open room has neither (decision mimid-1wgh.52).
        room_policy: details.roles_list.is_some() || details.base_room_policy.is_some(),
    }
}

impl Store {
    /// Looks room `uri` (in any spelling) up, on the user's explicit
    /// request of this one room (docs/design/room-catalogue.md §5.1;
    /// decision mimid-1wgh.314), and keeps the answer as its details row,
    /// of source [`DetailsSource::Fetched`]: what the room's verified
    /// GroupInfo says at its epoch, or the hub's refusal at epoch 0
    /// (decision mimid-1wgh.331). A room the catalogue does not hold is
    /// asked for with nothing recorded first; only if the answer is the
    /// room's details is it recorded, with a [`SightingKind::Requested`]
    /// sighting, met now, and the details row together (§3.5; decision
    /// mimid-1wgh.338 item 3, as Mark changed it). A room held gets no
    /// sighting, so asking again adds none. Returns the room's entry as it
    /// then stands, with [`crate::Change::CatalogueChanged`] recorded if
    /// the answer changed it, which the next save publishes. A row of an
    /// epoch no later than the one held changes nothing.
    ///
    /// The request tells the user's provider and the room's hub that the
    /// user asked about the room (§5.2); the front end says so before the
    /// first look-up (§5.1 rule 5).
    ///
    /// # Errors
    ///
    /// Before anything is sent or recorded: [`ActionError::NotARoomUri`];
    /// [`ActionError::NotCatalogued`] for a room the catalogue does not
    /// hold and cannot take, because every room it holds is one the user
    /// is in (decision mimid-1wgh.331 item 2); and, without `again`,
    /// [`ActionError::ClosedWhenLookedUp`] for a room whose last look-up
    /// was refused, or whose last details say role 0 lacks `canOpenJoin`
    /// while the user is not in it (§5.1 rule 3). After, with nothing
    /// kept: [`ActionError::LookupRefused`] for a refusal of a room the
    /// catalogue did not hold, which a retry asks again;
    /// [`ActionError::Agent`] for the provider's errors and for an answer
    /// that fails the agent's checks; and [`ActionError::NotCatalogued`]
    /// for a room forgotten, or a catalogue filled, while the agent asked.
    pub async fn lookup_room(&self, uri: &str, again: bool) -> Result<CatalogueEntry, ActionError> {
        let room = scan::room_uri(uri).ok_or_else(|| ActionError::NotARoomUri(uri.to_owned()))?;
        let held = {
            let state = self.state();
            let held = state.catalogue_entry(&room);
            if held.is_none() && !state.catalogue.can_take(&state.joined_room_uris()) {
                return Err(ActionError::NotCatalogued(room));
            }
            held
        };
        if let Some(entry) = &held
            && !again
            && closed(entry.details.as_ref(), entry.joined)
        {
            return Err(ActionError::ClosedWhenLookedUp(room));
        }
        let lookup = self.agent.lock().await.room_details(&room).await?;
        let fetched_at = super::seconds(crate::sync::now_ms());
        let details = match lookup {
            RoomLookup::Room(details) => CatalogueDetails {
                uri: room.clone(),
                epoch: details.epoch,
                fetched_at,
                source: DetailsSource::Fetched,
                record: DetailsRecord::Room(facts(&details)),
            },
            RoomLookup::Refused(refusal) => {
                let refusal = match refusal {
                    RoomRefusal::NotAuthorized => LookupRefusal::NotAuthorized,
                    RoomRefusal::TooLarge => LookupRefusal::TooLarge,
                    _ => LookupRefusal::NoSuchRoom,
                };
                if held.is_none() {
                    // Decision mimid-1wgh.338 item 3 (B): a refusal of a
                    // room not held keeps nothing.
                    tracing::info!(
                        name: "catalogue_room_lookup_refused",
                        room_id = room.as_str(),
                        refusal = ?refusal,
                        "a room the user asked to look up was refused and is not recorded"
                    );
                    return Err(ActionError::LookupRefused { room, refusal });
                }
                CatalogueDetails {
                    uri: room.clone(),
                    epoch: 0,
                    fetched_at,
                    source: DetailsSource::Fetched,
                    record: DetailsRecord::Refused { refusal },
                }
            }
            _ => {
                return Err(ActionError::Agent(mimid_agent_core::AgentError::Invalid(
                    "an outcome of a look-up this store does not know".to_owned(),
                )));
            }
        };
        tracing::info!(
            name: "catalogue_room_looked_up",
            room_id = room.as_str(),
            refused = matches!(details.record, DetailsRecord::Refused { .. }),
            "looked a catalogue room up on the user's request"
        );
        if held.is_some() {
            // The room may have been forgotten while the agent asked.
            self.record_catalogue_details(details)
                .map_err(|_| ActionError::NotCatalogued(room.clone()))?;
        } else {
            self.record_requested(&room, Some(details))?;
        }
        // The next save, the sync's, publishes the change.
        self.want_sync();
        self.catalogue_room(&room)
            .ok_or(ActionError::NotCatalogued(room))
    }

    /// Joins room `uri` (in any spelling) by external Commit, on the
    /// user's explicit request of this one room
    /// (docs/design/room-catalogue.md §5.3, §6.1 JOIN; bead
    /// mimid-7n7n.41.6), and returns the room URI in normal form. No
    /// confirmation is asked (decision mimid-1wgh.317): the agent asks the
    /// room's hub for its GroupInfo, adds the user to the participant list
    /// in role 0's target role, and sends the Commit
    /// ([`mimid_agent_core::Agent::join_open`]). The room's record, and
    /// with it the catalogue entry's `joined`, come with the next
    /// [`Store::sync`], as for an accepted invite.
    ///
    /// A room the catalogue does not hold, that the user was not in, is
    /// recorded with a [`SightingKind::Requested`] sighting, as a look-up
    /// records it, once the join succeeds, and not if it fails (decision
    /// mimid-1wgh.339 item 3, as Mark adjusted it for decision
    /// mimid-1wgh.338 item 3); a catalogue too full to take it does not
    /// undo the join. A join is not a look-up (item 4): §5.1's rule 3
    /// does not hold it back, and the GroupInfo it reads is not kept as a
    /// details row.
    ///
    /// Joining tells every member of the room, its hub and the user's
    /// provider that the user joined (§5.3); the front end says so in its
    /// answer.
    ///
    /// # Errors
    ///
    /// [`ActionError::NotARoomUri`], before anything is sent or recorded;
    /// [`ActionError::Agent`] with the agent's refusal: the hub's
    /// (`AgentError::Refused`), the room's policy
    /// (`AgentError::NotPermitted` naming `canOpenJoin`), or any other of
    /// [`mimid_agent_core::Agent::join_open`]'s errors. Then nothing is
    /// joined or recorded, and nothing waits in the outbox, except after
    /// `AgentError::UpdateQueued`, when the next sync sends the Commit
    /// again; if the hub accepts it then, that sync records the room as
    /// this call would have ([`mimid_agent_core::Event::JoinOpenAccepted`];
    /// bead mimid-7n7n.41.20), and if the hub refuses it, nothing.
    pub async fn join_catalogue_room(&self, uri: &str) -> Result<String, ActionError> {
        let room = scan::room_uri(uri).ok_or_else(|| ActionError::NotARoomUri(uri.to_owned()))?;
        let mut agent = self.agent.lock().await;
        // A room the agent is in is the agent's to refuse, and gets no
        // sighting for it.
        let was_in = agent.epoch(&room).is_ok();
        agent.join_open(&room).await?;
        drop(agent);
        // Decision mimid-1wgh.339 item 3: a full catalogue keeps nothing,
        // and the join stands.
        if !was_in && let Err(error) = self.record_requested(&room, None) {
            tracing::info!(
                name: "catalogue_room_not_recorded",
                room_id = room.as_str(),
                error = &error as &dyn std::error::Error,
                "a room the user joined is not recorded in the catalogue"
            );
        }
        // The room's record comes with the sync.
        self.want_sync();
        Ok(room)
    }

    /// Records room `room` (normalized) with a [`SightingKind::Requested`]
    /// sighting if the catalogue does not hold it, and `details`, if any,
    /// as its details row (§3.5; decision mimid-1wgh.338). All of it is
    /// under one hold of the state: whether the room is held is checked
    /// there, so a room a sync sighted while the agent asked gets no
    /// Requested sighting, and a save cannot write the sighting without
    /// the row.
    fn record_requested(
        &self,
        room: &str,
        details: Option<CatalogueDetails>,
    ) -> Result<(), ActionError> {
        let not_catalogued = |_| ActionError::NotCatalogued(room.to_owned());
        let mut changes = Vec::new();
        let requested = {
            let mut state = self.state();
            let requested =
                sight_requested(&mut state, room, &mut changes).map_err(not_catalogued)?;
            if let Some(details) = details
                && state
                    .catalogue
                    .write_details(details)
                    .map_err(not_catalogued)?
            {
                changes.push(crate::Change::CatalogueChanged(room.to_owned()));
            }
            requested
        };
        if requested {
            tracing::info!(
                name: "catalogue_room_requested",
                room_id = room,
                "recorded a room the user looked up or joined"
            );
        }
        if !changes.is_empty() {
            self.record(changes);
        }
        Ok(())
    }

    /// For [`crate::Store::sync`]: the hub accepted the external Commit of
    /// a join of room `room` the user asked for
    /// ([`mimid_agent_core::Event::JoinOpenAccepted`]), which may have
    /// ended [`mimid_agent_core::AgentError::UpdateQueued`] or been left
    /// by a stop. The room is recorded with a [`SightingKind::Requested`]
    /// sighting if the catalogue does not hold it, as
    /// [`Store::join_catalogue_room`] records a join that succeeds at
    /// once (bead mimid-7n7n.41.20; decision mimid-1wgh.339 item 3); a
    /// room it holds, that call's included, gets none, and a catalogue
    /// too full to take it keeps nothing.
    pub(crate) fn join_open_accepted(&self, room: &str, changes: &mut Vec<Change>) {
        let Some(room) = scan::room_uri(room) else {
            return;
        };
        let recorded = sight_requested(&mut self.state(), &room, changes);
        match recorded {
            Ok(true) => tracing::info!(
                name: "catalogue_room_requested",
                room_id = room.as_str(),
                "recorded a room the user joined, when its queued join was accepted"
            ),
            Ok(false) => {}
            Err(error) => tracing::info!(
                name: "catalogue_room_not_recorded",
                room_id = room.as_str(),
                error = &error as &dyn std::error::Error,
                "a room the user joined is not recorded in the catalogue"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::DetailsRecord;

    fn row(record: DetailsRecord) -> CatalogueDetails {
        CatalogueDetails {
            uri: "mimi://a.example/r/x".to_owned(),
            epoch: 0,
            fetched_at: 0,
            source: DetailsSource::Fetched,
            record,
        }
    }

    /// The stored numbers (decisions mimid-1wgh.323, mimid-1wgh.338):
    /// `Requested` is 6, after the reserved `Directory`, and each number
    /// reads back as its kind.
    #[test]
    fn requested_is_six() {
        assert_eq!(SightingKind::Requested.number(), 6);
        assert_eq!(SightingKind::Directory.number(), 5);
        for n in 1..=6 {
            let kind = SightingKind::from_number(n).expect("a kind");
            assert_eq!(i64::from(kind.number()), n);
        }
        assert_eq!(SightingKind::from_number(7), None);
        assert_eq!(SightingKind::from_number(0), None);
    }

    /// §5.1 rule 3, by hand: unknown openness is looked up; a refusal is
    /// closed; a room whose role 0 lacks canOpenJoin is closed unless the
    /// user is in it; an open-join room is not closed.
    #[test]
    fn rule_three() {
        assert!(!closed(None, false));
        let refused = row(DetailsRecord::Refused {
            refusal: LookupRefusal::NotAuthorized,
        });
        assert!(closed(Some(&refused), false));
        assert!(closed(Some(&refused), true));
        let shut = row(DetailsRecord::Room(RoomFacts::default()));
        assert!(closed(Some(&shut), false));
        assert!(!closed(Some(&shut), true));
        let open = row(DetailsRecord::Room(RoomFacts {
            open_join: true,
            ..RoomFacts::default()
        }));
        assert!(!closed(Some(&open), false));
    }
}
