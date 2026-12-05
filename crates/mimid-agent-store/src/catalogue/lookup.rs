//! A room looked up on the user's explicit request
//! (docs/design/room-catalogue.md §5; beads mimid-7n7n.41.5,
//! mimid-7n7n.41.17): [`crate::Store::lookup_room`] records a room the
//! catalogue does not hold with a [`SightingKind::Requested`] sighting
//! (§3.5), applies §5.1's rules 3 and 4, asks the agent
//! ([`mimid_agent_core::Agent::room_details`]), and keeps what the room's
//! GroupInfo said, or the hub's refusal, as the room's details row; and
//! [`crate::Store::join_catalogue_room`] joins a room by external Commit
//! (§5.3; bead mimid-7n7n.41.6), recording it the same way first.
//!
//! Nothing here runs unless a front end calls it for a user who asked
//! (§5.1 rule 2; decision mimid-1wgh.314): no sync, listing, sighting or
//! timer calls it.

use mimid_agent_core::lookup::{
    RoomDetails, RoomLookup, RoomRefusal, can_open_join, open_join_targets, plain_description,
};

use super::{CatalogueEntry, NewSighting, scan, sight};
use crate::action::ActionError;
use crate::record::{
    CatalogueDetails, DetailsRecord, DetailsSource, LookupRefusal, RoomFacts, SightingKind,
};
use crate::store::Store;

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
    /// of source [`DetailsSource::Fetched`]. A room the catalogue does not
    /// hold is first recorded with a [`SightingKind::Requested`] sighting,
    /// met now, which stays whatever the answer (§3.5; decision
    /// mimid-1wgh.338); a room it holds gets none, so asking again adds
    /// nothing. The details row is what the room's verified
    /// GroupInfo says at its epoch, or the hub's refusal at epoch 0
    /// (decision mimid-1wgh.331). Returns the room's entry as it then
    /// stands, with [`crate::Change::CatalogueChanged`] recorded if the
    /// row changed it, which the next save publishes. A row of an epoch no later than the one held
    /// changes nothing.
    ///
    /// The request tells the user's provider and the room's hub that the
    /// user asked about the room (§5.2); the front end says so before the
    /// first look-up (§5.1 rule 5).
    ///
    /// # Errors
    ///
    /// Before anything is sent or recorded: [`ActionError::NotARoomUri`].
    /// Before anything is sent: [`ActionError::NotCatalogued`] for a room
    /// the catalogue does not hold and cannot take, because every room it
    /// holds is one the user is in (decision mimid-1wgh.331 item 2), and,
    /// without `again`,
    /// [`ActionError::ClosedWhenLookedUp`] for a room whose last look-up
    /// was refused, or whose last details say role 0 lacks `canOpenJoin`
    /// while the user is not in it (§5.1 rule 3). After:
    /// [`ActionError::Agent`] for the provider's errors and for an answer
    /// that fails the agent's checks, and then nothing is kept.
    pub async fn lookup_room(&self, uri: &str, again: bool) -> Result<CatalogueEntry, ActionError> {
        let room = scan::room_uri(uri).ok_or_else(|| ActionError::NotARoomUri(uri.to_owned()))?;
        let entry = self.catalogue_or_request(&room)?;
        if !again && closed(entry.details.as_ref(), entry.joined) {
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
            RoomLookup::Refused(refusal) => CatalogueDetails {
                uri: room.clone(),
                epoch: 0,
                fetched_at,
                source: DetailsSource::Fetched,
                record: DetailsRecord::Refused {
                    refusal: match refusal {
                        RoomRefusal::NotAuthorized => LookupRefusal::NotAuthorized,
                        RoomRefusal::TooLarge => LookupRefusal::TooLarge,
                        _ => LookupRefusal::NoSuchRoom,
                    },
                },
            },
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
        // The room may have been forgotten while the agent asked.
        self.record_catalogue_details(details)
            .map_err(|_| ActionError::NotCatalogued(room.clone()))?;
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
    /// A room the catalogue does not hold, that the user is not in, is
    /// first recorded with a [`SightingKind::Requested`] sighting, as a
    /// look-up records it, and kept whatever the join's outcome; a
    /// catalogue too full to take it does not stop the join (decision
    /// mimid-1wgh.339 item 3). A join is not a look-up (item 4): §5.1's
    /// rule 3 does not hold it back, and the GroupInfo it reads is not
    /// kept as a details row.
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
    /// joined and nothing waits in the outbox, except after
    /// `AgentError::UpdateQueued`, when the next sync sends the Commit
    /// again.
    pub async fn join_catalogue_room(&self, uri: &str) -> Result<String, ActionError> {
        let room = scan::room_uri(uri).ok_or_else(|| ActionError::NotARoomUri(uri.to_owned()))?;
        let mut agent = self.agent.lock().await;
        // A room the agent is in is the agent's to refuse, and gets no
        // sighting for it.
        if agent.epoch(&room).is_err() {
            // Decision mimid-1wgh.339 item 3: a full catalogue keeps
            // nothing, and the join goes on.
            if let Err(error) = self.catalogue_or_request(&room) {
                tracing::info!(
                    name: "catalogue_room_not_recorded",
                    room_id = room.as_str(),
                    error = &error as &dyn std::error::Error,
                    "a room the user asked to join is not recorded in the catalogue"
                );
            }
        }
        agent.join_open(&room).await?;
        drop(agent);
        // The room's record comes with the sync.
        self.want_sync();
        Ok(room)
    }

    /// Catalogue room `room` (normalized), recorded first with a
    /// [`SightingKind::Requested`] sighting if the catalogue does not hold
    /// it (§3.5; decision mimid-1wgh.338). The check and the sighting are
    /// under one hold of the state, so a sighting that arrives meanwhile
    /// cannot make a held room get a second one.
    fn catalogue_or_request(&self, room: &str) -> Result<CatalogueEntry, ActionError> {
        let mut changes = Vec::new();
        let entry = {
            let mut state = self.state();
            if state.catalogue_entry(room).is_none() {
                let new = NewSighting {
                    uri: room.to_owned(),
                    kind: SightingKind::Requested,
                    at: super::seconds(crate::sync::now_ms()),
                    by: None,
                    message: None,
                    name: None,
                };
                sight(&mut state, new, &mut changes)
                    .map_err(|_| ActionError::NotCatalogued(room.to_owned()))?;
            }
            state.catalogue_entry(room)
        };
        if !changes.is_empty() {
            tracing::info!(
                name: "catalogue_room_requested",
                room_id = room,
                "recorded a room the user asked to look up or join"
            );
            self.record(changes);
            // The next save, the sync's, writes the sighting.
            self.want_sync();
        }
        entry.ok_or_else(|| ActionError::NotCatalogued(room.to_owned()))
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
