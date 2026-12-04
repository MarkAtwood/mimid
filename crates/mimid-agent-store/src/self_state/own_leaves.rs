//! The user's own leaves in their self room under did:webvh
//! (docs/design/self-room.md §8.1; decision mimid-1wgh.249): a leaf that
//! does not carry this device's SCID (a BasicCredential leaf naming the
//! user, or another SCID) may not write, so [`super::receive`] drops its
//! operations, and the user is told once per such device, in the system
//! Chat ([`crate::record::NoticeKind::OwnIdentityChanged`]).
//!
//! The room stays the self room: recognition does not read SCIDs
//! (`mimid_agent_core::self_room`).
//!
//! # Limitations
//!
//! - The notice is made when the store reads the room's leaves
//!   (`Store::refresh_clients`), after an epoch moves; a leaf that is
//!   in the room for less than one sync is not reported.
//! - With a BasicCredential this device has no SCID to compare, and says
//!   nothing here; every new device of the user's is announced with the
//!   count instead (self-room.md §8.2).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use mimid_agent_core::fingerprint::client_id;
use mimid_agent_core::self_room::leaf_may_write;
use mimid_agent_core::uri::normalized_uri;
use mimid_agent_core::{Agent, RoomClient, SenderBinding};

use crate::Store;
use crate::change::Change;
use crate::notice::{own_identity_notice, own_identity_notice_ref};
use crate::record::{Key, NoticeKind};

impl Store {
    /// Stores the own-identity notice for each leaf of the user's own in
    /// a self room of `leaves` (the rooms' leaves as `room_leaves` read
    /// them) that may not write under this device's did:webvh SCID,
    /// once per device and presented SCID. Nothing with a
    /// BasicCredential, nor with `[self_room] enabled` off, when the
    /// room's messages are dropped whoever sends them (decision
    /// mimid-1wgh.245).
    pub(crate) fn check_self_room_leaves(
        &self,
        agent: &Agent,
        leaves: &[(String, Arc<[RoomClient]>)],
        changes: &mut Vec<Change>,
    ) {
        let Some(scid) = agent.did_webvh_scid() else {
            return;
        };
        if !agent.self_room_enabled() {
            return;
        }
        let self_rooms: BTreeSet<String> = agent.self_rooms().into_iter().collect();
        if self_rooms.is_empty() {
            return;
        }
        let me = normalized_uri(&self.user).into_owned();
        let this_device = agent.signature_public_key();
        // Client key -> the SCID the leaf presents.
        let mut refused: BTreeMap<Key, Option<String>> = BTreeMap::new();
        for (_, clients) in leaves.iter().filter(|(room, _)| self_rooms.contains(room)) {
            for client in clients.iter() {
                if client.signature_key == this_device
                    || normalized_uri(&client.user) != me
                    || leaf_may_write(Some(scid), &client.binding)
                {
                    continue;
                }
                let presented = match &client.binding {
                    SenderBinding::DidWebvh { scid, .. } => Some(scid.clone()),
                    SenderBinding::DidWebvhChanged { scid, .. } => scid.clone(),
                    _ => None,
                };
                refused.insert(client_id(&client.signature_key).to_string(), presented);
            }
        }
        for (client, presented) in refused {
            let reference = own_identity_notice_ref(&me, &client, scid, presented.as_deref());
            // record_clients made the device's record in this pass.
            let fingerprint = self
                .state()
                .clients
                .get(&client)
                .and_then(|c| c.fingerprint.clone());
            let kind = NoticeKind::OwnIdentityChanged {
                user: me.clone(),
                client,
                scid: scid.to_owned(),
                presented: presented.clone(),
            };
            // The user's own notice names no one, so it makes no person
            // record of the user.
            let stored = self.store_account_notice(None, "", reference, kind, changes, |_| {
                own_identity_notice(scid, presented.as_deref(), fingerprint.as_deref())
            });
            if stored {
                tracing::warn!(
                    name: "self_room_leaf_may_not_write",
                    "a device of the user's own in the self room lacks this device's SCID; \
                     its changes are ignored"
                );
            }
        }
    }
}
