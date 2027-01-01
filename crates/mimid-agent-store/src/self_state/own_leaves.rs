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
//! While such a leaf is in the room, this device also sends nothing into
//! it (decision mimid-1wgh.249 A): `Store::self_room_paused` is what
//! both sends ask, the queued ops' (`super::queue`) and the snapshot's
//! (`super::snapshot`). The ops stay queued and the snapshot stays due,
//! both saved with the records, and go at the first sync round after the
//! leaf has left (forget-device) or presents this device's SCID.
//!
//! # Limitations
//!
//! - The notice is made when the store reads the room's leaves
//!   (`Store::refresh_clients`), after an epoch moves; a leaf that is
//!   in the room for less than one sync is not reported.
//! - While sending is paused the queue is coalesced as changes are made
//!   and before the pause is checked (bead mimid-hehk.297): it holds each
//!   key's last op, packed into messages, not one message per change,
//!   but still grows with the distinct keys the user changes, with no
//!   bound but the user's own actions.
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
    /// Whether this device holds what it would send into its self room
    /// `room`: under did:webvh, while a leaf of the room other than this
    /// device's may not write ([`leaf_may_write`]; decision
    /// mimid-1wgh.249 A). Never with a BasicCredential. A room whose
    /// leaves cannot be read counts as paused. Remembered for
    /// [`Store::snapshot_wait`], so that a held snapshot does not wake the
    /// sync loop.
    pub(crate) fn self_room_paused(&self, agent: &Agent, room: &str) -> bool {
        let paused = match (agent.did_webvh_scid(), agent.clients(room)) {
            (None, _) => false,
            (Some(_), Err(_)) => true,
            (Some(scid), Ok(clients)) => {
                let this_device = agent.signature_public_key();
                clients.iter().any(|client| {
                    client.signature_key != this_device
                        && !leaf_may_write(Some(scid), &client.binding)
                })
            }
        };
        let was = self
            .self_room_send_paused
            .swap(paused, std::sync::atomic::Ordering::Relaxed);
        if paused && !was {
            tracing::warn!(
                name: "self_room_send_paused",
                "a device of the user's own in the self room lacks this device's SCID; \
                 nothing is sent there until it is removed"
            );
        } else if was && !paused {
            tracing::info!(
                name: "self_room_send_resumed",
                "every device in the self room has this device's SCID; sending there again"
            );
        }
        paused
    }

    /// Whether sending into the self room was paused when
    /// [`Store::self_room_paused`] last looked.
    pub(crate) fn self_room_was_paused(&self) -> bool {
        self.self_room_send_paused
            .load(std::sync::atomic::Ordering::Relaxed)
    }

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
                .clients()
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
