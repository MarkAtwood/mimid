//! The leaves of each active room as the people's DIDs and client counts
//! read them (`Store::refresh_dids`, `Store::refresh_clients`), kept per
//! room and MLS epoch (bead mimid-7n7n.24).
//!
//! A room's leaves change only with its epoch: every Add, Update, Remove
//! and external join is a Commit, and a Commit starts a new epoch (RFC
//! 9420 §12.4). So the leaves read at one epoch are the room's leaves for
//! as long as the agent's group is at that epoch. Their bindings
//! ([`RoomClient::binding`]) can change without a Commit, when a pin is
//! accepted or an `x509` check comes out otherwise, which
//! [`Agent::binding_generation`] counts. So a cached entry is right
//! exactly while its epoch is the group's and its generation the
//! agent's (bead mimid-7n7n.10.5). Reading a room's leaves
//! decodes each of its `did_webvh` credentials, each with a log of up to
//! a mebibyte (mimi-mls `Member::leaves`), and both passes run under the
//! agent, so the cache is what keeps a Commit in one room from costing a
//! read of every leaf of every room.
//!
//! Each refresh reads every room the passes walk, the rooms the agent is
//! in and that are not deleted here; a room whose epoch the cache holds
//! is taken from it, any other is read from the agent and replaces its
//! entry, and the entry of a room the refresh did not walk (left, out of,
//! deleted here, gone) is dropped.
//!
//! # Limitations
//!
//! - The entry is keyed by the room's URI and epoch, which assumes one
//!   room URI names one MLS group: a group made again under the same URI
//!   and reaching the cached epoch between two refreshes would be read
//!   from the old entry. The agent names a room it hosts afresh each
//!   time, and rejoining a group finds it at a later epoch.
//! - The leaves are read under this device's identity as it is when they
//!   are read. An identity that starts to use `did_webvh` without
//!   having supported it, which only `DidWebvhConfig::support` off
//!   allows, has its cached rooms' SCIDs and DIDs read again only as
//!   their epochs move, which the Commits carrying its new credential do.
//! - Past [`MAX_CACHED_LEAVES`] a room's leaves are read every refresh,
//!   as before the cache: right, only slower.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use mimid_agent_core::{Agent, RoomClient, RoomStatus};

use crate::store::Store;

/// The most leaves, summed over the rooms, the cache holds. No limit on
/// how many rooms the agent is in or how many leaves a room has exists to
/// tie it to; this is the gatekeeper volume of bead mimid-7n7n.8 (a few
/// hundred groups, a few of them of a thousand members with up to five
/// devices each) with room to spare, at a few hundred octets a leaf.
pub const MAX_CACHED_LEAVES: usize = 1 << 17;

/// What an entry is right for: the room's epoch and the agent's binding
/// generation.
type ReadAt = (u64, u64);

/// Each room's leaves at the epoch they were read.
#[derive(Debug, Default)]
pub(crate) struct LeafCache {
    /// Room URI to when its leaves were read, and the leaves.
    rooms: BTreeMap<String, (ReadAt, Arc<[RoomClient]>)>,
    /// The leaves in `rooms`, summed.
    held: usize,
    /// How many leaves have been read from the agent, for a test.
    read: u64,
}

impl LeafCache {
    fn remove(&mut self, room: &str) {
        if let Some((_, leaves)) = self.rooms.remove(room) {
            self.held -= leaves.len();
        }
    }

    fn insert(&mut self, room: String, epoch: ReadAt, leaves: Arc<[RoomClient]>) {
        self.remove(&room);
        if self.held + leaves.len() <= MAX_CACHED_LEAVES {
            self.held += leaves.len();
            self.rooms.insert(room, (epoch, leaves));
        }
    }
}

impl Store {
    /// The leaves of each room the agent is in and that is not deleted
    /// here, each room's as of its epoch now, with the room's URI; see the
    /// module.
    pub(crate) fn room_leaves(&self, agent: &Agent) -> Vec<(String, Arc<[RoomClient]>)> {
        let rooms: Vec<String> = agent
            .rooms()
            .into_iter()
            .filter(|room| room.status != RoomStatus::Left)
            .map(|room| room.uri)
            .filter(|uri| !self.state().is_forgotten(uri))
            .collect();
        let mut cache = self.leaf_cache();
        let mut walked = BTreeSet::new();
        let mut found = Vec::with_capacity(rooms.len());
        let generation = agent.binding_generation();
        for uri in rooms {
            let Ok(epoch) = agent.epoch(&uri) else {
                continue;
            };
            let epoch = (epoch, generation);
            if let Some((cached, leaves)) = cache.rooms.get(&uri)
                && *cached == epoch
            {
                found.push((uri.clone(), Arc::clone(leaves)));
                walked.insert(uri);
                continue;
            }
            let Ok(leaves) = agent.clients(&uri) else {
                continue;
            };
            cache.read += u64::try_from(leaves.len()).unwrap_or(u64::MAX);
            let leaves: Arc<[RoomClient]> = leaves.into();
            found.push((uri.clone(), Arc::clone(&leaves)));
            cache.insert(uri.clone(), epoch, leaves);
            walked.insert(uri);
        }
        let gone: Vec<String> = cache
            .rooms
            .keys()
            .filter(|uri| !walked.contains(*uri))
            .cloned()
            .collect();
        for uri in gone {
            cache.remove(&uri);
        }
        found
    }

    /// Test only: how many leaves the people's refreshes have read from
    /// the agent rather than from the cache, each `did_webvh` one a decode
    /// of its credential.
    #[doc(hidden)]
    #[must_use]
    pub fn leaves_read(&self) -> u64 {
        self.leaf_cache().read
    }

    /// Test only: the rooms whose leaves the cache holds.
    #[doc(hidden)]
    #[must_use]
    pub fn leaf_cache_rooms(&self) -> Vec<String> {
        self.leaf_cache().rooms.keys().cloned().collect()
    }

    fn leaf_cache(&self) -> std::sync::MutexGuard<'_, LeafCache> {
        self.leaf_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
