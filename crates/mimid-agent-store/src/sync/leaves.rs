//! The leaves of each active room as the people's DIDs and client counts
//! read them (`Store::refresh_dids`, `Store::refresh_clients`), kept per
//! room and MLS epoch (bead mimid-7n7n.24).
//!
//! A room's leaves change only with its epoch: every Add, Update, Remove
//! and external join is a Commit, and a Commit starts a new epoch (RFC
//! 9420 §12.4). An epoch is named by its number and `epoch_authenticator`
//! (RFC 9420 §8.7), which comes from the epoch's secrets and so differs
//! between two groups under one URI at the same epoch number; the agent's
//! own leaf cache keys by the same pair (mimid-agent-core's `binding`).
//! The leaves read at one epoch are the room's leaves for as long as the
//! agent's group is at that epoch. What the agent makes of them depends
//! on two things more: their bindings ([`RoomClient::binding`]) change
//! without a Commit when a pin is accepted or an `x509` check comes out
//! otherwise, which [`Agent::binding_generation`] counts (bead
//! mimid-7n7n.10.5); and their SCIDs and DIDs are read under the code
//! points the device's identity reads `did_webvh` under
//! ([`Agent::did_webvh_code_points`]). A cached entry is served exactly
//! while all four are what they were when it was read (`ReadAt`; bead
//! mimid-7n7n.27). Reading a room's leaves decodes each of its
//! `did_webvh` credentials, each with a log of up to a mebibyte (mimi-mls
//! `Member::leaves`), and both passes run under the agent, so the cache
//! is what keeps a Commit in one room from costing a read of every leaf
//! of every room.
//!
//! Each refresh reads every room the passes walk, the rooms the agent is
//! in and that are not deleted here; a room whose `ReadAt` the cache
//! holds is taken from it, any other is read from the agent and replaces
//! its entry, and the entry of a room the refresh did not walk (left, out
//! of, deleted here, gone) is dropped.
//!
//! # Limitations
//!
//! - The cache is in memory and lives as long as its [`Store`], which
//!   owns one agent for its whole life. `DidWebvhConfig` reaches an agent
//!   only when it is opened (the daemon's reload carries `invites` only),
//!   so a change of it always finds the cache empty; the code points in
//!   `ReadAt` cover an identity whose reading changes while it runs.
//! - Past [`MAX_CACHED_LEAVES`] a room's leaves are read every refresh,
//!   as before the cache: right, only slower.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use mimid_agent_core::mls_didwebvh::CodePoints;
use mimid_agent_core::{Agent, RoomClient, RoomStatus};

use crate::store::Store;

/// The most leaves, summed over the rooms, the cache holds. No limit on
/// how many rooms the agent is in or how many leaves a room has exists to
/// tie it to; this is the gatekeeper volume of bead mimid-7n7n.8 (a few
/// hundred groups, a few of them of a thousand members with up to five
/// devices each) with room to spare, at a few hundred octets a leaf.
pub const MAX_CACHED_LEAVES: usize = 1 << 17;

/// What a room's leaves, as the agent reads them now, are right for: the
/// group's epoch and `epoch_authenticator`, the agent's binding
/// generation, and the code points its identity reads `did_webvh` under;
/// see the module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReadAt {
    epoch: u64,
    authenticator: Vec<u8>,
    generation: u64,
    code_points: Option<CodePoints>,
}

impl ReadAt {
    /// `room`'s now, or `None` if the agent has no group for it.
    pub(crate) fn now(agent: &Agent, room: &str) -> Option<Self> {
        Some(Self {
            epoch: agent.epoch(room).ok()?,
            authenticator: agent.epoch_authenticator(room).ok()?,
            generation: agent.binding_generation(),
            code_points: agent.did_webvh_code_points(),
        })
    }
}

/// Each room's leaves, with what they were read at.
#[derive(Debug, Default)]
pub(crate) struct LeafCache {
    /// Room URI to what its leaves were read at, and the leaves.
    rooms: BTreeMap<String, (ReadAt, Arc<[RoomClient]>)>,
    /// The leaves in `rooms`, summed.
    held: usize,
    /// How many leaves have been read from the agent, for a test.
    read: u64,
}

impl LeafCache {
    /// `room`'s leaves, if its entry was read at `at`.
    fn get(&self, room: &str, at: &ReadAt) -> Option<Arc<[RoomClient]>> {
        self.rooms
            .get(room)
            .filter(|(read, _)| read == at)
            .map(|(_, leaves)| Arc::clone(leaves))
    }

    fn remove(&mut self, room: &str) {
        if let Some((_, leaves)) = self.rooms.remove(room) {
            self.held -= leaves.len();
        }
    }

    fn insert(&mut self, room: String, at: ReadAt, leaves: Arc<[RoomClient]>) {
        self.remove(&room);
        if self.held + leaves.len() <= MAX_CACHED_LEAVES {
            self.held += leaves.len();
            self.rooms.insert(room, (at, leaves));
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
        for uri in rooms {
            let Some(at) = ReadAt::now(agent, &uri) else {
                continue;
            };
            if let Some(leaves) = cache.get(&uri, &at) {
                found.push((uri.clone(), leaves));
                walked.insert(uri);
                continue;
            }
            let Ok(leaves) = agent.clients(&uri) else {
                continue;
            };
            cache.read += u64::try_from(leaves.len()).unwrap_or(u64::MAX);
            let leaves: Arc<[RoomClient]> = leaves.into();
            found.push((uri.clone(), Arc::clone(&leaves)));
            cache.insert(uri.clone(), at, leaves);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves() -> Arc<[RoomClient]> {
        Arc::from(Vec::new())
    }

    fn read_at(
        epoch: u64,
        authenticator: &[u8],
        generation: u64,
        code_points: Option<CodePoints>,
    ) -> ReadAt {
        ReadAt {
            epoch,
            authenticator: authenticator.to_vec(),
            generation,
            code_points,
        }
    }

    /// Regression (bead mimid-7n7n.27): a group made again under the same
    /// URI that reaches the cached epoch has another epoch authenticator,
    /// and its leaves are not the cached ones. The keys are made up: an
    /// agent holding two groups under one URI at one epoch is not
    /// something the store's tests can build.
    #[test]
    fn same_uri_and_epoch_with_another_authenticator_misses() {
        let mut cache = LeafCache::default();
        let room = "mimi://a.example/r/one";
        let cp = Some(CodePoints::DEFAULT);
        cache.insert(room.to_owned(), read_at(7, &[1; 32], 0, cp), leaves());
        assert!(cache.get(room, &read_at(7, &[1; 32], 0, cp)).is_some());
        assert!(cache.get(room, &read_at(7, &[2; 32], 0, cp)).is_none());
        assert!(cache.get(room, &read_at(8, &[1; 32], 0, cp)).is_none());
        assert!(cache.get(room, &read_at(7, &[1; 32], 1, cp)).is_none());
    }

    /// An identity that reads `did_webvh` under other code points, or not
    /// at all, reads the same epoch's leaves otherwise (mimi-mls
    /// `Member::leaves`), so the entry does not serve it.
    #[test]
    fn other_did_webvh_code_points_miss() {
        let mut cache = LeafCache::default();
        let room = "mimi://a.example/r/one";
        let cp = Some(CodePoints::DEFAULT);
        cache.insert(room.to_owned(), read_at(7, &[1; 32], 0, cp), leaves());
        assert!(cache.get(room, &read_at(7, &[1; 32], 0, None)).is_none());
    }
}
