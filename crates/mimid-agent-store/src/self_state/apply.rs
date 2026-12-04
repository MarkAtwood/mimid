//! What a merged self-state entry does to the records
//! (docs/design/self-room.md §5.3; bead mimid-7n7n.23.7;
//! INVENTED, NOT FROM SPEC: decision mimid-1wgh.248).
//!
//! The merge ([`super::merge`]) decides which entry each key holds; this
//! applies the winners to the store's records through the same changes a
//! user action makes, and the change feed carries them, so JMAP and IRC
//! show a block, a contact or a read made on another device as one made
//! here. Nothing here queues an op ([`super::queue`]): what was received
//! is not sent back.
//!
//! - `block/<user>`: the person's [`crate::record::Person::blocked`]; a
//!   block for a user with no person record makes one, unless the user is
//!   blocked already with the contact forgotten
//!   ([`crate::State::forgotten_blocks`]), and an unblock for one lifts
//!   that block. A block drops what that user sends from the point the
//!   sync processes it (§5.3), as a block made here does. An unblock is
//!   not applied while this device's own block of that user has not come
//!   back from the self room ([`crate::State::block_pending`]; decision
//!   mimid-1wgh.258): the hub took the unblock first, so the block wins
//!   the register when its echo is merged, and the user stays blocked
//!   in between.
//! - `contact/<user>` present: a person record with that display name,
//!   made if there is none (blocked, if a block outlived a forget);
//!   absent: the person record is forgotten, as [`Store::forget_person`]
//!   forgets it here, and its block is kept (decision mimid-1wgh.251).
//! - `read/<room>`: every read position of the room behind the mark moves
//!   to the newest message held at or below it, and every message at or
//!   below it is read at the mark's read time ([`Store::mark_read`]),
//!   which deletes a burn-on-read message. The mark stays in the
//!   self-state table, so a message that arrives later at or below it is
//!   read on arrival ([`Store::read_mark_covers`]; decision
//!   mimid-1wgh.225).
//! - An unknown op changes nothing here (§5.5).
//!
//! A contact entry from another device that replaces a name this device
//! migrated raises the account-level notice of
//! [`crate::notice::name_replaced_notice`], once
//! ([`super::migrate`]; decision mimid-1wgh.256).
//!
//! A merge that refused a new key because the table is full raises the
//! account-level notice of [`crate::notice::self_state_full_notice`]
//! (decisions mimid-1wgh.242 item 6, mimid-1wgh.247).
//!
//! # Limitations
//!
//! - Ops naming the user themself are not applied: a person record is a
//!   contact, and the user is not a contact of their own.
//! - An unblock held for a block that never comes back (the device left
//!   the self room first) stays unapplied until the user unblocks that
//!   person here (decision mimid-1wgh.258).
//! - A forgotten person comes back as a new record when they are next seen
//!   as a sender or participant, as after a forget made here, blocked if
//!   they were blocked when forgotten (decision mimid-1wgh.251).
//! - A read mark for a room with no record yet moves nothing; messages
//!   that arrive in it later are still read on arrival.
//! - A read mark does not make a read position for a room that has none:
//!   read positions are a front end's own objects.

use mimid_agent_core::uri::normalized_uri;

use super::codec::{Op, Read, Version};
use super::merge::{Key as SelfStateKey, Merged};
use crate::change::Change;
use crate::record::Key;
use crate::state::State;
use crate::store::Store;

impl Store {
    /// Merges `ops`, one Ops message whose version is `version`, into the
    /// self-state table and applies what won to the records (module
    /// documentation). Queues nothing. A read op is merged, and applied
    /// only with `[self_room] share_reads` ([`Store::share_reads`]); the
    /// receive path drops it before the merge while reads are not shared.
    pub fn apply_self_state(&self, version: Version, ops: &[Op]) -> Merged {
        let merged = self.self_state().apply_ops(version, ops);
        self.apply_merged(&merged);
        self.state().blocks_echoed(&version.message_id);
        merged
    }

    /// Applies what a merge took (module documentation), each key's last
    /// winner only.
    pub(crate) fn apply_merged(&self, merged: &Merged) {
        let mut last: Vec<&super::codec::VersionedEntry> = Vec::new();
        for entry in merged.applied.iter().rev() {
            let key = SelfStateKey::of(&entry.entry);
            if !last.iter().any(|e| SelfStateKey::of(&e.entry) == key) {
                last.push(entry);
            }
        }
        last.reverse();
        for entry in last {
            match &entry.entry {
                Op::Block(block) => self.apply_block(&block.user, block.blocked),
                Op::Contact(contact) => {
                    // Whether a name this device migrated lost to it, read
                    // before the record changes (decision mimid-1wgh.256).
                    let lost = self.contact_merged(contact, entry.version());
                    if contact.present {
                        self.apply_contact(&contact.user, contact.name.clone());
                    } else {
                        self.apply_forget(&contact.user);
                    }
                    if let Some(lost) = lost {
                        self.name_lost_notice(lost);
                    }
                }
                // Decisions mimid-1wgh.226, mimid-1wgh.254 item 1: with
                // reads not shared, no read op is applied.
                Op::Read(read) if self.share_reads() => self.apply_read(read),
                Op::Read(_) => {}
                Op::Unknown(_) => {}
            }
        }
        if merged.refused_full > 0 {
            self.self_state_full_notice(merged.refused_full);
        }
    }

    /// The read time the shared read mark of `room` carries, if the
    /// message `(accepted_at, message_id)` of that room is at or below
    /// it: a message that arrives so is read on arrival (§2.4; decision
    /// mimid-1wgh.225). `None` with `[self_room] share_reads` off: a
    /// mark merged while it was on reads nothing more (decision
    /// mimid-1wgh.226).
    #[must_use]
    pub fn read_mark_covers(
        &self,
        room: &str,
        accepted_at: u64,
        message_id: &mimi_content::MessageId,
    ) -> Option<u64> {
        if !self.share_reads() {
            return None;
        }
        let table = self.self_state();
        let entry = table.get(&SelfStateKey::Read(normalized_uri(room).into_owned()))?;
        let Op::Read(mark) = &entry.entry else {
            return None;
        };
        ((accepted_at, message_id.0) <= (mark.accepted_at, mark.message_id.0))
            .then_some(mark.read_at)
    }

    /// Whether `user` is the user themself.
    fn is_me(&self, user: &str) -> bool {
        normalized_uri(user) == normalized_uri(&self.user)
    }

    fn apply_block(&self, user: &str, blocked: bool) {
        if self.is_me(user) {
            return;
        }
        // This device's own block is on its way, newer in hub order than
        // anything that arrives before its echo: an unblock merged now
        // loses to it, and is not applied (decision mimid-1wgh.258).
        if !blocked && self.state().block_pending(user) {
            tracing::debug!(
                name: "self_state_unblock_held",
                "an unblock from another device was merged and not applied: \
                 this device's block of that user has not come back yet"
            );
            return;
        }
        let found = person_of(&self.state(), user);
        match found {
            Some(key) => {
                let _ = self.block_person_here(&key, blocked);
            }
            // Blocked already, with the contact forgotten: no record to
            // make (decision mimid-1wgh.252 item 4).
            None if blocked && self.state().is_blocked(user) => {}
            None if blocked => {
                self.add_person_here(self.mint(), user, None, true);
            }
            // An unblock lifts a block that outlived a forget.
            None => {
                self.state().take_forgotten_block(user);
            }
        }
    }

    fn apply_contact(&self, user: &str, name: Option<String>) {
        if self.is_me(user) {
            return;
        }
        let found = person_of(&self.state(), user);
        match found {
            Some(key) => {
                let unchanged = self
                    .state()
                    .people
                    .get(&key)
                    .is_some_and(|p| p.display_name == name);
                if !unchanged {
                    let _ = self.rename_person_here(&key, name);
                }
            }
            None => {
                self.add_person_here(self.mint(), user, name, false);
            }
        }
    }

    fn apply_forget(&self, user: &str) {
        if self.is_me(user) {
            return;
        }
        let found = person_of(&self.state(), user);
        if let Some(key) = found {
            let _ = self.forget_person_here(&key);
        }
    }

    /// Applies the read mark `mark` (§5.3; module documentation).
    pub(crate) fn apply_read(&self, mark: &Read) {
        let upto = (mark.accepted_at, mark.message_id.0);
        let room_uri = normalized_uri(&mark.room).into_owned();
        let mut guard = self.state();
        let state = &mut *guard;
        let Some(room) = state
            .rooms
            .values()
            .find(|r| normalized_uri(&r.uri) == room_uri)
            .map(|r| r.key.clone())
        else {
            return;
        };
        let covered = |m: &crate::record::Message| {
            m.room == room && m.mimi_id.is_some_and(|id| (m.accepted_at, id.0) <= upto)
        };
        let unread: Vec<Key> = state
            .messages
            .values()
            .filter(|m| covered(m) && m.expiry.counts_from_read() && m.read_at.is_none())
            .map(|m| m.key.clone())
            .collect();
        let newest = state
            .messages
            .values()
            .filter(|m| covered(m))
            .max_by_key(|m| (m.accepted_at, m.seq))
            .map(|m| (m.key.clone(), (m.accepted_at, m.seq)));
        let mut moved = Vec::new();
        if let Some((last, at)) = newest {
            let messages = &state.messages;
            for position in state.read_positions.values_mut() {
                if position.room != room {
                    continue;
                }
                let behind = position
                    .message
                    .as_ref()
                    .and_then(|k| messages.get(k))
                    .is_none_or(|m| (m.accepted_at, m.seq) < at);
                if behind {
                    position.message = Some(last.clone());
                    position.at = Some(mark.read_at);
                    moved.push(position.key.clone());
                }
            }
        }
        drop(guard);
        self.record(moved.into_iter().map(Change::ReadPositionMoved));
        for key in unread {
            self.mark_read(&key, mark.read_at);
        }
    }

    /// Stores the notice that `refused` self-state entries were not kept
    /// because the table is full.
    fn self_state_full_notice(&self, refused: usize) {
        tracing::warn!(
            name: "self_state_full",
            refused,
            "self-state entries from the user's other devices were refused: the table is full"
        );
        let mut changes = Vec::new();
        self.store_account_notice(
            None,
            "",
            crate::notice::self_state_full_notice_ref(),
            crate::record::NoticeKind::SelfStateFull,
            &mut changes,
            |_| crate::notice::self_state_full_notice(),
        );
        self.record(changes);
    }
}

/// The key of the person record of `user`, compared normalized, as
/// `State::is_blocked` compares.
fn person_of(state: &State, user: &str) -> Option<Key> {
    if let Some(key) = state.person_of_user(user) {
        return Some(key.clone());
    }
    let user = normalized_uri(user);
    state
        .people
        .values()
        .find(|p| normalized_uri(&p.user) == user)
        .map(|p| p.key.clone())
}
