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
//!   sync processes it (§5.3), as a block made here does.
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
//! **This device's own ops come first** (decisions mimid-1wgh.258,
//! mimid-1wgh.259). While this device has an op for a key queued, or sent
//! and not yet back from the self room ([`crate::State::pending_keys`]),
//! its last op for the key is what the user meant last, and the record
//! already shows it. A merged entry for that key, from another device or
//! this device's own older op, goes into the table and is not applied:
//! the hub took it before that last op, which wins the register when its
//! echo is merged. That echo settles the key: the table's entry for it is
//! applied then, which is the record's value unless the register holds
//! another (a tie in `accepted_at` that the MessageId broke the other
//! way). The wait also ends when the hub refuses the message
//! (`Event::Unsent`), leaving the record as it is, and when `[self_room]
//! enabled` is off.
//! A user action that queues an op and the application of a merged
//! message take turns (`Store::self_state_turn`; bug mimid-hehk.273),
//! so an action made while a merge is applied is not undone by it.
//!
//! A contact entry from another device that replaces a name this device
//! migrated raises the account-level notice of
//! [`crate::notice::name_replaced_notice`], once
//! ([`super::migrate`]; decision mimid-1wgh.256). So does a rename made
//! without seeing the name it replaces
//! ([`super::merge::ReplacedConcurrently`]; decision mimid-1wgh.350), if
//! this device shows the replaced name when it is applied: the device
//! where the name the user saw changes under them. The notice is kept
//! once per contact and pair of names.
//!
//! A merge that refused a new key because the table is full raises the
//! account-level notice of [`crate::notice::self_state_full_notice`]
//! (decisions mimid-1wgh.242 item 6, mimid-1wgh.247).
//!
//! # Limitations
//!
//! - Ops naming the user themself are not applied: a person record is a
//!   contact, and the user is not a contact of their own.
//! - Entries held for an op whose echo never comes (the device left the
//!   self room first) stay unapplied, and the record keeps this device's
//!   value; a later op of this device's for that key waits for its own
//!   echo in the same way (decision mimid-1wgh.259).
//! - A forgotten person comes back as a new record when they are next seen
//!   as a sender or participant, as after a forget made here, blocked if
//!   they were blocked when forgotten (decision mimid-1wgh.251).
//! - A read mark for a room with no record yet moves nothing; messages
//!   that arrive in it later are still read on arrival.
//! - A read mark does not make a read position for a room that has none:
//!   read positions are a front end's own objects.

use mimid_agent_core::uri::normalized_uri;

use super::codec::{Op, Read, Version, VersionedEntry};
use super::merge::{Key as SelfStateKey, Merged, ReplacedConcurrently};
use super::migrate::NameLost;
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
        self.apply_merged(&merged, &version.message_id);
        merged
    }

    /// Applies what a merge of the message `message_id` took (module
    /// documentation), each key's last winner only, except for a key this
    /// device has an op pending for; then, if the message is this
    /// device's, applies the table's entry for each key whose last op it
    /// carried.
    pub(crate) fn apply_merged(&self, merged: &Merged, message_id: &mimi_content::MessageId) {
        // No user action between the pending keys read here and the
        // records written below (bead mimid-hehk.273).
        let _turn = self.self_state_turn();
        let settled = self.state().ops_echoed(message_id);
        let pending = self.state().pending_keys();
        let mut last: Vec<&VersionedEntry> = Vec::new();
        for entry in merged.applied.iter().rev() {
            let key = SelfStateKey::of(&entry.entry);
            if !last.iter().any(|e| SelfStateKey::of(&e.entry) == key) {
                last.push(entry);
            }
        }
        last.reverse();
        for entry in last {
            let key = SelfStateKey::of(&entry.entry);
            if settled.contains(&key) {
                // Applied below, from the table.
                continue;
            }
            if pending.contains(&key) {
                self.hold(entry);
                continue;
            }
            // Read before the record changes (decision mimid-1wgh.350).
            let lost = merged
                .replaced_concurrently
                .iter()
                .rev()
                .find(|r| r.by == *entry)
                .and_then(|r| self.concurrent_rename(r));
            self.apply_entry(entry);
            if let Some(lost) = lost {
                self.name_lost_notice(lost);
            }
        }
        for key in settled {
            if pending.contains(&key) {
                // A newer op of this device's for it is queued.
                continue;
            }
            let entry = self.self_state().get(&key).cloned();
            if let Some(entry) = entry {
                self.apply_entry(&entry);
            }
        }
        if merged.refused_full > 0 {
            self.self_state_full_notice(merged.refused_full);
        }
    }

    /// Applies `entry`, a register's winner, to the records.
    fn apply_entry(&self, entry: &VersionedEntry) {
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

    /// The name `replaced` names a contact by, replaced by an op made
    /// without seeing it, if both are names, they differ, and this device
    /// shows the replaced one (module documentation; decision
    /// mimid-1wgh.350). A forget is not a name: it raises nothing.
    fn concurrent_rename(&self, replaced: &ReplacedConcurrently) -> Option<NameLost> {
        let (Op::Contact(old), Op::Contact(new)) = (&replaced.replaced.entry, &replaced.by.entry)
        else {
            return None;
        };
        let (Some(was), Some(by)) = (&old.name, &new.name) else {
            return None;
        };
        if !old.present || !new.present || was == by {
            return None;
        }
        let state = self.state();
        let shown = person_of(&state, &new.user)
            .and_then(|key| state.people().get(&key))
            .and_then(|p| p.display_name.as_deref());
        (shown == Some(was.as_str())).then(|| {
            NameLost::new(
                normalized_uri(&new.user).into_owned(),
                was.clone(),
                by.clone(),
            )
        })
    }

    /// Keeps `entry`, merged for a key this device has an op pending for,
    /// off the records (module documentation). A contact entry still
    /// counts for a migrated name's echo (decision mimid-1wgh.256); no
    /// notice is raised for it, since this device's own later op is what
    /// the record shows.
    fn hold(&self, entry: &VersionedEntry) {
        if let Op::Contact(contact) = &entry.entry {
            let _ = self.contact_merged(contact, entry.version());
        }
        tracing::debug!(
            kind = SelfStateKey::of(&entry.entry).kind(),
            "a merged self-state entry was not applied: this device's own op for its key \
             has not come back yet"
        );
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
                    .people()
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
            .rooms()
            .values()
            .find(|r| normalized_uri(&r.uri) == room_uri)
            .map(|r| r.key.clone())
        else {
            return;
        };
        let covered =
            |m: &crate::record::Message| m.mimi_id.is_some_and(|id| (m.accepted_at, id.0) <= upto);
        // Nothing the room accepted after the mark's time can be covered,
        // so the room's history index bounds both reads and neither walks
        // the other rooms (bead mimid-hehk.208).
        let upto_room = (mark.accepted_at, u64::MAX);
        let unread: Vec<Key> = state
            .messages_in(&room, ..=upto_room)
            .filter(|m| {
                covered(m)
                    && m.read_at.is_none()
                    && matches!(&m.sender, crate::record::Sender::User(u) if *u != self.user)
            })
            .map(|m| m.key.clone())
            .collect();
        let newest = state
            .messages_in(&room, ..=upto_room)
            .rev()
            .find(|m| covered(m))
            .map(|m| (m.key.clone(), (m.accepted_at, m.seq)));
        let mut moved = Vec::new();
        if let Some((last, at)) = newest {
            // Which positions are behind is read first and moved after:
            // the records and the read positions are one borrow of the
            // state now that the tables are private (bead
            // mimid-hehk.260.1.1), so the walk cannot hold both.
            let behind: Vec<Key> = state
                .read_positions()
                .values()
                .filter(|position| position.room == room)
                .filter(|position| {
                    position
                        .message
                        .as_ref()
                        .and_then(|k| state.messages().get(k))
                        .is_none_or(|m| (m.accepted_at, m.seq) < at)
                })
                .map(|position| position.key.clone())
                .collect();
            for key in behind {
                if let Some(position) = state.read_position_mut(&key) {
                    position.message = Some(last.clone());
                    position.at = Some(mark.read_at);
                    moved.push(key);
                }
            }
        }
        drop(guard);
        self.record(moved.into_iter().map(Change::ReadPositionMoved));
        for key in unread {
            self.mark_read_without_receipt(&key, mark.read_at, "displayed");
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
        .people()
        .values()
        .find(|p| normalized_uri(&p.user) == user)
        .map(|p| p.key.clone())
}
