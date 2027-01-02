//! The store's in-memory state: every record, and the indexes rebuilt from
//! them at load.
//!
//! # Limitations
//!
//! - [`State::reindex`] walks every record; the `insert_*` methods keep
//!   the indexes without it.

use std::collections::{BTreeMap, BTreeSet};

use crate::content::BodyType;
use crate::convert::MessageRef;
use crate::queued::QueuedChange;
use crate::record::{
    Ban, Client, Deletion, Ext, Invite, Key, Message, Octets, PendingReceipt, Person, Reaction,
    ReadPosition, Revision, Room, RoomStatus, Sender, SystemChat, Tombstone,
};
use crate::retry::PendingAttachment;
use crate::sync::MAX_EDIT_HISTORY;

/// Every record of one user's store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    /// What the next save must write, and which database it is owed
    /// to. Not a record of the user's: see [`SaveTracking`].
    saving: SaveTracking,
    /// The user's URI.
    pub user: String,
    /// Store-wide front-end extensions (the JMAP accountId under
    /// `"jmap"`).
    pub ext: Ext,
    /// Rooms by key.
    rooms: BTreeMap<Key, Room>,
    /// The system Chat, if there is one now (bead mimid-7n7n.28, step
    /// 2): the home of the account-level notices, never a room.
    pub system_chat: Option<SystemChat>,
    /// People by key.
    people: BTreeMap<Key, Person>,
    /// The users the user blocked and then forgot, as user URIs in
    /// RFC 3986 normal form: a block outlives forgetting the contact,
    /// and stays until an explicit unblock (decision mimid-1wgh.251).
    ///
    /// Not a [`Person`] record: a person record is a contact, and both
    /// front ends show every one (the JMAP front end as a ChatContact,
    /// the IRC front end as a nick's name and metadata), while the user
    /// forgot this one. [`State::is_blocked`] reads it as it reads
    /// [`Person::blocked`]. A person record made for the user again,
    /// when they are next seen or added, takes the block from here
    /// ([`State::take_forgotten_block`]); an unblock received from
    /// another device with no record to carry it removes it here.
    /// INVENTED, NOT FROM SPEC: decision mimid-1wgh.252.
    pub forgotten_blocks: BTreeSet<String>,
    /// Devices by key, the user's own among them
    /// (docs/design/identity-trust.md §5.1).
    clients: BTreeMap<Key, Client>,
    /// Messages by key.
    ///
    /// Stored through [`State::insert_message`] and taken out through
    /// [`State::delete_message`], which keep the indexes; a message's
    /// `accepted_at` changes through [`State::set_accepted_at`], for the
    /// same reason. A caller that writes this map itself leaves the
    /// indexes to [`State::reindex`].
    messages: BTreeMap<Key, Message>,
    /// Bans by key.
    bans: BTreeMap<Key, Ban>,
    /// Read positions by key.
    read_positions: BTreeMap<Key, ReadPosition>,
    /// Received attachments waiting for another fetch ([`crate::retry`]).
    pending_attachments: Vec<PendingAttachment>,
    /// Read receipts waiting for [`crate::Store::sync`] to send them, oldest
    /// first ([`crate::receipts`]; decision mimid-1wgh.11.11.4). Kept in
    /// the `pendingReceipts` meta row, bounded by
    /// [`crate::receipts::MAX_PENDING_RECEIPTS`].
    pub pending_receipts: Vec<PendingReceipt>,
    /// The next message sequence number.
    pub next_seq: u64,
    /// What was deleted here: the versions of messages deleted since the
    /// agent's delivery was last acknowledged ([`State::delete_message`]),
    /// and the rooms whose events the agent may still deliver
    /// ([`State::remove_room`]).
    tombstones: BTreeSet<Tombstone>,
    /// The generation of the newest message tombstone: each
    /// [`State::delete_message`] takes the next. A sync round reads it
    /// when it reads the agent's delivery and, once that is
    /// acknowledged, clears only the tombstones at or below it
    /// ([`State::clear_message_tombstones`]; bead mimid-1wgh.177.1.40,
    /// invariant I6).
    pub tombstone_generation: u64,
    /// Pending invites, read from the agent; not saved.
    pub invites: Vec<Invite>,
    /// The keys the records of rooms joined from an invite take, by room
    /// URI, from [`Store::accept_invite_as`](crate::Store::accept_invite_as)
    /// until the sync that makes the record: a front end that showed the
    /// invite as an object keeps that object's id for the room (the JMAP
    /// front end's invited Chat, draft-atwood-jmap-chat-00 §Invitations;
    /// decision mimid-1wgh.333). Not saved: after a restart in between,
    /// the record takes a new key.
    pub invite_room_keys: BTreeMap<String, Key>,
    /// The user's own did:webvh DID, read from their own leaves at each
    /// sync and not saved, as [`State::invites`] is.
    ///
    /// Not a [`Person`] record of their own: a person record is a
    /// contact, the JMAP front end makes a ChatContact of every one, and
    /// a contact card of oneself is not a thing it should make
    /// (`mimid-agent-jmap`'s `project_person`). `None` where no leaf of
    /// theirs carries a did:webvh credential (bead mimid-i0id.16).
    pub own_did: Option<String>,
    /// The `did:key` entries the head DID document of the log behind
    /// [`State::own_did`] lists in its `alsoKnownAs`, in document order,
    /// read from the user's own leaves with it at each sync and not
    /// saved, as [`State::own_did`] is not. Empty where there is no such
    /// DID, or its log publishes none. Display names only: the log is
    /// the authority (decision mimid-1wgh.97).
    pub own_did_keys: Vec<String>,
    /// The agent's identity facts a front end needs without the agent:
    /// the SCID of this device's own `did_webvh` credential, this
    /// device's own Client key, and each contact's pinned and presented
    /// SCIDs. Read from the agent at each sync and after each identity
    /// action ([`crate::identity_view`]), and not saved, as
    /// [`State::own_did`] is not: the agent's state keeps them.
    pub identities: crate::identity_view::Identities,
    /// This device's changes to messages that the agent queued, oldest
    /// first, until the hub takes or refuses them ([`crate::queued`];
    /// bead mimid-7n7n.30).
    pub queued_changes: Vec<QueuedChange>,
    /// The records of bans an unban the agent queued removed, until the
    /// sync sees whether the room still holds their users banned
    /// ([`crate::queued`]; bead mimid-7n7n.30).
    pub lifted_bans: Vec<Ban>,
    /// The self-state messages this device's user actions queued for the
    /// self room, oldest first, until the agent's outbox takes them
    /// ([`crate::self_state::queue`]; bead mimid-7n7n.23.7).
    pub self_state_queue: Vec<crate::self_state::queue::QueuedSelfState>,
    /// What this device knows of its self rooms' leaves, and the snapshot
    /// it owes or waits for ([`crate::self_state::snapshot`]; bead
    /// mimid-7n7n.23.8).
    pub self_room_watch: crate::self_state::snapshot::SnapshotWatch,
    /// The reads this device holds for the self room until they are due
    /// ([`crate::self_state::read_timer`]; bead mimid-7n7n.23.9).
    pub pending_reads: crate::self_state::read_timer::PendingReads,
    /// Whether this device has sent what it held into its first self
    /// room, and the names it sent that may yet lose
    /// ([`crate::self_state::migrate`]; bead mimid-7n7n.23.11).
    pub self_room_migration: crate::self_state::migrate::Migration,
    /// This device's ops sent into the self room whose own message has
    /// not come back yet: the key as [`crate::self_state::merge::Key::name`]
    /// writes it (`block/<user>`, `contact/<user>`, `read/<room>`), and
    /// the MessageId, in lowercase hex, of the message that carried this
    /// device's last op for it. Until that message comes back, an entry
    /// merged for the key is not applied to the records
    /// ([`State::op_pending`]; decisions mimid-1wgh.258, mimid-1wgh.259).
    pub unechoed_ops: BTreeMap<String, String>,
    /// The rooms the user has met ([`crate::catalogue`];
    /// docs/design/room-catalogue.md §4): saved in tables of their own,
    /// strictly append-only (decision mimid-1wgh.312), so nothing that
    /// deletes a message or a room here touches it.
    pub catalogue: crate::catalogue::Catalogue,
    /// The indexes over the records.
    indexes: Indexes,
}

/// Lookups rebuilt from the records ([`State::reindex`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Indexes {
    room_of_uri: BTreeMap<String, Key>,
    person_of_user: BTreeMap<String, Key>,
    /// (room key, reference octets of the first version or an alias) to
    /// message key.
    message_of_ref: BTreeMap<(Key, MessageRef), Key>,
    /// (room key, reference octets of a reaction's message) to the key of
    /// the message it is kept on.
    reaction_of_ref: BTreeMap<(Key, MessageRef), Key>,
    /// (room key, [`Message::accepted_at`], [`Message::seq`]) to message
    /// key: one room's messages in hub order, which is the order history
    /// is read in ([`State::messages_in`]; bead mimid-hehk.208).
    message_at: BTreeMap<(Key, u64, u64), Key>,
}

/// The keys whose rows the next save must reconcile: written,
/// changed, or taken out since the last save (bead mimid-hehk.260.1.3).
///
/// One field per table rather than a map keyed by table name, so that
/// naming the wrong table is a compile error.
///
/// Only the six tables keyed by a record's own key are here. The other
/// three a save writes are rebuilt whole every time, because a per-key
/// mark is wrong or impossible for them:
///
/// * `meta` is a fixed handful of rows built from scalar fields of
///   [`State`], most of them public and written directly.
/// * `pending_attachments` is keyed by position, so inserting one
///   renumbers every row after it.
/// * a `tombstones` key is the record's own JSON, so a changed
///   tombstone is a different row and there is nothing to mark.
///
/// All three hold what one user has outstanding rather than what they
/// have ever said, so rebuilding them costs no more as the history
/// grows, which is what bead mimid-hehk.260 is about.
#[derive(Debug, Clone, Default)]
pub(crate) struct Dirty {
    pub rooms: BTreeSet<Key>,
    pub people: BTreeSet<Key>,
    pub clients: BTreeSet<Key>,
    pub messages: BTreeSet<Key>,
    pub bans: BTreeSet<Key>,
    pub read_positions: BTreeSet<Key>,
}

impl Dirty {
    /// Each table's marked keys, under the table's name in the
    /// database.
    pub(crate) fn tables(&self) -> [(&'static str, &BTreeSet<Key>); 6] {
        [
            ("rooms", &self.rooms),
            ("people", &self.people),
            ("clients", &self.clients),
            ("messages", &self.messages),
            ("bans", &self.bans),
            ("read_positions", &self.read_positions),
        ]
    }

    /// Whether nothing is marked.
    pub(crate) fn is_empty(&self) -> bool {
        self.tables().iter().all(|(_, keys)| keys.is_empty())
    }

    /// Takes in everything marked in `other`, for a save that did not
    /// commit to give back what it took ([`State::take_dirty`]).
    fn absorb(&mut self, other: Self) {
        let Self {
            rooms,
            people,
            clients,
            messages,
            bans,
            read_positions,
        } = other;
        self.rooms.extend(rooms);
        self.people.extend(people);
        self.clients.extend(clients);
        self.messages.extend(messages);
        self.bans.extend(bans);
        self.read_positions.extend(read_positions);
    }
}

/// What a [`State`] records about saving it, rather than about what
/// the user's store holds.
///
/// Equal to every other one. Two states hold the same records whether
/// or not the same rows are still owed to a database, and
/// [`State`]'s `PartialEq` is read as "the same records": the IRC
/// front end compares a state with itself after a reload to show that
/// the reload wrote nothing. A row marked and found unchanged is not
/// written either, which is where that claim is really kept
/// (`Database::save_with` compares the row's digest before it writes).
#[derive(Debug, Clone, Default)]
struct SaveTracking {
    /// The keys the next save must reconcile.
    dirty: Dirty,
    /// The database this state was last read from or saved to, as
    /// `Database::id`. `None` for a state that has never met one.
    ///
    /// [`Dirty`] says what changed since then, which is only a
    /// complete account of what a database's rows need if the state
    /// came from that database. Saving to any other one rebuilds
    /// every row instead, so a state that was never loaded from it
    /// cannot leave rows behind that it knows nothing about.
    loaded_from: Option<u64>,
}

impl PartialEq for SaveTracking {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for SaveTracking {}

/// Keeps the entries of `map` that `keep` answers true for, marking
/// every key it takes out in `dirty`, so that a save deletes its row.
fn retain_marked<V>(
    map: &mut BTreeMap<Key, V>,
    dirty: &mut BTreeSet<Key>,
    mut keep: impl FnMut(&Key, &mut V) -> bool,
) {
    map.retain(|key, value| {
        let kept = keep(key, value);
        if !kept {
            dirty.insert(key.clone());
        }
        kept
    });
}

/// Every record table, as [`crate::db`] read them from the database
/// ([`State::load_records`]).
pub(crate) struct Records {
    pub rooms: BTreeMap<Key, Room>,
    pub people: BTreeMap<Key, Person>,
    pub clients: BTreeMap<Key, Client>,
    pub messages: BTreeMap<Key, Message>,
    pub bans: BTreeMap<Key, Ban>,
    pub read_positions: BTreeMap<Key, ReadPosition>,
    pub pending_attachments: Vec<PendingAttachment>,
    pub tombstones: BTreeSet<Tombstone>,
}

impl State {
    // ---- the keyed record tables ----
    //
    // The eight tables a save writes row by row are private, and every
    // write to one goes through a method here (bead
    // mimid-hehk.260.1.1). Two reasons, in order of how much they
    // matter:
    //
    // 1. A dirty-key set (bead mimid-hehk.260.1.3) is only safe if
    //    there is one place per table where a write can be marked. A
    //    write that forgets to mark is silently never saved, and the
    //    record is gone at the next restart with no error anywhere --
    //    unlike the message index of bead mimid-hehk.208, which could
    //    be rebuilt and compared after the fact.
    // 2. The indexes already needed this. `insert_message`,
    //    `delete_message` and `set_accepted_at` exist because a
    //    direct writer had to remember to call `reindex`.
    //
    // The `_mut` methods mark when they hand out the reference, not
    // when the caller finishes with it, so a caller that takes one and
    // changes nothing costs one rewritten row. That is the safe
    // direction: over-marking costs a row, under-marking loses one.

    /// Replaces every record table with what [`crate::db`] read from
    /// the database.
    ///
    /// Separate from the writing methods because a load is not a
    /// change: these records are what the file already holds, so
    /// nothing here is marked for the next save.
    pub(crate) fn load_records(&mut self, records: Records) {
        let Records {
            rooms,
            people,
            clients,
            messages,
            bans,
            read_positions,
            pending_attachments,
            tombstones,
        } = records;
        self.rooms = rooms;
        self.people = people;
        self.clients = clients;
        self.messages = messages;
        self.bans = bans;
        self.read_positions = read_positions;
        self.pending_attachments = pending_attachments;
        self.tombstones = tombstones;
        self.saving.dirty = Dirty::default();
    }

    /// Takes the keys the next save must reconcile, leaving none
    /// marked, and says whether they are a complete account of what
    /// the database `id` needs (see [`SaveTracking::loaded_from`]).
    ///
    /// Taken rather than read, so that a write between this call and
    /// the save's commit is marked afresh and is not lost when the
    /// save clears what it wrote. A save that does not commit gives
    /// them back with [`State::return_dirty`].
    pub(crate) fn take_dirty(&mut self, id: Option<u64>) -> (Dirty, bool) {
        let complete = id.is_some_and(|id| self.saving.loaded_from == Some(id));
        (std::mem::take(&mut self.saving.dirty), complete)
    }

    /// Puts back what [`State::take_dirty`] took, for a save that did
    /// not commit, keeping anything marked since.
    pub(crate) fn return_dirty(&mut self, dirty: Dirty) {
        self.saving.dirty.absorb(dirty);
    }

    /// Changes a read position and does not mark it: the mistake the
    /// marking methods exist to prevent, made on purpose so that
    /// `db::tests` can show a save catches one.
    ///
    /// The maps are private, so this is the only way left to make it,
    /// which is the point of their being private. A new method that
    /// forgot to mark would be this, by accident.
    #[cfg(test)]
    pub(crate) fn write_without_marking_for_test(&mut self, key: &str, at: u64) {
        if let Some(position) = self.read_positions.get_mut(key) {
            position.at = Some(at);
        }
    }

    /// Records that this state is now what the database `id` holds, so
    /// that later saves to it write only what [`Dirty`] marks.
    pub(crate) fn saved_to(&mut self, id: u64) {
        self.saving.loaded_from = Some(id);
    }

    /// Every room, by key.
    #[must_use]
    pub fn rooms(&self) -> &BTreeMap<Key, Room> {
        &self.rooms
    }

    /// Room `key`, to change; `None` if there is no such room.
    ///
    /// Marks the room as changed, whether or not the caller changes it.
    pub fn room_mut(&mut self, key: &str) -> Option<&mut Room> {
        let room = self.rooms.get_mut(key)?;
        self.saving.dirty.rooms.insert(room.key.clone());
        Some(room)
    }

    /// Runs `f` over every room, to change each.
    ///
    /// Marks every room as changed. For one, prefer
    /// [`State::room_mut`], which marks only that one.
    pub fn each_room_mut(&mut self, f: impl FnMut(&mut Room)) {
        self.saving.dirty.rooms.extend(self.rooms.keys().cloned());
        self.rooms.values_mut().for_each(f);
    }

    /// Every person, by key.
    #[must_use]
    pub fn people(&self) -> &BTreeMap<Key, Person> {
        &self.people
    }

    /// Person `key`, to change; `None` if there is no such person.
    ///
    /// Marks the person as changed, whether or not the caller changes
    /// them.
    pub fn person_mut(&mut self, key: &str) -> Option<&mut Person> {
        let person = self.people.get_mut(key)?;
        self.saving.dirty.people.insert(person.key.clone());
        Some(person)
    }

    /// Runs `f` over every person, to change each.
    ///
    /// Marks every person as changed. For one, prefer
    /// [`State::person_mut`], which marks only that one.
    pub fn each_person_mut(&mut self, f: impl FnMut(&mut Person)) {
        self.saving.dirty.people.extend(self.people.keys().cloned());
        self.people.values_mut().for_each(f);
    }

    /// Every client, by key.
    #[must_use]
    pub fn clients(&self) -> &BTreeMap<Key, Client> {
        &self.clients
    }

    /// Client `key`, to change; `None` if there is no such client.
    ///
    /// Marks the client as changed, whether or not the caller changes
    /// it.
    pub fn client_mut(&mut self, key: &str) -> Option<&mut Client> {
        let client = self.clients.get_mut(key)?;
        self.saving.dirty.clients.insert(client.key.clone());
        Some(client)
    }

    /// Runs `f` over every client, to change each.
    ///
    /// Marks every client as changed. For one, prefer
    /// [`State::client_mut`], which marks only that one.
    pub fn each_client_mut(&mut self, mut f: impl FnMut(&Key, &mut Client)) {
        self.saving
            .dirty
            .clients
            .extend(self.clients.keys().cloned());
        for (key, client) in &mut self.clients {
            f(key, client);
        }
    }

    /// Keeps `client` under its own key.
    pub fn insert_client(&mut self, client: Client) {
        self.saving.dirty.clients.insert(client.key.clone());
        self.clients.insert(client.key.clone(), client);
    }

    /// Takes client `key` out, and returns it.
    pub fn remove_client(&mut self, key: &str) -> Option<Client> {
        self.saving.dirty.clients.insert(key.to_owned());
        self.clients.remove(key)
    }

    /// Every message, by key.
    #[must_use]
    pub fn messages(&self) -> &BTreeMap<Key, Message> {
        &self.messages
    }

    /// Message `key`, to change; `None` if there is no such message.
    ///
    /// Marks the message as changed, whether or not the caller changes
    /// it. A change that moves the message in hub order goes through
    /// [`State::set_accepted_at`], which keeps the indexes; this method
    /// does not.
    pub fn message_mut(&mut self, key: &str) -> Option<&mut Message> {
        let message = self.messages.get_mut(key)?;
        self.saving.dirty.messages.insert(message.key.clone());
        Some(message)
    }

    /// Every ban, by key.
    #[must_use]
    pub fn bans(&self) -> &BTreeMap<Key, Ban> {
        &self.bans
    }

    /// Ban `key`, to change; `None` if there is no such ban.
    ///
    /// Marks the ban as changed, whether or not the caller changes it.
    pub fn ban_mut(&mut self, key: &str) -> Option<&mut Ban> {
        let ban = self.bans.get_mut(key)?;
        self.saving.dirty.bans.insert(ban.key.clone());
        Some(ban)
    }

    /// Keeps `ban` under its own key.
    pub fn insert_ban(&mut self, ban: Ban) {
        self.saving.dirty.bans.insert(ban.key.clone());
        self.bans.insert(ban.key.clone(), ban);
    }

    /// Takes ban `key` out, and returns it.
    pub fn remove_ban(&mut self, key: &str) -> Option<Ban> {
        self.saving.dirty.bans.insert(key.to_owned());
        self.bans.remove(key)
    }

    /// Every read position, by key.
    #[must_use]
    pub fn read_positions(&self) -> &BTreeMap<Key, ReadPosition> {
        &self.read_positions
    }

    /// Read position `key`, to change; `None` if there is none.
    ///
    /// Marks it as changed, whether or not the caller changes it.
    pub fn read_position_mut(&mut self, key: &str) -> Option<&mut ReadPosition> {
        let position = self.read_positions.get_mut(key)?;
        self.saving
            .dirty
            .read_positions
            .insert(position.key.clone());
        Some(position)
    }

    /// Read position `key`, made for `room` with nothing read if there
    /// is none.
    ///
    /// Marks it as changed, whether or not the caller changes it.
    pub fn read_position_or_new(&mut self, key: Key, room: Key) -> &mut ReadPosition {
        self.saving.dirty.read_positions.insert(key.clone());
        self.read_positions
            .entry(key.clone())
            .or_insert_with(|| ReadPosition {
                key,
                room,
                message: None,
                at: None,
                ext: std::collections::BTreeMap::new(),
            })
    }

    /// Keeps `position` under its own key.
    pub fn insert_read_position(&mut self, position: ReadPosition) {
        self.saving
            .dirty
            .read_positions
            .insert(position.key.clone());
        self.read_positions.insert(position.key.clone(), position);
    }

    /// Takes read position `key` out, and returns it.
    pub fn remove_read_position(&mut self, key: &str) -> Option<ReadPosition> {
        self.saving.dirty.read_positions.insert(key.to_owned());
        self.read_positions.remove(key)
    }

    /// Keeps the read positions `f` answers true for.
    ///
    /// Marks every read position as changed.
    pub fn retain_read_positions(&mut self, mut f: impl FnMut(&Key, &mut ReadPosition) -> bool) {
        let Self {
            read_positions,
            saving,
            ..
        } = self;
        // Marks every one, not only those it takes out: `f` is handed
        // each position to change as it decides.
        saving
            .dirty
            .read_positions
            .extend(read_positions.keys().cloned());
        read_positions.retain(|key, position| f(key, position));
    }

    /// The attachments waiting for another fetch, in order.
    #[must_use]
    pub fn pending_attachments(&self) -> &[PendingAttachment] {
        &self.pending_attachments
    }

    /// Adds `pending` to the end of the attachment retry queue.
    pub fn push_pending_attachment(&mut self, pending: PendingAttachment) {
        self.pending_attachments.push(pending);
    }

    /// Runs `f` over every attachment waiting for a retry, to change
    /// each.
    ///
    /// Marks the retry queue as changed.
    pub fn each_pending_attachment_mut(&mut self, f: impl FnMut(&mut PendingAttachment)) {
        self.pending_attachments.iter_mut().for_each(f);
    }

    /// Replaces the attachment at `index` in the retry queue.
    ///
    /// Marks the retry queue as changed.
    ///
    /// # Panics
    ///
    /// Panics if `index` is past the end of the queue.
    pub fn set_pending_attachment(&mut self, index: usize, pending: PendingAttachment) {
        self.pending_attachments[index] = pending;
    }

    /// Takes the attachment at `index` out of the retry queue.
    ///
    /// # Panics
    ///
    /// Panics if `index` is past the end of the queue.
    pub fn remove_pending_attachment(&mut self, index: usize) -> PendingAttachment {
        self.pending_attachments.remove(index)
    }

    /// What was deleted here, as rows of the `tombstones` table.
    #[must_use]
    pub fn tombstones(&self) -> &BTreeSet<Tombstone> {
        &self.tombstones
    }

    /// Records `tombstone`; false if it was already recorded.
    pub fn insert_tombstone(&mut self, tombstone: Tombstone) -> bool {
        self.tombstones.insert(tombstone)
    }

    // ---- taking a record out, and nothing else ----
    //
    // A replica of this state applies a removal another side has
    // already decided ([`mimid_frontend_client`]'s mirror of the
    // records). It must not make a tombstone, cascade to other
    // records or reindex, because the side that decided the removal
    // has done all of that and is sending the result. The agent's own
    // removals -- [`State::remove_room`], [`State::remove_person`],
    // [`State::delete_message`] -- do carry those, and are what the
    // store itself calls.

    /// Takes room `key` out and nothing else, and returns it.
    ///
    /// No tombstone and no reindex: see [`State::remove_room`] for the
    /// agent's own removal.
    pub fn take_room(&mut self, key: &str) -> Option<Room> {
        self.saving.dirty.rooms.insert(key.to_owned());
        self.rooms.remove(key)
    }

    /// Takes person `key` out and nothing else, and returns them.
    ///
    /// Leaves their clients and does not reindex: see
    /// [`State::remove_person`] for the agent's own removal.
    pub fn take_person(&mut self, key: &str) -> Option<Person> {
        self.saving.dirty.people.insert(key.to_owned());
        self.people.remove(key)
    }

    /// Takes message `key` out and nothing else, and returns it.
    ///
    /// No tombstone and no reindex: see [`State::delete_message`] for
    /// the agent's own removal.
    pub fn take_message(&mut self, key: &str) -> Option<Message> {
        self.saving.dirty.messages.insert(key.to_owned());
        self.messages.remove(key)
    }

    /// An empty store for `user`.
    #[must_use]
    pub fn new(user: impl Into<String>) -> Self {
        Self {
            user: user.into(),
            next_seq: 1,
            ..Self::default()
        }
    }

    /// The room URIs the user is in, normalized as the catalogue keeps
    /// them ([`crate::catalogue::scan::room_uri`]): those of the room
    /// records that are active or leaving.
    #[must_use]
    pub fn joined_room_uris(&self) -> BTreeSet<String> {
        self.rooms
            .values()
            .filter(|r| matches!(r.status, RoomStatus::Active | RoomStatus::Leaving))
            .filter_map(|r| crate::catalogue::scan::room_uri(&r.uri))
            .collect()
    }

    /// Adds `new` to the catalogue ([`crate::catalogue::Catalogue::add_sighting`]),
    /// never evicting a room the user is in.
    ///
    /// # Errors
    ///
    /// Those of [`crate::catalogue::Catalogue::add_sighting`].
    pub fn add_sighting(
        &mut self,
        new: crate::catalogue::NewSighting,
    ) -> Result<crate::catalogue::Added, crate::catalogue::Refused> {
        let joined = self.joined_room_uris();
        self.catalogue.add_sighting(new, &joined)
    }

    /// Every catalogue room, in URI order.
    #[must_use]
    pub fn catalogue_entries(&self) -> Vec<crate::catalogue::CatalogueEntry> {
        self.catalogue.entries(&self.joined_room_uris())
    }

    /// Catalogue room `uri`, in any spelling, if the catalogue holds it.
    #[must_use]
    pub fn catalogue_entry(&self, uri: &str) -> Option<crate::catalogue::CatalogueEntry> {
        let uri = crate::catalogue::scan::room_uri(uri)?;
        self.catalogue.entry(&uri, &self.joined_room_uris())
    }

    /// Rebuilds the indexes from the records.
    pub fn reindex(&mut self) {
        let mut indexes = Indexes::default();
        for (key, room) in &self.rooms {
            indexes.room_of_uri.insert(room.uri.clone(), key.clone());
        }
        for (key, person) in &self.people {
            indexes
                .person_of_user
                .insert(person.user.clone(), key.clone());
        }
        for (key, message) in &self.messages {
            indexes.message_at.insert(
                (message.room.clone(), message.accepted_at, message.seq),
                key.clone(),
            );
            let references = reference_of(&message.sender_msg_id)
                .into_iter()
                .chain(message.aliases.iter().map(alias_ref));
            for reference in references {
                indexes
                    .message_of_ref
                    .insert((message.room.clone(), reference), key.clone());
            }
            for reaction in &message.reactions {
                indexes
                    .reaction_of_ref
                    .insert((message.room.clone(), reaction_ref(reaction)), key.clone());
            }
        }
        self.indexes = indexes;
    }

    /// Stores `room` under its key, indexed by its URI.
    pub fn insert_room(&mut self, room: Room) {
        self.saving.dirty.rooms.insert(room.key.clone());
        self.indexes
            .room_of_uri
            .insert(room.uri.clone(), room.key.clone());
        self.rooms.insert(room.key.clone(), room);
    }

    /// Stores `person` under its key, indexed by its user URI.
    pub fn insert_person(&mut self, person: Person) {
        self.saving.dirty.people.insert(person.key.clone());
        self.indexes
            .person_of_user
            .insert(person.user.clone(), person.key.clone());
        self.people.insert(person.key.clone(), person);
    }

    /// Stores `message` under its key, indexed in its room by the
    /// reference octets of its `senderMsgId` and of its aliases.
    pub fn insert_message(&mut self, message: Message) {
        self.saving.dirty.messages.insert(message.key.clone());
        let references = reference_of(&message.sender_msg_id)
            .into_iter()
            .chain(message.aliases.iter().map(alias_ref));
        for reference in references {
            self.indexes
                .message_of_ref
                .insert((message.room.clone(), reference), message.key.clone());
        }
        for reaction in &message.reactions {
            self.indexes.reaction_of_ref.insert(
                (message.room.clone(), reaction_ref(reaction)),
                message.key.clone(),
            );
        }
        self.indexes.message_at.insert(
            (message.room.clone(), message.accepted_at, message.seq),
            message.key.clone(),
        );
        self.messages.insert(message.key.clone(), message);
    }

    /// Adds `reaction` to message `key`, indexed by the reference octets
    /// of its message; false if there is no such message, or it holds a
    /// reaction of that key already.
    pub fn add_reaction(&mut self, key: &str, reaction: Reaction) -> bool {
        let Some(message) = self.messages.get_mut(key) else {
            return false;
        };
        self.saving.dirty.messages.insert(key.to_owned());
        if message.reactions.iter().any(|r| r.key == reaction.key) {
            return false;
        }
        self.indexes.reaction_of_ref.insert(
            (message.room.clone(), reaction_ref(&reaction)),
            key.to_owned(),
        );
        message.reactions.push(reaction);
        true
    }

    /// Takes the reactions of message `key` whose message `reference`
    /// names (a reaction message's parts are taken together, §5.7), and
    /// returns them.
    pub fn remove_reactions(&mut self, key: &str, reference: &MessageRef) -> Vec<Reaction> {
        let Some(message) = self.messages.get_mut(key) else {
            return Vec::new();
        };
        self.saving.dirty.messages.insert(key.to_owned());
        let taken: Vec<Reaction> = message
            .reactions
            .extract_if(.., |r| reaction_ref(r) == *reference)
            .collect();
        self.indexes
            .reaction_of_ref
            .remove(&(message.room.clone(), *reference));
        taken
    }

    /// The key of the message in room `room` that holds a reaction whose
    /// message `reference` names.
    #[must_use]
    pub fn reaction_of_ref(&self, room: &str, reference: &MessageRef) -> Option<&Key> {
        self.indexes
            .reaction_of_ref
            .get(&(room.to_owned(), *reference))
    }

    /// The messages of room `room`, or of the system Chat by its key,
    /// whose hub order -- [`Message::accepted_at`], then
    /// [`Message::seq`] -- falls in `range`, in that order.
    ///
    /// A read of the index, so it costs the messages it returns and the
    /// ones it steps over, not every message the store holds: history is
    /// read a page at a time and a store holds every room's messages
    /// (bead mimid-hehk.208).
    ///
    /// # Panics
    ///
    /// If `range` starts after it ends, or is empty with both bounds
    /// excluded, as [`BTreeMap::range`] does.
    pub fn messages_in(
        &self,
        room: &str,
        range: impl std::ops::RangeBounds<(u64, u64)>,
    ) -> impl DoubleEndedIterator<Item = &Message> {
        use std::ops::Bound;
        let at = |(accepted_at, seq)| (room.to_owned(), accepted_at, seq);
        let start = match range.start_bound() {
            Bound::Included(&order) => Bound::Included(at(order)),
            Bound::Excluded(&order) => Bound::Excluded(at(order)),
            Bound::Unbounded => Bound::Included(at((0, 0))),
        };
        let end = match range.end_bound() {
            Bound::Included(&order) => Bound::Included(at(order)),
            Bound::Excluded(&order) => Bound::Excluded(at(order)),
            Bound::Unbounded => Bound::Included(at((u64::MAX, u64::MAX))),
        };
        self.indexes
            .message_at
            .range((start, end))
            .filter_map(|(_, key)| self.messages.get(key))
    }

    /// Sets message `key`'s hub acceptance time, moving it in the index
    /// that orders history ([`State::messages_in`]); false if there is no
    /// such message.
    ///
    /// The one way an acceptance time changes after the record is made: a
    /// send this device left queued takes the hub's time when the hub's
    /// copy of it comes back ([`crate::sync`]; bead mimid-7n7n.19).
    pub fn set_accepted_at(&mut self, key: &str, accepted_at: u64) -> bool {
        let Some(message) = self.messages.get_mut(key) else {
            return false;
        };
        self.saving.dirty.messages.insert(key.to_owned());
        if message.accepted_at == accepted_at {
            return true;
        }
        let was = (message.room.clone(), message.accepted_at, message.seq);
        message.accepted_at = accepted_at;
        let now = (message.room.clone(), accepted_at, message.seq);
        self.indexes.message_at.remove(&was);
        self.indexes.message_at.insert(now, key.to_owned());
        true
    }

    /// Adds `alias`, the MIMI message ID of a later version, to message
    /// `key`, and indexes it by its reference octets; false if there is
    /// no such message.
    pub fn add_alias(&mut self, key: &str, alias: &mimi_content::MessageId) -> bool {
        let Some(message) = self.messages.get_mut(key) else {
            return false;
        };
        self.saving.dirty.messages.insert(key.to_owned());
        message.aliases.push(crate::record::Octets(alias.0));
        self.indexes.message_of_ref.insert(
            (message.room.clone(), crate::convert::message_ref(alias)),
            key.to_owned(),
        );
        true
    }

    /// Removes `alias` from message `key`'s aliases, and from the index;
    /// false if the message does not hold it.
    pub fn remove_alias(&mut self, key: &str, alias: &mimi_content::MessageId) -> bool {
        let Some(message) = self.messages.get_mut(key) else {
            return false;
        };
        self.saving.dirty.messages.insert(key.to_owned());
        let Some(at) = message.aliases.iter().rposition(|a| a.0 == alias.0) else {
            return false;
        };
        message.aliases.remove(at);
        self.indexes
            .message_of_ref
            .remove(&(message.room.clone(), crate::convert::message_ref(alias)));
        true
    }

    /// Deletes message `key` here (a front end's local delete) and keeps
    /// a [`Tombstone`] for its first version and each alias, of the next
    /// [`State::tombstone_generation`], so that the journal delivering it
    /// again, after a crash or a failed save, does not store it again
    /// ([`State::is_deleted`]). Its attachments waiting for a retry go
    /// too, so no fetch stores a file for it after (bead mimid-hehk.291),
    /// and so do this device's queued changes of it, which could only be
    /// undone on the record that is gone, with the content a queued
    /// retraction kept for that undo (bead mimid-hehk.26). The agent's
    /// outbox still sends them. Returns the message, or `None` if there
    /// is none.
    pub fn delete_message(&mut self, key: &str) -> Option<Message> {
        let message = self.messages.remove(key)?;
        self.saving.dirty.messages.insert(key.to_owned());
        self.pending_attachments.retain(|p| p.message != key);
        self.queued_changes.retain(|q| q.message != key);
        self.tombstone_generation = self.tombstone_generation.saturating_add(1);
        let generation = self.tombstone_generation;
        self.indexes
            .message_at
            .remove(&(message.room.clone(), message.accepted_at, message.seq));
        let references = reference_of(&message.sender_msg_id)
            .into_iter()
            .chain(message.aliases.iter().map(alias_ref));
        for reaction in &message.reactions {
            self.indexes
                .reaction_of_ref
                .remove(&(message.room.clone(), reaction_ref(reaction)));
        }
        for reference in references {
            self.indexes
                .message_of_ref
                .remove(&(message.room.clone(), reference));
            self.tombstones.insert(Tombstone::Message {
                room: message.room.clone(),
                reference: Octets(reference),
                generation,
            });
        }
        Some(message)
    }

    /// Deletes message `key` at its expiry ([`crate::expiry`]): as
    /// [`State::delete_message`], with its tombstones, its attachments
    /// waiting for a retry, and this device's queued changes of it.
    /// Returns the message, or `None` if there is none.
    pub fn expire_message(&mut self, key: &str) -> Option<Message> {
        self.delete_message(key)
    }

    /// Edits message `key` to `body` of `body_type` at `at`, in
    /// milliseconds: its old body becomes the last of at most
    /// [`MAX_EDIT_HISTORY`] revisions (draft-atwood-jmap-chat-00 §Editing a
    /// Message). The edit's alias is the caller's to add. False if there
    /// is no such message.
    pub fn edit_message(&mut self, key: &str, body: String, body_type: BodyType, at: u64) -> bool {
        let Some(message) = self.messages.get_mut(key) else {
            return false;
        };
        self.saving.dirty.messages.insert(key.to_owned());
        let old = Revision {
            body: std::mem::replace(&mut message.body, body),
            body_type: message.body_type,
            edited_at: at,
        };
        message.edit_history.push(old);
        let excess = message.edit_history.len().saturating_sub(MAX_EDIT_HISTORY);
        message.edit_history.drain(..excess);
        message.body_type = body_type;
        message.edited_at = Some(at);
        true
    }

    /// Retracts message `key` for everyone at `at`, in milliseconds
    /// (mimi-content-10 §5.6): its content goes, with its reactions, the
    /// kept report record and any attachment still to fetch. The retraction's alias
    /// is the caller's to add. False if there is no such message.
    pub fn retract_message(&mut self, key: &str, at: u64) -> bool {
        let Some(message) = self.messages.get_mut(key) else {
            return false;
        };
        self.saving.dirty.messages.insert(key.to_owned());
        message.deleted = Some(Deletion { at, for_all: true });
        message.body = String::new();
        message.withheld = None;
        message.attachments.clear();
        message.calls.clear();
        message.edit_history.clear();
        for reaction in std::mem::take(&mut message.reactions) {
            self.indexes
                .reaction_of_ref
                .remove(&(message.room.clone(), reaction_ref(&reaction)));
        }
        message.kept_frank = None;
        self.pending_attachments.retain(|p| p.message != key);
        true
    }

    /// Removes person `key` and their [`Client`] records; the user gets a
    /// new record when next seen, and their devices are then first seen
    /// again (docs/design/identity-trust.md §5.1).
    pub fn remove_person(&mut self, key: &str) -> Option<Person> {
        let person = self.people.remove(key)?;
        self.saving.dirty.people.insert(key.to_owned());
        let user = mimid_agent_core::uri::normalized_uri(&person.user).into_owned();
        let Self {
            clients, saving, ..
        } = self;
        retain_marked(clients, &mut saving.dirty.clients, |_, client| {
            client.user != user
        });
        self.reindex();
        Some(person)
    }

    /// Deletes room `key` with everything the store keeps of it
    /// (docs/design/agent-frontends.md §7.9): the room record, its
    /// messages, bans and read positions, the attachments of its messages
    /// waiting for a retry, the tombstones of its deleted messages, the
    /// bans an unban of it queued lifted (bead mimid-hehk.297), and this
    /// device's queued changes of those messages, which could only be
    /// undone on records that are gone (bead mimid-hehk.26). A
    /// [`Tombstone::Room`] takes their place, so that the journal
    /// delivering the room's events again does not store them again
    /// ([`State::is_forgotten`]). Returns what was deleted, or `None` if
    /// there is no such room.
    pub fn remove_room(&mut self, key: &str) -> Option<RemovedRoom> {
        let uri = self.rooms.get(key)?.uri.clone();
        self.remove_room_leaving(
            key,
            Tombstone::Room {
                key: key.to_owned(),
                uri,
            },
        )
    }

    /// Hides one-to-one room `key` here without leaving it (bead
    /// mimid-2vcw, option B): its record goes with everything in it, as
    /// [`State::remove_room`] deletes them, and a [`Tombstone::HiddenRoom`]
    /// keeps a record from being made for it again, until a new message
    /// newer than every message it held comes
    /// ([`State::reveal_hidden_room`]) or the user opens it again.
    /// `None` if there is no such room.
    pub fn hide_room(&mut self, key: &str) -> Option<RemovedRoom> {
        let uri = self.rooms.get(key)?.uri.clone();
        let after = self
            .messages
            .values()
            .filter(|m| m.room == key)
            .map(|m| m.accepted_at)
            .max()
            .unwrap_or(0);
        self.remove_room_leaving(
            key,
            Tombstone::HiddenRoom {
                key: key.to_owned(),
                uri,
                after,
            },
        )
    }

    /// Whether room `uri` is hidden here ([`State::hide_room`]).
    #[must_use]
    pub fn is_hidden(&self, uri: &str) -> bool {
        self.tombstones
            .iter()
            .any(|t| matches!(t, Tombstone::HiddenRoom { uri: u, .. } if u == uri))
    }

    /// The URIs of the rooms hidden here ([`State::hide_room`]).
    #[must_use]
    pub fn hidden_rooms(&self) -> Vec<String> {
        self.tombstones
            .iter()
            .filter_map(|t| match t {
                Tombstone::HiddenRoom { uri, .. } => Some(uri.clone()),
                _ => None,
            })
            .collect()
    }

    /// Ends the hiding of room `uri` if a message the hub accepted at
    /// `accepted_at` is newer than every message it held when it was
    /// hidden; a record may then be made for it. Whether it did.
    pub fn reveal_hidden_room(&mut self, uri: &str, accepted_at: u64) -> bool {
        let before = self.tombstones.len();
        self.tombstones.retain(|t| {
            !matches!(t, Tombstone::HiddenRoom { uri: u, after, .. }
                if u == uri && accepted_at > *after)
        });
        self.tombstones.len() != before
    }

    /// Removes record `key` and what is in it, as [`State::remove_room`]
    /// describes, leaving `tombstone` in its place.
    fn remove_room_leaving(&mut self, key: &str, tombstone: Tombstone) -> Option<RemovedRoom> {
        let room = self.rooms.remove(key)?;
        self.saving.dirty.rooms.insert(key.to_owned());
        let messages: BTreeMap<Key, Message> =
            self.messages.extract_if(.., |_, m| m.room == key).collect();
        self.saving.dirty.messages.extend(messages.keys().cloned());
        // A queued change can only be undone on its message's record;
        // the retraction's kept content goes with the room (bead
        // mimid-hehk.26).
        self.queued_changes
            .retain(|q| !messages.contains_key(&q.message));
        let bans: Vec<Key> = self
            .bans
            .extract_if(.., |_, b| b.room == key)
            .map(|(k, _)| k)
            .collect();
        self.saving.dirty.bans.extend(bans.iter().cloned());
        // A lift's kept ban comes back only when the room's bans are
        // mirrored (sync/bans.rs); a removed room's never are, so it goes
        // with the room (bead mimid-hehk.297).
        self.lifted_bans.retain(|b| b.room != key);
        let Self {
            read_positions,
            saving,
            ..
        } = self;
        retain_marked(read_positions, &mut saving.dirty.read_positions, |_, r| {
            r.room != key
        });
        self.pending_attachments
            .retain(|p| p.room != room.uri && !messages.contains_key(&p.message));
        self.tombstones
            .retain(|t| !matches!(t, Tombstone::Message { room, .. } if room == key));
        self.tombstones.insert(tombstone);
        self.reindex();
        // Blobs are content-addressed: one another message names stays.
        let named: BTreeSet<&str> = self
            .messages
            .values()
            .flat_map(|m| m.attachments.iter().map(|a| a.blob_id.as_str()))
            .collect();
        let own = Sender::User(self.user.clone());
        let (mut blobs, mut sent) = (BTreeSet::new(), BTreeSet::new());
        for message in messages.values() {
            for attachment in &message.attachments {
                if !named.contains(attachment.blob_id.as_str()) {
                    blobs.insert(attachment.blob_id.clone());
                    if message.sender == own {
                        sent.insert(attachment.blob_id.clone());
                    }
                }
            }
        }
        Some(RemovedRoom {
            room,
            messages: messages.into_keys().collect(),
            bans,
            blobs,
            sent,
        })
    }

    /// Whether room `uri` was deleted ([`State::remove_room`]) or hidden
    /// ([`State::hide_room`]) here and its tombstone is still kept: no
    /// record is made for it.
    #[must_use]
    pub fn is_forgotten(&self, uri: &str) -> bool {
        self.tombstones.iter().any(|t| {
            matches!(t, Tombstone::Room { uri: u, .. } | Tombstone::HiddenRoom { uri: u, .. }
                if u == uri)
        })
    }

    /// Whether the user blocks `user`: a person record for them with
    /// [`Person::blocked`] set (bead mimid-1wgh.155), or a block that
    /// outlived forgetting them ([`State::forgotten_blocks`]; decision
    /// mimid-1wgh.251).
    ///
    /// Compared in RFC 3986 normal form, as `crate::sync`'s
    /// `refresh_clients` compares a leaf's identity to a record, because
    /// the URI here comes from an authenticated MLS sender and the one in
    /// the record from whatever named the person first.
    #[must_use]
    pub fn is_blocked(&self, user: &str) -> bool {
        let user = mimid_agent_core::uri::normalized_uri(user);
        self.forgotten_blocks.contains(user.as_ref())
            || self.people.values().any(|person| {
                person.blocked && mimid_agent_core::uri::normalized_uri(&person.user) == user
            })
    }

    /// Removes `user` from [`State::forgotten_blocks`], compared in RFC
    /// 3986 normal form: whether the user had blocked and then forgotten
    /// them, so that a person record made for them again is blocked
    /// (decision mimid-1wgh.251).
    pub fn take_forgotten_block(&mut self, user: &str) -> bool {
        self.forgotten_blocks
            .remove(mimid_agent_core::uri::normalized_uri(user).as_ref())
    }

    /// The keys of this device's ops on their way through the self room
    /// (decisions mimid-1wgh.258, mimid-1wgh.259): every key an op in
    /// [`State::self_state_queue`] writes, and every key of
    /// [`State::unechoed_ops`]. A merged entry for one of them is not
    /// applied to the records (`crate::self_state::apply`).
    #[must_use]
    pub fn pending_keys(&self) -> BTreeSet<crate::self_state::merge::Key> {
        use crate::self_state::merge::Key;
        let mut keys: BTreeSet<Key> = self
            .unechoed_ops
            .keys()
            .filter_map(|name| Key::from_name(name))
            .collect();
        for message in &self.self_state_queue {
            keys.extend(message.keys().iter().cloned());
        }
        keys
    }

    /// Whether this device has an op for `key` queued, or sent and not
    /// yet back from the self room ([`State::pending_keys`]). A user
    /// action asks this for each op it queues, so it decodes nothing: it
    /// reads the keys each queued message noted when it was made
    /// ([`QueuedSelfState::keys`]; bead mimid-67e0.11).
    ///
    /// [`QueuedSelfState::keys`]: crate::self_state::queue::QueuedSelfState::keys
    #[must_use]
    pub fn op_pending(&self, key: &crate::self_state::merge::Key) -> bool {
        key.name()
            .is_some_and(|name| self.unechoed_ops.contains_key(&name))
            || self
                .self_state_queue
                .iter()
                .any(|message| message.keys().contains(key))
    }

    /// The ops of `body`, a self-state message the agent's outbox took
    /// as `message_id`, noted in [`State::unechoed_ops`]: each key now
    /// waits for this message.
    pub(crate) fn ops_sent(&mut self, body: &[u8], message_id: &mimi_content::MessageId) {
        use crate::self_state::codec::SelfState;
        use crate::self_state::merge::Key;
        let Ok(SelfState::Ops(ops)) = SelfState::decode(body) else {
            return;
        };
        let id = crate::blobs::hex(&message_id.0);
        for op in &ops {
            if let Some(name) = Key::of(op).name() {
                self.unechoed_ops.insert(name, id.clone());
            }
        }
    }

    /// The message `message_id` of this device's came back through the
    /// self room, or the hub refused it: the keys whose last op it
    /// carried wait no more ([`State::unechoed_ops`]), and are returned.
    pub(crate) fn ops_echoed(
        &mut self,
        message_id: &mimi_content::MessageId,
    ) -> Vec<crate::self_state::merge::Key> {
        if self.unechoed_ops.is_empty() {
            return Vec::new();
        }
        let id = crate::blobs::hex(&message_id.0);
        let mut settled = Vec::new();
        self.unechoed_ops.retain(|name, sent| {
            if *sent == id {
                settled.extend(crate::self_state::merge::Key::from_name(name));
                false
            } else {
                true
            }
        });
        settled
    }

    /// The URIs of the rooms deleted here whose tombstones are kept.
    #[must_use]
    pub fn forgotten_rooms(&self) -> Vec<String> {
        self.tombstones
            .iter()
            .filter_map(|t| match t {
                Tombstone::Room { uri, .. } => Some(uri.clone()),
                Tombstone::Message { .. } | Tombstone::HiddenRoom { .. } => None,
            })
            .collect()
    }

    /// Forgets the tombstones of the rooms `uris`: records for them may be
    /// made again.
    pub fn clear_room_tombstones(&mut self, uris: &[String]) {
        self.tombstones.retain(|t| {
            !matches!(t, Tombstone::Room { uri, .. } | Tombstone::HiddenRoom { uri, .. }
                if uris.contains(uri))
        });
    }

    /// Whether the message in room `room` that `reference` names was
    /// deleted here since the last acknowledgement.
    #[must_use]
    pub fn is_deleted(&self, room: &str, reference: &MessageRef) -> bool {
        let of = |generation| Tombstone::Message {
            room: room.to_owned(),
            reference: Octets(*reference),
            generation,
        };
        self.tombstones.range(of(0)..=of(u64::MAX)).next().is_some()
    }

    /// Forgets the tombstones of messages of generation `up_to` or below:
    /// those made before a sync round read the agent's delivery, which
    /// is now acknowledged, so no event that stored one of them comes
    /// again. A later one, of a message sent and deleted while the round
    /// ran without the agent's lock, stays: its event came after the
    /// delivery (bead mimid-1wgh.177.1.40, invariant I6). Room tombstones
    /// stay.
    pub fn clear_message_tombstones(&mut self, up_to: u64) {
        self.tombstones.retain(
            |t| !matches!(t, Tombstone::Message { generation, .. } if *generation <= up_to),
        );
    }

    /// Whether `key` is the key of the system Chat ([`State::system_chat`]).
    #[must_use]
    pub fn is_system_chat(&self, key: &str) -> bool {
        self.system_chat.as_ref().is_some_and(|c| c.key == key)
    }

    /// Whether `message` is a notice of the system Chat.
    #[must_use]
    pub fn in_system_chat(&self, message: &Message) -> bool {
        self.is_system_chat(&message.room)
    }

    /// The messages of the system Chat, in the order they were stored
    /// (their [`Message::seq`]); none without one.
    #[must_use]
    pub fn system_messages(&self) -> Vec<&Message> {
        let Some(chat) = &self.system_chat else {
            return Vec::new();
        };
        let mut messages: Vec<&Message> = self
            .messages
            .values()
            .filter(|m| m.room == chat.key)
            .collect();
        messages.sort_by_key(|m| m.seq);
        messages
    }

    /// Deletes the system Chat with its messages, each as
    /// [`State::delete_message`] deletes one, with its tombstones, so a
    /// notice the journal delivers again is not stored again. Returns the
    /// record and its messages' keys, or `None` if there is none.
    pub fn remove_system_chat(&mut self) -> Option<(SystemChat, Vec<Key>)> {
        let chat = self.system_chat.take()?;
        let keys: Vec<Key> = self
            .messages
            .values()
            .filter(|m| m.room == chat.key)
            .map(|m| m.key.clone())
            .collect();
        for key in &keys {
            self.delete_message(key);
        }
        let Self {
            read_positions,
            saving,
            ..
        } = self;
        retain_marked(read_positions, &mut saving.dirty.read_positions, |_, p| {
            p.room != chat.key
        });
        Some((chat, keys))
    }

    /// The next message sequence number, taken.
    pub fn take_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    /// The key of the active one-to-one room with `peer`
    /// ([`Room::direct_peer`] from [`State::user`]), if there is one; the
    /// oldest by key, which is the first this store recorded (keys are
    /// ULIDs, `Store::new_key`), if there are several. Two can exist: the
    /// hub refuses a second one-to-one room for a pair only among the
    /// rooms it hosts itself (decision mimid-1wgh.89, reading 5).
    ///
    /// What `Store::direct_room` answers, for a front end that holds the
    /// lock already and must give the same answer (bead mimid-7n7n.22).
    #[must_use]
    pub fn direct_room(&self, peer: &str) -> Option<&Key> {
        self.rooms
            .values()
            .filter(|r| r.status == crate::record::RoomStatus::Active)
            .find(|r| r.direct_peer(&self.user) == Some(peer))
            .map(|r| &r.key)
    }

    /// The key of the room with URI `uri`.
    #[must_use]
    pub fn room_of_uri(&self, uri: &str) -> Option<&Key> {
        self.indexes.room_of_uri.get(uri)
    }

    /// The key of the person with user URI `user`.
    #[must_use]
    pub fn person_of_user(&self, user: &str) -> Option<&Key> {
        self.indexes.person_of_user.get(user)
    }

    /// The key of the message in room `room` that `reference` names: its
    /// first version or one of its aliases.
    #[must_use]
    pub fn message_of_ref(&self, room: &str, reference: &MessageRef) -> Option<&Key> {
        self.indexes
            .message_of_ref
            .get(&(room.to_owned(), *reference))
    }
}

/// What [`State::remove_room`] deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RemovedRoom {
    /// The room record.
    pub room: Room,
    /// The keys of its messages.
    pub messages: Vec<Key>,
    /// The keys of its bans.
    pub bans: Vec<Key>,
    /// The blob ids its messages' attachments named that no message left
    /// names.
    pub blobs: BTreeSet<String>,
    /// Those of [`RemovedRoom::blobs`] that a message of the user's own
    /// named: the user's uploads.
    pub sent: BTreeSet<String>,
}

/// The reference octets of a message's later version `alias`.
fn alias_ref(alias: &Octets<32>) -> MessageRef {
    alias.reference()
}

/// The reference octets of the message of `reaction`.
fn reaction_ref(reaction: &Reaction) -> MessageRef {
    crate::convert::message_ref(&mimi_content::MessageId(reaction.mimi_id.0))
}

/// The reference octets of a `senderMsgId`: the last 10 octets of the
/// ULID's random part, or `None` if it is not a ULID.
#[must_use]
pub fn reference_of(sender_msg_id: &str) -> Option<MessageRef> {
    let ulid = ulid::Ulid::from_string(sender_msg_id).ok()?;
    let random = ulid.random().to_be_bytes();
    let mut out = [0u8; 10];
    out.copy_from_slice(&random[6..]);
    Some(out)
}

/// The acceptance time in milliseconds of a `senderMsgId`: the ULID's
/// time, or `None` if it is not a ULID.
#[must_use]
pub fn accepted_at_of(sender_msg_id: &str) -> Option<u64> {
    Some(ulid::Ulid::from_string(sender_msg_id).ok()?.timestamp_ms())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{Participant, RoomStatus};
    use crate::report::KeptFrank;

    const ALICE: &str = "mimi://a.example/u/alice";
    const BOB: &str = "mimi://a.example/u/bob";

    fn message(key: &str, room: &str, body: &str) -> Message {
        Message {
            key: key.into(),
            room: room.into(),
            seq: 1,
            sender: Sender::User(ALICE.into()),
            mimi_id: None,
            aliases: Vec::new(),
            accepted_at: 1_000,
            received_at: 1_001,
            sender_msg_id: "01M7VA1QTK2Y4V6ER4Z3A3V6QN".into(),
            body: body.into(),
            body_type: BodyType::Plain,
            in_reply_to: None,
            in_reply_to_id: None,
            topic_id: None,
            attachments: vec![crate::record::Attachment {
                blob_id: "s00".into(),
                file_name: "a.txt".into(),
                media_type: "text/plain".into(),
                size: 1,
                sha256: "00".into(),
                width: None,
                height: None,
                duration: None,
                alt: None,
            }],
            extensions: Vec::new(),
            reactions: Vec::new(),
            calls: Vec::new(),
            edit_history: Vec::new(),
            edited_at: None,
            deleted: None,
            kept_frank: Some(KeptFrank {
                room: "mimi://a.example/r/one".into(),
                message: "00".into(),
                unverified: true,
            }),
            sender_client: None,
            sender_trust: None,
            notice: None,
            withheld: None,
            expiry: Default::default(),
            read_at: None,
            read_disposition: None,
            delivery: Default::default(),
            delivery_receipts: BTreeMap::new(),
            ext: Ext::new(),
        }
    }

    /// A message of `room` at the hub order (`accepted_at`, `seq`),
    /// under its own key as its body.
    fn at(key: &str, room: &str, accepted_at: u64, seq: u64) -> Message {
        let mut message = message(key, room, key);
        message.accepted_at = accepted_at;
        message.seq = seq;
        // Reference octets of its own, as a message in the field has:
        // the last character of a ULID is five bits of its random part,
        // and `message` gives every message the same one.
        let tail = key.chars().next_back().unwrap_or('0');
        message.sender_msg_id = format!("01M7VA1QTK2Y4V6ER4Z3A3V6Q{tail}");
        message
    }

    /// The keys the messages of `room` in `range` have, in hub order.
    fn in_order(
        state: &State,
        room: &str,
        range: impl std::ops::RangeBounds<(u64, u64)>,
    ) -> String {
        let keys: Vec<&str> = state
            .messages_in(room, range)
            .map(|m| m.key.as_str())
            .collect();
        keys.join(" ")
    }

    /// Every path that stores, moves or deletes a message keeps the index
    /// that orders history, so the index is what rebuilding it from the
    /// records makes (bead mimid-hehk.208). [`State::reindex`] is the
    /// oracle: it reads the records and not the index.
    #[test]
    fn the_history_index_is_what_a_rebuild_would_make() {
        let rebuilt = |state: &State| {
            let mut copy = state.clone();
            copy.reindex();
            copy
        };
        let mut state = State::new(ALICE);
        state.insert_message(at("M1", "R1", 3_000, 1));
        state.insert_message(at("M2", "R1", 1_000, 7));
        state.insert_message(at("M3", "R1", 1_000, 2));
        state.insert_message(at("M4", "R2", 2_000, 1));
        assert_eq!(state, rebuilt(&state), "after insert_message");
        // Hub order is (accepted_at, seq), and one room's messages only.
        assert_eq!(in_order(&state, "R1", ..), "M3 M2 M1");
        assert_eq!(in_order(&state, "R2", ..), "M4");
        assert_eq!(in_order(&state, "R3", ..), "");

        // A send the hub accepts after it was queued moves in the order.
        assert!(state.set_accepted_at("M1", 500));
        assert_eq!(in_order(&state, "R1", ..), "M1 M3 M2");
        assert!(state.set_accepted_at("M1", 500), "the same time again");
        assert!(!state.set_accepted_at("M9", 1), "no such message");
        assert_eq!(state, rebuilt(&state), "after set_accepted_at");

        assert!(state.delete_message("M3").is_some());
        assert_eq!(in_order(&state, "R1", ..), "M1 M2");
        assert_eq!(state, rebuilt(&state), "after delete_message");
    }

    /// A range read holds its bounds, each end of it, and reads back as
    /// the page before a point does (bead mimid-hehk.208).
    #[test]
    fn a_range_read_holds_both_of_its_bounds() {
        let mut state = State::new(ALICE);
        state.insert_message(at("M1", "R1", 1_000, 1));
        state.insert_message(at("M2", "R1", 1_000, 2));
        state.insert_message(at("M3", "R1", 2_000, 1));
        assert_eq!(in_order(&state, "R1", ..(1_000, 2)), "M1");
        assert_eq!(in_order(&state, "R1", ..=(1_000, 2)), "M1 M2");
        assert_eq!(in_order(&state, "R1", (1_000, 2)..), "M2 M3");
        assert_eq!(in_order(&state, "R1", (1_000, 2)..(2_000, 1)), "M2");
        assert_eq!(
            in_order(&state, "R1", ..(0, 0)),
            "",
            "an empty range at the start"
        );
        let back: Vec<&str> = state
            .messages_in("R1", ..(2_000, 1))
            .rev()
            .map(|m| m.key.as_str())
            .collect();
        assert_eq!(back, ["M2", "M1"], "the page before a point, newest first");
    }

    /// Oracle: draft-atwood-jmap-chat-00 §Editing a Message: the old body
    /// becomes the last revision, edited at the edit's time, and at most
    /// MAX_EDIT_HISTORY are kept, oldest dropped first.
    #[test]
    fn an_edit_keeps_the_old_body_and_caps_the_history() {
        let mut state = State::new(ALICE);
        state.insert_message(message("M1", "R1", "v0"));
        for n in 1..=MAX_EDIT_HISTORY + 1 {
            let body = format!("v{n}");
            assert!(state.edit_message("M1", body, BodyType::Markdown, 2_000 + n as u64));
        }
        let m = &state.messages["M1"];
        let last = MAX_EDIT_HISTORY as u64 + 1;
        assert_eq!(m.body, format!("v{last}"));
        assert_eq!(m.body_type, BodyType::Markdown);
        assert_eq!(m.edited_at, Some(2_000 + last));
        assert_eq!(m.edit_history.len(), MAX_EDIT_HISTORY);
        // v0 was dropped; v1 (edited away at 2_002) is the oldest kept.
        assert_eq!(m.edit_history[0].body, "v1");
        assert_eq!(m.edit_history[0].edited_at, 2_002);
        assert_eq!(m.edit_history[0].body_type, BodyType::Markdown);
        assert!(!state.edit_message("M2", String::new(), BodyType::Plain, 0));
    }

    /// Oracle: mimi-content-10 §5.6 and draft-atwood-jmap-chat-00
    /// §Message `deletedAt`: a retracted message has no body, no
    /// attachments and no history; it keeps nothing to report either.
    #[test]
    fn a_retraction_empties_the_message() {
        let mut state = State::new(ALICE);
        state.insert_message(message("M1", "R1", "hello"));
        state.edit_message("M1", "hi".into(), BodyType::Plain, 2_000);
        assert!(state.retract_message("M1", 3_000));
        let m = &state.messages["M1"];
        assert_eq!(
            m.deleted,
            Some(Deletion {
                at: 3_000,
                for_all: true
            })
        );
        assert!(m.body.is_empty() && m.attachments.is_empty() && m.edit_history.is_empty());
        assert_eq!(m.kept_frank, None);
        assert!(!state.retract_message("M2", 3_000));
    }

    /// Oracle: decision mimid-1wgh.347 (a retracted message holds no
    /// reactions) and decision mimid-1wgh.65 item 2 (`deletedAt` is the
    /// hub's acceptance time of the retraction): a queued retraction the
    /// hub takes leaves the record retracted at the hub's time, without
    /// the reaction kept on it while the retraction was queued.
    #[test]
    fn a_queued_retraction_the_hub_takes_drops_the_reactions_kept_meanwhile() {
        let mut state = State::new(ALICE);
        state.insert_message(message("M1", "R1", "hello"));
        let before = crate::queued::Content::of(&state.messages["M1"]);
        assert!(state.retract_message("M1", 3_000));
        let retraction = mimi_content::MessageId([5; 32]);
        state.queue_change(QueuedChange {
            mimi_id: Octets(retraction.0),
            message: "M1".into(),
            undo: crate::queued::Undo::Retraction {
                before: Box::new(before),
                pending_attachments: Vec::new(),
            },
        });
        assert!(state.add_reaction(
            "M1",
            Reaction {
                key: "R".into(),
                sender: BOB.into(),
                reaction: "+".into(),
                mimi_id: Octets([6; 32]),
                in_reply_to: Octets([1; 32]),
                accepted_at: 3_500,
                sender_client: None,
                sender_trust: None,
            },
        ));

        assert_eq!(
            state.change_sent(&mimi_content::MessageId([9; 32]), 4_000),
            None,
            "another message's answer"
        );
        assert_eq!(state.messages["M1"].reactions.len(), 1);
        assert_eq!(state.change_sent(&retraction, 4_000), Some("M1".to_owned()));
        let m = &state.messages["M1"];
        assert!(m.reactions.is_empty(), "{m:#?}");
        assert_eq!(
            m.deleted,
            Some(Deletion {
                at: 4_000,
                for_all: true
            })
        );
        assert!(state.queued_changes.is_empty());
        assert_eq!(state.change_sent(&retraction, 4_000), None, "once");
    }

    /// Bead mimid-hehk.336: a retraction queued before the undo kept the
    /// attachments waiting for a retry reads back with none, so a record
    /// written by an earlier build still loads.
    #[test]
    fn a_retraction_queued_without_the_pending_entries_reads_back() {
        let before = crate::queued::Content::of(&message("M1", "R1", "hello"));
        let undo = crate::queued::Undo::Retraction {
            before: Box::new(before),
            pending_attachments: vec![pending("M1", "mimi://a.example/r/one")],
        };
        let mut encoded = serde_json::to_value(&undo).unwrap();
        let retraction = encoded["retraction"].as_object_mut().unwrap();
        assert!(
            retraction.remove("pendingAttachments").is_some(),
            "{encoded}"
        );
        let old: crate::queued::Undo = serde_json::from_value(encoded).unwrap();
        let crate::queued::Undo::Retraction {
            pending_attachments,
            ..
        } = old
        else {
            panic!("not a retraction");
        };
        assert!(pending_attachments.is_empty());
    }

    fn room(key: &str, uri: &str) -> Room {
        Room {
            key: key.into(),
            uri: uri.into(),
            name: None,
            subject: None,
            subject_set: None,
            status: RoomStatus::Active,
            participants: vec![Participant {
                user: ALICE.into(),
                role: Some(2),
            }],
            role_names: BTreeMap::new(),
            role_capabilities: BTreeMap::new(),
            message_expiry_seconds: None,
            direct: false,
            pending_direct_peer: None,
            parent: None,
            call: false,
            discoverable: false,
            open_join: false,
            access_set: None,
            ext: Ext::new(),
        }
    }

    /// `message` with its sender `sender`, a `senderMsgId` whose
    /// reference octets are all `n`, and one attachment of blob `blob`.
    fn message_with(key: &str, room: &str, sender: &str, n: u8, blob: &str) -> Message {
        let mut random = [n; 16];
        random[..6].fill(0);
        let mut m = message(key, room, "text");
        m.sender = Sender::User(sender.into());
        m.sender_msg_id = ulid::Ulid::from_parts(1_000, u128::from_be_bytes(random)).to_string();
        m.attachments[0].blob_id = blob.into();
        m
    }

    fn pending(message: &str, room: &str) -> PendingAttachment {
        let part = mimi_content::ExternalPart {
            content_type: String::new(),
            url: String::new(),
            expires: 0,
            size: 0,
            enc_alg: 1,
            key: vec![0; 16],
            nonce: vec![],
            aad: vec![],
            hash_alg: 0,
            content_hash: vec![],
            description: String::new(),
            filename: String::new(),
        };
        PendingAttachment::new(message.into(), room.into(), 1, &part)
    }

    fn ban(key: &str, room: &str) -> Ban {
        Ban {
            key: key.into(),
            room: room.into(),
            user: BOB.into(),
            banned_by: ALICE.into(),
            reason: None,
            expires_at: None,
            ext: Ext::new(),
        }
    }

    /// Oracle: docs/design/agent-frontends.md §7.9, "Deleting a chat
    /// deletes its local data": every record of the room goes, with what
    /// waits for a retry and its message tombstones; a room tombstone is
    /// kept; the other room keeps everything, the blob its message shares
    /// included; the user's own attachments are told apart.
    #[test]
    fn a_removed_room_takes_everything_of_it_and_nothing_else() {
        const ONE: &str = "mimi://a.example/r/one";
        const TWO: &str = "mimi://a.example/r/two";
        let mut state = State::new(ALICE);
        state.insert_room(room("R1", ONE));
        state.insert_room(room("R2", TWO));
        state.insert_message(message_with("M1", "R1", ALICE, 1, "sown"));
        state.insert_message(message_with("M2", "R1", BOB, 2, "sshared"));
        state.insert_message(message_with("M3", "R1", BOB, 3, "sbob"));
        state.insert_message(message_with("M4", "R2", BOB, 4, "sshared"));
        for (key, room) in [("B1", "R1"), ("B2", "R2")] {
            state.bans.insert(key.into(), ban(key, room));
        }
        // An unban's kept record for each room, and queued edits of a
        // message of each room (bead mimid-hehk.297).
        for (key, room) in [("L1", "R1"), ("L2", "R2")] {
            state.lifted_bans.push(ban(key, room));
        }
        for (n, message) in [(1, "M1"), (2, "M4")] {
            state.queue_change(QueuedChange {
                mimi_id: Octets([n; 32]),
                message: message.into(),
                undo: crate::queued::Undo::Edit { edited_at: None },
            });
        }
        for (key, room) in [("C1", "R1"), ("C2", "R2")] {
            state.read_positions.insert(
                key.into(),
                ReadPosition {
                    key: key.into(),
                    room: room.into(),
                    message: None,
                    at: None,
                    ext: Ext::new(),
                },
            );
        }
        state.pending_attachments = vec![pending("M3", ONE), pending("M4", TWO)];
        for room in ["R1", "R2"] {
            state.tombstones.insert(Tombstone::Message {
                room: room.into(),
                reference: Octets([9; 10]),
                generation: 0,
            });
        }

        let removed = state.remove_room("R1").unwrap();
        assert_eq!(removed.room.uri, ONE);
        assert_eq!(removed.messages, ["M1", "M2", "M3"]);
        assert_eq!(removed.bans, ["B1"]);
        let set = |ids: &[&str]| ids.iter().map(|id| id.to_string()).collect::<BTreeSet<_>>();
        assert_eq!(removed.blobs, set(&["sbob", "sown"]));
        assert_eq!(removed.sent, set(&["sown"]));

        assert_eq!(state.rooms.keys().collect::<Vec<_>>(), ["R2"]);
        assert_eq!(state.messages.keys().collect::<Vec<_>>(), ["M4"]);
        assert_eq!(state.bans.keys().collect::<Vec<_>>(), ["B2"]);
        assert_eq!(state.read_positions.keys().collect::<Vec<_>>(), ["C2"]);
        let lifted: Vec<&str> = state.lifted_bans.iter().map(|b| b.key.as_str()).collect();
        assert_eq!(lifted, ["L2"], "the left room's lifted ban goes");
        let queued: Vec<&str> = state
            .queued_changes
            .iter()
            .map(|q| q.message.as_str())
            .collect();
        assert_eq!(queued, ["M4"], "the left room's queued edit goes");
        let waiting: Vec<&str> = state
            .pending_attachments
            .iter()
            .map(|p| p.message.as_str())
            .collect();
        assert_eq!(waiting, ["M4"]);
        assert_eq!(
            state.tombstones,
            BTreeSet::from([
                Tombstone::Message {
                    room: "R2".into(),
                    reference: Octets([9; 10]),
                    generation: 0,
                },
                Tombstone::Room {
                    key: "R1".into(),
                    uri: ONE.into(),
                },
            ])
        );
        assert_eq!(state.room_of_uri(ONE), None);
        assert_eq!(state.message_of_ref("R1", &[2; 10]), None);
        assert_eq!(state.message_of_ref("R2", &[4; 10]), Some(&"M4".into()));
        assert!(state.is_forgotten(ONE) && !state.is_forgotten(TWO));
        assert_eq!(state.forgotten_rooms(), [ONE]);
        assert!(state.remove_room("R1").is_none());

        // A message acknowledgement leaves the room tombstone; clearing it
        // by URI does not touch the message tombstones.
        state.clear_message_tombstones(state.tombstone_generation);
        assert!(state.is_forgotten(ONE));
        state.tombstones.insert(Tombstone::Message {
            room: "R2".into(),
            reference: Octets([9; 10]),
            generation: 0,
        });
        state.clear_room_tombstones(&[ONE.to_owned()]);
        assert!(!state.is_forgotten(ONE));
        assert!(state.is_deleted("R2", &[9; 10]));
    }

    /// Bead mimid-1wgh.177.1.40.9, invariant I6: clearing up to a
    /// generation leaves the tombstones of messages deleted after it was
    /// read, and a tombstone saved before generations (none in its JSON)
    /// reads as generation 0, cleared by any round.
    #[test]
    fn message_tombstones_are_cleared_up_to_a_generation() {
        let mut state = State::new(ALICE);
        state.insert_room(room("R1", "mimi://a.example/r/one"));
        for (key, id) in [
            ("M1", "01M7VA1QTK2Y4V6ER4Z3A3V6QN"),
            ("M2", "01M7VA1QTK2Y4V6ER4Z3A3V6QP"),
        ] {
            let mut message = message(key, "R1", "x");
            message.sender_msg_id = id.into();
            state.insert_message(message);
        }
        let reference =
            |key: &str| reference_of(&state.messages[key].sender_msg_id).expect("a reference");
        let (first, second) = (reference("M1"), reference("M2"));
        state.delete_message("M1").unwrap();
        let read = state.tombstone_generation;
        state.delete_message("M2").unwrap();
        state.clear_message_tombstones(read);
        assert!(!state.is_deleted("R1", &first));
        assert!(state.is_deleted("R1", &second));
        state.clear_message_tombstones(state.tombstone_generation);
        assert!(!state.is_deleted("R1", &second));

        let saved: Tombstone = serde_json::from_value(serde_json::json!(
            {"message": {"room": "R1", "reference": "09090909090909090909"}}
        ))
        .unwrap();
        state.tombstones.insert(saved);
        assert!(state.is_deleted("R1", &[9; 10]));
        state.clear_message_tombstones(0);
        assert!(!state.is_deleted("R1", &[9; 10]));
    }

    #[test]
    fn a_removed_person_is_no_longer_found_by_user() {
        let mut state = State::new(ALICE);
        state.insert_person(Person {
            key: "P1".into(),
            user: "mimi://a.example/u/bob".into(),
            display_name: None,
            did: None,
            did_keys: Vec::new(),
            did_changed_at: None,
            clients: None,
            blocked: false,
            verified_scid: None,
            verified_at: None,
            first_seen: 0,
            ext: Ext::new(),
        });
        assert!(state.remove_person("P1").is_some());
        assert_eq!(state.person_of_user("mimi://a.example/u/bob"), None);
        assert!(state.remove_person("P1").is_none());
    }

    /// Bead mimid-2vcw: a hidden room is kept out until a message newer
    /// than every one it held; one delivered again is not newer.
    #[test]
    fn a_hidden_room_is_revealed_only_by_a_newer_message() {
        const ONE: &str = "mimi://a.example/r/one";
        const TWO: &str = "mimi://a.example/r/two";
        let mut state = State::new("mimi://a.example/u/bob".to_owned());
        state.hide_room("missing");
        assert!(state.hidden_rooms().is_empty());
        state.tombstones.insert(Tombstone::HiddenRoom {
            key: "k".to_owned(),
            uri: ONE.to_owned(),
            after: 500,
        });
        assert!(state.is_hidden(ONE) && state.is_forgotten(ONE));
        assert!(state.forgotten_rooms().is_empty(), "not a deleted room");
        assert!(!state.reveal_hidden_room(ONE, 499));
        assert!(!state.reveal_hidden_room(ONE, 500), "delivered again");
        assert!(!state.reveal_hidden_room(TWO, 501), "another room");
        assert!(state.is_hidden(ONE));
        assert!(state.reveal_hidden_room(ONE, 501));
        assert!(!state.is_hidden(ONE) && !state.is_forgotten(ONE));
    }

    /// Decisions mimid-1wgh.258, mimid-1wgh.259: a key is pending while
    /// an op of this device's for it is queued, or sent and not yet back;
    /// only the message that carried the last one sent ends the wait, and
    /// it returns the keys it settled.
    #[test]
    fn an_op_is_pending_until_the_echo_of_the_last_one() {
        use crate::self_state::codec::{Block, Contact, Op, SelfState};
        use crate::self_state::merge::Key;
        use crate::self_state::queue::QueuedSelfState;
        const DAVE: &str = "mimi://a.example/u/dave";
        let block = |blocked: bool| {
            SelfState::Ops(vec![Op::Block(Block {
                user: DAVE.to_owned(),
                blocked,
                base: None,
            })])
            .encode()
            .unwrap()
        };
        let name = |name: &str| {
            SelfState::Ops(vec![Op::Contact(Contact {
                user: DAVE.to_owned(),
                present: true,
                name: Some(name.to_owned()),
                base: None,
            })])
            .encode()
            .unwrap()
        };
        let blocked = Key::Block(DAVE.to_owned());
        let named = Key::Contact(DAVE.to_owned());
        let mut state = State::new("mimi://a.example/u/alice");
        assert!(!state.op_pending(&blocked));
        state
            .self_state_queue
            .push(QueuedSelfState::new(&block(false), false));
        assert!(state.op_pending(&blocked), "an unblock is pending too");
        assert!(!state.op_pending(&named), "per key");
        assert!(
            !state.op_pending(&Key::Block("mimi://a.example/u/erin".to_owned())),
            "per user"
        );

        // Sent: each waits for the message that carried its last op.
        state.self_state_queue.clear();
        let (one, two) = (
            mimi_content::MessageId([7; 32]),
            mimi_content::MessageId([8; 32]),
        );
        state.ops_sent(&block(true), &one);
        state.ops_sent(&name("X"), &one);
        state.ops_sent(&name("Y"), &two);
        assert!(state.op_pending(&blocked) && state.op_pending(&named));
        assert_eq!(state.ops_echoed(&mimi_content::MessageId([9; 32])), []);
        assert_eq!(
            state.ops_echoed(&one),
            std::slice::from_ref(&blocked),
            "X's is not last"
        );
        assert!(!state.op_pending(&blocked));
        assert!(state.op_pending(&named), "Y still on its way");
        assert_eq!(state.ops_echoed(&two), std::slice::from_ref(&named));
        assert!(state.unechoed_ops.is_empty());
    }
}
