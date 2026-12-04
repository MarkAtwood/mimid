//! The merge rules of the self-state registers (docs/design/self-room.md
//! §5; decisions mimid-1wgh.232, mimid-1wgh.233, mimid-1wgh.239), over
//! values: [`SelfStateTable`] holds one entry per key and the eviction
//! watermark, and is changed only by [`SelfStateTable::apply_ops`],
//! [`SelfStateTable::apply_snapshot`] and
//! [`SelfStateTable::discard_before_horizon`]. All of it is INVENTED, NOT
//! FROM SPEC.
//!
//! - Every entry has a [`Version`], `(accepted_at, MessageId)` of the
//!   message that carried its op, compared in that order (§5.1).
//! - `block/<user>` and `contact/<user>` are last-writer-wins registers.
//!   Unblocking (`blocked` false) and forgetting (`present` false) are
//!   tombstones: values kept like any other, so that an older `true` in
//!   a snapshot cannot undo them (§5.2).
//! - `read/<room>` holds the furthest message read in the room, by that
//!   message's `(accepted_at, MessageId)`; it never moves back (§5.2).
//! - An op of a kind this version does not know is kept by its exact
//!   bytes, with the newest version that carried it (§5.5).
//! - At most [`MAX_SELF_STATE_ENTRIES`] entries; past that the oldest
//!   tombstone goes, and the eviction watermark keeps the newest version
//!   evicted. A change at or below the watermark for a block or contact
//!   key with no entry is ignored (§5.4; decision mimid-1wgh.239).
//!
//! Whatever order the same ops and snapshot entries arrive in, and however
//! often, the table ends the same, short of the cap: every register's
//! winner is the maximum of a total order (decision mimid-1wgh.242), and
//! an Ops message is first cut to its last op per key.
//!
//! The table remembers which keys changed since [`SelfStateTable::written`]
//! was last called, so that [`crate::db::write_self_state`] writes only
//! those, in the caller's transaction.
//!
//! # Limitations
//!
//! - Once the cap evicts, or refuses a new key because every entry is
//!   live ([`Merged::refused_full`]), the order of arrival can matter
//!   again: that is the cost of a bound.
//! - [`SelfStateTable::apply_snapshot`] does not take a snapshot's
//!   watermark: taking it while later messages of the same snapshot are
//!   on their way would drop their entries. The receiver takes it with
//!   [`SelfStateTable::adopt_watermark`] once the message that carries it,
//!   a snapshot's last, is merged ([`super::snapshot`]; decision
//!   mimid-1wgh.242 item 7).
//! - Nothing here changes a Person or a ReadPosition, sends anything or
//!   checks where an op came from: applying a merged entry to the store
//!   is step 7's, and only the self room's own leaves may supply ops
//!   (§6.3).
//! - A version is trusted as the hub gave it: a far-future `accepted_at`
//!   from one of the user's own devices wins until a later one. That
//!   `accepted_at` does not go back is a hub property (bug mimid-7n7n.35).

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};

use mimid_agent_core::uri::normalized_uri;

use super::codec::{Op, Snapshot, Version, VersionedEntry};

/// The most entries a device keeps (§5.4; INVENTED, decision
/// mimid-1wgh.233).
pub const MAX_SELF_STATE_ENTRIES: usize = 100_000;

/// What `TOMBSTONE_HORIZON` adds to the provider's `messageRetention`, in
/// milliseconds: 7 days (§5.4; INVENTED, decision mimid-1wgh.233).
pub const TOMBSTONE_HORIZON_GRACE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// A register's key (§5.2). User and room URIs are in the RFC 3986 normal
/// form [`normalized_uri`] gives, as `State::is_blocked` compares users.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Key {
    /// `block/<user URI>`.
    Block(String),
    /// `contact/<user URI>`.
    Contact(String),
    /// `read/<room URI>`.
    Read(String),
    /// An op of a kind this version does not know, keyed by its exact
    /// bytes (§5.5).
    Unknown {
        /// The op's kind.
        kind: u64,
        /// The op's exact encoding.
        raw: Vec<u8>,
    },
}

impl Key {
    /// The key `op` writes.
    #[must_use]
    pub fn of(op: &Op) -> Self {
        match op {
            Op::Block(b) => Self::Block(normalized_uri(&b.user).into_owned()),
            Op::Contact(c) => Self::Contact(normalized_uri(&c.user).into_owned()),
            Op::Read(r) => Self::Read(normalized_uri(&r.room).into_owned()),
            Op::Unknown(u) => Self::Unknown {
                kind: u.kind(),
                raw: u.as_bytes().to_vec(),
            },
        }
    }

    /// The op kind of the key's entries (§6.2).
    #[must_use]
    pub fn kind(&self) -> u64 {
        match self {
            Self::Block(_) => 0,
            Self::Contact(_) => 1,
            Self::Read(_) => 2,
            Self::Unknown { kind, .. } => *kind,
        }
    }

    /// The key as octets: the normalized URI, or the unknown op's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Block(s) | Self::Contact(s) | Self::Read(s) => s.as_bytes(),
            Self::Unknown { raw, .. } => raw,
        }
    }

    /// The key as §5.2 writes it, `block/<user>`, `contact/<user>` or
    /// `read/<room>`; `None` for an unknown op's key, which this device
    /// never writes.
    #[must_use]
    pub fn name(&self) -> Option<String> {
        match self {
            Self::Block(user) => Some(format!("block/{user}")),
            Self::Contact(user) => Some(format!("contact/{user}")),
            Self::Read(room) => Some(format!("read/{room}")),
            Self::Unknown { .. } => None,
        }
    }

    /// The key [`Key::name`] wrote as `name`, its URI normalized; `None`
    /// for any other text.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        let (kind, uri) = name.split_once('/')?;
        let uri = normalized_uri(uri).into_owned();
        match kind {
            "block" => Some(Self::Block(uri)),
            "contact" => Some(Self::Contact(uri)),
            "read" => Some(Self::Read(uri)),
            _ => None,
        }
    }

    /// Whether an entry under this key can be a tombstone, and so be
    /// evicted and guarded by the watermark (decision mimid-1wgh.242).
    fn holds_tombstones(&self) -> bool {
        matches!(self, Self::Block(_) | Self::Contact(_))
    }
}

/// Whether `entry` is a tombstone: an unblock or a forget (§5.2).
#[must_use]
pub fn is_tombstone(entry: &VersionedEntry) -> bool {
    match &entry.entry {
        Op::Block(b) => !b.blocked,
        Op::Contact(c) => !c.present,
        Op::Read(_) | Op::Unknown(_) => false,
    }
}

/// Whether `new` beats `old` under the same key: the total order whose
/// maximum each register keeps (§5.2; decision mimid-1wgh.242).
///
/// - Block and contact: the newer version; on the same version, which only
///   one message can carry, the greater value (`true` over `false`,
///   present over absent, then the name).
/// - Read: the read message's `(accepted_at, MessageId)`; on the same
///   message, the earlier `read_at`, since the first read starts a
///   burn-on-read clock (decision mimid-1wgh.225); then the newer version.
/// - Unknown: the newer version (the bytes are the key, so equal).
fn beats(new: &VersionedEntry, old: &VersionedEntry) -> bool {
    let order = match (&new.entry, &old.entry) {
        (Op::Block(n), Op::Block(o)) => (new.version(), n.blocked).cmp(&(old.version(), o.blocked)),
        (Op::Contact(n), Op::Contact(o)) => {
            (new.version(), n.present, &n.name).cmp(&(old.version(), o.present, &o.name))
        }
        (Op::Read(n), Op::Read(o)) => (
            n.accepted_at,
            n.message_id,
            Reverse(n.read_at),
            new.version(),
        )
            .cmp(&(
                o.accepted_at,
                o.message_id,
                Reverse(o.read_at),
                old.version(),
            )),
        _ => new.version().cmp(&old.version()),
    };
    order == Ordering::Greater
}

/// What a merge did, for the caller to apply to the store (step 7) and to
/// count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[must_use]
pub struct Merged {
    /// The entries that won their key, in the order applied. An entry that
    /// a later one in the same call beat is listed too.
    pub applied: Vec<VersionedEntry>,
    /// Entries not newer than the one their key holds.
    pub stale: usize,
    /// Entries for a block or contact key with no entry, at or below the
    /// eviction watermark (decision mimid-1wgh.239).
    pub below_watermark: usize,
    /// New keys refused because the table is full and holds no tombstone
    /// to evict (decision mimid-1wgh.242).
    pub refused_full: usize,
    /// Tombstones evicted to make room.
    pub evicted: usize,
}

/// The self-state registers of one device (see the module documentation).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelfStateTable {
    entries: BTreeMap<Key, VersionedEntry>,
    /// The tombstones among `entries`, oldest first, for eviction.
    tombstones: BTreeSet<(Version, Key)>,
    /// The newest version among evicted tombstones (decision
    /// mimid-1wgh.239).
    watermark: Option<Version>,
    /// Keys changed since [`SelfStateTable::written`].
    changed: BTreeSet<Key>,
    /// Whether the watermark changed since [`SelfStateTable::written`].
    watermark_changed: bool,
}

/// Why stored entries do not make a table.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TableError {
    /// Two entries have the same key.
    #[error("two entries for one key")]
    DuplicateKey,
    /// More than [`MAX_SELF_STATE_ENTRIES`] entries.
    #[error("{count} entries; at most {MAX_SELF_STATE_ENTRIES} are allowed")]
    TooManyEntries {
        /// Number found.
        count: usize,
    },
}

impl SelfStateTable {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A table of stored `entries` and `watermark`, as
    /// [`crate::db::Database::load_self_state`] read them; nothing in it
    /// is marked changed.
    ///
    /// # Errors
    ///
    /// [`TableError`] if two entries share a key or there are more than
    /// [`MAX_SELF_STATE_ENTRIES`].
    pub fn from_stored(
        entries: impl IntoIterator<Item = VersionedEntry>,
        watermark: Option<Version>,
    ) -> Result<Self, TableError> {
        let mut table = Self {
            watermark,
            ..Self::default()
        };
        for entry in entries {
            if table.entries.len() == MAX_SELF_STATE_ENTRIES {
                return Err(TableError::TooManyEntries {
                    count: MAX_SELF_STATE_ENTRIES + 1,
                });
            }
            let key = Key::of(&entry.entry);
            if table.entries.contains_key(&key) {
                return Err(TableError::DuplicateKey);
            }
            table.insert(key, entry);
        }
        table.changed.clear();
        Ok(table)
    }

    /// The entry under `key`.
    #[must_use]
    pub fn get(&self, key: &Key) -> Option<&VersionedEntry> {
        self.entries.get(key)
    }

    /// Every entry, by key: what a snapshot of this device carries.
    pub fn entries(&self) -> impl Iterator<Item = (&Key, &VersionedEntry)> {
        self.entries.iter()
    }

    /// How many entries the table holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table holds no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The eviction watermark (decision mimid-1wgh.239).
    #[must_use]
    pub fn watermark(&self) -> Option<Version> {
        self.watermark
    }

    /// The keys changed since [`SelfStateTable::written`], and whether the
    /// watermark did.
    #[must_use]
    pub fn changes(&self) -> (&BTreeSet<Key>, bool) {
        (&self.changed, self.watermark_changed)
    }

    /// Forgets the changes, once the transaction that wrote them
    /// ([`crate::db::write_self_state`]) has committed.
    pub fn written(&mut self) {
        self.changed.clear();
        self.watermark_changed = false;
    }

    /// Merges the ops of one Ops message, all versioned by `version`, the
    /// carrying message's (§5.1). Of several ops for one key, the last in
    /// the message is the one the sender kept, and the only one merged.
    pub fn apply_ops(&mut self, version: Version, ops: &[Op]) -> Merged {
        let mut last: BTreeMap<Key, &Op> = BTreeMap::new();
        let mut order = Vec::new();
        for op in ops {
            let key = Key::of(op);
            if last.insert(key.clone(), op).is_none() {
                order.push(key);
            }
        }
        let mut merged = Merged::default();
        for key in order {
            let entry = VersionedEntry {
                accepted_at: version.accepted_at,
                message_id: version.message_id,
                entry: last[&key].clone(),
            };
            self.merge(key, entry, &mut merged);
        }
        merged
    }

    /// Merges a snapshot's entries, each by its own version. Its
    /// watermark is not taken here (decision mimid-1wgh.242 item 7);
    /// [`SelfStateTable::adopt_watermark`] takes it.
    pub fn apply_snapshot(&mut self, snapshot: &Snapshot) -> Merged {
        let mut merged = Merged::default();
        for entry in &snapshot.entries {
            self.merge(Key::of(&entry.entry), entry.clone(), &mut merged);
        }
        merged
    }

    /// On a rejoin after a gap past the provider's `messageRetention`
    /// (binary-live-stream.md §6.6), discards every entry whose
    /// `accepted_at` is older than `now_ms` minus `TOMBSTONE_HORIZON`, and
    /// clears the watermark, so that the next snapshot is taken whole
    /// (§5.4; decisions mimid-1wgh.233, mimid-1wgh.242). Returns how many
    /// entries went. With `message_retention_s` `None` the provider keeps
    /// every message, no gap forces a rejoin, and nothing is discarded
    /// (§11 item 7).
    pub fn discard_before_horizon(
        &mut self,
        now_ms: u64,
        message_retention_s: Option<u64>,
    ) -> usize {
        let Some(horizon) = tombstone_horizon_ms(message_retention_s) else {
            return 0;
        };
        let cutoff = now_ms.saturating_sub(horizon);
        let old: Vec<Key> = self
            .entries
            .iter()
            .filter(|(_, e)| e.accepted_at < cutoff)
            .map(|(k, _)| k.clone())
            .collect();
        for key in &old {
            self.remove(key);
        }
        if self.watermark.take().is_some() {
            self.watermark_changed = true;
        }
        old.len()
    }

    /// Takes another device's eviction watermark: the table's becomes the
    /// greater of the two (decision mimid-1wgh.239). Entries the table
    /// holds stay, whatever their version; from now on a block or contact
    /// entry for a key with no entry, at or below it, is ignored. Call it
    /// only once the snapshot that carried `watermark` is merged whole
    /// ([`super::snapshot`]).
    pub fn adopt_watermark(&mut self, watermark: Version) {
        self.raise_watermark(watermark);
    }

    fn merge(&mut self, key: Key, entry: VersionedEntry, merged: &mut Merged) {
        if let Some(old) = self.entries.get(&key) {
            if beats(&entry, old) {
                self.remove(&key);
                self.insert(key, entry.clone());
                merged.applied.push(entry);
            } else {
                merged.stale += 1;
            }
            return;
        }
        if key.holds_tombstones() && self.watermark.is_some_and(|w| entry.version() <= w) {
            merged.below_watermark += 1;
            return;
        }
        if self.entries.len() >= MAX_SELF_STATE_ENTRIES {
            let oldest = self.tombstones.first().cloned();
            match oldest {
                // The new entry is a tombstone older than every kept one:
                // it is the one to evict. Its effect still applies.
                Some((v, _)) if is_tombstone(&entry) && entry.version() < v => {
                    self.raise_watermark(entry.version());
                    merged.applied.push(entry);
                    merged.evicted += 1;
                    return;
                }
                Some((_, oldest)) => {
                    let version = self.entries[&oldest].version();
                    self.remove(&oldest);
                    self.raise_watermark(version);
                    merged.evicted += 1;
                }
                None if is_tombstone(&entry) => {
                    self.raise_watermark(entry.version());
                    merged.applied.push(entry);
                    merged.evicted += 1;
                    return;
                }
                None => {
                    merged.refused_full += 1;
                    return;
                }
            }
        }
        self.insert(key, entry.clone());
        merged.applied.push(entry);
    }

    fn raise_watermark(&mut self, version: Version) {
        if self.watermark.is_none_or(|w| version > w) {
            self.watermark = Some(version);
            self.watermark_changed = true;
        }
    }

    fn insert(&mut self, key: Key, entry: VersionedEntry) {
        if is_tombstone(&entry) {
            self.tombstones.insert((entry.version(), key.clone()));
        }
        self.changed.insert(key.clone());
        self.entries.insert(key, entry);
    }

    fn remove(&mut self, key: &Key) {
        if let Some(old) = self.entries.remove(key) {
            self.tombstones.remove(&(old.version(), key.clone()));
            self.changed.insert(key.clone());
        }
    }
}

/// `TOMBSTONE_HORIZON` in milliseconds: `messageRetention` plus
/// [`TOMBSTONE_HORIZON_GRACE_MS`], or `None` without a `messageRetention`
/// (§5.4, §11 item 7; decision mimid-1wgh.233).
#[must_use]
pub fn tombstone_horizon_ms(message_retention_s: Option<u64>) -> Option<u64> {
    message_retention_s.map(|s| {
        s.saturating_mul(1000)
            .saturating_add(TOMBSTONE_HORIZON_GRACE_MS)
    })
}

#[cfg(test)]
#[path = "merge_tests.rs"]
mod tests;
