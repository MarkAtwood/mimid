//! Migration: what a device held before it had a self room, sent into its
//! first one (docs/design/self-room.md §9; bead mimid-7n7n.23.11). All of
//! it is INVENTED, NOT FROM SPEC (decisions mimid-1wgh.238,
//! mimid-1wgh.255, mimid-1wgh.256).
//!
//! - **What.** The positive entries only ([`migration_ops`]): a `Block`
//!   true for every blocked person and for every user whose block outlived
//!   a forget ([`crate::State::forgotten_blocks`]; decision
//!   mimid-1wgh.251); a `Contact` present for every person record with a
//!   display name, with that name; and, with `[self_room] share_reads`,
//!   a `Read` for each room's furthest read position. Never an unblock, a
//!   forget or a nameless contact, so that nothing a device sends can
//!   undo a block or erase a name another device gave (decision
//!   mimid-1wgh.255 item 1).
//! - **When.** At the first sync round with `[self_room] enabled` on and
//!   a self room (`Agent::self_room`), whether this device made it,
//!   joined it, or was in it while the option was off: right after the
//!   round's own-rooms pass and before it applies anything that came, so
//!   that no snapshot from another device has changed the records
//!   first. The ops go into the self-state queue as `Ops` messages
//!   ([`super::queue`]), and take the version of the message that
//!   carries them: newer than every entry the other devices hold, so
//!   under last-writer-wins they hold whichever order the hub gives them
//!   and another device's snapshot (decision mimid-1wgh.255 item 3).
//! - **Once.** [`Migration::done`] is set with the queue, and both are
//!   written by the round's one save: a crash before it migrates again,
//!   and none after it does.
//! - **Names that lost.** Where two devices named a contact differently,
//!   the last to migrate wins, and the device whose name lost raises one
//!   account-level notice saying which name replaced which
//!   ([`crate::notice::name_replaced_notice`]; decision mimid-1wgh.256).
//!   A device knows its own migration messages by their MessageIds, kept
//!   until each migrated name's own echo is merged; the first later
//!   contact entry for that user from another message decides.
//!
//! # Limitations
//!
//! - A contact without a display name is not sent: the other devices make
//!   it when they next see that user, as any sender (decision
//!   mimid-1wgh.255 item 1).
//! - If the hub accepts another device's snapshot before this device's
//!   migration message, the snapshot's older entries are applied here
//!   first and this device's own echo puts them back when it comes: for
//!   that moment a migrated contact name may show the older entry. A
//!   migrated block is not lifted so: an unblock is held while this
//!   device's block has not come back ([`crate::State::block_pending`];
//!   decision mimid-1wgh.258).
//! - A migrated name that no other device's entry ever meets is kept; a
//!   rename made on another device much later, while this device still
//!   shows that name, then raises the notice.

use std::collections::{BTreeMap, BTreeSet};

use mimid_agent_core::Agent;
use mimid_agent_core::uri::normalized_uri;
use serde::{Deserialize, Serialize};

use super::codec::{Block, Contact, MAX_OPS_PER_MESSAGE, Op, Read, SelfState, Version};
use super::queue::{QueuedSelfState, read_op};
use super::snapshot::snapshot_budget;
use crate::change::Change;
use crate::record::NoticeKind;
use crate::state::State;
use crate::store::Store;
use crate::sync::now_ms;

/// This device's migration, kept with the records (meta row
/// `selfRoomMigration`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Migration {
    /// This device has queued its migration.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub done: bool,
    /// The MessageIds, in lowercase hex, of this device's migration
    /// messages, kept while a migrated name waits for its echo.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub sent: BTreeSet<String>,
    /// The names this device migrated, by normalized user URI, until
    /// another device's entry for that contact settles whether they lost.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub names: BTreeMap<String, MigratedName>,
}

/// A name this device migrated (decision mimid-1wgh.256).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MigratedName {
    /// The name.
    pub name: String,
    /// This device's own migration message for it has been merged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub echoed: bool,
}

/// A migrated name that lost: `user`'s name `replaced` gave way to `by`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NameLost {
    user: String,
    replaced: String,
    by: String,
}

/// The positive entries of `state` (module documentation): blocks, named
/// contacts and, if `reads`, each room's furthest read, read at its
/// position's time or `now`. None names `state.user`.
#[must_use]
pub fn migration_ops(state: &State, reads: bool, now: u64) -> Vec<Op> {
    let me = normalized_uri(&state.user).into_owned();
    let mut blocked: BTreeSet<String> = state
        .forgotten_blocks
        .iter()
        .map(|user| normalized_uri(user).into_owned())
        .collect();
    let mut ops = Vec::new();
    for person in state.people.values() {
        let user = normalized_uri(&person.user).into_owned();
        if user == me {
            continue;
        }
        if person.blocked {
            blocked.insert(user.clone());
        }
        if let Some(name) = &person.display_name {
            ops.push(Op::Contact(Contact {
                user,
                present: true,
                name: Some(name.clone()),
            }));
        }
    }
    blocked.remove(&me);
    let blocks = blocked.into_iter().map(|user| {
        Op::Block(Block {
            user,
            blocked: true,
        })
    });
    let mut ops: Vec<Op> = blocks.chain(ops).collect();
    if reads {
        let mut furthest: BTreeMap<String, Read> = BTreeMap::new();
        for position in state.read_positions.values() {
            let Some(read) = read_op(state, position, position.at.unwrap_or(now)) else {
                continue;
            };
            let room = normalized_uri(&read.room).into_owned();
            let further = furthest.get(&room).is_none_or(|held| {
                (read.accepted_at, read.message_id.0) > (held.accepted_at, held.message_id.0)
            });
            if further {
                furthest.insert(room, read);
            }
        }
        ops.extend(furthest.into_values().map(Op::Read));
    }
    ops
}

/// `ops` as encoded `Ops` messages, in order, each at most
/// [`MAX_OPS_PER_MESSAGE`] ops and about `budget` octets (an op larger
/// than `budget` goes alone), and the ops that could not be encoded even
/// alone (a display name over [`super::codec::MAX_DISPLAY_NAME_BYTES`]),
/// which stay on this device.
#[must_use]
pub fn migration_messages(ops: Vec<Op>, budget: usize) -> (Vec<Vec<u8>>, Vec<Op>) {
    let mut chunks: Vec<Vec<Op>> = Vec::new();
    let mut current: Vec<Op> = Vec::new();
    let mut size = 0usize;
    let mut skipped = Vec::new();
    for op in ops {
        let Ok(alone) = SelfState::Ops(vec![op.clone()]).encode() else {
            skipped.push(op);
            continue;
        };
        if !current.is_empty()
            && (current.len() == MAX_OPS_PER_MESSAGE || size + alone.len() > budget)
        {
            chunks.push(std::mem::take(&mut current));
            size = 0;
        }
        size += alone.len();
        current.push(op);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    let mut messages = Vec::with_capacity(chunks.len());
    for ops in chunks {
        match SelfState::Ops(ops.clone()).encode() {
            Ok(body) => messages.push(body),
            // Each op encoded alone and the message is within the
            // budget; only a broken invariant reaches here.
            Err(_) => skipped.extend(ops),
        }
    }
    (messages, skipped)
}

impl Store {
    /// Queues this device's migration if it is due (module
    /// documentation): `[self_room] enabled` is on, the agent is in a
    /// self room, and this device has not migrated. Called by the sync
    /// round right after its own-rooms pass, before it applies anything.
    pub(crate) fn migrate_to_self_room(&self, agent: &Agent) {
        if !agent.self_room_enabled() || agent.self_room().is_none() {
            return;
        }
        if self.state().self_room_migration.done {
            return;
        }
        let budget = snapshot_budget(agent.max_mls_object_size());
        let reads = self.share_reads();
        let mut state = self.state();
        let ops = migration_ops(&state, reads, now_ms());
        let count = ops.len();
        let (messages, skipped) = migration_messages(ops, budget);
        let left: BTreeSet<String> = skipped
            .iter()
            .filter_map(|op| match op {
                Op::Contact(contact) => Some(contact.user.clone()),
                _ => None,
            })
            .collect();
        let names: BTreeMap<String, MigratedName> = state
            .people
            .values()
            .filter_map(|person| {
                let user = normalized_uri(&person.user).into_owned();
                let name = person.display_name.clone()?;
                (!left.contains(&user) && user != normalized_uri(&state.user)).then_some((
                    user,
                    MigratedName {
                        name,
                        echoed: false,
                    },
                ))
            })
            .collect();
        let sent = messages.len();
        for body in messages {
            state.self_state_queue.push(QueuedSelfState {
                body: crate::blobs::hex(&body),
                migration: true,
            });
        }
        state.self_room_migration = Migration {
            done: true,
            sent: BTreeSet::new(),
            names,
        };
        drop(state);
        if !skipped.is_empty() {
            tracing::warn!(
                name: "self_state_migration_entry_skipped",
                skipped = skipped.len(),
                "entries too large to send stay on this device"
            );
        }
        tracing::info!(
            name: "self_state_migrated",
            entries = count - skipped.len(),
            messages = sent,
            "queued this device's blocks and contact names for the self room"
        );
    }

    /// A migration message of this device's went to the agent's outbox
    /// as `message_id`: its echo is known by it while a migrated name
    /// waits for one.
    pub(crate) fn migration_sent(&self, message_id: &mimi_content::MessageId) {
        let mut state = self.state();
        let migration = &mut state.self_room_migration;
        if migration.names.values().any(|n| !n.echoed) {
            migration.sent.insert(crate::blobs::hex(&message_id.0));
        }
    }

    /// A contact entry of version `version` won the merge and is about to
    /// be applied: whether it settles a name this device migrated, and
    /// whether that name lost (decision mimid-1wgh.256).
    pub(crate) fn contact_merged(&self, contact: &Contact, version: Version) -> Option<NameLost> {
        let user = normalized_uri(&contact.user).into_owned();
        let mut guard = self.state();
        let state = &mut *guard;
        let migration = &mut state.self_room_migration;
        let pending = migration.names.get_mut(&user)?;
        if migration
            .sent
            .contains(&crate::blobs::hex(&version.message_id.0))
        {
            pending.echoed = true;
            if migration.names.values().all(|n| n.echoed) {
                migration.sent.clear();
            }
            return None;
        }
        // Older than this device's own echo in hub order: it loses to it.
        if !pending.echoed {
            return None;
        }
        let migrated = migration.names.remove(&user)?;
        if migration.names.values().all(|n| n.echoed) {
            migration.sent.clear();
        }
        let shown = state
            .people
            .values()
            .find(|p| normalized_uri(&p.user) == user)
            .and_then(|p| p.display_name.as_deref());
        match &contact.name {
            Some(by)
                if contact.present && *by != migrated.name && shown == Some(&migrated.name) =>
            {
                Some(NameLost {
                    user,
                    replaced: migrated.name,
                    by: by.clone(),
                })
            }
            _ => None,
        }
    }

    /// Stores the notice that a migrated name lost.
    pub(crate) fn name_lost_notice(&self, lost: NameLost) {
        let NameLost { user, replaced, by } = lost;
        tracing::info!(
            name: "self_state_name_replaced",
            "a contact name given on this device was replaced by another device's"
        );
        let mut changes: Vec<Change> = Vec::new();
        let reference = crate::notice::name_replaced_notice_ref(&user, &replaced, &by);
        let text = crate::notice::name_replaced_notice(&user, &replaced, &by);
        self.store_account_notice(
            None,
            &user,
            reference,
            NoticeKind::NameReplaced {
                user: user.clone(),
                replaced,
                by,
            },
            &mut changes,
            |_| text,
        );
        self.record(changes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{Person, ReadPosition};

    const ME: &str = "mimi://a.example/u/alice";

    fn person(key: &str, user: &str, name: Option<&str>, blocked: bool) -> Person {
        serde_json::from_value(serde_json::json!({
            "key": key,
            "user": user,
            "displayName": name,
            "firstSeen": 1,
            "blocked": blocked,
        }))
        .unwrap()
    }

    fn state(people: &[Person]) -> State {
        let mut state = State::new(ME);
        for p in people {
            state.people.insert(p.key.clone(), p.clone());
        }
        state.reindex();
        state
    }

    /// §9: only positive entries; a nameless contact is not sent
    /// (decision mimid-1wgh.255 item 1); a forgotten block is.
    #[test]
    fn only_positive_entries_migrate() {
        let mut s = state(&[
            person("1", "mimi://a.example/u/bob", Some("Bob"), false),
            person("2", "mimi://a.example/u/carol", None, true),
            person("3", "mimi://a.example/u/dave", None, false),
            person("4", "mimi://a.example/u/erin", Some("Erin"), true),
            person("5", ME, Some("me"), true),
        ]);
        s.forgotten_blocks.insert("mimi://a.example/u/frank".into());
        let ops = migration_ops(&s, true, 9);
        let block = |u: &str| {
            Op::Block(Block {
                user: u.into(),
                blocked: true,
            })
        };
        let contact = |u: &str, n: &str| {
            Op::Contact(Contact {
                user: u.into(),
                present: true,
                name: Some(n.into()),
            })
        };
        assert_eq!(
            ops,
            [
                block("mimi://a.example/u/carol"),
                block("mimi://a.example/u/erin"),
                block("mimi://a.example/u/frank"),
                contact("mimi://a.example/u/bob", "Bob"),
                contact("mimi://a.example/u/erin", "Erin"),
            ]
        );
        assert!(ops.iter().all(|op| match op {
            Op::Block(b) => b.blocked,
            Op::Contact(c) => c.present && c.name.is_some(),
            _ => false,
        }));
    }

    #[test]
    fn nothing_to_migrate_is_no_message() {
        let (messages, skipped) = migration_messages(migration_ops(&state(&[]), true, 0), 1024);
        assert!(messages.is_empty());
        assert!(skipped.is_empty());
    }

    /// A read without a room record names nothing and is not sent; with
    /// reads off none is.
    #[test]
    fn reads_only_with_share_reads() {
        let mut s = state(&[]);
        s.read_positions.insert(
            "p".into(),
            ReadPosition {
                key: "p".into(),
                room: "R".into(),
                message: Some("m".into()),
                at: Some(3),
                ext: BTreeMap::new(),
            },
        );
        assert!(migration_ops(&s, false, 0).is_empty());
        assert!(migration_ops(&s, true, 0).is_empty(), "no room record");
    }

    /// Messages are cut at the op count and the budget; a name too long
    /// to encode stays here.
    #[test]
    fn messages_are_cut_and_oversized_names_stay() {
        let ops: Vec<Op> = (0..MAX_OPS_PER_MESSAGE + 1)
            .map(|n| {
                Op::Block(Block {
                    user: format!("mimi://a.example/u/{n:05}"),
                    blocked: true,
                })
            })
            .chain([Op::Contact(Contact {
                user: "mimi://a.example/u/long".into(),
                present: true,
                name: Some("x".repeat(super::super::codec::MAX_DISPLAY_NAME_BYTES + 1)),
            })])
            .collect();
        let (messages, skipped) = migration_messages(ops, usize::MAX);
        assert_eq!(messages.len(), 2);
        assert_eq!(skipped.len(), 1);
        let count = |body: &[u8]| match SelfState::decode(body).unwrap() {
            SelfState::Ops(ops) => ops.len(),
            SelfState::Snapshot(_) => panic!("a snapshot"),
        };
        assert_eq!(count(&messages[0]), MAX_OPS_PER_MESSAGE);
        assert_eq!(count(&messages[1]), 1);
        let (small, _) = migration_messages(
            (0..10)
                .map(|n| {
                    Op::Block(Block {
                        user: format!("mimi://a.example/u/{n:05}"),
                        blocked: true,
                    })
                })
                .collect(),
            1,
        );
        assert_eq!(small.len(), 10, "each op over the budget goes alone");
    }
}
