//! User-level state shared among a user's own devices through the self
//! room (docs/design/self-room.md; bead mimid-7n7n.23).
//!
//! [`codec`] is the payload those devices exchange: the
//! `application/vnd.mimid.self-state+cbor` body part of §6.2. [`merge`]
//! is the rules of §5 that fold it into one device's registers, which the
//! store keeps in its database ([`crate::db::write_self_state`]).
//! [`receive`] takes the messages of the self room out of the record path
//! and merges them (§4.2, §6.3); [`apply`] applies what the merge took to
//! the records, as the user's own action would, without sending it back
//! (§5.3). [`queue`] takes this device's own changes to the self room
//! (§5.3, §6.2). [`own_leaves`] tells the user of a leaf of their own that
//! may not write under did:webvh (§8.1).
//! [`snapshot`] sends the whole table to a device that
//! joins, folds a second self room into the first, and has a device that
//! rejoins or is switched back on take another's (§4.3, §4.5, §5.4).
//! [`read_timer`] holds this device's reads and sends them together, and
//! only with `[self_room] share_reads` (§7.2). [`migrate`] sends what a
//! device held before it had a self room into its first one, and tells
//! the user of a contact name of theirs that another device's replaced
//! (§9).
//!
//! # Limitations
//!
//! - Read positions are shared only with `[self_room] share_reads`, off
//!   by default ([`read_timer`]; decision mimid-1wgh.226).

pub mod apply;
pub mod codec;
pub mod merge;
pub mod migrate;
pub mod own_leaves;
pub mod queue;
pub mod read_timer;
pub mod receive;
pub mod snapshot;
