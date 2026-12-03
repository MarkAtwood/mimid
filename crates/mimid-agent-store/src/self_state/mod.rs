//! User-level state shared among a user's own devices through the self
//! room (docs/design/self-room.md; bead mimid-7n7n.23).
//!
//! [`codec`] is the payload those devices exchange: the
//! `application/vnd.mimid.self-state+cbor` body part of §6.2. [`merge`]
//! is the rules of §5 that fold it into one device's registers, which the
//! store keeps in its database ([`crate::db::write_self_state`]).
//! [`receive`] takes the messages of the self room out of the record path
//! and merges them (§4.2, §6.3).
//!
//! # Limitations
//!
//! - A merged entry changes only the table: applying it to the store's
//!   records, and sending ops, are plan step 7 (bead mimid-7n7n.23.7);
//!   snapshots and two self rooms are step 8.

pub mod codec;
pub mod merge;
pub mod receive;
