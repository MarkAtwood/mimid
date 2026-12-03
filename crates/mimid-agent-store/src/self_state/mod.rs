//! User-level state shared among a user's own devices through the self
//! room (docs/design/self-room.md; bead mimid-7n7n.23).
//!
//! [`codec`] is the payload those devices exchange: the
//! `application/vnd.mimid.self-state+cbor` body part of §6.2. [`merge`]
//! is the rules of §5 that fold it into one device's registers, which the
//! store keeps in its database ([`crate::db::write_self_state`]).
//!
//! # Limitations
//!
//! - Only the codec, the merge and its table exist so far. Applying a
//!   merged entry to the store's records, the room and its lifecycle are
//!   later steps of the plan in bead mimid-7n7n.23; nothing calls the
//!   merge yet.

pub mod codec;
pub mod merge;
