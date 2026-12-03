//! User-level state shared among a user's own devices through the self
//! room (docs/design/self-room.md; bead mimid-7n7n.23).
//!
//! [`codec`] is the payload those devices exchange: the
//! `application/vnd.mimid.self-state+cbor` body part of §6.2.
//!
//! # Limitations
//!
//! - Only the codec exists so far. The merge rules of §5, the table they
//!   keep, the room and its lifecycle are later steps of the plan in bead
//!   mimid-7n7n.23.

pub mod codec;
