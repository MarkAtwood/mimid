//! The room catalogue (docs/design/room-catalogue.md, bead mimid-7n7n.41):
//! every room the user has met, from the rooms they are in that are
//! discoverable, the room URIs in the messages they receive, and the
//! invites they declined or that lapsed.
//!
//! So far only the recognizer of room URIs in message text is built
//! ([`scan`], §3.2).
//!
//! # Limitations
//!
//! - See [`scan`].

pub mod scan;
