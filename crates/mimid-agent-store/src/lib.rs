//! The plaintext layer of mimid-agent, shared by its front ends
//! (docs/design/agent-frontends.md, epic mimid-1vul).
//!
//! mimid-agent-core holds the MLS keys and rooms; this crate holds what the
//! agent keeps in plaintext once a message is decrypted, in terms of no
//! one front end: the blob store of attachment content ([`blobs`]), the
//! retry policy of attachment fetches ([`retry`]), the identifiers every
//! front end shows a message under ([`convert`]), the agent's own notices
//! ([`notice`]), body types and safe file names ([`content`]), and what a
//! message keeps for an abuse report ([`report`]), and attachment links a
//! front end can hand any client ([`links`]). A room's history comes a
//! page at a time ([`history`]). Everything the database holds reads
//! back out of it for an operator looking at their own agent
//! ([`dump`]). mimid-agent-jmap's JMAP
//! Chat front end and mimid-agent-irc's IRC front end are built on it; it
//! depends on neither crate-jmap nor any IRC code.
//!
//! The store itself is [`Store`]: the agent, the records of [`record`] in
//! a [`State`], the blob store, and the change feed ([`feed`]).
//! [`Store::sync`] is the agent's only journal consumer ([`mod@sync`]): it
//! writes what the agent received into the records. Every action of the
//! user's is a `Store` method too ([`action`]): it makes the agent call
//! and writes the result into the records. Both record what they changed
//! ([`Change`]), and the next save publishes it: every registered front
//! end ([`Frontend`]) is handed the changes, shows them and brings what it
//! keeps in the records up to date, then the records are written to the
//! agent's own SQLite database ([`db`], [`Store::open_database`]), where a
//! sync's records and the agent's acknowledgement of them commit
//! together, and the changes
//! are logged under sequence numbers for any number of subscribers
//! ([`Store::subscribe`], [`Store::changes_since`]). So several front ends
//! can serve one store, each seeing what the others did. The loops that
//! run around a serving store (sync, expiry, KeyPackage top-up) are
//! [`runner`]'s, shared by the daemon and embedders; the sync loop tells
//! the user through one notice when the provider cannot be reached and
//! when it is back ([`reachability`]). Where each kind of notice goes is
//! [`notice`]'s: the notices about the account go into the system Chat
//! ([`record::SystemChat`]), a local Chat that is never an MLS room and
//! from which nothing is sent (bead mimid-7n7n.28). The `*mimid` service
//! commands, which IRC takes from its service nick and JMAP from a
//! Message the owner writes in the system Chat, are parsed and, where
//! they mean the same on both, run by [`service`] (bead mimid-7n7n.31).
//!
//! # Limitations
//!
//! - The change log is in memory and bounded ([`feed`]); a front end that
//!   falls behind it shows its state again from the records.
//! - [`record::Person::clients`], the count a front end reads as
//!   reachability, is a projection of MLS state refreshed by the sync
//!   and is no fresher than the last one: between a Commit elsewhere
//!   and that sync it is the count from before it. A room forgotten
//!   here moves no epoch, so its members keep their count until a sync
//!   that does move one.
//! - [`record::Person::blocked`] drops the sender's messages as they
//!   arrive ([`sync`]), counted in [`sync::SyncReport::blocked`] and
//!   listed nowhere. The MLS state still moves: the message is
//!   decrypted, applied and acknowledged, so the group is not wedged
//!   and the sender learns nothing. A drop publishes no change, so a
//!   front end cannot be told one happened, and the room is left
//!   joined, blocking being neither leaving nor anything MIMI can say
//!   (bead mimid-1wgh.155).
//! - The system Chat lives in this store alone: the user's other
//!   devices each keep their own, and a notice one device stores is not
//!   seen on another (draft-atwood-jmap-chat-00 §The System Chat: it is
//!   "never sent to another server").
//! - The system Chat's commands are the IRC service's less those that
//!   name an IRC object ([`service::IRC_ONLY`]), and `password add` is
//!   refused there ([`service`]).
//! - See each module for its own limits.

#![forbid(unsafe_code)]

pub mod action;
pub mod blobs;
mod change;
pub mod content;
pub mod convert;
pub mod credentials;
pub mod db;
pub mod dump;
pub mod edit;
pub mod expiry;
pub mod feed;
pub mod history;
pub mod links;
pub mod notice;
pub mod push;
pub mod push_crypto;
pub mod queued;
pub mod reachability;
pub mod record;
pub mod report;
pub mod retry;
pub mod runner;
pub mod self_state;
pub mod service;
mod state;
mod store;
pub mod sync;

pub use action::ActionError;
pub use change::Change;
pub use db::FileError;
pub use expiry::ExpiryError;
pub use feed::TooOld;
pub use history::{Direction, Page, Point};
pub use mimid_agent_core::AbuseType;
/// The agent's latency instruments, which `STATS a` reports (bead
/// mimid-604m.11).
pub use mimid_agent_core::latency;
pub use state::{RemovedRoom, State, accepted_at_of, reference_of};
pub use store::{Frontend, RecordCounts, Store};
pub use sync::{InvitePolicy, SyncError, SyncReport};
