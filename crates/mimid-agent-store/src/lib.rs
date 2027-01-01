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
//! front end can hand any client ([`links`]), and the rooms the user has
//! met, strictly append-only ([`catalogue`]). A room's history comes a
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
//! [`runner`]'s, shared by the daemon and embedders. The sync loop
//! publishes each round it finishes ([`Store::sync_rounds`]), and tells
//! the user through one notice when the provider cannot be reached and
//! when it is back ([`reachability`]). Where each kind of notice goes is
//! [`notice`]'s: the notices about the account go into the system Chat
//! ([`record::SystemChat`]), a local Chat that is never an MLS room and
//! from which nothing is sent (bead mimid-7n7n.28). The `*mimid` service
//! commands, which IRC takes from its service nick and JMAP from a
//! Message the owner writes in the system Chat, are parsed and, where
//! they mean the same on both, run by [`service`] (bead mimid-7n7n.31).
//! The operator's user-management commands are on the same path, through
//! the daemon's handler ([`operator`]; bead mimid-9pkw).
//!
//! For a front end in a process of its own
//! (docs/design/agent-frontend-protocol.md): what a front end calls is
//! two traits, [`api::StoreApi`] and [`api::Authenticator`], which
//! [`Store`] and [`credentials::Credentials`] implement; the records go
//! out through [`projection`], without `ext` and without the self room;
//! each start of the store has its own boot id ([`Store::boot`]), so a
//! subscriber can tell a restart ([`Store::resume`]); and `*mimid`
//! commands sent over the socket run through
//! [`service::run_for_socket`].
//!
//! # Limitations
//!
//! - A user may read a blob by its id ([`Store::may_read_blob`]) if a
//!   message of theirs or a front end's `ext` names it, or they uploaded
//!   it within the hour. Uploads are recorded in the user's `uploads`
//!   rows and loaded when the store opens, so a restart keeps them until
//!   their hour is up (bead mimid-hehk.323).
//! - An attachment sent again before its earlier upload expires is sent
//!   as that upload's ExternalPart, with no second `Upload`, and a
//!   received ExternalPart whose ciphertext hash was fetched before is
//!   opened from the plaintext blob, with no second `FetchAsset` (bead
//!   mimid-1wgh.177.1.45). The indexes hold the attachments' key
//!   material and are not in [`dump::PLAIN`].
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
//! - A full invite list keeps the invites of anyone with a person
//!   record that is not blocked over a stranger's (bead mimid-hehk.324):
//!   anyone the user has ever shared a room with, but also anyone named
//!   on another device through the self room or added by hand
//!   ([`Store::add_person`]), neither of whom need have shared one. A
//!   forgotten person ([`Store::forget_person`]) is a stranger again.
//!   The person records have no bound of their own: they grow with the
//!   rooms the user is in.
//! - Blocks and contact names reach the user's other devices only
//!   through the self room, with `[self_room] enabled` on each
//!   ([`self_state`]; docs/design/self-room.md), and read positions only
//!   with `share_reads` on each as well. A block applies on each device
//!   from when it arrives there; what that device stored before stays.
//! - A device that joins the self room starts with nothing and gets the
//!   current state as a snapshot from another of the user's devices,
//!   which must be online to send it (self-room.md §4.5, §11 item 8).
//!   Nothing is kept anywhere else, so a user whose only device is
//!   replaced starts again from nothing.
//! - Another vendor's client on the same account lists the self room
//!   among its Chats and may show it as an empty conversation; mimid's
//!   own front ends hide it (self-room.md §11 item 5).
//! - Under BasicCredential the provider can add a device of its own to
//!   the self room and change the user's blocks and names, not only read
//!   them; each device raises a notice for every new device of the
//!   user's, with the count, which is the only defence (self-room.md
//!   §8.2).
//! - The system Chat lives in this store alone: the user's other
//!   devices each keep their own, and a notice one device stores is not
//!   seen on another (draft-atwood-jmap-chat-00 §The System Chat: it is
//!   "never sent to another server").
//! - The system Chat's commands are the IRC service's less those that
//!   act on the IRC connection ([`service::IRC_ONLY`]), and `password add` is
//!   refused there ([`service`]).
//! - See each module for its own limits.

#![forbid(unsafe_code)]

pub mod action;
pub mod api;
pub mod blobs;
pub mod catalogue;
mod change;
pub mod connections;
pub mod content;
pub mod convert;
pub mod credentials;
pub mod db;
pub mod dump;
pub mod edit;
pub mod expiry;
pub mod feed;
pub mod history;
pub mod identity_view;
pub mod links;
pub mod notice;
pub mod operator;
pub mod projection;
pub mod push;
pub mod push_crypto;
pub mod queued;
pub mod reachability;
pub mod receipts;
pub mod record;
pub mod remove;
pub mod report;
pub mod retry;
mod reuse;
pub mod runner;
pub mod self_state;
pub mod service;
mod state;
mod store;
pub mod sync;

pub use action::ActionError;
pub use change::Change;
pub use db::FileError;
/// A front end's failure in [`Frontend::before_save`], kept whole so a
/// local report or log can show every error beneath its outer message
/// (bead mimid-hehk.354). Never `anyhow::Error`: this is a library's
/// open-ended error (AGENTS.md).
pub type FrontendError = Box<dyn std::error::Error + Send + Sync + 'static>;
pub use expiry::{ExpiryError, Read};
pub use feed::{Boot, Stale, TooOld};
pub use history::{Direction, Page, Point};
/// The agent's latency instruments, which `STATS a` reports (bead
/// mimid-604m.11).
pub use mimid_agent_core::latency;
pub use mimid_agent_core::{AbuseType, Declined, NotSent};
pub use state::{RemovedRoom, State, accepted_at_of, reference_of};
pub use store::{Frontend, RecordCounts, Store};
pub use sync::{InvitePolicy, SyncError, SyncReport};
