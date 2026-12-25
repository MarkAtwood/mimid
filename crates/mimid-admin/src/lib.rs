//! The shared client of a hub's loopback admin API.
//!
//! `mimid admin <config.toml> <command> ...` parses its command, builds
//! the corresponding `/local/v1` request, and sends it to the local
//! control listener. This crate owns that parser, the request and
//! response types, and a [`reqwest`] client, so the `mimid` binary and
//! the agent's operator commands use one implementation. The hub's
//! endpoints and their authorization stay in `mimid-server`; no mimid
//! crate is a dependency of this one.
//!
//! The client is loopback only and disables proxies, so a configured
//! bearer token cannot leave the host. [`AdminToken`] has a redacted
//! `Debug`, and response bodies are never included in `Debug` output:
//! token issuance and a private provider-key export are secret.
//!
//! [`handle`] runs a command through any [`AdminApi`] and returns an
//! [`Output`] that says whether the answer is secret. The CLI's
//! [`run`] uses it, so every front end shares the same command handling
//! and the same classification: a front end that logs or stores output
//! can refuse [`Output::is_secret`] instead of guessing from command
//! names. A front end that stores answers asks
//! [`Command::allowed_in_system_chat`] before it runs a command: that
//! also refuses `danger sql`, whose answer is public but whose statement
//! has irreversible side effects (decision mimid-1wgh.386).
//!
//! # Commands
//!
//! Usage is `mimid admin <config.toml> <command> [arguments]`, where the
//! configuration names `local_listen` and, if required, `local_token`.
//! The commands are:
//!
//! - `hub-sender`, `rooms`, and `room <roomId>`;
//! - `remove <roomId> <userUri>` and `ban <roomId> <userUri>`, which the
//!   hub proposes and a later Commit makes effective;
//! - `close-room <roomId>` for an abandoned room, and
//!   `drop-proposals <roomId>` for the room's pending proposals;
//! - `users`, `add-user <userUri>`, `token <userUri> [name]`,
//!   `tokens <userUri>`, `revoke-token <id>`, and `consent`;
//! - `consent-policy <userUri> [explicit|implicit]`;
//! - `provider-key [--private]`;
//! - `dump tables` and `dump <table> [--to <file>]`;
//! - `danger sql <statement>`;
//! - `views room <roomId>`, `views retention`, `views followers`,
//!   `views outbox`, and `views peers`;
//! - `peers [forget <domain> [<kind>]]`;
//! - `user <userUri>`, `set-name <userUri> [name]`,
//!   `set-attr <userUri> <key> [value]`, and `delete-user <userUri>`.
//!
//! The server's normal answer is printed as the JSON it sent. A
//! `dump <table> --to <file>` instead creates a new file readable by its owner
//! alone and prints its path; an existing path is refused, a symlink
//! included. The `?file=true` query is what lets the server release a
//! table holding key material to a caller that will write it to a file
//! rather than a terminal's scrollback. `provider-key --private` prints
//! the one private seed the operator named.
//!
//! A statement given to `danger sql` is never logged: it may contain a
//! verifier or a key. Its answer is not secret: it reports only the rows
//! changed, the rooms the hub then holds, and the tables it named that
//! cost another provider or user. The statement can still change or
//! destroy the database, so a system Chat refuses it before execution
//! ([`Command::allowed_in_system_chat`]); IRC and the front-end socket
//! run it for the operator with a warning.
//!
//! # Limitations
//!
//! - The client requires a loopback [`SocketAddr`]. It does not resolve
//!   host names, support a remote admin endpoint, or replace the local
//!   listener's Host, Origin and token checks.
//! - The client has no request deadline unless the caller adds one with
//!   [`AdminClient::with_timeout`]. `mimid admin` leaves it unset.
//! - Responses are decoded strictly into the types in this crate. A
//!   server that adds a field or changes a type needs a matching change
//!   here; the original JSON is retained only after successful decoding
//!   so `mimid admin` can keep printing the server's answer unchanged.
//! - [`Output`] retains the original JSON for the CLI's exact output.
//!   Other front ends can use the typed [`Answer`] and must consult
//!   [`Output::is_secret`] before logging, storing or forwarding it.
//!   Secret classification knows the server's key-material tables by
//!   name; a server that adds one must add it to [`KEY_MATERIAL_TABLES`]
//!   in the same change. [`Command::allowed_in_system_chat`] is the
//!   separate execution-safety rule for a stored-answer Chat.
//!
//! [`SocketAddr`]: std::net::SocketAddr

#![forbid(unsafe_code)]

mod client;
mod command;
mod handler;
mod wire;

pub use client::{AdminApi, AdminClient, run};
pub use command::{ADMIN_PREFIX, Command, ViewKind};
pub use handler::{
    CommandOutput, CommandOutput as Output, Sensitivity, classify, execute, execute as handle,
};
pub use wire::{
    AddUserRequest, AddUserResponse, AdminResponse, AdmissionLimits, AdmissionPeersResponse,
    Answer, AttributeRequest, Base64Url, CloseRoomResponse, ConsentDecision, ConsentEntry,
    ConsentMode, ConsentPolicyRequest, ConsentPolicyResponse, ConsentResponse, DangerSqlRequest,
    DangerSqlResponse, DeleteUserResponse, DropProposalsResponse, DumpTableResponse,
    DumpTablesResponse, FanoutSeqKept, FollowerLog, FollowerView, FollowersResponse,
    ForgetPeerRequest, ForgetPeerResponse, FrankingMode, HubLog, HubSenderResponse,
    IssueTokenRequest, KEY_MATERIAL_TABLES, LeftUserRows, Method, Opaque, OutboxDestination,
    OutboxLimits, OutboxResponse, PeerAdmission, PeerObservation, PeerPostureResponse, PeerRow,
    PrivateProviderKeyResponse, ProviderKeyResponse, RemoveResponse, RemoveUserRequest,
    RemovedUserRows, Request, RequestBody, ResponseKind, RetentionResponse, RevokeTokenResponse,
    RoomDestination, RoomEvent, RoomMember, RoomParticipant, RoomRole, RoomRun, RoomSummary,
    RoomView, RoomsResponse, SetAttributeRequest, SetNameRequest, SourceView, TableInfo, TokenInfo,
    TokenResponse, TokensResponse, UserAccount, UserResponse, UsersResponse, is_key_material_table,
};

use std::net::SocketAddr;
use std::path::PathBuf;

/// A bearer token for the local control listener.
///
/// Its `Debug` output is redacted, and it has no `Display` or
/// serialization implementation. The client is the only code in this
/// crate that reads the secret, to build the `Authorization` header.
#[derive(Clone, PartialEq, Eq)]
pub struct AdminToken(String);

impl AdminToken {
    /// Takes the token's text.
    #[must_use]
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    /// The token itself, for the HTTP client.
    pub(crate) fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for AdminToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdminToken(<redacted>)")
    }
}

/// Why an admin command failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AdminError {
    /// The command line is not a known command with its argument.
    #[error(
        "usage: mimid admin <config.toml> hub-sender | rooms | room <roomId> | remove <roomId> <userUri> | ban <roomId> <userUri> | close-room <roomId> | drop-proposals <roomId> | users | add-user <userUri> | token <userUri> [name] | tokens <userUri> | revoke-token <id> | consent | consent-policy <userUri> [explicit|implicit] | provider-key [--private] | dump tables | dump <table> [--to <file>] | danger sql <statement> | views room <roomId> | views retention | views followers | views outbox | views peers | peers | peers forget <domain> [<kind>] | user <userUri> | set-name <userUri> [name] | set-attr <userUri> <key> [value] | delete-user <userUri>"
    )]
    Usage,
    /// The answer could not be written to the file asked for, or the
    /// path already exists.
    #[error("writing {}", .path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// What the system said.
        source: std::io::Error,
    },
    /// The configuration has no `local_listen`.
    #[error("the configuration has no local_listen, so there is no local control listener")]
    NoListener,
    /// The client only speaks to a loopback listener.
    #[error("local control listener at {addr} is not a loopback address")]
    NotLoopback {
        /// The configured address.
        addr: SocketAddr,
    },
    /// The request could not be built.
    #[error("building the {command} request")]
    Encode {
        /// The command.
        command: &'static str,
        /// The serialization error.
        #[source]
        source: serde_json::Error,
    },
    /// The request could not be sent or the answer read.
    #[error("local control listener at {addr}")]
    Http {
        /// The listener's address.
        addr: SocketAddr,
        /// The transport error.
        #[source]
        source: reqwest::Error,
    },
    /// The listener answered with an error status.
    #[error("{status}: {body}")]
    Refused {
        /// The HTTP status.
        status: u16,
        /// The answer's body, an RFC 9457 problem.
        body: String,
    },
    /// The listener's successful answer is not the JSON this command
    /// expects.
    #[error("decoding the {command} answer from the local control listener")]
    Decode {
        /// The command.
        command: &'static str,
        /// The HTTP status, which was a successful one.
        status: u16,
        /// The RFC 9457 `type` member of the body, if it was JSON and
        /// had one; the caller uses it only when the status was not the
        /// one the operation expected.
        problem: String,
        /// What was wrong with the JSON.
        #[source]
        source: serde_json::Error,
    },
}
