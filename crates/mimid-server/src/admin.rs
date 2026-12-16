//! `mimid admin`: a command-line client of the local control listener
//! ([`crate::local`], bead mimid-1wgh.47.6). It replaces the offline admin
//! CLI planned in mimid-1wgh.32 (Mark, 2026-11-15): every action goes
//! through the running server, so it reaches the hub's in-memory rooms.
//!
//! Usage: `mimid admin <config.toml> <command> [arguments]`, where the
//! configuration names `local_listen` (and `local_token` if the listener
//! requires one). Commands:
//!
//! - `hub-sender`: the hub's external-sender identity;
//! - `rooms`: every hosted room; `room <roomId>`: one room;
//! - `remove <roomId> <userUri>` and `ban <roomId> <userUri>`: the hub
//!   proposes the user's removal or ban (it takes effect at the next
//!   Commit);
//! - `close-room <roomId>`: closes an abandoned room, one whose pending
//!   proposals remove every member, and refuses any other. Its rows are
//!   kept, `rooms` lists it as closed, and every later protocol request
//!   for it is answered as for a room not hosted here (INVENTED, NOT FROM
//!   SPEC; decision mimid-1wgh.374);
//! - `drop-proposals <roomId>`: drops every pending proposal of the room's
//!   current epoch, for a room whose pending proposals no Commit can
//!   carry; members' clients have to discard their copies before they
//!   can commit (INVENTED, NOT FROM SPEC; decision mimid-1wgh.378);
//! - `users`: every account; `add-user <userUri>`: create one;
//!   `token <userUri> [name]`: issue a bearer token for it, optionally
//!   named (one token per device, so that one can be revoked alone);
//!   `tokens <userUri>`: its tokens, with their ids, names, creation, last
//!   use and revocation; `revoke-token <id>`: revoke one at once, closing
//!   its open connections (bead mimid-v9co);
//! - `consent`: the consent entries other providers sent;
//! - `provider-key`: this server's request-signing selector and public key,
//!   and the provisional DNS record for it (bead mimid-75nk.1);
//! - `dump tables`: every table of this provider's database, its rows,
//!   and whether it holds key material; `dump <table> [--to <file>]`:
//!   that table's rows, each an object of its columns (bead
//!   mimid-1wgh.172.3). A table holding key material is served only with
//!   a file to write it to, because a terminal keeps the answer in
//!   scrollback and a shell keeps the command in its history. The file
//!   is created 0600 and must not exist: an existing path is refused,
//!   so key material cannot land in a file with a wider mode or follow
//!   a symlink. `provider-key --private` prints the seed to
//!   stdout and stays that way (Mark, 2026-11-29): it is one key the
//!   operator asked for by name, not a table of them.
//!
//! - `danger sql <statement>`: run it against this provider's database
//!   (bead mimid-1wgh.172.4). The server runs it through the hub, which
//!   holds the lock every hub write holds and rebuilds its rooms
//!   afterwards, so a running server is not left disagreeing with its
//!   own database. The answer says the rows it changed, how many rooms
//!   the hub then holds, and what each table it named costs another
//!   provider or another user. The statement is never logged: it may
//!   carry a verifier or a key.
//!
//! - `user <userUri>`: that user's display name and attributes;
//!   `set-name <userUri> [name]` and `set-attr <userUri> <key> [value]`
//!   set them, and leaving the value off clears the name or removes the
//!   attribute; `delete-user <userUri>` deletes the account with its
//!   tokens, its clients, their KeyPackages, the claims against those
//!   KeyPackages, the blobs it uploaded (whose `/assets/` links in
//!   other members' messages then stop working; bead
//!   mimid-1wgh.177.1.12), and every row keyed to the user: its
//!   follower memberships, Chats and their privateMetadata, its Consent
//!   records and received consent entries, its accepted requests, and
//!   its KeyPackage and Client change state (bead mimid-hehk.57). Its
//!   answer says what it left -- the rooms this provider hosts, which a
//!   Commit and not a delete removes a user from (bead
//!   mimid-1wgh.172.5) -- and no other provider is told. A new account
//!   with the same URI starts with none of the old account's rows. The
//!   name and the attributes are INVENTED, NOT FROM SPEC;
//! - `views room <roomId>`: that room's log by kind, the fanout
//!   sequences retention has left, and for each destination provider
//!   what is stored for it and the runs of sequences it took part in,
//!   with whether those runs are one unbroken stretch; `views
//!   retention`: how far back the hub log and the follower log still
//!   reach; `views followers`: what this server holds as a follower of
//!   other providers' rooms, and where it is in each room's fanout --
//!   the highest sequence it holds, the first it knows is missing, and
//!   whether the hub has said that range is older than it keeps (beads
//!   mimid-1wgh.172.3.2, mimid-1wgh.172.3.3); `views outbox`: for each
//!   destination of the fanout outbox, the rows and octets queued for
//!   it, its oldest row's age, whether it is near full (at the
//!   `[fanout_outbox] warn_percent` threshold) or at its cap, and how
//!   much fanout was shed for it at the cap (beads mimid-1wgh.6.89,
//!   mimid-1wgh.6.93, decision mimid-1wgh.360); `views peers`: for each
//!   authenticated peer the penalty box knows, that holds a connection or
//!   that is blocked, its violations, whether it is in its penalty and
//!   until when, the cap on its connections, its refusals in the last
//!   minute and its connections open; for each source address with a
//!   connection, a body being read or a refusal in the last minute, the
//!   same counts (bead mimid-1wgh.6.92, decision mimid-1wgh.365). The
//!   directory has no view here because it is
//!   served to anyone at `/.well-known/mimi-protocol-directory`.
//!
//! - `peers`: what each peer has been seen doing, from the
//!   `peer_observation` table, with its franking mode and whether it is
//!   pinned as one whose clients frank; `peers forget <domain> [<kind>]`:
//!   clears that peer's rows of `kind`, or all of them, a pin included
//!   (docs/design/peer-posture.md §5.5; decision mimid-1wgh.371).
//!   INVENTED, NOT FROM SPEC.
//!
//! The answer's JSON body is printed as is, except that `dump <table>
//! --to <file>` writes it to a new file readable by its owner alone and
//! prints where it went; an existing path is refused. A problem
//! answer is an error, whose message carries the status and the problem
//! `type`.

use std::net::SocketAddr;
use std::path::PathBuf;

use crate::local::LocalToken;

/// Why an admin command failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AdminError {
    /// The command line is not a known command with its argument.
    #[error(
        "usage: mimid admin <config.toml> hub-sender | rooms | room <roomId> | remove <roomId> <userUri> | ban <roomId> <userUri> | close-room <roomId> | drop-proposals <roomId> | users | add-user <userUri> | token <userUri> [name] | tokens <userUri> | revoke-token <id> | consent | provider-key [--private] | dump tables | dump <table> [--to <file>] | danger sql <statement> | views room <roomId> | views retention | views followers | views outbox | views peers | peers | peers forget <domain> [<kind>] | user <userUri> | set-name <userUri> [name] | set-attr <userUri> <key> [value] | delete-user <userUri>"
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
}

/// One admin command, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    HubSender,
    Rooms,
    Room(String),
    Remove {
        room: String,
        user: String,
        ban: bool,
    },
    /// `close-room <roomId>`: close an abandoned room (decision
    /// mimid-1wgh.374).
    CloseRoom(String),
    /// `drop-proposals <roomId>`: drop the room's pending proposals
    /// (decision mimid-1wgh.378).
    DropProposals(String),
    Users,
    AddUser(String),
    Token {
        user: String,
        name: Option<String>,
    },
    Tokens(String),
    RevokeToken(String),
    Consent,
    ProviderKey,
    /// `provider-key --private`: the signing key's seed, for backup and
    /// migration (bead mimid-75nk.13).
    ProviderKeyPrivate,
    /// `dump tables`: every table, its rows, and whether it holds key
    /// material (bead mimid-1wgh.172.3).
    DumpTables,
    /// `dump <table> [--to <file>]`: its rows. A table holding key
    /// material is served only with a file to write it to, so that it
    /// does not land in a terminal's scrollback or a shell's history.
    /// The file must be new: it is created 0600, and an existing path
    /// is refused.
    DumpTable {
        /// The table asked for.
        table: String,
        /// Where to write the answer, if anywhere.
        to: Option<PathBuf>,
    },
    /// `danger sql <statement>`: run it against the database, through
    /// the hub, so its rooms are rebuilt from what the database then
    /// says (bead mimid-1wgh.172.4).
    DangerSql(String),
    /// `views room <roomId>`, `views retention`, `views followers`: the
    /// views whose answer is in the join (bead mimid-1wgh.172.3.2).
    Views(ViewKind),
    /// `user <userUri>`: that user's display name and attributes (bead
    /// mimid-1wgh.172.5).
    User(String),
    /// `set-name <userUri> <name>`, or with no name to clear it.
    SetName {
        /// The user.
        user: String,
        /// The name, or none to clear it.
        name: Option<String>,
    },
    /// `set-attr <userUri> <key> <value>`, or with no value to remove
    /// the attribute.
    SetAttr {
        /// The user.
        user: String,
        /// The attribute's key.
        key: String,
        /// Its value, or none to remove it.
        value: Option<String>,
    },
    /// `delete-user <userUri>`: the account, its tokens, its clients,
    /// their KeyPackages and its blobs, with every row keyed to the
    /// user. What it leaves is in the answer.
    DeleteUser(String),
    /// `peers`: each peer's observations, mode and pin (decision
    /// mimid-1wgh.371).
    Peers,
    /// `peers forget <domain> [<kind>]`: clears its rows.
    PeersForget {
        /// The peer's domain.
        peer: String,
        /// One kind, or every one.
        kind: Option<String>,
    },
}

/// Which view `views` asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ViewKind {
    /// One hosted room's log against what each destination can fetch.
    Room(String),
    /// How far back each log reaches.
    Retention,
    /// What this server holds as a follower.
    Followers,
    /// Each destination's share of the fanout outbox.
    Outbox,
    /// Each peer's penalty, refusals and connections, and each source
    /// address's.
    Peers,
}

impl Command {
    fn parse(args: &[String]) -> Result<Self, AdminError> {
        match args {
            [c] if c == "hub-sender" => Ok(Self::HubSender),
            [c] if c == "rooms" => Ok(Self::Rooms),
            [c, room] if c == "room" => Ok(Self::Room(room.clone())),
            [c, room, user] if c == "remove" || c == "ban" => Ok(Self::Remove {
                room: room.clone(),
                user: user.clone(),
                ban: c == "ban",
            }),
            [c, room] if c == "close-room" => Ok(Self::CloseRoom(room.clone())),
            [c, room] if c == "drop-proposals" => Ok(Self::DropProposals(room.clone())),
            [c] if c == "users" => Ok(Self::Users),
            [c, user] if c == "add-user" => Ok(Self::AddUser(user.clone())),
            [c, user] if c == "token" => Ok(Self::Token {
                user: user.clone(),
                name: None,
            }),
            [c, user, name] if c == "token" => Ok(Self::Token {
                user: user.clone(),
                name: Some(name.clone()),
            }),
            [c, user] if c == "tokens" => Ok(Self::Tokens(user.clone())),
            [c, id] if c == "revoke-token" => Ok(Self::RevokeToken(id.clone())),
            [c] if c == "consent" => Ok(Self::Consent),
            [c] if c == "provider-key" => Ok(Self::ProviderKey),
            [c, f] if c == "provider-key" && f == "--private" => Ok(Self::ProviderKeyPrivate),
            [c, t] if c == "dump" && t == "tables" => Ok(Self::DumpTables),
            [c, table] if c == "dump" => Ok(Self::DumpTable {
                table: table.clone(),
                to: None,
            }),
            [c, table, f, to] if c == "dump" && f == "--to" => Ok(Self::DumpTable {
                table: table.clone(),
                to: Some(PathBuf::from(to)),
            }),
            [c, s, rest @ ..] if c == "danger" && s == "sql" && !rest.is_empty() => {
                Ok(Self::DangerSql(rest.join(" ")))
            }
            [c, v, room] if c == "views" && v == "room" => {
                Ok(Self::Views(ViewKind::Room(room.clone())))
            }
            [c, v] if c == "views" && v == "retention" => Ok(Self::Views(ViewKind::Retention)),
            [c, v] if c == "views" && v == "followers" => Ok(Self::Views(ViewKind::Followers)),
            [c, v] if c == "views" && v == "outbox" => Ok(Self::Views(ViewKind::Outbox)),
            [c, v] if c == "views" && v == "peers" => Ok(Self::Views(ViewKind::Peers)),
            [c, user] if c == "user" => Ok(Self::User(user.clone())),
            [c, user] if c == "set-name" => Ok(Self::SetName {
                user: user.clone(),
                name: None,
            }),
            [c, user, name] if c == "set-name" => Ok(Self::SetName {
                user: user.clone(),
                name: Some(name.clone()),
            }),
            [c, user, key] if c == "set-attr" => Ok(Self::SetAttr {
                user: user.clone(),
                key: key.clone(),
                value: None,
            }),
            [c, user, key, value] if c == "set-attr" => Ok(Self::SetAttr {
                user: user.clone(),
                key: key.clone(),
                value: Some(value.clone()),
            }),
            [c, user] if c == "delete-user" => Ok(Self::DeleteUser(user.clone())),
            [c] if c == "peers" => Ok(Self::Peers),
            [c, f, peer] if c == "peers" && f == "forget" => Ok(Self::PeersForget {
                peer: peer.clone(),
                kind: None,
            }),
            [c, f, peer, kind] if c == "peers" && f == "forget" => Ok(Self::PeersForget {
                peer: peer.clone(),
                kind: Some(kind.clone()),
            }),
            _ => Err(AdminError::Usage),
        }
    }
}

/// A URI as one path segment: every octet outside the RFC 3986 unreserved
/// set percent-encoded.
fn segment(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Runs the admin command `args` against the local control listener at
/// `listen`, presenting `token` if given, and returns the answer's body.
///
/// # Errors
///
/// [`AdminError::Usage`] for an unknown command, [`AdminError::NoListener`]
/// without `listen`, [`AdminError::Http`] if the listener cannot be
/// reached, and [`AdminError::Refused`] for an error answer.
pub async fn run(
    listen: Option<SocketAddr>,
    token: Option<&LocalToken>,
    args: &[String],
) -> Result<String, AdminError> {
    let command = Command::parse(args)?;
    let addr = listen.ok_or(AdminError::NoListener)?;
    let base = format!("http://{addr}/local/v1");
    // No proxy: the address is loopback, and the token must not leave
    // the host (bead mimid-hehk.56).
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|source| AdminError::Http { addr, source })?;
    let request = match &command {
        Command::HubSender => client.get(format!("{base}/hub-sender")),
        Command::Rooms => client.get(format!("{base}/rooms")),
        Command::Room(room) => client.get(format!("{base}/rooms/{}", segment(room))),
        Command::Remove { room, user, ban } => client
            .post(format!("{base}/rooms/{}/remove", segment(room)))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::json!({ "user": user, "ban": ban }).to_string()),
        Command::CloseRoom(room) => client.post(format!("{base}/rooms/{}/close", segment(room))),
        Command::DropProposals(room) => {
            client.post(format!("{base}/rooms/{}/drop-proposals", segment(room)))
        }
        Command::Users => client.get(format!("{base}/users")),
        Command::AddUser(user) => client
            .post(format!("{base}/users"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::json!({ "user": user }).to_string()),
        Command::Token { user, name } => {
            let request = client.post(format!("{base}/users/{}/tokens", segment(user)));
            match name {
                Some(name) => request
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(serde_json::json!({ "name": name }).to_string()),
                None => request,
            }
        }
        Command::Tokens(user) => client.get(format!("{base}/users/{}/tokens", segment(user))),
        Command::RevokeToken(id) => client.post(format!("{base}/tokens/{}/revoke", segment(id))),
        Command::Consent => client.get(format!("{base}/consent")),
        Command::ProviderKey => client.get(format!("{base}/provider-key")),
        Command::ProviderKeyPrivate => client.get(format!("{base}/provider-key/private")),
        Command::DumpTables => client.get(format!("{base}/dump/tables")),
        // `file=true` is the caller saying it will write the answer to a
        // file; the listener serves a table holding key material only to
        // a caller that does.
        Command::DumpTable { table, to } => {
            let file = if to.is_some() { "?file=true" } else { "" };
            client.get(format!("{base}/dump/tables/{}{file}", segment(table)))
        }
        Command::DangerSql(statement) => client
            .post(format!("{base}/danger/sql"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::json!({ "statement": statement }).to_string()),
        Command::Views(ViewKind::Room(room)) => {
            client.get(format!("{base}/views/rooms/{}", segment(room)))
        }
        Command::Views(ViewKind::Retention) => client.get(format!("{base}/views/retention")),
        Command::Views(ViewKind::Followers) => client.get(format!("{base}/views/followers")),
        Command::Views(ViewKind::Outbox) => client.get(format!("{base}/views/outbox")),
        Command::Views(ViewKind::Peers) => client.get(format!("{base}/views/peers")),
        Command::User(user) => client.get(format!("{base}/users/{}", segment(user))),
        Command::SetName { user, name } => client
            .post(format!("{base}/users/{}/profile", segment(user)))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            // Empty clears it: the route cannot tell an absent member
            // from a null one.
            .body(serde_json::json!({ "name": name.clone().unwrap_or_default() }).to_string()),
        Command::SetAttr { user, key, value } => client
            .post(format!("{base}/users/{}/profile", segment(user)))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::json!({ "attribute": [key, value] }).to_string()),
        Command::DeleteUser(user) => client.delete(format!("{base}/users/{}", segment(user))),
        Command::Peers => client.get(format!("{base}/peers")),
        Command::PeersForget { peer, kind } => client
            .post(format!("{base}/peers/forget"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::json!({ "peer": peer, "kind": kind }).to_string()),
    };
    let request = match token {
        Some(token) => request.bearer_auth(token.secret()),
        None => request,
    };
    let http = |source| AdminError::Http { addr, source };
    let response = request.send().await.map_err(http)?;
    let status = response.status();
    let body = response.text().await.map_err(http)?;
    if status.is_success() {
        // A file is named only by `dump <table> --to`, and is created
        // readable by its owner alone: the answer may be key material.
        // An existing path is refused, a symlink included: `mode`
        // applies only to a file this call creates, so reusing one
        // could leave key material in a file others can read.
        if let Command::DumpTable { to: Some(to), .. } = &command {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(to)
                .map_err(|source| AdminError::File {
                    path: to.clone(),
                    source,
                })?;
            file.write_all(body.as_bytes())
                .map_err(|source| AdminError::File {
                    path: to.clone(),
                    source,
                })?;
            return Ok(format!("written to {}", to.display()));
        }
        Ok(body)
    } else {
        Err(AdminError::Refused {
            status: status.as_u16(),
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn commands_parse_with_their_arguments() {
        assert_eq!(Command::parse(&args(&["rooms"])).unwrap(), Command::Rooms);
        assert_eq!(
            Command::parse(&args(&["token", "mimi://a.example/u/alice"])).unwrap(),
            Command::Token {
                user: "mimi://a.example/u/alice".to_owned(),
                name: None
            }
        );
        assert_eq!(
            Command::parse(&args(&[
                "token",
                "mimi://a.example/u/alice",
                "Pidgin at home"
            ]))
            .unwrap(),
            Command::Token {
                user: "mimi://a.example/u/alice".to_owned(),
                name: Some("Pidgin at home".to_owned())
            }
        );
        assert_eq!(
            Command::parse(&args(&["tokens", "mimi://a.example/u/alice"])).unwrap(),
            Command::Tokens("mimi://a.example/u/alice".to_owned())
        );
        assert_eq!(
            Command::parse(&args(&["revoke-token", "00ff"])).unwrap(),
            Command::RevokeToken("00ff".to_owned())
        );
        assert_eq!(
            Command::parse(&args(&["views", "outbox"])).unwrap(),
            Command::Views(ViewKind::Outbox)
        );
        assert!(matches!(
            Command::parse(&args(&["views", "outbox", "b.example"])),
            Err(AdminError::Usage)
        ));
        assert_eq!(
            Command::parse(&args(&["views", "peers"])).unwrap(),
            Command::Views(ViewKind::Peers)
        );
        assert_eq!(Command::parse(&args(&["peers"])).unwrap(), Command::Peers);
        assert_eq!(
            Command::parse(&args(&["close-room", "mimi://a.example/r/one"])).unwrap(),
            Command::CloseRoom("mimi://a.example/r/one".to_owned())
        );
        assert_eq!(
            Command::parse(&args(&["drop-proposals", "mimi://a.example/r/one"])).unwrap(),
            Command::DropProposals("mimi://a.example/r/one".to_owned())
        );
        assert_eq!(
            Command::parse(&args(&["peers", "forget", "b.example"])).unwrap(),
            Command::PeersForget {
                peer: "b.example".to_owned(),
                kind: None
            }
        );
        assert_eq!(
            Command::parse(&args(&["peers", "forget", "b.example", "franks"])).unwrap(),
            Command::PeersForget {
                peer: "b.example".to_owned(),
                kind: Some("franks".to_owned())
            }
        );
        for bad in [
            &["close-room"][..],
            &["close-room", "mimi://a.example/r/one", "extra"][..],
            &["drop-proposals"][..],
            &["drop-proposals", "mimi://a.example/r/one", "extra"][..],
            &["peers", "forget"][..],
            &["peers", "b.example"][..],
            &["peers", "forget", "b.example", "franks", "x"][..],
            &[][..],
            &["room"][..],
            &["rooms", "x"][..],
            &["drop-tables"][..],
            &["tokens"][..],
            &["revoke-token"][..],
            &["revoke-token", "a", "b"][..],
            &["token", "u", "n", "extra"][..],
        ] {
            assert!(
                matches!(Command::parse(&args(bad)), Err(AdminError::Usage)),
                "{bad:?}"
            );
        }
    }

    /// `provider-key` and `provider-key --private` are different
    /// commands, and only that one flag is accepted (bead mimid-75nk.13).
    #[test]
    fn the_dump_commands_parse_with_their_file() {
        assert_eq!(
            Command::parse(&args(&["dump", "tables"])).unwrap(),
            Command::DumpTables
        );
        assert_eq!(
            Command::parse(&args(&["dump", "room_event"])).unwrap(),
            Command::DumpTable {
                table: "room_event".to_owned(),
                to: None,
            }
        );
        assert_eq!(
            Command::parse(&args(&["dump", "hub_secret", "--to", "/tmp/k"])).unwrap(),
            Command::DumpTable {
                table: "hub_secret".to_owned(),
                to: Some(PathBuf::from("/tmp/k")),
            }
        );

        // A table called `tables` cannot be asked for, since `dump
        // tables` is the listing. Nothing in the migrations is called
        // that, and the listing is the more useful of the two.
        assert_eq!(
            Command::parse(&args(&["dump", "tables"])).unwrap(),
            Command::DumpTables
        );

        // And the shapes that are not commands.
        for line in [
            &["dump"][..],
            &["dump", "a", "--to"][..],
            &["dump", "a", "--file", "/tmp/k"][..],
            &["dump", "a", "b", "c", "d"][..],
        ] {
            assert!(
                matches!(Command::parse(&args(line)), Err(AdminError::Usage)),
                "{line:?}"
            );
        }
    }

    #[test]
    fn the_private_provider_key_is_its_own_command() {
        assert_eq!(
            Command::parse(&args(&["provider-key"])).unwrap(),
            Command::ProviderKey
        );
        assert_eq!(
            Command::parse(&args(&["provider-key", "--private"])).unwrap(),
            Command::ProviderKeyPrivate
        );
        // Nothing else stands in for the flag, so a typo asks rather
        // than quietly printing the public key.
        for bad in [
            &["provider-key", "private"][..],
            &["provider-key", "--public"][..],
            &["provider-key", "--private", "extra"][..],
        ] {
            assert!(
                matches!(Command::parse(&args(bad)), Err(AdminError::Usage)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_uri_is_one_path_segment() {
        assert_eq!(
            segment("mimi://a.example/r/one"),
            "mimi%3A%2F%2Fa.example%2Fr%2Fone"
        );
    }
}
