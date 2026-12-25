//! The `mimid admin` command line and its request construction.

use std::path::PathBuf;

use crate::wire::{
    AddUserRequest, AttributeRequest, ConsentMode, ConsentPolicyRequest, DangerSqlRequest,
    ForgetPeerRequest, IssueTokenRequest, Method, RemoveUserRequest, Request, RequestBody,
    ResponseKind, SetAttributeRequest, SetNameRequest, is_key_material_table,
};

/// The path prefix every local control route has.
pub const ADMIN_PREFIX: &str = "/local/v1";

/// One admin command, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Command {
    /// `hub-sender`.
    HubSender,
    /// `rooms`.
    Rooms,
    /// `room <roomId>`.
    Room(String),
    /// `remove <roomId> <userUri>` or `ban <roomId> <userUri>`.
    Remove {
        /// The room.
        room: String,
        /// The user.
        user: String,
        /// Whether to ban as well as remove.
        ban: bool,
    },
    /// `close-room <roomId>`.
    CloseRoom(String),
    /// `drop-proposals <roomId>`.
    DropProposals(String),
    /// `users`.
    Users,
    /// `add-user <userUri>`.
    AddUser(String),
    /// `token <userUri> [name]`.
    Token {
        /// The user.
        user: String,
        /// The token's name.
        name: Option<String>,
    },
    /// `tokens <userUri>`.
    Tokens(String),
    /// `revoke-token <id>`.
    RevokeToken(String),
    /// `consent`.
    Consent,
    /// `consent-policy <user> [explicit|implicit]`.
    ConsentPolicy {
        /// The user.
        user: String,
        /// The mode to set, or none to show the current one.
        mode: Option<ConsentMode>,
    },
    /// `provider-key`.
    ProviderKey,
    /// `provider-key --private`.
    ProviderKeyPrivate,
    /// `dump tables`.
    DumpTables,
    /// `dump <table> [--to <file>]`.
    DumpTable {
        /// The table.
        table: String,
        /// Where to write it, if anywhere.
        to: Option<PathBuf>,
    },
    /// `danger sql <statement>`.
    DangerSql(String),
    /// One of the `views` commands.
    Views(ViewKind),
    /// `user <userUri>`.
    User(String),
    /// `set-name <userUri> [name]`.
    SetName {
        /// The user.
        user: String,
        /// The name, or none to clear it.
        name: Option<String>,
    },
    /// `set-attr <userUri> <key> [value]`.
    SetAttr {
        /// The user.
        user: String,
        /// The attribute key.
        key: String,
        /// Its value, or none to remove it.
        value: Option<String>,
    },
    /// `delete-user <userUri>`.
    DeleteUser(String),
    /// `peers`.
    Peers,
    /// `peers forget <domain> [<kind>]`.
    PeersForget {
        /// The peer's domain.
        peer: String,
        /// One kind, or every one.
        kind: Option<String>,
    },
}

/// Which view `views` asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ViewKind {
    /// One hosted room's log against what each destination can fetch.
    Room(String),
    /// How far back each log reaches.
    Retention,
    /// What this server holds as a follower.
    Followers,
    /// Each destination's share of the fanout outbox.
    Outbox,
    /// Each peer's penalty, refusals and connections, and each source's.
    Peers,
}

impl Command {
    /// Parses the arguments after `mimid admin <config.toml>`.
    ///
    /// # Errors
    ///
    /// [`crate::AdminError::Usage`] unless the words are one command.
    pub fn parse(args: &[String]) -> Result<Self, crate::AdminError> {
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
            [c, user] if c == "consent-policy" => Ok(Self::ConsentPolicy {
                user: user.clone(),
                mode: None,
            }),
            [c, user, mode] if c == "consent-policy" => Ok(Self::ConsentPolicy {
                user: user.clone(),
                mode: Some(ConsentMode::parse(mode).ok_or(crate::AdminError::Usage)?),
            }),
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
            _ => Err(crate::AdminError::Usage),
        }
    }

    /// The command's spelling, for diagnostics.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::HubSender => "hub-sender",
            Self::Rooms => "rooms",
            Self::Room(_) => "room",
            Self::Remove { ban: true, .. } => "ban",
            Self::Remove { ban: false, .. } => "remove",
            Self::CloseRoom(_) => "close-room",
            Self::DropProposals(_) => "drop-proposals",
            Self::Users => "users",
            Self::AddUser(_) => "add-user",
            Self::Token { .. } => "token",
            Self::Tokens(_) => "tokens",
            Self::RevokeToken(_) => "revoke-token",
            Self::Consent => "consent",
            Self::ConsentPolicy { .. } => "consent-policy",
            Self::ProviderKey => "provider-key",
            Self::ProviderKeyPrivate => "provider-key --private",
            Self::DumpTables => "dump tables",
            Self::DumpTable { .. } => "dump",
            Self::DangerSql(_) => "danger sql",
            Self::Views(ViewKind::Room(_)) => "views room",
            Self::Views(ViewKind::Retention) => "views retention",
            Self::Views(ViewKind::Followers) => "views followers",
            Self::Views(ViewKind::Outbox) => "views outbox",
            Self::Views(ViewKind::Peers) => "views peers",
            Self::User(_) => "user",
            Self::SetName { .. } => "set-name",
            Self::SetAttr { .. } => "set-attr",
            Self::DeleteUser(_) => "delete-user",
            Self::Peers => "peers",
            Self::PeersForget { .. } => "peers forget",
        }
    }

    /// Whether a successful answer is secret.
    ///
    /// A token and the provider's private signing key are credentials.
    /// A table dump is secret exactly when the server marks that table
    /// as key material ([`KEY_MATERIAL_TABLES`](crate::KEY_MATERIAL_TABLES)).
    /// A `danger sql` answer is not one: it holds only the rows changed,
    /// the rooms the hub then held and the warnings
    /// ([`DangerSqlResponse`](crate::DangerSqlResponse)).
    /// A caller that must not show or store a secret asks this before it
    /// runs the command, so the command's side effect cannot happen
    /// first. The handler's [`crate::CommandOutput::is_secret`] is the
    /// same flag, or secret when the answer itself is one.
    #[must_use]
    pub fn output_is_secret(&self) -> bool {
        match self {
            Self::Token { .. } | Self::ProviderKeyPrivate => true,
            Self::DumpTable { table, .. } => is_key_material_table(table),
            _ => false,
        }
    }

    /// Whether this command may run in a system Chat, whose request and
    /// answer are stored for every client of the account.
    ///
    /// INVENTED, NOT FROM SPEC (decision mimid-1wgh.386): output
    /// sensitivity and execution safety are different questions. This is
    /// false for every command whose answer is secret
    /// ([`output_is_secret`](Self::output_is_secret)) and for
    /// [`DangerSql`](Self::DangerSql), whose statement can change or
    /// destroy the hub's database with no undo even though its answer is
    /// only counts. A caller that stores answers must ask this before it
    /// runs the command; IRC and the front-end socket, whose answers go
    /// only to the operator's connection, do not.
    #[must_use]
    pub fn allowed_in_system_chat(&self) -> bool {
        !self.output_is_secret() && !matches!(self, Self::DangerSql(_))
    }

    /// The response this command expects.
    #[must_use]
    pub const fn response_kind(&self) -> ResponseKind {
        match self {
            Self::HubSender => ResponseKind::HubSender,
            Self::Rooms => ResponseKind::Rooms,
            Self::Room(_) => ResponseKind::Room,
            Self::Remove { .. } => ResponseKind::Remove,
            Self::CloseRoom(_) => ResponseKind::CloseRoom,
            Self::DropProposals(_) => ResponseKind::DropProposals,
            Self::Users => ResponseKind::Users,
            Self::AddUser(_) => ResponseKind::AddUser,
            Self::Token { .. } => ResponseKind::Token,
            Self::Tokens(_) => ResponseKind::Tokens,
            Self::RevokeToken(_) => ResponseKind::RevokeToken,
            Self::Consent => ResponseKind::Consent,
            Self::ConsentPolicy { .. } => ResponseKind::ConsentPolicy,
            Self::ProviderKey => ResponseKind::ProviderKey,
            Self::ProviderKeyPrivate => ResponseKind::PrivateProviderKey,
            Self::DumpTables => ResponseKind::DumpTables,
            Self::DumpTable { .. } => ResponseKind::DumpTable,
            Self::DangerSql(_) => ResponseKind::DangerSql,
            Self::Views(ViewKind::Room(_)) => ResponseKind::RoomView,
            Self::Views(ViewKind::Retention) => ResponseKind::Retention,
            Self::Views(ViewKind::Followers) => ResponseKind::Followers,
            Self::Views(ViewKind::Outbox) => ResponseKind::Outbox,
            Self::Views(ViewKind::Peers) => ResponseKind::AdmissionPeers,
            Self::User(_) => ResponseKind::User,
            Self::SetName { .. } | Self::SetAttr { .. } => ResponseKind::User,
            Self::DeleteUser(_) => ResponseKind::DeleteUser,
            Self::Peers => ResponseKind::Peers,
            Self::PeersForget { .. } => ResponseKind::ForgetPeer,
        }
    }

    /// Builds this command's request to the local control listener.
    #[must_use]
    pub fn request(&self) -> Request {
        let prefixed = |suffix: String| format!("{ADMIN_PREFIX}{suffix}");
        let (method, path, body) = match self {
            Self::HubSender => (Method::Get, prefixed("/hub-sender".to_owned()), None),
            Self::Rooms => (Method::Get, prefixed("/rooms".to_owned()), None),
            Self::Room(room) => (
                Method::Get,
                prefixed(format!("/rooms/{}", segment(room))),
                None,
            ),
            Self::Remove { room, user, ban } => (
                Method::Post,
                prefixed(format!("/rooms/{}/remove", segment(room))),
                Some(RequestBody::RemoveUser(RemoveUserRequest {
                    ban: *ban,
                    user: user.clone(),
                })),
            ),
            Self::CloseRoom(room) => (
                Method::Post,
                prefixed(format!("/rooms/{}/close", segment(room))),
                None,
            ),
            Self::DropProposals(room) => (
                Method::Post,
                prefixed(format!("/rooms/{}/drop-proposals", segment(room))),
                None,
            ),
            Self::Users => (Method::Get, prefixed("/users".to_owned()), None),
            Self::AddUser(user) => (
                Method::Post,
                prefixed("/users".to_owned()),
                Some(RequestBody::AddUser(AddUserRequest { user: user.clone() })),
            ),
            Self::Token { user, name } => (
                Method::Post,
                prefixed(format!("/users/{}/tokens", segment(user))),
                name.as_ref().map(|name| {
                    RequestBody::IssueToken(IssueTokenRequest {
                        name: Some(name.clone()),
                    })
                }),
            ),
            Self::Tokens(user) => (
                Method::Get,
                prefixed(format!("/users/{}/tokens", segment(user))),
                None,
            ),
            Self::RevokeToken(id) => (
                Method::Post,
                prefixed(format!("/tokens/{}/revoke", segment(id))),
                None,
            ),
            Self::Consent => (Method::Get, prefixed("/consent".to_owned()), None),
            Self::ConsentPolicy { user, mode: None } => (
                Method::Get,
                prefixed(format!("/users/{}/consent-policy", segment(user))),
                None,
            ),
            Self::ConsentPolicy {
                user,
                mode: Some(mode),
            } => (
                Method::Post,
                prefixed(format!("/users/{}/consent-policy", segment(user))),
                Some(RequestBody::ConsentPolicy(ConsentPolicyRequest {
                    consent_mode: *mode,
                })),
            ),
            Self::ProviderKey => (Method::Get, prefixed("/provider-key".to_owned()), None),
            Self::ProviderKeyPrivate => (
                Method::Get,
                prefixed("/provider-key/private".to_owned()),
                None,
            ),
            Self::DumpTables => (Method::Get, prefixed("/dump/tables".to_owned()), None),
            Self::DumpTable { table, to } => {
                let file = if to.is_some() { "?file=true" } else { "" };
                (
                    Method::Get,
                    prefixed(format!("/dump/tables/{}{file}", segment(table))),
                    None,
                )
            }
            Self::DangerSql(statement) => (
                Method::Post,
                prefixed("/danger/sql".to_owned()),
                Some(RequestBody::DangerSql(DangerSqlRequest {
                    statement: statement.clone(),
                })),
            ),
            Self::Views(ViewKind::Room(room)) => (
                Method::Get,
                prefixed(format!("/views/rooms/{}", segment(room))),
                None,
            ),
            Self::Views(ViewKind::Retention) => {
                (Method::Get, prefixed("/views/retention".to_owned()), None)
            }
            Self::Views(ViewKind::Followers) => {
                (Method::Get, prefixed("/views/followers".to_owned()), None)
            }
            Self::Views(ViewKind::Outbox) => {
                (Method::Get, prefixed("/views/outbox".to_owned()), None)
            }
            Self::Views(ViewKind::Peers) => {
                (Method::Get, prefixed("/views/peers".to_owned()), None)
            }
            Self::User(user) => (
                Method::Get,
                prefixed(format!("/users/{}", segment(user))),
                None,
            ),
            Self::SetName { user, name } => (
                Method::Post,
                prefixed(format!("/users/{}/profile", segment(user))),
                Some(RequestBody::SetName(SetNameRequest {
                    // Empty clears it: the route cannot tell an absent
                    // member from a null one.
                    name: name.clone().unwrap_or_default(),
                })),
            ),
            Self::SetAttr { user, key, value } => (
                Method::Post,
                prefixed(format!("/users/{}/profile", segment(user))),
                Some(RequestBody::SetAttribute(SetAttributeRequest {
                    attribute: AttributeRequest(key.clone(), value.clone()),
                })),
            ),
            Self::DeleteUser(user) => (
                Method::Delete,
                prefixed(format!("/users/{}", segment(user))),
                None,
            ),
            Self::Peers => (Method::Get, prefixed("/peers".to_owned()), None),
            Self::PeersForget { peer, kind } => (
                Method::Post,
                prefixed("/peers/forget".to_owned()),
                Some(RequestBody::ForgetPeer(ForgetPeerRequest {
                    kind: kind.clone(),
                    peer: peer.clone(),
                })),
            ),
        };
        Request::new(method, path, body, self.response_kind())
    }
}

/// A URI as one path segment: every octet outside the RFC 3986
/// unreserved set percent-encoded, upper-case hex as the CLI always
/// used.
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

#[cfg(test)]
mod tests {
    use super::segment;

    #[test]
    fn a_uri_is_one_path_segment() {
        assert_eq!(
            segment("mimi://a.example/r/one"),
            "mimi%3A%2F%2Fa.example%2Fr%2Fone"
        );
    }
}
