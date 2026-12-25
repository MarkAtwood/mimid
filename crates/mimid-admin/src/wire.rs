//! The typed JSON bodies of the local control API.
//!
//! Every response type denies unknown fields. The server owns these
//! shapes in `mimid-server/src/local.rs`; keeping their mirrors here is
//! what makes a malformed or changed answer an error rather than
//! something a client silently interprets.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize, Serializer};

/// An HTTP method used by the admin API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// Read.
    Get,
    /// Change something.
    Post,
    /// Delete something.
    Delete,
}

impl Method {
    /// The method's HTTP spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Delete => "DELETE",
        }
    }
}

/// What kind of response a request expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResponseKind {
    /// `GET /hub-sender`.
    HubSender,
    /// `GET /rooms`.
    Rooms,
    /// `GET /rooms/{roomId}`.
    Room,
    /// `POST /rooms/{roomId}/remove`.
    Remove,
    /// `POST /rooms/{roomId}/close`.
    CloseRoom,
    /// `POST /rooms/{roomId}/drop-proposals`.
    DropProposals,
    /// `GET /users`.
    Users,
    /// `POST /users`.
    AddUser,
    /// `POST /users/{user}/tokens`.
    Token,
    /// `GET /users/{user}/tokens`.
    Tokens,
    /// `POST /tokens/{id}/revoke`.
    RevokeToken,
    /// `GET /consent`.
    Consent,
    /// `GET /users/{user}/consent-policy` and
    /// `POST /users/{user}/consent-policy`.
    ConsentPolicy,
    /// `GET /provider-key`.
    ProviderKey,
    /// `GET /provider-key/private`.
    PrivateProviderKey,
    /// `GET /dump/tables`.
    DumpTables,
    /// `GET /dump/tables/{table}`.
    DumpTable,
    /// `POST /danger/sql`.
    DangerSql,
    /// `GET /views/rooms/{roomId}`.
    RoomView,
    /// `GET /views/retention`.
    Retention,
    /// `GET /views/followers`.
    Followers,
    /// `GET /views/outbox`.
    Outbox,
    /// `GET /views/peers`.
    AdmissionPeers,
    /// `GET /users/{user}` and `POST /users/{user}/profile`.
    User,
    /// `DELETE /users/{user}`.
    DeleteUser,
    /// `GET /peers`.
    Peers,
    /// `POST /peers/forget`.
    ForgetPeer,
}

/// The tables whose dumped rows are key material.
///
/// `mimid-server` owns the same list for its `/local/v1` route, which
/// serves one of these tables only with `dump <table> --to`. This copy
/// lets the shared command layer classify the output before the command
/// runs, so a front end that must not store a secret never exports one.
/// A test in `mimid-server` keeps the two lists equal.
pub const KEY_MATERIAL_TABLES: [&str; 3] = ["hub_secret", "token", "provider_signing_key"];

/// Whether `table` is one of [`KEY_MATERIAL_TABLES`].
#[must_use]
pub fn is_key_material_table(table: &str) -> bool {
    KEY_MATERIAL_TABLES.contains(&table)
}

/// One admin request, without its origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    method: Method,
    path: String,
    body: Option<RequestBody>,
    response: ResponseKind,
}

impl Request {
    pub(crate) fn new(
        method: Method,
        path: String,
        body: Option<RequestBody>,
        response: ResponseKind,
    ) -> Self {
        Self {
            method,
            path,
            body,
            response,
        }
    }

    /// The method to send.
    #[must_use]
    pub const fn method(&self) -> Method {
        self.method
    }

    /// The path, including `/local/v1` and any query.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The typed body, if this request has one.
    #[must_use]
    pub const fn body(&self) -> Option<&RequestBody> {
        self.body.as_ref()
    }

    /// The JSON body, if this request has one.
    ///
    /// # Errors
    ///
    /// Returns the serializer's error, if the body cannot be encoded.
    pub fn body_json(&self) -> Result<Option<String>, serde_json::Error> {
        self.body.as_ref().map(RequestBody::to_json).transpose()
    }

    /// The kind of answer this request expects.
    #[must_use]
    pub const fn response_kind(&self) -> ResponseKind {
        self.response
    }
}

/// The body of one admin command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestBody {
    /// `remove` or `ban`.
    RemoveUser(RemoveUserRequest),
    /// `add-user`.
    AddUser(AddUserRequest),
    /// `consent-policy <user> explicit|implicit`.
    ConsentPolicy(ConsentPolicyRequest),
    /// `token`, when it has a name.
    IssueToken(IssueTokenRequest),
    /// `set-name`.
    SetName(SetNameRequest),
    /// `set-attr`.
    SetAttribute(SetAttributeRequest),
    /// `danger sql`.
    DangerSql(DangerSqlRequest),
    /// `peers forget`.
    ForgetPeer(ForgetPeerRequest),
}

impl RequestBody {
    /// The body's compact JSON, with the same members the CLI sent
    /// before this crate existed.
    ///
    /// # Errors
    ///
    /// Returns the serializer's error.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

impl Serialize for RequestBody {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::RemoveUser(body) => body.serialize(serializer),
            Self::AddUser(body) => body.serialize(serializer),
            Self::ConsentPolicy(body) => body.serialize(serializer),
            Self::IssueToken(body) => body.serialize(serializer),
            Self::SetName(body) => body.serialize(serializer),
            Self::SetAttribute(body) => body.serialize(serializer),
            Self::DangerSql(body) => body.serialize(serializer),
            Self::ForgetPeer(body) => body.serialize(serializer),
        }
    }
}

/// The body of `remove` and `ban`.
///
/// The fields are in the order of the CLI's old `serde_json::json!`
/// body, whose map is sorted by key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveUserRequest {
    /// Whether to ban as well as remove.
    #[serde(default)]
    pub ban: bool,
    /// The user to remove.
    pub user: String,
}

/// The body of `add-user`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddUserRequest {
    /// The local user's URI.
    pub user: String,
}

/// The body of `token` when a name was supplied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueTokenRequest {
    /// The token's name.
    pub name: Option<String>,
}

/// The body of `set-name`. An empty string clears the name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetNameRequest {
    /// The display name.
    pub name: String,
}

/// One attribute to set, or to remove when its value is null.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributeRequest(pub String, pub Option<String>);

/// The body of `set-attr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetAttributeRequest {
    /// The key and its new value, or null to remove it.
    pub attribute: AttributeRequest,
}

/// The body of `danger sql`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DangerSqlRequest {
    /// The statement. It is never logged.
    pub statement: String,
}

/// The body of `peers forget`.
///
/// As with [`RemoveUserRequest`], the fields keep the old JSON's
/// sorted-key order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForgetPeerRequest {
    /// One observation kind, or every one when null.
    pub kind: Option<String>,
    /// The peer's domain.
    pub peer: String,
}

/// A successful response: the original JSON and its typed form.
///
/// `Debug` prints only the response kind and length, because token
/// issuance, private key export and key-material dumps are secret.
#[derive(Clone)]
pub struct AdminResponse {
    body: String,
    answer: Answer,
    /// The HTTP status, when this came from a transport that has one.
    /// A test or another transport's `AdminResponse::new` leaves it
    /// unknown.
    status: Option<u16>,
}

impl AdminResponse {
    /// Pairs a listener's exact JSON body with its decoded answer.
    ///
    /// [`crate::AdminClient`] does this after strict decoding. A caller
    /// building a response for a test or another transport is
    /// responsible for the two matching; the body may contain a bearer
    /// token, a private key or key material. The status is unknown.
    #[must_use]
    pub fn new(body: String, answer: Answer) -> Self {
        Self {
            body,
            answer,
            status: None,
        }
    }

    /// [`new`](Self::new), with the HTTP status `status` the transport
    /// received.
    #[must_use]
    pub fn with_status(body: String, answer: Answer, status: u16) -> Self {
        Self {
            body,
            answer,
            status: Some(status),
        }
    }

    /// The HTTP status, if the transport recorded one.
    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        self.status
    }

    /// The answer exactly as the listener sent it.
    ///
    /// This may contain a bearer token, a private key or key material.
    /// Print it only where the operator asked for it, and never log it.
    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }

    /// The decoded, typed answer.
    #[must_use]
    pub const fn answer(&self) -> &Answer {
        &self.answer
    }

    /// Takes the original JSON body.
    ///
    /// This may contain a bearer token, a private key or key material.
    #[must_use]
    pub fn into_body(self) -> String {
        self.body
    }

    /// Takes the decoded answer.
    #[must_use]
    pub fn into_answer(self) -> Answer {
        self.answer
    }
}

impl std::fmt::Debug for AdminResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminResponse")
            .field("kind", &self.answer.kind_name())
            .field("body_bytes", &self.body.len())
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// The typed answer to one admin command.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub enum Answer {
    /// `hub-sender`.
    HubSender(HubSenderResponse),
    /// `rooms`.
    Rooms(RoomsResponse),
    /// `room`.
    Room(RoomSummary),
    /// `remove` or `ban`.
    Remove(RemoveResponse),
    /// `close-room`.
    CloseRoom(CloseRoomResponse),
    /// `drop-proposals`.
    DropProposals(DropProposalsResponse),
    /// `users`.
    Users(UsersResponse),
    /// `add-user`.
    AddUser(AddUserResponse),
    /// `token`.
    Token(TokenResponse),
    /// `tokens`.
    Tokens(TokensResponse),
    /// `revoke-token`.
    RevokeToken(RevokeTokenResponse),
    /// `consent`.
    Consent(ConsentResponse),
    /// `consent-policy`.
    ConsentPolicy(ConsentPolicyResponse),
    /// `provider-key`.
    ProviderKey(ProviderKeyResponse),
    /// `provider-key --private`.
    PrivateProviderKey(PrivateProviderKeyResponse),
    /// `dump tables`.
    DumpTables(DumpTablesResponse),
    /// `dump table`.
    DumpTable(DumpTableResponse),
    /// `danger sql`. Its answer carries only the rows changed, the
    /// rooms the hub then held and the warnings.
    DangerSql(DangerSqlResponse),
    /// `views room`.
    RoomView(RoomView),
    /// `views retention`.
    Retention(RetentionResponse),
    /// `views followers`.
    Followers(FollowersResponse),
    /// `views outbox`.
    Outbox(OutboxResponse),
    /// `views peers`.
    AdmissionPeers(AdmissionPeersResponse),
    /// `user`, `set-name` and `set-attr`.
    User(UserResponse),
    /// `delete-user`.
    DeleteUser(DeleteUserResponse),
    /// `peers`.
    Peers(PeerPostureResponse),
    /// `peers forget`.
    ForgetPeer(ForgetPeerResponse),
}

impl Answer {
    /// Decodes `body` as the answer `kind` names.
    ///
    /// Unknown fields, missing fields, wrong types and trailing bytes
    /// are errors.
    ///
    /// # Errors
    ///
    /// Returns the JSON error on any of those.
    pub fn decode(kind: ResponseKind, body: &[u8]) -> Result<Self, serde_json::Error> {
        match kind {
            ResponseKind::HubSender => serde_json::from_slice(body).map(Self::HubSender),
            ResponseKind::Rooms => serde_json::from_slice(body).map(Self::Rooms),
            ResponseKind::Room => serde_json::from_slice(body).map(Self::Room),
            ResponseKind::Remove => serde_json::from_slice(body).map(Self::Remove),
            ResponseKind::CloseRoom => serde_json::from_slice(body).map(Self::CloseRoom),
            ResponseKind::DropProposals => serde_json::from_slice(body).map(Self::DropProposals),
            ResponseKind::Users => serde_json::from_slice(body).map(Self::Users),
            ResponseKind::AddUser => serde_json::from_slice(body).map(Self::AddUser),
            ResponseKind::Token => serde_json::from_slice(body).map(Self::Token),
            ResponseKind::Tokens => serde_json::from_slice(body).map(Self::Tokens),
            ResponseKind::RevokeToken => serde_json::from_slice(body).map(Self::RevokeToken),
            ResponseKind::Consent => serde_json::from_slice(body).map(Self::Consent),
            ResponseKind::ConsentPolicy => serde_json::from_slice(body).map(Self::ConsentPolicy),
            ResponseKind::ProviderKey => serde_json::from_slice(body).map(Self::ProviderKey),
            ResponseKind::PrivateProviderKey => {
                serde_json::from_slice(body).map(Self::PrivateProviderKey)
            }
            ResponseKind::DumpTables => serde_json::from_slice(body).map(Self::DumpTables),
            ResponseKind::DumpTable => serde_json::from_slice(body).map(Self::DumpTable),
            ResponseKind::DangerSql => serde_json::from_slice(body).map(Self::DangerSql),
            ResponseKind::RoomView => serde_json::from_slice(body).map(Self::RoomView),
            ResponseKind::Retention => serde_json::from_slice(body).map(Self::Retention),
            ResponseKind::Followers => serde_json::from_slice(body).map(Self::Followers),
            ResponseKind::Outbox => serde_json::from_slice(body).map(Self::Outbox),
            ResponseKind::AdmissionPeers => serde_json::from_slice(body).map(Self::AdmissionPeers),
            ResponseKind::User => serde_json::from_slice(body).map(Self::User),
            ResponseKind::DeleteUser => serde_json::from_slice(body).map(Self::DeleteUser),
            ResponseKind::Peers => serde_json::from_slice(body).map(Self::Peers),
            ResponseKind::ForgetPeer => serde_json::from_slice(body).map(Self::ForgetPeer),
        }
    }

    /// Whether this answer's content is secret.
    ///
    /// The same classification as the command that produced it
    /// ([`Command::output_is_secret`](crate::Command::output_is_secret)):
    /// a bearer token, the provider's private signing key, or the rows of
    /// a table the server marks as key material. A `danger sql` answer is
    /// not secret: it carries only the rows changed, the rooms the hub
    /// then held and the warnings.
    #[must_use]
    pub fn is_secret(&self) -> bool {
        match self {
            Self::Token(_) | Self::PrivateProviderKey(_) => true,
            Self::DumpTable(dump) => is_key_material_table(&dump.table),
            _ => false,
        }
    }

    /// The variant's name, for diagnostics without its contents.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::HubSender(_) => "HubSender",
            Self::Rooms(_) => "Rooms",
            Self::Room(_) => "Room",
            Self::Remove(_) => "Remove",
            Self::CloseRoom(_) => "CloseRoom",
            Self::DropProposals(_) => "DropProposals",
            Self::Users(_) => "Users",
            Self::AddUser(_) => "AddUser",
            Self::Token(_) => "Token",
            Self::Tokens(_) => "Tokens",
            Self::RevokeToken(_) => "RevokeToken",
            Self::Consent(_) => "Consent",
            Self::ConsentPolicy(_) => "ConsentPolicy",
            Self::ProviderKey(_) => "ProviderKey",
            Self::PrivateProviderKey(_) => "PrivateProviderKey",
            Self::DumpTables(_) => "DumpTables",
            Self::DumpTable(_) => "DumpTable",
            Self::DangerSql(_) => "DangerSql",
            Self::RoomView(_) => "RoomView",
            Self::Retention(_) => "Retention",
            Self::Followers(_) => "Followers",
            Self::Outbox(_) => "Outbox",
            Self::AdmissionPeers(_) => "AdmissionPeers",
            Self::User(_) => "User",
            Self::DeleteUser(_) => "DeleteUser",
            Self::Peers(_) => "Peers",
            Self::ForgetPeer(_) => "ForgetPeer",
        }
    }
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind_name())
    }
}

/// `GET /local/v1/hub-sender`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HubSenderResponse {
    /// The hub's signature key.
    pub signature_key: String,
    /// The hub's external-sender identity.
    pub identity: String,
}

/// Opaque bytes, as the server writes them: text when UTF-8, otherwise
/// a base64url object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Opaque {
    /// UTF-8 text.
    Text(String),
    /// Bytes that are not UTF-8.
    Base64Url(Base64Url),
}

/// The non-UTF-8 form of [`Opaque`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Base64Url {
    /// Unpadded base64url.
    pub base64url: String,
}

/// One hosted or closed room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoomSummary {
    /// The room ID.
    pub room_id: String,
    /// The MLS group ID, base64url.
    pub group_id: String,
    /// The current epoch.
    pub epoch: u64,
    /// The leaves and their opaque identities.
    pub members: Vec<RoomMember>,
    /// The room's participant list, if it has one.
    pub participants: Option<Vec<RoomParticipant>>,
    /// The room's role list, if it has one.
    pub roles: Option<Vec<RoomRole>>,
    /// When an operator closed it, or null while hosted.
    pub closed_at: Option<u64>,
}

/// One member leaf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomMember {
    /// The leaf index.
    pub leaf: u32,
    /// The member's opaque identity.
    pub identity: Opaque,
}

/// One participant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomParticipant {
    /// The user's opaque identity.
    pub user: Opaque,
    /// The user's role index.
    pub role: u32,
}

/// One role name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomRole {
    /// The role index.
    pub index: u32,
    /// Its name.
    pub name: String,
}

/// `GET /local/v1/rooms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomsResponse {
    /// Every room.
    pub rooms: Vec<RoomSummary>,
}

/// `POST /local/v1/rooms/{roomId}/remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveResponse {
    /// The server's result, `"proposed"`.
    pub result: String,
}

/// `POST /local/v1/rooms/{roomId}/close`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloseRoomResponse {
    /// The room.
    pub room_id: String,
    /// When it was closed.
    pub closed_at: u64,
}

/// `POST /local/v1/rooms/{roomId}/drop-proposals`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DropProposalsResponse {
    /// The room.
    pub room_id: String,
    /// Its epoch.
    pub epoch: u64,
    /// How many proposals were dropped.
    pub dropped: u64,
}

/// A local account's keyMaterial consent policy (decision
/// mimid-1wgh.369). INVENTED, NOT FROM SPEC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "lowercase")]
pub enum ConsentMode {
    /// KeyPackages are handed out only after the target's consent.
    Explicit,
    /// Allowed unless a matching revoke exists.
    Implicit,
}

impl ConsentMode {
    /// The mode's wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Implicit => "implicit",
        }
    }

    /// Parses `explicit` or `implicit`; anything else is `None`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "explicit" => Some(Self::Explicit),
            "implicit" => Some(Self::Implicit),
            _ => None,
        }
    }
}

/// The body of `POST /local/v1/users/{user}/consent-policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConsentPolicyRequest {
    /// The policy to set.
    pub consent_mode: ConsentMode,
}

/// The answer of `GET` and `POST /local/v1/users/{user}/consent-policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConsentPolicyResponse {
    /// The user's URI.
    pub user: String,
    /// The account's consent policy.
    pub consent_mode: ConsentMode,
}

/// One account from `GET /local/v1/users`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserAccount {
    /// The user's URI.
    pub user: String,
    /// The account's ULID.
    pub account_id: String,
    /// When it was created, in milliseconds.
    pub created_at: u64,
    /// The account's keyMaterial consent policy (decision
    /// mimid-1wgh.369).
    pub consent_mode: ConsentMode,
}

/// `GET /local/v1/users`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsersResponse {
    /// Every account.
    pub users: Vec<UserAccount>,
}

/// `POST /local/v1/users`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddUserResponse {
    /// The new user's URI.
    pub user: String,
    /// The new account's ULID.
    pub account_id: String,
}

/// `POST /local/v1/users/{user}/tokens`.
///
/// The bearer token is shown once and is secret. `Debug` redacts it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenResponse {
    /// The token itself.
    pub token: String,
    /// Its id, for listing and revocation.
    pub id: String,
    /// Its name, if any.
    pub name: Option<String>,
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenResponse")
            .field("token", &"<redacted>")
            .field("id", &self.id)
            .field("name", &self.name)
            .finish()
    }
}

/// One token's metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenInfo {
    /// The token's id.
    pub id: String,
    /// Its name, if any.
    pub name: Option<String>,
    /// When it was issued, in milliseconds.
    pub created_at: u64,
    /// When it was last used, to the server's granularity, or null.
    pub last_used_at: Option<u64>,
    /// When it was revoked, or null while valid.
    pub revoked_at: Option<u64>,
}

/// `GET /local/v1/users/{user}/tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokensResponse {
    /// The user's tokens.
    pub tokens: Vec<TokenInfo>,
}

/// `POST /local/v1/tokens/{id}/revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeTokenResponse {
    /// The token id.
    pub id: String,
    /// `"revoked"` or `"already-revoked"`.
    pub result: String,
}

/// A consent decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsentDecision {
    /// Consent granted.
    Grant,
    /// Consent revoked.
    Revoke,
}

/// One consent entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConsentEntry {
    /// Who asked.
    pub requester: String,
    /// Who it is about.
    pub target: String,
    /// The room, or null for any room.
    pub room: Option<String>,
    /// The decision, or null for a held request.
    pub decision: Option<ConsentDecision>,
    /// The sending provider.
    pub from: String,
    /// When it arrived, in milliseconds.
    pub received_at: u64,
}

/// `GET /local/v1/consent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentResponse {
    /// The entries.
    pub consent: Vec<ConsentEntry>,
}

/// `GET /local/v1/provider-key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProviderKeyResponse {
    /// The DNS selector.
    pub selector: String,
    /// The public key, standard base64.
    pub public_key: String,
    /// The DNS name for the record.
    pub dns_name: String,
    /// The TXT record's text.
    pub dns_txt: String,
}

/// `GET /local/v1/provider-key/private`.
///
/// The private key seed is secret. `Debug` redacts it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrivateProviderKeyResponse {
    /// The DNS selector.
    pub selector: String,
    /// The private seed, lower-case hex.
    pub private_key_hex: String,
    /// The public key, standard base64.
    pub public_key: String,
}

impl std::fmt::Debug for PrivateProviderKeyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateProviderKeyResponse")
            .field("selector", &self.selector)
            .field("private_key_hex", &"<redacted>")
            .field("public_key", &self.public_key)
            .finish()
    }
}

/// One table in `GET /local/v1/dump/tables`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TableInfo {
    /// The table's name.
    pub table: String,
    /// Its row count.
    pub rows: i64,
    /// Whether it holds key material.
    pub key_material: bool,
}

/// `GET /local/v1/dump/tables`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DumpTablesResponse {
    /// Every table.
    pub tables: Vec<TableInfo>,
}

/// `GET /local/v1/dump/tables/{table}`.
///
/// Rows may hold key material. `Debug` prints only their count.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DumpTableResponse {
    /// The table's name.
    pub table: String,
    /// Its rows, each an object of column values.
    pub rows: Vec<BTreeMap<String, serde_json::Value>>,
}

impl std::fmt::Debug for DumpTableResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DumpTableResponse")
            .field("table", &self.table)
            .field("rows", &self.rows.len())
            .finish_non_exhaustive()
    }
}

/// `POST /local/v1/danger/sql`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DangerSqlResponse {
    /// The rows the statement changed.
    pub rows: u64,
    /// How many rooms the hub then held.
    pub rooms: usize,
    /// The tables it named that cost another provider or user.
    pub warnings: Vec<String>,
}

/// One kind of room event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoomEvent {
    /// The event kind.
    pub kind: String,
    /// How many rows.
    pub stored: i64,
    /// The first sequence.
    pub first_seq: i64,
    /// The last sequence.
    pub last_seq: i64,
    /// The first acceptance time.
    pub first_accepted_at: i64,
    /// The last acceptance time.
    pub last_accepted_at: i64,
}

/// The first and last fanout sequence kept, either possibly null.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FanoutSeqKept {
    /// The first.
    pub first: Option<i64>,
    /// The last.
    pub last: Option<i64>,
}

/// One inclusive run of fanout sequences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoomRun {
    /// The first sequence.
    pub first_seq: i64,
    /// The last sequence.
    pub last_seq: i64,
}

/// What one destination can still fetch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomDestination {
    /// The destination's domain.
    pub domain: String,
    /// How many fanout rows are stored for it.
    pub stored: i64,
    /// The runs of sequences those rows make.
    pub runs: Vec<RoomRun>,
    /// Whether the runs are one unbroken stretch.
    pub contiguous: bool,
}

/// `GET /local/v1/views/rooms/{roomId}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoomView {
    /// The room.
    pub room: String,
    /// The next fanout sequence.
    pub next_fanout_seq: i64,
    /// The room's log by kind.
    pub events: Vec<RoomEvent>,
    /// What retention has left.
    pub fanout_seq_kept: FanoutSeqKept,
    /// Each destination's stored rows and runs.
    pub destinations: Vec<RoomDestination>,
}

/// The hub log's retention.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HubLog {
    /// How many events.
    pub events: i64,
    /// The oldest acceptance time, or null.
    pub oldest_accepted_at: Option<i64>,
    /// The newest acceptance time, or null.
    pub newest_accepted_at: Option<i64>,
}

/// The follower log's retention.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FollowerLog {
    /// How many events.
    pub events: i64,
    /// The oldest hub timestamp, or null.
    pub oldest_hub_timestamp: Option<i64>,
    /// The newest hub timestamp, or null.
    pub newest_hub_timestamp: Option<i64>,
}

/// `GET /local/v1/views/retention`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetentionResponse {
    /// The hub log.
    pub hub_log: HubLog,
    /// The follower log.
    pub follower_log: FollowerLog,
}

/// One room this server follows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FollowerView {
    /// The room.
    pub room: String,
    /// Its hub.
    pub hub: String,
    /// When this server first saw it.
    pub first_seen: i64,
    /// How many events are held.
    pub events: i64,
    /// The oldest hub timestamp, or null.
    pub oldest_hub_timestamp: Option<i64>,
    /// The newest hub timestamp, or null.
    pub newest_hub_timestamp: Option<i64>,
    /// What retention has already taken.
    pub swept: i64,
    /// The highest fanout sequence held, or null.
    pub highest_fanout_seq: Option<i64>,
    /// The first sequence known to be missing, or null.
    pub gap_from: Option<i64>,
    /// Whether the hub said the missing range is out of its retention.
    pub gap_unfillable: bool,
}

/// `GET /local/v1/views/followers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FollowersResponse {
    /// Every followed room.
    pub followers: Vec<FollowerView>,
}

/// The fanout outbox's limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutboxLimits {
    /// The most rows per destination.
    pub max_rows: u64,
    /// The most body octets per destination.
    pub max_bytes: u64,
    /// The warning threshold, in percent.
    pub warn_percent: u8,
}

/// One destination's share of the fanout outbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutboxDestination {
    /// The destination's domain.
    pub domain: String,
    /// Whether it is this hub.
    pub own: bool,
    /// Rows queued.
    pub queued_rows: u64,
    /// Their body octets.
    pub queued_bytes: u64,
    /// When the oldest was enqueued, or null.
    pub oldest_enqueued_at: Option<u64>,
    /// Its age, or null.
    pub oldest_age_ms: Option<u64>,
    /// Whether the queue is near full.
    pub near_full: bool,
    /// Whether the queue is at its cap.
    pub at_cap: bool,
    /// Fanouts shed for it.
    pub shed_rows: u64,
    /// When the last was shed, or null.
    pub last_shed_at: Option<u64>,
}

/// `GET /local/v1/views/outbox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxResponse {
    /// The hub's current time.
    pub now: u64,
    /// The queue limits.
    pub limits: OutboxLimits,
    /// Every destination with rows or a shedding history.
    pub destinations: Vec<OutboxDestination>,
}

/// The admission limits in `views peers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdmissionLimits {
    /// Open connections per source.
    pub source_connections: usize,
    /// TLS handshakes per source in the window.
    pub source_handshakes: usize,
    /// The handshake window.
    pub handshake_window_ms: u64,
    /// Request bodies per source.
    pub source_bodies: usize,
    /// Connections for a peer with violations.
    pub boxed_peer_connections: usize,
}

/// One authenticated peer in `views peers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PeerAdmission {
    /// The peer's authenticated domain.
    pub domain: String,
    /// Whether it is blocked.
    pub blocked: bool,
    /// Its violations.
    pub violations: u32,
    /// Whether it is in its penalty.
    pub in_penalty: bool,
    /// When that ends, or null.
    pub penalty_ends_at: Option<u64>,
    /// How long remains.
    pub penalty_remaining_ms: u64,
    /// Its connection cap, or null when it has none.
    pub connection_cap: Option<usize>,
    /// Its refusals in the window.
    pub refusals: u32,
    /// Its open connections.
    pub connections: usize,
}

/// One source in `views peers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceView {
    /// The address, or the IPv6 /64.
    pub source: String,
    /// Its open connections.
    pub connections: usize,
    /// Its bodies being read.
    pub bodies: usize,
    /// Its refusals in the window.
    pub refusals: u32,
}

/// `GET /local/v1/views/peers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdmissionPeersResponse {
    /// The server's current time.
    pub now: u64,
    /// The refusal window, in seconds.
    pub window_s: u64,
    /// The admission limits.
    pub limits: AdmissionLimits,
    /// Blocked domains.
    pub blocked: Vec<String>,
    /// Peers with a penalty, a connection, or a block.
    pub peers: Vec<PeerAdmission>,
    /// Sources with a connection, a body, or a refusal.
    pub sources: Vec<SourceView>,
}

/// `GET /local/v1/users/{user}` and the answer to a profile change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserResponse {
    /// The user.
    pub user: String,
    /// The display name, or null.
    pub display_name: Option<String>,
    /// The user's attributes.
    pub attributes: BTreeMap<String, serde_json::Value>,
}

/// What `delete-user` removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemovedUserRows {
    /// Bearer tokens.
    pub tokens: u64,
    /// Clients.
    pub clients: u64,
    /// KeyPackages.
    pub key_packages: u64,
    /// Blobs.
    pub blobs: u64,
    /// Their octets.
    pub blob_octets: u64,
    /// Claims against the user's KeyPackages.
    pub key_package_claims: u64,
}

/// What `delete-user` left.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LeftUserRows {
    /// Hosted rooms the user was still in.
    pub hosted_rooms: u64,
}

/// `DELETE /local/v1/users/{user}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteUserResponse {
    /// The deleted user.
    pub user: String,
    /// What was removed.
    pub removed: RemovedUserRows,
    /// What was left.
    pub left: LeftUserRows,
}

/// A peer's franking mode in `peers`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FrankingMode {
    /// Refuse unfranked messages.
    Require,
    /// Learn the peer's behavior.
    Learn,
    /// Allow unfranked messages.
    Allow,
}

/// One observation row in `peers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PeerObservation {
    /// The observation kind.
    pub kind: String,
    /// Its class.
    pub class: String,
    /// The first sighting.
    pub first_seen: u64,
    /// The last sighting.
    pub last_seen: u64,
    /// How many in all.
    pub count: u64,
}

/// One peer in `peers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRow {
    /// The peer's domain.
    pub peer: String,
    /// Its franking mode.
    pub franking: FrankingMode,
    /// Whether its clients were seen franking.
    pub pinned: bool,
    /// Its observations.
    pub observations: Vec<PeerObservation>,
}

/// `GET /local/v1/peers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerPostureResponse {
    /// Every peer with a row, a configured mode, or a pin.
    pub peers: Vec<PeerRow>,
}

/// `POST /local/v1/peers/forget`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForgetPeerResponse {
    /// How many rows were removed.
    pub removed: u64,
}
