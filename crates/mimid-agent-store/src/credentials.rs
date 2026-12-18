//! The credentials the agent's front ends accept
//! (docs/design/frontend-auth.md §3; epic mimid-e13m, bead mimid-e13m.1;
//! per user, docs/design/multi-user-agent.md §4, bead mimid-vc8m.5):
//! named app passwords, one per device, each a user's, and the operator's
//! agent token, which is no user's.
//!
//! - **App passwords** ([`AppPassword`]) are `<name>.<secret>`: `<name>`
//!   the user's (`users.name`), `<secret>` 16 lowercase letters from the
//!   OS RNG, about 75 bits, shown once as four groups of four joined by
//!   `-` (`alice.kqzv-trwm-hpaf-dnye`). A presented one is split at its
//!   **last** dot, so a name with dots parses ([`split_app_password`]).
//!   The agent keeps no copy. The secret a client types is lowercased and
//!   stripped of spaces and hyphens before the check ([`normalize`]), so
//!   `alice.KQZV TRWM HPAF DNYE` works too; the name is compared octet for
//!   octet. INVENTED, NOT FROM SPEC (Mark, 2026-12-09; note §4).
//! - **The agent token** (`<state_dir>/agent-token`) is the operator's
//!   ([`Logins::set_operator_token`]; note §4: "it stays as today and
//!   means the operator"). It is kept as its SHA-256 in the global table
//!   `operator_token`, compared as given, case and all. It admits a
//!   front-end process ([`Logins::check_hello`]) as no user. As a user's
//!   login (JMAP, IRC) it is taken only while the database has exactly
//!   one user, enabled, and is then that user's, whatever username comes
//!   with it; with several users it is refused as a wrong password would
//!   be (bead mimid-vc8m.5). Its
//!   login's id is the negated row id ([`Login::is_operator`]), so it
//!   never equals an app password's, and a replaced token's sessions close
//!   like a revoked app password's. It is not offered over SCRAM.
//! - **Storage**: a SCRAM-SHA-256 verifier per app password ([`scram`];
//!   decision A2: no SCRAM-SHA-1, no argon2id), 4,096 iterations, of the
//!   whole `<name>.<secret>` in its shown form, in the table `credentials`
//!   of the agent's database `mimid.sqlite`, under its own row of
//!   `schema_version` (`credentials`, [`SCHEMA_VERSION`]). The rows are
//!   per user (`user_id` first in their keys; bead mimid-vc8m.3). Every
//!   verifier of a user's uses that user's one SCRAM salt, in the user's
//!   row (`users.scram_salt`, note §2.2), so a plain login costs one
//!   PBKDF2 derivation however many credentials the user has.
//! - **Checks** are across users ([`Logins`]): the name picks the user and
//!   the secret is checked against that user's verifiers only.
//!   [`Logins::check_plain`] for a login that carries the secret (SASL
//!   PLAIN, PASS); [`Logins::check_bearer`] for HTTP, which keeps SHA-256
//!   of a token that passed, in memory only, so the next request with it
//!   is one hash; [`Logins::scram_start`] for SASL SCRAM-SHA-256, which
//!   picks the salt by the client's username. A username that comes with
//!   an app password must be its user's name. Each answers a [`Login`]: the
//!   credential's id and name, and the user it is ([`Login::tenant`]),
//!   which a session keeps so that revoking the credential can close it.
//! - **An unknown name** costs what a known one does: a plain login
//!   derives with a fake salt, and SCRAM sends one, HMAC-SHA-256 of the
//!   name under a server secret of [`SERVER_SECRET_LEN`] random octets
//!   (the global table `credential_secrets`) truncated to 16 octets, the
//!   same on every attempt ([`Logins::fake_salt`]); the exchange then
//!   fails at the proof as a wrong password does. A disabled user's
//!   credentials match nothing, with the user's own salt.
//! - **Per user** ([`Credentials`], opened for one [`Tenant`]): listing,
//!   adding and revoking one's own app passwords.
//! - **Revocation** ([`Credentials::revoke`]) marks the row; a revoked row
//!   is kept [`REVOKED_KEPT_MS`] so a listing can say so, then deleted at
//!   the user's next open, revoke or replace, and only the user's newest
//!   [`MAX_REVOKED`] are kept (bead mimid-hehk.293). Revoked rows are not
//!   held in memory: a listing reads them by the user's index.
//!   Another process (the `app-password` CLI) may write the table: a
//!   running daemon notices through SQLite's `PRAGMA data_version`
//!   ([`Logins::refresh`], which every check runs first, and which the
//!   daemon also runs on a timer), and [`Logins::changes`] then ticks, so
//!   sessions can look whether their credential is still active
//!   ([`Logins::is_active`]).
//! - **WebSocket tickets** ([`tickets`]): a browser cannot set
//!   `Authorization` on a WebSocket upgrade, so it trades a checked
//!   [`Login`] for a short-lived single-use ticket
//!   ([`Logins::mint_ticket`]) and presents that on the upgrade
//!   ([`Logins::redeem_ticket`]). A ticket is minted only from a `Login`,
//!   so it is this module's check carried one request further.
//!
//! Nothing here logs a secret, a token, the server secret, a verifier, a
//! SCRAM message or a presented name; the INFO events name the
//! credential.
//!
//! # Limitations
//!
//! - At most [`MAX_ACTIVE`] unrevoked credentials per user. INVENTED
//!   VALUE: it bounds the SCRAM candidates of a login (§3.1); nothing the
//!   agent knows (devices, front ends) counts a user's clients before they
//!   log in, so there is nothing to compute it from. At most
//!   [`MAX_REVOKED`] revoked ones, the same number.
//! - A revoked row past [`REVOKED_KEPT_MS`] is deleted at its user's next
//!   open, revoke or replace, not on a timer: until then it is listed,
//!   one of at most [`MAX_REVOKED`].
//! - A SCRAM client must type an app password in the form it was shown,
//!   with its name and hyphens: SCRAM proves knowledge of the exact
//!   octets, so the agent cannot normalise them. A plain login takes any
//!   spelling of the secret.
//! - The name is compared octet for octet: a phone that capitalises
//!   `alice` to `Alice` fails.
//! - The agent token is not a SCRAM credential: its verifier would have to
//!   be made under the one user's salt, and it is no user's.
//! - `last_used_at` is written at most once a [`LAST_USED_EVERY_MS`] per
//!   credential, so it can be that much behind. The agent token keeps no
//!   last use.
//! - When the table cannot be read again after a write of this process's
//!   (an add, replace, revoke or agent-token replacement, which then
//!   still succeeds; beads mimid-hehk.182 and mimid-hehk.352), or before
//!   a check, checks go by the rows read before, until a read succeeds:
//!   a revoked password or replaced agent token still logs in and a new
//!   one does not.
//! - The Bearer cache holds at most [`MAX_CACHED`] entries and is emptied
//!   when full.
//! - Every user's unrevoked rows are read again on each change to the
//!   database file, which any user's sync makes: at most [`MAX_ACTIVE`]
//!   per user, and the users are tens (note §5). A check then walks its
//!   own user's rows only.

pub mod limits;
pub mod scram;
pub mod tickets;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use hmac::{Hmac, KeyInit, Mac};
use mimid_agent_core::users::Account;
use mimid_agent_core::write_gate::{Turn, WriteGate};
use mimid_agent_core::{Tenant, UserId};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

use scram::{ClientFirst, ITERATIONS, KEY_LEN, SALT_LEN, ScramError, ServerFirst, Verifier};
use tickets::{Ticket, TicketError};

/// Test only: makes [`os_random`] fail, so a test can see how a caller
/// reports an OS RNG failure without an OS that fails.
#[cfg(test)]
mod rng_hook {
    use std::cell::Cell;

    thread_local! {
        static FAILS: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn fails() -> bool {
        FAILS.with(Cell::get)
    }

    pub(super) fn set(fail: bool) {
        FAILS.with(|fails| fails.set(fail));
    }
}

/// `octets` from the OS RNG.
fn os_random(octets: &mut [u8]) -> Result<(), getrandom::Error> {
    #[cfg(test)]
    if rng_hook::fails() {
        return Err(getrandom::Error::UNSUPPORTED);
    }
    getrandom::fill(octets)
}

/// This part's row in `schema_version`.
const SCHEMA_PART: &str = "credentials";

/// The schema of the credential tables. Version 3 (bead mimid-vc8m.5):
/// the salt is the user's row's, the agent token the operator's, and the
/// fake-salt key global. Versions 1 and 2 are refused, not converted
/// ([`CredentialError::OldSchema`]): their verifiers are of another salt
/// and another token form.
pub const SCHEMA_VERSION: i64 = 3;

/// The tables. `credentials.id` is numbered across users and never
/// reused (`AUTOINCREMENT`), and a unique index puts the user before it;
/// a name is unique among a user's unrevoked rows. `operator_token` holds
/// the agent token's SHA-256, one row, its id never reused, so a replaced
/// token's sessions see their id go. `credential_secrets` holds the key
/// of the fake salts. The last two are global: neither is a user's.
const SCHEMA: &str = "
CREATE TABLE credentials (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          user_id INTEGER NOT NULL REFERENCES users(id),
                          name TEXT NOT NULL,
                          kind TEXT NOT NULL,
                          salt BLOB NOT NULL,
                          iterations INTEGER NOT NULL,
                          stored_key BLOB NOT NULL,
                          server_key BLOB NOT NULL,
                          created_at INTEGER NOT NULL,
                          created_by TEXT NOT NULL,
                          last_used_at INTEGER,
                          last_used_by TEXT,
                          revoked_at INTEGER);
CREATE UNIQUE INDEX credentials_user_id ON credentials (user_id, id);
CREATE UNIQUE INDEX credentials_active_name ON credentials (user_id, name)
    WHERE revoked_at IS NULL;
CREATE TABLE operator_token (id INTEGER PRIMARY KEY AUTOINCREMENT,
                             digest BLOB NOT NULL,
                             created_at INTEGER NOT NULL);
CREATE TABLE credential_secrets (key TEXT PRIMARY KEY NOT NULL,
                                 value BLOB NOT NULL);
";

/// The table of schema versions every part of the database shares; made
/// only if missing, as mimid-agent-core and the store make it.
const SCHEMA_VERSIONS: &str = "
CREATE TABLE IF NOT EXISTS schema_version (part TEXT PRIMARY KEY NOT NULL,
                                           version INTEGER NOT NULL);
";

/// The `credential_secrets` row of the key the fake salts are made with.
const FAKE_SALT_KEY: &str = "fake_salt_key";

/// The octets of the server secret the fake salts are made with
/// (docs/design/multi-user-agent.md §4). INVENTED, NOT FROM SPEC.
pub const SERVER_SECRET_LEN: usize = 32;

/// The most unrevoked credentials a user may have. INVENTED VALUE, NOT
/// FROM SPEC (docs/design/frontend-auth.md §3.1).
pub const MAX_ACTIVE: usize = 64;

/// The longest credential name.
pub const MAX_NAME_LEN: usize = 32;

/// The longest user name a login may name: the users table's own limit
/// (`mimid_agent_core::users::MAX_NAME_LEN`). A presented name past it is
/// no user's, and is refused without a derivation.
pub const MAX_LOGIN_NAME_LEN: usize = mimid_agent_core::users::MAX_NAME_LEN;

/// The most octets of a presented secret read: a name of
/// [`MAX_LOGIN_NAME_LEN`], its dot and [`MAX_SECRET_LEN`]; the agent
/// token is shorter. Anything longer is refused unread.
pub const MAX_PRESENTED_LEN: usize = MAX_LOGIN_NAME_LEN + 1 + MAX_SECRET_LEN;

/// The most octets of an app password's secret as typed, spaces and
/// hyphens included ([`normalize`]).
pub const MAX_SECRET_LEN: usize = 64;

/// How long a revoked row is kept, in milliseconds: 30 days. INVENTED
/// VALUE, NOT FROM SPEC (§3.1).
pub const REVOKED_KEPT_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// The most revoked rows kept per user, the newest: as many as the user
/// may have unrevoked ([`MAX_ACTIVE`]), so a listing can name every
/// device the user could have had at once as revoked, and a loop of adds
/// and revokes leaves no more than that (bead mimid-hehk.293). Derived
/// from [`MAX_ACTIVE`], itself INVENTED.
pub const MAX_REVOKED: usize = MAX_ACTIVE;

/// How often `last_used_at` is written per credential, at most, in
/// milliseconds. INVENTED VALUE, NOT FROM SPEC (§3.1).
pub const LAST_USED_EVERY_MS: u64 = 60 * 1000;

/// The most entries of the Bearer cache. INVENTED VALUE, NOT FROM SPEC.
pub const MAX_CACHED: usize = 1024;

/// The name of the agent token's login.
pub const AGENT_TOKEN_NAME: &str = "agent-token";

/// Letters in an app password's secret.
pub const APP_PASSWORD_LETTERS: usize = 16;

/// How long SQLite waits for another writer.
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// A credential's id: an integer never reused. An app password's is its
/// row's, from 1; the agent token's is its row's negated
/// ([`Login::is_operator`]).
///
/// Serialized as the bare integer, as a push subscription keeps the one
/// that registered it ([`crate::push::Subscription::credential`]).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct CredentialId(pub i64);

impl std::fmt::Display for CredentialId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// What a credential row is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// A generated app password.
    AppPassword,
}

impl Kind {
    /// The name stored and shown: `app-password`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AppPassword => "app-password",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "app-password" => Some(Self::AppPassword),
            _ => None,
        }
    }
}

/// One credential as a listing shows it: never a secret or a verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CredentialInfo {
    /// Its id.
    pub id: CredentialId,
    /// Its name.
    pub name: String,
    /// Its kind.
    pub kind: Kind,
    /// When it was made, in milliseconds since the epoch.
    pub created_at: u64,
    /// By what: `cli`, `irc (<credential>)`.
    pub created_by: String,
    /// The last successful login, in milliseconds since the epoch.
    pub last_used_at: Option<u64>,
    /// The front end and peer of that login.
    pub last_used_by: Option<String>,
    /// When it was revoked, in milliseconds since the epoch.
    pub revoked_at: Option<u64>,
}

/// A successful login: which credential, and whose.
///
/// Made in two places only: by this module's checks, against the table
/// this process holds, which carry the [`Tenant`] of the user whose
/// credential matched ([`Login::tenant`]; docs/design/multi-user-agent.md
/// §3), none for the operator's token admitting a front end; and by
/// [`Login::from_agent`], from the agent's answer to a front end outside
/// its process, which holds no table (decision mimid-1wgh.284) and no
/// user's rows, and so has no `Tenant`. Only the first can mint a
/// WebSocket ticket ([`Logins::mint_ticket`]): a ticket stays this
/// process's check carried one request further, never a front end's word.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Login {
    /// The credential's id.
    pub id: CredentialId,
    /// The credential's name.
    pub name: String,
    /// Whether the agent checked it over the front-end socket, rather
    /// than this process against its own table.
    from_agent: bool,
    /// The user whose credential matched, for a login this process
    /// checked.
    tenant: Option<Tenant>,
}

impl Login {
    /// A login the table in this process checked, of `tenant`'s
    /// credential, or of the operator's token with no user.
    pub(crate) fn checked(id: CredentialId, name: String, tenant: Option<Tenant>) -> Self {
        Self {
            id,
            name,
            from_agent: false,
            tenant,
        }
    }

    /// The user whose credential this login matched: the only way a front
    /// end in this process comes to a [`Tenant`] for a connection
    /// (docs/design/multi-user-agent.md §3). `None` for
    /// [`Login::from_agent`], whose front end holds no user's rows, and
    /// for the operator's token admitting a front end
    /// ([`Logins::check_hello`]).
    #[must_use]
    pub fn tenant(&self) -> Option<&Tenant> {
        self.tenant.as_ref()
    }

    /// Whether the credential is the operator's agent token, not an app
    /// password (bead mimid-vc8m.5).
    #[must_use]
    pub fn is_operator(&self) -> bool {
        self.id.0 < 0
    }

    /// The login the agent answered a front end's `Login` or
    /// `ScramFinish` with (docs/design/agent-frontend-protocol.md §4.4,
    /// `Credential`), for an [`crate::api::Authenticator`] over the
    /// front-end socket (decision mimid-1wgh.284). It names the
    /// credential so the front end can end its sessions when the agent
    /// pushes its revocation; [`Logins::mint_ticket`] refuses it.
    #[must_use]
    pub fn from_agent(id: CredentialId, name: String) -> Self {
        Self {
            id,
            name,
            from_agent: true,
            tenant: None,
        }
    }

    /// Whether this login came from the agent's answer over the
    /// front-end socket ([`Login::from_agent`]).
    #[must_use]
    pub fn is_from_agent(&self) -> bool {
        self.from_agent
    }
}

/// A new app password, in the form it is shown: the user's name, a dot,
/// and four groups of four lowercase letters joined by `-`. Its `Debug`
/// output is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct AppPassword(String);

impl std::fmt::Debug for AppPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AppPassword(..)")
    }
}

impl AppPassword {
    /// The password as shown, `alice.kqzv-trwm-hpaf-dnye`.
    #[must_use]
    pub fn shown(&self) -> &str {
        &self.0
    }

    /// `user`'s app password with 16 letters from the OS RNG, without
    /// bias.
    fn generate(user: &str) -> Result<Self, CredentialError> {
        let mut letters = Vec::with_capacity(APP_PASSWORD_LETTERS);
        while letters.len() < APP_PASSWORD_LETTERS {
            let mut octets = [0u8; 32];
            getrandom::fill(&mut octets).map_err(|_| CredentialError::Random)?;
            // 234 = 9 × 26: octets at or past it are dropped, so each
            // letter is equally likely.
            letters.extend(
                octets
                    .iter()
                    .filter(|o| **o < 234)
                    .map(|o| b'a' + o % 26)
                    .take(APP_PASSWORD_LETTERS - letters.len()),
            );
        }
        Ok(Self(format!("{user}.{}", shown_form(&letters))))
    }
}

/// `letters`, 16 of them, as four groups of four joined by `-`.
fn shown_form(letters: &[u8]) -> String {
    letters
        .chunks(4)
        .map(|chunk| chunk.iter().map(|b| char::from(*b)).collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// What a client typed as an app password's secret, in the form it was
/// shown: ASCII letters lowercased, spaces and hyphens dropped, and the
/// rest exactly 16 letters `a` to `z`; `None` for anything else, or past
/// [`MAX_SECRET_LEN`] octets (docs/design/frontend-auth.md §3.2).
#[must_use]
pub fn normalize(presented: &[u8]) -> Option<String> {
    if presented.len() > MAX_SECRET_LEN {
        return None;
    }
    let mut letters = Vec::with_capacity(APP_PASSWORD_LETTERS);
    for octet in presented {
        match octet.to_ascii_lowercase() {
            b' ' | b'-' => {}
            letter @ b'a'..=b'z' => letters.push(letter),
            _ => return None,
        }
    }
    (letters.len() == APP_PASSWORD_LETTERS).then(|| shown_form(&letters))
}

/// The user name an app password `<name>.<secret>` names: what is before
/// its **last** dot, if that is a name a user can have
/// (`mimid_agent_core::users::is_user_name`: 1 to [`MAX_LOGIN_NAME_LEN`]
/// octets of UTF-8 with no control character). Whatever the secret is.
/// `None` for the agent token, which has no dot, and anything past
/// [`MAX_PRESENTED_LEN`]. INVENTED, NOT FROM SPEC
/// (docs/design/multi-user-agent.md §4).
#[must_use]
pub fn login_name(presented: &[u8]) -> Option<&str> {
    if presented.len() > MAX_PRESENTED_LEN {
        return None;
    }
    let dot = presented.iter().rposition(|b| *b == b'.')?;
    let name = std::str::from_utf8(&presented[..dot]).ok()?;
    mimid_agent_core::users::is_user_name(name).then_some(name)
}

/// An app password as presented, split at its last dot: the user name
/// ([`login_name`]) and the secret in its shown form ([`normalize`]).
/// `None` if either part is not one.
#[must_use]
pub fn split_app_password(presented: &[u8]) -> Option<(&str, String)> {
    let name = login_name(presented)?;
    let secret = normalize(&presented[name.len() + 1..])?;
    Some((name, secret))
}

/// Whether `username`, if a login came with one, is `name`, octet for
/// octet: a supplied username must be the name of the user the
/// credential is (docs/design/multi-user-agent.md §4).
#[must_use]
pub fn username_is(username: Option<&[u8]>, name: &str) -> bool {
    username.is_none_or(|username| username == name.as_bytes())
}

/// Whether `username`, if one came with `presented`, may: for an app
/// password, it is the password's `<name>`. The agent token names no
/// user, so a username with it is not compared, as before bead
/// mimid-vc8m.5 (docs/design/frontend-auth.md §3.4). The check a front
/// end outside the agent's process makes before it asks the agent, which
/// is given no username (docs/design/agent-frontend-protocol.md §4.4
/// `Login` has none); in this process [`Logins::check_plain`] makes the
/// same check.
#[must_use]
pub fn username_may_present(username: Option<&[u8]>, presented: &[u8]) -> bool {
    match username {
        None => true,
        Some(_) if !presented.contains(&b'.') => true,
        Some(username) => login_name(presented).is_some_and(|name| username == name.as_bytes()),
    }
}

/// One line about `info` for a listing (the CLI's, `/msg *mimid
/// passwords`): name, kind, when made and by what, the last use, and
/// whether revoked. Never a secret.
#[must_use]
pub fn describe(info: &CredentialInfo) -> String {
    let date = |ms: u64| crate::convert::utc_date(ms / 1000 * 1000);
    let mut line = format!(
        "{}  {}  made {} by {}",
        info.name,
        info.kind.as_str(),
        date(info.created_at),
        info.created_by
    );
    match (info.last_used_at, &info.last_used_by) {
        (Some(at), Some(by)) => line.push_str(&format!("  last used {} ({by})", date(at))),
        (Some(at), None) => line.push_str(&format!("  last used {}", date(at))),
        _ => line.push_str("  never used"),
    }
    if let Some(at) = info.revoked_at {
        line.push_str(&format!("  REVOKED {}", date(at)));
    }
    line
}

/// Whether `name` can name a credential: 1 to [`MAX_NAME_LEN`] of
/// `[a-z0-9-]`.
#[must_use]
pub fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Why the credentials could not be read or changed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialError {
    /// The database file could not be made.
    #[error("the credential database {}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The failure.
        #[source]
        source: std::io::Error,
    },
    /// SQLite failed.
    #[error("the credential database {}", path.display())]
    Database {
        /// The file.
        path: PathBuf,
        /// The failure.
        #[source]
        source: rusqlite::Error,
    },
    /// The table is of another schema version, or a row is malformed.
    #[error("the credential table is malformed: {0}")]
    Malformed(String),
    /// The database is of an earlier layout, which this version does not
    /// read or convert (beads mimid-vc8m.3, mimid-vc8m.5). Nothing in it
    /// was changed.
    #[error("the credential database {}", path.display())]
    OldSchema {
        /// The database file.
        path: PathBuf,
        /// The credential table's version in it, and the one read.
        #[source]
        old: mimid_agent_core::OldSchema,
    },
    /// The [`Tenant`] has no row in the database's `users`.
    #[error("the database has no such user")]
    NoUser,
    /// The name is not 1 to 32 of `[a-z0-9-]`, or is `agent-token`.
    #[error("{0:?} is not a credential name: use 1 to 32 of a-z, 0-9 and -")]
    Name(String),
    /// An unrevoked credential has the name already.
    #[error("a credential named {0:?} exists")]
    Exists(String),
    /// [`MAX_ACTIVE`] credentials are unrevoked already.
    #[error("there are {MAX_ACTIVE} credentials already; revoke one first")]
    TooMany,
    /// No unrevoked credential has the name.
    #[error("no credential is named {0:?}")]
    NoSuch(String),
    /// The OS RNG failed.
    #[error("the OS random number generator failed")]
    Random,
}

/// A credential as loaded.
#[derive(Debug, Clone)]
struct Row {
    info: CredentialInfo,
    verifier: Verifier,
}

/// The agent token as loaded: its login's id and its SHA-256.
#[derive(Clone)]
struct Operator {
    id: CredentialId,
    digest: [u8; 32],
}

/// What is read from the tables.
#[derive(Default)]
struct Loaded {
    accounts: Vec<Account>,
    /// The unrevoked rows, by user, so a check for one user walks that
    /// user's only (bead mimid-hehk.293). Revoked rows are not held: only
    /// a listing reads them ([`Credentials::list`]).
    rows: BTreeMap<UserId, Vec<Row>>,
    /// Whose each row of `rows` is.
    owners: HashMap<CredentialId, UserId>,
    operator: Option<Operator>,
    /// `PRAGMA data_version` when read; `None` before the first read and
    /// after a failed reload after this connection's own write
    /// ([`Logins::reload_after_write`]), which does not move it, so the
    /// next [`Logins::refresh`] reads again.
    data_version: Option<i64>,
}

impl Loaded {
    fn account(&self, user: UserId) -> Option<&Account> {
        self.accounts.iter().find(|a| a.tenant().user_id() == user)
    }

    fn by_name(&self, name: &str) -> Option<&Account> {
        self.accounts.iter().find(|a| a.name() == name)
    }

    /// The one user, if the database has exactly one and it is enabled:
    /// whom the agent token logs in as (bead mimid-vc8m.5).
    fn sole_user(&self) -> Option<&Account> {
        match self.accounts.as_slice() {
            [only] if !only.is_disabled() => Some(only),
            _ => None,
        }
    }

    fn is_enabled(&self, user: UserId) -> bool {
        self.account(user).is_some_and(|a| !a.is_disabled())
    }

    /// The unrevoked rows of `user`, enabled or not.
    fn rows_of(&self, user: UserId) -> &[Row] {
        self.rows.get(&user).map_or(&[], Vec::as_slice)
    }

    /// Unrevoked rows of enabled users.
    fn active(&self) -> impl Iterator<Item = &Row> {
        self.rows
            .iter()
            .filter(|(user, _)| self.is_enabled(**user))
            .flat_map(|(_, rows)| rows)
    }

    /// Unrevoked rows of `user`, if enabled: that user's only.
    fn active_of(&self, user: UserId) -> &[Row] {
        if self.is_enabled(user) {
            self.rows_of(user)
        } else {
            &[]
        }
    }

    fn is_active(&self, id: CredentialId) -> bool {
        if id.0 < 0 {
            self.operator.as_ref().is_some_and(|o| o.id == id)
        } else {
            self.owners.get(&id).is_some_and(|u| self.is_enabled(*u))
        }
    }

    /// Every active id, the agent token's included.
    fn active_ids(&self) -> BTreeSet<CredentialId> {
        self.active()
            .map(|r| r.info.id)
            .chain(self.operator.as_ref().map(|o| o.id))
            .collect()
    }

    /// Whether `login`, which a check answered earlier, would be answered
    /// now: its credential active, and, for the agent token as a user,
    /// that user still the database's one.
    fn still_valid(&self, login: &Login) -> bool {
        if !self.is_active(login.id) {
            return false;
        }
        match (&login.tenant, login.is_operator()) {
            (Some(tenant), true) => self.sole_user().is_some_and(|a| a.tenant() == tenant),
            _ => true,
        }
    }

    /// The rows a check for `user` walks ([`Loaded::active_of`]), and
    /// all the rows in memory: what the tests measure a lookup by.
    #[cfg(test)]
    fn rows_read_for(&self, user: UserId) -> (usize, usize) {
        (self.active_of(user).len(), self.owners.len())
    }

    fn operator_is(&self, presented: &[u8]) -> Option<CredentialId> {
        let operator = self.operator.as_ref()?;
        let digest: [u8; 32] = Sha256::digest(presented).into();
        bool::from(operator.digest.ct_eq(&digest)).then_some(operator.id)
    }
}

/// The key of the fake salts. Its `Debug` output is redacted.
#[derive(Clone)]
struct ServerSecret([u8; SERVER_SECRET_LEN]);

impl std::fmt::Debug for ServerSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerSecret(..)")
    }
}

/// The credential checks of an agent database, across its users
/// (docs/design/multi-user-agent.md §4; bead mimid-vc8m.5): what every
/// front end asks. Not tied to one user: a login names its user, and the
/// [`Login`] it answers carries that user's [`Tenant`]. Each user's own
/// listing and changes go through [`Credentials`]. See the module
/// documentation.
pub struct Logins {
    path: PathBuf,
    /// Shared with the write of a last use that waits for its turn in a
    /// task of its own ([`Logins::note_used`]).
    connection: Arc<Mutex<Connection>>,
    /// The file's write gate (`mimid_agent_core::write_gate`; bead
    /// mimid-vc8m.9): `connection` is watched, and every write takes a
    /// turn ([`Logins::writing`]), before the connection's lock.
    gate: Arc<WriteGate>,
    /// The key of the fake salts.
    server_secret: ServerSecret,
    loaded: Arc<Mutex<Loaded>>,
    /// SHA-256 of a token that passed a Bearer check, and its login.
    cache: Arc<Mutex<HashMap<[u8; 32], Login>>>,
    /// When `last_used_at` was last written, by credential.
    last_written: Mutex<HashMap<CredentialId, u64>>,
    /// The credentials that have logged in since the agent started
    /// ([`Logins::first_use`]).
    used_this_run: Mutex<BTreeSet<CredentialId>>,
    /// Ticks when the set of active credentials changes.
    changes: watch::Sender<u64>,
    /// Failed logins and unauthenticated connections (§7.1), shared by
    /// the front ends.
    limiter: Arc<limits::Limiter>,
    /// Outstanding WebSocket tickets ([`tickets`]).
    tickets: tickets::Tickets,
    /// Run once by the next [`Logins::reload`] between reading the rows
    /// and storing them, so a test can put another reload there, or make
    /// the reload fail by returning an error.
    #[cfg(test)]
    after_read: Arc<Mutex<Option<AfterRead>>>,
    /// Run once by the next check just before its PBKDF2 derivation, so
    /// a test can make a cache miss wait there.
    #[cfg(test)]
    before_derive: Arc<Mutex<Option<BeforeDerive>>>,
}

/// [`Logins::before_derive`]'s hook.
#[cfg(test)]
type BeforeDerive = Box<dyn FnOnce() + Send>;

/// [`Logins::after_read`]'s hook.
#[cfg(test)]
type AfterRead = Box<dyn FnOnce() -> Result<(), CredentialError> + Send>;

/// The part of [`Logins`] a credential check reads and writes. Cloning it
/// shares the database connection, the loaded rows and the Bearer cache
/// with the table, so an offloaded check sees the same state as one on
/// the caller's thread.
#[derive(Clone)]
struct CheckState {
    path: PathBuf,
    connection: Arc<Mutex<Connection>>,
    server_secret: ServerSecret,
    loaded: Arc<Mutex<Loaded>>,
    cache: Arc<Mutex<HashMap<[u8; 32], Login>>>,
    changes: watch::Sender<u64>,
    #[cfg(test)]
    after_read: Arc<Mutex<Option<AfterRead>>>,
    #[cfg(test)]
    before_derive: Arc<Mutex<Option<BeforeDerive>>>,
}

impl std::fmt::Debug for Logins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Logins")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// One user's credentials: the listing, adding and revoking of the user's
/// own app passwords, over the database's [`Logins`]. See the module
/// documentation.
pub struct Credentials {
    logins: Arc<Logins>,
    /// Whose credentials these are.
    tenant: Tenant,
    /// The user's URI (`users.user_uri`), for the log.
    user: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("path", &self.logins.path)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now_ms() -> u64 {
    crate::sync::now_ms()
}

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; KEY_LEN] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC takes a key of any length"));
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// Deletes `user`'s revoked rows past [`REVOKED_KEPT_MS`] and those past
/// the newest [`MAX_REVOKED`], on `connection`, which the caller holds
/// with a turn of the write gate: at the user's open, revoke and replace,
/// so a revoked row ends by one of those or by its count (bead
/// mimid-hehk.293). Walks the user's rows only (`credentials_user_id`).
fn purge_revoked(connection: &Connection, user: UserId) -> rusqlite::Result<usize> {
    purge_revoked_at(connection, user, now_ms())
}

/// [`purge_revoked`] with the clock given, for a test of its cutoff.
fn purge_revoked_at(connection: &Connection, user: UserId, at_ms: u64) -> rusqlite::Result<usize> {
    connection.execute(
        "DELETE FROM credentials
         WHERE user_id = ?1 AND revoked_at IS NOT NULL
           AND (revoked_at < ?2
                OR id NOT IN (SELECT id FROM credentials
                              WHERE user_id = ?1 AND revoked_at IS NOT NULL
                              ORDER BY revoked_at DESC, id DESC LIMIT ?3))",
        params![
            user,
            to_i64(at_ms.saturating_sub(REVOKED_KEPT_MS)),
            to_i64(MAX_REVOKED as u64)
        ],
    )
}

/// Why [`read_rows`] failed.
enum ReadError {
    Database(rusqlite::Error),
    /// The id of a row that does not parse.
    Malformed(i64),
}

/// The rows of `credentials` matching `filter` (an SQL condition over
/// `params`), by id: each its `user_id`, its information and its
/// verifier.
fn read_rows(
    connection: &Connection,
    filter: &str,
    params: impl rusqlite::Params,
) -> Result<Vec<(i64, CredentialInfo, Verifier)>, ReadError> {
    let mut statement = connection
        .prepare(&format!(
            "SELECT id, user_id, name, kind, salt, iterations, stored_key, server_key,
                    created_at, created_by, last_used_at, last_used_by, revoked_at
             FROM credentials WHERE {filter} ORDER BY id"
        ))
        .map_err(ReadError::Database)?;
    type Raw = (
        i64,
        i64,
        String,
        String,
        Vec<u8>,
        i64,
        Vec<u8>,
        Vec<u8>,
        i64,
        String,
        Option<i64>,
        Option<String>,
        Option<i64>,
    );
    let raws: Vec<Raw> = statement
        .query_map(params, |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
                row.get(8)?,
                row.get(9)?,
                row.get(10)?,
                row.get(11)?,
                row.get(12)?,
            ))
        })
        .and_then(Iterator::collect)
        .map_err(ReadError::Database)?;
    let unsigned = |v: i64| u64::try_from(v).unwrap_or(0);
    raws.into_iter()
        .map(
            |(
                id,
                user,
                name,
                kind,
                row_salt,
                iterations,
                stored,
                server,
                created_at,
                created_by,
                used_at,
                used_by,
                revoked_at,
            )| {
                let kind = Kind::parse(&kind).ok_or(ReadError::Malformed(id))?;
                let iterations = u32::try_from(iterations).map_err(|_| ReadError::Malformed(id))?;
                let verifier = Verifier::from_parts(row_salt, iterations, &stored, &server)
                    .ok_or(ReadError::Malformed(id))?;
                let info = CredentialInfo {
                    id: CredentialId(id),
                    name,
                    kind,
                    created_at: unsigned(created_at),
                    created_by,
                    last_used_at: used_at.map(unsigned),
                    last_used_by: used_by,
                    revoked_at: revoked_at.map(unsigned),
                };
                Ok((user, info, verifier))
            },
        )
        .collect()
}

impl Logins {
    /// The state a check uses, shared with this table.
    fn check_state(&self) -> CheckState {
        CheckState {
            path: self.path.clone(),
            connection: Arc::clone(&self.connection),
            server_secret: self.server_secret.clone(),
            loaded: Arc::clone(&self.loaded),
            cache: Arc::clone(&self.cache),
            changes: self.changes.clone(),
            #[cfg(test)]
            after_read: Arc::clone(&self.after_read),
            #[cfg(test)]
            before_derive: Arc::clone(&self.before_derive),
        }
    }

    /// The connection with the write gate's turn, for a write: the turn
    /// first, then the connection's lock, the order every writer of the
    /// file keeps (`mimid_agent_core::write_gate`). The turn is the
    /// caller's where it took one ([`WriteGate::turn`]); a turn within
    /// it.
    ///
    /// # Panics
    ///
    /// As [`WriteGate::enter`]: with debug assertions, on a thread that
    /// runs async tasks when the caller holds no turn.
    #[track_caller]
    fn writing(&self) -> (MutexGuard<'_, Connection>, Turn) {
        let turn = self.gate.enter();
        let connection = lock(&self.connection);
        (connection, turn)
    }

    /// The write gate of the database file
    /// ([`mimid_agent_core::write_gate`]): a caller in async code waits
    /// for a turn at it ([`WriteGate::turn`]) before a method here that
    /// writes and is not async ([`Logins::open`], [`Logins::credentials`],
    /// [`Logins::set_operator_token`]).
    #[must_use]
    pub fn write_gate(&self) -> &Arc<WriteGate> {
        &self.gate
    }

    /// Opens the credential checks of the database at `path` (the agent's
    /// `mimid.sqlite`), making the file (mode 0600, its directory 0700 if
    /// missing), the tables and the server secret if they do not exist.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Io`], [`CredentialError::Database`],
    /// [`CredentialError::OldSchema`] for a database of an earlier layout,
    /// which is left as it was, [`CredentialError::Malformed`] for a later
    /// schema version or a bad row, and [`CredentialError::Random`].
    ///
    /// # Panics
    ///
    /// As [`WriteGate::enter`], which it reaches: with debug
    /// assertions it aborts the process when called without a turn on a
    /// thread that drives async tasks. Call it outside async code, or
    /// inside [`WriteGate::with_turn`].
    pub fn open(path: &Path) -> Result<Self, CredentialError> {
        let io = |source| CredentialError::Io {
            path: path.to_owned(),
            source,
        };
        if let Some(parent) = path.parent() {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(io)?;
        }
        mimid_agent_core::create_database_file(path).map_err(io)?;
        let database = |source| CredentialError::Database {
            path: path.to_owned(),
            source,
        };
        let mut connection = Connection::open(path).map_err(database)?;
        connection.busy_timeout(BUSY_TIMEOUT).map_err(database)?;
        // Read before anything is written, so a database refused here is
        // left as it was (bead mimid-vc8m.3).
        if let Some(found) = mimid_agent_core::users::schema_version(&connection, SCHEMA_PART)
            .map_err(database)?
            .filter(|found| *found < SCHEMA_VERSION)
        {
            return Err(CredentialError::OldSchema {
                path: path.to_owned(),
                old: mimid_agent_core::OldSchema {
                    part: SCHEMA_PART.to_owned(),
                    found,
                    required: SCHEMA_VERSION,
                },
            });
        }
        connection
            .pragma_update(None, "secure_delete", true)
            .map_err(database)?;
        // A write-ahead log, as the other connections on this file set it
        // (decision mimid-1wgh.134); [`crate::db::Database::open`] says
        // why each of them sets a mode that belongs to the database.
        connection
            .pragma_update(None, "journal_mode", "WAL")
            .map_err(database)?;
        // Commits are not flushed to the device (decision mimid-1wgh.134
        // took the fsyncs; this gives them back). What NORMAL gives up is
        // the last commits to a power loss or an operating-system crash:
        // a transaction stays atomic, the database stays consistent, and
        // a commit survives a crash of this process, which is the case
        // the outbox and the ratchet-generation hazard are about. Per
        // connection, unlike journal_mode, so all four set it.
        connection
            .pragma_update(None, "synchronous", "NORMAL")
            .map_err(database)?;
        // Watched after the pragmas: putting the file in WAL is a write
        // of its own, made before any turn.
        let gate = WriteGate::of(path);
        gate.watch(&connection).map_err(database)?;
        let tx = gate.begin(&mut connection).map_err(database)?;
        tx.execute_batch(SCHEMA_VERSIONS).map_err(database)?;
        let version: Option<i64> = tx
            .query_row(
                "SELECT version FROM schema_version WHERE part = ?1",
                [SCHEMA_PART],
                |row| row.get(0),
            )
            .optional()
            .map_err(database)?;
        match version {
            None => {
                tx.execute_batch(mimid_agent_core::users::SCHEMA)
                    .map_err(database)?;
                tx.execute_batch(SCHEMA).map_err(database)?;
                tx.execute(
                    "INSERT INTO schema_version (part, version) VALUES (?1, ?2)",
                    params![SCHEMA_PART, SCHEMA_VERSION],
                )
                .map_err(database)?;
            }
            Some(SCHEMA_VERSION) => {}
            Some(other) => {
                return Err(CredentialError::Malformed(format!(
                    "schema version {other}; this agent reads only version {SCHEMA_VERSION}"
                )));
            }
        }
        let stored: Option<Vec<u8>> = tx
            .query_row(
                "SELECT value FROM credential_secrets WHERE key = ?1",
                [FAKE_SALT_KEY],
                |row| row.get(0),
            )
            .optional()
            .map_err(database)?;
        let server_secret = match stored {
            Some(value) => value.try_into().map_err(|_| {
                CredentialError::Malformed("the server secret is not 32 octets".to_owned())
            })?,
            None => {
                let mut secret = [0u8; SERVER_SECRET_LEN];
                getrandom::fill(&mut secret).map_err(|_| CredentialError::Random)?;
                tx.execute(
                    "INSERT INTO credential_secrets (key, value) VALUES (?1, ?2)",
                    params![FAKE_SALT_KEY, &secret[..]],
                )
                .map_err(database)?;
                secret
            }
        };
        tx.commit().map_err(database)?;
        let logins = Self {
            path: path.to_owned(),
            connection: Arc::new(Mutex::new(connection)),
            gate,
            server_secret: ServerSecret(server_secret),
            loaded: Arc::new(Mutex::new(Loaded::default())),
            cache: Arc::new(Mutex::new(HashMap::new())),
            last_written: Mutex::new(HashMap::new()),
            used_this_run: Mutex::new(BTreeSet::new()),
            changes: watch::Sender::new(0),
            limiter: Arc::new(limits::Limiter::new()),
            tickets: tickets::Tickets::new(),
            #[cfg(test)]
            after_read: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            before_derive: Arc::new(Mutex::new(None)),
        };
        logins.reload()?;
        Ok(logins)
    }

    /// `tenant`'s own credentials over these checks, after deleting the
    /// user's revoked rows past [`REVOKED_KEPT_MS`] or [`MAX_REVOKED`]
    /// (only the user's: an open for one user deletes nothing of
    /// another's).
    ///
    /// # Errors
    ///
    /// [`CredentialError::NoUser`] if `tenant` has no row in `users`, and
    /// the database's.
    ///
    /// # Panics
    ///
    /// As [`WriteGate::enter`], which it reaches: with debug
    /// assertions it aborts the process when called without a turn on a
    /// thread that drives async tasks. Call it outside async code, or
    /// inside [`WriteGate::with_turn`].
    pub fn credentials(self: &Arc<Self>, tenant: &Tenant) -> Result<Credentials, CredentialError> {
        self.refresh()?;
        if lock(&self.loaded).account(tenant.user_id()).is_none() {
            return Err(CredentialError::NoUser);
        }
        let user = lock(&self.connection)
            .query_row(
                "SELECT user_uri FROM users WHERE id = ?1",
                [tenant.user_id()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(self.database_error())?
            .ok_or(CredentialError::NoUser)?;
        purge_revoked(&self.writing().0, tenant.user_id()).map_err(self.database_error())?;
        Ok(Credentials {
            logins: Arc::clone(self),
            tenant: tenant.clone(),
            user,
        })
    }

    fn database_error(&self) -> impl FnOnce(rusqlite::Error) -> CredentialError + '_ {
        |source| CredentialError::Database {
            path: self.path.clone(),
            source,
        }
    }

    fn read_error(&self, error: ReadError) -> CredentialError {
        match error {
            ReadError::Database(e) => self.database_error()(e),
            ReadError::Malformed(id) => CredentialError::Malformed(format!("credential {id}")),
        }
    }

    /// Reads the tables again; ticks [`Logins::changes`] and drops cache
    /// entries if the set of active credentials changed. Returns whether
    /// it did.
    ///
    /// The connection's lock is held from the read until the rows are
    /// stored, so two reloads store in the order they read, and one that
    /// read before a write on this connection (a revocation) cannot store
    /// its rows over those read after it (bead mimid-hehk.68). Locks are
    /// taken in the order connection, `loaded`, `cache`; nothing takes
    /// `connection` while holding `loaded`.
    fn reload(&self) -> Result<bool, CredentialError> {
        self.check_state().reload()
    }

    /// Reads the tables again if another connection wrote the database
    /// since the last read (`PRAGMA data_version`), as the `app-password`
    /// CLI does. Returns whether the set of active credentials changed;
    /// [`Logins::changes`] then ticks.
    ///
    /// # Errors
    ///
    /// The database's, or a malformed row.
    pub fn refresh(&self) -> Result<bool, CredentialError> {
        self.check_state().refresh()
    }

    /// [`Logins::reload`] after this connection committed a write, which
    /// cannot be undone by then (beads mimid-hehk.182 and mimid-hehk.352):
    /// a failure is logged and the rows read before are marked stale, so
    /// the next [`Logins::refresh`] (every check runs one) reads them
    /// again. Until one succeeds, checks go by the rows read before the
    /// write.
    fn reload_after_write(&self) {
        self.check_state().reload_after_write();
    }

    /// [`Logins::refresh`] before a check: a failure is logged, and the
    /// check goes by what was read before.
    fn refresh_quietly(&self) {
        self.check_state().refresh_quietly();
    }

    /// A receiver that sees a new value whenever the set of active
    /// credentials changes: a session then asks [`Logins::is_active`]
    /// about its own.
    #[must_use]
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// The failed-login slowdown and connection caps every front end
    /// shares ([`limits`]).
    #[must_use]
    pub fn limiter(&self) -> &Arc<limits::Limiter> {
        &self.limiter
    }

    /// Whether credential `id` is active: an unrevoked app password of an
    /// enabled user, or the current agent token.
    #[must_use]
    pub fn is_active(&self, id: CredentialId) -> bool {
        lock(&self.loaded).is_active(id)
    }

    /// The salt SCRAM sends for `name` when no user has it: HMAC-SHA-256
    /// of the name under the server secret, its first 16 octets
    /// (docs/design/multi-user-agent.md §4). The same on every attempt,
    /// so asking twice does not tell a made-up salt from a real one.
    #[must_use]
    pub fn fake_salt(&self, name: &str) -> [u8; SALT_LEN] {
        self.check_state().fake_salt(name)
    }

    /// The salt for `name`: its user's, enabled or not, or the fake one.
    fn salt_for(&self, loaded: &Loaded, name: &str) -> Vec<u8> {
        self.check_state().salt_for(loaded, name)
    }

    /// Makes `token` the operator's agent token: kept if the current one
    /// is it, else replaced, under a new id, in one transaction. The
    /// daemon calls it at each start with the token file's contents
    /// (docs/design/frontend-auth.md §3.4), the CLI on `rotate-token`; a
    /// replaced token's sessions are then closed like a revoked app
    /// password's. Returns its login's id.
    ///
    /// # Errors
    ///
    /// The database's, before the token is replaced; once it is, a
    /// failure to read the table again is logged, and the next check
    /// reads it.
    ///
    /// # Panics
    ///
    /// As [`WriteGate::enter`], which it reaches: with debug
    /// assertions it aborts the process when called without a turn on a
    /// thread that drives async tasks. Call it outside async code, or
    /// inside [`WriteGate::with_turn`].
    pub fn set_operator_token(&self, token: &[u8]) -> Result<CredentialId, CredentialError> {
        self.refresh()?;
        let current = {
            let loaded = lock(&self.loaded);
            if let Some(id) = loaded.operator_is(token) {
                return Ok(id);
            }
            loaded.operator.is_some()
        };
        let digest: [u8; 32] = Sha256::digest(token).into();
        let id = {
            // The turn, then the connection's lock (module write_gate).
            let _turn = self.gate.enter();
            let mut connection = lock(&self.connection);
            let tx = self
                .gate
                .begin(&mut connection)
                .map_err(self.database_error())?;
            tx.execute("DELETE FROM operator_token", [])
                .map_err(self.database_error())?;
            tx.execute(
                "INSERT INTO operator_token (digest, created_at) VALUES (?1, ?2)",
                params![&digest[..], to_i64(now_ms())],
            )
            .map_err(self.database_error())?;
            let id = CredentialId(-tx.last_insert_rowid());
            tx.commit().map_err(self.database_error())?;
            id
        };
        self.reload_after_write();
        if current {
            tracing::info!(
                name: "agent_credential_token_replaced",
                "the agent token was replaced; sessions that used the old one close"
            );
        }
        Ok(id)
    }

    /// The login `presented` is, with `username` if the login came with
    /// one (SASL PLAIN's authcid, HTTP `Basic`'s user-id):
    ///
    /// - `<name>.<secret>` ([`split_app_password`]): the user named, and
    ///   one PBKDF2 derivation of the whole token, in its shown form,
    ///   with that user's salt, compared with each of the user's active
    ///   credentials in constant time. A name no user has, or a disabled
    ///   user's, costs the same derivation (with the fake salt) and
    ///   matches nothing.
    /// - anything without a dot: the agent token, as the database's one
    ///   user while it has exactly one, enabled; else nothing.
    ///
    /// A `username` that is not the app password's user's name refuses the
    /// login, as a wrong password does; with the agent token, which names
    /// no user, it is not compared. No derivation at all for input that is
    /// neither form, or past [`MAX_PRESENTED_LEN`].
    #[must_use]
    pub fn check_plain(&self, presented: &[u8], username: Option<&[u8]>) -> Option<Login> {
        self.check_state().check_plain(presented, username)
    }

    /// [`Logins::check_plain`] for a token sent with every request (HTTP
    /// `Authorization`): a token that passed before, whose login would
    /// still be answered as last read, is found by the SHA-256 of the
    /// whole token in memory, without reading the database or deriving.
    #[must_use]
    pub fn check_bearer(&self, presented: &[u8], username: Option<&[u8]>) -> Option<Login> {
        self.check_bearer_with_cache(presented, username)
            .map(|(login, _)| login)
    }

    /// [`Logins::check_bearer`], with whether it was answered from the
    /// cache: `true` for a cache hit, which does no database read or
    /// derivation, and `false` for a fresh check of the credential. A
    /// caller that logs each login uses it to leave a cached request at
    /// the cache's TRACE event (docs/design/frontend-auth.md §7.2).
    #[must_use]
    pub fn check_bearer_with_cache(
        &self,
        presented: &[u8],
        username: Option<&[u8]>,
    ) -> Option<(Login, bool)> {
        self.check_state()
            .check_bearer_with_cache(presented, username)
    }

    /// [`Logins::check_plain`] for an async caller, on Tokio's blocking
    /// pool: a cache miss's PBKDF2 and any reload happen there rather
    /// than on a runtime worker.
    pub(crate) async fn check_plain_offloaded(
        &self,
        presented: &[u8],
        username: Option<&[u8]>,
    ) -> Option<Login> {
        let state = self.check_state();
        let presented = presented.to_vec();
        let username = username.map(<[u8]>::to_vec);
        crate::store::offload(move || state.check_plain(&presented, username.as_deref())).await
    }

    /// [`Logins::check_bearer_with_cache`] for an async caller. A cache
    /// hit is answered here, as it is cheap; a miss, which derives a key,
    /// runs on Tokio's blocking pool.
    ///
    /// # Panics
    ///
    /// When polled outside a Tokio runtime, as `spawn_blocking` does.
    pub async fn check_bearer_with_cache_offloaded(
        &self,
        presented: &[u8],
        username: Option<&[u8]>,
    ) -> Option<(Login, bool)> {
        let state = self.check_state();
        match state.cached_bearer(presented, username) {
            CachedBearer::Hit(login) => Some((login, true)),
            CachedBearer::Refused => None,
            CachedBearer::Miss => {
                let presented = presented.to_vec();
                let username = username.map(<[u8]>::to_vec);
                crate::store::offload(move || {
                    let login = state.check_plain(&presented, username.as_deref())?;
                    state.remember_bearer(&presented, &login);
                    Some((login, false))
                })
                .await
            }
        }
    }

    /// The credential of a front end's `FrontEndHello`
    /// (docs/design/agent-frontend-protocol.md §4.5): the agent token,
    /// which admits it as the operator's, with no user; or an app password,
    /// as [`Logins::check_bearer`] answers it, a user's.
    #[must_use]
    pub fn check_hello(&self, presented: &[u8]) -> Option<Login> {
        self.refresh_quietly();
        if !presented.contains(&b'.') {
            let id = lock(&self.loaded).operator_is(presented)?;
            return Some(Login::checked(id, AGENT_TOKEN_NAME.to_owned(), None));
        }
        self.check_bearer(presented, None)
    }

    /// Starts a SCRAM-SHA-256 exchange on the client's first message: the
    /// server's first message carries the salt of the user the username
    /// names (the fake salt for a name no user has) and a fresh nonce.
    ///
    /// # Errors
    ///
    /// [`ScramError`] for a malformed message or a channel-binding
    /// request, and [`ScramError::Unavailable`] if the OS RNG fails.
    pub fn scram_start(&self, client_first: &[u8]) -> Result<ServerFirst, ScramError> {
        self.refresh_quietly();
        let client = ClientFirst::parse(client_first)?;
        let mut octets = [0u8; 18];
        os_random(&mut octets).map_err(|_| ScramError::Unavailable)?;
        let nonce = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(octets)
        };
        let salt = self.salt_for(&lock(&self.loaded), client.username());
        ServerFirst::answer(client, &salt, ITERATIONS, &nonce)
    }

    /// Ends a SCRAM-SHA-256 exchange on the client's final message: the
    /// credential of the user the username named whose verifier the proof
    /// matches, and the server's final message. An authorization identity
    /// other than the username, a name no user has, a disabled user or one
    /// with no credentials is checked against one verifier that cannot
    /// match, so it fails as a wrong password does, at the same cost.
    ///
    /// # Errors
    ///
    /// [`ScramError`]; [`ScramError::Proof`] if nothing matches.
    pub fn scram_finish(
        &self,
        exchange: &ServerFirst,
        client_final: &[u8],
    ) -> Result<(Login, String), ScramError> {
        self.refresh_quietly();
        let loaded = lock(&self.loaded);
        let account = loaded
            .by_name(exchange.username())
            .filter(|_| exchange.authzid().is_none_or(|a| a == exchange.username()));
        let mut candidates: Vec<(Option<Login>, Verifier)> = account
            .map(|account| {
                loaded
                    .active_of(account.tenant().user_id())
                    .iter()
                    .map(|row| {
                        (
                            Some(Login::checked(
                                row.info.id,
                                row.info.name.clone(),
                                Some(account.tenant().clone()),
                            )),
                            row.verifier.clone(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        drop(loaded);
        if candidates.is_empty() {
            // A StoredKey only the server secret could give a preimage
            // for: nothing matches, and the proof is checked once.
            let stored = hmac_sha256(
                &self.server_secret.0,
                b"scram stored key that matches nothing",
            );
            let server = hmac_sha256(
                &self.server_secret.0,
                b"scram server key that matches nothing",
            );
            if let Some(nothing) =
                Verifier::from_parts(exchange.salt().to_vec(), ITERATIONS, &stored, &server)
            {
                candidates.push((None, nothing));
            }
        }
        let (login, last) = exchange.finish(
            client_final,
            candidates.iter().map(|(login, verifier)| (login, verifier)),
        )?;
        Ok((login.clone().ok_or(ScramError::Proof)?, last))
    }

    /// A WebSocket ticket for `login`, which a credential check just
    /// answered ([`tickets`]). Outside this crate a `Login` can be made
    /// only from the agent's answer over the front-end socket
    /// ([`Login::from_agent`]), which this refuses, so a ticket can only
    /// follow a check of this table (decision mimid-1wgh.284).
    ///
    /// # Errors
    ///
    /// [`TicketError::NotChecked`] for a [`Login::from_agent`],
    /// [`TicketError::Revoked`] if the credential is no longer active,
    /// [`TicketError::TooMany`] at [`tickets::MAX_TICKETS`] of this user's
    /// tickets outstanding, and [`TicketError::Random`].
    pub fn mint_ticket(&self, login: &Login) -> Result<Ticket, TicketError> {
        if login.is_from_agent() {
            return Err(TicketError::NotChecked);
        }
        if !lock(&self.loaded).still_valid(login) {
            return Err(TicketError::Revoked);
        }
        self.tickets.mint(login)
    }

    /// The login that minted WebSocket ticket `presented`, if the ticket
    /// is outstanding and unexpired and its login would still be answered
    /// (the table is read again first, so a revocation by the CLI counts
    /// at once). The ticket is spent whatever the answer.
    #[must_use]
    pub fn redeem_ticket(&self, presented: &[u8]) -> Option<Login> {
        let login = self.tickets.take(presented)?;
        self.refresh_quietly();
        if lock(&self.loaded).still_valid(&login) {
            Some(login)
        } else {
            tracing::debug!(credential = %login.name, "WebSocket ticket of a revoked credential");
            None
        }
    }

    /// The outstanding WebSocket tickets, for a test that moves their
    /// clock ([`tickets::Tickets::set_clock`]) or counts them.
    #[must_use]
    pub fn tickets(&self) -> &tickets::Tickets {
        &self.tickets
    }

    /// Whether this is credential `id`'s first successful login since
    /// these checks were opened, that is since the agent started: on
    /// loopback, that login is logged at INFO and later ones at DEBUG, so
    /// that a busy local client does not fill the log
    /// (docs/design/frontend-auth.md §7.2). Each call counts as the use.
    // ponytail: one id per credential that logged in this run, never
    // pruned; the ceiling is the credentials made in one run, which a
    // revoked one's id stays in until the agent restarts.
    pub fn first_use(&self, id: CredentialId) -> bool {
        lock(&self.used_this_run).insert(id)
    }

    /// Notes a successful login with credential `id` by `by` (the front
    /// end and the peer's address): written at most once a
    /// [`LAST_USED_EVERY_MS`] per credential. A failure is logged. The
    /// agent token keeps no last use.
    ///
    /// Kept in memory at once. The row is written now if the write
    /// gate's turn is free; otherwise, on a thread that runs async tasks,
    /// in a task of its own that waits for the turn, so that a login
    /// never waits behind another user's transaction
    /// (`mimid_agent_core::write_gate`); elsewhere it waits here.
    pub fn note_used(&self, id: CredentialId, by: &str) {
        if id.0 < 0 {
            return;
        }
        self.note_used_at(id, by, now_ms());
    }

    /// [`Logins::note_used`] with the clock given, for a test of its
    /// once-a-minute boundary.
    fn note_used_at(&self, id: CredentialId, by: &str, now: u64) {
        if id.0 < 0 {
            return;
        }
        {
            let mut written = lock(&self.last_written);
            if written
                .get(&id)
                .is_some_and(|at| now.saturating_sub(*at) < LAST_USED_EVERY_MS)
            {
                return;
            }
            written.insert(id, now);
        }
        // The connection's own write does not move data_version, so the
        // rows in memory are not read again after it.
        let mut loaded = lock(&self.loaded);
        let user = loaded.owners.get(&id).copied();
        if let Some(row) = user
            .and_then(|u| loaded.rows.get_mut(&u))
            .and_then(|rows| rows.iter_mut().find(|r| r.info.id == id))
        {
            row.info.last_used_at = Some(now);
            row.info.last_used_by = Some(by.to_owned());
        }
        drop(loaded);
        let write = {
            let by = by.to_owned();
            move |connection: &Connection| {
                let result = connection.execute(
                    "UPDATE credentials SET last_used_at = ?1, last_used_by = ?2 WHERE id = ?3",
                    params![to_i64(now), by, id.0],
                );
                if let Err(error) = result {
                    tracing::warn!(
                        name: "agent_credential_use_unrecorded",
                        error = &error as &dyn std::error::Error,
                        "the credential's last use could not be written"
                    );
                }
            }
        };
        match (self.gate.try_enter(), tokio::runtime::Handle::try_current()) {
            (Some(turn), _) => {
                write(&lock(&self.connection));
                drop(turn);
            }
            (None, Ok(runtime)) => {
                let gate = Arc::clone(&self.gate);
                let connection = Arc::clone(&self.connection);
                runtime.spawn(async move {
                    let _turn = gate.turn().await;
                    write(&lock(&connection));
                });
            }
            (None, Err(_)) => {
                let _turn = self.gate.enter();
                write(&lock(&self.connection));
            }
        }
    }
}

/// What a Bearer cache lookup found.
enum CachedBearer {
    /// A valid cached login.
    Hit(Login),
    /// A valid login under a different username: refused without a
    /// derivation, as before.
    Refused,
    /// No answer from the cache: check the credential.
    Miss,
}

impl CheckState {
    fn database_error(&self) -> impl FnOnce(rusqlite::Error) -> CredentialError + '_ {
        |source| CredentialError::Database {
            path: self.path.clone(),
            source,
        }
    }

    fn read_error(&self, error: ReadError) -> CredentialError {
        match error {
            ReadError::Database(e) => self.database_error()(e),
            ReadError::Malformed(id) => CredentialError::Malformed(format!("credential {id}")),
        }
    }

    /// [`Logins::reload`].
    fn reload(&self) -> Result<bool, CredentialError> {
        let connection = lock(&self.connection);
        let data_version: i64 = connection
            .query_row("PRAGMA data_version", [], |row| row.get(0))
            .map_err(self.database_error())?;
        let accounts =
            mimid_agent_core::users::accounts(&connection).map_err(self.database_error())?;
        let operator: Option<(i64, Vec<u8>)> = connection
            .query_row(
                "SELECT id, digest FROM operator_token ORDER BY id DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(self.database_error())?;
        let read = read_rows(&connection, "revoked_at IS NULL", []);
        #[cfg(test)]
        {
            let hook = lock(&self.after_read).take();
            if let Some(hook) = hook {
                hook()?;
            }
        }
        let read = read.map_err(|e| self.read_error(e))?;
        let mut rows: BTreeMap<UserId, Vec<Row>> = BTreeMap::new();
        let mut owners = HashMap::new();
        for (user, info, verifier) in read {
            // A row of a user not in `users` cannot be: the foreign key
            // keeps it out. Kept out of every check all the same.
            let Some(user) = accounts
                .iter()
                .map(|a| a.tenant().user_id())
                .find(|u| u.get() == user)
            else {
                continue;
            };
            owners.insert(info.id, user);
            rows.entry(user).or_default().push(Row { info, verifier });
        }
        let operator = match operator {
            Some((id, digest)) => Some(Operator {
                id: CredentialId(-id),
                digest: digest.try_into().map_err(|_| {
                    CredentialError::Malformed("the agent token's digest".to_owned())
                })?,
            }),
            None => None,
        };
        let mut loaded = lock(&self.loaded);
        let before = loaded.active_ids();
        *loaded = Loaded {
            accounts,
            rows,
            owners,
            operator,
            data_version: Some(data_version),
        };
        let changed = loaded.active_ids() != before;
        lock(&self.cache).retain(|_, login| loaded.still_valid(login));
        drop(loaded);
        drop(connection);
        if changed {
            self.changes.send_modify(|n| *n = n.wrapping_add(1));
        }
        Ok(changed)
    }

    /// [`Logins::refresh`].
    fn refresh(&self) -> Result<bool, CredentialError> {
        let version: i64 = lock(&self.connection)
            .query_row("PRAGMA data_version", [], |row| row.get(0))
            .map_err(self.database_error())?;
        if Some(version) == lock(&self.loaded).data_version {
            return Ok(false);
        }
        self.reload()
    }

    /// [`Logins::reload_after_write`].
    fn reload_after_write(&self) {
        if let Err(error) = self.reload() {
            lock(&self.loaded).data_version = None;
            tracing::warn!(
                name: "agent_credentials_unreadable",
                error = &error as &dyn std::error::Error,
                "the credential table could not be read again"
            );
        }
    }

    /// [`Logins::refresh_quietly`].
    fn refresh_quietly(&self) {
        if let Err(error) = self.refresh() {
            tracing::warn!(
                name: "agent_credentials_unreadable",
                error = &error as &dyn std::error::Error,
                "the credential table could not be read again"
            );
        }
    }

    /// [`Logins::fake_salt`].
    fn fake_salt(&self, name: &str) -> [u8; SALT_LEN] {
        let mac = hmac_sha256(&self.server_secret.0, name.as_bytes());
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&mac[..SALT_LEN]);
        salt
    }

    /// The salt for `name`: its user's, enabled or not, or the fake one.
    fn salt_for(&self, loaded: &Loaded, name: &str) -> Vec<u8> {
        match loaded.by_name(name) {
            Some(account) => account.scram_salt().to_vec(),
            None => self.fake_salt(name).to_vec(),
        }
    }

    /// [`Logins::check_plain`].
    fn check_plain(&self, presented: &[u8], username: Option<&[u8]>) -> Option<Login> {
        self.refresh_quietly();
        if presented.is_empty() || presented.len() > MAX_PRESENTED_LEN {
            return None;
        }
        if !presented.contains(&b'.') {
            let loaded = lock(&self.loaded);
            let id = loaded.operator_is(presented)?;
            let account = loaded.sole_user()?;
            return Some(Login::checked(
                id,
                AGENT_TOKEN_NAME.to_owned(),
                Some(account.tenant().clone()),
            ));
        }
        let (name, secret) = split_app_password(presented)?;
        let token = format!("{name}.{secret}");
        let (salt, candidates, account) = {
            let loaded = lock(&self.loaded);
            let account = loaded.by_name(name).cloned();
            let candidates: Vec<(CredentialId, String, Verifier)> = account
                .as_ref()
                .map(|a| {
                    loaded
                        .active_of(a.tenant().user_id())
                        .iter()
                        .map(|r| (r.info.id, r.info.name.clone(), r.verifier.clone()))
                        .collect()
                })
                .unwrap_or_default();
            (self.salt_for(&loaded, name), candidates, account)
        };
        #[cfg(test)]
        if let Some(hook) = lock(&self.before_derive).take() {
            hook();
        }
        // The same work whether or not the name is a user's.
        let derived = Verifier::derive(token.as_bytes(), &salt, ITERATIONS);
        let mut found = None;
        for (id, credential, verifier) in &candidates {
            if verifier.salt() == salt.as_slice()
                && verifier.iterations() == ITERATIONS
                && verifier.has_stored_key(derived.stored_key())
                && found.is_none()
            {
                found = Some((*id, credential.clone()));
            }
        }
        let (id, credential) = found?;
        let account = account?;
        username_is(username, account.name())
            .then(|| Login::checked(id, credential, Some(account.tenant().clone())))
    }

    /// [`Logins::check_bearer_with_cache`].
    fn check_bearer_with_cache(
        &self,
        presented: &[u8],
        username: Option<&[u8]>,
    ) -> Option<(Login, bool)> {
        match self.cached_bearer(presented, username) {
            CachedBearer::Hit(login) => Some((login, true)),
            CachedBearer::Refused => None,
            CachedBearer::Miss => {
                let login = self.check_plain(presented, username)?;
                self.remember_bearer(presented, &login);
                Some((login, false))
            }
        }
    }

    /// The Bearer cache's answer, without deriving.
    fn cached_bearer(&self, presented: &[u8], username: Option<&[u8]>) -> CachedBearer {
        // No database read on a hit: changes reach the cache through the
        // daemon's timed refresh and this crate's own writes.
        let digest: [u8; 32] = Sha256::digest(presented).into();
        let cached = lock(&self.cache).get(&digest).cloned();
        if let Some(login) = cached {
            let loaded = lock(&self.loaded);
            let user = login
                .tenant
                .as_ref()
                .and_then(|tenant| loaded.account(tenant.user_id()));
            let named =
                login.is_operator() || user.is_some_and(|a| username_is(username, a.name()));
            if loaded.still_valid(&login) && named {
                tracing::trace!(credential = %login.name, "bearer credential from the cache");
                return CachedBearer::Hit(login);
            }
            if loaded.still_valid(&login) {
                // The right token under another username.
                return CachedBearer::Refused;
            }
        }
        CachedBearer::Miss
    }

    /// Records a fresh Bearer login in the cache.
    fn remember_bearer(&self, presented: &[u8], login: &Login) {
        let digest: [u8; 32] = Sha256::digest(presented).into();
        let mut cache = lock(&self.cache);
        if cache.len() >= MAX_CACHED {
            cache.clear();
        }
        cache.insert(digest, login.clone());
    }
}

impl Credentials {
    /// Opens `tenant`'s credentials in the database at `path` (the agent's
    /// `mimid.sqlite`): [`Logins::open`], then [`Logins::credentials`].
    /// `tenant` must have its row in the database's `users`
    /// (`mimid_agent_core::users`).
    ///
    /// # Errors
    ///
    /// Those of [`Logins::open`], and [`CredentialError::NoUser`].
    ///
    /// # Panics
    ///
    /// As [`WriteGate::enter`], which it reaches: with debug
    /// assertions it aborts the process when called without a turn on a
    /// thread that drives async tasks. Call it outside async code, or
    /// inside [`WriteGate::with_turn`].
    pub fn open(path: &Path, tenant: &Tenant) -> Result<Self, CredentialError> {
        Arc::new(Logins::open(path)?).credentials(tenant)
    }

    /// The checks of the whole database, across users, which these are
    /// over: what a front end asks a login of.
    #[must_use]
    pub fn logins(&self) -> &Arc<Logins> {
        &self.logins
    }

    /// Whose credentials these are.
    #[must_use]
    pub fn tenant(&self) -> &Tenant {
        &self.tenant
    }

    /// [`Logins::refresh`].
    ///
    /// # Errors
    ///
    /// The database's, or a malformed row.
    pub fn refresh(&self) -> Result<bool, CredentialError> {
        self.logins.refresh()
    }

    /// [`Logins::changes`].
    #[must_use]
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.logins.changes()
    }

    /// [`Logins::limiter`].
    #[must_use]
    pub fn limiter(&self) -> &Arc<limits::Limiter> {
        self.logins.limiter()
    }

    /// [`Logins::is_active`].
    #[must_use]
    pub fn is_active(&self, id: CredentialId) -> bool {
        self.logins.is_active(id)
    }

    /// [`Logins::note_used`].
    pub fn note_used(&self, id: CredentialId, by: &str) {
        self.logins.note_used(id, by);
    }

    /// [`Logins::mint_ticket`].
    ///
    /// # Errors
    ///
    /// Those of [`Logins::mint_ticket`].
    pub fn mint_ticket(&self, login: &Login) -> Result<Ticket, TicketError> {
        self.logins.mint_ticket(login)
    }

    /// [`Logins::redeem_ticket`].
    #[must_use]
    pub fn redeem_ticket(&self, presented: &[u8]) -> Option<Login> {
        self.logins.redeem_ticket(presented)
    }

    /// [`Logins::tickets`].
    #[must_use]
    pub fn tickets(&self) -> &tickets::Tickets {
        self.logins.tickets()
    }

    /// Every credential of the user's, the revoked ones kept
    /// ([`REVOKED_KEPT_MS`], [`MAX_REVOKED`]) included, oldest first. The
    /// unrevoked ones come from memory, the revoked ones from the
    /// database by the user's index; if those cannot be read, that is
    /// logged and the listing has the unrevoked ones only.
    #[must_use]
    pub fn list(&self) -> Vec<CredentialInfo> {
        self.logins.refresh_quietly();
        let user = self.tenant.user_id();
        let mut list: Vec<CredentialInfo> = lock(&self.logins.loaded)
            .rows_of(user)
            .iter()
            .map(|r| r.info.clone())
            .collect();
        let revoked = read_rows(
            &lock(&self.logins.connection),
            "user_id = ?1 AND revoked_at IS NOT NULL",
            [user.get()],
        );
        match revoked {
            Ok(revoked) => list.extend(revoked.into_iter().map(|(_, info, _)| info)),
            Err(error) => tracing::warn!(
                name: "agent_credentials_unreadable",
                error = &self.logins.read_error(error) as &dyn std::error::Error,
                "the credential table could not be read again"
            ),
        }
        list.sort_by_key(|i| i.id);
        list
    }

    /// Makes an app password named `name`, by `created_by` (`cli`, or the
    /// front end and credential that asked). The password,
    /// `<user>.<secret>`, is returned once and kept nowhere.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Name`], [`CredentialError::Exists`],
    /// [`CredentialError::TooMany`], [`CredentialError::NoUser`],
    /// [`CredentialError::Random`], and the database's; on any of them
    /// nothing was changed. Once the row is written nothing fails: a
    /// failure to read the table again is logged, and the next check
    /// reads it.
    pub async fn add(
        &self,
        name: &str,
        created_by: &str,
    ) -> Result<(CredentialInfo, AppPassword), CredentialError> {
        if !is_name(name) || name == AGENT_TOKEN_NAME {
            return Err(CredentialError::Name(name.to_owned()));
        }
        self.logins.refresh()?;
        let user = self.tenant.user_id();
        let (salt, user_name) = {
            let loaded = lock(&self.logins.loaded);
            let account = loaded.account(user).ok_or(CredentialError::NoUser)?;
            let mine = || loaded.rows_of(user).iter();
            if mine().any(|r| r.info.name == name) {
                return Err(CredentialError::Exists(name.to_owned()));
            }
            if mine().count() >= MAX_ACTIVE {
                return Err(CredentialError::TooMany);
            }
            (account.scram_salt().to_vec(), account.name().to_owned())
        };
        let password = AppPassword::generate(&user_name)?;
        let verifier = Verifier::derive(password.shown().as_bytes(), &salt, ITERATIONS);
        let turn = self.logins.gate.turn().await;
        let info = self.insert(name, &verifier, created_by)?;
        drop(turn);
        self.logins.reload_after_write();
        tracing::info!(
            name: "agent_credential_added",
            user = %self.user,
            credential = name,
            by = created_by,
            "app password made"
        );
        Ok((info, password))
    }

    fn insert(
        &self,
        name: &str,
        verifier: &Verifier,
        created_by: &str,
    ) -> Result<CredentialInfo, CredentialError> {
        let (connection, _turn) = self.logins.writing();
        self.insert_on(&connection, name, verifier, created_by)
    }

    /// The INSERT of [`Credentials::insert`] on `connection`, which the
    /// caller holds with a turn of the write gate: for
    /// [`Credentials::replace`], which inserts inside its own transaction
    /// on the connection it already holds. Returns the row as inserted.
    fn insert_on(
        &self,
        connection: &Connection,
        name: &str,
        verifier: &Verifier,
        created_by: &str,
    ) -> Result<CredentialInfo, CredentialError> {
        let created_at = now_ms();
        let result = connection.execute(
            "INSERT INTO credentials (user_id, name, kind, salt, iterations, stored_key,
                                      server_key, created_at, created_by)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                self.tenant.user_id(),
                name,
                Kind::AppPassword.as_str(),
                verifier.salt(),
                verifier.iterations(),
                &verifier.stored_key()[..],
                &verifier.server_key()[..],
                to_i64(created_at),
                created_by,
            ],
        );
        match result {
            Ok(_) => Ok(CredentialInfo {
                id: CredentialId(connection.last_insert_rowid()),
                name: name.to_owned(),
                kind: Kind::AppPassword,
                created_at,
                created_by: created_by.to_owned(),
                last_used_at: None,
                last_used_by: None,
                revoked_at: None,
            }),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(CredentialError::Exists(name.to_owned()))
            }
            Err(e) => Err(self.logins.database_error()(e)),
        }
    }

    /// Replaces the user's app password named `name`, by `by`: revokes the
    /// unrevoked one of that name, if there is one, and makes a new one,
    /// in one transaction under one turn of the write gate, so the user is
    /// never left without it (`mimid-agent <config> users password`;
    /// docs/design/multi-user-agent.md §6). With none of that name, a new
    /// one is made as [`Credentials::add`] makes it. Sessions that logged
    /// in with the old one see [`Logins::changes`] tick and
    /// [`Logins::is_active`] answer false. The password,
    /// `<user>.<secret>`, is returned once and kept nowhere.
    ///
    /// # Errors
    ///
    /// [`CredentialError::Name`], [`CredentialError::TooMany`] when none
    /// is replaced and the user has [`MAX_ACTIVE`] already,
    /// [`CredentialError::NoUser`], [`CredentialError::Random`], and the
    /// database's; on any of them nothing was changed. Once the
    /// transaction commits nothing fails: a failure to read the table
    /// again is logged, and the next check reads it.
    pub async fn replace(
        &self,
        name: &str,
        by: &str,
    ) -> Result<(CredentialInfo, AppPassword), CredentialError> {
        if !is_name(name) || name == AGENT_TOKEN_NAME {
            return Err(CredentialError::Name(name.to_owned()));
        }
        self.logins.refresh()?;
        let user = self.tenant.user_id();
        let (salt, user_name) = {
            let loaded = lock(&self.logins.loaded);
            let account = loaded.account(user).ok_or(CredentialError::NoUser)?;
            let mine = || loaded.rows_of(user).iter();
            if !mine().any(|r| r.info.name == name) && mine().count() >= MAX_ACTIVE {
                return Err(CredentialError::TooMany);
            }
            (account.scram_salt().to_vec(), account.name().to_owned())
        };
        // Derived before the turn, as `add` does: PBKDF2 is the slow part.
        let password = AppPassword::generate(&user_name)?;
        let verifier = Verifier::derive(password.shown().as_bytes(), &salt, ITERATIONS);
        let turn = self.logins.gate.turn().await;
        let (revoked, info) = {
            // One connection lock, one turn within the awaited one; the
            // INSERT goes through `insert_on`, not `insert`, which would
            // lock the connection again.
            let (connection, _within) = self.logins.writing();
            let tx = rusqlite::Transaction::new_unchecked(
                &connection,
                rusqlite::TransactionBehavior::Immediate,
            )
            .map_err(|e| self.logins.database_error()(e))?;
            let revoked = tx
                .execute(
                    "UPDATE credentials SET revoked_at = ?1
                     WHERE user_id = ?2 AND name = ?3 AND revoked_at IS NULL",
                    params![to_i64(now_ms()), user, name],
                )
                .map_err(|e| self.logins.database_error()(e))?;
            let info = self.insert_on(&tx, name, &verifier, by)?;
            purge_revoked(&tx, user).map_err(|e| self.logins.database_error()(e))?;
            tx.commit().map_err(|e| self.logins.database_error()(e))?;
            (revoked, info)
        };
        drop(turn);
        self.logins.reload_after_write();
        if revoked > 0 {
            tracing::info!(
                name: "agent_credential_revoked",
                user = %self.user,
                credential = name,
                by,
                "credential revoked"
            );
        }
        tracing::info!(
            name: "agent_credential_added",
            user = %self.user,
            credential = name,
            by,
            "app password made"
        );
        Ok((info, password))
    }

    /// Revokes the user's app password named `name`, by `by`. Sessions that
    /// logged in with it see [`Logins::changes`] tick and
    /// [`Logins::is_active`] answer false.
    ///
    /// # Errors
    ///
    /// [`CredentialError::NoSuch`], and the database's; on any of them
    /// nothing was changed. Once the revocation commits nothing fails: a
    /// failure to read the table again is logged, and the next check
    /// reads it.
    pub async fn revoke(&self, name: &str, by: &str) -> Result<CredentialInfo, CredentialError> {
        self.logins.refresh()?;
        let user = self.tenant.user_id();
        let row = lock(&self.logins.loaded)
            .rows_of(user)
            .iter()
            .find(|r| r.info.name == name)
            .map(|r| r.info.clone())
            .ok_or_else(|| CredentialError::NoSuch(name.to_owned()))?;
        let turn = self.logins.gate.turn().await;
        let revoked_at = now_ms();
        {
            let (connection, _within) = self.logins.writing();
            let database = |e| self.logins.database_error()(e);
            let tx = rusqlite::Transaction::new_unchecked(
                &connection,
                rusqlite::TransactionBehavior::Immediate,
            )
            .map_err(database)?;
            tx.execute(
                "UPDATE credentials SET revoked_at = ?1
                 WHERE user_id = ?2 AND id = ?3 AND revoked_at IS NULL",
                params![to_i64(revoked_at), user, row.id.0],
            )
            .map_err(database)?;
            purge_revoked(&tx, user).map_err(database)?;
            tx.commit().map_err(database)?;
        }
        drop(turn);
        self.logins.reload_after_write();
        tracing::info!(
            name: "agent_credential_revoked",
            user = %self.user,
            credential = name,
            by,
            "credential revoked"
        );
        Ok(CredentialInfo {
            revoked_at: Some(revoked_at),
            ..row
        })
    }
}

#[cfg(test)]
mod tests {
    /// Runs `future` to its end on a runtime of its own: the tests here
    /// are synchronous.
    fn now<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }
    /// The text log `emit` writes through the format the binaries use when
    /// `[log] format` is text.
    fn text_log(emit: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                // A test's buffer: a panic mid-write leaves nothing to
                // keep consistent.
                self.0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = Sink::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, emit);
        let bytes = sink
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        String::from_utf8(bytes).unwrap()
    }

    /// Every connection the agent opens on its database commits without
    /// waiting for the device: `synchronous` is NORMAL, not SQLite's
    /// default FULL.
    ///
    /// What that gives up is the last commits to a power loss or an
    /// operating-system crash. A transaction stays atomic, the database
    /// stays consistent, and a commit survives a crash of this process,
    /// which is the case the outbox and the ratchet-generation hazard
    /// are about (docs/design/agent-frontends.md section 3 step 10).
    ///
    /// Per connection, unlike `journal_mode`, so each of the four the
    /// process opens sets it and each is asserted where it is set.
    #[test]
    fn the_connection_does_not_flush_on_every_commit() {
        let dir = tempfile::tempdir().unwrap();
        let opened = open_at(&dir.path().join("x.sqlite"));
        let synchronous: i64 = opened
            .logins
            .connection
            .lock()
            .unwrap()
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        assert_eq!(synchronous, 1, "NORMAL (1), not FULL (2)");
    }

    use super::*;

    /// The user `uri` of the database at `path`, made with its row if
    /// missing, as the daemon's agent makes it before the credentials are
    /// opened.
    fn user_named(path: &Path, uri: &str) -> Tenant {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let connection = Connection::open(path).unwrap();
        mimid_agent_core::users::ensure(&connection, uri, "t").unwrap()
    }

    /// The user `bob` of the database at `path`.
    fn user_at(path: &Path) -> Tenant {
        user_named(path, "mimi://a.example/u/bob")
    }

    /// The credentials of the database at `path`'s user ([`user_at`]).
    fn open_at(path: &Path) -> Credentials {
        Credentials::open(path, &user_at(path)).unwrap()
    }

    fn open() -> (tempfile::TempDir, Credentials) {
        let dir = tempfile::tempdir().unwrap();
        let credentials = open_at(&dir.path().join("state/mimid.sqlite"));
        (dir, credentials)
    }

    /// Two users, `alice` and `bob`, in one database, each with an app
    /// password named `phone`, over one `Logins`.
    struct Two {
        _dir: tempfile::TempDir,
        path: PathBuf,
        logins: Arc<Logins>,
        alice: Credentials,
        bob: Credentials,
        alice_password: AppPassword,
        bob_password: AppPassword,
    }

    fn two() -> Two {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state/mimid.sqlite");
        let alice = user_named(&path, "mimi://a.example/u/alice");
        let bob = user_named(&path, "mimi://a.example/u/bob");
        let logins = Arc::new(Logins::open(&path).unwrap());
        let alice = logins.credentials(&alice).unwrap();
        let bob = logins.credentials(&bob).unwrap();
        let (_, alice_password) = now(alice.add("phone", "cli")).unwrap();
        let (_, bob_password) = now(bob.add("phone", "cli")).unwrap();
        Two {
            _dir: dir,
            path,
            logins,
            alice,
            bob,
            alice_password,
            bob_password,
        }
    }

    /// Makes the next PBKDF2 wait until a task on the runtime releases
    /// it, and returns the task's two ends.
    fn arm_derive(
        logins: &Logins,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *logins.before_derive.lock().unwrap() = Some(Box::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
        }));
        (entered_rx, release_tx)
    }

    /// Runs `check` while a task on the runtime must make progress for
    /// it to finish: the check is in PBKDF2, and only that task releases
    /// it.
    async fn check_off_the_worker(
        entered: tokio::sync::oneshot::Receiver<()>,
        release: std::sync::mpsc::Sender<()>,
        check: impl std::future::Future<Output = Option<Login>> + Send + 'static,
    ) -> Option<Login> {
        let ticker = tokio::spawn(async move {
            entered.await.unwrap();
            release.send(()).unwrap();
        });
        let check = tokio::spawn(check);
        ticker.await.unwrap();
        check.await.unwrap()
    }

    /// Bead mimid-hehk.149: a cache miss runs PBKDF2 on the blocking
    /// pool, so a runtime worker stays free for another task.
    #[test]
    fn credential_cache_misses_leave_the_runtime_worker_free() {
        let two = two();

        let (entered, release) = arm_derive(&two.logins);
        let logins = Arc::clone(&two.logins);
        let shown = two.alice_password.shown();
        let presented = shown.as_bytes().to_vec();
        let login = now(check_off_the_worker(entered, release, async move {
            crate::api::Authenticator::check_plain(&*logins, &presented, None).await
        }))
        .expect("the app password checks");
        assert_eq!(login.name, "phone");

        let (entered, release) = arm_derive(&two.logins);
        let logins = Arc::clone(&two.logins);
        let shown = two.bob_password.shown();
        let presented = shown.as_bytes().to_vec();
        let login = now(check_off_the_worker(entered, release, async move {
            logins
                .check_bearer_with_cache_offloaded(&presented, None)
                .await
                .map(|(login, _)| login)
        }))
        .expect("the bearer credential checks");
        assert_eq!(login.name, "phone");
    }

    /// Bead mimid-hehk.203: credential events name the user they belong to,
    /// and never an app password.
    #[test]
    fn credential_events_name_their_user_and_no_password() {
        let two = two();
        let mut passwords = Vec::new();
        let log = text_log(|| {
            let (_, alice_password) = now(two.alice.add("alice-laptop", "test")).unwrap();
            let (_, bob_password) = now(two.bob.add("bob-laptop", "test")).unwrap();
            now(two.alice.revoke("alice-laptop", "test")).unwrap();
            passwords.extend([
                alice_password.shown().to_owned(),
                bob_password.shown().to_owned(),
            ]);
        });
        let event = |message: &str, credential: &str| {
            log.lines()
                .find(|line| line.contains(message) && line.contains(credential))
                .unwrap_or_else(|| panic!("{message} {credential}: {log}"))
        };
        let alice_added = event("app password made", "alice-laptop");
        assert!(alice_added.contains("user="), "{alice_added}");
        assert!(
            alice_added.contains("mimi://a.example/u/alice"),
            "{alice_added}"
        );
        let bob_added = event("app password made", "bob-laptop");
        assert!(bob_added.contains("user="), "{bob_added}");
        assert!(bob_added.contains("mimi://a.example/u/bob"), "{bob_added}");
        let revoked = event("credential revoked", "alice-laptop");
        assert!(revoked.contains("user="), "{revoked}");
        assert!(revoked.contains("mimi://a.example/u/alice"), "{revoked}");
        for password in passwords {
            assert!(!log.contains(&password), "{log}");
            let secret = password
                .split_once('.')
                .expect("an app password names its user")
                .1;
            assert!(!log.contains(secret), "{log}");
        }
    }

    /// The SCRAM client of RFC 5802 §3, written here from the RFC's
    /// formulas: the client-final message for `password` over `exchange`,
    /// and the server signature it expects.
    fn scram_client(
        client_first_bare: &str,
        server_first: &str,
        password: &[u8],
    ) -> (String, String) {
        scram_client_as("n,,", client_first_bare, server_first, password)
    }

    /// [`scram_client`] with the GS2 header `gs2`.
    fn scram_client_as(
        gs2: &str,
        client_first_bare: &str,
        server_first: &str,
        password: &[u8],
    ) -> (String, String) {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;
        let mut fields = server_first.split(',');
        let nonce = fields.next().unwrap().strip_prefix("r=").unwrap();
        let salt = STANDARD
            .decode(fields.next().unwrap().strip_prefix("s=").unwrap())
            .unwrap();
        assert_eq!(fields.next(), Some("i=4096"));
        let without_proof = format!("c={},r={nonce}", STANDARD.encode(gs2));
        let auth = format!("{client_first_bare},{server_first},{without_proof}");
        let mac = |key: &[u8], data: &[u8]| -> Vec<u8> {
            let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
            m.update(data);
            m.finalize().into_bytes().to_vec()
        };
        let salted = scram::salted_password(password, &salt, 4096);
        let client_key = mac(&salted, b"Client Key");
        let stored = Sha256::digest(&client_key);
        let signature = mac(&stored, auth.as_bytes());
        let proof: Vec<u8> = client_key
            .iter()
            .zip(&signature)
            .map(|(a, b)| a ^ b)
            .collect();
        let server_key = mac(&salted, b"Server Key");
        (
            format!("{without_proof},p={}", STANDARD.encode(&proof)),
            format!("v={}", STANDARD.encode(mac(&server_key, auth.as_bytes()))),
        )
    }

    /// The salt of a server-first message.
    fn salt_of(server_first: &str) -> Vec<u8> {
        use base64::Engine;
        let salt = server_first
            .split(',')
            .find_map(|f| f.strip_prefix("s="))
            .unwrap();
        base64::engine::general_purpose::STANDARD
            .decode(salt)
            .unwrap()
    }

    /// Decision mimid-1wgh.195: a WebSocket ticket is bound to the
    /// credential that minted it. Revoking the app password, from
    /// another connection as the `app-password` CLI does, makes its
    /// outstanding ticket fail at once rather than when it expires; the
    /// agent token's ticket, minted alongside, is untouched.
    #[test]
    fn a_revoked_credentials_ticket_is_refused() {
        let (dir, credentials) = open();
        let logins = credentials.logins();
        logins
            .set_operator_token(b"agent-token-0123456789")
            .unwrap();
        let cli = open_at(&dir.path().join("state/mimid.sqlite"));
        let (_, password) = now(cli.add("phone", "cli")).unwrap();
        let phone = logins
            .check_bearer(password.shown().as_bytes(), None)
            .unwrap();
        let token = logins
            .check_bearer(b"agent-token-0123456789", None)
            .unwrap();
        let phone_ticket = logins.mint_ticket(&phone).unwrap();
        let token_ticket = logins.mint_ticket(&token).unwrap();
        now(cli.revoke("phone", "cli")).unwrap();
        assert_eq!(logins.redeem_ticket(phone_ticket.shown().as_bytes()), None);
        assert_eq!(
            logins.redeem_ticket(token_ticket.shown().as_bytes()),
            Some(token)
        );
        // And a revoked credential's Login mints nothing.
        assert!(matches!(
            logins.mint_ticket(&phone),
            Err(TicketError::Revoked)
        ));
    }

    /// Decision mimid-1wgh.284: a Login made from the agent's answer over
    /// the front-end socket names an active credential of this very
    /// table, and still mints no ticket; the same credential checked
    /// here does.
    #[test]
    fn a_login_from_the_agents_answer_mints_no_ticket() {
        let (_dir, credentials) = open();
        let (info, password) = now(credentials.add("phone", "cli")).unwrap();
        let logins = credentials.logins();
        let checked = logins
            .check_bearer(password.shown().as_bytes(), None)
            .unwrap();
        assert!(!checked.is_from_agent());
        let told = Login::from_agent(info.id, checked.name.clone());
        assert!(told.is_from_agent());
        assert!(logins.is_active(told.id));
        assert!(matches!(
            logins.mint_ticket(&told),
            Err(TicketError::NotChecked)
        ));
        assert!(logins.mint_ticket(&checked).is_ok());
    }

    /// Oracle: docs/design/frontend-auth.md §3.2 and
    /// docs/design/multi-user-agent.md §4: the user's name, a dot, and 16
    /// letters a to z as four groups of four joined by `-`; spaces,
    /// hyphens and case of the secret do not matter on input.
    #[test]
    fn app_passwords_have_the_shown_form_and_any_spelling_normalises() {
        for _ in 0..50 {
            let password = AppPassword::generate("alice").unwrap();
            let shown = password.shown();
            let secret = shown.strip_prefix("alice.").unwrap();
            assert_eq!(secret.len(), 19, "{shown}");
            let groups: Vec<&str> = secret.split('-').collect();
            assert_eq!(groups.len(), 4);
            assert!(
                groups
                    .iter()
                    .all(|g| g.len() == 4 && g.bytes().all(|b| b.is_ascii_lowercase()))
            );
            assert_eq!(normalize(secret.as_bytes()).as_deref(), Some(secret));
            assert_eq!(
                split_app_password(shown.as_bytes()),
                Some(("alice", secret.to_owned()))
            );
        }
        let shown = "kqzv-trwm-hpaf-dnye";
        for spelling in [
            "kqzv-trwm-hpaf-dnye",
            "kqzvtrwmhpafdnye",
            "KQZV TRWM HPAF DNYE",
            " kqzv trwm-HPAF dnye ",
            "k-q-z-v-t-r-w-m-h-p-a-f-d-n-y-e",
        ] {
            assert_eq!(
                normalize(spelling.as_bytes()).as_deref(),
                Some(shown),
                "{spelling}"
            );
        }
        for bad in [
            "",
            "kqzv-trwm-hpaf-dny",
            "kqzv-trwm-hpaf-dnyee",
            "kqzv_trwm_hpaf_dnye",
            "kqzv-trwm-hpaf-dny1",
            "kqzv\ttrwm hpaf dnye",
            "kqzv-trwm-hpaf-dnyé",
        ] {
            assert_eq!(normalize(bad.as_bytes()), None, "{bad}");
        }
        assert_eq!(normalize(&[b'a'; 65]), None);
        assert_eq!(
            format!("{:?}", AppPassword::generate("alice").unwrap()),
            "AppPassword(..)"
        );
    }

    /// Hostile names (docs/design/multi-user-agent.md §4): split at the
    /// last dot, so a name with dots parses; an empty name, an empty
    /// secret, no dot, a name past the limit, control characters (NUL
    /// among them) and invalid UTF-8 are no app password. Bidi and
    /// zero-width characters are a name like any other: no user has
    /// them, so they are looked up and found by no one.
    #[test]
    fn a_presented_name_is_split_at_the_last_dot_and_bounded() {
        let secret = "kqzv-trwm-hpaf-dnye";
        assert_eq!(
            split_app_password(format!("a.b.c.{secret}").as_bytes()),
            Some(("a.b.c", secret.to_owned()))
        );
        assert_eq!(
            split_app_password(format!("alice.{}", secret.to_uppercase()).as_bytes()),
            Some(("alice", secret.to_owned()))
        );
        let longest = "n".repeat(MAX_LOGIN_NAME_LEN);
        assert_eq!(
            login_name(format!("{longest}.{secret}").as_bytes()),
            Some(longest.as_str())
        );
        for bad in [
            format!(".{secret}"),
            "alice.".to_owned(),
            secret.to_owned(),
            format!("{}.{secret}", "n".repeat(MAX_LOGIN_NAME_LEN + 1)),
            format!("al\0ice.{secret}"),
            format!("al\nice.{secret}"),
            format!("alice.{secret}.x"),
            format!("alice.{secret}\0"),
        ] {
            assert_eq!(split_app_password(bad.as_bytes()), None, "{bad:?}");
        }
        let mut invalid = b"al\xffice.".to_vec();
        invalid.extend_from_slice(secret.as_bytes());
        assert_eq!(split_app_password(&invalid), None);
        for odd in ["al\u{202e}ice", "al\u{200b}ice", "alice\u{2066}"] {
            assert_eq!(
                login_name(format!("{odd}.{secret}").as_bytes()),
                Some(odd),
                "{odd:?}"
            );
        }
        let past = vec![b'a'; MAX_PRESENTED_LEN + 1];
        assert_eq!(login_name(&past), None);
    }

    #[test]
    fn an_app_password_logs_in_in_any_spelling_until_revoked() {
        let (_dir, credentials) = open();
        let logins = credentials.logins();
        let (info, password) = now(credentials.add("phone", "cli")).unwrap();
        assert_eq!(info.name, "phone");
        assert_eq!(info.kind, Kind::AppPassword);
        assert_eq!(info.created_by, "cli");
        let shown = password.shown();
        assert!(shown.starts_with("bob."), "names its user");
        let secret = shown.strip_prefix("bob.").unwrap();
        for spelling in [
            shown.to_owned(),
            format!("bob.{}", secret.to_ascii_uppercase().replace('-', " ")),
            format!("bob.{}", secret.replace('-', "")),
        ] {
            let login = logins.check_plain(spelling.as_bytes(), None).unwrap();
            assert_eq!(login.id, info.id);
            assert_eq!(login.name, "phone");
            assert_eq!(login.tenant(), Some(credentials.tenant()));
        }
        assert_eq!(logins.check_plain(b"bob.aaaa-aaaa-aaaa-aaaa", None), None);
        assert_eq!(logins.check_plain(b"", None), None);
        let mut changes = logins.changes();
        changes.borrow_and_update();
        let revoked = now(credentials.revoke("phone", "cli")).unwrap();
        assert!(revoked.revoked_at.is_some());
        assert!(changes.has_changed().unwrap());
        assert!(!logins.is_active(info.id));
        assert_eq!(logins.check_plain(shown.as_bytes(), None), None);
        // The name is free again; the id is not reused.
        let (again, _) = now(credentials.add("phone", "cli")).unwrap();
        assert!(again.id > info.id);
        let listed = credentials.list();
        assert_eq!(listed.len(), 2);
        assert!(listed[0].revoked_at.is_some() && listed[1].revoked_at.is_none());
    }

    /// A reload that read the rows before a revocation does not store
    /// them over the revocation's own reload (bead mimid-hehk.68): the
    /// revoked password stays refused. Reload A stops after its read;
    /// if the connection is free then, the revocation and its reload run
    /// to the end before A stores what it read, which is the race. If A
    /// holds the connection, the revocation cannot start until A has
    /// stored, the only order left.
    #[test]
    fn a_reload_that_read_before_a_revocation_does_not_undo_it() {
        let (_dir, credentials) = open();
        let logins = credentials.logins();
        let (info, password) = now(credentials.add("phone", "cli")).unwrap();
        let (read_tx, read_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        *logins.after_read.lock().unwrap() = Some(Box::new(move || {
            read_tx.send(()).unwrap();
            go_rx.recv().unwrap();
            Ok(())
        }));
        std::thread::scope(|scope| {
            let a = scope.spawn(|| logins.reload().unwrap());
            read_rx.recv().unwrap();
            if logins.connection.try_lock().is_ok() {
                now(credentials.revoke("phone", "cli")).unwrap();
                go_tx.send(()).unwrap();
                a.join().unwrap();
            } else {
                go_tx.send(()).unwrap();
                a.join().unwrap();
                now(credentials.revoke("phone", "cli")).unwrap();
            }
        });
        assert!(!logins.is_active(info.id), "the revocation stands");
        assert_eq!(logins.check_plain(password.shown().as_bytes(), None), None);
    }

    /// Makes the next [`Logins::reload`] fail after its read, as a busy
    /// or unreadable database would.
    fn fail_next_reload(logins: &Logins) {
        *logins.after_read.lock().unwrap() = Some(Box::new(|| {
            Err(CredentialError::Malformed(
                "injected by the test".to_owned(),
            ))
        }));
    }

    /// Asserts that the hook [`fail_next_reload`] set has run.
    fn reload_failed(logins: &Logins) {
        assert!(
            logins.after_read.lock().unwrap().is_none(),
            "the reload after the write ran and failed"
        );
    }

    /// A reload that fails after `replace` has committed does not make it
    /// report an error (bead mimid-hehk.182): the old password is revoked
    /// in the database, so the new one is returned, and the next check
    /// reads the table again, which the connection's own write would not
    /// make it do: the old password is refused and the new one logs in.
    #[test]
    fn a_failed_reload_after_replace_still_returns_the_new_password() {
        let (_dir, credentials) = open();
        let logins = credentials.logins();
        let (first, old) = now(credentials.replace("enrolment", "cli")).unwrap();
        fail_next_reload(logins);
        let (info, new) = now(credentials.replace("enrolment", "cli")).unwrap();
        reload_failed(logins);
        assert!(info.id > first.id);
        assert_eq!(info.name, "enrolment");
        assert_eq!(info.created_by, "cli");
        assert_eq!(info.revoked_at, None);
        assert_eq!(logins.check_plain(old.shown().as_bytes(), None), None);
        let login = logins.check_plain(new.shown().as_bytes(), None).unwrap();
        assert_eq!(login.id, info.id);
        let listed = credentials.list();
        assert_eq!(listed.len(), 2);
        assert!(listed[0].revoked_at.is_some() && listed[1].id == info.id);
    }

    /// The same for `add`: the password it made is returned, not an
    /// error that leaves an active credential nobody was shown.
    #[test]
    fn a_failed_reload_after_add_still_returns_the_new_password() {
        let (_dir, credentials) = open();
        let logins = credentials.logins();
        fail_next_reload(logins);
        let (info, password) = now(credentials.add("phone", "cli")).unwrap();
        reload_failed(logins);
        assert_eq!(info.name, "phone");
        let login = logins
            .check_plain(password.shown().as_bytes(), None)
            .unwrap();
        assert_eq!(login.id, info.id);
        let listed = credentials.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(
            (listed[0].id, listed[0].created_at),
            (info.id, info.created_at)
        );
    }

    /// The same for `revoke`: the revocation is reported, and the next
    /// check refuses the revoked password, rather than the check going
    /// by the rows read before it.
    #[test]
    fn a_failed_reload_after_revoke_still_reports_the_revocation() {
        let (_dir, credentials) = open();
        let logins = credentials.logins();
        let (info, password) = now(credentials.add("phone", "cli")).unwrap();
        fail_next_reload(logins);
        let revoked = now(credentials.revoke("phone", "cli")).unwrap();
        reload_failed(logins);
        assert_eq!(revoked.id, info.id);
        assert!(revoked.revoked_at.is_some());
        assert_eq!(logins.check_plain(password.shown().as_bytes(), None), None);
        assert!(!logins.is_active(info.id));
        assert_eq!(credentials.list(), vec![revoked]);
    }

    /// A reload that fails after `set_operator_token` has committed does
    /// not make it report an error (bead mimid-hehk.352): the write is
    /// already durable, so the new id is returned, and the next check
    /// reads the table again, which the connection's own write would not
    /// make it do: the old token is refused and the new one admits the
    /// front end.
    #[test]
    fn a_failed_reload_after_set_operator_token_keeps_the_new_token() {
        let (dir, credentials) = open();
        let logins = credentials.logins();
        let old = b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
        let new = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg";
        let old_id = logins.set_operator_token(old).unwrap();
        assert_eq!(logins.check_hello(old).unwrap().id, old_id);
        fail_next_reload(logins);
        let new_id = logins.set_operator_token(new).unwrap();
        reload_failed(logins);
        assert_ne!(new_id, old_id);
        assert_eq!(logins.check_hello(old), None);
        let login = logins.check_hello(new).unwrap();
        assert_eq!(login.id, new_id);
        assert!(login.is_operator());
        assert!(!logins.is_active(old_id));
        assert!(logins.is_active(new_id));
        // Durable, not only in this instance's rows after the next read.
        let reopened = Logins::open(&dir.path().join("state/mimid.sqlite")).unwrap();
        assert_eq!(reopened.check_hello(old), None);
        assert_eq!(reopened.check_hello(new).unwrap().id, new_id);
    }

    /// `replace` swaps an app password in one step: the old one stops
    /// logging in and its sessions see the change, the new one logs in,
    /// and with none of that name it makes one.
    #[test]
    fn an_app_password_is_replaced_in_one_step() {
        let (_dir, credentials) = open();
        let logins = credentials.logins();
        // None active: one is made.
        let (first, old) = now(credentials.replace("enrolment", "cli")).unwrap();
        assert_eq!(first.name, "enrolment");
        assert_eq!(first.created_by, "cli");
        let session = logins.check_plain(old.shown().as_bytes(), None).unwrap();
        assert_eq!(session.id, first.id);
        assert!(logins.is_active(session.id));

        let mut changes = logins.changes();
        changes.borrow_and_update();
        let (second, new) = now(credentials.replace("enrolment", "cli")).unwrap();
        assert!(second.id > first.id);
        assert!(second.revoked_at.is_none());
        // The session logged in with the old one sees the change, and its
        // credential is no longer active.
        assert!(changes.has_changed().unwrap());
        assert!(!logins.is_active(session.id));
        assert_eq!(logins.check_plain(old.shown().as_bytes(), None), None);
        let login = logins.check_plain(new.shown().as_bytes(), None).unwrap();
        assert_eq!(login.id, second.id);
        let listed = credentials.list();
        assert_eq!(listed.len(), 2);
        assert!(listed[0].revoked_at.is_some() && listed[1].revoked_at.is_none());
        // Another name of the user's is left alone.
        let (phone, phone_password) = now(credentials.add("phone", "cli")).unwrap();
        now(credentials.replace("enrolment", "cli")).unwrap();
        assert!(logins.is_active(phone.id));
        assert!(
            logins
                .check_plain(phone_password.shown().as_bytes(), None)
                .is_some()
        );
        assert!(matches!(
            now(credentials.replace("agent-token", "cli")),
            Err(CredentialError::Name(_))
        ));
    }

    /// Regression for bead mimid-vc8m.5: before it, an app password was
    /// the bare 16 letters. That form names no user and is refused, in
    /// every spelling, by every check.
    #[test]
    fn the_old_bare_secret_form_is_refused() {
        let (_dir, credentials) = open();
        let logins = credentials.logins();
        let (_, password) = now(credentials.add("phone", "cli")).unwrap();
        let bare = password.shown().strip_prefix("bob.").unwrap().to_owned();
        assert!(
            logins
                .check_plain(password.shown().as_bytes(), None)
                .is_some()
        );
        for spelling in [bare.clone(), bare.replace('-', ""), bare.to_uppercase()] {
            assert_eq!(logins.check_plain(spelling.as_bytes(), None), None);
            assert_eq!(logins.check_bearer(spelling.as_bytes(), None), None);
            assert_eq!(logins.check_hello(spelling.as_bytes()), None);
        }
    }

    /// Bead mimid-vc8m.5 (note §4): each user's token logs in as that
    /// user only; the name picks the user, so the secret is checked
    /// against that user's verifiers alone, and a valid secret under
    /// another user's name is refused.
    #[test]
    fn each_users_token_logs_in_as_that_user_only() {
        let two = two();
        let alice = two
            .logins
            .check_plain(two.alice_password.shown().as_bytes(), None)
            .unwrap();
        assert_eq!(alice.tenant(), Some(two.alice.tenant()));
        let bob = two
            .logins
            .check_bearer(two.bob_password.shown().as_bytes(), None)
            .unwrap();
        assert_eq!(bob.tenant(), Some(two.bob.tenant()));
        assert_ne!(alice.id, bob.id);
        let alices_secret = two.alice_password.shown().strip_prefix("alice.").unwrap();
        let under_bob = format!("bob.{alices_secret}");
        assert_eq!(two.logins.check_plain(under_bob.as_bytes(), None), None);
        assert_eq!(two.logins.check_bearer(under_bob.as_bytes(), None), None);
        assert_eq!(two.logins.check_hello(under_bob.as_bytes()), None);
        // A user's listing is the user's own.
        assert_eq!(two.alice.list().len(), 1);
        assert!(matches!(
            now(two.alice.revoke("phone", "cli")),
            Ok(info) if info.id == alice.id
        ));
        assert!(two.logins.is_active(bob.id));
    }

    /// Note §4: a username that comes with a token must be its user's
    /// name; otherwise the login is refused as a wrong password is, on
    /// the plain check, the Bearer check (also from the cache) and SCRAM.
    #[test]
    fn a_username_other_than_the_tokens_name_is_refused() {
        let two = two();
        let shown = two.alice_password.shown().as_bytes();
        assert!(two.logins.check_plain(shown, Some(b"alice")).is_some());
        for wrong in [&b"bob"[..], b"Alice", b"alice ", b"", b"alice\0"] {
            assert_eq!(two.logins.check_plain(shown, Some(wrong)), None);
        }
        assert!(two.logins.check_bearer(shown, Some(b"alice")).is_some());
        assert_eq!(
            two.logins.check_bearer(shown, Some(b"bob")),
            None,
            "a cache hit too"
        );
        assert!(two.logins.check_bearer(shown, None).is_some());
        // SCRAM: the username picks the user, so alice's password under
        // bob's name meets bob's salt and verifiers.
        let bare = "n=bob,r=abcdefghijklmnop";
        let exchange = two
            .logins
            .scram_start(format!("n,,{bare}").as_bytes())
            .unwrap();
        let (client_final, _) = scram_client(bare, exchange.message(), shown);
        assert_eq!(
            two.logins.scram_finish(&exchange, client_final.as_bytes()),
            Err(ScramError::Proof)
        );
        // An authorization identity other than the username, too.
        let bare = "n=alice,r=abcdefghijklmnop";
        let exchange = two
            .logins
            .scram_start(format!("n,a=bob,{bare}").as_bytes())
            .unwrap();
        let (client_final, _) = scram_client_as("n,a=bob,", bare, exchange.message(), shown);
        assert_eq!(
            two.logins.scram_finish(&exchange, client_final.as_bytes()),
            Err(ScramError::Proof)
        );
        // The same with the authorization identity its username logs in.
        let exchange = two
            .logins
            .scram_start(format!("n,a=alice,{bare}").as_bytes())
            .unwrap();
        let (client_final, _) = scram_client_as("n,a=alice,", bare, exchange.message(), shown);
        assert!(
            two.logins
                .scram_finish(&exchange, client_final.as_bytes())
                .is_ok()
        );
        assert!(username_may_present(Some(b"alice"), shown));
        assert!(!username_may_present(Some(b"bob"), shown));
        assert!(!username_may_present(Some(b"alice"), b"bob.not-a-secret"));
        assert!(username_may_present(None, shown));
        assert!(username_may_present(Some(b"anyone"), b"token"));
    }

    /// An OS RNG failure is RFC 5802 §7's `other-error`, not the client's
    /// `invalid-encoding`: the nonce cannot be made, and the exchange is
    /// unavailable rather than malformed.
    #[test]
    fn an_os_rng_failure_is_not_a_malformed_scram_message() {
        let two = two();
        rng_hook::set(true);
        let result = two.logins.scram_start(b"n,,n=bob,r=abcdefghijklmnop");
        rng_hook::set(false);
        assert!(matches!(result, Err(ScramError::Unavailable)), "{result:?}");
    }

    /// Oracle: RFC 5802 §3 and RFC 7677, through a client written here
    /// from the RFC's formulas: SCRAM with an app password in its shown
    /// form, under its user's name, logs in as that credential with that
    /// user's salt, and the server's signature is the one the client
    /// expects.
    #[test]
    fn scram_logs_in_with_an_app_password() {
        let two = two();
        let (info, password) = now(two.bob.add("weechat", "cli")).unwrap();
        let client_first_bare = "n=bob,r=fyko+d2lbbFgONRv9qkxdawL";
        let exchange = two
            .logins
            .scram_start(format!("n,,{client_first_bare}").as_bytes())
            .unwrap();
        let salt: Vec<u8> = Connection::open(&two.path)
            .unwrap()
            .query_row(
                "SELECT scram_salt FROM users WHERE name = 'bob'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(salt_of(exchange.message()), salt, "the user's row's salt");
        let (client_final, server_final) = scram_client(
            client_first_bare,
            exchange.message(),
            password.shown().as_bytes(),
        );
        let (login, last) = two
            .logins
            .scram_finish(&exchange, client_final.as_bytes())
            .unwrap();
        assert_eq!(login.id, info.id);
        assert_eq!(login.tenant(), Some(two.bob.tenant()));
        assert_eq!(last, server_final);
        now(two.bob.revoke("weechat", "cli")).unwrap();
        assert_eq!(
            two.logins.scram_finish(&exchange, client_final.as_bytes()),
            Err(ScramError::Proof)
        );
    }

    /// Note §4: a name no user has gets a salt of 16 octets, the same on
    /// every attempt and on another `Logins` over the same file, and the
    /// exchange fails at the proof with the error a wrong password gets.
    /// The plain checks answer the same `None` as for a wrong password.
    #[test]
    fn an_unknown_name_is_answered_as_a_wrong_password() {
        let two = two();
        let start = |logins: &Logins, name: &str| {
            let bare = format!("n={name},r=abcdefghijklmnop");
            let exchange = logins.scram_start(format!("n,,{bare}").as_bytes()).unwrap();
            (bare, exchange)
        };
        let (bare, first) = start(&two.logins, "carol");
        let (_, second) = start(&two.logins, "carol");
        let fake = salt_of(first.message());
        assert_eq!(fake.len(), 16);
        assert_eq!(fake, salt_of(second.message()));
        assert_eq!(fake, two.logins.fake_salt("carol"));
        let again = Logins::open(&two.path).unwrap();
        assert_eq!(salt_of(start(&again, "carol").1.message()), fake);
        assert_ne!(salt_of(start(&two.logins, "dave").1.message()), fake);
        let (client_final, _) = scram_client(&bare, first.message(), b"carol.kqzv-trwm-hpaf-dnye");
        let unknown = two.logins.scram_finish(&first, client_final.as_bytes());
        // A wrong password for a user that exists.
        let (alice_bare, alice) = start(&two.logins, "alice");
        let (wrong_final, _) =
            scram_client(&alice_bare, alice.message(), b"alice.kqzv-trwm-hpaf-dnye");
        let wrong = two.logins.scram_finish(&alice, wrong_final.as_bytes());
        assert_eq!(unknown, Err(ScramError::Proof));
        assert_eq!(unknown, wrong);
        assert_eq!(
            unknown.unwrap_err().to_string(),
            wrong.unwrap_err().to_string()
        );
        for odd in ["carol", "al\u{202e}ice", "al\u{200b}ice", "a.b.c"] {
            let presented = format!("{odd}.kqzv-trwm-hpaf-dnye");
            assert_eq!(two.logins.check_plain(presented.as_bytes(), None), None);
            assert_eq!(two.logins.check_bearer(presented.as_bytes(), None), None);
            let (bare, exchange) = start(&two.logins, odd);
            assert_eq!(salt_of(exchange.message()), two.logins.fake_salt(odd));
            let (client_final, _) = scram_client(&bare, exchange.message(), presented.as_bytes());
            assert_eq!(
                two.logins.scram_finish(&exchange, client_final.as_bytes()),
                Err(ScramError::Proof)
            );
        }
        // The server secret is 32 octets in a table of its own, and never
        // in a Debug.
        let secret: Vec<u8> = Connection::open(&two.path)
            .unwrap()
            .query_row(
                "SELECT value FROM credential_secrets WHERE key = 'fake_salt_key'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(secret.len(), SERVER_SECRET_LEN);
        assert_eq!(
            format!("{:?}", two.logins.server_secret),
            "ServerSecret(..)"
        );
    }

    /// Note §4 (Mark, 2026-12-09): a disabled user is refused as a wrong
    /// password would be: the plain checks answer `None`, a cached Bearer
    /// is dropped, SCRAM sends the user's own salt and fails at the
    /// proof, and the user's sessions see their credential go.
    #[test]
    fn a_disabled_user_is_refused_as_a_wrong_password() {
        let two = two();
        let shown = two.alice_password.shown().as_bytes();
        let login = two.logins.check_bearer(shown, None).unwrap();
        let bare = "n=alice,r=abcdefghijklmnop";
        let before = two
            .logins
            .scram_start(format!("n,,{bare}").as_bytes())
            .unwrap();
        let mut changes = two.logins.changes();
        changes.borrow_and_update();
        Connection::open(&two.path)
            .unwrap()
            .execute("UPDATE users SET disabled = 1 WHERE name = 'alice'", [])
            .unwrap();
        assert!(two.logins.refresh().unwrap());
        assert!(changes.has_changed().unwrap());
        assert!(!two.logins.is_active(login.id));
        assert_eq!(two.logins.check_plain(shown, None), None);
        assert_eq!(two.logins.check_bearer(shown, None), None);
        let exchange = two
            .logins
            .scram_start(format!("n,,{bare}").as_bytes())
            .unwrap();
        assert_eq!(salt_of(exchange.message()), salt_of(before.message()));
        let (client_final, _) = scram_client(bare, exchange.message(), shown);
        assert_eq!(
            two.logins.scram_finish(&exchange, client_final.as_bytes()),
            Err(ScramError::Proof)
        );
        // Bob is untouched.
        assert!(
            two.logins
                .check_plain(two.bob_password.shown().as_bytes(), None)
                .is_some()
        );
    }

    #[test]
    fn names_are_checked_and_unique_among_unrevoked() {
        let (_dir, credentials) = open();
        for bad in [
            "",
            "Phone",
            "my phone",
            "a_b",
            "agent-token",
            &"a".repeat(33),
        ] {
            assert!(
                matches!(
                    now(credentials.add(bad, "cli")),
                    Err(CredentialError::Name(_))
                ),
                "{bad}"
            );
        }
        now(credentials.add(&"a".repeat(32), "cli")).unwrap();
        now(credentials.add("laptop-weechat", "cli")).unwrap();
        assert!(matches!(
            now(credentials.add("laptop-weechat", "cli")),
            Err(CredentialError::Exists(_))
        ));
        assert!(matches!(
            now(credentials.revoke("nothing", "cli")),
            Err(CredentialError::NoSuch(_))
        ));
    }

    #[test]
    fn at_most_max_active_credentials() {
        let (_dir, credentials) = open();
        for i in 0..MAX_ACTIVE {
            now(credentials.add(&format!("d{i}"), "cli")).unwrap();
        }
        assert!(matches!(
            now(credentials.add("one-more", "cli")),
            Err(CredentialError::TooMany)
        ));
        now(credentials.revoke("d0", "cli")).unwrap();
        now(credentials.add("one-more", "cli")).unwrap();
    }

    /// Oracle: §3.4 and note §4: the agent token is compared as given, is
    /// no user's row (it cannot be listed or revoked), and a new token
    /// replaces the old one under a new id.
    #[test]
    fn the_agent_token_is_the_operators_and_is_replaced_not_revoked() {
        let (_dir, credentials) = open();
        let logins = credentials.logins();
        let token = b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
        let id = logins.set_operator_token(token).unwrap();
        assert!(id.0 < 0);
        assert_eq!(logins.set_operator_token(token).unwrap(), id);
        let login = logins.check_hello(token).unwrap();
        assert_eq!((login.id, login.name.as_str()), (id, AGENT_TOKEN_NAME));
        assert!(login.is_operator() && login.tenant().is_none());
        assert_eq!(logins.check_plain(&token.to_ascii_lowercase(), None), None);
        assert!(credentials.list().is_empty(), "no user's row");
        assert!(matches!(
            now(credentials.revoke(AGENT_TOKEN_NAME, "cli")),
            Err(CredentialError::NoSuch(_))
        ));
        let new = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg";
        let new_id = logins.set_operator_token(new).unwrap();
        assert_ne!(new_id, id);
        assert!(!logins.is_active(id));
        assert_eq!(logins.check_hello(token), None);
        assert_eq!(logins.check_plain(token, None), None);
        assert_eq!(logins.check_hello(new).unwrap().id, new_id);
    }

    /// Bead mimid-vc8m.5: with one user, enabled, the agent token logs in
    /// as that user (N = 1 keeps working), whatever the username, since it
    /// names no user; it is not a SCRAM credential. With two users it
    /// is no user's login, cached or not, though it still admits a front
    /// end as the operator's.
    #[test]
    fn the_agent_token_is_the_one_users_login_only_while_there_is_one() {
        let (dir, credentials) = open();
        let logins = credentials.logins();
        let token = b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
        let id = logins.set_operator_token(token).unwrap();
        let login = logins.check_plain(token, None).unwrap();
        assert_eq!(login.tenant(), Some(credentials.tenant()));
        assert_eq!(login.id, id);
        assert!(logins.check_plain(token, Some(b"bob")).is_some());
        assert!(logins.check_plain(token, Some(b"anyone")).is_some());
        let cached = logins.check_bearer(token, None).unwrap();
        assert_eq!(cached, login);
        let ticket = logins.mint_ticket(&cached).unwrap();
        let bare = "n=bob,r=abcdefghijklmnop";
        let exchange = logins.scram_start(format!("n,,{bare}").as_bytes()).unwrap();
        let (client_final, _) = scram_client(bare, exchange.message(), token);
        assert_eq!(
            logins.scram_finish(&exchange, client_final.as_bytes()),
            Err(ScramError::Proof)
        );
        // A second user.
        user_named(
            &dir.path().join("state/mimid.sqlite"),
            "mimi://a.example/u/alice",
        );
        logins.refresh().unwrap();
        assert_eq!(logins.check_plain(token, None), None);
        assert_eq!(logins.check_bearer(token, None), None, "nor from the cache");
        assert_eq!(logins.redeem_ticket(ticket.shown().as_bytes()), None);
        let hello = logins.check_hello(token).unwrap();
        assert!(hello.is_operator() && hello.tenant().is_none());
    }

    #[test]
    fn the_bearer_cache_keys_the_whole_token_and_forgets_a_revoked_credential() {
        let (_dir, credentials) = open();
        let logins = credentials.logins();
        let (info, password) = now(credentials.add("browser", "cli")).unwrap();
        let bearer = password.shown().as_bytes();
        assert_eq!(logins.check_bearer(bearer, None).unwrap().id, info.id);
        assert_eq!(logins.check_bearer(bearer, None).unwrap().id, info.id);
        let digest: [u8; 32] = Sha256::digest(bearer).into();
        assert!(lock(&logins.cache).contains_key(&digest));
        assert_eq!(lock(&logins.cache).len(), 1);
        now(credentials.revoke("browser", "cli")).unwrap();
        assert!(lock(&logins.cache).is_empty());
        assert_eq!(logins.check_bearer(bearer, None), None);
    }

    /// Oracle: §3.6: the CLI writes through its own connection; the
    /// daemon's sees it through `PRAGMA data_version`.
    #[test]
    fn another_connection_s_writes_are_noticed() {
        let (dir, daemon) = open();
        let cli = open_at(&dir.path().join("state/mimid.sqlite"));
        let (info, password) = now(cli.add("tablet", "cli")).unwrap();
        let mut changes = daemon.changes();
        changes.borrow_and_update();
        assert!(daemon.refresh().unwrap());
        assert!(changes.has_changed().unwrap());
        assert_eq!(
            daemon
                .logins()
                .check_plain(password.shown().as_bytes(), None)
                .unwrap()
                .id,
            info.id
        );
        now(cli.revoke("tablet", "cli")).unwrap();
        assert!(daemon.refresh().unwrap());
        assert!(!daemon.is_active(info.id));
        assert!(!daemon.refresh().unwrap());
    }

    #[test]
    fn last_use_is_written_at_most_once_a_minute() {
        let (_dir, credentials) = open();
        let (info, _) = now(credentials.add("phone", "cli")).unwrap();
        credentials.note_used(info.id, "irc 127.0.0.1:5000");
        credentials.note_used(info.id, "irc 127.0.0.1:6000");
        let listed = credentials.list();
        assert_eq!(
            listed[0].last_used_by.as_deref(),
            Some("irc 127.0.0.1:5000")
        );
        assert!(listed[0].last_used_at.is_some());
    }

    /// The one-minute limit is not a once-per-run limit: a use at the
    /// boundary is written, while one a millisecond before it is not.
    #[test]
    fn last_use_is_written_again_at_the_minute_boundary() {
        let (_dir, credentials) = open();
        let (info, _) = now(credentials.add("phone", "cli")).unwrap();
        let logins = credentials.logins();
        let first = 1_000_000;
        logins.note_used_at(info.id, "first", first);
        logins.note_used_at(info.id, "too soon", first + 60_000 - 1);
        let listed = credentials.list();
        assert_eq!(listed[0].last_used_by.as_deref(), Some("first"));
        assert_eq!(listed[0].last_used_at, Some(first));
        logins.note_used_at(info.id, "at the boundary", first + 60_000);
        let listed = credentials.list();
        assert_eq!(listed[0].last_used_by.as_deref(), Some("at the boundary"));
        assert_eq!(listed[0].last_used_at, Some(first + 60_000));
    }

    /// §7.2 (bead mimid-hehk.186): each credential's first login of the
    /// run, counted across every front end of one `Logins`, and only
    /// that one.
    #[test]
    fn first_use_is_once_per_credential_and_run() {
        let two = two();
        let alice = two
            .logins
            .check_plain(two.alice_password.shown().as_bytes(), None)
            .unwrap();
        let bob = two
            .logins
            .check_plain(two.bob_password.shown().as_bytes(), None)
            .unwrap();
        assert!(two.logins.first_use(alice.id));
        assert!(!two.logins.first_use(alice.id));
        assert!(
            two.logins.first_use(bob.id),
            "another credential's is its own"
        );
        assert!(!two.logins.first_use(bob.id));
        // A new run, a new count.
        let again = Logins::open(&two.path).unwrap();
        assert!(again.first_use(alice.id));
    }

    #[test]
    fn the_file_is_private_and_another_schema_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state/mimid.sqlite");
        // The file and its directory are made private before anything
        // else, even when the user has no row and the open is refused.
        let elsewhere = user_at(&dir.path().join("elsewhere/mimid.sqlite"));
        assert!(matches!(
            Credentials::open(&path, &elsewhere),
            Err(CredentialError::NoUser)
        ));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let user = user_at(&path);
        drop(Credentials::open(&path, &user).unwrap());
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE schema_version SET version = 4 WHERE part = 'credentials'",
                [],
            )
            .unwrap();
        assert!(matches!(
            Credentials::open(&path, &user),
            Err(CredentialError::Malformed(_))
        ));
        for old in [1, 2] {
            connection
                .execute(
                    "UPDATE schema_version SET version = ?1 WHERE part = 'credentials'",
                    [old],
                )
                .unwrap();
            match Credentials::open(&path, &user) {
                Err(CredentialError::OldSchema { old: found, .. }) => {
                    assert_eq!((found.found, found.required), (old, SCHEMA_VERSION));
                }
                other => panic!("not refused as old: {other:?}"),
            }
        }
    }

    /// Bead mimid-hehk.293: a user's add-and-revoke loop leaves at most
    /// [`MAX_ACTIVE`] revoked rows of the user's, the newest.
    #[test]
    fn add_and_revoke_loops_leave_the_table_bounded() {
        let (dir, credentials) = open();
        let cycles = 3 * MAX_ACTIVE;
        for i in 0..cycles {
            now(credentials.add(&format!("d{i}"), "cli")).unwrap();
            now(credentials.revoke(&format!("d{i}"), "cli")).unwrap();
        }
        let rows: i64 = Connection::open(dir.path().join("state/mimid.sqlite"))
            .unwrap()
            .query_row("SELECT count(*) FROM credentials", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, i64::try_from(MAX_ACTIVE).unwrap());
        let listed = credentials.list();
        assert_eq!(listed.len(), MAX_ACTIVE);
        assert!(listed.iter().all(|i| i.revoked_at.is_some()));
        assert_eq!(listed[0].name, format!("d{}", cycles - MAX_ACTIVE));
        assert_eq!(listed[MAX_ACTIVE - 1].name, format!("d{}", cycles - 1));
        // A replace revokes too, and is bounded the same.
        for _ in 0..MAX_ACTIVE {
            now(credentials.replace("phone", "cli")).unwrap();
        }
        assert_eq!(credentials.list().len(), MAX_ACTIVE + 1);
    }

    /// Bead mimid-hehk.293: what a login reads for one user does not grow
    /// with another user's credentials, live or revoked, and revoked rows
    /// are not held in memory at all.
    #[test]
    fn one_users_credentials_do_not_change_another_users_lookup() {
        let two = two();
        let bob = two.bob.tenant().user_id();
        let before = lock(&two.logins.loaded).rows_read_for(bob);
        assert_eq!(before, (1, 2));
        // Alice's phone and these leave her one slot for the loop below.
        for i in 0..MAX_ACTIVE - 2 {
            now(two.alice.add(&format!("d{i}"), "cli")).unwrap();
        }
        for i in 0..2 * MAX_ACTIVE {
            now(two.alice.add(&format!("r{i}"), "cli")).unwrap();
            now(two.alice.revoke(&format!("r{i}"), "cli")).unwrap();
        }
        let after = lock(&two.logins.loaded).rows_read_for(bob);
        assert_eq!(after, (1, MAX_ACTIVE), "bob's rows, and the live ones");
        assert!(
            two.logins
                .check_plain(two.bob_password.shown().as_bytes(), None)
                .is_some()
        );
        assert_eq!(two.alice.list().len(), MAX_ACTIVE - 1 + MAX_REVOKED);
    }

    #[test]
    fn revoked_rows_are_deleted_after_thirty_days() {
        let (dir, credentials) = open();
        now(credentials.add("old", "cli")).unwrap();
        now(credentials.revoke("old", "cli")).unwrap();
        let path = dir.path().join("state/mimid.sqlite");
        drop(credentials);
        Connection::open(&path)
            .unwrap()
            .execute("UPDATE credentials SET revoked_at = 1", [])
            .unwrap();
        assert!(open_at(&path).list().is_empty());
    }

    /// The retention cutoff is strict: a row exactly 30 days old stays,
    /// one a minute older goes, and one a minute newer stays too.
    #[test]
    fn revoked_rows_are_purged_only_past_thirty_days() {
        let thirty_days_ms = 30 * 24 * 60 * 60 * 1000;
        let at_now = 2 * thirty_days_ms;
        let (dir, credentials) = open();
        for name in ["expired", "edge", "inside"] {
            now(credentials.add(name, "cli")).unwrap();
            now(credentials.revoke(name, "cli")).unwrap();
        }
        let connection = Connection::open(dir.path().join("state/mimid.sqlite")).unwrap();
        for (name, at) in [
            ("expired", at_now - thirty_days_ms - 60_000),
            ("edge", at_now - thirty_days_ms),
            ("inside", at_now - thirty_days_ms + 60_000),
        ] {
            connection
                .execute(
                    "UPDATE credentials SET revoked_at = ?1 WHERE name = ?2",
                    params![to_i64(at), name],
                )
                .unwrap();
        }
        assert_eq!(
            purge_revoked_at(&connection, credentials.tenant().user_id(), at_now).unwrap(),
            1
        );
        let mut statement = connection
            .prepare("SELECT name FROM credentials WHERE revoked_at IS NOT NULL ORDER BY name")
            .unwrap();
        let names: Vec<String> = statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(names, ["edge", "inside"]);
    }

    /// Bead mimid-hehk.293: an expired revoked row goes at the user's next
    /// revoke too, not only when the user's credentials are opened.
    #[test]
    fn an_expired_revoked_row_goes_at_the_next_revoke() {
        let (dir, credentials) = open();
        now(credentials.add("old", "cli")).unwrap();
        now(credentials.revoke("old", "cli")).unwrap();
        Connection::open(dir.path().join("state/mimid.sqlite"))
            .unwrap()
            .execute("UPDATE credentials SET revoked_at = 1", [])
            .unwrap();
        now(credentials.add("new", "cli")).unwrap();
        now(credentials.revoke("new", "cli")).unwrap();
        let names: Vec<String> = credentials.list().into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["new"]);
    }

    /// Bead mimid-hehk.293: a listing's read of revoked rows, and their
    /// purge, find the user's rows by the user's index, not by a scan of
    /// every user's.
    #[test]
    fn revoked_rows_are_read_and_purged_by_the_users_index() {
        let (_dir, credentials) = open();
        let connection = lock(&credentials.logins.connection);
        for sql in [
            "SELECT id FROM credentials WHERE user_id = 1 AND revoked_at IS NOT NULL ORDER BY id",
            "DELETE FROM credentials WHERE user_id = 1 AND revoked_at IS NOT NULL
               AND (revoked_at < 0 OR id NOT IN (SELECT id FROM credentials
                    WHERE user_id = 1 AND revoked_at IS NOT NULL
                    ORDER BY revoked_at DESC, id DESC LIMIT 64))",
        ] {
            let mut plan = connection
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            let details: Vec<String> = plan
                .query_map([], |row| row.get(3))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert!(
                details.iter().all(|d| !d.starts_with("SCAN credentials")),
                "{sql}: {details:?}"
            );
            assert!(
                details.iter().any(|d| d.contains("credentials_user_id")),
                "{sql}: {details:?}"
            );
        }
    }
}
