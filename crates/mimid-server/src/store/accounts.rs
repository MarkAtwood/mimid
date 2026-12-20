//! The `account` and `token` tables: one account per local user, and its
//! bearer tokens (mimid-1wgh.11.1; plan of mimid-1wgh.12 §3). They were
//! `account` and `token` while users reached the server over
//! JMAP; migration 0026 renamed them (decision mimid-1wgh.177).
//!
//! Only SHA-256 of a token is stored. A token is shown once, when
//! [`Store::issue_token`] returns it. Each token also has an id, an
//! optional name and the time it last authenticated a request, so an
//! operator can list a user's tokens and revoke one by its id
//! ([`Store::tokens_of_user`], [`Store::revoke_token_id`]; bead
//! mimid-v9co). A revocation is announced to the open connections that
//! authenticated with the token ([`Store::subscribe_revocations`]), which
//! close.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use ulid::Ulid;

use super::{Store, StoreError, from_sql_int, to_sql_int};
use crate::config::Domain;
use crate::hub::user_uri_domain;

/// The length of a bearer token, in bytes, before base64url encoding.
pub const TOKEN_LEN: usize = 32;

/// The length of a bearer token's unpadded base64url text: 32 bytes are
/// 256 bits, which need 43 six-bit characters.
const TOKEN_TEXT_LEN: usize = 43;

/// A ULID timestamp is 48 bits of milliseconds.
const ULID_MAX_MS: u64 = (1 << 48) - 1;

/// The longest token name, in characters. INVENTED, NOT FROM SPEC: room
/// for a device and a place ("Pidgin on the laptop at home").
pub const MAX_TOKEN_NAME_CHARS: usize = 64;

/// How stale a token's stored last use may be before a request updates
/// it, in milliseconds. INVENTED, NOT FROM SPEC: a minute's precision is
/// enough to tell a token in use from a forgotten one, and it keeps the
/// one write connection free of a write per request.
pub const LAST_USED_GRANULARITY_MS: u64 = 60_000;

/// The length of a token id: 16 random bytes in lowercase hex.
const TOKEN_ID_LEN: usize = 32;

/// A local account's keyMaterial consent policy (decision
/// mimid-1wgh.369; bead mimid-ln78.1). INVENTED, NOT FROM SPEC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConsentMode {
    /// KeyPackages are handed out only after the target's consent.
    /// The default for new accounts and for the rows migration 0040
    /// gave an explicit policy.
    #[default]
    Explicit,
    /// Today's pre-0040 behaviour: allowed unless a matching revoke
    /// exists.
    Implicit,
}

impl ConsentMode {
    /// The value stored in `account.consent_mode` and used on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Implicit => "implicit",
        }
    }

    /// Parses a stored or operator-supplied mode; anything else is
    /// `None`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "explicit" => Some(Self::Explicit),
            "implicit" => Some(Self::Implicit),
            _ => None,
        }
    }
}

impl std::fmt::Display for ConsentMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A bearer token: 32 bytes from the OS CSPRNG, presented as unpadded
/// base64url (RFC 4648 §5).
///
/// `Debug` prints no part of the token, and the type implements neither
/// `Display` nor `Serialize`, so it cannot reach a log by accident.
/// [`BearerToken::expose_secret`] is the only way to read it.
#[derive(Clone)]
pub struct BearerToken([u8; TOKEN_LEN]);

impl BearerToken {
    /// Parses the unpadded base64url text of a token.
    ///
    /// # Errors
    ///
    /// Returns [`MalformedToken`] unless `text` is exactly 43 base64url
    /// characters, without padding and with zero trailing bits, so each
    /// token has one accepted spelling.
    pub fn parse(text: &str) -> Result<Self, MalformedToken> {
        if text.len() != TOKEN_TEXT_LEN {
            return Err(MalformedToken);
        }
        URL_SAFE_NO_PAD
            .decode(text)
            .ok()
            .and_then(|bytes| <[u8; TOKEN_LEN]>::try_from(bytes).ok())
            .map(Self)
            .ok_or(MalformedToken)
    }

    /// The token's unpadded base64url text, to hand to the user once.
    /// Never log it.
    pub fn expose_secret(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// SHA-256 of the token's 32 bytes: the stored form.
    pub(super) fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.0).into()
    }
}

impl std::fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BearerToken(<redacted>)")
    }
}

/// Text that is not the unpadded base64url encoding of 32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed bearer token")]
pub struct MalformedToken;

/// The account a valid token belongs to, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenOwner {
    /// The account's ULID.
    pub account_id: String,
    /// The local user's URI.
    pub user_uri: String,
    /// The token's id ([`TokenInfo::id`]).
    pub token_id: String,
    /// When the token last authenticated a request, as stored, in
    /// milliseconds since the UNIX epoch.
    pub last_used_at: Option<u64>,
}

/// A newly issued token and its id.
#[derive(Debug, Clone)]
pub struct IssuedToken {
    /// The token's id, by which it is listed and revoked.
    pub id: String,
    /// The token itself, shown once.
    pub token: BearerToken,
}

/// What an operator sees of a token: never the token itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInfo {
    /// The token's id: 32 lowercase hex characters, opaque.
    pub id: String,
    /// The name it was issued with, if any.
    pub name: Option<String>,
    /// When it was issued, in milliseconds since the UNIX epoch.
    pub created_at: u64,
    /// When it last authenticated a request, to within
    /// [`LAST_USED_GRANULARITY_MS`]; `None` if never since it was issued.
    pub last_used_at: Option<u64>,
    /// When it was revoked; `None` while it is valid.
    pub revoked_at: Option<u64>,
}

/// What [`Store::revoke_token_id`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenRevocation {
    /// The token was valid and is now revoked.
    Revoked,
    /// The token was revoked before.
    AlreadyRevoked,
    /// No token has this id.
    NoSuchToken,
}

/// An error creating an account or issuing a token.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AccountStoreError {
    /// The user URI is not a `mimi://<this provider>/...` URI.
    #[error("not a user of this provider")]
    NotLocalUser,
    /// The user already has an account.
    #[error("user already has an account")]
    AccountExists,
    /// No account has this id.
    #[error("no such account")]
    NoSuchAccount,
    /// A token name is empty, longer than [`MAX_TOKEN_NAME_CHARS`] or
    /// holds a control character.
    #[error("a token name is 1 to {MAX_TOKEN_NAME_CHARS} characters without control characters")]
    BadTokenName,
    /// The OS CSPRNG failed.
    #[error("no system randomness")]
    Random(#[source] mimi_mls::ErrorSource),
    /// A database operation failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<sqlx::Error> for AccountStoreError {
    fn from(error: sqlx::Error) -> Self {
        Self::Store(error.into())
    }
}

impl Store {
    /// Creates the account of the local user `user_uri` and returns
    /// its id, a ULID made at `now_ms`.
    ///
    /// `user_uri` must name a user of `provider` by the rule
    /// `LocalUser::authenticated` applies: `mimi://<provider>/u/<id>`
    /// (protocol-07 §2.1; decision mimid-1wgh.6.76).
    ///
    /// # Errors
    ///
    /// Returns [`AccountStoreError::NotLocalUser`] for a URI that is not a
    /// user URI of `provider`, [`AccountStoreError::AccountExists`] if the user has an
    /// account, [`AccountStoreError::Random`] if the CSPRNG fails, and
    /// [`AccountStoreError::Store`] if `now_ms` is past the ULID range or a
    /// query fails.
    pub async fn create_account(
        &self,
        provider: &Domain,
        user_uri: &str,
        now_ms: u64,
    ) -> Result<String, AccountStoreError> {
        if user_uri_domain(user_uri).as_ref() != Some(provider) {
            return Err(AccountStoreError::NotLocalUser);
        }
        let random = mimi_mls::label::random_array::<10>()
            .map_err(|source| AccountStoreError::Random(source.into()))?;
        let account_id = ulid(now_ms, random)?;
        let inserted =
            sqlx::query("INSERT INTO account (account_id, user_uri, created_at) VALUES (?, ?, ?)")
                .bind(&account_id)
                .bind(user_uri)
                .bind(to_sql_int(now_ms)?)
                .execute(&self.pool)
                .await;
        match inserted {
            Ok(_) => Ok(account_id),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                Err(AccountStoreError::AccountExists)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Issues a new bearer token for `account_id` and stores its hash. The
    /// returned token is never stored and cannot be recovered.
    ///
    /// # Errors
    ///
    /// As [`Store::issue_named_token`].
    pub async fn issue_token(
        &self,
        account_id: &str,
        now_ms: u64,
    ) -> Result<BearerToken, AccountStoreError> {
        Ok(self
            .issue_named_token(account_id, None, now_ms)
            .await?
            .token)
    }

    /// Issues a new bearer token for `account_id`, named `name`, and
    /// stores its hash, id and name. The returned token is never stored
    /// and cannot be recovered.
    ///
    /// # Errors
    ///
    /// Returns [`AccountStoreError::BadTokenName`] for a name that is empty,
    /// too long or holds a control character,
    /// [`AccountStoreError::NoSuchAccount`] if the account does not exist,
    /// [`AccountStoreError::Random`] if the CSPRNG fails, and
    /// [`AccountStoreError::Store`] if a query fails.
    pub async fn issue_named_token(
        &self,
        account_id: &str,
        name: Option<&str>,
        now_ms: u64,
    ) -> Result<IssuedToken, AccountStoreError> {
        if let Some(name) = name
            && !token_name_ok(name)
        {
            return Err(AccountStoreError::BadTokenName);
        }
        let token = BearerToken(
            mimi_mls::label::random_array::<TOKEN_LEN>()
                .map_err(|source| AccountStoreError::Random(source.into()))?,
        );
        let id: String = mimi_mls::label::random_array::<{ TOKEN_ID_LEN / 2 }>()
            .map_err(|source| AccountStoreError::Random(source.into()))?
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let inserted = sqlx::query(
            "INSERT INTO token (token_hash, account_id, created_at, token_id, name) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(token.hash().as_slice())
        .bind(account_id)
        .bind(to_sql_int(now_ms)?)
        .bind(&id)
        .bind(name)
        .execute(&self.pool)
        .await;
        match inserted {
            Ok(_) => Ok(IssuedToken { id, token }),
            Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => {
                Err(AccountStoreError::NoSuchAccount)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Every token of `user_uri`'s account, valid or revoked, oldest
    /// first; `None` if the user has no account.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails and
    /// [`StoreError::OutOfRange`] for a stored time below zero.
    pub async fn tokens_of_user(
        &self,
        user_uri: &str,
    ) -> Result<Option<Vec<TokenInfo>>, StoreError> {
        let Some(account_id) = self.account_of_user(user_uri).await? else {
            return Ok(None);
        };
        let rows: Vec<TokenRow> = sqlx::query_as(
            "SELECT token_id, name, created_at, last_used_at, revoked_at FROM token \
             WHERE account_id = ? ORDER BY created_at, rowid",
        )
        .bind(&account_id)
        .fetch_all(&self.reader)
        .await?;
        let time = |value: Option<i64>| value.map(from_sql_int).transpose();
        rows.into_iter()
            .map(|(id, name, created, used, revoked)| {
                Ok(TokenInfo {
                    id,
                    name,
                    created_at: from_sql_int(created)?,
                    last_used_at: time(used)?,
                    revoked_at: time(revoked)?,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()
            .map(Some)
    }

    /// Revokes the token with id `token_id` at `now_ms`, and announces it
    /// to [`Store::subscribe_revocations`] so that the connections it
    /// opened close. A token already revoked is announced again: a
    /// connection that slipped in before is closed all the same.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails and
    /// [`StoreError::OutOfRange`] if `now_ms` does not fit SQLite.
    pub async fn revoke_token_id(
        &self,
        token_id: &str,
        now_ms: u64,
    ) -> Result<TokenRevocation, StoreError> {
        let revoked: Option<String> = sqlx::query_scalar(
            "UPDATE token SET revoked_at = ? WHERE token_id = ? AND revoked_at IS NULL \
             RETURNING token_id",
        )
        .bind(to_sql_int(now_ms)?)
        .bind(token_id)
        .fetch_optional(&self.pool)
        .await?;
        let outcome = if revoked.is_some() {
            TokenRevocation::Revoked
        } else {
            let known: Option<String> =
                sqlx::query_scalar("SELECT token_id FROM token WHERE token_id = ?")
                    .bind(token_id)
                    .fetch_optional(&self.pool)
                    .await?;
            if known.is_none() {
                return Ok(TokenRevocation::NoSuchToken);
            }
            TokenRevocation::AlreadyRevoked
        };
        self.announce_revoked(token_id.to_owned());
        Ok(outcome)
    }

    /// Records that the token `token_id` authenticated a request at
    /// `now_ms`, if its stored last use (`last_used_at`, as
    /// [`Store::account_for_token`] read it) is unset or more than
    /// [`LAST_USED_GRANULARITY_MS`] older.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails and
    /// [`StoreError::OutOfRange`] if `now_ms` does not fit SQLite.
    pub async fn touch_token(
        &self,
        token_id: &str,
        last_used_at: Option<u64>,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        if last_used_at.is_some_and(|at| now_ms.saturating_sub(at) <= LAST_USED_GRANULARITY_MS) {
            return Ok(());
        }
        sqlx::query(
            "UPDATE token SET last_used_at = ?1 WHERE token_id = ?2 \
             AND (last_used_at IS NULL OR last_used_at < ?1)",
        )
        .bind(to_sql_int(now_ms)?)
        .bind(token_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Every account, as (account id, user URI, created at in ms),
    /// ordered by user URI.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails and
    /// [`StoreError::OutOfRange`] for a stored time below zero.
    pub async fn accounts(&self) -> Result<Vec<(String, String, u64)>, StoreError> {
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT account_id, user_uri, created_at FROM account ORDER BY user_uri",
        )
        .fetch_all(&self.reader)
        .await?;
        rows.into_iter()
            .map(|(id, user, created)| Ok((id, user, super::from_sql_int(created)?)))
            .collect()
    }

    /// Every account, as (account id, user URI, created at in ms,
    /// consent mode), ordered by user URI: what the operator's
    /// user-list route answers.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails,
    /// [`StoreError::OutOfRange`] for a stored time below zero, and
    /// [`StoreError::Corrupt`] for a stored mode the schema's CHECK
    /// should have prevented.
    pub async fn accounts_with_consent_modes(
        &self,
    ) -> Result<Vec<(String, String, u64, ConsentMode)>, StoreError> {
        let rows: Vec<(String, String, i64, String)> = sqlx::query_as(
            "SELECT account_id, user_uri, created_at, consent_mode FROM account ORDER BY user_uri",
        )
        .fetch_all(&self.reader)
        .await?;
        rows.into_iter()
            .map(|(id, user, created, mode)| {
                Ok((
                    id,
                    user,
                    super::from_sql_int(created)?,
                    stored_consent_mode(&mode)?,
                ))
            })
            .collect()
    }

    /// The consent policy of `user_uri`, or `None` where there is no
    /// account.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails and
    /// [`StoreError::Corrupt`] for a stored mode the schema's CHECK
    /// should have prevented; it never falls back to implicit.
    pub async fn consent_mode(&self, user_uri: &str) -> Result<Option<ConsentMode>, StoreError> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT consent_mode FROM account WHERE user_uri = ?")
                .bind(user_uri)
                .fetch_optional(&self.reader)
                .await?;
        row.map(|(mode,)| stored_consent_mode(&mode)).transpose()
    }

    /// Sets `user_uri`'s consent policy. Returns false where there is no
    /// such account.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails.
    pub async fn set_consent_mode(
        &self,
        user_uri: &str,
        mode: ConsentMode,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query("UPDATE account SET consent_mode = ?1 WHERE user_uri = ?2")
            .bind(mode.as_str())
            .bind(user_uri)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// The account id of `user_uri`, if it has one.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails.
    pub async fn account_of_user(&self, user_uri: &str) -> Result<Option<String>, StoreError> {
        Ok(
            sqlx::query_scalar("SELECT account_id FROM account WHERE user_uri = ?")
                .bind(user_uri)
                .fetch_optional(&self.reader)
                .await?,
        )
    }

    /// Revokes `token` at `now_ms`. Returns whether a valid token was
    /// revoked; `false` means it was unknown or already revoked.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails and
    /// [`StoreError::OutOfRange`] if `now_ms` does not fit SQLite.
    pub async fn revoke_token(&self, token: &BearerToken, now_ms: u64) -> Result<bool, StoreError> {
        let revoked: Option<String> = sqlx::query_scalar(
            "UPDATE token SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL \
             RETURNING token_id",
        )
        .bind(to_sql_int(now_ms)?)
        .bind(token.hash().as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some(token_id) = revoked else {
            return Ok(false);
        };
        self.announce_revoked(token_id);
        Ok(true)
    }

    /// The account `token` belongs to, or `None` if the token is unknown or
    /// revoked.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails.
    pub async fn account_for_token(
        &self,
        token: &BearerToken,
    ) -> Result<Option<TokenOwner>, StoreError> {
        let hash = token.hash();
        // The index lookup compares hashes in variable time. That leaks
        // nothing useful: the attacker picks the token, not its hash.
        let row: Option<(String, String, String, Option<i64>)> = sqlx::query_as(
            "SELECT a.account_id, a.user_uri, t.token_id, t.last_used_at \
             FROM token t JOIN account a ON a.account_id = t.account_id \
             WHERE t.token_hash = ? AND t.revoked_at IS NULL",
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.reader)
        .await?;
        row.map(|(account_id, user_uri, token_id, last_used_at)| {
            Ok(TokenOwner {
                account_id,
                user_uri,
                token_id,
                last_used_at: last_used_at.map(from_sql_int).transpose()?,
            })
        })
        .transpose()
    }
}

/// A stored `account.consent_mode` value. The column's CHECK admits
/// only the two spellings; anything else is corruption (decision
/// mimid-1wgh.369).
pub(super) fn stored_consent_mode(text: &str) -> Result<ConsentMode, StoreError> {
    ConsentMode::parse(text).ok_or(StoreError::Corrupt("unknown account consent mode"))
}

/// A `token` row as listed: id, name, created, last used, revoked.
type TokenRow = (String, Option<String>, i64, Option<i64>, Option<i64>);

/// Whether `name` may name a token: 1 to [`MAX_TOKEN_NAME_CHARS`]
/// characters, none of them a control character.
fn token_name_ok(name: &str) -> bool {
    let chars = name.chars().count();
    (1..=MAX_TOKEN_NAME_CHARS).contains(&chars) && !name.chars().any(char::is_control)
}

/// A new ULID of `ms` milliseconds since the UNIX epoch, with 80 bits
/// from the OS CSPRNG.
///
/// # Errors
///
/// [`StoreError::Random`] if the CSPRNG fails, and
/// [`StoreError::OutOfRange`] if `ms` is past the ULID range.
pub(super) fn random_ulid(ms: u64) -> Result<String, StoreError> {
    let random = mimi_mls::label::random_array::<10>()
        .map_err(|source| StoreError::Random(source.into()))?;
    ulid(ms, random)
}

/// The ULID of `ms` milliseconds since the UNIX epoch and 80 random bits:
/// 26 Crockford base32 characters, most significant first.
fn ulid(ms: u64, random: [u8; 10]) -> Result<String, StoreError> {
    // Ulid::from_parts drops time bits past 48 instead of failing.
    if ms > ULID_MAX_MS {
        return Err(StoreError::OutOfRange);
    }
    let mut low = [0u8; 16];
    low[6..].copy_from_slice(&random);
    Ok(Ulid::from_parts(ms, u128::from_be_bytes(low)).to_string())
}
#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "mimi://a.example/u/alice";

    fn domain(s: &str) -> Domain {
        Domain::try_from(s.to_owned()).unwrap()
    }

    #[test]
    fn a_random_failure_keeps_its_source() {
        let error = AccountStoreError::Random(Box::new(mimi_mls::label::Error::Random(Box::new(
            std::io::Error::other("rng"),
        ))));
        let source = std::error::Error::source(&error).expect("the random error is kept");
        assert!(
            source.downcast_ref::<mimi_mls::label::Error>().is_some(),
            "{source:?}"
        );
    }

    async fn store(dir: &tempfile::TempDir) -> Store {
        Store::open(&dir.path().join("mimid.sqlite"), &domain("a.example"))
            .await
            .unwrap()
    }

    // Oracle: the ulid/spec JavaScript reference test,
    // encodeTime(1469918176385, 10) == "01ARYZ6S41", and the spec's maximum
    // ULID; the full 26-character value was computed independently with
    // Python integer base32 arithmetic.
    #[test]
    fn ulid_matches_reference_vectors() {
        let random: [u8; 10] = std::array::from_fn(|i| i as u8 + 1);
        assert_eq!(
            ulid(1_469_918_176_385, random).unwrap(),
            "01ARYZ6S41041061050R3GG28A"
        );
        assert_eq!(
            ulid(ULID_MAX_MS, [0xff; 10]).unwrap(),
            "7ZZZZZZZZZZZZZZZZZZZZZZZZZ"
        );
        assert!(matches!(
            ulid(ULID_MAX_MS + 1, [0; 10]),
            Err(StoreError::OutOfRange)
        ));
    }

    // Oracle: Python `base64.urlsafe_b64encode(bytes(range(32)))` without
    // padding, and `hashlib.sha256(bytes(range(32))).hexdigest()`.
    #[test]
    fn token_parses_and_hashes_reference_vector() {
        let token = BearerToken::parse("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8").unwrap();
        assert_eq!(token.0, std::array::from_fn::<u8, 32, _>(|i| i as u8));
        assert_eq!(
            token.hash()[..],
            [
                0x63, 0x0d, 0xcd, 0x29, 0x66, 0xc4, 0x33, 0x66, 0x91, 0x12, 0x54, 0x48, 0xbb, 0xb2,
                0x5b, 0x4f, 0xf4, 0x12, 0xa4, 0x9c, 0x73, 0x2d, 0xb2, 0xc8, 0xab, 0xc1, 0xb8, 0x58,
                0x1b, 0xd7, 0x10, 0xdd,
            ]
        );
    }

    #[test]
    fn consent_mode_parses_only_the_two_stored_modes() {
        assert_eq!(ConsentMode::parse("explicit"), Some(ConsentMode::Explicit));
        assert_eq!(ConsentMode::parse("implicit"), Some(ConsentMode::Implicit));
        for other in ["", "Explicit", "implicit ", "allow", "deny"] {
            assert_eq!(ConsentMode::parse(other), None, "{other:?}");
        }
        assert_eq!(ConsentMode::Explicit.as_str(), "explicit");
        assert_eq!(ConsentMode::Implicit.as_str(), "implicit");
        assert_eq!(ConsentMode::default(), ConsentMode::Explicit);
    }

    #[tokio::test]
    async fn consent_mode_is_read_set_and_absent_with_the_account() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        let provider = domain("a.example");
        store.create_account(&provider, ALICE, 1).await.unwrap();
        assert_eq!(
            store.consent_mode(ALICE).await.unwrap(),
            Some(ConsentMode::Explicit)
        );
        assert_eq!(
            store.accounts_with_consent_modes().await.unwrap(),
            [(
                store.account_of_user(ALICE).await.unwrap().unwrap(),
                ALICE.to_owned(),
                1,
                ConsentMode::Explicit
            )]
        );
        assert!(
            store
                .set_consent_mode(ALICE, ConsentMode::Implicit)
                .await
                .unwrap()
        );
        assert_eq!(
            store.consent_mode(ALICE).await.unwrap(),
            Some(ConsentMode::Implicit)
        );
        assert_eq!(
            store.accounts_with_consent_modes().await.unwrap()[0].3,
            ConsentMode::Implicit
        );
        assert!(
            !store
                .set_consent_mode("mimi://a.example/u/nobody", ConsentMode::Implicit)
                .await
                .unwrap()
        );
        assert_eq!(
            store
                .consent_mode("mimi://a.example/u/nobody")
                .await
                .unwrap(),
            None
        );
        store.close().await;
    }

    #[tokio::test]
    async fn a_stored_consent_mode_the_schema_forbids_is_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        store
            .create_account(&domain("a.example"), ALICE, 1)
            .await
            .unwrap();
        // The CHECK refuses this in ordinary SQL. Bypass it to make the
        // damaged row the store must not read as implicit.
        sqlx::query("PRAGMA ignore_check_constraints = ON")
            .execute(&store.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE account SET consent_mode = 'allow' WHERE user_uri = ?")
            .bind(ALICE)
            .execute(&store.pool)
            .await
            .unwrap();
        sqlx::query("PRAGMA ignore_check_constraints = OFF")
            .execute(&store.pool)
            .await
            .unwrap();
        assert!(matches!(
            store.consent_mode(ALICE).await,
            Err(StoreError::Corrupt(_))
        ));
        assert!(matches!(
            store.accounts_with_consent_modes().await,
            Err(StoreError::Corrupt(_))
        ));
        store.close().await;
    }

    #[tokio::test]
    async fn create_account_refuses_non_local_users() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        let provider = domain("a.example");
        for uri in [
            "mimi://b.example/u/bob",
            "mimi://eve@a.example/u/alice",
            "https://a.example/u/alice",
            "mimi:///u/alice",
            "",
        ] {
            assert!(
                matches!(
                    store.create_account(&provider, uri, 1).await,
                    Err(AccountStoreError::NotLocalUser)
                ),
                "{uri}"
            );
        }
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM account")
            .fetch_one(&store.reader)
            .await
            .unwrap();
        assert_eq!(count, 0);
        store.close().await;
    }

    /// protocol-07 §2.1; decision mimid-1wgh.6.76.
    #[tokio::test]
    async fn create_account_refuses_non_user_uris() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        let provider = domain("a.example");
        for uri in [
            "mimi://a.example",
            "mimi://a.example/",
            "mimi://a.example/r/x",
            "mimi://a.example/d/x",
            "mimi://a.example/g/x",
            "mimi://a.example/u",
            "mimi://a.example/u/",
            "mimi://a.example/u/alice/extra",
            "mimi://a.example/u/alice?x",
            "mimi://a.example/u/alice#x",
        ] {
            assert!(
                matches!(
                    store.create_account(&provider, uri, 1).await,
                    Err(AccountStoreError::NotLocalUser)
                ),
                "{uri}"
            );
        }
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM account")
            .fetch_one(&store.reader)
            .await
            .unwrap();
        assert_eq!(count, 0);
        assert!(
            store
                .create_account(&provider, "mimi://a.example/u/alice", 1)
                .await
                .is_ok()
        );
        store.close().await;
    }

    #[tokio::test]
    async fn create_account_refuses_a_second_account() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        let provider = domain("a.example");
        let id = store.create_account(&provider, ALICE, 7).await.unwrap();
        assert_eq!(id.len(), 26);
        assert!(id.starts_with("0000000007"), "{id}");
        assert!(matches!(
            store.create_account(&provider, ALICE, 8).await,
            Err(AccountStoreError::AccountExists)
        ));
        store.close().await;
    }

    #[tokio::test]
    async fn issue_token_needs_an_account() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        assert!(matches!(
            store.issue_token("01ARYZ6S41041061050R3GG28A", 1).await,
            Err(AccountStoreError::NoSuchAccount)
        ));
        store.close().await;
    }

    /// The row holds SHA-256 of the token's bytes and nothing from which
    /// the token could be recovered.
    #[tokio::test]
    async fn only_the_token_hash_is_stored() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        let id = store
            .create_account(&domain("a.example"), ALICE, 1)
            .await
            .unwrap();
        let token = store.issue_token(&id, 2).await.unwrap();
        let raw = URL_SAFE_NO_PAD.decode(token.expose_secret()).unwrap();

        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('token') ORDER BY cid")
                .fetch_all(&store.reader)
                .await
                .unwrap();
        assert_eq!(
            columns,
            [
                "token_hash",
                "account_id",
                "created_at",
                "revoked_at",
                "token_id",
                "name",
                "last_used_at"
            ]
        );
        #[allow(clippy::type_complexity, reason = "one row of the table under test")]
        let rows: Vec<(
            Vec<u8>,
            String,
            i64,
            Option<i64>,
            Option<String>,
            Option<i64>,
        )> = sqlx::query_as(
            "SELECT token_hash, account_id, created_at, revoked_at, name, last_used_at \
                 FROM token",
        )
        .fetch_all(&store.reader)
        .await
        .unwrap();
        assert_eq!(
            rows,
            [(Sha256::digest(&raw).to_vec(), id, 2, None, None, None)]
        );
        let token_id: String = sqlx::query_scalar("SELECT token_id FROM token")
            .fetch_one(&store.reader)
            .await
            .unwrap();
        assert_eq!(token_id.len(), TOKEN_ID_LEN);
        assert!(
            token_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{token_id}"
        );
        assert!(
            !raw.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                .contains(&token_id),
            "the id is not taken from the token"
        );
        store.close().await;
    }

    #[tokio::test]
    async fn revoked_token_finds_no_account() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        let id = store
            .create_account(&domain("a.example"), ALICE, 1)
            .await
            .unwrap();
        let token = store.issue_token(&id, 2).await.unwrap();
        let other = store.issue_token(&id, 2).await.unwrap();
        let owner = store.account_for_token(&token).await.unwrap().unwrap();
        assert_eq!(
            (owner.account_id.as_str(), owner.user_uri.as_str()),
            (id.as_str(), ALICE)
        );
        assert_eq!(owner.last_used_at, None);
        let revocations = store.subscribe_revocations();
        assert!(store.revoke_token(&token, 3).await.unwrap());
        assert!(
            revocations.borrow().contains(&owner.token_id),
            "the revocation is announced"
        );
        assert!(
            !store.revoke_token(&token, 4).await.unwrap(),
            "already revoked"
        );
        assert_eq!(store.account_for_token(&token).await.unwrap(), None);
        assert!(
            store.account_for_token(&other).await.unwrap().is_some(),
            "other tokens stay valid"
        );
        let revoked_at: Option<i64> =
            sqlx::query_scalar("SELECT revoked_at FROM token WHERE token_hash = ?")
                .bind(token.hash().as_slice())
                .fetch_one(&store.reader)
                .await
                .unwrap();
        assert_eq!(revoked_at, Some(3));
        store.close().await;
    }

    /// Bead mimid-v9co: tokens are issued with a name, listed with their
    /// ids, names and times, and revoked one by one by id; the outcome
    /// tells a fresh revocation from a repeated one and an unknown id.
    #[tokio::test]
    async fn tokens_are_listed_and_revoked_by_id() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        let id = store
            .create_account(&domain("a.example"), ALICE, 1)
            .await
            .unwrap();
        assert_eq!(store.tokens_of_user(ALICE).await.unwrap(), Some(vec![]));
        assert_eq!(
            store
                .tokens_of_user("mimi://a.example/u/nobody")
                .await
                .unwrap(),
            None
        );
        let laptop = store
            .issue_named_token(&id, Some("Pidgin, laptop"), 5)
            .await
            .unwrap();
        let phone = store.issue_named_token(&id, None, 6).await.unwrap();
        assert_ne!(laptop.id, phone.id);
        assert_eq!(
            store.tokens_of_user(ALICE).await.unwrap().unwrap(),
            [
                TokenInfo {
                    id: laptop.id.clone(),
                    name: Some("Pidgin, laptop".to_owned()),
                    created_at: 5,
                    last_used_at: None,
                    revoked_at: None,
                },
                TokenInfo {
                    id: phone.id.clone(),
                    name: None,
                    created_at: 6,
                    last_used_at: None,
                    revoked_at: None,
                },
            ]
        );

        let revocations = store.subscribe_revocations();
        assert_eq!(
            store.revoke_token_id(&laptop.id, 7).await.unwrap(),
            TokenRevocation::Revoked
        );
        assert!(revocations.borrow().contains(&laptop.id));
        assert!(!revocations.borrow().contains(&phone.id));
        assert_eq!(
            store.revoke_token_id(&laptop.id, 8).await.unwrap(),
            TokenRevocation::AlreadyRevoked
        );
        assert_eq!(
            store
                .revoke_token_id("0".repeat(32).as_str(), 8)
                .await
                .unwrap(),
            TokenRevocation::NoSuchToken
        );
        assert_eq!(store.account_for_token(&laptop.token).await.unwrap(), None);
        assert!(
            store
                .account_for_token(&phone.token)
                .await
                .unwrap()
                .is_some(),
            "the other token stays valid"
        );
        let listed = store.tokens_of_user(ALICE).await.unwrap().unwrap();
        assert_eq!(listed[0].revoked_at, Some(7), "the first revocation's time");
        assert_eq!(listed[1].revoked_at, None);
        store.close().await;
    }

    /// Bead mimid-hehk.59: deleting an account announces the ids of the
    /// tokens that were still valid, so its idle streams close. A token
    /// already revoked was announced when it was revoked; announcing it
    /// again would wake every subscriber for nothing.
    #[tokio::test]
    async fn deleting_an_account_announces_only_its_unrevoked_tokens() {
        const BOB: &str = "mimi://a.example/u/bob";
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        let mut revocations = store.subscribe_revocations();
        revocations.borrow_and_update();

        let alice = store
            .create_account(&domain("a.example"), ALICE, 1)
            .await
            .unwrap();
        let old = store.issue_named_token(&alice, None, 2).await.unwrap();
        let live = store
            .issue_named_token(&alice, Some("laptop"), 3)
            .await
            .unwrap();
        assert_eq!(
            store.revoke_token_id(&old.id, 4).await.unwrap(),
            TokenRevocation::Revoked
        );
        assert!(revocations.has_changed().unwrap());
        revocations.borrow_and_update();
        let gone = store.delete_account(ALICE).await.unwrap().unwrap();
        assert_eq!(gone.tokens, 2, "{gone:?}");
        assert!(revocations.has_changed().unwrap());
        let announced = revocations.borrow_and_update();
        assert!(announced.contains(&live.id));
        assert!(announced.contains(&old.id), "announced when revoked");
        drop(announced);

        let bob = store
            .create_account(&domain("a.example"), BOB, 5)
            .await
            .unwrap();
        let old = store.issue_named_token(&bob, None, 6).await.unwrap();
        assert_eq!(
            store.revoke_token_id(&old.id, 7).await.unwrap(),
            TokenRevocation::Revoked
        );
        assert!(revocations.has_changed().unwrap());
        revocations.borrow_and_update();
        assert!(store.delete_account(BOB).await.unwrap().is_some());
        assert!(
            !revocations.has_changed().unwrap(),
            "an already revoked token was announced again"
        );
        store.close().await;
    }

    /// A name is 1 to 64 characters without control characters; a
    /// refused one stores nothing.
    #[tokio::test]
    async fn token_names_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        let id = store
            .create_account(&domain("a.example"), ALICE, 1)
            .await
            .unwrap();
        let longest = "é".repeat(MAX_TOKEN_NAME_CHARS);
        assert!(
            store
                .issue_named_token(&id, Some(&longest), 2)
                .await
                .is_ok()
        );
        for bad in [
            String::new(),
            "x".repeat(MAX_TOKEN_NAME_CHARS + 1),
            "line\nbreak".to_owned(),
            "nul\0".to_owned(),
            "bell\u{7}".to_owned(),
            "c1\u{85}".to_owned(),
        ] {
            assert!(
                matches!(
                    store.issue_named_token(&id, Some(&bad), 3).await,
                    Err(AccountStoreError::BadTokenName)
                ),
                "{bad:?}"
            );
        }
        assert_eq!(store.tokens_of_user(ALICE).await.unwrap().unwrap().len(), 1);
        store.close().await;
    }

    /// Last use is written when unset or older than the granularity, and
    /// never moves back.
    #[tokio::test]
    async fn last_use_is_kept_to_the_minute() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir).await;
        let id = store
            .create_account(&domain("a.example"), ALICE, 1)
            .await
            .unwrap();
        let issued = store.issue_named_token(&id, None, 2).await.unwrap();
        let used = |store: &Store| {
            let store = store.clone();
            async move { store.tokens_of_user(ALICE).await.unwrap().unwrap()[0].last_used_at }
        };
        let owner = || async {
            store
                .account_for_token(&issued.token)
                .await
                .unwrap()
                .unwrap()
        };

        let first = owner().await;
        store
            .touch_token(&first.token_id, first.last_used_at, 100_000)
            .await
            .unwrap();
        assert_eq!(used(&store).await, Some(100_000));
        let again = owner().await;
        assert_eq!(again.last_used_at, Some(100_000));
        store
            .touch_token(
                &again.token_id,
                again.last_used_at,
                100_000 + LAST_USED_GRANULARITY_MS,
            )
            .await
            .unwrap();
        assert_eq!(used(&store).await, Some(100_000), "within the minute");
        store
            .touch_token(
                &again.token_id,
                again.last_used_at,
                100_001 + LAST_USED_GRANULARITY_MS,
            )
            .await
            .unwrap();
        assert_eq!(used(&store).await, Some(100_001 + LAST_USED_GRANULARITY_MS));
        // A stale read with an earlier time does not move it back.
        store
            .touch_token(&again.token_id, None, 50_000)
            .await
            .unwrap();
        assert_eq!(used(&store).await, Some(100_001 + LAST_USED_GRANULARITY_MS));
        store.close().await;
    }
}

impl Store {
    /// Sets `user`'s display name, or clears it with `None` (bead
    /// mimid-1wgh.172.5). INVENTED, NOT FROM SPEC: see
    /// `0025_account_profile.sql` for why a provider has one at all.
    ///
    /// `false` where there is no such account.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the database cannot be written.
    pub async fn set_display_name(
        &self,
        user: &str,
        name: Option<&str>,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query("UPDATE account SET display_name = ?1 WHERE user_uri = ?2")
            .bind(name)
            .bind(user)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Sets one of `user`'s attributes, or removes it with `None` (bead
    /// mimid-1wgh.172.5). INVENTED, NOT FROM SPEC.
    ///
    /// `false` where there is no such account.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the database cannot be written, or if the
    /// account's stored attributes are not a JSON object.
    pub async fn set_attribute(
        &self,
        user: &str,
        key: &str,
        value: Option<&str>,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let row: Option<(String,)> =
            sqlx::query_as("SELECT attributes FROM account WHERE user_uri = ?1")
                .bind(user)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((text,)) = row else {
            return Ok(false);
        };
        let mut attributes: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&text).map_err(|_| {
                StoreError::Corrupt("an account's attributes are not a JSON object")
            })?;
        match value {
            Some(value) => {
                attributes.insert(key.to_owned(), serde_json::Value::from(value));
            }
            None => {
                attributes.remove(key);
            }
        }
        let encoded = serde_json::Value::Object(attributes).to_string();
        sqlx::query("UPDATE account SET attributes = ?1 WHERE user_uri = ?2")
            .bind(&encoded)
            .bind(user)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// `user`'s display name and attributes, or `None` where there is no
    /// such account.
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the database cannot be read.
    pub async fn profile(
        &self,
        user: &str,
    ) -> Result<Option<(Option<String>, String)>, StoreError> {
        let row: Option<(Option<String>, String)> =
            sqlx::query_as("SELECT display_name, attributes FROM account WHERE user_uri = ?1")
                .bind(user)
                .fetch_optional(&self.reader)
                .await?;
        Ok(row)
    }
}

/// What deleting a local user removed, and what it left.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeletedUser {
    /// Bearer tokens removed.
    pub tokens: u64,
    /// KeyPackages withdrawn.
    pub key_packages: u64,
    /// Clients removed.
    pub clients: u64,
    /// Blobs this user uploaded, removed (bead mimid-1wgh.177.1.12).
    pub blobs: u64,
    /// Those blobs' octets in all.
    pub blob_octets: u64,
    /// Claims against this user's KeyPackages, removed (bead
    /// mimid-hehk.304; decision mimid-1wgh.12.38 as amended 2026-12-12).
    pub claims: u64,
    /// Open rooms this provider still hosts that the user was still in when
    /// the account was deleted, which are left: a room is an MLS group
    /// and not the user's property.
    pub rooms_left: u64,
}

impl Store {
    /// Deletes the local user `user` (bead mimid-1wgh.172.5). INVENTED,
    /// NOT FROM SPEC.
    ///
    /// `None` where there is no such account. What it does, and does
    /// not do, is the whole content of this method:
    ///
    /// - **Removed**: the account row, its bearer tokens, its clients
    ///   and the KeyPackages those clients published. The KeyPackages
    ///   go because a key nobody can use must not be handed out: a
    ///   claim on one would give the claimant a Welcome to a device
    ///   that is gone.
    /// - **Removed too**: the claims made against this user's
    ///   KeyPackages (bead mimid-hehk.304; decision mimid-1wgh.12.38 as
    ///   amended 2026-12-12). A Welcome naming one is no longer shown to
    ///   anyone, since its claimant is gone, and a re-upload of a
    ///   claimed KeyPackage needs an account, and a client, again.
    /// - **Removed with it**: every blob the account uploaded (bead
    ///   mimid-1wgh.177.1.12). `blob.account_id` references the
    ///   account, so the account cannot go while they stay. Their files
    ///   are deleted after the rows are committed. A blob is
    ///   also served at `/assets/{blobId}` to whoever has the link, and
    ///   other members' messages may carry one, so their links stop
    ///   working; the answer counts the blobs and their octets so the
    ///   operator knows what went.
    /// - **Removed from the follower's view**: the user's memberships
    ///   (`follower_member`), Chats (`follower_chat`) and their
    ///   privateMetadata (`chat_private_metadata`). A Chat is the
    ///   account's own view of a room, so it goes with the account; the
    ///   followed room and its events stay, and a new account under the
    ///   same URI sees none of them (bead mimid-hehk.57).
    /// - **Removed from Consent and replay**: the user's Consent records
    ///   and their destroyed records and pruning floor
    ///   (`consent_record`, `consent_destroyed`, `consent_pruned`), the
    ///   consent requests and updates received for the user
    ///   (`consent_request`, `consent_update`), the
    ///   accepted requests that replay an answer to the user
    ///   (`accepted_request`), and the user's KeyPackage and Client
    ///   change state (`key_package_change`, `client_change`).
    /// - **Left**: every room this provider hosts, because a room is an MLS group
    ///   whose members are leaves in a tree, not rows owned by an
    ///   account. Removing the user from those rooms is a Commit, which
    ///   is `remove` and not this. The followed rooms' log
    ///   (`follower_room`, `follower_event`, `welcome_ref`) is provider
    ///   state shared by all its users and stays; only the user's
    ///   memberships and Chats above go. The provider-wide counters
    ///   (`consent_modseq`, `follower_gone`) stay too.
    /// - **Announced locally**: after the commit, the ids of the account's
    ///   tokens that were still valid are announced to the live-stream
    ///   connections they authenticated ([`Store::subscribe_revocations`]),
    ///   which close as `unauthorized` (bead mimid-hehk.59). A token
    ///   already revoked was announced when it was revoked and is not
    ///   announced again.
    /// - **Not announced**: no other provider is told. There is no MIMI
    ///   operation that says a user is gone, so a peer learns it from
    ///   the next refusal, and what a peer stored under the URI is that
    ///   peer's own.
    ///
    /// A new account created with the same URI starts with none of the
    /// old account's follower, Chat, Consent, accepted-request or key
    /// material state (bead mimid-hehk.57).
    ///
    /// # Errors
    ///
    /// [`StoreError`] if the database cannot be written.
    pub async fn delete_account(&self, user: &str) -> Result<Option<DeletedUser>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let account: Option<(String,)> =
            sqlx::query_as("SELECT account_id FROM account WHERE user_uri = ?1")
                .bind(user)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((account_id,)) = account else {
            return Ok(None);
        };
        // Bead mimid-hehk.58: the open hosted rooms this user is still in,
        // counted before the memberships below are deleted. A closed room
        // is no longer hosted (decision mimid-1wgh.374).
        let (rooms,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM room \
             JOIN follower_member ON follower_member.room_id = room.room_id \
             WHERE room.closed_at IS NULL AND follower_member.user_uri = ?1 \
               AND follower_member.left_at IS NULL",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await?;
        let rooms_left = u64::try_from(rooms).unwrap_or_default();
        // Bead mimid-hehk.57: rows keyed by the URI, not by the account.
        // The privateMetadata goes before its Chat, whose id it
        // references. The followed rooms and their events are shared
        // provider state and stay.
        sqlx::query(
            "DELETE FROM chat_private_metadata WHERE chat_id IN \
             (SELECT chat_id FROM follower_chat WHERE user_uri = ?1)",
        )
        .bind(user)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM follower_chat WHERE user_uri = ?1")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM follower_member WHERE user_uri = ?1")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM consent_record WHERE owner_uri = ?1")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM consent_destroyed WHERE owner_uri = ?1")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM consent_pruned WHERE owner_uri = ?1")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        // A received request is for a local target; a received update is
        // for a local requester (protocol-07 §5.7).
        sqlx::query("DELETE FROM consent_request WHERE target_uri = ?1")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM consent_update WHERE requester_uri = ?1")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM accepted_request WHERE user_uri = ?1")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        // Bead mimid-hehk.304; decision mimid-1wgh.12.38 as amended
        // 2026-12-12.
        let claims = sqlx::query("DELETE FROM key_package_claim WHERE user_uri = ?1")
            .bind(user)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        let mut gone = DeletedUser {
            claims,
            rooms_left,
            ..DeletedUser::default()
        };

        // The KeyPackages first, since they reference the clients.
        let done = sqlx::query(
            "DELETE FROM key_package WHERE client_id IN \
             (SELECT client_id FROM client WHERE user_uri = ?1)",
        )
        .bind(user)
        .execute(&mut *tx)
        .await?;
        gone.key_packages = done.rows_affected();
        let done = sqlx::query("DELETE FROM client WHERE user_uri = ?1")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        gone.clients = done.rows_affected();
        // The triggers on key_package and client log the removals above;
        // those rows are the user's state too (bead mimid-hehk.57).
        sqlx::query("DELETE FROM key_package_change WHERE user_uri = ?1")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM client_change WHERE user_uri = ?1")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        let (blobs, octets): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM blob WHERE account_id = ?1",
        )
        .bind(&account_id)
        .fetch_one(&mut *tx)
        .await?;
        gone.blobs = from_sql_int(blobs)?;
        gone.blob_octets = from_sql_int(octets)?;
        let blob_ids: Vec<String> =
            sqlx::query_scalar("SELECT blob_id FROM blob WHERE account_id = ?1")
                .bind(&account_id)
                .fetch_all(&mut *tx)
                .await?;
        sqlx::query("DELETE FROM blob WHERE account_id = ?1")
            .bind(&account_id)
            .execute(&mut *tx)
            .await?;
        let unrevoked_token_ids: Vec<String> = sqlx::query_scalar(
            "SELECT token_id FROM token WHERE account_id = ?1 AND revoked_at IS NULL",
        )
        .bind(&account_id)
        .fetch_all(&mut *tx)
        .await?;
        let done = sqlx::query("DELETE FROM token WHERE account_id = ?1")
            .bind(&account_id)
            .execute(&mut *tx)
            .await?;
        gone.tokens = done.rows_affected();
        sqlx::query("DELETE FROM account WHERE account_id = ?1")
            .bind(&account_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        // As revoke_token: close the connections these tokens opened.
        // A token already revoked was announced then, so it is not
        // announced again. A failed transaction returns above and
        // announces nothing.
        for token_id in unrevoked_token_ids {
            self.announce_revoked(token_id);
        }
        // The files after the rows: a crash between leaves files no row
        // names, which the blob sweep deletes once expired.
        self.remove_blob_files(&blob_ids).await;
        Ok(Some(gone))
    }
}
