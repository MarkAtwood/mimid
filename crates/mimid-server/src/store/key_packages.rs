//! Local users' clients and KeyPackages: the `client`, `key_package` and
//! `key_package_claim` tables (plan of mimid-1wgh.7).
//!
//! Inserting and claiming run in `BEGIN IMMEDIATE` transactions, which take
//! SQLite's write lock before their first read. A KeyPackage's checks and
//! its removal therefore happen under one lock, so concurrent claims never
//! hand out one single-use KeyPackage twice (protocol-07 §5.2).

use super::consent::ConsentRefusal;
use super::{Store, StoreError, from_sql_int, to_sql_int};

/// A `key_package` row: ref, client_id, bytes, last_resort, not_after.
type KeyPackageRow = (Vec<u8>, String, Vec<u8>, i64, i64);

/// A verified KeyPackage to store for a local user's client.
#[derive(Debug, Clone, Copy)]
pub struct NewKeyPackage<'a> {
    /// The client's ID (decision mimid-1wgh.7.8).
    pub client_id: &'a str,
    /// The local user the client belongs to.
    pub user_uri: &'a str,
    /// The leaf's signature key, which the client ID is derived from: the
    /// SignaturePublicKey octets, without the length prefix.
    pub signature_key: &'a [u8],
    /// The TLS-encoded KeyPackageRef (RFC 9420 §5.2).
    pub reference: &'a [u8],
    /// The TLS-encoded KeyPackage exactly as uploaded.
    pub bytes: &'a [u8],
    /// Whether the KeyPackage is a last-resort one.
    pub last_resort: bool,
    /// The lifetime's `not_after`, seconds since the UNIX epoch.
    pub not_after: u64,
}

/// What [`Store::insert_key_package`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyPackageInsert {
    /// The KeyPackage was stored.
    Inserted,
    /// A KeyPackage with this reference is stored or was claimed.
    Duplicate,
    /// The client already has a last-resort KeyPackage.
    SecondLastResort,
    /// The client ID belongs to another user.
    ClientOfAnotherUser,
    /// Storing it would give the user more than the allowed number of
    /// KeyPackages, counted after a last-resort replacement (decision
    /// mimid-1wgh.12.27).
    OverQuota,
    /// The client is new and the user has the most clients allowed
    /// (docs/design/binary-live-stream.md §4.2 `maxClients`).
    TooManyClients,
}

/// How [`Store::insert_key_package_with`] treats a client's existing
/// last-resort KeyPackage and the user's KeyPackage count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InsertOptions {
    /// Replace the client's last-resort KeyPackage instead of refusing a
    /// second one (docs/design/binary-live-stream.md §9.1).
    pub replace_last_resort: bool,
    /// The most KeyPackages the user may have stored, if limited.
    pub max_key_packages: Option<u64>,
    /// The most clients (bound signature keys) the user may have, if
    /// limited (docs/design/binary-live-stream.md §4.2 `maxClients`).
    pub max_clients: Option<u64>,
    /// The time, in seconds since the UNIX epoch, from which a stored
    /// KeyPackage whose `not_after` is before it is expired: the user's
    /// expired ones are then deleted in the same transaction, before the
    /// count against `max_key_packages` (bead mimid-hehk.312). `None`
    /// treats none as expired.
    /// [`crate::follower::key_packages::KeyPackages`] always sets it from
    /// its clock.
    pub expired_before: Option<u64>,
}

/// A stored KeyPackage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredKeyPackage {
    /// The TLS-encoded KeyPackageRef.
    pub reference: Vec<u8>,
    /// The client's ID.
    pub client_id: String,
    /// The TLS-encoded KeyPackage exactly as uploaded.
    pub bytes: Vec<u8>,
    /// Whether the KeyPackage is a last-resort one.
    pub last_resort: bool,
    /// The lifetime's `not_after`, seconds since the UNIX epoch.
    pub not_after: u64,
}

/// One KeyPackage [`Store::claim_key_packages`] may claim.
#[derive(Debug, Clone, Copy)]
pub struct ClaimCandidate<'a> {
    /// The TLS-encoded KeyPackageRef.
    pub reference: &'a [u8],
    /// The client the KeyPackage belongs to.
    pub client_id: &'a str,
    /// Whether the KeyPackage is a last-resort one, which a claim leaves
    /// stored.
    pub last_resort: bool,
}

/// The keyMaterial request a claim answers, recorded with every claim
/// (decision mimid-1wgh.7.15).
#[derive(Debug, Clone, Copy)]
pub struct KeyPackageClaim<'a> {
    /// The local user the KeyPackages belong to.
    pub user_uri: &'a str,
    /// The request's `requestingUser`.
    pub requester: &'a str,
    /// The request's `roomId`.
    pub room_id: &'a str,
    /// Milliseconds since the UNIX epoch. A KeyPackage whose `not_after`
    /// is before this time, in seconds, is not claimed.
    pub claimed_at: u64,
    /// Whether a last-resort KeyPackage claimed before may be claimed
    /// again (mls-extensions-11 §6.4 "MAY be used more than once"). When
    /// false, as protocol-07 §5.2 requires ("MUST NOT be provided in any
    /// other response"), it is claimed at most once (bead mimid-gunw).
    pub reuse_last_resort: bool,
}

/// Why [`Store::claim_key_packages`] did not claim.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClaimError {
    /// The store failed. Nothing was claimed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The target's consent policy refused the request when the claim
    /// transaction re-read it (decision mimid-1wgh.369). Nothing was
    /// claimed; the caller answers the matching protocol-07 §5.2 status
    /// rather than treating it as an internal failure.
    #[error("key material consent refused")]
    Consent(ConsentRefusal),
}

impl From<sqlx::Error> for ClaimError {
    fn from(error: sqlx::Error) -> Self {
        Self::Store(error.into())
    }
}

impl Store {
    /// Stores `key_package`, creating its client on first use.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `not_after` exceeds
    /// `i64::MAX`, and [`StoreError::Sqlx`] if a query fails. Nothing is
    /// written unless [`KeyPackageInsert::Inserted`] is returned.
    pub async fn insert_key_package(
        &self,
        key_package: &NewKeyPackage<'_>,
    ) -> Result<KeyPackageInsert, StoreError> {
        self.insert_key_package_with(key_package, InsertOptions::default())
            .await
    }

    /// As [`Store::insert_key_package`], with `options`: a last-resort
    /// KeyPackage can replace the client's previous one, deleted in the same
    /// transaction, and the user's KeyPackage count can be limited.
    ///
    /// # Errors
    ///
    /// As [`Store::insert_key_package`].
    pub async fn insert_key_package_with(
        &self,
        key_package: &NewKeyPackage<'_>,
        options: InsertOptions,
    ) -> Result<KeyPackageInsert, StoreError> {
        let not_after = to_sql_int(key_package.not_after)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let owner: Option<String> =
            sqlx::query_scalar("SELECT user_uri FROM client WHERE client_id = ?")
                .bind(key_package.client_id)
                .fetch_optional(&mut *tx)
                .await?;
        match owner {
            Some(owner) if owner != key_package.user_uri => {
                return Ok(KeyPackageInsert::ClientOfAnotherUser);
            }
            // A row from before migration 0015 gets its key.
            Some(_) => {
                sqlx::query(
                    "UPDATE client SET signature_key = ? \
                     WHERE client_id = ? AND signature_key IS NULL",
                )
                .bind(key_package.signature_key)
                .bind(key_package.client_id)
                .execute(&mut *tx)
                .await?;
            }
            // The first KeyPackage of a signature key binds it, and makes
            // its Client record (docs/design/binary-live-stream.md §9.1, §10).
            None => {
                if let Some(maximum) = options.max_clients {
                    let clients: i64 =
                        sqlx::query_scalar("SELECT COUNT(*) FROM client WHERE user_uri = ?")
                            .bind(key_package.user_uri)
                            .fetch_one(&mut *tx)
                            .await?;
                    if from_sql_int(clients)? >= maximum {
                        return Ok(KeyPackageInsert::TooManyClients);
                    }
                }
                sqlx::query(
                    "INSERT INTO client (client_id, user_uri, signature_key) VALUES (?, ?, ?)",
                )
                .bind(key_package.client_id)
                .bind(key_package.user_uri)
                .bind(key_package.signature_key)
                .execute(&mut *tx)
                .await?;
            }
        }
        // A claimed single-use KeyPackage has left `key_package`; uploading
        // it again must not make it servable twice.
        let duplicate: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM key_package WHERE ref = ?) \
             OR EXISTS (SELECT 1 FROM key_package_claim WHERE ref = ?)",
        )
        .bind(key_package.reference)
        .bind(key_package.reference)
        .fetch_one(&mut *tx)
        .await?;
        if duplicate {
            return Ok(KeyPackageInsert::Duplicate);
        }
        if key_package.last_resort {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM key_package \
                 WHERE client_id = ? AND last_resort = 1)",
            )
            .bind(key_package.client_id)
            .fetch_one(&mut *tx)
            .await?;
            if exists {
                if !options.replace_last_resort {
                    return Ok(KeyPackageInsert::SecondLastResort);
                }
                sqlx::query("DELETE FROM key_package WHERE client_id = ? AND last_resort = 1")
                    .bind(key_package.client_id)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        if let Some(before) = options.expired_before {
            expire_key_packages(&mut tx, before, Some(key_package.user_uri), i64::MAX).await?;
        }
        if let Some(maximum) = options.max_key_packages {
            let stored: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM key_package kp JOIN client c \
                 ON c.client_id = kp.client_id WHERE c.user_uri = ?",
            )
            .bind(key_package.user_uri)
            .fetch_one(&mut *tx)
            .await?;
            if from_sql_int(stored)? >= maximum {
                // Dropping the transaction rolls back a replacement.
                return Ok(KeyPackageInsert::OverQuota);
            }
        }
        sqlx::query(
            "INSERT INTO key_package (ref, client_id, bytes, last_resort, not_after) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(key_package.reference)
        .bind(key_package.client_id)
        .bind(key_package.bytes)
        .bind(i64::from(key_package.last_resort))
        .bind(not_after)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(KeyPackageInsert::Inserted)
    }

    /// The IDs of `user_uri`'s clients, in order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails.
    pub async fn clients_of_user(&self, user_uri: &str) -> Result<Vec<String>, StoreError> {
        Ok(
            sqlx::query_scalar(
                "SELECT client_id FROM client WHERE user_uri = ? ORDER BY client_id",
            )
            .bind(user_uri)
            .fetch_all(&self.reader)
            .await?,
        )
    }

    /// Every stored KeyPackage of `user_uri`'s clients, expired ones not
    /// yet deleted included, ordered by client, then one-time before last-resort, then
    /// soonest `not_after` first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails, and
    /// [`StoreError::OutOfRange`] or [`StoreError::Corrupt`] for a stored
    /// value the schema should have refused.
    pub async fn key_packages_of_user(
        &self,
        user_uri: &str,
    ) -> Result<Vec<StoredKeyPackage>, StoreError> {
        let rows: Vec<KeyPackageRow> = sqlx::query_as(
            "SELECT kp.ref, kp.client_id, kp.bytes, kp.last_resort, kp.not_after \
             FROM key_package kp JOIN client c ON c.client_id = kp.client_id \
             WHERE c.user_uri = ? \
             ORDER BY kp.client_id, kp.last_resort, kp.not_after, kp.ref",
        )
        .bind(user_uri)
        .fetch_all(&self.reader)
        .await?;
        rows.into_iter()
            .map(|(reference, client_id, bytes, last_resort, not_after)| {
                Ok(StoredKeyPackage {
                    reference,
                    client_id,
                    bytes,
                    last_resort: match last_resort {
                        0 => false,
                        1 => true,
                        _ => return Err(StoreError::Corrupt("key_package.last_resort")),
                    },
                    not_after: from_sql_int(not_after)?,
                })
            })
            .collect()
    }

    /// Deletes the KeyPackage `reference` if it belongs to a client of
    /// `user_uri`. Returns whether one was deleted.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the delete fails.
    pub async fn delete_key_package(
        &self,
        user_uri: &str,
        reference: &[u8],
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "DELETE FROM key_package WHERE ref = ? AND client_id IN \
             (SELECT client_id FROM client WHERE user_uri = ?)",
        )
        .bind(reference)
        .bind(user_uri)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Claims at most one KeyPackage per client for `claim`, in one
    /// transaction. `clients` holds each client's candidates in order of
    /// preference; the first one still stored and not expired at
    /// `claim.claimed_at` is claimed. A single-use KeyPackage is deleted; a
    /// last-resort one stays, and is claimed again only with
    /// `claim.reuse_last_resort`. Every claim is recorded in
    /// `key_package_claim`, until the message sweep or the deletion of
    /// the KeyPackage owner's account removes it (bead mimid-hehk.304;
    /// [`crate::retention`]).
    ///
    /// Returns, for each client, the index of the claimed candidate, or
    /// `None` if none could be claimed.
    ///
    /// Before claiming anything, the same `BEGIN IMMEDIATE` transaction
    /// re-reads the target account's consent policy and decisions, so a
    /// mode change or revoke after the caller's first check still
    /// refuses (decision mimid-1wgh.369). `contact_allowed` is the
    /// caller's hosted-room contact check for this request; the claim
    /// keeps it, since contact is linearized at that check.
    ///
    /// # Errors
    ///
    /// Returns [`ClaimError::Consent`] if the target's policy refuses the
    /// request, and [`ClaimError::Store`] for [`StoreError::OutOfRange`]
    /// if `claim.claimed_at` exceeds `i64::MAX` or a query fails; nothing
    /// is claimed then.
    pub async fn claim_key_packages(
        &self,
        claim: &KeyPackageClaim<'_>,
        clients: &[Vec<ClaimCandidate<'_>>],
        contact_allowed: bool,
    ) -> Result<Vec<Option<usize>>, ClaimError> {
        let claimed_at = to_sql_int(claim.claimed_at)?;
        // RFC 9420 §7.2: a lifetime includes its not_after second.
        let now = to_sql_int(claim.claimed_at / 1_000)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        // The linearization point for explicit policy and grants. The
        // first check in `KeyPackages::serve_key_material` is only an
        // early refusal; this one holds the write lock, so no mode change
        // or revoke can slip between it and the claim.
        match super::consent::consent_snapshot_on(
            &mut tx,
            claim.user_uri,
            claim.requester,
            claim.room_id,
        )
        .await
        {
            Ok(snapshot) => {
                if let Some(refusal) = snapshot.evaluate(contact_allowed) {
                    return Err(ClaimError::Consent(refusal));
                }
            }
            Err(StoreError::Corrupt(what)) => {
                tracing::warn!(
                    name: "key_material_consent_unusable",
                    target_user = claim.user_uri,
                    reason = what,
                    "stored consent policy is corrupt; claim refused"
                );
                return Err(ClaimError::Consent(ConsentRefusal::NoConsent));
            }
            Err(error) => return Err(error.into()),
        }
        let mut chosen = Vec::with_capacity(clients.len());
        for candidates in clients {
            let mut pick = None;
            for (index, candidate) in candidates.iter().enumerate() {
                let available = if candidate.last_resort {
                    // Stays stored either way; without reuse, a claim
                    // recorded for it means it was served already.
                    sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM key_package \
                         WHERE ref = ? AND client_id = ? AND last_resort = 1 AND not_after >= ?) \
                         AND (? OR NOT EXISTS (SELECT 1 FROM key_package_claim \
                         WHERE ref = ? AND client_id = ?))",
                    )
                    .bind(candidate.reference)
                    .bind(candidate.client_id)
                    .bind(now)
                    .bind(claim.reuse_last_resort)
                    .bind(candidate.reference)
                    .bind(candidate.client_id)
                    .fetch_one(&mut *tx)
                    .await?
                } else {
                    sqlx::query(
                        "DELETE FROM key_package \
                         WHERE ref = ? AND client_id = ? AND last_resort = 0 AND not_after >= ?",
                    )
                    .bind(candidate.reference)
                    .bind(candidate.client_id)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected()
                        == 1
                };
                if available {
                    sqlx::query(
                        "INSERT INTO key_package_claim \
                         (ref, user_uri, client_id, requester, room_id, claimed_at) \
                         VALUES (?, ?, ?, ?, ?, ?)",
                    )
                    .bind(candidate.reference)
                    .bind(claim.user_uri)
                    .bind(candidate.client_id)
                    .bind(claim.requester)
                    .bind(claim.room_id)
                    .bind(claimed_at)
                    .execute(&mut *tx)
                    .await?;
                    if candidate.last_resort {
                        // A last-resort KeyPackage stays stored, so no
                        // trigger logs its hand-out, which must still move
                        // the owner's KeyPackage state so the client
                        // publishes more (binary-live-stream.md §7, §9.4;
                        // bead mimid-1wgh.177.1.40.4). Logged as removed
                        // and stored again: an update.
                        for destroyed in [1, 0] {
                            sqlx::query(
                                "INSERT INTO key_package_change (user_uri, ref, destroyed) \
                                 SELECT user_uri, ?, ? FROM client WHERE client_id = ?",
                            )
                            .bind(candidate.reference)
                            .bind(destroyed)
                            .bind(candidate.client_id)
                            .execute(&mut *tx)
                            .await?;
                        }
                    }
                    pick = Some(index);
                    break;
                }
            }
            chosen.push(pick);
        }
        tx.commit().await?;
        Ok(chosen)
    }
}

impl Store {
    /// Deletes at most `batch` KeyPackages, of any user, whose `not_after`
    /// is before `before` (seconds since the UNIX epoch), which no claim
    /// may hand out any more (bead mimid-hehk.312). Returns the users who
    /// lost one, each once, in order.
    ///
    /// A deleted KeyPackage's lifetime still counts as a KeyPackage record
    /// for [`Store::unbind_idle_clients`]: its client's activity time is
    /// moved to the end of its `not_after` second if that is later.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `before` or `batch` exceeds
    /// `i64::MAX`, and [`StoreError::Sqlx`] if a query fails; nothing is
    /// deleted then.
    pub async fn delete_expired_key_packages(
        &self,
        before: u64,
        batch: u64,
    ) -> Result<Vec<String>, StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let users = expire_key_packages(&mut tx, before, None, to_sql_int(batch)?).await?;
        tx.commit().await?;
        Ok(users)
    }

    /// `user_uri`'s KeyPackage state: the highest number of the change
    /// log among the user's rows, or 0 (findings log F9). The log keeps
    /// only that row per user (migration 0028; bead
    /// mimid-1wgh.177.1.44), so the state is all it can tell.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails.
    pub async fn key_package_modseq(&self, user_uri: &str) -> Result<u64, StoreError> {
        let modseq: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(modseq), 0) FROM key_package_change WHERE user_uri = ?",
        )
        .bind(user_uri)
        .fetch_one(&self.reader)
        .await?;
        from_sql_int(modseq)
    }
}

/// Deletes at most `limit` KeyPackages whose `not_after` is before
/// `before`, of `user_uri` or of every user, in `tx`; returns their users,
/// each once, in order. Each one's lifetime is first recorded as its
/// client's activity, as [`Store::delete_expired_key_packages`] says.
async fn expire_key_packages(
    tx: &mut sqlx::SqliteConnection,
    before: u64,
    user_uri: Option<&str>,
    limit: i64,
) -> Result<Vec<String>, StoreError> {
    let expired: Vec<(Vec<u8>, String, i64, String)> = sqlx::query_as(
        "SELECT kp.ref, kp.client_id, kp.not_after, c.user_uri \
         FROM key_package kp JOIN client c ON c.client_id = kp.client_id \
         WHERE kp.not_after < ?1 AND (?2 IS NULL OR c.user_uri = ?2) \
         ORDER BY c.user_uri, kp.ref LIMIT ?3",
    )
    .bind(to_sql_int(before)?)
    .bind(user_uri)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    let mut users: Vec<String> = Vec::new();
    for (reference, client_id, not_after, user) in expired {
        // The idle rule asks for a KeyPackage whose not_after is in the
        // period; the end of its last millisecond keeps that answer.
        let lasted_ms = not_after.saturating_mul(1_000).saturating_add(999);
        sqlx::query(
            "UPDATE client SET last_active_ms = MAX(COALESCE(last_active_ms, 0), ?) \
             WHERE client_id = ?",
        )
        .bind(lasted_ms)
        .bind(&client_id)
        .execute(&mut *tx)
        .await?;
        // The trigger logs the deletion, so the user's KeyPackage state
        // moves.
        sqlx::query("DELETE FROM key_package WHERE ref = ?")
            .bind(&reference)
            .execute(&mut *tx)
            .await?;
        if users.last() != Some(&user) {
            users.push(user);
        }
    }
    Ok(users)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Domain;
    use crate::store::ConsentMode;

    async fn open_store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let domain = Domain::try_from("b.example".to_owned()).unwrap();
        let store = Store::open(&dir.path().join("mimid.sqlite"), &domain)
            .await
            .unwrap();
        (dir, store)
    }

    /// A store whose claimed user has `mode`. The KeyPackage mechanics
    /// tests use implicit, their pre-0040 behaviour (decision
    /// mimid-1wgh.369).
    async fn open_with_mode(mode: ConsentMode) -> (tempfile::TempDir, Store) {
        let (dir, store) = open_store().await;
        let domain = Domain::try_from("b.example".to_owned()).unwrap();
        store
            .create_account(&domain, "mimi://b.example/u/bob", 0)
            .await
            .unwrap();
        store
            .set_consent_mode("mimi://b.example/u/bob", mode)
            .await
            .unwrap();
        (dir, store)
    }

    async fn open() -> (tempfile::TempDir, Store) {
        open_with_mode(ConsentMode::Implicit).await
    }

    async fn decide(
        store: &Store,
        room_id: Option<&str>,
        decision: crate::store::ConsentDecision,
        now_ms: u64,
    ) {
        let key = crate::store::ConsentKey {
            requester_uri: "mimi://a.example/u/alice",
            target_uri: "mimi://b.example/u/bob",
            room_id,
        };
        store
            .upsert_consent_record(
                "mimi://b.example/u/bob",
                &key,
                crate::store::ConsentPatch {
                    decision: Some(Some(decision)),
                    ..crate::store::ConsentPatch::default()
                },
                false,
                now_ms,
            )
            .await
            .unwrap()
            .unwrap();
    }

    fn candidate() -> Vec<Vec<ClaimCandidate<'static>>> {
        vec![vec![ClaimCandidate {
            reference: b"r1",
            client_id: "c1",
            last_resort: false,
        }]]
    }

    fn new<'a>(client_id: &'a str, reference: &'a [u8], last_resort: bool) -> NewKeyPackage<'a> {
        NewKeyPackage {
            client_id,
            user_uri: "mimi://b.example/u/bob",
            signature_key: client_id.as_bytes(),
            reference,
            bytes: b"kp",
            last_resort,
            not_after: 2_000,
        }
    }

    const CLAIM: KeyPackageClaim<'static> = KeyPackageClaim {
        user_uri: "mimi://b.example/u/bob",
        requester: "mimi://a.example/u/alice",
        room_id: "mimi://a.example/r/one",
        claimed_at: 1_000_000,
        reuse_last_resort: true,
    };

    async fn claims(store: &Store) -> Vec<Vec<u8>> {
        sqlx::query_scalar("SELECT ref FROM key_package_claim ORDER BY rowid")
            .fetch_all(&store.pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn insert_refuses_duplicates_second_last_resort_and_foreign_clients() {
        let (_dir, store) = open().await;
        assert_eq!(
            store
                .insert_key_package(&new("c1", b"r1", false))
                .await
                .unwrap(),
            KeyPackageInsert::Inserted
        );
        assert_eq!(
            store
                .insert_key_package(&new("c1", b"r1", false))
                .await
                .unwrap(),
            KeyPackageInsert::Duplicate
        );
        assert_eq!(
            store
                .insert_key_package(&new("c1", b"r2", true))
                .await
                .unwrap(),
            KeyPackageInsert::Inserted
        );
        assert_eq!(
            store
                .insert_key_package(&new("c1", b"r3", true))
                .await
                .unwrap(),
            KeyPackageInsert::SecondLastResort
        );
        let foreign = NewKeyPackage {
            user_uri: "mimi://b.example/u/eve",
            ..new("c1", b"r4", false)
        };
        assert_eq!(
            store.insert_key_package(&foreign).await.unwrap(),
            KeyPackageInsert::ClientOfAnotherUser
        );
        let refs: Vec<_> = store
            .key_packages_of_user("mimi://b.example/u/bob")
            .await
            .unwrap()
            .into_iter()
            .map(|kp| kp.reference)
            .collect();
        assert_eq!(refs, [b"r1".to_vec(), b"r2".to_vec()]);
        assert!(
            store
                .clients_of_user("mimi://b.example/u/eve")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn claimed_single_use_reference_cannot_be_uploaded_again() {
        let (_dir, store) = open().await;
        store
            .insert_key_package(&new("c1", b"r1", false))
            .await
            .unwrap();
        let candidates = vec![vec![ClaimCandidate {
            reference: b"r1",
            client_id: "c1",
            last_resort: false,
        }]];
        assert_eq!(
            store
                .claim_key_packages(&CLAIM, &candidates, false)
                .await
                .unwrap(),
            [Some(0)]
        );
        assert_eq!(
            store
                .insert_key_package(&new("c1", b"r1", false))
                .await
                .unwrap(),
            KeyPackageInsert::Duplicate
        );
    }

    #[tokio::test]
    async fn claim_deletes_single_use_keeps_last_resort_and_records_both() {
        let (_dir, store) = open().await;
        store
            .insert_key_package(&new("c1", b"r1", false))
            .await
            .unwrap();
        store
            .insert_key_package(&new("c1", b"lr", true))
            .await
            .unwrap();
        let candidates = vec![vec![
            ClaimCandidate {
                reference: b"r1",
                client_id: "c1",
                last_resort: false,
            },
            ClaimCandidate {
                reference: b"lr",
                client_id: "c1",
                last_resort: true,
            },
        ]];
        for expected in [Some(0), Some(1), Some(1)] {
            assert_eq!(
                store
                    .claim_key_packages(&CLAIM, &candidates, false)
                    .await
                    .unwrap(),
                [expected]
            );
        }
        let left: Vec<_> = store
            .key_packages_of_user("mimi://b.example/u/bob")
            .await
            .unwrap()
            .into_iter()
            .map(|kp| kp.reference)
            .collect();
        assert_eq!(left, [b"lr".to_vec()]);
        assert_eq!(
            claims(&store).await,
            [b"r1".to_vec(), b"lr".to_vec(), b"lr".to_vec()]
        );
    }

    /// protocol-07 §5.2: key material in one response "MUST NOT be provided
    /// in any other response". Without reuse, the last-resort KeyPackage is
    /// claimed once and then never again, though it stays stored.
    #[tokio::test]
    async fn without_reuse_a_last_resort_key_package_is_claimed_once() {
        let (_dir, store) = open().await;
        store
            .insert_key_package(&new("c1", b"r1", false))
            .await
            .unwrap();
        store
            .insert_key_package(&new("c1", b"lr", true))
            .await
            .unwrap();
        let candidates = vec![vec![
            ClaimCandidate {
                reference: b"r1",
                client_id: "c1",
                last_resort: false,
            },
            ClaimCandidate {
                reference: b"lr",
                client_id: "c1",
                last_resort: true,
            },
        ]];
        let once = KeyPackageClaim {
            reuse_last_resort: false,
            ..CLAIM
        };
        for expected in [Some(0), Some(1), None, None] {
            assert_eq!(
                store
                    .claim_key_packages(&once, &candidates, false)
                    .await
                    .unwrap(),
                [expected]
            );
        }
        assert_eq!(claims(&store).await, [b"r1".to_vec(), b"lr".to_vec()]);
        let left: Vec<_> = store
            .key_packages_of_user("mimi://b.example/u/bob")
            .await
            .unwrap()
            .into_iter()
            .map(|kp| kp.reference)
            .collect();
        assert_eq!(left, [b"lr".to_vec()]);
    }

    #[tokio::test]
    async fn claim_skips_expired_key_packages() {
        let (_dir, store) = open().await;
        store
            .insert_key_package(&new("c1", b"r1", false))
            .await
            .unwrap();
        store
            .insert_key_package(&new("c1", b"lr", true))
            .await
            .unwrap();
        let candidates = vec![vec![
            ClaimCandidate {
                reference: b"r1",
                client_id: "c1",
                last_resort: false,
            },
            ClaimCandidate {
                reference: b"lr",
                client_id: "c1",
                last_resort: true,
            },
        ]];
        // not_after is 2_000 s: claimable through 2_000_999 ms, not after.
        let late = KeyPackageClaim {
            claimed_at: 2_001_000,
            ..CLAIM
        };
        assert_eq!(
            store
                .claim_key_packages(&late, &candidates, false)
                .await
                .unwrap(),
            [None]
        );
        assert!(claims(&store).await.is_empty());
        let edge = KeyPackageClaim {
            claimed_at: 2_000_999,
            ..CLAIM
        };
        assert_eq!(
            store
                .claim_key_packages(&edge, &candidates, false)
                .await
                .unwrap(),
            [Some(0)]
        );
    }

    #[tokio::test]
    async fn delete_only_removes_the_users_own_key_packages() {
        let (_dir, store) = open().await;
        store
            .insert_key_package(&new("c1", b"r1", false))
            .await
            .unwrap();
        assert!(
            !store
                .delete_key_package("mimi://b.example/u/eve", b"r1")
                .await
                .unwrap()
        );
        assert!(
            store
                .delete_key_package("mimi://b.example/u/bob", b"r1")
                .await
                .unwrap()
        );
        assert!(
            !store
                .delete_key_package("mimi://b.example/u/bob", b"r1")
                .await
                .unwrap()
        );
    }

    /// Bead mimid-hehk.312: the sweep deletes expired KeyPackages a batch
    /// at a time, leaves the unexpired ones, moves the owner's KeyPackage
    /// state, and records each one's lifetime as its client's activity.
    #[tokio::test]
    async fn expired_key_packages_are_deleted_in_batches() {
        let (_dir, store) = open().await;
        let bob = "mimi://b.example/u/bob";
        for reference in [&b"r1"[..], b"r2"] {
            store
                .insert_key_package(&new("c1", reference, false))
                .await
                .unwrap();
        }
        store
            .insert_key_package(&NewKeyPackage {
                not_after: 3_000,
                ..new("c1", b"r3", false)
            })
            .await
            .unwrap();
        let state = store.key_package_modseq(bob).await.unwrap();
        // not_after 2_000 is expired from 2_001 on, not at 2_000.
        assert!(
            store
                .delete_expired_key_packages(2_000, 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store.delete_expired_key_packages(2_001, 1).await.unwrap(),
            [bob]
        );
        assert_eq!(
            store.delete_expired_key_packages(2_001, 10).await.unwrap(),
            [bob]
        );
        assert!(
            store
                .delete_expired_key_packages(2_001, 10)
                .await
                .unwrap()
                .is_empty()
        );
        let left: Vec<_> = store
            .key_packages_of_user(bob)
            .await
            .unwrap()
            .into_iter()
            .map(|kp| kp.reference)
            .collect();
        assert_eq!(left, [b"r3".to_vec()]);
        assert!(store.key_package_modseq(bob).await.unwrap() > state);
        let active: Option<i64> =
            sqlx::query_scalar("SELECT last_active_ms FROM client WHERE client_id = 'c1'")
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert_eq!(active, Some(2_000_999));
    }

    /// Bead mimid-hehk.312: with `expired_before`, the user's expired
    /// KeyPackages are deleted before the quota is counted.
    #[tokio::test]
    async fn expired_key_packages_do_not_count_toward_the_quota() {
        let (_dir, store) = open().await;
        let quota = InsertOptions {
            max_key_packages: Some(1),
            ..InsertOptions::default()
        };
        let insert = |reference: &'static [u8], options| {
            let store = &store;
            async move {
                store
                    .insert_key_package_with(
                        &NewKeyPackage {
                            not_after: 9_000,
                            ..new("c1", reference, false)
                        },
                        options,
                    )
                    .await
                    .unwrap()
            }
        };
        store
            .insert_key_package(&new("c1", b"old", false))
            .await
            .unwrap();
        assert_eq!(insert(b"r1", quota).await, KeyPackageInsert::OverQuota);
        let later = InsertOptions {
            expired_before: Some(2_001),
            ..quota
        };
        assert_eq!(insert(b"r1", later).await, KeyPackageInsert::Inserted);
        let left: Vec<_> = store
            .key_packages_of_user("mimi://b.example/u/bob")
            .await
            .unwrap()
            .into_iter()
            .map(|kp| kp.reference)
            .collect();
        assert_eq!(left, [b"r1".to_vec()]);
    }

    async fn change_rows(store: &Store, user_uri: &str) -> Vec<i64> {
        sqlx::query_scalar(
            "SELECT modseq FROM key_package_change WHERE user_uri = ? ORDER BY modseq",
        )
        .bind(user_uri)
        .fetch_all(&store.pool)
        .await
        .unwrap()
    }

    /// Bead mimid-1wgh.177.1.44: the change log keeps one row per user,
    /// the one that is the user's KeyPackage state, however many
    /// KeyPackages are published, destroyed and handed out; the state
    /// still moves on each, never goes back, and another user's row is
    /// left alone.
    #[tokio::test]
    async fn change_log_keeps_one_row_per_user_and_the_state_still_moves() {
        let (_dir, store) = open().await;
        let bob = "mimi://b.example/u/bob";
        let eve = "mimi://b.example/u/eve";
        store
            .insert_key_package(&NewKeyPackage {
                user_uri: eve,
                ..new("e1", b"e1", false)
            })
            .await
            .unwrap();
        let eve_state = store.key_package_modseq(eve).await.unwrap();
        store
            .insert_key_package(&new("c1", b"lr", true))
            .await
            .unwrap();
        let last_resort = vec![vec![ClaimCandidate {
            reference: b"lr",
            client_id: "c1",
            last_resort: true,
        }]];
        let mut state = store.key_package_modseq(bob).await.unwrap();
        for round in 0..20u8 {
            let reference = [b'r', round];
            store
                .insert_key_package(&new("c1", &reference, false))
                .await
                .unwrap();
            let published = store.key_package_modseq(bob).await.unwrap();
            assert!(published > state);
            assert!(store.delete_key_package(bob, &reference).await.unwrap());
            let destroyed = store.key_package_modseq(bob).await.unwrap();
            assert!(destroyed > published);
            assert_eq!(
                store
                    .claim_key_packages(&CLAIM, &last_resort, false)
                    .await
                    .unwrap(),
                [Some(0)]
            );
            let handed_out = store.key_package_modseq(bob).await.unwrap();
            assert!(handed_out > destroyed);
            state = handed_out;
            assert_eq!(
                change_rows(&store, bob).await,
                [i64::try_from(state).unwrap()]
            );
        }
        assert_eq!(store.key_package_modseq(eve).await.unwrap(), eve_state);
        assert_eq!(
            change_rows(&store, eve).await,
            [i64::try_from(eve_state).unwrap()]
        );
    }
    /// The claim transaction is the linearization point: a mode changed
    /// after the caller's snapshot allowed the request still refuses and
    /// claims nothing (decision mimid-1wgh.369).
    #[tokio::test]
    async fn a_mode_change_after_the_first_check_leaves_no_claim() {
        let (_dir, store) = open_with_mode(ConsentMode::Implicit).await;
        let allowed = store
            .consent_snapshot(
                "mimi://b.example/u/bob",
                "mimi://a.example/u/alice",
                "mimi://a.example/r/one",
            )
            .await
            .unwrap();
        assert_eq!(allowed.evaluate(false), None);
        assert!(
            store
                .set_consent_mode("mimi://b.example/u/bob", ConsentMode::Explicit)
                .await
                .unwrap()
        );
        store
            .insert_key_package(&new("c1", b"r1", false))
            .await
            .unwrap();
        assert!(matches!(
            store.claim_key_packages(&CLAIM, &candidate(), false).await,
            Err(ClaimError::Consent(ConsentRefusal::NoConsent))
        ));
        assert_eq!(
            store
                .key_packages_of_user("mimi://b.example/u/bob")
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(claims(&store).await.is_empty());
    }

    /// A revoke that lands after the first check is seen by the claim's
    /// own transaction, with the room-scoped wire code.
    #[tokio::test]
    async fn a_revoke_after_the_first_check_leaves_no_claim() {
        let (_dir, store) = open_with_mode(ConsentMode::Explicit).await;
        decide(
            &store,
            Some("mimi://a.example/r/one"),
            crate::store::ConsentDecision::Grant,
            1,
        )
        .await;
        let allowed = store
            .consent_snapshot(
                "mimi://b.example/u/bob",
                "mimi://a.example/u/alice",
                "mimi://a.example/r/one",
            )
            .await
            .unwrap();
        assert_eq!(allowed.evaluate(false), None);
        decide(
            &store,
            Some("mimi://a.example/r/one"),
            crate::store::ConsentDecision::Revoke,
            2,
        )
        .await;
        store
            .insert_key_package(&new("c1", b"r1", false))
            .await
            .unwrap();
        assert!(matches!(
            store.claim_key_packages(&CLAIM, &candidate(), false).await,
            Err(ClaimError::Consent(ConsentRefusal::NoConsentForThisRoom))
        ));
        assert_eq!(
            store
                .key_packages_of_user("mimi://b.example/u/bob")
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(claims(&store).await.is_empty());
    }

    /// A client without an account is never implicit, even if it has a
    /// KeyPackage to claim.
    #[tokio::test]
    async fn a_client_without_an_account_is_refused_at_claim_time() {
        let (_dir, store) = open_store().await;
        store
            .insert_key_package(&new("c1", b"r1", false))
            .await
            .unwrap();
        assert!(matches!(
            store.claim_key_packages(&CLAIM, &candidate(), false).await,
            Err(ClaimError::Consent(ConsentRefusal::NoConsent))
        ));
        assert_eq!(
            store
                .key_packages_of_user("mimi://b.example/u/bob")
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(claims(&store).await.is_empty());
    }

    /// A corrupt stored mode fails closed at the claim, not as an
    /// internal store error.
    #[tokio::test]
    async fn a_corrupt_mode_is_a_consent_refusal_at_claim_time() {
        let (_dir, store) = open_with_mode(ConsentMode::Explicit).await;
        sqlx::query("PRAGMA ignore_check_constraints = ON")
            .execute(&store.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE account SET consent_mode = 'allow' WHERE user_uri = ?")
            .bind("mimi://b.example/u/bob")
            .execute(&store.pool)
            .await
            .unwrap();
        sqlx::query("PRAGMA ignore_check_constraints = OFF")
            .execute(&store.pool)
            .await
            .unwrap();
        store
            .insert_key_package(&new("c1", b"r1", false))
            .await
            .unwrap();
        assert!(matches!(
            store.claim_key_packages(&CLAIM, &candidate(), false).await,
            Err(ClaimError::Consent(ConsentRefusal::NoConsent))
        ));
        assert!(claims(&store).await.is_empty());
    }
}
