//! Consent entries received on the protocol-07 §5.7 endpoints: the
//! `consent_request` and `consent_update` tables (migration 0007). They are
//! stored for a later JMAP surface to show users, not enforced (decision
//! mimid-1wgh.7.35). A request ends with a `cancel`, the message
//! retention window ([`Store::delete_expired_consent_requests`]) or
//! eviction past its peer's bound ([`Store::put_consent_request`]; bead
//! mimid-hehk.301).
//!
//! The key columns hold the URIs in RFC 3986 §6.2.2 normal form (scheme and
//! host in lowercase, percent-encoding normalized; see
//! `hub::normalized_for_lookup`), so two spellings of one request share a row. The
//! migration's comments say "as received"; that predates the normalization
//! and is wrong for these columns. The `entry` column is still the
//! ConsentEntry byte for byte as received.

use sqlx::SqliteConnection;

use super::accounts::stored_consent_mode;
use super::{ConsentMode, Store, StoreError, from_sql_int, to_sql_int};

/// A `ConsentScope` (protocol-07 §5.7), the key of both tables.
#[derive(Debug, Clone, Copy)]
pub struct ConsentKey<'a> {
    /// `requesterUri`, in RFC 3986 normal form.
    pub requester_uri: &'a str,
    /// `targetUri`, in RFC 3986 normal form.
    pub target_uri: &'a str,
    /// `roomId` in RFC 3986 normal form, or `None` for any room.
    pub room_id: Option<&'a str>,
}

impl ConsentKey<'_> {
    /// The `room_id` column: '' for any room (migration 0007).
    fn room_column(&self) -> &str {
        self.room_id.unwrap_or("")
    }
}

/// The decision an updateConsent conveys (protocol-07 §5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConsentDecision {
    /// `grant`.
    Grant,
    /// `revoke`: consent revoked or preemptively denied.
    Revoke,
}

impl ConsentDecision {
    fn as_column(self) -> &'static str {
        match self {
            Self::Grant => "grant",
            Self::Revoke => "revoke",
        }
    }
}

/// A target account's consent policy and the decisions that bear on one
/// keyMaterial request, read in one transaction (decision
/// mimid-1wgh.369; bead mimid-ln78.2). INVENTED, NOT FROM SPEC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentSnapshot {
    /// Whether the target has an account at this provider. A client
    /// without one is not an account and never gets implicit consent.
    pub account_exists: bool,
    /// The account's policy, or `None` when there is no account.
    pub mode: Option<ConsentMode>,
    /// The decision that applies to the request's room: a decision for
    /// that room before one for any room. The flag is whether it was for
    /// that room.
    pub decision: Option<(ConsentDecision, bool)>,
    /// Whether a grant exists for some other room. Only an explicit
    /// account with no decision for this room uses it.
    pub other_room_grant: bool,
}

/// Why a keyMaterial request is refused for consent (protocol-07 §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConsentRefusal {
    /// `noConsent`: the catch-all.
    NoConsent,
    /// `noConsentForThisRoom`: the target may allow another room, but not
    /// this one.
    NoConsentForThisRoom,
}

impl ConsentSnapshot {
    /// Whether hosted-room contact can still change this snapshot's
    /// answer: the account is explicit and has no room or any-room
    /// decision. Any decision is evaluated before contact, and implicit
    /// mode does not consult it (decision mimid-1wgh.369).
    #[must_use]
    pub fn needs_contact(&self) -> bool {
        self.account_exists && self.mode == Some(ConsentMode::Explicit) && self.decision.is_none()
    }

    /// Evaluates the request this snapshot was taken for, in the order
    /// decision mimid-1wgh.369 fixes. `contact_allowed` is the caller's
    /// hosted-room contact check; false without one.
    ///
    /// Explicit mode: no account, then the room's decision, then the
    /// any-room decision, then contact, then a grant only for another
    /// room, then refusal. Implicit mode keeps the behaviour every
    /// account had before migration 0040: only a matching revoke
    /// refuses. A missing account is never implicit.
    #[must_use]
    pub fn evaluate(&self, contact_allowed: bool) -> Option<ConsentRefusal> {
        if !self.account_exists {
            return Some(ConsentRefusal::NoConsent);
        }
        match self.mode {
            Some(ConsentMode::Implicit) => match self.decision {
                Some((ConsentDecision::Revoke, true)) => Some(ConsentRefusal::NoConsentForThisRoom),
                Some((ConsentDecision::Revoke, false)) => Some(ConsentRefusal::NoConsent),
                _ => None,
            },
            Some(ConsentMode::Explicit) => match self.decision {
                Some((ConsentDecision::Revoke, true)) => Some(ConsentRefusal::NoConsentForThisRoom),
                Some((ConsentDecision::Grant, true)) => None,
                Some((ConsentDecision::Revoke, false)) => Some(ConsentRefusal::NoConsent),
                Some((ConsentDecision::Grant, false)) => None,
                None if contact_allowed => None,
                None if self.other_room_grant => Some(ConsentRefusal::NoConsentForThisRoom),
                None => Some(ConsentRefusal::NoConsent),
            },
            // An account without a policy is corruption, never an
            // implicit allow.
            None => Some(ConsentRefusal::NoConsent),
        }
    }
}

/// A stored consent entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedConsent {
    /// The ConsentEntry exactly as received.
    pub entry: Vec<u8>,
    /// The sending provider, from the `From` header.
    pub from_domain: String,
    /// Milliseconds since the UNIX epoch.
    pub received_at: u64,
}

/// A request [`Store::put_consent_request`] evicted to stay within its
/// bound: the scope's requester and room (`None` for any room); its target
/// is the new request's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvictedRequest {
    /// `requesterUri`, in RFC 3986 normal form.
    pub requester_uri: String,
    /// `roomId` in RFC 3986 normal form, or `None` for any room.
    pub room_id: Option<String>,
}

impl Store {
    /// Records a received requestConsent `request` for `key`, replacing any
    /// earlier one for the same scope. A new scope that would leave the
    /// sending provider (`received.from_domain`) holding more than `bound`
    /// requests for the target first evicts that provider's oldest ones
    /// (bead mimid-hehk.301; decision mimid-1wgh.7.35), which are
    /// returned, oldest first. Another provider's requests are never
    /// evicted.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `received_at` or `bound`
    /// exceeds `i64::MAX`, and [`StoreError::Sqlx`] if a query fails;
    /// then nothing was evicted.
    pub async fn put_consent_request(
        &self,
        key: &ConsentKey<'_>,
        received: &ReceivedConsent,
        bound: usize,
    ) -> Result<Vec<EvictedRequest>, StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let held: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM consent_request \
             WHERE requester_uri = ? AND target_uri = ? AND room_id = ?)",
        )
        .bind(key.requester_uri)
        .bind(key.target_uri)
        .bind(key.room_column())
        .fetch_one(&mut *tx)
        .await?;
        let mut evicted = Vec::new();
        if !held {
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM consent_request WHERE target_uri = ? AND from_domain = ?",
            )
            .bind(key.target_uri)
            .bind(&received.from_domain)
            .fetch_one(&mut *tx)
            .await?;
            // Room for the new one: at most bound - 1 may stay.
            let bound = i64::try_from(bound).map_err(|_| StoreError::OutOfRange)?;
            let excess = count.saturating_sub(bound.saturating_sub(1)).max(0);
            if excess > 0 {
                let rows: Vec<(String, String)> = sqlx::query_as(
                    "DELETE FROM consent_request WHERE rowid IN \
                     (SELECT rowid FROM consent_request WHERE target_uri = ? AND from_domain = ? \
                      ORDER BY received_at, rowid LIMIT ?) \
                     RETURNING requester_uri, room_id",
                )
                .bind(key.target_uri)
                .bind(&received.from_domain)
                .bind(excess)
                .fetch_all(&mut *tx)
                .await?;
                evicted = rows
                    .into_iter()
                    .map(|(requester_uri, room)| EvictedRequest {
                        requester_uri,
                        room_id: (!room.is_empty()).then_some(room),
                    })
                    .collect();
            }
        }
        sqlx::query(
            "INSERT INTO consent_request \
             (requester_uri, target_uri, room_id, entry, from_domain, received_at) \
             VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT (requester_uri, target_uri, room_id) DO UPDATE SET \
             entry = excluded.entry, from_domain = excluded.from_domain, \
             received_at = excluded.received_at",
        )
        .bind(key.requester_uri)
        .bind(key.target_uri)
        .bind(key.room_column())
        .bind(&received.entry)
        .bind(&received.from_domain)
        .bind(to_sql_int(received.received_at)?)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(evicted)
    }

    /// Deletes every request received before `cutoff_ms` (milliseconds
    /// since the UNIX epoch), unanswered for the message retention window
    /// (bead mimid-hehk.301), and says how many.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `cutoff_ms` exceeds
    /// `i64::MAX`, and [`StoreError::Sqlx`] if the query fails.
    pub async fn delete_expired_consent_requests(&self, cutoff_ms: u64) -> Result<u64, StoreError> {
        Ok(
            sqlx::query("DELETE FROM consent_request WHERE received_at < ?")
                .bind(to_sql_int(cutoff_ms)?)
                .execute(&self.pool)
                .await?
                .rows_affected(),
        )
    }

    /// Deletes the pending request for `key`, as a `cancel` does (protocol-07
    /// §5.7). Returns whether one existed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails.
    pub async fn delete_consent_request(&self, key: &ConsentKey<'_>) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "DELETE FROM consent_request \
             WHERE requester_uri = ? AND target_uri = ? AND room_id = ?",
        )
        .bind(key.requester_uri)
        .bind(key.target_uri)
        .bind(key.room_column())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// The pending request for `key`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails, and
    /// [`StoreError::OutOfRange`] for a negative stored time.
    pub async fn consent_request(
        &self,
        key: &ConsentKey<'_>,
    ) -> Result<Option<ReceivedConsent>, StoreError> {
        let row: Option<(Vec<u8>, String, i64)> = sqlx::query_as(
            "SELECT entry, from_domain, received_at FROM consent_request \
             WHERE requester_uri = ? AND target_uri = ? AND room_id = ?",
        )
        .bind(key.requester_uri)
        .bind(key.target_uri)
        .bind(key.room_column())
        .fetch_optional(&self.reader)
        .await?;
        row.map(|(entry, from_domain, received_at)| {
            Ok(ReceivedConsent {
                entry,
                from_domain,
                received_at: from_sql_int(received_at)?,
            })
        })
        .transpose()
    }

    /// Records a received updateConsent `decision` for `key`, replacing any
    /// earlier one for the same scope.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `received_at` exceeds
    /// `i64::MAX`, and [`StoreError::Sqlx`] if the query fails.
    pub async fn put_consent_update(
        &self,
        key: &ConsentKey<'_>,
        decision: ConsentDecision,
        received: &ReceivedConsent,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO consent_update \
             (requester_uri, target_uri, room_id, operation, entry, from_domain, received_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (requester_uri, target_uri, room_id) DO UPDATE SET \
             operation = excluded.operation, entry = excluded.entry, \
             from_domain = excluded.from_domain, received_at = excluded.received_at",
        )
        .bind(key.requester_uri)
        .bind(key.target_uri)
        .bind(key.room_column())
        .bind(decision.as_column())
        .bind(&received.entry)
        .bind(&received.from_domain)
        .bind(to_sql_int(received.received_at)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// A target account's policy and the decisions for one keyMaterial
    /// request, read in one transaction (decision mimid-1wgh.369).
    ///
    /// `target_uri`, `requester_uri` and `room_id` are the RFC 3986
    /// normal forms the keyMaterial path uses. The other-room test is a
    /// bounded `EXISTS`: one row is enough, and no row count or list of
    /// rooms is read.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if a query fails and
    /// [`StoreError::Corrupt`] for a stored mode or decision the schema's
    /// checks should have prevented.
    pub async fn consent_snapshot(
        &self,
        target_uri: &str,
        requester_uri: &str,
        room_id: &str,
    ) -> Result<ConsentSnapshot, StoreError> {
        let mut tx = self.reader.begin().await?;
        let snapshot = consent_snapshot_on(&mut tx, target_uri, requester_uri, room_id).await?;
        tx.commit().await?;
        Ok(snapshot)
    }

    /// The latest decision for `key`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails, and
    /// [`StoreError::OutOfRange`] or [`StoreError::Corrupt`] for a stored
    /// value the schema should have refused.
    pub async fn consent_update(
        &self,
        key: &ConsentKey<'_>,
    ) -> Result<Option<(ConsentDecision, ReceivedConsent)>, StoreError> {
        let row: Option<(String, Vec<u8>, String, i64)> = sqlx::query_as(
            "SELECT operation, entry, from_domain, received_at FROM consent_update \
             WHERE requester_uri = ? AND target_uri = ? AND room_id = ?",
        )
        .bind(key.requester_uri)
        .bind(key.target_uri)
        .bind(key.room_column())
        .fetch_optional(&self.reader)
        .await?;
        row.map(|(operation, entry, from_domain, received_at)| {
            let decision = match operation.as_str() {
                "grant" => ConsentDecision::Grant,
                "revoke" => ConsentDecision::Revoke,
                _ => return Err(StoreError::Corrupt("unknown consent operation")),
            };
            Ok((
                decision,
                ReceivedConsent {
                    entry,
                    from_domain,
                    received_at: from_sql_int(received_at)?,
                },
            ))
        })
        .transpose()
    }
}

/// Reads the policy and decisions of one keyMaterial request on `conn`,
/// which is either the reader's transaction or the claim transaction.
pub(super) async fn consent_snapshot_on(
    conn: &mut SqliteConnection,
    target_uri: &str,
    requester_uri: &str,
    room_id: &str,
) -> Result<ConsentSnapshot, StoreError> {
    let account: Option<(String,)> =
        sqlx::query_as("SELECT consent_mode FROM account WHERE user_uri = ?")
            .bind(target_uri)
            .fetch_optional(&mut *conn)
            .await?;
    let (account_exists, mode) = match account {
        Some((mode,)) => (true, Some(stored_consent_mode(&mode)?)),
        None => (false, None),
    };
    // The room's row wins over the any-room row (the existing
    // `consent_decision` rule); one row is all this needs.
    let decision: Option<(String, String)> = sqlx::query_as(
        "SELECT room_id, decision FROM consent_record \
         WHERE owner_uri = ?1 AND target_uri = ?1 AND requester_uri = ?2 \
           AND room_id IN (?3, '') AND decision IS NOT NULL \
         ORDER BY room_id = '' LIMIT 1",
    )
    .bind(target_uri)
    .bind(requester_uri)
    .bind(room_id)
    .fetch_optional(&mut *conn)
    .await?;
    let decision = decision
        .map(|(room, decision)| {
            let decision = match decision.as_str() {
                "grant" => ConsentDecision::Grant,
                "revoke" => ConsentDecision::Revoke,
                _ => return Err(StoreError::Corrupt("consent_record decision")),
            };
            Ok((decision, !room.is_empty()))
        })
        .transpose()?;
    let other_room_grant: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM consent_record \
         WHERE owner_uri = ?1 AND target_uri = ?1 AND requester_uri = ?2 \
           AND decision = 'grant' AND room_id NOT IN ('', ?3))",
    )
    .bind(target_uri)
    .bind(requester_uri)
    .bind(room_id)
    .fetch_one(&mut *conn)
    .await?;
    Ok(ConsentSnapshot {
        account_exists,
        mode,
        decision,
        other_room_grant,
    })
}

/// One stored consent row, for an operator listing (bead mimid-1wgh.47.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRow {
    /// `requesterUri`, in RFC 3986 normal form.
    pub requester_uri: String,
    /// `targetUri`, in RFC 3986 normal form.
    pub target_uri: String,
    /// `roomId`, or `None` for any room.
    pub room_id: Option<String>,
    /// For an updateConsent, its decision; `None` for a requestConsent.
    pub decision: Option<ConsentDecision>,
    /// The sending provider, from the `From` header.
    pub from_domain: String,
    /// Milliseconds since the UNIX epoch.
    pub received_at: u64,
}

impl Store {
    /// Every held requestConsent and every updateConsent, requests first,
    /// each ordered by requester, target and room.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if a query fails, and
    /// [`StoreError::Corrupt`] or [`StoreError::OutOfRange`] for a row that
    /// breaks the schema's checks.
    pub async fn consent_rows(&self) -> Result<Vec<ConsentRow>, StoreError> {
        type Row = (String, String, String, Option<String>, String, i64);
        let requests: Vec<Row> = sqlx::query_as(
            "SELECT requester_uri, target_uri, room_id, NULL, from_domain, received_at \
             FROM consent_request ORDER BY requester_uri, target_uri, room_id",
        )
        .fetch_all(&self.reader)
        .await?;
        let updates: Vec<Row> = sqlx::query_as(
            "SELECT requester_uri, target_uri, room_id, operation, from_domain, received_at \
             FROM consent_update ORDER BY requester_uri, target_uri, room_id",
        )
        .fetch_all(&self.reader)
        .await?;
        requests
            .into_iter()
            .chain(updates)
            .map(
                |(requester_uri, target_uri, room, operation, from_domain, received_at)| {
                    let decision = match operation.as_deref() {
                        None => None,
                        Some("grant") => Some(ConsentDecision::Grant),
                        Some("revoke") => Some(ConsentDecision::Revoke),
                        Some(_) => return Err(StoreError::Corrupt("consent_update operation")),
                    };
                    Ok(ConsentRow {
                        requester_uri,
                        target_uri,
                        room_id: (!room.is_empty()).then_some(room),
                        decision,
                        from_domain,
                        received_at: from_sql_int(received_at)?,
                    })
                },
            )
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Domain;
    use crate::store::ConsentPatch;

    const TARGET: &str = "mimi://a.example/u/alice";
    const REQUESTER: &str = "mimi://b.example/u/bob";
    const ROOM: &str = "mimi://a.example/r/one";
    const OTHER_ROOM: &str = "mimi://a.example/r/two";

    async fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            &dir.path().join("mimid.sqlite"),
            &Domain::try_from("a.example".to_owned()).unwrap(),
        )
        .await
        .unwrap();
        (dir, store)
    }

    async fn account(store: &Store, mode: ConsentMode) {
        store
            .create_account(
                &Domain::try_from("a.example".to_owned()).unwrap(),
                TARGET,
                1,
            )
            .await
            .unwrap();
        assert!(store.set_consent_mode(TARGET, mode).await.unwrap());
    }

    async fn decide(store: &Store, room_id: Option<&str>, decision: ConsentDecision, now_ms: u64) {
        let key = ConsentKey {
            requester_uri: REQUESTER,
            target_uri: TARGET,
            room_id,
        };
        store
            .upsert_consent_record(
                TARGET,
                &key,
                ConsentPatch {
                    decision: Some(Some(decision)),
                    ..ConsentPatch::default()
                },
                false,
                now_ms,
            )
            .await
            .unwrap()
            .unwrap();
    }

    async fn snapshot(store: &Store) -> ConsentSnapshot {
        store
            .consent_snapshot(TARGET, REQUESTER, ROOM)
            .await
            .unwrap()
    }

    /// The explicit evaluation order of decision mimid-1wgh.369: room
    /// decision first, then any-room, then contact, then a grant only for
    /// another room, then refusal.
    #[tokio::test]
    async fn an_explicit_snapshot_applies_room_any_room_contact_then_other_rooms() {
        let (_dir, store) = store().await;
        account(&store, ConsentMode::Explicit).await;
        let empty = snapshot(&store).await;
        assert_eq!(
            empty,
            ConsentSnapshot {
                account_exists: true,
                mode: Some(ConsentMode::Explicit),
                decision: None,
                other_room_grant: false,
            }
        );
        assert_eq!(empty.evaluate(false), Some(ConsentRefusal::NoConsent));
        // The contact hook is where step 3 plugs in.
        assert_eq!(empty.evaluate(true), None);

        decide(&store, Some(OTHER_ROOM), ConsentDecision::Grant, 2).await;
        let other = snapshot(&store).await;
        assert!(other.other_room_grant);
        assert_eq!(
            other.evaluate(false),
            Some(ConsentRefusal::NoConsentForThisRoom)
        );
        // An any-room decision comes before the other-room grant.
        decide(&store, None, ConsentDecision::Revoke, 3).await;
        assert_eq!(
            snapshot(&store).await.evaluate(false),
            Some(ConsentRefusal::NoConsent)
        );
        // A room grant overrides the any-room revoke.
        decide(&store, Some(ROOM), ConsentDecision::Grant, 4).await;
        let allowed = snapshot(&store).await;
        assert_eq!(allowed.decision, Some((ConsentDecision::Grant, true)));
        assert_eq!(allowed.evaluate(false), None);
        // A room revoke overrides an any-room grant, with the
        // room-scoped code, and the other room's grant does not rescue it.
        decide(&store, None, ConsentDecision::Grant, 5).await;
        decide(&store, Some(ROOM), ConsentDecision::Revoke, 6).await;
        let refused = snapshot(&store).await;
        assert_eq!(refused.decision, Some((ConsentDecision::Revoke, true)));
        assert!(refused.other_room_grant);
        assert_eq!(
            refused.evaluate(false),
            Some(ConsentRefusal::NoConsentForThisRoom)
        );
        store.close().await;
    }

    /// Implicit mode keeps the pre-0040 behaviour, with a missing account
    /// never treated as implicit.
    #[tokio::test]
    async fn an_implicit_snapshot_refuses_only_a_matching_revoke() {
        let (_dir, store) = store().await;
        account(&store, ConsentMode::Implicit).await;
        assert_eq!(snapshot(&store).await.evaluate(false), None);
        decide(&store, None, ConsentDecision::Revoke, 2).await;
        assert_eq!(
            snapshot(&store).await.evaluate(false),
            Some(ConsentRefusal::NoConsent)
        );
        // The room row wins over the any-room revoke and, in implicit
        // mode, a grant permits rather than changing that model.
        decide(&store, Some(ROOM), ConsentDecision::Grant, 3).await;
        assert_eq!(snapshot(&store).await.evaluate(false), None);
        decide(&store, Some(ROOM), ConsentDecision::Revoke, 4).await;
        assert_eq!(
            snapshot(&store).await.evaluate(false),
            Some(ConsentRefusal::NoConsentForThisRoom)
        );
        store.close().await;
    }

    /// No account is never implicit and overrides even a stored grant.
    #[tokio::test]
    async fn a_missing_account_is_not_consent() {
        let (_dir, store) = store().await;
        decide(&store, Some(OTHER_ROOM), ConsentDecision::Grant, 2).await;
        let missing = snapshot(&store).await;
        assert!(!missing.account_exists);
        assert_eq!(missing.mode, None);
        assert!(missing.other_room_grant);
        assert_eq!(missing.evaluate(true), Some(ConsentRefusal::NoConsent));
        store.close().await;
    }

    /// A stored mode outside the schema's CHECK is corruption, not an
    /// implicit allow.
    #[tokio::test]
    async fn an_unknown_stored_mode_fails_closed() {
        let (_dir, store) = store().await;
        account(&store, ConsentMode::Explicit).await;
        sqlx::query("PRAGMA ignore_check_constraints = ON")
            .execute(&store.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE account SET consent_mode = 'allow' WHERE user_uri = ?")
            .bind(TARGET)
            .execute(&store.pool)
            .await
            .unwrap();
        sqlx::query("PRAGMA ignore_check_constraints = OFF")
            .execute(&store.pool)
            .await
            .unwrap();
        assert!(matches!(
            store.consent_snapshot(TARGET, REQUESTER, ROOM).await,
            Err(StoreError::Corrupt("unknown account consent mode"))
        ));
        store.close().await;
    }
}
