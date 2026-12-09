//! Client records (docs/design/binary-live-stream.md §10; bead
//! mimid-e64f.22): the `client` rows that carry a signature key, and the
//! `client_change` log their triggers write (migration 0015).
//!
//! A row binds a signature key to a user. KeyPackage uploads make one
//! ([`Store::insert_key_package_with`]); an external Commit the hub
//! accepted makes one ([`Store::bind_client`]); [`Store::unbind_client`]
//! removes one with its KeyPackages.
//!
//! A row a hub bound before commit 90849d97 has its ID under the old
//! derivation; [`move_legacy_client_ids`], run when the store opens, moves
//! it to its current one (bead mimid-1gaw).

use super::{Store, StoreError, from_sql_int, to_sql_int};
use crate::config::Domain;
use crate::follower::key_packages::{client_uri, legacy_client_uri};

/// One bound signature key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRow {
    /// The client's ID (decision mimid-1wgh.7.8).
    pub client_id: String,
    /// The leaf signature key, as in the leaf node (the SignaturePublicKey's
    /// octets, without the length prefix).
    pub signature_key: Vec<u8>,
}

/// What [`Store::bind_client`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientBinding {
    /// The key was bound now.
    Bound,
    /// The key was bound to this user already.
    AlreadyBound,
    /// The key is bound to another user.
    OtherUser,
    /// The user has the most clients allowed.
    OverQuota,
}

/// What [`Store::client_changes`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientChanges {
    /// Client IDs bound since, and still bound.
    pub created: Vec<String>,
    /// Client IDs unbound and bound again since.
    pub updated: Vec<String>,
    /// Client IDs bound before and unbound since.
    pub destroyed: Vec<String>,
    /// The change-log number the client is at after these changes.
    pub new_modseq: u64,
    /// Whether more changes follow `new_modseq`.
    pub has_more: bool,
}

/// Moves every client whose ID is [`legacy_client_uri`] of its signature
/// key to its [`client_uri`], with its KeyPackages and KeyPackage claims,
/// in one transaction, and returns how many moved. The hub looks a client
/// up by [`client_uri`] only, so before this a client bound before commit
/// 90849d97 could not create a room (Room/create rule 2) and was listed
/// under an ID its own device does not derive (bead mimid-1gaw).
///
/// The change log shows the old ID destroyed and the new one created. A
/// client already bound under both IDs keeps the current row, which takes
/// the old row's KeyPackages; when both hold a last-resort KeyPackage the
/// old one is deleted, as a KeyPackage replaced on upload is. A row whose
/// ID is neither derivation of its key, or whose current ID another user
/// holds, is left as it is.
///
/// # Errors
///
/// Returns [`StoreError::Sqlx`] if a query fails; nothing is moved then.
pub(super) async fn move_legacy_client_ids(
    pool: &sqlx::SqlitePool,
    domain: &Domain,
) -> Result<u64, StoreError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let rows: Vec<(String, String, Vec<u8>, Option<i64>)> = sqlx::query_as(
        "SELECT client_id, user_uri, signature_key, last_active_ms FROM client \
         WHERE signature_key IS NOT NULL",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut moved = 0;
    for (old, user_uri, signature_key, last_active_ms) in rows {
        let new = client_uri(domain, &signature_key);
        if old == new || old != legacy_client_uri(domain, &signature_key) {
            continue;
        }
        let owner: Option<String> =
            sqlx::query_scalar("SELECT user_uri FROM client WHERE client_id = ?")
                .bind(&new)
                .fetch_optional(&mut *tx)
                .await?;
        match owner {
            Some(owner) if owner != user_uri => continue,
            Some(_) => {
                sqlx::query(
                    "UPDATE client SET last_active_ms = ?1 WHERE client_id = ?2 \
                     AND ?1 IS NOT NULL AND (last_active_ms IS NULL OR last_active_ms < ?1)",
                )
                .bind(last_active_ms)
                .bind(&new)
                .execute(&mut *tx)
                .await?;
                sqlx::query(
                    "DELETE FROM key_package WHERE client_id = ?1 AND last_resort = 1 \
                     AND EXISTS (SELECT 1 FROM key_package WHERE client_id = ?2 AND last_resort = 1)",
                )
                .bind(&old)
                .bind(&new)
                .execute(&mut *tx)
                .await?;
            }
            None => {
                sqlx::query(
                    "INSERT INTO client (client_id, user_uri, signature_key, last_active_ms) \
                     VALUES (?, ?, ?, ?)",
                )
                .bind(&new)
                .bind(&user_uri)
                .bind(&signature_key)
                .bind(last_active_ms)
                .execute(&mut *tx)
                .await?;
            }
        }
        for statement in [
            "UPDATE key_package SET client_id = ?1 WHERE client_id = ?2",
            "UPDATE key_package_claim SET client_id = ?1 WHERE client_id = ?2",
        ] {
            sqlx::query(statement)
                .bind(&new)
                .bind(&old)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("DELETE FROM client WHERE client_id = ?")
            .bind(&old)
            .execute(&mut *tx)
            .await?;
        moved += 1;
    }
    tx.commit().await?;
    Ok(moved)
}

impl Store {
    /// `user_uri`'s clients with a signature key, by client ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails.
    pub async fn clients_with_keys(&self, user_uri: &str) -> Result<Vec<ClientRow>, StoreError> {
        let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT client_id, signature_key FROM client \
             WHERE user_uri = ? AND signature_key IS NOT NULL ORDER BY client_id",
        )
        .bind(user_uri)
        .fetch_all(&self.reader)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(client_id, signature_key)| ClientRow {
                client_id,
                signature_key,
            })
            .collect())
    }

    /// The user a client ID is bound to, if any.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails.
    pub async fn client_owner(&self, client_id: &str) -> Result<Option<String>, StoreError> {
        Ok(
            sqlx::query_scalar("SELECT user_uri FROM client WHERE client_id = ?")
                .bind(client_id)
                .fetch_optional(&self.reader)
                .await?,
        )
    }

    /// How many clients are bound to `user_uri`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails.
    pub async fn client_count(&self, user_uri: &str) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM client WHERE user_uri = ?")
            .bind(user_uri)
            .fetch_one(&self.reader)
            .await?;
        from_sql_int(count)
    }

    /// Binds `signature_key`, as client `client_id`, to `user_uri`, unless
    /// it is bound already or `user_uri` has `max_clients` clients.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if a query fails; nothing is written
    /// then.
    pub async fn bind_client(
        &self,
        user_uri: &str,
        client_id: &str,
        signature_key: &[u8],
        max_clients: Option<u64>,
    ) -> Result<ClientBinding, StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let owner: Option<String> =
            sqlx::query_scalar("SELECT user_uri FROM client WHERE client_id = ?")
                .bind(client_id)
                .fetch_optional(&mut *tx)
                .await?;
        match owner {
            Some(owner) if owner == user_uri => return Ok(ClientBinding::AlreadyBound),
            Some(_) => return Ok(ClientBinding::OtherUser),
            None => {}
        }
        if let Some(maximum) = max_clients {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM client WHERE user_uri = ?")
                .bind(user_uri)
                .fetch_one(&mut *tx)
                .await?;
            if from_sql_int(count)? >= maximum {
                return Ok(ClientBinding::OverQuota);
            }
        }
        sqlx::query("INSERT INTO client (client_id, user_uri, signature_key) VALUES (?, ?, ?)")
            .bind(client_id)
            .bind(user_uri)
            .bind(signature_key)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(ClientBinding::Bound)
    }

    /// Unbinds `user_uri`'s client `client_id`: its KeyPackages are
    /// deleted, then the client. Returns whether there was one.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if a query fails; nothing is deleted
    /// then.
    pub async fn unbind_client(&self, user_uri: &str, client_id: &str) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let owned: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM client WHERE client_id = ? AND user_uri = ?)",
        )
        .bind(client_id)
        .bind(user_uri)
        .fetch_one(&mut *tx)
        .await?;
        if !owned {
            return Ok(false);
        }
        // The KeyPackage change log's trigger reads the owner from
        // `client`, so the KeyPackages go first.
        sqlx::query("DELETE FROM key_package WHERE client_id = ?")
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM client WHERE client_id = ?")
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Records that `user_uri`'s client with the leaf signature key
    /// `signature_key` acted at `now_ms` (clean-room finding C6; the acts
    /// are listed in [`crate::client_idle`]). Returns whether such a client
    /// is bound to `user_uri`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `now_ms` does not fit an
    /// SQLite integer, and [`StoreError::Sqlx`] if the query fails.
    pub async fn touch_client(
        &self,
        user_uri: &str,
        signature_key: &[u8],
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let touched = sqlx::query(
            "UPDATE client SET last_active_ms = MAX(COALESCE(last_active_ms, 0), ?) \
             WHERE user_uri = ? AND signature_key = ?",
        )
        .bind(to_sql_int(now_ms)?)
        .bind(user_uri)
        .bind(signature_key)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(touched > 0)
    }

    /// Unbinds at most `batch` clients that have been idle since before
    /// `cutoff_ms` (milliseconds since the UNIX epoch), as
    /// [`Store::unbind_client`] does, in one transaction, and returns each
    /// one's user URI and client ID. A client is idle when it has a
    /// signature key, no recorded activity at or after the cutoff, no
    /// stored KeyPackage whose `not_after` is at or after it, and no
    /// KeyPackage handed out at or after it (clean-room finding C6).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `cutoff_ms` or `batch` does
    /// not fit an SQLite integer, and [`StoreError::Sqlx`] if a query
    /// fails; nothing is unbound then.
    pub async fn unbind_idle_clients(
        &self,
        cutoff_ms: u64,
        batch: u64,
    ) -> Result<Vec<(String, String)>, StoreError> {
        let cutoff_secs = to_sql_int(cutoff_ms / 1_000)?;
        let cutoff_ms = to_sql_int(cutoff_ms)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let idle: Vec<(String, String)> = sqlx::query_as(
            "SELECT user_uri, client_id FROM client AS c \
             WHERE signature_key IS NOT NULL \
             AND COALESCE(last_active_ms, 0) < ? \
             AND NOT EXISTS (SELECT 1 FROM key_package AS k \
                 WHERE k.client_id = c.client_id AND k.not_after >= ?) \
             AND NOT EXISTS (SELECT 1 FROM key_package_claim AS h \
                 WHERE h.client_id = c.client_id AND h.claimed_at >= ?) \
             ORDER BY client_id LIMIT ?",
        )
        .bind(cutoff_ms)
        .bind(cutoff_secs)
        .bind(cutoff_ms)
        .bind(to_sql_int(batch)?)
        .fetch_all(&mut *tx)
        .await?;
        for (_, client_id) in &idle {
            // The KeyPackage change log's trigger reads the owner from
            // `client`, so the (expired) KeyPackages go first.
            sqlx::query("DELETE FROM key_package WHERE client_id = ?")
                .bind(client_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM client WHERE client_id = ?")
                .bind(client_id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(idle)
    }

    /// `user_uri`'s Client state: the highest number of the change log
    /// among the user's rows, or 0.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails.
    pub async fn client_modseq(&self, user_uri: &str) -> Result<u64, StoreError> {
        let modseq: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(modseq), 0) FROM client_change WHERE user_uri = ?",
        )
        .bind(user_uri)
        .fetch_one(&self.reader)
        .await?;
        from_sql_int(modseq)
    }

    /// The changes to `user_uri`'s clients after the change-log number
    /// `since`, at most `max_changes` client IDs of them; `None` if
    /// `since` is ahead of the user's state. A client bound and unbound
    /// again since is left out.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails, and
    /// [`StoreError::OutOfRange`] if `since` does not fit SQLite.
    pub async fn client_changes(
        &self,
        user_uri: &str,
        since: u64,
        max_changes: Option<u64>,
    ) -> Result<Option<ClientChanges>, StoreError> {
        let mut tx = self.reader.begin().await?;
        let current: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(modseq), 0) FROM client_change WHERE user_uri = ?",
        )
        .bind(user_uri)
        .fetch_one(&mut *tx)
        .await?;
        let current = from_sql_int(current)?;
        if since > current {
            tx.commit().await?;
            return Ok(None);
        }
        let rows: Vec<(i64, String, bool)> = sqlx::query_as(
            "SELECT modseq, client_id, destroyed FROM client_change \
             WHERE user_uri = ? AND modseq > ? ORDER BY modseq",
        )
        .bind(user_uri)
        .bind(to_sql_int(since)?)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        // Per client: whether it was bound at `since` (its first change is
        // an unbinding) and whether it is bound now (its last change is
        // not).
        let mut order: Vec<String> = Vec::new();
        let mut seen: std::collections::BTreeMap<String, (bool, bool)> =
            std::collections::BTreeMap::new();
        let mut new_modseq = since;
        let mut has_more = false;
        for (modseq, client_id, destroyed) in rows {
            if let Some(entry) = seen.get_mut(&client_id) {
                entry.1 = !destroyed;
            } else {
                if max_changes.is_some_and(|max| order.len() as u64 >= max) {
                    has_more = true;
                    break;
                }
                order.push(client_id.clone());
                seen.insert(client_id, (destroyed, !destroyed));
            }
            new_modseq = from_sql_int(modseq)?;
        }
        if !has_more {
            new_modseq = current;
        }
        let mut changes = ClientChanges {
            created: Vec::new(),
            updated: Vec::new(),
            destroyed: Vec::new(),
            new_modseq,
            has_more,
        };
        for client_id in order {
            match seen.get(&client_id) {
                Some((false, true)) => changes.created.push(client_id),
                Some((true, true)) => changes.updated.push(client_id),
                Some((true, false)) => changes.destroyed.push(client_id),
                _ => {}
            }
        }
        Ok(Some(changes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Domain;

    const BOB: &str = "mimi://b.example/u/bob";
    const EVE: &str = "mimi://b.example/u/eve";

    /// Binding: once per key, never to a second user, at most
    /// `max_clients` per user; unbinding frees the place and logs both.
    #[tokio::test]
    async fn binding_is_per_key_per_user_and_limited() {
        let dir = tempfile::tempdir().unwrap();
        let domain = Domain::try_from("b.example".to_owned()).unwrap();
        let store = Store::open(&dir.path().join("mimid.sqlite"), &domain)
            .await
            .unwrap();
        let bind = |user: &'static str, id: &'static str| {
            let store = store.clone();
            async move {
                store
                    .bind_client(user, id, id.as_bytes(), Some(2))
                    .await
                    .unwrap()
            }
        };
        assert_eq!(bind(BOB, "c1").await, ClientBinding::Bound);
        assert_eq!(bind(BOB, "c1").await, ClientBinding::AlreadyBound);
        assert_eq!(bind(EVE, "c1").await, ClientBinding::OtherUser);
        assert_eq!(bind(BOB, "c2").await, ClientBinding::Bound);
        assert_eq!(bind(BOB, "c3").await, ClientBinding::OverQuota);
        assert_eq!(
            store.client_owner("c1").await.unwrap().as_deref(),
            Some(BOB)
        );
        assert_eq!(store.client_count(BOB).await.unwrap(), 2);
        let state = store.client_modseq(BOB).await.unwrap();
        assert!(!store.unbind_client(EVE, "c1").await.unwrap(), "not eve's");
        assert!(store.unbind_client(BOB, "c1").await.unwrap());
        assert!(!store.unbind_client(BOB, "c1").await.unwrap());
        assert_eq!(bind(BOB, "c3").await, ClientBinding::Bound);
        let changes = store
            .client_changes(BOB, state, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(changes.created, ["c3"]);
        assert_eq!(changes.destroyed, ["c1"]);
        let listed: Vec<String> = store
            .clients_with_keys(BOB)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.client_id)
            .collect();
        assert_eq!(listed, ["c2", "c3"]);
        assert!(
            store
                .client_changes(BOB, 999, None)
                .await
                .unwrap()
                .is_none()
        );
        store.close().await;
    }

    /// A client bound before 90849d97 has its ID under the old derivation,
    /// the hash of the bare signature key; the hub now looks clients up by
    /// the hash of the prefixed key, so such a client could not create a
    /// room (bead mimid-1gaw). Opening the store moves it, with its
    /// KeyPackages and claims, to its ID under the current derivation, and
    /// the change log shows the old ID destroyed and the new one created.
    /// A row whose ID is neither derivation of its key is left alone.
    #[tokio::test]
    async fn opening_moves_a_client_bound_under_the_old_id_to_its_current_id() {
        use crate::follower::key_packages::{client_uri, legacy_client_uri};
        use crate::store::{InsertOptions, KeyPackageInsert, NewKeyPackage};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let domain = Domain::try_from("b.example".to_owned()).unwrap();
        let key = [7u8; 32];
        let old = legacy_client_uri(&domain, &key);
        let new = client_uri(&domain, &key);
        assert_ne!(old, new);
        let store = Store::open(&path, &domain).await.unwrap();
        for (reference, last_resort) in [(&b"kp-1"[..], false), (&b"kp-2"[..], true)] {
            let inserted = store
                .insert_key_package_with(
                    &NewKeyPackage {
                        client_id: &old,
                        user_uri: BOB,
                        signature_key: &key,
                        reference,
                        bytes: reference,
                        last_resort,
                        not_after: u64::from(u32::MAX),
                    },
                    InsertOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(inserted, KeyPackageInsert::Inserted);
        }
        sqlx::query(
            "INSERT INTO key_package_claim (ref, user_uri, client_id, requester, room_id, claimed_at) \
             VALUES (x'00', ?, ?, 'mimi://c.example/u/carol', 'r', 1)",
        )
        .bind(BOB)
        .bind(&old)
        .execute(&store.pool)
        .await
        .unwrap();
        assert_eq!(
            store.bind_client(BOB, "c1", b"c1", None).await.unwrap(),
            ClientBinding::Bound
        );
        let state = store.client_modseq(BOB).await.unwrap();
        store.close().await;

        let store = Store::open(&path, &domain).await.unwrap();
        let mut listed: Vec<String> = store
            .clients_with_keys(BOB)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.client_id)
            .collect();
        listed.sort();
        let mut expected = vec!["c1".to_owned(), new.clone()];
        expected.sort();
        assert_eq!(listed, expected);
        assert!(store.clients_of_user(BOB).await.unwrap().contains(&new));
        let held: Vec<String> =
            sqlx::query_scalar("SELECT client_id FROM key_package ORDER BY ref")
                .fetch_all(&store.reader)
                .await
                .unwrap();
        assert_eq!(held, [new.clone(), new.clone()]);
        let claimed: String = sqlx::query_scalar("SELECT client_id FROM key_package_claim")
            .fetch_one(&store.reader)
            .await
            .unwrap();
        assert_eq!(claimed, new);
        let changes = store
            .client_changes(BOB, state, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(changes.created, std::slice::from_ref(&new));
        assert_eq!(changes.destroyed, std::slice::from_ref(&old));
        // KeyPackages stayed: their change log shows nothing removed.
        let removed: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM key_package_change WHERE destroyed = 1")
                .fetch_one(&store.reader)
                .await
                .unwrap();
        assert_eq!(removed, 0);
        store.close().await;

        // Opening again changes nothing.
        let store = Store::open(&path, &domain).await.unwrap();
        let after = store.client_modseq(BOB).await.unwrap();
        assert_eq!(
            store
                .client_changes(BOB, after, None)
                .await
                .unwrap()
                .unwrap()
                .created,
            Vec::<String>::new()
        );
        assert_eq!(store.client_count(BOB).await.unwrap(), 2);
        store.close().await;
    }

    /// A client bound under both IDs (it uploaded under the current one
    /// after the change) keeps one row: the current one, holding both
    /// rows' KeyPackages, the current row's last-resort one winning.
    #[tokio::test]
    async fn opening_merges_a_client_bound_under_both_ids() {
        use crate::follower::key_packages::{client_uri, legacy_client_uri};
        use crate::store::{InsertOptions, KeyPackageInsert, NewKeyPackage};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mimid.sqlite");
        let domain = Domain::try_from("b.example".to_owned()).unwrap();
        let key = [9u8; 32];
        let old = legacy_client_uri(&domain, &key);
        let new = client_uri(&domain, &key);
        let store = Store::open(&path, &domain).await.unwrap();
        for (client_id, reference, last_resort) in [
            (&old, &b"old-1"[..], false),
            (&old, &b"old-lr"[..], true),
            (&new, &b"new-1"[..], false),
            (&new, &b"new-lr"[..], true),
        ] {
            let inserted = store
                .insert_key_package_with(
                    &NewKeyPackage {
                        client_id,
                        user_uri: BOB,
                        signature_key: &key,
                        reference,
                        bytes: reference,
                        last_resort,
                        not_after: u64::from(u32::MAX),
                    },
                    InsertOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(inserted, KeyPackageInsert::Inserted);
        }
        store.close().await;

        let store = Store::open(&path, &domain).await.unwrap();
        assert_eq!(
            store.clients_of_user(BOB).await.unwrap(),
            std::slice::from_ref(&new)
        );
        let held: Vec<(Vec<u8>, String)> =
            sqlx::query_as("SELECT ref, client_id FROM key_package ORDER BY ref")
                .fetch_all(&store.reader)
                .await
                .unwrap();
        assert_eq!(
            held,
            [
                (b"new-1".to_vec(), new.clone()),
                (b"new-lr".to_vec(), new.clone()),
                (b"old-1".to_vec(), new.clone()),
            ]
        );
        store.close().await;
    }
}
