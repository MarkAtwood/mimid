//! The `peer_observation` table (migration 0031; docs/design/peer-posture.md
//! §5.4, decision mimid-1wgh.371): what each authenticated peer has been
//! seen doing, one row per (peer, kind), a franking pin among them.
//! INVENTED, NOT FROM SPEC.

use super::{Store, StoreError, from_sql_int, to_sql_int};
use std::collections::BTreeSet;

/// The most peers the table holds rows for. INVENTED VALUE, NOT FROM
/// SPEC: rows are written only for authenticated peers, but a provider
/// with a DNS key can be anyone, so the table is bounded whatever
/// authenticates. `reserved` (the operator's configured peers) are
/// always admitted; a stranger's rows are evicted to make room for one,
/// and strangers cannot take the slots kept for them.
pub const MAX_OBSERVED_PEERS: usize = 1024;

/// One row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerObservation {
    /// The peer's domain.
    pub peer: String,
    /// The kind: a catalogue name, or the pin's.
    pub kind: String,
    /// The latest observation's class.
    pub class: String,
    /// The first sighting, milliseconds since the UNIX epoch.
    pub first_seen_ms: u64,
    /// The last one written.
    pub last_seen_ms: u64,
    /// How many in all.
    pub count: u64,
}

/// What [`Store::record_peer_observation`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordedObservation {
    /// Whether the row is new: the first time this peer was seen doing
    /// this kind (or the first since it was forgotten).
    pub new: bool,
    /// The row's count after the write.
    pub count: u64,
}

impl Store {
    /// Adds `n` observations of `kind`, of class `class`, by `peer` at
    /// `at_ms`: a new row, or the existing one's count raised, its class
    /// and last sighting replaced.
    ///
    /// `reserved` are the operator's configured peers. One of them is
    /// always written: when the table is full, a peer not in `reserved`
    /// loses its rows to make room. A peer not in `reserved` is written
    /// only while the table holds fewer than [`MAX_OBSERVED_PEERS`] and
    /// its non-reserved peers fewer than the capacity left after
    /// reserving one slot per configured peer. Returns `None` when
    /// nothing is written.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::OutOfRange`] if `at_ms` or `n` exceeds
    /// `i64::MAX`, and [`StoreError::Sqlx`] if the write fails.
    pub async fn record_peer_observation(
        &self,
        peer: &str,
        kind: &str,
        class: &str,
        at_ms: u64,
        n: u64,
        reserved: &BTreeSet<String>,
    ) -> Result<Option<RecordedObservation>, StoreError> {
        let at = to_sql_int(at_ms)?;
        let n = to_sql_int(n.max(1))?;
        let mut tx = self.pool.begin().await?;
        let existing: Option<(i64,)> =
            sqlx::query_as("SELECT count FROM peer_observation WHERE peer = ? AND kind = ?")
                .bind(peer)
                .bind(kind)
                .fetch_optional(&mut *tx)
                .await?;
        if existing.is_none() {
            let peers: Vec<(String,)> =
                sqlx::query_as("SELECT DISTINCT peer FROM peer_observation ORDER BY peer")
                    .fetch_all(&mut *tx)
                    .await?;
            if !peers.iter().any(|(known,)| known == peer) {
                let is_reserved = reserved.contains(peer);
                if peers.len() >= MAX_OBSERVED_PEERS {
                    if !is_reserved {
                        return Ok(None);
                    }
                    // The table is full: a configured peer takes a
                    // stranger's slot, and a stranger never takes a
                    // configured peer's.
                    let Some((stranger,)) = peers.iter().find(|(known,)| !reserved.contains(known))
                    else {
                        return Ok(None);
                    };
                    sqlx::query("DELETE FROM peer_observation WHERE peer = ?")
                        .bind(stranger)
                        .execute(&mut *tx)
                        .await?;
                } else if !is_reserved {
                    // Leave one slot for every configured peer, whether
                    // or not it has been seen yet.
                    let reserved_slots = reserved.len().min(MAX_OBSERVED_PEERS);
                    let strangers = peers
                        .iter()
                        .filter(|(known,)| !reserved.contains(known))
                        .count();
                    if strangers >= MAX_OBSERVED_PEERS - reserved_slots {
                        return Ok(None);
                    }
                }
            }
        }
        let (count,): (i64,) = sqlx::query_as(
            "INSERT INTO peer_observation \
             (peer, kind, class, first_seen_ms, last_seen_ms, count) \
             VALUES (?1, ?2, ?3, ?4, ?4, ?5) \
             ON CONFLICT (peer, kind) DO UPDATE SET \
             class = excluded.class, \
             last_seen_ms = max(last_seen_ms, excluded.last_seen_ms), \
             count = count + excluded.count \
             RETURNING count",
        )
        .bind(peer)
        .bind(kind)
        .bind(class)
        .bind(at)
        .bind(n)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(RecordedObservation {
            new: existing.is_none(),
            count: from_sql_int(count)?,
        }))
    }

    /// Every row, ordered by peer and kind.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails, and
    /// [`StoreError::OutOfRange`] for a negative stored integer.
    pub async fn peer_observations(&self) -> Result<Vec<PeerObservation>, StoreError> {
        let rows: Vec<(String, String, String, i64, i64, i64)> = sqlx::query_as(
            "SELECT peer, kind, class, first_seen_ms, last_seen_ms, count \
             FROM peer_observation ORDER BY peer, kind",
        )
        .fetch_all(&self.reader)
        .await?;
        rows.into_iter()
            .map(|(peer, kind, class, first, last, count)| {
                Ok(PeerObservation {
                    peer,
                    kind,
                    class,
                    first_seen_ms: from_sql_int(first)?,
                    last_seen_ms: from_sql_int(last)?,
                    count: from_sql_int(count)?,
                })
            })
            .collect()
    }

    /// The peers with a row of `kind`, ordered.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the query fails.
    pub async fn peers_observed(&self, kind: &str) -> Result<Vec<String>, StoreError> {
        let rows: Vec<(String,)> =
            sqlx::query_as("SELECT peer FROM peer_observation WHERE kind = ? ORDER BY peer")
                .bind(kind)
                .fetch_all(&self.reader)
                .await?;
        Ok(rows.into_iter().map(|(peer,)| peer).collect())
    }

    /// Deletes `peer`'s row of `kind`, or every row of `peer` with
    /// `None`; returns how many went.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlx`] if the write fails.
    pub async fn forget_peer_observations(
        &self,
        peer: &str,
        kind: Option<&str>,
    ) -> Result<u64, StoreError> {
        let done = match kind {
            Some(kind) => {
                sqlx::query("DELETE FROM peer_observation WHERE peer = ? AND kind = ?")
                    .bind(peer)
                    .bind(kind)
                    .execute(&self.pool)
                    .await?
            }
            None => {
                sqlx::query("DELETE FROM peer_observation WHERE peer = ?")
                    .bind(peer)
                    .execute(&self.pool)
                    .await?
            }
        };
        Ok(done.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use crate::config::Domain;
    use crate::store::Store;

    async fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let domain = Domain::try_from("hub.example".to_owned()).unwrap();
        let store = Store::open_without_fsync(&dir.path().join("db.sqlite"), &domain)
            .await
            .unwrap();
        (dir, store)
    }

    fn reserved(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// The first write of a (peer, kind) is new; later ones add to its
    /// count, move its last sighting and keep its first.
    #[tokio::test]
    async fn a_row_is_new_once_and_counts_after() {
        let (_dir, store) = store().await;
        let first = store
            .record_peer_observation(
                "a.example",
                "unfranked_in_franked_room",
                "wrong",
                10,
                1,
                &BTreeSet::new(),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(first.new);
        assert_eq!(first.count, 1);
        let again = store
            .record_peer_observation(
                "a.example",
                "unfranked_in_franked_room",
                "downgrade",
                20,
                4,
                &BTreeSet::new(),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(!again.new);
        assert_eq!(again.count, 5);
        let rows = store.peer_observations().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].first_seen_ms, 10);
        assert_eq!(rows[0].last_seen_ms, 20);
        assert_eq!(rows[0].class, "downgrade");
    }

    /// Forget clears one kind or a peer's every row, and the next
    /// sighting is new again.
    #[tokio::test]
    async fn forget_clears_one_kind_or_all() {
        let (_dir, store) = store().await;
        for kind in ["franks", "refused_malformed"] {
            store
                .record_peer_observation("a.example", kind, "wrong", 1, 1, &BTreeSet::new())
                .await
                .unwrap();
        }
        assert_eq!(store.peers_observed("franks").await.unwrap(), ["a.example"]);
        assert_eq!(
            store
                .forget_peer_observations("a.example", Some("franks"))
                .await
                .unwrap(),
            1
        );
        assert!(store.peers_observed("franks").await.unwrap().is_empty());
        assert_eq!(
            store
                .forget_peer_observations("a.example", None)
                .await
                .unwrap(),
            1
        );
        let again = store
            .record_peer_observation("a.example", "franks", "pin", 2, 1, &BTreeSet::new())
            .await
            .unwrap()
            .unwrap();
        assert!(again.new);
    }

    /// Past the bound a new peer is not written; a known one still is.
    #[tokio::test]
    async fn a_new_peer_past_the_bound_is_not_written() {
        let (_dir, store) = store().await;
        for i in 0..super::MAX_OBSERVED_PEERS {
            store
                .record_peer_observation(
                    &format!("p{i}.example"),
                    "franks",
                    "pin",
                    1,
                    1,
                    &BTreeSet::new(),
                )
                .await
                .unwrap()
                .unwrap();
        }
        assert_eq!(
            store
                .record_peer_observation("late.example", "franks", "pin", 1, 1, &BTreeSet::new())
                .await
                .unwrap(),
            None
        );
        assert!(
            store
                .record_peer_observation(
                    "p0.example",
                    "refused_malformed",
                    "wrong",
                    1,
                    1,
                    &BTreeSet::new()
                )
                .await
                .unwrap()
                .is_some(),
            "a peer with rows is still written"
        );
    }

    /// Strangers fill the table; a configured peer still gets a row,
    /// and a stranger cannot take it afterwards. The total stays bounded.
    #[tokio::test]
    async fn a_configured_peer_is_written_when_strangers_fill_the_table() {
        let (_dir, store) = store().await;
        for i in 0..super::MAX_OBSERVED_PEERS {
            store
                .record_peer_observation(
                    &format!("p{i}.example"),
                    "franks",
                    "pin",
                    1,
                    1,
                    &BTreeSet::new(),
                )
                .await
                .unwrap()
                .unwrap();
        }
        let configured = reserved(&["honest.example"]);
        assert!(
            store
                .record_peer_observation("honest.example", "franks", "pin", 1, 1, &configured)
                .await
                .unwrap()
                .is_some(),
            "the configured peer takes a stranger's slot"
        );
        let peers = store.peers_observed("franks").await.unwrap();
        assert_eq!(
            peers.len(),
            super::MAX_OBSERVED_PEERS,
            "the total stays bounded"
        );
        assert!(peers.iter().any(|peer| peer == "honest.example"));
        assert_eq!(
            store
                .record_peer_observation("late.example", "franks", "pin", 1, 1, &configured)
                .await
                .unwrap(),
            None,
            "a stranger does not evict the configured peer"
        );
        let peers = store.peers_observed("franks").await.unwrap();
        assert_eq!(peers.len(), super::MAX_OBSERVED_PEERS);
        assert!(peers.iter().any(|peer| peer == "honest.example"));
    }

    /// One slot per configured peer is kept from strangers, so its first
    /// observation is written even if the table is full of strangers.
    #[tokio::test]
    async fn configured_peers_have_reserved_room() {
        let (_dir, store) = store().await;
        let configured = reserved(&["a.example", "b.example"]);
        for i in 0..super::MAX_OBSERVED_PEERS {
            let written = store
                .record_peer_observation(
                    &format!("p{i}.example"),
                    "franks",
                    "pin",
                    1,
                    1,
                    &configured,
                )
                .await
                .unwrap();
            if i < super::MAX_OBSERVED_PEERS - configured.len() {
                assert!(written.is_some(), "stranger {i} fits");
            } else {
                assert!(written.is_none(), "stranger {i} takes a reserved slot");
            }
        }
        for peer in &configured {
            assert!(
                store
                    .record_peer_observation(peer, "franks", "pin", 1, 1, &configured)
                    .await
                    .unwrap()
                    .is_some(),
                "{peer} has a reserved slot"
            );
        }
        let peers = store.peers_observed("franks").await.unwrap();
        assert_eq!(
            peers.len(),
            super::MAX_OBSERVED_PEERS,
            "the total stays bounded"
        );
    }
}
