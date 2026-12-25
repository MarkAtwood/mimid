//! Reuse of attachment transfers (bead mimid-1wgh.177.1.45;
//! mimi-content-10 §4.5), so a repeated attachment costs no second
//! `Upload` or `FetchAsset`.
//!
//! - The sender index maps the SHA-256 of a file's plaintext to the
//!   [`ExternalPart`] of its earlier upload, while that part is
//!   unexpired. Sending the same file again reuses the URL, key, nonce
//!   and aad, so the same plaintext under the same key and nonce gives
//!   the same ciphertext and no `Upload` is made. The key and nonce were
//!   random at the first send: this is not convergent encryption.
//! - The receiver index maps the `(hashAlg, contentHash)` of the
//!   ciphertext fetched to the plaintext blob it gave. A repeated
//!   [`ExternalPart`] (a forwarded message, the same message in two
//!   rooms, a retry) finds that blob instead of a `FetchAsset`. It is
//!   reused only when this part's `encAlg`, key, nonce and aad match the
//!   fetched part's: the same ciphertext hash says nothing about the
//!   plaintext under different keying material. The plaintext is still
//!   the one decrypted and checked at the first fetch.
//!
//! Both indexes are rows of the user's database, with an additive schema
//! version of their own. They hold key material, so they are not in
//! [`crate::dump::PLAIN`].
//!
//! An entry lives no longer than its blob. A fetched entry names its
//! plaintext blob, and is forgotten as soon as the blob store no longer
//! holds it (at a lookup, and when blobs are swept or deleted). A sent
//! entry names its plaintext blob and its part's `expires`; it goes when
//! either does, and one past `expires` is never reused.
//!
//! # Limitations
//!
//! - The indexes are an optimization: a lost row costs a fetch or an
//!   upload, never correctness. A row is written after the transfer it
//!   records, as [`crate::Store::record_upload`] writes its own.
//! - Sender reuse gives the receiver the same URL, so the server can
//!   tell that one stored blob serves two conversations. The plaintext
//!   and its key are unchanged; a sender that wants new ciphertext sends
//!   different content.
//! - A sent entry whose `expires` is 0 is reused until its plaintext blob
//!   is gone, as §4.5 says the content does not expire. A server that
//!   discards it earlier makes the receiver's fetch fail, as it would
//!   without reuse.
//! - A fetched entry is only as good as the blob store's files; the
//!   store's own checks apply when the blob is read.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use mimid_agent_core::ExternalPart;
use mimid_agent_core::asset::{AES_128_GCM, SHA_256};
use serde::{Deserialize, Serialize};

use crate::db::{Database, FileError};
use crate::retry::StoredPart;

/// Which ciphertext a receiver fetched: the two mimi-content-10 §4.5
/// fields that name the content as stored.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FetchedKey {
    pub(crate) hash_alg: u8,
    pub(crate) content_hash: Vec<u8>,
}

impl FetchedKey {
    /// The key of `part`, if its content hash is one a fetch verifies:
    /// SHA-256 (mimi-content-10 §4.5; [`mimid_agent_core::asset`] checks
    /// it before decrypting). Another `hashAlg`, or no hash, identifies
    /// nothing.
    fn of(part: &ExternalPart) -> Option<Self> {
        (part.hash_alg == SHA_256 && part.content_hash.len() == 32).then(|| Self {
            hash_alg: part.hash_alg,
            content_hash: part.content_hash.clone(),
        })
    }
}

/// What a receiver learned of one ciphertext: the plaintext blob, and
/// the keying material [`ExternalPart`] carried. All four are checked
/// before the blob is reused.
#[derive(Clone)]
pub(crate) struct FetchedPart {
    pub(crate) blob_id: String,
    enc_alg: u16,
    key: Vec<u8>,
    nonce: Vec<u8>,
    aad: Vec<u8>,
}

impl std::fmt::Debug for FetchedPart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchedPart")
            .field("blob_id", &self.blob_id)
            .field("enc_alg", &self.enc_alg)
            .field("key", &format_args!("<{} octets redacted>", self.key.len()))
            .field(
                "nonce",
                &format_args!("<{} octets redacted>", self.nonce.len()),
            )
            .field("aad", &self.aad)
            .finish()
    }
}

impl FetchedPart {
    fn of(part: &ExternalPart, blob_id: &str) -> Self {
        Self {
            blob_id: blob_id.to_owned(),
            enc_alg: part.enc_alg,
            key: part.key.clone(),
            nonce: part.nonce.clone(),
            aad: part.aad.clone(),
        }
    }

    /// Whether `part` keys the same ciphertext to the same plaintext:
    /// the algorithm, key, nonce and additional authenticated data are
    /// exactly those the first fetch decrypted with.
    fn matches(&self, part: &ExternalPart) -> bool {
        self.enc_alg == part.enc_alg
            && self.key == part.key
            && self.nonce == part.nonce
            && self.aad == part.aad
    }

    /// Whether a row of this shape can be reused at all.
    fn is_usable(&self) -> bool {
        match self.enc_alg {
            0 => true,
            AES_128_GCM => self.key.len() == 16 && self.nonce.len() == 12,
            _ => false,
        }
    }
}

/// One earlier upload of a file: the part a receiver fetches, and the
/// local plaintext blob whose lifetime ends its reuse.
#[derive(Debug, Clone)]
pub(crate) struct SentPart {
    pub(crate) part: ExternalPart,
    pub(crate) blob_id: String,
}

/// A user's two attachment indexes, in memory beside the database rows.
#[derive(Debug, Default)]
pub(crate) struct Reuse {
    fetched: BTreeMap<FetchedKey, FetchedPart>,
    /// By the lowercase hex SHA-256 of the plaintext.
    sent: BTreeMap<String, SentPart>,
}

/// A fetched row as JSON; [`StoredPart`] keeps the key material in hex.
#[derive(Serialize, Deserialize)]
struct FetchedRecord {
    blob_id: String,
    part: StoredPart,
}

/// A sent row as JSON; [`StoredPart`] keeps the key material in hex.
#[derive(Serialize, Deserialize)]
struct SentRecord {
    blob_id: String,
    part: StoredPart,
}

fn malformed(what: &str, error: impl std::fmt::Display) -> FileError {
    FileError::Malformed(format!("{what}: {error}"))
}

fn encode(what: &str, value: &impl Serialize) -> Result<String, FileError> {
    serde_json::to_string(value).map_err(|e| malformed(what, e))
}

impl Reuse {
    /// The rows `fetched` and `sent` read from the database, as
    /// [`Database::read_fetched_parts`] and [`Database::read_sent_parts`]
    /// give them. A row that does not decode, or is not usable, is left
    /// out: the index is an optimization, so an unreadable entry only
    /// costs a transfer. `now` is seconds since the Unix epoch, and a
    /// sent part already past its `expires` is left out.
    #[must_use]
    pub(crate) fn load(
        fetched: Vec<(u8, Vec<u8>, String)>,
        sent: Vec<(String, String)>,
        now: u64,
    ) -> Self {
        let mut reuse = Self::default();
        for (hash_alg, content_hash, record) in fetched {
            let key = FetchedKey {
                hash_alg,
                content_hash,
            };
            if key.hash_alg != SHA_256 || key.content_hash.len() != 32 {
                continue;
            }
            let Ok(record) = serde_json::from_str::<FetchedRecord>(&record) else {
                continue;
            };
            let Some(part) = record.part.external_part() else {
                continue;
            };
            // The row's key and its part name the same ciphertext.
            if part.hash_alg != key.hash_alg || part.content_hash != key.content_hash {
                continue;
            }
            let entry = FetchedPart {
                blob_id: record.blob_id,
                enc_alg: part.enc_alg,
                key: part.key,
                nonce: part.nonce,
                aad: part.aad,
            };
            if entry.is_usable() {
                reuse.fetched.insert(key, entry);
            }
        }
        for (plaintext_sha256, record) in sent {
            let Ok(record) = serde_json::from_str::<SentRecord>(&record) else {
                continue;
            };
            let Some(part) = record.part.external_part() else {
                continue;
            };
            if part.hash_alg != SHA_256 || part.content_hash.len() != 32 {
                continue;
            }
            let entry = SentPart {
                part,
                blob_id: record.blob_id,
            };
            let usable = match entry.part.enc_alg {
                0 => true,
                AES_128_GCM => entry.part.key.len() == 16 && entry.part.nonce.len() == 12,
                _ => false,
            };
            if !usable || (entry.part.expires != 0 && u64::from(entry.part.expires) < now) {
                continue;
            }
            reuse.sent.insert(plaintext_sha256, entry);
        }
        reuse
    }

    /// The plaintext blob fetched for `part`, if this part is the one
    /// that gave it: same ciphertext hash and the same keying material.
    /// The caller checks the blob is still held.
    fn fetched_for(&self, part: &ExternalPart) -> Option<&FetchedPart> {
        let entry = self.fetched.get(&FetchedKey::of(part)?)?;
        entry.matches(part).then_some(entry)
    }

    /// The earlier upload of the file whose plaintext SHA-256 is
    /// `plaintext_sha256`, if it is unexpired at `now`; an expired one is
    /// forgotten.
    fn sent_for(&mut self, plaintext_sha256: &str, now: u64) -> Option<ExternalPart> {
        let entry = self.sent.get(plaintext_sha256)?;
        if entry.part.expires != 0 && u64::from(entry.part.expires) < now {
            self.sent.remove(plaintext_sha256);
            return None;
        }
        Some(entry.part.clone())
    }

    fn record_fetched(&mut self, part: &ExternalPart, blob_id: &str) -> Option<FetchedKey> {
        let key = FetchedKey::of(part)?;
        self.fetched
            .insert(key.clone(), FetchedPart::of(part, blob_id));
        Some(key)
    }

    fn record_sent(&mut self, plaintext_sha256: &str, part: &ExternalPart, blob_id: &str) {
        self.sent.insert(
            plaintext_sha256.to_owned(),
            SentPart {
                part: part.clone(),
                blob_id: blob_id.to_owned(),
            },
        );
    }
}

/// Locks a reuse map, through a poisoning: what it guards is a map a
/// panic cannot leave half changed (one insert, remove or clone).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl crate::store::StoreIo {
    /// The blob fetched for `part`, if it is still held and this part's
    /// keying material is the one it was decrypted with (the receiver
    /// index). No `FetchAsset` then.
    pub(crate) fn reuse_fetched(
        &self,
        part: &ExternalPart,
    ) -> Option<(crate::blobs::BlobInfo, crate::blobs::Held)> {
        let key = FetchedKey::of(part)?;
        let entry = {
            let reuse = lock(self.reuse.as_ref());
            reuse.fetched_for(part)?.clone()
        };
        let blobs = self.blobs()?;
        // Held before it is used, as a freshly fetched blob is: a sweep,
        // eviction or deletion cannot take it before the record that
        // names it is saved (bead mimid-1wgh.177.1.45).
        let held = match blobs.hold(&entry.blob_id, std::time::SystemTime::now()) {
            Ok(Some(held)) => held,
            Ok(None) => {
                self.forget_fetched(&key);
                return None;
            }
            Err(error) => {
                tracing::warn!(
                    name: "agent_attachment_reuse_unreadable",
                    error = &error as &dyn std::error::Error,
                    "the blob a fetched attachment names could not be held; fetching it"
                );
                return None;
            }
        };
        match blobs.info(&entry.blob_id) {
            Ok(Some(info)) => Some((info, held)),
            Ok(None) => {
                self.forget_fetched(&key);
                None
            }
            Err(error) => {
                tracing::warn!(
                    name: "agent_attachment_reuse_unreadable",
                    error = &error as &dyn std::error::Error,
                    "the blob a fetched attachment names could not be inspected; fetching it"
                );
                None
            }
        }
    }

    /// Remembers that `part` fetched to `blob_id` (the receiver index),
    /// after its content was checked and decrypted. The row is written
    /// before this returns, so a restart cannot lose it.
    pub(crate) async fn record_fetched(&self, part: &ExternalPart, blob_id: &str) {
        let (key, record) = {
            let mut reuse = lock(self.reuse.as_ref());
            let Some(key) = reuse.record_fetched(part, blob_id) else {
                return;
            };
            let record = encode(
                "fetched attachment index",
                &FetchedRecord {
                    blob_id: blob_id.to_owned(),
                    part: StoredPart::from(part),
                },
            );
            (key, record)
        };
        let Ok(record) = record else {
            return;
        };
        self.persist_reuse_now(move |database| {
            database.write_fetched_part(key.hash_alg, &key.content_hash, &record)
        })
        .await;
    }

    /// Forgets `key`, the blob it named being gone.
    fn forget_fetched(&self, key: &FetchedKey) {
        lock(self.reuse.as_ref()).fetched.remove(key);
        self.persist_fetched(key.clone(), None);
    }

    fn persist_fetched(&self, key: FetchedKey, record: Option<String>) {
        self.persist_reuse(move |database| match &record {
            Some(record) => database.write_fetched_part(key.hash_alg, &key.content_hash, record),
            None => database.delete_fetched_part(key.hash_alg, &key.content_hash),
        });
    }

    /// The earlier unexpired upload of the file whose plaintext SHA-256
    /// is `plaintext_sha256`, if any (the sender index). No `Upload` then.
    ///
    /// `plaintext` is the file being sent: it is compared with the blob
    /// the earlier upload named, so identical SHA-256 alone is not enough
    /// to reuse a key and nonce. A missing blob, a different content, or
    /// an expired part forgets the entry.
    pub(crate) fn reuse_sent(
        &self,
        plaintext_sha256: &str,
        plaintext: &[u8],
        now: u64,
    ) -> Option<ExternalPart> {
        let (part, blob_id) = {
            let mut reuse = lock(self.reuse.as_ref());
            let existed = reuse.sent.contains_key(plaintext_sha256);
            let part = reuse.sent_for(plaintext_sha256, now);
            if part.is_none() && existed {
                // Expired: the row is no use either.
                drop(reuse);
                self.persist_sent(plaintext_sha256, None);
                return None;
            }
            let entry = reuse.sent.get(plaintext_sha256)?;
            (entry.part.clone(), entry.blob_id.clone())
        };
        let same = self
            .blobs()
            .and_then(|blobs| blobs.get(&blob_id).ok().flatten())
            .is_some_and(|stored| stored.as_slice() == plaintext);
        if !same {
            self.forget_sent(plaintext_sha256);
            return None;
        }
        Some(part)
    }

    fn forget_sent(&self, plaintext_sha256: &str) {
        lock(self.reuse.as_ref()).sent.remove(plaintext_sha256);
        self.persist_sent(plaintext_sha256, None);
    }

    /// Remembers the earlier upload `part` of the file whose plaintext
    /// SHA-256 is `plaintext_sha256`, in blob `blob_id` (the sender
    /// index). The row is written before this returns, so a restart
    /// cannot lose it.
    pub(crate) async fn record_sent(
        &self,
        plaintext_sha256: &str,
        blob_id: &str,
        part: &ExternalPart,
    ) {
        lock(self.reuse.as_ref()).record_sent(plaintext_sha256, part, blob_id);
        let record = encode(
            "sent attachment index",
            &SentRecord {
                blob_id: blob_id.to_owned(),
                part: StoredPart::from(part),
            },
        );
        let Ok(record) = record else {
            return;
        };
        let key = plaintext_sha256.to_owned();
        self.persist_reuse_now(move |database| database.write_sent_part(&key, &record))
            .await;
    }

    fn persist_sent(&self, plaintext_sha256: &str, record: Option<String>) {
        let key = plaintext_sha256.to_owned();
        self.persist_reuse(move |database| match &record {
            Some(record) => database.write_sent_part(&key, record),
            None => database.delete_sent_part(&key),
        });
    }

    /// Writes one index row, after the write gate is taken before the
    /// file's lock, as [`crate::Store::record_upload`] does. A failure is
    /// logged: the entry still works in this run.
    fn persist_reuse(
        &self,
        write: impl FnOnce(&mut Database) -> Result<(), FileError> + Send + 'static,
    ) {
        let gate = Arc::clone(&self.gate);
        let file = Arc::clone(&self.file);
        let write = move || {
            let mut file = file.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(database) = file.as_mut() else {
                return;
            };
            if let Err(error) = write(database) {
                log_unwritten(error);
            }
        };
        match gate.try_enter() {
            Some(turn) => {
                write();
                drop(turn);
            }
            None => match tokio::runtime::Handle::try_current() {
                Ok(runtime) => {
                    runtime.spawn(async move {
                        let _turn = gate.turn().await;
                        write();
                    });
                }
                Err(_) => {
                    let _turn = gate.enter();
                    write();
                }
            },
        }
    }

    /// [`StoreIo::persist_reuse`] for a row that must be durable before
    /// the caller returns: on the blocking pool, where the gate may be
    /// waited for, rather than spawned.
    async fn persist_reuse_now(
        &self,
        write: impl FnOnce(&mut Database) -> Result<(), FileError> + Send + 'static,
    ) {
        let gate = Arc::clone(&self.gate);
        let file = Arc::clone(&self.file);
        crate::store::offload(move || {
            let _turn = gate.enter();
            let mut file = file.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(database) = file.as_mut() else {
                return;
            };
            if let Err(error) = write(database) {
                log_unwritten(error);
            }
        })
        .await;
    }
}

/// Logs a reuse index row that could not be written: the entry still
/// works in this run.
fn log_unwritten(error: FileError) {
    tracing::warn!(
        name: "agent_attachment_reuse_unrecorded",
        error = &error as &dyn std::error::Error,
        "an attachment reuse index entry could not be written; it counts in this run only"
    );
}

impl crate::store::Store {
    /// The blob an earlier fetch of `part` stored, if it is still held
    /// (the receiver index), and the hold that keeps it until the
    /// record naming it is saved.
    pub(crate) fn reuse_fetched(
        &self,
        part: &ExternalPart,
    ) -> Option<(crate::blobs::BlobInfo, crate::blobs::Held)> {
        self.io_parts().reuse_fetched(part)
    }

    /// Records that `part` was fetched into `blob_id` (the receiver
    /// index), its row durable before it returns.
    pub(crate) async fn record_fetched(&self, part: &ExternalPart, blob_id: &str) {
        self.io_parts().record_fetched(part, blob_id).await;
    }

    /// The earlier unexpired upload of the file whose plaintext SHA-256
    /// is `plaintext_sha256` (the sender index), if `plaintext` is the
    /// content of that earlier upload.
    pub(crate) fn reuse_sent(
        &self,
        plaintext_sha256: &str,
        plaintext: &[u8],
        now: u64,
    ) -> Option<ExternalPart> {
        self.io_parts().reuse_sent(plaintext_sha256, plaintext, now)
    }

    /// Records the upload `part` of the file whose plaintext SHA-256 is
    /// `plaintext_sha256`, in blob `blob_id` (the sender index), its row
    /// durable before it returns.
    pub(crate) async fn record_sent(
        &self,
        plaintext_sha256: &str,
        blob_id: &str,
        part: &ExternalPart,
    ) {
        self.io_parts()
            .record_sent(plaintext_sha256, blob_id, part)
            .await;
    }

    /// The index rows read at open, merged into this run's indexes. An
    /// entry this run already has wins: it is at least as new as its row.
    pub(crate) fn merge_reuse(
        &self,
        fetched: Vec<(u8, Vec<u8>, String)>,
        sent: Vec<(String, String)>,
        now: u64,
    ) {
        let stored = Reuse::load(fetched, sent, now);
        let mut reuse = lock(&self.reuse);
        for (key, entry) in stored.fetched {
            reuse.fetched.entry(key).or_insert(entry);
        }
        for (key, entry) in stored.sent {
            reuse.sent.entry(key).or_insert(entry);
        }
    }

    /// Forgets the index entries whose blob is gone, and sent entries
    /// past their `expires` at `now`: the blob sweep's and the blob
    /// deletions' part of the indexes' lifetime.
    pub(crate) fn prune_reuse(&self, now: u64) {
        let Some(blobs) = self.blobs() else {
            return;
        };
        let (fetched, sent) = {
            let mut reuse = lock(&self.reuse);
            let fetched: Vec<FetchedKey> = reuse
                .fetched
                .iter()
                .filter(|(_, entry)| blobs.info(&entry.blob_id).ok().flatten().is_none())
                .map(|(key, _)| key.clone())
                .collect();
            let sent: Vec<String> = reuse
                .sent
                .iter()
                .filter(|(_, entry)| {
                    (entry.part.expires != 0 && u64::from(entry.part.expires) < now)
                        || blobs.info(&entry.blob_id).ok().flatten().is_none()
                })
                .map(|(key, _)| key.clone())
                .collect();
            for key in &fetched {
                reuse.fetched.remove(key);
            }
            for key in &sent {
                reuse.sent.remove(key);
            }
            (fetched, sent)
        };
        let io = self.io_parts();
        for key in fetched {
            io.persist_fetched(key, None);
        }
        for key in sent {
            io.persist_sent(&key, None);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn part(key: u8, nonce: u8, aad: u8, content_hash: u8) -> ExternalPart {
        ExternalPart {
            content_type: "application/octet-stream".to_owned(),
            url: "https://a.example/assets/x".to_owned(),
            expires: 1_000,
            size: 32,
            enc_alg: AES_128_GCM,
            key: vec![key; 16],
            nonce: vec![nonce; 12],
            aad: vec![aad],
            hash_alg: SHA_256,
            content_hash: vec![content_hash; 32],
            description: String::new(),
            filename: "f.bin".to_owned(),
        }
    }

    /// A fetched blob is reused only for the keying material it was
    /// decrypted with (bead mimid-1wgh.177.1.45): the same ciphertext
    /// hash under a different key, nonce or aad is a different part.
    #[test]
    fn a_fetched_blob_is_reused_only_with_the_same_key_nonce_and_aad() {
        let original = part(1, 2, 3, 4);
        let mut reuse = Reuse::default();
        let key = reuse.record_fetched(&original, "s00").unwrap();
        assert_eq!(
            reuse.fetched_for(&original).unwrap().blob_id.as_str(),
            "s00"
        );

        let mut other = original.clone();
        other.key[0] ^= 1;
        assert!(reuse.fetched_for(&other).is_none());
        let mut other = original.clone();
        other.nonce[0] ^= 1;
        assert!(reuse.fetched_for(&other).is_none());
        let mut other = original.clone();
        other.aad = vec![9];
        assert!(reuse.fetched_for(&other).is_none());
        let mut other = original.clone();
        other.enc_alg = 0;
        assert!(reuse.fetched_for(&other).is_none());
        let mut other = original.clone();
        other.content_hash[0] ^= 1;
        assert!(reuse.fetched_for(&other).is_none());
        let mut other = original.clone();
        other.hash_alg = 0;
        assert!(reuse.fetched_for(&other).is_none());
        // The key is the ciphertext's, not the filename's.
        let mut renamed = original.clone();
        renamed.filename = "other.bin".to_owned();
        renamed.content_type = "text/plain".to_owned();
        assert_eq!(reuse.fetched_for(&renamed).unwrap().blob_id.as_str(), "s00");
        assert!(reuse.fetched.contains_key(&key));
    }

    /// An earlier upload is reused while its part's `expires` is ahead,
    /// or 0 (never); at and past expiry it is forgotten (bead
    /// mimid-1wgh.177.1.45).
    #[test]
    fn an_earlier_upload_is_reused_until_its_part_expires() {
        let mut reuse = Reuse::default();
        let mut earlier = part(1, 2, 3, 4);
        earlier.expires = 100;
        reuse.record_sent("aa", &earlier, "s00");
        assert_eq!(reuse.sent_for("aa", 99), Some(earlier.clone()));
        // At the stated second the receiver still accepts it, as
        // ProviderHandle::fetch_part's `< now` check does.
        assert_eq!(reuse.sent_for("aa", 100), Some(earlier.clone()));
        assert_eq!(reuse.sent_for("aa", 101), None);
        assert!(reuse.sent.is_empty());

        let mut never = part(1, 2, 3, 4);
        never.expires = 0;
        reuse.record_sent("bb", &never, "s01");
        assert_eq!(reuse.sent_for("bb", u64::MAX), Some(never));
    }
}
