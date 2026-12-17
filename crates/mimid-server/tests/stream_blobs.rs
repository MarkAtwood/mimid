//! Uploads and the asset server (bead mimid-1wgh.14, stage 1): `Upload`
//! on the live stream, the unauthenticated `/assets` route, the limits an
//! upload meets, and blob expiry (bead mimid-1wgh.14.2; decision
//! mimid-1wgh.67): the sweep deletes every blob a lifetime after its
//! upload, and the account's quota frees up.
//!
//! Oracles: the served bytes equal the uploaded ones octet for octet; the
//! `Ack`'s `size` is the data's length and its `url` the asset URL
//! template filled in; the `404` problem body is written out from RFC
//! 7807 §4.2; the expiry rule is read off an injected clock (a blob
//! uploaded at `t` is gone after a sweep at `t + lifetime` and kept by
//! one at `t + lifetime - 1 ms`); the account quota the fixture sets.

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/live.rs"]
mod live;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::{FixedClock, capture_logs, domain, open_hub};
use live::{Listener, Live, Op};
use mimid_live::{AckResult, code};
use mimid_server::config::BaseUrl;
use mimid_server::follower::Follower;
use mimid_server::hub::Clock;
use mimid_server::store::{
    BLOBS_DIR, BearerToken, BlobId, BlobQuota, ExpiredBlobs, FreeSpace, MAX_ACCOUNT_BLOB_BYTES,
    MAX_ACCOUNT_BLOBS, MAX_BLOB_LEN, Store,
};
use mimid_server::stream::blobs::BlobSweeper;
use mimid_server::stream::{self, StreamOptions};
use serde_json::{Value, json};

const ALICE: &str = "mimi://a.example/u/alice";
const BOB: &str = "mimi://a.example/u/bob";

/// The expiry fixture's per-account blob count quota.
const MAX_BLOBS: u64 = 3;

/// One hour, the shortest lifetime the config allows.
const LIFETIME_MS: u64 = 3_600_000;

/// Every octet value, then some: an opaque "ciphertext".
fn ciphertext() -> Vec<u8> {
    (0..=255u8).chain(0..=255u8).rev().collect()
}

/// A clock the test sets by hand.
#[derive(Debug)]
struct ManualClock(AtomicU64);

impl ManualClock {
    fn set(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    store: Store,
    base: String,
    clock: Arc<ManualClock>,
    /// The free octets the store's quota share is read from, so no
    /// test depends on the host's disk (bead mimid-hehk.306).
    free: Arc<AtomicU64>,
    alice_id: String,
    alice_token: BearerToken,
    bob_id: String,
    bob_token: BearerToken,
}

async fn fixture() -> Fixture {
    fixture_with(StreamOptions::default()).await
}

/// a.example's stream with `options`, its clock replaced by a manual one
/// starting at 10 000 ms, and a free-space source the test sets.
async fn fixture_with(mut options: StreamOptions) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let free = Arc::new(AtomicU64::new(u64::MAX));
    let store = store.with_free_space(FreeSpace::new({
        let free = Arc::clone(&free);
        move || Ok(free.load(Ordering::SeqCst))
    }));
    let alice_id = store.create_account(&domain(), ALICE, 1).await.unwrap();
    let alice_token = store.issue_token(&alice_id, 2).await.unwrap();
    let bob_id = store.create_account(&domain(), BOB, 3).await.unwrap();
    let bob_token = store.issue_token(&bob_id, 4).await.unwrap();
    let follower = Follower::new(domain(), store.clone(), Arc::new(FixedClock(5)));
    let clock = Arc::new(ManualClock(AtomicU64::new(10_000)));
    options.clock = Arc::clone(&clock) as Arc<dyn Clock>;
    let listener = Listener::bind().await;
    let app = stream::router(
        &BaseUrl::try_from(listener.base.clone()).unwrap(),
        store.clone(),
        Arc::new(hub),
        Arc::new(follower),
        options,
    )
    .unwrap();
    let base = listener.serve(app);
    Fixture {
        dir,
        store,
        base,
        clock,
        free,
        alice_id,
        alice_token,
        bob_id,
        bob_token,
    }
}

impl Fixture {
    async fn alice(&self) -> Live {
        Live::open(&self.base, &self.alice_token.expose_secret()).await
    }

    /// The expiry fixture's sweeper, on the fixture's clock.
    fn sweeper(&self) -> BlobSweeper {
        BlobSweeper::new(
            self.store.clone(),
            Arc::clone(&self.clock) as Arc<dyn Clock>,
            Duration::from_millis(LIFETIME_MS),
        )
    }

    /// The status, headers and body of `/assets/{blob_id}`,
    /// unauthenticated.
    async fn asset(&self, blob_id: &str) -> (u16, reqwest::header::HeaderMap, Vec<u8>) {
        let response = reqwest::get(format!("{}/assets/{blob_id}", self.base))
            .await
            .unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        (status, headers, response.bytes().await.unwrap().to_vec())
    }
}

/// Uploads `data` of `media_type` on `live`: the blob id, the URL and the
/// size the `Ack` gives, or the `Error`'s code.
async fn upload(
    live: &mut Live,
    data: Vec<u8>,
    media_type: Option<&str>,
) -> Result<(String, String, u64), String> {
    match live
        .call(Op::Upload {
            data,
            media_type: media_type.map(str::to_owned),
        })
        .await
    {
        Ok(AckResult::Upload { blob_id, url, size }) => Ok((blob_id, url, size)),
        Ok(other) => panic!("{other:?}"),
        Err(error) => Err(error.code),
    }
}

fn not_found() -> Value {
    json!({"type": "about:blank", "title": "Not Found", "status": 404})
}

#[tokio::test]
async fn an_upload_is_served_back_byte_for_byte() {
    let f = fixture().await;
    let mut alice = f.alice().await;
    let (blob_id, url, size) = upload(&mut alice, ciphertext(), Some("image/png"))
        .await
        .unwrap();
    // 16 random octets, unpadded base64url.
    assert_eq!(blob_id.len(), 22);
    assert!(
        blob_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert_eq!(size, 512);
    assert_eq!(url, format!("{}/assets/{blob_id}", f.base));
    let (status, _, body) = f.asset(&blob_id).await;
    assert_eq!((status, body), (200, ciphertext()));

    // The uploader's blob, with the type it was uploaded as; an upload
    // without a type is application/octet-stream. Another account reads
    // no blob of alice's by account.
    let id = BlobId::parse(&blob_id).unwrap();
    let stored = f.store.blob(&f.alice_id, &id).await.unwrap().unwrap();
    assert_eq!(stored.media_type, "image/png");
    assert_eq!(f.store.blob(&f.bob_id, &id).await.unwrap(), None);
    let (empty, _, size) = upload(&mut alice, Vec::new(), None).await.unwrap();
    assert_eq!(size, 0);
    let empty = BlobId::parse(&empty).unwrap();
    assert_eq!(
        f.store
            .blob(&f.alice_id, &empty)
            .await
            .unwrap()
            .unwrap()
            .media_type,
        "application/octet-stream"
    );
    // Bob's upload is his own.
    let mut bob = Live::open(&f.base, &f.bob_token.expose_secret()).await;
    let (bobs, _, _) = upload(&mut bob, b"x".to_vec(), None).await.unwrap();
    let bobs = BlobId::parse(&bobs).unwrap();
    assert!(f.store.blob(&f.bob_id, &bobs).await.unwrap().is_some());
    assert_eq!(f.store.blob(&f.alice_id, &bobs).await.unwrap(), None);
    f.store.close().await;
}

/// An upload is not held to the stream's request limit but to the frame
/// limit, which leaves room for a blob of [`MAX_BLOB_LEN`]; the store
/// refuses one octet more as `tooLarge`.
#[tokio::test]
async fn an_upload_at_the_cap_is_stored_and_one_past_it_is_too_large() {
    const { assert!(MAX_BLOB_LEN > mimid_live::MAX_REQUEST_BYTES) };
    const { assert!(MAX_BLOB_LEN + 1 < mimid_live::MAX_MESSAGE_BYTES) };
    let f = fixture().await;
    let mut alice = f.alice().await;
    let (_, _, size) = upload(&mut alice, vec![7; MAX_BLOB_LEN], None)
        .await
        .unwrap();
    assert_eq!(size, 16 * 1024 * 1024);
    assert_eq!(
        upload(&mut alice, vec![7; MAX_BLOB_LEN + 1], None).await,
        Err(code::TOO_LARGE.to_owned())
    );
    f.store.close().await;
}

#[tokio::test]
async fn assets_serve_without_auth_and_404_an_unknown_id() {
    let f = fixture().await;
    let mut alice = f.alice().await;
    let (blob_id, _, _) = upload(&mut alice, ciphertext(), None).await.unwrap();
    let (status, headers, body) = f.asset(&blob_id).await;
    assert_eq!(status, 200);
    assert_eq!(body, ciphertext());
    assert_eq!(
        headers.get("content-type").unwrap(),
        "application/octet-stream"
    );
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert!(
        headers
            .keys()
            .all(|name| !name.as_str().starts_with("access-control-")),
        "no CORS headers: {headers:?}"
    );
    for id in [
        "AAECAwQFBgcICQoLDA0ODw",
        "short",
        "AAECAwQFBgcICQoLDA0ODw==",
    ] {
        let (status, headers, body) = f.asset(id).await;
        assert_eq!(status, 404, "{id}");
        assert_eq!(
            headers.get("content-type").unwrap(),
            "application/problem+json"
        );
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), not_found());
    }
    f.store.close().await;
}

/// `ProviderHello` says the server stores and fetches attachments, and
/// states `assetLifetime` only when one is configured
/// (docs/design/binary-live-stream.md §4.2 `assetLifetime`: "absent if the
/// provider states no limit").
#[tokio::test]
async fn the_hello_states_the_asset_lifetime_when_configured() {
    let f = fixture().await;
    let alice = f.alice().await;
    assert!(alice.hello.stores_assets && alice.hello.fetches_assets);
    assert_eq!(alice.hello.asset_lifetime, None);
    let mut options = StreamOptions::default();
    options.asset_lifetime = Some(7_200);
    let f = fixture_with(options).await;
    assert_eq!(f.alice().await.hello.asset_lifetime, Some(7_200));
}

#[tokio::test]
async fn an_expired_blob_is_gone_and_an_unexpired_one_kept() {
    let f = fixture().await;
    let sweeper = f.sweeper();
    let mut alice = f.alice().await;
    f.clock.set(10_000);
    let (old, _, _) = upload(&mut alice, b"old".to_vec(), None).await.unwrap();
    f.clock.set(20_000);
    let (new, _, _) = upload(&mut alice, b"new".to_vec(), None).await.unwrap();
    let blob = |id: &str| {
        let store = f.store.clone();
        let (account, id) = (f.alice_id.clone(), BlobId::parse(id).unwrap());
        async move { store.blob(&account, &id).await.unwrap().map(|b| b.bytes) }
    };

    // One millisecond short of the old blob's lifetime: nothing goes.
    f.clock.set(10_000 + LIFETIME_MS - 1);
    assert_eq!(sweeper.sweep().await.unwrap(), ExpiredBlobs::default());
    assert_eq!(f.asset(&old).await.2, b"old");

    // At its lifetime: the old blob goes, the newer one stays.
    f.clock.set(10_000 + LIFETIME_MS);
    let expired = sweeper.sweep().await.unwrap();
    assert_eq!((expired.count, expired.octets), (1, 3));
    assert_eq!(f.asset(&old).await.0, 404);
    assert_eq!(blob(&old).await, None);
    assert_eq!(f.asset(&new).await.2, b"new");
    assert_eq!(blob(&new).await, Some(b"new".to_vec()));

    // Later still, the newer one too.
    f.clock.set(20_000 + LIFETIME_MS);
    assert_eq!(sweeper.sweep().await.unwrap().count, 1);
    assert_eq!(f.asset(&new).await.0, 404);
    assert_eq!(blob(&new).await, None);
    f.store.close().await;
}

#[tokio::test]
async fn expiry_frees_a_full_account() {
    let mut options = StreamOptions::default();
    options.blob_quota = BlobQuota::new(MAX_BLOB_LEN, 1000, MAX_BLOBS);
    let f = fixture_with(options).await;
    let sweeper = f.sweeper();
    let mut alice = f.alice().await;
    f.clock.set(10_000);
    for _ in 0..MAX_BLOBS {
        upload(&mut alice, Vec::new(), None).await.unwrap();
    }
    assert_eq!(
        upload(&mut alice, Vec::new(), None).await,
        Err("overQuota".to_owned())
    );

    f.clock.set(10_000 + LIFETIME_MS);
    assert_eq!(sweeper.sweep().await.unwrap().count, MAX_BLOBS);
    let (id, _, _) = upload(&mut alice, b"x".to_vec(), None).await.unwrap();
    assert_eq!(f.asset(&id).await.2, b"x");
    f.store.close().await;
}

/// Bead mimid-hehk.306: an account's byte quota is the configured
/// ceiling lowered to its share of the free space, divided among the
/// accounts, and the blob sweep rechecks the share. The configured
/// ceiling wins when it is lower; the count quota is untouched.
///
/// Oracle: free-space figures the test injects, and the shares worked
/// out by hand from them.
#[tokio::test]
async fn the_blob_byte_quota_is_the_accounts_share_of_the_free_space() {
    let f = fixture().await;
    let configured = BlobQuota::default();
    // Before the first sweep the configured ceiling is the whole quota.
    assert_eq!(
        f.store.effective_blob_quota(configured).max_bytes,
        MAX_ACCOUNT_BLOB_BYTES
    );

    // 512 MiB between two accounts: 256 MiB each, under the ceiling.
    f.free.store(MAX_ACCOUNT_BLOB_BYTES, Ordering::SeqCst);
    let sweeper = f.sweeper();
    sweeper.sweep().await.unwrap();
    let quota = f.store.effective_blob_quota(configured);
    assert_eq!(quota.max_bytes, MAX_ACCOUNT_BLOB_BYTES / 2);
    assert_eq!(quota.max_len, MAX_BLOB_LEN);
    assert_eq!(quota.max_count, MAX_ACCOUNT_BLOBS);

    // The disk fills: the next sweep lowers the share.
    f.free.store(MAX_ACCOUNT_BLOB_BYTES / 4, Ordering::SeqCst);
    sweeper.sweep().await.unwrap();
    assert_eq!(
        f.store.effective_blob_quota(configured).max_bytes,
        MAX_ACCOUNT_BLOB_BYTES / 8
    );

    // The configured ceiling wins below the computed share.
    f.free.store(4 * MAX_ACCOUNT_BLOB_BYTES, Ordering::SeqCst);
    sweeper.sweep().await.unwrap();
    assert_eq!(
        f.store.effective_blob_quota(configured).max_bytes,
        MAX_ACCOUNT_BLOB_BYTES
    );
    f.store.close().await;
}

/// Bead mimid-hehk.306: uploads are refused past the share, each
/// account has its own, and a lower configured ceiling still wins.
#[tokio::test]
async fn an_upload_is_held_to_the_free_space_share() {
    let mut options = StreamOptions::default();
    options.blob_quota = BlobQuota::new(MAX_BLOB_LEN, 5_000, 100);
    let configured = options.blob_quota;
    let f = fixture_with(options).await;
    // Two accounts, 6 000 octets free: 3 000 each.
    f.free.store(6_000, Ordering::SeqCst);
    let sweeper = f.sweeper();
    sweeper.sweep().await.unwrap();
    assert_eq!(f.store.effective_blob_quota(configured).max_bytes, 3_000);

    let mut alice = f.alice().await;
    upload(&mut alice, vec![0; 3_000], None).await.unwrap();
    assert_eq!(
        upload(&mut alice, vec![0; 1], None).await,
        Err("overQuota".to_owned())
    );
    // Bob's quota is his own.
    let mut bob = Live::open(&f.base, &f.bob_token.expose_secret()).await;
    upload(&mut bob, vec![0; 3_000], None).await.unwrap();
    assert_eq!(
        upload(&mut bob, vec![0; 1], None).await,
        Err("overQuota".to_owned())
    );

    // 12 000 between two is 6 000 each, but the configured 5 000 wins.
    f.free.store(12_000, Ordering::SeqCst);
    sweeper.sweep().await.unwrap();
    assert_eq!(f.store.effective_blob_quota(configured).max_bytes, 5_000);
    upload(&mut alice, vec![0; 2_000], None).await.unwrap();
    assert_eq!(
        upload(&mut alice, vec![0; 1], None).await,
        Err("overQuota".to_owned())
    );
    f.store.close().await;
}

/// Bead mimid-hehk.306: no accounts means no division by zero, and a
/// free-space reading that fails closes the byte quota (fail closed).
#[tokio::test]
async fn no_accounts_do_not_divide_the_free_space_by_zero() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_without_fsync(&dir.path().join("mimid.sqlite"), &domain())
        .await
        .unwrap();
    let configured = BlobQuota::new(MAX_BLOB_LEN, 500, 7);
    let store = store.with_free_space(FreeSpace::new(|| Ok(1_000)));
    // The one divisor: no account, so the configured ceiling applies.
    assert_eq!(store.recheck_blob_quota().await.unwrap(), 1_000);
    assert_eq!(store.effective_blob_quota(configured), configured);

    let store = store.with_free_space(FreeSpace::new(|| Err(std::io::Error::other("statvfs"))));
    assert_eq!(store.recheck_blob_quota().await.unwrap(), 0);
    let quota = store.effective_blob_quota(configured);
    assert_eq!((quota.max_bytes, quota.max_count), (0, 7));
    store.close().await;
}

#[tokio::test]
async fn a_sweep_logs_counts_not_blobs() {
    let logs = capture_logs();
    let f = fixture().await;
    let sweeper = f.sweeper();
    let mut alice = f.alice().await;
    f.clock.set(10_000);
    let mut ids = Vec::new();
    for body in [b"a".to_vec(), b"bc".to_vec()] {
        ids.push(upload(&mut alice, body, None).await.unwrap().0);
    }
    f.clock.set(10_000 + LIFETIME_MS);
    assert_eq!(sweeper.sweep().await.unwrap().count, 2);
    let text = logs.contents();
    let sweep_lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("blob_sweep") || line.contains("expired blobs"))
        .collect();
    assert!(
        sweep_lines
            .iter()
            .any(|line| line.contains("count=2") && line.contains("octets=3")),
        "{text}"
    );
    // One event for the sweep: none names a blob.
    for line in &sweep_lines {
        for id in &ids {
            assert!(!line.contains(id.as_str()), "{line}");
        }
    }
    f.store.close().await;
}

impl Fixture {
    /// The path of blob `blob_id`'s file.
    fn blob_file(&self, blob_id: &str) -> std::path::PathBuf {
        self.dir.path().join(BLOBS_DIR).join(blob_id)
    }
}

/// A blob of [`MAX_BLOB_LEN`] octets is streamed from its file (bead
/// mimid-1wgh.14.8) and arrives whole, with the Content-Length a body
/// read into memory had. Oracle: the octets as stored, a pattern that
/// differs from chunk to chunk.
#[tokio::test]
async fn the_asset_server_streams_a_blob_of_the_largest_size() {
    let f = fixture().await;
    let octets: Vec<u8> = (0..MAX_BLOB_LEN)
        .map(|i| u8::try_from(i * 31 % 251).unwrap())
        .collect();
    let id = f
        .store
        .insert_blob(
            &f.alice_id,
            "application/octet-stream",
            &octets,
            10_000,
            BlobQuota::default(),
        )
        .await
        .unwrap();
    let (status, headers, body) = f.asset(id.as_str()).await;
    assert_eq!(status, 200);
    assert_eq!(
        headers.get("content-length").unwrap(),
        &MAX_BLOB_LEN.to_string()
    );
    assert_eq!(
        headers.get("content-type").unwrap(),
        "application/octet-stream"
    );
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(body.len(), MAX_BLOB_LEN);
    assert!(
        body == octets,
        "the streamed octets differ from the stored ones"
    );
    f.store.close().await;
}

/// A blob whose file is gone (deleted by hand here) is 404 with the
/// problem body, as an unknown id: never a server failure.
#[tokio::test]
async fn a_blob_whose_file_is_gone_is_404_not_500() {
    let f = fixture().await;
    let mut alice = f.alice().await;
    let (blob_id, _, _) = upload(&mut alice, ciphertext(), None).await.unwrap();
    std::fs::remove_file(f.blob_file(&blob_id)).unwrap();
    let (status, headers, body) = f.asset(&blob_id).await;
    assert_eq!(status, 404);
    assert_eq!(
        headers.get("content-type").unwrap(),
        "application/problem+json"
    );
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), not_found());
    let id = BlobId::parse(&blob_id).unwrap();
    assert_eq!(f.store.asset(&id).await.unwrap(), None);
    f.store.close().await;
}

/// No request path reaches a file outside the blobs directory, nor a
/// file in it that no row names (a crash between the file and the row):
/// every one is 404.
#[tokio::test]
async fn hostile_asset_ids_and_files_without_rows_are_404() {
    let f = fixture().await;
    // A file named like a blob, with no row, and its temporary name.
    let orphan = "AAECAwQFBgcICQoLDA0ODw";
    std::fs::write(f.blob_file(orphan), b"no row").unwrap();
    std::fs::write(f.blob_file(&format!(".{orphan}.tmp")), b"half").unwrap();
    for id in [
        orphan,
        ".AAECAwQFBgcICQoLDA0ODw.tmp",
        "..%2Fmimid.sqlite",
        "..%2F..%2F..%2Fetc%2Fpasswd",
        "%2e%2e",
        "......................",
        "mimid.sqlite",
    ] {
        // Some never reach the handler: the client or the router takes
        // the dot segments out, and the router's own 404 has no body.
        let (status, _, body) = f.asset(id).await;
        assert_eq!(status, 404, "{id}");
        assert!(
            body.is_empty() || serde_json::from_slice::<Value>(&body).unwrap() == not_found(),
            "{id}: {body:?}"
        );
    }
    f.store.close().await;
}
