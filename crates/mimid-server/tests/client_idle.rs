//! Idle Client records are unbound (docs/design/binary-live-stream.md
//! §10; clean-room finding C6;
//! `mimid_server::client_idle`), and expired KeyPackages deleted (bead
//! mimid-hehk.312), with an idle period of two days on a clock the test
//! moves, as the live stream's Client and KeyPackage operations show
//! them.

#![allow(
    clippy::result_large_err,
    reason = "a refused request is the live stream's ErrorMessage, read at once"
)]

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
mod common;
#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/key_packages.rs"]
mod key_packages;

#[allow(dead_code, reason = "each test binary uses part of the helpers")]
#[path = "common/live.rs"]
mod live;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::{domain, open_hub};
use live::{Listener, Live, Op};
use mimi_mls::tls_codec::{Deserialize, VLBytes};
use mimid_live::AckResult;
use mimid_server::client_idle::IdleClientSweeper;
use mimid_server::config::BaseUrl;
use mimid_server::follower::Follower;
use mimid_server::follower::key_packages::KeyPackages;
use mimid_server::follower::relay::LocalUser;
use mimid_server::hub::Clock;
use mimid_server::store::Store;
use mimid_server::stream::{self, StreamOptions};
use tokio::sync::Mutex;

use key_packages::{DAY, client, key_package, now_ms};

const ALICE: &str = "mimi://a.example/u/alice";
const PERIOD: Duration = Duration::from_secs(2 * DAY);
/// The account's maxKeyPackages.
const MAX_KEY_PACKAGES: u64 = 3;

/// A clock the test sets.
struct MovingClock(AtomicU64);

impl Clock for MovingClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    live: Mutex<Live>,
    /// The stream's base URL and alice's token, for more connections.
    base: String,
    token: String,
    key_packages: Arc<KeyPackages>,
    clock: Arc<MovingClock>,
    store: Store,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let (store, hub) = open_hub(&dir.path().join("mimid.sqlite")).await;
    let account = store.create_account(&domain(), ALICE, 1).await.unwrap();
    let token = store.issue_token(&account, 2).await.unwrap();
    let clock = Arc::new(MovingClock(AtomicU64::new(now_ms())));
    let key_packages = Arc::new(KeyPackages::new(
        store.clone(),
        domain(),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let follower = Follower::new(
        domain(),
        store.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .with_key_packages(Arc::clone(&key_packages));
    let listener = Listener::bind().await;
    let mut options = StreamOptions::default();
    options.max_key_packages = MAX_KEY_PACKAGES;
    let app = stream::router(
        &BaseUrl::try_from(listener.base.clone()).unwrap(),
        store.clone(),
        Arc::new(hub),
        Arc::new(follower),
        options,
    )
    .unwrap();
    let base = listener.serve(app);
    let token = token.expose_secret().to_owned();
    let live = Mutex::new(Live::open(&base, &token).await);
    Fixture {
        _dir: dir,
        live,
        base,
        token,
        key_packages,
        clock,
        store,
    }
}

impl Fixture {
    /// Uploads a KeyPackage of a new client whose KeyPackages live
    /// `lifetime` seconds; returns the client's Client record id and its
    /// signature key.
    async fn new_client(&self, lifetime: u64) -> (String, Vec<u8>) {
        let device = client(ALICE, lifetime, &[]);
        let bytes = key_package(&device, false);
        let before = self.client_ids().await;
        let published = self
            .live
            .lock()
            .await
            .ok(Op::PublishKeyPackage {
                key_package: bytes,
                last_resort: None,
            })
            .await;
        assert!(
            matches!(published, AckResult::PublishKeyPackage { .. }),
            "{published:?}"
        );
        let (_, after) = self.clients().await;
        let (id, encoded) = after
            .into_iter()
            .find(|(id, _)| !before.contains(id))
            .expect("a new Client record");
        // The signature key is the TLS-encoded SignaturePublicKey,
        // opaque<V>.
        let key = VLBytes::tls_deserialize_exact(&encoded[..])
            .unwrap()
            .as_slice()
            .to_vec();
        (id, key)
    }

    /// The Client state and each record's id and signature key.
    async fn clients(&self) -> (String, Vec<(String, Vec<u8>)>) {
        match self.live.lock().await.ok(Op::ListClients).await {
            AckResult::ListClients { state, clients } => (
                state,
                clients
                    .into_iter()
                    .map(|c| (c.client_id, c.signature_key))
                    .collect(),
            ),
            other => panic!("{other:?}"),
        }
    }

    async fn client_ids(&self) -> Vec<String> {
        self.clients()
            .await
            .1
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    }

    fn advance(&self, seconds: u64) {
        self.clock.0.fetch_add(seconds * 1000, Ordering::SeqCst);
    }

    async fn sweep(&self) -> u64 {
        IdleClientSweeper::new(Arc::clone(&self.key_packages), Some(PERIOD))
            .sweep()
            .await
            .unwrap()
    }

    /// Publishes a KeyPackage of `device`; the answer.
    async fn publish(
        &self,
        device: &mls_rs::Client<impl mls_rs::client_builder::MlsConfig>,
    ) -> Result<AckResult, mimid_live::ErrorMessage> {
        self.live
            .lock()
            .await
            .call(Op::PublishKeyPackage {
                key_package: key_package(device, false),
                last_resort: None,
            })
            .await
    }

    /// The refs `ListKeyPackages` names.
    async fn listed(&self) -> Vec<Vec<u8>> {
        match self.live.lock().await.ok(Op::ListKeyPackages).await {
            AckResult::ListKeyPackages { key_packages, .. } => key_packages
                .into_iter()
                .map(|k| k.key_package_ref)
                .collect(),
            other => panic!("{other:?}"),
        }
    }

    /// The refs of every `key_package` row of alice's, expired or not.
    async fn stored(&self) -> Vec<Vec<u8>> {
        self.store
            .key_packages_of_user(ALICE)
            .await
            .unwrap()
            .into_iter()
            .map(|k| k.reference)
            .collect()
    }
}

/// A client is unbound only once it has had no unexpired KeyPackage and
/// no activity for the period; the Client state then moves.
#[tokio::test]
async fn idle_clients_are_unbound_and_listed_as_destroyed() {
    let f = fixture().await;
    // `short`'s KeyPackage expires after a day, `long`'s after ten.
    let (short, _) = f.new_client(DAY).await;
    let (long, _) = f.new_client(10 * DAY).await;
    // `active`'s KeyPackage expires after a day too, but it acts later.
    let (active, active_key) = f.new_client(DAY).await;
    let (state, _) = f.clients().await;
    assert_eq!(f.sweep().await, 0, "nothing is idle yet");

    // Two and a half days on: short's KeyPackage expired a day and a half
    // ago, and its upload was two and a half days ago, but the period is
    // two days.
    // The sweep deletes short's expired KeyPackage, which still counts
    // as a KeyPackage record in the period (bead mimid-hehk.312).
    f.advance(2 * DAY + DAY / 2);
    assert_eq!(f.sweep().await, 0, "short has not been idle for the period");
    // `active` acts now (a GroupInfo/fetch or an accepted Commit).
    f.key_packages
        .record_activity(
            &LocalUser::authenticated(&domain(), ALICE).unwrap(),
            &active_key,
        )
        .await
        .unwrap();

    // Three and a half days on: short's KeyPackage expired more than two
    // days ago and it did nothing since; long's KeyPackage is unexpired;
    // active acted a day ago.
    f.advance(DAY);
    assert_eq!(f.sweep().await, 1);
    let mut left = f.client_ids().await;
    left.sort();
    let mut expected = vec![long.clone(), active.clone()];
    expected.sort();
    assert_eq!(left, expected);
    assert!(!left.contains(&short));
    assert_ne!(f.clients().await.0, state, "the unbinding moves the state");

    // Two more days without activity: active goes too; long stays while
    // its KeyPackage lives.
    f.advance(2 * DAY);
    assert_eq!(f.sweep().await, 1);
    assert_eq!(f.client_ids().await, vec![long.clone()]);
    // Ten days after its upload, long's KeyPackage expires; two days
    // later it is idle too.
    f.advance(5 * DAY);
    assert_eq!(
        f.sweep().await,
        0,
        "long's KeyPackage expired under two days ago"
    );
    f.advance(2 * DAY);
    assert_eq!(f.sweep().await, 1);
    assert!(f.client_ids().await.is_empty());
}

/// A `PublishKeyPackage` is activity even when the KeyPackage is gone:
/// a client whose owner destroyed its only KeyPackage stays bound for the
/// period after the upload.
#[tokio::test]
async fn an_upload_is_activity() {
    let f = fixture().await;
    let (id, _) = f.new_client(10 * DAY).await;
    let mut live = f.live.lock().await;
    let refs = match live.ok(Op::ListKeyPackages).await {
        AckResult::ListKeyPackages { key_packages, .. } => key_packages
            .into_iter()
            .map(|k| k.key_package_ref)
            .collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };
    for key_package_ref in refs {
        live.ok(Op::DestroyKeyPackage { key_package_ref }).await;
    }
    drop(live);
    f.advance(DAY + DAY / 2);
    assert_eq!(f.sweep().await, 0, "the upload was within the period");
    assert_eq!(f.client_ids().await, vec![id]);
    f.advance(DAY);
    assert_eq!(f.sweep().await, 1);
    assert!(f.client_ids().await.is_empty());
}

/// docs/design/binary-live-stream.md §7, the Client bullet (bead
/// mimid-1wgh.177.1.40.4): a key the provider unbinds by itself for
/// being idle (§10) reaches a subscribed connection of the account as a
/// `Changed` naming Client, and its expired KeyPackage going with it as
/// one naming KeyPackage, with nothing asked on that connection. The
/// watcher subscribes after the upload; the wait has no deadline, so a
/// provider that sends no notice hangs the test.
#[tokio::test]
async fn an_idle_unbinding_is_pushed() {
    let f = fixture().await;
    f.new_client(DAY).await;
    f.advance(3 * DAY + DAY / 2);
    let mut watcher = Live::open(&f.base, &f.token).await;
    watcher.subscribe(None).await;
    assert_eq!(f.sweep().await, 1);
    watcher.changed_all(&["Client", "KeyPackage"]).await;
}

/// Bead mimid-hehk.312: an account whose KeyPackages all expired
/// unclaimed is not held at maxKeyPackages by them. They leave the list
/// at once, so its client sees it has none, and the next publish deletes
/// them and is not overQuota.
#[tokio::test]
async fn expired_key_packages_free_the_quota_and_leave_the_list() {
    let f = fixture().await;
    let old = client(ALICE, DAY, &[]);
    for _ in 0..MAX_KEY_PACKAGES {
        f.publish(&old).await.unwrap();
    }
    let refused = f.publish(&old).await.unwrap_err();
    assert_eq!(refused.code, "overQuota", "the quota is full");
    assert_eq!(f.stored().await.len(), 3);

    f.advance(DAY + DAY / 2);
    assert!(f.listed().await.is_empty(), "expired ones are not listed");
    let new = client(ALICE, 10 * DAY, &[]);
    let mut published = Vec::new();
    for _ in 0..MAX_KEY_PACKAGES {
        match f.publish(&new).await {
            Ok(AckResult::PublishKeyPackage {
                key_package_ref, ..
            }) => published.push(key_package_ref),
            other => panic!("{other:?}"),
        }
    }
    published.sort();
    let mut listed = f.listed().await;
    listed.sort();
    assert_eq!(listed, published);
    let mut stored = f.stored().await;
    stored.sort();
    assert_eq!(stored, published, "the expired rows are deleted");
}

/// Bead mimid-hehk.312: the sweep deletes expired KeyPackages with no
/// publish to prompt it, even with no idle period, and a subscribed
/// connection is told KeyPackage changed, so its client tops up. The
/// wait has no deadline, so a provider that sends no notice hangs the
/// test.
#[tokio::test]
async fn the_sweep_deletes_expired_key_packages_and_tells_the_account() {
    let f = fixture().await;
    let (id, _) = f.new_client(DAY).await;
    f.new_client(10 * DAY).await;
    assert_eq!(f.stored().await.len(), 2);
    f.advance(DAY + DAY / 2);
    let mut watcher = Live::open(&f.base, &f.token).await;
    watcher.subscribe(None).await;
    let unbound = IdleClientSweeper::new(Arc::clone(&f.key_packages), None)
        .sweep()
        .await
        .unwrap();
    assert_eq!(unbound, 0);
    watcher.changed_all(&["KeyPackage"]).await;
    assert_eq!(f.stored().await.len(), 1, "only the unexpired one is left");
    assert!(f.client_ids().await.contains(&id));
}
