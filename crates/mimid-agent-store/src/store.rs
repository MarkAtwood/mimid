//! [`Store`]: the agent, its records, their file, the blob store and the
//! change feed.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use mimid_agent_core::{Agent, Receipt};
use tokio::sync::{Mutex as AsyncMutex, Notify, broadcast};

use crate::action::ForgottenRoom;
use crate::blobs::{BlobInfo, BlobStore};
use crate::change::Change;
use crate::db::{Database, FileError, Prepared};
use crate::feed::{Feed, Stale, TooOld};
use crate::record::{Key, RoomStatus};
use crate::state::State;
use crate::sync::InvitePolicy;

/// How many wake-ups the feed's broadcast holds for a slow subscriber;
/// one that lags reads the log anyway ([`Store::changes_since`]).
const FEED_WAKEUPS: usize = 64;

/// A front end's part in [`Store::save`]. Every save runs every registered
/// front end's [`Frontend::before_save`] ([`Store::add_frontend`]),
/// whoever asked for the save, with the changes the save publishes: the
/// front end shows them, and brings what it keeps in the records (its
/// `ext`) up to date, before the records are written. So the records
/// saved always carry each front end's current `ext`, and a record made
/// by another front end or by a sync is saved with what this front end
/// keeps of it.
pub trait Frontend: Send + Sync {
    /// Shows `changes` ([`Change`]; the records are read from
    /// [`Store::state`]) and brings this front end's `ext` in `store`'s
    /// records up to date. It runs with no lock of the store held but the
    /// one that keeps saves one at a time; it must not call
    /// [`Store::save`] or take the agent.
    ///
    /// # Errors
    ///
    /// Why it could not, with its sources; the save then writes nothing.
    /// The changes are not handed to it again. A front end's failure is
    /// kept whole in [`FileError::Frontend`], so a local report or log
    /// shows the reason beneath the outer error (bead mimid-hehk.354);
    /// text sent to a peer or the hub must not use it.
    ///
    /// A save whose future is dropped part way publishes nothing and
    /// hands the same changes again at the next save (bead
    /// mimid-hehk.21), so a front end's part must come out the same when
    /// run twice on them.
    fn before_save<'a>(
        &'a self,
        store: &'a Store,
        changes: &'a [Change],
    ) -> Pin<Box<dyn Future<Output = Result<(), crate::FrontendError>> + Send + 'a>>;

    /// The blob ids this front end's `ext` in `state` names, which the
    /// blob store must keep ([`Store::blobs_in_use`]) and the user may
    /// read ([`Store::may_read_blob`]). So a front end keeps in `ext` only
    /// an id that [`Store::may_read_blob`] allowed when it was written
    /// (bead mimid-hehk.67). None by default.
    ///
    /// Called with the store's state lock held, so read `state` and
    /// nothing else: a call back into the [`Store`] deadlocks. It used
    /// to be given a copy of the records, until the copy turned out to
    /// cost more than the work it saved a wait for (bead
    /// mimid-hehk.260.1).
    fn named_blobs(&self, state: &State) -> BTreeSet<String> {
        let _ = state;
        BTreeSet::new()
    }
}

/// What [`Store::save_acknowledging`] takes from the store before its
/// first await: the changes it publishes and the blobs a write that
/// succeeds lets go of. Dropped with either still in it, as when the
/// save's future is dropped part way (an HTTP request whose client went
/// away, a front-end connection that closed; bead mimid-hehk.21), it
/// puts them back for the next save, the changes before any recorded
/// since, so none is lost from the feed.
struct Taken<'a> {
    store: &'a Store,
    changes: Vec<Change>,
    unsaved: Vec<crate::blobs::Held>,
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        if !self.changes.is_empty() {
            self.store.feed().untake(std::mem::take(&mut self.changes));
        }
        lock(&self.store.unsaved).extend(std::mem::take(&mut self.unsaved));
    }
}

/// One user's plaintext store: the agent it consumes, the records of what
/// the agent received ([`State`]), the database they are kept in
/// ([`Store::open_database`], [`crate::db`]), the blob store of
/// attachment content, and the change feed ([`crate::feed`]).
/// [`Store::sync`] is the agent's only journal consumer: no front end,
/// and nothing else that holds the agent ([`Store::agent`]), calls
/// `Agent::receive`, `Agent::acknowledge` or `Agent::acknowledge_in`,
/// since the tombstones of
/// deleted messages and rooms count on it.
///
/// The records and the agent's state share one database: what a round
/// of [`Store::sync`] stores and the agent's acknowledgement of it commit
/// in one transaction ([`crate::db`]).
///
/// Several front ends share one store (`Arc<Store>`): each registers
/// itself ([`Store::add_frontend`]), calls the write methods
/// ([`crate::action`]) and saves; each save publishes what changed to all
/// of them ([`Frontend::before_save`], [`Store::subscribe`]).
///
/// Lock order: the sync lock ([`Store::sync`] only), then the agent
/// lock, then the self-state turn (`Store::self_state_turn`), then the
/// state lock. The state lock is a `std::sync::Mutex`,
/// never held across an await (docs/design/agent-frontends.md §2); the
/// feed's lock is taken last and alone. The invite policy's lock ([`Store::invite_policy`]) is outside
/// that order: it is taken and dropped in one expression, holds no other
/// lock while it is held, and is never held across an await, so it
/// orders against nothing. Anything added beside it must keep that, as
/// the Consent cache's lock does ([`Store::consents`]).
pub struct Store {
    /// Held through each [`Store::sync`], which lets go of the agent
    /// between its steps to ask the provider (bead mimid-1wgh.177.1.40,
    /// invariant I5), so syncs are one at a time. Taken before the agent.
    pub(crate) sync_lock: AsyncMutex<()>,
    pub(crate) agent: Arc<AsyncMutex<Agent>>,
    pub(crate) user: String,
    /// The user the agent was opened for (`Agent::tenant`), whose rows
    /// of the database every query of the store's names
    /// (docs/design/multi-user-agent.md §3). A store is had only from an
    /// agent, so only for a [`mimid_agent_core::Tenant`].
    tenant: mimid_agent_core::Tenant,
    /// Which pending invites a sync joins: the `invites` setting, which
    /// the daemon's configuration reload may change while it runs
    /// (docs/design/agent-frontends.md §7.38).
    invites: Mutex<InvitePolicy>,
    pub(crate) blobs: Arc<OnceLock<BlobStore>>,
    /// The agent's database ([`Agent::database_path`]), where
    /// [`Store::open_database`] keeps the records.
    database: PathBuf,
    /// [`Store::backlog`]'s reader, which needs no hold of the agent.
    backlog: mimid_agent_core::backlog::BacklogReader,
    state: Arc<Mutex<State>>,
    /// The self-state registers (crate::self_state), loaded with the
    /// records and written by the save that writes them.
    self_state: Mutex<crate::self_state::merge::SelfStateTable>,
    /// What each active room's leaves were read at
    /// (`crate::sync::leaves::ReadAt`: its epoch and epoch
    /// authenticator, the agent's binding generation and `did_webvh` code
    /// points) when the people's DIDs and the Client records were last set
    /// from them; a change of any sets them again.
    pub(crate) did_epochs: Mutex<BTreeMap<String, crate::sync::leaves::ReadAt>>,
    /// Each active room's leaves at the epoch they were read
    /// ([`crate::sync::leaves`]).
    pub(crate) leaf_cache: Mutex<crate::sync::leaves::LeafCache>,
    keys: Mutex<ulid::Generator>,
    /// The database, once opened.
    file: Arc<Mutex<Option<Database>>>,
    /// Held through each save, so saves are one at a time.
    save_lock: AsyncMutex<()>,
    /// [`Store::self_state_turn`]'s lock.
    self_state_turn: Mutex<()>,
    /// The front ends whose `ext` each save brings up to date.
    frontends: Arc<Mutex<Vec<Arc<dyn Frontend>>>>,
    /// The changes not yet published, and the log of those that were.
    feed: Mutex<Feed>,
    /// Wakes the subscribers with the last sequence number published.
    published: broadcast::Sender<u64>,
    /// Wakes whatever runs [`Store::sync`] ([`Store::sync_wanted`]).
    wake: Arc<Notify>,
    /// The last round a runner's sync loop finished
    /// ([`Store::sync_rounds`]).
    pub(crate) rounds: tokio::sync::watch::Sender<crate::runner::SyncRound>,
    /// The agent's live stream wake-up ([`Store::stream_wake`]).
    stream_wake: Arc<Notify>,
    /// The agent's requests that need no agent ([`Store::provider`]).
    provider: mimid_agent_core::ProviderHandle,
    /// The account's Consent records as last listed, with the number of
    /// the list they came from ([`Store::consents`]).
    pub(crate) consents: Mutex<(u64, Option<Vec<mimid_agent_core::ConsentRecord>>)>,
    /// The number the next Consent list gets, so an older list that
    /// answers last does not replace a newer one in the cache.
    pub(crate) consent_lists: std::sync::atomic::AtomicU64,
    /// Whether the last KeyPackage top-up ended short of its target
    /// ([`Store::top_up_key_packages`]), so the next one lists again.
    pub(crate) key_packages_short: std::sync::atomic::AtomicBool,
    /// How many reachability notices this store has made since it
    /// opened: the next one's ordinal, which with its millisecond keys it
    /// ([`crate::reachability::reachability_notice_ref`]; bead
    /// mimid-7n7n.32).
    pub(crate) reachability_notices: std::sync::atomic::AtomicU64,
    /// Rooms deleted here whose blobs go after the next save that writes.
    forgotten: Mutex<Vec<ForgottenRoom>>,
    /// The blobs [`Store::sync`] fetched that no record in memory names
    /// yet, held as in use ([`Store::blobs_in_use`]; bead mimid-hehk.66).
    pub(crate) fetched: Mutex<Vec<crate::blobs::Held>>,
    /// Those of [`Store::fetched`] whose records are in memory now
    /// ([`Store::fetched_recorded`]), held until a save writes them.
    unsaved: Mutex<Vec<crate::blobs::Held>>,
    /// The blobs this user uploaded, each with when it last did
    /// ([`Store::record_upload`]), which [`Store::may_read_blob`] lets
    /// this user read for [`crate::blobs::MIN_UNREFERENCED_AGE`] (bead
    /// mimid-hehk.67). Kept in the user's `uploads` rows and loaded when
    /// the database opens, so a restart counts them against the user's
    /// share too (bead mimid-hehk.323).
    uploads: Arc<Mutex<BTreeMap<String, std::time::SystemTime>>>,
    /// Held across one upload ([`Store::put_blob_at`]), so the user's
    /// uploads are counted against their share one at a time.
    upload_turn: Arc<Mutex<()>>,
    /// The fetched-ciphertext and earlier-upload indexes (bead
    /// mimid-1wgh.177.1.45), in memory beside their database rows.
    pub(crate) reuse: Arc<Mutex<crate::reuse::Reuse>>,
    /// This user's share of the blob directory's quota of unreferenced
    /// blobs while the store holds a blob store ([`BlobStore::share`];
    /// bead mimid-hehk.292).
    blob_share: OnceLock<crate::blobs::Share>,
    /// The blobs messages no longer name (deleted at their expiry or
    /// here, retracted), each set with the time a blob must not have been
    /// stored again since, which go after the next save that writes
    /// (`Store::drop_blobs`).
    dropped_blobs: Mutex<Vec<(BTreeSet<String>, std::time::SystemTime)>>,
    /// Wakes whatever waits for the next expiry
    /// ([`Store::expiry_wanted`]).
    pub(crate) expiry_wake: Arc<Notify>,
    /// Whether edits and retractions go with Room/send `silent`
    /// ([`Store::set_silent_edits`]).
    silent_edits: std::sync::atomic::AtomicBool,
    /// Whether user actions queue self-state ops
    /// ([`Store::self_room_live`]).
    pub(crate) self_room_live: std::sync::atomic::AtomicBool,
    /// Whether a snapshot came in the self room since the last Commit
    /// there in this sync round ([`crate::self_state::snapshot`]).
    pub(crate) snapshot_seen: std::sync::atomic::AtomicBool,
    /// Other devices' snapshot series in progress, judged as a whole
    /// ([`crate::self_state::snapshot::series`]).
    pub(crate) snapshot_series:
        std::sync::Mutex<crate::self_state::snapshot::series::SnapshotSeries>,
    /// Whether sending into the self room was paused when last checked
    /// ([`crate::self_state::own_leaves`]; decision mimid-1wgh.249 A).
    pub(crate) self_room_send_paused: std::sync::atomic::AtomicBool,
    /// The longest a snapshot waits, in milliseconds
    /// ([`Store::set_snapshot_jitter`]).
    pub(crate) snapshot_jitter_ms: std::sync::atomic::AtomicU64,
    /// The octets of `SelfState` a snapshot message carries at most, `0`
    /// for the provider's ([`Store::set_snapshot_budget`]).
    pub(crate) snapshot_budget_override: std::sync::atomic::AtomicUsize,
    /// Whether read positions are shared through the self room
    /// ([`Store::set_share_reads`]).
    pub(crate) share_reads: std::sync::atomic::AtomicBool,
    /// How long held reads wait after the last read, in milliseconds
    /// ([`Store::set_read_sync_delay`]).
    pub(crate) read_sync_delay_ms: std::sync::atomic::AtomicU64,
    /// How long held reads wait at most after the first of them, in
    /// milliseconds ([`Store::set_read_sync_max_delay`]).
    pub(crate) read_sync_max_delay_ms: std::sync::atomic::AtomicU64,
    /// The stop signal of the [`crate::runner::Runner`] last started over the
    /// store ([`Store::watch_stop`]).
    stop: Mutex<Option<tokio::sync::watch::Receiver<bool>>>,
    /// Attachment links, once the daemon has an HTTP listener to serve
    /// them ([`Store::set_attachment_links`]).
    links: OnceLock<crate::links::AttachmentLinks>,
    /// The daemon's operator commands, when this store is a user's of an
    /// agent of its users table (bead mimid-9pkw). `None` in an
    /// embedder's store.
    operator: OnceLock<Arc<dyn crate::operator::Operator>>,
    /// The user's long-lived connections, across front ends
    /// ([`Store::connections`]; bead mimid-vc8m.10).
    connections: crate::connections::Connections,
    /// The user's blob downloads in flight through the agent's HTTP
    /// front end, at most the limit [`Store::with_download_limit`] gives
    /// (bead mimid-hehk.311). Unbounded until one is given: a store is
    /// not an HTTP server's by itself.
    downloads: Arc<tokio::sync::Semaphore>,
    /// The state directory's lock ([`Agent::state_lock`]). Last, so it is
    /// dropped after the store's own database connection (`file`): the
    /// lock goes only when nothing here has the database open
    /// (docs/design/purple-mimi.md §6.2).
    state_lock: Arc<mimid_agent_core::StateLock>,
    /// This run's boot id ([`Store::boot`]).
    boot: crate::feed::Boot,
    /// The database file's write gate (`mimid_agent_core::write_gate`):
    /// a save waits for its turn here, without blocking the thread,
    /// before it takes `file`.
    gate: Arc<mimid_agent_core::write_gate::WriteGate>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// The store's blob state, cloned so a blocking task can use it without
/// borrowing the store: a future a front end holds must be `'static` when
/// it goes to [`tokio::task::spawn_blocking`]. Every field is shared with
/// the store, so the task takes the same locks and writes the same
/// records.
#[derive(Clone)]
pub(crate) struct StoreIo {
    pub(crate) blobs: Arc<OnceLock<BlobStore>>,
    /// Serializes one user's uploads through quota admission, as
    /// [`Store::put_blob_at`] does on the caller's thread.
    upload_turn: Arc<Mutex<()>>,
    /// The user's uploads, each with when it last happened, as loaded
    /// from the user's `uploads` rows and recorded since
    /// ([`Store::record_upload`]).
    uploads: Arc<Mutex<BTreeMap<String, std::time::SystemTime>>>,
    /// The database's write gate, taken before `file` when an upload is
    /// recorded, as [`Store::write`] takes it.
    pub(crate) gate: Arc<mimid_agent_core::write_gate::WriteGate>,
    state: Arc<Mutex<State>>,
    frontends: Arc<Mutex<Vec<Arc<dyn Frontend>>>>,
    pub(crate) file: Arc<Mutex<Option<Database>>>,
    /// The fetched-ciphertext and earlier-upload indexes (bead
    /// mimid-1wgh.177.1.45).
    pub(crate) reuse: Arc<Mutex<crate::reuse::Reuse>>,
}

impl StoreIo {
    /// The blob store, once the store has one.
    pub(crate) fn blobs(&self) -> Option<&BlobStore> {
        self.blobs.get()
    }

    /// [`Store::may_read_blob`], under the same locks.
    pub(crate) fn may_read_blob(&self, id: &str) -> bool {
        let now = std::time::SystemTime::now();
        let uploaded = lock(self.uploads.as_ref())
            .get(id)
            .is_some_and(|at| now < *at + crate::blobs::MIN_UNREFERENCED_AGE);
        uploaded || self.own_blobs().contains(id)
    }

    /// [`Store::blobs_in_use`], under the same locks.
    pub(crate) fn blobs_in_use(&self) -> Result<BTreeSet<String>, FileError> {
        let mut ids = self.blobs.get().map(BlobStore::held).unwrap_or_default();
        ids.extend(self.own_blobs());
        let others = lock(self.file.as_ref())
            .as_ref()
            .map(Database::blobs_of_others)
            .transpose()?;
        ids.extend(others.into_iter().flatten());
        Ok(ids)
    }

    /// [`Store::put_blob_at`].
    pub(crate) fn put_blob_at(
        &self,
        content: &[u8],
        now: std::time::SystemTime,
    ) -> Result<BlobInfo, crate::api::BlobAccessError> {
        let blobs = self
            .blobs
            .get()
            .ok_or(crate::api::BlobAccessError::NoBlobStore)?;
        // Only uploads take it, and a panic under it leaves nothing half
        // changed: the record is made after the write.
        let _turn = lock(self.upload_turn.as_ref());
        let in_use = self
            .blobs_in_use()
            .map_err(crate::api::BlobAccessError::InUse)?;
        let own: BTreeSet<String> = lock(self.uploads.as_ref())
            .iter()
            .filter(|(_, at)| now < **at + crate::blobs::MIN_UNREFERENCED_AGE)
            .map(|(id, _)| id.clone())
            .collect();
        let info = blobs.put_upload(content, &in_use, &own, now)?;
        self.record_upload(info.id.as_ref(), now);
        Ok(info)
    }

    /// [`Store::record_upload`]: keeps the upload in memory, and in the
    /// user's `uploads` row when the store has a database, so a restart
    /// counts it against the user's share and lets the user read it
    /// (bead mimid-hehk.323).
    fn record_upload(&self, id: &str, now: std::time::SystemTime) {
        let mut uploads = lock(self.uploads.as_ref());
        uploads.retain(|_, at| now < *at + crate::blobs::MIN_UNREFERENCED_AGE);
        uploads.insert(id.to_owned(), now);
        drop(uploads);
        self.persist_upload(id, now);
    }

    /// Writes upload `id` at `at` to the user's `uploads` row, after the
    /// database's write gate is taken before the file's lock, the order
    /// [`Store::write`] uses. On a thread a runtime drives, a turn that is
    /// not free at once is awaited on the runtime, as a credential's last
    /// use is (`credentials::CheckState`), so this never blocks it. A
    /// failure is logged: the upload still counts in this run.
    fn persist_upload(&self, id: &str, at: std::time::SystemTime) {
        let gate = Arc::clone(&self.gate);
        let file = Arc::clone(&self.file);
        let id = id.to_owned();
        let write = move || {
            let mut file = lock(file.as_ref());
            let Some(database) = file.as_mut() else {
                return;
            };
            if let Err(error) = database.record_upload(&id, at) {
                tracing::warn!(
                    name: "agent_upload_unrecorded",
                    error = &error as &dyn std::error::Error,
                    "the user's upload could not be recorded; it counts in this run only"
                );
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

    /// The store's and front ends' blob ids, under the state lock.
    fn own_blobs(&self) -> BTreeSet<String> {
        self.own_blobs_in(&lock(self.state.as_ref()))
    }

    /// The store's and front ends' blob ids of `state`, under the
    /// caller's state lock.
    fn own_blobs_in(&self, state: &State) -> BTreeSet<String> {
        named_blobs_of(state, self.frontends.as_ref())
    }

    /// Blob `id`'s content, if the user may read it.
    pub(crate) fn blob_get(
        &self,
        id: &str,
    ) -> Result<Option<Vec<u8>>, crate::api::BlobAccessError> {
        let blobs = self
            .blobs
            .get()
            .ok_or(crate::api::BlobAccessError::NoBlobStore)?;
        // Another user's blob is not kept, for this user (bead
        // mimid-hehk.67).
        if !self.may_read_blob(id) {
            return Ok(None);
        }
        Ok(blobs.get(id)?)
    }

    /// Blob `id`'s size and digest, if the user may read it.
    pub(crate) fn blob_info(
        &self,
        id: &str,
    ) -> Result<Option<BlobInfo>, crate::api::BlobAccessError> {
        let blobs = self
            .blobs
            .get()
            .ok_or(crate::api::BlobAccessError::NoBlobStore)?;
        // Another user's blob is not kept, for this user (bead
        // mimid-hehk.67).
        if !self.may_read_blob(id) {
            return Ok(None);
        }
        Ok(blobs.info(id)?)
    }
}

impl Store {
    /// An empty store over `agent`, joining the invites `invites` allows.
    #[must_use]
    pub fn new(agent: Agent, invites: InvitePolicy) -> Self {
        let user = agent.user().to_owned();
        let tenant = agent.tenant().clone();
        let database = agent.database_path().to_owned();
        let state_lock = agent.state_lock();
        let gate = Arc::clone(agent.write_gate());
        let stream_wake = agent.stream_wake();
        let provider = agent.provider_handle();
        let backlog = agent.backlog_reader();
        let self_room_live = agent.self_room_enabled() && agent.self_room().is_some();
        Self {
            self_room_live: std::sync::atomic::AtomicBool::new(self_room_live),
            snapshot_seen: std::sync::atomic::AtomicBool::new(false),
            snapshot_series: std::sync::Mutex::default(),
            self_room_send_paused: std::sync::atomic::AtomicBool::new(false),
            snapshot_jitter_ms: std::sync::atomic::AtomicU64::new(
                u64::try_from(crate::self_state::snapshot::SNAPSHOT_JITTER.as_millis())
                    .unwrap_or(u64::MAX),
            ),
            snapshot_budget_override: std::sync::atomic::AtomicUsize::new(0),
            share_reads: std::sync::atomic::AtomicBool::new(false),
            read_sync_delay_ms: std::sync::atomic::AtomicU64::new(
                u64::try_from(crate::self_state::read_timer::READ_SYNC_DELAY.as_millis())
                    .unwrap_or(u64::MAX),
            ),
            read_sync_max_delay_ms: std::sync::atomic::AtomicU64::new(
                u64::try_from(crate::self_state::read_timer::READ_SYNC_MAX_DELAY.as_millis())
                    .unwrap_or(u64::MAX),
            ),
            state_lock,
            stream_wake,
            provider,
            key_packages_short: std::sync::atomic::AtomicBool::new(false),
            reachability_notices: std::sync::atomic::AtomicU64::new(0),
            consents: Mutex::new((0, None)),
            consent_lists: std::sync::atomic::AtomicU64::new(1),
            database,
            backlog,
            sync_lock: AsyncMutex::new(()),
            agent: Arc::new(AsyncMutex::new(agent)),
            state: Arc::new(Mutex::new(State::new(user.clone()))),
            self_state: Mutex::new(crate::self_state::merge::SelfStateTable::new()),
            user,
            tenant,
            invites: Mutex::new(invites),
            blobs: Arc::new(OnceLock::new()),
            did_epochs: Mutex::new(BTreeMap::new()),
            leaf_cache: Mutex::new(crate::sync::leaves::LeafCache::default()),
            keys: Mutex::new(ulid::Generator::new()),
            file: Arc::new(Mutex::new(None)),
            save_lock: AsyncMutex::new(()),
            self_state_turn: Mutex::new(()),
            frontends: Arc::new(Mutex::new(Vec::new())),
            feed: Mutex::new(Feed::default()),
            published: broadcast::channel(FEED_WAKEUPS).0,
            wake: Arc::new(Notify::new()),
            rounds: tokio::sync::watch::Sender::new(crate::runner::SyncRound::default()),
            forgotten: Mutex::new(Vec::new()),
            dropped_blobs: Mutex::new(Vec::new()),
            fetched: Mutex::new(Vec::new()),
            unsaved: Mutex::new(Vec::new()),
            uploads: Arc::new(Mutex::new(BTreeMap::new())),
            upload_turn: Arc::new(Mutex::new(())),
            reuse: Arc::new(Mutex::new(crate::reuse::Reuse::default())),
            blob_share: OnceLock::new(),
            expiry_wake: Arc::new(Notify::new()),
            silent_edits: std::sync::atomic::AtomicBool::new(true),
            stop: Mutex::new(None),
            links: OnceLock::new(),
            operator: OnceLock::new(),
            connections: crate::connections::Connections::new(),
            downloads: Arc::new(tokio::sync::Semaphore::new(
                tokio::sync::Semaphore::MAX_PERMITS,
            )),
            boot: crate::feed::new_boot(),
            gate,
        }
    }

    /// This run's boot id: [`crate::feed::BOOT_LEN`] random octets made
    /// when the store was (decision mimid-1wgh.263, D3). The change
    /// feed's sequence numbers start again at each start of the store,
    /// so a number means nothing without the boot it was given in: a
    /// subscriber keeps both, and one whose saved boot is not this
    /// reloads what it shows ([`Store::resume`]).
    #[must_use]
    pub fn boot(&self) -> crate::feed::Boot {
        self.boot
    }

    /// Whether [`Store::edit`] and [`Store::retract`] send with Room/send
    /// `silent`, so that the server may skip push notifications for them
    /// (docs/design/binary-live-stream.md §8.6: "such as a message
    /// status report or an edit"). On by default: recipients need an
    /// edit but need not be woken for it. Every front end's edits follow
    /// it.
    pub fn set_silent_edits(&self, silent: bool) {
        self.silent_edits
            .store(silent, std::sync::atomic::Ordering::Relaxed);
    }

    /// See [`Store::set_silent_edits`].
    #[must_use]
    pub fn silent_edits(&self) -> bool {
        self.silent_edits.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Registers `frontend`, so every [`Store::save`] hands it the changes
    /// it publishes and has it bring its `ext` up to date first.
    pub fn add_frontend(&self, frontend: Arc<dyn Frontend>) {
        self.frontends
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(frontend);
    }

    /// Keeps the records in the agent's database from now on
    /// ([`crate::db`], [`Store::database_path`]), first reading them from
    /// it; a database without the store's tables starts empty. The store
    /// must be this user's. Without a database the records live only in
    /// memory.
    ///
    /// # Errors
    ///
    /// The [`FileError`] of [`Database::open`] and [`Database::load`]. The
    /// database is then not used, and nothing is written.
    pub async fn open_database(&self) -> Result<(), FileError> {
        // Opening writes the schema: under a turn waited for here.
        let turn = self.gate.turn().await;
        let mut database = Database::open(&self.database, &self.tenant)?;
        drop(turn);
        if let Some(state) = database.load(&self.user)? {
            self.restore(state);
        }
        *self.self_state() = database.load_self_state()?;
        let uploads = database.read_uploads()?;
        self.merge_uploads(uploads);
        let fetched = database.read_fetched_parts()?;
        let sent = database.read_sent_parts()?;
        self.merge_reuse(fetched, sent, crate::retry::now_secs());
        *self.file.lock().unwrap_or_else(PoisonError::into_inner) = Some(database);
        Ok(())
    }

    /// The agent's database, where [`Store::open_database`] keeps the
    /// records.
    #[must_use]
    pub fn database_path(&self) -> &Path {
        &self.database
    }

    /// The user the store is for (`Agent::tenant`): what the credentials
    /// and push tables beside its rows are opened with.
    #[must_use]
    pub fn tenant(&self) -> &mimid_agent_core::Tenant {
        &self.tenant
    }

    /// The user's row in the database's `users` table ([`Store::tenant`]'s).
    #[must_use]
    pub fn user_id(&self) -> mimid_agent_core::UserId {
        self.tenant.user_id()
    }

    /// Whether the records are kept in a database.
    #[must_use]
    pub fn has_database(&self) -> bool {
        self.file
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Publishes the changes recorded since the last save and writes what
    /// changed in the records to the database, if there is one. In order,
    /// one save at a time:
    ///
    /// 1. every registered [`Frontend`] is handed the changes and brings
    ///    its `ext` up to date ([`Frontend::before_save`]);
    /// 2. the records are copied and written, in one transaction
    ///    ([`Database::save`]), unless a front end failed; the copy is
    ///    turned into rows before the database file's write gate, which
    ///    other users' writes wait at, and when no row, self-state
    ///    register or delivery has anything to write, nothing is begun;
    /// 3. the changes get their sequence numbers in the log and the
    ///    subscribers are woken ([`Store::subscribe`]), whether or not the
    ///    write succeeded: the records in memory hold them, and the next
    ///    save that succeeds writes them. A save dropped before this
    ///    step (its caller gone) leaves them for the next save (bead
    ///    mimid-hehk.21);
    /// 4. after a write that succeeded (or with no database), the blobs of
    ///    rooms deleted since ([`Store::forget_room`]) that nothing names
    ///    any more are deleted ([`Store::delete_blobs`]), and so are
    ///    those of messages deleted or retracted since
    ///    (`Store::drop_blobs`); a failure is logged.
    ///
    /// The store's write methods ([`crate::action`]) do not save: the
    /// front end that called one shows the result, then saves.
    /// [`Store::sync`] saves after each bounded batch of a round, and after
    /// its attachment retries.
    ///
    /// # Errors
    ///
    /// [`FileError::Frontend`] if a front end fails, and the
    /// [`FileError`] of [`Database::save`]; nothing is then written.
    pub async fn save(&self) -> Result<(), FileError> {
        self.save_acknowledging(None).await
    }

    /// [`Store::save`], acknowledging what `delivered` names to the agent
    /// in the transaction that writes the records
    /// (`Agent::acknowledge_in`), or, without a database, after the save.
    /// Only [`Store::sync`] passes a delivery. With a bounded catch-up it
    /// passes one batch's receipt at a time
    /// ([`Agent::receive_bounded`]).
    ///
    /// Do not split this into a save and a later acknowledgement. The
    /// records, the self-state registers and the acknowledgement commit
    /// together, the registers marked written only after, so a crash or a
    /// failed save delivers the round again rather than losing it or
    /// applying half of it; the MessageId index and the tombstones make
    /// that redelivery harmless. A message deleted here between a round's
    /// two phases keeps its tombstone past the round's clean-up because
    /// [`crate::State::clear_message_tombstones`] compares generations
    /// ([`crate::State::tombstone_generation`]), which is what lets the
    /// attachment fetch run without the agent; clearing tombstones any
    /// other way would let the journal's later copy of that message back
    /// in.
    ///
    /// # Errors
    ///
    /// Those of [`Store::save`], and [`FileError::Acknowledge`]; nothing is
    /// then written or acknowledged.
    pub(crate) async fn save_acknowledging(
        &self,
        delivered: Option<(&mut Agent, Receipt)>,
    ) -> Result<(), FileError> {
        let _one_at_a_time = self.save_lock.lock().await;
        // Taken before the state is read: the records naming these blobs
        // are in it, so a write that succeeds names them in this user's
        // rows, and they are let go before the deletions below.
        // Both go back if this future is dropped part way (Taken).
        let mut taken = Taken {
            store: self,
            unsaved: std::mem::take(&mut *lock(&self.unsaved)),
            changes: self.feed().take(),
        };
        let changes = &taken.changes;
        let frontends = self
            .frontends
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut result = Ok(());
        for frontend in &frontends {
            // Every front end sees the changes, even after one failed.
            if let Err(e) = frontend.before_save(self, changes).await
                && result.is_ok()
            {
                result = Err(FileError::Frontend(e));
            }
        }
        let mut acknowledge = None;
        if result.is_ok() && !self.has_database() {
            // Without a database the agent's acknowledgement takes its
            // own turn.
            acknowledge = delivered;
        } else if result.is_ok() {
            result = self.write(delivered).await;
        }
        if let Some((agent, receipt)) = acknowledge {
            result = agent
                .acknowledge(receipt)
                .await
                .map_err(FileError::Acknowledge);
        }
        if let Some(last) = self.feed().publish(std::mem::take(&mut taken.changes)) {
            // No receiver only means no subscriber.
            let _ = self.published.send(last);
        }
        if result.is_ok() {
            taken.unsaved.clear();
            self.delete_forgotten_blobs();
            self.delete_dropped_blobs();
        }
        // After a failed write, the blobs go back with Taken's drop.
        result
    }

    /// The write of [`Store::save_acknowledging`], with a database:
    /// the records, this user's blob references, the self-state
    /// registers and the acknowledgement of `delivered`, in one
    /// transaction.
    ///
    /// The rows and the blobs the records name are worked out first,
    /// before the turn of the file's write gate
    /// (`mimid_agent_core::write_gate`), at which every other user's
    /// writes wait (bead mimid-hehk.6). With nothing to write (no row
    /// differs from the last save, no self-state register changed, no
    /// delivery) no turn is taken at all.
    ///
    /// The rows are in proportion to what changed rather than to this
    /// user's history: `State` marks the keys its methods write and a
    /// save reads only those (bead mimid-hehk.260.1). The blob scan
    /// still walks every message, which at 200_000 of them is 6.6ms
    /// of the work before the gate. That is all of it: a save at that
    /// size costs 1767ms once a front end is attached, because
    /// [`Frontend::before_save`] projects every record, and the whole
    /// of this function is the 6.6ms (bead mimid-hehk.260.2).
    ///
    /// It is done under the state lock rather than over a copy of the
    /// records. The copy cost as much as the work it was avoiding a
    /// wait for: measured at 200_000 messages, before the dirty set
    /// and with no front end attached, cloning the `State` was 146ms
    /// of a 374ms save, more than the serialization itself (bead
    /// mimid-hehk.260.1). So a reader of this user's state waits for
    /// the rows to be built instead of proceeding against a copy.
    /// [`Store::own_blobs`] already took the two locks in this order.
    async fn write(&self, delivered: Option<(&mut Agent, Receipt)>) -> Result<(), FileError> {
        // Read without the state's lock, and before it: a writer
        // takes the state's lock and then the file's, so the two in
        // that order here would be the one inversion that can wait on
        // itself. `None` where there is no file, which makes the save
        // below rebuild every row; it writes nothing either way.
        let file_id = {
            let file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
            file.as_ref().map(crate::db::Database::id)
        };
        let (prepared, own_blobs) = {
            // One lock for both: the front ends' part reads the state
            // too (Frontend::named_blobs), and the two must see the
            // same records, or a blob could be let go while the rows
            // being written still name it.
            let mut state = self.state();
            let own_blobs = self.own_blobs_in(&state);
            (Prepared::of(&mut state, file_id)?, own_blobs)
        };
        // `Prepared::of` took the state's marked keys. Every way out
        // of this function that does not commit puts them back, or
        // the rows they stand for are never written and the records
        // are gone at the next restart.
        let mut marks = ReturnMarks {
            state: &self.state,
            taken: Some(prepared.taken()),
        };
        let unchanged = {
            let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
            file.as_mut().is_none_or(|file| {
                file.set_blob_refs(own_blobs);
                file.is_saved(&prepared)
            })
        };
        let self_state_unchanged = {
            let self_state = self.self_state();
            let (changed, watermark) = self_state.changes();
            changed.is_empty() && !watermark
        };
        if unchanged && self_state_unchanged && delivered.is_none() {
            return Ok(());
        }
        // The turn before the file's lock, which a writer takes under it.
        let _turn = self.gate.turn().await;
        let mut open_file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(file) = open_file.as_mut() else {
            return Ok(());
        };
        let id = file.id();
        let user = self.tenant.user_id();
        // The self-state registers a delivery changed commit with its
        // records and its acknowledgement, or none of them do and the
        // delivery comes again, to merge again (self_state::receive).
        let self_state = self.self_state();
        let saved = match delivered {
            Some((agent, receipt)) => file.save_with(prepared, |tx, path| {
                crate::db::write_self_state(tx, path, user, &self_state)?;
                agent
                    .acknowledge_in(receipt, tx)
                    .map_err(FileError::Acknowledge)
            }),
            None => file.save_with(prepared, |tx, path| {
                crate::db::write_self_state(tx, path, user, &self_state).map(|_| ())
            }),
        };
        // The file before the state, and before `marks` is dropped: a
        // writer takes the state's lock and then the file's, so
        // holding the file while waiting for the state is the one
        // order that can wait on itself.
        drop(open_file);
        saved.map(|_written| {
            // Committed: the marks are spent, and the state now holds
            // what this database holds.
            marks.kept();
            mark_saved(self_state, &self.state, id);
        })
    }

    /// Moves the blobs this sync fetched ([`Store::fetched`]) to those the
    /// next save that writes lets go of: the sync calls it once the
    /// records that name them are in memory. Only a sync fetches, one at
    /// a time, so every one is this sync's.
    pub(crate) fn fetched_recorded(&self) {
        let fetched = std::mem::take(&mut *lock(&self.fetched));
        lock(&self.unsaved).extend(fetched);
    }

    /// Keeps `blobs`, those a message named until now (deleted at its
    /// expiry or here, retracted, or a retry's fetch for a message gone),
    /// for deletion after the next save that writes, unless something
    /// still names them then or one was stored again after `stored_by`
    /// (bead mimid-hehk.291).
    pub(crate) fn drop_blobs(&self, blobs: BTreeSet<String>, stored_by: std::time::SystemTime) {
        if blobs.is_empty() {
            return;
        }
        lock(&self.dropped_blobs).push((blobs, stored_by));
    }

    /// Deletes the blobs [`Store::drop_blobs`] kept since the last save
    /// that wrote, unless something still names them or they were stored
    /// again since (for an expiry, draft-atwood-jmap-chat-00 §Message
    /// `senderExpiresAt`: "After hard deletion, stored attachment blobs
    /// referenced by the message SHOULD also be purged").
    fn delete_dropped_blobs(&self) {
        let dropped = std::mem::take(&mut *lock(&self.dropped_blobs));
        let Some(blobs) = self.blobs.get().filter(|_| !dropped.is_empty()) else {
            return;
        };
        let in_use = match self.blobs_in_use() {
            Ok(in_use) => in_use,
            Err(error) => {
                tracing::error!(
                    name: "agent_dropped_blob_not_deleted",
                    error = &error as &dyn std::error::Error,
                    "the attachments of deleted or retracted messages were not deleted: what \
                     is in use could not be read"
                );
                return;
            }
        };
        for (ids, stored_by) in &dropped {
            for id in ids {
                if let Err(error) = blobs.delete_if_unreferenced(id, &in_use, *stored_by) {
                    tracing::error!(
                        name: "agent_dropped_blob_not_deleted",
                        error = &error as &dyn std::error::Error,
                        "an attachment of a deleted or retracted message was not deleted"
                    );
                }
            }
        }
        // An index entry lives no longer than its blob (bead
        // mimid-1wgh.177.1.45).
        self.prune_reuse(crate::retry::now_secs());
    }

    /// Deletes every file in the blob store that nothing names
    /// ([`Store::blobs_in_use`]) and that was stored at least
    /// [`crate::blobs::MIN_UNREFERENCED_AGE`] before `now`
    /// ([`BlobStore::sweep`]): what a crash between a save and its
    /// deletions left, an upload never sent, a retraction's attachment
    /// that was queued. Returns how many it deleted; a failure is logged
    /// and counts none. The runner calls it when it starts and every
    /// [`crate::runner::SWEEP_INTERVAL`] (bead mimid-hehk.291).
    pub fn sweep_blobs(&self, now: std::time::SystemTime) -> usize {
        let Some(blobs) = self.blobs.get() else {
            return 0;
        };
        let swept = self
            .blobs_in_use()
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)
            .and_then(|in_use| blobs.sweep(&in_use, now).map_err(|e| Box::new(e) as _));
        match swept {
            Ok(swept) => {
                // The sweep may have taken blobs an index names: an
                // index entry lives no longer than its blob (bead
                // mimid-1wgh.177.1.45).
                let now = now
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                self.prune_reuse(now);
                swept
            }
            Err(error) => {
                tracing::error!(
                    name: "agent_blob_sweep_failed",
                    error = &*error,
                    "the blob store was not swept; the next sweep tries again"
                );
                0
            }
        }
    }

    /// Deletes the blobs of the rooms deleted since the last save that
    /// wrote, that nothing names any more ([`Store::delete_blobs`]).
    fn delete_forgotten_blobs(&self) {
        let forgotten = std::mem::take(
            &mut *self
                .forgotten
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        if forgotten.is_empty() {
            return;
        }
        let in_use = match self.blobs_in_use() {
            Ok(in_use) => in_use,
            Err(error) => {
                tracing::error!(
                    name: "agent_chat_blobs_not_deleted",
                    error = &error as &dyn std::error::Error,
                    "deleted chats' attachments were not deleted: what is in use could not \
                     be read"
                );
                return;
            }
        };
        for room in &forgotten {
            if let Err(error) = self.delete_blobs(room, &in_use) {
                tracing::error!(
                    name: "agent_chat_blobs_not_deleted",
                    error = &error as &dyn std::error::Error,
                    "a deleted chat's attachments were not all deleted"
                );
            }
        }
        // An index entry lives no longer than its blob (bead
        // mimid-1wgh.177.1.45).
        self.prune_reuse(crate::retry::now_secs());
    }

    /// Keeps `room`'s blobs for deletion after the next save that writes.
    pub(crate) fn delete_blobs_after_save(&self, room: ForgottenRoom) {
        self.forgotten
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(room);
    }

    /// The feed, locked.
    fn feed(&self) -> MutexGuard<'_, Feed> {
        self.feed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps `changes` for the next [`Store::save`] to publish.
    pub(crate) fn record(&self, changes: impl IntoIterator<Item = Change>) {
        self.feed().record(changes);
    }

    /// A subscription to the change feed: it receives the sequence number
    /// of the last change each save publishes. The value only wakes the
    /// subscriber, which reads what it has not applied with
    /// [`Store::changes_since`]; a lagging receiver
    /// (`broadcast::error::RecvError::Lagged`) does the same.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<u64> {
        self.published.subscribe()
    }

    /// The sequence number of the last change published; 0 before any.
    /// A new subscriber starts from it.
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.feed().last()
    }

    /// Every change published after sequence number `seq`, in order, with
    /// its sequence number.
    ///
    /// # Errors
    ///
    /// [`TooOld`] if the log no longer keeps them all
    /// ([`crate::feed::MAX_LOGGED_CHANGES`]): the caller reloads what it
    /// shows from the records, then goes on from [`Store::last_seq`].
    pub fn changes_since(&self, seq: u64) -> Result<Vec<(u64, Change)>, TooOld> {
        self.feed().since(seq)
    }

    /// [`Store::changes_since`] for a subscriber that applied up to `seq`
    /// of the run whose boot id is `boot` ([`Store::boot`]). Without the
    /// boot, a number from an earlier run is read as one of this run's:
    /// it answers this run's changes after it, or nothing, as if the
    /// subscriber were up to date (decision mimid-1wgh.263, D3).
    ///
    /// # Errors
    ///
    /// [`Stale::Restarted`] if `boot` is not this run's, and
    /// [`Stale::TooOld`] as [`Store::changes_since`]: either way the
    /// subscriber reloads what it shows from the records and goes on from
    /// [`Store::last_seq`] under [`Store::boot`].
    pub fn resume(&self, boot: &crate::feed::Boot, seq: u64) -> Result<Vec<(u64, Change)>, Stale> {
        if *boot != self.boot {
            return Err(Stale::Restarted);
        }
        Ok(self.changes_since(seq)?)
    }

    /// What [`Store::sync`] waits on besides its interval: the write
    /// methods that the agent acts on notify it, so the sync that follows
    /// a write comes at once (a send's echo, a join's held messages, the
    /// moderation Commit's member change).
    #[must_use]
    pub fn sync_wanted(&self) -> &Arc<Notify> {
        &self.wake
    }

    /// The agent's live stream wake-up (`Agent::stream_wake`): notified
    /// when the stream has received something for [`Store::sync`], when
    /// a reconnection delay runs out while its connection is down, and
    /// when a request opened a new connection that the sync must
    /// subscribe. Taken when the store was made, so a caller
    /// gets it without the agent's lock; what a runner's
    /// `RunnerOptions::with_stream_wake` is given.
    #[must_use]
    pub fn stream_wake(&self) -> Arc<Notify> {
        Arc::clone(&self.stream_wake)
    }

    /// The agent's requests to its provider that change no MLS state,
    /// outbox or journal (`Agent::provider_handle`), taken when the store
    /// was made, so a caller makes them without the agent's lock (bead
    /// mimid-1wgh.177.1.40). What they return is applied to the agent
    /// under its lock.
    #[must_use]
    pub fn provider(&self) -> &mimid_agent_core::ProviderHandle {
        &self.provider
    }

    /// Wakes whatever waits on [`Store::sync_wanted`].
    pub(crate) fn want_sync(&self) {
        self.wake.notify_one();
    }

    /// Which pending invites [`Store::sync`] joins.
    #[must_use]
    pub fn invite_policy(&self) -> InvitePolicy {
        self.invites
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Joins the invites `policy` allows from now on: the daemon's
    /// configuration reload, which reads the policy again on each sync
    /// pass rather than at start (docs/design/agent-frontends.md §7.38).
    ///
    /// A pass already under way keeps the policy it read when it began,
    /// so no one pass mixes two.
    pub fn set_invite_policy(&self, policy: InvitePolicy) {
        *self.invites.lock().unwrap_or_else(PoisonError::into_inner) = policy;
    }

    /// Every blob id the store and its front ends name, and every one
    /// another user of the database names: the blobs the blob store must
    /// keep, which its files are shared by (docs/design/multi-user-agent.md
    /// §2.3). This user's are [`Store::referenced_blobs`] and each
    /// [`Frontend::named_blobs`]; another user's are its rows of the
    /// database's `blob_refs` as of its last save
    /// ([`Database::blobs_of_others`]). Besides, every blob a sync of any
    /// user's store in this process fetched that no saved record names
    /// yet (bead mimid-hehk.66), read before the rows: a sync lets go of
    /// its blobs only after its save wrote the rows that name them.
    ///
    /// # Errors
    ///
    /// The [`FileError`] of reading another user's rows: the caller then
    /// deletes nothing, since it cannot tell what is in use.
    pub fn blobs_in_use(&self) -> Result<BTreeSet<String>, FileError> {
        self.io_parts().blobs_in_use()
    }

    /// The blob ids the store and its front ends name, of `state`.
    fn own_blobs_in(&self, state: &State) -> BTreeSet<String> {
        named_blobs_of(state, &self.frontends)
    }

    /// Every blob id a message's attachments name: the referenced blobs
    /// of the blob store's quota (decision mimid-1wgh.68). A deleted
    /// message names none, nor does a retracted one, whose attachments
    /// are emptied, except while its retraction is queued, which keeps
    /// them to give back on a refusal ([`crate::queued`]). Attachments waiting for a retry name a URL, not a
    /// blob. [`Store::blobs_in_use`] adds what the front ends' `ext`
    /// names.
    #[must_use]
    pub fn referenced_blobs(&self) -> BTreeSet<String> {
        referenced_blobs_of(&self.state())
    }

    /// Whether this user may read blob `id`: a message of the user's
    /// names it ([`Store::referenced_blobs`]), or a front end's `ext`
    /// does ([`Frontend::named_blobs`]), or the user uploaded it less
    /// than [`crate::blobs::MIN_UNREFERENCED_AGE`] ago
    /// ([`Store::record_upload`], kept in the user's `uploads` rows and
    /// loaded at open; bead mimid-hehk.323). The blob store is every user's, and a
    /// blob's id is the SHA-256 of its content, so without this one user
    /// could fetch another's file by its id, or test whether anyone here
    /// holds a file by hashing it (docs/design/multi-user-agent.md §2.3,
    /// §3; bead mimid-hehk.67). Every read by id asks it: JMAP's download
    /// and attachment check, [`crate::api::StoreApi::blob_get`] and
    /// [`crate::api::StoreApi::blob_info`], and a send's attachments.
    ///
    /// A blob a sync fetched is the user's from when the record naming it
    /// is in memory, which is before any front end is told of it; until
    /// its save it is held as well ([`Store::blobs_in_use`]).
    ///
    /// A front end's names grant a read, so a front end checks each
    /// blob id against this before it keeps it in `ext`, and names none
    /// inside JSON its client writes freely (mimid-agent-jmap's
    /// `metadata` and `privateMetadata`).
    // ponytail: a scan of the user's records per read; the upgrade is an
    // index by blob id kept with the records.
    #[must_use]
    pub fn may_read_blob(&self, id: &str) -> bool {
        self.io_parts().may_read_blob(id)
    }

    /// Records blob `id` as uploaded by this user at `now`, which
    /// [`Store::may_read_blob`] honours for
    /// [`crate::blobs::MIN_UNREFERENCED_AGE`] (RFC 8620 §6's hour), and
    /// forgets uploads older than that. Every upload path calls it:
    /// [`Store::put_blob_at`]. When the store has a database, the record is
    /// kept in the user's `uploads` row as well as in memory, and loaded
    /// from there when the database opens, so it survives a restart (bead
    /// mimid-hehk.323).
    pub fn record_upload(&self, id: &str, now: std::time::SystemTime) {
        self.io_parts().record_upload(id, now);
    }

    /// [`Store::put_blob_at`] now. Every upload of every front end comes
    /// here: JMAP's upload, the front-end socket's `BlobPut`, IRC's DCC,
    /// the drive's attach.
    ///
    /// # Errors
    ///
    /// As [`Store::put_blob_at`].
    pub fn put_blob(
        &self,
        content: &[u8],
    ) -> Result<crate::blobs::BlobInfo, crate::api::BlobAccessError> {
        self.put_blob_at(content, std::time::SystemTime::now())
    }

    /// Stores `content` in the blob store as this user's upload at `now`
    /// ([`BlobStore::put_upload`], with what is in use now,
    /// [`Store::blobs_in_use`]; bead mimid-hehk.291), under this user's
    /// share of the quota of unreferenced blobs, counted from the uploads
    /// the store recorded within [`crate::blobs::MIN_UNREFERENCED_AGE`]
    /// (the user's `uploads` rows, loaded at open), and the directory's
    /// total (bead mimid-hehk.292), records it ([`Store::record_upload`]),
    /// and returns its id, size and digest.
    /// The user's uploads take their turn here, so two at once cannot
    /// both pass a share with room for one; every user's upload then
    /// takes the directory's one lock in [`BlobStore::put_upload`], so
    /// two users at once cannot both pass the total with room for one
    /// either (bead mimid-hehk.317).
    ///
    /// # Errors
    ///
    /// [`crate::api::BlobAccessError::NoBlobStore`] without a blob store,
    /// [`crate::api::BlobAccessError::InUse`] if what is in use cannot be
    /// read, and the blob store's own error, [`BlobError::OverQuota`]
    /// among them.
    ///
    /// [`BlobError::OverQuota`]: crate::blobs::BlobError::OverQuota
    pub fn put_blob_at(
        &self,
        content: &[u8],
        now: std::time::SystemTime,
    ) -> Result<crate::blobs::BlobInfo, crate::api::BlobAccessError> {
        self.io_parts().put_blob_at(content, now)
    }

    /// Caps the user's long-lived connections at `max` instead of
    /// [`crate::connections::MAX_CONNECTIONS_PER_USER`] (the agent's
    /// `connections_per_user`; bead mimid-vc8m.13). Before any is open:
    /// the count starts again at none.
    #[must_use]
    pub fn with_connections_per_user(mut self, max: usize) -> Self {
        self.connections = crate::connections::Connections::with_max(max);
        self
    }

    /// Bounds the user's blob downloads in flight through the agent's
    /// HTTP front end to `max`, from before the blob is read until its
    /// response body has gone (bead mimid-hehk.311). The one limit is
    /// the store's, like the user's connections, so both listeners serve
    /// under it and an attachment link, which names no user, is charged
    /// to the store whose live attachment names its blob rather than to
    /// whichever user's routes serve it.
    #[must_use]
    pub fn with_download_limit(mut self, max: usize) -> Self {
        self.downloads = Arc::new(tokio::sync::Semaphore::new(max));
        self
    }

    /// Keeps received attachments in `blobs`. Without a blob store they
    /// are left out.
    #[must_use]
    pub fn with_blobs(self, blobs: BlobStore) -> Self {
        // A new store has none.
        let _ = self.set_blobs(blobs);
        self
    }

    /// Keeps attachments in `blobs` from now on, if the store has no blob
    /// store yet; otherwise gives `blobs` back. From then until the store
    /// is dropped, its user counts as one of those running over the blob
    /// directory, whose shares make its total quota of unreferenced blobs
    /// (bead mimid-hehk.292).
    ///
    /// # Errors
    ///
    /// `blobs`, if the store has a blob store already.
    pub fn set_blobs(&self, blobs: BlobStore) -> Result<(), BlobStore> {
        self.blobs.set(blobs)?;
        if let Some(blobs) = self.blobs.get() {
            // Set once, with the blob store.
            let _ = self.blob_share.set(blobs.share());
        }
        Ok(())
    }

    /// Replaces the records with `state`, read from a database. Its
    /// user should be this store's.
    pub fn restore(&self, state: State) {
        *self.state() = state;
    }

    /// Merges the upload records read from the database with those made
    /// since (bead mimid-hehk.323). One entry per blob id, so a record
    /// that is both in the database and in memory is not counted twice;
    /// the later time wins.
    fn merge_uploads(&self, stored: BTreeMap<String, std::time::SystemTime>) {
        let now = std::time::SystemTime::now();
        let mut uploads = lock(self.uploads.as_ref());
        uploads.retain(|_, at| now < *at + crate::blobs::MIN_UNREFERENCED_AGE);
        for (id, at) in stored {
            if now < at + crate::blobs::MIN_UNREFERENCED_AGE {
                uploads
                    .entry(id)
                    .and_modify(|recorded| {
                        if at > *recorded {
                            *recorded = at;
                        }
                    })
                    .or_insert(at);
            }
        }
    }

    /// The agent, for what the store has no method for (publishing
    /// KeyPackages, taking a did:webvh log). Never call `Agent::receive`,
    /// `Agent::acknowledge` or `Agent::acknowledge_in` through it:
    /// [`Store::sync`] is the journal's only consumer.
    #[must_use]
    pub fn agent(&self) -> &Arc<AsyncMutex<Agent>> {
        &self.agent
    }

    /// The state directory's lock, which the store holds as long as it
    /// has the database open ([`Agent::state_lock`]).
    #[must_use]
    pub fn state_lock(&self) -> &Arc<mimid_agent_core::StateLock> {
        &self.state_lock
    }

    /// Saves the records one last time and closes the agent's connection
    /// to its server ([`Agent::close`]), waiting for its tasks to end:
    /// the release path of an embedder handing the state directory over
    /// (docs/design/purple-mimi.md §6.3 item 10). Stop whatever
    /// calls [`Store::sync`] first. The database and the lock go when the
    /// store and every [`Store::agent`] clone are dropped.
    ///
    /// # Errors
    ///
    /// The error of the last save; the connection is closed all the same.
    pub async fn close(&self) -> Result<(), crate::FileError> {
        let saved = self.save().await;
        self.agent.lock().await.close().await;
        saved
    }

    /// The user's URI.
    #[must_use]
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The user's long-lived connections, which every front end in the
    /// agent's process takes a place among before it serves one: the cap
    /// is per user because every connection of the user is served by
    /// this one store (docs/design/multi-user-agent.md §7).
    #[must_use]
    pub fn connections(&self) -> &crate::connections::Connections {
        &self.connections
    }

    /// The user's blob downloads in flight through the agent's HTTP
    /// front end, at most the limit [`Store::with_download_limit`] gives.
    /// Each download holds one permit from before its blob is read until
    /// its response body has gone, so one user's downloads never take
    /// another's share (bead mimid-hehk.311).
    #[must_use]
    pub fn download_permits(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.downloads
    }

    /// The did:webvh DID of `user`, whoever they are: the user's own
    /// comes from their leaves at each sync ([`State::own_did`]) and
    /// everyone else's from their person record, because a person
    /// record is a contact and the user is not their own contact (bead
    /// mimid-i0id.16).
    ///
    /// `None` for a user no did:webvh leaf of whose has been seen,
    /// which for a peer means their provider's word is all there is
    /// (the BasicCredential weakness).
    #[must_use]
    pub fn did_of(&self, user: &str) -> Option<String> {
        let state = self.state();
        if user == self.user {
            return state.own_did.clone();
        }
        state
            .person_of_user(user)
            .and_then(|key| state.people().get(key))
            .and_then(|person| person.did.clone())
    }

    /// Lets the store see `stop`, the stop signal of the [`crate::runner::Runner`]
    /// that serves it, in place of any earlier runner's, so that work a
    /// stop need not wait for ends early ([`Store::stopping`]).
    pub fn watch_stop(&self, stop: tokio::sync::watch::Receiver<bool>) {
        *self.stop.lock().unwrap_or_else(PoisonError::into_inner) = Some(stop);
    }

    /// Whether the stop signal ([`Store::watch_stop`]) is up. A sync round
    /// then sends no more of the self-state queue, which is saved and
    /// goes at the next start (decision mimid-1wgh.260).
    #[must_use]
    pub fn stopping(&self) -> bool {
        self.stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|stop| *stop.borrow())
    }

    /// Sets how attachment links are made ([`crate::links`]): the daemon
    /// does, once its HTTP listener is bound. False if they were set
    /// already.
    pub fn set_attachment_links(&self, links: crate::links::AttachmentLinks) -> bool {
        self.links.set(links).is_ok()
    }

    /// The attachment links, if set.
    #[must_use]
    pub fn attachment_links(&self) -> Option<&crate::links::AttachmentLinks> {
        self.links.get()
    }

    /// Gives this store the daemon's operator commands for its user
    /// (bead mimid-9pkw), once, when the daemon builds the user. False if
    /// one was set already.
    pub fn set_operator(&self, operator: Arc<dyn crate::operator::Operator>) -> bool {
        self.operator.set(operator).is_ok()
    }

    /// The daemon's operator commands for this store's user, if the
    /// daemon installed them. Whether that user is an operator is the
    /// handler's [`crate::operator::Operator::is_operator`] to say, not
    /// this.
    #[must_use]
    pub fn operator(&self) -> Option<Arc<dyn crate::operator::Operator>> {
        self.operator.get().cloned()
    }

    /// A link to attachment `blob_id` of message `message`, valid for
    /// `lifetime` (at most [`crate::links::MAX_LINK_LIFETIME`]) from now,
    /// for a front end to hand its client (docs/design/agent-frontends.md
    /// §7.30). `None` without links (no HTTP listener), or if the message
    /// is not stored, is deleted, or has no such attachment.
    #[must_use]
    pub fn attachment_link(
        &self,
        message: &str,
        blob_id: &str,
        lifetime: std::time::Duration,
    ) -> Option<String> {
        let links = self.links.get()?;
        let name = {
            let state = self.state();
            let record = state.messages().get(message)?;
            if record.deleted.is_some() {
                return None;
            }
            record
                .attachments
                .iter()
                .find(|a| a.blob_id == blob_id)?
                .file_name
                .clone()
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        let expires = now.saturating_add(lifetime.min(crate::links::MAX_LINK_LIFETIME).as_secs());
        Some(links.link(blob_id, &name, expires))
    }

    /// The attachment record of blob `blob_id` in a message that is not
    /// deleted, if one names it: what an attachment link may still give.
    #[must_use]
    pub fn live_attachment(&self, blob_id: &str) -> Option<crate::record::Attachment> {
        self.state()
            .messages()
            .values()
            .filter(|m| m.deleted.is_none())
            .find_map(|m| m.attachments.iter().find(|a| a.blob_id == blob_id))
            .cloned()
    }

    /// The blob store, if there is one.
    #[must_use]
    pub fn blobs(&self) -> Option<&BlobStore> {
        self.blobs.get()
    }

    /// The store's blob state, for a blocking task ([`StoreIo`]).
    pub(crate) fn io_parts(&self) -> StoreIo {
        StoreIo {
            blobs: Arc::clone(&self.blobs),
            upload_turn: Arc::clone(&self.upload_turn),
            uploads: Arc::clone(&self.uploads),
            gate: Arc::clone(&self.gate),
            state: Arc::clone(&self.state),
            frontends: Arc::clone(&self.frontends),
            file: Arc::clone(&self.file),
            reuse: Arc::clone(&self.reuse),
        }
    }

    /// The self-state registers (crate::self_state::merge), as merged
    /// so far: what the self room has brought this device
    /// (docs/design/self-room.md §5).
    ///
    /// Where a caller holds this and [`Store::state`] at once, the
    /// records come first and these after; never the other way round.
    /// The two were taken in opposite orders by a save and by a sync
    /// round until 2027-01-02, and deadlocked about one full test run
    /// in five (bead mimid-2rmh). Where only one is needed, take only
    /// one: most callers here hold these for a statement.
    pub fn self_state(&self) -> MutexGuard<'_, crate::self_state::merge::SelfStateTable> {
        self.self_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The records, locked. Never hold the guard across an await.
    ///
    /// First of the store's locks: a caller that also needs the
    /// self-state registers ([`Store::self_state`]) takes this one
    /// before them, and the file's lock after this one is let go
    /// (`Store::write`). Bead mimid-2rmh is what an inversion costs.
    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A new store key: a ULID, later than every key minted before it
    /// here. The write methods take the key of the record they make, so
    /// a front end may pass its own id of the same form instead.
    #[must_use]
    pub fn new_key(&self) -> Key {
        self.mint()
    }

    /// A new store key ([`Store::new_key`]).
    pub(crate) fn mint(&self) -> Key {
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        // generate() fails only past 2^80 keys in one millisecond.
        keys.generate()
            .unwrap_or_else(|_| ulid::Ulid::generate())
            .to_string()
    }

    /// Makes every attachment waiting for a retry due, so the next
    /// [`Store::sync`] fetches them again; for when the network is back.
    /// Each retry still counts towards [`crate::retry::MAX_ATTEMPTS`].
    pub fn retry_attachments_now(&self) {
        self.state()
            .each_pending_attachment_mut(|entry| entry.next_try = 0);
    }

    /// How many received attachments wait for a retry.
    #[must_use]
    pub fn pending_attachments(&self) -> usize {
        self.state().pending_attachments().len()
    }

    /// How many of each record the agent holds, for IRC's `STATS a` and
    /// the daemon's SIGUSR1 dump (beads mimid-ea57, mimid-1wgh.196).
    ///
    /// Read from the records alone, so the agent is never locked for it:
    /// a sync holds that lock for as long as a sync takes, and a
    /// diagnostic that blocks behind the thing it is diagnosing is worth
    /// less than one that says only what it can see. The outbox's depth
    /// and which groups are out of sync live in the agent:
    /// [`Store::backlog`] reads them, also without the agent's lock.
    #[must_use]
    pub fn record_counts(&self) -> RecordCounts {
        let mut counts = RecordCounts::of(&self.state(), 0);
        counts.change_feed_at = self.last_seq();
        counts
    }

    /// What waits in the agent's outbox, room by room, and which groups
    /// this device holds out of sync or behind a gap, for the `status`
    /// service command and IRC's `STATS a` (bead mimid-1wgh.138.6;
    /// [`mimid_agent_core::backlog`]).
    ///
    /// Read without the agent's lock, from what the agent last committed
    /// to its database and what it publishes of its memory, on a
    /// connection opened for the read.
    ///
    /// # Errors
    ///
    /// Those of [`mimid_agent_core::backlog::BacklogReader::read`].
    pub fn backlog(
        &self,
    ) -> Result<mimid_agent_core::backlog::Backlog, mimid_agent_core::AgentError> {
        self.backlog.read()
    }
}

impl RecordCounts {
    /// The counts of the records in `state`, the change feed standing at
    /// `change_feed_at`: [`Store::record_counts`] over any copy of the
    /// records, such as a front end's mirror of them.
    #[must_use]
    pub fn of(state: &State, change_feed_at: u64) -> Self {
        let mut counts = Self {
            rooms_active: 0,
            rooms_leaving: 0,
            rooms_left: 0,
            messages: state.messages().len(),
            people: state.people().len(),
            invites_pending: state.invites.len(),
            change_feed_at,
        };
        for room in state.rooms().values() {
            match room.status {
                RoomStatus::Active => counts.rooms_active += 1,
                RoomStatus::Leaving => counts.rooms_leaving += 1,
                RoomStatus::Left => counts.rooms_left += 1,
            }
        }
        counts
    }
}

/// How many of each record the agent holds ([`Store::record_counts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecordCounts {
    /// Rooms the user is in.
    pub rooms_active: usize,
    /// Rooms the user asked to leave that the hub has not yet removed
    /// them from.
    pub rooms_leaving: usize,
    /// Rooms the user is out of.
    pub rooms_left: usize,
    /// Messages held.
    pub messages: usize,
    /// People known.
    pub people: usize,
    /// Invites not yet joined or declined.
    pub invites_pending: usize,
    /// Where the change feed stands ([`Store::last_seq`]).
    pub change_feed_at: u64,
}

impl Store {
    /// Held through a user action that queues a self-state op (the
    /// record's change and the op queued for it) and through the
    /// application of a merged self-state message (which keys this device
    /// has ops pending for, and the records written from that), so that
    /// neither runs inside the other: an action that landed between the
    /// merge's look at the pending keys and its write was undone by an
    /// older entry (decision mimid-1wgh.258; bead mimid-hehk.273).
    /// A `std::sync::Mutex`, never held across an await.
    // ponytail: one lock per store for every key, so a large snapshot's
    // application holds up a rename of any contact for its length; the
    // upgrade is a lock per self-state key.
    pub(crate) fn self_state_turn(&self) -> MutexGuard<'_, ()> {
        lock(&self.self_state_turn)
    }
}

/// Runs blocking work on Tokio's blocking pool, so a runtime worker can
/// run other tasks while it waits. A panic in `work` is resumed on the
/// caller, as if it had run there; a task cancelled because the runtime
/// is shutting down is a panic here.
pub(crate) async fn offload<T>(work: impl FnOnce() -> T + Send + 'static) -> T
where
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(work).await {
        Ok(value) => value,
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(error) => panic!("a blocking task was cancelled: {error}"),
    }
}

/// Locks `mutex`, through a poisoning: what it guards is a list a panic
/// cannot leave half changed.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Marks a committed save on the two tables it wrote: the self-state
/// registers, then the records, with the registers let go in between.
///
/// The guard comes in by value so that the compiler keeps that order
/// rather than a comment. [`Store::migrate_to_self_room`] holds the
/// records while it waits for the registers, so a save that held the
/// registers while it waited for the records deadlocked against a sync
/// round -- every worker then piling up behind the records, which stops
/// the runtime serving anything at all -- at about one full test run in
/// five (bead mimid-2rmh).
///
/// Neither mark is read through the other (`written` clears the
/// registers' changed set, `saved_to` names the database the records
/// came from) and the whole of a save runs under the write gate's turn,
/// so no other save sees the moment between them.
fn mark_saved(
    mut self_state: MutexGuard<'_, crate::self_state::merge::SelfStateTable>,
    records: &Mutex<State>,
    id: u64,
) {
    self_state.written();
    drop(self_state);
    lock(records).saved_to(id);
}

/// The blob ids `attachments` name.
pub(crate) fn blobs_of(attachments: &[crate::record::Attachment]) -> BTreeSet<String> {
    attachments.iter().map(|a| a.blob_id.clone()).collect()
}

/// The blob ids `state` and the front ends in `frontends` name.
/// Gives a save's marked keys back to the state unless the save
/// commits ([`State::take_dirty`]).
///
/// A guard rather than a line on each path out of [`Store::write`],
/// because there are five of them, two are a `?`, and the cost of
/// missing one is a record that is never written and is gone at the
/// next restart with no error anywhere.
struct ReturnMarks<'a> {
    state: &'a Mutex<State>,
    taken: Option<crate::state::Dirty>,
}

impl ReturnMarks<'_> {
    /// The save committed: the marks are not owed back.
    fn kept(&mut self) {
        self.taken = None;
    }
}

impl Drop for ReturnMarks<'_> {
    fn drop(&mut self) {
        if let Some(dirty) = self.taken.take() {
            self.state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .return_dirty(dirty);
        }
    }
}

fn named_blobs_of(state: &State, frontends: &Mutex<Vec<Arc<dyn Frontend>>>) -> BTreeSet<String> {
    let frontends = lock(frontends).clone();
    let mut ids = referenced_blobs_of(state);
    for frontend in &frontends {
        ids.extend(frontend.named_blobs(state));
    }
    ids
}

/// [`Store::referenced_blobs`] of `state`.
fn referenced_blobs_of(state: &State) -> BTreeSet<String> {
    // A queued retraction keeps what it took, to give back if the hub
    // refuses it (crate::queued).
    let queued = state.queued_changes.iter().filter_map(|q| match &q.undo {
        crate::queued::Undo::Retraction { before, .. } => Some(before.attachments.iter()),
        _ => None,
    });
    state
        .messages()
        .values()
        .map(|m| m.attachments.iter())
        .chain(queued)
        .flatten()
        .map(|a| a.blob_id.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`ReturnMarks`] gives a save's keys back when it is dropped
    /// without [`ReturnMarks::kept`], and keeps them when the save
    /// committed.
    ///
    /// Tested here rather than through a failing save because the
    /// failure it guards is a SQLite error inside the write, and
    /// arranging one through the whole store is more machinery than
    /// the twelve lines it would cover. What a failed save costs when
    /// the marks are dropped is pinned at the other end, on the
    /// database itself:
    /// `db::tests::a_failed_save_leaves_its_marks_for_the_next_one`.
    #[test]
    fn a_save_that_does_not_commit_gives_its_marks_back() {
        let state = Mutex::new(State::new("mimi://a.example/u/bob"));
        {
            let mut marked = State::new("mimi://a.example/u/bob");
            marked.read_position_or_new("C1".to_owned(), "R1".to_owned());
            let (taken, _) = marked.take_dirty(None);
            assert!(!taken.is_empty(), "the fixture marks a key");
            let _marks = ReturnMarks {
                state: &state,
                taken: Some(taken),
            };
        }
        assert!(
            !lock(&state).take_dirty(None).0.is_empty(),
            "dropped without kept(): the keys are back on the state"
        );

        {
            let mut marked = State::new("mimi://a.example/u/bob");
            marked.read_position_or_new("C2".to_owned(), "R1".to_owned());
            let (taken, _) = marked.take_dirty(None);
            let mut marks = ReturnMarks {
                state: &state,
                taken: Some(taken),
            };
            marks.kept();
        }
        assert!(
            lock(&state).take_dirty(None).0.is_empty(),
            "the save committed: its keys are spent, not owed back"
        );
    }

    /// [`mark_saved`] lets the self-state registers go before it asks
    /// for the records, so a sync round that holds the records while it
    /// waits for the registers (`Store::migrate_to_self_room`) cannot
    /// deadlock against a save (bead mimid-2rmh).
    ///
    /// Tested on the two mutexes rather than through a save because the
    /// deadlock needs a save's tail to meet a sync round between two
    /// acquisitions, and from outside the store that interleaving can
    /// only be waited for. To see it fail, put `saved_to` back inside
    /// the guard's scope in [`mark_saved`].
    #[test]
    fn a_save_lets_the_self_state_registers_go_before_it_marks_the_records() {
        use std::sync::mpsc;

        let registers = Arc::new(Mutex::new(
            crate::self_state::merge::SelfStateTable::default(),
        ));
        let records = Arc::new(Mutex::new(State::new("mimi://a.example/u/bob")));
        // The records, held as a sync round holds them while it waits
        // for the registers.
        let held = lock(&records);

        let (took, taken) = mpsc::channel();
        let saving = std::thread::spawn({
            let registers = Arc::clone(&registers);
            let records = Arc::clone(&records);
            move || {
                let guard = lock(&registers);
                took.send(()).expect("the test is still waiting");
                mark_saved(guard, &records, 7);
            }
        });
        // The save has the registers: whatever it does with them next is
        // what this test is about.
        taken.recv().expect("the save took the registers");

        let (got, reached) = mpsc::channel();
        let probing = std::thread::spawn({
            let registers = Arc::clone(&registers);
            move || {
                let _registers = lock(&registers);
                // Ignored: with the bound already past, the test has
                // gone and this would panic a second thread over it.
                let _ = got.send(());
            }
        });
        // The bound is the failure, not a wait for an event: deadlocked,
        // nothing ever reports, and this says so in seconds rather than
        // hanging the run to nextest's ten-minute kill (bead mimid-gn1w).
        reached
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the save let the registers go while the records were held");

        drop(held);
        saving.join().expect("the save finished");
        probing.join().expect("the probe finished");
        assert!(
            lock(&records).take_dirty(Some(7)).1,
            "the records were marked as the database's"
        );
    }
}
