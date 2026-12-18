//! What runs around a [`Store`] while it serves: the sync loop, the
//! expiry loop, and the live stream's wake-ups (docs/design/purple-mimi.md
//! §5.1 and §5.7). mimid-agent's daemon and any embedder run the same
//! loops through [`Runner`], so their behaviour cannot drift apart.
//!
//! - The sync loop runs [`Store::sync`] (the agent's only journal
//!   consumer) at once, then whenever woken ([`Store::sync_wanted`]: a
//!   write of a front end, the server's push) or after
//!   [`RunnerOptions::sync_interval`] without a wake-up. Before each sync
//!   it runs the caller's [`BeforeSync`] hook, if any; after it, it hands
//!   the outcome to the caller's [`AfterSync`] hook, if any, destroys at
//!   the provider the KeyPackages that would expire before the next
//!   round and an adder's clock skew
//!   ([`Store::retire_expiring_key_packages`]; bead mimid-hehk.320), and
//!   tops the KeyPackages up ([`Store::top_up_key_packages`]), which
//!   replaces them: it lists them only
//!   when the provider's notice says they changed or the last top-up
//!   ended short, and publishes without the agent's lock. When the sync
//!   succeeded it then deletes the private keys of KeyPackages whose
//!   lifetime ended before the sync began and that no pending invite
//!   names ([`Store::forget_expired_key_packages`]; bead mimid-hehk.285). A self-room
//!   snapshot that falls due before the next turn wakes it at its
//!   deadline ([`Store::snapshot_wait`]; [`crate::self_state::snapshot`]),
//!   unless sending into the self room is paused (decision
//!   mimid-1wgh.249 A; [`crate::self_state::own_leaves`]), and so do
//!   read positions held for the self room ([`Store::read_sync_wait`];
//!   [`crate::self_state::read_timer`]). Between the
//!   two hooks, when the provider has become unreachable or reachable
//!   again by the sync's outcome, it tells the user with one notice
//!   ([`crate::reachability`], beads mimid-7n7n.20, mimid-7n7n.28).
//!   Last, it publishes the round as finished ([`Store::sync_rounds`]),
//!   whether or not it wrote anything to the change feed.
//!
//! - With [`RunnerOptions::startup`] set, the first round of every runner
//!   sharing the [`StartupGate`] takes one of its permits before its
//!   first [`BeforeSync`] hook and holds it until after its first
//!   KeyPackage top-up. A daemon gives all its users one gate, so a
//!   bounded number of users do their initial sync and top-up at once
//!   instead of the whole table queueing on the one SQLite writer
//!   (docs/design/multi-user-agent.md §5.2; bead mimid-vc8m.15). The
//!   permit is released however the round ends, including a failed
//!   sync, and a waiting runner also wakes at its stop signal.
//! - The expiry loop deletes messages at their expiry
//!   ([`Store::expire_now`]): at once, then at each next deadline, when a
//!   nearer one may have come ([`Store::expiry_wanted`]), and at least
//!   every [`EXPIRY_RECHECK`]. It also sweeps the blob store of files
//!   nothing names that are past an upload's hour
//!   ([`Store::sweep_blobs`]): when it starts, so a crash's leftovers go
//!   at the next start, and then every [`SWEEP_INTERVAL`].
//! - With the live stream ([`RunnerOptions::stream_wake`]), each
//!   `Deliver`, `Position` or `Changed` wakes the sync loop, and so does
//!   each reconnection delay as it runs out while the stream is down
//!   (doubling from `mimid_agent_core::RETRY_MIN` to `RETRY_MAX`, with
//!   jitter), so the sync opens it again.
//!
//! Every loop ends when the stop signal turns `true`, at the end of the
//! step it is in: a sync or an expiry pass is not cut, except that a
//! sync sends no more of the self-state queue, which is saved and goes
//! at the next start ([`Store::stopping`]; decision mimid-1wgh.260).[`Runner::join`]
//! waits for that however long it takes; [`Runner::join_within`] waits a
//! grace period and then aborts what is left, which an embedder releasing
//! an account needs (docs/design/purple-mimi.md §6.3 items 8 to 10).
//!
//! # Limitations
//!
//! - Failures are logged and retried at the next turn, never returned.
//!   One that means the provider cannot be reached is told to the user
//!   once, as one notice ([`crate::reachability`]); an
//!   embedder that must act on a failure otherwise (close the account)
//!   installs an [`AfterSync`] hook.
//! - A sync's problems are logged as `agent_sync_problem` at most once
//!   per [`mimid_telemetry::refusals::WINDOW`], whatever room or kind
//!   they are (bead mimid-hehk.158): a member flooding one room hides,
//!   in the log for that window, another room's problem. The user's
//!   notice and `mimid.refusals` have every one.
//! - A hook runs inside the sync loop, which waits for it: one that
//!   blocks holds the next sync up.
//! - Nothing here watches the state lock or takes an account over; that
//!   is the embedder's.
//! - KeyPackages near their expiry are destroyed before their
//!   replacements are published, so for the round trips between the two
//!   the provider holds fewer than the target; and a round held up past
//!   [`RunnerOptions::sync_interval`] (a slow sync, a stopped agent) can
//!   still let them expire first. The provider's own sweep then destroys
//!   them and its `Changed` brings the replacements.
//! - Nothing lists the KeyPackages again on a timer: a KeyPackage handed
//!   out with no `Changed` from the provider is replaced at the next
//!   subscription (a reconnect, a restart), not before.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use mimid_agent_core::{Agent, AgentError, Notice};
use mimid_telemetry::refusals::Refusal;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tracing::Instrument;

use crate::reachability::Reachability;
use crate::{Store, SyncError, SyncReport};

/// The longest the expiry loop sleeps without looking again, so a clock
/// set forward is noticed. INVENTED VALUE, NOT FROM SPEC.
pub const EXPIRY_RECHECK: Duration = Duration::from_secs(60);

/// How often the expiry loop sweeps the blob store
/// ([`Store::sweep_blobs`]): a quarter of the hour an unreferenced upload
/// is kept ([`crate::blobs::MIN_UNREFERENCED_AGE`]), so a file nothing
/// names is gone at most a quarter past its hour, while the sweep, which
/// lists the directory and reads every record, runs four times an hour.
/// Derived from that hour; the quarter is INVENTED, NOT FROM SPEC.
pub const SWEEP_INTERVAL: Duration =
    Duration::from_secs(crate::blobs::MIN_UNREFERENCED_AGE.as_secs() / 4);

/// The rounds of a [`Runner`]'s sync loop so far, as
/// [`Store::sync_rounds`] publishes them at the end of each: its sync,
/// the hooks and the KeyPackage top-up.
///
/// The change feed ([`Store::subscribe`]) says when a round wrote
/// records. [`SyncRound::progressed`] also counts a round that read
/// something no record shows, such as a Commit that moved a room's epoch
/// and changed nothing else: a caller that tried something the agent was
/// not ready for (a send refused because the room moved on, protocol-07
/// §5.4) waits for it to move, then tries again. A front end could show
/// when the agent last heard from its provider
/// ([`SyncRound::last_success_ms`]).
///
/// The fields are counts, so a receiver that missed rounds (a `watch`
/// channel keeps only the last value) still tells that they happened.
/// It holds counts and a time, nothing of the user's and no secret.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SyncRound {
    /// How many rounds have finished since the store was made: `0`
    /// before the first.
    pub number: u64,
    /// How many of them made progress or may have: their sync fetched a
    /// Message from the provider ([`SyncReport::fetched`]), or failed,
    /// after which what it had handled is not known here.
    pub progressed: u64,
    /// Whether the last round's sync ([`Store::sync`]) succeeded. One
    /// that failed is retried at the next turn ([`SyncError`]).
    pub succeeded: bool,
    /// When the last round whose sync succeeded finished, in milliseconds
    /// since the Unix epoch; `None` before one has.
    pub last_success_ms: Option<u64>,
}

/// The shared bound on users' initial syncs and KeyPackage top-ups
/// (docs/design/multi-user-agent.md §5.2; bead mimid-vc8m.15).
///
/// A daemon makes one gate for all its users and gives a clone to every
/// user's [`Runner`]. Each runner takes one permit for its first round
/// and returns it when that round, its hooks and its first KeyPackage
/// top-up have finished. The gate is fair: a permit a runner returns
/// goes to the runner that has waited longest, and a runner whose sync
/// fails returns its permit like any other. Clones share one set of
/// permits; a gate made for `initial_syncs` of zero still admits one,
/// since no user can start without a permit.
#[derive(Debug, Clone)]
pub struct StartupGate {
    bound: usize,
    permits: Arc<Semaphore>,
}

impl StartupGate {
    /// At most `initial_syncs` initial rounds at once, at least one.
    #[must_use]
    pub fn new(initial_syncs: usize) -> Self {
        let bound = initial_syncs.max(1);
        Self {
            bound,
            permits: Arc::new(Semaphore::new(bound)),
        }
    }

    /// How many initial rounds this gate admits at once.
    #[must_use]
    pub fn bound(&self) -> usize {
        self.bound
    }

    /// One permit, or `None` if the gate is closed (it never is: the
    /// gate has no close operation).
    async fn acquire(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.permits).acquire_owned().await.ok()
    }
}

/// What a [`Runner`] runs with.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RunnerOptions {
    /// The longest the sync loop waits without a wake-up.
    pub sync_interval: Duration,
    /// How many KeyPackages to keep outstanding.
    pub key_packages: u32,
    /// The live stream's wake-up ([`Agent::stream_wake`]), or `None`,
    /// with which no stream follower runs and the sync loop waits up to
    /// `sync_interval` between passes.
    pub stream_wake: Option<Arc<Notify>>,
    /// The users' shared bound on initial rounds ([`StartupGate`]), or
    /// `None`, with which this runner's first round starts at once.
    pub startup: Option<Arc<StartupGate>>,
}

impl RunnerOptions {
    /// Syncing at least every `sync_interval`, keeping `key_packages`
    /// KeyPackages outstanding, with no stream wake-up and no startup
    /// gate.
    #[must_use]
    pub fn new(sync_interval: Duration, key_packages: u32) -> Self {
        Self {
            sync_interval,
            key_packages,
            stream_wake: None,
            startup: None,
        }
    }

    /// These options, woken by the live stream's `wake`.
    #[must_use]
    pub fn with_stream_wake(mut self, wake: Option<Arc<Notify>>) -> Self {
        self.stream_wake = wake;
        self
    }

    /// These options, with the first round taking a permit of `startup`.
    #[must_use]
    pub fn with_startup(mut self, startup: Option<Arc<StartupGate>>) -> Self {
        self.startup = startup;
        self
    }
}

/// A step the sync loop runs before each [`Store::sync`], such as taking a
/// changed did:webvh log file.
pub trait BeforeSync: Send {
    /// Runs before a sync. Failures are the hook's to log.
    fn before_sync<'a>(
        &'a mut self,
        store: &'a Store,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

/// A step the sync loop runs after each [`Store::sync`], with what the
/// pass did or why it failed.
///
/// The runner itself only logs a failed sync. An embedder that must tell
/// its user when the agent cannot reach its server learns of it here:
/// purple-mimi reports `MIMI_EV_DISCONNECTED` with `MIMI_ERR_NETWORK`
/// and closes the account (docs/design/purple-mimi.md §7.4; bead
/// mimid-2vxv).
///
/// A failure is not by itself a lost connection: the sync retries at the
/// next turn and nothing is lost either way ([`SyncError`]). Whether to
/// act on one failure or on a run of them is the hook's.
pub trait AfterSync: Send {
    /// Runs after a sync, with its outcome. Failures are the hook's to
    /// log. The sync loop awaits it between passes, holding no lock of
    /// the store's and not the agent, so unlike
    /// [`crate::Frontend::before_save`] it may take the agent
    /// ([`Store::agent`]) or save, letting go before it returns; the
    /// next pass waits for it, so a slow hook delays the next sync.
    fn after_sync<'a>(
        &'a mut self,
        store: &'a Store,
        outcome: Result<&'a SyncReport, &'a SyncError>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

/// The hooks a [`Runner`]'s sync loop runs around each pass, none by
/// default.
#[derive(Default)]
#[non_exhaustive]
pub struct RunnerHooks {
    /// Runs before each sync.
    pub before_sync: Option<Box<dyn BeforeSync>>,
    /// Runs after each sync, with its outcome.
    pub after_sync: Option<Box<dyn AfterSync>>,
}

impl RunnerHooks {
    /// No hooks.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// These hooks, with `hook` run before each sync.
    #[must_use]
    pub fn before(mut self, hook: Box<dyn BeforeSync>) -> Self {
        self.before_sync = Some(hook);
        self
    }

    /// These hooks, with `hook` run after each sync.
    #[must_use]
    pub fn after(mut self, hook: Box<dyn AfterSync>) -> Self {
        self.after_sync = Some(hook);
        self
    }
}

impl std::fmt::Debug for RunnerHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunnerHooks")
            .field("before_sync", &self.before_sync.is_some())
            .field("after_sync", &self.after_sync.is_some())
            .finish()
    }
}

/// The running loops of one store.
#[derive(Debug)]
pub struct Runner {
    tasks: Vec<(&'static str, JoinHandle<()>)>,
}

impl Runner {
    /// Starts the sync loop, the expiry loop and, with
    /// [`RunnerOptions::stream_wake`], the stream follower, on the current
    /// Tokio runtime, each until `stop` turns `true`.
    ///
    /// With [`RunnerOptions::startup`] set, the sync loop's first round
    /// waits for a permit of that gate, so the callers that share the
    /// gate bound their initial syncs and KeyPackage top-ups together
    /// (module documentation). A stop signal ends the wait.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    #[must_use]
    pub fn start(
        store: &Arc<Store>,
        options: RunnerOptions,
        stop: &watch::Receiver<bool>,
        hooks: RunnerHooks,
    ) -> Self {
        // A sync round stops sending the self-state queue at the signal
        // (decision mimid-1wgh.260).
        store.watch_stop(stop.clone());
        // One span per user, around all three of the user's loops (bead
        // mimid-hehk.203): every event a loop logs, including those of the
        // agent and the store it drives, carries the user at the default
        // level.
        let user = tracing::info_span!("user", user = %store.user());
        let mut tasks = vec![
            (
                "sync loop",
                tokio::spawn(
                    sync_loop(
                        Arc::clone(store),
                        stop.clone(),
                        options.sync_interval,
                        options.key_packages,
                        options.startup.clone(),
                        hooks,
                    )
                    .instrument(user.clone()),
                ),
            ),
            (
                "expiry loop",
                tokio::spawn(expiry_loop(Arc::clone(store), stop.clone()).instrument(user.clone())),
            ),
        ];
        if let Some(wake) = options.stream_wake {
            tasks.push((
                "stream follower",
                tokio::spawn(follow_stream(Arc::clone(store), wake, stop.clone()).instrument(user)),
            ));
        }
        Self { tasks }
    }

    /// Waits for every loop to end (after the stop signal), logging one
    /// that panicked. Waits as long as it takes: a loop stuck in a hook
    /// or a request never ends. [`Runner::join_within`] gives up.
    pub async fn join(self) {
        self.stop_within(None).await;
    }

    /// Waits up to `grace` for every loop to end (after the stop
    /// signal), then aborts the ones still running and names them.
    ///
    /// An embedder releasing an account needs this: it waits for the work
    /// in flight, then drops what is left, so that it holds the last
    /// reference to the store and can close the database and release the
    /// state lock (docs/design/purple-mimi.md §6.3 items 8 to 10; bead
    /// mimid-2vxv). Every loop ends at a transaction boundary, and the
    /// journal and the outbox are built so that any cut point is
    /// consistent (§6.4), so an aborted loop loses no state.
    ///
    /// An aborted task is awaited, so when this returns every loop has
    /// dropped its reference to the store. A loop blocked in a
    /// synchronous call cannot be cut at all and is waited for even so.
    pub async fn join_within(self, grace: Duration) -> RunnerStop {
        self.stop_within(Some(grace)).await
    }

    /// [`Runner::join`] with no deadline, [`Runner::join_within`] with
    /// one.
    async fn stop_within(self, grace: Option<Duration>) -> RunnerStop {
        let deadline = grace.map(|grace| tokio::time::Instant::now() + grace);
        let mut stopped = RunnerStop::default();
        for (name, mut task) in self.tasks {
            let ended = match deadline {
                Some(at) => tokio::time::timeout_at(at, &mut task).await.map_err(|_| ()),
                None => Ok((&mut task).await),
            };
            match ended {
                Ok(Ok(())) => {}
                Ok(Err(error)) => log_task_panic(name, &error),
                Err(()) => {
                    task.abort();
                    // The task is awaited so that it has dropped its
                    // reference to the store before this returns.
                    if let Err(error) = task.await
                        && !error.is_cancelled()
                    {
                        log_task_panic(name, &error);
                    }
                    tracing::warn!(
                        name: "agent_task_aborted",
                        task = name,
                        "a loop of the agent did not end within the grace period and was aborted"
                    );
                    stopped.aborted.push(name);
                }
            }
        }
        stopped
    }
}

/// What [`Runner::join_within`] did: which loops had to be aborted
/// because they were still running when the grace period ran out.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RunnerStop {
    /// The loops aborted, by the names [`Runner`] gives them: `"sync
    /// loop"`, `"expiry loop"`, `"stream follower"`.
    pub aborted: Vec<&'static str>,
}

impl RunnerStop {
    /// Whether every loop ended on its own, nothing aborted.
    #[must_use]
    pub fn clean(&self) -> bool {
        self.aborted.is_empty()
    }
}

/// Logs a task that ended abnormally: `agent_task_panicked` for a
/// panic, and a DEBUG line for a cancellation, which is how a task
/// aborted with its connection ends.
pub fn log_task_panic(task: &str, error: &JoinError) {
    if error.is_panic() {
        tracing::error!(
            name: "agent_task_panicked",
            task,
            error = error as &dyn std::error::Error,
            "a task of the agent ended abnormally"
        );
    } else {
        tracing::debug!(
            task,
            error = error as &dyn std::error::Error,
            "a task of the agent was cancelled"
        );
    }
}

/// Reaps every task of `tasks`, logging one that panicked, for the loops
/// that wait for their connections at shutdown.
pub async fn reap_tasks(tasks: &mut JoinSet<()>, task: &str) {
    while let Some(joined) = tasks.join_next().await {
        if let Err(error) = joined {
            log_task_panic(task, &error);
        }
    }
}

/// Resolves once `stop` is `true`, or its sender is gone.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopping| *stopping).await;
}

/// Learns which of the agent's KeyPackages were handed out
/// ([`Agent::refresh_key_packages`]: `ListKeyPackages`, findings log F9)
/// and publishes KeyPackages until `target` are outstanding, all under
/// the caller's hold of the agent: for a caller with no store yet, such
/// as the daemon before it builds one. The runner uses
/// [`Store::top_up_key_packages`], which asks the provider without the
/// agent's lock. A failure is logged; publishing then goes by what the
/// agent knew before.
pub async fn top_up_key_packages(agent: &mut Agent, target: u32) {
    if let Err(error) = agent.refresh_key_packages().await {
        tracing::warn!(
            name: "agent_key_packages_unknown",
            user = %agent.user(),
            error = &error as &dyn std::error::Error,
            "which KeyPackages were handed out could not be read"
        );
    }
    let have = agent.key_packages_outstanding();
    if have >= target {
        return;
    }
    let wanted = target - have;
    match agent.publish_key_packages(wanted).await {
        Ok(()) => tracing::info!(
            name: "agent_key_packages_published",
            user = %agent.user(),
            count = wanted,
            "KeyPackages published"
        ),
        Err(error) => tracing::warn!(
            name: "agent_key_packages_failed",
            user = %agent.user(),
            error = &error as &dyn std::error::Error,
            "publishing KeyPackages failed"
        ),
    }
}

impl Store {
    /// The rounds of the sync loop of a [`Runner`] over this store
    /// ([`SyncRound`]): the receiver is told at the end of each round.
    /// A waiter for one that read something waits for
    /// [`SyncRound::progressed`] to move
    /// (`tokio::sync::watch::Receiver::wait_for`); a waiter for any
    /// round at all is woken at every [`RunnerOptions::sync_interval`],
    /// even when nothing came.
    ///
    /// Only a runner's rounds are published: a [`Store::sync`] called by
    /// anything else moves nothing here, so a caller that syncs by hand
    /// and waits on this is not woken by its own sync. With no runner
    /// over the store it stays at [`SyncRound::default`].
    #[must_use]
    pub fn sync_rounds(&self) -> watch::Receiver<SyncRound> {
        self.rounds.subscribe()
    }

    /// Publishes a finished round of the sync loop
    /// ([`Store::sync_rounds`]), whose sync had `outcome`.
    fn round_finished(&self, outcome: Result<&SyncReport, &SyncError>) {
        let now = crate::sync::now_ms();
        self.rounds.send_modify(|round| {
            round.number += 1;
            if outcome.map_or(true, |report| report.fetched > 0) {
                round.progressed += 1;
            }
            round.succeeded = outcome.is_ok();
            if round.succeeded {
                round.last_success_ms = Some(now);
            }
        });
    }

    /// Publishes KeyPackages until `target` are outstanding, asking the
    /// provider through its handle ([`Store::provider`]) and taking the
    /// agent only briefly between the requests (bead
    /// mimid-1wgh.177.1.40, plan B):
    ///
    /// 1. The account's KeyPackages are listed only when the provider's
    ///    notice says they changed (a `Changed` naming `KeyPackage`, as
    ///    when one is handed out, or a new subscription;
    ///    docs/design/binary-live-stream.md §7), or the last top-up ended
    ///    short of its target. The agent learns from the list which of
    ///    its own were handed out (`Agent::apply_key_package_list`; a
    ///    KeyPackage published while the list was on its way is kept,
    ///    invariant I3).
    /// 2. For each one missing: one is minted under the agent
    ///    (`Agent::mint_key_packages`), published without it, and
    ///    recorded under it (`Agent::record_published`). A publish that
    ///    fails settles the minted KeyPackage
    ///    (`Agent::key_package_not_published`): a refusal or a "later"
    ///    deletes its private keys, an unanswered publish keeps them and
    ///    the next pass sends the same bytes again (bead mimid-hehk.176).
    ///
    /// A list or publish that fails sets the notice again (invariant I4),
    /// and a top-up that ends short lists at the next one. Failures are
    /// logged, as by [`top_up_key_packages`].
    pub async fn top_up_key_packages(&self, target: u32) {
        let provider = self.provider();
        let short = self.key_packages_short.load(Ordering::SeqCst);
        if provider.take_changed(Notice::KeyPackage) || short {
            match provider.key_package_ids().await {
                Ok(list) => {
                    if let Err(error) = self.agent.lock().await.apply_key_package_list(list).await {
                        tracing::warn!(
                            name: "agent_key_packages_unknown",
                            user = %self.user(),
                            error = &error as &dyn std::error::Error,
                            "which KeyPackages were handed out could not be recorded"
                        );
                    }
                }
                Err(error) => {
                    provider.mark_changed(Notice::KeyPackage);
                    tracing::warn!(
                        name: "agent_key_packages_unknown",
                        user = %self.user(),
                        error = &error as &dyn std::error::Error,
                        "which KeyPackages were handed out could not be read"
                    );
                }
            }
        }
        let have = self.agent.lock().await.key_packages_outstanding();
        let wanted = target.saturating_sub(have);
        let (published, failure) = self.publish_some(wanted).await;
        self.key_packages_short
            .store(published < wanted, Ordering::SeqCst);
        if let Err(error) = failure {
            tracing::warn!(
                name: "agent_key_packages_failed",
                user = %self.user(),
                error = &error as &dyn std::error::Error,
                "publishing KeyPackages failed"
            );
        }
    }

    /// Destroys at the provider the agent's outstanding KeyPackages whose
    /// lifetime ends within `lead` of `now` (seconds since the Unix epoch;
    /// `Agent::key_packages_expiring`, bead mimid-hehk.320), so the next
    /// [`Store::top_up_key_packages`] replaces them before they expire:
    /// how many are no longer outstanding. Each is destroyed without the
    /// agent's lock and recorded under it (`Agent::record_destroyed`), as
    /// a publish is; one the provider no longer has (`notFound`: handed
    /// out, or expired) is recorded too. Any other failure stops it, is
    /// logged, and sets the provider's notice, so the next top-up lists;
    /// the next round tries again.
    ///
    /// The runner calls it before each top-up with `lead` its
    /// [`RunnerOptions::sync_interval`] plus
    /// [`mimid_agent_core::KEY_PACKAGE_EXPIRY_MARGIN`]: a KeyPackage
    /// still outstanding after one round lasts at least until the next
    /// round, plus the clock skew an adder may have.
    pub async fn retire_expiring_key_packages(&self, now: u64, lead: Duration) -> u32 {
        let expiring = self.agent.lock().await.key_packages_expiring(now, lead);
        let ids = match expiring {
            Ok(ids) => ids,
            Err(error) => {
                tracing::warn!(
                    name: "agent_key_packages_renewal_failed",
                    user = %self.user(),
                    error = &error as &dyn std::error::Error,
                    "KeyPackages near their expiry could not be renewed"
                );
                return 0;
            }
        };
        let provider = self.provider();
        let mut retired = 0;
        for id in &ids {
            let destroyed = match provider.destroy_key_package(id).await {
                Err(AgentError::Method { kind, .. }) if kind == "notFound" => Ok(()),
                other => other,
            };
            let recorded = match destroyed {
                Ok(()) => self.agent.lock().await.record_destroyed(id).await,
                Err(error) => {
                    provider.mark_changed(Notice::KeyPackage);
                    Err(error)
                }
            };
            if let Err(error) = recorded {
                tracing::warn!(
                    name: "agent_key_packages_renewal_failed",
                    user = %self.user(),
                    error = &error as &dyn std::error::Error,
                    "KeyPackages near their expiry could not be renewed"
                );
                break;
            }
            retired += 1;
        }
        if retired > 0 {
            tracing::info!(
                name: "agent_key_packages_retired",
                user = %self.user(),
                count = retired,
                "KeyPackages near their expiry destroyed, to be replaced"
            );
        }
        retired
    }

    /// Deletes the private keys of the agent's KeyPackages whose lifetime
    /// ended and that no pending invite names
    /// (`Agent::forget_expired_key_packages`; bead mimid-hehk.285), given
    /// that a sync begun at `caught_up_at` (seconds since the Unix epoch)
    /// succeeded. A failure is logged, and the next round tries again.
    pub async fn forget_expired_key_packages(&self, caught_up_at: u64) {
        match self
            .agent
            .lock()
            .await
            .forget_expired_key_packages(caught_up_at)
            .await
        {
            Ok(0) => {}
            Ok(count) => tracing::info!(
                name: "agent_key_packages_expired",
                user = %self.user(),
                count,
                "private keys of expired KeyPackages deleted"
            ),
            Err(error) => tracing::warn!(
                name: "agent_key_packages_expiry_failed",
                user = %self.user(),
                error = &error as &dyn std::error::Error,
                "deleting the private keys of expired KeyPackages failed"
            ),
        }
    }

    /// Publishes `wanted` KeyPackages one at a time, minted and recorded
    /// under the agent and sent without it, as
    /// [`Store::top_up_key_packages`] does: how many were published, and
    /// the failure that stopped it, if any.
    async fn publish_some(&self, wanted: u32) -> (u32, Result<(), AgentError>) {
        let provider = self.provider();
        let mut published = 0;
        let mut failure = Ok(());
        for _ in 0..wanted {
            // One at a time, so a publish that fails leaves one minted
            // KeyPackage unsettled, which `Agent::key_package_not_published`
            // then deletes or keeps to send again (bead mimid-hehk.176).
            let minted = self.agent.lock().await.mint_key_packages(1).await;
            let bytes = match minted.map(|mut minted| minted.pop()) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => break,
                Err(error) => {
                    failure = Err(error);
                    break;
                }
            };
            let recorded = match provider.publish_key_package(&bytes).await {
                Ok(done) => {
                    self.agent
                        .lock()
                        .await
                        .record_published(done.id, done.sequence)
                        .await
                }
                Err(error) => {
                    // What the provider holds is not known now.
                    provider.mark_changed(Notice::KeyPackage);
                    self.agent
                        .lock()
                        .await
                        .key_package_not_published(bytes, &error)
                        .await;
                    Err(error)
                }
            };
            match recorded {
                Ok(()) => published += 1,
                Err(error) => {
                    failure = Err(error);
                    break;
                }
            }
        }
        if published > 0 {
            tracing::info!(
                name: "agent_key_packages_published",
                user = %self.user(),
                count = published,
                "KeyPackages published"
            );
        }
        (published, failure)
    }

    /// Lists the account's KeyPackages at the provider now, without the
    /// agent's lock, and records which of this device's were handed out
    /// (`Agent::apply_key_package_list`): how many the provider still
    /// holds (bead mimid-1wgh.138.11). A list that fails sets the
    /// provider's notice again, so the next top-up lists.
    ///
    /// # Errors
    ///
    /// The errors of reaching the provider, and of recording the list.
    pub async fn count_key_packages(&self) -> Result<u32, AgentError> {
        let provider = self.provider();
        let list = match provider.key_package_ids().await {
            Ok(list) => list,
            Err(error) => {
                provider.mark_changed(Notice::KeyPackage);
                return Err(error);
            }
        };
        self.agent.lock().await.apply_key_package_list(list).await
    }

    /// Publishes `n` more KeyPackages now, whatever the stock (bead
    /// mimid-1wgh.138.11), as [`Store::top_up_key_packages`] publishes
    /// them: how many were published, and the failure that stopped it,
    /// those published before it staying published. The agent refuses
    /// before minting any when the provider does not accept this
    /// identity's credential type.
    pub async fn publish_key_packages(&self, n: u32) -> (u32, Result<(), AgentError>) {
        self.publish_some(n).await
    }
}

/// The sync loop (module documentation).
async fn sync_loop(
    store: Arc<Store>,
    mut stop: watch::Receiver<bool>,
    interval: Duration,
    key_packages: u32,
    startup: Option<Arc<StartupGate>>,
    mut hooks: RunnerHooks,
) {
    let sync_now = Arc::clone(store.sync_wanted());
    let mut reachability = Reachability::new();
    let mut first_round = true;
    loop {
        if *stop.borrow() {
            return;
        }
        // The first round holds one of the shared startup permits from
        // before its first hook until after its first KeyPackage top-up
        // (module documentation). Dropping it on every path, a failed
        // sync included, lets the next user start.
        let startup_permit = if first_round {
            match &startup {
                Some(gate) => {
                    tokio::select! {
                        biased;
                        () = stopped(&mut stop) => return,
                        permit = gate.acquire() => match permit {
                            Some(permit) => Some(permit),
                            // The gate has no close operation.
                            None => return,
                        },
                    }
                }
                None => None,
            }
        } else {
            None
        };
        if let Some(hook) = hooks.before_sync.as_mut() {
            hook.before_sync(&store).await;
        }
        let began = crate::sync::now_ms() / 1000;
        let outcome = store.sync().await;
        match &outcome {
            Ok(report) => log_report(store.user(), report),
            Err(error) => log_sync_failed(store.user(), error),
        }
        // Before the hook, so an embedder's hook sees the notice the
        // front ends do (bead mimid-7n7n.20).
        if let Some(reachable) = reachability.observe(outcome.as_ref(), std::time::Instant::now()) {
            store.tell_reachability(reachable).await;
        }
        if let Some(hook) = hooks.after_sync.as_mut() {
            hook.after_sync(&store, outcome.as_ref()).await;
        }
        store
            .retire_expiring_key_packages(
                crate::sync::now_ms() / 1000,
                interval.saturating_add(mimid_agent_core::KEY_PACKAGE_EXPIRY_MARGIN),
            )
            .await;
        store.top_up_key_packages(key_packages).await;
        if outcome.is_ok() {
            store.forget_expired_key_packages(began).await;
        }
        store.round_finished(outcome.as_ref());
        drop(startup_permit);
        first_round = false;
        // A self-room snapshot due sooner than the next turn is sent by
        // the sync at its deadline (crate::self_state::snapshot), and so
        // are held reads (crate::self_state::read_timer).
        let wait = [store.snapshot_wait(), store.read_sync_wait()]
            .into_iter()
            .flatten()
            .fold(interval, Duration::min);
        tokio::select! {
            () = stopped(&mut stop) => return,
            () = tokio::time::sleep(wait) => {}
            () = sync_now.notified() => {}
        }
    }
}

/// The expiry loop (module documentation).
async fn expiry_loop(store: Arc<Store>, mut stop: watch::Receiver<bool>) {
    let wanted = Arc::clone(store.expiry_wanted());
    let mut next_sweep = tokio::time::Instant::now();
    loop {
        if tokio::time::Instant::now() >= next_sweep {
            next_sweep += SWEEP_INTERVAL;
            // Lists the directory and reads every record: off the
            // runtime's threads.
            let sweeping = Arc::clone(&store);
            let swept = tokio::task::spawn_blocking(move || {
                sweeping.sweep_blobs(std::time::SystemTime::now())
            })
            .await
            .unwrap_or(0);
            if swept > 0 {
                tracing::info!(
                    name: "agent_blobs_swept",
                    count = swept,
                    "blob files nothing names were deleted"
                );
            }
        }
        match store.expire_now().await {
            Ok(0) => {}
            Ok(count) => tracing::info!(
                name: "agent_messages_expired",
                count,
                "messages deleted at their expiry"
            ),
            Err(error) => tracing::warn!(
                name: "agent_expiry_save_failed",
                error = &error as &dyn std::error::Error,
                "messages deleted at their expiry were not saved; the next save writes them"
            ),
        }
        let wait = store.next_expiry().map_or(EXPIRY_RECHECK, |at| {
            let now = crate::sync::now_ms();
            Duration::from_millis(at.saturating_sub(now)).min(EXPIRY_RECHECK)
        });
        let wait = wait.min(next_sweep.saturating_duration_since(tokio::time::Instant::now()));
        tokio::select! {
            () = stopped(&mut stop) => return,
            () = tokio::time::sleep(wait) => {}
            () = wanted.notified() => {}
        }
    }
}

/// Wakes the sync loop each time the live stream has something, until
/// stopped.
async fn follow_stream(store: Arc<Store>, wake: Arc<Notify>, mut stop: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            () = wake.notified() => store.sync_wanted().notify_one(),
            () = stopped(&mut stop) => return,
        }
    }
}

/// A failed sync, with the error whole: the subscriber renders the
/// error's sources beneath it, so a front end's own reason reaches the
/// log as it does the hook ([`SyncError`]; bead mimid-hehk.354).
fn log_sync_failed(user: &str, error: &SyncError) {
    tracing::warn!(
        name: "agent_sync_failed",
        user = %user,
        error = error as &dyn std::error::Error,
        "sync with the server failed"
    );
}

fn log_report(user: &str, report: &SyncReport) {
    for room in &report.joined {
        tracing::info!(
            name: "agent_room_joined",
            user = %user,
            room_id = %room,
            "joined a room"
        );
    }
    for problem in &report.problems {
        // One line per window, however many a sender causes (bead
        // mimid-hehk.158); the user's notice has every one. Recorded as
        // `&str`, which the text format writes quoted and escaped, as the
        // problem may carry a sender's text (bead mimid-hehk.168).
        if let Some(suppressed) = Refusal::AgentSyncProblem.count() {
            tracing::warn!(
                name: "agent_sync_problem",
                user = %user,
                problem = problem.as_str(),
                suppressed,
                "the agent reported a problem"
            );
        }
    }
    tracing::debug!(
        messages = report.messages,
        pending_invites = report.pending_invites.len(),
        skipped = ?report.skipped,
        "sync done"
    );
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use super::*;

    /// A gate made for two admits two at a time, never a third, and a
    /// returned permit is available to the next taker (bead
    /// mimid-vc8m.15).
    #[test]
    fn a_startup_gate_admits_no_more_than_its_bound() {
        let gate = StartupGate::new(2);
        let first = Arc::clone(&gate.permits)
            .try_acquire_owned()
            .expect("the first permit");
        let second = Arc::clone(&gate.permits)
            .try_acquire_owned()
            .expect("the second permit");
        assert!(
            Arc::clone(&gate.permits).try_acquire_owned().is_err(),
            "a third initial sync started with a bound of two"
        );
        drop(first);
        let third = Arc::clone(&gate.permits)
            .try_acquire_owned()
            .expect("the returned permit");
        assert!(Arc::clone(&gate.permits).try_acquire_owned().is_err());
        drop((second, third));

        // Zero still admits one: no user could start otherwise.
        let one = StartupGate::new(0);
        assert_eq!(one.bound(), 1);
        let only = Arc::clone(&one.permits)
            .try_acquire_owned()
            .expect("the one permit");
        assert!(Arc::clone(&one.permits).try_acquire_owned().is_err());
        drop(only);
    }

    /// A runner waiting for the one permit takes it when the holder
    /// returns it: the permit is the event, not a timer (bead
    /// mimid-vc8m.15).
    #[tokio::test]
    async fn a_returned_startup_permit_wakes_the_next_waiter() {
        let gate = Arc::new(StartupGate::new(1));
        let held = gate.acquire().await.expect("the one permit");
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let waiter = tokio::spawn({
            let gate = Arc::clone(&gate);
            async move {
                let _permit = gate.acquire().await.expect("the gate stays open");
                entered_tx.send(()).expect("the test waits");
                release_rx.await.expect("the test releases");
            }
        });
        drop(held);
        entered_rx.await.expect("the waiter did not get the permit");
        release_tx.send(()).expect("the waiter still waits");
        waiter.await.unwrap();
    }

    /// The text log `emit` writes, through the format the binaries use
    /// when `[log] format` is text.
    fn text_of(emit: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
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

    /// The text log `log_report` writes for `report`.
    fn text_log(report: &SyncReport) -> String {
        text_of(|| log_report("mimi://a.example/u/alice", report))
    }

    /// The text log a failed sync writes.
    fn sync_failure_log(error: &SyncError) -> String {
        text_of(|| log_sync_failed("mimi://a.example/u/alice", error))
    }

    fn problems(problems: Vec<String>) -> SyncReport {
        SyncReport {
            problems,
            ..SyncReport::default()
        }
    }

    /// Bead mimid-hehk.203: the rate-limited sync-problem event still says
    /// whose sync it was.
    #[test]
    fn a_sync_problem_names_its_user() {
        let token = "a-live-stream-token-that-must-not-be-logged";
        let log = text_log(&problems(vec!["a sender's problem".to_owned()]));
        assert!(log.contains("the agent reported a problem"), "{log}");
        assert!(log.contains("user="), "{log}");
        assert!(log.contains("mimi://a.example/u/alice"), "{log}");
        assert!(!log.contains(token), "{log}");
    }

    /// Bead mimid-hehk.158: ten thousand problems in one report, as a
    /// room member sending ten thousand refused messages causes, write
    /// one line, and every one is counted. The window is process-wide,
    /// so this must be the first `agent_sync_problem` of its process, as
    /// nextest runs it.
    #[test]
    fn sync_problems_are_rate_limited() {
        let before = Refusal::AgentSyncProblem.total();
        let log = text_log(&problems(
            (0..10_000).map(|n| format!("problem {n}")).collect(),
        ));
        // The text format does not write the event's name.
        assert_eq!(
            log.matches("the agent reported a problem").count(),
            1,
            "{log}"
        );
        assert_eq!(Refusal::AgentSyncProblem.total() - before, 10_000);
    }

    /// Bead mimid-hehk.168: a problem carrying a sender's newline and
    /// terminal escape stays one line, with neither written raw. As
    /// above, the first `agent_sync_problem` of its process.
    #[test]
    fn a_sync_problem_cannot_forge_log_lines() {
        let forged = "x\n2026-12-14T00:00:00Z  INFO agent_login: forged\u{1b}[2J".to_owned();
        let log = text_log(&problems(vec![forged]));
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(!log.contains('\u{1b}'), "{log}");
        assert!(log.contains(r"x\n2026"), "{log}");
    }

    /// Bead mimid-hehk.354: a front end's failure reaches the sync log
    /// with the outer error and the source it failed from, not the
    /// outer message alone.
    #[test]
    fn a_failed_sync_logs_the_front_end_error_and_its_source() {
        #[derive(Debug, thiserror::Error)]
        #[error("the test front end could not show the changes")]
        struct Outer(#[source] Inner);

        #[derive(Debug, thiserror::Error)]
        #[error("its change feed is closed")]
        struct Inner;

        let error = SyncError::Save(crate::FileError::Frontend(Box::new(Outer(Inner))));
        let log = sync_failure_log(&error);
        assert!(
            log.contains("the test front end could not show the changes"),
            "{log}"
        );
        assert!(log.contains("its change feed is closed"), "{log}");
    }
}
