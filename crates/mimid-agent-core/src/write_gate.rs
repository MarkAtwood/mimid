//! The write gate: one first-come, first-served queue in front of every
//! write transaction this process makes on one database file
//! (docs/design/multi-user-agent.md §5; bead mimid-vc8m.9). INVENTED,
//! NOT FROM SPEC: MIMI says nothing about how a client stores its state.
//!
//! SQLite lets one connection write at a time and makes the others wait
//! in its busy handler, which polls with sleeps and serves no one in
//! order: a user whose sync loop commits again the moment it commits can
//! keep another user's send waiting for a whole backlog. The gate puts
//! the agent's writers in one line instead. A writer waits for a
//! [`Turn`], in the order the writers came, behind every turn taken
//! before it; the transaction runs under the turn; dropping the turn
//! hands the gate to the next writer.
//!
//! **Waiting does not block a thread** (bead mimid-vc8m.12). Async code
//! awaits [`WriteGate::turn`], which yields until the turn comes, so the
//! runtime's threads go on serving every other task while a long
//! transaction ahead runs; it then writes synchronously and drops the
//! turn before its next await. The synchronous writes under that turn
//! ([`WriteGate::begin`], the agent's `save`) take a turn within it,
//! which does not wait. [`WriteGate::enter`] waits by blocking, for code
//! with no await to take the turn at (the CLI, on a thread of the
//! blocking pool; synchronous tests); on a thread that runs async tasks
//! a build with debug assertions aborts there, so a write path that
//! missed its `turn().await` fails its tests.
//!
//! **Where the gate is taken.** Where a write transaction is opened, so
//! a caller cannot forget it: [`WriteGate::begin`] opens an `IMMEDIATE`
//! transaction under a turn, and the agent's own transactions take a
//! turn first (`Agent::in_transaction`, `Agent::save`). Every connection
//! the agent's process keeps on the file is watched ([`WriteGate::watch`]):
//! SQLite's commit hook refuses, and rolls back, any write transaction
//! that commits on it without this thread holding the turn, so a write
//! path that skips the gate fails its tests rather than racing. The
//! operator's `dump` and `danger` open the file by path in a process of
//! their own; they are outside the gate, and SQLite's busy timeout is
//! what makes them and the daemon wait for each other.
//!
//! **The rule for a holder: no await but the database's.** A turn is held
//! by a thread, and [`Turn`] is neither `Send` nor `Sync`, so a future
//! that holds one across an `.await` is not `Send` and cannot be spawned
//! on a multi-threaded runtime. Nothing is fetched, sent or waited for
//! under a turn: fetch first, then take the turn and write; for the
//! outbox, write the entry under one turn, let it go, send, and take
//! another to record the answer. A holder that waited on the network
//! would hold every user of the file behind that wait.
//!
//! **Batching.** A writer with many deliveries to apply (the agent
//! catching up a backlog) applies them in one transaction while no one
//! else waits, up to [`MAX_BATCH_DELIVERIES`] and [`MAX_BATCH_OCTETS`],
//! and when someone does wait ([`WriteGate::others_waiting`]) it commits
//! after the delivery it is applying, lets the turn go and takes a new
//! one, behind the writer that waited. Only whole deliveries are
//! committed.
//!
//! # Limitations
//!
//! - A blocking wait ([`WriteGate::enter`]) reached on a thread that runs
//!   async tasks aborts a build with debug assertions; a release build
//!   blocks the thread there, as every wait did before bead
//!   mimid-vc8m.12, other tasks on it waiting as long as the
//!   transactions ahead take.
//! - A turn held across an `.await` holds every writer behind it. A
//!   spawned future cannot ([`Turn`] is not `Send`); the future given to
//!   `block_on` or a `LocalSet` task could, and nothing stops it.
//! - The gate is per process. Two processes writing the file (the daemon
//!   and `danger`) are ordered by SQLite alone.
//! - A turn is reentrant for the task holding it, on its thread: a write
//!   made under a turn already held is part of that turn, as a nested
//!   savepoint is part of its transaction.
//! - Lock order: the turn first, then a connection's own mutex. A wait
//!   that awaits cannot hold a mutex across it, and a blocking one must
//!   not either.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, ThreadId};
use std::time::Duration;

use rusqlite::{Connection, Transaction, TransactionBehavior};

/// The most whole deliveries a batching writer applies in one
/// transaction while nobody waits. A commit in the write-ahead log at
/// `synchronous = NORMAL` costs no flush, so batching saves the
/// per-transaction work around it (the agent writes its state row before
/// and after each transaction); past a few dozen that saving is gone,
/// and the cap bounds what one rollback or crash has to do again and how
/// far the log grows before a checkpoint may copy it back.
pub const MAX_BATCH_DELIVERIES: usize = 64;

/// The most octets of delivered bodies a batching writer applies in one
/// transaction while nobody waits: the bound on the log one transaction
/// writes when the deliveries are large, which a count alone does not
/// give.
pub const MAX_BATCH_OCTETS: usize = 1024 * 1024;

/// How long a statement on a watched connection waits for SQLite's write
/// lock before it fails busy: the backstop for a writer of another
/// process (`dump`, `danger`), since this process's writers wait at the
/// gate instead and never meet each other there.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(10);

/// SQLite's own waits between tries for a busy lock, in milliseconds
/// (`sqliteDefaultBusyCallback`), the last repeated until
/// [`BUSY_TIMEOUT`].
const BUSY_DELAYS_MS: [u64; 12] = [1, 2, 5, 10, 15, 20, 25, 25, 25, 50, 50, 100];

/// Times a statement on a watched connection found the database busy,
/// in this process.
static BUSY_WAITS: AtomicU64 = AtomicU64::new(0);

/// Waits for turns and turns held, for the load test only (bead
/// mimid-q13m; the `gate-metrics` feature, never enabled by a build that
/// ships). The counters are the process's, as [`busy_waits`] is: every
/// database file's gate adds to them. `wait` is the time from asking for
/// a turn (`WriteGate::turn`, `enter`, `try_enter`) to holding it;
/// `hold` is the time from holding an outermost turn to letting it go,
/// which is the writer's occupancy of the file and so the transaction
/// time to within the code before and after the transaction under the
/// same turn. A reentrant turn is counted in neither: it is the outer
/// turn's time already.
#[cfg(feature = "gate-metrics")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GateMetrics {
    /// Outermost turns awaited, whether they waited or went straight in.
    pub waits: u64,
    /// Their total wait.
    pub wait_ns: u64,
    /// The longest one wait.
    pub wait_max_ns: u64,
    /// Outermost turns held.
    pub holds: u64,
    /// Their total hold.
    pub hold_ns: u64,
    /// The longest one hold.
    pub hold_max_ns: u64,
}

#[cfg(feature = "gate-metrics")]
static WAITS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "gate-metrics")]
static WAIT_NS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "gate-metrics")]
static WAIT_MAX_NS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "gate-metrics")]
static HOLDS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "gate-metrics")]
static HOLD_NS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "gate-metrics")]
static HOLD_MAX_NS: AtomicU64 = AtomicU64::new(0);

/// The waits and holds since the process started, or since the last
/// [`reset_metrics`] (bead mimid-q13m).
#[cfg(feature = "gate-metrics")]
#[must_use]
pub fn metrics() -> GateMetrics {
    GateMetrics {
        waits: WAITS.load(Ordering::Relaxed),
        wait_ns: WAIT_NS.load(Ordering::Relaxed),
        wait_max_ns: WAIT_MAX_NS.load(Ordering::Relaxed),
        holds: HOLDS.load(Ordering::Relaxed),
        hold_ns: HOLD_NS.load(Ordering::Relaxed),
        hold_max_ns: HOLD_MAX_NS.load(Ordering::Relaxed),
    }
}

/// Zeroes [`metrics`], so one phase of a load run reads its own.
#[cfg(feature = "gate-metrics")]
pub fn reset_metrics() {
    for counter in [
        &WAITS,
        &WAIT_NS,
        &WAIT_MAX_NS,
        &HOLDS,
        &HOLD_NS,
        &HOLD_MAX_NS,
    ] {
        counter.store(0, Ordering::Relaxed);
    }
}

#[cfg(feature = "gate-metrics")]
fn record_wait(waited: Duration) {
    let ns = u64::try_from(waited.as_nanos()).unwrap_or(u64::MAX);
    WAITS.fetch_add(1, Ordering::Relaxed);
    WAIT_NS.fetch_add(ns, Ordering::Relaxed);
    WAIT_MAX_NS.fetch_max(ns, Ordering::Relaxed);
}

#[cfg(feature = "gate-metrics")]
fn record_hold(held: Duration) {
    let ns = u64::try_from(held.as_nanos()).unwrap_or(u64::MAX);
    HOLDS.fetch_add(1, Ordering::Relaxed);
    HOLD_NS.fetch_add(ns, Ordering::Relaxed);
    HOLD_MAX_NS.fetch_max(ns, Ordering::Relaxed);
}

/// The busy handler of a watched connection: SQLite's `busy_timeout` of
/// [`BUSY_TIMEOUT`], counted ([`busy_waits`]).
fn wait_busy(tries: i32) -> bool {
    BUSY_WAITS.fetch_add(1, Ordering::Relaxed);
    let tries = usize::try_from(tries).unwrap_or(0);
    let delay = BUSY_DELAYS_MS.get(tries).copied().unwrap_or(100);
    let waited: u64 = BUSY_DELAYS_MS.iter().take(tries).sum::<u64>()
        + 100 * u64::try_from(tries.saturating_sub(BUSY_DELAYS_MS.len())).unwrap_or(u64::MAX);
    let budget = u64::try_from(BUSY_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    if waited >= budget {
        return false;
    }
    thread::sleep(Duration::from_millis(delay.min(budget - waited)));
    true
}

/// How many times, in this process, a statement on a watched connection
/// found the database busy and waited in SQLite's busy handler. With
/// every writer of the process at the gate this stays 0 unless another
/// process writes the file.
#[must_use]
pub fn busy_waits() -> u64 {
    BUSY_WAITS.load(Ordering::Relaxed)
}

/// The queue of one database file's writers. One per file in a process
/// ([`WriteGate::of`]).
pub struct WriteGate {
    path: PathBuf,
    queue: Mutex<Queue>,
    /// Signalled when the turn moves and when a writer joins or leaves
    /// the queue ([`WriteGate::until_waiting`]).
    moved: Condvar,
}

/// Who holds a turn: a thread, and on it the tokio task that took the
/// turn, if a task did. A turn is never held across an `.await`, so while
/// it is held no other task runs on its thread; the task is kept so that
/// one that does run there (a holder that awaited, on a runtime that let
/// it) is not taken for the holder.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Holder {
    thread: ThreadId,
    task: Option<tokio::task::Id>,
}

impl Holder {
    fn current() -> Self {
        Self {
            thread: thread::current().id(),
            task: tokio::task::try_id(),
        }
    }
}

#[derive(Default)]
struct Queue {
    /// The ticket the next writer to come gets.
    next: u64,
    /// The ticket whose turn it is: held, or not yet taken up by its
    /// writer.
    serving: u64,
    /// Who holds the turn, and how many turns it holds.
    holder: Option<(Holder, usize)>,
    /// Tickets after `serving` whose writers stopped waiting (an async
    /// wait that was dropped): passed over when the turn reaches them.
    abandoned: BTreeSet<u64>,
    /// How to wake each waiting writer, by ticket.
    wakers: HashMap<u64, Waker>,
    /// Write transactions committed under a turn on a watched connection.
    commits: u64,
    /// Write transactions caught committing outside a turn (rolled back
    /// only with debug assertions; [`WriteGate::watch`]).
    refused: u64,
}

impl Queue {
    fn held_by(&self, holder: Holder) -> bool {
        self.holder.is_some_and(|(held, _)| held == holder)
    }

    /// Writers whose tickets are taken and whose turn has not come, or
    /// has come and is not yet taken up.
    fn waiting(&self) -> u64 {
        let queued = self.next - self.serving - self.abandoned.len() as u64;
        if self.holder.is_some() {
            queued.saturating_sub(1)
        } else {
            queued
        }
    }

    /// Moves the turn to the next ticket still waiting; returns how to
    /// wake its writer.
    fn advance(&mut self) -> Option<Waker> {
        self.serving += 1;
        while self.abandoned.remove(&self.serving) {
            self.serving += 1;
        }
        self.wakers.remove(&self.serving)
    }
}

/// Every gate of this process, by the file's canonical path.
fn gates() -> &'static Mutex<HashMap<PathBuf, Weak<WriteGate>>> {
    static GATES: OnceLock<Mutex<HashMap<PathBuf, Weak<WriteGate>>>> = OnceLock::new();
    GATES.get_or_init(Mutex::default)
}

/// `path` with its directory made canonical, so two spellings of one
/// file (relative, through a link) name one gate. The file itself need
/// not exist yet.
fn canonical(path: &Path) -> PathBuf {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    match (std::fs::canonicalize(dir), path.file_name()) {
        (Ok(dir), Some(name)) => dir.join(name),
        _ => path.to_path_buf(),
    }
}

/// What [`refuse_async_thread`] says before it ends the process.
#[cfg(debug_assertions)]
const ON_AN_ASYNC_THREAD: &str = "a blocking wait for the write gate's turn on a thread that runs \
     async tasks: await WriteGate::turn before this write";

/// Ends the process, in a build with debug assertions, on a thread that
/// drives async tasks (a tokio worker, or a thread in
/// `Runtime::block_on`): there a blocking wait for the turn would stop
/// every task the thread runs. Tokio's own test of that is what decides:
/// its blocking receive refuses such a thread and takes any other,
/// `spawn_blocking`'s and `block_in_place`'s included. It aborts rather
/// than panics: a panic in a spawned task ends only the task, and a test
/// waiting for what the task would have done then waits for ever (a
/// missed call site hung a whole test run so). The message, the
/// caller's place and a backtrace go to standard error first. A release
/// build does not test, and blocks the thread.
#[track_caller]
fn refuse_async_thread() {
    #[cfg(debug_assertions)]
    if tokio::runtime::Handle::try_current().is_ok() {
        let (ready, probe) = tokio::sync::oneshot::channel::<()>();
        let _ = ready.send(());
        let refused =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| probe.blocking_recv()))
                .is_err();
        if refused {
            // Written to standard error itself: a test's capture of
            // `eprintln!` would keep it until the test ends, which it
            // does not.
            let _ = std::io::Write::write_all(
                &mut std::io::stderr(),
                format!(
                    "{ON_AN_ASYNC_THREAD}, at {}\n{}\n",
                    std::panic::Location::caller(),
                    std::backtrace::Backtrace::force_capture()
                )
                .as_bytes(),
            );
            std::process::abort();
        }
    }
}

/// Wakes a thread parked in [`WriteGate::enter`].
struct Unpark(thread::Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

impl WriteGate {
    /// The gate of the database file at `path`: the one every holder in
    /// this process shares while any holds it, else a new one.
    #[must_use]
    pub fn of(path: &Path) -> Arc<Self> {
        let key = canonical(path);
        let mut gates = gates().lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(gate) = gates.get(&key).and_then(Weak::upgrade) {
            return gate;
        }
        gates.retain(|_, gate| gate.strong_count() > 0);
        let gate = Arc::new(Self {
            path: key.clone(),
            queue: Mutex::default(),
            moved: Condvar::new(),
        });
        gates.insert(key, Arc::downgrade(&gate));
        gate
    }

    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A turn within the one this thread's task already holds, if it
    /// holds one.
    fn reenter(self: &Arc<Self>, holder: Holder) -> Option<Turn> {
        let mut queue = self.lock();
        match queue.holder.as_mut() {
            Some((held, depth)) if *held == holder => {
                *depth += 1;
                Some(Turn::of(self))
            }
            _ => None,
        }
    }

    /// Waits for a turn without blocking the thread, behind every writer
    /// that came before it, and resolves to the [`Turn`], held until it
    /// is dropped. The caller then writes, synchronously, and drops the
    /// turn before its next `.await` ([`Turn`] is not `Send`, so a
    /// spawned future cannot keep it across one). Where the caller
    /// already holds the turn it resolves at once, a turn within that
    /// one. Dropped before it resolves, the future gives up its place;
    /// a turn that had come to it passes to the next writer.
    pub fn turn(self: &Arc<Self>) -> Waiting {
        Waiting {
            gate: Arc::clone(self),
            ticket: None,
            // Set before the wait: a turn taken within one this thread's
            // task holds is the outer turn's time already.
            #[cfg(feature = "gate-metrics")]
            account: !self.held_here(),
            #[cfg(feature = "gate-metrics")]
            since: std::time::Instant::now(),
        }
    }

    /// Runs `write`, synchronous code that writes to the file, under a
    /// turn waited for without blocking ([`WriteGate::turn`]), and lets
    /// the turn go after it: for a write made by code that takes the turn
    /// itself only by blocking, such as opening one of the file's tables.
    pub async fn with_turn<R>(self: &Arc<Self>, write: impl FnOnce() -> R) -> R {
        let _turn = self.turn().await;
        write()
    }

    /// Waits for a turn by blocking this thread, behind every writer that
    /// came before it, and holds it until the [`Turn`] is dropped. On a
    /// thread whose task already holds the turn it returns at once, a
    /// turn within that one, which is how the synchronous writes under a
    /// turn taken with [`WriteGate::turn`] find it.
    ///
    /// For code with no `.await` to take the turn at: a thread of its
    /// own, `spawn_blocking`, a program with no runtime.
    ///
    /// # Panics
    ///
    /// Does not panic, but aborts the process, in a build with debug
    /// assertions, when the turn is not already held and the thread
    /// drives async tasks (a tokio worker, or `block_on`'s thread), where
    /// waiting would stall every task on it, so a write path that missed
    /// its [`WriteGate::turn`] fails its tests rather than hanging them.
    /// In a release build it blocks that thread instead.
    #[must_use = "the turn is let go when it is dropped"]
    #[track_caller]
    pub fn enter(self: &Arc<Self>) -> Turn {
        if let Some(turn) = self.reenter(Holder::current()) {
            return turn;
        }
        refuse_async_thread();
        let waker = Waker::from(Arc::new(Unpark(thread::current())));
        let mut cx = Context::from_waker(&waker);
        let mut waiting = std::pin::pin!(self.turn());
        loop {
            if let Poll::Ready(turn) = waiting.as_mut().poll(&mut cx) {
                return turn;
            }
            thread::park();
        }
    }

    /// A turn now, without waiting: a turn within the one this thread's
    /// task holds, or a new one if no writer holds the turn or waits for
    /// it; else `None`. For a write that may as well wait elsewhere
    /// rather than here (a credential's last use).
    #[must_use = "the turn is let go when it is dropped"]
    pub fn try_enter(self: &Arc<Self>) -> Option<Turn> {
        let holder = Holder::current();
        let mut queue = self.lock();
        match queue.holder.as_mut() {
            Some((held, depth)) if *held == holder => {
                *depth += 1;
                return Some(Turn::of(self));
            }
            Some(_) => return None,
            None => {}
        }
        if queue.serving != queue.next {
            return None;
        }
        queue.next += 1;
        queue.holder = Some((holder, 1));
        #[cfg(feature = "gate-metrics")]
        {
            // Nothing was held by this thread, and no other writer holds
            // the turn or waits for it, so this is an outermost turn.
            Some(Turn::measured(self, Duration::ZERO))
        }
        #[cfg(not(feature = "gate-metrics"))]
        {
            Some(Turn::of(self))
        }
    }

    /// An `IMMEDIATE` transaction on `connection` under a turn
    /// ([`WriteGate::enter`]): the turn is taken first, so the transaction
    /// never waits in SQLite's busy handler for another writer of this
    /// process, and let go after the transaction ends. Inside a turn the
    /// caller took with [`WriteGate::turn`] it does not wait.
    ///
    /// # Errors
    ///
    /// SQLite's, if the transaction cannot begin; the turn is then let go.
    ///
    /// # Panics
    ///
    /// As [`WriteGate::enter`].
    #[track_caller]
    pub fn begin<'c>(
        self: &Arc<Self>,
        connection: &'c mut Connection,
    ) -> rusqlite::Result<Write<'c>> {
        let turn = self.enter();
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Ok(Write {
            transaction,
            _turn: turn,
        })
    }

    /// Makes `connection` catch a write transaction that commits without
    /// this thread's task holding the turn: logged at ERROR and counted
    /// ([`WriteGate::refused`]) always, and rolled back in a build with
    /// debug assertions (every test and CI run), so a write path that
    /// skips the gate fails there. A release build lets it commit (Mark,
    /// 2026-12-10): the gate keeps writers fair, it guards nothing, and
    /// a path no test reached should cost fairness, not the user's write.
    /// One that commits under a turn is counted ([`WriteGate::commits`]). Its busy
    /// timeout becomes [`BUSY_TIMEOUT`], counted ([`busy_waits`]). For
    /// every connection the agent's process keeps on the file.
    ///
    /// # Errors
    ///
    /// SQLite's, if the busy handler cannot be set.
    pub fn watch(self: &Arc<Self>, connection: &Connection) -> rusqlite::Result<()> {
        connection.busy_handler(Some(wait_busy))?;
        let gate = Arc::clone(self);
        connection.commit_hook(Some(move || {
            let mut queue = gate.lock();
            if queue.held_by(Holder::current()) {
                queue.commits += 1;
                false
            } else {
                queue.refused += 1;
                drop(queue);
                let roll_back = cfg!(debug_assertions);
                tracing::error!(
                    name: "agent_write_outside_gate",
                    path = %gate.path.display(),
                    rolled_back = roll_back,
                    "a write to the agent's database without the write gate's turn"
                );
                roll_back
            }
        }));
        Ok(())
    }

    /// Whether a writer other than the holder waits for a turn, an async
    /// one ([`WriteGate::turn`]) as much as a blocked thread: the moment
    /// a batching holder commits and lets the turn go.
    #[must_use]
    pub fn others_waiting(&self) -> bool {
        self.lock().waiting() > 0
    }

    /// Whether this thread's task holds the turn.
    #[must_use]
    pub fn held_here(&self) -> bool {
        self.lock().held_by(Holder::current())
    }

    /// Blocks until at least `writers` wait for a turn. For a test that
    /// starts a writer on another thread and must know it has joined the
    /// queue before it goes on; the holder of the turn may call it.
    pub fn until_waiting(&self, writers: u64) {
        let mut queue = self.lock();
        while queue.waiting() < writers {
            queue = self
                .moved
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Write transactions committed under a turn on the watched
    /// connections since the gate was made.
    #[must_use]
    pub fn commits(&self) -> u64 {
        self.lock().commits
    }

    /// Write transactions the watched connections caught committing
    /// without a turn since the gate was made, rolled back or not
    /// ([`WriteGate::watch`]).
    #[must_use]
    pub fn refused(&self) -> u64 {
        self.lock().refused
    }

    /// The database file, as the gate knows it.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Debug for WriteGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let queue = self.lock();
        f.debug_struct("WriteGate")
            .field("path", &self.path)
            .field("held", &queue.holder.is_some())
            .field("waiting", &queue.waiting())
            .field("commits", &queue.commits)
            .field("refused", &queue.refused)
            .finish()
    }
}

/// A wait for a turn at the gate ([`WriteGate::turn`]): a future that
/// resolves to the [`Turn`]. Its place in the line is taken when it is
/// first polled.
#[must_use = "a future waits for nothing unless it is awaited"]
pub struct Waiting {
    gate: Arc<WriteGate>,
    /// The ticket taken, until the turn is.
    ticket: Option<u64>,
    /// Whether this wait is an outermost one, measured when
    /// `gate-metrics` is on.
    #[cfg(feature = "gate-metrics")]
    account: bool,
    #[cfg(feature = "gate-metrics")]
    since: std::time::Instant,
}

impl Future for Waiting {
    type Output = Turn;

    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Turn> {
        let holder = Holder::current();
        let gate = Arc::clone(&self.gate);
        let mut queue = gate.lock();
        let ticket = match self.ticket {
            Some(ticket) => ticket,
            None => {
                if let Some((held, depth)) = queue.holder.as_mut()
                    && *held == holder
                {
                    *depth += 1;
                    return Poll::Ready(Turn::of(&gate));
                }
                let ticket = queue.next;
                queue.next += 1;
                self.ticket = Some(ticket);
                // A holder batching deliveries reads `others_waiting`; one
                // waiting for this (`until_waiting`) is woken.
                gate.moved.notify_all();
                ticket
            }
        };
        if queue.serving == ticket && queue.holder.is_none() {
            queue.wakers.remove(&ticket);
            queue.holder = Some((holder, 1));
            self.ticket = None;
            #[cfg(feature = "gate-metrics")]
            if self.account {
                return Poll::Ready(Turn::measured(&gate, self.since.elapsed()));
            }
            return Poll::Ready(Turn::of(&gate));
        }
        queue.wakers.insert(ticket, cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let Some(ticket) = self.ticket.take() else {
            return;
        };
        let mut queue = self.gate.lock();
        queue.wakers.remove(&ticket);
        let next = if queue.serving == ticket && queue.holder.is_none() {
            // The turn had come and was not taken up: it passes on.
            queue.advance()
        } else {
            queue.abandoned.insert(ticket);
            None
        };
        drop(queue);
        self.gate.moved.notify_all();
        if let Some(next) = next {
            next.wake();
        }
    }
}

impl fmt::Debug for Waiting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Waiting")
            .field("path", &self.gate.path)
            .field("ticket", &self.ticket)
            .finish()
    }
}

/// A writer's turn at the gate ([`WriteGate::turn`], [`WriteGate::enter`]),
/// let go when dropped. Bound to the thread that took it: neither `Send`
/// nor `Sync`, so it cannot be held across an `.await` in a future that
/// is spawned.
#[must_use = "the turn is let go when it is dropped"]
pub struct Turn {
    gate: Arc<WriteGate>,
    _thread_bound: PhantomData<*const ()>,
    /// Whether dropping this turn ends an outermost hold, measured when
    /// `gate-metrics` is on.
    #[cfg(feature = "gate-metrics")]
    account: bool,
    #[cfg(feature = "gate-metrics")]
    since: std::time::Instant,
}

impl Turn {
    fn of(gate: &Arc<WriteGate>) -> Self {
        Self {
            gate: Arc::clone(gate),
            _thread_bound: PhantomData,
            #[cfg(feature = "gate-metrics")]
            account: false,
            #[cfg(feature = "gate-metrics")]
            since: std::time::Instant::now(),
        }
    }

    /// A turn this writer waited for from outside any turn it held.
    #[cfg(feature = "gate-metrics")]
    fn measured(gate: &Arc<WriteGate>, waited: Duration) -> Self {
        record_wait(waited);
        Self {
            gate: Arc::clone(gate),
            _thread_bound: PhantomData,
            account: true,
            since: std::time::Instant::now(),
        }
    }

    /// The gate this turn is of.
    #[must_use]
    pub fn gate(&self) -> &Arc<WriteGate> {
        &self.gate
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut queue = self.gate.lock();
        let Some((_, depth)) = queue.holder.as_mut() else {
            return;
        };
        *depth -= 1;
        if *depth > 0 {
            return;
        }
        queue.holder = None;
        let next = queue.advance();
        drop(queue);
        self.gate.moved.notify_all();
        #[cfg(feature = "gate-metrics")]
        if self.account {
            record_hold(self.since.elapsed());
        }
        if let Some(next) = next {
            next.wake();
        }
    }
}

impl fmt::Debug for Turn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Turn")
            .field("path", &self.gate.path)
            .finish()
    }
}

/// An `IMMEDIATE` transaction under a turn ([`WriteGate::begin`]):
/// dropped without [`Write::commit`], it rolls back, then lets the turn
/// go.
pub struct Write<'c> {
    // Dropped first: the transaction ends before the turn does.
    transaction: Transaction<'c>,
    _turn: Turn,
}

impl Write<'_> {
    /// Commits the transaction, then lets the turn go.
    ///
    /// # Errors
    ///
    /// SQLite's; the transaction is then rolled back.
    pub fn commit(self) -> rusqlite::Result<()> {
        let Write { transaction, _turn } = self;
        transaction.commit()
    }
}

impl<'c> Deref for Write<'c> {
    type Target = Transaction<'c>;

    fn deref(&self) -> &Transaction<'c> {
        &self.transaction
    }
}

impl fmt::Debug for Write<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Write").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database(dir: &Path) -> (Arc<WriteGate>, PathBuf) {
        let path = dir.join("g.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE t (who TEXT NOT NULL);")
            .unwrap();
        (WriteGate::of(&path), path)
    }

    fn watched(gate: &Arc<WriteGate>, path: &Path) -> Connection {
        let connection = Connection::open(path).unwrap();
        gate.watch(&connection).unwrap();
        connection
    }

    #[test]
    fn one_file_has_one_gate_however_it_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let (gate, path) = database(dir.path());
        let other = dir.path().join(".").join("g.sqlite");
        assert!(Arc::ptr_eq(&gate, &WriteGate::of(&other)));
        assert!(!Arc::ptr_eq(
            &gate,
            &WriteGate::of(&dir.path().join("h.sqlite"))
        ));
        assert_eq!(gate.path(), canonical(&path));
    }

    #[test]
    fn a_write_outside_a_turn_is_rolled_back_and_one_inside_commits() {
        let dir = tempfile::tempdir().unwrap();
        let (gate, path) = database(dir.path());
        let mut connection = watched(&gate, &path);
        let refused = connection.execute("INSERT INTO t VALUES ('outside')", []);
        assert!(refused.is_err(), "{refused:?}");
        assert_eq!(gate.refused(), 1);
        {
            let _turn = gate.enter();
            connection
                .execute("INSERT INTO t VALUES ('inside')", [])
                .unwrap();
        }
        let write = gate.begin(&mut connection).unwrap();
        write.execute("INSERT INTO t VALUES ('begun')", []).unwrap();
        write.commit().unwrap();
        // A read commits nothing and needs no turn.
        let rows: Vec<String> = connection
            .prepare("SELECT who FROM t ORDER BY rowid")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows, ["inside", "begun"]);
        assert_eq!(gate.commits(), 2);
        assert!(!gate.held_here());
    }

    /// The load test's counters (bead mimid-q13m) count an outermost
    /// turn waited for and held, and leave a reentrant turn inside it.
    #[cfg(feature = "gate-metrics")]
    #[test]
    fn metrics_count_the_wait_and_the_outermost_hold() {
        let dir = tempfile::tempdir().unwrap();
        let (gate, _path) = database(dir.path());
        let before = metrics();
        let held = gate.enter();
        let waiter = {
            let gate = Arc::clone(&gate);
            thread::spawn(move || drop(gate.enter()))
        };
        gate.until_waiting(1);
        drop(held);
        waiter.join().unwrap();
        let after = metrics();
        // Other tests of this binary may add to the process's counters
        // meanwhile: this checks what this test caused, not that no
        // other writer ran.
        assert!(after.waits > before.waits, "{before:?} {after:?}");
        assert!(after.holds > before.holds, "{before:?} {after:?}");
        assert!(after.wait_ns >= before.wait_ns);
        assert!(after.hold_ns >= before.hold_ns);
    }

    #[test]
    fn a_turn_is_reentrant_on_its_thread() {
        let dir = tempfile::tempdir().unwrap();
        let (gate, path) = database(dir.path());
        let connection = watched(&gate, &path);
        let outer = gate.enter();
        let inner = gate.enter();
        drop(inner);
        assert!(gate.held_here());
        connection
            .execute("INSERT INTO t VALUES ('x')", [])
            .unwrap();
        drop(outer);
        assert!(!gate.held_here());
    }

    /// Writers get their turns in the order they came: each of three
    /// threads joins the queue while the turn is held here, the next only
    /// once the one before is seen waiting, and the rows they write come
    /// out in that order.
    #[test]
    fn turns_are_served_in_the_order_the_writers_came() {
        let dir = tempfile::tempdir().unwrap();
        let (gate, path) = database(dir.path());
        let held = gate.enter();
        let mut writers = Vec::new();
        for (n, who) in ["first", "second", "third"].into_iter().enumerate() {
            let writer = Arc::clone(&gate);
            let path = path.clone();
            writers.push(thread::spawn(move || {
                let mut connection = watched(&writer, &path);
                let write = writer.begin(&mut connection).unwrap();
                write.execute("INSERT INTO t VALUES (?1)", [who]).unwrap();
                write.commit().unwrap();
            }));
            gate.until_waiting(u64::try_from(n).unwrap() + 1);
        }
        assert!(gate.others_waiting());
        drop(held);
        for writer in writers {
            writer.join().unwrap();
        }
        let connection = Connection::open(&path).unwrap();
        let rows: Vec<String> = connection
            .prepare("SELECT who FROM t ORDER BY rowid")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows, ["first", "second", "third"]);
        assert!(!gate.others_waiting());
        assert_eq!(gate.refused(), 0);
    }

    /// The bound on how long the holder below waits for another task to
    /// answer before it gives up and lets the turn go. Not a delay the
    /// test waits out: the answer ends the wait, and the bound is reached
    /// only when the answer can never come, which is the failure (a
    /// waiter at the gate blocking the runtime's one thread), turned from
    /// a hang into an assertion.
    const NO_ANSWER: Duration = Duration::from_secs(30);

    fn one_thread() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
    }

    /// The point of [`WriteGate::turn`]: on a runtime with one thread, a
    /// task waiting for its turn (B) leaves the thread to the others. A
    /// writer on a thread of its own (A) holds the turn through a long
    /// write, made of steps the test controls, until a third task (C),
    /// which has nothing to do with the gate, answers it. C answers while
    /// B waits, and B writes only after A lets go. With a wait that
    /// blocked the thread, C could not run until A gave up.
    #[test]
    fn a_task_waiting_for_its_turn_leaves_the_thread_to_other_tasks() {
        let dir = tempfile::tempdir().unwrap();
        let (gate, _) = database(dir.path());
        let order = Arc::new(Mutex::new(Vec::new()));
        let (held, is_held) = std::sync::mpsc::channel();
        let (ask, mut asked) = tokio::sync::mpsc::unbounded_channel::<()>();
        let (answer, answered) = std::sync::mpsc::channel::<()>();
        let a = {
            let gate = Arc::clone(&gate);
            let order = Arc::clone(&order);
            thread::spawn(move || {
                let turn = gate.enter();
                held.send(()).unwrap();
                // B is in the line before the write goes on.
                gate.until_waiting(1);
                ask.send(()).unwrap();
                let got_answer = answered.recv_timeout(NO_ANSWER).is_ok();
                order.lock().unwrap().push("A lets go");
                drop(turn);
                got_answer
            })
        };
        is_held.recv().unwrap();
        one_thread().block_on(async {
            let b = {
                let gate = Arc::clone(&gate);
                let order = Arc::clone(&order);
                tokio::spawn(async move {
                    let _turn = gate.turn().await;
                    order.lock().unwrap().push("B writes");
                })
            };
            let c = {
                let order = Arc::clone(&order);
                tokio::spawn(async move {
                    asked.recv().await.unwrap();
                    order.lock().unwrap().push("C answers");
                    // A has stopped listening if it gave up: the
                    // assertions below say so.
                    let _ = answer.send(());
                })
            };
            b.await.unwrap();
            c.await.unwrap();
        });
        assert!(a.join().unwrap(), "C answered while B waited");
        assert_eq!(
            *order.lock().unwrap(),
            ["C answers", "A lets go", "B writes"]
        );
    }

    /// Async waiters are served in the order they came, between blocked
    /// threads as well, and count as waiting for a batching holder
    /// ([`WriteGate::others_waiting`]): each joins while the turn is held
    /// here, the next only once the one before is seen waiting.
    #[test]
    fn async_waiters_are_served_in_order_and_count_as_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let (gate, path) = database(dir.path());
        let held = gate.enter();
        assert!(!gate.others_waiting());
        let (start, mut starts) = tokio::sync::mpsc::unbounded_channel::<&'static str>();
        let runtime = {
            let gate = Arc::clone(&gate);
            let path = path.clone();
            thread::spawn(move || {
                one_thread().block_on(async move {
                    let mut writers = Vec::new();
                    while let Some(who) = starts.recv().await {
                        let gate = Arc::clone(&gate);
                        let path = path.clone();
                        writers.push(tokio::spawn(async move {
                            let _turn = gate.turn().await;
                            let connection = watched(&gate, &path);
                            connection
                                .execute("INSERT INTO t VALUES (?1)", [who])
                                .unwrap();
                        }));
                    }
                    for writer in writers {
                        writer.await.unwrap();
                    }
                });
            })
        };
        start.send("first").unwrap();
        gate.until_waiting(1);
        assert!(gate.others_waiting());
        let blocked = {
            let gate = Arc::clone(&gate);
            let path = path.clone();
            thread::spawn(move || {
                let mut connection = watched(&gate, &path);
                let write = gate.begin(&mut connection).unwrap();
                write
                    .execute("INSERT INTO t VALUES ('second')", [])
                    .unwrap();
                write.commit().unwrap();
            })
        };
        gate.until_waiting(2);
        start.send("third").unwrap();
        gate.until_waiting(3);
        drop(start);
        drop(held);
        runtime.join().unwrap();
        blocked.join().unwrap();
        let connection = Connection::open(&path).unwrap();
        let rows: Vec<String> = connection
            .prepare("SELECT who FROM t ORDER BY rowid")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows, ["first", "second", "third"]);
        assert!(!gate.others_waiting());
        assert_eq!(gate.refused(), 0);
    }

    /// The turn, taken on a thread of its own and held there until the
    /// sender returned is dropped; returns once it is held.
    fn held_elsewhere(
        gate: &Arc<WriteGate>,
    ) -> (std::sync::mpsc::Sender<()>, thread::JoinHandle<()>) {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (held, is_held) = std::sync::mpsc::channel();
        let gate = Arc::clone(gate);
        let holder = thread::spawn(move || {
            let _turn = gate.enter();
            held.send(()).unwrap();
            let _ = released.recv();
        });
        is_held.recv().unwrap();
        (release, holder)
    }

    /// A wait dropped before its turn comes gives up its place, and one
    /// dropped after its turn came, before it was taken up, passes the
    /// turn on: neither leaves the writers behind it waiting.
    #[test]
    fn a_dropped_wait_gives_its_place_to_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let (gate, _) = database(dir.path());
        let mut cx = Context::from_waker(Waker::noop());
        let (release, holder) = held_elsewhere(&gate);
        let mut first = Box::pin(gate.turn());
        let mut second = Box::pin(gate.turn());
        let mut third = Box::pin(gate.turn());
        for waiting in [&mut first, &mut second, &mut third] {
            assert!(waiting.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(gate.lock().waiting(), 3);
        // Gone before its turn.
        drop(first);
        assert_eq!(gate.lock().waiting(), 2);
        drop(release);
        holder.join().unwrap();
        // Second's turn has come; gone before it took it up.
        drop(second);
        assert_eq!(gate.lock().waiting(), 1);
        let Poll::Ready(turn) = third.as_mut().poll(&mut cx) else {
            panic!("the turn passed to the third");
        };
        assert!(gate.held_here());
        assert!(!gate.others_waiting());
        drop(turn);
        assert!(gate.try_enter().is_some(), "the gate is free");
    }

    /// [`WriteGate::try_enter`] takes a free turn, a turn within one held
    /// here, and nothing while another holds the turn or waits for it.
    #[test]
    fn try_enter_never_waits() {
        let dir = tempfile::tempdir().unwrap();
        let (gate, _) = database(dir.path());
        let mut cx = Context::from_waker(Waker::noop());
        let outer = gate.try_enter().expect("a free gate");
        let inner = gate.try_enter().expect("a turn within the one held here");
        drop(inner);
        drop(outer);
        let (release, holder) = held_elsewhere(&gate);
        assert!(gate.try_enter().is_none(), "held on another thread");
        let mut waiting = Box::pin(gate.turn());
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        drop(release);
        holder.join().unwrap();
        // Its turn has come, not yet taken up: someone waits.
        assert!(gate.try_enter().is_none());
        assert!(waiting.as_mut().poll(&mut cx).is_ready());
    }

    /// Set in the child process of
    /// [`a_blocking_wait_on_a_runtime_thread_ends_the_process`].
    #[cfg(debug_assertions)]
    const CHILD: &str = "MIMID_WRITE_GATE_TEST_CHILD";

    /// A blocking wait for the turn on a thread that runs async tasks is
    /// a write path that missed its [`WriteGate::turn`]: with debug
    /// assertions it ends the process, the turn free or not, and from a
    /// spawned task too, where a panic would end only the task and leave
    /// the test waiting for the task's signal for ever (as a missed call
    /// site once hung a run). The child, this test run again in a process
    /// of its own, waits for such a signal; the parent waits for the
    /// child's exit and reads what it said.
    #[cfg(debug_assertions)]
    #[test]
    fn a_blocking_wait_on_a_runtime_thread_ends_the_process() {
        const NAME: &str =
            "write_gate::tests::a_blocking_wait_on_a_runtime_thread_ends_the_process";
        if std::env::var_os(CHILD).is_some() {
            let dir = tempfile::tempdir().unwrap();
            let (gate, _) = database(dir.path());
            let written = Arc::new(tokio::sync::Notify::new());
            one_thread().block_on(async {
                let signal = Arc::clone(&written);
                drop(tokio::spawn(async move {
                    let _turn = gate.enter();
                    signal.notify_one();
                }));
                written.notified().await;
            });
            return;
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&child.stderr);
        assert!(!child.status.success(), "{said}");
        assert!(said.contains(ON_AN_ASYNC_THREAD), "{said}");
    }

    /// The same blocking wait is allowed where it blocks no task: on a
    /// thread of `spawn_blocking`, and under a turn this task already
    /// holds, which it does not wait for.
    #[test]
    fn a_blocking_wait_off_the_runtime_threads_is_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let (gate, _) = database(dir.path());
        one_thread().block_on(async {
            let blocking = Arc::clone(&gate);
            tokio::task::spawn_blocking(move || {
                let _turn = blocking.enter();
            })
            .await
            .unwrap();
            let _turn = gate.turn().await;
            let _within = gate.enter();
            assert!(gate.held_here());
        });
    }
}
