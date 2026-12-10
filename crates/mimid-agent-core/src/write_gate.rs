//! The write gate: one first-come, first-served queue in front of every
//! write transaction this process makes on one database file
//! (docs/design/multi-user-agent.md §5; bead mimid-vc8m.9). INVENTED,
//! NOT FROM SPEC: MIMI says nothing about how a client stores its state.
//!
//! SQLite lets one connection write at a time and makes the others wait
//! in its busy handler, which polls with sleeps and serves no one in
//! order: a user whose sync loop commits again the moment it commits can
//! keep another user's send waiting for a whole backlog. The gate puts
//! the agent's writers in one line instead. A writer takes a [`Turn`]
//! ([`WriteGate::enter`]), which waits, in the order the writers came,
//! for every turn taken before it; the transaction runs under the turn;
//! dropping the turn hands the gate to the next writer.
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
//! - A writer waits for its turn by blocking its thread, as a SQLite call
//!   waiting on the busy handler does. On a runtime whose every worker
//!   thread is waiting, other tasks wait too, for as long as the
//!   transactions ahead take; no turn is held across an await, so that
//!   is bounded by the database's own work.
//! - The gate is per process. Two processes writing the file (the daemon
//!   and `danger`) are ordered by SQLite alone.
//! - A turn is reentrant on its thread: a write made under a turn already
//!   held is part of that turn, as a nested savepoint is part of its
//!   transaction.

use std::collections::HashMap;
use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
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
    /// Signalled when the turn moves and when a writer joins the queue.
    moved: Condvar,
}

#[derive(Default)]
struct Queue {
    /// The ticket the next writer to come gets.
    next: u64,
    /// The ticket whose turn it is.
    serving: u64,
    /// The thread holding the turn, and how many turns it holds.
    holder: Option<(ThreadId, usize)>,
    /// Write transactions committed under a turn on a watched connection.
    commits: u64,
    /// Write transactions caught committing outside a turn (rolled back
    /// only with debug assertions; [`WriteGate::watch`]).
    refused: u64,
}

impl Queue {
    fn held_by(&self, thread: ThreadId) -> bool {
        self.holder.is_some_and(|(holder, _)| holder == thread)
    }

    /// Writers whose tickets are taken and whose turn has not come.
    fn waiting(&self) -> u64 {
        let queued = self.next - self.serving;
        if self.holder.is_some() {
            queued.saturating_sub(1)
        } else {
            queued
        }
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

    /// Waits for this thread's turn, behind every writer that came before
    /// it, and holds it until the [`Turn`] is dropped. On a thread that
    /// already holds the turn it returns at once, a turn within that one.
    #[must_use = "the turn is let go when it is dropped"]
    pub fn enter(self: &Arc<Self>) -> Turn {
        let me = thread::current().id();
        let mut queue = self.lock();
        if let Some((holder, depth)) = queue.holder.as_mut()
            && *holder == me
        {
            *depth += 1;
            return Turn::of(self);
        }
        let ticket = queue.next;
        queue.next += 1;
        // A holder batching deliveries reads `others_waiting`; one waiting
        // for this (`until_waiting`) is woken.
        self.moved.notify_all();
        while queue.serving != ticket || queue.holder.is_some() {
            queue = self
                .moved
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
        queue.holder = Some((me, 1));
        Turn::of(self)
    }

    /// An `IMMEDIATE` transaction on `connection` under a turn
    /// ([`WriteGate::enter`]): the turn is taken first, so the transaction
    /// never waits in SQLite's busy handler for another writer of this
    /// process, and let go after the transaction ends.
    ///
    /// # Errors
    ///
    /// SQLite's, if the transaction cannot begin; the turn is then let go.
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
    /// this thread holding the turn: logged at ERROR and counted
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
            if queue.held_by(thread::current().id()) {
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

    /// Whether a writer other than the holder waits for a turn: the
    /// moment a batching holder commits and lets the turn go.
    #[must_use]
    pub fn others_waiting(&self) -> bool {
        self.lock().waiting() > 0
    }

    /// Whether this thread holds the turn.
    #[must_use]
    pub fn held_here(&self) -> bool {
        self.lock().held_by(thread::current().id())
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

/// A writer's turn at the gate ([`WriteGate::enter`]), let go when
/// dropped. Bound to the thread that took it: neither `Send` nor `Sync`,
/// so it cannot be held across an `.await` in a future that is spawned.
#[must_use = "the turn is let go when it is dropped"]
pub struct Turn {
    gate: Arc<WriteGate>,
    _thread_bound: PhantomData<*const ()>,
}

impl Turn {
    fn of(gate: &Arc<WriteGate>) -> Self {
        Self {
            gate: Arc::clone(gate),
            _thread_bound: PhantomData,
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
        if *depth == 0 {
            queue.holder = None;
            queue.serving += 1;
            self.gate.moved.notify_all();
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
}
