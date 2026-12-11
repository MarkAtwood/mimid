//! Group commit (bead mimid-1wgh.6.85): the writes that every accepted
//! message, Commit and delivery make, from concurrent requests, share one
//! transaction and so one fsync.
//!
//! A write sent here is a job: a closure that runs its statements in a
//! transaction it is handed. One task, the committer, takes the first job
//! waiting, then every job already queued behind it up to
//! [`MAX_GROUP`], begins one transaction on the store's write
//! connection, runs each job inside a savepoint of its own, commits once,
//! and only then answers each job. So:
//!
//! - "accepted means durable" holds as before: no caller hears that its
//!   write succeeded until the transaction holding it has committed, with
//!   `synchronous = FULL`, an fsync of the `-wal` file (decision
//!   mimid-usfy; bead mimid-67e0.7).
//! - A job that fails is rolled back to its savepoint and answered with
//!   its own error at once; the others in the group are not affected.
//! - If the group's commit fails, or its transaction cannot be begun,
//!   every job in it is answered [`StoreError::NotCommitted`] and nothing
//!   of it is stored: the same as each write failing on its own.
//! - Jobs run in the order they were sent, one at a time, as the single
//!   write connection ran them before (decision mimid-1wgh.42). A caller
//!   that sends while holding a room's lock therefore keeps that room's
//!   writes in its order.
//!
//! Under no load a group is one job, and a write costs what it cost
//! alone. Under load, a group holds the jobs that queued during the
//! previous group's fsync.
//!
//! # Limitations
//!
//! - A job that panics ends the committer, and every write after it is
//!   answered [`StoreError::NotCommitted`] until the process restarts.
//!   Jobs are this module's own statements, with no panicking path.
//! - A job runs inside its group's transaction, so it sees the writes of
//!   the jobs before it in the group, committed or not yet. They were
//!   serialized before as well, so no job depends on that.

use std::future::Future;
use std::pin::Pin;

use sqlx::{Sqlite, SqlitePool, Transaction};
use tokio::sync::{mpsc, oneshot};

use super::StoreError;

/// The most jobs in one group. INVENTED, NOT FROM SPEC: large enough that
/// a burst of concurrent requests shares a few fsyncs, small enough that
/// one group's transaction does not hold the write connection for long.
pub const MAX_GROUP: usize = 256;

/// How many jobs may wait for the committer before a sender waits for
/// room. INVENTED, NOT FROM SPEC: bounded, so a burst queues in front of
/// the store no further than this.
const QUEUE: usize = 4 * MAX_GROUP;

/// The transaction a job runs in.
pub(super) type Tx = Transaction<'static, Sqlite>;

/// A boxed future borrowing the transaction.
pub(super) type TxFuture<'t, T> = Pin<Box<dyn Future<Output = T> + Send + 't>>;

/// What the committer does after the group commits: answers the job.
type Answer = Box<dyn FnOnce() + Send>;

/// A job as the committer holds it: runs in the transaction, says whether
/// it succeeded, and gives back its answer. A job that failed has
/// answered already.
type Job = Box<dyn for<'t> FnOnce(&'t mut Tx) -> TxFuture<'t, Option<Answer>> + Send>;

/// The committer's queue.
#[derive(Debug, Clone)]
pub(super) struct Committer {
    sender: mpsc::Sender<Job>,
    /// Test only: how many jobs have been queued, so that a test can wait
    /// for a request to reach its write ([`super::Store::writes_queued_for_test`]).
    #[cfg(any(test, feature = "test-no-fsync"))]
    queued: std::sync::Arc<tokio::sync::watch::Sender<u64>>,
}

impl Committer {
    /// Starts the committer on `pool`'s connection.
    pub(super) fn spawn(pool: SqlitePool) -> Self {
        let (sender, receiver) = mpsc::channel(QUEUE);
        tokio::spawn(run(pool, receiver));
        Self {
            sender,
            #[cfg(any(test, feature = "test-no-fsync"))]
            queued: std::sync::Arc::new(tokio::sync::watch::Sender::new(0)),
        }
    }

    /// Test only: the count of jobs queued so far, which changes with
    /// each job queued.
    #[cfg(any(test, feature = "test-no-fsync"))]
    pub(super) fn queued(&self) -> tokio::sync::watch::Receiver<u64> {
        self.queued.subscribe()
    }

    /// Runs `work` in the next group's transaction and answers its result
    /// once that transaction has committed.
    ///
    /// # Errors
    ///
    /// `work`'s own error, or [`StoreError::NotCommitted`] if the group
    /// did not commit.
    pub(super) async fn write<T, F>(&self, work: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: for<'t> FnOnce(&'t mut Tx) -> TxFuture<'t, Result<T, StoreError>> + Send + 'static,
    {
        self.enqueue(work).await?.committed().await
    }

    /// Queues `work` behind every job sent before it, and returns once it
    /// is queued, not once it is committed: a caller holding a lock can
    /// let go of it before waiting for the fsync, and the jobs it queued
    /// under the lock still run in the order it queued them.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotCommitted`] if the committer has stopped.
    pub(super) async fn enqueue<T, F>(&self, work: F) -> Result<Queued<T>, StoreError>
    where
        T: Send + 'static,
        F: for<'t> FnOnce(&'t mut Tx) -> TxFuture<'t, Result<T, StoreError>> + Send + 'static,
    {
        let (answer, answered) = oneshot::channel();
        let job: Job = Box::new(move |tx| {
            Box::pin(async move {
                match work(tx).await {
                    Ok(value) => {
                        let answer: Answer = Box::new(move || {
                            let _ = answer.send(Ok(value));
                        });
                        Some(answer)
                    }
                    Err(error) => {
                        let _ = answer.send(Err(error));
                        None
                    }
                }
            })
        });
        self.sender
            .send(job)
            .await
            .map_err(|_| StoreError::NotCommitted)?;
        #[cfg(any(test, feature = "test-no-fsync"))]
        self.queued.send_modify(|n| *n += 1);
        Ok(Queued(answered))
    }
}

/// A write queued for the committer ([`Store::queue_event`](super::Store::queue_event)), not yet
/// known to be committed.
#[derive(Debug)]
#[must_use = "a queued write is only known to be stored once committed() says so"]
pub struct Queued<T>(oneshot::Receiver<Result<T, StoreError>>);

impl<T> Queued<T> {
    /// Waits for the group holding the write to commit: the write's
    /// result once it is durable.
    ///
    /// # Errors
    ///
    /// The write's own error, or [`StoreError::NotCommitted`] if its
    /// group did not commit.
    pub async fn committed(self) -> Result<T, StoreError> {
        self.0.await.map_err(|_| StoreError::NotCommitted)?
    }
}

/// The committer: one group at a time, until every sender is gone.
async fn run(pool: SqlitePool, mut jobs: mpsc::Receiver<Job>) {
    let mut group = Vec::with_capacity(MAX_GROUP);
    while jobs.recv_many(&mut group, MAX_GROUP).await > 0 {
        let size = group.len();
        match commit_group(&pool, group.drain(..)).await {
            Ok(answers) => answers.into_iter().for_each(|answer| answer()),
            // The answers are dropped unsent: each job's caller hears
            // NotCommitted.
            Err(error) => tracing::error!(
                name: "store_group_commit_failed",
                jobs = size,
                error = &error as &dyn std::error::Error,
                "a group of writes did not commit; each was answered as failed"
            ),
        }
    }
}

/// Runs `group` in one transaction, each job in a savepoint, and commits:
/// the answers of the jobs that succeeded.
async fn commit_group(
    pool: &SqlitePool,
    group: impl Iterator<Item = Job>,
) -> Result<Vec<Answer>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let mut answers = Vec::new();
    for job in group {
        sqlx::query("SAVEPOINT grouped_job")
            .execute(&mut *tx)
            .await?;
        match job(&mut tx).await {
            Some(answer) => answers.push(answer),
            None => {
                sqlx::query("ROLLBACK TO grouped_job")
                    .execute(&mut *tx)
                    .await?;
            }
        }
        sqlx::query("RELEASE grouped_job").execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(answers)
}
