//! The task queue: every module run is a task, (root, observable, module), in `queue.tasks`.
//!
//! A worker claims the oldest claimable tasks of the modules it hosts with `FOR UPDATE SKIP
//! LOCKED`, one or as many as it can start now (`Worker::claim_up_to`), so workers never wait on
//! each other's claims and no task is claimed twice. A claim takes a lease on each task: the
//! worker is the task's owner until the lease expires. Every later
//! change a worker makes to the task checks that it still owns it, so a worker whose lease ran
//! out can't overwrite what the task's next owner does. The claim records when it took the lease
//! (`claimed_at`), and the statement that ends the task or delays it adds that run, from the claim
//! to its own transaction's start, to the task's run time in the root's pass (`run_seconds`, `runs`,
//! `run_pass`), with what its pool said the run cost (`analyze_seconds`, `cpu_seconds`,
//! `Worker::with_cost`), which the pass's metrics events read (`crate::metrics`).
//!
//! A worker with nothing to claim waits on `LISTEN ace_rs_tasks` (`Wakeups`), which a trigger
//! notifies whenever a task becomes claimable, with a bounded wait as the fallback in case a
//! notification is lost.
//!
//! A module can ask to run again later (`Worker::delay`). The task goes back to the queue as
//! `delayed` with `run_after` in the future and can't be claimed before then. Nothing notifies
//! when that time comes, so a waiting worker also wakes when the next of its delayed tasks is
//! due.
//!
//! A root is complete when it has no queued, delayed or running tasks. Queueing work on an
//! idle root starts an analysis pass, and the transaction that ends its last task records the
//! pass's one completion (`check_completion`), which `Completions` waits for, and, for an alert, that its
//! routing is due (`queue.routing_due`, PLAN.md 7.13's `ace_service::routing`). The same transaction
//! reads the pass's metrics event, which is logged once it has committed (`crate::metrics`). Every change
//! that queues or ends tasks locks the root's row first, so two that race on one root take
//! turns and the second sees what the first did: a pass can't end twice, or not at all.
//! When the core's hooks are due (`crate::hooks`), the transaction that ends the last task queues
//! the hooks task instead, and the pass ends after it.
//!
//! Cancelling a root (`cancel_root`) cancels its queued and delayed tasks and asks its running
//! ones to stop. A worker learns of it from a notification (`CancelWatch`) at once, or from
//! its next lease renewal, and either way the task's cancellation token fires.
//!
//! A worker renews its lease while the task runs (`Worker::keep_lease`). If the worker dies,
//! the renewals stop, and once the lease expires the reaper (`reap_expired_leases`) queues the
//! task again, or fails it when it has used its attempts.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ace_results::ObservableKind;
use ace_sdk::DelayedRun;
use ace_sdk::wire::RunCost;
use chrono::{DateTime, Utc};
use sqlx::{Connection, PgConnection};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::db::{Db, DbError, Isolation, Retryable, Tx};
use crate::notify::{Notice, Subscription};
use crate::tree::ObservableId;

/// A task's row id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, sqlx::Type)]
#[sqlx(transparent)]
pub struct TaskId(pub i64);

impl std::fmt::Display for TaskId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "task {}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "queue.task_state", rename_all = "snake_case")]
pub enum TaskState {
    Queued,
    Delayed,
    Running,
    Done,
    Failed,
    Cancelled,
}

impl TaskState {
    /// Queued, delayed and running tasks still have work to do.
    pub fn is_active(self) -> bool {
        matches!(
            self,
            TaskState::Queued | TaskState::Delayed | TaskState::Running
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub enum QueueError {
    /// The worker no longer owns the task: its lease expired and the reaper took it back, or
    /// the task was cancelled.
    #[error("{0} is no longer leased to this worker")]
    LeaseLost(TaskId),
    /// The task's root was cancelled while it ran, so it won't run again.
    #[error("{0} was cancelled")]
    Cancelled(TaskId),
    #[error(transparent)]
    Db(#[from] DbError),
}

impl From<sqlx::Error> for QueueError {
    fn from(error: sqlx::Error) -> Self {
        QueueError::Db(DbError::Sqlx(error))
    }
}

impl Retryable for QueueError {
    fn is_retryable(&self) -> bool {
        matches!(self, QueueError::Db(e) if e.is_retryable())
    }
}

/// How many times a task may be claimed without finishing, or end with its peer unavailable
/// (`Worker::retry_later`), before it fails.
pub const DEFAULT_MAX_ATTEMPTS: i32 = 3;

/// How long a task whose peer was unavailable waits before its next attempt (`Worker::retry_later`),
/// doubled for each attempt it has had.
pub const RETRY_AFTER_UNAVAILABLE: Duration = Duration::from_secs(30);
/// The longest such a wait gets.
pub const RETRY_AFTER_UNAVAILABLE_MAX: Duration = Duration::from_secs(600);

/// Queues a task unless the root already has one for this observable and module. Returns its
/// id when it was queued. A file's sha256 is recorded as the task's input.
pub async fn enqueue(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: ObservableId,
    module: &str,
) -> Result<Option<TaskId>, QueueError> {
    let mut pending = Pending::default();
    pending.push(observable, module);
    Ok(pending
        .flush(tx, root)
        .await?
        .pop()
        .and_then(|queued| queued.id))
}

/// Tasks of one root to queue, sent as one `INSERT` when the caller flushes them (issue #32), as
/// `enqueue` would queue each in the order pushed: the ids follow that order, every column is what
/// `enqueue` set, and `tasks_notify` fires for each row. Until the flush the tasks aren't there;
/// eligibility pushes them only once it has decided everything (`orchestrator::Writes`, issue #44).
#[derive(Debug, Default)]
pub struct Pending {
    observables: Vec<i64>,
    modules: Vec<String>,
}

impl Pending {
    pub fn push(&mut self, observable: ObservableId, module: &str) {
        self.observables.push(observable.0);
        self.modules.push(module.to_owned());
    }

    /// Queues the tasks pushed, each unless the root already has one for its observable and
    /// module, and begins the root's pass if one was queued. Returns each in the order pushed, with
    /// its id if it was queued. Sends nothing when nothing was pushed.
    pub async fn flush(&mut self, tx: &mut Tx<'_>, root: Uuid) -> Result<Vec<Flushed>, QueueError> {
        if self.observables.is_empty() {
            return Ok(Vec::new());
        }
        let observables = std::mem::take(&mut self.observables);
        let modules = std::mem::take(&mut self.modules);
        // the rows are inserted, and take their ids, in the order the SELECT gives them
        let rows = sqlx::query!(
            r#"INSERT INTO queue.tasks (root_id, observable_id, module, max_attempts, input_hashes, depth)
               SELECT o.root_id, o.id, p.module, $4,
                      CASE WHEN o.type = 'file' THEN ARRAY[o.value] ELSE '{}' END,
                      o.depth
               FROM unnest($2::bigint[], $3::text[]) WITH ORDINALITY AS p (observable_id, module, n)
               JOIN analysis.observables o ON o.root_id = $1 AND o.id = p.observable_id
               ORDER BY p.n
               ON CONFLICT (root_id, observable_id, module) DO NOTHING
               RETURNING id AS "id: TaskId", observable_id, module"#,
            root,
            &observables,
            &modules,
            DEFAULT_MAX_ATTEMPTS,
        )
        .fetch_all(tx.conn())
        .await?;
        if !rows.is_empty() {
            begin_pass(tx, root).await?;
        }
        let mut ids: HashMap<(i64, &str), TaskId> = rows
            .iter()
            .map(|row| ((row.observable_id, row.module.as_str()), row.id))
            .collect();
        let ids: Vec<Option<TaskId>> = observables
            .iter()
            .zip(&modules)
            .map(|(observable, module)| ids.remove(&(*observable, module.as_str())))
            .collect();
        Ok(observables
            .into_iter()
            .zip(modules)
            .zip(ids)
            .map(|((observable, module), id)| Flushed {
                observable: ObservableId(observable),
                module,
                id,
            })
            .collect())
    }
}

/// A task `Pending::flush` was to queue, and its id if it did.
#[derive(Debug)]
pub struct Flushed {
    pub observable: ObservableId,
    pub module: String,
    pub id: Option<TaskId>,
}

/// The root's analysis state read from its `analysis.roots` row when the lock was taken.
#[derive(Debug, Clone)]
pub(crate) struct RootState {
    pub pass: i32,
    pub mode: String,
    /// Its analysis was cancelled and no mode change has restarted it.
    pub cancelled: bool,
    /// Whether `alerted_at` is already set.
    pub alerted: bool,
    /// What its hooks are marked with when the lock was taken (`hooks::mark_due`).
    pub marked: crate::hooks::Marked,
}

/// Proof that `root`'s row in `analysis.roots` is locked `FOR NO KEY UPDATE` in this transaction.
///
/// Created only by [`lock_root`], [`lock_task_end`], or [`lock_task_root`]. Every function that
/// ends or delays a task, applies its writes, lands its result, checks completion, or requests or
/// releases an action under a root takes `&mut LockedRoot` instead of `&mut Tx`, so the compiler
/// enforces that the root's lock is taken first in the transaction.
///
/// ```compile_fail
/// # use ace_core::queue::LockedRoot;
/// # use uuid::Uuid;
/// // LockedRoot's fields are private: callers must lock the root through `lock_root`,
/// // `lock_task_end`, or `lock_task_root`.
/// fn forge(tx: &mut ace_core::db::Tx<'_>, root: Uuid) -> LockedRoot<'_, '_> {
///     LockedRoot { tx, root, state: None, scanning: None }
/// }
/// ```
pub struct LockedRoot<'a, 'c> {
    tx: &'a mut Tx<'c>,
    root: Uuid,
    /// None when the root row did not exist.
    state: Option<RootState>,
    /// When locked for a specific task (`lock_task_end` / `lock_task_root`), that task and
    /// whether it had a scan still queued or running when the lock was taken.
    scanning: Option<(TaskId, bool)>,
}

impl std::fmt::Debug for LockedRoot<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockedRoot")
            .field("root", &self.root)
            .field("state", &self.state)
            .field("scanning", &self.scanning)
            .finish()
    }
}

impl<'c> LockedRoot<'_, 'c> {
    /// The locked root's id.
    pub fn root(&self) -> Uuid {
        self.root
    }

    /// The transaction holding the root's lock.
    pub fn tx(&mut self) -> &mut Tx<'c> {
        self.tx
    }

    pub(crate) fn pass(&self) -> Option<i32> {
        self.state.as_ref().map(|state| state.pass)
    }

    pub(crate) fn state(&self) -> Option<&RootState> {
        self.state.as_ref()
    }

    pub(crate) fn scanning_for(&self, task: TaskId) -> Option<bool> {
        self.scanning
            .and_then(|(for_task, scanning)| (for_task == task).then_some(scanning))
    }

    pub(crate) fn set_mode(&mut self, mode: String) {
        if let Some(state) = &mut self.state {
            state.mode = mode;
            state.cancelled = false;
        }
    }

    pub(crate) fn set_cancelled(&mut self, cancelled: bool) {
        if let Some(state) = &mut self.state {
            state.cancelled = cancelled;
        }
    }

    pub(crate) fn set_alerted(&mut self) {
        if let Some(state) = &mut self.state {
            state.alerted = true;
        }
    }

    pub(crate) fn set_hooks_due(&mut self) {
        if let Some(state) = &mut self.state {
            state.marked.hooks_due = true;
        }
    }

    pub(crate) fn set_svs_gate_extra_seconds(&mut self, seconds: i64) {
        if let Some(state) = &mut self.state {
            state.marked.svs_gate_extra_seconds = Some(seconds);
        }
    }

    pub(crate) fn clear_hooks_marked(&mut self) {
        if let Some(state) = &mut self.state {
            state.marked.hooks_due = false;
            state.marked.svs_gate_extra_seconds = None;
        }
    }
}

/// Locks the root's row `FOR NO KEY UPDATE` until the transaction ends and returns its guard.
/// Every change that queues or ends tasks takes this lock first, so completion is decided by one
/// transaction at a time. `FOR NO KEY UPDATE` serializes concurrent ends and non-key root updates
/// without conflicting with the `FOR KEY SHARE` lock a child row's foreign key takes on
/// `analysis.roots`, while still conflicting with root deletion (`FOR UPDATE`) and
/// `root_cache::claim` (`FOR SHARE`).
pub async fn lock_root<'a, 'c>(
    tx: &'a mut Tx<'c>,
    root: Uuid,
) -> Result<LockedRoot<'a, 'c>, QueueError> {
    let row = sqlx::query!(
        r#"SELECT analysis_mode, cancelled_at, (alerted_at IS NOT NULL) AS "alerted!",
                  pass, hooks_due, svs_gate_extra_seconds
           FROM analysis.roots WHERE id = $1 FOR NO KEY UPDATE"#,
        root,
    )
    .fetch_optional(tx.conn())
    .await?;
    let state = row.map(|row| RootState {
        pass: row.pass,
        mode: row.analysis_mode,
        cancelled: row.cancelled_at.is_some(),
        alerted: row.alerted,
        marked: crate::hooks::Marked {
            hooks_due: row.hooks_due,
            svs_gate_extra_seconds: row.svs_gate_extra_seconds,
        },
    });
    Ok(LockedRoot {
        tx,
        root,
        state,
        scanning: None,
    })
}

/// Locks `root`'s row `FOR NO KEY UPDATE` for `task`'s end, reading the root's state and whether
/// `task` still has a queued or running scan in one statement (issue #32).
///
/// The marks and pass are read from the locked row itself: a `FOR NO KEY UPDATE` that waited for
/// another transaction's lock reads the row as that transaction committed it, so they are current
/// when `hooks::mark_due` trusts them. Only the task's own delay queues a scan for it, so whether
/// it has one does not change while its worker ends it, and a scan that ends meanwhile is skipped
/// by `scans::cancel_for_task`'s condition.
pub async fn lock_task_end<'a, 'c>(
    tx: &'a mut Tx<'c>,
    root: Uuid,
    task: TaskId,
) -> Result<LockedRoot<'a, 'c>, QueueError> {
    // The scan's condition matches `scans::cancel_for_task`: change them together.
    let row = sqlx::query!(
        r#"SELECT r.analysis_mode, r.cancelled_at, (r.alerted_at IS NOT NULL) AS "alerted!",
                  r.pass, r.hooks_due, r.svs_gate_extra_seconds,
                  EXISTS (SELECT 1 FROM queue.scans s
                          WHERE s.task_id = $2
                            AND (s.state = 'queued'
                                 OR (s.state = 'running' AND NOT s.cancel_requested)))
                      AS "scanning!"
           FROM analysis.roots r WHERE r.id = $1 FOR NO KEY UPDATE"#,
        root,
        task as TaskId,
    )
    .fetch_optional(tx.conn())
    .await?;
    let (state, scanning) = match row {
        Some(row) => (
            Some(RootState {
                pass: row.pass,
                mode: row.analysis_mode,
                cancelled: row.cancelled_at.is_some(),
                alerted: row.alerted,
                marked: crate::hooks::Marked {
                    hooks_due: row.hooks_due,
                    svs_gate_extra_seconds: row.svs_gate_extra_seconds,
                },
            }),
            row.scanning,
        ),
        None => (None, false),
    };
    Ok(LockedRoot {
        tx,
        root,
        state,
        scanning: Some((task, scanning)),
    })
}

/// Looks up `task`'s root and locks it for `task`'s end (`lock_task_end`).
pub async fn lock_task_root<'a, 'c>(
    tx: &'a mut Tx<'c>,
    task: TaskId,
) -> Result<LockedRoot<'a, 'c>, QueueError> {
    let root = sqlx::query_scalar!(
        "SELECT root_id FROM queue.tasks WHERE id = $1",
        task as TaskId,
    )
    .fetch_optional(tx.conn())
    .await?
    .ok_or(QueueError::LeaseLost(task))?;
    lock_task_end(tx, root, task).await
}

/// A task a worker ended (`Worker::finish_ended`): its root, which stays locked, its module and
/// its observable.
#[derive(Debug, Clone)]
pub struct Finished {
    pub root: Uuid,
    pub module: String,
    pub observable: ObservableId,
}

/// Starts a new analysis pass if the root's last one completed, as when tasks are queued on an
/// idle root. Locks the root.
pub async fn begin_pass(tx: &mut Tx<'_>, root: Uuid) -> Result<(), QueueError> {
    Ok(start_pass(tx, root).await?)
}

/// `begin_pass`'s statement. A pass that begins records when (`pass_started_at`), which its end's
/// metrics event measures from (`crate::metrics`).
///
/// It runs once a transaction for a root (issue #32). Once it has run, the root's `completed_pass`
/// differs from its `pass`, so running it again would write nothing, until `check_completion`
/// completes the pass, which this transaction then records (`Tx::set_pass_begun`). Nothing else
/// sets `completed_pass`, and its update holds the root's row until the transaction ends, so no
/// other transaction completes the pass meanwhile.
async fn start_pass(tx: &mut Tx<'_>, root: Uuid) -> Result<(), DbError> {
    if tx.pass_begun(root) {
        return Ok(());
    }
    sqlx::query!(
        "UPDATE analysis.roots
         SET pass = CASE WHEN completed_pass = pass THEN pass + 1 ELSE pass END,
             pass_started_at = CASE WHEN completed_pass = pass THEN now() ELSE pass_started_at END
         WHERE id = $1",
        root,
    )
    .execute(tx.conn())
    .await?;
    tx.set_pass_begun(root, true);
    Ok(())
}

/// Ends the root's current pass if it has no queued, delayed or running tasks left, and returns
/// the pass. Call it last in a transaction that ended tasks.
///
/// ```compile_fail
/// # async fn bad(tx: &mut ace_core::db::Tx<'_>, root: uuid::Uuid) {
/// let _ = ace_core::queue::check_completion(tx, root).await;
/// # }
/// ```
pub async fn check_completion(locked: &mut LockedRoot<'_, '_>) -> Result<Option<i32>, QueueError> {
    let root = locked.root();
    // whether anything is left, with the wake's update in the same statement (issue #32)
    let active = wake_held_back(locked).await?;
    if active {
        return Ok(None);
    }
    // the hooks run before the pass ends, once nothing else is left (`crate::hooks`)
    let hooks = sqlx::query!(
        r#"SELECT hooks_due AND cancelled_at IS NULL AS "due!",
                  CASE WHEN cancelled_at IS NULL THEN svs_gate_extra_seconds END AS svs_gate
           FROM analysis.roots WHERE id = $1"#,
        root,
    )
    .fetch_optional(locked.tx().conn())
    .await?;
    let (mut due, svs_gate) = hooks.map_or((false, None), |row| (row.due, row.svs_gate));
    if !due && let Some(extra) = svs_gate {
        // only SVS's hook is due: its task is queued while its gate is open, read under the lock that
        // orders this pass's end against a registration (`crate::svs::attribution`'s *The gate*)
        due = crate::svs::attribution::gate_open(
            locked.tx().conn(),
            chrono::Utc::now(),
            chrono::TimeDelta::seconds(extra),
        )
        .await
        .map_err(QueueError::from)?;
        if !due {
            tracing::debug!(%root, "svs's gate is closed: no hooks task for this pass");
        }
    }
    // a hooks task that failed doesn't run again; the pass ends without it
    if due && queue_hooks(locked.tx(), root).await?.is_some() {
        return Ok(None);
    }
    if due || svs_gate.is_some() {
        sqlx::query!(
            "UPDATE analysis.roots SET hooks_due = false, svs_gate_extra_seconds = NULL WHERE id = $1",
            root
        )
        .execute(locked.tx().conn())
        .await?;
        locked.clear_hooks_marked();
    }
    let pass = sqlx::query_scalar!(
        "UPDATE analysis.roots SET completed_pass = pass
         WHERE id = $1 AND completed_pass < pass
         RETURNING pass",
        root,
    )
    .fetch_optional(locked.tx().conn())
    .await?;
    if let Some(pass) = pass {
        // the next task queued in this transaction begins the next pass (`start_pass`)
        locked.tx().set_pass_begun(root, false);
        let completed_at = sqlx::query_scalar!(
            "INSERT INTO queue.root_completions (root_id, pass) VALUES ($1, $2)
             RETURNING completed_at",
            root,
            pass,
        )
        .fetch_one(locked.tx().conn())
        .await?;
        tracing::info!(%root, pass, "the root's analysis pass completed");
        // the pass's metrics event, ace3's per-root one, emitted once this has committed
        crate::metrics::record(locked.tx(), root, pass, completed_at).await?;
        // an alert's routing runs on its completion (PLAN.md 7.13, `ace_service::routing`)
        sqlx::query!(
            "INSERT INTO queue.routing_due (root_id, pass)
             SELECT id, $2 FROM analysis.roots WHERE id = $1 AND alerted_at IS NOT NULL",
            root,
            pass,
        )
        .execute(locked.tx().conn())
        .await?;
        // an alert's text is indexed for search on its completion (PLAN.md 7.11, `ace_search`)
        index_again(locked.tx().conn(), &[root]).await?;
    }
    Ok(pass)
}

/// Asks for the search index's documents of those of `roots` that are alerts to be made again (PLAN.md
/// 7.11, `ace_search`): when an alert's analysis pass completes, and when its comments change. A new
/// request, or the one waiting made new, so an indexing under way doesn't count for this change.
pub async fn index_again(conn: &mut sqlx::PgConnection, roots: &[Uuid]) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO search.due (root_id)
         SELECT id FROM analysis.roots WHERE id = ANY ($1) AND alerted_at IS NOT NULL
         ORDER BY id
         ON CONFLICT (root_id) DO UPDATE
             SET due_at = now(), version = search.due.version + 1, attempts = 0,
                 claimed_until = NULL, failed_at = NULL, error = NULL",
        roots,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Makes the root's tasks that wait for every other module due now, once nothing is left but tasks
/// the core holds back, and returns whether the root has any task queued, delayed or running. They
/// are the tasks of modules that run last (`Module::RUNS_LAST`), which the lease holds back for 32 s
/// (`HeldBackWait::next`, `Worker::hold`), so this is what makes them run once the root goes quiet.
/// Every end runs it (`check_completion`, which decides from the answer whether the pass is over),
/// and so does every hold, which ignores the answer: the others' last end may come while the task is
/// still leased and unmarked, or every other module may have finished when one is held back for a
/// task below it, and no end may follow to say so.
///
/// The wake and the answer are one statement (issue #32). The update changes only `run_after`,
/// which the answer doesn't read, and both parts read one snapshot under the root's lock. With
/// nothing queued, delayed or running there is no delayed task to wake, so it writes nothing then.
///
/// It changes only when such a task next asks. Whether it runs is still decided where it's leased,
/// by `tree::held_back`, so one woken too early is held back again, and one this misses, as when a
/// pool dies holding the last other task, comes back when its wait ends. A task that waits for one
/// below it (`tree::HeldBack::ByLastBelow`) keeps its wait, which starts low.
///
/// What isn't marked counts as another module's task here: a task of a module that runs last that
/// hasn't asked yet, or that its own module delayed. That only puts this off until that task ends
/// or is held back in its turn.
async fn wake_held_back(locked: &mut LockedRoot<'_, '_>) -> Result<bool, QueueError> {
    let root = locked.root();
    Ok(sqlx::query_scalar!(
        r#"WITH woken AS (
               UPDATE queue.tasks SET run_after = now()
               WHERE root_id = $1 AND state = 'delayed' AND run_after > now()
                 AND held_back_by = $2
                 AND NOT EXISTS (
                     SELECT 1 FROM queue.tasks other
                     WHERE other.root_id = $1 AND other.state IN ('queued', 'delayed', 'running')
                       AND other.held_back_by IS NULL)
               RETURNING 1)
           SELECT EXISTS (SELECT 1 FROM queue.tasks
                          WHERE root_id = $1 AND state IN ('queued', 'delayed', 'running'))
           AS "active!""#,
        root,
        crate::tree::HeldBack::ByOthers.as_str(),
    )
    .fetch_one(locked.tx().conn())
    .await?)
}

/// Queues the root's hooks task (`crate::hooks`), on its first observable: a new one, or the one that
/// ran before, again. Returns None when there's nothing to queue it on, or it failed before.
async fn queue_hooks(tx: &mut Tx<'_>, root: Uuid) -> Result<Option<TaskId>, QueueError> {
    let id = sqlx::query_scalar!(
        r#"INSERT INTO queue.tasks AS t (root_id, observable_id, module, max_attempts, depth)
           SELECT $1, o.id, $2, $3, o.depth FROM analysis.observables o
           WHERE o.root_id = $1 ORDER BY o.id LIMIT 1
           ON CONFLICT (root_id, observable_id, module) DO UPDATE
               SET state = 'queued', run_after = now(), attempts = 0, error = NULL,
                   lease_owner = NULL, lease_expires_at = NULL, delay_state = NULL,
                   first_delayed_at = NULL, delays = 0, held_back_by = NULL,
                   held_back_step = NULL, cancel_requested = false,
                   depth = EXCLUDED.depth,
                   updated_at = now()
               WHERE t.state IN ('done', 'cancelled')
           RETURNING id AS "id: TaskId""#,
        root,
        crate::hooks::HOOKS_MODULE,
        DEFAULT_MAX_ATTEMPTS,
    )
    .fetch_optional(tx.conn())
    .await?;
    if id.is_some() {
        begin_pass(tx, root).await?;
    }
    Ok(id)
}

/// Queues again a task that ended incomplete, as ace3's engine runs a module again on an analysis
/// that isn't completed. True when it was queued.
pub async fn requeue_incomplete(tx: &mut Tx<'_>, task: TaskId) -> Result<bool, QueueError> {
    let root = sqlx::query_scalar!(
        "UPDATE queue.tasks
         SET state = 'queued', run_after = now(), attempts = 0, error = NULL, delay_state = NULL,
             first_delayed_at = NULL, delays = 0, held_back_by = NULL, held_back_step = NULL,
             cancel_requested = false, updated_at = now()
         WHERE id = $1 AND state = 'done' AND incomplete
         RETURNING root_id",
        task as TaskId,
    )
    .fetch_optional(tx.conn())
    .await?;
    if let Some(root) = root {
        begin_pass(tx, root).await?;
        return Ok(true);
    }
    Ok(false)
}

/// Queues again the tasks of `modules` on the observable that ended with no result, as ace3's
/// `reset_analysis` clears a module's "no analysis" mark so it runs again.
pub async fn requeue_without_result(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: ObservableId,
    modules: &[String],
) -> Result<Vec<TaskId>, DbError> {
    let ids = sqlx::query_scalar!(
        r#"UPDATE queue.tasks t
           SET state = 'queued', run_after = now(), attempts = 0, error = NULL,
               delay_state = NULL, first_delayed_at = NULL, delays = 0, held_back_by = NULL,
               held_back_step = NULL, cancel_requested = false, updated_at = now()
           WHERE t.root_id = $1 AND t.observable_id = $2 AND t.module = ANY($3)
             AND t.state = 'done'
             AND NOT EXISTS (SELECT 1 FROM analysis.results r
                             WHERE r.root_id = t.root_id AND r.observable_id = t.observable_id
                               AND r.module = t.module)
           RETURNING id AS "id: TaskId""#,
        root,
        observable as ObservableId,
        modules,
    )
    .fetch_all(tx.conn())
    .await?;
    if !ids.is_empty() {
        start_pass(tx, root).await?;
    }
    Ok(ids)
}

/// Queues a cancelled task again from the start, as when a root's mode changes and the module
/// is eligible in the new one. Returns false when the task isn't cancelled.
pub async fn requeue_cancelled(tx: &mut Tx<'_>, task: TaskId) -> Result<bool, QueueError> {
    let requeued = sqlx::query!(
        "UPDATE queue.tasks
         SET state = 'queued', run_after = now(), attempts = 0, error = NULL,
             delay_state = NULL, first_delayed_at = NULL, delays = 0, held_back_by = NULL,
             held_back_step = NULL, cancel_requested = false, updated_at = now()
         WHERE id = $1 AND state = 'cancelled'",
        task as TaskId,
    )
    .execute(tx.conn())
    .await?
    .rows_affected();
    if requeued > 0 {
        let root = sqlx::query_scalar!(
            "SELECT root_id FROM queue.tasks WHERE id = $1",
            task as TaskId
        )
        .fetch_one(tx.conn())
        .await?;
        begin_pass(tx, root).await?;
    }
    Ok(requeued > 0)
}

/// Queues a task that ended again, done or failed, as a new pass of its root does in ace3 for a
/// module whose work isn't a result: its attempts start over. False when it hadn't ended.
pub async fn requeue_ended(tx: &mut Tx<'_>, task: TaskId) -> Result<bool, QueueError> {
    let requeued = sqlx::query!(
        "UPDATE queue.tasks
         SET state = 'queued', run_after = now(), attempts = 0, error = NULL,
             delay_state = NULL, first_delayed_at = NULL, delays = 0, held_back_by = NULL,
             held_back_step = NULL, cancel_requested = false, updated_at = now()
         WHERE id = $1 AND state IN ('done', 'failed')",
        task as TaskId,
    )
    .execute(tx.conn())
    .await?
    .rows_affected();
    if requeued > 0 {
        let root = sqlx::query_scalar!(
            "SELECT root_id FROM queue.tasks WHERE id = $1",
            task as TaskId
        )
        .fetch_one(tx.conn())
        .await?;
        begin_pass(tx, root).await?;
    }
    Ok(requeued > 0)
}

/// The observable a claimed task analyzes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskObservable {
    pub id: ObservableId,
    pub kind: ObservableKind,
    pub value: String,
    pub time: Option<DateTime<Utc>>,
    pub directives: Vec<String>,
}

/// A task a worker holds the lease on.
#[derive(Debug, Clone, PartialEq)]
pub struct Task {
    pub id: TaskId,
    pub root: Uuid,
    pub observable: TaskObservable,
    pub module: String,
    /// This claim included.
    pub attempts: i32,
    pub input_hashes: Vec<String>,
    pub lease_expires_at: DateTime<Utc>,
    /// Set when the module asked for a delay on an earlier run.
    pub delayed: Option<DelayedRun>,
    /// Set when the core held it back last, as a task that runs last (`Worker::hold`), and its module
    /// hasn't delayed it since.
    pub held_back: Option<HeldBackWait>,
}

/// The core's wait for a task that runs last: what holds it back, and how many times in a row that
/// has, which its next wait doubles with (`Api::leased`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldBackWait {
    pub by: crate::tree::HeldBack,
    pub step: u32,
}

/// The longest the core holds back a task that runs last before it asks again.
const HELD_BACK_MAX: Duration = Duration::from_secs(32);

/// How long a task that runs last and waits for one below it first waits, doubling up to
/// `HELD_BACK_MAX` while that holds it back. Nothing wakes it, so this is how soon it asks again,
/// and it starts low: what's below is usually done in a moment.
const LAST_BELOW_DELAY: Duration = Duration::from_millis(250);

impl HeldBackWait {
    /// The wait for a task that `by` holds back, after the one it was held back with last, and how
    /// long it is. One that waits for the others waits `HELD_BACK_MAX` at once: their last end wakes
    /// it (`wake_held_back`), so asking sooner only asks what the wake answers, and the wait is the
    /// fallback for a wake that's missed, as when a pool dies holding the last other task.
    pub fn next(
        before: Option<HeldBackWait>,
        by: crate::tree::HeldBack,
    ) -> (HeldBackWait, Duration) {
        let step = match before {
            Some(before) if before.by == by => before.step.saturating_add(1),
            _ => 0,
        };
        let after = match by {
            crate::tree::HeldBack::ByOthers => HELD_BACK_MAX,
            crate::tree::HeldBack::ByLastBelow => LAST_BELOW_DELAY
                .saturating_mul(2u32.saturating_pow(step.min(7)))
                .min(HELD_BACK_MAX),
        };
        (HeldBackWait { by, step }, after)
    }

    /// The wait a task's row records, if any. A mark this build doesn't know reads as none, so the
    /// next wait starts low.
    fn of_row(by: Option<String>, step: Option<i32>) -> Option<HeldBackWait> {
        Some(HeldBackWait {
            by: crate::tree::HeldBack::parse(&by?)?,
            step: u32::try_from(step.unwrap_or_default()).unwrap_or_default(),
        })
    }
}

/// The future `TaskEnded`'s methods return.
pub type EndedFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), QueueError>> + Send + 'a>>;

/// What follows some tasks' ends, in the transaction that ends them, before the root's completion
/// is checked. The orchestrator is the one implementation.
pub trait TaskEnded: Send + Sync {
    /// A file's type step, its first task, ended (PLAN.md decision 25): no other task on the file
    /// is queued until it has ended, however it ended, so whatever ends it (a result, a failure, a
    /// lease that ran out on its last attempt) calls this (`Orchestrator::type_step_ended`).
    fn type_step<'a>(
        &'a self,
        locked: &'a mut LockedRoot<'_, '_>,
        observable: ObservableId,
    ) -> EndedFuture<'a>;

    /// A task of `module` on `observable` ended with no result: skipped, failed or cancelled, by its
    /// worker or when its lease ran out. A module held to an automation limit then has a place for
    /// work the limit held back (`Orchestrator::limit_freed`, `crate::limits`), and a module that
    /// depends on it may run on the observable (`Orchestrator::dependency_ended`). A task whose
    /// result lands doesn't call this: its result takes the place, and its landing runs
    /// eligibility.
    fn without_result<'a>(
        &'a self,
        locked: &'a mut LockedRoot<'_, '_>,
        observable: ObservableId,
        module: &'a str,
    ) -> EndedFuture<'a>;
}

/// The module name of a file's type step, `file_type`.
pub const TYPE_STEP: &str = "file_type";

/// One process's identity on the queue, the modules it runs, and how long its leases last.
#[derive(Clone)]
pub struct Worker {
    db: Db,
    name: String,
    modules: Vec<String>,
    lease: Duration,
    /// What follows a task's end (`TaskEnded`); None for a worker whose ends need nothing, such
    /// as a test's.
    ended: Option<std::sync::Arc<dyn TaskEnded>>,
    /// What the run that this worker ends next cost in its pool, which its end adds to the task's
    /// (`with_cost`). Unknown for a worker the core runs itself.
    cost: RunCost,
}

impl std::fmt::Debug for Worker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Worker")
            .field("name", &self.name)
            .field("modules", &self.modules)
            .field("lease", &self.lease)
            .finish_non_exhaustive()
    }
}

impl Worker {
    /// A worker named `name`, which should be unique among workers, such as
    /// `<host>/<pid>/<n>`, running `modules`.
    pub fn new(db: Db, name: impl Into<String>, modules: Vec<String>, lease: Duration) -> Self {
        Worker {
            db,
            name: name.into(),
            modules,
            lease,
            ended: None,
            cost: RunCost::default(),
        }
    }

    /// This worker, calling `ended` as its tasks end (`TaskEnded`).
    pub fn with_ended(mut self, ended: std::sync::Arc<dyn TaskEnded>) -> Self {
        self.ended = Some(ended);
        self
    }

    /// This worker, adding `cost` to the run of each task it ends or delays (PLAN.md 3.6,
    /// `crate::metrics`): what a pool said the run cost, for the worker the lease API makes for that
    /// task's end.
    pub fn with_cost(mut self, cost: RunCost) -> Self {
        self.cost = cost;
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn lease(&self) -> Duration {
        self.lease
    }

    pub fn db(&self) -> &Db {
        &self.db
    }

    /// Claims the oldest claimable task of the worker's modules, if there is one, and takes
    /// its lease.
    pub async fn claim(&self) -> Result<Option<Task>, QueueError> {
        Ok(self.claim_up_to(1).await?.pop())
    }

    /// Claims the oldest claimable tasks of the worker's modules, `most` of them at most, and
    /// takes the lease of each: what that many calls of `claim` would take, in the same order, in
    /// one statement. The tasks come back oldest first. A worker asks for as many as it can start
    /// now, so none of them waits in a worker that is busy while another could run it.
    pub async fn claim_up_to(&self, most: usize) -> Result<Vec<Task>, QueueError> {
        let most = i64::try_from(most.clamp(1, 1 << 20)).unwrap_or(1);
        // The tasks to claim are chosen and locked in CTEs, which Postgres runs once: as a
        // subquery of the UPDATE's WHERE it could run again for a row and lock more than `most`.
        //
        // `oldest` reads each module's oldest due tasks from its own range of `tasks_claimable`,
        // which is in `(module, run_after, id)` order, and stops after `most` of them, so the
        // claim reads at most that many a module and sorts only those. It used to read and
        // sort every due task of the pool's modules, 4,000 at the median under load, to take five
        // (`docs/measurements/lease.md`). A pool with nothing due reads an empty range a module,
        // whatever other pools have due, which an index in the claim's own order doesn't give: a
        // plan over it reads every other pool's due tasks to find none.
        //
        // `first` locks the oldest `most` of the oldest twice `most`, skipping what another claim
        // holds, as the claim always did; the rest are spares for a claim that races another. The
        // oldest `most` of the pool are among them, since no module has more than `most` of those.
        // Only when every one of them was locked, by claims of other workers of the same modules,
        // does `rest` read all the pool's due tasks to find unlocked ones, as the claim used to
        // each time: its conditions on `first` and `oldest` don't depend on the row, so Postgres
        // tests them once and otherwise reads nothing there.
        let mut rows = self
            .db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    Ok::<_, QueueError>(
                        sqlx::query!(
                            r#"WITH oldest AS MATERIALIZED (
                   SELECT c.id FROM (SELECT DISTINCT unnest($3::text[]) AS module) m
                   CROSS JOIN LATERAL (
                       SELECT id, run_after FROM queue.tasks
                       WHERE module = m.module AND state IN ('queued', 'delayed')
                         AND run_after <= now()
                       ORDER BY run_after, id
                       LIMIT $4) c
                   ORDER BY c.run_after, c.id
                   LIMIT 2 * $4::int8),
               first AS MATERIALIZED (
                   SELECT t.id FROM queue.tasks t JOIN oldest ON oldest.id = t.id
                   WHERE t.state IN ('queued', 'delayed') AND t.run_after <= now()
                   ORDER BY t.run_after, t.id
                   FOR UPDATE OF t SKIP LOCKED
                   LIMIT $4),
               rest AS MATERIALIZED (
                   SELECT id FROM queue.tasks
                   WHERE state IN ('queued', 'delayed') AND run_after <= now()
                     AND module = ANY($3)
                     AND NOT EXISTS (SELECT FROM first) AND EXISTS (SELECT FROM oldest)
                   ORDER BY run_after, id
                   FOR UPDATE SKIP LOCKED
                   LIMIT $4),
               due AS (SELECT id FROM first UNION ALL SELECT id FROM rest)
               UPDATE queue.tasks t
               SET state = 'running', lease_owner = $1,
                   lease_expires_at = now() + make_interval(secs => $2),
                   attempts = t.attempts + 1, claimed_at = now(), updated_at = now(),
                   seen_changes = o.changes
               FROM due, analysis.observables o
               WHERE t.id = due.id AND o.id = t.observable_id
               RETURNING t.id AS "id: TaskId", t.root_id, t.module, t.attempts, t.input_hashes,
                         t.lease_expires_at AS "lease_expires_at!", t.run_after,
                         t.delay_state, t.first_delayed_at, t.delays, t.held_back_by,
                         t.held_back_step, o.id AS "observable_id: ObservableId", o.type AS kind, o.value,
                         o.time, o.directives"#,
                            self.name,
                            self.lease.as_secs_f64(),
                            &self.modules,
                            most,
                        )
                        .fetch_all(tx.conn())
                        .await?,
                    )
                })
            })
            .await?;
        // an UPDATE returns its rows in no order of its own
        rows.sort_by_key(|row| (row.run_after, row.id));
        rows.into_iter()
            .map(|row| {
                let kind = row
                    .kind
                    .parse()
                    .map_err(|e| DbError::Decode(format!("{}: {e}", row.id)))?;
                Ok(Task {
                    id: row.id,
                    root: row.root_id,
                    observable: TaskObservable {
                        id: row.observable_id,
                        kind,
                        value: row.value,
                        time: row.time,
                        directives: row.directives,
                    },
                    module: row.module,
                    attempts: row.attempts,
                    input_hashes: row.input_hashes,
                    lease_expires_at: row.lease_expires_at,
                    delayed: row.first_delayed_at.map(|first_delayed_at| DelayedRun {
                        state: row.delay_state.unwrap_or_default(),
                        first_delayed_at,
                        delays: u32::try_from(row.delays).unwrap_or_default(),
                    }),
                    held_back: HeldBackWait::of_row(row.held_back_by, row.held_back_step),
                })
            })
            .collect()
    }

    /// Claims a specific task by id when it is claimable (`queued` or `delayed`, `run_after <= now()`),
    /// belongs to one of this worker's modules, and is not already leased (PLAN.md 8.6). Returns
    /// `Ok(None)` when another worker already claimed it, it already ended, or its `run_after` is
    /// still in the future, guarding against SQS's at-least-once duplicate delivery.
    pub async fn claim_by_id(&self, id: TaskId) -> Result<Option<Task>, QueueError> {
        if self.modules.is_empty() {
            return Ok(None);
        }
        let row = self
            .db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    Ok::<_, QueueError>(
                        sqlx::query!(
                            r#"WITH target AS (
                                   SELECT id FROM queue.tasks
                                   WHERE id = $1
                                     AND state IN ('queued', 'delayed')
                                     AND run_after <= now()
                                     AND module = ANY($4)
                                   -- FOR UPDATE (not SKIP LOCKED): wait for any transient row lock
                                   -- (e.g. SqsDispatcher stamping sqs_sent_at) rather than returning
                                   -- None and dropping the SQS delivery.
                                   FOR UPDATE
                               )
                               UPDATE queue.tasks t
                               SET state = 'running', lease_owner = $2,
                                   lease_expires_at = now() + make_interval(secs => $3),
                                   attempts = t.attempts + 1, claimed_at = now(), updated_at = now(),
                                   seen_changes = o.changes
                               FROM target, analysis.observables o
                               WHERE t.id = target.id AND o.id = t.observable_id
                               RETURNING t.id AS "id: TaskId", t.root_id, t.module, t.attempts,
                                         t.input_hashes, t.lease_expires_at AS "lease_expires_at!",
                                         t.delay_state, t.first_delayed_at, t.delays,
                                         t.held_back_by, t.held_back_step,
                                         o.id AS "observable_id: ObservableId", o.type AS kind,
                                         o.value, o.time, o.directives"#,
                            id as TaskId,
                            self.name,
                            self.lease.as_secs_f64(),
                            &self.modules,
                        )
                        .fetch_optional(tx.conn())
                        .await?,
                    )
                })
            })
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let kind = row
            .kind
            .parse()
            .map_err(|e| DbError::Decode(format!("{}: {e}", row.id)))?;
        Ok(Some(Task {
            id: row.id,
            root: row.root_id,
            observable: TaskObservable {
                id: row.observable_id,
                kind,
                value: row.value,
                time: row.time,
                directives: row.directives,
            },
            module: row.module,
            attempts: row.attempts,
            input_hashes: row.input_hashes,
            lease_expires_at: row.lease_expires_at,
            delayed: row.first_delayed_at.map(|first_delayed_at| DelayedRun {
                state: row.delay_state.unwrap_or_default(),
                first_delayed_at,
                delays: u32::try_from(row.delays).unwrap_or_default(),
            }),
            held_back: HeldBackWait::of_row(row.held_back_by, row.held_back_step),
        }))
    }

    /// The modules the worker runs.
    pub fn modules(&self) -> &[String] {
        &self.modules
    }

    /// A task the worker owns, as it was claimed, or None when the worker doesn't own it.
    pub async fn owned(&self, task: TaskId) -> Result<Option<Task>, QueueError> {
        self.owned_where(task, false).await
    }

    /// A task the worker owns whose lease hasn't passed Postgres's `now()`, or None.
    pub async fn owned_unexpired(&self, task: TaskId) -> Result<Option<Task>, QueueError> {
        self.owned_where(task, true).await
    }

    async fn owned_where(
        &self,
        task: TaskId,
        require_unexpired: bool,
    ) -> Result<Option<Task>, QueueError> {
        let row = sqlx::query!(
            r#"SELECT t.id AS "id: TaskId", t.root_id, t.module, t.attempts, t.input_hashes,
                      t.lease_expires_at AS "lease_expires_at!",
                      t.delay_state, t.first_delayed_at, t.delays, t.held_back_by,
                      t.held_back_step, o.id AS "observable_id: ObservableId", o.type AS kind, o.value,
                      o.time, o.directives
               FROM queue.tasks t JOIN analysis.observables o ON o.id = t.observable_id
               WHERE t.id = $1 AND t.lease_owner = $2 AND t.state = 'running'
                 AND (NOT $3 OR t.lease_expires_at > now())"#,
            task as TaskId,
            self.name,
            require_unexpired,
        )
        .fetch_optional(self.db.pool())
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let kind = row
            .kind
            .parse()
            .map_err(|e| DbError::Decode(format!("{}: {e}", row.id)))?;
        Ok(Some(Task {
            id: row.id,
            root: row.root_id,
            observable: TaskObservable {
                id: row.observable_id,
                kind,
                value: row.value,
                time: row.time,
                directives: row.directives,
            },
            module: row.module,
            attempts: row.attempts,
            input_hashes: row.input_hashes,
            lease_expires_at: row.lease_expires_at,
            delayed: row.first_delayed_at.map(|first_delayed_at| DelayedRun {
                state: row.delay_state.unwrap_or_default(),
                first_delayed_at,
                delays: u32::try_from(row.delays).unwrap_or_default(),
            }),
            held_back: HeldBackWait::of_row(row.held_back_by, row.held_back_step),
        }))
    }

    /// When the next queued or delayed task of the worker's modules may be claimed.
    pub async fn next_due(&self) -> Result<Option<DateTime<Utc>>, QueueError> {
        Ok(sqlx::query_scalar!(
            "SELECT min(run_after) FROM queue.tasks
             WHERE state IN ('queued', 'delayed') AND module = ANY($1)",
            &self.modules,
        )
        .fetch_one(self.db.pool())
        .await?)
    }

    /// Claims the next task, waiting for a wakeup while there is none. Each wait lasts at most
    /// `fallback`, after which the worker tries to claim anyway. Each wait begins with a
    /// [`WAITING`] event, once the claim found nothing and `next_due` has answered.
    pub async fn next_task(
        &self,
        wakeups: &mut Wakeups,
        fallback: Duration,
    ) -> Result<(Task, WakeCount), QueueError> {
        let mut count = WakeCount::default();
        loop {
            if let Some(task) = self.claim().await? {
                return Ok((task, count));
            }
            // a delayed task comes due without a notification, so wait no longer than that;
            // a due task another worker is claiming gets a short wait, not a busy loop
            let until_due = self.next_due().await?.map(|due| {
                (due - Utc::now())
                    .to_std()
                    .unwrap_or_default()
                    .max(MIN_WAIT)
            });
            let (wait, due) = match until_due {
                Some(until_due) if until_due < fallback => (until_due, true),
                _ => (fallback, false),
            };
            tracing::debug!(
                target: WAITING,
                worker = self.name.as_str(),
                modules = ?self.modules,
                wait_ms = millis(wait),
                due,
                "waiting for a task"
            );
            match wakeups.wait(&self.modules, wait).await {
                Wake::Notified => count.notified += 1,
                Wake::TimedOut if due => count.due += 1,
                Wake::TimedOut => count.timed_out += 1,
            }
        }
    }

    /// Sends a task the worker owns back to the queue until `after` from now, before its module
    /// has seen it: the core holds it, as it holds a file's first task until its path is settled
    /// (`tree::choose_analysis_file`) and a task that runs last until the rest of its root is done
    /// (`held_back`, which `wake_held_back` finds it by, and runs for here). Unlike a module's `delay`, the module never
    /// learns of it: its delay state, count and first delay stay as they were, no run is counted
    /// (`crate::metrics`), and the claim isn't an attempt.
    pub async fn hold(
        &self,
        task: TaskId,
        after: Duration,
        held_back: Option<HeldBackWait>,
    ) -> Result<(), QueueError> {
        let (by, step) = held_back.map_or((None, None), |wait| {
            (
                Some(wait.by.as_str()),
                Some(i32::try_from(wait.step).unwrap_or(i32::MAX)),
            )
        });
        self.db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    let mut locked = lock_task_root(tx, task).await?;
                    let root = locked.root();
                    let state = sqlx::query_scalar!(
                        r#"UPDATE queue.tasks
               SET state = CASE WHEN cancel_requested THEN 'cancelled'::queue.task_state
                                ELSE 'delayed'::queue.task_state END,
                   run_after = now() + make_interval(secs => $3),
                   attempts = GREATEST(attempts - 1, 0), lease_owner = NULL,
                   lease_expires_at = NULL, held_back_by = $4, held_back_step = $5,
                   updated_at = now()
               WHERE id = $1 AND root_id = $6 AND lease_owner = $2 AND state = 'running'
               RETURNING state AS "state: TaskState""#,
                        task as TaskId,
                        self.name,
                        after.as_secs_f64(),
                        by,
                        step,
                        root,
                    )
                    .fetch_optional(locked.tx().conn())
                    .await?
                    .ok_or(QueueError::LeaseLost(task))?;
                    if state == TaskState::Cancelled {
                        check_completion(&mut locked).await?;
                    } else if held_back.is_some() {
                        // whether the root is active decides nothing for a hold
                        let _active = wake_held_back(&mut locked).await?;
                    }
                    Ok::<_, QueueError>(())
                })
            })
            .await
    }

    /// Sends a task the worker owns back to the queue until `after` from now, keeping `state`
    /// for the module's next run, as ace3's `delay_analysis`. A delay isn't a failed attempt,
    /// so the attempt count starts again.
    pub async fn delay(
        &self,
        task: TaskId,
        after: Duration,
        state: &serde_json::Value,
    ) -> Result<DateTime<Utc>, QueueError> {
        let run_after = self
            .db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    let mut locked = lock_task_root(tx, task).await?;
                    self.delay_in(&mut locked, task, after, state).await
                })
            })
            .await?;
        run_after.ok_or(QueueError::Cancelled(task))
    }

    /// `delay` inside the caller's transaction under its locked root, which also queues what the
    /// task waits for, such as its scan (PLAN.md 7.7) or its writes. Returns `None` when the root
    /// was cancelled while the task ran, so the task ended cancelled instead; otherwise when it
    /// runs again.
    ///
    /// ```compile_fail
    /// # async fn bad(worker: &ace_core::queue::Worker, tx: &mut ace_core::db::Tx<'_>, task: ace_core::queue::TaskId) {
    /// let _ = worker.delay_in(tx, task, std::time::Duration::from_secs(1), &serde_json::json!({})).await;
    /// # }
    /// ```
    pub async fn delay_in(
        &self,
        locked: &mut LockedRoot<'_, '_>,
        task: TaskId,
        after: Duration,
        state: &serde_json::Value,
    ) -> Result<Option<DateTime<Utc>>, QueueError> {
        let root = locked.root();
        let pass = locked.pass();
        // the run ends here, as at a task's end (`finish_in`). A module that delays itself isn't held
        // back by the core any more, so its next hold's wait starts low, and until then it counts as
        // another module's task for the wake (`wake_held_back`).
        let row = sqlx::query!(
            r#"UPDATE queue.tasks
               SET state = CASE WHEN cancel_requested THEN 'cancelled'::queue.task_state
                                ELSE 'delayed'::queue.task_state END,
                   run_after = now() + make_interval(secs => $3),
                   delay_state = $4, first_delayed_at = COALESCE(first_delayed_at, now()),
                   delays = delays + 1, attempts = 0, lease_owner = NULL,
                   lease_expires_at = NULL, held_back_by = NULL, held_back_step = NULL,
                   updated_at = now(),
                   run_seconds = CASE WHEN run_pass = $5 THEN run_seconds ELSE 0 END
                       + GREATEST(COALESCE(EXTRACT(EPOCH FROM now() - claimed_at)::float8, 0), 0),
                   runs = CASE WHEN run_pass = $5 THEN runs ELSE 0 END + 1,
                   analyze_seconds = queue.add_known(
                       CASE WHEN run_pass = $5 THEN analyze_seconds END, $6),
                   cpu_seconds = queue.add_known(CASE WHEN run_pass = $5 THEN cpu_seconds END, $7),
                   run_pass = $5
               WHERE id = $1 AND root_id = $8 AND lease_owner = $2 AND state = 'running'
               RETURNING run_after, state AS "state: TaskState""#,
            task as TaskId,
            self.name,
            after.as_secs_f64(),
            state,
            pass,
            self.cost.analyze_seconds,
            self.cost.cpu_seconds,
            root,
        )
        .fetch_optional(locked.tx().conn())
        .await?
        .ok_or(QueueError::LeaseLost(task))?;
        crate::root_cache::release_for_task(locked.tx(), task).await?;
        // a task whose root was cancelled while it ran ends here instead
        if row.state == TaskState::Cancelled {
            check_completion(locked).await?;
            return Ok(None);
        }
        Ok(Some(row.run_after))
    }

    /// Extends the lease on a task the worker owns to a full lease from now. The answer also
    /// says whether the task's root was cancelled meanwhile.
    pub async fn renew(&self, task: TaskId) -> Result<Lease, QueueError> {
        let row = self
            .db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    Ok::<_, QueueError>(sqlx::query!(
            r#"UPDATE queue.tasks SET lease_expires_at = now() + make_interval(secs => $3)
               WHERE id = $1 AND lease_owner = $2 AND state = 'running'
               RETURNING lease_expires_at AS "expires_at!", cancel_requested"#,
            task as TaskId,
            self.name,
            self.lease.as_secs_f64(),
        )
        .fetch_optional(tx.conn())
        .await?)
                })
            })
            .await?;
        let row = row.ok_or(QueueError::LeaseLost(task))?;
        Ok(Lease {
            expires_at: row.expires_at,
            cancel_requested: row.cancel_requested,
        })
    }

    /// Renews the lease every third of its length until the keeper is dropped. The keeper's
    /// token fires when the worker loses the task or a renewal finds it cancelled, so the
    /// module can stop.
    pub fn keep_lease(&self, task: TaskId) -> LeaseKeeper {
        let token = CancellationToken::new();
        let worker = self.clone();
        let fired = token.clone();
        let handle = tokio::spawn(async move {
            let every = worker.lease / 3;
            loop {
                tokio::time::sleep(every).await;
                match worker.renew(task).await {
                    Ok(lease) if lease.cancel_requested => {
                        tracing::info!(%task, worker = %worker.name, "the task was cancelled");
                        fired.cancel();
                    }
                    Ok(_) => {}
                    Err(QueueError::LeaseLost(_)) => {
                        tracing::warn!(%task, worker = %worker.name, "lost the lease");
                        fired.cancel();
                        return;
                    }
                    // the next renewal may get through before the lease runs out
                    Err(e) => tracing::warn!(%task, worker = %worker.name, "renewal failed: {e}"),
                }
            }
        });
        LeaseKeeper { handle, token }
    }

    /// Gives a task the worker owns back to the queue, as at shutdown: queued again at once,
    /// with this attempt not counted. A task cancelled meanwhile ends cancelled instead.
    pub async fn release(&self, task: TaskId) -> Result<(), QueueError> {
        self.db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    let mut locked = lock_task_root(tx, task).await?;
                    let root = locked.root();
                    let released = sqlx::query!(
                        r#"UPDATE queue.tasks
                           SET state = CASE WHEN cancel_requested THEN 'cancelled'::queue.task_state
                                            ELSE 'queued'::queue.task_state END,
                               attempts = GREATEST(attempts - 1, 0), lease_owner = NULL,
                               lease_expires_at = NULL, updated_at = now()
                           WHERE id = $1 AND root_id = $3 AND lease_owner = $2 AND state = 'running'"#,
                        task as TaskId,
                        self.name,
                        root,
                    )
                    .execute(locked.tx().conn())
                    .await?
                    .rows_affected();
                    if released == 0 {
                        return Err(QueueError::LeaseLost(task));
                    }
                    crate::root_cache::release_for_task(locked.tx(), task).await?;
                    check_completion(&mut locked).await?;
                    Ok(())
                })
            })
            .await
    }

    /// Ends a task the worker owns: it ran to the end.
    pub async fn complete(&self, task: TaskId) -> Result<(), QueueError> {
        self.finish(task, TaskState::Done, None).await
    }

    /// Ends a task the worker owns: the module failed. A failed task isn't claimed again.
    pub async fn fail(&self, task: TaskId, error: &str) -> Result<(), QueueError> {
        self.finish(task, TaskState::Failed, Some(error)).await
    }

    /// Ends a task the worker owns whose module's peer was unavailable (`ModuleError::Unavailable`):
    /// while it has attempts left (`max_attempts`), it goes back to the queue after
    /// `RETRY_AFTER_UNAVAILABLE`, doubled for each attempt it has had, at most
    /// `RETRY_AFTER_UNAVAILABLE_MAX`, with `error` as its last; on its last attempt it fails, as
    /// `fail` does. A delayed task keeps its delay's state, so its next run takes up the same step.
    /// Returns when it runs again, or None when it failed.
    pub async fn retry_later(
        &self,
        task: TaskId,
        error: &str,
    ) -> Result<Option<DateTime<Utc>>, QueueError> {
        let requeued = self
            .db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    let mut locked = lock_task_root(tx, task).await?;
                    let root = locked.root();
                    let pass = locked.pass();
                    // the run ends here, as at a task's end (`finish_in`)
                    let row = sqlx::query!(
                        r#"UPDATE queue.tasks
                               SET state = CASE WHEN cancel_requested
                                                THEN 'cancelled'::queue.task_state
                                                ELSE 'queued'::queue.task_state END,
                                   run_after = now() + make_interval(secs => LEAST(
                                       $4 * power(2, GREATEST(attempts - 1, 0)), $5)),
                                   error = $3, lease_owner = NULL, lease_expires_at = NULL,
                                   updated_at = now(),
                                   run_seconds = CASE WHEN run_pass = $6 THEN run_seconds ELSE 0 END
                                       + GREATEST(COALESCE(
                                           EXTRACT(EPOCH FROM now() - claimed_at)::float8, 0), 0),
                                   runs = CASE WHEN run_pass = $6 THEN runs ELSE 0 END + 1,
                                   analyze_seconds = queue.add_known(
                                       CASE WHEN run_pass = $6 THEN analyze_seconds END, $7),
                                   cpu_seconds = queue.add_known(
                                       CASE WHEN run_pass = $6 THEN cpu_seconds END, $8),
                                   run_pass = $6
                               WHERE id = $1 AND root_id = $9 AND lease_owner = $2
                                 AND state = 'running' AND attempts < max_attempts
                               RETURNING run_after, state AS "state: TaskState", module, attempts"#,
                        task as TaskId,
                        self.name,
                        error,
                        RETRY_AFTER_UNAVAILABLE.as_secs_f64(),
                        RETRY_AFTER_UNAVAILABLE_MAX.as_secs_f64(),
                        pass,
                        self.cost.analyze_seconds,
                        self.cost.cpu_seconds,
                        root,
                    )
                    .fetch_optional(locked.tx().conn())
                    .await?;
                    if row.is_some() {
                        crate::root_cache::release_for_task(locked.tx(), task).await?;
                    }
                    // a task whose root was cancelled while it ran ends cancelled, as a delay's does.
                    // Its scans were stopped with the root (`cancel_root`), so unlike `finish_in`
                    // this has none to stop.
                    if row
                        .as_ref()
                        .is_some_and(|r| r.state == TaskState::Cancelled)
                    {
                        check_completion(&mut locked).await?;
                    }
                    Ok::<_, QueueError>(row)
                })
            })
            .await?;
        match requeued {
            Some(row) if row.state == TaskState::Queued => {
                tracing::info!(
                    task = task.0,
                    module = %row.module,
                    attempt = row.attempts,
                    run_after = %row.run_after,
                    "a task whose peer was unavailable goes back to the queue: {error}"
                );
                Ok(Some(row.run_after))
            }
            Some(_) => Ok(None),
            // its last attempt, or a lease it lost, which `fail` reports
            None => {
                self.fail(task, error).await?;
                Ok(None)
            }
        }
    }

    /// Ends a task the worker owns: the module stopped because the task was cancelled.
    pub async fn cancelled(&self, task: TaskId) -> Result<(), QueueError> {
        self.finish(task, TaskState::Cancelled, None).await
    }

    async fn finish(
        &self,
        task: TaskId,
        state: TaskState,
        error: Option<&str>,
    ) -> Result<(), QueueError> {
        self.db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    let mut locked = lock_task_root(tx, task).await?;
                    let finished = self.finish_ended(&mut locked, task, state, error).await?;
                    // a task ended here leaves no result: a skip, a failure or a cancellation
                    self.ended_without_result(&mut locked, &finished).await?;
                    check_completion(&mut locked).await?;
                    Ok::<_, QueueError>(())
                })
            })
            .await
    }

    /// What follows the end of a task that ended in this transaction with no result
    /// (`TaskEnded::without_result`). Whatever ends a task with no result in a transaction of its
    /// own calls this after `finish_ended`, with what it returned.
    pub async fn ended_without_result(
        &self,
        locked: &mut LockedRoot<'_, '_>,
        finished: &Finished,
    ) -> Result<(), QueueError> {
        if finished.root != locked.root() {
            return Err(QueueError::Db(DbError::Decode(format!(
                "ended_without_result locked root {} for finished root {}",
                locked.root(),
                finished.root
            ))));
        }
        let Some(ended) = &self.ended else {
            return Ok(());
        };
        ended
            .without_result(locked, finished.observable, &finished.module)
            .await
    }

    /// Ends a task the worker owns inside a transaction under its locked root. The caller checks
    /// the root's completion last.
    pub async fn finish_in(
        &self,
        locked: &mut LockedRoot<'_, '_>,
        task: TaskId,
        state: TaskState,
        error: Option<&str>,
    ) -> Result<(), QueueError> {
        self.finish_ended(locked, task, state, error).await?;
        Ok(())
    }

    /// `finish_in`, returning the task's root, module and observable.
    ///
    /// ```compile_fail
    /// # async fn bad(worker: &ace_core::queue::Worker, tx: &mut ace_core::db::Tx<'_>, task: ace_core::queue::TaskId) {
    /// let _ = worker.finish_ended(tx, task, ace_core::queue::TaskState::Done, None).await;
    /// # }
    /// ```
    pub async fn finish_ended(
        &self,
        locked: &mut LockedRoot<'_, '_>,
        task: TaskId,
        state: TaskState,
        error: Option<&str>,
    ) -> Result<Finished, QueueError> {
        self.stop_scan(locked, task).await?;
        let root = locked.root();
        let pass = locked.pass();
        // the run that ends here is added to the task's runs in this pass (`crate::metrics`): from
        // its claim to now(), this transaction's start, by the database's clock at both ends. A
        // task's end with a result sets the same in its own statement (`finish_storing`): change
        // them together. Checking `queue.root_cache` here (after `analysis.roots` is locked
        // `FOR NO KEY UPDATE`) sees any claim that committed while waiting for the root lock,
        // without an extra round trip when the task holds no claims.
        let ended = sqlx::query!(
            r#"UPDATE queue.tasks
               SET state = $3, error = $4, lease_owner = NULL, lease_expires_at = NULL,
                   updated_at = now(), incomplete = false,
                   run_seconds = CASE WHEN run_pass = $5 THEN run_seconds ELSE 0 END
                       + GREATEST(COALESCE(EXTRACT(EPOCH FROM now() - claimed_at)::float8, 0), 0),
                   runs = CASE WHEN run_pass = $5 THEN runs ELSE 0 END + 1,
                   analyze_seconds = queue.add_known(
                       CASE WHEN run_pass = $5 THEN analyze_seconds END, $6),
                   cpu_seconds = queue.add_known(CASE WHEN run_pass = $5 THEN cpu_seconds END, $7),
                   run_pass = $5
               WHERE id = $1 AND root_id = $8 AND lease_owner = $2 AND state = 'running'
               RETURNING module, declined, observable_id,
                         EXISTS (SELECT 1 FROM queue.root_cache rc
                                 WHERE rc.claim_task_id = queue.tasks.id AND rc.value IS NULL)
                             AS "has_cache_claims!""#,
            task as TaskId,
            self.name,
            state as TaskState,
            error,
            pass,
            self.cost.analyze_seconds,
            self.cost.cpu_seconds,
            root,
        )
        .fetch_optional(locked.tx().conn())
        .await?
        .ok_or(QueueError::LeaseLost(task))?;
        if ended.has_cache_claims {
            crate::root_cache::release_for_task(locked.tx(), task).await?;
        }
        let finished = Finished {
            root,
            module: ended.module,
            observable: ObservableId(ended.observable_id),
        };
        // the audit of the modules' declarations: a task one declined that fails (`crate::takes`)
        if state == TaskState::Failed
            && let Some(declined) = &ended.declined
        {
            crate::takes::report_lost(task, &finished.module, declined, "failed");
        }
        self.after_end(locked, &finished, state).await?;
        Ok(finished)
    }

    /// `finish_ended` for a task that ends done with a result, which this stores
    /// (`tree::store_result`) in the same statement as the end, `incomplete` or not (PLAN.md
    /// decision 34), where three were sent (issue #32, C1). The result is inserted from the row the
    /// end updated, so with the lease lost neither is written, and the caller gets `LeaseLost` and
    /// rolls back. The tables' triggers fire as for the statements apart: the task's notifies only
    /// a task left claimable, and the result's notify and count its observable's change, after the
    /// statement, and neither reads the other's table. The `incomplete` mark updated the row again
    /// on its own, in a column no trigger watches.
    pub async fn finish_storing(
        &self,
        locked: &mut LockedRoot<'_, '_>,
        task: TaskId,
        incomplete: bool,
        result: &crate::tree::ResultColumns<'_>,
    ) -> Result<Stored, QueueError> {
        self.stop_scan(locked, task).await?;
        let root = locked.root();
        let pass = locked.pass();
        // the UPDATE is `finish_ended`'s with `incomplete` set, and the INSERT `store_result`'s
        // with the task's root, observable and module: change them together
        let row = sqlx::query!(
            r#"WITH ended AS (
                   UPDATE queue.tasks
                   SET state = 'done', error = NULL, lease_owner = NULL, lease_expires_at = NULL,
                       updated_at = now(), incomplete = $5,
                       run_seconds = CASE WHEN run_pass = $3 THEN run_seconds ELSE 0 END
                           + GREATEST(COALESCE(EXTRACT(EPOCH FROM now() - claimed_at)::float8, 0),
                                      0),
                       runs = CASE WHEN run_pass = $3 THEN runs ELSE 0 END + 1,
                       analyze_seconds = queue.add_known(
                           CASE WHEN run_pass = $3 THEN analyze_seconds END, $4),
                       cpu_seconds = queue.add_known(
                           CASE WHEN run_pass = $3 THEN cpu_seconds END, $6),
                       run_pass = $3
                   WHERE id = $1 AND root_id = $15 AND lease_owner = $2 AND state = 'running'
                   RETURNING root_id, observable_id, module, declined
               ), stored AS (
                   INSERT INTO analysis.results AS r
                       (root_id, observable_id, module, analysis_type, schema_version, details,
                        summary, tags, error, cached_at, pivot_links)
                   SELECT root_id, observable_id, module, $7::text, $8::int4, $9::jsonb, $10::text,
                          $11::text[], $12::text, $13::timestamptz, $14::jsonb
                   FROM ended
                   ON CONFLICT (root_id, observable_id, module) DO UPDATE
                       SET analysis_type = EXCLUDED.analysis_type,
                           schema_version = EXCLUDED.schema_version,
                           details = EXCLUDED.details, summary = EXCLUDED.summary,
                           tags = EXCLUDED.tags, error = EXCLUDED.error,
                           cached_at = EXCLUDED.cached_at, pivot_links = EXCLUDED.pivot_links
                   RETURNING id, (xmax <> 0) AS replaced
               )
               SELECT e.module AS "module!", e.declined, e.observable_id AS "observable_id!",
                      s.id AS "result!: crate::tree::ResultId", s.replaced AS "replaced!",
                      EXISTS (SELECT 1 FROM queue.root_cache rc
                              WHERE rc.claim_task_id = $1 AND rc.value IS NULL)
                          AS "has_cache_claims!"
               FROM ended e, stored s"#,
            task as TaskId,
            self.name,
            pass,
            self.cost.analyze_seconds,
            incomplete,
            self.cost.cpu_seconds,
            result.analysis_type,
            result.schema_version,
            result.details,
            result.summary,
            result.tags,
            result.error,
            result.cached_at,
            result.pivot_links,
            root,
        )
        .fetch_optional(locked.tx().conn())
        .await?
        .ok_or(QueueError::LeaseLost(task))?;
        if row.has_cache_claims {
            crate::root_cache::release_for_task(locked.tx(), task).await?;
        }
        let finished = Finished {
            root,
            module: row.module,
            observable: ObservableId(row.observable_id),
        };
        // a type step's result lands apart (`Api::land_type`) and is never kept, so it doesn't come
        // here; were it to, its end would queue the file's tasks after its result, not before
        self.after_end(locked, &finished, TaskState::Done).await?;
        Ok(Stored {
            declined: row.declined,
            result: row.result,
            replaced: row.replaced,
        })
    }

    /// Stops the task's scan, when it may have one still queued or running: a task that ends while
    /// its scan still runs doesn't wait for it (PLAN.md 7.7). When the root was locked through
    /// `lock_task_end` for `task` and found no active scan, this sends nothing; otherwise it runs
    /// `scans::cancel_for_task`. It rolls back with the end if the lease was lost.
    async fn stop_scan(
        &self,
        locked: &mut LockedRoot<'_, '_>,
        task: TaskId,
    ) -> Result<(), QueueError> {
        if locked.scanning_for(task) != Some(false) {
            crate::scans::cancel_for_task(locked, task).await?;
        }
        Ok(())
    }

    /// What follows a task's end in its transaction: a type step that ended lets the file's other
    /// tasks be queued, done or failed alike.
    async fn after_end(
        &self,
        locked: &mut LockedRoot<'_, '_>,
        finished: &Finished,
        state: TaskState,
    ) -> Result<(), QueueError> {
        if finished.module == TYPE_STEP
            && matches!(state, TaskState::Done | TaskState::Failed)
            && let Some(ended) = &self.ended
        {
            ended.type_step(locked, finished.observable).await?;
        }
        Ok(())
    }
}

/// A task that ended done with its result stored in the same statement (`Worker::finish_storing`).
#[derive(Debug, Clone)]
pub struct Stored {
    /// The task's mark, when a module's declaration declined it (`crate::takes`).
    pub declined: Option<String>,
    pub result: crate::tree::ResultId,
    /// Whether it replaced the result of an earlier run that ended incomplete.
    pub replaced: bool,
}

/// The channel the queue's trigger notifies when a task becomes claimable. The payload is the
/// task's module.
pub const TASKS_CHANNEL: &str = "ace_rs_tasks";

/// Why a wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wake {
    /// A task of one of the worker's modules became claimable, or the listener reconnected
    /// and may have missed one.
    Notified,
    /// The fallback timeout passed.
    TimedOut,
}

/// How a `next_task` call's waits ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WakeCount {
    pub notified: u32,
    /// Waits that ended when a delayed task came due.
    pub due: u32,
    /// Waits that ended at the fallback.
    pub timed_out: u32,
}

/// The shortest wait for a task that is due, so a worker that keeps losing the race for it
/// doesn't spin.
const MIN_WAIT: Duration = Duration::from_millis(20);

/// The target of the event a worker logs at debug when it begins to wait for a task: its claim
/// found nothing and it has read when its next task is due, so a task queued after the event is one
/// that only a wakeup or the wait's end finds. `Worker::next_task` logs it before each wait, and
/// the lease API before each wait of a pool's lease request. Its fields are the worker's name
/// (`worker`), its `modules`, the wait's length in milliseconds (`wait_ms`) and whether the wait
/// ends when a delayed task comes due (`due`), and for a lease request how many tasks it asked for
/// (`most`). `ACE_RS_LOG=info,ace_wait=debug` turns them on; tests wait for them
/// (`testing::Waits`).
pub const WAITING: &str = "ace_wait";

/// A wait's length in whole milliseconds, for a [`WAITING`] event.
pub(crate) fn millis(wait: Duration) -> u64 {
    u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)
}

/// A worker's subscription to the queue's notifications, on its `Db`'s listener (`crate::notify`),
/// which takes no connection from the pool.
pub struct Wakeups {
    subscription: Subscription,
}

impl Wakeups {
    pub async fn listen(db: &Db) -> Result<Wakeups, QueueError> {
        let subscription = db.notifications().subscribe(TASKS_CHANNEL).await?;
        Ok(Wakeups { subscription })
    }

    /// Waits for a notification about one of `modules`, or until `timeout` passes.
    /// Notifications about other modules are skipped.
    pub async fn wait(&mut self, modules: &[String], timeout: Duration) -> Wake {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match tokio::time::timeout_at(deadline, self.subscription.recv()).await {
                Err(_) => return Wake::TimedOut,
                // the listener reconnected, or this fell behind: one of its tasks may be waiting
                Ok(Notice::Missed) => return Wake::Notified,
                Ok(Notice::Payload(module)) => {
                    if modules.contains(&module) {
                        return Wake::Notified;
                    }
                }
            }
        }
    }
}

impl std::fmt::Debug for Wakeups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wakeups").finish_non_exhaustive()
    }
}

/// A renewed lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    pub expires_at: DateTime<Utc>,
    /// The task's root was cancelled: the module should stop.
    pub cancel_requested: bool,
}

/// What cancelling a root did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CancelledRoot {
    /// Queued and delayed tasks, now cancelled.
    pub cancelled: Vec<TaskId>,
    /// Running tasks asked to stop.
    pub signalled: Vec<TaskId>,
}

/// Cancels a root's analysis: its queued and delayed tasks are cancelled, and its running ones
/// are asked to stop through their cancellation tokens. Results that still land afterwards are
/// stored but queue nothing more, until a mode change restarts analysis. With no task left
/// running, this ends the root's pass.
pub async fn cancel_root(tx: &mut Tx<'_>, root: Uuid) -> Result<CancelledRoot, QueueError> {
    let mut locked = lock_root(tx, root).await?;
    sqlx::query!(
        "UPDATE analysis.roots SET cancelled_at = now() WHERE id = $1",
        root
    )
    .execute(locked.tx().conn())
    .await?;
    locked.set_cancelled(true);
    let cancelled = sqlx::query_scalar!(
        r#"UPDATE queue.tasks SET state = 'cancelled', updated_at = now()
           WHERE root_id = $1 AND state IN ('queued', 'delayed')
           RETURNING id AS "id: TaskId""#,
        root,
    )
    .fetch_all(locked.tx().conn())
    .await?;
    let signalled = sqlx::query_scalar!(
        r#"UPDATE queue.tasks SET cancel_requested = true, updated_at = now()
           WHERE root_id = $1 AND state = 'running' AND NOT cancel_requested
           RETURNING id AS "id: TaskId""#,
        root,
    )
    .fetch_all(locked.tx().conn())
    .await?;
    // the scans its tasks wait for (PLAN.md 7.7): a scanner pool kills a running one's container
    crate::scans::cancel_for_root(&mut locked).await?;
    check_completion(&mut locked).await?;
    tracing::info!(
        %root,
        cancelled = cancelled.len(),
        signalled = signalled.len(),
        "cancelled the root's analysis"
    );
    Ok(CancelledRoot {
        cancelled,
        signalled,
    })
}

/// The channel a task's cancellation notifies, with the task's id as the payload.
pub const CANCEL_CHANNEL: &str = "ace_rs_cancel";

/// One listener per process that fires the cancellation token of each task the process runs
/// when its root is cancelled, without waiting for the next lease renewal.
pub struct CancelWatch {
    tokens: Arc<Mutex<HashMap<TaskId, CancellationToken>>>,
    handle: JoinHandle<()>,
}

impl CancelWatch {
    pub async fn start(db: &Db) -> Result<CancelWatch, QueueError> {
        let mut subscription = db.notifications().subscribe(CANCEL_CHANNEL).await?;
        let tokens: Arc<Mutex<HashMap<TaskId, CancellationToken>>> = Arc::default();
        let watched = tokens.clone();
        let handle = tokio::spawn(async move {
            loop {
                // a cancel missed while the listener reconnected comes with the next renewal
                let Notice::Payload(payload) = subscription.recv().await else {
                    continue;
                };
                let Ok(id) = payload.parse::<i64>() else {
                    continue;
                };
                let token = watched
                    .lock()
                    .ok()
                    .and_then(|tokens| tokens.get(&TaskId(id)).cloned());
                if let Some(token) = token {
                    tracing::info!(task = id, "the task was cancelled");
                    token.cancel();
                }
            }
        });
        Ok(CancelWatch { tokens, handle })
    }

    /// Fires `token` when `task` is cancelled, until the guard is dropped.
    pub fn watch(&self, task: TaskId, token: &CancellationToken) -> CancelGuard {
        if let Ok(mut tokens) = self.tokens.lock() {
            tokens.insert(task, token.clone());
        }
        CancelGuard {
            tokens: self.tokens.clone(),
            task,
        }
    }
}

impl Drop for CancelWatch {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl std::fmt::Debug for CancelWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancelWatch").finish_non_exhaustive()
    }
}

/// Stops watching a task when dropped.
#[derive(Debug)]
pub struct CancelGuard {
    tokens: Arc<Mutex<HashMap<TaskId, CancellationToken>>>,
    task: TaskId,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        if let Ok(mut tokens) = self.tokens.lock() {
            tokens.remove(&self.task);
        }
    }
}

/// Renews a task's lease in the background while it runs. Dropping it stops the renewals.
#[derive(Debug)]
pub struct LeaseKeeper {
    handle: JoinHandle<()>,
    token: CancellationToken,
}

impl LeaseKeeper {
    /// Fires when the worker loses the task. Hand it to the module's task context.
    pub fn token(&self) -> &CancellationToken {
        &self.token
    }
}

impl Drop for LeaseKeeper {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// What a reaper pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reaped {
    /// Tasks queued again for another attempt.
    pub requeued: Vec<TaskId>,
    /// Tasks whose lease expired on their last attempt.
    pub failed: Vec<TaskId>,
    /// Tasks whose root was cancelled while they ran.
    pub cancelled: Vec<TaskId>,
}

/// Takes back every running task whose lease has expired: it is queued again, or fails if it
/// has used its attempts. One transaction per root, which locks the root first like every
/// other change that can end its tasks.
///
/// A file's type step that fails this way ends as any other end of it does (`TaskEnded`),
/// in the same transaction.
pub async fn reap_expired_leases(
    db: &Db,
    ended: Option<&dyn TaskEnded>,
) -> Result<Reaped, QueueError> {
    let roots = sqlx::query_scalar!(
        "SELECT DISTINCT root_id FROM queue.tasks
         WHERE state = 'running' AND lease_expires_at < now()
         ORDER BY root_id",
    )
    .fetch_all(db.pool())
    .await?;
    let mut reaped = Reaped::default();
    for root in roots {
        let rows = db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
        let mut locked = lock_root(tx, root).await?;
        let rows = sqlx::query!(
            r#"UPDATE queue.tasks SET
                   state = CASE WHEN cancel_requested THEN 'cancelled'::queue.task_state
                                WHEN attempts >= max_attempts THEN 'failed'::queue.task_state
                                ELSE 'queued'::queue.task_state END,
                   error = CASE WHEN NOT cancel_requested AND attempts >= max_attempts
                                THEN format('the lease expired on all %s attempts; the last owner was %s',
                                            attempts, lease_owner)
                                ELSE error END,
                   lease_owner = NULL, lease_expires_at = NULL, updated_at = now()
               WHERE root_id = $1 AND state = 'running' AND lease_expires_at < now()
               RETURNING id AS "id: TaskId", state AS "state: TaskState", module,
                         observable_id AS "observable_id: ObservableId""#,
            root,
        )
        // one transaction per root so one failing root doesn't stop the others
        .fetch_all(locked.tx().conn())
        .await?;
        let reaped_ids: Vec<TaskId> = rows.iter().map(|row| row.id).collect();
        crate::root_cache::release_for_tasks(locked.tx(), &reaped_ids).await?;
        // a task that fails here never reaches its worker's end (`Worker::finish_in`), which stops a
        // scan it no longer waits for, so the scan would run on to its timeout for nothing. After
        // the tasks, as `cancel_root` takes them: root, tasks, scans. A cancelled one's scans were
        // stopped with its root, and one queued again may still read its scan.
        for row in rows.iter().filter(|row| row.state == TaskState::Failed) {
            crate::scans::cancel_for_task(&mut locked, row.id).await?;
        }
        if let Some(ended) = ended {
            for row in &rows {
                if row.module == TYPE_STEP && row.state == TaskState::Failed {
                    ended.type_step(&mut locked, row.observable_id).await?;
                }
                // a task that failed or was cancelled here left no result
                if matches!(row.state, TaskState::Failed | TaskState::Cancelled) {
                    ended
                        .without_result(&mut locked, row.observable_id, &row.module)
                        .await?;
                }
            }
        }
        check_completion(&mut locked).await?;
        Ok::<_, QueueError>(rows)
                })
            })
            .await;
        // one root that fails doesn't keep the reaper from the others
        let rows = match rows {
            Ok(rows) => rows,
            Err(e) => {
                tracing::error!(%root, "the reaper failed on a root's expired leases: {e:#}");
                continue;
            }
        };
        for row in rows {
            match row.state {
                TaskState::Failed => reaped.failed.push(row.id),
                TaskState::Cancelled => reaped.cancelled.push(row.id),
                _ => reaped.requeued.push(row.id),
            }
        }
    }
    if !reaped.requeued.is_empty() || !reaped.failed.is_empty() {
        tracing::info!(
            requeued = reaped.requeued.len(),
            failed = reaped.failed.len(),
            "took back tasks whose lease expired"
        );
    }
    Ok(reaped)
}

/// The channel a root's completion notifies, with `<root>/<pass>` as the payload.
pub const COMPLETIONS_CHANNEL: &str = "ace_rs_root_complete";

/// One analysis pass's end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Completion {
    pub root: Uuid,
    pub pass: i32,
}

/// A subscription to roots' completions, on its `Db`'s listener (`crate::notify`), for whatever acts
/// once a root's analysis is done, such as alert routing.
pub struct Completions {
    subscription: Subscription,
}

impl Completions {
    pub async fn listen(db: &Db) -> Result<Completions, QueueError> {
        let subscription = db.notifications().subscribe(COMPLETIONS_CHANNEL).await?;
        Ok(Completions { subscription })
    }

    /// The next completion, or None if none comes within `timeout` or the listener may have missed
    /// one (it reconnected, or this fell behind). A completion whose notification was lost is in
    /// `queue.root_completions` all the same, so on None a caller looks there.
    pub async fn next(&mut self, timeout: Duration) -> Option<Completion> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match tokio::time::timeout_at(deadline, self.subscription.recv()).await {
                Err(_) | Ok(Notice::Missed) => return None,
                Ok(Notice::Payload(payload)) => {
                    let parsed = payload.split_once('/').and_then(|(r, p)| {
                        Some(Completion {
                            root: r.parse().ok()?,
                            pass: p.parse().ok()?,
                        })
                    });
                    match parsed {
                        Some(completion) => return Some(completion),
                        None => {
                            tracing::warn!(payload, "an unreadable completion notification");
                        }
                    }
                }
            }
        }
    }
}

impl std::fmt::Debug for Completions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Completions").finish_non_exhaustive()
    }
}

/// Whether the root is idle: its last pass completed, or nothing ever ran on it. A root with
/// work queued or a pass still open isn't.
pub async fn root_is_idle(db: &Db, root: Uuid) -> Result<bool, QueueError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT completed_pass = pass AS "idle!" FROM analysis.roots WHERE id = $1"#,
        root,
    )
    .fetch_optional(db.pool())
    .await?
    .unwrap_or(false))
}

/// A task of a root that ended in failure, with the observable it ran on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedTask {
    pub module: String,
    pub observable: String,
    pub error: String,
}

/// The tasks of the root that failed, or were cancelled, so whatever reads its tree can say why a
/// result is missing.
pub async fn failed_tasks(db: &Db, root: Uuid) -> Result<Vec<FailedTask>, QueueError> {
    Ok(sqlx::query!(
        r#"SELECT t.module, o.type || ':' || o.value AS "observable!",
                  t.state::text AS "state!", coalesce(t.error, '') AS "error!"
           FROM queue.tasks t JOIN analysis.observables o ON o.id = t.observable_id
           WHERE t.root_id = $1 AND t.state IN ('failed', 'cancelled')
           ORDER BY t.module, 2"#,
        root,
    )
    .fetch_all(db.pool())
    .await?
    .into_iter()
    .map(|row| FailedTask {
        module: row.module,
        observable: row.observable,
        error: format!("{}: {}", row.state, row.error),
    })
    .collect())
}

/// The root's completed passes, oldest first.
pub async fn completions(db: &Db, root: Uuid) -> Result<Vec<Completion>, QueueError> {
    Ok(sqlx::query_scalar!(
        "SELECT pass FROM queue.root_completions WHERE root_id = $1 ORDER BY pass",
        root,
    )
    .fetch_all(db.pool())
    .await?
    .into_iter()
    .map(|pass| Completion { root, pass })
    .collect())
}

/// Runs `reap_expired_leases`, `commands::reap_commands` and `scans::reap_scans` every `interval` until `stop` fires.
pub async fn run_reaper(
    db: Db,
    interval: Duration,
    stop: CancellationToken,
    ended: Option<std::sync::Arc<dyn TaskEnded>>,
) {
    loop {
        if let Err(e) = reap_expired_leases(&db, ended.as_deref()).await {
            tracing::error!("the reaper failed: {e}");
        }
        // GUI commands (PLAN.md 5.12) never run twice, so their lost leases end them
        if let Err(e) = crate::commands::reap_commands(&db).await {
            tracing::error!("the reaper failed on commands: {e}");
        }
        // nor do scans (PLAN.md 7.7), whose tasks are woken to decide
        if let Err(e) = crate::scans::reap_scans(&db).await {
            tracing::error!("the reaper failed on scans: {e}");
        }
        // an action whose pool went away is tried again (PLAN.md 7.9)
        if let Err(e) = crate::actions::reap_actions(&db).await {
            tracing::error!("the reaper failed on actions: {e}");
        }
        // expired root-cache claims and answers are pruned in bounded batches (issue #70)
        if let Err(e) = crate::root_cache::reap_expired(&db).await {
            tracing::error!(
                error = &e as &dyn std::error::Error,
                "the reaper failed on expired root cache entries: {e:#}"
            );
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(interval) => {}
        }
    }
}

/// Any task, as it was last claimed, whoever holds it, as for a replay. A task nobody holds has
/// the time it was read as its lease's expiry.
pub async fn find(db: &Db, task: TaskId) -> Result<Option<Task>, QueueError> {
    let row = sqlx::query!(
        r#"SELECT t.id AS "id: TaskId", t.root_id, t.module, t.attempts, t.input_hashes,
                  COALESCE(t.lease_expires_at, now()) AS "lease_expires_at!",
                  t.delay_state, t.first_delayed_at, t.delays, t.held_back_by,
                  t.held_back_step, o.id AS "observable_id: ObservableId", o.type AS kind, o.value,
                  o.time, o.directives
           FROM queue.tasks t JOIN analysis.observables o ON o.id = t.observable_id
           WHERE t.id = $1"#,
        task as TaskId,
    )
    .fetch_optional(db.pool())
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let kind = row
        .kind
        .parse()
        .map_err(|e| DbError::Decode(format!("{}: {e}", row.id)))?;
    Ok(Some(Task {
        id: row.id,
        root: row.root_id,
        observable: TaskObservable {
            id: row.observable_id,
            kind,
            value: row.value,
            time: row.time,
            directives: row.directives,
        },
        module: row.module,
        attempts: row.attempts,
        input_hashes: row.input_hashes,
        lease_expires_at: row.lease_expires_at,
        delayed: row.first_delayed_at.map(|first_delayed_at| DelayedRun {
            state: row.delay_state.unwrap_or_default(),
            first_delayed_at,
            delays: u32::try_from(row.delays).unwrap_or_default(),
        }),
        held_back: HeldBackWait::of_row(row.held_back_by, row.held_back_step),
    }))
}

/// A task's state, for tests and tools.
pub async fn state(db: &Db, task: TaskId) -> Result<Option<TaskState>, QueueError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT state AS "state: TaskState" FROM queue.tasks WHERE id = $1"#,
        task as TaskId,
    )
    .fetch_optional(db.pool())
    .await?)
}

/// Advisory lock serializing concurrent `Db::migrate` calls while backfilling `queue.tasks.depth`
/// and building `queue.tasks_pending_depth`.
const TASK_DEPTH_INDEX_LOCK: i64 = 0x0ace_7a5c_0114;

/// Partial index on `queue.tasks (root_id, depth)` over unfinished tasks.
const TASK_DEPTH_INDEX: &str = "tasks_pending_depth";

/// Rows scanned per autocommitted backfill statement in [`ensure_task_depth`].
const TASK_DEPTH_BACKFILL_BATCH_SIZE: i64 = 1000;

#[derive(Debug, Clone, Copy)]
struct TaskDepthTimeouts {
    /// Bound on opening the dedicated non-pooled Postgres connection (matches `DbConfig::acquire_timeout`).
    connect: Duration,
    /// Bound on session `SET`/`RESET` control statements.
    control: Duration,
    /// Bound on the initial `tasks_pending_depth` validity check over the pooled connection.
    check: Duration,
    /// Session `statement_timeout` for `pg_advisory_lock`, backfill batches, and concurrent DDL.
    statement_timeout_sql: &'static str,
    /// Client-side bound slightly above `statement_timeout_sql` so a stalled socket cannot hang startup.
    statement_wait: Duration,
    /// Session `lock_timeout` for each 1,000-row backfill batch.
    backfill_lock_timeout_sql: &'static str,
    /// Session `lock_timeout` for `CREATE`/`DROP INDEX CONCURRENTLY`.
    concurrent_lock_timeout_sql: &'static str,
    /// Bound on teardown (`RESET`, `pg_advisory_unlock`, `conn.close()`).
    teardown: Duration,
}

const DEFAULT_TASK_DEPTH_TIMEOUTS: TaskDepthTimeouts = TaskDepthTimeouts {
    connect: Duration::from_secs(10),
    control: Duration::from_secs(5),
    check: Duration::from_secs(65),
    statement_timeout_sql: "SET statement_timeout = '10min'",
    statement_wait: Duration::from_secs(10 * 60 + 30),
    backfill_lock_timeout_sql: "SET lock_timeout = '5s'",
    concurrent_lock_timeout_sql: "SET lock_timeout = '30s'",
    teardown: Duration::from_secs(5),
};

#[derive(Debug, Default, Clone, Copy)]
struct BackfillProgress {
    last_id: i64,
    batches: u64,
    updated_rows: i64,
}

enum TaskDepthStepError {
    Db {
        step: &'static str,
        error: DbError,
        progress: BackfillProgress,
    },
    TimedOut {
        step: &'static str,
        bound: Duration,
    },
}

fn task_depth_timeout_error(step: &'static str, bound: Duration) -> DbError {
    DbError::Sqlx(sqlx::Error::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("{step} timed out after {bound:?}"),
    )))
}

async fn bound_task_depth_sql<T>(
    step: &'static str,
    bound: Duration,
    progress: BackfillProgress,
    fut: impl Future<Output = Result<T, sqlx::Error>>,
) -> Result<T, TaskDepthStepError> {
    match tokio::time::timeout(bound, fut).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(TaskDepthStepError::Db {
            step,
            error: DbError::Sqlx(err),
            progress,
        }),
        Err(_) => Err(TaskDepthStepError::TimedOut { step, bound }),
    }
}

async fn task_depth_index_valid(conn: &mut PgConnection) -> Result<Option<bool>, sqlx::Error> {
    sqlx::query_scalar!(
        r#"SELECT i.indisvalid AS "indisvalid!"
           FROM pg_catalog.pg_index i
           JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'queue'
             AND c.relname = $1"#,
        TASK_DEPTH_INDEX,
    )
    .fetch_optional(&mut *conn)
    .await
}

async fn backfill_and_create_task_depth_index(
    conn: &mut PgConnection,
    batch_size: i64,
    timeouts: &TaskDepthTimeouts,
) -> Result<(), TaskDepthStepError> {
    let mut progress = BackfillProgress::default();
    let existing_valid = bound_task_depth_sql(
        "checking queue.tasks_pending_depth validity",
        timeouts.statement_wait,
        progress,
        task_depth_index_valid(conn),
    )
    .await?;
    if existing_valid == Some(true) {
        tracing::info!(
            index = TASK_DEPTH_INDEX,
            "queue.tasks_pending_depth is already valid"
        );
        return Ok(());
    }

    if existing_valid == Some(false) {
        tracing::warn!(
            index = TASK_DEPTH_INDEX,
            "dropping invalid queue.tasks_pending_depth index before rebuilding"
        );
        bound_task_depth_sql(
            "setting concurrent drop lock_timeout",
            timeouts.control,
            progress,
            sqlx::query(timeouts.concurrent_lock_timeout_sql).execute(&mut *conn),
        )
        .await?;
        // PostgreSQL requires DROP INDEX CONCURRENTLY as a single non-transactional statement.
        bound_task_depth_sql(
            "dropping invalid queue.tasks_pending_depth index",
            timeouts.statement_wait,
            progress,
            sqlx::query("DROP INDEX CONCURRENTLY IF EXISTS queue.tasks_pending_depth")
                .execute(&mut *conn),
        )
        .await?;
    }

    // Set backfill lock_timeout before touching queue.tasks so both the max(id) probe and each
    // batch fail promptly on a conflicting lock.
    bound_task_depth_sql(
        "setting task depth backfill lock_timeout",
        timeouts.control,
        progress,
        sqlx::query(timeouts.backfill_lock_timeout_sql).execute(&mut *conn),
    )
    .await?;

    // Snapshot the highest existing task id once. Migration 0114 already installed the
    // tasks_fill_depth trigger, so rows inserted after this id already carry depth and the
    // loop is bounded even under continuous writes.
    let max_id: Option<i64> = bound_task_depth_sql(
        "reading max queue.tasks id for depth backfill",
        timeouts.statement_wait,
        progress,
        sqlx::query_scalar!("SELECT max(id) FROM queue.tasks").fetch_one(&mut *conn),
    )
    .await?;

    if let Some(max_id) = max_id {
        while progress.last_id < max_id {
            // Each 1,000-row batch is its own autocommitted statement so Postgres resets
            // statement_timeout per batch and releases row locks immediately.
            let row = bound_task_depth_sql(
                "backfilling queue.tasks.depth batch",
                timeouts.statement_wait,
                progress,
                sqlx::query!(
                    r#"WITH batch AS (
                           SELECT id
                           FROM queue.tasks
                           WHERE id > $1 AND id <= $2
                           ORDER BY id
                           LIMIT $3
                       ),
                       updated AS (
                           UPDATE queue.tasks t
                           SET depth = o.depth
                           FROM batch b, analysis.observables o
                           WHERE t.id = b.id
                             AND t.depth IS NULL
                             AND o.root_id = t.root_id
                             AND o.id = t.observable_id
                           RETURNING t.id
                       )
                       SELECT
                           (SELECT max(id) FROM batch) AS next_id,
                           (SELECT count(*) FROM batch) AS "scanned!",
                           (SELECT count(*) FROM updated) AS "updated!""#,
                    progress.last_id,
                    max_id,
                    batch_size,
                )
                // Intentionally batched per 1,000-row keyset slice so each autocommitted
                // statement resets statement_timeout and keeps row locks short.
                .fetch_one(&mut *conn),
            )
            .await?;
            let Some(next_id) = row.next_id else {
                break;
            };
            progress.batches += 1;
            progress.updated_rows += row.updated;
            progress.last_id = next_id;
            if row.scanned < batch_size {
                break;
            }
        }
        if progress.updated_rows > 0 {
            tracing::info!(
                batches = progress.batches,
                updated_rows = progress.updated_rows,
                "backfilled queue.tasks.depth"
            );
        }
    }

    bound_task_depth_sql(
        "setting concurrent index lock_timeout",
        timeouts.control,
        progress,
        sqlx::query(timeouts.concurrent_lock_timeout_sql).execute(&mut *conn),
    )
    .await?;
    tracing::info!(
        index = TASK_DEPTH_INDEX,
        "creating queue.tasks_pending_depth index concurrently"
    );
    // Kept narrow (same 20-byte key width as tasks_by_root, over only unfinished rows) so its
    // B-tree height stays at or below tasks_by_root's and even a custom plan on a root newer
    // than statistics picks it over tasks_by_root.
    bound_task_depth_sql(
        "creating queue.tasks_pending_depth index concurrently",
        timeouts.statement_wait,
        progress,
        sqlx::query(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS tasks_pending_depth
             ON queue.tasks (root_id, depth)
             WHERE state IN ('queued', 'delayed', 'running')",
        )
        .execute(&mut *conn),
    )
    .await?;
    tracing::info!(
        index = TASK_DEPTH_INDEX,
        "created queue.tasks_pending_depth index"
    );
    Ok(())
}

/// Backfills `queue.tasks.depth` in 1,000-row autocommitted batches and builds the concurrent
/// partial index `queue.tasks_pending_depth` on a dedicated non-pooled connection with bounded
/// session timeouts and outer `tokio::time::timeout` guards so populated tables neither hit the
/// pooled 60s `statement_timeout`, block live writes, leave an `INVALID` index behind, nor leak
/// timeout settings back into the pool.
pub(crate) async fn ensure_task_depth(db: &Db) -> Result<(), DbError> {
    ensure_task_depth_with(
        db,
        TASK_DEPTH_BACKFILL_BATCH_SIZE,
        &DEFAULT_TASK_DEPTH_TIMEOUTS,
    )
    .await
}

async fn ensure_task_depth_with(
    db: &Db,
    batch_size: i64,
    timeouts: &TaskDepthTimeouts,
) -> Result<(), DbError> {
    let existing_valid = {
        // bounded by the pool's acquire timeout (`DbConfig::acquire_timeout`)
        let mut check = db.pool().acquire().await?;
        match tokio::time::timeout(timeouts.check, task_depth_index_valid(&mut check)).await {
            Ok(result) => result?,
            Err(_) => {
                tracing::error!(
                    index = TASK_DEPTH_INDEX,
                    bound_secs = timeouts.check.as_secs(),
                    "checking queue.tasks_pending_depth validity timed out"
                );
                return Err(task_depth_timeout_error(
                    "checking queue.tasks_pending_depth validity",
                    timeouts.check,
                ));
            }
        }
    };
    if existing_valid == Some(true) {
        return Ok(());
    }

    tracing::info!(
        index = TASK_DEPTH_INDEX,
        existing_valid = ?existing_valid,
        "waiting to backfill queue.tasks.depth and ensure tasks_pending_depth"
    );

    let options = (*db.pool().connect_options()).clone();
    let mut conn =
        match tokio::time::timeout(timeouts.connect, PgConnection::connect_with(&options)).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(err)) => {
                tracing::error!(
                    index = TASK_DEPTH_INDEX,
                    "connecting to ensure queue.tasks.depth index failed: {err}"
                );
                return Err(DbError::Sqlx(err));
            }
            Err(_) => {
                tracing::error!(
                    index = TASK_DEPTH_INDEX,
                    bound_secs = timeouts.connect.as_secs(),
                    "connecting to ensure queue.tasks.depth index timed out"
                );
                return Err(task_depth_timeout_error(
                    "connecting to ensure queue.tasks.depth index",
                    timeouts.connect,
                ));
            }
        };

    let mut lock_acquired = false;
    let outcome: Result<(), TaskDepthStepError> = async {
        // Raise statement_timeout before taking the advisory lock so a sibling replica waiting
        // on a >60s backfill or index build does not abort on the pool's 60s default.
        bound_task_depth_sql(
            "setting task depth statement_timeout",
            timeouts.control,
            BackfillProgress::default(),
            sqlx::query(timeouts.statement_timeout_sql).execute(&mut conn),
        )
        .await?;
        // Serializes concurrent startup replicas backfilling depth and building
        // tasks_pending_depth; bounded by Postgres's session statement_timeout and the outer
        // tokio timeout, and released on unlock or drop.
        bound_task_depth_sql(
            "acquiring task depth advisory lock",
            timeouts.statement_wait,
            BackfillProgress::default(),
            sqlx::query("SELECT pg_advisory_lock($1)")
                .bind(TASK_DEPTH_INDEX_LOCK)
                .execute(&mut conn),
        )
        .await?;
        lock_acquired = true;
        backfill_and_create_task_depth_index(&mut conn, batch_size, timeouts).await
    }
    .await;

    match outcome {
        Err(TaskDepthStepError::TimedOut { step, bound }) => {
            // A client-side timeout cancelled an in-flight query on `conn`, leaving the protocol
            // stream in an unknown state. Drop the dedicated connection directly so Postgres
            // closes the session and releases the advisory lock without writing to the stream.
            tracing::error!(
                index = TASK_DEPTH_INDEX,
                step,
                bound_secs = bound.as_secs(),
                "ensuring queue.tasks.depth index timed out; dropping dedicated connection"
            );
            drop(conn);
            Err(task_depth_timeout_error(step, bound))
        }
        Ok(()) => {
            let teardown = tokio::time::timeout(timeouts.teardown, async move {
                sqlx::query("RESET lock_timeout").execute(&mut conn).await?;
                sqlx::query("RESET statement_timeout")
                    .execute(&mut conn)
                    .await?;
                if lock_acquired {
                    sqlx::query("SELECT pg_advisory_unlock($1)")
                        .bind(TASK_DEPTH_INDEX_LOCK)
                        .execute(&mut conn)
                        .await?;
                }
                conn.close().await?;
                Ok::<(), sqlx::Error>(())
            })
            .await;
            match teardown {
                Ok(Ok(())) => Ok(()),
                Ok(Err(err)) => {
                    tracing::warn!(
                        index = TASK_DEPTH_INDEX,
                        "closing dedicated task depth connection failed: {err}"
                    );
                    Err(DbError::Sqlx(err))
                }
                Err(_) => {
                    tracing::warn!(
                        index = TASK_DEPTH_INDEX,
                        bound_secs = timeouts.teardown.as_secs(),
                        "closing dedicated task depth connection timed out"
                    );
                    Err(task_depth_timeout_error(
                        "closing task depth connection",
                        timeouts.teardown,
                    ))
                }
            }
        }
        Err(TaskDepthStepError::Db {
            step,
            error,
            progress,
        }) => {
            tracing::error!(
                index = TASK_DEPTH_INDEX,
                step,
                last_id = progress.last_id,
                batches = progress.batches,
                updated_rows = progress.updated_rows,
                "ensuring queue.tasks.depth index failed: {error}"
            );
            let teardown = tokio::time::timeout(timeouts.teardown, async move {
                sqlx::query("RESET lock_timeout").execute(&mut conn).await?;
                sqlx::query("RESET statement_timeout")
                    .execute(&mut conn)
                    .await?;
                if lock_acquired {
                    sqlx::query("SELECT pg_advisory_unlock($1)")
                        .bind(TASK_DEPTH_INDEX_LOCK)
                        .execute(&mut conn)
                        .await?;
                }
                conn.close().await?;
                Ok::<(), sqlx::Error>(())
            })
            .await;
            match teardown {
                Ok(Ok(())) => {}
                Ok(Err(teardown_err)) => tracing::warn!(
                    index = TASK_DEPTH_INDEX,
                    "closing dedicated task depth connection after error failed: {teardown_err}"
                ),
                Err(_) => tracing::warn!(
                    index = TASK_DEPTH_INDEX,
                    bound_secs = timeouts.teardown.as_secs(),
                    "closing dedicated task depth connection after error timed out"
                ),
            }
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestDb;
    use crate::tree::{self, NewRoot};
    use ace_results::NewObservable;

    /// `SET statement_timeout` runs before `pg_advisory_lock`, and a client-side timeout on
    /// `pg_advisory_lock` returns `TimedOut`, logs ERROR, and drops the dedicated connection.
    #[tokio::test]
    async fn ensure_task_depth_bounds_advisory_lock_statement_and_client_timeouts() {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        sqlx::query("DROP INDEX IF EXISTS queue.tasks_pending_depth")
            .execute(db.pool())
            .await
            .expect("drops index");

        let options = (*db.pool().connect_options()).clone();
        let mut holder = PgConnection::connect_with(&options)
            .await
            .expect("lock holder connect");
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(TASK_DEPTH_INDEX_LOCK)
            .execute(&mut holder)
            .await
            .expect("hold advisory lock");

        // Subtest A: session statement_timeout cancels pg_advisory_lock (57014) and logs ERROR.
        let stmt_timeouts = TaskDepthTimeouts {
            statement_timeout_sql: "SET statement_timeout = '50ms'",
            statement_wait: Duration::from_secs(30),
            ..DEFAULT_TASK_DEPTH_TIMEOUTS
        };
        let stmt_logs = ace_testkit::LogCapture::this_thread();
        let err = ensure_task_depth_with(db, TASK_DEPTH_BACKFILL_BATCH_SIZE, &stmt_timeouts)
            .await
            .expect_err("statement_timeout must cancel advisory lock wait");
        match err {
            DbError::Sqlx(sqlx::Error::Database(ref db_err)) => {
                assert_eq!(
                    db_err.code().as_deref(),
                    Some("57014"),
                    "expected query_canceled (57014), got {db_err:?}"
                );
            }
            other => panic!("expected Postgres 57014 error, got {other:?}"),
        }
        let stmt_log_text = stmt_logs.text();
        assert!(
            stmt_log_text.lines().any(|line| {
                line.contains("ERROR")
                    && line.contains("ensuring queue.tasks.depth index failed")
                    && line.contains("step=\"acquiring task depth advisory lock\"")
            }),
            "expected ERROR log on advisory lock cancellation, got:\n{stmt_log_text}"
        );

        // Subtest B: client-side tokio timeout aborts and drops conn without touching it.
        let client_timeouts = TaskDepthTimeouts {
            statement_timeout_sql: "SET statement_timeout = '10min'",
            statement_wait: Duration::from_millis(50),
            ..DEFAULT_TASK_DEPTH_TIMEOUTS
        };
        let client_logs = ace_testkit::LogCapture::this_thread();
        let err = ensure_task_depth_with(db, TASK_DEPTH_BACKFILL_BATCH_SIZE, &client_timeouts)
            .await
            .expect_err("client-side timeout must abort advisory lock wait");
        match err {
            DbError::Sqlx(sqlx::Error::Io(ref io_err)) => {
                assert_eq!(io_err.kind(), std::io::ErrorKind::TimedOut, "{io_err:?}");
            }
            other => panic!("expected IO TimedOut error, got {other:?}"),
        }
        let client_log_text = client_logs.text();
        assert!(
            client_log_text.lines().any(|line| {
                line.contains("ERROR")
                    && line.contains("ensuring queue.tasks.depth index timed out")
            }),
            "expected ERROR log on client timeout, got:\n{client_log_text}"
        );

        // Once the holder releases the lock, normal migration completes cleanly.
        sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(TASK_DEPTH_INDEX_LOCK)
            .execute(&mut holder)
            .await
            .expect("unlock advisory lock");
        holder.close().await.expect("close holder");
        db.migrate().await.expect("migrate succeeds after unlock");
    }

    /// `lock_timeout` bounds both the batched backfill and `CREATE INDEX CONCURRENTLY`, logging
    /// ERROR with progress fields on `55P03`, and `Db::migrate` recovers once the lock clears.
    #[tokio::test]
    async fn ensure_task_depth_applies_lock_timeout_and_logs_errors() {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        let root = NewRoot::new("analysis");
        let mut tx = db.begin().await.expect("begins");
        tree::create_root(&mut tx, &root).await.expect("creates");
        let obs = tree::upsert_observable_at(
            &mut tx,
            root.id,
            &NewObservable::new(ObservableKind::Fqdn, "locked.example.com"),
            2,
        )
        .await
        .expect("upserts")
        .id;
        enqueue(&mut tx, root.id, obs, "mod_a")
            .await
            .expect("enqueues");
        tx.commit().await.expect("commits");

        sqlx::query("UPDATE queue.tasks SET depth = NULL WHERE root_id = $1")
            .bind(root.id)
            .execute(db.pool())
            .await
            .expect("clears depth");
        sqlx::query("DROP INDEX IF EXISTS queue.tasks_pending_depth")
            .execute(db.pool())
            .await
            .expect("drops index");

        let short_locks = TaskDepthTimeouts {
            backfill_lock_timeout_sql: "SET lock_timeout = '50ms'",
            concurrent_lock_timeout_sql: "SET lock_timeout = '50ms'",
            ..DEFAULT_TASK_DEPTH_TIMEOUTS
        };

        // Hold a SHARE lock on queue.tasks so SELECT max(id) succeeds while the backfill UPDATE
        // hits backfill_lock_timeout_sql (55P03).
        {
            let mut lock_tx = db.begin().await.expect("begin lock tx");
            sqlx::query("LOCK TABLE queue.tasks IN SHARE MODE")
                .execute(lock_tx.conn())
                .await
                .expect("share lock queue.tasks");

            let logs = ace_testkit::LogCapture::this_thread();
            let err = ensure_task_depth_with(db, TASK_DEPTH_BACKFILL_BATCH_SIZE, &short_locks)
                .await
                .expect_err("lock_timeout must abort blocked backfill");
            match err {
                DbError::Sqlx(sqlx::Error::Database(ref db_err)) => {
                    assert_eq!(
                        db_err.code().as_deref(),
                        Some("55P03"),
                        "expected lock_not_available (55P03), got {db_err:?}"
                    );
                }
                other => panic!("expected Postgres 55P03 error, got {other:?}"),
            }
            let log_text = logs.text();
            assert!(
                log_text.lines().any(|line| {
                    line.contains("ERROR")
                        && line.contains("ensuring queue.tasks.depth index failed")
                        && line.contains("index=\"tasks_pending_depth\"")
                        && line.contains("step=\"backfilling queue.tasks.depth batch\"")
                        && line.contains("last_id=")
                        && line.contains("batches=")
                        && line.contains("updated_rows=")
                }),
                "expected structured ERROR log on blocked backfill, got:\n{log_text}"
            );
        }

        // Now backfill has nothing left to update (empty queue.tasks), and SHARE lock on
        // queue.tasks blocks CREATE INDEX CONCURRENTLY (which needs SHARE UPDATE EXCLUSIVE) while
        // still letting the read-only max(id) check succeed. Keep backfill_lock_timeout_sql long
        // and statement_timeout short so deleting concurrent_lock_timeout_sql fails with 57014
        // instead of inheriting a short lock_timeout from the backfill step.
        sqlx::query("DELETE FROM queue.tasks WHERE root_id = $1")
            .bind(root.id)
            .execute(db.pool())
            .await
            .expect("deletes task");
        let concurrent_locks = TaskDepthTimeouts {
            statement_timeout_sql: "SET statement_timeout = '1s'",
            backfill_lock_timeout_sql: "SET lock_timeout = '10min'",
            concurrent_lock_timeout_sql: "SET lock_timeout = '50ms'",
            ..DEFAULT_TASK_DEPTH_TIMEOUTS
        };
        {
            let mut lock_tx = db.begin().await.expect("begin lock tx 2");
            sqlx::query("LOCK TABLE queue.tasks IN SHARE MODE")
                .execute(lock_tx.conn())
                .await
                .expect("share lock queue.tasks");

            let logs = ace_testkit::LogCapture::this_thread();
            let err = ensure_task_depth_with(db, TASK_DEPTH_BACKFILL_BATCH_SIZE, &concurrent_locks)
                .await
                .expect_err("lock_timeout must abort blocked CREATE INDEX CONCURRENTLY");
            match err {
                DbError::Sqlx(sqlx::Error::Database(ref db_err)) => {
                    assert_eq!(
                        db_err.code().as_deref(),
                        Some("55P03"),
                        "expected lock_not_available (55P03), got {db_err:?}"
                    );
                }
                other => panic!("expected Postgres 55P03 error, got {other:?}"),
            }
            let log_text = logs.text();
            assert!(
                log_text.lines().any(|line| {
                    line.contains("ERROR")
                        && line.contains("ensuring queue.tasks.depth index failed")
                        && line.contains(
                            "step=\"creating queue.tasks_pending_depth index concurrently\"",
                        )
                }),
                "expected structured ERROR log on blocked index create, got:\n{log_text}"
            );
        }

        // Recovery succeeds once no conflicting lock is held.
        db.migrate().await.expect("migrate recovers");
    }
}
