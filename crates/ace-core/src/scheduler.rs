//! The scheduler's tables (PLAN.md 6.7): when each task is next due, which run holds it, and how
//! every run went. `ace_app`'s scheduler decides what the tasks are and runs them; this module is
//! how replicas of `ace serve` agree on who runs what.
//!
//! A task's row is claimed with `FOR UPDATE SKIP LOCKED`, and only when it's due and no run holds
//! its lease. The claim moves `due_at` to the schedule's next time after the database's now, takes
//! the lease for the run's timeout and a margin, and inserts the run's row, in one transaction. So
//! two replicas never start the same due time, a run never starts while another holds the task, as
//! ace3's yacron jobs have `concurrencyPolicy: Forbid`, and when the stack was down over several due
//! times the task runs once for all of them. A run whose node died keeps the lease until it ends,
//! and the next claim after that marks the run `abandoned`.

use std::collections::BTreeSet;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;

use crate::db::{Db, DbError};

/// Default batch cap for releasing due `run_after` rows in one scheduler tick.
pub const DEFAULT_RELEASE_DELAYS_BATCH: i64 = 500;

/// What [`release_due_delays`] released or notified in one scheduler tick (PLAN.md 8.10).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ReleasedDelays {
    /// `queue.tasks` rows transitioned from `delayed` to `queued` whose `run_after <= now()`.
    pub tasks_released: u64,
    /// `queue.tasks` rows still `delayed` with `sqs_sent_at IS NULL` whose `run_after` entered
    /// SQS's 15-minute `DelaySeconds` window and whose module was notified on `ace_rs_sqs`.
    pub tasks_notified_soon: u64,
    /// `queue.actions` rows with `sqs_sent_at IS NULL` and `run_after <= now() + 15m` whose
    /// target channel was notified on `ace_rs_sqs` (and `ace_rs_tasks` when `run_after <= now()`).
    pub actions_notified: u64,
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Succeeded,
    Failed,
    /// It ran past its timeout and was stopped.
    TimedOut,
    /// Its process was shutting down and stopped it.
    Stopped,
    /// Its lease ended before it did: the process running it went away.
    Abandoned,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Succeeded => "succeeded",
            Outcome::Failed => "failed",
            Outcome::TimedOut => "timed_out",
            Outcome::Stopped => "stopped",
            Outcome::Abandoned => "abandoned",
        }
    }
}

/// A claimed run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claimed {
    pub run: i64,
    /// The due time it was claimed for, which may be long past.
    pub scheduled_for: DateTime<Utc>,
    /// When the task is due again.
    pub next_due: DateTime<Utc>,
    /// The database's `now()` at the claim, which is the run's `started_at`: the moment the run
    /// acts at, for the partitions it keeps, the day it files and the cutoffs it compares with
    /// stored times (issue #52).
    pub started_at: DateTime<Utc>,
}

/// A run's row.
#[derive(Debug, Clone, PartialEq)]
pub struct Run {
    pub id: i64,
    pub task: String,
    pub scheduled_for: DateTime<Utc>,
    pub node: String,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub outcome: Option<String>,
    pub error: Option<String>,
    pub summary: Option<Value>,
}

/// How long a task's runs are kept.
pub const RUN_RETENTION_DAYS: i32 = 90;

/// The schedule's next time after a moment, or None when it has none.
pub type Next<'a> = &'a (dyn Fn(DateTime<Utc>) -> Option<DateTime<Utc>> + Sync);

/// Makes the task's row, due at the schedule's next time, or works its due time out again when the
/// row was made with another schedule. A row with the same schedule keeps its due time, so a
/// restart doesn't move it.
pub async fn ensure(db: &Db, task: &str, schedule: &str, next: Next<'_>) -> Result<(), DbError> {
    let now = db.now().await?;
    let due = next(now).ok_or_else(|| no_next(task, schedule))?;
    sqlx::query!(
        "INSERT INTO scheduler.tasks AS t (name, schedule, due_at) VALUES ($1, $2, $3)
         ON CONFLICT (name) DO UPDATE SET schedule = EXCLUDED.schedule, due_at = EXCLUDED.due_at,
             updated_at = now()
         WHERE t.schedule <> EXCLUDED.schedule",
        task,
        schedule,
        due,
    )
    .execute(db.pool())
    .await?;
    Ok(())
}

/// Claims the task's due run for `node`, holding the task for `lease`, or None when it isn't due,
/// another run holds it, or another replica is claiming it now.
pub async fn claim(
    db: &Db,
    task: &str,
    node: &str,
    lease: Duration,
    next: Next<'_>,
) -> Result<Option<Claimed>, DbError> {
    let mut tx = db.begin().await?;
    let Some(row) = sqlx::query!(
        r#"SELECT due_at, schedule, run_id, now() AS "now!" FROM scheduler.tasks
           WHERE name = $1 AND due_at <= now() AND (lease_until IS NULL OR lease_until < now())
           FOR UPDATE SKIP LOCKED"#,
        task,
    )
    .fetch_optional(tx.conn())
    .await?
    else {
        return Ok(None);
    };
    if let Some(stale) = row.run_id {
        sqlx::query!(
            "UPDATE scheduler.runs SET ended_at = now(), outcome = 'abandoned',
                 error = 'its lease ended before the run did: the process running it went away'
             WHERE id = $1 AND ended_at IS NULL",
            stale,
        )
        .execute(tx.conn())
        .await?;
    }
    let next_due = next(row.now).ok_or_else(|| no_next(task, &row.schedule))?;
    let run = sqlx::query_scalar!(
        "INSERT INTO scheduler.runs (task, scheduled_for, node) VALUES ($1, $2, $3) RETURNING id",
        task,
        row.due_at,
        node,
    )
    .fetch_one(tx.conn())
    .await?;
    sqlx::query!(
        "UPDATE scheduler.tasks SET due_at = $2, run_id = $3,
             lease_until = now() + make_interval(secs => $4), updated_at = now()
         WHERE name = $1",
        task,
        next_due,
        run,
        lease.as_secs_f64(),
    )
    .execute(tx.conn())
    .await?;
    sqlx::query!(
        "DELETE FROM scheduler.runs
         WHERE task = $1 AND started_at < now() - make_interval(days => $2)",
        task,
        RUN_RETENTION_DAYS,
    )
    .execute(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(Some(Claimed {
        run,
        scheduled_for: row.due_at,
        next_due,
        started_at: row.now,
    }))
}

/// Records how a run ended and lets the task go. False when the run had already been marked
/// abandoned, because it outlived its lease.
pub async fn finish(
    db: &Db,
    task: &str,
    run: i64,
    outcome: Outcome,
    error: Option<&str>,
    summary: Option<&Value>,
) -> Result<bool, DbError> {
    let mut tx = db.begin().await?;
    let ended = sqlx::query!(
        "UPDATE scheduler.runs SET ended_at = now(), outcome = $2, error = $3, summary = $4
         WHERE id = $1 AND ended_at IS NULL",
        run,
        outcome.as_str(),
        error,
        summary,
    )
    .execute(tx.conn())
    .await?
    .rows_affected()
        > 0;
    sqlx::query!(
        "UPDATE scheduler.tasks SET run_id = NULL, lease_until = NULL, updated_at = now()
         WHERE name = $1 AND run_id = $2",
        task,
        run,
    )
    .execute(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(ended)
}

/// The task's runs, newest first, at most `limit`.
pub async fn runs(db: &Db, task: &str, limit: i64) -> Result<Vec<Run>, DbError> {
    Ok(sqlx::query_as!(
        Run,
        "SELECT id, task, scheduled_for, node, started_at, ended_at, outcome, error, summary
         FROM scheduler.runs WHERE task = $1 ORDER BY id DESC LIMIT $2",
        task,
        limit,
    )
    .fetch_all(db.pool())
    .await?)
}

/// The most runs one read of the table returns.
pub const MAX_RUNS_READ: i64 = 500;

/// Runs of every task, or of one, newest first, at most `limit` (and `MAX_RUNS_READ`): what the
/// administration area's monitoring page lists (PLAN.md 7.12).
pub async fn recent_runs<'c>(
    executor: impl sqlx::PgExecutor<'c>,
    task: Option<&str>,
    limit: i64,
) -> Result<Vec<Run>, DbError> {
    Ok(sqlx::query_as!(
        Run,
        "SELECT id, task, scheduled_for, node, started_at, ended_at, outcome, error, summary
         FROM scheduler.runs WHERE $1::text IS NULL OR task = $1 ORDER BY id DESC LIMIT $2",
        task,
        limit.clamp(1, MAX_RUNS_READ),
    )
    .fetch_all(executor)
    .await?)
}

/// When the task is next due, if it has a row.
pub async fn due_at(db: &Db, task: &str) -> Result<Option<DateTime<Utc>>, DbError> {
    Ok(
        sqlx::query_scalar!("SELECT due_at FROM scheduler.tasks WHERE name = $1", task)
            .fetch_optional(db.pool())
            .await?,
    )
}

/// Outcome of asking for a scheduled task to run on the next scheduler tick ([`trigger_now`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerOutcome {
    /// Moved `due_at` from `previous_due_at` to `due_at` (the database's `now()`) so the next
    /// scheduler tick claims the task.
    Due {
        due_at: DateTime<Utc>,
        previous_due_at: DateTime<Utc>,
    },
    /// The task's `due_at` is already at or before `now()`, so nothing was changed.
    AlreadyDue { due_at: DateTime<Utc> },
    /// A run currently holds an active lease on the task.
    Running,
    /// No scheduled task row exists with this name.
    NotFound,
}

/// Marks a scheduled task immediately due (`due_at = now()`) within the caller's transaction so
/// the next scheduler tick (in-process or external) claims it, without running the task inline.
///
/// Leaves the row untouched when a run holds an active lease (`lease_until >= now()`) or when
/// `due_at` is already at or before `now()` (preserving overdue timestamps). A stale run whose
/// lease has expired (`lease_until < now()`) is treated as not running, matching [`claim`], so the
/// next claim abandons the stale run and starts a fresh one.
pub async fn trigger_now(
    conn: &mut sqlx::PgConnection,
    task: &str,
) -> Result<TriggerOutcome, DbError> {
    let Some(row) = sqlx::query!(
        r#"SELECT due_at,
                  (run_id IS NOT NULL AND lease_until >= now()) AS "running!",
                  now() AS "now!"
           FROM scheduler.tasks
           WHERE name = $1
           FOR UPDATE"#,
        task,
    )
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(TriggerOutcome::NotFound);
    };
    if row.running {
        return Ok(TriggerOutcome::Running);
    }
    if row.due_at <= row.now {
        return Ok(TriggerOutcome::AlreadyDue { due_at: row.due_at });
    }
    let due_at = sqlx::query_scalar!(
        "UPDATE scheduler.tasks SET due_at = now(), updated_at = now()
         WHERE name = $1
         RETURNING due_at",
        task,
    )
    .fetch_one(conn)
    .await?;
    Ok(TriggerOutcome::Due {
        due_at,
        previous_due_at: row.due_at,
    })
}

/// Releases expired `run_after` delays and notifies the SQS dispatcher of long-delayed rows that
/// have entered SQS's 15-minute `DelaySeconds` window (PLAN.md 8.10, 0007 *How work moves*).
///
/// Updates are bounded to at most `batch_limit` rows per table per call so a backlog never holds
/// a long lock. Transitioning `queue.tasks` from `delayed` to `queued` fires both
/// `tasks_reset_sqs_sent` (clearing `sqs_sent_at`) and `notify_claimable` (`ace_rs_tasks`).
pub async fn release_due_delays(db: &Db, batch_limit: i64) -> Result<ReleasedDelays, DbError> {
    let limit = batch_limit.max(1);
    let mut tx = db.begin().await?;

    // 1. Transition expired `delayed` tasks (`run_after <= now()`) to `queued`.
    let released_modules: Vec<String> = sqlx::query_scalar!(
        r#"WITH due AS (
               SELECT id FROM queue.tasks
               WHERE state = 'delayed' AND run_after <= now()
               ORDER BY run_after, id
               LIMIT $1
               FOR UPDATE SKIP LOCKED
           )
           UPDATE queue.tasks t
           SET state = 'queued', updated_at = now()
           FROM due
           WHERE t.id = due.id
           RETURNING t.module"#,
        limit,
    )
    .fetch_all(tx.conn())
    .await?;
    let tasks_released = released_modules.len() as u64;

    // 2. Wake the SQS dispatcher for unsent delayed tasks that crossed into the <= 15m window.
    let soon_task_modules: Vec<String> = sqlx::query_scalar!(
        r#"SELECT module FROM queue.tasks
           WHERE state = 'delayed'
             AND sqs_sent_at IS NULL
             AND run_after > now()
             AND run_after <= now() + make_interval(secs => $1)
           ORDER BY run_after, id
           LIMIT $2"#,
        f64::from(crate::sqs::MAX_SQS_DELAY_SECS),
        limit,
    )
    .fetch_all(tx.conn())
    .await?;
    let tasks_notified_soon = soon_task_modules.len() as u64;

    // 3. Wake the SQS dispatcher (and pull workers for expired rows) for unsent delayed actions.
    let due_actions = sqlx::query!(
        r#"SELECT ('@' || kind::text || '/' || handler) AS "target!",
                  (run_after <= now()) AS "is_due!"
           FROM queue.actions
           WHERE status <> 'COMPLETED'
             AND lease_owner IS NULL
             AND sqs_sent_at IS NULL
             AND run_after <= now() + make_interval(secs => $1)
           ORDER BY run_after, id
           LIMIT $2"#,
        f64::from(crate::sqs::MAX_SQS_DELAY_SECS),
        limit,
    )
    .fetch_all(tx.conn())
    .await?;
    let actions_notified = due_actions.len() as u64;

    let mut sqs_targets: BTreeSet<String> = released_modules
        .into_iter()
        .chain(soon_task_modules)
        .collect();
    let mut task_targets: BTreeSet<String> = BTreeSet::new();
    for action in due_actions {
        if action.is_due {
            task_targets.insert(action.target.clone());
        }
        sqs_targets.insert(action.target);
    }

    let sqs_targets: Vec<String> = sqs_targets.into_iter().collect();
    if !sqs_targets.is_empty() {
        sqlx::query!(
            "SELECT pg_notify('ace_rs_sqs', target) FROM unnest($1::text[]) AS target",
            &sqs_targets,
        )
        .execute(tx.conn())
        .await?;
    }
    let task_targets: Vec<String> = task_targets.into_iter().collect();
    if !task_targets.is_empty() {
        sqlx::query!(
            "SELECT pg_notify('ace_rs_tasks', target) FROM unnest($1::text[]) AS target",
            &task_targets,
        )
        .execute(tx.conn())
        .await?;
    }

    tx.commit().await?;
    Ok(ReleasedDelays {
        tasks_released,
        tasks_notified_soon,
        actions_notified,
    })
}

fn no_next(task: &str, schedule: &str) -> DbError {
    DbError::Decode(format!(
        "task {task}'s schedule {schedule:?} has no time after now"
    ))
}
