//! Root-scoped short-lived cache with single-flight in-flight claims (issue #70).
//!
//! A lookup module that opts into `Module::USES_ROOT_CACHE` reaches this store through three
//! lease-API reads (`reads.md`, *Root cache*): `root-cache-claim`, `root-cache-put`, and
//! `root-cache-release`. Entries live in `queue.root_cache` (migration 0111), keyed by
//! `(root_id, module, cache_key)`, timed by the database's `now()`.
//!
//! A row is either:
//! - an in-flight claim (`value IS NULL`, `claim_task_id IS NOT NULL`), held until the claiming
//!   task stores an answer with `put`, releases it with `release`, leaves the `running` state
//!   (`release_for_task` / `release_for_tasks`), or `expires_at` passes; or
//! - a stored answer (`value IS NOT NULL`, `claim_task_id IS NULL`), served to sibling tasks in
//!   the same root and module until `expires_at` passes, even if the claiming task delays or ends.
//!
//! Lock order: `claim` acquires `FOR SHARE` and `put` acquires `FOR KEY SHARE` on
//! `analysis.roots (id)` before touching `queue.root_cache`, matching the
//! `analysis.roots -> queue.tasks -> queue.root_cache` order that task endings
//! (`Worker::finish_*`, `Worker::delay_in`, `reap_expired_leases`) use. `claim` takes `FOR SHARE`
//! (rather than `FOR KEY SHARE`) because task endings lock `analysis.roots` `FOR NO KEY UPDATE`:
//! `FOR SHARE` still serializes a claim's lease check against a concurrent task end or lease reap,
//! while allowing concurrent claims and child-row foreign keys. `reap_expired` deletes expired
//! rows in bounded batches with `FOR UPDATE SKIP LOCKED`.

use std::time::Duration;

use ace_sdk::root_cache::{
    CLAIM_READ, ClaimAnswer, ClaimRequest, MIN_TTL, PUT_READ, PutAnswer, PutRequest, RELEASE_READ,
    ReleaseAnswer, ReleaseRequest, RootCacheClaim, RootCacheHit,
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use uuid::Uuid;

use crate::db::{Db, DbError, Isolation, Retryable, Tx};
use crate::queue::{Task, TaskId};
use crate::reads::{ReadFailure, parse};

/// Maximum `INSERT`/`SELECT FOR UPDATE` retries inside one `claim` transaction if a concurrent
/// release or expiry deletes the row between the two statements.
const CLAIM_RETRIES: u32 = 8;

/// Expired rows deleted in one `reap_expired` statement.
pub const REAP_BATCH: i64 = 500;
/// Maximum batches deleted per `reap_expired` call so one reaper tick stays bounded (10,000 rows).
pub const MAX_REAP_BATCHES: u32 = 20;

/// Failures from root-cache operations.
#[derive(Debug, thiserror::Error)]
pub enum RootCacheError {
    #[error(transparent)]
    Db(#[from] DbError),
    #[error("root {0} does not exist")]
    NoRoot(Uuid),
    #[error("lease lost on task {0}")]
    LeaseLost(TaskId),
    #[error("root cache claim contended across {CLAIM_RETRIES} concurrent deletes")]
    Contended,
}

impl From<sqlx::Error> for RootCacheError {
    fn from(error: sqlx::Error) -> Self {
        RootCacheError::Db(DbError::from(error))
    }
}

impl Retryable for RootCacheError {
    fn is_retryable(&self) -> bool {
        match self {
            RootCacheError::Db(e) => e.is_retryable(),
            RootCacheError::NoRoot(_)
            | RootCacheError::LeaseLost(_)
            | RootCacheError::Contended => false,
        }
    }
}

/// The task calling the root cache, scoping every entry to `(root, module)` and carrying fields
/// for structured logs.
#[derive(Debug, Clone, Copy)]
pub struct Caller<'a> {
    pub root: Uuid,
    pub module: &'a str,
    pub task: TaskId,
    /// `<pool>/<worker>`, or `replay` for a replayed task.
    pub worker: &'a str,
    /// Worker expected to still hold a live lease on `task` when writing an in-flight claim
    /// (`Some` from the lease API, `None` for admin replay).
    pub lease_owner: Option<&'a str>,
}

fn live_hit_or_in_flight(
    value: Option<Value>,
    claim_task_id: Option<i64>,
    expires_at: DateTime<Utc>,
    now: DateTime<Utc>,
    task: TaskId,
) -> Option<RootCacheClaim> {
    if expires_at <= now {
        return None;
    }
    if let Some(value) = value {
        let remaining = (expires_at - now).to_std().unwrap_or_default().max(MIN_TTL);
        return Some(RootCacheClaim::Hit(RootCacheHit { value, remaining }));
    }
    if claim_task_id != Some(task.0) {
        let wait = (expires_at - now).to_std().unwrap_or_default().max(MIN_TTL);
        return Some(RootCacheClaim::InFlight { wait });
    }
    None
}

/// Atomically checks `(caller.root, caller.module, key)` or claims it in flight for `caller.task`
/// until `claim_ttl` from now (by the database's clock).
///
/// - If a live stored answer exists, returns `RootCacheClaim::Hit` without writing or locking.
/// - If another task holds a live in-flight claim, returns `RootCacheClaim::InFlight` without
///   writing or locking.
/// - If no row exists, the existing row has expired, or `caller.task` already owns the in-flight
///   claim, writes or refreshes the in-flight claim for `caller.task` and returns
///   `RootCacheClaim::Claimed`.
pub async fn claim(
    db: &Db,
    caller: Caller<'_>,
    key: &str,
    claim_ttl: Duration,
) -> Result<RootCacheClaim, RootCacheError> {
    let Caller {
        root,
        module,
        task,
        worker,
        lease_owner,
    } = caller;
    let claim_ttl_secs = claim_ttl.as_secs_f64();

    // Fast path: serve live hits and sibling in-flight checks with one non-locking read so
    // high-fan-out siblings do not serialize behind FOR UPDATE, FOR SHARE, or FOR KEY SHARE locks.
    let fast_path = sqlx::query!(
        r#"SELECT value, claim_task_id, expires_at, now() AS "now!"
           FROM queue.root_cache
           WHERE root_id = $1 AND module = $2 AND cache_key = $3"#,
        root,
        module,
        key,
    )
    .fetch_optional(db.pool())
    .await?
    .and_then(|row| {
        live_hit_or_in_flight(row.value, row.claim_task_id, row.expires_at, row.now, task)
    });

    let outcome = match fast_path {
        Some(outcome) => outcome,
        None => {
            db.transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    let root_exists = sqlx::query_scalar!(
                        "SELECT 1 FROM analysis.roots WHERE id = $1 FOR SHARE",
                        root,
                    )
                    .fetch_optional(tx.conn())
                    .await?
                    .is_some();
                    if !root_exists {
                        return Err(RootCacheError::NoRoot(root));
                    }

                    // Re-check lease ownership under `FOR SHARE` (which conflicts with a task
                    // ending's `FOR NO KEY UPDATE` on `analysis.roots`) so a task end or lease
                    // reap that committed before the lock cannot be followed by an orphaned
                    // in-flight row, and a task end waiting on this lock sees the inserted claim.
                    if let Some(owner) = lease_owner {
                        let lease_live = sqlx::query_scalar!(
                            "SELECT 1 FROM queue.tasks
                             WHERE id = $1 AND state = 'running' AND lease_owner = $2
                               AND lease_expires_at > now()",
                            task.0,
                            owner,
                        )
                        .fetch_optional(tx.conn())
                        .await?
                        .is_some();
                        if !lease_live {
                            return Err(RootCacheError::LeaseLost(task));
                        }
                    }

                    for _ in 0..CLAIM_RETRIES {
                        let inserted = sqlx::query_scalar!(
                            r#"INSERT INTO queue.root_cache
                                   (root_id, module, cache_key, value, claim_task_id, expires_at, updated_at)
                               VALUES ($1, $2, $3, NULL, $4, now() + make_interval(secs => $5), now())
                               ON CONFLICT (root_id, module, cache_key) DO NOTHING
                               RETURNING true"#,
                            root,
                            module,
                            key,
                            task.0,
                            claim_ttl_secs,
                        )
                        // Bounded single-key retry if a concurrent delete races between INSERT and SELECT.
                        .fetch_optional(tx.conn())
                        .await?;
                        if inserted.is_some() {
                            return Ok(RootCacheClaim::Claimed);
                        }

                        // The wait for the row's lock is bounded by the connection's statement timeout.
                        let existing = sqlx::query!(
                            r#"SELECT value, claim_task_id, expires_at, now() AS "now!"
                               FROM queue.root_cache
                               WHERE root_id = $1 AND module = $2 AND cache_key = $3
                               FOR UPDATE"#,
                            root,
                            module,
                            key,
                        )
                        // Bounded single-key retry if a concurrent delete races between INSERT and SELECT.
                        .fetch_optional(tx.conn())
                        .await?;
                        let Some(row) = existing else {
                            // A concurrent release or reaper deleted the row between INSERT and SELECT.
                            continue;
                        };

                        if let Some(outcome) = live_hit_or_in_flight(
                            row.value,
                            row.claim_task_id,
                            row.expires_at,
                            row.now,
                            task,
                        ) {
                            return Ok(outcome);
                        }

                        // Expired stored answer, expired claim, or the same task refreshing its claim.
                        sqlx::query!(
                            "UPDATE queue.root_cache
                             SET value = NULL,
                                 claim_task_id = $4,
                                 expires_at = now() + make_interval(secs => $5),
                                 updated_at = now()
                             WHERE root_id = $1 AND module = $2 AND cache_key = $3",
                            root,
                            module,
                            key,
                            task.0,
                            claim_ttl_secs,
                        )
                        // Executes at most once on the loop's final iteration before returning Claimed.
                        .execute(tx.conn())
                        .await?;
                        return Ok(RootCacheClaim::Claimed);
                    }

                    Err(RootCacheError::Contended)
                })
            })
            .await?
        }
    };

    match &outcome {
        RootCacheClaim::Claimed => tracing::debug!(
            %root,
            module,
            task = task.0,
            worker,
            root_cache_key = key,
            claim_ttl_seconds = claim_ttl_secs,
            "claimed root cache key"
        ),
        RootCacheClaim::Hit(hit) => tracing::debug!(
            %root,
            module,
            task = task.0,
            worker,
            root_cache_key = key,
            remaining_seconds = hit.remaining.as_secs_f64(),
            "root cache hit"
        ),
        RootCacheClaim::InFlight { wait } => tracing::debug!(
            %root,
            module,
            task = task.0,
            worker,
            root_cache_key = key,
            wait_seconds = wait.as_secs_f64(),
            "root cache key is in flight for another task"
        ),
    }

    Ok(outcome)
}

fn contains_nul(value: &Value) -> bool {
    match value {
        Value::String(text) => text.contains('\0'),
        Value::Array(items) => items.iter().any(contains_nul),
        Value::Object(map) => map
            .iter()
            .any(|(key, val)| key.contains('\0') || contains_nul(val)),
        _ => false,
    }
}

/// Stores `value` under `(caller.root, caller.module, key)` for `ttl` from now (by the database's
/// clock), clearing any in-flight claim on that key. NUL bytes in JSON strings or object keys are
/// replaced with U+FFFD (`crate::api::without_nul`) because Postgres rejects `\u0000` in `jsonb`.
pub async fn put(
    db: &Db,
    caller: Caller<'_>,
    key: &str,
    value: &Value,
    ttl: Duration,
) -> Result<DateTime<Utc>, RootCacheError> {
    let Caller {
        root,
        module,
        task,
        worker,
        lease_owner: _,
    } = caller;
    let sanitized;
    let value = if contains_nul(value) {
        sanitized = crate::api::without_nul(value.clone());
        &sanitized
    } else {
        value
    };
    let ttl_secs = ttl.as_secs_f64();
    let expires_at = db
        .transaction(Isolation::ReadCommitted, |tx| {
            Box::pin(async move {
                let root_exists = sqlx::query_scalar!(
                    "SELECT 1 FROM analysis.roots WHERE id = $1 FOR KEY SHARE",
                    root,
                )
                .fetch_optional(tx.conn())
                .await?
                .is_some();
                if !root_exists {
                    return Err(RootCacheError::NoRoot(root));
                }

                let expires_at = sqlx::query_scalar!(
                    r#"INSERT INTO queue.root_cache
                           (root_id, module, cache_key, value, claim_task_id, expires_at, updated_at)
                       VALUES ($1, $2, $3, $4, NULL, now() + make_interval(secs => $5), now())
                       ON CONFLICT (root_id, module, cache_key) DO UPDATE
                       SET value = EXCLUDED.value,
                           claim_task_id = NULL,
                           expires_at = EXCLUDED.expires_at,
                           updated_at = now()
                       RETURNING expires_at AS "expires_at!""#,
                    root,
                    module,
                    key,
                    value,
                    ttl_secs,
                )
                .fetch_one(tx.conn())
                .await?;
                Ok::<_, RootCacheError>(expires_at)
            })
        })
        .await?;

    tracing::debug!(
        %root,
        module,
        task = task.0,
        worker,
        root_cache_key = key,
        ttl_seconds = ttl_secs,
        %expires_at,
        "stored root cache answer"
    );
    Ok(expires_at)
}

/// Releases `caller.task`'s own unfulfilled in-flight claim for `(caller.root, caller.module,
/// key)`. Returns true if a claim was removed. Never deletes a stored answer or another task's
/// claim.
pub async fn release(db: &Db, caller: Caller<'_>, key: &str) -> Result<bool, DbError> {
    let Caller {
        root,
        module,
        task,
        worker,
        lease_owner: _,
    } = caller;
    let deleted = sqlx::query!(
        "DELETE FROM queue.root_cache
         WHERE root_id = $1 AND module = $2 AND cache_key = $3
           AND claim_task_id = $4 AND value IS NULL",
        root,
        module,
        key,
        task.0,
    )
    .execute(db.pool())
    .await?
    .rows_affected();

    let released = deleted > 0;
    if released {
        tracing::debug!(
            %root,
            module,
            task = task.0,
            worker,
            root_cache_key = key,
            "released in-flight root cache claim"
        );
    }
    Ok(released)
}

/// Deletes every unfulfilled in-flight claim held by `task` inside the caller's transaction
/// (which already holds `FOR UPDATE` on the task's root). Stored answers (`value IS NOT NULL`)
/// have `claim_task_id IS NULL` and are unaffected.
pub async fn release_for_task(tx: &mut Tx<'_>, task: TaskId) -> Result<u64, DbError> {
    let deleted = sqlx::query!(
        "DELETE FROM queue.root_cache
         WHERE claim_task_id = $1 AND value IS NULL",
        task.0,
    )
    .execute(tx.conn())
    .await?
    .rows_affected();
    if deleted > 0 {
        tracing::debug!(
            task = task.0,
            released = deleted,
            "released unfulfilled root cache claims for ended task"
        );
    }
    Ok(deleted)
}

/// Batched version of `release_for_task` for the lease reaper, deleting unfulfilled in-flight
/// claims held by any task in `tasks` in a single query.
pub async fn release_for_tasks(tx: &mut Tx<'_>, tasks: &[TaskId]) -> Result<u64, DbError> {
    if tasks.is_empty() {
        return Ok(0);
    }
    let ids: Vec<i64> = tasks.iter().map(|t| t.0).collect();
    let deleted = sqlx::query!(
        "DELETE FROM queue.root_cache
         WHERE claim_task_id = ANY($1) AND value IS NULL",
        &ids,
    )
    .execute(tx.conn())
    .await?
    .rows_affected();
    if deleted > 0 {
        tracing::debug!(
            tasks = ids.len(),
            released = deleted,
            "released unfulfilled root cache claims for reaped tasks"
        );
    }
    Ok(deleted)
}

/// Deletes expired rows from `queue.root_cache` in bounded batches, skipping rows locked by active
/// requests. Called each tick by `queue::run_reaper`.
pub async fn reap_expired(db: &Db) -> Result<u64, DbError> {
    reap_expired_batched(db, REAP_BATCH, MAX_REAP_BATCHES).await
}

/// Deletes expired rows from `queue.root_cache` in at most `max_batches` batches of `batch_size`.
pub async fn reap_expired_batched(
    db: &Db,
    batch_size: i64,
    max_batches: u32,
) -> Result<u64, DbError> {
    if batch_size <= 0 || max_batches == 0 {
        return Ok(0);
    }
    let mut total = 0u64;
    for _ in 0..max_batches {
        let deleted = sqlx::query!(
            "WITH doomed AS (
                 SELECT root_id, module, cache_key
                 FROM queue.root_cache
                 WHERE expires_at <= now()
                 ORDER BY expires_at
                 LIMIT $1
                 FOR UPDATE SKIP LOCKED
             )
             DELETE FROM queue.root_cache rc
             USING doomed d
             WHERE rc.root_id = d.root_id
               AND rc.module = d.module
               AND rc.cache_key = d.cache_key",
            batch_size,
        )
        // Batched delete capped at `max_batches` to avoid an unbounded delete on a growing table.
        .execute(db.pool())
        .await?
        .rows_affected();
        total += deleted;
        if deleted < batch_size as u64 {
            break;
        }
    }
    if total > 0 {
        tracing::debug!(deleted = total, "reaped expired root cache entries");
    }
    Ok(total)
}

/// Answers a root-cache read (`CLAIM_READ`, `PUT_READ`, or `RELEASE_READ`) for `task`, whose
/// module opted into `Module::USES_ROOT_CACHE`: 400 for an invalid request, 403 if the root no
/// longer exists, 409 if the worker's lease was lost before claiming, 503 when the database fails.
pub async fn answer(
    db: &Db,
    task: &Task,
    read: &str,
    request: Value,
    worker: &str,
    lease_owner: Option<&str>,
) -> Result<Value, ReadFailure> {
    let map_err = |e: RootCacheError| match e {
        RootCacheError::NoRoot(root) => {
            ReadFailure::Forbidden(format!("root {root} no longer exists"))
        }
        RootCacheError::LeaseLost(task) => ReadFailure::LeaseLost(task),
        RootCacheError::Db(db_err) => ReadFailure::from(db_err),
        RootCacheError::Contended => ReadFailure::Unavailable(e.to_string()),
    };

    let caller = Caller {
        root: task.root,
        module: &task.module,
        task: task.id,
        worker,
        lease_owner,
    };

    let answer = match read {
        CLAIM_READ => {
            let request: ClaimRequest = parse(request)?;
            let claim_ttl = request.check().map_err(ReadFailure::BadRequest)?;
            let result = claim(db, caller, &request.key, claim_ttl)
                .await
                .map_err(map_err)?;
            let wire = match result {
                RootCacheClaim::Claimed => ClaimAnswer::Claimed {},
                RootCacheClaim::Hit(hit) => ClaimAnswer::Hit {
                    value: hit.value,
                    remaining_seconds: hit.remaining.as_secs_f64(),
                },
                RootCacheClaim::InFlight { wait } => ClaimAnswer::InFlight {
                    wait_seconds: wait.as_secs_f64(),
                },
            };
            serde_json::to_value(wire)
        }
        PUT_READ => {
            let request: PutRequest = parse(request)?;
            let ttl = request.check().map_err(ReadFailure::BadRequest)?;
            let expires_at = put(db, caller, &request.key, &request.value, ttl)
                .await
                .map_err(map_err)?;
            serde_json::to_value(PutAnswer { expires_at })
        }
        RELEASE_READ => {
            let request: ReleaseRequest = parse(request)?;
            request.check().map_err(ReadFailure::BadRequest)?;
            let released = release(db, caller, &request.key).await?;
            serde_json::to_value(ReleaseAnswer { released })
        }
        other => {
            return Err(ReadFailure::Forbidden(format!(
                "read {other} isn't a root cache read"
            )));
        }
    };

    answer.map_err(|e| ReadFailure::Unavailable(format!("the answer doesn't serialize: {e}")))
}
