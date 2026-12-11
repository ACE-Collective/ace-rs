//! Actions (PLAN.md 7.9), as the queue holds them in `queue.actions`: remediations, remediation checks and
//! file collections, ace3's three queue services (#894) as one queue.
//!
//! ace3's `QueueService` scaffold runs each as a service of its own: a collector thread polls its table,
//! locks ready rows by uuid, and hands each to the worker threads of its handler, which write the row's
//! end and a history row. Here an action is a row leased through the lease API as a task is
//! (`ActionWorker::claim`), by a network pool that lists its handler as `@<kind>/<name>`
//! (`ace_sdk::actions`), and the pool renews its lease while the handler runs and ends it once
//! (`ActionWorker::end_in`). What a task has that an action hasn't is a root, an observable row and a module:
//! an action acts outside ACE on a type and a value, and a remediation outlives any alert. What an action has
//! that a task hasn't is ace3's status and result in its kind's words, its tries and their backoff from the
//! handler's spec, a deadline, and the alerts it's for (`queue.action_roots`). Its wakeups, its leases, its
//! reaper and its `run_after` are the queue's.
//!
//! The core decides everything from the handler's `ActionSpec` in its `ActionCatalog`, as ace3's collector
//! and worker do from their config: whether a try's end completes the action, when it's tried again,
//! and, before a pool gets it, whether its deadline passed (a check ends `EXPIRED`, a collection `FAILED`)
//! or another source already confirmed a check's target (`SUPERSEDED`, ace3's
//! `find_superseding_confirmation`). So the pool needs nothing but the handler.
//!
//! A check's try counts only when its vendor answered (ace3 29d57ba6). A transient error adds to the
//! check's `error_streak` instead, and backs off on its own schedule, so an outage neither moves the check
//! along its backoff nor spends its tries; `max_attempts` errors in a row end it `ERROR`. A vendor's rate
//! limit isn't a try at all (ace3 bd7e0c0f): the check goes back to the queue as it was, and its handler is
//! paused for every pool (`pause_handler`).
//!
//! A file collection's file goes in the `alert_files` pool, held by the collection until the scheduler's
//! `file_collection_prune` lets it go after its retention (ace3's `ace file-collection prune`), and by
//! each alert the collection is for, as long as that alert keeps its files. ace3 records one alert per
//! collection, so a collection a second alert joined belonged only to the first (#1101); here each alert
//! that asks is a row of `queue.action_roots` (`request_collection`).
//!
//! Every write a person makes here goes through `ace_service`, which checks its permission and writes its
//! audit row in the transaction it gives these functions. The lease, the end and the reaper are the
//! engine's own writes, as a task's are.

use std::collections::BTreeMap;
use std::time::Duration;

use ace_results::Sha256;
use ace_sdk::actions::{
    ActionEnd, ActionKind, ActionSpec, CheckResult, CollectedFile, CollectorStatus, LeasedAction,
    ProbeOutcome, RemediationAction, RemediatorStatus, Retry,
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use uuid::Uuid;

use crate::db::{Db, DbError, Isolation, Tx};
use crate::queue::LockedRoot;

/// The longest a vendor's rate limit pauses its handler: ace3's `MAX_RATE_LIMIT_PAUSE_SECONDS`, so a bad
/// `Retry-After` can't stop a probe for long. ace3 keeps it under its collector's lock timeout because its
/// threads hold the row they took while they wait; here no pool holds a lease through a pause.
pub const MAX_RATE_LIMIT_PAUSE: Duration = Duration::from_secs(240);
/// The most a message or an error on an action's row holds.
pub const MAX_MESSAGE_CHARS: usize = 4000;
/// The longest observable value an action takes.
pub const MAX_VALUE_CHARS: usize = 4096;
/// How long a collected file outlives its collection's end when no alert holds it: ace3's
/// `retention_days`, 7.
pub const COLLECTION_RETENTION: Duration = Duration::from_secs(7 * 86_400);
/// The most collections one prune lets go of.
pub const PRUNE_BATCH: i64 = 1000;
/// The hold a file collection keeps on its file.
pub const COLLECTION_HOLD: &str = "file_collection";

/// ace3's statuses.
pub const NEW: &str = "NEW";
pub const IN_PROGRESS: &str = "IN_PROGRESS";
pub const COMPLETED: &str = "COMPLETED";

#[derive(Debug, thiserror::Error)]
pub enum ActionError {
    /// The worker no longer holds the action: its lease expired, or someone cancelled it.
    #[error("action {0} is no longer leased to this worker")]
    LeaseLost(i64),
    /// An end or a request that can't be taken as it is. Nothing was written.
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Db(#[from] DbError),
}

impl From<sqlx::Error> for ActionError {
    fn from(error: sqlx::Error) -> Self {
        ActionError::Db(DbError::Sqlx(error))
    }
}

impl crate::db::Retryable for ActionError {
    fn is_retryable(&self) -> bool {
        matches!(self, ActionError::Db(e) if e.is_retryable())
    }
}

/// The handlers this binary knows, by kind and name: what the core decides an action's tries from, and what
/// the API names.
#[derive(Debug, Clone, Default)]
pub struct ActionCatalog {
    specs: BTreeMap<(ActionKind, &'static str), &'static ActionSpec>,
}

impl ActionCatalog {
    /// A catalog of `specs`, refusing one a spec's own rules refuse and two of one kind and name.
    pub fn new(specs: &[&'static ActionSpec]) -> Result<ActionCatalog, String> {
        let mut catalog = ActionCatalog::default();
        for spec in specs {
            if let Some(why) = spec.refusal() {
                return Err(why);
            }
            if catalog.specs.insert((spec.kind, spec.name), spec).is_some() {
                return Err(format!("{} is listed twice", spec.pool_entry()));
            }
        }
        Ok(catalog)
    }

    pub fn get(&self, kind: ActionKind, name: &str) -> Option<&'static ActionSpec> {
        self.specs
            .iter()
            .find(|((k, n), _)| *k == kind && *n == name)
            .map(|(_, spec)| *spec)
    }

    /// The handlers of `kind`, by name.
    pub fn of_kind(&self, kind: ActionKind) -> impl Iterator<Item = &'static ActionSpec> + '_ {
        self.specs
            .iter()
            .filter(move |((k, _), _)| *k == kind)
            .map(|(_, spec)| *spec)
    }

    pub fn iter(&self) -> impl Iterator<Item = &'static ActionSpec> + '_ {
        self.specs.values().copied()
    }

    /// The handler, or `Invalid` naming what this binary hasn't.
    pub fn require(
        &self,
        kind: ActionKind,
        name: &str,
    ) -> Result<&'static ActionSpec, ActionError> {
        self.get(kind, name).ok_or_else(|| {
            ActionError::Invalid(format!(
                "this server has no {} handler named {name:?}",
                kind.as_str()
            ))
        })
    }

    /// The handler's retries, or its kind's defaults for a handler this binary no longer has.
    fn retry(&self, kind: ActionKind, name: &str) -> Retry {
        match self.get(kind, name) {
            Some(spec) => spec.retry,
            None => match kind {
                ActionKind::Remediation => Retry::REMEDIATION,
                ActionKind::RemediationCheck => Retry::REMEDIATION_CHECK,
                ActionKind::FileCollection => Retry::FILE_COLLECTION,
            },
        }
    }
}

/// `text` with NUL as U+FFFD, cut to `MAX_MESSAGE_CHARS`.
pub fn bounded(text: &str) -> String {
    text.replace('\0', "\u{fffd}")
        .chars()
        .take(MAX_MESSAGE_CHARS)
        .collect()
}

fn check_target(spec: &ActionSpec, observable_type: &str, value: &str) -> Result<(), ActionError> {
    if observable_type != spec.observable_type {
        return Err(ActionError::Invalid(format!(
            "{} acts on {} observables, not {observable_type}",
            spec.pool_entry(),
            spec.observable_type
        )));
    }
    if value.is_empty() || value.chars().count() > MAX_VALUE_CHARS || value.contains('\0') {
        return Err(ActionError::Invalid(format!(
            "a value is 1 to {MAX_VALUE_CHARS} characters with no NUL"
        )));
    }
    Ok(())
}

fn seconds(seconds: u32) -> f64 {
    f64::from(seconds)
}

fn delay_seconds(delay: Duration) -> f64 {
    delay.as_secs_f64()
}

fn limit(max_attempts: Option<u32>) -> Option<i32> {
    max_attempts.map(|m| i32::try_from(m).unwrap_or(i32::MAX))
}

/// A remediation to queue: ace3's `queue_remediation`.
#[derive(Debug, Clone)]
pub struct NewRemediation<'a> {
    pub handler: &'a str,
    pub observable_type: &'a str,
    pub observable_value: &'a str,
    pub action: RemediationAction,
    /// A restore's key: what the removal it undoes gave back.
    pub restore_key: Option<&'a str>,
    /// The actor that asked, as `service.actor` JSON.
    pub requested_by: &'a Value,
    pub user: Option<Uuid>,
}

/// Queues a remediation in `tx`, returning its id. Its pools wake at the commit.
pub async fn queue_remediation(
    tx: &mut Tx<'_>,
    catalog: &ActionCatalog,
    new: &NewRemediation<'_>,
) -> Result<i64, ActionError> {
    let mut ids = queue_remediations_in(tx, catalog, std::slice::from_ref(new)).await?;
    Ok(ids.pop().expect("single remediation returns one id"))
}

/// Queues a batch of remediations in `tx`, returning their ids in input order.
///
/// Acquires exclusive delivery-value advisory locks in sorted order before inserting, inserts all
/// target rows first, and refreshes persisted remediation coverage once over the deduplicated
/// union of affected roots in ascending `id` order.
pub async fn queue_remediations_in(
    tx: &mut Tx<'_>,
    catalog: &ActionCatalog,
    items: &[NewRemediation<'_>],
) -> Result<Vec<i64>, ActionError> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let mut specs = Vec::with_capacity(items.len());
    let mut delivery_values: Vec<&str> = Vec::new();
    for new in items {
        let spec = catalog.require(ActionKind::Remediation, new.handler)?;
        check_target(spec, new.observable_type, new.observable_value)?;
        if new.observable_type == crate::remediation_coverage::COVERAGE_TYPE {
            delivery_values.push(new.observable_value);
        }
        specs.push(spec);
    }
    if !delivery_values.is_empty() {
        crate::remediation_coverage::lock_delivery_values_exclusive_in(tx, &delivery_values)
            .await?;
    }
    let mut handlers: Vec<&str> = Vec::with_capacity(items.len());
    let mut obs_types: Vec<&str> = Vec::with_capacity(items.len());
    let mut obs_values: Vec<&str> = Vec::with_capacity(items.len());
    let mut actions: Vec<&str> = Vec::with_capacity(items.len());
    let mut restore_keys: Vec<Option<&str>> = Vec::with_capacity(items.len());
    let mut max_attempts: Vec<Option<i32>> = Vec::with_capacity(items.len());
    let mut requested_bys: Vec<Value> = Vec::with_capacity(items.len());
    let mut users: Vec<Option<Uuid>> = Vec::with_capacity(items.len());
    for (new, spec) in items.iter().zip(specs) {
        handlers.push(spec.name);
        obs_types.push(new.observable_type);
        obs_values.push(new.observable_value);
        actions.push(new.action.as_str());
        restore_keys.push(new.restore_key);
        max_attempts.push(limit(spec.retry.max_attempts));
        requested_bys.push(new.requested_by.clone());
        users.push(new.user);
    }
    let ids = sqlx::query_scalar!(
        "INSERT INTO queue.actions
             (kind, handler, observable_type, observable_value, action, restore_key, max_attempts,
              requested_by, user_id)
         SELECT 'remediation', u.handler, u.observable_type, u.observable_value, u.action,
                u.restore_key, u.max_attempts, u.requested_by, u.user_id
         FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[],
                     $6::int4[], $7::jsonb[], $8::uuid[])
              WITH ORDINALITY AS u(handler, observable_type, observable_value, action,
                                   restore_key, max_attempts, requested_by, user_id, ord)
         ORDER BY u.ord
         RETURNING id",
        &handlers as &[&str],
        &obs_types as &[&str],
        &obs_values as &[&str],
        &actions as &[&str],
        &restore_keys as &[Option<&str>],
        &max_attempts as &[Option<i32>],
        &requested_bys as &[Value],
        &users as &[Option<Uuid>],
    )
    .fetch_all(tx.conn())
    .await?;
    if !delivery_values.is_empty() {
        crate::remediation_coverage::refresh_for_delivery_values_in(tx, &delivery_values).await?;
    }
    Ok(ids)
}

/// Pre-locks the coverage dependencies of action `id` in the global lock order
/// (delivery-value advisory lock -> `analysis.roots FOR KEY SHARE` in ascending `id` order)
/// before the caller locks `queue.actions(id) FOR UPDATE`.
///
/// Re-entrant within a transaction when called by both a service helper and `ace-core`.
pub async fn prelock_action_in(tx: &mut Tx<'_>, id: i64) -> Result<(), DbError> {
    let Some(row) = sqlx::query!(
        r#"SELECT kind::text AS "kind!", observable_type, observable_value
           FROM queue.actions WHERE id = $1"#,
        id,
    )
    .fetch_optional(tx.conn())
    .await?
    else {
        return Ok(());
    };
    if row.observable_type != crate::remediation_coverage::COVERAGE_TYPE {
        return Ok(());
    }
    let kind = ActionKind::parse(&row.kind)
        .ok_or_else(|| DbError::Decode(format!("action {id}: kind {}", row.kind)))?;
    prelock_action_known_in(tx, id, kind, &row.observable_value).await
}

async fn prelock_action_known_in(
    tx: &mut Tx<'_>,
    id: i64,
    kind: ActionKind,
    observable_value: &str,
) -> Result<(), DbError> {
    match kind {
        ActionKind::Remediation => {
            crate::remediation_coverage::lock_delivery_values_exclusive_in(tx, &[observable_value])
                .await?;
        }
        ActionKind::RemediationCheck => {
            let roots = roots_in(tx, id).await?;
            if !roots.is_empty() {
                sqlx::query_scalar!(
                    "SELECT id FROM analysis.roots WHERE id = ANY($1) ORDER BY id FOR KEY SHARE",
                    &roots,
                )
                .fetch_all(tx.conn())
                .await?;
            }
        }
        ActionKind::FileCollection => {}
    }
    Ok(())
}

/// A remediation check to queue, for one alert: ace3's `queue_external_check`.
#[derive(Debug, Clone)]
pub struct NewCheck<'a> {
    pub handler: &'a str,
    pub observable_type: &'a str,
    pub observable_value: &'a str,
    /// What the module that asked knew, frozen for every try.
    pub context: Option<&'a Value>,
}

/// Queues a remediation check for an alert under its locked root unless one for the same probe,
/// target and alert is still pending, which it returns instead, as ace3's callers check
/// `get_pending_external_check_by_observable` first. Returns the check's id and whether it's new.
///
/// ```compile_fail
/// # async fn bad(tx: &mut ace_core::db::Tx<'_>, cat: &ace_core::actions::ActionCatalog, new: &ace_core::actions::NewCheck<'_>) {
/// let _ = ace_core::actions::request_check(tx, cat, new).await;
/// # }
/// ```
pub async fn request_check(
    locked: &mut LockedRoot<'_, '_>,
    catalog: &ActionCatalog,
    new: &NewCheck<'_>,
) -> Result<(i64, bool), ActionError> {
    let root = locked.root();
    let (id, created) = request_check_unrefreshed(locked, catalog, new).await?;
    if created && new.observable_type == crate::remediation_coverage::COVERAGE_TYPE {
        crate::remediation_coverage::refresh_roots_in(locked.tx(), &[root]).await?;
    }
    Ok((id, created))
}

/// [`request_check`] without refreshing persisted coverage, so `writes::apply` can defer one
/// `refresh_roots_in` until after all `remediation-check` writes in the batch finish.
pub(crate) async fn request_check_unrefreshed(
    locked: &mut LockedRoot<'_, '_>,
    catalog: &ActionCatalog,
    new: &NewCheck<'_>,
) -> Result<(i64, bool), ActionError> {
    let root = locked.root();
    let spec = catalog.require(ActionKind::RemediationCheck, new.handler)?;
    check_target(spec, new.observable_type, new.observable_value)?;
    lock_target(locked.tx(), ActionKind::RemediationCheck, spec.name, new).await?;
    let pending = sqlx::query_scalar!(
        "SELECT a.id FROM queue.actions a
         JOIN queue.action_roots r ON r.action_id = a.id AND r.root_id = $4
         WHERE a.kind = 'remediation_check' AND a.handler = $1 AND a.observable_type = $2
           AND a.observable_value = $3 AND a.status <> 'COMPLETED'
         ORDER BY a.id DESC LIMIT 1",
        spec.name,
        new.observable_type,
        new.observable_value,
        root,
    )
    .fetch_optional(locked.tx().conn())
    .await?;
    if let Some(id) = pending {
        return Ok((id, false));
    }
    let id = sqlx::query_scalar!(
        "INSERT INTO queue.actions
             (kind, handler, observable_type, observable_value, context, max_attempts, deadline_at)
         VALUES ('remediation_check', $1, $2, $3, $4, $5,
                 now() + make_interval(secs => $6))
         RETURNING id",
        spec.name,
        new.observable_type,
        new.observable_value,
        new.context,
        limit(spec.retry.max_attempts),
        spec.retry.deadline_seconds.map(seconds),
    )
    .fetch_one(locked.tx().conn())
    .await?;
    attach(locked.tx(), id, root).await?;
    Ok((id, true))
}

/// Records a module's own answer to a check, as ace3's module records the probe's outcome it got itself
/// (`persist_probe_outcome`), with the same rules as a pool's try (`conclude`): an answer is one of its
/// tries, the backoff starts from it, and the last one allowed ends the check; a transient error adds to
/// its errors in a row; a rate limit pauses the probe. On a rate limit ace3's module path only releases
/// the check, and pauses nothing; ace-rs pauses the probe too, because a vendor's limit covers the probe's
/// calls from every pool, the module's among them.
/// False, and nothing written, when the check has ended, or when a pool holds it now: that pool's
/// try is asking the same question, and its end decides.
pub async fn record_outcome(
    tx: &mut Tx<'_>,
    catalog: &ActionCatalog,
    id: i64,
    outcome: &ProbeOutcome,
) -> Result<bool, ActionError> {
    let end = ActionEnd::RemediationCheck {
        outcome: outcome.clone(),
    };
    if !matches!(outcome, ProbeOutcome::RateLimited { .. }) {
        prelock_action_in(tx, id).await?;
    }
    let (recorded, completed_target) = record_outcome_core(tx, catalog, id, None, &end).await?;
    if let Some((observable_type, observable_value)) = completed_target {
        crate::remediation_coverage::refresh_for_action_in(
            tx,
            id,
            ActionKind::RemediationCheck,
            &observable_type,
            &observable_value,
        )
        .await?;
    }
    Ok(recorded)
}

/// [`record_outcome`] under a locked root without refreshing persisted coverage. Returns
/// `(recorded, completed_target)`, where `completed_target` is
/// `Some((observable_type, observable_value))` only when the check transitioned to `COMPLETED`.
pub(crate) async fn record_outcome_unrefreshed(
    locked: &mut LockedRoot<'_, '_>,
    catalog: &ActionCatalog,
    id: i64,
    end: &ActionEnd,
) -> Result<(bool, Option<(String, String)>), ActionError> {
    let root = locked.root();
    record_outcome_core(locked.tx(), catalog, id, Some(root), end).await
}

async fn record_outcome_core(
    tx: &mut Tx<'_>,
    catalog: &ActionCatalog,
    id: i64,
    root: Option<Uuid>,
    end: &ActionEnd,
) -> Result<(bool, Option<(String, String)>), ActionError> {
    let row = sqlx::query!(
        r#"SELECT a.handler, a.observable_type, a.observable_value, a.attempts, a.error_streak,
                  a.max_attempts, a.status,
                  (a.lease_owner IS NOT NULL AND a.lease_expires_at > now()) AS "leased!"
           FROM queue.actions a
           WHERE a.id = $1 AND a.kind = 'remediation_check'
             AND ($2::uuid IS NULL OR EXISTS (
                 SELECT 1 FROM queue.action_roots r
                 WHERE r.action_id = a.id AND r.root_id = $2
             ))
           FOR UPDATE OF a"#,
        id,
        root,
    )
    .fetch_optional(tx.conn())
    .await?
    .ok_or_else(|| match root {
        Some(root) => ActionError::Invalid(format!(
            "action {id} isn't a remediation check attached to root {root}"
        )),
        None => ActionError::Invalid(format!("action {id} isn't a remediation check")),
    })?;
    if row.status == COMPLETED || row.leased {
        return Ok((false, None));
    }
    let kind = ActionKind::RemediationCheck;
    let before = Tries::of(row.attempts, row.error_streak, row.max_attempts);
    let decided = conclude(tx, catalog, id, kind, &row.handler, before, end).await?;
    // Non-terminal tries stay in NEW/IN_PROGRESS, which `apply_ace_row` and `apply_check` treat
    // identically without reading attempt details, so only COMPLETED changes persisted coverage.
    let completed_target = decided
        .as_ref()
        .is_some_and(|d| d.status == COMPLETED)
        .then_some((row.observable_type, row.observable_value));
    Ok((true, completed_target))
}

/// A remediation check's state as returned to a module after `record_check_try` or `latest_check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckState {
    pub id: i64,
    pub status: String,
    pub result: Option<String>,
    pub result_message: Option<String>,
    pub attempts: i32,
    pub max_attempts: Option<i32>,
    pub leased: bool,
}

/// The result of `record_check_try`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckTry {
    pub check: Option<CheckState>,
    pub created: bool,
    pub recorded: bool,
}

/// Atomically queues or reuses a remediation check for a root and target, locks its row
/// `FOR UPDATE`, and optionally records the module's own outcome on it, returning the resulting
/// check state so the caller knows immediately whether its try was recorded or refused.
///
/// Locks `root` (`FOR KEY SHARE`) before `lock_target`, so this transaction cannot deadlock with a
/// task ending in the same root. When `create_if_missing` is false, no new check is queued if the
/// root has only a completed check or no check at all.
pub async fn record_check_try(
    tx: &mut Tx<'_>,
    catalog: &ActionCatalog,
    root: Uuid,
    new: &NewCheck<'_>,
    outcome: Option<&ProbeOutcome>,
    create_if_missing: bool,
) -> Result<CheckTry, ActionError> {
    let spec = catalog.require(ActionKind::RemediationCheck, new.handler)?;
    check_target(spec, new.observable_type, new.observable_value)?;
    let root_exists = sqlx::query_scalar!(
        "SELECT id FROM analysis.roots WHERE id = $1 FOR KEY SHARE",
        root,
    )
    .fetch_optional(tx.conn())
    .await?;
    if root_exists.is_none() {
        return Err(ActionError::Invalid(format!("no root {root}")));
    }
    lock_target(tx, ActionKind::RemediationCheck, spec.name, new).await?;
    let existing = sqlx::query!(
        r#"SELECT a.id, a.handler, a.status, a.result, a.result_message,
                  a.attempts, a.error_streak, a.max_attempts,
                  (a.lease_owner IS NOT NULL AND a.lease_expires_at > now()) AS "leased!"
           FROM queue.actions a
           JOIN queue.action_roots r ON r.action_id = a.id AND r.root_id = $4
           WHERE a.kind = 'remediation_check' AND a.handler = $1 AND a.observable_type = $2
             AND a.observable_value = $3
             AND (NOT $5 OR a.status <> 'COMPLETED')
           ORDER BY (a.status = 'COMPLETED') ASC, a.id DESC LIMIT 1
           FOR UPDATE OF a"#,
        spec.name,
        new.observable_type,
        new.observable_value,
        root,
        create_if_missing,
    )
    .fetch_optional(tx.conn())
    .await?;

    let (id, handler, attempts, error_streak, max_attempts, status, state, created) = match existing
    {
        Some(row) => {
            let state = CheckState {
                id: row.id,
                status: row.status.clone(),
                result: row.result,
                result_message: row.result_message,
                attempts: row.attempts,
                max_attempts: row.max_attempts,
                leased: row.leased,
            };
            (
                row.id,
                row.handler,
                row.attempts,
                row.error_streak,
                row.max_attempts,
                row.status,
                state,
                false,
            )
        }
        None if !create_if_missing => {
            return Ok(CheckTry {
                check: None,
                created: false,
                recorded: false,
            });
        }
        None => {
            let row = sqlx::query!(
                "INSERT INTO queue.actions
                         (kind, handler, observable_type, observable_value, context, max_attempts,
                          deadline_at)
                     VALUES ('remediation_check', $1, $2, $3, $4, $5,
                             now() + make_interval(secs => $6))
                     RETURNING id, handler, status, result, result_message, attempts, error_streak,
                               max_attempts",
                spec.name,
                new.observable_type,
                new.observable_value,
                new.context,
                limit(spec.retry.max_attempts),
                spec.retry.deadline_seconds.map(seconds),
            )
            .fetch_one(tx.conn())
            .await?;
            attach(tx, row.id, root).await?;
            let state = CheckState {
                id: row.id,
                status: row.status.clone(),
                result: row.result,
                result_message: row.result_message,
                attempts: row.attempts,
                max_attempts: row.max_attempts,
                leased: false,
            };
            (
                row.id,
                row.handler,
                row.attempts,
                row.error_streak,
                row.max_attempts,
                row.status,
                state,
                true,
            )
        }
    };

    if status == COMPLETED || state.leased {
        return Ok(CheckTry {
            check: Some(state),
            created,
            recorded: false,
        });
    }
    let Some(outcome) = outcome else {
        if created && new.observable_type == crate::remediation_coverage::COVERAGE_TYPE {
            crate::remediation_coverage::refresh_roots_in(tx, &[root]).await?;
        }
        return Ok(CheckTry {
            check: Some(state),
            created,
            recorded: false,
        });
    };

    let before = Tries::of(attempts, error_streak, max_attempts);
    let end = ActionEnd::RemediationCheck {
        outcome: outcome.clone(),
    };
    let decided = conclude(
        tx,
        catalog,
        id,
        ActionKind::RemediationCheck,
        &handler,
        before,
        &end,
    )
    .await?;
    if new.observable_type == crate::remediation_coverage::COVERAGE_TYPE
        && (created || decided.as_ref().is_some_and(|d| d.status == COMPLETED))
    {
        crate::remediation_coverage::refresh_roots_in(tx, &[root]).await?;
    }
    let updated = sqlx::query!(
        r#"SELECT id, status, result, result_message, attempts, max_attempts,
                  (lease_owner IS NOT NULL AND lease_expires_at > now()) AS "leased!"
           FROM queue.actions WHERE id = $1"#,
        id,
    )
    .fetch_one(tx.conn())
    .await?;
    Ok(CheckTry {
        check: Some(CheckState {
            id: updated.id,
            status: updated.status,
            result: updated.result,
            result_message: updated.result_message,
            attempts: updated.attempts,
            max_attempts: updated.max_attempts,
            leased: updated.leased,
        }),
        created,
        recorded: true,
    })
}

/// The root's latest remediation check of a probe and target, preferring an unfinished check over
/// a completed one. Read-only, used by `ace task replay` so replaying a task mutates nothing in
/// `queue.actions`.
pub async fn latest_check(
    executor: impl sqlx::PgExecutor<'_>,
    handler: &str,
    observable_type: &str,
    observable_value: &str,
    root: Uuid,
) -> Result<Option<CheckState>, DbError> {
    let row = sqlx::query!(
        r#"SELECT a.id, a.status, a.result, a.result_message, a.attempts, a.max_attempts,
                  (a.lease_owner IS NOT NULL AND a.lease_expires_at > now()) AS "leased!"
           FROM queue.actions a
           JOIN queue.action_roots r ON r.action_id = a.id AND r.root_id = $4
           WHERE a.kind = 'remediation_check' AND a.handler = $1 AND a.observable_type = $2
             AND a.observable_value = $3
           ORDER BY (a.status = 'COMPLETED') ASC, a.id DESC LIMIT 1"#,
        handler,
        observable_type,
        observable_value,
        root,
    )
    .fetch_optional(executor)
    .await?;
    Ok(row.map(|row| CheckState {
        id: row.id,
        status: row.status,
        result: row.result,
        result_message: row.result_message,
        attempts: row.attempts,
        max_attempts: row.max_attempts,
        leased: row.leased,
    }))
}

/// A file collection to ask for under a locked root.
#[derive(Debug, Clone)]
pub struct NewCollection<'a> {
    pub handler: &'a str,
    pub observable_type: &'a str,
    pub observable_value: &'a str,
    pub requested_by: Option<&'a Value>,
    pub user: Option<Uuid>,
}

/// What a collection request did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requested {
    /// A new collection.
    Queued(i64),
    /// A pending collection of the same file, which the alert now belongs to as well.
    Joined(i64),
    /// The alert's own collection of the same file, which already succeeded.
    Collected(i64),
}

impl Requested {
    pub fn id(self) -> i64 {
        match self {
            Requested::Queued(id) | Requested::Joined(id) | Requested::Collected(id) => id,
        }
    }
}

/// Asks for a file under a locked root: joins a pending collection of the same file by the same
/// collector, whoever asked for it, so concurrent alerts share one collection and each holds its
/// file (#1101), as ace3's `get_pending_file_collection_by_observable` and
/// `resolve_duplicate_pending_file_collection` meant to. An alert whose own collection of it
/// succeeded gets that one back, and one whose collection failed asks again, as a site's endpoint
/// file collector does. A lock on the target makes two requests in flight agree.
///
/// ```compile_fail
/// # async fn bad(tx: &mut ace_core::db::Tx<'_>, cat: &ace_core::actions::ActionCatalog, new: &ace_core::actions::NewCollection<'_>) {
/// let _ = ace_core::actions::request_collection(tx, cat, new).await;
/// # }
/// ```
pub async fn request_collection(
    locked: &mut LockedRoot<'_, '_>,
    catalog: &ActionCatalog,
    new: &NewCollection<'_>,
) -> Result<Requested, ActionError> {
    let root = locked.root();
    let spec = catalog.require(ActionKind::FileCollection, new.handler)?;
    check_target(spec, new.observable_type, new.observable_value)?;
    lock_target(locked.tx(), ActionKind::FileCollection, spec.name, new).await?;
    let pending = sqlx::query_scalar!(
        "SELECT id FROM queue.actions
         WHERE kind = 'file_collection' AND handler = $1 AND observable_type = $2
           AND observable_value = $3 AND status <> 'COMPLETED'
         ORDER BY id LIMIT 1",
        spec.name,
        new.observable_type,
        new.observable_value,
    )
    .fetch_optional(locked.tx().conn())
    .await?;
    if let Some(id) = pending {
        attach(locked.tx(), id, root).await?;
        return Ok(Requested::Joined(id));
    }
    let collected = sqlx::query_scalar!(
        "SELECT a.id FROM queue.actions a
         JOIN queue.action_roots r ON r.action_id = a.id AND r.root_id = $4
         WHERE a.kind = 'file_collection' AND a.handler = $1 AND a.observable_type = $2
           AND a.observable_value = $3 AND a.status = 'COMPLETED' AND a.result = 'SUCCESS'
         ORDER BY a.id DESC LIMIT 1",
        spec.name,
        new.observable_type,
        new.observable_value,
        root,
    )
    .fetch_optional(locked.tx().conn())
    .await?;
    if let Some(id) = collected {
        return Ok(Requested::Collected(id));
    }
    let id = sqlx::query_scalar!(
        "INSERT INTO queue.actions
             (kind, handler, observable_type, observable_value, max_attempts, deadline_at,
              requested_by, user_id)
         VALUES ('file_collection', $1, $2, $3, $4, now() + make_interval(secs => $5), $6::jsonb, $7)
         RETURNING id",
        spec.name,
        new.observable_type,
        new.observable_value,
        limit(spec.retry.max_attempts),
        spec.retry.deadline_seconds.map(seconds),
        new.requested_by,
        new.user,
    )
    .fetch_one(locked.tx().conn())
    .await?;
    attach(locked.tx(), id, root).await?;
    Ok(Requested::Queued(id))
}

/// A file collection someone asks for through the API, for any number of alerts or none.
#[derive(Debug, Clone)]
pub struct CollectionRequest<'a> {
    pub handler: &'a str,
    pub observable_type: &'a str,
    pub observable_value: &'a str,
    /// The alerts it's for, each of which holds the file once it's collected.
    pub roots: &'a [Uuid],
    /// The actor that asked, as `service.actor` JSON.
    pub requested_by: &'a Value,
    pub user: Option<Uuid>,
}

impl Target for CollectionRequest<'_> {
    fn target(&self) -> (&str, &str) {
        (self.observable_type, self.observable_value)
    }
}

/// Asks for a file on someone's request: joins a pending collection of the same file by the same
/// collector, whoever asked for it, and makes it each root's, or queues a new one for them (#1101). It's
/// `Queued` or `Joined`, never `Collected`: someone asking again wants the file fetched again, as a site's
/// request for a host's files does, where a module asking for an alert's file takes the one it has. Returns
/// with it the roots a joined collection was for before, for the request's audit row.
pub async fn ask_for_collection(
    tx: &mut Tx<'_>,
    catalog: &ActionCatalog,
    new: &CollectionRequest<'_>,
) -> Result<(Requested, Vec<Uuid>), ActionError> {
    let spec = catalog.require(ActionKind::FileCollection, new.handler)?;
    check_target(spec, new.observable_type, new.observable_value)?;
    // Lock the roots in ascending id order before the target lock so multi-root requests agree
    // with task ends (root -> target) and multi-root updaters (ascending id order). The key share
    // is what `queue.action_roots`'s foreign key takes anyway, and `attach` refuses a missing root.
    let _locked = sqlx::query_scalar!(
        "SELECT id FROM analysis.roots WHERE id = ANY($1) ORDER BY id FOR KEY SHARE",
        new.roots,
    )
    .fetch_all(tx.conn())
    .await?;
    lock_target(tx, ActionKind::FileCollection, spec.name, new).await?;
    let pending = sqlx::query_scalar!(
        "SELECT id FROM queue.actions
         WHERE kind = 'file_collection' AND handler = $1 AND observable_type = $2
           AND observable_value = $3 AND status <> 'COMPLETED'
         ORDER BY id LIMIT 1",
        spec.name,
        new.observable_type,
        new.observable_value,
    )
    .fetch_optional(tx.conn())
    .await?;
    let (requested, before) = match pending {
        Some(id) => {
            // a module's collection someone joins is theirs too, so letting go of it for its alerts
            // doesn't cancel it (`release_collection`)
            sqlx::query!(
                "UPDATE queue.actions SET asked_through_api = true WHERE id = $1",
                id,
            )
            .execute(tx.conn())
            .await?;
            (Requested::Joined(id), roots_in(tx, id).await?)
        }
        None => (
            Requested::Queued(
                sqlx::query_scalar!(
                    "INSERT INTO queue.actions
                     (kind, handler, observable_type, observable_value, max_attempts, deadline_at,
                      requested_by, user_id, asked_through_api)
                 VALUES ('file_collection', $1, $2, $3, $4, now() + make_interval(secs => $5),
                         $6::jsonb, $7, true)
                 RETURNING id",
                    spec.name,
                    new.observable_type,
                    new.observable_value,
                    limit(spec.retry.max_attempts),
                    spec.retry.deadline_seconds.map(seconds),
                    new.requested_by,
                    new.user,
                )
                .fetch_one(tx.conn())
                .await?,
            ),
            Vec::new(),
        ),
    };
    for root in new.roots {
        attach(tx, requested.id(), *root).await?;
    }
    Ok((requested, before))
}

/// Who asked for a collection through the API, as `pending_requested_by` counts them: a person by
/// their user's id, any other caller by its kind and id in `requested_by`.
#[derive(Debug, Clone, Copy)]
pub enum Requester<'a> {
    Person(Uuid),
    Caller { kind: &'a str, id: &'a str },
}

/// Whether `handler` has a pending collection of the target, which a request would join.
pub async fn pending_collection(
    tx: &mut Tx<'_>,
    handler: &str,
    observable_type: &str,
    observable_value: &str,
) -> Result<Option<i64>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT id FROM queue.actions
         WHERE kind = 'file_collection' AND handler = $1 AND observable_type = $2
           AND observable_value = $3 AND status <> 'COMPLETED'
         ORDER BY id LIMIT 1",
        handler,
        observable_type,
        observable_value,
    )
    .fetch_optional(tx.conn())
    .await?)
}

/// How many unfinished collections by `handler` the requester asked for through the API, for a
/// collector's `ActionSpec::max_pending_per_requester` (PLAN.md decision 49), a site's
/// `max_pending_per_user`. A module's collection has no requester and isn't counted.
pub async fn pending_requested_by(
    tx: &mut Tx<'_>,
    handler: &str,
    requester: Requester<'_>,
) -> Result<i64, DbError> {
    let (person, kind, id) = match requester {
        Requester::Person(user) => (Some(user), None, None),
        Requester::Caller { kind, id } => (None, Some(kind), Some(id)),
    };
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!" FROM queue.actions
           WHERE kind = 'file_collection' AND handler = $1 AND status <> 'COMPLETED'
             AND (($2::uuid IS NOT NULL AND user_id = $2)
                  OR ($3::text IS NOT NULL AND user_id IS NULL
                      AND requested_by ->> 'kind' = $3 AND requested_by ->> 'id' = $4))"#,
        handler,
        person,
        kind,
        id,
    )
    .fetch_one(tx.conn())
    .await?)
}

/// What letting go of a root's collection did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Released {
    /// The root had no unfinished collection of the target by the handler.
    Nothing,
    /// The collection is no longer the root's, and another root, a person or a caller still waits.
    Left(i64),
    /// Nobody else waited, so it was cancelled.
    Cancelled(i64),
}

/// A locked root lets go of its unfinished collection of a target by `handler` (PLAN.md decision
/// 49, `file-collection-release`): the collection stops being the root's, and is cancelled when no
/// other root is on it and nobody asked for it through the API (`asked_through_api`, migration
/// 0084), whether they queued it or joined it. A site's endpoint file collector
/// cancels a sibling's collection outright (`cancel_file_collection`), though another alert may
/// wait on it; here that alert keeps it.
///
/// ```compile_fail
/// # async fn bad(tx: &mut ace_core::db::Tx<'_>, cat: &ace_core::actions::ActionCatalog) {
/// let _ = ace_core::actions::release_collection(tx, cat, "edr", "file_location", "h@x").await;
/// # }
/// ```
pub async fn release_collection(
    locked: &mut LockedRoot<'_, '_>,
    catalog: &ActionCatalog,
    handler: &str,
    observable_type: &str,
    observable_value: &str,
) -> Result<Released, ActionError> {
    let root = locked.root();
    let spec = catalog.require(ActionKind::FileCollection, handler)?;
    let target = NewCollection {
        handler: spec.name,
        observable_type,
        observable_value,
        requested_by: None,
        user: None,
    };
    check_target(spec, observable_type, observable_value)?;
    lock_target(locked.tx(), ActionKind::FileCollection, spec.name, &target).await?;
    let Some(id) = sqlx::query_scalar!(
        "SELECT a.id FROM queue.actions a
         JOIN queue.action_roots r ON r.action_id = a.id AND r.root_id = $4
         WHERE a.kind = 'file_collection' AND a.handler = $1 AND a.observable_type = $2
           AND a.observable_value = $3 AND a.status <> 'COMPLETED'
         ORDER BY a.id LIMIT 1",
        spec.name,
        observable_type,
        observable_value,
        root,
    )
    .fetch_optional(locked.tx().conn())
    .await?
    else {
        return Ok(Released::Nothing);
    };
    sqlx::query!(
        "DELETE FROM queue.action_roots WHERE action_id = $1 AND root_id = $2",
        id,
        root,
    )
    .execute(locked.tx().conn())
    .await?;
    let waited = sqlx::query_scalar!(
        r#"SELECT (EXISTS (SELECT FROM queue.action_roots WHERE action_id = $1)
                   OR asked_through_api) AS "waited!"
           FROM queue.actions WHERE id = $1"#,
        id,
    )
    .fetch_one(locked.tx().conn())
    .await?;
    if waited {
        return Ok(Released::Left(id));
    }
    cancel_in(locked.tx(), id, "no alert waits on it any more").await?;
    Ok(Released::Cancelled(id))
}

/// Something with a target, for `lock_target`.
trait Target {
    fn target(&self) -> (&str, &str);
}

impl Target for NewCheck<'_> {
    fn target(&self) -> (&str, &str) {
        (self.observable_type, self.observable_value)
    }
}

impl Target for NewCollection<'_> {
    fn target(&self) -> (&str, &str) {
        (self.observable_type, self.observable_value)
    }
}

/// Serializes requests for one handler's target until `tx` ends.
async fn lock_target(
    tx: &mut Tx<'_>,
    kind: ActionKind,
    handler: &str,
    new: &impl Target,
) -> Result<(), ActionError> {
    let (observable_type, value) = new.target();
    let key = format!("{kind}\u{1f}{handler}\u{1f}{observable_type}\u{1f}{value}");
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 7909))",
        key
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Makes the action one of `root`'s. Attaching it again changes nothing.
async fn attach(tx: &mut Tx<'_>, action: i64, root: Uuid) -> Result<(), ActionError> {
    sqlx::query!(
        "INSERT INTO queue.action_roots (action_id, root_id) VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
        action,
        root,
    )
    .execute(tx.conn())
    .await
    .map_err(|error| {
        let missing = error
            .as_database_error()
            .is_some_and(|error| error.is_foreign_key_violation());
        if missing {
            ActionError::Invalid(format!("no root {root}"))
        } else {
            error.into()
        }
    })?;
    Ok(())
}

/// The alerts an action is for, in the order they asked.
pub async fn roots_in(tx: &mut Tx<'_>, action: i64) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT root_id FROM queue.action_roots WHERE action_id = $1 ORDER BY created_at, root_id",
        action,
    )
    .fetch_all(tx.conn())
    .await?)
}

/// One pool process's identity on the actions' queue.
#[derive(Debug, Clone)]
pub struct ActionWorker {
    db: Db,
    name: String,
    lease: Duration,
    catalog: ActionCatalog,
}

/// Why the core ended an action at its claim without giving it to the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Finalized {
    Expired,
    Superseded,
}

impl ActionWorker {
    pub fn new(db: Db, name: impl Into<String>, lease: Duration, catalog: ActionCatalog) -> Self {
        ActionWorker {
            db,
            name: name.into(),
            lease,
            catalog,
        }
    }

    pub fn lease(&self) -> Duration {
        self.lease
    }

    /// Claims the action of `handlers` that has waited longest, after ending, without a try, each one it
    /// finds past its deadline or superseded. A handler paused for its vendor's rate limit has none
    /// claimed but those past their deadline, which end without a try (`pause_handler`). None when
    /// there's none to claim.
    pub async fn claim(
        &self,
        handlers: &[(ActionKind, String)],
    ) -> Result<Option<LeasedAction>, ActionError> {
        let kinds: Vec<String> = handlers
            .iter()
            .map(|(k, _)| k.as_str().to_owned())
            .collect();
        let names: Vec<String> = handlers.iter().map(|(_, n)| n.clone()).collect();
        // each action ended without a try takes the claim round again; a pool's handlers bound how many
        loop {
            let (kinds, names) = (&kinds, &names);
            let claimed = self
                .db
                .transaction(Isolation::ReadCommitted, |tx| {
                    Box::pin(async move { self.claim_one(tx, kinds, names).await })
                })
                .await?;
            match claimed {
                Claim::None => return Ok(None),
                Claim::Leased(action) => return Ok(Some(*action)),
                Claim::Finalized(id, why) => {
                    tracing::info!(action = id, ?why, "ended an action without a try");
                }
                Claim::NeedsFinalize(id) => {
                    if let Some(why) = self.finalize_due(id).await? {
                        tracing::info!(action = id, ?why, "ended an action without a try");
                    }
                }
            }
        }
    }

    async fn claim_one(
        &self,
        tx: &mut Tx<'_>,
        kinds: &[String],
        names: &[String],
    ) -> Result<Claim, ActionError> {
        let row = sqlx::query!(
            r#"SELECT a.id, a.kind::text AS "kind!", a.handler, a.observable_type, a.observable_value,
                      a.attempts, a.max_attempts, a.deadline_at, a.action, a.restore_key, a.context,
                      (a.deadline_at IS NOT NULL AND a.deadline_at <= now()) AS "expired!"
               FROM queue.actions a
               WHERE a.status <> 'COMPLETED' AND a.lease_owner IS NULL AND a.run_after <= now()
                 AND EXISTS (SELECT FROM unnest($1::text[], $2::text[]) h(k, n)
                             WHERE h.k = a.kind::text AND h.n = a.handler)
                 AND (a.deadline_at <= now()
                      OR NOT EXISTS (SELECT FROM queue.action_pauses p
                                     WHERE p.kind = a.kind AND p.handler = a.handler
                                       AND p.paused_until > now()))
               ORDER BY a.run_after, a.id
               FOR UPDATE SKIP LOCKED
               LIMIT 1"#,
            kinds,
            names,
        )
        .fetch_optional(tx.conn())
        .await?;
        let Some(row) = row else {
            return Ok(Claim::None);
        };
        let kind = ActionKind::parse(&row.kind)
            .ok_or_else(|| DbError::Decode(format!("action {}: kind {}", row.id, row.kind)))?;
        let needs_coverage_lock = row.observable_type == crate::remediation_coverage::COVERAGE_TYPE
            && matches!(kind, ActionKind::Remediation | ActionKind::RemediationCheck);
        if row.expired {
            if needs_coverage_lock {
                // Finalize in a follow-up transaction so coverage locks (delivery value /
                // analysis.roots) are taken before queue.actions FOR UPDATE.
                return Ok(Claim::NeedsFinalize(row.id));
            }
            expire(tx, row.id, kind).await?;
            return Ok(Claim::Finalized(row.id, Finalized::Expired));
        }
        if kind == ActionKind::RemediationCheck {
            let grace = self
                .catalog
                .get(kind, &row.handler)
                .map_or(43_200, |spec| spec.supersede_grace_seconds);
            if let Some(reason) = superseding_confirmation(
                tx,
                &row.observable_type,
                &row.observable_value,
                &row.handler,
                Duration::from_secs(u64::from(grace)),
            )
            .await?
            {
                if needs_coverage_lock {
                    return Ok(Claim::NeedsFinalize(row.id));
                }
                finish(tx, row.id, CheckResult::Superseded.as_str(), &reason).await?;
                return Ok(Claim::Finalized(row.id, Finalized::Superseded));
            }
        }
        sqlx::query!(
            "UPDATE queue.actions
             SET lease_owner = $2, lease_expires_at = now() + make_interval(secs => $3)
             WHERE id = $1",
            row.id,
            self.name,
            self.lease.as_secs_f64(),
        )
        .execute(tx.conn())
        .await?;
        let roots = roots_in(tx, row.id).await?;
        Ok(Claim::Leased(Box::new(LeasedAction {
            id: row.id,
            kind,
            handler: row.handler,
            observable_type: row.observable_type,
            observable_value: row.observable_value,
            attempts: u32::try_from(row.attempts).unwrap_or_default(),
            max_attempts: row.max_attempts.and_then(|m| u32::try_from(m).ok()),
            deadline: row.deadline_at,
            action: row.action.as_deref().and_then(RemediationAction::parse),
            restore_key: row.restore_key,
            context: row.context,
            roots,
            lease_seconds: self.lease.as_secs_f64(),
        })))
    }

    /// Claims a specific action by id when it is unleased, due, not completed, and hosted by one
    /// of `handlers` (PLAN.md 8.6). Returns `Ok(None)` when already claimed, completed, expired,
    /// superseded, paused, or not yet due, guarding against SQS duplicate delivery.
    pub async fn claim_by_id(
        &self,
        id: i64,
        handlers: &[(ActionKind, String)],
    ) -> Result<Option<LeasedAction>, ActionError> {
        let kinds: Vec<String> = handlers
            .iter()
            .map(|(k, _)| k.as_str().to_owned())
            .collect();
        let names: Vec<String> = handlers.iter().map(|(_, n)| n.clone()).collect();
        if kinds.is_empty() {
            return Ok(None);
        }
        let (kinds, names) = (&kinds, &names);
        // At most two rounds: if finalization finds a concurrent retry extended the deadline,
        // re-check once to lease it.
        for _ in 0..2 {
            let outcome = self
                .db
                .transaction(Isolation::ReadCommitted, |tx| {
                    Box::pin(async move { self.claim_one_by_id(tx, id, kinds, names).await })
                })
                .await?;
            match outcome {
                Claim::None => return Ok(None),
                Claim::Leased(action) => return Ok(Some(*action)),
                Claim::Finalized(id, why) => {
                    tracing::info!(action = id, ?why, "ended an action without a try");
                    return Ok(None);
                }
                Claim::NeedsFinalize(id) => {
                    if let Some(why) = self.finalize_due(id).await? {
                        tracing::info!(action = id, ?why, "ended an action without a try");
                        return Ok(None);
                    }
                }
            }
        }
        Ok(None)
    }

    async fn claim_one_by_id(
        &self,
        tx: &mut Tx<'_>,
        id: i64,
        kinds: &[String],
        names: &[String],
    ) -> Result<Claim, ActionError> {
        let row = sqlx::query!(
            r#"SELECT a.id, a.kind::text AS "kind!", a.handler, a.observable_type, a.observable_value,
                      a.attempts, a.max_attempts, a.deadline_at, a.action, a.restore_key, a.context,
                      (a.deadline_at IS NOT NULL AND a.deadline_at <= now()) AS "expired!"
               FROM queue.actions a
               WHERE a.id = $1 AND a.status <> 'COMPLETED' AND a.lease_owner IS NULL
                 AND a.run_after <= now()
                 AND EXISTS (SELECT FROM unnest($2::text[], $3::text[]) h(k, n)
                             WHERE h.k = a.kind::text AND h.n = a.handler)
                 AND (a.deadline_at <= now()
                      OR NOT EXISTS (SELECT FROM queue.action_pauses p
                                     WHERE p.kind = a.kind AND p.handler = a.handler
                                       AND p.paused_until > now()))
               -- FOR UPDATE (not SKIP LOCKED): wait for transient row locks such as
               -- SqsDispatcher stamping sqs_sent_at instead of dropping the SQS delivery.
               FOR UPDATE"#,
            id,
            kinds,
            names,
        )
        .fetch_optional(tx.conn())
        .await?;
        let Some(row) = row else {
            return Ok(Claim::None);
        };
        let kind = ActionKind::parse(&row.kind)
            .ok_or_else(|| DbError::Decode(format!("action {}: kind {}", row.id, row.kind)))?;
        let needs_coverage_lock = row.observable_type == crate::remediation_coverage::COVERAGE_TYPE
            && matches!(kind, ActionKind::Remediation | ActionKind::RemediationCheck);
        if row.expired {
            if needs_coverage_lock {
                return Ok(Claim::NeedsFinalize(row.id));
            }
            expire(tx, row.id, kind).await?;
            return Ok(Claim::Finalized(row.id, Finalized::Expired));
        }
        if kind == ActionKind::RemediationCheck {
            let grace = self
                .catalog
                .get(kind, &row.handler)
                .map_or(43_200, |spec| spec.supersede_grace_seconds);
            if let Some(reason) = superseding_confirmation(
                tx,
                &row.observable_type,
                &row.observable_value,
                &row.handler,
                Duration::from_secs(u64::from(grace)),
            )
            .await?
            {
                if needs_coverage_lock {
                    return Ok(Claim::NeedsFinalize(row.id));
                }
                finish(tx, row.id, CheckResult::Superseded.as_str(), &reason).await?;
                return Ok(Claim::Finalized(row.id, Finalized::Superseded));
            }
        }
        sqlx::query!(
            "UPDATE queue.actions
             SET lease_owner = $2, lease_expires_at = now() + make_interval(secs => $3)
             WHERE id = $1",
            row.id,
            self.name,
            self.lease.as_secs_f64(),
        )
        .execute(tx.conn())
        .await?;
        let roots = roots_in(tx, row.id).await?;
        Ok(Claim::Leased(Box::new(LeasedAction {
            id: row.id,
            kind,
            handler: row.handler,
            observable_type: row.observable_type,
            observable_value: row.observable_value,
            attempts: u32::try_from(row.attempts).unwrap_or_default(),
            max_attempts: row.max_attempts.and_then(|m| u32::try_from(m).ok()),
            deadline: row.deadline_at,
            action: row.action.as_deref().and_then(RemediationAction::parse),
            restore_key: row.restore_key,
            context: row.context,
            roots,
            lease_seconds: self.lease.as_secs_f64(),
        })))
    }

    /// Finalizes an expired or superseded `email_delivery` action in a dedicated transaction that
    /// locks coverage dependencies (delivery value / `analysis.roots`) before `queue.actions(id)`
    /// `FOR UPDATE`, re-checking uncompleted / unleased state and the expiry or supersede condition.
    async fn finalize_due(&self, id: i64) -> Result<Option<Finalized>, ActionError> {
        self.db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    prelock_action_in(tx, id).await?;
                    let row = sqlx::query!(
                        r#"SELECT id, kind::text AS "kind!", handler, observable_type,
                                  observable_value,
                                  (deadline_at IS NOT NULL AND deadline_at <= now()) AS "expired!"
                           FROM queue.actions
                           WHERE id = $1 AND status <> 'COMPLETED' AND lease_owner IS NULL
                           FOR UPDATE"#,
                        id,
                    )
                    .fetch_optional(tx.conn())
                    .await?;
                    let Some(row) = row else {
                        return Ok(None);
                    };
                    let kind = ActionKind::parse(&row.kind).ok_or_else(|| {
                        DbError::Decode(format!("action {}: kind {}", row.id, row.kind))
                    })?;
                    if row.expired {
                        expire(tx, row.id, kind).await?;
                        return Ok(Some(Finalized::Expired));
                    }
                    if kind == ActionKind::RemediationCheck {
                        let grace = self
                            .catalog
                            .get(kind, &row.handler)
                            .map_or(43_200, |spec| spec.supersede_grace_seconds);
                        if let Some(reason) = superseding_confirmation(
                            tx,
                            &row.observable_type,
                            &row.observable_value,
                            &row.handler,
                            Duration::from_secs(u64::from(grace)),
                        )
                        .await?
                        {
                            finish(tx, row.id, CheckResult::Superseded.as_str(), &reason).await?;
                            return Ok(Some(Finalized::Superseded));
                        }
                    }
                    Ok(None)
                })
            })
            .await
    }

    /// Renews the lease on an action the worker holds. True when someone cancelled it meanwhile, so the
    /// pool should stop and send no end.
    pub async fn renew(&self, id: i64) -> Result<bool, ActionError> {
        let renewed = sqlx::query_scalar!(
            "UPDATE queue.actions SET lease_expires_at = now() + make_interval(secs => $3)
             WHERE id = $1 AND lease_owner = $2
             RETURNING id",
            id,
            self.name,
            self.lease.as_secs_f64(),
        )
        .fetch_optional(self.db.pool())
        .await?;
        if renewed.is_some() {
            return Ok(false);
        }
        let status = sqlx::query_scalar!("SELECT status FROM queue.actions WHERE id = $1", id)
            .fetch_optional(self.db.pool())
            .await?;
        match status.as_deref() {
            Some(COMPLETED) => Ok(true),
            _ => Err(ActionError::LeaseLost(id)),
        }
    }

    /// The kind of an action the worker holds, and the alerts it's for.
    pub async fn owned(&self, id: i64) -> Result<(ActionKind, Vec<Uuid>), ActionError> {
        let kind = sqlx::query_scalar!(
            r#"SELECT kind::text AS "kind!" FROM queue.actions WHERE id = $1 AND lease_owner = $2"#,
            id,
            self.name,
        )
        .fetch_optional(self.db.pool())
        .await?
        .ok_or(ActionError::LeaseLost(id))?;
        let kind = ActionKind::parse(&kind)
            .ok_or_else(|| DbError::Decode(format!("action {id}: kind {kind}")))?;
        let roots = sqlx::query_scalar!(
            "SELECT root_id FROM queue.action_roots WHERE action_id = $1 ORDER BY created_at, root_id",
            id,
        )
        .fetch_all(self.db.pool())
        .await?;
        Ok((kind, roots))
    }

    /// `removal_covers` for a remediation the worker holds: whether its own handler's latest
    /// remediation of `observable_value`, of the action's own type, covers it. A remediator asks while
    /// it tries, with the key it resolved its own to.
    pub async fn removal_covers(
        &self,
        id: i64,
        observable_value: &str,
    ) -> Result<bool, ActionError> {
        let row = sqlx::query!(
            r#"SELECT kind::text AS "kind!", handler, observable_type FROM queue.actions
               WHERE id = $1 AND lease_owner = $2"#,
            id,
            self.name,
        )
        .fetch_optional(self.db.pool())
        .await?
        .ok_or(ActionError::LeaseLost(id))?;
        if row.kind != ActionKind::Remediation.as_str() {
            return Err(ActionError::Invalid(format!(
                "action {id} is a {}, and only a remediation asks what a removal covers",
                row.kind
            )));
        }
        if observable_value.is_empty() || observable_value.len() > 4096 {
            return Err(ActionError::Invalid(
                "a target's value is 1 to 4096 bytes".to_owned(),
            ));
        }
        Ok(removal_covers(
            self.db.pool(),
            &row.handler,
            &row.observable_type,
            observable_value,
        )
        .await?)
    }

    /// Ends a try of an action the worker holds, inside `tx`: records it, and either completes the action
    /// or sets when it's tried again, as ace3's workers decide. A collected file must already be in the
    /// bucket, held by the collection; the caller holds it for the alerts this returns.
    pub async fn end_in(
        &self,
        tx: &mut Tx<'_>,
        id: i64,
        end: &ActionEnd,
    ) -> Result<Vec<Uuid>, ActionError> {
        // Pre-lock coverage dependencies before locking queue.actions(id) FOR UPDATE, skipping
        // non-terminal ends (Delayed remediations, RateLimited probes, and Pending/TransientError
        // probes that will not exhaust max_attempts on this try) so hot-path polling takes no
        // root locks.
        if end_can_complete_coverage(end)
            && let Some(peek) = sqlx::query!(
                r#"SELECT kind::text AS "kind!", observable_type, observable_value,
                          attempts, error_streak, max_attempts
                   FROM queue.actions WHERE id = $1 AND lease_owner = $2"#,
                id,
                self.name,
            )
            .fetch_optional(tx.conn())
            .await?
            && peek.observable_type == crate::remediation_coverage::COVERAGE_TYPE
            && end_completes_coverage(
                end,
                Tries::of(peek.attempts, peek.error_streak, peek.max_attempts),
            )
        {
            let peek_kind = ActionKind::parse(&peek.kind)
                .ok_or_else(|| DbError::Decode(format!("action {id}: kind {}", peek.kind)))?;
            prelock_action_known_in(tx, id, peek_kind, &peek.observable_value).await?;
        }
        let row = sqlx::query!(
            r#"SELECT kind::text AS "kind!", handler, observable_type, observable_value, attempts,
                      error_streak, max_attempts
               FROM queue.actions WHERE id = $1 AND lease_owner = $2 FOR UPDATE"#,
            id,
            self.name,
        )
        .fetch_optional(tx.conn())
        .await?
        .ok_or(ActionError::LeaseLost(id))?;
        let kind = ActionKind::parse(&row.kind)
            .ok_or_else(|| DbError::Decode(format!("action {id}: kind {}", row.kind)))?;
        if end.kind() != kind {
            return Err(ActionError::Invalid(format!(
                "action {id} is a {kind}, and this is a {}'s end",
                end.kind()
            )));
        }
        let before = Tries::of(row.attempts, row.error_streak, row.max_attempts);
        let decided = conclude(tx, &self.catalog, id, kind, &row.handler, before, end).await?;
        // Non-terminal tries stay in NEW/IN_PROGRESS, which `apply_ace_row` and `apply_check`
        // treat identically without reading attempt details, so only COMPLETED changes coverage.
        if decided.as_ref().is_some_and(|d| d.status == COMPLETED) {
            crate::remediation_coverage::refresh_for_action_in(
                tx,
                id,
                kind,
                &row.observable_type,
                &row.observable_value,
            )
            .await?;
        }
        Ok(if decided.is_some_and(|d| d.file.is_some()) {
            roots_in(tx, id).await?
        } else {
            Vec::new()
        })
    }

    /// `end_in` in a transaction of its own, for an end with no file.
    pub async fn end(&self, id: i64, end: &ActionEnd) -> Result<(), ActionError> {
        self.db
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move { self.end_in(tx, id, end).await.map(|_| ()) })
            })
            .await
    }
}

/// Ends a try of action `id` inside `tx`, as `decide` says from the tries `before` it. A rate limit isn't
/// a try: the action goes back to the queue as it was and its handler pauses. The try's record, or None
/// for a rate limit.
async fn conclude(
    tx: &mut Tx<'_>,
    catalog: &ActionCatalog,
    id: i64,
    kind: ActionKind,
    handler: &str,
    before: Tries,
    end: &ActionEnd,
) -> Result<Option<Decided>, ActionError> {
    match decide(end, before, &catalog.retry(kind, handler))? {
        Decision::Tried(decided) => {
            record(tx, id, &decided).await?;
            if let ActionEnd::RemediationCheck {
                outcome: ProbeOutcome::TransientError { error, .. },
            } = end
            {
                // ace3's worker logs each error with its streak at WARN, and the give-up with it. Here the
                // give-up is an ERROR: a check that ends unconfirmed because its probe kept failing (a
                // broken credential, say) is what an operator needs to hear about
                if decided.status == COMPLETED {
                    tracing::error!(
                        action = id,
                        %handler,
                        error_streak = decided.error_streak,
                        max_attempts = before.max_attempts,
                        "the check's probe failed {} times in a row, giving up: the check ends ERROR: {error}",
                        decided.error_streak
                    );
                } else {
                    tracing::warn!(
                        action = id,
                        %handler,
                        error_streak = decided.error_streak,
                        max_attempts = before.max_attempts,
                        "the check's probe failed ({} in a row): {error}",
                        decided.error_streak
                    );
                }
            }
            Ok(Some(*decided))
        }
        Decision::RateLimited { pause, message } => {
            let message = message.as_deref().map(bounded);
            // the lease goes; the tries, the errors, the schedule and the end of the last try stay
            sqlx::query!(
                "UPDATE queue.actions
                 SET lease_owner = NULL, lease_expires_at = NULL, result_message = $2
                 WHERE id = $1",
                id,
                message.as_deref(),
            )
            .execute(tx.conn())
            .await?;
            pause_handler(tx, id, kind, handler, pause, message.as_deref()).await?;
            Ok(None)
        }
    }
}

/// Pauses `handler` for `pause`, for its vendor's rate limit, unless it's paused longer already.
///
/// ace3 pauses the worker threads of the one probe service that was refused, and a thread that took a row
/// waits out the pause holding it. Here the pause is the core's, a row of `queue.action_pauses` that the
/// claim reads, because a vendor's rate limit covers every call its handler makes, and a handler may run in
/// several pools, each of which would be refused alone. So no pool holds a lease through a pause, there's
/// no row to give back when a pool stops during one, and an action's deadline is checked by the clock when
/// the pause is over, at its claim, which ace3 needed 7c5e11b9 for. A handler's actions come due again at
/// the next lease request after the pause, as any action due later does (`queue.notify_action`).
async fn pause_handler(
    tx: &mut Tx<'_>,
    id: i64,
    kind: ActionKind,
    handler: &str,
    pause: Duration,
    message: Option<&str>,
) -> Result<(), ActionError> {
    let until = sqlx::query_scalar!(
        "INSERT INTO queue.action_pauses (kind, handler, paused_until)
         VALUES ($1::text::queue.action_kind, $2, now() + make_interval(secs => $3))
         ON CONFLICT (kind, handler) DO UPDATE SET paused_until = EXCLUDED.paused_until
             WHERE queue.action_pauses.paused_until < EXCLUDED.paused_until
         RETURNING paused_until",
        kind.as_str(),
        handler,
        pause.as_secs_f64(),
    )
    .fetch_optional(tx.conn())
    .await?;
    // every try in flight when the vendor began refusing is refused too: only one that moves the pause
    // out says so
    if let Some(until) = until {
        tracing::info!(
            action = id,
            %kind,
            %handler,
            pause_seconds = pause.as_secs_f64(),
            %until,
            "pausing {handler}'s tries for {:.0} seconds for its vendor's rate limit: {}",
            pause.as_secs_f64(),
            message.unwrap_or("(no message)")
        );
    }
    Ok(())
}

/// Writes a try's end, as `decide` made it, to the action's row and its history: ace3's
/// `persist_probe_outcome` and its workers' writes. The lease goes with it.
async fn record(tx: &mut Tx<'_>, id: i64, decided: &Decided) -> Result<(), ActionError> {
    let message = decided.message.as_deref().map(bounded);
    let last_error = decided.last_error.as_deref().map(bounded);
    let (sha256, size, name) = match &decided.file {
        Some(file) => (
            Some(file.sha256.to_hex()),
            Some(i64::try_from(file.size).unwrap_or(i64::MAX)),
            Some(file.name.clone()),
        ),
        None => (None, None, None),
    };
    sqlx::query!(
        "UPDATE queue.actions
             SET status = $2, result = $3, result_message = $4,
                 attempts = attempts + $12, error_streak = $13, updated_at = now(),
                 run_after = now() + make_interval(secs => $5),
                 lease_owner = NULL, lease_expires_at = NULL,
                 restore_key = CASE WHEN kind = 'remediation' THEN $6 ELSE restore_key END,
                 events = coalesce($7, events), last_error = coalesce($8, last_error),
                 file_sha256 = coalesce($9, file_sha256), file_size = coalesce($10, file_size),
                 file_name = coalesce($11, file_name)
             WHERE id = $1",
        id,
        decided.status,
        decided.result.as_deref(),
        message.as_deref(),
        delay_seconds(decided.retry_in),
        decided.restore_key.as_deref(),
        decided.events,
        last_error.as_deref(),
        sha256,
        size,
        name,
        i32::from(decided.counted),
        i32::try_from(decided.error_streak).unwrap_or(i32::MAX),
    )
    .execute(tx.conn())
    .await?;
    sqlx::query!(
        "INSERT INTO queue.action_attempts (action_id, status, result, message, resolved_target)
             VALUES ($1, $2, $3, $4, $5)",
        id,
        decided.status,
        decided.attempt_result,
        message.as_deref().unwrap_or_default(),
        decided.resolved_target.as_deref(),
    )
    .execute(tx.conn())
    .await?;
    if let Some(resolved) = &decided.resolved_target {
        tracing::info!(action = id, result = %decided.attempt_result, "acted on {resolved}");
    }
    Ok(())
}

/// Whether `handler`'s latest remediation of this target is a removal that is under way or found
/// nothing left to remove: ace3's `removal_covers` (aaeef15e). A remediator that resolves its key to
/// another target, an alias to the mailbox that owns it, leaves the message to that target's own
/// removal instead of acting twice. A removal that failed, errored or was cancelled leaves the message
/// where it was, and a restore put it back, so neither covers.
pub async fn removal_covers(
    executor: impl sqlx::PgExecutor<'_>,
    handler: &str,
    observable_type: &str,
    observable_value: &str,
) -> Result<bool, DbError> {
    let latest = sqlx::query!(
        "SELECT action, status, result FROM queue.actions
         WHERE kind = 'remediation' AND handler = $1 AND observable_type = $2
           AND observable_value = $3
         ORDER BY id DESC LIMIT 1",
        handler,
        observable_type,
        observable_value,
    )
    .fetch_optional(executor)
    .await?;
    Ok(latest.is_some_and(|row| {
        row.action.as_deref() == Some(RemediationAction::Remove.as_str())
            && (row.status != COMPLETED
                || matches!(row.result.as_deref(), Some("SUCCESS" | "NOT_FOUND")))
    }))
}

enum Claim {
    None,
    Leased(Box<LeasedAction>),
    Finalized(i64, Finalized),
    NeedsFinalize(i64),
}

/// Whether `end` could ever complete an action that affects persisted remediation coverage.
fn end_can_complete_coverage(end: &ActionEnd) -> bool {
    match end {
        ActionEnd::Remediation { result } => !result.status.in_progress(),
        ActionEnd::RemediationCheck { outcome } => {
            !matches!(outcome, ProbeOutcome::RateLimited { .. })
        }
        ActionEnd::FileCollection { .. } => false,
    }
}

/// Whether `end` transitions an action at `before` tries to `COMPLETED` in a way that affects
/// persisted remediation coverage.
fn end_completes_coverage(end: &ActionEnd, before: Tries) -> bool {
    match end {
        ActionEnd::Remediation { result } => !result.status.in_progress(),
        ActionEnd::RemediationCheck { outcome } => match outcome {
            ProbeOutcome::FoundEvents { .. }
            | ProbeOutcome::NotFound { .. }
            | ProbeOutcome::PermanentError { .. } => true,
            ProbeOutcome::Pending { .. } => before.reach(before.attempts.saturating_add(1)),
            ProbeOutcome::TransientError { .. } => {
                before.reach(before.error_streak.saturating_add(1))
            }
            ProbeOutcome::RateLimited { .. } => false,
        },
        ActionEnd::FileCollection { .. } => false,
    }
}

/// An action's tries before this one, as its row has them.
#[derive(Debug, Clone, Copy)]
struct Tries {
    /// The tries that counted: for a check, those its vendor answered.
    attempts: u32,
    /// A check's transient errors since its vendor last answered.
    error_streak: u32,
    max_attempts: Option<u32>,
}

impl Tries {
    fn of(attempts: i32, error_streak: i32, max_attempts: Option<i32>) -> Tries {
        Tries {
            attempts: u32::try_from(attempts).unwrap_or_default(),
            error_streak: u32::try_from(error_streak).unwrap_or_default(),
            max_attempts: max_attempts.and_then(|m| u32::try_from(m).ok()),
        }
    }

    /// Whether `n` reaches the most allowed.
    fn reach(&self, n: u32) -> bool {
        self.max_attempts.is_some_and(|max| n >= max)
    }
}

/// What a try's end does.
#[derive(Debug, PartialEq)]
enum Decision {
    Tried(Box<Decided>),
    /// The vendor's rate limit, which is no try: the action goes back as it was, and its handler pauses.
    RateLimited {
        pause: Duration,
        message: Option<String>,
    },
}

/// What a try's end does to its action's row.
#[derive(Debug, PartialEq)]
struct Decided {
    status: &'static str,
    result: Option<String>,
    /// The attempt row's result, which a check still pending has too.
    attempt_result: String,
    message: Option<String>,
    retry_in: Duration,
    restore_key: Option<String>,
    /// What a remediator acted on in place of the key (ace3's `resolved_target`).
    resolved_target: Option<String>,
    events: Option<Value>,
    last_error: Option<String>,
    file: Option<CollectedFile>,
    /// Whether the try counts in `attempts`: every try but a check's transient error.
    counted: bool,
    /// The check's transient errors in a row after this try.
    error_streak: u32,
}

/// ace3's rules for a try's end: `RemediationWorker.remediate`, `persist_probe_outcome` and
/// `FileCollectionWorker.collect`, from the tries `before` it.
fn decide(end: &ActionEnd, before: Tries, retry: &Retry) -> Result<Decision, ActionError> {
    let tried = before.attempts.saturating_add(1);
    let exhausted = before.reach(tried);
    let blank = |status: &'static str, result: &str| Decided {
        status,
        result: Some(result.to_owned()),
        attempt_result: result.to_owned(),
        message: None,
        retry_in: Duration::ZERO,
        restore_key: None,
        resolved_target: None,
        events: None,
        last_error: None,
        file: None,
        counted: true,
        error_streak: 0,
    };
    Ok(Decision::Tried(Box::new(match end {
        ActionEnd::Remediation { result } => {
            // ace3 retries a delayed remediation every delay_time_seconds, however often
            let status = if result.status.in_progress() {
                IN_PROGRESS
            } else {
                COMPLETED
            };
            Decided {
                message: result.message.clone(),
                retry_in: retry.delay(0),
                restore_key: result.restore_key.clone(),
                resolved_target: result
                    .resolved_target
                    .as_deref()
                    .filter(|t| !t.is_empty())
                    .map(bounded),
                ..blank(status, result.status.as_str())
            }
        }
        ActionEnd::RemediationCheck { outcome } => match outcome {
            ProbeOutcome::FoundEvents { events, message } => {
                if events.len() > ace_sdk::actions::MAX_EVENTS {
                    return Err(ActionError::Invalid(format!(
                        "a confirmation records at most {} events",
                        ace_sdk::actions::MAX_EVENTS
                    )));
                }
                Decided {
                    message: message.clone(),
                    events: Some(serde_json::to_value(events).map_err(|e| {
                        ActionError::Invalid(format!("the events don't encode: {e}"))
                    })?),
                    ..blank(COMPLETED, CheckResult::Confirmed.as_str())
                }
            }
            ProbeOutcome::NotFound { message } => Decided {
                message: message.clone(),
                ..blank(COMPLETED, CheckResult::NotFound.as_str())
            },
            ProbeOutcome::Pending { .. } if exhausted => Decided {
                // ace3: we gave up waiting, the events never appeared
                message: Some(format!("retries exhausted after {tried} attempts")),
                attempt_result: "PENDING".to_owned(),
                ..blank(COMPLETED, CheckResult::Expired.as_str())
            },
            ProbeOutcome::Pending { message } => Decided {
                result: None,
                attempt_result: "PENDING".to_owned(),
                message: message.clone(),
                retry_in: retry.delay(tried),
                ..blank(NEW, "PENDING")
            },
            ProbeOutcome::PermanentError { error, message } => Decided {
                message: message.clone(),
                last_error: Some(error.clone()),
                ..blank(COMPLETED, CheckResult::Error.as_str())
            },
            // the vendor didn't answer: no try, and the errors in a row back off on their own, from the
            // initial delay, wherever the check's backoff stood (ace3 29d57ba6, as a41de74b left it)
            ProbeOutcome::TransientError { error, message } => {
                let streak = before.error_streak.saturating_add(1);
                let failed = Decided {
                    last_error: Some(error.clone()),
                    counted: false,
                    error_streak: streak,
                    ..blank(COMPLETED, CheckResult::Error.as_str())
                };
                if before.reach(streak) {
                    Decided {
                        message: Some(format!("{streak} transient errors in a row")),
                        ..failed
                    }
                } else {
                    Decided {
                        status: NEW,
                        result: None,
                        message: message.clone(),
                        retry_in: retry.delay(before.error_streak),
                        ..failed
                    }
                }
            }
            ProbeOutcome::RateLimited { seconds, message } => {
                if !(seconds.is_finite() && *seconds > 0.0) {
                    return Err(ActionError::Invalid(format!(
                        "a rate limit's pause is a number of seconds more than 0, not {seconds}"
                    )));
                }
                return Ok(Decision::RateLimited {
                    pause: Duration::from_secs_f64(seconds.min(MAX_RATE_LIMIT_PAUSE.as_secs_f64())),
                    message: message.clone(),
                });
            }
        },
        ActionEnd::FileCollection {
            status,
            message,
            file,
        } => {
            if file.is_some() && *status != CollectorStatus::Success {
                return Err(ActionError::Invalid(
                    "only a successful collection carries a file".to_owned(),
                ));
            }
            if let Some(file) = file
                && !is_file_name(&file.name)
            {
                return Err(ActionError::Invalid(format!(
                    "{:?} isn't a plain file name of at most 255 bytes",
                    file.name
                )));
            }
            let completes = status.is_final() || exhausted;
            Decided {
                message: message.clone(),
                retry_in: retry.delay(tried),
                file: file.clone(),
                ..blank(
                    if completes { COMPLETED } else { IN_PROGRESS },
                    status.as_str(),
                )
            }
        }
    })))
}

/// A collected file's name: one plain name, at most 255 bytes.
pub fn is_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
}

/// Completes an action without a try, with `result` and `message` and an attempt row saying so.
async fn finish(tx: &mut Tx<'_>, id: i64, result: &str, message: &str) -> Result<(), ActionError> {
    let message = bounded(message);
    let updated = sqlx::query!(
        r#"UPDATE queue.actions
           SET status = 'COMPLETED', result = $2, result_message = $3, updated_at = now(),
               lease_owner = NULL, lease_expires_at = NULL
           WHERE id = $1
           RETURNING kind::text AS "kind!", observable_type, observable_value"#,
        id,
        result,
        message,
    )
    .fetch_one(tx.conn())
    .await?;
    sqlx::query!(
        "INSERT INTO queue.action_attempts (action_id, status, result, message)
         VALUES ($1, 'COMPLETED', $2, $3)",
        id,
        result,
        message,
    )
    .execute(tx.conn())
    .await?;
    let kind = ActionKind::parse(&updated.kind)
        .ok_or_else(|| DbError::Decode(format!("action {id}: kind {}", updated.kind)))?;
    crate::remediation_coverage::refresh_for_action_in(
        tx,
        id,
        kind,
        &updated.observable_type,
        &updated.observable_value,
    )
    .await?;
    Ok(())
}

/// Ends an action whose deadline passed: a check `EXPIRED`, as ace3's `finalize_expired`; a collection
/// `FAILED`, as ace3's `give_up` does since its `7abf0618` (before that ace3 left it pending and
/// stopped handing it out).
async fn expire(tx: &mut Tx<'_>, id: i64, kind: ActionKind) -> Result<(), ActionError> {
    match kind {
        ActionKind::RemediationCheck => {
            finish(tx, id, CheckResult::Expired.as_str(), "its deadline passed").await
        }
        ActionKind::FileCollection => {
            finish(
                tx,
                id,
                CollectorStatus::Failed.as_str(),
                "its collection time ran out",
            )
            .await
        }
        ActionKind::Remediation => {
            finish(
                tx,
                id,
                RemediatorStatus::Failed.as_str(),
                "its deadline passed",
            )
            .await
        }
    }
}

/// ace3's `find_superseding_confirmation`: why a check's target needs no more asking, if it doesn't. A
/// sibling probe's confirmation of the same target, for any alert, older than `grace`; or ACE's own latest
/// successful remediation of it, older than `grace`, when that was a removal (a restore after it puts the
/// target back).
async fn superseding_confirmation(
    tx: &mut Tx<'_>,
    observable_type: &str,
    value: &str,
    probe: &str,
    grace: Duration,
) -> Result<Option<String>, ActionError> {
    let sibling = sqlx::query!(
        "SELECT handler, updated_at FROM queue.actions
         WHERE kind = 'remediation_check' AND handler <> $3 AND observable_type = $1
           AND observable_value = $2 AND result = 'CONFIRMED'
           AND updated_at <= now() - make_interval(secs => $4)
         ORDER BY id DESC LIMIT 1",
        observable_type,
        value,
        probe,
        grace.as_secs_f64(),
    )
    .fetch_optional(tx.conn())
    .await?;
    if let Some(sibling) = sibling {
        return Ok(Some(probe_supersede_reason(
            &sibling.handler,
            sibling.updated_at,
        )));
    }
    let latest = sqlx::query!(
        "SELECT id, action, updated_at FROM queue.actions
         WHERE kind = 'remediation' AND observable_type = $1 AND observable_value = $2
           AND status = 'COMPLETED' AND result = 'SUCCESS'
           AND coalesce(updated_at, created_at) <= now() - make_interval(secs => $3)
         ORDER BY id DESC LIMIT 1",
        observable_type,
        value,
        grace.as_secs_f64(),
    )
    .fetch_optional(tx.conn())
    .await?;
    Ok(latest
        .filter(|latest| latest.action.as_deref() == Some("remove"))
        .map(|latest| ace_supersede_reason(latest.id, latest.updated_at)))
}

const PROBE_SUPERSEDE_PREFIX: &str = "probe ";
const PROBE_SUPERSEDE_INFIX: &str = " confirmed remediation at ";
const ACE_SUPERSEDE_PREFIX: &str = "ACE remediation id=";

fn time_text(time: Option<DateTime<Utc>>) -> String {
    time.map_or_else(|| "None".to_owned(), |t| t.to_rfc3339())
}

/// ace3's `probe_supersede_reason`, which a superseded check's message holds.
pub fn probe_supersede_reason(probe: &str, confirmed_at: Option<DateTime<Utc>>) -> String {
    format!(
        "{PROBE_SUPERSEDE_PREFIX}{probe}{PROBE_SUPERSEDE_INFIX}{}",
        time_text(confirmed_at)
    )
}

/// ace3's `ace_supersede_reason`.
pub fn ace_supersede_reason(remediation: i64, succeeded_at: Option<DateTime<Utc>>) -> String {
    format!(
        "{ACE_SUPERSEDE_PREFIX}{remediation} (remove) succeeded at {}",
        time_text(succeeded_at)
    )
}

/// ace3's `superseding_source_from_reason`: who confirmed a superseded check's target, the sibling probe's
/// name or `ACE`, from its message.
pub fn superseding_source(reason: Option<&str>) -> Option<String> {
    let reason = reason?;
    if reason.starts_with(ACE_SUPERSEDE_PREFIX) {
        return Some("ACE".to_owned());
    }
    let rest = reason.strip_prefix(PROBE_SUPERSEDE_PREFIX)?;
    let (probe, _) = rest.split_once(PROBE_SUPERSEDE_INFIX)?;
    (!probe.is_empty()).then(|| probe.to_owned())
}

/// Stops an action that hasn't completed: it completes `CANCELLED` and a pool trying it learns at its next
/// renewal. False when it's missing or completed. `message` is its attempt row's, as ace3's remediation
/// writes `cancelled by <name>`.
pub async fn cancel_in(tx: &mut Tx<'_>, id: i64, message: &str) -> Result<bool, DbError> {
    prelock_action_in(tx, id).await?;
    let Some(cancelled) = sqlx::query!(
        r#"UPDATE queue.actions
           SET status = 'COMPLETED', result = 'CANCELLED', updated_at = now(),
               lease_owner = NULL, lease_expires_at = NULL
           WHERE id = $1 AND status <> 'COMPLETED'
           RETURNING kind::text AS "kind!", observable_type, observable_value"#,
        id,
    )
    .fetch_optional(tx.conn())
    .await?
    else {
        return Ok(false);
    };
    sqlx::query!(
        "INSERT INTO queue.action_attempts (action_id, status, result, message)
         VALUES ($1, 'COMPLETED', 'CANCELLED', $2)",
        id,
        bounded(message),
    )
    .execute(tx.conn())
    .await?;
    let kind = ActionKind::parse(&cancelled.kind)
        .ok_or_else(|| DbError::Decode(format!("action {id}: kind {}", cancelled.kind)))?;
    crate::remediation_coverage::refresh_for_action_in(
        tx,
        id,
        kind,
        &cancelled.observable_type,
        &cancelled.observable_value,
    )
    .await?;
    Ok(true)
}

/// Queues an action again. A remediation is queued as it was, only once it completed, as ace3's
/// `retry_remediation`; a file collection starts over with no tries counted whatever its state, as ace3's
/// `retry_file_collection`, and gets its time limit again, and so does a check, with no errors in a row.
/// False when it's missing, or a remediation that hasn't completed.
pub async fn retry_in(tx: &mut Tx<'_>, catalog: &ActionCatalog, id: i64) -> Result<bool, DbError> {
    prelock_action_in(tx, id).await?;
    let Some(row) = sqlx::query!(
        r#"SELECT kind::text AS "kind!", handler, status, observable_type, observable_value
           FROM queue.actions WHERE id = $1 FOR UPDATE"#,
        id,
    )
    .fetch_optional(tx.conn())
    .await?
    else {
        return Ok(false);
    };
    let kind = ActionKind::parse(&row.kind)
        .ok_or_else(|| DbError::Decode(format!("action {id}: kind {}", row.kind)))?;
    match kind {
        ActionKind::Remediation => {
            if row.status != COMPLETED {
                return Ok(false);
            }
            // ace3 clears update_time, and its history takes no row for a retry
            sqlx::query!(
                "UPDATE queue.actions
                 SET status = 'NEW', result = NULL, updated_at = NULL, run_after = now(),
                     lease_owner = NULL, lease_expires_at = NULL
                 WHERE id = $1",
                id,
            )
            .execute(tx.conn())
            .await?;
        }
        ActionKind::FileCollection | ActionKind::RemediationCheck => {
            let deadline = catalog.retry(kind, &row.handler).deadline_seconds;
            sqlx::query!(
                "UPDATE queue.actions
                 SET status = 'NEW', result = NULL, result_message = NULL, attempts = 0,
                     error_streak = 0, updated_at = now(), run_after = now(), lease_owner = NULL, lease_expires_at = NULL,
                     deadline_at = now() + make_interval(secs => $2)
                 WHERE id = $1",
                id,
                deadline.map(seconds),
            )
            .execute(tx.conn())
            .await?;
        }
    }
    crate::remediation_coverage::refresh_for_action_in(
        tx,
        id,
        kind,
        &row.observable_type,
        &row.observable_value,
    )
    .await?;
    Ok(true)
}

/// Deletes an action, its tries and which alerts it was for, and lets go of its own hold on a collected
/// file, which its alerts keep. Returns its kind and file, or None when it's missing.
pub async fn delete_in(
    tx: &mut Tx<'_>,
    id: i64,
) -> Result<Option<(ActionKind, Option<Sha256>)>, crate::bucket::BucketError> {
    prelock_action_in(tx, id).await?;
    let Some(row) = sqlx::query!(
        r#"SELECT kind::text AS "kind!", file_sha256, observable_type, observable_value
           FROM queue.actions WHERE id = $1 FOR UPDATE"#,
        id,
    )
    .fetch_optional(tx.conn())
    .await?
    else {
        return Ok(None);
    };
    let kind = ActionKind::parse(&row.kind)
        .ok_or_else(|| DbError::Decode(format!("action {id}: kind {}", row.kind)))?;
    // Capture attached roots before DELETE cascades `queue.action_roots`.
    let check_roots = if kind == ActionKind::RemediationCheck
        && row.observable_type == crate::remediation_coverage::COVERAGE_TYPE
    {
        roots_in(tx, id).await?
    } else {
        Vec::new()
    };
    sqlx::query!("DELETE FROM queue.actions WHERE id = $1", id)
        .execute(tx.conn())
        .await?;
    if row.observable_type == crate::remediation_coverage::COVERAGE_TYPE {
        match kind {
            ActionKind::Remediation => {
                crate::remediation_coverage::refresh_for_delivery_value_in(
                    tx,
                    &row.observable_value,
                )
                .await?;
            }
            ActionKind::RemediationCheck => {
                crate::remediation_coverage::refresh_roots_in(tx, &check_roots).await?;
            }
            ActionKind::FileCollection => {}
        }
    }
    let file = match row.file_sha256 {
        Some(hex) => Some(
            hex.parse::<Sha256>()
                .map_err(|e| DbError::Decode(format!("action {id}: {e}")))?,
        ),
        None => None,
    };
    if let Some(sha256) = &file {
        crate::bucket::release_in(tx, crate::bucket::ALERT_FILES, sha256, &collection_hold(id))
            .await?;
    }
    Ok(Some((kind, file)))
}

/// The hold a collection keeps on its file.
pub fn collection_hold(id: i64) -> crate::bucket::Hold {
    crate::bucket::Hold::new(COLLECTION_HOLD, id.to_string())
}

/// A collection whose file a prune let go of.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PrunedCollection {
    pub id: i64,
    pub sha256: String,
    pub completed_at: Option<DateTime<Utc>>,
}

/// Lets go of the files of up to `PRUNE_BATCH` collections that completed more than `retention` ago, ace3's
/// `prune_unattached_files`: the rows stay, as the record of who collected what from which host, and only
/// the alerts that asked for a file keep it after this.
pub async fn prune_collections_in(
    tx: &mut Tx<'_>,
    retention: Duration,
) -> Result<Vec<PrunedCollection>, crate::bucket::BucketError> {
    let rows = sqlx::query!(
        r#"SELECT a.id, a.file_sha256 AS "file_sha256!", a.updated_at
           FROM queue.actions a
           JOIN store.holds h ON h.pool = 'alert_files' AND h.sha256 = a.file_sha256
                             AND h.holder_kind = 'file_collection' AND h.holder_id = a.id::text
           WHERE a.kind = 'file_collection' AND a.status = 'COMPLETED'
             AND a.updated_at < now() - make_interval(secs => $1)
           ORDER BY a.id
           LIMIT $2
           FOR UPDATE OF a"#,
        retention.as_secs_f64(),
        PRUNE_BATCH,
    )
    .fetch_all(tx.conn())
    .await?;
    let mut pruned = Vec::new();
    for row in rows {
        let sha256 = row
            .file_sha256
            .parse::<Sha256>()
            .map_err(|e| DbError::Decode(format!("action {}: {e}", row.id)))?;
        crate::bucket::release_in(
            tx,
            crate::bucket::ALERT_FILES,
            &sha256,
            &collection_hold(row.id),
        )
        .await?;
        pruned.push(PrunedCollection {
            id: row.id,
            sha256: row.file_sha256,
            completed_at: row.updated_at,
        });
    }
    Ok(pruned)
}

/// Takes back actions whose pool stopped renewing their lease, to be tried again now, as ace3's collectors
/// hand out a row whose lock timed out. The try that was running isn't counted. Returns how many.
pub async fn reap_actions(db: &Db) -> Result<u64, DbError> {
    let reaped = sqlx::query!(
        "UPDATE queue.actions
         SET lease_owner = NULL, lease_expires_at = NULL, run_after = now(),
             last_error = 'its pool stopped renewing its lease'
         WHERE lease_owner IS NOT NULL AND lease_expires_at < now()",
    )
    .execute(db.pool())
    .await?
    .rows_affected();
    if reaped > 0 {
        tracing::warn!(reaped, "took back actions whose pool stopped renewing them");
    }
    Ok(reaped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_sdk::actions::{RemediationEvent, RemediatorResult};

    /// The end of a try after `attempts` tries and `error_streak` errors in a row, of at most `max`.
    fn decided(end: &ActionEnd, attempts: u32, error_streak: u32, max: u32) -> Decided {
        let before = Tries {
            attempts,
            error_streak,
            max_attempts: Some(max),
        };
        match decide(end, before, &Retry::FILE_COLLECTION).expect("decides") {
            Decision::Tried(decided) => *decided,
            other => panic!("not a try: {other:?}"),
        }
    }

    #[test]
    fn a_remediation_runs_again_only_when_delayed() {
        let delayed = decided(
            &ActionEnd::Remediation {
                result: RemediatorResult::new(RemediatorStatus::Delayed, "later"),
            },
            2,
            0,
            10,
        );
        assert_eq!(
            (delayed.status, delayed.result.as_deref()),
            (IN_PROGRESS, Some("DELAYED"))
        );
        assert_eq!(delayed.retry_in, Duration::from_secs(60));
        let error = decided(
            &ActionEnd::Remediation {
                result: RemediatorResult::new(RemediatorStatus::Error, "boom"),
            },
            0,
            0,
            10,
        );
        assert_eq!(error.status, COMPLETED);
    }

    #[test]
    fn a_check_ends_as_ace3s_persist_probe_outcome_says() {
        let pending = ActionEnd::RemediationCheck {
            outcome: ProbeOutcome::Pending { message: None },
        };
        let first = decided(&pending, 0, 0, 24);
        assert_eq!((first.status, first.result), (NEW, None));
        assert_eq!(first.attempt_result, "PENDING");
        assert_eq!(first.retry_in, Duration::from_secs(120));
        let last = decided(&pending, 23, 0, 24);
        assert_eq!(
            (last.status, last.result.as_deref()),
            (COMPLETED, Some("EXPIRED"))
        );
        assert_eq!(
            last.message.as_deref(),
            Some("retries exhausted after 24 attempts")
        );
        let transient = ActionEnd::RemediationCheck {
            outcome: ProbeOutcome::TransientError {
                error: "503".to_owned(),
                message: None,
            },
        };
        // ace3 29d57ba6: an error isn't a try, and backs off from the initial delay on its own
        let error = decided(&transient, 5, 0, 24);
        assert_eq!(
            (
                error.status,
                error.counted,
                error.error_streak,
                error.retry_in
            ),
            (NEW, false, 1, Duration::from_secs(60))
        );
        let again = decided(&transient, 5, 2, 24);
        assert_eq!(
            (again.counted, again.error_streak, again.retry_in),
            (false, 3, Duration::from_secs(240))
        );
        let given_up = decided(&transient, 5, 23, 24);
        assert_eq!(
            (
                given_up.status,
                given_up.result.as_deref(),
                given_up.counted
            ),
            (COMPLETED, Some("ERROR"), false)
        );
        assert_eq!(
            given_up.message.as_deref(),
            Some("24 transient errors in a row")
        );
        // an answer counts, and ends the streak
        let answered = decided(&pending, 5, 7, 24);
        assert_eq!(
            (answered.counted, answered.error_streak, answered.retry_in),
            (true, 0, Duration::from_secs(3600))
        );
        let found = ActionEnd::RemediationCheck {
            outcome: ProbeOutcome::FoundEvents {
                events: vec![RemediationEvent {
                    source: "Vendor".to_owned(),
                    event_type: "moved".to_owned(),
                    timestamp: Utc::now(),
                    description: "moved to junk".to_owned(),
                    event_time: None,
                    actor: None,
                    target: None,
                    folder: None,
                    portal_url: None,
                    metadata: serde_json::Map::new(),
                }],
                message: None,
            },
        };
        let confirmed = decided(&found, 0, 0, 24);
        assert_eq!(confirmed.result.as_deref(), Some("CONFIRMED"));
        assert!(confirmed.events.is_some());
    }

    #[test]
    fn a_collection_completes_when_final_or_out_of_tries() {
        let offline = ActionEnd::FileCollection {
            status: CollectorStatus::HostOffline,
            message: None,
            file: None,
        };
        let again = decided(&offline, 0, 0, 10);
        assert_eq!(
            (again.status, again.result.as_deref()),
            (IN_PROGRESS, Some("HOST_OFFLINE"))
        );
        assert_eq!(again.retry_in, Duration::from_secs(120));
        assert_eq!(decided(&offline, 9, 0, 10).status, COMPLETED);
        let file = CollectedFile {
            sha256: Sha256([1; 32]),
            size: 3,
            name: "../x".to_owned(),
        };
        let bad_name = ActionEnd::FileCollection {
            status: CollectorStatus::Success,
            message: None,
            file: Some(file.clone()),
        };
        let first = Tries {
            attempts: 0,
            error_streak: 0,
            max_attempts: Some(10),
        };
        assert!(decide(&bad_name, first, &Retry::FILE_COLLECTION).is_err());
        let not_success = ActionEnd::FileCollection {
            status: CollectorStatus::Error,
            message: None,
            file: Some(CollectedFile {
                name: "x.bin".to_owned(),
                ..file
            }),
        };
        assert!(decide(&not_success, first, &Retry::FILE_COLLECTION).is_err());
    }

    /// ace3 bd7e0c0f: a rate limit is no try, and its pause is at most 240 seconds.
    #[test]
    fn a_rate_limit_is_a_pause_of_at_most_240_seconds() {
        let before = Tries {
            attempts: 3,
            error_streak: 1,
            max_attempts: Some(24),
        };
        let limited = |seconds: f64| {
            decide(
                &ActionEnd::RemediationCheck {
                    outcome: ProbeOutcome::RateLimited {
                        seconds,
                        message: Some("429".to_owned()),
                    },
                },
                before,
                &Retry::REMEDIATION_CHECK,
            )
        };
        assert_eq!(
            limited(30.5).expect("decides"),
            Decision::RateLimited {
                pause: Duration::from_secs_f64(30.5),
                message: Some("429".to_owned())
            }
        );
        assert_eq!(
            limited(1e12).expect("decides"),
            Decision::RateLimited {
                pause: Duration::from_secs(240),
                message: Some("429".to_owned())
            }
        );
        for refused in [0.0, -1.0, f64::NAN] {
            assert!(limited(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_supersede_reason_names_its_source() {
        let now = Some(Utc::now());
        assert_eq!(
            superseding_source(Some(&probe_supersede_reason("mail_vendor", now))),
            Some("mail_vendor".to_owned())
        );
        assert_eq!(
            superseding_source(Some(&ace_supersede_reason(5, None))),
            Some("ACE".to_owned())
        );
        assert_eq!(superseding_source(Some("something else")), None);
        assert_eq!(superseding_source(None), None);
    }

    #[test]
    fn end_completes_coverage_matches_decide_completion() {
        let tries_cases = [
            Tries {
                attempts: 0,
                error_streak: 0,
                max_attempts: Some(3),
            },
            Tries {
                attempts: 1,
                error_streak: 0,
                max_attempts: Some(3),
            },
            Tries {
                attempts: 2,
                error_streak: 0,
                max_attempts: Some(3),
            },
            Tries {
                attempts: 3,
                error_streak: 0,
                max_attempts: Some(3),
            },
            Tries {
                attempts: 0,
                error_streak: 1,
                max_attempts: Some(3),
            },
            Tries {
                attempts: 0,
                error_streak: 2,
                max_attempts: Some(3),
            },
            Tries {
                attempts: 0,
                error_streak: 3,
                max_attempts: Some(3),
            },
            Tries {
                attempts: 5,
                error_streak: 2,
                max_attempts: Some(3),
            },
            Tries {
                attempts: 0,
                error_streak: 0,
                max_attempts: Some(1),
            },
            Tries {
                attempts: 0,
                error_streak: 0,
                max_attempts: None,
            },
            Tries {
                attempts: 100,
                error_streak: 100,
                max_attempts: None,
            },
        ];

        for &status in RemediatorStatus::ALL {
            let end = ActionEnd::Remediation {
                result: RemediatorResult::new(status, "msg"),
            };
            for before in tries_cases {
                let expected = matches!(
                    decide(&end, before, &Retry::REMEDIATION),
                    Ok(Decision::Tried(d)) if d.status == COMPLETED
                );
                assert_eq!(
                    end_completes_coverage(&end, before),
                    expected,
                    "remediation parity mismatch for {status:?} with {before:?}"
                );
            }
        }

        let probe_outcomes = [
            ProbeOutcome::FoundEvents {
                events: vec![RemediationEvent {
                    source: "Vendor".to_owned(),
                    event_type: "removed".to_owned(),
                    timestamp: Utc::now(),
                    description: "removed".to_owned(),
                    event_time: None,
                    actor: None,
                    target: None,
                    folder: None,
                    portal_url: None,
                    metadata: serde_json::Map::new(),
                }],
                message: None,
            },
            ProbeOutcome::NotFound { message: None },
            ProbeOutcome::PermanentError {
                error: "400".to_owned(),
                message: None,
            },
            ProbeOutcome::Pending { message: None },
            ProbeOutcome::TransientError {
                error: "503".to_owned(),
                message: None,
            },
            ProbeOutcome::RateLimited {
                seconds: 30.0,
                message: Some("429".to_owned()),
            },
        ];
        for outcome in &probe_outcomes {
            let end = ActionEnd::RemediationCheck {
                outcome: outcome.clone(),
            };
            for before in tries_cases {
                let expected = matches!(
                    decide(&end, before, &Retry::REMEDIATION_CHECK),
                    Ok(Decision::Tried(d)) if d.status == COMPLETED
                );
                assert_eq!(
                    end_completes_coverage(&end, before),
                    expected,
                    "remediation check parity mismatch for {outcome:?} with {before:?}"
                );
                if matches!(outcome, ProbeOutcome::RateLimited { .. }) {
                    assert!(!end_completes_coverage(&end, before));
                }
            }
        }

        // Pin the concrete exhaustion boundaries for Pending and TransientError.
        let pending = ActionEnd::RemediationCheck {
            outcome: ProbeOutcome::Pending { message: None },
        };
        let transient = ActionEnd::RemediationCheck {
            outcome: ProbeOutcome::TransientError {
                error: "503".to_owned(),
                message: None,
            },
        };
        assert!(!end_completes_coverage(
            &pending,
            Tries {
                attempts: 1,
                error_streak: 2,
                max_attempts: Some(3),
            }
        ));
        assert!(end_completes_coverage(
            &pending,
            Tries {
                attempts: 2,
                error_streak: 0,
                max_attempts: Some(3),
            }
        ));
        assert!(!end_completes_coverage(
            &pending,
            Tries {
                attempts: 99,
                error_streak: 99,
                max_attempts: None,
            }
        ));
        assert!(!end_completes_coverage(
            &transient,
            Tries {
                attempts: 2,
                error_streak: 1,
                max_attempts: Some(3),
            }
        ));
        assert!(end_completes_coverage(
            &transient,
            Tries {
                attempts: 0,
                error_streak: 2,
                max_attempts: Some(3),
            }
        ));
        assert!(!end_completes_coverage(
            &transient,
            Tries {
                attempts: 99,
                error_streak: 99,
                max_attempts: None,
            }
        ));

        for &status in CollectorStatus::ALL {
            let end = ActionEnd::FileCollection {
                status,
                message: None,
                file: None,
            };
            for before in tries_cases {
                assert!(
                    !end_completes_coverage(&end, before),
                    "file collection must never complete coverage ({status:?}, {before:?})"
                );
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn record_outcome_unrefreshed_rejects_a_mismatched_locked_root_without_writing() {
        static TEST_PROBE: ActionSpec = ActionSpec::new(
            ActionKind::RemediationCheck,
            "test_probe",
            "Test probe",
            "Checks remediation state in tests.",
            "fqdn",
        );

        let test_db = crate::testing::TestDb::new().await;
        let db = test_db.db();
        let catalog = ActionCatalog::new(&[&TEST_PROBE]).expect("catalog");
        let root_a_row = crate::tree::NewRoot::new("analysis");
        let root_b_row = crate::tree::NewRoot::new("analysis");
        let root_a = root_a_row.id;
        let root_b = root_b_row.id;
        let mut tx = db.begin().await.expect("begins");
        for root in [&root_a_row, &root_b_row] {
            crate::tree::create_root(&mut tx, root)
                .await
                .expect("creates root");
        }
        tx.commit().await.expect("commits roots");

        // Queue a remediation check attached only to root_b.
        let mut tx = db.begin().await.expect("begins");
        let mut locked_b = crate::queue::lock_root(&mut tx, root_b)
            .await
            .expect("locks b");
        let (check_id, created) = request_check_unrefreshed(
            &mut locked_b,
            &catalog,
            &NewCheck {
                handler: "test_probe",
                observable_type: "fqdn",
                observable_value: "example.com",
                context: None,
            },
        )
        .await
        .expect("requests check");
        assert!(created);
        tx.commit().await.expect("commits check");

        // A guard for root_a must reject recording an outcome on root_b's check and leave it untouched.
        let end = ActionEnd::RemediationCheck {
            outcome: ProbeOutcome::NotFound { message: None },
        };
        let mut tx = db.begin().await.expect("begins");
        let mut locked_a = crate::queue::lock_root(&mut tx, root_a)
            .await
            .expect("locks a");
        let err = record_outcome_unrefreshed(&mut locked_a, &catalog, check_id, &end)
            .await
            .expect_err("record_outcome_unrefreshed must reject mismatched root guard");
        assert!(
            matches!(err, ActionError::Invalid(_)),
            "expected ActionError::Invalid, got {err:?}"
        );
        assert!(
            err.to_string().contains(&check_id.to_string())
                && err.to_string().contains(&root_a.to_string()),
            "{err:#}"
        );
        drop(locked_a);
        tx.commit().await.expect("commits rejected tx");

        let (status, attempts, result): (String, i32, Option<String>) =
            sqlx::query_as("SELECT status, attempts, result FROM queue.actions WHERE id = $1")
                .bind(check_id)
                .fetch_one(db.pool())
                .await
                .expect("reads action");
        assert_eq!(
            (status.as_str(), attempts, result.as_deref()),
            (NEW, 0, None)
        );

        // Recording under root_b's guard succeeds and completes the check.
        let mut tx = db.begin().await.expect("begins");
        let mut locked_b = crate::queue::lock_root(&mut tx, root_b)
            .await
            .expect("locks b");
        let (recorded, completed) =
            record_outcome_unrefreshed(&mut locked_b, &catalog, check_id, &end)
                .await
                .expect("records outcome under matching root");
        assert!(recorded);
        assert_eq!(
            completed,
            Some(("fqdn".to_owned(), "example.com".to_owned()))
        );
        tx.commit().await.expect("commits outcome");

        let (status, attempts): (String, i32) =
            sqlx::query_as("SELECT status, attempts FROM queue.actions WHERE id = $1")
                .bind(check_id)
                .fetch_one(db.pool())
                .await
                .expect("reads completed action");
        assert_eq!((status.as_str(), attempts), (COMPLETED, 1));
    }
}
