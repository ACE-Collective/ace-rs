//! The alert tree in Postgres: roots, their observables and the results about them.
//!
//! An observable is unique on (root, type, value), so adding one that is already there merges
//! its tags, directives, excluded modules and relationships into the existing row. A result is
//! unique on (root, observable, module).

use ace_results::types::email::EmailAnalysis;
use ace_results::types::yara::YaraScanResults;
use ace_results::{
    AnalysisType, Detection, FileRole, NewObservable, ObservableAdditions, ObservableKind,
    ObservableRef, Relationship, ResultEnvelope, YaraMeta,
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{Acquire, PgExecutor, PgPool, Postgres};
use uuid::Uuid;

use crate::db::{DbError, Tx};
use ace_sdk::wire::RelatedTags;

/// Where a root's event time came from (ace3 #850).
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "analysis.event_time_source", rename_all = "snake_case")]
pub enum EventTimeSource {
    Event,
    QueryTime,
    Now,
    Unset,
}

/// A root's event time, with where it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventTime {
    /// When the event happened, as the submitter knew it, such as an S3 event's time.
    Event(DateTime<Utc>),
    /// A hunt's query time, used when a result had no time of its own.
    QueryTime(DateTime<Utc>),
    /// The time ACE substituted because the submitter gave none.
    Now(DateTime<Utc>),
    Unset,
}

impl EventTime {
    /// The event time as a leased task carries it (`ace_sdk::wire::RootEventTime`).
    pub fn wire(self) -> ace_sdk::wire::RootEventTime {
        use ace_sdk::wire::EventTimeSource as Wire;
        ace_sdk::wire::RootEventTime {
            time: self.time(),
            source: match self.source() {
                EventTimeSource::Event => Wire::Event,
                EventTimeSource::QueryTime => Wire::QueryTime,
                EventTimeSource::Now => Wire::Now,
                EventTimeSource::Unset => Wire::Unset,
            },
        }
    }

    pub fn time(self) -> Option<DateTime<Utc>> {
        match self {
            EventTime::Event(t) | EventTime::QueryTime(t) | EventTime::Now(t) => Some(t),
            EventTime::Unset => None,
        }
    }

    pub fn source(self) -> EventTimeSource {
        match self {
            EventTime::Event(_) => EventTimeSource::Event,
            EventTime::QueryTime(_) => EventTimeSource::QueryTime,
            EventTime::Now(_) => EventTimeSource::Now,
            EventTime::Unset => EventTimeSource::Unset,
        }
    }

    fn from_parts(time: Option<DateTime<Utc>>, source: EventTimeSource) -> Result<Self, DbError> {
        match (source, time) {
            (EventTimeSource::Event, Some(t)) => Ok(EventTime::Event(t)),
            (EventTimeSource::QueryTime, Some(t)) => Ok(EventTime::QueryTime(t)),
            (EventTimeSource::Now, Some(t)) => Ok(EventTime::Now(t)),
            (EventTimeSource::Unset, None) => Ok(EventTime::Unset),
            (source, time) => Err(DbError::Decode(format!(
                "event time {time:?} with source {source:?}"
            ))),
        }
    }
}

/// The queue an alert is in until a submitter or a router puts it in another: ace3's `QUEUE_DEFAULT`.
pub const DEFAULT_QUEUE: &str = "default";
/// The longest queue name, ace3's `QUEUE_MAX_LENGTH`, in characters.
pub const MAX_QUEUE_CHARS: usize = 64;

/// Whether `name` can be a queue: ace3's rule (`RouteDecision`), not blank and at most `MAX_QUEUE_CHARS`
/// characters, and with no control characters, as `analysis.queue_name` checks too.
pub fn check_queue_name(name: &str) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("a queue needs a name".to_owned());
    }
    if name.chars().count() > MAX_QUEUE_CHARS {
        return Err(format!(
            "queue {name:?} is longer than {MAX_QUEUE_CHARS} characters"
        ));
    }
    if name.chars().any(char::is_control) {
        return Err(format!("queue {name:?} has a control character"));
    }
    Ok(())
}

/// A root to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRoot {
    pub id: Uuid,
    pub analysis_mode: String,
    pub description: String,
    pub event_time: EventTime,
}

impl NewRoot {
    /// A root with a new id, in `analysis_mode`, whose event time is now.
    pub fn new(analysis_mode: impl Into<String>) -> Self {
        NewRoot {
            id: Uuid::new_v4(),
            analysis_mode: analysis_mode.into(),
            description: String::new(),
            event_time: EventTime::Now(Utc::now()),
        }
    }
}

/// A root as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub id: Uuid,
    pub analysis_mode: String,
    pub description: String,
    pub event_time: EventTime,
    pub created_at: DateTime<Utc>,
}

/// An observable's row id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, sqlx::Type)]
#[sqlx(transparent)]
pub struct ObservableId(pub i64);

/// A result's row id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, sqlx::Type)]
#[sqlx(transparent)]
pub struct ResultId(pub i64);

/// What upserting an observable did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Upserted {
    pub id: ObservableId,
    /// False when the observable was already in the root and the new one merged into it.
    pub inserted: bool,
}

/// The observables and results a transaction inserted into a root's tree, which `count` adds to the
/// root's `observables_added` and `results_added` (migration 0097) in one update. Whatever inserts
/// into `analysis.observables` or `analysis.results` counts here, and counts before the observable
/// modifier's `pre` rules read the counts in the same transaction (`hooks::slice`): a count below the
/// rows would let them read a part of a root past the caps the whole tree is read to.
#[derive(Debug, Default)]
pub struct Added {
    observables: i64,
    results: i64,
}

impl Added {
    /// Counts an upserted observable when it was inserted.
    pub fn observable(&mut self, upserted: Upserted) -> Upserted {
        self.observables += i64::from(upserted.inserted);
        upserted
    }

    /// Counts a result when it was inserted, not when it replaced one.
    pub fn result(&mut self, inserted: bool) {
        self.results += i64::from(inserted);
    }

    /// Adds what was counted to the root's counts, in one update. A root whose counts are unknown
    /// keeps them unknown.
    pub async fn count(self, tx: &mut Tx<'_>, root: Uuid) -> Result<(), DbError> {
        if self.observables == 0 && self.results == 0 {
            return Ok(());
        }
        sqlx::query!(
            "UPDATE analysis.roots
             SET observables_added = observables_added + $2, results_added = results_added + $3
             WHERE id = $1",
            root,
            self.observables,
            self.results,
        )
        .execute(tx.conn())
        .await?;
        Ok(())
    }
}

/// An observable as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observable {
    pub id: ObservableId,
    pub root: Uuid,
    pub kind: ObservableKind,
    pub value: String,
    pub time: Option<DateTime<Utc>>,
    pub tags: Vec<String>,
    pub directives: Vec<String>,
    pub exclude_modules: Vec<String>,
}

pub async fn create_root(tx: &mut Tx<'_>, root: &NewRoot) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO analysis.roots (id, analysis_mode, description, event_time, event_time_source)
         VALUES ($1, $2, $3, $4, $5)",
        root.id,
        root.analysis_mode,
        root.description,
        root.event_time.time(),
        root.event_time.source() as EventTimeSource,
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}

pub async fn root<'e>(executor: impl PgExecutor<'e>, id: Uuid) -> Result<Option<Root>, DbError> {
    let row = sqlx::query!(
        r#"SELECT id, analysis_mode, description, event_time,
                  event_time_source AS "event_time_source: EventTimeSource", created_at
           FROM analysis.roots WHERE id = $1"#,
        id,
    )
    .fetch_optional(executor)
    .await?;
    row.map(|row| {
        Ok(Root {
            id: row.id,
            analysis_mode: row.analysis_mode,
            description: row.description,
            event_time: EventTime::from_parts(row.event_time, row.event_time_source)?,
            created_at: row.created_at,
        })
    })
    .transpose()
}

/// Adds an observable to a root, or merges it into the one with the same type and value: the
/// stored time is kept if it has one, and tags, directives, excluded modules, the modules its
/// analysis is limited to (PLAN.md decision 48) and relationships it lacks are added. A limit
/// stays once given, as ace3's `limit_analysis` appends to the one observable, so a second result
/// that adds the file without one doesn't lift it. A display type replaces the stored one, as ace3's setter does on the one
/// observable it keeps per type and value, so the last result to land with one names it. Of two redirections the lowest is kept, so a tree doesn't depend on which task
/// ended first: a macro in a `.docm` is in the `.docm` and in the `vbaProject.bin` taken out of it,
/// each redirecting to where it was found.
pub async fn upsert_observable(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: &NewObservable,
) -> Result<Upserted, DbError> {
    upsert_observable_at(tx, root, observable, 0).await
}

/// `upsert_observable` for an observable at `depth`, one more than the observable whose result
/// added it, or 0 for one a submission or an analyst added. Of two depths the least is kept. The
/// caller counts an insert in its transaction's `Added`. Both this and `add_from_result` write
/// through `analysis.upsert_observables`.
///
/// For `email_delivery` observables this acquires level-1 delivery-value locks internally, so
/// callers that already hold an `analysis.roots` row lock must use [`upsert_observable_locked`]
/// with pre-acquired [`crate::remediation_coverage::DeliveryLocks`] instead.
pub async fn upsert_observable_at(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: &NewObservable,
    depth: i32,
) -> Result<Upserted, DbError> {
    let delivery_values: &[&str] = if observable.kind == ObservableKind::EmailDelivery {
        &[observable.value.as_str()]
    } else {
        &[]
    };
    let delivery_locks =
        crate::remediation_coverage::lock_delivery_values_shared_in(tx, delivery_values).await?;
    let upserted =
        upsert_observable_unrefreshed(tx, &delivery_locks, root, observable, depth).await?;
    if observable.kind == ObservableKind::EmailDelivery {
        crate::remediation_coverage::refresh_roots_in(tx, &[root]).await?;
    }
    Ok(upserted)
}

/// Inserts or merges `observable` into `root` at `depth` under an already-held `analysis.roots`
/// row lock, updates `analysis.roots.observables_added` via [`Added::count`], and refreshes
/// persisted remediation coverage when `observable` is an `email_delivery`.
///
/// Callers must acquire `delivery_locks` via
/// [`crate::remediation_coverage::lock_delivery_values_shared_in`] before locking `analysis.roots`
/// so the global 4-level lock order (`DELIVERY_LOCK_SEED` -> `analysis.roots` -> `queue.actions`
/// -> `COVERAGE_LOCK_SEED`) is preserved.
///
/// ```compile_fail
/// # async fn bad(
/// #     tx: &mut ace_core::db::Tx<'_>,
/// #     root: uuid::Uuid,
/// #     obs: &ace_results::NewObservable,
/// # ) {
/// let _ = ace_core::tree::upsert_observable_locked(tx, root, obs, 0).await;
/// # }
/// ```
///
/// ```compile_fail,E0603
/// # async fn bad_unrefreshed<'c>(
/// #     tx: &mut ace_core::db::Tx<'c>,
/// #     locks: &ace_core::remediation_coverage::DeliveryLocks<'c>,
/// #     root: uuid::Uuid,
/// #     obs: &ace_results::NewObservable,
/// # ) {
/// let _ = ace_core::tree::upsert_observable_unrefreshed(tx, locks, root, obs, 0).await;
/// # }
/// ```
pub async fn upsert_observable_locked<'c>(
    tx: &mut Tx<'c>,
    delivery_locks: &crate::remediation_coverage::DeliveryLocks<'c>,
    root: Uuid,
    observable: &NewObservable,
    depth: i32,
) -> Result<Upserted, DbError> {
    let upserted =
        upsert_observable_unrefreshed(tx, delivery_locks, root, observable, depth).await?;
    let mut added = Added::default();
    added.observable(upserted);
    added.count(tx, root).await?;
    if observable.kind == ObservableKind::EmailDelivery {
        crate::remediation_coverage::refresh_roots_in(tx, &[root]).await?;
    }
    Ok(upserted)
}

/// [`upsert_observable_at`] without acquiring the delivery-value lock or refreshing coverage.
/// Crate-internal so callers outside `ace-core` must go through [`upsert_observable_locked`]
/// (which updates `Added::count` and refreshes coverage) or
/// [`crate::submit::create_with_delivery_locks`].
pub(crate) async fn upsert_observable_unrefreshed<'c>(
    tx: &mut Tx<'c>,
    delivery_locks: &crate::remediation_coverage::DeliveryLocks<'c>,
    root: Uuid,
    observable: &NewObservable,
    depth: i32,
) -> Result<Upserted, DbError> {
    if observable.kind == ObservableKind::EmailDelivery {
        delivery_locks.ensure_locked(tx, &[observable.value.as_str()])?;
    } else {
        delivery_locks.ensure_tx(tx)?;
    }
    let lists = serde_json::json!({
        "tags": observable.tags,
        "directives": observable.directives,
        "exclude_modules": observable.exclude_modules,
        "limit_modules": observable.limit_modules,
    });
    let row = sqlx::query!(
        r#"SELECT id AS "id!: ObservableId", inserted AS "inserted!"
           FROM analysis.upsert_observables(
               $1, $2, $3, $4, $5, $6, $7, $8, $9
           )"#,
        root,
        depth,
        &[observable.kind.as_str()] as &[&str],
        &[observable.value.as_str()] as &[&str],
        &[observable.time] as &[Option<DateTime<Utc>>],
        &[observable.redirection.as_ref().map(|r| r.kind.as_str())] as &[Option<&str>],
        &[observable.redirection.as_ref().map(|r| r.value.as_str())] as &[Option<&str>],
        &[observable.display_type.as_deref()] as &[Option<&str>],
        &[lists] as &[Value],
    )
    .fetch_one(tx.conn())
    .await?;
    add_relationships(tx, root, row.id, &observable.relationships).await?;
    Ok(Upserted {
        id: row.id,
        inserted: row.inserted,
    })
}

/// Relationships from `observable` that it doesn't have yet. A new one counts as a change to the
/// observable, which runs again a task of it that ended incomplete (PLAN.md decision 34, migration
/// 0078's trigger); one it already has doesn't. Both this and `add_from_result` write through
/// `analysis.add_relationships`.
async fn add_relationships(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: ObservableId,
    relationships: &[Relationship],
) -> Result<(), DbError> {
    if relationships.is_empty() {
        return Ok(());
    }
    let encoded = relationships_json(relationships)?;
    sqlx::query!(
        "SELECT analysis.add_relationships($1, $2, $3)",
        root,
        &[observable.0],
        &[encoded],
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Encodes `relationships` as the JSON array `analysis.add_relationships` accepts.
fn relationships_json(relationships: &[Relationship]) -> Result<Value, DbError> {
    let encoded = relationships
        .iter()
        .map(|relationship| {
            Ok(serde_json::json!({
                "kind": relationship_kind(relationship)?,
                "target_type": relationship.target.kind.as_str(),
                "target_value": relationship.target.value,
            }))
        })
        .collect::<Result<Vec<_>, DbError>>()?;
    Ok(Value::Array(encoded))
}

/// A relationship's kind as `analysis.relationships.kind` stores it.
fn relationship_kind(relationship: &Relationship) -> Result<String, DbError> {
    serde_json::to_value(relationship.kind)
        .ok()
        .and_then(|kind| kind.as_str().map(str::to_owned))
        .ok_or_else(|| DbError::Decode(format!("{:?}", relationship.kind)))
}

/// The root's observables, in the order they were added.
pub async fn observables<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
) -> Result<Vec<Observable>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT id AS "id: ObservableId", root_id, type AS kind, value, time, tags, directives,
                  exclude_modules
           FROM analysis.observables WHERE root_id = $1 ORDER BY id"#,
        root,
    )
    .fetch_all(executor)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(Observable {
                id: row.id,
                root: row.root_id,
                kind: row
                    .kind
                    .parse()
                    .map_err(|e| DbError::Decode(format!("observable {}: {e}", row.id.0)))?,
                value: row.value,
                time: row.time,
                tags: row.tags,
                directives: row.directives,
                exclude_modules: row.exclude_modules,
            })
        })
        .collect()
}

/// Stores a module's result for an observable, under its analysis type's name and version. The
/// caller counts it in its transaction's `Added`.
pub async fn insert_result(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: ObservableId,
    module: &str,
    result: &ResultEnvelope<Value>,
) -> Result<ResultId, DbError> {
    insert_result_from(tx, root, observable, module, result, None).await
}

/// `insert_result`, for a result the analysis cache kept (`crate::cache`) when `cached_at` says
/// when the task that made it ended.
pub async fn insert_result_from(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: ObservableId,
    module: &str,
    result: &ResultEnvelope<Value>,
    cached_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<ResultId, DbError> {
    let columns = ResultColumns::of(result, cached_at)?;
    let id = sqlx::query_scalar!(
        r#"INSERT INTO analysis.results
               (root_id, observable_id, module, analysis_type, schema_version, details, summary,
                tags, error, cached_at, pivot_links)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
           RETURNING id AS "id: ResultId""#,
        root,
        observable as ObservableId,
        module,
        columns.analysis_type,
        columns.schema_version,
        columns.details,
        columns.summary,
        columns.tags,
        columns.error,
        columns.cached_at,
        columns.pivot_links,
    )
    .fetch_one(tx.conn())
    .await?;
    Ok(id)
}

/// `insert_result_from`, or, for a module whose earlier task on the observable ended incomplete
/// (PLAN.md decision 34), the same result row with what this run made in place of what the last
/// one did. True when it replaced one; the caller counts a result it didn't replace in its
/// transaction's `Added`. ace3 runs the module again on the same analysis, whose details it writes
/// again; what it added to the tree before stays there. Both this and
/// `queue::Worker::finish_storing` write through `analysis.store_result`.
pub async fn store_result(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: ObservableId,
    module: &str,
    result: &ResultEnvelope<Value>,
    cached_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<(ResultId, bool), DbError> {
    let columns = ResultColumns::of(result, cached_at)?;
    let row = sqlx::query!(
        r#"SELECT id AS "id!: ResultId", replaced AS "replaced!"
           FROM analysis.store_result($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"#,
        root,
        observable as ObservableId,
        module,
        columns.analysis_type,
        columns.schema_version,
        columns.details,
        columns.summary,
        columns.tags,
        columns.error,
        columns.cached_at,
        columns.pivot_links,
    )
    .fetch_one(tx.conn())
    .await?;
    Ok((row.id, row.replaced))
}

/// A result's columns in `analysis.results` besides its root, observable and module, as
/// `store_result` and a task's end (`queue::Worker::finish_storing`) write them.
pub struct ResultColumns<'a> {
    pub analysis_type: &'a str,
    pub schema_version: i32,
    pub details: &'a Value,
    pub summary: Option<&'a str>,
    pub tags: &'a [String],
    pub error: Option<&'a str>,
    pub cached_at: Option<chrono::DateTime<chrono::Utc>>,
    pub pivot_links: Value,
}

impl<'a> ResultColumns<'a> {
    pub fn of(
        result: &'a ResultEnvelope<Value>,
        cached_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<ResultColumns<'a>, DbError> {
        Ok(ResultColumns {
            analysis_type: result.analysis_type(),
            schema_version: i32::try_from(result.schema_version())
                .map_err(|_| DbError::Decode("schema version past i32".to_owned()))?,
            details: &result.details,
            summary: result.summary.as_deref(),
            tags: &result.tags,
            error: result.error.as_deref(),
            cached_at,
            pivot_links: serde_json::to_value(&result.pivot_links)
                .map_err(|e| DbError::Decode(format!("the pivot links don't encode: {e}")))?,
        })
    }
}

/// What a result adds to its root, one of what it lists: an observable, or a file's observable
/// with the path the result names it by (`add_from_result`).
#[derive(Debug, Clone, Copy)]
pub struct ResultAddition<'a> {
    pub observable: &'a NewObservable,
    pub file: Option<AddedFile<'a>>,
}

/// A file's path in a result, with its `yara_meta` tags and its role there (`add_file_at`).
#[derive(Debug, Clone, Copy)]
pub struct AddedFile<'a> {
    pub path: &'a str,
    pub yara_meta: &'a [String],
    pub role: Option<FileRole>,
}

/// Writes what `result` adds to the root, at `depth`, in the order given: each observable
/// upserted (`upsert_observable_at`) with its relationships, the directives it brings recorded as
/// `from`'s (`record_directive_sources`), a file's path (`add_file_at`), and the addition
/// (`add_result_addition`), which a replaced result (`replaced`) keeps once each, as its earlier
/// runs wrote them. Returns each observable's upsert, in the order given.
///
/// It sends them in one statement (issue #32), calling the same batch SQL functions as the one-row
/// writers (`analysis.upsert_observables`, `analysis.add_relationships`,
/// `analysis.record_directive_sources`, `analysis.add_files`, and `analysis.add_result_additions`,
/// issue #45), each at most once per chunk. An observable takes its id, and an addition its own,
/// in the order given, as each statement in turn gave them, and every row and trigger matches what
/// those writers make. An observable listed twice (a file at two paths) starts a statement of its
/// own, which sees what the one before it wrote.
/// `end_statements::a_results_additions_in_one_statement_write_what_they_wrote_apart` compares the
/// rows each path writes.
pub async fn add_from_result(
    tx: &mut Tx<'_>,
    root: Uuid,
    result: ResultId,
    replaced: bool,
    depth: i32,
    from: DirectivesFrom<'_>,
    additions: &[ResultAddition<'_>],
) -> Result<Vec<Upserted>, DbError> {
    let delivery_values: Vec<&str> = additions
        .iter()
        .filter(|a| a.observable.kind == ObservableKind::EmailDelivery)
        .map(|a| a.observable.value.as_str())
        .collect();
    let delivery_locks =
        crate::remediation_coverage::lock_delivery_values_shared_in(tx, &delivery_values).await?;
    add_from_result_locked(
        tx,
        &delivery_locks,
        root,
        result,
        replaced,
        depth,
        from,
        additions,
        true,
    )
    .await
}

/// [`add_from_result`] for callers (`orchestrator::apply_stored`) that already acquired shared
/// delivery-value locks before locking `analysis.roots`. Refreshes coverage at most once after
/// all chunks when `refresh_coverage` is true.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn add_from_result_locked<'c>(
    tx: &mut Tx<'c>,
    delivery_locks: &crate::remediation_coverage::DeliveryLocks<'c>,
    root: Uuid,
    result: ResultId,
    replaced: bool,
    depth: i32,
    from: DirectivesFrom<'_>,
    additions: &[ResultAddition<'_>],
    refresh_coverage: bool,
) -> Result<Vec<Upserted>, DbError> {
    add_additions_locked(
        tx,
        delivery_locks,
        root,
        Some((result, replaced)),
        depth,
        from,
        additions,
        refresh_coverage,
    )
    .await
}

/// Writes a submission's observables and files to `root` at depth 0 under `delivery_locks` using
/// the same batched chunk writes as [`add_from_result_locked`], without recording
/// `analysis.result_additions`. Refreshes persisted remediation coverage at most once after all
/// chunks when `refresh_coverage` is true and an `email_delivery` observable was included.
pub(crate) async fn add_submitted_locked<'c>(
    tx: &mut Tx<'c>,
    delivery_locks: &crate::remediation_coverage::DeliveryLocks<'c>,
    root: Uuid,
    from: DirectivesFrom<'_>,
    additions: &[ResultAddition<'_>],
    refresh_coverage: bool,
) -> Result<Vec<Upserted>, DbError> {
    add_additions_locked(
        tx,
        delivery_locks,
        root,
        None,
        0,
        from,
        additions,
        refresh_coverage,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn add_additions_locked<'c>(
    tx: &mut Tx<'c>,
    delivery_locks: &crate::remediation_coverage::DeliveryLocks<'c>,
    root: Uuid,
    result: Option<(ResultId, bool)>,
    depth: i32,
    from: DirectivesFrom<'_>,
    additions: &[ResultAddition<'_>],
    refresh_coverage: bool,
) -> Result<Vec<Upserted>, DbError> {
    let delivery_values: Vec<&str> = additions
        .iter()
        .filter(|a| a.observable.kind == ObservableKind::EmailDelivery)
        .map(|a| a.observable.value.as_str())
        .collect();
    delivery_locks.ensure_locked(tx, &delivery_values)?;
    let mut upserted = Vec::with_capacity(additions.len());
    let mut rest = additions;
    while !rest.is_empty() {
        let mut keys = std::collections::HashSet::new();
        let len = rest
            .iter()
            .position(|a| !keys.insert((a.observable.kind, a.observable.value.as_str())))
            .unwrap_or(rest.len());
        let (chunk, after) = rest.split_at(len);
        upserted.extend(add_once_each(tx, root, result, depth, from, chunk).await?);
        rest = after;
    }
    if refresh_coverage
        && additions
            .iter()
            .any(|addition| addition.observable.kind == ObservableKind::EmailDelivery)
    {
        crate::remediation_coverage::refresh_roots_in(tx, &[root]).await?;
    }
    Ok(upserted)
}

/// `add_additions_locked`'s statement, for additions that name each observable once.
async fn add_once_each(
    tx: &mut Tx<'_>,
    root: Uuid,
    result: Option<(ResultId, bool)>,
    depth: i32,
    from: DirectivesFrom<'_>,
    additions: &[ResultAddition<'_>],
) -> Result<Vec<Upserted>, DbError> {
    let mut kinds = Vec::with_capacity(additions.len());
    let mut values = Vec::with_capacity(additions.len());
    let mut times = Vec::with_capacity(additions.len());
    let mut redirection_kinds = Vec::with_capacity(additions.len());
    let mut redirection_values = Vec::with_capacity(additions.len());
    let mut display_types = Vec::with_capacity(additions.len());
    let mut paths = Vec::with_capacity(additions.len());
    let mut roles = Vec::with_capacity(additions.len());
    // the lists each has, which an array of arrays can't hold when their lengths differ
    let mut lists = Vec::with_capacity(additions.len());
    for addition in additions {
        let observable = addition.observable;
        kinds.push(observable.kind.as_str());
        values.push(observable.value.as_str());
        times.push(observable.time);
        redirection_kinds.push(observable.redirection.as_ref().map(|r| r.kind.as_str()));
        redirection_values.push(observable.redirection.as_ref().map(|r| r.value.as_str()));
        display_types.push(observable.display_type.as_deref());
        paths.push(addition.file.map(|file| file.path));
        roles.push(
            addition
                .file
                .and_then(|file| file.role)
                .map(|role| role.as_str().to_owned()),
        );
        let relationships = relationships_json(&observable.relationships)?;
        let yara_meta = addition
            .file
            .map(|file| with_role(file.yara_meta, file.role))
            .unwrap_or_default();
        lists.push(serde_json::json!({
            "tags": observable.tags,
            "directives": observable.directives,
            "exclude_modules": observable.exclude_modules,
            "limit_modules": observable.limit_modules,
            "yara_meta": yara_meta,
            "relationships": relationships,
        }));
    }
    // Calls the five shared batch SQL functions at most once per chunk in one statement, keeping
    // set-based writes and `n` order across all five tables. Each observable is named once per
    // chunk, so joining `given` to `upserted` on `(type, value)` is 1-to-1 and recovers `n`.
    // Materializing `written` evaluates the four scalar subqueries once for the chunk, and each
    // `WHERE ... IS NOT NULL` skips that function when the chunk has no rows for it.
    let rows = sqlx::query!(
        r#"WITH given AS (
               SELECT a.n, a.type, a.value, a.path, a.role, a.lists
               FROM unnest($4::text[], $5::text[], $10::text[], $11::text[], $12::jsonb[])
                    WITH ORDINALITY AS a (type, value, path, role, lists, n)
           ),
           upserted AS MATERIALIZED (
               SELECT id, inserted, type, value
               FROM analysis.upsert_observables(
                   $1, $3, $4::text[], $5::text[], $6::timestamptz[], $7::text[], $8::text[],
                   $9::text[], $12::jsonb[]
               )
           ),
           added AS MATERIALIZED (
               SELECT g.n, g.path, g.role, g.lists, u.id, u.inserted
               FROM given g
               JOIN upserted u ON u.type = g.type AND u.value = g.value
           ),
           rel_batch AS (
               SELECT array_agg(a.id ORDER BY a.n) AS ids,
                      array_agg(a.lists -> 'relationships' ORDER BY a.n) AS rels
               FROM added a
               WHERE jsonb_array_length(a.lists -> 'relationships') > 0
           ),
           dir_batch AS (
               SELECT array_agg(a.id ORDER BY a.n, d.dn) AS ids,
                      array_agg(d.directive ORDER BY a.n, d.dn) AS directives
               FROM added a
               CROSS JOIN LATERAL jsonb_array_elements_text(a.lists -> 'directives')
                    WITH ORDINALITY AS d (directive, dn)
           ),
           file_batch AS (
               SELECT array_agg(a.id ORDER BY a.n) AS ids,
                      array_agg(a.path ORDER BY a.n) AS paths,
                      array_agg(a.lists -> 'yara_meta' ORDER BY a.n) AS yara_metas,
                      array_agg(a.role ORDER BY a.n) AS roles
               FROM added a
               WHERE a.path IS NOT NULL
           ),
           add_batch AS (
               SELECT array_agg(a.id ORDER BY a.n) AS ids,
                      array_agg(a.path ORDER BY a.n) AS paths
               FROM added a
               WHERE $2::bigint IS NOT NULL
           ),
           written AS MATERIALIZED (
               SELECT
                   (SELECT analysis.add_relationships($1, r.ids, r.rels)
                    FROM rel_batch r WHERE r.ids IS NOT NULL) AS rel,
                   (SELECT analysis.record_directive_sources($1, d.ids, d.directives, $13, $14)
                    FROM dir_batch d WHERE d.ids IS NOT NULL) AS src,
                   (SELECT analysis.add_files($1, $3, f.ids, f.paths, f.yara_metas, f.roles)
                    FROM file_batch f WHERE f.ids IS NOT NULL) AS files,
                   (SELECT analysis.add_result_additions($1, $2, ab.ids, ab.paths, $15)
                    FROM add_batch ab WHERE ab.ids IS NOT NULL) AS added
           )
           SELECT a.id AS "id!: ObservableId", a.inserted AS "inserted!"
           FROM added a
           CROSS JOIN written
           ORDER BY a.n"#,
        root,
        result.map(|(id, _)| id) as Option<ResultId>,
        depth,
        &kinds as &[&str],
        &values as &[&str],
        &times as &[Option<DateTime<Utc>>],
        &redirection_kinds as &[Option<&str>],
        &redirection_values as &[Option<&str>],
        &display_types as &[Option<&str>],
        &paths as &[Option<&str>],
        &roles as &[Option<String>],
        &lists as &[Value],
        from.source.as_str(),
        from.added_by(),
        result.is_some_and(|(_, replaced)| replaced),
    )
    .fetch_all(tx.conn())
    .await?;
    if rows.len() != additions.len() {
        return Err(DbError::Decode(format!(
            "{} observables upserted for {} additions",
            rows.len(),
            additions.len()
        )));
    }
    Ok(rows
        .into_iter()
        .map(|row| Upserted {
            id: row.id,
            inserted: row.inserted,
        })
        .collect())
}

/// Whether `result` already raised a detection with this description on `observable`.
pub async fn has_detection(
    tx: &mut Tx<'_>,
    result: ResultId,
    observable: ObservableId,
    description: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM analysis.detections
           WHERE result_id = $1 AND observable_id = $2 AND description = $3) AS "e!""#,
        result as ResultId,
        observable as ObservableId,
        description,
    )
    .fetch_one(tx.conn())
    .await?)
}

/// What a result adds to an observable already in the root: tags, directives and relationships it
/// doesn't have yet, and `yara_meta` tags on each path it has if it is a file, as a new
/// observable's land in `upsert_observable` (PLAN.md decision 37). Detections are recorded apart,
/// with the result that raised them.
pub async fn add_to_observable(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: ObservableId,
    additions: &ObservableAdditions,
) -> Result<(), DbError> {
    // each update is sent only when it has something to add (issue #32): `analysis.merged` of an
    // empty array is the array it's given, so the row would stay as it is, and the observable's
    // change count, which counts only a value that differs (migration 0078), with it
    if !additions.tags.is_empty() || !additions.directives.is_empty() {
        let updated_type = sqlx::query_scalar!(
            "UPDATE analysis.observables
             SET tags = analysis.merged(tags, $3), directives = analysis.merged(directives, $4)
             WHERE root_id = $1 AND id = $2
             RETURNING type",
            root,
            observable as ObservableId,
            &additions.tags,
            &additions.directives,
        )
        .fetch_optional(tx.conn())
        .await?;
        if updated_type.as_deref() == Some(crate::remediation_coverage::COVERAGE_TYPE)
            && crate::remediation_coverage::has_delivery_tag(&additions.tags)
        {
            crate::remediation_coverage::refresh_roots_in(tx, &[root]).await?;
        }
    }
    if !additions.yara_meta.is_empty() {
        let yara_meta: Vec<String> = additions
            .yara_meta
            .iter()
            .map(|tag| tag.as_str().to_owned())
            .collect();
        sqlx::query!(
            "UPDATE analysis.files SET yara_meta = analysis.merged(yara_meta, $3)
             WHERE root_id = $1 AND observable_id = $2",
            root,
            observable as ObservableId,
            &yara_meta,
        )
        .execute(tx.conn())
        .await?;
    }
    add_relationships(tx, root, observable, &additions.relationships).await?;
    Ok(())
}

/// Who added directives to an observable, for `record_directive_sources` (PLAN.md decision 44).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectivesFrom<'a> {
    pub source: ace_sdk::directives::DirectiveSource,
    /// An analyst's or a submitter's identity as the audit names it (`user:3`), a hunt's name, or a
    /// module's key.
    pub by: &'a str,
}

impl<'a> DirectivesFrom<'a> {
    pub fn analyst(identity: &'a str) -> Self {
        DirectivesFrom {
            source: ace_sdk::directives::DirectiveSource::Analyst,
            by: identity,
        }
    }

    pub fn hunt(name: &'a str) -> Self {
        DirectivesFrom {
            source: ace_sdk::directives::DirectiveSource::Hunt,
            by: name,
        }
    }

    pub fn submission(submitter: &'a str) -> Self {
        DirectivesFrom {
            source: ace_sdk::directives::DirectiveSource::Submission,
            by: submitter,
        }
    }

    pub fn module(key: &'a str) -> Self {
        DirectivesFrom {
            source: ace_sdk::directives::DirectiveSource::Module,
            by: key,
        }
    }

    /// Who, as `analysis.directive_sources.added_by` stores it: a source the table refuses
    /// (`unrecorded`) is never written, and every other names who.
    fn added_by(&self) -> &'a str {
        if self.by.is_empty() {
            "unnamed"
        } else {
            self.by
        }
    }
}

/// Records where `directives`, which the caller has just added to the observable (`upsert_observable`,
/// `add_to_observable` or its own update), came from. The observable's directives are what every rule
/// reads; this is what a declaration's `Condition::DirectiveFrom` reads (`directive_sources`). A
/// directive and source recorded already for the same `by` is left as it is. Every writer of an
/// observable's directives in the core and the service records their source through this or
/// `add_from_result`, both calling `analysis.record_directive_sources`.
pub async fn record_directive_sources(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: ObservableId,
    directives: &[String],
    from: DirectivesFrom<'_>,
) -> Result<(), DbError> {
    if directives.is_empty() {
        return Ok(());
    }
    let by = from.added_by();
    let observable_ids = vec![observable.0; directives.len()];
    sqlx::query!(
        "SELECT analysis.record_directive_sources($1, $2, $3, $4, $5)",
        root,
        &observable_ids,
        directives,
        from.source.as_str(),
        by,
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Where each of the observable's directives came from, sorted by directive and source, each pair
/// once whoever added it. A directive whose source wasn't recorded (`unrecorded`, from before
/// PLAN.md decision 44) has none here.
pub async fn directive_sources<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
    observable: ObservableId,
) -> Result<Vec<ace_sdk::directives::SourcedDirective>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT DISTINCT directive, source FROM analysis.directive_sources
           WHERE root_id = $1 AND observable_id = $2 AND source <> 'unrecorded'
           ORDER BY directive, source"#,
        root,
        observable as ObservableId,
    )
    .fetch_all(executor)
    .await?;
    let mut sources = rows
        .into_iter()
        .map(|row| {
            let source = row
                .source
                .parse()
                .map_err(|e| DbError::Decode(format!("observable {}: {e}", observable.0)))?;
            Ok(ace_sdk::directives::SourcedDirective::new(
                row.directive,
                source,
            ))
        })
        .collect::<Result<Vec<_>, DbError>>()?;
    sources.sort();
    Ok(sources)
}

/// The observable this one redirects to, as a result named it.
pub async fn redirection<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
    observable: ObservableId,
) -> Result<Option<ObservableRef>, DbError> {
    let row = sqlx::query!(
        "SELECT redirection_type, redirection_value FROM analysis.observables
         WHERE root_id = $1 AND id = $2",
        root,
        observable as ObservableId,
    )
    .fetch_optional(executor)
    .await?;
    let Some((Some(kind), Some(value))) = row.map(|r| (r.redirection_type, r.redirection_value))
    else {
        return Ok(None);
    };
    let kind = kind
        .parse()
        .map_err(|e| DbError::Decode(format!("observable {}: {e}", observable.0)))?;
    Ok(Some(ObservableRef::new(kind, value)))
}

/// The observable's relationships, as results gave them, such as a command line `executed_on` a
/// host. A task carries them, as ace3's observable does.
pub async fn relationships<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
    observable: ObservableId,
) -> Result<Vec<Relationship>, DbError> {
    let rows = sqlx::query!(
        "SELECT kind, target_type, target_value FROM analysis.relationships
         WHERE root_id = $1 AND observable_id = $2
         ORDER BY kind, target_type, target_value",
        root,
        observable as ObservableId,
    )
    .fetch_all(executor)
    .await?;
    rows.into_iter()
        .map(|row| {
            let kind = serde_json::from_value(Value::String(row.kind.clone())).map_err(|e| {
                DbError::Decode(format!("observable {}: {}: {e}", observable.0, row.kind))
            })?;
            let target = row
                .target_type
                .parse()
                .map_err(|e| DbError::Decode(format!("observable {}: {e}", observable.0)))?;
            Ok(Relationship::new(
                kind,
                ObservableRef::new(target, row.target_value),
            ))
        })
        .collect()
}

/// The row of the observable with this type and value, if it is in the root.
pub async fn find_observable<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
    target: &ObservableRef,
) -> Result<Option<ObservableId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id AS "id: ObservableId" FROM analysis.observables
           WHERE root_id = $1 AND type = $2 AND value_hash = analysis.value_hash($3)"#,
        root,
        target.kind.as_str(),
        target.value,
    )
    .fetch_optional(executor)
    .await?)
}

/// Of `targets`, those the root doesn't hold, in their order.
pub async fn missing_observables<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
    targets: &[ObservableRef],
) -> Result<Vec<ObservableRef>, DbError> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let kinds: Vec<String> = targets.iter().map(|t| t.kind.as_str().to_owned()).collect();
    let values: Vec<String> = targets.iter().map(|t| t.value.clone()).collect();
    let rows = sqlx::query!(
        r#"SELECT t.ordinality AS "ordinality!"
           FROM unnest($2::text[], $3::text[]) WITH ORDINALITY AS t(type, value, ordinality)
           WHERE NOT EXISTS (
               SELECT 1 FROM analysis.observables o
               WHERE o.root_id = $1 AND o.type = t.type
                 AND o.value_hash = analysis.value_hash(t.value))
           ORDER BY t.ordinality"#,
        root,
        &kinds,
        &values,
    )
    .fetch_all(executor)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| usize::try_from(row.ordinality - 1).ok())
        .filter_map(|i| targets.get(i).cloned())
        .collect())
}

/// Records a detection on an observable, raised by `result`.
pub async fn add_detection(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: ObservableId,
    result: Option<ResultId>,
    detection: &Detection,
) -> Result<(), DbError> {
    add_detections(tx, root, result, &[(observable, detection)]).await
}

/// Records a batch of detections on observables in `root`, raised by `result`, in input order.
pub async fn add_detections(
    tx: &mut Tx<'_>,
    root: Uuid,
    result: Option<ResultId>,
    detections: &[(ObservableId, &Detection)],
) -> Result<(), DbError> {
    if detections.is_empty() {
        return Ok(());
    }
    let mut observable_ids = Vec::with_capacity(detections.len());
    let mut descriptions = Vec::with_capacity(detections.len());
    let mut details = Vec::with_capacity(detections.len());
    let mut queues = Vec::with_capacity(detections.len());
    let mut signature_uuids = Vec::with_capacity(detections.len());
    let mut signature_versions = Vec::with_capacity(detections.len());
    let mut signature_families = Vec::with_capacity(detections.len());
    for &(observable, detection) in detections {
        observable_ids.push(observable.0);
        descriptions.push(detection.description.as_str());
        details.push(detection.details.clone());
        queues.push(detection.queue.as_deref());
        signature_uuids.push(detection.signature_uuid.as_deref());
        signature_versions.push(detection.signature_version.as_deref());
        signature_families.push(detection.signature_family.as_deref());
    }
    sqlx::query!(
        "INSERT INTO analysis.detections
             (root_id, observable_id, result_id, description, details, queue, signature_uuid,
              signature_version, signature_family)
         SELECT $1, d.observable_id, $2, d.description, d.details, d.queue, d.signature_uuid,
                d.signature_version, d.signature_family
         FROM unnest(
             $3::bigint[], $4::text[], $5::jsonb[], $6::text[], $7::text[], $8::text[], $9::text[]
         ) WITH ORDINALITY AS d (
             observable_id, description, details, queue, signature_uuid, signature_version,
             signature_family, n
         )
         ORDER BY d.n",
        root,
        result as Option<ResultId>,
        &observable_ids,
        &descriptions as &[&str],
        &details as &[Option<Value>],
        &queues as &[Option<&str>],
        &signature_uuids as &[Option<&str>],
        &signature_versions as &[Option<&str>],
        &signature_families as &[Option<&str>],
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// A path a file has in a root, with its `yara_meta` tags and its role there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    pub path: String,
    pub yara_meta: Vec<String>,
    /// What its producer made it under this path (`ace_results::FileRole`).
    pub role: Option<String>,
}

/// Records that the file observable is in the root at `path`, with these `yara_meta` tags, as a
/// submission gives a file: its role is the one its first `type=` tag names, when that is a role
/// the binary lists (`FileRole::of_yara_meta`). The same path again merges its tags.
pub async fn add_file(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: ObservableId,
    path: &str,
    yara_meta: &[String],
) -> Result<(), DbError> {
    let role = yara_meta
        .iter()
        .filter_map(|tag| tag.parse::<YaraMeta>().ok())
        .find_map(|tag| FileRole::of_yara_meta(&tag));
    add_file_at(tx, root, observable, path, yara_meta, role, 0).await
}

/// `add_file` for a path a result wrote, at `depth`, the depth of the file it adds
/// (`upsert_observable_at`), with the role its producer gave it, whose `type=` tag joins its
/// `yara_meta`. The same path at two depths keeps the least, and a path already given a role keeps
/// it. Both this and `add_from_result` write through `analysis.add_files`.
pub async fn add_file_at(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: ObservableId,
    path: &str,
    yara_meta: &[String],
    role: Option<FileRole>,
    depth: i32,
) -> Result<(), DbError> {
    let yara_meta = Value::from(with_role(yara_meta, role));
    sqlx::query!(
        "SELECT analysis.add_files($1, $2, $3, $4, $5, $6)",
        root,
        depth,
        &[observable.0],
        &[path] as &[&str],
        &[yara_meta],
        &[role.map(FileRole::as_str)] as &[Option<&str>],
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// A file's `yara_meta` tags at a path, with its role's `type=` tag among them.
fn with_role(yara_meta: &[String], role: Option<FileRole>) -> Vec<String> {
    let mut yara_meta = yara_meta.to_vec();
    if let Some(role) = role {
        let tag = role.yara_meta().as_str().to_owned();
        if !yara_meta.contains(&tag) {
            yara_meta.push(tag);
        }
    }
    yara_meta
}

/// The observable's depth: 0 for one a submission added, else one more than the shallowest
/// observable whose result added it (`upsert_observable_at`).
pub async fn depth<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
    observable: ObservableId,
) -> Result<i32, DbError> {
    sqlx::query_scalar!(
        "SELECT depth FROM analysis.observables WHERE root_id = $1 AND id = $2",
        root,
        observable as ObservableId,
    )
    .fetch_optional(executor)
    .await?
    .ok_or_else(|| DbError::Decode(format!("no observable {} in root {root}", observable.0)))
}

/// The path a file observable is analyzed under (PLAN.md decision 15): the one its first task
/// chose (`choose_analysis_file`), or, before that, the one it would choose now. None when the
/// file has no path in the root.
pub async fn analysis_file<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
    observable: ObservableId,
) -> Result<Option<FileRecord>, DbError> {
    Ok(sqlx::query_as!(
        FileRecord,
        r#"SELECT path, yara_meta, role FROM analysis.files
           WHERE root_id = $1 AND observable_id = $2
           ORDER BY analyzed DESC, depth, path COLLATE "C" LIMIT 1"#,
        root,
        observable as ObservableId,
    )
    .fetch_optional(executor)
    .await?)
}

/// Settles the path a file observable is analyzed under, if no task of it has yet, and returns
/// it. Of its paths it takes the shallowest, by the depth of the results that wrote them, and of
/// those the first in byte order. A path written from deeper in the tree, such as a file that
/// holds itself, is never chosen over one nearer the root. Every task of the file reads it under
/// this path, whenever it runs, so a path that arrives later changes nothing.
///
/// The caller holds the file's first task until nothing nearer the root that could still add a
/// path is pending (`pending_above`), which is what makes the choice not depend on which result
/// landed first.
pub async fn choose_analysis_file(
    tx: &mut Tx<'_>,
    root: Uuid,
    observable: ObservableId,
) -> Result<Option<FileRecord>, DbError> {
    // two first tasks of one file leased at once take turns here
    sqlx::query!(
        "SELECT id FROM analysis.observables WHERE root_id = $1 AND id = $2 FOR UPDATE",
        root,
        observable as ObservableId,
    )
    .fetch_optional(tx.conn())
    .await?;
    sqlx::query!(
        r#"UPDATE analysis.files SET analyzed = true
           WHERE root_id = $1 AND observable_id = $2
             AND NOT EXISTS (SELECT FROM analysis.files
                             WHERE root_id = $1 AND observable_id = $2 AND analyzed)
             AND path = (SELECT path FROM analysis.files
                         WHERE root_id = $1 AND observable_id = $2
                         ORDER BY depth, path COLLATE "C" LIMIT 1)"#,
        root,
        observable as ObservableId,
    )
    .execute(tx.conn())
    .await?;
    analysis_file(tx.conn(), root, observable).await
}

/// Whether a file observable's analysis path is settled (`choose_analysis_file`), and how long ago,
/// by the database's clock, its first path was recorded.
pub async fn analysis_file_state<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
    observable: ObservableId,
) -> Result<(bool, std::time::Duration), DbError> {
    let row = sqlx::query!(
        r#"SELECT COALESCE(bool_or(analyzed), false) AS "chosen!",
                  COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0)::float8 AS "waited!"
           FROM analysis.files WHERE root_id = $1 AND observable_id = $2"#,
        root,
        observable as ObservableId,
    )
    .fetch_one(executor)
    .await?;
    let waited = std::time::Duration::try_from_secs_f64(row.waited.max(0.0)).unwrap_or_default();
    Ok((row.chosen, waited))
}

/// How long a file's first task is held, at most, while something nearer the root that could add
/// the file under another path is pending (`Api::held_for_path`). Past it the file is analyzed under
/// the best path it has, so a slow module can't stall the root. Most holds end in under a second.
pub const PATH_HOLD_LIMIT: std::time::Duration = std::time::Duration::from_secs(60);

/// Whether a file observable's path is settled, or a lease would settle it now: nothing nearer the
/// root, of a module not in `last`, could still add a path to it, or it has waited
/// `PATH_HOLD_LIMIT` (PLAN.md decision 15).
pub async fn path_settles(
    conn: &mut sqlx::PgConnection,
    root: Uuid,
    observable: ObservableId,
    last: &[String],
) -> Result<bool, DbError> {
    let (chosen, waited) = analysis_file_state(&mut *conn, root, observable).await?;
    if chosen || waited >= PATH_HOLD_LIMIT {
        return Ok(true);
    }
    let depth = depth(&mut *conn, root, observable).await?;
    Ok(!pending_above(&mut *conn, root, depth, last).await?)
}

/// Whether the root has a task that hasn't finished on an observable shallower than `depth`, of a
/// module not in `except`: one whose result could still add a path to a file at `depth`.
///
/// Reads `queue.tasks.depth` through the partial index `tasks_pending_depth` on `(root_id, depth)`
/// over unfinished tasks (issue #40), so the check is an index range check and does not grow with
/// the root's unfinished tasks.
pub async fn pending_above<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
    depth: i32,
    except: &[String],
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT FROM queue.tasks t
               WHERE t.root_id = $1
                 AND t.state IN ('queued', 'delayed', 'running')
                 AND t.depth < $2
                 AND t.module <> ALL($3)
           ) AS "pending!""#,
        root,
        depth,
        except,
    )
    .fetch_one(executor)
    .await?)
}

/// The depth of the shallowest observable with a task in the root that hasn't finished, of a module
/// not in `except`, or none: a file at that depth or shallower has nothing pending above it
/// (`pending_above`).
///
/// Reads `queue.tasks.depth` through the partial index `tasks_pending_depth` on `(root_id, depth)`
/// over unfinished tasks (issue #40), using `ORDER BY t.depth ASC LIMIT 1` so even a custom plan
/// on a root newer than the table's statistics picks an index probe over a full scan.
pub async fn shallowest_pending<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
    except: &[String],
) -> Result<Option<i32>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT t.depth AS "depth!"
           FROM queue.tasks t
           WHERE t.root_id = $1
             AND t.state IN ('queued', 'delayed', 'running')
             AND t.depth IS NOT NULL
             AND t.module <> ALL($2)
           ORDER BY t.depth ASC
           LIMIT 1"#,
        root,
        except,
    )
    .fetch_optional(executor)
    .await?)
}

/// Settles the path of each of `files`, given with its depth, that has nothing pending above it of
/// a module not in `last` (`choose_analysis_file`), and returns those files. Whether a file
/// settles is `pending_above`'s answer, read once for them all (`shallowest_pending`): settling a
/// path queues no task, so the answer doesn't change between the files.
pub async fn settle_paths(
    tx: &mut Tx<'_>,
    root: Uuid,
    files: &[(ObservableId, i32)],
    last: &[String],
) -> Result<Vec<ObservableId>, DbError> {
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let shallowest = shallowest_pending(tx.conn(), root, last).await?;
    let mut settled = Vec::new();
    for &(file, depth) in files {
        if shallowest.is_none_or(|pending| depth <= pending) {
            choose_analysis_file(tx, root, file).await?;
            settled.push(file);
        }
    }
    Ok(settled)
}

/// Records that a result added an observable, and under what path if it's a file. Both this and
/// `add_from_result` write through `analysis.add_result_additions`.
pub async fn add_result_addition(
    tx: &mut Tx<'_>,
    root: Uuid,
    result: ResultId,
    observable: ObservableId,
    path: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        "SELECT analysis.add_result_additions($1, $2, $3, $4, false)",
        root,
        result as ResultId,
        &[observable.0],
        &[path] as &[Option<&str>],
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// A body part of the email that carried an observable: what `Module::READS_CARRYING_EMAIL` asks
/// for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailBodyFile {
    pub path: String,
    /// The file observable's value.
    pub sha256: String,
    /// An HTML part rather than plain text.
    pub html: bool,
}

/// Whether an email in the root hasn't been parsed yet.
pub async fn emails_pending(pool: &PgPool, root: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM queue.tasks
               WHERE root_id = $1 AND module = $2 AND state IN ('queued', 'delayed', 'running')
           ) AS "pending!""#,
        root,
        EmailAnalysis::MODULE,
    )
    .fetch_one(pool)
    .await?)
}

/// What holds back a task that runs last (`held_back`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldBack {
    /// A module that doesn't run last has a task in the root that hasn't finished.
    ByOthers,
    /// A module that runs last has one on a file below the task's observable.
    ByLastBelow,
}

impl HeldBack {
    pub fn as_str(self) -> &'static str {
        match self {
            HeldBack::ByOthers => "others",
            HeldBack::ByLastBelow => "last_below",
        }
    }

    /// The one `as_str` names.
    pub fn parse(s: &str) -> Option<HeldBack> {
        [HeldBack::ByOthers, HeldBack::ByLastBelow]
            .into_iter()
            .find(|held| held.as_str() == s)
    }
}

/// Whether a task that runs last, on `observable`, must wait, and for what: a module not in `last` has
/// a task in the root that hasn't finished, or one in `last` has one on a file below `observable`, what
/// its results added and theirs in turn. What's below is what a module that runs last reads, and one
/// that runs last on a file can add to it, as xlmdeobfuscator adds its output under an email's
/// attachment, where the email's lure_url_analyzer finds its URLs; extracted_ole_analyzer and
/// pcap_tls_decryption add files too. One on another type isn't waited for: email_thread_analyzer, on a
/// message_id below the email, adds nothing and waits itself for the email logger above it, so waiting
/// for it would never end. Nor are those on the same observable, above it, elsewhere in the root, or
/// both above and below it in a cycle, so no two wait on each other while a module that runs last on a
/// file waits for none above it. The walk below is read only once nothing else is left.
pub async fn held_back(
    pool: &PgPool,
    root: Uuid,
    observable: ObservableId,
    last: &[String],
) -> Result<Option<HeldBack>, DbError> {
    if others_pending(pool, root, last).await? {
        return Ok(Some(HeldBack::ByOthers));
    }
    let below = last_pending_below(pool, root, observable, last).await?;
    Ok(below.then_some(HeldBack::ByLastBelow))
}

/// Whether a file below `observable`, and not above it, has a task of a module in `last` that
/// hasn't finished: `held_back`'s walk below.
///
/// Each task's observable is looked up by `(root_id, id)` in a subquery, so no plan reads more
/// than one observable a task (issue #30). As a join, the planner could read every observable of
/// the root for each task when it estimated the root at one row, as it does for a root newer than
/// the table's statistics.
///
/// Each step of the walks reads its observable's results or additions in a `LATERAL` subquery
/// fenced by `OFFSET 0` (issue #36), so a step is an index lookup by `(root_id, observable_id)`. As
/// a join, the planner could scan every result or addition of the root at each step. The walks
/// below that filter what a step reads do it outside the fence, which keeps the filter from
/// steering the lookup to an index on the filtered column, such as `observables_one_per_value` by
/// type.
pub async fn last_pending_below<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
    observable: ObservableId,
    last: &[String],
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"WITH RECURSIVE below (observable_id) AS (
               SELECT a.observable_id
               FROM analysis.results r
               JOIN analysis.result_additions a ON a.result_id = r.id
               WHERE r.root_id = $1 AND r.observable_id = $2
               UNION
               SELECT step.observable_id
               FROM below, LATERAL (
                   SELECT a.observable_id
                   FROM analysis.results r
                   JOIN analysis.result_additions a ON a.result_id = r.id
                   WHERE r.root_id = $1 AND r.observable_id = below.observable_id
                   OFFSET 0) step
           ), above (observable_id) AS (
               SELECT r.observable_id
               FROM analysis.result_additions a
               JOIN analysis.results r ON r.id = a.result_id
               WHERE a.root_id = $1 AND a.observable_id = $2
               UNION
               SELECT step.observable_id
               FROM above, LATERAL (
                   SELECT r.observable_id
                   FROM analysis.result_additions a
                   JOIN analysis.results r ON r.id = a.result_id
                   WHERE a.root_id = $1 AND a.observable_id = above.observable_id
                   OFFSET 0) step
           )
           SELECT EXISTS (
               SELECT FROM queue.tasks t
               WHERE t.root_id = $1
                 AND t.state IN ('queued', 'delayed', 'running')
                 AND t.module = ANY($3)
                 AND (SELECT o.type FROM analysis.observables o
                      WHERE o.root_id = t.root_id AND o.id = t.observable_id) = $4
                 AND t.observable_id <> $2
                 AND t.observable_id IN (SELECT observable_id FROM below)
                 AND t.observable_id NOT IN (SELECT observable_id FROM above)
           ) AS "pending!""#,
        root,
        observable as ObservableId,
        last,
        ObservableKind::File.as_str(),
    )
    .fetch_one(executor)
    .await?)
}

/// Whether a module not in `except` has a task in the root that hasn't finished.
pub async fn others_pending(pool: &PgPool, root: Uuid, except: &[String]) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM queue.tasks
               WHERE root_id = $1
                 AND state IN ('queued', 'delayed', 'running')
                 AND module <> ALL($2)
           ) AS "pending!""#,
        root,
        except,
    )
    .fetch_one(pool)
    .await?)
}

/// The names of the YARA rules that matched an observable or anything added below it, as ace3's
/// `recurse_tree` finds them, sorted. A file that contains its own ancestor ends the walk.
///
/// Each observable's results are read in a fenced `LATERAL` subquery, as `last_pending_below`'s
/// walks are (issue #36). The walk starts only if the root has a YARA result at all: most roots
/// have none, and a walk can't find one there, so the read stays as small as the join form's plan
/// made it when it started from the root's YARA results (`docs/measurements/task-cost.md`, #36).
pub async fn yara_rules_below<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
    observable: ObservableId,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"WITH RECURSIVE below (observable_id) AS (
               SELECT $2::bigint
               WHERE EXISTS (SELECT FROM analysis.results y
                             WHERE y.root_id = $1 AND y.analysis_type = $3)
               UNION
               SELECT step.observable_id
               FROM below, LATERAL (
                   SELECT a.observable_id
                   FROM analysis.results r
                   JOIN analysis.result_additions a ON a.result_id = r.id
                   WHERE r.root_id = $1 AND r.observable_id = below.observable_id
                   OFFSET 0) step
           )
           SELECT DISTINCT match ->> 'rule' AS "rule!"
           FROM below, LATERAL (
               SELECT r.analysis_type, r.details
               FROM analysis.results r
               WHERE r.root_id = $1 AND r.observable_id = below.observable_id
               OFFSET 0) r
           CROSS JOIN LATERAL jsonb_array_elements(r.details -> 'scan_results') AS match
           WHERE r.analysis_type = $3 AND match ->> 'rule' IS NOT NULL
           ORDER BY 1"#,
        root,
        observable as ObservableId,
        YaraScanResults::NAME,
    )
    .fetch_all(executor)
    .await?)
}

/// A result a module that depends on its module reads (`Module::DEPENDS_ON`).
#[derive(Debug, Clone, PartialEq)]
pub struct DependencyResult {
    pub module: String,
    pub details: Value,
    /// Why its module said it failed (`ResultEnvelope::error`), when it did.
    pub error: Option<String>,
}

/// The observable's results from `modules`, by module, as a module that depends on them reads
/// them (`Module::DEPENDS_ON`): each one's details, and its error when its module said it failed.
/// A module has one result per observable. ace3's `file_type` result is built from the file's type
/// where the file shows it (`crate::type_step`).
pub async fn results_of(
    pool: &PgPool,
    root: Uuid,
    observable: ObservableId,
    modules: &[&str],
) -> Result<Vec<DependencyResult>, DbError> {
    let modules: Vec<String> = modules.iter().map(|m| (*m).to_owned()).collect();
    let rows = sqlx::query!(
        r#"SELECT module, details, error
           FROM analysis.results
           WHERE root_id = $1 AND observable_id = $2 AND module = ANY($3)
           ORDER BY module"#,
        root,
        observable as ObservableId,
        &modules,
    )
    .fetch_all(pool)
    .await?;
    let mut results: Vec<DependencyResult> = rows
        .into_iter()
        .map(|r| DependencyResult {
            module: r.module,
            details: r.details,
            error: r.error,
        })
        .collect();
    let type_step = crate::type_step::TYPE_STEP;
    if modules.iter().any(|m| m == type_step) && !results.iter().any(|r| r.module == type_step) {
        let typed = crate::type_step::results_of(pool, root, Some(&[observable])).await?;
        if let Some(typed) = typed.get(&observable) {
            results.push(DependencyResult {
                module: type_step.to_owned(),
                details: typed.details(),
                error: None,
            });
            results.sort_by(|a, b| a.module.cmp(&b.module));
        }
    }
    Ok(results)
}

/// The observables of `kinds` added below an observable, by any route, as ace3's `recurse_tree`
/// finds them, in the order they were added. A file that contains its own ancestor ends the walk.
/// The modules whose results added `observable`, by name, in the order of their first such result:
/// what ace3's `iterate_all_references` finds holding it (`Module::READS_ADDED_BY`).
pub async fn added_by(
    pool: &PgPool,
    root: Uuid,
    observable: ObservableId,
) -> Result<Vec<String>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT r.module AS "module!"
           FROM analysis.result_additions a
           JOIN analysis.results r ON r.id = a.result_id
           WHERE a.root_id = $1 AND a.observable_id = $2
           GROUP BY r.module
           ORDER BY min(a.id)"#,
        root,
        observable as ObservableId,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|row| row.module).collect())
}

/// Whether `observable` came with its root's submission: what ace3's root analysis holds among its
/// own observables. A submission adds its observables at depth 0 and a result one deeper than
/// what it analyzed, and an observable keeps its least depth (`upsert_observable_at`), so depth 0
/// is exactly a submitted one, whatever results added it again.
pub async fn at_root(pool: &PgPool, root: Uuid, observable: ObservableId) -> Result<bool, DbError> {
    let depth = sqlx::query_scalar!(
        "SELECT depth FROM analysis.observables WHERE root_id = $1 AND id = $2",
        root,
        observable as ObservableId,
    )
    .fetch_optional(pool)
    .await?;
    Ok(depth == Some(0))
}

/// The tags of each observable `observable` has a relationship to, in the order of its
/// relationships (`Module::READS_RELATED_TAGS`). A target the root doesn't hold has none.
pub async fn related_tags(
    pool: &PgPool,
    root: Uuid,
    observable: ObservableId,
) -> Result<Vec<RelatedTags>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT DISTINCT rel.target_type, rel.target_value,
                  COALESCE(o.tags, '{}') AS "tags!"
           FROM analysis.relationships rel
           LEFT JOIN analysis.observables o
             ON o.root_id = rel.root_id AND o.type = rel.target_type
            AND o.value_hash = rel.target_value_hash
           WHERE rel.root_id = $1 AND rel.observable_id = $2
           ORDER BY rel.target_type, rel.target_value"#,
        root,
        observable as ObservableId,
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|row| {
            let kind = row
                .target_type
                .parse()
                .map_err(|e| DbError::Decode(format!("observable {}: {e}", observable.0)))?;
            Ok(RelatedTags {
                observable: ObservableRef::new(kind, row.target_value),
                tags: row.tags,
            })
        })
        .collect()
}

/// The observables of `kinds` below `observable`, what its results added and theirs in turn, by
/// id. Each step, and each observable at the end, is read in a fenced `LATERAL` subquery, as
/// `last_pending_below`'s walks are (issue #36).
pub async fn observables_below<'e>(
    executor: impl PgExecutor<'e>,
    root: Uuid,
    observable: ObservableId,
    kinds: &[ObservableKind],
) -> Result<Vec<ObservableRef>, DbError> {
    let kinds: Vec<String> = kinds.iter().map(|k| k.as_str().to_owned()).collect();
    let rows = sqlx::query!(
        r#"WITH RECURSIVE below (observable_id) AS (
               SELECT a.observable_id
               FROM analysis.results r
               JOIN analysis.result_additions a ON a.result_id = r.id
               WHERE r.root_id = $1 AND r.observable_id = $2
               UNION
               SELECT step.observable_id
               FROM below, LATERAL (
                   SELECT a.observable_id
                   FROM analysis.results r
                   JOIN analysis.result_additions a ON a.result_id = r.id
                   WHERE r.root_id = $1 AND r.observable_id = below.observable_id
                   OFFSET 0) step
           )
           SELECT o.type AS "kind!", o.value AS "value!"
           FROM below, LATERAL (
               SELECT o.id, o.type, o.value
               FROM analysis.observables o
               WHERE o.root_id = $1 AND o.id = below.observable_id
               OFFSET 0) o
           WHERE o.type = ANY($3)
           ORDER BY o.id"#,
        root,
        observable as ObservableId,
        &kinds,
    )
    .fetch_all(executor)
    .await?;
    rows.into_iter()
        .map(|row| {
            let kind = row
                .kind
                .parse()
                .map_err(|e| DbError::Decode(format!("observable {}: {e}", row.value)))?;
            Ok(ObservableRef::new(kind, row.value))
        })
        .collect()
}

/// The email an observable came out of, as ace3's `search_down` finds its `EmailAnalysis`: up
/// through the results that added it, by any route, to the nearest email result that parsed a
/// message. A result lands after the one that added what it analyzed, so the highest id is the
/// nearest. None means no email carried it; otherwise the email's text and HTML body parts, in the
/// order they were extracted (ace3's `EmailAnalysis.body_parts`), which an email without a text
/// part has none of: the parts its result records, or, for a result made before it recorded them,
/// the files named as body parts.
///
/// Each ancestor's additions are read in a fenced `LATERAL` subquery, as `last_pending_below`'s
/// walks are (issue #36).
pub async fn carrying_email<'a>(
    conn: impl Acquire<'a, Database = Postgres>,
    root: Uuid,
    observable: ObservableId,
) -> Result<Option<Vec<EmailBodyFile>>, DbError> {
    let mut conn = conn.acquire().await?;
    let email = sqlx::query!(
        r#"WITH RECURSIVE ancestors (observable_id) AS (
               SELECT $2::bigint
               UNION
               SELECT step.observable_id
               FROM ancestors, LATERAL (
                   SELECT r.observable_id
                   FROM analysis.result_additions a
                   JOIN analysis.results r ON r.id = a.result_id
                   WHERE a.root_id = $1 AND a.observable_id = ancestors.observable_id
                   OFFSET 0) step
           )
           SELECT r.id AS "id!: ResultId", r.details -> 'parts' AS parts
           FROM ancestors, LATERAL (
               SELECT r.id, r.analysis_type, r.details
               FROM analysis.result_additions a
               JOIN analysis.results r ON r.id = a.result_id
               WHERE a.root_id = $1 AND a.observable_id = ancestors.observable_id
               OFFSET 0) r
           WHERE r.analysis_type = $3 AND jsonb_typeof(r.details -> 'email') = 'object'
           ORDER BY r.id DESC
           LIMIT 1"#,
        root,
        observable as ObservableId,
        EmailAnalysis::NAME,
    )
    .fetch_optional(&mut *conn)
    .await?;
    let Some(email) = email else {
        return Ok(None);
    };
    let parts: Option<Vec<ace_results::types::email::EmailPart>> = email
        .parts
        .filter(|parts| !parts.is_null())
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| DbError::Decode(format!("an email result's parts: {e}")))?;
    let email = email.id;
    let files = sqlx::query!(
        r#"SELECT a.path AS "path!", o.value
           FROM analysis.result_additions a
           JOIN analysis.observables o ON o.root_id = a.root_id AND o.id = a.observable_id
           WHERE a.result_id = $1 AND a.path IS NOT NULL
           ORDER BY a.id"#,
        email as ResultId,
    )
    .fetch_all(&mut *conn)
    .await?;
    let paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
    Ok(Some(
        EmailAnalysis::body_parts_in(parts.as_deref(), &paths)
            .into_iter()
            .map(|(index, html)| EmailBodyFile {
                path: files[index].path.clone(),
                sha256: files[index].value.clone(),
                html,
            })
            .collect(),
    ))
}

/// The root's tree as a module that walks it reads it (`Module::READS_TREE`, `ace_sdk::tree`), as it
/// is now, with `this` the task's observable. Of the files the module reads (`files`), each one's
/// sha256 and index comes back beside it, for the caller to add a download. A root past
/// `MAX_TREE_OBSERVABLES` or `MAX_TREE_RESULTS` is cut in the order its rows were added, and says
/// so; a cut observable's results and additions are left out too. Each read is a separate
/// statement, so a result landing between them can leave an addition naming an observable the
/// view lacks; that addition is dropped.
pub async fn tree_view(
    pool: &PgPool,
    root: Uuid,
    this: ObservableId,
    files: Option<ace_sdk::tree::TreeFiles>,
    details_of: &[&str],
) -> Result<(ace_sdk::tree::TreeView, Vec<(usize, String)>), DbError> {
    use ace_sdk::tree::{
        MAX_TREE_OBSERVABLES, MAX_TREE_RESULTS, TreeAddition, TreeObservable, TreePath,
        TreeRelationship, TreeResult, TreeView,
    };
    use std::collections::HashMap;

    let head = sqlx::query!(
        r#"SELECT origin ->> 'alert_type' AS alert_type, analysis_mode
           FROM analysis.roots WHERE id = $1"#,
        root,
    )
    .fetch_optional(pool)
    .await?;
    let (alert_type, analysis_mode) = match head {
        Some(row) => (row.alert_type, Some(row.analysis_mode)),
        None => (None, None),
    };

    let limit = MAX_TREE_OBSERVABLES as i64 + 1;
    let rows = sqlx::query!(
        r#"SELECT o.id AS "id: ObservableId", o.type, o.value, o.tags, o.directives,
                  (SELECT count(*) FROM analysis.detections d
                   WHERE d.root_id = o.root_id AND d.observable_id = o.id) AS "detections!",
                  (SELECT s.size FROM store.objects s
                   WHERE o.type = 'file' AND s.pool = $3 AND s.sha256 = o.value) AS size
           FROM analysis.observables o
           WHERE o.root_id = $1
           ORDER BY o.id
           LIMIT $2"#,
        root,
        limit,
        crate::bucket::ALERT_FILES,
    )
    .fetch_all(pool)
    .await?;
    let mut truncated = rows.len() > MAX_TREE_OBSERVABLES;
    let mut index: HashMap<ObservableId, usize> = HashMap::new();
    let mut observables = Vec::new();
    for row in rows.into_iter().take(MAX_TREE_OBSERVABLES) {
        let kind: ObservableKind = row
            .r#type
            .parse()
            .map_err(|e| DbError::Decode(format!("observable {}: {e}", row.id.0)))?;
        index.insert(row.id, observables.len());
        observables.push(TreeObservable {
            kind,
            value: row.value,
            tags: row.tags,
            directives: row.directives,
            detections: u32::try_from(row.detections).unwrap_or(u32::MAX),
            paths: Vec::new(),
            size: row.size.and_then(|s| u64::try_from(s).ok()),
            pending: Vec::new(),
            download: None,
            relationships: Vec::new(),
        });
    }
    let Some(&this_index) = index.get(&this) else {
        return Err(DbError::Decode(format!(
            "observable {} isn't among its root's first {MAX_TREE_OBSERVABLES}",
            this.0
        )));
    };

    let paths = sqlx::query!(
        r#"SELECT observable_id AS "observable_id: ObservableId", path, yara_meta
           FROM analysis.files WHERE root_id = $1
           ORDER BY created_at, path COLLATE "C""#,
        root,
    )
    .fetch_all(pool)
    .await?;
    for row in paths {
        if let Some(&i) = index.get(&row.observable_id) {
            observables[i].paths.push(TreePath {
                path: row.path,
                yara_meta: row.yara_meta,
            });
        }
    }

    let pending = sqlx::query!(
        r#"SELECT observable_id AS "observable_id: ObservableId", module
           FROM queue.tasks
           WHERE root_id = $1 AND state IN ('queued', 'delayed', 'running')
           ORDER BY id"#,
        root,
    )
    .fetch_all(pool)
    .await?;
    for row in pending {
        if let Some(&i) = index.get(&row.observable_id)
            && !observables[i].pending.contains(&row.module)
        {
            observables[i].pending.push(row.module);
        }
    }

    let relationships = sqlx::query!(
        r#"SELECT r.observable_id AS "observable_id: ObservableId", r.kind,
                  t.id AS "target: ObservableId"
           FROM analysis.relationships r
           JOIN analysis.observables t
             ON t.root_id = r.root_id AND t.type = r.target_type
                AND t.value_hash = r.target_value_hash
           WHERE r.root_id = $1
           ORDER BY r.observable_id, r.kind, r.target_type, r.target_value"#,
        root,
    )
    .fetch_all(pool)
    .await?;
    for row in relationships {
        let (Some(&from), Some(&target)) = (index.get(&row.observable_id), index.get(&row.target))
        else {
            continue;
        };
        let Ok(kind) = serde_json::from_value(Value::String(row.kind.clone())) else {
            continue;
        };
        observables[from]
            .relationships
            .push(TreeRelationship { kind, target });
    }

    let limit = MAX_TREE_RESULTS as i64 + 1;
    let details_of: Vec<String> = details_of.iter().map(|m| (*m).to_owned()).collect();
    let rows = sqlx::query!(
        r#"SELECT id AS "id: ResultId", observable_id AS "observable_id: ObservableId",
                  module, analysis_type, tags, error,
                  CASE WHEN module = ANY($3) THEN details END AS details
           FROM analysis.results WHERE root_id = $1
           ORDER BY id
           LIMIT $2"#,
        root,
        limit,
        &details_of,
    )
    .fetch_all(pool)
    .await?;
    truncated |= rows.len() > MAX_TREE_RESULTS;
    let mut result_index: HashMap<ResultId, usize> = HashMap::new();
    let mut results = Vec::new();
    for row in rows.into_iter().take(MAX_TREE_RESULTS) {
        let Some(&observable) = index.get(&row.observable_id) else {
            continue;
        };
        result_index.insert(row.id, results.len());
        results.push(TreeResult {
            observable,
            module: row.module,
            analysis_type: row.analysis_type,
            tags: row.tags,
            error: row.error,
            detections: 0,
            added: Vec::new(),
            details: row.details,
        });
    }
    // what each result raised, on itself or on its observable, as ace3 counts an analysis's
    // detection points (PLAN.md decision 46)
    let raised = sqlx::query!(
        r#"SELECT result_id AS "result_id!: ResultId", count(*) AS "detections!"
           FROM analysis.detections WHERE root_id = $1 AND result_id IS NOT NULL
           GROUP BY result_id"#,
        root,
    )
    .fetch_all(pool)
    .await?;
    for row in raised {
        if let Some(&result) = result_index.get(&row.result_id) {
            results[result].detections = u32::try_from(row.detections).unwrap_or(u32::MAX);
        }
    }
    let additions = sqlx::query!(
        r#"SELECT result_id AS "result_id: ResultId", observable_id AS "observable_id: ObservableId",
                  path
           FROM analysis.result_additions WHERE root_id = $1
           ORDER BY id"#,
        root,
    )
    .fetch_all(pool)
    .await?;
    let mut wanted = Vec::new();
    for row in additions {
        let (Some(&result), Some(&observable)) = (
            result_index.get(&row.result_id),
            index.get(&row.observable_id),
        ) else {
            continue;
        };
        if let (Some(files), Some(path)) = (&files, &row.path) {
            let o = &observables[observable];
            if o.kind == ObservableKind::File
                && files.wants(path, o.size.unwrap_or(u64::MAX), &o.tags)
                && !wanted.iter().any(|(i, _)| *i == observable)
            {
                wanted.push((observable, o.value.clone()));
            }
        }
        results[result].added.push(TreeAddition {
            observable,
            path: row.path,
        });
    }
    Ok((
        TreeView {
            alert_type,
            analysis_mode,
            this: this_index,
            observables,
            results,
            truncated,
        },
        wanted,
    ))
}

/// What a result changes about its root (`ResultEnvelope::root`): its description, keys merged
/// into its details, as Python's `dict.update` merges them, and links added to its own. A root's details are the `details` its
/// submitter gave in its origin; one with none gets them.
pub async fn change_root(
    tx: &mut Tx<'_>,
    root: Uuid,
    changes: &ace_results::RootChanges,
) -> Result<(), DbError> {
    let details = changes.details.clone().map(Value::Object);
    sqlx::query!(
        r#"UPDATE analysis.roots
           SET description = COALESCE($2, description),
               origin = CASE WHEN $3::jsonb IS NULL THEN origin
                        ELSE jsonb_set(
                            CASE WHEN jsonb_typeof(origin) = 'object' THEN origin ELSE '{}'::jsonb END,
                            '{details}',
                            CASE WHEN jsonb_typeof(origin -> 'details') = 'object'
                                 THEN origin -> 'details' ELSE '{}'::jsonb END || $3::jsonb)
                        END
           WHERE id = $1"#,
        root,
        changes.description.as_deref(),
        details,
    )
    .execute(tx.conn())
    .await?;
    if !changes.pivot_links.is_empty() {
        add_root_pivot_links(tx, root, &changes.pivot_links).await?;
    }
    Ok(())
}

/// Adds `links` to the root's own (PLAN.md decision 53), each once, by its url, icon and text, as
/// ace3's `process_pivot_links` skips a link its target already has, up to `MAX_PIVOT_LINKS`. The
/// caller holds the root's row lock, so two results' links don't race.
async fn add_root_pivot_links(
    tx: &mut Tx<'_>,
    root: Uuid,
    links: &[ace_results::PivotLink],
) -> Result<(), DbError> {
    let had = sqlx::query_scalar!("SELECT pivot_links FROM analysis.roots WHERE id = $1", root)
        .fetch_one(tx.conn())
        .await?;
    let mut kept: Vec<ace_results::PivotLink> = serde_json::from_value(had)
        .map_err(|e| DbError::Decode(format!("root {root}'s pivot links: {e}")))?;
    let before = kept.len();
    for link in links {
        if kept.len() >= ace_results::MAX_PIVOT_LINKS {
            tracing::warn!(%root, "the root has {} pivot links; the rest are dropped", kept.len());
            break;
        }
        if !kept.contains(link) {
            kept.push(link.clone());
        }
    }
    if kept.len() > before {
        sqlx::query!(
            "UPDATE analysis.roots SET pivot_links = $2 WHERE id = $1",
            root,
            serde_json::to_value(&kept)
                .map_err(|e| DbError::Decode(format!("root {root}'s pivot links: {e}")))?,
        )
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}
