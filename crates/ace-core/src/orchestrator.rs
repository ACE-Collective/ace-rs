//! The orchestrator: what happens when a result lands, and when a root's mode changes.
//!
//! A result lands in one transaction with its task's end: the result row, the observables it
//! adds, what it adds to the observable it analyzed and to the one that redirects to, its
//! detections, and the tasks that just became eligible. A detection in a detectable mode turns the root into an alert in
//! correlation mode, as ace3's engine does (`analysis_orchestrator.py`, `_handle_detection_points`),
//! and a mode change reruns eligibility over every observable the root has.
//!
//! Each of these locks the root's row first, so two results landing on one root take turns:
//! the second sees the first's observables and mode, and nothing the first made eligible is
//! missed. Landing a result checks the root's completion last, so the tasks it queues keep the
//! same pass open.
//!
//! The site's global exclusions (`ace_sdk::exclusions`, ace3's `observable_exclusions`) keep every
//! task off an observable they name: eligibility queues nothing for it, not its type step, and the
//! observable modifier's rules don't evaluate it, as ace3's executor drops such a work item before
//! any module, its modifier among them, sees it. The observable stays in the tree.
//!
//! ace3's whitelisting is gone, as ace3 removed it (8617ba8e): a `whitelisted` tag or directive is an
//! ordinary one, which keeps nothing off and doesn't stop a root from alerting.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ace_results::{
    Detection, FieldError, NewObservable, ObservableAdditions, ObservableKind, ObservableRef,
    Registry, ResultEnvelope,
};
use ace_sdk::exclusions::Exclusions;
use serde_json::Value;
use uuid::Uuid;

use crate::cache::{self, CacheSettings};
use crate::db::{DbError, Retryable, Tx};
use crate::eligibility::{self, Catalog, Facts, TaskSeen, check};
use crate::hooks::{self, Hooks};
use crate::limits;
use crate::modes::{CORRELATION, DISPOSITIONED, Modes};
use crate::queue::{self, QueueError, Task, TaskId, TaskState, Worker};
use crate::takes::{self as declared, TakesMode};
use crate::tree::{self, ObservableId, ResultId};
use crate::type_step::{self, TYPE_STEP};

/// A root's task as eligibility reads it (`eligibility_read`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootTask {
    pub id: TaskId,
    pub observable: ObservableId,
    pub module: String,
    pub state: TaskState,
    /// The audit setting marked it as one its declaration would have declined.
    pub declined: bool,
    /// It ended incomplete and runs again: on a new pass (`rerun_all`), or when its observable
    /// changed since its claim (PLAN.md decision 34).
    pub rerun: bool,
}

/// An observable as eligibility reads it (`eligibility_read`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadObservable {
    pub id: ObservableId,
    pub kind: String,
    pub value: String,
    pub directives: Vec<String>,
    pub exclude_modules: Vec<String>,
    pub limit_modules: Vec<String>,
    /// It shows ace3's file_type result (`crate::type_step`).
    pub type_result: bool,
}

/// What eligibility reads of a root, of the observables in `only` when it's given: the
/// observables in id order, the module of each result on them, and their tasks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EligibilityRead {
    pub observables: Vec<ReadObservable>,
    pub results: Vec<(ObservableId, String)>,
    pub tasks: Vec<RootTask>,
}

/// The writes one run of eligibility decides on, over its read of the root under the lock, applied
/// together once every decision is made (issue #44). No read before them comes after a write of
/// the run, so none can see too few tasks; what a read needs of a decision not yet written, the run
/// keeps in memory: a limit's count takes each task queued, queued again or with its mark cleared
/// that the database would count once written (`limits::Counts::decided`).
///
/// `apply` sends the task writes in the order decided: each run of new tasks in one statement
/// (`queue::Pending`), and each task queued again on its own, so the ids, the order eligibility
/// returns them in and the notifications on `ace_rs_tasks` are what each write alone would give.
/// Then the writes that follow from them: audit marks and the automation limit's records, which no
/// trigger reads. Public so a test can reach what `apply` logs.
///
/// The analysis cache's lookups come after `apply` and stay interleaved, each decided and written
/// in turn: a hit lands a result whose own eligibility runs and writes, and the next lookup's
/// limit count reads what it wrote, which no snapshot taken before the hit can hold.
#[derive(Debug, Default)]
pub struct Writes {
    tasks: Vec<TaskWrite>,
    then: Vec<Then>,
}

/// A task eligibility queues, or queues again.
#[derive(Debug)]
enum TaskWrite {
    Queue {
        observable: ObservableId,
        module: String,
    },
    RequeueCancelled(TaskId),
    RequeueIncomplete(TaskId),
}

/// A write that follows the task writes.
#[derive(Debug)]
enum Then {
    /// Marks the task the task write `write` queued, if it was queued.
    MarkWritten {
        write: usize,
        declined: Option<String>,
    },
    /// Marks a task queued before the run.
    Mark {
        task: TaskId,
        declined: Option<String>,
    },
    Hold {
        observable: ObservableId,
        module: String,
        limit: u32,
    },
    /// Drops the limit's record, once the task write `after` has queued its task, when it's given.
    Release {
        observable: ObservableId,
        module: String,
        after: Option<usize>,
    },
}

impl Writes {
    /// A new task of `module` on `observable`. Returns the write's index.
    pub fn queue(&mut self, observable: ObservableId, module: &str) -> usize {
        self.task(TaskWrite::Queue {
            observable,
            module: module.to_owned(),
        })
    }

    /// `task`, cancelled, queued again (`queue::requeue_cancelled`). Returns the write's index.
    pub fn requeue_cancelled(&mut self, task: TaskId) -> usize {
        self.task(TaskWrite::RequeueCancelled(task))
    }

    /// `task`, ended incomplete, queued again (`queue::requeue_incomplete`). Returns the write's
    /// index.
    pub fn requeue_incomplete(&mut self, task: TaskId) -> usize {
        self.task(TaskWrite::RequeueIncomplete(task))
    }

    fn task(&mut self, write: TaskWrite) -> usize {
        self.tasks.push(write);
        self.tasks.len() - 1
    }

    /// Marks the task the write `write` queues (`declared::mark`), once it has an id.
    pub fn mark_written(&mut self, write: usize, declined: Option<&str>) {
        self.then.push(Then::MarkWritten {
            write,
            declined: declined.map(str::to_owned),
        });
    }

    /// Marks `task`, queued before the run, or clears its mark (`declared::mark`).
    pub fn mark(&mut self, task: TaskId, declined: Option<&str>) {
        self.then.push(Then::Mark {
            task,
            declined: declined.map(str::to_owned),
        });
    }

    /// Records `module`'s work on `observable` held back at `limit` (`limits::hold`).
    pub fn hold(&mut self, observable: ObservableId, module: &str, limit: u32) {
        self.then.push(Then::Hold {
            observable,
            module: module.to_owned(),
            limit,
        });
    }

    /// Drops the record of `module`'s work on `observable` held back (`limits::release`): once the
    /// task write `after` has queued its task, when it's given.
    pub fn release(&mut self, observable: ObservableId, module: &str, after: Option<usize>) {
        self.then.push(Then::Release {
            observable,
            module: module.to_owned(),
            after,
        });
    }

    /// Sends the writes and returns the ids of the tasks queued, in the order decided.
    ///
    /// Each was decided over the root's read under its lock, and nothing else writes the root's
    /// tasks while the lock is held, so each lands: a new task has none on its pair, a requeued one
    /// is in the state read. One that doesn't land means that read was wrong, and is logged at
    /// ERROR; what followed from it (its mark, its limit's record dropped) isn't written.
    pub async fn apply(
        self,
        tx: &mut Tx<'_>,
        root: Uuid,
    ) -> Result<Vec<TaskId>, OrchestratorError> {
        let Writes { tasks, then } = self;
        // each task write's id, if it landed
        let mut landed: Vec<Option<TaskId>> = Vec::with_capacity(tasks.len());
        let mut pending = queue::Pending::default();
        for write in &tasks {
            let (task, requeued) = match write {
                TaskWrite::Queue { observable, module } => {
                    pending.push(*observable, module);
                    continue;
                }
                TaskWrite::RequeueCancelled(task) => {
                    flush(tx, root, &mut pending, &mut landed).await?;
                    (*task, queue::requeue_cancelled(tx, *task).await?)
                }
                TaskWrite::RequeueIncomplete(task) => {
                    flush(tx, root, &mut pending, &mut landed).await?;
                    (*task, queue::requeue_incomplete(tx, *task).await?)
                }
            };
            if !requeued {
                tracing::error!(
                    %root,
                    task = task.0,
                    "eligibility decided to queue again a task that wasn't in the state it read: \
                     the limit's count took it as queued"
                );
            }
            landed.push(requeued.then_some(task));
        }
        flush(tx, root, &mut pending, &mut landed).await?;
        for write in then {
            match write {
                Then::MarkWritten { write, declined } => {
                    if let Some(task) = landed.get(write).copied().flatten() {
                        declared::mark(tx, task, declined.as_deref()).await?;
                    }
                }
                Then::Mark { task, declined } => {
                    declared::mark(tx, task, declined.as_deref()).await?;
                }
                Then::Hold {
                    observable,
                    module,
                    limit,
                } => limits::hold(tx, root, observable, &module, limit).await?,
                Then::Release {
                    observable,
                    module,
                    after,
                } => {
                    if after.is_none_or(|write| landed.get(write).copied().flatten().is_some()) {
                        limits::release(tx, root, observable, &module).await?;
                    }
                }
            }
        }
        Ok(landed.into_iter().flatten().collect())
    }
}

/// Queues the new tasks in `pending` in one statement and adds each one's id, if it was queued, to
/// `landed`. One that wasn't is logged at ERROR (`Writes::apply`).
async fn flush(
    tx: &mut Tx<'_>,
    root: Uuid,
    pending: &mut queue::Pending,
    landed: &mut Vec<Option<TaskId>>,
) -> Result<(), QueueError> {
    for flushed in pending.flush(tx, root).await? {
        if flushed.id.is_none() {
            tracing::error!(
                %root,
                observable = flushed.observable.0,
                module = %flushed.module,
                "eligibility decided to queue a task that the root has already, or on an observable \
                 it doesn't hold: the limit's count and record took it as queued"
            );
        }
        landed.push(flushed.id);
    }
    Ok(())
}

/// One row from either the scoped or unscoped eligibility read (`eligibility_read`). Each row is
/// an observable (part 1), a result (part 2) or a task (part 3), with the other parts' columns
/// `None`.
struct EligibilityRow {
    part: i32,
    observable: ObservableId,
    kind: Option<String>,
    value: Option<String>,
    directives: Option<Vec<String>>,
    exclude_modules: Option<Vec<String>>,
    limit_modules: Option<Vec<String>>,
    type_result: Option<bool>,
    module: Option<String>,
    task: Option<TaskId>,
    state: Option<TaskState>,
    declined: Option<bool>,
    rerun: Option<bool>,
}

/// Eligibility's read of a root under its lock: its observables in id order, their results' modules
/// and their tasks, of the observables in `only` when it's given (issue #32, B1). One statement per
/// call, so one round trip and one snapshot: the three reads it was, each a branch of a `UNION ALL`
/// with its own rows, so each is planned as it was on its own. Scoped (`Some`) and unscoped
/// (`None`) use separate statements so Postgres pushes `id = ANY($2)` / `observable_id = ANY($2)`
/// into each branch's index condition under a generic plan too, and unscoped calls cannot switch
/// the scoped statement's plan cache to a whole-root scan (issue #38). Nesting each observable's
/// tasks under it would look them up one observable at a time, where a plan for a root newer than
/// the statistics may choose `tasks_by_root` and read the root's every task for each (issue #30);
/// and the rows as JSON aggregates cost Postgres about 35 ms more than the three reads on a root
/// of 20,000 observables (docs/measurements/task-cost.md, *Steps 5 to 7*).
///
/// A task's observable's changes are a subquery by `(root_id, id)`, evaluated only for a task that
/// ended incomplete, so no plan reads more than one observable a task (issue #30). As a join, the
/// planner read every observable of the root for each task when it estimated the root at one row,
/// as it does for a root newer than the table's statistics.
pub async fn eligibility_read(
    conn: &mut sqlx::PgConnection,
    root: Uuid,
    only: Option<&[i64]>,
    rerun_all: bool,
) -> Result<EligibilityRead, DbError> {
    let rows = match only {
        Some([]) => return Ok(EligibilityRead::default()),
        Some(ids) => {
            sqlx::query_as!(
                EligibilityRow,
                r#"SELECT 1 AS "part!", id AS "observable!: ObservableId", type AS "kind?",
                          value AS "value?", directives AS "directives?",
                          exclude_modules AS "exclude_modules?", limit_modules AS "limit_modules?",
                          type_result AS "type_result?", NULL::text AS "module?",
                          NULL::bigint AS "task?: TaskId",
                          NULL::queue.task_state AS "state?: TaskState",
                          NULL::bool AS "declined?", NULL::bool AS "rerun?"
                   FROM analysis.observables
                   WHERE root_id = $1 AND id = ANY($2)
                   UNION ALL
                   SELECT 2, observable_id, NULL, NULL, NULL, NULL, NULL, NULL, module, NULL, NULL,
                          NULL, NULL
                   FROM analysis.results
                   WHERE root_id = $1 AND observable_id = ANY($2)
                   UNION ALL
                   SELECT 3, t.observable_id, NULL, NULL, NULL, NULL, NULL, NULL, t.module, t.id,
                          t.state, t.declined IS NOT NULL,
                          t.state = 'done' AND t.incomplete
                          AND ($3 OR (SELECT o.changes FROM analysis.observables o
                                      WHERE o.root_id = t.root_id AND o.id = t.observable_id)
                                     > COALESCE(t.seen_changes, -1))
                   FROM queue.tasks t
                   WHERE t.root_id = $1 AND t.observable_id = ANY($2)"#,
                root,
                ids,
                rerun_all,
            )
            .fetch_all(conn)
            .await?
        }
        None => {
            sqlx::query_as!(
                EligibilityRow,
                r#"SELECT 1 AS "part!", id AS "observable!: ObservableId", type AS "kind?",
                          value AS "value?", directives AS "directives?",
                          exclude_modules AS "exclude_modules?", limit_modules AS "limit_modules?",
                          type_result AS "type_result?", NULL::text AS "module?",
                          NULL::bigint AS "task?: TaskId",
                          NULL::queue.task_state AS "state?: TaskState",
                          NULL::bool AS "declined?", NULL::bool AS "rerun?"
                   FROM analysis.observables
                   WHERE root_id = $1
                   UNION ALL
                   SELECT 2, observable_id, NULL, NULL, NULL, NULL, NULL, NULL, module, NULL, NULL,
                          NULL, NULL
                   FROM analysis.results
                   WHERE root_id = $1
                   UNION ALL
                   SELECT 3, t.observable_id, NULL, NULL, NULL, NULL, NULL, NULL, t.module, t.id,
                          t.state, t.declined IS NOT NULL,
                          t.state = 'done' AND t.incomplete
                          AND ($2 OR (SELECT o.changes FROM analysis.observables o
                                      WHERE o.root_id = t.root_id AND o.id = t.observable_id)
                                     > COALESCE(t.seen_changes, -1))
                   FROM queue.tasks t
                   WHERE t.root_id = $1"#,
                root,
                rerun_all,
            )
            .fetch_all(conn)
            .await?
        }
    };
    let mut read = EligibilityRead::default();
    for row in rows {
        let observable = row.observable;
        let missing = |column: &str| {
            DbError::Decode(format!(
                "eligibility's read of observable {}: no {column}",
                observable.0
            ))
        };
        match row.part {
            1 => read.observables.push(ReadObservable {
                id: observable,
                kind: row.kind.ok_or_else(|| missing("type"))?,
                value: row.value.ok_or_else(|| missing("value"))?,
                directives: row.directives.ok_or_else(|| missing("directives"))?,
                exclude_modules: row
                    .exclude_modules
                    .ok_or_else(|| missing("exclude_modules"))?,
                limit_modules: row.limit_modules.ok_or_else(|| missing("limit_modules"))?,
                type_result: row.type_result.ok_or_else(|| missing("type_result"))?,
            }),
            2 => read
                .results
                .push((observable, row.module.ok_or_else(|| missing("module"))?)),
            _ => read.tasks.push(RootTask {
                id: row.task.ok_or_else(|| missing("task"))?,
                observable,
                module: row.module.ok_or_else(|| missing("module"))?,
                state: row.state.ok_or_else(|| missing("state"))?,
                declined: row.declined.ok_or_else(|| missing("declined"))?,
                rerun: row.rerun.ok_or_else(|| missing("rerun"))?,
            }),
        }
    }
    // in id order, as eligibility decides and queues them
    read.observables.sort_by_key(|o| o.id);
    Ok(read)
}

#[derive(Debug, thiserror::Error)]
pub enum OrchestratorError {
    #[error("no root {0}")]
    NoRoot(Uuid),
    #[error(transparent)]
    Queue(#[from] QueueError),
    #[error(transparent)]
    Db(#[from] DbError),
}

impl From<sqlx::Error> for OrchestratorError {
    fn from(error: sqlx::Error) -> Self {
        OrchestratorError::Db(DbError::Sqlx(error))
    }
}

impl Retryable for OrchestratorError {
    fn is_retryable(&self) -> bool {
        match self {
            OrchestratorError::Db(e) => e.is_retryable(),
            OrchestratorError::Queue(e) => e.is_retryable(),
            OrchestratorError::NoRoot(_) => false,
        }
    }
}

/// Which of a root's observables to look at.
#[derive(Debug, Clone, Copy)]
pub enum Scope<'a> {
    All,
    Observables(&'a [ObservableId]),
}

/// What landing a result did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landed {
    pub result: ResultId,
    /// Tasks queued because the result made them eligible, and its QA task if it has QA
    /// matches.
    pub queued: Vec<TaskId>,
    /// The mode the root changed to, when a detection made it an alert.
    pub mode_changed_to: Option<String>,
}

/// What a disposition did to an alert's analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dispositioned {
    pub cancelled: queue::CancelledRoot,
    /// The dispositioned mode's tasks.
    pub queued: Vec<TaskId>,
}

/// The results' schemas, or why they couldn't be made, as made at one generation of the types.
type MadeRegistry = Arc<Result<Registry, String>>;

/// The modules the core runs, and the modes that choose among them.
#[derive(Debug, Clone)]
pub struct Orchestrator {
    /// The components, which a reload of their settings files replaces (`replace_catalog`, PLAN.md
    /// decision 65): every clone shares it, and each use takes the catalog as it is then.
    catalog: Arc<std::sync::RwLock<Arc<Catalog>>>,
    modes: Modes,
    /// The catalog's analysis types and their schemas, built the first time a result is
    /// checked.
    /// Made again when the observable types change (`ObservableKind::generation`), since a schema
    /// lists the types an observable may have.
    registry: Arc<std::sync::Mutex<Option<(u64, MadeRegistry)>>>,
    /// The hooks the core runs over the tree (`crate::hooks`).
    hooks: Hooks,
    /// Whether the modules' declarations keep tasks off the queue or are only audited
    /// (`crate::takes`).
    takes: TakesMode,
    /// The observables no module analyzes (`ace_sdk::exclusions`).
    exclusions: Arc<Exclusions>,
    /// The analysis cache's settings (`crate::cache`).
    cache: CacheSettings,
}

/// The targets of the relationships `result` adds to observables already in the root that are
/// neither in `root` nor added by `result` (PLAN.md decision 37), each once.
async fn unlandable_targets<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    root: Uuid,
    result: &ResultEnvelope<Value>,
) -> Result<Vec<ObservableRef>, DbError> {
    let added: BTreeSet<ObservableRef> = result
        .observables
        .iter()
        .map(|o| ObservableRef::new(o.kind, o.value.clone()))
        .chain(
            result
                .files
                .iter()
                .map(|f| ObservableRef::new(ObservableKind::File, f.sha256.to_hex())),
        )
        .collect();
    let mut targets: Vec<ObservableRef> = Vec::new();
    for additions in [&result.analyzed, &result.redirected]
        .into_iter()
        .chain(result.others.iter().map(|o| &o.additions))
    {
        for relationship in &additions.relationships {
            if !added.contains(&relationship.target) && !targets.contains(&relationship.target) {
                targets.push(relationship.target.clone());
            }
        }
    }
    tree::missing_observables(executor, root, &targets).await
}

/// `additions` without its relationships to `unlandable`.
fn landable<'a>(
    additions: &'a ObservableAdditions,
    unlandable: &[ObservableRef],
) -> Cow<'a, ObservableAdditions> {
    if unlandable.is_empty()
        || !additions
            .relationships
            .iter()
            .any(|r| unlandable.contains(&r.target))
    {
        return Cow::Borrowed(additions);
    }
    let mut kept = additions.clone();
    kept.relationships
        .retain(|r| !unlandable.contains(&r.target));
    Cow::Owned(kept)
}

/// A result with ace3's observable classes' rules applied (`observable_rules`), and the targets of
/// the relationships it adds that are neither in its root nor added by it, which it drops: what its
/// landing reads under the root's lock before it writes anything (`rule`).
struct Ruled<'a> {
    result: Cow<'a, ResultEnvelope<Value>>,
    unlandable: Vec<ObservableRef>,
}

/// `result` ruled for its landing in `root`. A task's end has had the rules applied already
/// (`Api::land`), a kept result may not have; a task's end was refused for the targets
/// (`check_relationship_targets`), a cache hit in another root, or a result landed without that
/// check, drops them.
async fn rule<'a>(
    tx: &mut Tx<'_>,
    root: Uuid,
    module: &str,
    result: &'a ResultEnvelope<Value>,
) -> Result<Ruled<'a>, DbError> {
    let result = crate::observable_rules::apply_to_result(root, module, result);
    let unlandable = unlandable_targets(tx.conn(), root, &result).await?;
    if !unlandable.is_empty() {
        tracing::warn!(
            %root,
            %module,
            "a result related observables to {} not in the root; those relationships are dropped",
            unlandable.len()
        );
    }
    Ok(Ruled { result, unlandable })
}

/// Email delivery values `result` will insert after observable normalization.
pub(crate) fn ruled_delivery_values(
    root: Uuid,
    module: &str,
    result: &ResultEnvelope<Value>,
) -> Vec<String> {
    if !result
        .observables
        .iter()
        .any(|o| o.kind == ObservableKind::EmailDelivery)
    {
        return Vec::new();
    }
    let ruled = crate::observable_rules::apply_to_result(root, module, result);
    ruled
        .observables
        .iter()
        .filter(|o| o.kind == ObservableKind::EmailDelivery)
        .map(|o| o.value.clone())
        .collect()
}

/// What keeping a task's result writes, read before its root's lock (`Orchestrator::plan_keep`).
/// Pre-lock preparation for [`Orchestrator::land_ending`]: read-only analysis-cache checks and
/// level-1 delivery-value advisory locks taken before locking `analysis.roots`.
pub struct PreparedLanding<'r> {
    root: Uuid,
    task: TaskId,
    ending: Ending,
    keep: Option<PlannedKeep<'r>>,
}

struct PlannedKeep<'a> {
    /// The component's key.
    module: String,
    /// The versions its pool sent, and its scans' images.
    probes: BTreeMap<String, String>,
    /// The result to keep, when it may be kept.
    keep: Option<KeptResult<'a>>,
}

struct KeptResult<'a> {
    key: [u8; 32],
    result: &'a ResultEnvelope<Value>,
    file_paths: Vec<i32>,
    /// Its size compressed.
    bytes: usize,
    ttl: std::time::Duration,
}

impl PlannedKeep<'_> {
    /// Writes what was planned, under the root's lock: the versions, the kept result and its
    /// holds, and the root's count of it. `cache::count` reads the root's pass, which a sibling's
    /// end can begin, and adds to the row of the root's pass and module that eligibility's lookups
    /// add their hits and misses to under the lock, so it stays under the lock. `cache::keep` holds
    /// and updates the `store.objects` row of each file it keeps, under the lock, without waiting
    /// for any: each is a file the result adds, which a cacheable module uploads
    /// (`ace_sdk::cache::refusal` refuses one that adds stored files or reads files into its root),
    /// so the landing put it and locked its row before the root's (`Api::land`, issue #48).
    /// `cache::record_probes` locks its module's row, which every root's end of the module would
    /// hold through its wait for its own root's lock if it were taken before, so every root's ends
    /// of the module would queue behind each other's waits.
    async fn write(self, tx: &mut Tx<'_>, task: &Task) -> Result<(), DbError> {
        if !self.probes.is_empty() {
            cache::record_probes(tx, &self.module, &self.probes).await?;
        }
        let Some(kept) = self.keep else {
            return Ok(());
        };
        cache::keep(
            tx,
            &cache::Keep {
                key: kept.key,
                module: &self.module,
                observable_type: task.observable.kind.as_str(),
                observable_value: task.observable.value.as_str(),
                result: kept.result,
                file_paths: kept.file_paths,
                ttl: kept.ttl,
            },
        )
        .await?;
        cache::count(
            tx,
            task.root,
            &self.module,
            cache::Activity::Kept { bytes: kept.bytes },
            std::time::Duration::ZERO,
        )
        .await
    }
}

/// How a task's result ends it (`Orchestrator::land_ending`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// Done, and kept by the analysis cache where its module's results are kept.
    Done,
    /// Done, and not kept (`Outcome::DoneNotKept`, PLAN.md decision 47).
    DoneNotKept,
    /// Done, and kept for at most this long (`Outcome::DoneKeptFor`): the shorter of it and its
    /// module's time to live.
    DoneKeptFor(std::time::Duration),
    /// As far as it goes, run again on a change (`Outcome::Incomplete`, PLAN.md decision 34), and
    /// not kept.
    Incomplete,
}

/// Why a result was refused before anything from it was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    pub error: String,
    /// Each field that failed the type's schema, by JSON pointer.
    pub fields: Vec<FieldError>,
}

impl Orchestrator {
    pub fn new(catalog: Catalog, modes: Modes) -> Self {
        Orchestrator {
            catalog: Arc::new(std::sync::RwLock::new(Arc::new(catalog))),
            modes,
            registry: Arc::default(),
            hooks: Hooks::none(),
            takes: TakesMode::default(),
            exclusions: Arc::new(Exclusions::ace3()),
            cache: CacheSettings::default(),
        }
    }

    /// This orchestrator, with the analysis cache on or off as `cache` says (`crate::cache`). A new
    /// one has ace3's default: on, for the modules that opt in.
    pub fn with_cache(mut self, cache: CacheSettings) -> Self {
        self.cache = cache;
        self
    }

    pub fn cache(&self) -> &CacheSettings {
        &self.cache
    }

    /// This orchestrator, keeping every task off the observables `exclusions` name. A new one has
    /// ace3's defaults (`Exclusions::ace3`).
    pub fn with_exclusions(mut self, exclusions: Exclusions) -> Self {
        self.exclusions = Arc::new(exclusions);
        self
    }

    pub fn exclusions(&self) -> &Exclusions {
        &self.exclusions
    }

    /// This orchestrator, applying or auditing the modules' declarations (`crate::takes`).
    pub fn with_takes(mut self, takes: TakesMode) -> Self {
        self.takes = takes;
        self
    }

    pub fn takes(&self) -> TakesMode {
        self.takes
    }

    /// This orchestrator, running `hooks` (`crate::hooks`).
    pub fn with_hooks(mut self, hooks: Hooks) -> Self {
        self.hooks = hooks;
        self
    }

    pub fn hooks(&self) -> &Hooks {
        &self.hooks
    }

    /// Checks a result before it lands (PLAN.md 2.15): its type is the one `module`'s manifest
    /// says it writes, and it passes that type's JSON Schema.
    pub fn check_result(&self, module: &str, result: &Value) -> Result<(), Rejected> {
        let rejected = |error: String| Rejected {
            error,
            fields: Vec::new(),
        };
        let catalog = self.catalog();
        let manifest = catalog
            .get(module)
            .ok_or_else(|| rejected(format!("no module {module} in the catalog")))?;
        let name = result.get("analysis_type").and_then(Value::as_str);
        let version = result.get("schema_version").and_then(Value::as_u64);
        if name != Some(manifest.output.name) || version != Some(u64::from(manifest.output.version))
        {
            return Err(rejected(format!(
                "{module} writes {} version {}, not {} version {}",
                manifest.output.name,
                manifest.output.version,
                name.unwrap_or("nothing"),
                version.map_or("none".to_owned(), |v| v.to_string()),
            )));
        }
        if let Some(others) = result.get("others").and_then(Value::as_array)
            && !others.is_empty()
        {
            let Some(allowed) = manifest.adds_to_others else {
                return Err(rejected(format!(
                    "{module} doesn't declare what it adds to other observables (Module::ADDS_TO_OTHERS)"
                )));
            };
            for other in others {
                let additions: ace_results::ObservableAdditions =
                    serde_json::from_value(other.get("additions").cloned().unwrap_or_default())
                        .map_err(|e| rejected(format!("an entry of others doesn't read: {e}")))?;
                if let Some(why) = allowed.refusal(&additions) {
                    return Err(rejected(format!(
                        "{module} doesn't declare {why} among what it adds to other observables \
                         (Module::ADDS_TO_OTHERS)"
                    )));
                }
            }
        }
        // what a result limits the analysis of what it adds to is only what it declares (PLAN.md
        // decision 48)
        let limits = ["observables", "files"]
            .into_iter()
            .filter_map(|key| result.get(key).and_then(Value::as_array))
            .flatten()
            .filter_map(|added| added.get("limit_modules").and_then(Value::as_array))
            .flatten();
        for limit in limits {
            let name = limit.as_str().unwrap_or_default();
            if !manifest.limits_analysis_to.contains(&name) {
                return Err(rejected(format!(
                    "{module} doesn't declare that it limits what it adds to {limit} \
                     (Module::LIMITS_ANALYSIS_TO)"
                )));
            }
        }
        if let Some(root) = result.get("root").filter(|root| !root.is_null()) {
            let changes = |key: &str| root.get(key).is_some_and(|v| !v.is_null());
            if (changes("description") || changes("details")) && !manifest.sets_root {
                return Err(rejected(format!(
                    "{module} doesn't declare that it changes its root (Module::SETS_ROOT)"
                )));
            }
            let links = root
                .get("pivot_links")
                .and_then(Value::as_array)
                .is_some_and(|links| !links.is_empty());
            if links && !manifest.adds_root_pivot_links {
                return Err(rejected(format!(
                    "{module} doesn't declare that it adds links to its root \
                     (Module::ADDS_ROOT_PIVOT_LINKS)"
                )));
            }
        }
        let generation = ace_results::ObservableKind::generation();
        let made = {
            let mut cached = self
                .registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match cached.as_ref() {
                Some((made, registry)) if *made == generation => registry.clone(),
                _ => {
                    // a module's instances share its analysis type, listed once
                    let mut modules = BTreeSet::new();
                    let catalog = self.catalog();
                    let outputs: Vec<_> = catalog
                        .iter()
                        .filter(|c| modules.insert(c.manifest.name))
                        .map(|c| c.manifest.output)
                        .collect();
                    let registry = Arc::new(Registry::new(&outputs).map_err(|e| e.to_string()));
                    *cached = Some((generation, registry.clone()));
                    registry
                }
            }
        };
        let registry = made
            .as_ref()
            .as_ref()
            .map_err(|e| rejected(format!("the catalog's analysis types: {e}")))?;
        registry.validate(result).map_err(|invalid| Rejected {
            error: invalid.to_string(),
            fields: invalid.fields().to_vec(),
        })
    }

    /// Checks the relationships a result adds to observables already in the root (`analyzed`,
    /// `redirected`, `others`; PLAN.md decision 37) before it lands: each target must be in the
    /// root or added by the result, as ace3's `add_relationship` takes an observable of the tree.
    pub async fn check_relationship_targets<'e>(
        &self,
        executor: impl sqlx::PgExecutor<'e>,
        root: Uuid,
        result: &ResultEnvelope<Value>,
    ) -> Result<Result<(), Rejected>, DbError> {
        let missing = unlandable_targets(executor, root, result).await?;
        Ok(match missing.first() {
            None => Ok(()),
            Some(target) => Err(Rejected {
                error: format!(
                    "a relationship's target {}:{} is neither in the root nor added by the result",
                    target.kind, target.value
                ),
                fields: Vec::new(),
            }),
        })
    }

    /// The components as they are now.
    pub fn catalog(&self) -> Arc<Catalog> {
        // a poisoned lock still holds a catalog: a panic while swapping one Arc for another leaves
        // either
        self.catalog
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replaces the components, for every clone of this orchestrator, as a reload of their settings
    /// files makes them; a task, a landing or a hooks run that started takes the catalog it began
    /// with.
    pub fn replace_catalog(&self, catalog: Catalog) {
        *self
            .catalog
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(catalog);
    }

    pub fn modes(&self) -> &Modes {
        &self.modes
    }

    /// Queues every eligible (observable, module) pair in `scope` that has no task yet. With
    /// `requeue_cancelled`, a cancelled task whose module is eligible runs again, as after a
    /// mode change.
    pub async fn queue_eligible(
        &self,
        tx: &mut Tx<'_>,
        root: Uuid,
        scope: Scope<'_>,
        requeue_cancelled: bool,
    ) -> Result<Vec<TaskId>, OrchestratorError> {
        let mut locked = queue::lock_root(tx, root).await?;
        let state = root_state(&locked)?;
        if state.cancelled {
            return Ok(Vec::new());
        }
        self.queue_eligible_locked(&mut locked, &state.mode, scope, requeue_cancelled)
            .await
    }

    /// `queue_eligible` with the root locked. Its future is boxed: a hit it finds lands a result,
    /// whose eligibility runs this again (`try_hit`).
    fn queue_eligible_locked<'a>(
        &'a self,
        locked: &'a mut queue::LockedRoot<'_, '_>,
        mode: &'a str,
        scope: Scope<'a>,
        requeue_cancelled: bool,
    ) -> QueueFuture<'a> {
        Box::pin(self.queue_eligible_unboxed(locked, mode, scope, requeue_cancelled, false))
    }

    /// `queue_eligible_locked` for a new pass of the root, which runs again every task that ended
    /// incomplete, changed or not (PLAN.md decision 34), as well as what a disposition cancelled.
    fn queue_eligible_pass<'a>(
        &'a self,
        locked: &'a mut queue::LockedRoot<'_, '_>,
        mode: &'a str,
    ) -> QueueFuture<'a> {
        Box::pin(self.queue_eligible_unboxed(locked, mode, Scope::All, true, true))
    }

    async fn queue_eligible_unboxed(
        &self,
        locked: &mut queue::LockedRoot<'_, '_>,
        mode: &str,
        scope: Scope<'_>,
        requeue_cancelled: bool,
        rerun_all: bool,
    ) -> Result<Vec<TaskId>, OrchestratorError> {
        let root = locked.root();
        // what the mode runs and the binary has: a dependency outside it never has a result
        let components = self.catalog();
        let catalog = components.keys();
        let mut mode_modules = self.modes.modules_in(mode);
        mode_modules.retain(|m| catalog.contains(m));
        let only: Option<Vec<i64>> = match scope {
            Scope::All => None,
            Scope::Observables(ids) => Some(ids.iter().map(|id| id.0).collect()),
        };
        // the observables, their results and their tasks, in one statement (issue #32)
        let read = eligibility_read(locked.tx().conn(), root, only.as_deref(), rerun_all).await?;
        let observables = read.observables;
        let mut results: BTreeMap<ObservableId, BTreeSet<String>> = BTreeMap::new();
        for (observable, module) in read.results {
            results.entry(observable).or_default().insert(module);
        }
        let mut tasks: BTreeMap<(ObservableId, String), (TaskId, TaskState, bool)> =
            BTreeMap::new();
        // the tasks that ended incomplete and run again (PLAN.md decision 34): every one on a new
        // pass, otherwise each whose observable changed since its claim
        let mut rerun: BTreeSet<(ObservableId, String)> = BTreeSet::new();
        for task in read.tasks {
            if task.rerun {
                rerun.insert((task.observable, task.module.clone()));
            }
            tasks.insert(
                (task.observable, task.module),
                (task.id, task.state, task.declined),
            );
        }

        // each observable's tasks by component, as a dependency's settling reads them
        let mut seen: BTreeMap<ObservableId, BTreeMap<&str, TaskSeen>> = BTreeMap::new();
        for ((observable, key), (_, state, _)) in &tasks {
            let state = match state {
                TaskState::Done | TaskState::Failed => TaskSeen::Ended,
                TaskState::Cancelled => TaskSeen::None,
                _ => TaskSeen::Active,
            };
            seen.entry(*observable)
                .or_default()
                .insert(key.as_str(), state);
        }
        let no_tasks = BTreeMap::new();
        let none = BTreeSet::new();
        // a file's type step, queued first and alone where something reads the type
        // (`crate::type_step`)
        // the catalog as it is now, for the whole landing
        let catalog = self.catalog();
        let type_step = catalog.component(TYPE_STEP);
        let reads_type: BTreeSet<&str> = catalog
            .iter()
            .filter(|component| component.takes.reads().file_type)
            .map(|component| component.key.as_str())
            .collect();
        // the files with no type step but a type kept for their bytes that their settled path
        // can use, which need no step of their own
        let untyped: Vec<ObservableId> = observables
            .iter()
            .filter(|o| o.kind == "file")
            .filter(|o| {
                matches!(
                    tasks.get(&(o.id, TYPE_STEP.to_owned())),
                    None | Some((_, TaskState::Cancelled, _))
                )
            })
            .map(|o| o.id)
            .collect();
        let kept = if type_step.is_some() && !untyped.is_empty() {
            type_step::kept(locked.tx().conn(), root, &untyped, catalog.type_tests()).await?
        } else {
            BTreeMap::new()
        };
        // every write the run decides on, sent once every decision is made (issue #44): nothing
        // before `apply` below writes, so every read here sees the root as read under the lock
        let mut writes = Writes::default();
        // what each analysis type's automation limit counts (`crate::limits`)
        let mut counts = limits::Counts::default();
        // each observable's eligible components first, then the facts their declarations read,
        // read once for every observable that has a declaring component (`crate::takes`)
        let mut eligible: Vec<Eligible> = Vec::new();
        let mut declaring = Vec::new();
        for observable in &observables {
            let kind: ObservableKind = observable
                .kind
                .parse()
                .map_err(|e| DbError::Decode(format!("observable {}: {e}", observable.id.0)))?;
            // a globally excluded observable gets no task at all, not even its type step
            if self
                .exclusions
                .excludes(&observable.kind, &observable.value)
            {
                eligible.push(Eligible {
                    kind,
                    components: Vec::new(),
                    settled: BTreeSet::new(),
                    open: false,
                });
                continue;
            }
            let facts = Facts {
                kind,
                directives: &observable.directives,
                exclude_modules: &observable.exclude_modules,
                limit_modules: &observable.limit_modules,
            };
            // the components that won't store a result for it, which meets a dependency on them
            // (`eligibility::settle`, PLAN.md decision 30)
            let mut settled: BTreeSet<&str> = results
                .get(&observable.id)
                .unwrap_or(&none)
                .iter()
                .map(String::as_str)
                .collect();
            // ace3's file_type result, built from the file's type, is the dependency's result
            if observable.type_result {
                settled.insert(TYPE_STEP);
            }
            let tasks_on = seen.get(&observable.id).unwrap_or(&no_tasks);
            eligibility::settle(&catalog, facts, &mode_modules, &mut settled, |key| {
                tasks_on.get(key).copied().unwrap_or(TaskSeen::None)
            });
            let mut components: Vec<&ace_sdk::Component> = catalog
                .iter()
                .filter(|component| component.key != TYPE_STEP)
                .filter(|component| check(component, facts, &mode_modules, &settled).is_ok())
                .collect();
            let mut gated = false;
            if kind == ObservableKind::File
                && let Some(step) = type_step
            {
                // typed where ace3's file_type would run, so its result shows where ace3's does,
                // or where a module the mode runs on the file declares on the type
                let shows = check(step, facts, &mode_modules, &settled).is_ok();
                let wanted = shows
                    || components
                        .iter()
                        .any(|c| reads_type.contains(c.key.as_str()));
                // a type kept from other bytes' step serves once ace3's result shows, if it must
                let reused =
                    kept.contains_key(&observable.id) && (observable.type_result || !shows);
                let step_task = tasks.get(&(observable.id, TYPE_STEP.to_owned()));
                let ended = match step_task {
                    Some((_, TaskState::Done | TaskState::Failed, _)) => true,
                    // a step queued or running is waited for
                    Some((_, state, _)) if *state != TaskState::Cancelled => false,
                    // nothing reads the type, or the kept one serves: the rest is queued at once
                    _ if !wanted || reused => true,
                    None => {
                        writes.queue(observable.id, TYPE_STEP);
                        counts.decided(step.manifest.output.name);
                        false
                    }
                    Some((id, _, marked)) => {
                        if requeue_cancelled {
                            writes.requeue_cancelled(*id);
                            // a mark it carries stays, which keeps it out of the count
                            if !marked {
                                counts.decided(step.manifest.output.name);
                            }
                        }
                        false
                    }
                };
                // nothing else on the file until its type step has ended
                if !ended {
                    components.clear();
                    gated = true;
                }
            }
            if components.iter().any(|c| !c.takes.is_everything()) {
                declaring.push(observable.id);
            }
            eligible.push(Eligible {
                kind,
                components,
                settled,
                open: !gated,
            });
        }
        let needs = declared::Needs::of(catalog.iter());
        let mut held = if declaring.is_empty() {
            BTreeMap::new()
        } else {
            declared::held(locked.tx(), root, &declaring, &needs).await?
        };
        let nothing_held = declared::Held::default();
        // the tasks a kept result may stand in for, looked up once everything else is queued
        // (`crate::cache`)
        let mut cacheable = Vec::new();
        for (observable, eligible) in observables.iter().zip(eligible) {
            let Eligible {
                kind,
                mut components,
                mut settled,
                open,
            } = eligible;
            let rules = Facts {
                kind,
                directives: &observable.directives,
                exclude_modules: &observable.exclude_modules,
                limit_modules: &observable.limit_modules,
            };
            let has_result = results.get(&observable.id).unwrap_or(&none);
            let tasks_on = seen.get(&observable.id).unwrap_or(&no_tasks);
            let mut looked: BTreeSet<&str> = components.iter().map(|c| c.key.as_str()).collect();
            // a component its declaration declines or its limit holds gets no task, which meets a
            // dependency on it, so what depends on it is looked at again (PLAN.md decision 30)
            while !components.is_empty() {
                if !held.contains_key(&observable.id)
                    && components.iter().any(|c| !c.takes.is_everything())
                {
                    held.extend(declared::held(locked.tx(), root, &[observable.id], &needs).await?);
                }
                let facts = held.get(&observable.id).unwrap_or(&nothing_held).facts(
                    kind,
                    &observable.directives,
                    mode,
                );
                let mut no_task = false;
                for component in std::mem::take(&mut components) {
                    let key = component.key.as_str();
                    let task = tasks.get(&(observable.id, key.to_owned()));
                    let again = rerun.contains(&(observable.id, key.to_owned()));
                    // a result with no task is one the cache wrote; one whose task ended incomplete
                    // runs again on a change (PLAN.md decision 34)
                    if has_result.contains(key) && !again {
                        continue;
                    }
                    // the module's declaration over what the core holds now (`crate::takes`)
                    let declined = component.takes.check(&facts).err();
                    if declined.is_some() && self.takes == TakesMode::Applied {
                        if task.is_none() {
                            no_task |= settled.insert(key);
                        }
                        continue;
                    }
                    // ace3's automation limit, after every other rule and before the cache
                    // (`crate::limits`); a task the audit queues only to mark isn't held to it
                    let limit = declined
                        .is_none()
                        .then(|| self.limit_for(component, &observable.directives))
                        .flatten();
                    if task.is_none() && declined.is_none() && cache::caches(&self.cache, component)
                    {
                        // its limit is checked where its lookup is made, below
                        cacheable.push((
                            observable.id,
                            kind,
                            observable.value.as_str(),
                            component,
                            limit,
                        ));
                        continue;
                    }
                    let requeued =
                        matches!(task, Some((_, TaskState::Cancelled, _))) && requeue_cancelled;
                    if let Some(limit) = limit
                        && (task.is_none() || requeued || again)
                    {
                        let (analysis_type, modules) = self.same_type(component);
                        // the count's first read counts the tasks decided on before it
                        // (`limits::Counts::decided`); a rerun's own result counts, as ace3 counts
                        // the analysis it reruns, and one held back isn't waited for, since its
                        // result is there already
                        if counts
                            .get(locked.tx(), root, analysis_type, &modules)
                            .await?
                            >= limit
                        {
                            if !again {
                                writes.hold(observable.id, key, limit);
                            }
                            if task.is_none() {
                                no_task |= settled.insert(key);
                            }
                            continue;
                        }
                    }
                    // the task queued or queued again: the read under the lock says it has none
                    // or is in the state its requeue takes, so each lands (`Writes::apply`)
                    let write = match task {
                        None => Some(writes.queue(observable.id, key)),
                        Some((id, TaskState::Cancelled, _)) if requeue_cancelled => {
                            Some(writes.requeue_cancelled(*id))
                        }
                        Some((id, TaskState::Done, _)) if again => {
                            Some(writes.requeue_incomplete(*id))
                        }
                        Some(_) => None,
                    };
                    let marked = matches!(task, Some((_, _, true)));
                    if let Some(write) = write {
                        let analysis_type = component.manifest.output.name;
                        // the database counts it once written unless it ends up marked: audited, a
                        // task is marked as its declaration says; applied, a requeued one keeps
                        // its mark
                        let unmarked = match self.takes {
                            TakesMode::Audit => declined.is_none(),
                            _ => !marked,
                        };
                        if unmarked {
                            counts.decided(analysis_type);
                        }
                        // every task of a type counts toward its limit, a task of a component with
                        // none among them, but not one the audit queues only to mark, nor a rerun,
                        // whose result counts already
                        if declined.is_none() && !again {
                            counts.add(analysis_type);
                        }
                        if limit.is_some() {
                            // a new task's record goes whether or not it lands, as it always has
                            writes.release(observable.id, key, task.is_some().then_some(write));
                        }
                    }
                    if self.takes == TakesMode::Audit {
                        // a task queued now is marked if the declaration declines it; one queued
                        // earlier and marked is cleared once it takes it, which is when the core
                        // would have queued it without the setting
                        match (write, task) {
                            // a new task is unmarked; a requeued one may carry an old mark
                            (Some(write), _) if declined.is_some() || marked => {
                                writes.mark_written(write, declined);
                            }
                            (None, Some((id, state, true))) if declined.is_none() => {
                                writes.mark(*id, None);
                                // cleared, an active task is one the database counts
                                if state.is_active() {
                                    counts.decided(component.manifest.output.name);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                if !no_task || !open {
                    break;
                }
                eligibility::settle(&catalog, rules, &mode_modules, &mut settled, |key| {
                    tasks_on.get(key).copied().unwrap_or(TaskSeen::None)
                });
                components = catalog
                    .iter()
                    .filter(|component| component.key != TYPE_STEP)
                    .filter(|component| !looked.contains(component.key.as_str()))
                    .filter(|component| check(component, rules, &mode_modules, &settled).is_ok())
                    .collect();
                looked.extend(components.iter().map(|c| c.key.as_str()));
            }
        }
        // every decision is made: the writes go now, before the cache's lookups, which come after
        // them as they would on their own
        let mut queued = writes.apply(locked.tx(), root).await?;
        // a hit lands a result whose own eligibility writes, and the next lookup's count reads what
        // it wrote, so each is decided and written in turn
        for (observable, kind, value, component, limit) in cacheable {
            // counted from the database: a hit before this one may have landed results and queued
            // tasks of its own
            if let Some(limit) = limit {
                let (analysis_type, modules) = self.same_type(component);
                if limits::count(locked.tx(), root, analysis_type, &modules).await? >= limit {
                    limits::hold(locked.tx(), root, observable, &component.key, limit).await?;
                    continue;
                }
                limits::release(locked.tx(), root, observable, &component.key).await?;
            }
            // a hit's eligibility can reach what's left here, and its detection can change the
            // mode, which reruns all of it
            match self
                .try_hit(locked, mode, observable, kind, value, component)
                .await?
            {
                Hit::Landed(landed) => {
                    queued.extend(landed.queued);
                    if landed.mode_changed_to.is_some() {
                        break;
                    }
                }
                Hit::Taken => {}
                Hit::Miss | Hit::Wait => {
                    queued.extend(
                        queue::enqueue(locked.tx(), root, observable, &component.key).await?,
                    );
                }
            }
        }
        Ok(queued)
    }

    /// `component`'s automation limit on an observable with `directives`, unless the observable
    /// lifts it (`crate::limits`).
    fn limit_for(&self, component: &ace_sdk::Component, directives: &[String]) -> Option<u32> {
        component.automation_limit.filter(|_| {
            !directives
                .iter()
                .any(|d| d == limits::IGNORE_AUTOMATION_LIMITS)
        })
    }

    /// `component`'s analysis type, and the keys of every component that writes it, which its limit
    /// counts together, as ace3 counts a root's analyses of one type.
    fn same_type<'c>(&'c self, component: &'c ace_sdk::Component) -> (&'c str, Vec<String>) {
        let analysis_type = component.manifest.output.name;
        let catalog = self.catalog();
        let modules = catalog
            .iter()
            .filter(|c| c.manifest.output.name == analysis_type)
            .map(|c| c.key.clone())
            .collect();
        (analysis_type, modules)
    }

    /// What a task of `module` that ended with no result frees: when its type has an automation
    /// limit, a place for the work the limit held back in the root, for which eligibility runs
    /// again, oldest observable first (`crate::limits`).
    pub async fn limit_freed(
        &self,
        locked: &mut queue::LockedRoot<'_, '_>,
        module: &str,
    ) -> Result<Vec<TaskId>, OrchestratorError> {
        let root = locked.root();
        let catalog = self.catalog();
        let Some(component) = catalog.component(module) else {
            return Ok(Vec::new());
        };
        let (_, modules) = self.same_type(component);
        if !catalog
            .iter()
            .any(|c| modules.contains(&c.key) && c.automation_limit.is_some())
        {
            return Ok(Vec::new());
        }
        let held = limits::held(locked.tx(), root, &modules).await?;
        if held.is_empty() {
            return Ok(Vec::new());
        }
        let state = root_state(locked)?;
        if state.cancelled {
            return Ok(Vec::new());
        }
        self.queue_eligible_locked(locked, &state.mode, Scope::Observables(&held), false)
            .await
    }

    /// What a task of `module` on `observable` that ended with no result frees: it is settled
    /// there, so a module that depends on it may run on the observable now (PLAN.md decision 30),
    /// for which eligibility runs again on the observable. A type step's end already ran it
    /// (`type_step_ended`).
    pub async fn dependency_ended(
        &self,
        locked: &mut queue::LockedRoot<'_, '_>,
        observable: ObservableId,
        module: &str,
    ) -> Result<Vec<TaskId>, OrchestratorError> {
        let catalog = self.catalog();
        if module == TYPE_STEP
            || !catalog
                .iter()
                .any(|c| c.manifest.depends_on.contains(&module))
        {
            return Ok(Vec::new());
        }
        let state = root_state(locked)?;
        if state.cancelled {
            return Ok(Vec::new());
        }
        self.queue_eligible_locked(
            locked,
            &state.mode,
            Scope::Observables(&[observable]),
            false,
        )
        .await
    }

    /// Writes the result kept for `component` on an observable, if there is one, as its task's end
    /// would (`crate::cache`).
    #[allow(clippy::too_many_arguments)]
    async fn try_hit(
        &self,
        locked: &mut queue::LockedRoot<'_, '_>,
        mode: &str,
        observable: ObservableId,
        kind: ObservableKind,
        value: &str,
        component: &ace_sdk::Component,
    ) -> Result<Hit, OrchestratorError> {
        let root = locked.root();
        // what an earlier hit's eligibility did since this was gathered
        let taken = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT FROM analysis.results
                              WHERE root_id = $1 AND observable_id = $2 AND module = $3)
                   OR EXISTS (SELECT FROM queue.tasks
                              WHERE root_id = $1 AND observable_id = $2 AND module = $3)
               AS "taken!""#,
            root,
            observable as ObservableId,
            &component.key,
        )
        .fetch_one(locked.tx().conn())
        .await?;
        if taken {
            return Ok(Hit::Taken);
        }
        // a hit or a miss is counted in the pass it lands or queues in (`crate::metrics`)
        queue::begin_pass(locked.tx(), root).await?;
        let started = std::time::Instant::now();
        let Some(kept) = self.kept_for(locked.tx(), component, kind, value).await? else {
            return missed(locked.tx(), root, &component.key, started).await;
        };
        // a result that adds files names them after its file's path, which is settled first, as a
        // lease would settle it, or else the task waits for its lease to settle it; one that puts
        // them under its observable's name doesn't need it
        let named = matches!(
            component.manifest.cache.map(|cache| cache.paths),
            Some(ace_sdk::cache::CachePaths::Named(_))
        );
        let analyzed = if kept.files.is_empty() || !named {
            None
        } else {
            match settleable_path(locked.tx(), &self.catalog(), root, observable).await? {
                Some(path) => Some(path),
                None => return Ok(Hit::Wait),
            }
        };
        let Some(envelope) = cache::for_path(component, &kept, analyzed.as_deref()) else {
            return missed(locked.tx(), root, &component.key, started).await;
        };
        match cache::hold_files_under_root(locked.tx(), root, &kept).await? {
            cache::Holding::Held => {}
            cache::Holding::Gone => {
                return missed(locked.tx(), root, &component.key, started).await;
            }
            cache::Holding::Locked => {
                // a fallback taken: the hit waits for the task's lease, whose lookup (`Api::leased`'s
                // `land_kept`) holds the files with no root's lock and lands the kept result
                tracing::info!(
                    %root, module = %component.key, observable = observable.0, kept = kept.id,
                    "a kept result's file is another transaction's now; its task is queued, and its \
                     lease lands the kept result"
                );
                return missed(locked.tx(), root, &component.key, started).await;
            }
        }
        let delivery_values = ruled_delivery_values(root, &component.key, &envelope);
        if !delivery_values.is_empty() {
            let delivery_refs: Vec<&str> = delivery_values.iter().map(String::as_str).collect();
            if !crate::remediation_coverage::try_lock_delivery_values_shared_in(
                locked.tx(),
                &delivery_refs,
            )
            .await?
            {
                // A remediation write holds the exclusive delivery-value lock; defer the cache hit
                // to the task lease (`Api::land_kept`) so we never wait on level 1 while holding
                // `analysis.roots FOR NO KEY UPDATE` (level 2).
                tracing::info!(
                    %root, module = %component.key, observable = observable.0, kept = kept.id,
                    "a kept result's email_delivery is locked by a remediation write; queueing the \
                     task so its lease lands the kept result"
                );
                return missed(locked.tx(), root, &component.key, started).await;
            }
        }
        let lookup = started.elapsed();
        cache::count(
            locked.tx(),
            root,
            &component.key,
            cache::Activity::Hit,
            lookup,
        )
        .await?;
        tracing::debug!(%root, module = %component.key, kept = kept.id, "a kept result stands in for a task");
        // the mode the caller locked the root in; the hooks' marks aren't passed down, so
        // `mark_due` writes them as before
        let hit_state = queue::RootState {
            pass: locked.pass().unwrap_or(0),
            mode: mode.to_owned(),
            cancelled: false,
            alerted: true,
            marked: hooks::Marked::UNKNOWN,
        };
        let landed = self
            .apply_hit(
                locked,
                &hit_state,
                observable,
                kind,
                &component.key,
                &envelope,
                kept.created_at,
            )
            .await?;
        Ok(Hit::Landed(landed))
    }

    /// The result kept for `component` on an observable of `kind` and `value` that hasn't expired,
    /// under the key the core can make now.
    pub async fn kept_for(
        &self,
        tx: &mut Tx<'_>,
        component: &ace_sdk::Component,
        kind: ObservableKind,
        value: &str,
    ) -> Result<Option<cache::Kept>, OrchestratorError> {
        let Some(extended) = cache::extended(tx, component, value, None).await? else {
            return Ok(None);
        };
        let Some(key) = cache::key(component, kind.as_str(), value, &extended) else {
            return Ok(None);
        };
        Ok(cache::find(tx, &key).await?)
    }

    /// Ends a leased task with a kept result in place of its run (`crate::cache`): the task is done,
    /// and the result lands as a task's would. The caller found it with `kept_for` and holds its
    /// files for the root (`cache::hold_files`).
    pub async fn land_kept(
        &self,
        tx: &mut Tx<'_>,
        worker: &Worker,
        task: &Task,
        envelope: &ResultEnvelope<Value>,
        cached_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<Landed, OrchestratorError> {
        let delivery_values = ruled_delivery_values(task.root, &task.module, envelope);
        if !delivery_values.is_empty() {
            let delivery_refs: Vec<&str> = delivery_values.iter().map(String::as_str).collect();
            crate::remediation_coverage::lock_delivery_values_shared_in(tx, &delivery_refs).await?;
        }
        let mut locked = queue::lock_task_end(tx, task.root, task.id).await?;
        let state = root_state(&locked)?;
        let ruled = rule(locked.tx(), task.root, &task.module, envelope).await?;
        let stored = self
            .end_storing(&mut locked, worker, task, &ruled, false, Some(cached_at))
            .await?;
        // a lookup at the lease counts its hit; a miss there was counted when the task was queued
        cache::count(
            locked.tx(),
            task.root,
            &task.module,
            cache::Activity::Hit,
            std::time::Duration::ZERO,
        )
        .await?;
        self.apply_stored(
            &mut locked,
            &state,
            task.observable.id,
            task.observable.kind,
            &task.module,
            &ruled,
            (stored.result, stored.replaced),
            true,
        )
        .await
    }

    /// Ends `task` done with `ruled` as its result, stored in the same statement
    /// (`Worker::finish_storing`), and reports a task a declaration declined, under the audit.
    #[allow(clippy::too_many_arguments)]
    async fn end_storing(
        &self,
        locked: &mut queue::LockedRoot<'_, '_>,
        worker: &Worker,
        task: &Task,
        ruled: &Ruled<'_>,
        incomplete: bool,
        cached_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<queue::Stored, OrchestratorError> {
        let columns = tree::ResultColumns::of(&ruled.result, cached_at)?;
        let stored = worker
            .finish_storing(locked, task.id, incomplete, &columns)
            .await?;
        // the end's statement returns the task's mark, which the audit read again before
        if self.takes == TakesMode::Audit
            && let Some(declined) = &stored.declined
        {
            declared::report_lost(task.id, &task.module, declined, "stored a result");
        }
        Ok(stored)
    }

    /// Starts analysis of a new root: queues what is eligible for every observable it has. A
    /// root with nothing eligible completes its first pass at once. A root that already holds a
    /// detection, such as a collector's submitted one, in a detectable mode is an alert in
    /// correlation mode, as a pre-hook's detection makes it: ace3's engine moves any root with
    /// detection points, its own included, to correlation (PLAN.md decision 54).
    pub async fn start(
        &self,
        tx: &mut Tx<'_>,
        root: Uuid,
    ) -> Result<Vec<TaskId>, OrchestratorError> {
        let mut locked = queue::lock_root(tx, root).await?;
        let state = root_state(&locked)?;
        queue::begin_pass(locked.tx(), root).await?;
        let all: Vec<ObservableId> = sqlx::query_scalar!(
            r#"SELECT id AS "id: ObservableId" FROM analysis.observables WHERE root_id = $1 ORDER BY id"#,
            root,
        )
        .fetch_all(locked.tx().conn())
        .await?;
        // a file whose bytes were typed before needs no step (`take_kept_types`)
        self.take_kept_types(locked.tx(), root, &state.mode, Scope::All)
            .await?;
        let pre = hooks::pre(
            locked.tx(),
            &self.hooks,
            &self.exclusions,
            &self.modes,
            root,
            &state.mode,
            &all,
        )
        .await?;
        hooks::mark_due(
            &mut locked,
            &self.hooks,
            &self.modes,
            &state.mode,
            state.marked,
        )
        .await?;
        let detectable = self.modes.is_detectable(&state.mode);
        let detected = pre.detected
            || (detectable
                && sqlx::query_scalar!(
                    r#"SELECT EXISTS (SELECT FROM analysis.detections WHERE root_id = $1) AS "held!""#,
                    root,
                )
                .fetch_one(locked.tx().conn())
                .await?);
        if detected && detectable {
            mark_alerted(&mut locked).await?;
            tracing::info!(%root, from = %state.mode, "a detection made the new root an alert");
            let queued = self
                .switch_mode_locked(&mut locked, CORRELATION, false, &[])
                .await?;
            queue::check_completion(&mut locked).await?;
            return Ok(queued);
        }
        let mut queued = self
            .queue_eligible_locked(&mut locked, &state.mode, Scope::All, false)
            .await?;
        queued.extend(pre.requeued);
        queue::check_completion(&mut locked).await?;
        Ok(queued)
    }

    /// Changes a root's mode and reruns eligibility over every observable it has. Cancelled
    /// tasks whose modules the new mode runs are queued again, and a cancelled root's analysis
    /// restarts.
    pub async fn set_mode(
        &self,
        tx: &mut Tx<'_>,
        root: Uuid,
        mode: &str,
    ) -> Result<Vec<TaskId>, OrchestratorError> {
        let mut locked = queue::lock_root(tx, root).await?;
        self.switch_mode_locked(&mut locked, mode, false, &[]).await
    }

    /// `set_mode`, as a new pass of the root whether or not its mode changes, as ace3's
    /// `request_analyst_analysis` queues the alert again: every task that ended incomplete runs
    /// again (PLAN.md decision 34). `set_mode` is one only when the mode changes.
    pub async fn new_pass(
        &self,
        tx: &mut Tx<'_>,
        root: Uuid,
        mode: &str,
    ) -> Result<Vec<TaskId>, OrchestratorError> {
        let mut locked = queue::lock_root(tx, root).await?;
        self.switch_mode_locked(&mut locked, mode, true, &[]).await
    }

    /// `new_pass`, after running the observable modifier's `pre` rules over `added` in `mode`:
    /// used when an analyst adds an observable to an existing alert so `pre` rules see it before
    /// eligibility queues its tasks.
    pub async fn new_pass_with_added(
        &self,
        tx: &mut Tx<'_>,
        root: Uuid,
        mode: &str,
        added: &[ObservableId],
    ) -> Result<Vec<TaskId>, OrchestratorError> {
        let mut locked = queue::lock_root(tx, root).await?;
        self.switch_mode_locked(&mut locked, mode, true, added)
            .await
    }

    /// [`Self::new_pass`] when the caller already holds the root's lock guard.
    pub async fn new_pass_locked(
        &self,
        locked: &mut queue::LockedRoot<'_, '_>,
        mode: &str,
    ) -> Result<Vec<TaskId>, OrchestratorError> {
        self.switch_mode_locked(locked, mode, true, &[]).await
    }

    /// [`Self::new_pass_with_added`] when the caller already holds the root's lock guard.
    pub async fn new_pass_with_added_locked(
        &self,
        locked: &mut queue::LockedRoot<'_, '_>,
        mode: &str,
        added: &[ObservableId],
    ) -> Result<Vec<TaskId>, OrchestratorError> {
        self.switch_mode_locked(locked, mode, true, added).await
    }

    async fn switch_mode_locked(
        &self,
        locked: &mut queue::LockedRoot<'_, '_>,
        mode: &str,
        pass: bool,
        added: &[ObservableId],
    ) -> Result<Vec<TaskId>, OrchestratorError> {
        let root = locked.root();
        let state = root_state(locked)?;
        let before = sqlx::query_scalar!(
            "UPDATE analysis.roots r SET analysis_mode = $2, cancelled_at = NULL
             FROM analysis.roots old WHERE r.id = $1 AND old.id = r.id
             RETURNING old.analysis_mode",
            root,
            mode,
        )
        .fetch_optional(locked.tx().conn())
        .await?;
        locked.set_mode(mode.to_owned());
        let pre = if !added.is_empty() {
            hooks::pre(
                locked.tx(),
                &self.hooks,
                &self.exclusions,
                &self.modes,
                root,
                mode,
                added,
            )
            .await?
        } else {
            hooks::Effects::default()
        };
        hooks::mark_due(locked, &self.hooks, &self.modes, mode, state.marked).await?;
        // a mode that runs file_type gives typed files ace3's result where an earlier mode didn't
        self.take_kept_types(locked.tx(), root, mode, Scope::All)
            .await?;
        // ace3 analyzes the root again in its new mode: a new pass
        let mut queued = if pass || before.as_deref() != Some(mode) {
            self.queue_eligible_pass(locked, mode).await?
        } else {
            self.queue_eligible_locked(locked, mode, Scope::All, true)
                .await?
        };
        queued.extend(pre.requeued);
        Ok(queued)
    }

    /// What follows a file's type step, however it ended (`queue::TaskEnded`): the file shows
    /// ace3's file_type result where that module would have run, the observable modifier's `pre`
    /// rules see what that added, as they see what a landing adds, and the file's other tasks are
    /// queued.
    pub async fn type_step_ended(
        &self,
        locked: &mut queue::LockedRoot<'_, '_>,
        observable: ObservableId,
    ) -> Result<Vec<TaskId>, OrchestratorError> {
        let root = locked.root();
        let state = root_state(locked)?;
        if state.cancelled {
            return Ok(Vec::new());
        }
        let mode = state.mode;
        let mut touched = vec![observable];
        let shown = self
            .show_types(locked.tx(), root, &mode, Scope::Observables(&touched))
            .await?;
        let mut pre = hooks::Effects::default();
        if !shown.is_empty() {
            pre = hooks::pre(
                locked.tx(),
                &self.hooks,
                &self.exclusions,
                &self.modes,
                root,
                &mode,
                &touched,
            )
            .await?;
            touched.extend(pre.touched.iter().copied());
            hooks::mark_due(locked, &self.hooks, &self.modes, &mode, state.marked).await?;
        }
        if pre.detected && self.modes.is_detectable(&mode) {
            mark_alerted(locked).await?;
            tracing::info!(%root, from = %mode, "a hook's detection made the root an alert");
            return self
                .switch_mode_locked(locked, CORRELATION, false, &[])
                .await;
        }
        let mut queued = self
            .queue_eligible_locked(locked, &mode, Scope::Observables(&touched), false)
            .await?;
        queued.extend(pre.requeued);
        Ok(queued)
    }

    /// Lets the type kept for a file's bytes serve each file in `scope` that has no type step
    /// (PLAN.md decision 25): its analysis path is settled now, by the rule a file's first lease
    /// applies (`Api::held_for_path`), where nothing nearer the root could still add a path, so
    /// that the path the kept type is read under is the one the file's tasks will read. Then each
    /// shows ace3's file_type result where that module would run (`show_types`). A file whose path
    /// can't be settled yet is typed by a step of its own, as a new file is; its lease, held until
    /// the path is settled, ends it without the pool where the kept type answers the path
    /// (`Api::leased`). Returns the files that now show ace3's result.
    async fn take_kept_types(
        &self,
        tx: &mut Tx<'_>,
        root: Uuid,
        mode: &str,
        scope: Scope<'_>,
    ) -> Result<Vec<ObservableId>, OrchestratorError> {
        if self.catalog().component(TYPE_STEP).is_none() {
            return Ok(Vec::new());
        }
        let only: Option<Vec<i64>> = match scope {
            Scope::All => None,
            Scope::Observables(ids) => Some(ids.iter().map(|id| id.0).collect()),
        };
        let catalog = self.catalog();
        let unsettled = sqlx::query!(
            r#"SELECT o.id AS "id: ObservableId", o.depth
               FROM analysis.observables o
               WHERE o.root_id = $1 AND o.type = 'file' AND NOT o.type_result
                 AND ($2::bigint[] IS NULL OR o.id = ANY($2))
                 AND NOT EXISTS (SELECT FROM queue.tasks t
                                 WHERE t.root_id = o.root_id AND t.observable_id = o.id
                                   AND t.module = $3 AND t.state <> 'cancelled')
                 AND NOT EXISTS (SELECT FROM analysis.files f
                                 WHERE f.root_id = o.root_id AND f.observable_id = o.id
                                   AND f.analyzed)
                 AND EXISTS (SELECT FROM store.file_types k
                             WHERE k.sha256 = o.value AND COALESCE(k.tests, '{}') ?& $4)
               ORDER BY o.id"#,
            root,
            only.as_deref(),
            TYPE_STEP,
            catalog.type_tests(),
        )
        .fetch_all(tx.conn())
        .await?;
        if !unsettled.is_empty() {
            let last: Vec<String> = catalog
                .iter()
                .filter(|c| c.manifest.runs_last)
                .map(|c| c.key.clone())
                .collect();
            let files: Vec<(ObservableId, i32)> =
                unsettled.iter().map(|row| (row.id, row.depth)).collect();
            tree::settle_paths(tx, root, &files, &last).await?;
        }
        self.show_types(tx, root, mode, scope).await
    }

    /// Gives each typed file in `scope` that doesn't show it yet ace3's file_type result, where
    /// that module would run on it in `mode` by the core's rules (`type_step::show`), and returns
    /// those files. A file is typed when its type step has ended in this root with a type kept, or
    /// when it has no step and a kept type serves its settled path (`type_step::kept`).
    async fn show_types(
        &self,
        tx: &mut Tx<'_>,
        root: Uuid,
        mode: &str,
        scope: Scope<'_>,
    ) -> Result<Vec<ObservableId>, OrchestratorError> {
        let catalog = self.catalog();
        let Some(component) = catalog.component(TYPE_STEP) else {
            return Ok(Vec::new());
        };
        let keys = catalog.keys();
        let mut mode_modules = self.modes.modules_in(mode);
        mode_modules.retain(|m| keys.contains(m));
        let only: Option<Vec<i64>> = match scope {
            Scope::All => None,
            Scope::Observables(ids) => Some(ids.iter().map(|id| id.0).collect()),
        };
        let rows = sqlx::query!(
            r#"SELECT o.id AS "id: ObservableId", o.value, o.directives, o.exclude_modules,
                      o.limit_modules, t.state AS "step?: TaskState"
               FROM analysis.observables o
               LEFT JOIN queue.tasks t ON t.root_id = o.root_id AND t.observable_id = o.id
                    AND t.module = $3
               WHERE o.root_id = $1 AND o.type = 'file' AND NOT o.type_result
                 AND ($2::bigint[] IS NULL OR o.id = ANY($2))
               ORDER BY o.id"#,
            root,
            only.as_deref(),
            TYPE_STEP,
        )
        .fetch_all(tx.conn())
        .await?;
        let none = BTreeSet::new();
        let mut shown = Vec::new();
        let mut stepless = Vec::new();
        for row in rows {
            // an excluded file shows no type, as it gets no type step
            if self
                .exclusions
                .excludes(ObservableKind::File.as_str(), &row.value)
            {
                continue;
            }
            let facts = Facts {
                kind: ObservableKind::File,
                directives: &row.directives,
                exclude_modules: &row.exclude_modules,
                limit_modules: &row.limit_modules,
            };
            if check(component, facts, &mode_modules, &none).is_err() {
                continue;
            }
            match row.step {
                Some(TaskState::Done | TaskState::Failed) => {}
                None | Some(TaskState::Cancelled) => {
                    stepless.push(row.id);
                    continue;
                }
                // its own step is still to end
                Some(_) => continue,
            }
            let Some(type_facts) = type_step::facts_for(tx.conn(), &row.value).await? else {
                continue;
            };
            let Some(file) = tree::analysis_file(tx.conn(), root, row.id).await? else {
                continue;
            };
            type_step::show(tx, root, row.id, &file.path, &type_facts).await?;
            shown.push(row.id);
        }
        if !stepless.is_empty() {
            let tests = catalog.type_tests();
            for (id, typed) in type_step::kept(tx.conn(), root, &stepless, tests).await? {
                type_step::show(tx, root, id, &typed.path, &typed.facts).await?;
                shown.push(id);
            }
        }
        Ok(shown)
    }

    /// What follows a hooks run (`crate::hooks`): a detection in a detectable mode makes the root an
    /// alert in correlation mode, as a landing's does, and otherwise eligibility runs over what the
    /// hooks touched. Returns the tasks queued and the mode the root changed to.
    pub(crate) async fn after_hooks(
        &self,
        locked: &mut queue::LockedRoot<'_, '_>,
        mode: &str,
        touched: &[ObservableId],
        detected: bool,
    ) -> Result<(Vec<TaskId>, Option<String>), OrchestratorError> {
        let root = locked.root();
        if detected && self.modes.is_detectable(mode) {
            mark_alerted(locked).await?;
            tracing::info!(%root, from = %mode, "a hook's detection made the root an alert");
            let queued = self
                .switch_mode_locked(locked, CORRELATION, false, &[])
                .await?;
            return Ok((queued, Some(CORRELATION.to_owned())));
        }
        let queued = self
            .queue_eligible_locked(locked, mode, Scope::Observables(touched), false)
            .await?;
        Ok((queued, None))
    }

    /// What a disposition does to an alert's analysis: cancels it, then switches it to dispositioned
    /// mode, which queues that mode's few modules, as ace3 does when
    /// `stop_analysis_on_any_alert_disposition` is set. The disposition itself and who made it are
    /// `ace_service::Service::disposition`'s, in the same transaction.
    ///
    /// ace3 runs a dispositioned mode's modules on every dispositioned pass, so a disposition changed
    /// again runs them again: `svs_yara_sample_capture` captures once the alert's disposition is graded
    /// and retries a capture that's missing. A task here is once per (observable, module), so each
    /// ended task of a module the mode runs that stores no result, and so has none, is queued again.
    pub async fn stop_for_disposition(
        &self,
        tx: &mut Tx<'_>,
        root: Uuid,
    ) -> Result<Dispositioned, OrchestratorError> {
        let cancelled = queue::cancel_root(tx, root).await?;
        let mut locked = queue::lock_root(tx, root).await?;
        let mut queued = self
            .switch_mode_locked(&mut locked, DISPOSITIONED, false, &[])
            .await?;
        let catalog = self.catalog();
        let rerun: Vec<String> = self
            .modes
            .modules_in(DISPOSITIONED)
            .into_iter()
            .filter(|key| {
                catalog
                    .get(key)
                    .is_some_and(|manifest| !manifest.stores_results)
            })
            .map(str::to_owned)
            .collect();
        if !rerun.is_empty() {
            let ended = sqlx::query_scalar!(
                r#"SELECT t.id AS "id: TaskId" FROM queue.tasks t
                   WHERE t.root_id = $1 AND t.module = ANY ($2) AND t.state IN ('done', 'failed')
                     AND NOT EXISTS (SELECT FROM analysis.results r
                                     WHERE r.root_id = t.root_id AND r.observable_id = t.observable_id
                                       AND r.module = t.module)
                   ORDER BY t.id"#,
                root,
                &rerun,
            )
            .fetch_all(locked.tx().conn())
            .await?;
            for task in ended {
                if queue::requeue_ended(locked.tx(), task).await? {
                    queued.push(task);
                }
            }
        }
        queue::check_completion(&mut locked).await?;
        Ok(Dispositioned { cancelled, queued })
    }

    /// Lands a module's result for a task the worker owns: ends the task and writes the result,
    /// the observables it adds, its additions to the analyzed observable and its detections,
    /// then queues what became eligible. A detection in a detectable mode makes the root an
    /// alert in correlation mode, which reruns eligibility over the whole root. A cacheable
    /// module's result is kept when it may be (`land_result_with`).
    pub async fn land_result(
        &self,
        tx: &mut Tx<'_>,
        worker: &Worker,
        task: &Task,
        result: &ResultEnvelope<Value>,
    ) -> Result<Landed, OrchestratorError> {
        self.land_result_with(tx, worker, task, result, &BTreeMap::new(), false)
            .await
    }

    /// `land_result`, keeping a cacheable module's result when it may be kept (`crate::cache`),
    /// under the versions its pool sent (`probes`); `writes` says whether the task made writes to
    /// ACE's data, which a result that is kept may not.
    pub async fn land_result_with(
        &self,
        tx: &mut Tx<'_>,
        worker: &Worker,
        task: &Task,
        result: &ResultEnvelope<Value>,
        probes: &BTreeMap<String, String>,
        writes: bool,
    ) -> Result<Landed, OrchestratorError> {
        let prepared = self
            .prepare_landing(tx, task, result, probes, writes, Ending::Done)
            .await?;
        let mut locked = queue::lock_task_end(tx, task.root, task.id).await?;
        self.land_ending(&mut locked, worker, task, result, prepared)
            .await
    }

    /// Pre-lock preparation for [`Self::land_ending`]: runs read-only cache checks (`plan_keep`)
    /// and acquires level-1 shared delivery-value advisory locks before locking `analysis.roots`.
    pub async fn prepare_landing<'r>(
        &self,
        tx: &mut Tx<'_>,
        task: &Task,
        result: &'r ResultEnvelope<Value>,
        probes: &BTreeMap<String, String>,
        writes: bool,
        ending: Ending,
    ) -> Result<PreparedLanding<'r>, OrchestratorError> {
        let keep = match ending {
            Ending::Done => {
                self.plan_keep(tx, task, result, probes, writes, None)
                    .await?
            }
            Ending::DoneKeptFor(at_most) => {
                self.plan_keep(tx, task, result, probes, writes, Some(at_most))
                    .await?
            }
            Ending::DoneNotKept | Ending::Incomplete => None,
        };
        let delivery_values = ruled_delivery_values(task.root, &task.module, result);
        if !delivery_values.is_empty() {
            let delivery_refs: Vec<&str> = delivery_values.iter().map(String::as_str).collect();
            crate::remediation_coverage::lock_delivery_values_shared_in(tx, &delivery_refs).await?;
        }
        Ok(PreparedLanding {
            root: task.root,
            task: task.id,
            ending,
            keep,
        })
    }

    /// Lands `task`'s result under its locked root (`queue::lock_task_end`), after pre-lock
    /// preparation (`Self::prepare_landing`). An `Incomplete` ending (PLAN.md decision 34) ends
    /// its task done and marked so, which runs it again when its observable changes; neither it
    /// nor a `DoneNotKept` ending (decision 47) is kept by the analysis cache.
    ///
    /// ```compile_fail
    /// # async fn bad(
    /// #     orch: &ace_core::orchestrator::Orchestrator,
    /// #     tx: &mut ace_core::db::Tx<'_>,
    /// #     worker: &ace_core::queue::Worker,
    /// #     task: &ace_core::queue::Task,
    /// #     result: &ace_results::ResultEnvelope<serde_json::Value>,
    /// #     prepared: ace_core::orchestrator::PreparedLanding<'_>,
    /// # ) {
    /// let _ = orch.land_ending(tx, worker, task, result, prepared).await;
    /// # }
    /// ```
    pub async fn land_ending(
        &self,
        locked: &mut queue::LockedRoot<'_, '_>,
        worker: &Worker,
        task: &Task,
        result: &ResultEnvelope<Value>,
        prepared: PreparedLanding<'_>,
    ) -> Result<Landed, OrchestratorError> {
        let root = task.root;
        if locked.root() != root {
            return Err(OrchestratorError::Db(DbError::Decode(format!(
                "land_ending locked root {} for task {} of root {root}",
                locked.root(),
                task.id
            ))));
        }
        if prepared.root != root || prepared.task != task.id {
            return Err(OrchestratorError::Db(DbError::Decode(format!(
                "land_ending prepared for task {} of root {} but landed task {} of root {root}",
                prepared.task, prepared.root, task.id
            ))));
        }
        let analyzed = task.observable.id;
        let state = root_state(locked)?;
        let ruled = rule(locked.tx(), root, &task.module, result).await?;
        let stored = self
            .end_storing(
                locked,
                worker,
                task,
                &ruled,
                prepared.ending == Ending::Incomplete,
                None,
            )
            .await?;
        if let Some(keep) = prepared.keep {
            keep.write(locked.tx(), task).await?;
        }
        self.apply_stored(
            locked,
            &state,
            analyzed,
            task.observable.kind,
            &task.module,
            &ruled,
            (stored.result, stored.replaced),
            true,
        )
        .await
    }

    /// What keeping a task's result for later roots writes, when its module's are kept and it may
    /// be (`cache::refusal`), with the versions its pool sent, for its module's time to live or
    /// `at_most`, whichever is shorter. Read before the task's root is locked (issue #32): the
    /// versions its scans ran (`scans::image_ids`) are the task's own scans', its file's path was
    /// settled at its lease (`tree::choose_analysis_file`), and its lists' entries and keyed reads'
    /// answers are of no root (`cache::extended`), so the root's lock orders none of them. What it
    /// writes waits for the lock (`PlannedKeep::write`).
    async fn plan_keep<'r>(
        &self,
        tx: &mut Tx<'_>,
        task: &Task,
        result: &'r ResultEnvelope<Value>,
        probes: &BTreeMap<String, String>,
        writes: bool,
        at_most: Option<std::time::Duration>,
    ) -> Result<Option<PlannedKeep<'r>>, OrchestratorError> {
        let catalog = self.catalog();
        let Some(component) = catalog.component(&task.module) else {
            return Ok(None);
        };
        let Some(ttl) = component
            .cache_ttl
            .filter(|_| cache::caches(&self.cache, component))
        else {
            return Ok(None);
        };
        let ttl = at_most.map_or(ttl, |at_most| ttl.min(at_most));
        if ttl.is_zero() {
            return Ok(None);
        }
        // the images its task's scans ran are versions as its tools' are (`Cache::scanners`)
        let mut probes = probes.clone();
        if let Some(scanners) = component.manifest.cache.map(|cache| cache.scanners)
            && !scanners.is_empty()
        {
            probes.extend(crate::scans::image_ids(tx, task.id, scanners).await?);
        }
        let mut planned = PlannedKeep {
            module: component.key.clone(),
            probes,
            keep: None,
        };
        let analyzed = if task.observable.kind == ObservableKind::File {
            tree::analysis_file(tx.conn(), task.root, task.observable.id)
                .await?
                .map(|file| file.path)
        } else {
            None
        };
        let observable = (task.observable.kind, task.observable.value.as_str());
        let (file_paths, bytes) = match cache::refusal(
            component,
            result,
            writes,
            observable,
            analyzed.as_deref(),
        ) {
            Ok(kept) => kept,
            Err(why) => {
                tracing::debug!(task = %task.id, module = %task.module, "the result isn't kept: {why}");
                return Ok(Some(planned));
            }
        };
        let value = task.observable.value.as_str();
        let Some(extended) = cache::extended(tx, component, value, Some(&planned.probes)).await?
        else {
            tracing::warn!(
                task = %task.id, module = %task.module,
                "the result isn't kept: its pool sent none of the versions its key holds, or its \
                 scan ran in no container"
            );
            return Ok(Some(planned));
        };
        let kind = task.observable.kind.as_str();
        let Some(key) = cache::key(component, kind, value, &extended) else {
            return Ok(Some(planned));
        };
        planned.keep = Some(KeptResult {
            key,
            result,
            file_paths,
            bytes,
            ttl,
        });
        Ok(Some(planned))
    }

    /// A kept result's landing while eligibility runs (`try_hit`): its row, marked with when the
    /// kept one's task ended (`cached_at`), then `apply_stored`'s, which leave the root's completion
    /// to whatever ran eligibility. A task's end stores its result with the end itself
    /// (`end_storing`).
    #[allow(clippy::too_many_arguments)]
    async fn apply_hit(
        &self,
        locked: &mut queue::LockedRoot<'_, '_>,
        state: &queue::RootState,
        analyzed: ObservableId,
        analyzed_kind: ObservableKind,
        module: &str,
        result: &ResultEnvelope<Value>,
        cached_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<Landed, OrchestratorError> {
        let root = locked.root();
        let ruled = rule(locked.tx(), root, module, result).await?;
        let stored = tree::store_result(
            locked.tx(),
            root,
            analyzed,
            module,
            &ruled.result,
            Some(cached_at),
        )
        .await?;
        self.apply_stored(
            locked,
            state,
            analyzed,
            analyzed_kind,
            module,
            &ruled,
            stored,
            false,
        )
        .await
    }

    /// What a result's landing writes after its row (`stored`, and whether it replaced an
    /// incomplete run's): the observables it adds, its additions, its detections, the hooks' rules
    /// over what it touched, and what became eligible. `complete` checks the root's completion last,
    /// as a task's end does; a hit made while eligibility runs leaves that to whatever ran it.
    #[allow(clippy::too_many_arguments)]
    async fn apply_stored(
        &self,
        locked: &mut queue::LockedRoot<'_, '_>,
        state: &queue::RootState,
        analyzed: ObservableId,
        analyzed_kind: ObservableKind,
        module: &str,
        ruled: &Ruled<'_>,
        (result_id, replaced): (ResultId, bool),
        complete: bool,
    ) -> Result<Landed, OrchestratorError> {
        let root = locked.root();
        let mode = state.mode.clone();
        // whether what the result touches holds a file, the only observables a kept type serves
        // (`take_kept_types`), kept as each is touched
        let mut touches_file = analyzed_kind == ObservableKind::File;
        let result = &*ruled.result;
        let unlandable: &[ObservableRef] = &ruled.unlandable;
        let mut added = tree::Added::default();
        added.result(!replaced);
        tree::add_to_observable(
            locked.tx(),
            root,
            analyzed,
            &landable(&result.analyzed, unlandable),
        )
        .await?;
        // the directives it adds are the module's (PLAN.md decision 44), a kept result's too
        let from = tree::DirectivesFrom::module(module);
        tree::record_directive_sources(
            locked.tx(),
            root,
            analyzed,
            &result.analyzed.directives,
            from,
        )
        .await?;

        // what the result adds is one deeper than what it analyzed (`tree::upsert_observable_at`),
        // read only when it adds something, which is all the depth is for (issue #32)
        let depth = if result.observables.is_empty() && result.files.is_empty() {
            0
        } else {
            tree::depth(locked.tx().conn(), root, analyzed)
                .await?
                .saturating_add(1)
        };
        let mut touched = vec![analyzed];
        let mut detections: Vec<(ObservableId, &Detection)> = result
            .detections
            .iter()
            .chain(&result.analyzed.detections)
            .map(|d| (analyzed, d))
            .collect();
        // the observables it adds and then its files, in one statement (issue #32)
        let files: Vec<(NewObservable, Vec<String>)> = result
            .files
            .iter()
            .map(|file| {
                let mut observable = NewObservable::new(ObservableKind::File, file.sha256.to_hex());
                observable.tags = file.tags.clone();
                observable.directives = file.directives.clone();
                observable.exclude_modules = file.exclude_modules.clone();
                observable.limit_modules = file.limit_modules.clone();
                observable.relationships = file.relationships.clone();
                observable.redirection = file.redirection.clone();
                let yara_meta = file
                    .yara_meta
                    .iter()
                    .map(|tag| tag.as_str().to_owned())
                    .collect();
                (observable, yara_meta)
            })
            .collect();
        // each addition with its own detections, built together so that neither list can be in an
        // order the other isn't
        let (additions, theirs): (Vec<tree::ResultAddition>, Vec<&[Detection]>) = result
            .observables
            .iter()
            .map(|observable| {
                let addition = tree::ResultAddition {
                    observable,
                    file: None,
                };
                (addition, observable.detections.as_slice())
            })
            .chain(
                result
                    .files
                    .iter()
                    .zip(&files)
                    .map(|(file, (observable, yara_meta))| {
                        let addition = tree::ResultAddition {
                            observable,
                            file: Some(tree::AddedFile {
                                path: file.path.as_str(),
                                yara_meta,
                                role: file.role,
                            }),
                        };
                        (addition, file.detections.as_slice())
                    }),
            )
            .unzip();
        let upserted = tree::add_from_result_locked(
            locked.tx(),
            root,
            result_id,
            replaced,
            depth,
            from,
            &additions,
            state.alerted,
        )
        .await?;
        for ((addition, upserted), theirs) in additions.iter().zip(upserted).zip(theirs) {
            let id = added.observable(upserted).id;
            touched.push(id);
            touches_file |= addition.observable.kind == ObservableKind::File;
            detections.extend(theirs.iter().map(|d| (id, d)));
        }
        if !result.redirected.is_empty() {
            let target = match tree::redirection(locked.tx().conn(), root, analyzed).await? {
                Some(target) => tree::find_observable(locked.tx().conn(), root, &target)
                    .await?
                    .map(|id| (id, target.kind)),
                None => None,
            };
            if let Some((id, kind)) = target {
                touches_file |= kind == ObservableKind::File;
                tree::add_to_observable(
                    locked.tx(),
                    root,
                    id,
                    &landable(&result.redirected, unlandable),
                )
                .await?;
                tree::record_directive_sources(
                    locked.tx(),
                    root,
                    id,
                    &result.redirected.directives,
                    from,
                )
                .await?;
                touched.push(id);
                detections.extend(result.redirected.detections.iter().map(|d| (id, d)));
            } else {
                // a module only writes these for an input that has a redirection, and its target
                // is an observable an earlier result named
                tracing::warn!(
                    %root,
                    %module,
                    "a result added to a redirection that isn't in the root; those additions are dropped"
                );
            }
        }
        for other in &result.others {
            match tree::find_observable(locked.tx().conn(), root, &other.observable).await? {
                Some(id) => {
                    tree::add_to_observable(
                        locked.tx(),
                        root,
                        id,
                        &landable(&other.additions, unlandable),
                    )
                    .await?;
                    tree::record_directive_sources(
                        locked.tx(),
                        root,
                        id,
                        &other.additions.directives,
                        from,
                    )
                    .await?;
                    touched.push(id);
                    touches_file |= other.observable.kind == ObservableKind::File;
                    detections.extend(other.additions.detections.iter().map(|d| (id, d)));
                }
                None => tracing::warn!(
                    %root,
                    %module,
                    observable = %other.observable.value,
                    "a result added to an observable that isn't in the root; those additions are dropped"
                ),
            }
        }
        for (observable, detection) in &detections {
            if replaced
                && tree::has_detection(locked.tx(), result_id, *observable, &detection.description)
                    .await?
            {
                continue;
            }
            tree::add_detection(locked.tx(), root, *observable, Some(result_id), detection).await?;
        }
        if let Some(changes) = &result.root {
            tree::change_root(locked.tx(), root, changes).await?;
        }
        // once for the whole result, and before the pre rules read the counts
        added.count(locked.tx(), root).await?;
        // the observable modifier's pre rules, before anything is queued for what the result touched
        let mut pre = hooks::Effects::default();
        if !state.cancelled {
            // a file it added whose bytes were typed before needs no step, and its tags from that
            // type are there for the pre rules (`take_kept_types`). Both its statements read only
            // the files among what the result touched, so with none they find nothing and write
            // nothing, and aren't sent (issue #32).
            if touches_file {
                self.take_kept_types(locked.tx(), root, &mode, Scope::Observables(&touched))
                    .await?;
            }
            pre = hooks::pre(
                locked.tx(),
                &self.hooks,
                &self.exclusions,
                &self.modes,
                root,
                &mode,
                &touched,
            )
            .await?;
            touched.extend(pre.touched.iter().copied());
            hooks::mark_due(locked, &self.hooks, &self.modes, &mode, state.marked).await?;
        }

        // a result that lands after its root was cancelled is kept, and queues nothing
        if state.cancelled {
            if complete {
                queue::check_completion(locked).await?;
            }
            return Ok(Landed {
                result: result_id,
                queued: Vec::new(),
                mode_changed_to: None,
            });
        }
        // a QA rule's match never alerts; a task of the core's records it (PLAN.md 2.27)
        let mut qa_task = Vec::new();
        if !crate::yara_qa::qa_matches(result).is_empty()
            && let Some(id) =
                queue::enqueue(locked.tx(), root, analyzed, crate::yara_qa::QA_MODULE).await?
        {
            qa_task.push(id);
        }
        if (!detections.is_empty() || pre.detected) && self.modes.is_detectable(&mode) {
            mark_alerted(locked).await?;
            tracing::info!(%root, from = %mode, "a detection made the root an alert");
            let mut queued = self
                .switch_mode_locked(locked, CORRELATION, false, &[])
                .await?;
            queued.extend(qa_task);
            if complete {
                queue::check_completion(locked).await?;
            }
            return Ok(Landed {
                result: result_id,
                queued,
                mode_changed_to: Some(CORRELATION.to_owned()),
            });
        }
        let mut queued = self
            .queue_eligible_locked(locked, &mode, Scope::Observables(&touched), false)
            .await?;
        queued.extend(pre.requeued);
        queued.extend(qa_task);
        if complete {
            queue::check_completion(locked).await?;
        }
        Ok(Landed {
            result: result_id,
            queued,
            mode_changed_to: None,
        })
    }
}

impl queue::TaskEnded for Orchestrator {
    fn type_step<'a>(
        &'a self,
        locked: &'a mut queue::LockedRoot<'_, '_>,
        observable: ObservableId,
    ) -> queue::EndedFuture<'a> {
        Box::pin(async move {
            self.type_step_ended(locked, observable)
                .await
                .map(drop)
                .map_err(queue_error)
        })
    }

    fn without_result<'a>(
        &'a self,
        locked: &'a mut queue::LockedRoot<'_, '_>,
        observable: ObservableId,
        module: &'a str,
    ) -> queue::EndedFuture<'a> {
        Box::pin(async move {
            self.limit_freed(locked, module)
                .await
                .map_err(queue_error)?;
            self.dependency_ended(locked, observable, module)
                .await
                .map(drop)
                .map_err(queue_error)
        })
    }
}

fn queue_error(error: OrchestratorError) -> QueueError {
    match error {
        OrchestratorError::Queue(e) => e,
        OrchestratorError::Db(e) => QueueError::Db(e),
        OrchestratorError::NoRoot(root) => {
            QueueError::Db(DbError::Decode(format!("no root {root}")))
        }
    }
}

/// An observable's components as eligibility's first look over it found them.
struct Eligible<'a> {
    kind: ObservableKind,
    /// The components eligible for it now.
    components: Vec<&'a ace_sdk::Component>,
    /// The components that won't store a result for it (`eligibility::settle`).
    settled: BTreeSet<&'a str>,
    /// False when nothing more is queued on it now: a global exclusion names it, or its type step
    /// hasn't ended.
    open: bool,
}

/// What a lookup in place of a task found (`Orchestrator::try_hit`).
enum Hit {
    /// A kept result landed as the component's.
    Landed(Landed),
    /// Nothing kept: the task is queued.
    Miss,
    /// A kept result whose files need the file's path, which isn't settled yet: the task is
    /// queued, and its lease looks again once it is (`Api::leased`).
    Wait,
    /// The component already has a result or a task on the observable.
    Taken,
}

type QueueFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Vec<TaskId>, OrchestratorError>> + Send + 'a>,
>;

/// Counts a lookup that found nothing to stand in for the task (`cache::count`).
async fn missed(
    tx: &mut Tx<'_>,
    root: Uuid,
    module: &str,
    started: std::time::Instant,
) -> Result<Hit, OrchestratorError> {
    cache::count(tx, root, module, cache::Activity::Miss, started.elapsed()).await?;
    Ok(Hit::Miss)
}

/// The path a file observable is analyzed under, settled now if a lease would settle it now
/// (`tree::path_settles`), or None when its lease would still be held for it.
async fn settleable_path(
    tx: &mut Tx<'_>,
    catalog: &Catalog,
    root: Uuid,
    observable: ObservableId,
) -> Result<Option<String>, OrchestratorError> {
    let last: Vec<String> = catalog
        .iter()
        .filter(|c| c.manifest.runs_last)
        .map(|c| c.key.clone())
        .collect();
    if !tree::path_settles(tx.conn(), root, observable, &last).await? {
        return Ok(None);
    }
    Ok(tree::choose_analysis_file(tx, root, observable)
        .await?
        .map(|file| file.path))
}

/// Marks `root` alerted if `alerted_at` is still `NULL`, and refreshes persisted remediation
/// coverage when transitioning `NULL -> NOT NULL` (unalerted roots skip coverage writes).
async fn mark_alerted(locked: &mut queue::LockedRoot<'_, '_>) -> Result<(), OrchestratorError> {
    let root = locked.root();
    let transitioned = sqlx::query_scalar!(
        "UPDATE analysis.roots SET alerted_at = now()
         WHERE id = $1 AND alerted_at IS NULL
         RETURNING id",
        root,
    )
    .fetch_optional(locked.tx().conn())
    .await?
    .is_some();
    locked.set_alerted();
    if transitioned {
        crate::remediation_coverage::refresh_roots_in(locked.tx(), &[root]).await?;
    }
    Ok(())
}

/// The locked root's analysis state, or `NoRoot` when the root row did not exist.
fn root_state(locked: &queue::LockedRoot<'_, '_>) -> Result<queue::RootState, OrchestratorError> {
    locked
        .state()
        .cloned()
        .ok_or_else(|| OrchestratorError::NoRoot(locked.root()))
}
