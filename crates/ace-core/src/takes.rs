//! What the core holds about an observable when it decides whether to queue a task, for the
//! modules' declarations of what they take (`ace_sdk::takes`, PLAN.md decision 23), and the audit
//! setting that checks those declarations.
//!
//! Eligibility (`crate::orchestrator`) asks a component's declaration once the core's own rules
//! allow the task, and doesn't queue a task it declines. It asks again whenever it reruns for the
//! observable, which it does when a result adds to it or adds it again, when a hook changes it, and
//! over the whole root when the mode changes; so a fact that arrives later (a nearer path, a
//! directive, the module that adds a file, ace3's `file_type` result) queues the task then. The
//! facts here are the ones a leased task carries, read the same way: a file's path is the one it is
//! analyzed under (`tree::analysis_file`, settled or the one it would settle on now), its role the
//! one on that path, its size the store's for its bytes and its type what the type step found in
//! them (`crate::type_step`), which is known before any task but the type step is queued.
//!
//! **How a hash's files came into the root** (`Condition::HashesOnlyFilesFrom`, PLAN.md decision
//! 69) is the one fact here that a lease doesn't carry, so only the core declines on it. `held`
//! loads it for a batch in one query: from the files the batch's observables name through
//! `is_hash_of`, up through each result that added a file to the file that result is on, with
//! every addition's module and path on the way. A hash is added by a result on its file, which
//! the file's own additions came before, and so did those of every file up the tree, so the
//! facts are complete when the hash's tasks are decided. A later result that adds one of those
//! files again isn't a change to the hash and doesn't queue its task again.
//!
//! **The audit setting**, `ACE_RS_TAKES_AUDIT=1` for `ace serve` and the hunter: the core queues
//! every task as it did before declarations, and marks the ones a declaration would have declined
//! with the reason (`queue.tasks.declined`). A mark is cleared when eligibility reruns and the
//! declaration takes the task, which is when the core would have queued it without the setting.
//! The pool checks the declaration again on every task either way, so a marked task ends skipped
//! unless the facts it was leased with differ from the ones it was marked on. A marked task that
//! nevertheless stored a result (which is how an observable, a tag, a detection or a file is
//! added) or failed is what the declaration would have lost: the core logs each at ERROR under the
//! target `ace_takes` as it ends, and `audit_report` lists them all. That list must be empty
//! before the setting is turned off for a module's declaration, a site's among them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ace_results::types::file_type::TypeFacts;
use ace_results::{FileRole, ObservableKind, Relationship, RelationshipKind, YaraMeta};
use ace_sdk::Component;
use ace_sdk::directives::SourcedDirective;
use ace_sdk::takes::{Facts, FileFacts, FileOrigins, Origin};
use serde_json::Value;
use uuid::Uuid;

use crate::bucket::ALERT_FILES;
use crate::db::{DbError, Tx};
use crate::tree::ObservableId;
use crate::type_step::{self, TYPE_STEP};

/// Whether the core applies the modules' declarations or only audits them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TakesMode {
    /// A task a declaration declines isn't queued.
    #[default]
    Applied,
    /// Every task is queued as before, and the ones a declaration declines are marked.
    Audit,
}

impl TakesMode {
    /// `ACE_RS_TAKES_AUDIT`: `1` or `true` audits, unset, empty, `0` or `false` applies.
    pub fn from_env() -> Result<TakesMode, String> {
        match std::env::var("ACE_RS_TAKES_AUDIT").as_deref() {
            Err(_) | Ok("" | "0" | "false") => Ok(TakesMode::Applied),
            Ok("1" | "true") => Ok(TakesMode::Audit),
            Ok(other) => Err(format!("ACE_RS_TAKES_AUDIT is 1 or 0, not {other:?}")),
        }
    }
}

/// An observable's facts as the core read them, owned.
#[derive(Debug, Clone, Default)]
pub struct Held {
    /// Where its directives came from (`tree::directive_sources`), when a declaration reads it.
    pub directive_sources: Vec<SourcedDirective>,
    pub relationships: Vec<Relationship>,
    pub redirected: bool,
    pub added_by: Vec<String>,
    /// It came with its root's submission (`tree::at_root`).
    pub at_root: bool,
    pub file: Option<HeldFile>,
    pub results: BTreeMap<String, Value>,
    /// How the files its batch names through `is_hash_of` came into the root, shared by the
    /// batch, when a declaration reads it; None leaves `Condition::HashesOnlyFilesFrom` unknown.
    pub origins: Option<Arc<FileOrigins>>,
}

#[derive(Debug, Clone)]
pub struct HeldFile {
    pub path: String,
    pub size: Option<u64>,
    /// None when the file's type is unknown.
    pub facts: Option<TypeFacts>,
    pub role: Option<FileRole>,
    pub yara_meta: Vec<YaraMeta>,
}

impl Held {
    /// The facts for the declarations, with the observable's own row's.
    pub fn facts<'a>(
        &'a self,
        kind: ObservableKind,
        directives: &'a [String],
        mode: &'a str,
    ) -> Facts<'a> {
        Facts {
            kind,
            directives,
            directive_sources: &self.directive_sources,
            relationships: &self.relationships,
            redirected: self.redirected,
            added_by: &self.added_by,
            at_root: self.at_root,
            mode: Some(mode),
            file: self.file.as_ref().map(|file| FileFacts {
                path: &file.path,
                size: file.size,
                facts: file.facts.as_ref(),
                role: file.role,
                yara_meta: Some(&file.yara_meta),
            }),
            results: &self.results,
            origins: self.origins.as_deref(),
        }
    }
}

/// What the declarations of `components` read, so only that is fetched.
#[derive(Debug, Clone, Default)]
pub struct Needs {
    pub added_by: bool,
    pub directive_sources: bool,
    /// How files came into the root (`Condition::HashesOnlyFilesFrom`).
    pub file_origins: bool,
    pub results: Vec<String>,
}

impl Needs {
    pub fn of<'a>(components: impl IntoIterator<Item = &'a Component>) -> Needs {
        let mut needs = Needs::default();
        let mut results = BTreeSet::new();
        for component in components {
            let reads = component.takes.reads();
            needs.added_by |= reads.added_by;
            needs.directive_sources |= reads.directive_sources;
            needs.file_origins |= reads.file_origins;
            results.extend(reads.results);
        }
        needs.results = results.into_iter().collect();
        needs
    }
}

/// The facts of `observables` in `root` that declarations read, by observable. A file's path is the
/// one its tasks read (`tree::analysis_file`); a file without one in the root has no file facts,
/// and a lease would fail its task. Every observable listed has an entry.
///
/// One statement (issue #32, B2), a row an observable: its own row, its file's path, size and type,
/// and each of its other facts in a subquery looked up by `(root_id, observable_id)`, which the
/// planner runs per observable rather than as a join, so no plan reads the root's every row for an
/// observable (issue #30). The facts a declaration doesn't read aren't looked up. How files came
/// into the root is read after it, from the relationships it returns (`origins`).
pub async fn held(
    tx: &mut Tx<'_>,
    root: Uuid,
    observables: &[ObservableId],
    needs: &Needs,
) -> Result<BTreeMap<ObservableId, Held>, DbError> {
    use sqlx::types::Json;
    let ids: Vec<i64> = observables.iter().map(|o| o.0).collect();
    let mut held: BTreeMap<ObservableId, Held> =
        observables.iter().map(|o| (*o, Held::default())).collect();
    let typed_results = needs.results.iter().any(|module| module == TYPE_STEP);
    // planned generically, the plan made once a connection and kept, not a custom plan at every
    // call: a custom plan costs about 0.3 ms to make, more than the statement takes to run, and on a
    // root newer than the statistics it scans the root's observables, where the generic plan reads
    // each by its key (docs/measurements/task-cost.md, *A generic plan for the declarations'
    // facts*). The statements after it are planned as the transaction says.
    let query = sqlx::query!(
        r#"SELECT o.id AS "id: ObservableId", (o.redirection_type IS NOT NULL) AS "redirected!",
                  (o.depth = 0) AS "at_root!", o.type_result,
                  f.path AS "path?", f.yara_meta AS "yara_meta?", f.role, s.size AS "size?",
                  t.description AS "description?", t.mime AS "mime?",
                  t.is_ole_file AS "is_ole_file?", t.is_rtf_file AS "is_rtf_file?",
                  t.has_pdf_marker AS "has_pdf_marker?", t.is_pe_file AS "is_pe_file?",
                  t.is_zip_file AS "is_zip_file?", t.is_jar_file AS "is_jar_file?",
                  t.is_x509 AS "is_x509?", t.is_lnk_file AS "is_lnk_file?",
                  t.is_email_file AS "is_email_file?",
                  t.tests AS "tests?: Json<BTreeMap<String, bool>>", t.javascript AS "javascript?",
                  (SELECT json_agg(json_build_array(r.kind, r.target_type, r.target_value)
                                   ORDER BY r.kind, r.target_type, r.target_value)
                   FROM analysis.relationships r
                   WHERE r.root_id = o.root_id AND r.observable_id = o.id)
                    AS "relationships: Json<Vec<(String, String, String)>>",
                  CASE WHEN $4 THEN ARRAY(
                      SELECT m.module FROM (
                          SELECT r.module, min(a.id) AS first
                          FROM analysis.result_additions a
                          JOIN analysis.results r ON r.id = a.result_id
                          WHERE a.root_id = o.root_id AND a.observable_id = o.id
                          GROUP BY r.module) m
                      ORDER BY m.first) END AS added_by,
                  CASE WHEN $5 THEN (
                      SELECT json_agg(json_build_array(d.directive, d.source))
                      FROM (SELECT DISTINCT directive, source FROM analysis.directive_sources
                            WHERE root_id = o.root_id AND observable_id = o.id
                              AND source <> 'unrecorded') d) END
                    AS "directive_sources: Json<Vec<(String, String)>>",
                  (SELECT jsonb_object_agg(r.module, r.details) FROM analysis.results r
                   WHERE r.root_id = o.root_id AND r.observable_id = o.id AND r.module = ANY($6))
                    AS details
           FROM analysis.observables o
           LEFT JOIN LATERAL (
               SELECT path, yara_meta, role FROM analysis.files
               WHERE root_id = o.root_id AND observable_id = o.id
               ORDER BY analyzed DESC, depth, path COLLATE "C" LIMIT 1
           ) f ON o.type = 'file'
           LEFT JOIN store.objects s ON o.type = 'file' AND s.pool = $3 AND s.sha256 = o.value
           LEFT JOIN store.file_types t ON f.path IS NOT NULL AND t.sha256 = o.value
           WHERE o.root_id = $1 AND o.id = ANY($2)"#,
        root,
        &ids,
        ALERT_FILES,
        needs.added_by,
        needs.directive_sources,
        &needs.results,
    );
    let rows = tx
        .with_settings(&[("plan_cache_mode", "force_generic_plan")], |tx| {
            Box::pin(async move { Ok::<_, DbError>(query.fetch_all(tx.conn()).await?) })
        })
        .await?;
    for row in rows {
        let entry = held.entry(row.id).or_default();
        entry.redirected = row.redirected;
        // as `tree::at_root` reads it
        entry.at_root = row.at_root;
        // what the type step found in the bytes, kept by sha256 (`type_step::facts_of`)
        let facts = type_step::facts_from_row!(nullable row);
        if let Some(path) = row.path {
            // ace3's file_type result is built from the file's type where the file shows it
            // (`type_step::results_of`), and a result of the module's own replaces it, below
            if typed_results
                && row.type_result
                && let Some(facts) = &facts
            {
                let typed = type_step::Typed {
                    path: path.clone(),
                    facts: facts.clone(),
                };
                entry.results.insert(TYPE_STEP.to_owned(), typed.details());
            }
            entry.file = Some(HeldFile {
                path,
                size: row.size.and_then(|s| u64::try_from(s).ok()),
                facts,
                role: row.role.and_then(|role| role.parse().ok()),
                // as the lease reads them
                yara_meta: row
                    .yara_meta
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|tag| tag.parse().ok())
                    .collect(),
            });
        }
        for (kind, target_type, target_value) in row.relationships.map(|r| r.0).unwrap_or_default()
        {
            let id = row.id.0;
            let kind = serde_json::from_value(Value::String(kind.clone()))
                .map_err(|e| DbError::Decode(format!("observable {id}: {kind}: {e}")))?;
            let target = target_type
                .parse()
                .map_err(|e| DbError::Decode(format!("observable {id}: {e}")))?;
            entry.relationships.push(Relationship::new(
                kind,
                ace_results::ObservableRef::new(target, target_value),
            ));
        }
        entry.added_by = row.added_by.unwrap_or_default();
        // as `tree::directive_sources` reads them for a lease
        for (directive, source) in row.directive_sources.map(|d| d.0).unwrap_or_default() {
            let source = source
                .parse()
                .map_err(|e| DbError::Decode(format!("observable {}: {e}", row.id.0)))?;
            entry
                .directive_sources
                .push(SourcedDirective::new(directive, source));
        }
        entry.directive_sources.sort();
        if let Some(Value::Object(details)) = row.details {
            entry.results.extend(details);
        }
    }
    if needs.file_origins {
        let named: BTreeSet<String> = held
            .values()
            .flat_map(|entry| &entry.relationships)
            .filter(|r| {
                r.kind == RelationshipKind::IsHashOf && r.target.kind == ObservableKind::File
            })
            .map(|r| r.target.value.clone())
            .collect();
        let origins = Arc::new(origins(tx, root, &named.into_iter().collect::<Vec<_>>()).await?);
        for entry in held.values_mut() {
            entry.origins = Some(Arc::clone(&origins));
        }
    }
    Ok(held)
}

/// How `files` (by sha256) came into `root`, and every file up the tree from them: each file's
/// additions with the module and path of the result that made each and the file that result is
/// on, and whether the file came with the submission (as `tree::at_root` reads it). One query,
/// whose recursion follows results on files only, since nothing above a result on another
/// observable is read; `UNION` ends a cycle.
///
/// Each file's additions, and the observable each one's result is on, are read in `LATERAL`
/// subqueries fenced by `OFFSET 0` (issue #36), so a step of the walk is an index lookup by
/// `(root_id, observable_id)` and then `(root_id, id)`, as are each file's row, its additions and
/// their results' observables at the end. As joins, the planner could scan every addition or
/// observable of the root at each step, or read the root's additions and observables at the end.
/// The type is checked outside the fence, so it can't steer the lookup to the root's files by type.
/// The files the walk starts from are found by `value_hash`, which the root's unique index holds.
pub async fn origins(
    tx: &mut Tx<'_>,
    root: Uuid,
    files: &[String],
) -> Result<FileOrigins, DbError> {
    let mut origins = FileOrigins::default();
    if files.is_empty() {
        return Ok(origins);
    }
    let rows = sqlx::query!(
        r#"WITH RECURSIVE up(id) AS (
               SELECT id FROM analysis.observables
               WHERE root_id = $1 AND type = 'file'
                 AND value_hash = ANY(ARRAY(
                     SELECT analysis.value_hash(v) FROM unnest($2::text[]) v))
                 AND value = ANY($2)
             UNION
               SELECT p.id
               FROM up, LATERAL (
                   SELECT r.observable_id
                   FROM analysis.result_additions a
                   JOIN analysis.results r ON r.id = a.result_id
                   WHERE a.root_id = $1 AND a.observable_id = up.id
                   OFFSET 0) a, LATERAL (
                   SELECT p.id, p.type FROM analysis.observables p
                   WHERE p.root_id = $1 AND p.id = a.observable_id
                   OFFSET 0) p
               WHERE p.type = 'file'
           )
           SELECT o.value AS "file!", (o.depth = 0) AS "at_root!", a.module AS "module?",
                  a.path AS "path?", p.type AS "on_type?", p.value AS "on_value?"
           FROM up, LATERAL (
               SELECT o.value, o.depth FROM analysis.observables o
               WHERE o.root_id = $1 AND o.id = up.id
               OFFSET 0) o
           LEFT JOIN LATERAL (
               SELECT a.id, a.path, r.module, r.observable_id
               FROM analysis.result_additions a
               JOIN analysis.results r ON r.id = a.result_id
               WHERE a.root_id = $1 AND a.observable_id = up.id
               OFFSET 0) a ON true
           LEFT JOIN LATERAL (
               SELECT p.type, p.value FROM analysis.observables p
               WHERE p.root_id = $1 AND p.id = a.observable_id
               OFFSET 0) p ON true
           ORDER BY o.value, a.id"#,
        root,
        files,
    )
    .fetch_all(tx.conn())
    .await?;
    for row in rows {
        let entry = origins.files.entry(row.file).or_default();
        if row.at_root && !entry.contains(&Origin::Submission) {
            entry.push(Origin::Submission);
        }
        if let Some(module) = row.module {
            entry.push(Origin::Result {
                module,
                path: row.path,
                on_file: row
                    .on_value
                    .filter(|_| row.on_type.as_deref() == Some(ObservableKind::File.as_str())),
            });
        }
    }
    Ok(origins)
}

/// Marks a task as one a declaration declines, with the reason, or clears the mark.
pub async fn mark(
    tx: &mut Tx<'_>,
    task: crate::queue::TaskId,
    declined: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE queue.tasks SET declined = $2 WHERE id = $1 AND declined IS DISTINCT FROM $2",
        task as crate::queue::TaskId,
        declined,
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// A task a declaration declined that stored a result or failed: what the declaration would have
/// lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lost {
    pub task: i64,
    pub root: Uuid,
    pub module: String,
    pub observable: String,
    pub declined: String,
    /// `result` or `failed`.
    pub ended: String,
}

/// Every task the audit setting marked that stored a result or failed. Empty when every
/// declaration declined only what its module declined.
pub async fn audit_report(executor: impl sqlx::PgExecutor<'_>) -> Result<Vec<Lost>, DbError> {
    Ok(sqlx::query_as!(
        Lost,
        r#"SELECT t.id AS "task!", t.root_id AS "root!", t.module AS "module!",
                  (o.type || ':' || o.value) AS "observable!", t.declined AS "declined!",
                  (CASE WHEN r.id IS NOT NULL THEN 'result' ELSE 'failed' END) AS "ended!"
           FROM queue.tasks t
           JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
           LEFT JOIN analysis.results r ON r.root_id = t.root_id
                AND r.observable_id = t.observable_id AND r.module = t.module
           WHERE t.declined IS NOT NULL AND (r.id IS NOT NULL OR t.state = 'failed')
           ORDER BY t.id"#,
    )
    .fetch_all(executor)
    .await?)
}

/// Logs a marked task that ended with a result or failed, at ERROR under `ace_takes`: the audit's
/// report as it happens. `declined` is the task's mark.
pub fn report_lost(task: crate::queue::TaskId, module: &str, declined: &str, ended: &str) {
    tracing::error!(
        target: "ace_takes",
        task = %task,
        module,
        declined,
        ended,
        "the module's declaration declined this task, and it {ended}: the declaration would lose that"
    );
}
