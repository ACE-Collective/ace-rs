//! Statements that read a root's tasks with their observables or results, most of them under the
//! root's lock (issue #30). The crash list's are in ace-service's tests. The planner estimates a root newer than the tables' statistics at one row, and on
//! that estimate it made a join a read of every observable or result of the root for each task. The
//! statements now look each task's row up by its key, so what they read doesn't grow with the root.
//!
//! Eligibility's read and the declarations' facts, each one statement under the root's lock now
//! (issue #32, B1 and B2; issue #38 splits eligibility's read into scoped and unscoped statements),
//! are checked here too: they answer as the statements they replaced, and read the same rows
//! however large the root, under a custom plan and a generic one.
//!
//! The recursive walks over a root's results and additions (issue #36) read each step's rows in a
//! fenced subquery now: they answer as their joins did, and read the same rows however large the root.
//!
//! Migration `0116_root_id_statistics.sql` (issue #37) caps `root_id` statistics at one MCV on the
//! eight per-root tables joined by `(root_id, ...)` so an un-analyzed root is no longer estimated
//! at one row once at least two roots have been analyzed, keeping `takes::origins`, pre-#30 joins,
//! and file/relationship joins bounded under custom plans.

use ace_core::testing::TestDb;
use ace_core::tree::{self, ObservableId};
use ace_core::type_step::TYPE_STEP;
use uuid::Uuid;

/// `tree::pending_above` before issue #30, for the equivalence test.
const PENDING_ABOVE_BEFORE: &str = "SELECT EXISTS (
        SELECT 1 FROM queue.tasks t
        JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
        WHERE t.root_id = $1
          AND t.state IN ('queued', 'delayed', 'running')
          AND o.depth < $2
          AND t.module <> ALL($3))";

/// `tree::shallowest_pending` before issue #40, for the equivalence test.
const SHALLOWEST_PENDING_BEFORE: &str = "SELECT min((SELECT o.depth FROM analysis.observables o
        WHERE o.root_id = t.root_id AND o.id = t.observable_id))
    FROM queue.tasks t
    WHERE t.root_id = $1
      AND t.state IN ('queued', 'delayed', 'running')
      AND t.module <> ALL($2)";

/// `hooks::load`'s tasks with no result before issue #30, for the equivalence test.
const TASKS_WITHOUT_RESULT_BEFORE: &str = "SELECT t.observable_id, t.module FROM queue.tasks t
     WHERE t.root_id = $1 AND t.state = 'done' AND t.module <> $2
       AND NOT EXISTS (SELECT 1 FROM analysis.results r
                       WHERE r.root_id = t.root_id AND r.observable_id = t.observable_id
                         AND r.module = t.module)
     ORDER BY t.id";

/// `tree::held_back`'s walk below before issue #30, for the equivalence test.
const LAST_PENDING_BELOW_BEFORE: &str = "WITH RECURSIVE below (observable_id) AS (
        SELECT a.observable_id
        FROM analysis.results r
        JOIN analysis.result_additions a ON a.result_id = r.id
        WHERE r.root_id = $1 AND r.observable_id = $2
        UNION
        SELECT a.observable_id
        FROM below
        JOIN analysis.results r ON r.root_id = $1 AND r.observable_id = below.observable_id
        JOIN analysis.result_additions a ON a.result_id = r.id
    ), above (observable_id) AS (
        SELECT r.observable_id
        FROM analysis.result_additions a
        JOIN analysis.results r ON r.id = a.result_id
        WHERE a.root_id = $1 AND a.observable_id = $2
        UNION
        SELECT r.observable_id
        FROM above
        JOIN analysis.result_additions a
          ON a.root_id = $1 AND a.observable_id = above.observable_id
        JOIN analysis.results r ON r.id = a.result_id
    )
    SELECT EXISTS (
        SELECT 1 FROM queue.tasks t
        JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
        WHERE t.root_id = $1
          AND t.state IN ('queued', 'delayed', 'running')
          AND t.module = ANY($3)
          AND o.type = $4
          AND t.observable_id <> $2
          AND t.observable_id IN (SELECT observable_id FROM below)
          AND t.observable_id NOT IN (SELECT observable_id FROM above))";

/// Eligibility's read of a root's tasks before issue #30, for the equivalence test.
const ROOT_TASKS_BEFORE: &str = "SELECT t.id, t.observable_id, t.module, t.state::text,
           t.declined IS NOT NULL,
           (t.state = 'done' AND t.incomplete
            AND ($3 OR o.changes > COALESCE(t.seen_changes, -1)))
    FROM queue.tasks t
    JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
    WHERE t.root_id = $1 AND ($2::bigint[] IS NULL OR t.observable_id = ANY($2))";

/// `tree::yara_rules_below` before issue #36, for the equivalence test.
const YARA_RULES_BELOW_BEFORE: &str = "WITH RECURSIVE below (observable_id) AS (
        SELECT $2::bigint
        UNION
        SELECT a.observable_id
        FROM below
        JOIN analysis.results r ON r.root_id = $1 AND r.observable_id = below.observable_id
        JOIN analysis.result_additions a ON a.result_id = r.id
    )
    SELECT DISTINCT match ->> 'rule'
    FROM below
    JOIN analysis.results r ON r.root_id = $1 AND r.observable_id = below.observable_id
    CROSS JOIN LATERAL jsonb_array_elements(r.details -> 'scan_results') AS match
    WHERE r.analysis_type = $3 AND match ->> 'rule' IS NOT NULL
    ORDER BY 1";

/// `tree::observables_below` before issue #36, for the equivalence test.
const OBSERVABLES_BELOW_BEFORE: &str = "WITH RECURSIVE below (observable_id) AS (
        SELECT a.observable_id
        FROM analysis.results r
        JOIN analysis.result_additions a ON a.result_id = r.id
        WHERE r.root_id = $1 AND r.observable_id = $2
        UNION
        SELECT a.observable_id
        FROM below
        JOIN analysis.results r ON r.root_id = $1 AND r.observable_id = below.observable_id
        JOIN analysis.result_additions a ON a.result_id = r.id
    )
    SELECT o.type, o.value
    FROM below JOIN analysis.observables o ON o.root_id = $1 AND o.id = below.observable_id
    WHERE o.type = ANY($3)
    ORDER BY o.id";

/// `tree::carrying_email`'s walk up to the email before issue #36, for the equivalence test.
const CARRYING_EMAIL_BEFORE: &str = "WITH RECURSIVE ancestors (observable_id) AS (
        SELECT $2::bigint
        UNION
        SELECT r.observable_id
        FROM ancestors
        JOIN analysis.result_additions a
          ON a.root_id = $1 AND a.observable_id = ancestors.observable_id
        JOIN analysis.results r ON r.id = a.result_id
    )
    SELECT r.id
    FROM ancestors
    JOIN analysis.result_additions a
      ON a.root_id = $1 AND a.observable_id = ancestors.observable_id
    JOIN analysis.results r ON r.id = a.result_id
    WHERE r.analysis_type = $3 AND jsonb_typeof(r.details -> 'email') = 'object'
    ORDER BY r.id DESC
    LIMIT 1";

/// `takes::origins` before issue #36, for the equivalence test.
const ORIGINS_BEFORE: &str = "WITH RECURSIVE up(id) AS (
        SELECT id FROM analysis.observables
        WHERE root_id = $1 AND type = 'file' AND value = ANY($2)
      UNION
        SELECT p.id
        FROM up
        JOIN analysis.result_additions a ON a.root_id = $1 AND a.observable_id = up.id
        JOIN analysis.results r ON r.id = a.result_id
        JOIN analysis.observables p ON p.root_id = $1 AND p.id = r.observable_id
             AND p.type = 'file'
    )
    SELECT o.value, (o.depth = 0), r.module, a.path, p.type, p.value
    FROM up
    JOIN analysis.observables o ON o.root_id = $1 AND o.id = up.id
    LEFT JOIN analysis.result_additions a ON a.root_id = $1 AND a.observable_id = up.id
    LEFT JOIN analysis.results r ON r.id = a.result_id
    LEFT JOIN analysis.observables p ON p.root_id = $1 AND p.id = r.observable_id
    ORDER BY o.value, a.id";

/// Eligibility's read of a root's observables before issue #32 (B1), for the equivalence test.
const OBSERVABLES_BEFORE: &str = "SELECT id, type AS kind, value, directives, exclude_modules,
           limit_modules, type_result
    FROM analysis.observables
    WHERE root_id = $1 AND ($2::bigint[] IS NULL OR id = ANY($2))
    ORDER BY id";

/// Eligibility's read of a root's results before issue #32 (B1), for the equivalence test.
const RESULTS_BEFORE: &str = "SELECT observable_id, module
    FROM analysis.results
    WHERE root_id = $1 AND ($2::bigint[] IS NULL OR observable_id = ANY($2))";

async fn new_root(db: &ace_core::db::Db) -> Uuid {
    let root = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO analysis.roots (id, analysis_mode, event_time_source)
         VALUES ($1, 'analysis', 'unset')",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("adds the root");
    root
}

/// Adds `n` observables at `depth` to the root, each with a task of each of `modules` in `state`
/// and, with `results`, a result of each, and returns their ids.
async fn add(
    db: &ace_core::db::Db,
    root: Uuid,
    n: i64,
    depth: i32,
    modules: &[&str],
    state: &str,
    results: bool,
) -> Vec<i64> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, depth)
         SELECT $1, 'ipv4', gen_random_uuid()::text, $3 FROM generate_series(1, $2)
         RETURNING id",
    )
    .bind(root)
    .bind(n)
    .bind(depth)
    .fetch_all(db.pool())
    .await
    .expect("adds observables");
    let modules: Vec<String> = modules.iter().map(|m| (*m).to_owned()).collect();
    sqlx::query(
        "INSERT INTO queue.tasks (root_id, observable_id, module, state, lease_owner, lease_expires_at)
         SELECT $1, o, m, $4::queue.task_state,
                CASE WHEN $4 = 'running' THEN 'test' END,
                CASE WHEN $4 = 'running' THEN now() + interval '1 hour' END
         FROM unnest($2::bigint[]) o, unnest($3::text[]) m",
    )
    .bind(root)
    .bind(&ids)
    .bind(&modules)
    .bind(state)
    .execute(db.pool())
    .await
    .expect("adds tasks");
    if results {
        sqlx::query(
            "INSERT INTO analysis.results (root_id, observable_id, module, analysis_type,
                                           schema_version, details)
             SELECT $1, o, m, 't', 1, '{}' FROM unnest($2::bigint[]) o, unnest($3::text[]) m",
        )
        .bind(root)
        .bind(&ids)
        .bind(&modules)
        .execute(db.pool())
        .await
        .expect("adds results");
    }
    ids
}

/// Three finished roots, then the statistics, as a running database has them before a new root
/// arrives. Under default statistics all three entered `most_common_vals` and an un-analyzed root
/// was estimated at one row; with `root_id` capped at `STATISTICS 1` (migration 0116), at most one
/// root is an MCV and un-analyzed roots keep non-zero selectivity while `n_distinct = 3` keeps
/// generic plans realistic. In each, the first observable's result added the rest, so the
/// additions have statistics of the same kind.
async fn analyzed_beside_others(db: &ace_core::db::Db) {
    for _ in 0..3 {
        let root = new_root(db).await;
        let ids = add(db, root, 30, 1, &["mod_a", "mod_b"], "done", true).await;
        add_result_adding(db, root, ids[0], "mod_a", &ids[1..]).await;
    }
    sqlx::query("ANALYZE")
        .execute(db.pool())
        .await
        .expect("analyzes");
}

/// The rows the statement `read` reads, on a connection of its own in a transaction: what a
/// sequential scan read and what an index scan fetched, from `pg_stat_xact_user_tables`, with the
/// sequential and index-only scans off as in eligibility's scaling test, so the count is the rows
/// the plan needs, not what the planner chose for a test's small tables.
async fn reads<F>(test_db: &TestDb, read: F) -> i64
where
    F: AsyncFnOnce(&mut ace_core::db::Tx<'_>),
{
    reads_planned(test_db, Plan::Custom, read).await
}

/// The plan a statement is run with: the one the plan cache would choose for its first runs on a
/// connection, a custom plan for the parameters given, or the generic one it may choose after five.
#[derive(Debug, Clone, Copy)]
enum Plan {
    Custom,
    Generic,
}

/// `reads`, with the statement planned as `plan` says.
async fn reads_planned<F>(test_db: &TestDb, plan: Plan, read: F) -> i64
where
    F: AsyncFnOnce(&mut ace_core::db::Tx<'_>),
{
    reads_by_table(test_db, plan, read).await.values().sum()
}

/// `reads_planned`'s rows, by table (`schema.table`), for a test that bounds each table on its own.
async fn reads_by_table<F>(
    test_db: &TestDb,
    plan: Plan,
    read: F,
) -> std::collections::BTreeMap<String, i64>
where
    F: AsyncFnOnce(&mut ace_core::db::Tx<'_>),
{
    // a connection that has done nothing else: its first run of a statement is planned for the
    // root it's given, as each of a pool's connections plans a statement it runs rarely
    let fresh = ace_core::db::Db::connect(test_db.config())
        .await
        .expect("connects");
    let mut tx = fresh.begin().await.expect("begins");
    let mode = match plan {
        Plan::Custom => "SET LOCAL plan_cache_mode = force_custom_plan",
        Plan::Generic => "SET LOCAL plan_cache_mode = force_generic_plan",
    };
    for setting in [
        "SET LOCAL enable_seqscan = off",
        "SET LOCAL enable_indexonlyscan = off",
        mode,
    ] {
        sqlx::query(setting).execute(tx.conn()).await.expect("sets");
    }
    read(&mut tx).await;
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT schemaname || '.' || relname,
                (COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0))::bigint
         FROM pg_stat_xact_user_tables
         WHERE COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0) > 0",
    )
    .fetch_all(tx.conn())
    .await
    .expect("reads the counts");
    rows.into_iter().collect()
}

/// The rows `pending_above` reads (and whether `tasks_pending_depth` was probed) for a root with
/// 20 queued tasks below the file and `more` observables above it with nothing pending, the root
/// newer than the statistics.
async fn pending_above_reads(more: i64) -> (i64, i64) {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    analyzed_beside_others(db).await;
    let root = new_root(db).await;
    add(db, root, 1, 0, &["mod_a"], "done", true).await;
    add(db, root, more, 0, &[], "done", false).await;
    add(db, root, 20, 2, &["mod_a"], "queued", false).await;
    let mut scans = 0;
    let rows = reads(&test_db, async |tx| {
        assert!(
            !tree::pending_above(tx.conn(), root, 1, &[])
                .await
                .expect("reads")
        );
        scans = sqlx::query_scalar(
            "SELECT COALESCE(idx_scan, 0)::bigint
             FROM pg_stat_xact_user_tables
             WHERE relid = 'queue.tasks'::regclass",
        )
        .fetch_one(tx.conn())
        .await
        .expect("reads index scans");
    })
    .await;
    (rows, scans)
}

/// Whether anything is pending above a file probes `tasks_pending_depth` and reads no rows from
/// `analysis.observables` or deeper tasks, however many observables the root has. Before issue #30
/// it read each of the root's observables for each task (about 20,000 rows more with 1,000 more
/// observables).
#[tokio::test]
async fn pending_above_reads_the_same_rows_however_many_observables_the_root_has() {
    const MORE: i64 = 1000;
    const PLANS: i64 = 10;
    let (small, small_scans) = pending_above_reads(0).await;
    let (large, large_scans) = pending_above_reads(MORE).await;
    assert!(small_scans > 0, "probed tasks_pending_depth: {small_scans}");
    assert!(large_scans > 0, "probed tasks_pending_depth: {large_scans}");
    assert!(
        large <= small + PLANS && large <= PLANS,
        "rows read, on the root and with {MORE} more observables: {small}, {large}"
    );
}

/// The rows `tree::shallowest_pending` and `tree::pending_above` read for a root with `20 + more`
/// queued tasks at depth 3, one excluded `last_mod` queued task at depth 0, and optionally one
/// non-excluded queued task at depth 0 added last in id order.
async fn pending_depth_reads(more: i64, with_shallow: bool, fresh: bool, plan: Plan) -> (i64, i64) {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    analyzed_beside_others(db).await;
    let root = new_root(db).await;
    add(db, root, 1, 0, &["mod_a"], "done", true).await;
    add(db, root, 1, 0, &["last_mod"], "queued", false).await;
    add(db, root, 20 + more, 3, &["mod_a"], "queued", false).await;
    if with_shallow {
        add(db, root, 1, 0, &["mod_a"], "queued", false).await;
    }
    if fresh {
        sqlx::query("ANALYZE analysis.observables, queue.tasks")
            .execute(db.pool())
            .await
            .expect("analyzes");
    }
    let except = vec!["last_mod".to_owned()];
    let expected_shallowest = if with_shallow { Some(0) } else { Some(3) };
    let shallowest_rows = reads_planned(&test_db, plan, async |tx| {
        let got = tree::shallowest_pending(tx.conn(), root, &except)
            .await
            .expect("reads");
        assert_eq!(got, expected_shallowest);
    })
    .await;
    let pending_above_rows = reads_planned(&test_db, plan, async |tx| {
        let got = tree::pending_above(tx.conn(), root, 2, &except)
            .await
            .expect("reads");
        assert_eq!(got, with_shallow);
    })
    .await;
    (shallowest_rows, pending_above_rows)
}

/// `tree::shallowest_pending` and `tree::pending_above` are bounded by the partial index on
/// `queue.tasks (root_id, depth)`: rows read stay constant as the root's unfinished tasks grow,
/// under both custom and generic plans, with stale or fresh statistics, and with or without a
/// shallow task pending above. Before issue #40 both scanned every unfinished task (about 2,000
/// rows more with 1,000 more queued tasks).
#[tokio::test]
async fn pending_depth_reads_do_not_grow_with_unfinished_tasks() {
    const MORE: i64 = 1000;
    const PLANS: i64 = 10;
    for with_shallow in [false, true] {
        for fresh in [false, true] {
            for plan in [Plan::Custom, Plan::Generic] {
                let (small_s, small_p) = pending_depth_reads(0, with_shallow, fresh, plan).await;
                let (large_s, large_p) = pending_depth_reads(MORE, with_shallow, fresh, plan).await;
                assert!(
                    large_s <= small_s + PLANS && large_s <= PLANS,
                    "shallowest_pending (with_shallow={with_shallow}, fresh={fresh}, {plan:?}): \
                     small={small_s}, large={large_s}"
                );
                assert!(
                    large_p <= small_p + PLANS && large_p <= PLANS,
                    "pending_above (with_shallow={with_shallow}, fresh={fresh}, {plan:?}): \
                     small={small_p}, large={large_p}"
                );
            }
        }
    }
}

/// The rows `hooks::tasks_without_result` reads for a root with 20 done tasks, half of them with
/// a result, and `more` observables with a result and no task, the root newer than the statistics.
async fn tasks_without_result_reads(more: i64) -> i64 {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    analyzed_beside_others(db).await;
    let root = new_root(db).await;
    add(db, root, 10, 1, &["mod_a"], "done", true).await;
    add(db, root, 10, 1, &["mod_a"], "done", false).await;
    if more > 0 {
        let ids = add(db, root, more, 1, &[], "done", false).await;
        sqlx::query(
            "INSERT INTO analysis.results (root_id, observable_id, module, analysis_type,
                                           schema_version, details)
             SELECT $1, o, 'mod_b', 't', 1, '{}' FROM unnest($2::bigint[]) o",
        )
        .bind(root)
        .bind(&ids)
        .execute(db.pool())
        .await
        .expect("adds results");
    }
    reads(&test_db, async |tx| {
        let ended = ace_core::hooks::tasks_without_result(tx.conn(), root)
            .await
            .expect("reads");
        assert_eq!(ended.len(), 10);
    })
    .await
}

/// The tasks a landing's whole-tree read finds with no result are read one result each, however
/// many results the root has. Before issue #30 it read each of the root's results for each task
/// (about 20,000 rows more with 1,000 more results).
#[tokio::test]
async fn the_tasks_with_no_result_read_the_same_rows_however_many_results_the_root_has() {
    const MORE: i64 = 1000;
    const PLANS: i64 = 10;
    let small = tasks_without_result_reads(0).await;
    let large = tasks_without_result_reads(MORE).await;
    assert!(small > 0, "it read something: {small}");
    assert!(
        large <= small + PLANS,
        "rows read, on the root and with {MORE} more results: {small}, {large}"
    );
}

/// A result of `module` on `observable` that adds each of `added`, and its id.
async fn add_result_adding(
    db: &ace_core::db::Db,
    root: Uuid,
    observable: i64,
    module: &str,
    added: &[i64],
) -> i64 {
    let result: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results (root_id, observable_id, module, analysis_type,
                                       schema_version, details)
         VALUES ($1, $2, $3, 't', 1, '{}')
         ON CONFLICT (root_id, observable_id, module) DO UPDATE SET module = EXCLUDED.module
         RETURNING id",
    )
    .bind(root)
    .bind(observable)
    .bind(module)
    .fetch_one(db.pool())
    .await
    .expect("adds a result");
    sqlx::query(
        "INSERT INTO analysis.result_additions (root_id, result_id, observable_id)
         SELECT $1, $2, o FROM unnest($3::bigint[]) o",
    )
    .bind(root)
    .bind(result)
    .bind(added)
    .execute(db.pool())
    .await
    .expect("adds additions");
    result
}

/// The rows `tree::last_pending_below` reads for a file with one file below it and 20 queued tasks
/// of a module that runs last on files elsewhere in the root, and `more` files, the root newer than
/// the statistics.
async fn last_pending_below_reads(more: i64) -> i64 {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    analyzed_beside_others(db).await;
    let root = new_root(db).await;
    // files, first, so the tasks' observables come after them in id order, where a scan of the
    // root's observables stops for each task; HEAD's plan read the files by type
    sqlx::query(
        "INSERT INTO analysis.observables (root_id, type, value, depth)
         SELECT $1, 'file', gen_random_uuid()::text, 1 FROM generate_series(1, $2)",
    )
    .bind(root)
    .bind(more)
    .execute(db.pool())
    .await
    .expect("adds files");
    let ids: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, depth)
         SELECT $1, 'file', gen_random_uuid()::text, 0 FROM generate_series(1, 22)
         RETURNING id",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("adds files");
    let (file, below, elsewhere) = (ids[0], ids[1], &ids[2..]);
    add_result_adding(db, root, file, "mod_a", &[below]).await;
    for &id in elsewhere {
        add_task(db, root, id, "last_mod", "queued").await;
    }
    reads(&test_db, async |tx| {
        let last = vec!["last_mod".to_owned()];
        assert!(
            !tree::last_pending_below(tx.conn(), root, ObservableId(file), &last)
                .await
                .expect("reads")
        );
    })
    .await
}

/// Whether a file that runs last waits for one below it reads the root's unfinished tasks of the
/// modules that run last and one observable each, however many files the root has. Before issue
/// #30 its join could read the root's observables for each task, or every file by its type.
#[tokio::test]
async fn the_walk_below_reads_the_same_rows_however_many_files_the_root_has() {
    const MORE: i64 = 1000;
    const PLANS: i64 = 10;
    let small = last_pending_below_reads(0).await;
    let large = last_pending_below_reads(MORE).await;
    assert!(small > 0, "it read something: {small}");
    assert!(
        large <= small + PLANS,
        "rows read, on the root and with {MORE} more files: {small}, {large}"
    );
}

/// The rows eligibility's read (`orchestrator::eligibility_read`) reads of a root with 20 tasks that
/// ended incomplete, after `more` observables in id order, the root newer than the statistics.
async fn eligibility_reads(more: i64, plan: Plan) -> i64 {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    analyzed_beside_others(db).await;
    let root = new_root(db).await;
    // first, so the tasks' observables come after them in id order, where a scan of the root's
    // observables stops for each task
    add(db, root, more, 1, &[], "done", false).await;
    add(db, root, 20, 1, &["mod_a"], "done", false).await;
    sqlx::query("UPDATE queue.tasks SET incomplete = true, seen_changes = 0 WHERE root_id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("marks the tasks incomplete");
    reads_planned(&test_db, plan, async |tx| {
        let read = ace_core::orchestrator::eligibility_read(tx.conn(), root, None, false)
            .await
            .expect("reads");
        assert_eq!(read.tasks.len(), 20);
        assert_eq!(read.observables.len() as i64, 20 + more);
    })
    .await
}

/// Eligibility's read looks up the observable's changes of each task that ended incomplete, however
/// many observables the root has: it reads each of the root's observables once, as its read of the
/// observables did on its own, and nothing more for each task, with a custom plan or a generic
/// one. Before issue #30 its join read each of the root's observables for each task.
#[tokio::test]
async fn the_rerun_read_reads_the_same_rows_however_many_observables_the_root_has() {
    const MORE: i64 = 1000;
    const PLANS: i64 = 10;
    for plan in [Plan::Custom, Plan::Generic] {
        let small = eligibility_reads(0, plan).await;
        let large = eligibility_reads(MORE, plan).await;
        assert!(small > 0, "{plan:?}: it read something: {small}");
        assert!(
            large <= small + MORE + PLANS,
            "{plan:?}: rows read, on the root and with {MORE} more observables: {small}, {large}"
        );
    }
}

/// The rows per table that a scoped `orchestrator::eligibility_read` reads for 20 observables
/// (each with two results and two incomplete tasks) after `more` other observables in id order,
/// under `plan` with stale or fresh statistics.
async fn scoped_eligibility_reads(
    more: i64,
    fresh: bool,
    plan: Plan,
) -> std::collections::BTreeMap<String, i64> {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    analyzed_beside_others(db).await;
    let root = new_root(db).await;
    // added first so a scan of the root by `root_id` alone walks past all `more` rows
    add(db, root, more, 1, &["mod_a", "mod_b"], "done", true).await;
    let target = add(db, root, 20, 1, &["mod_a", "mod_b"], "done", true).await;
    sqlx::query("UPDATE queue.tasks SET incomplete = true, seen_changes = 0 WHERE root_id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("marks the tasks incomplete");
    if fresh {
        sqlx::query("ANALYZE analysis.observables, analysis.results, queue.tasks")
            .execute(db.pool())
            .await
            .expect("analyzes");
    }
    reads_by_table(&test_db, plan, async |tx| {
        let read = ace_core::orchestrator::eligibility_read(tx.conn(), root, Some(&target), false)
            .await
            .expect("reads");
        assert_eq!(read.observables.len(), 20);
        assert_eq!(read.results.len(), 40);
        assert_eq!(read.tasks.len(), 40);
    })
    .await
}

/// Under a generic plan, a scoped `orchestrator::eligibility_read` uses the observable list on
/// every branch (`analysis.observables`, `analysis.results`, `queue.tasks`) so its rows read do
/// not grow with the rest of the root, with stale or fresh statistics. Before issue #38, one
/// statement handled both scoped and unscoped reads with `($2 IS NULL OR observable_id = ANY($2))`,
/// which a generic plan cannot push into the index conditions, scanning every row of the root.
#[tokio::test]
async fn the_scoped_eligibility_read_reads_the_same_rows_however_large_the_root() {
    const MORE: i64 = 1000;
    const PLANS: i64 = 10;
    for fresh in [false, true] {
        let small = scoped_eligibility_reads(0, fresh, Plan::Generic).await;
        let large = scoped_eligibility_reads(MORE, fresh, Plan::Generic).await;
        for table in ["analysis.observables", "analysis.results", "queue.tasks"] {
            let s = small.get(table).copied().unwrap_or(0);
            let l = large.get(table).copied().unwrap_or(0);
            assert!(s > 0, "fresh={fresh}, {table}: it read something: {s}");
            assert!(
                l <= s + PLANS,
                "fresh={fresh}, {table}: rows read, on the root and with {MORE} more observables: \
                 {s}, {l}"
            );
        }
    }
}

/// Under Postgres's default `plan_cache_mode = auto`, seven unscoped calls on one connection
/// switch a combined `($2 IS NULL OR observable_id = ANY($2))` statement to a generic whole-root
/// scan; with separate scoped and unscoped statements (issue #38), a scoped call after seven
/// unscoped calls on the same connection still reads only the requested observables, and an empty
/// list reads no rows.
#[tokio::test]
async fn unscoped_eligibility_reads_do_not_switch_scoped_reads_to_a_whole_root_scan() {
    const MORE: i64 = 1000;
    const PLANS: i64 = 10;

    async fn xact_rows(conn: &mut sqlx::PgConnection) -> std::collections::BTreeMap<String, i64> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT schemaname || '.' || relname,
                    (COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0))::bigint
             FROM pg_stat_xact_user_tables
             WHERE COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0) > 0",
        )
        .fetch_all(conn)
        .await
        .expect("reads counts");
        rows.into_iter().collect()
    }

    async fn prepared_plans(conn: &mut sqlx::PgConnection) -> i64 {
        sqlx::query_scalar(
            "SELECT COALESCE(sum(generic_plans + custom_plans), 0)::bigint
             FROM pg_prepared_statements
             WHERE statement NOT LIKE '%pg_prepared_statements%'",
        )
        .fetch_one(conn)
        .await
        .expect("reads prepared statement plan counts")
    }

    async fn reads_after_unscoped(more: i64) -> (std::collections::BTreeMap<String, i64>, i64) {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        analyzed_beside_others(db).await;
        let root = new_root(db).await;
        add(db, root, more, 1, &["mod_a", "mod_b"], "done", true).await;
        let target = add(db, root, 20, 1, &["mod_a", "mod_b"], "done", true).await;
        sqlx::query("ANALYZE analysis.observables, analysis.results, queue.tasks")
            .execute(db.pool())
            .await
            .expect("analyzes");
        let fresh = ace_core::db::Db::connect(test_db.config())
            .await
            .expect("connects");
        // warm the same connection with 7 unscoped calls under default plan_cache_mode = auto
        let mut conn = fresh.pool().acquire().await.expect("a connection");
        for _ in 0..7 {
            let read = ace_core::orchestrator::eligibility_read(&mut conn, root, None, false)
                .await
                .expect("unscoped read");
            assert_eq!(read.observables.len() as i64, 20 + more);
        }
        // now run a scoped call on the same warmed connection; take the delta inside one
        // transaction since pg_stat_xact_user_tables carries unflushed counts from prior statements
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .expect("begins scoped check");
        for setting in [
            "SET LOCAL enable_seqscan = off",
            "SET LOCAL enable_indexonlyscan = off",
        ] {
            sqlx::query(setting).execute(&mut *tx).await.expect("sets");
        }
        let before = xact_rows(&mut tx).await;
        let read = ace_core::orchestrator::eligibility_read(&mut tx, root, Some(&target), false)
            .await
            .expect("scoped read");
        assert_eq!(read.observables.len(), 20);
        assert_eq!(read.results.len(), 40);
        assert_eq!(read.tasks.len(), 40);
        let after = xact_rows(&mut tx).await;
        tx.rollback().await.expect("rolls back");

        // an empty list short-circuits without running a statement or touching any table
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .expect("begins empty check");
        let empty_before = xact_rows(&mut tx).await;
        let plans_before = prepared_plans(&mut tx).await;
        assert!(
            plans_before > 0,
            "prior statements on the connection are counted in pg_prepared_statements"
        );
        let empty = ace_core::orchestrator::eligibility_read(&mut tx, root, Some(&[]), false)
            .await
            .expect("empty read");
        assert_eq!(empty, ace_core::orchestrator::EligibilityRead::default());
        let plans_after = prepared_plans(&mut tx).await;
        assert_eq!(
            plans_after, plans_before,
            "empty scope executes no prepared statement"
        );
        let empty_after = xact_rows(&mut tx).await;
        tx.rollback().await.expect("rolls back");
        let empty_delta: i64 = empty_after
            .iter()
            .map(|(table, &count)| count - empty_before.get(table).copied().unwrap_or(0))
            .sum();

        let scoped_delta = after
            .into_iter()
            .map(|(table, count)| {
                let prev = before.get(&table).copied().unwrap_or(0);
                (table, count - prev)
            })
            .collect();
        (scoped_delta, empty_delta)
    }

    let (small, small_empty) = reads_after_unscoped(0).await;
    let (large, large_empty) = reads_after_unscoped(MORE).await;
    for table in ["analysis.observables", "analysis.results", "queue.tasks"] {
        let s = small.get(table).copied().unwrap_or(0);
        let l = large.get(table).copied().unwrap_or(0);
        assert!(s > 0, "{table}: it read something: {s}");
        assert!(
            l <= s + PLANS,
            "{table}: rows read after 7 unscoped calls, on the root and with {MORE} more \
             observables: {s}, {l}"
        );
    }
    assert_eq!(small_empty, 0, "empty scope reads no rows on small root");
    assert_eq!(large_empty, 0, "empty scope reads no rows on large root");
}

/// The rows of `queue.tasks` that settling `files` files' paths reads, on a root with 20 queued
/// tasks deeper than the files, the root newer than the statistics; and the files settled.
async fn settle_paths_task_reads(files: i64) -> (i64, usize) {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    analyzed_beside_others(db).await;
    let root = new_root(db).await;
    let ids = add(db, root, files, 0, &[], "done", false).await;
    add(db, root, 20, 2, &["mod_a"], "queued", false).await;
    let fresh = ace_core::db::Db::connect(test_db.config())
        .await
        .expect("connects");
    let mut tx = fresh.begin().await.expect("begins");
    for setting in [
        "SET LOCAL enable_seqscan = off",
        "SET LOCAL enable_indexonlyscan = off",
    ] {
        sqlx::query(setting).execute(tx.conn()).await.expect("sets");
    }
    let files: Vec<(ObservableId, i32)> = ids.iter().map(|&id| (ObservableId(id), 0)).collect();
    let settled = tree::settle_paths(&mut tx, root, &files, &[])
        .await
        .expect("settles");
    let reads = sqlx::query_scalar(
        "SELECT COALESCE(sum(COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0)), 0)::bigint
         FROM pg_stat_xact_user_tables WHERE relid = 'queue.tasks'::regclass",
    )
    .fetch_one(tx.conn())
    .await
    .expect("reads the counts");
    (reads, settled.len())
}

/// Settling the paths of a landing's kept-type files probes `tasks_pending_depth` once for all the
/// landing's files, not once a file and not scanning every unfinished task: one task row for ten
/// files as for one. Before #30, `take_kept_types` asked `pending_above` for each file (200 task
/// reads for ten files); before #40, `shallowest_pending` read all 20 unfinished tasks once.
#[tokio::test]
async fn settling_files_reads_the_unfinished_tasks_once() {
    const PLANS: i64 = 10;
    let (one, settled) = settle_paths_task_reads(1).await;
    assert_eq!(settled, 1);
    let (ten, settled) = settle_paths_task_reads(10).await;
    assert_eq!(settled, 10);
    assert!(
        one > 0 && one <= PLANS,
        "a single index probe reads one task, not all 20: {one}"
    );
    assert_eq!(
        ten, one,
        "task rows read settling one file and ten: {one}, {ten}"
    );
}

/// A root the walks read, newer than the statistics: a chain of 20 files, each one's result (a YARA
/// scan's, matching a rule named for the file) adding the next, and an email's result on the first
/// adding the second as its body; after `more` files in id order, each with a result of its own and
/// all added by one address's result, which no walk from the chain reaches; and 20 queued tasks of a
/// module that runs last, on files elsewhere. The chain's first, tenth and last files, and the last's
/// value.
async fn chained_root(db: &ace_core::db::Db, more: i64) -> (Uuid, i64, i64, i64, String) {
    use ace_results::AnalysisType;
    let root = new_root(db).await;
    let top: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, depth)
         VALUES ($1, 'ipv4', '192.0.2.1', 0) RETURNING id",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("adds an address");
    let extra: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, depth)
         SELECT $1, 'file', 'extra' || i, 1 FROM generate_series(1, $2) i
         RETURNING id",
    )
    .bind(root)
    .bind(more)
    .fetch_all(db.pool())
    .await
    .expect("adds files");
    add_result_adding(db, root, top, "mod_a", &extra).await;
    sqlx::query(
        "INSERT INTO analysis.results (root_id, observable_id, module, analysis_type,
                                       schema_version, details)
         SELECT $1, o, 'mod_a', 't', 1, '{}' FROM unnest($2::bigint[]) o",
    )
    .bind(root)
    .bind(&extra)
    .execute(db.pool())
    .await
    .expect("adds results");
    let chain: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, depth)
         SELECT $1, 'file', 'chain' || i, i FROM generate_series(1, 20) i
         RETURNING id",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("adds the chain");
    for pair in chain.windows(2) {
        let result = add_result_adding(db, root, pair[0], "yara", &[pair[1]]).await;
        sqlx::query(
            "UPDATE analysis.results
             SET analysis_type = $2,
                 details = jsonb_build_object('scan_results',
                                              jsonb_build_array(jsonb_build_object('rule', 'r' || $3)))
             WHERE id = $1",
        )
        .bind(result)
        .bind(ace_results::types::yara::YaraScanResults::NAME)
        .bind(pair[0])
        .execute(db.pool())
        .await
        .expect("makes it a scan");
    }
    let email = add_result_adding(db, root, chain[0], "email", &[]).await;
    sqlx::query(
        "WITH r AS (
             UPDATE analysis.results
             SET analysis_type = $3,
                 details = '{\"email\": {}, \"parts\": [{\"path\": \"body\",
                             \"content_type\": \"text/plain\", \"role\": \"body\"}]}'
             WHERE id = $1)
         INSERT INTO analysis.result_additions (root_id, result_id, observable_id, path)
         VALUES ($2, $1, $4, 'body')",
    )
    .bind(email)
    .bind(root)
    .bind(ace_results::types::email::EmailAnalysis::NAME)
    .bind(chain[1])
    .execute(db.pool())
    .await
    .expect("adds an email");
    let elsewhere: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, depth)
         SELECT $1, 'file', 'elsewhere' || i, 1 FROM generate_series(1, 20) i
         RETURNING id",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("adds files");
    for id in elsewhere {
        add_task(db, root, id, "last_mod", "queued").await;
    }
    (root, chain[0], chain[9], chain[19], "chain20".to_owned())
}

/// A recursive walk over a root's results and additions (issue #36).
#[derive(Debug, Clone, Copy)]
enum Walk {
    LastPendingBelow,
    YaraRulesBelow,
    ObservablesBelow,
    CarryingEmail,
    Origins,
}

/// The rows `walk` reads on a root made by `chained_root`, from the chain's first file down, its last
/// one up, or its tenth both ways, planned as `plan` says; and that it gave the chain's answer.
async fn walk_reads(
    test_db: &TestDb,
    (root, first, middle, last, last_value): &(Uuid, i64, i64, i64, String),
    walk: Walk,
    plan: Plan,
) -> std::collections::BTreeMap<String, i64> {
    let (root, first, middle, last) = (
        *root,
        ObservableId(*first),
        ObservableId(*middle),
        ObservableId(*last),
    );
    reads_by_table(test_db, plan, async |tx| match walk {
        Walk::LastPendingBelow => {
            let modules = vec!["last_mod".to_owned()];
            let pending = tree::last_pending_below(tx.conn(), root, middle, &modules)
                .await
                .expect("reads");
            assert!(!pending, "nothing below the chain's tenth file is queued");
        }
        Walk::YaraRulesBelow => {
            let rules = tree::yara_rules_below(tx.conn(), root, first)
                .await
                .expect("reads");
            assert_eq!(rules.len(), 19, "{rules:?}");
        }
        Walk::ObservablesBelow => {
            let below = tree::observables_below(
                tx.conn(),
                root,
                first,
                &[ace_results::ObservableKind::File],
            )
            .await
            .expect("reads");
            assert_eq!(below.len(), 19, "{below:?}");
        }
        Walk::CarryingEmail => {
            let email = tree::carrying_email(tx.conn(), root, last)
                .await
                .expect("reads");
            let paths: Option<Vec<String>> =
                email.map(|files| files.into_iter().map(|file| file.path).collect());
            assert_eq!(paths, Some(vec!["body".to_owned()]));
        }
        Walk::Origins => {
            let origins = ace_core::takes::origins(tx, root, std::slice::from_ref(last_value))
                .await
                .expect("reads");
            assert_eq!(origins.files.len(), 20, "{origins:?}");
        }
    })
    .await
}

/// Each recursive walk reads the same rows of each table however many results and additions the
/// root has beyond what it walks, under a custom plan and a generic one: each step looks its
/// observable's rows up by `(root_id, observable_id)`, and `takes::origins` finds its starting
/// files by key as well once `root_id` statistics keep at most one MCV (issue #37). Before issue
/// #36 a step's join could scan every result or addition of the root, under a custom plan for a
/// root the statistics don't hold, and `takes::origins` under a generic plan too (about 20,000
/// rows more with 1,000 more files). Before issue #37, `origins`'s custom plan still scanned all
/// of the larger root's observables once to find its starting files.
#[tokio::test]
async fn the_walks_read_the_same_rows_however_large_the_root() {
    const MORE: i64 = 1000;
    const PLANS: i64 = 10;
    let small_db = TestDb::new().await;
    analyzed_beside_others(small_db.db()).await;
    let small_root = chained_root(small_db.db(), 0).await;
    let large_db = TestDb::new().await;
    analyzed_beside_others(large_db.db()).await;
    let large_root = chained_root(large_db.db(), MORE).await;
    let mut grew = Vec::new();
    for walk in [
        Walk::LastPendingBelow,
        Walk::YaraRulesBelow,
        Walk::ObservablesBelow,
        Walk::CarryingEmail,
        Walk::Origins,
    ] {
        for plan in [Plan::Custom, Plan::Generic] {
            let small = walk_reads(&small_db, &small_root, walk, plan).await;
            let large = walk_reads(&large_db, &large_root, walk, plan).await;
            assert!(
                small.values().sum::<i64>() > 0,
                "{walk:?}, {plan:?}: it read something: {small:?}"
            );
            for (table, &rows) in &large {
                let before = small.get(table).copied().unwrap_or(0);
                if rows > before + PLANS {
                    grew.push(format!("{walk:?}, {plan:?}, {table}: {before}, {rows}"));
                }
            }
        }
    }
    assert!(
        grew.is_empty(),
        "rows read, on the root and with {MORE} more files: {grew:#?}"
    );
}

/// The rows `tree::yara_rules_below` reads from the chain's first file of a root made by
/// `chained_root` with `more` files, whose results are of another type than YARA's, planned as
/// `plan` says, by table.
async fn yara_without_scans_reads(
    more: i64,
    plan: Plan,
) -> std::collections::BTreeMap<String, i64> {
    use ace_results::AnalysisType;
    let test_db = TestDb::new().await;
    analyzed_beside_others(test_db.db()).await;
    let (root, first, ..) = chained_root(test_db.db(), more).await;
    sqlx::query(
        "UPDATE analysis.results SET analysis_type = 't' WHERE root_id = $1 AND analysis_type = $2",
    )
    .bind(root)
    .bind(ace_results::types::yara::YaraScanResults::NAME)
    .execute(test_db.db().pool())
    .await
    .expect("leaves the root without YARA results");
    reads_by_table(&test_db, plan, async |tx| {
        let rules = tree::yara_rules_below(tx.conn(), root, ObservableId(first))
            .await
            .expect("reads");
        assert!(rules.is_empty(), "{rules:?}");
    })
    .await
}

/// On a root with no YARA result, most roots, `yara_rules_below` doesn't walk the tree: it reads
/// next to nothing of the root's results and additions however large the tree below the
/// observable. Without the check the walk read 481 results and 2,140 additions on the smaller root,
/// whose database is small enough that the planner reads all its additions at each step; on the
/// larger root it read about two rows a chain file (issue #36's measurement).
#[tokio::test]
async fn the_yara_rules_of_a_root_without_scans_are_read_without_a_walk() {
    const MORE: i64 = 1000;
    // the existence check's index reads, with room for a heap fetch or two
    const CHECK: i64 = 5;
    for plan in [Plan::Custom, Plan::Generic] {
        for more in [0, MORE] {
            let read = yara_without_scans_reads(more, plan).await;
            let walked: i64 = ["analysis.results", "analysis.result_additions"]
                .iter()
                .map(|table| read.get(*table).copied().unwrap_or(0))
                .sum();
            assert!(
                walked <= CHECK,
                "{plan:?}, {more} more files: results and additions read: {read:?}"
            );
        }
    }
}

/// A small deterministic generator, so a failing tree can be made again from its seed.
struct Lcg(u64);

impl Lcg {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

const STATES: [&str; 6] = [
    "queued",
    "delayed",
    "running",
    "done",
    "failed",
    "cancelled",
];
const MODULES: [&str; 4] = ["mod_a", "mod_b", "mod_c", TYPE_STEP];

/// A root of up to 40 observables, files and addresses at depths 0 to 4, each with tasks of some
/// modules in any state and results of some modules, with or without a task, most of them added by
/// an earlier observable's result and some by a second one; and its observables' ids.
async fn varied_root(db: &ace_core::db::Db, seed: u64) -> (Uuid, Vec<i64>) {
    let mut rng = Lcg(seed);
    let root = new_root(db).await;
    let mut ids: Vec<i64> = Vec::new();
    for _ in 0..1 + rng.below(40) {
        let depth = rng.below(5) as i32;
        let kind = if rng.below(2) == 0 { "file" } else { "ipv4" };
        // a file's value is a sha256, as the store's tables check theirs
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO analysis.observables (root_id, type, value, depth)
             VALUES ($1, $2, encode(sha256(gen_random_uuid()::text::bytea), 'hex'), $3)
             RETURNING id",
        )
        .bind(root)
        .bind(kind)
        .bind(depth)
        .fetch_one(db.pool())
        .await
        .expect("adds an observable");
        for _ in 0..2 {
            if !ids.is_empty() && rng.below(4) != 0 {
                let parent = ids[rng.below(ids.len() as u64) as usize];
                add_result_adding(db, root, parent, "adder", &[id]).await;
            }
        }
        for module in MODULES {
            match rng.below(3) {
                0 => {}
                _ => {
                    let state = STATES[rng.below(STATES.len() as u64) as usize];
                    add_task(db, root, id, module, state).await;
                }
            }
            if rng.below(2) == 0 {
                add_result_adding(db, root, id, module, &[]).await;
            }
        }
        ids.push(id);
    }
    // tasks that ended incomplete, seen at some count of their observable's changes, and
    // observables changed some number of times, for the rerun read
    let (a, b) = (rng.below(3) as i64, rng.below(3) as i64);
    sqlx::query(
        "UPDATE queue.tasks SET incomplete = (id + $2) % 2 = 0,
                                seen_changes = CASE WHEN (id + $3) % 3 = 0 THEN NULL ELSE (id + $3) % 3 END,
                                declined = CASE WHEN (id + $2) % 5 = 0 THEN 'audited' END
         WHERE root_id = $1",
    )
    .bind(root)
    .bind(a)
    .bind(b)
    .execute(db.pool())
    .await
    .expect("marks tasks");
    sqlx::query("UPDATE analysis.observables SET changes = (id + $2) % 4 WHERE root_id = $1")
        .bind(root)
        .bind(a + b)
        .execute(db.pool())
        .await
        .expect("changes observables");
    // what eligibility reads of an observable's own row, each column a different value
    sqlx::query(
        "UPDATE analysis.observables
         SET directives = CASE WHEN id % 3 = 0 THEN ARRAY['sandbox', 'crawl'] ELSE '{}' END,
             exclude_modules = CASE WHEN id % 4 = 1 THEN ARRAY['mod_a'] ELSE '{}' END,
             limit_modules = CASE WHEN id % 5 = 2 THEN ARRAY['mod_b', 'mod_c'] ELSE '{}' END,
             type_result = type = 'file' AND id % 2 = 0
         WHERE root_id = $1",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("sets the observables' rules");
    (root, ids)
}

async fn add_task(db: &ace_core::db::Db, root: Uuid, observable: i64, module: &str, state: &str) {
    sqlx::query(
        "INSERT INTO queue.tasks (root_id, observable_id, module, state, lease_owner, lease_expires_at)
         VALUES ($1, $2, $3, $4::queue.task_state,
                 CASE WHEN $4 = 'running' THEN 'test' END,
                 CASE WHEN $4 = 'running' THEN now() + interval '1 hour' END)",
    )
    .bind(root)
    .bind(observable)
    .bind(module)
    .bind(state)
    .execute(db.pool())
    .await
    .expect("adds a task");
}

/// Over varied roots, each depth and each set of modules left out, `pending_above` answers as its
/// join did; for each observable and each set of modules that run last, so does the walk below;
/// eligibility's read of the root's tasks gives the rows its join gave, of the whole root and of
/// some observables, on a new pass and not; the files settled are those `pending_above` lets settle
/// one at a time; and the tasks with no result are the rows, in the order, that its anti-join gave.
#[tokio::test]
async fn the_lookups_answer_as_the_joins_did() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let excepts: [&[&str]; 4] = [&[], &["mod_a"], &["mod_b", "mod_c"], &MODULES];
    let (mut pending, mut not) = (0, 0);
    let (mut below, mut not_below) = (0, 0);
    let (mut reruns, mut settled, mut unsettled, mut at_shallowest) = (0, 0, 0, 0);
    let mut declined = 0;
    let lasts: [&[&str]; 3] = [&["mod_c"], &["mod_b", "mod_c"], &MODULES];
    for seed in 0..40 {
        let (root, ids) = varied_root(db, seed).await;
        for &id in &ids {
            for last in lasts {
                let last: Vec<String> = last.iter().map(|m| (*m).to_owned()).collect();
                let before: bool = sqlx::query_scalar(LAST_PENDING_BELOW_BEFORE)
                    .bind(root)
                    .bind(id)
                    .bind(&last)
                    .bind("file")
                    .fetch_one(db.pool())
                    .await
                    .expect("reads");
                let now = tree::last_pending_below(db.pool(), root, ObservableId(id), &last)
                    .await
                    .expect("reads");
                assert_eq!(now, before, "seed {seed}, observable {id}, last {last:?}");
                if now { below += 1 } else { not_below += 1 }
            }
        }
        for except in excepts {
            let except: Vec<String> = except.iter().map(|m| (*m).to_owned()).collect();
            let before: Option<i32> = sqlx::query_scalar(SHALLOWEST_PENDING_BEFORE)
                .bind(root)
                .bind(&except)
                .fetch_one(db.pool())
                .await
                .expect("reads");
            let now = tree::shallowest_pending(db.pool(), root, &except)
                .await
                .expect("reads");
            assert_eq!(now, before, "seed {seed}, shallowest, except {except:?}");
        }
        for depth in 0..6 {
            for except in excepts {
                let except: Vec<String> = except.iter().map(|m| (*m).to_owned()).collect();
                let before: bool = sqlx::query_scalar(PENDING_ABOVE_BEFORE)
                    .bind(root)
                    .bind(depth)
                    .bind(&except)
                    .fetch_one(db.pool())
                    .await
                    .expect("reads");
                let now = tree::pending_above(db.pool(), root, depth, &except)
                    .await
                    .expect("reads");
                assert_eq!(now, before, "seed {seed}, depth {depth}, except {except:?}");
                if now { pending += 1 } else { not += 1 }
            }
        }
        for only in [
            None,
            Some(Vec::new()),
            Some(ids.iter().step_by(2).copied().collect::<Vec<i64>>()),
        ] {
            for rerun_all in [false, true] {
                let mut conn = db.pool().acquire().await.expect("a connection");
                let read = ace_core::orchestrator::eligibility_read(
                    &mut conn,
                    root,
                    only.as_deref(),
                    rerun_all,
                )
                .await
                .expect("reads");
                let context = format!("seed {seed}, only {only:?}, rerun_all {rerun_all}");
                type Observable = (
                    i64,
                    String,
                    String,
                    Vec<String>,
                    Vec<String>,
                    Vec<String>,
                    bool,
                );
                let before: Vec<Observable> = sqlx::query_as(OBSERVABLES_BEFORE)
                    .bind(root)
                    .bind(only.as_deref())
                    .fetch_all(db.pool())
                    .await
                    .expect("reads");
                let now: Vec<Observable> = read
                    .observables
                    .iter()
                    .map(|o| {
                        (
                            o.id.0,
                            o.kind.clone(),
                            o.value.clone(),
                            o.directives.clone(),
                            o.exclude_modules.clone(),
                            o.limit_modules.clone(),
                            o.type_result,
                        )
                    })
                    .collect();
                assert_eq!(now, before, "{context}");
                let mut before: Vec<(i64, String)> = sqlx::query_as(RESULTS_BEFORE)
                    .bind(root)
                    .bind(only.as_deref())
                    .fetch_all(db.pool())
                    .await
                    .expect("reads");
                let mut now: Vec<(i64, String)> = read
                    .results
                    .iter()
                    .map(|(observable, module)| (observable.0, module.clone()))
                    .collect();
                now.sort();
                before.sort();
                assert_eq!(now, before, "{context}");
                let mut before: Vec<(i64, i64, String, String, bool, bool)> =
                    sqlx::query_as(ROOT_TASKS_BEFORE)
                        .bind(root)
                        .bind(only.as_deref())
                        .bind(rerun_all)
                        .fetch_all(db.pool())
                        .await
                        .expect("reads");
                let mut now: Vec<(i64, i64, String, String, bool, bool)> = read
                    .tasks
                    .into_iter()
                    .map(|t| {
                        let state = format!("{:?}", t.state).to_lowercase();
                        (t.id.0, t.observable.0, t.module, state, t.declined, t.rerun)
                    })
                    .collect();
                now.sort();
                before.sort();
                assert_eq!(now, before, "{context}");
                // on a new pass every incomplete task reruns, which decides nothing about the
                // observable's changes; the other pass is the case the rewrite decides
                if !rerun_all {
                    reruns += now.iter().filter(|t| t.5).count();
                    declined += now.iter().filter(|t| t.4).count();
                }
            }
        }
        // the files a landing settles, against `pending_above` asked for each
        let files: Vec<(ObservableId, i32)> = sqlx::query_as(
            "SELECT id, depth FROM analysis.observables WHERE root_id = $1 AND type = 'file'
             ORDER BY id",
        )
        .bind(root)
        .fetch_all(db.pool())
        .await
        .expect("reads")
        .into_iter()
        .map(|(id, depth): (i64, i32)| (ObservableId(id), depth))
        .collect();
        for last in lasts {
            let last: Vec<String> = last.iter().map(|m| (*m).to_owned()).collect();
            let mut before = Vec::new();
            for &(file, depth) in &files {
                if !tree::pending_above(db.pool(), root, depth, &last)
                    .await
                    .expect("reads")
                {
                    before.push(file);
                }
            }
            // a file at exactly the shallowest pending depth settles (`depth <= pending`), the
            // boundary a one-off there would change
            let shallowest = tree::shallowest_pending(db.pool(), root, &last)
                .await
                .expect("reads");
            at_shallowest += files
                .iter()
                .filter(|&&(_, depth)| Some(depth) == shallowest)
                .count();
            let mut tx = db.begin().await.expect("begins");
            let now = tree::settle_paths(&mut tx, root, &files, &last)
                .await
                .expect("settles");
            tx.rollback().await.expect("rolls back");
            assert_eq!(now, before, "seed {seed}, last {last:?}");
            settled += now.len();
            unsettled += files.len() - now.len();
        }
        let before: Vec<(i64, String)> = sqlx::query_as(TASKS_WITHOUT_RESULT_BEFORE)
            .bind(root)
            .bind(TYPE_STEP)
            .fetch_all(db.pool())
            .await
            .expect("reads");
        let mut conn = db.pool().acquire().await.expect("a connection");
        let now: Vec<(i64, String)> = ace_core::hooks::tasks_without_result(&mut conn, root)
            .await
            .expect("reads")
            .into_iter()
            .map(|(id, module): (ObservableId, String)| (id.0, module))
            .collect();
        assert_eq!(now, before, "seed {seed}");
    }
    // the roots gave both answers often enough to compare them
    assert!(pending > 50 && not > 50, "{pending} pending, {not} not");
    assert!(reruns > 0, "{reruns} reruns outside a new pass");
    assert!(declined > 0, "{declined} tasks marked declined");
    assert!(
        settled > 20 && unsettled > 20,
        "{settled} files settled, {unsettled} not"
    );
    assert!(
        at_shallowest > 0,
        "{at_shallowest} files at the shallowest pending depth"
    );
    assert!(
        below > 50 && not_below > 50,
        "{below} waiting below, {not_below} not"
    );
}

/// The declarations' facts of `observables` as `takes::held` read them before issue #32 (B2), in six
/// statements and two of `type_step`'s, for the equivalence test: `7653c709`'s code, with its
/// queries unchecked. How files came into the root, read after them and unchanged, is left out.
async fn held_before(
    tx: &mut ace_core::db::Tx<'_>,
    root: Uuid,
    observables: &[ObservableId],
    needs: &ace_core::takes::Needs,
) -> std::collections::BTreeMap<ObservableId, ace_core::takes::Held> {
    use ace_core::takes::{Held, HeldFile};
    use sqlx::Row;
    let ids: Vec<i64> = observables.iter().map(|o| o.0).collect();
    let mut held: std::collections::BTreeMap<ObservableId, Held> =
        observables.iter().map(|o| (*o, Held::default())).collect();
    let rows = sqlx::query(
        r#"SELECT o.id, (o.redirection_type IS NOT NULL) AS redirected,
                  (o.depth = 0) AS at_root, o.value, f.path, f.yara_meta, f.role, s.size
           FROM analysis.observables o
           LEFT JOIN LATERAL (
               SELECT path, yara_meta, role FROM analysis.files
               WHERE root_id = o.root_id AND observable_id = o.id
               ORDER BY analyzed DESC, depth, path COLLATE "C" LIMIT 1
           ) f ON o.type = 'file'
           LEFT JOIN store.objects s ON o.type = 'file' AND s.pool = $3 AND s.sha256 = o.value
           WHERE o.root_id = $1 AND o.id = ANY($2)"#,
    )
    .bind(root)
    .bind(&ids)
    .bind(ace_core::bucket::ALERT_FILES)
    .fetch_all(tx.conn())
    .await
    .expect("reads");
    let files: Vec<String> = rows
        .iter()
        .filter(|row| row.get::<Option<String>, _>("path").is_some())
        .map(|row| row.get("value"))
        .collect();
    let mut types = ace_core::type_step::facts_of(tx.conn(), &files)
        .await
        .expect("reads");
    for row in rows {
        let entry = held.entry(ObservableId(row.get("id"))).or_default();
        entry.redirected = row.get("redirected");
        entry.at_root = row.get("at_root");
        if let Some(path) = row.get::<Option<String>, _>("path") {
            let value: String = row.get("value");
            entry.file = Some(HeldFile {
                path,
                size: row
                    .get::<Option<i64>, _>("size")
                    .and_then(|s| u64::try_from(s).ok()),
                facts: types.remove(&value),
                role: row
                    .get::<Option<String>, _>("role")
                    .and_then(|role| role.parse().ok()),
                yara_meta: row
                    .get::<Option<Vec<String>>, _>("yara_meta")
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|tag| tag.parse().ok())
                    .collect(),
            });
        }
    }
    for row in sqlx::query(
        r#"SELECT observable_id, kind, target_type, target_value
           FROM analysis.relationships
           WHERE root_id = $1 AND observable_id = ANY($2)
           ORDER BY observable_id, kind, target_type, target_value"#,
    )
    .bind(root)
    .bind(&ids)
    .fetch_all(tx.conn())
    .await
    .expect("reads")
    {
        let kind: String = row.get("kind");
        let kind = serde_json::from_value(serde_json::Value::String(kind)).expect("a kind");
        let target: String = row.get("target_type");
        held.entry(ObservableId(row.get("observable_id")))
            .or_default()
            .relationships
            .push(ace_results::Relationship::new(
                kind,
                ace_results::ObservableRef::new(
                    target.parse().expect("a type"),
                    row.get::<String, _>("target_value"),
                ),
            ));
    }
    if needs.added_by {
        for row in sqlx::query(
            r#"SELECT a.observable_id, r.module
               FROM analysis.result_additions a
               JOIN analysis.results r ON r.id = a.result_id
               WHERE a.root_id = $1 AND a.observable_id = ANY($2)
               GROUP BY a.observable_id, r.module
               ORDER BY a.observable_id, min(a.id)"#,
        )
        .bind(root)
        .bind(&ids)
        .fetch_all(tx.conn())
        .await
        .expect("reads")
        {
            held.entry(ObservableId(row.get("observable_id")))
                .or_default()
                .added_by
                .push(row.get("module"));
        }
    }
    if needs.directive_sources {
        for row in sqlx::query(
            r#"SELECT DISTINCT observable_id, directive, source
               FROM analysis.directive_sources
               WHERE root_id = $1 AND observable_id = ANY($2) AND source <> 'unrecorded'"#,
        )
        .bind(root)
        .bind(&ids)
        .fetch_all(tx.conn())
        .await
        .expect("reads")
        {
            let source: String = row.get("source");
            held.entry(ObservableId(row.get("observable_id")))
                .or_default()
                .directive_sources
                .push(ace_sdk::directives::SourcedDirective::new(
                    row.get::<String, _>("directive"),
                    source.parse().expect("a source"),
                ));
        }
        for entry in held.values_mut() {
            entry.directive_sources.sort();
        }
    }
    if needs.results.iter().any(|module| module == TYPE_STEP) {
        for (id, typed) in ace_core::type_step::results_of(tx.conn(), root, Some(observables))
            .await
            .expect("reads")
        {
            held.entry(id)
                .or_default()
                .results
                .insert(TYPE_STEP.to_owned(), typed.details());
        }
    }
    if !needs.results.is_empty() {
        for row in sqlx::query(
            r#"SELECT observable_id, module, details
               FROM analysis.results
               WHERE root_id = $1 AND observable_id = ANY($2) AND module = ANY($3)"#,
        )
        .bind(root)
        .bind(&ids)
        .bind(&needs.results)
        .fetch_all(tx.conn())
        .await
        .expect("reads")
        {
            held.entry(ObservableId(row.get("observable_id")))
                .or_default()
                .results
                .insert(row.get("module"), row.get("details"));
        }
    }
    held
}

/// Gives a varied root's observables the facts declarations and the `pre` rules read: each file some
/// paths (one of them analyzed, at some depth, with YARA meta tags and a role, some of them invalid),
/// its bytes a size in the store and a type, each observable some relationships and directive
/// sources (one unrecorded, one directive from two sources), additions by up to three modules,
/// tags, a display type and value, a time, an `ignored` mark and a modifier's matched rules, and the
/// results some details.
async fn with_facts(db: &ace_core::db::Db, root: Uuid, ids: &[i64], seed: u64) {
    let mut rng = Lcg(seed ^ 0x5eed);
    for &id in ids {
        let (kind, value): (String, String) =
            sqlx::query_as("SELECT type, value FROM analysis.observables WHERE id = $1")
                .bind(id)
                .fetch_one(db.pool())
                .await
                .expect("reads");
        if kind == "file" {
            let analyzed = rng.below(3);
            for path in 0..rng.below(4) {
                sqlx::query(
                    "INSERT INTO analysis.files (root_id, observable_id, path, yara_meta, role,
                                                 depth, analyzed)
                     VALUES ($1, $2, $3, $4, $5, $6, $7)",
                )
                .bind(root)
                .bind(id)
                .bind(format!(
                    "{}/p{path}",
                    ["a", "B", "c"][rng.below(3) as usize]
                ))
                .bind(
                    [
                        vec![],
                        vec!["type=pdf".to_owned()],
                        vec!["not a tag".to_owned(), "x=1".to_owned()],
                    ][rng.below(3) as usize]
                        .clone(),
                )
                .bind([None, Some("email.rfc822"), Some("bogus")][rng.below(3) as usize])
                .bind(rng.below(3) as i32)
                .bind(path == analyzed)
                .execute(db.pool())
                .await
                .expect("adds a path");
            }
            if rng.below(3) != 0 {
                sqlx::query("INSERT INTO store.objects (pool, sha256, size) VALUES ($1, $2, $3)")
                    .bind(ace_core::bucket::ALERT_FILES)
                    .bind(&value)
                    .bind(rng.below(5000) as i64)
                    .execute(db.pool())
                    .await
                    .expect("stores the bytes");
            }
            if rng.below(3) != 0 {
                sqlx::query(
                    "INSERT INTO store.file_types
                         (sha256, description, mime, is_ole_file, is_rtf_file, has_pdf_marker,
                          is_pe_file, is_zip_file, is_jar_file, is_x509, is_lnk_file, is_email_file,
                          tests, javascript)
                     VALUES ($1, 'data ' || $2, 'text/plain', $2 % 2 = 0, $2 % 3 = 0, $2 % 5 = 0,
                             $2 % 7 = 0, $2 % 2 = 1, $2 % 3 = 1, $2 % 5 = 1, $2 % 7 = 1, $2 % 4 = 0,
                             CASE $2 % 3 WHEN 0 THEN NULL WHEN 1 THEN '{\"t\": true}'
                                         ELSE '{\"t\": false, \"u\": true}' END::jsonb,
                             CASE $2 % 3 WHEN 0 THEN NULL ELSE $2 % 2 = 0 END)",
                )
                .bind(&value)
                .bind(rng.below(1000) as i64)
                .execute(db.pool())
                .await
                .expect("types the bytes");
            }
        }
        for _ in 0..rng.below(4) {
            let kinds = ["related_to", "is_hash_of", "extracted_from", "delivered_to"];
            sqlx::query(
                "INSERT INTO analysis.relationships (root_id, observable_id, kind, target_type,
                                                     target_value)
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
            )
            .bind(root)
            .bind(id)
            .bind(kinds[rng.below(4) as usize])
            .bind(["file", "fqdn"][rng.below(2) as usize])
            .bind(format!("t{}", rng.below(3)))
            .execute(db.pool())
            .await
            .expect("adds a relationship");
        }
        for (directive, source, by) in [
            ("sandbox", "analyst", "user:1"),
            ("sandbox", "module", "mod_a"),
            ("sandbox", "analyst", "user:2"),
            ("crawl", "unrecorded", ""),
            ("crawl", "hunt", "hunt one"),
        ] {
            if rng.below(2) == 0 {
                sqlx::query(
                    "INSERT INTO analysis.directive_sources (root_id, observable_id, directive,
                                                             source, added_by)
                     VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(root)
                .bind(id)
                .bind(directive)
                .bind(source)
                .bind(by)
                .execute(db.pool())
                .await
                .expect("adds a directive's source");
            }
        }
    }
    // a second and third module adding some observables, each first in an order of its own
    for (n, &id) in ids.iter().enumerate().skip(1) {
        for module in ["mod_b", "mod_a"] {
            if rng.below(2) == 0 {
                let parent = ids[rng.below(n as u64) as usize];
                add_result_adding(db, root, parent, module, &[id]).await;
            }
        }
    }
    // what the pre rules read of an observable's own row, and the rules that matched it before
    sqlx::query(
        "UPDATE analysis.observables
         SET tags = CASE WHEN id % 3 = 1 THEN ARRAY['evil', 'tagged'] ELSE '{}' END,
             display_type = CASE WHEN id % 4 = 0 THEN 'shown as ' || id END,
             display_value = CASE WHEN id % 4 IN (0, 3) THEN 'value ' || id END,
             time = CASE WHEN id % 5 = 0 THEN '2026-12-03 10:11:12.345+00'::timestamptz END,
             ignored = id % 7 = 0
         WHERE root_id = $1",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("sets what the rules read");
    for &id in ids.iter().step_by(3) {
        sqlx::query(
            "INSERT INTO analysis.results (root_id, observable_id, module, analysis_type,
                                           schema_version, details)
             VALUES ($1, $2, 'observable_modifier', 'observable_modifier_analysis', 1,
                     jsonb_build_object('matched_rules',
                                        jsonb_build_array(jsonb_build_object('name', 'r' || $2))))
             ON CONFLICT DO NOTHING",
        )
        .bind(root)
        .bind(id)
        .execute(db.pool())
        .await
        .expect("adds a modifier's result");
    }
    sqlx::query(
        "UPDATE analysis.results SET details = jsonb_build_object('id', id, 'n', 1.50, 'm', module)
         WHERE root_id = $1 AND id % 3 <> 0 AND module <> 'observable_modifier'",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("sets the results' details");
}

/// Over varied roots, the declarations' facts read in one statement are what the six statements
/// read before (B2), for every observable at once, some of them and one at a time, and an id the
/// root doesn't hold, whatever the declarations need.
#[tokio::test]
async fn the_declarations_facts_are_what_they_were() {
    use ace_core::takes::Needs;
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let needs = [
        Needs::default(),
        Needs {
            added_by: true,
            directive_sources: true,
            results: vec!["mod_a".to_owned()],
            ..Needs::default()
        },
        Needs {
            added_by: true,
            results: vec![
                TYPE_STEP.to_owned(),
                "mod_b".to_owned(),
                "absent".to_owned(),
            ],
            ..Needs::default()
        },
    ];
    let (mut files, mut typed, mut related, mut sourced, mut added_by, mut detailed) =
        (0, 0, 0, 0, 0, 0);
    for seed in 0..30 {
        let (root, ids) = varied_root(db, seed).await;
        with_facts(db, root, &ids, seed).await;
        let mut sets: Vec<Vec<ObservableId>> = vec![
            ids.iter().map(|&id| ObservableId(id)).collect(),
            ids.iter().step_by(3).map(|&id| ObservableId(id)).collect(),
            vec![ObservableId(-1)],
        ];
        sets.extend(ids.iter().take(5).map(|&id| vec![ObservableId(id)]));
        for (n, needs) in needs.iter().enumerate() {
            for set in &sets {
                let mut tx = db.begin().await.expect("begins");
                let before = held_before(&mut tx, root, set, needs).await;
                let now = ace_core::takes::held(&mut tx, root, set, needs)
                    .await
                    .expect("reads");
                tx.rollback().await.expect("rolls back");
                assert_eq!(
                    format!("{now:#?}"),
                    format!("{before:#?}"),
                    "seed {seed}, needs {n}, observables {set:?}"
                );
                for held in now.values() {
                    files += usize::from(held.file.is_some());
                    typed += usize::from(held.file.as_ref().is_some_and(|f| f.facts.is_some()));
                    related += held.relationships.len();
                    sourced += held.directive_sources.len();
                    added_by += held.added_by.len();
                    detailed += held.results.len();
                }
            }
        }
    }
    // the roots gave every fact often enough to compare it
    for (fact, count) in [
        ("files", files),
        ("typed files", typed),
        ("relationships", related),
        ("directive sources", sourced),
        ("modules that added", added_by),
        ("results", detailed),
    ] {
        assert!(count > 50, "{count} {fact}");
    }
}

/// Makes every fourth of `ids` a file with a type, as the type step leaves one: two paths in the
/// root, its bytes in the store with a size and a type, and `type_result` set, so ace3's file_type
/// result is built for it.
async fn make_files(db: &ace_core::db::Db, root: Uuid, ids: &[i64]) {
    let files: Vec<i64> = ids.iter().copied().step_by(4).collect();
    sqlx::query(
        "WITH files AS (
             UPDATE analysis.observables
             SET type = 'file', value = encode(sha256(id::text::bytea), 'hex'), type_result = true
             WHERE root_id = $1 AND id = ANY($2)
             RETURNING id, value),
         paths AS (
             INSERT INTO analysis.files (root_id, observable_id, path, depth, analyzed)
             SELECT $1, id, 'f/' || id || '/' || p, 1, p = 0 FROM files, generate_series(0, 1) p),
         objects AS (
             INSERT INTO store.objects (pool, sha256, size)
             SELECT $3, value, 100 FROM files)
         INSERT INTO store.file_types (sha256, description, mime, is_ole_file, is_rtf_file,
                                       has_pdf_marker, is_pe_file, is_zip_file, is_jar_file,
                                       is_x509, is_lnk_file, is_email_file, tests, javascript)
         SELECT value, 'data', 'text/plain', false, false, false, false, false, false, false,
                false, false, '{}', NULL
         FROM files",
    )
    .bind(root)
    .bind(&files)
    .bind(ace_core::bucket::ALERT_FILES)
    .execute(db.pool())
    .await
    .expect("makes files");
}

/// The rows `takes::held` reads for 20 observables with every fact, a fourth of them files with
/// types, after `more` observables with the same facts in id order, the root newer than the
/// statistics.
async fn held_reads(more: i64) -> i64 {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    analyzed_beside_others(db).await;
    // the store holds other roots' files, as a running database's does, and its statistics say so:
    // it is shared by every root, and while it looks nearly empty the planner reads the pool whole,
    // once a statement, under a custom plan and a generic one alike
    sqlx::query(
        "WITH stored AS (
             INSERT INTO store.objects (pool, sha256, size)
             SELECT $1, encode(sha256(('other' || g)::bytea), 'hex'), 100
             FROM generate_series(1, 5000) g
             RETURNING sha256)
         INSERT INTO store.file_types (sha256, description, mime, is_ole_file, is_rtf_file,
                                       has_pdf_marker, is_pe_file, is_zip_file, is_jar_file,
                                       is_x509, is_lnk_file, is_email_file)
         SELECT sha256, 'data', 'text/plain', false, false, false, false, false, false, false,
                false, false
         FROM stored",
    )
    .bind(ace_core::bucket::ALERT_FILES)
    .execute(db.pool())
    .await
    .expect("stores other files");
    sqlx::query("ANALYZE store.objects, store.file_types")
        .execute(db.pool())
        .await
        .expect("analyzes the store");
    let root = new_root(db).await;
    let mut ids = Vec::new();
    for n in [more, 20] {
        ids = add(db, root, n, 1, &["mod_a", "mod_b"], "done", true).await;
        make_files(db, root, &ids).await;
        for &id in &ids {
            add_result_adding(db, root, id, "mod_a", &[id]).await;
        }
        sqlx::query(
            "INSERT INTO analysis.relationships (root_id, observable_id, kind, target_type,
                                                 target_value)
             SELECT $1, o, k, 'fqdn', 'x' FROM unnest($2::bigint[]) o,
                    unnest(ARRAY['related_to', 'is_hash_of']) k",
        )
        .bind(root)
        .bind(&ids)
        .execute(db.pool())
        .await
        .expect("adds relationships");
        sqlx::query(
            "INSERT INTO analysis.directive_sources (root_id, observable_id, directive, source,
                                                     added_by)
             SELECT $1, o, 'sandbox', 'analyst', 'user:1' FROM unnest($2::bigint[]) o",
        )
        .bind(root)
        .bind(&ids)
        .execute(db.pool())
        .await
        .expect("adds directive sources");
    }
    let observables: Vec<ObservableId> = ids.iter().map(|&id| ObservableId(id)).collect();
    let needs = ace_core::takes::Needs {
        added_by: true,
        directive_sources: true,
        results: vec![TYPE_STEP.to_owned(), "mod_a".to_owned()],
        ..Default::default()
    };
    reads(&test_db, async |tx| {
        let held = ace_core::takes::held(tx, root, &observables, &needs)
            .await
            .expect("reads");
        assert!(held.values().all(|h| h.relationships.len() == 2
            && h.added_by == ["mod_a"]
            && h.directive_sources.len() == 1
            && h.results.contains_key("mod_a")));
        // the files' facts were read: the analyzed path, the size, the type and ace3's result
        let files: Vec<_> = held
            .values()
            .filter_map(|h| h.file.as_ref().map(|file| (file, h)))
            .collect();
        assert_eq!(files.len(), 5, "a fourth of the 20 are files");
        for (file, h) in files {
            assert!(
                file.path.ends_with("/0"),
                "the analyzed path: {}",
                file.path
            );
            assert_eq!(file.size, Some(100));
            assert_eq!(
                file.facts.as_ref().map(|facts| facts.mime.as_str()),
                Some("text/plain")
            );
            assert!(h.results.contains_key(TYPE_STEP), "ace3's file_type result");
        }
    })
    .await
}

/// The declarations' facts of some observables read the same rows however many observables, results,
/// additions, relationships, directive sources and files the root has elsewhere: each fact is looked
/// up by its observable, so nothing is read again for each observable. `takes::held` plans its
/// statement generically whatever the session's mode (here a custom plan), and the generic plan reads
/// the observables themselves by their ids, where a custom plan for a root the statistics don't hold
/// read the root's every observable once (1,020 rows of `analysis.observables` for 20 with 1,000
/// more), as the six statements before issue #32 did.
#[tokio::test]
async fn the_declarations_facts_read_the_same_rows_however_large_the_root() {
    const MORE: i64 = 1000;
    const PLANS: i64 = 10;
    let small = held_reads(0).await;
    let large = held_reads(MORE).await;
    assert!(small > 0, "it read something: {small}");
    assert!(
        large <= small + PLANS,
        "rows read, on the root and with {MORE} more observables: {small}, {large}"
    );
}

/// Over varied roots, the observables a part of the tree reads for the `pre` rules, in the statement
/// that reads the root's head too (B3), are the nodes the whole tree's read makes of them: their
/// rows, the rules that matched them, their tasks with no result and their paths and YARA meta tags,
/// for every observable at once and for some.
#[tokio::test]
async fn a_parts_observables_are_the_whole_trees() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (mut paths, mut no_analysis, mut matched, mut shown) = (0, 0, 0, 0);
    for seed in 0..30 {
        let (root, ids) = varied_root(db, seed).await;
        with_facts(db, root, &ids, seed).await;
        sqlx::query(
            "UPDATE analysis.roots SET observables_added = 0, results_added = 0 WHERE id = $1",
        )
        .bind(root)
        .execute(db.pool())
        .await
        .expect("counts the root");
        for set in [
            ids.clone(),
            ids.iter().step_by(3).copied().collect::<Vec<i64>>(),
        ] {
            let mut tx = db.begin().await.expect("begins");
            let (part, whole) = ace_core::hooks::nodes_read_both_ways(&mut tx, root, &set)
                .await
                .expect("reads");
            tx.rollback().await.expect("rolls back");
            assert_eq!(part.len(), set.len(), "seed {seed}");
            assert_eq!(
                format!("{part:#?}"),
                format!("{whole:#?}"),
                "seed {seed}, observables {set:?}"
            );
            for node in &part {
                paths += usize::from(node.paths.len() > 1);
                no_analysis += node.no_analysis.len();
                matched += node.matched.len();
                shown += usize::from(node.display_type.is_some() || node.time.is_some());
            }
        }
    }
    for (what, count) in [
        ("files with more than one path", paths),
        ("tasks with no result", no_analysis),
        ("rules matched", matched),
        ("display types and times", shown),
    ] {
        assert!(count > 20, "{count} {what}");
    }
}

/// The declarations' facts are read with a generic plan, made once a connection and kept, not a
/// custom plan made at every call, and the transaction's plan cache mode is given back after.
#[tokio::test]
async fn the_declarations_facts_are_read_with_a_generic_plan() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let root = new_root(db).await;
    let ids = add(db, root, 3, 1, &["mod_a"], "done", true).await;
    let observables: Vec<ObservableId> = ids.iter().map(|&id| ObservableId(id)).collect();
    let needs = ace_core::takes::Needs {
        added_by: true,
        results: vec!["mod_a".to_owned()],
        ..Default::default()
    };
    let fresh = ace_core::db::Db::connect(test_db.config())
        .await
        .expect("connects");
    let mut tx = fresh.begin().await.expect("begins");
    sqlx::query("SET LOCAL plan_cache_mode = force_custom_plan")
        .execute(tx.conn())
        .await
        .expect("sets");
    for _ in 0..3 {
        ace_core::takes::held(&mut tx, root, &observables, &needs)
            .await
            .expect("reads");
    }
    let mode: String = sqlx::query_scalar("SELECT current_setting('plan_cache_mode')")
        .fetch_one(tx.conn())
        .await
        .expect("reads the mode");
    assert_eq!(mode, "force_custom_plan", "the mode is given back");
    let plans: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT generic_plans, custom_plans FROM pg_prepared_statements
         WHERE statement LIKE '%(o.redirection_type IS NOT NULL)%'
           AND statement NOT LIKE '%pg_prepared_statements%'",
    )
    .fetch_all(tx.conn())
    .await
    .expect("reads the plans");
    assert_eq!(plans, [(3, 0)], "three runs, each with the generic plan");
}

/// Gives some of a varied root's observables a YARA scan's result, matching a rule of a few names and
/// holding a match without one, and some an email's result, whose details are an email or not, adding
/// another observable of the root, before or after it, as its body.
async fn with_scans_and_emails(db: &ace_core::db::Db, root: Uuid, ids: &[i64], seed: u64) {
    use ace_results::AnalysisType;
    let mut rng = Lcg(seed ^ 0xe3a1);
    for &id in ids {
        if rng.below(3) == 0 {
            sqlx::query(
                "INSERT INTO analysis.results (root_id, observable_id, module, analysis_type,
                                               schema_version, details)
                 VALUES ($1, $2, 'yara', $3, 1,
                         jsonb_build_object('scan_results', jsonb_build_array(
                             jsonb_build_object('rule', 'r' || $4), jsonb_build_object('meta', 1))))",
            )
            .bind(root)
            .bind(id)
            .bind(ace_results::types::yara::YaraScanResults::NAME)
            .bind(rng.below(5) as i64)
            .execute(db.pool())
            .await
            .expect("adds a scan");
        }
        if rng.below(3) == 0 {
            let body = ids[rng.below(ids.len() as u64) as usize];
            sqlx::query(
                "WITH r AS (
                     INSERT INTO analysis.results (root_id, observable_id, module, analysis_type,
                                                   schema_version, details)
                     VALUES ($1, $2, 'email', $3, 1, jsonb_build_object(
                         'email', CASE WHEN $5 THEN '{}'::jsonb END,
                         'parts', jsonb_build_array(jsonb_build_object(
                             'path', 'body/' || $2, 'content_type', 'text/plain', 'role', 'body'))))
                     RETURNING id)
                 INSERT INTO analysis.result_additions (root_id, result_id, observable_id, path)
                 SELECT $1, id, $4, 'body/' || $2 FROM r",
            )
            .bind(root)
            .bind(id)
            .bind(ace_results::types::email::EmailAnalysis::NAME)
            .bind(body)
            .bind(rng.below(4) != 0)
            .execute(db.pool())
            .await
            .expect("adds an email");
        }
    }
}

/// `takes::origins` as it was before issue #36, from `ORIGINS_BEFORE`'s rows.
async fn origins_before(
    db: &ace_core::db::Db,
    root: Uuid,
    files: &[String],
) -> ace_sdk::takes::FileOrigins {
    use ace_sdk::takes::{FileOrigins, Origin};
    type Row = (
        String,
        bool,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let mut origins = FileOrigins::default();
    if files.is_empty() {
        return origins;
    }
    let rows: Vec<Row> = sqlx::query_as(ORIGINS_BEFORE)
        .bind(root)
        .bind(files)
        .fetch_all(db.pool())
        .await
        .expect("reads");
    for (file, at_root, module, path, on_type, on_value) in rows {
        let entry = origins.files.entry(file).or_default();
        if at_root && !entry.contains(&Origin::Submission) {
            entry.push(Origin::Submission);
        }
        if let Some(module) = module {
            entry.push(Origin::Result {
                module,
                path,
                on_file: on_value.filter(|_| on_type.as_deref() == Some("file")),
            });
        }
    }
    origins
}

/// Over varied roots, from each observable, the YARA rules below it, the observables of some types
/// below it and the email that carried it are what the walks' joins found; and how the root's files
/// came into it, for every file, each one alone and a value the root doesn't hold, is what `origins`'
/// join found. `last_pending_below`'s walks are compared in `the_lookups_answer_as_the_joins_did`.
#[tokio::test]
async fn the_walks_answer_as_the_joins_did() {
    use ace_results::{AnalysisType, ObservableKind};
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let kinds: [&[ObservableKind]; 4] = [
        &[ObservableKind::File],
        &[ObservableKind::Ipv4],
        &[ObservableKind::File, ObservableKind::Ipv4],
        &[],
    ];
    let (mut rules, mut below, mut carried, mut not_carried, mut origins_found) = (0, 0, 0, 0, 0);
    for seed in 0..30 {
        let (root, ids) = varied_root(db, seed).await;
        with_facts(db, root, &ids, seed).await;
        with_scans_and_emails(db, root, &ids, seed).await;
        for &id in &ids {
            let context = format!("seed {seed}, observable {id}");
            let before: Vec<String> = sqlx::query_scalar(YARA_RULES_BELOW_BEFORE)
                .bind(root)
                .bind(id)
                .bind(ace_results::types::yara::YaraScanResults::NAME)
                .fetch_all(db.pool())
                .await
                .expect("reads");
            let now = tree::yara_rules_below(db.pool(), root, ObservableId(id))
                .await
                .expect("reads");
            assert_eq!(now, before, "{context}");
            rules += now.len();
            for kinds in kinds {
                let names: Vec<String> = kinds.iter().map(|k| k.as_str().to_owned()).collect();
                let before: Vec<(String, String)> = sqlx::query_as(OBSERVABLES_BELOW_BEFORE)
                    .bind(root)
                    .bind(id)
                    .bind(&names)
                    .fetch_all(db.pool())
                    .await
                    .expect("reads");
                let now: Vec<(String, String)> =
                    tree::observables_below(db.pool(), root, ObservableId(id), kinds)
                        .await
                        .expect("reads")
                        .into_iter()
                        .map(|o| (o.kind.as_str().to_owned(), o.value))
                        .collect();
                assert_eq!(now, before, "{context}, kinds {names:?}");
                below += now.len();
            }
            // the email's body is the observable its result added at `body/<the email's observable>`
            let email: Option<i64> = sqlx::query_scalar(CARRYING_EMAIL_BEFORE)
                .bind(root)
                .bind(id)
                .bind(ace_results::types::email::EmailAnalysis::NAME)
                .fetch_optional(db.pool())
                .await
                .expect("reads");
            let before = match email {
                Some(email) => {
                    let on: i64 = sqlx::query_scalar(
                        "SELECT observable_id FROM analysis.results WHERE id = $1",
                    )
                    .bind(email)
                    .fetch_one(db.pool())
                    .await
                    .expect("reads");
                    Some(vec![format!("body/{on}")])
                }
                None => None,
            };
            let now: Option<Vec<String>> = tree::carrying_email(db.pool(), root, ObservableId(id))
                .await
                .expect("reads")
                .map(|files| files.into_iter().map(|file| file.path).collect());
            assert_eq!(now, before, "{context}");
            if now.is_some() {
                carried += 1;
            } else {
                not_carried += 1;
            }
        }
        let files: Vec<String> = sqlx::query_scalar(
            "SELECT value FROM analysis.observables WHERE root_id = $1 AND type = 'file'
             ORDER BY id",
        )
        .bind(root)
        .fetch_all(db.pool())
        .await
        .expect("reads");
        let mut sets: Vec<Vec<String>> = vec![files.clone(), vec!["not in the root".to_owned()]];
        sets.extend(files.iter().map(|file| vec![file.clone()]));
        for set in sets {
            let before = origins_before(db, root, &set).await;
            let mut tx = db.begin().await.expect("begins");
            let now = ace_core::takes::origins(&mut tx, root, &set)
                .await
                .expect("reads");
            tx.rollback().await.expect("rolls back");
            assert_eq!(now, before, "seed {seed}, files {set:?}");
            origins_found += now.files.values().map(Vec::len).sum::<usize>();
        }
    }
    // the roots gave every answer often enough to compare it
    for (what, count) in [
        ("rules", rules),
        ("observables below", below),
        ("observables an email carried", carried),
        ("observables no email carried", not_carried),
        ("origins", origins_found),
    ] {
        assert!(count > 50, "{count} {what}");
    }
}

/// Stops autovacuum and autoanalyze on the eight per-root tables in this test database so a
/// stale-root plan test keeps its post-`ANALYZE` statistics while inserting the un-analyzed root.
async fn disable_autovacuum(db: &ace_core::db::Db) {
    for stmt in [
        "ALTER TABLE analysis.observables SET (autovacuum_enabled = false)",
        "ALTER TABLE analysis.results SET (autovacuum_enabled = false)",
        "ALTER TABLE analysis.result_additions SET (autovacuum_enabled = false)",
        "ALTER TABLE analysis.files SET (autovacuum_enabled = false)",
        "ALTER TABLE analysis.relationships SET (autovacuum_enabled = false)",
        "ALTER TABLE analysis.directive_sources SET (autovacuum_enabled = false)",
        "ALTER TABLE analysis.detections SET (autovacuum_enabled = false)",
        "ALTER TABLE queue.tasks SET (autovacuum_enabled = false)",
    ] {
        sqlx::query(stmt)
            .execute(db.pool())
            .await
            .unwrap_or_else(|e| panic!("{stmt}: {e}"));
    }
}

/// Every per-root table joined by `(root_id, ...)` sets `attstattarget = 1` on `root_id` (issue
/// #37, migration 0116), so after `ANALYZE` on a database with 2..=100 roots `pg_stats` holds at
/// most one most-common value whose frequency is strictly below 1.0 instead of listing every root
/// and estimating any newer root at one row.
#[tokio::test]
async fn root_id_statistics_leave_unknown_roots_above_one_row() {
    const TABLES: [&str; 8] = [
        "analysis.observables",
        "analysis.results",
        "analysis.result_additions",
        "analysis.files",
        "analysis.relationships",
        "analysis.directive_sources",
        "analysis.detections",
        "queue.tasks",
    ];
    let test_db = TestDb::new().await;
    let db = test_db.db();
    for _ in 0..3 {
        let root = new_root(db).await;
        let ids = add(db, root, 30, 1, &["mod_a", "mod_b"], "done", true).await;
        add_result_adding(db, root, ids[0], "mod_a", &ids[1..]).await;
        make_files(db, root, &ids).await;
        sqlx::query(
            "INSERT INTO analysis.relationships (root_id, observable_id, kind, target_type,
                                                 target_value)
             SELECT $1, o, 'related_to', 'ipv4', '192.0.2.1' FROM unnest($2::bigint[]) o",
        )
        .bind(root)
        .bind(&ids)
        .execute(db.pool())
        .await
        .expect("adds relationships");
        sqlx::query(
            "INSERT INTO analysis.directive_sources (root_id, observable_id, directive, source,
                                                     added_by)
             SELECT $1, o, 'sandbox', 'analyst', 'user:1' FROM unnest($2::bigint[]) o",
        )
        .bind(root)
        .bind(&ids)
        .execute(db.pool())
        .await
        .expect("adds directive sources");
        sqlx::query(
            "INSERT INTO analysis.detections (root_id, observable_id, description)
             SELECT $1, o, 'det ' || o FROM unnest($2::bigint[]) o",
        )
        .bind(root)
        .bind(&ids[..5])
        .execute(db.pool())
        .await
        .expect("adds detections");
    }
    sqlx::query("ANALYZE")
        .execute(db.pool())
        .await
        .expect("analyzes");

    let targets: Vec<(String, Option<i16>)> = sqlx::query_as(
        "SELECT n.nspname || '.' || c.relname, a.attstattarget
         FROM pg_attribute a
         JOIN pg_class c ON c.oid = a.attrelid
         JOIN pg_namespace n ON n.nspname IN ('analysis', 'queue') AND n.oid = c.relnamespace
         WHERE a.attname = 'root_id'
           AND n.nspname || '.' || c.relname = ANY($1)
         ORDER BY 1",
    )
    .bind(TABLES.as_slice())
    .fetch_all(db.pool())
    .await
    .expect("reads attstattarget");
    assert_eq!(targets.len(), TABLES.len());
    for (table, target) in targets {
        assert_eq!(
            target,
            Some(1),
            "{table}.root_id should have statistics target 1, got {target:?}"
        );
    }

    let stats: Vec<(String, i32, f64)> = sqlx::query_as(
        "SELECT schemaname || '.' || tablename,
                COALESCE(array_length(most_common_vals, 1), 0),
                COALESCE((SELECT sum(f)::float8 FROM unnest(most_common_freqs) f), 0.0)
         FROM pg_stats
         WHERE attname = 'root_id'
           AND schemaname || '.' || tablename = ANY($1)
         ORDER BY 1",
    )
    .bind(TABLES.as_slice())
    .fetch_all(db.pool())
    .await
    .expect("reads pg_stats");
    assert_eq!(stats.len(), TABLES.len());
    for (table, mcv_len, mcv_sum) in stats {
        assert!(
            mcv_len <= 1,
            "{table}.root_id MCV list should hold at most 1 root, got {mcv_len}"
        );
        assert!(
            mcv_sum < 1.0,
            "{table}.root_id MCV frequencies must leave probability mass for unknown roots: {mcv_sum}"
        );
    }
}

/// With `root_id` statistics capped at one MCV (issue #37), the original pre-#30 join statements
/// choose bounded plans under `Plan::Custom` on a root newer than statistics instead of scanning
/// the whole root per row.
#[tokio::test]
async fn original_joins_stay_bounded_on_a_stale_root() {
    const MORE: i64 = 1000;
    const PLANS: i64 = 10;

    async fn pre30_pending_reads(more: i64) -> i64 {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        disable_autovacuum(db).await;
        analyzed_beside_others(db).await;
        let root = new_root(db).await;
        add(db, root, 1, 0, &["mod_a"], "done", true).await;
        add(db, root, more, 0, &[], "done", false).await;
        add(db, root, 20, 2, &["mod_a"], "queued", false).await;
        reads(&test_db, async |tx| {
            let pending: bool = sqlx::query_scalar(PENDING_ABOVE_BEFORE)
                .bind(root)
                .bind(1_i32)
                .bind(Vec::<String>::new())
                .fetch_one(tx.conn())
                .await
                .expect("reads");
            assert!(!pending);
        })
        .await
    }

    async fn pre30_no_result_reads(more: i64) -> i64 {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        disable_autovacuum(db).await;
        analyzed_beside_others(db).await;
        let root = new_root(db).await;
        add(db, root, 10, 1, &["mod_a"], "done", true).await;
        add(db, root, 10, 1, &["mod_a"], "done", false).await;
        if more > 0 {
            let ids = add(db, root, more, 1, &[], "done", false).await;
            sqlx::query(
                "INSERT INTO analysis.results (root_id, observable_id, module, analysis_type,
                                               schema_version, details)
                 SELECT $1, o, 'mod_b', 't', 1, '{}' FROM unnest($2::bigint[]) o",
            )
            .bind(root)
            .bind(&ids)
            .execute(db.pool())
            .await
            .expect("adds results");
        }
        reads(&test_db, async |tx| {
            let ended: Vec<(i64, String)> = sqlx::query_as(TASKS_WITHOUT_RESULT_BEFORE)
                .bind(root)
                .bind(TYPE_STEP)
                .fetch_all(tx.conn())
                .await
                .expect("reads");
            assert_eq!(ended.len(), 10);
        })
        .await
    }

    async fn pre30_rerun_reads(more: i64) -> i64 {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        disable_autovacuum(db).await;
        analyzed_beside_others(db).await;
        let root = new_root(db).await;
        add(db, root, more, 1, &[], "done", false).await;
        add(db, root, 20, 1, &["mod_a"], "done", false).await;
        sqlx::query(
            "UPDATE queue.tasks SET incomplete = true, seen_changes = 0 WHERE root_id = $1",
        )
        .bind(root)
        .execute(db.pool())
        .await
        .expect("marks tasks incomplete");
        reads(&test_db, async |tx| {
            let rows: Vec<(i64, i64, String, String, bool, bool)> =
                sqlx::query_as(ROOT_TASKS_BEFORE)
                    .bind(root)
                    .bind(None::<&[i64]>)
                    .bind(false)
                    .fetch_all(tx.conn())
                    .await
                    .expect("reads");
            assert_eq!(rows.len(), 20);
        })
        .await
    }

    async fn pre30_last_pending_reads(more: i64) -> i64 {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        disable_autovacuum(db).await;
        for _ in 0..3 {
            let root = new_root(db).await;
            let ids = add(db, root, 30, 1, &["mod_a", "mod_b"], "done", true).await;
            make_files(db, root, &ids).await;
            add_result_adding(db, root, ids[0], "mod_a", &ids[1..]).await;
        }
        sqlx::query("ANALYZE")
            .execute(db.pool())
            .await
            .expect("analyzes");
        let root = new_root(db).await;
        sqlx::query(
            "INSERT INTO analysis.observables (root_id, type, value, depth)
             SELECT $1, 'file', gen_random_uuid()::text, 1 FROM generate_series(1, $2)",
        )
        .bind(root)
        .bind(more)
        .execute(db.pool())
        .await
        .expect("adds files");
        let ids: Vec<i64> = sqlx::query_scalar(
            "INSERT INTO analysis.observables (root_id, type, value, depth)
             SELECT $1, 'file', gen_random_uuid()::text, 0 FROM generate_series(1, 22)
             RETURNING id",
        )
        .bind(root)
        .fetch_all(db.pool())
        .await
        .expect("adds files");
        let (file, below, elsewhere) = (ids[0], ids[1], &ids[2..]);
        add_result_adding(db, root, file, "mod_a", &[below]).await;
        for &id in elsewhere {
            add_task(db, root, id, "last_mod", "queued").await;
        }
        reads(&test_db, async |tx| {
            let last = vec!["last_mod".to_owned()];
            let pending: bool = sqlx::query_scalar(LAST_PENDING_BELOW_BEFORE)
                .bind(root)
                .bind(file)
                .bind(&last)
                .bind("file")
                .fetch_one(tx.conn())
                .await
                .expect("reads");
            assert!(!pending);
        })
        .await
    }

    let (p_small, p_large) = (
        pre30_pending_reads(0).await,
        pre30_pending_reads(MORE).await,
    );
    assert!(
        p_large <= p_small + PLANS,
        "PENDING_ABOVE_BEFORE grew with {MORE} observables: {p_small}, {p_large}"
    );

    let (l_small, l_large) = (
        pre30_last_pending_reads(0).await,
        pre30_last_pending_reads(MORE).await,
    );
    assert!(
        l_large <= l_small + PLANS,
        "LAST_PENDING_BELOW_BEFORE grew with {MORE} files: {l_small}, {l_large}"
    );

    // Hash anti-join / hash join reads the root once linearly rather than scanning once per task
    // (which read 10,000..20,000 extra rows before issue #37).
    let (n_small, n_large) = (
        pre30_no_result_reads(0).await,
        pre30_no_result_reads(MORE).await,
    );
    assert!(
        n_large <= n_small + MORE + PLANS,
        "TASKS_WITHOUT_RESULT_BEFORE went quadratic with {MORE} results: {n_small}, {n_large}"
    );

    let (r_small, r_large) = (pre30_rerun_reads(0).await, pre30_rerun_reads(MORE).await);
    assert!(
        r_large <= r_small + MORE + PLANS,
        "ROOT_TASKS_BEFORE went quadratic with {MORE} observables: {r_small}, {r_large}"
    );
}

/// Joins against `analysis.files` (`type_step::kept`) and `analysis.relationships` (root
/// relationship targets) stay bounded on a stale root under `Plan::Custom` when `root_id`
/// statistics cap the MCV list on those tables too (issue #37). Without `STATISTICS 1` on
/// `analysis.files` and `analysis.relationships`, both went quadratic on a stale root.
#[tokio::test]
async fn file_and_relationship_joins_stay_bounded_on_a_stale_root() {
    const MORE: i64 = 1000;
    const PLANS: i64 = 10;

    async fn kept_reads(more: i64) -> i64 {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        disable_autovacuum(db).await;
        for _ in 0..3 {
            let root = new_root(db).await;
            let ids = add(db, root, 40, 1, &["mod_a"], "done", true).await;
            make_files(db, root, &ids).await;
        }
        sqlx::query("ANALYZE")
            .execute(db.pool())
            .await
            .expect("analyzes");

        let root = new_root(db).await;
        if more > 0 {
            let extra = add(db, root, more, 1, &[], "done", false).await;
            sqlx::query(
                "WITH files AS (
                     UPDATE analysis.observables
                     SET type = 'file', value = encode(sha256(id::text::bytea), 'hex')
                     WHERE root_id = $1 AND id = ANY($2)
                     RETURNING id, value)
                 INSERT INTO analysis.files (root_id, observable_id, path, depth, analyzed)
                 SELECT $1, id, 'extra/' || id, 1, true FROM files",
            )
            .bind(root)
            .bind(&extra)
            .execute(db.pool())
            .await
            .expect("adds extra files");
        }
        let target_ids = add(db, root, 80, 1, &[], "done", false).await;
        make_files(db, root, &target_ids).await;
        let files: Vec<ObservableId> = target_ids
            .iter()
            .copied()
            .step_by(4)
            .map(ObservableId)
            .collect();
        reads(&test_db, async |tx| {
            let kept = ace_core::type_step::kept(tx.conn(), root, &files, &[])
                .await
                .expect("reads");
            assert_eq!(kept.len(), files.len());
        })
        .await
    }

    async fn rel_join_reads(more: i64) -> i64 {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        disable_autovacuum(db).await;
        for _ in 0..3 {
            let root = new_root(db).await;
            let ids = add(db, root, 30, 1, &["mod_a"], "done", true).await;
            sqlx::query(
                "INSERT INTO analysis.relationships (root_id, observable_id, kind, target_type,
                                                     target_value)
                 SELECT $1, o, 'related_to', 'ipv4', '192.0.2.1' FROM unnest($2::bigint[]) o",
            )
            .bind(root)
            .bind(&ids)
            .execute(db.pool())
            .await
            .expect("adds relationships");
        }
        sqlx::query("ANALYZE")
            .execute(db.pool())
            .await
            .expect("analyzes");

        let root = new_root(db).await;
        let target: i64 = sqlx::query_scalar(
            "INSERT INTO analysis.observables (root_id, type, value, depth)
             VALUES ($1, 'ipv4', '192.0.2.1', 0) RETURNING id",
        )
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("adds target");
        let obs = add(db, root, 20 + more, 1, &[], "done", false).await;
        sqlx::query(
            "INSERT INTO analysis.relationships (root_id, observable_id, kind, target_type,
                                                 target_value)
             SELECT $1, o, 'related_to', 'ipv4', '192.0.2.1' FROM unnest($2::bigint[]) o",
        )
        .bind(root)
        .bind(&obs)
        .execute(db.pool())
        .await
        .expect("adds relationships");
        reads(&test_db, async |tx| {
            let rows: Vec<(i64, String, i64)> = sqlx::query_as(
                "SELECT r.observable_id, r.kind, t.id
                 FROM analysis.relationships r
                 JOIN analysis.observables t
                   ON t.root_id = r.root_id AND t.type = r.target_type
                  AND t.value_hash = r.target_value_hash
                 WHERE r.root_id = $1
                 ORDER BY r.observable_id, r.kind, r.target_type, r.target_value",
            )
            .bind(root)
            .fetch_all(tx.conn())
            .await
            .expect("reads");
            assert_eq!(rows.len() as i64, 20 + more);
            assert!(rows.iter().all(|(_, _, tid)| *tid == target));
        })
        .await
    }

    let (k_small, k_large) = (kept_reads(0).await, kept_reads(MORE).await);
    assert!(
        k_large <= k_small + PLANS,
        "type_step::kept grew with {MORE} extra files: {k_small}, {k_large}"
    );

    let (rel_small, rel_large) = (rel_join_reads(0).await, rel_join_reads(MORE).await);
    assert!(
        rel_large <= rel_small + 2 * MORE + PLANS,
        "relationships join went quadratic with {MORE} extra rows: {rel_small}, {rel_large}"
    );
}
