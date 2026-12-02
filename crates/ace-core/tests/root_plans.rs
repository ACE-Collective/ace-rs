//! Statements that read a root's tasks with their observables or results, most of them under the
//! root's lock (issue #30). The crash list's are in ace-service's tests. The planner estimates a root newer than the tables' statistics at one row, and on
//! that estimate it made a join a read of every observable or result of the root for each task. The
//! statements now look each task's row up by its key, so what they read doesn't grow with the root.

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

/// Eligibility's read of a root's tasks (`orchestrator::root_tasks`) before issue #30, for the
/// equivalence test.
const ROOT_TASKS_BEFORE: &str = "SELECT t.id, t.observable_id, t.module, t.state::text,
           t.declined IS NOT NULL,
           (t.state = 'done' AND t.incomplete
            AND ($3 OR o.changes > COALESCE(t.seen_changes, -1)))
    FROM queue.tasks t
    JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
    WHERE t.root_id = $1 AND ($2::bigint[] IS NULL OR t.observable_id = ANY($2))";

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
/// arrives: every root in them is among the most common values, so the planner estimates a root
/// they don't hold at one row.
async fn analyzed_beside_others(db: &ace_core::db::Db) {
    for _ in 0..3 {
        let root = new_root(db).await;
        add(db, root, 30, 1, &["mod_a", "mod_b"], "done", true).await;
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
    F: AsyncFnOnce(&mut sqlx::PgConnection),
{
    // a connection that has done nothing else: its first run of a statement is planned for the
    // root it's given, as each of a pool's connections plans a statement it runs rarely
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
    read(tx.conn()).await;
    sqlx::query_scalar(
        "SELECT COALESCE(sum(COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0)), 0)::bigint
         FROM pg_stat_xact_user_tables",
    )
    .fetch_one(tx.conn())
    .await
    .expect("reads the counts")
}

/// The rows `pending_above` reads for a root with 20 queued tasks below the file and `more`
/// observables above it with nothing pending, the root newer than the statistics.
async fn pending_above_reads(more: i64) -> i64 {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    analyzed_beside_others(db).await;
    let root = new_root(db).await;
    add(db, root, 1, 0, &["mod_a"], "done", true).await;
    add(db, root, more, 0, &[], "done", false).await;
    add(db, root, 20, 2, &["mod_a"], "queued", false).await;
    reads(&test_db, async |conn| {
        assert!(
            !tree::pending_above(&mut *conn, root, 1, &[])
                .await
                .expect("reads")
        );
    })
    .await
}

/// Whether anything is pending above a file reads the root's unfinished tasks and one observable
/// each, however many observables the root has. Before issue #30 it read each of the root's
/// observables for each task (about 20,000 rows more with 1,000 more observables).
#[tokio::test]
async fn pending_above_reads_the_same_rows_however_many_observables_the_root_has() {
    const MORE: i64 = 1000;
    // the plans of a small root and a larger one may differ by a row or two; a read per
    // observable for each of the 20 tasks is 20,000
    const PLANS: i64 = 10;
    let small = pending_above_reads(0).await;
    let large = pending_above_reads(MORE).await;
    assert!(small > 0, "it read something: {small}");
    assert!(
        large <= small + PLANS,
        "rows read, on the root and with {MORE} more observables: {small}, {large}"
    );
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
    reads(&test_db, async |conn| {
        let ended = ace_core::hooks::tasks_without_result(&mut *conn, root)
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
    reads(&test_db, async |conn| {
        let last = vec!["last_mod".to_owned()];
        assert!(
            !tree::last_pending_below(&mut *conn, root, ObservableId(file), &last)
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

/// The rows eligibility's read of a root's tasks (`orchestrator::root_tasks`) reads for a root
/// with 20 tasks that ended incomplete, after `more` observables in id order, the root newer than
/// the statistics.
async fn root_tasks_reads(more: i64) -> i64 {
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
    reads(&test_db, async |conn| {
        let tasks = ace_core::orchestrator::root_tasks(&mut *conn, root, None, false)
            .await
            .expect("reads");
        assert_eq!(tasks.len(), 20);
    })
    .await
}

/// Eligibility's read of a root's tasks looks up the observable's changes of each task that ended
/// incomplete, however many observables the root has. Before issue #30 its join read each of the
/// root's observables for each task.
#[tokio::test]
async fn the_rerun_read_reads_the_same_rows_however_many_observables_the_root_has() {
    const MORE: i64 = 1000;
    const PLANS: i64 = 10;
    let small = root_tasks_reads(0).await;
    let large = root_tasks_reads(MORE).await;
    assert!(small > 0, "it read something: {small}");
    assert!(
        large <= small + PLANS,
        "rows read, on the root and with {MORE} more observables: {small}, {large}"
    );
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

/// Settling the paths of a landing's kept-type files reads the root's unfinished tasks once, not
/// once a file: as many task rows for ten files as for one. Before, `take_kept_types` asked
/// `pending_above` for each file, which read the 20 tasks again each time.
#[tokio::test]
async fn settling_files_reads_the_unfinished_tasks_once() {
    const PLANS: i64 = 10;
    let (one, settled) = settle_paths_task_reads(1).await;
    assert_eq!(settled, 1);
    let (ten, settled) = settle_paths_task_reads(10).await;
    assert_eq!(settled, 10);
    assert!(one >= 20, "the tasks were read: {one}");
    assert!(
        ten <= one + PLANS,
        "task rows read settling one file and ten: {one}, {ten}"
    );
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
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO analysis.observables (root_id, type, value, depth)
             VALUES ($1, $2, gen_random_uuid()::text, $3) RETURNING id",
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
                                seen_changes = CASE WHEN (id + $3) % 3 = 0 THEN NULL ELSE (id + $3) % 3 END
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
            Some(ids.iter().step_by(2).copied().collect::<Vec<i64>>()),
        ] {
            for rerun_all in [false, true] {
                let mut before: Vec<(i64, i64, String, String, bool, bool)> =
                    sqlx::query_as(ROOT_TASKS_BEFORE)
                        .bind(root)
                        .bind(only.as_deref())
                        .bind(rerun_all)
                        .fetch_all(db.pool())
                        .await
                        .expect("reads");
                let mut conn = db.pool().acquire().await.expect("a connection");
                let mut now: Vec<(i64, i64, String, String, bool, bool)> =
                    ace_core::orchestrator::root_tasks(&mut conn, root, only.as_deref(), rerun_all)
                        .await
                        .expect("reads")
                        .into_iter()
                        .map(|t| {
                            let state = format!("{:?}", t.state).to_lowercase();
                            (t.id.0, t.observable.0, t.module, state, t.declined, t.rerun)
                        })
                        .collect();
                now.sort();
                before.sort();
                assert_eq!(
                    now, before,
                    "seed {seed}, only {only:?}, rerun_all {rerun_all}"
                );
                // on a new pass every incomplete task reruns, which decides nothing about the
                // observable's changes; the other pass is the case the rewrite decides
                if !rerun_all {
                    reruns += now.iter().filter(|t| t.5).count();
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
