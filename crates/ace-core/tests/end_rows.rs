//! What a task's end writes (issue #32, C1): the task's row, with its run's time and cost, its
//! result's, the observables' change counts, the analysis cache's rows and the notifications on
//! `ace_rs_tasks` and `ace_rs_results`, for landings with and without a result, an incomplete one
//! and its reruns, one in a new pass, a kept one and a hit at the lease, and landings whose lease
//! was lost, are what the core wrote when the task's end and its result were statements of their
//! own.
//!
//! Each step's rows and notifications are compared with `tests/end_rows/<name>.txt`. A row is the
//! columns the end and the landing set, so a column a later migration adds doesn't change them,
//! and its times are named by the step whose transaction's `now()` they are. Each end moves its
//! task's claim back by a fixed time in its own transaction, so its run's time is exact.
//!
//! `87327bf7` wrote the fixtures, before C1, so they are written there, never from the code under
//! test. This file and `tests/common/` use nothing `87327bf7` lacks, so to write them again, in a
//! target directory of its own (sharing this tree's, the worktree's `ace-core` and build scripts'
//! outputs replace this tree's, and cargo then takes the older sources here as built):
//!
//! ```sh
//! git worktree add local/ace-rs-87327bf7 87327bf7     # under local/, which the dev container sees
//! cp crates/ace-core/tests/end_rows.rs local/ace-rs-87327bf7/crates/ace-core/tests/
//! cp -R crates/ace-core/tests/common local/ace-rs-87327bf7/crates/ace-core/tests/
//! echo 'mod end_rows;' >> local/ace-rs-87327bf7/crates/ace-core/tests/main.rs
//! docker compose exec -T -w /workspace/local/ace-rs-87327bf7 -e CARGO_TARGET_DIR=/workspace/target/87327bf7 \
//!     -e ACE_RS_WRITE_END_ROWS=1 dev cargo nextest run --locked -p ace-core --test integration end_rows::
//! cp local/ace-rs-87327bf7/crates/ace-core/tests/end_rows/*.txt crates/ace-core/tests/end_rows/
//! git worktree remove --force local/ace-rs-87327bf7 && docker compose exec -T dev rm -rf target/87327bf7
//! ```
//!
//! Once C1 has landed, the fixtures are the contract: a change that means to write other rows writes
//! them again from this tree, with `ACE_RS_WRITE_END_ROWS=1` on the `cargo nextest` command above
//! run in this checkout, and its review reads the fixtures' diff.

use std::collections::BTreeMap;
use std::time::Duration;

use ace_core::cache::CacheSettings;
use ace_core::db::{Db, Tx};
use ace_core::eligibility::Catalog;
use ace_core::modes::{AnalysisMode, Modes};
use ace_core::orchestrator::{Ending, Orchestrator, OrchestratorError};
use ace_core::queue::{self, QueueError, Task, TaskState, Worker};
use ace_core::testing::TestDb;
use ace_results::ObservableKind;
use ace_sdk::Component;
use ace_sdk::wire::RunCost;
use serde_json::{Value, json};
use sqlx::PgConnection;

use crate::common::recording::{Recording, claim_on};
use crate::common::{result, root_with, worker};

/// rdap and `test_cached`, kept for ten minutes, in a mode that runs both, and a mode with rdap
/// alone.
fn orchestrator() -> Orchestrator {
    let cached = Component {
        cache_ttl: Some(Duration::from_secs(600)),
        ..Component::of(ace_sdk::Manifest::lookup::<crate::common::stubs::Cached>())
    };
    let mode = |name: &str, modules: &[&str]| AnalysisMode {
        name: name.to_owned(),
        module_groups: Vec::new(),
        enabled_modules: modules.iter().map(|m| (*m).to_owned()).collect(),
        disabled_modules: Vec::new(),
    };
    let modes = Modes::ace3()
        .with_mode(mode("rows", &["rdap_analyzer", "test_cached"]))
        .with_mode(mode("rows_rdap", &["rdap_analyzer"]));
    Orchestrator::new(
        Catalog::of(vec![Component::of(ace_mod_rdap::MANIFEST), cached]),
        modes,
    )
}

/// The time each end moves its task's claim back by.
const RUN: &str = "150 seconds";

/// Moves `task`'s claim back to `RUN` before `tx`'s `now()`, which the end's run time is from.
async fn claimed_a_run_ago(tx: &mut Tx<'_>, task: &Task) {
    sqlx::query("UPDATE queue.tasks SET claimed_at = now() - $2::interval WHERE id = $1")
        .bind(task.id.0)
        .bind(RUN)
        .execute(tx.conn())
        .await
        .expect("moves the claim back");
}

/// Records the step `name`: the notifications sent since the last step, and every row a task's end
/// or its landing writes, read on `conn`.
async fn step(recording: &mut Recording, conn: &mut PgConnection, name: &str) {
    let notified: Vec<String> = recording
        .notified(name)
        .await
        .into_iter()
        .map(|(channel, payload)| format!("{channel} {}", recording.named_roots(&payload)))
        .collect();
    recording
        .text
        .push_str(&format!("== {name}\nnotified {notified:?}\n"));
    let tables: [(&str, &str); 6] = [
        (
            "task",
            "SELECT jsonb_build_object(
                 'id', id, 'root_id', root_id, 'observable_id', observable_id,
                 'module', module, 'state', state, 'error', error,
                 'lease_owner', lease_owner, 'lease_expires_at', lease_expires_at,
                 'updated_at', updated_at, 'incomplete', incomplete, 'runs', runs,
                 'run_pass', run_pass, 'run_seconds', run_seconds,
                 'analyze_seconds', analyze_seconds, 'cpu_seconds', cpu_seconds,
                 'attempts', attempts, 'run_after', run_after, 'declined', declined)
             FROM queue.tasks ORDER BY id",
        ),
        (
            "result",
            "SELECT jsonb_build_object(
                 'id', id, 'root_id', root_id, 'observable_id', observable_id,
                 'module', module, 'analysis_type', analysis_type,
                 'schema_version', schema_version, 'details', details, 'summary', summary,
                 'tags', tags, 'error', error, 'cached_at_set', cached_at IS NOT NULL,
                 'pivot_links', pivot_links)
             FROM analysis.results ORDER BY id",
        ),
        (
            "observable",
            "SELECT jsonb_build_object(
                 'id', id, 'root_id', root_id, 'type', type, 'value', value, 'tags', tags,
                 'directives', directives, 'changes', changes, 'depth', depth)
             FROM analysis.observables ORDER BY id",
        ),
        (
            "kept",
            "SELECT jsonb_build_object(
                 'id', id, 'key', encode(key, 'hex'), 'module', module,
                 'observable_type', observable_type, 'observable_value', observable_value,
                 'envelope', envelope, 'file_paths', file_paths, 'files', files,
                 'ttl', (expires_at - created_at)::text)
             FROM cache.results ORDER BY id",
        ),
        (
            "probes",
            "SELECT jsonb_build_object('module', module, 'probes', probes)
             FROM cache.probes ORDER BY module",
        ),
        (
            "activity",
            "SELECT jsonb_build_object(
                 'root_id', root_id, 'pass', pass, 'module', module, 'hits', hits,
                 'misses', misses, 'writes', writes, 'write_bytes', write_bytes)
             FROM cache.activity",
        ),
    ];
    for (table, query) in tables {
        let rows: Vec<Value> = sqlx::query_scalar(query)
            .fetch_all(&mut *conn)
            .await
            .unwrap_or_else(|e| panic!("reads {table}: {e}"));
        let mut lines: Vec<String> = rows
            .into_iter()
            .map(|row| recording.normal(row, &["updated_at", "run_after", "lease_expires_at"]))
            .collect();
        // in the order of the roots' names, not of their random ids
        if table == "activity" {
            lines.sort();
        }
        for line in lines {
            recording.text.push_str(&format!("{table} {line}\n"));
        }
    }
}

/// `step` with the rows as committed.
async fn committed(recording: &mut Recording, db: &Db, name: &str) {
    let mut conn = db.pool().acquire().await.expect("a connection");
    step(recording, &mut conn, name).await;
}

/// Lands `envelope` as `task`'s result, ending as `ending` says, in a step of its own.
#[allow(clippy::too_many_arguments)]
async fn land(
    recording: &mut Recording,
    db: &Db,
    orchestrator: &Orchestrator,
    worker: &Worker,
    task: &Task,
    envelope: Value,
    probes: &BTreeMap<String, String>,
    ending: Ending,
    name: &str,
) {
    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, name).await;
    claimed_a_run_ago(&mut tx, task).await;
    let envelope = result(envelope);
    let prepared = orchestrator
        .prepare_landing(&mut tx, task, &envelope, probes, false, ending)
        .await
        .expect("prepares");
    let mut locked = queue::lock_task_end(&mut tx, task.root, task.id)
        .await
        .expect("locks");
    orchestrator
        .land_ending(&mut locked, worker, task, &envelope, prepared)
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    committed(recording, db, name).await;
}

/// Asserts `ended` is the lease's loss of `task`.
fn lost<T: std::fmt::Debug>(ended: Result<T, OrchestratorError>, task: &Task) {
    assert!(
        matches!(
            ended,
            Err(OrchestratorError::Queue(QueueError::LeaseLost(id))) if id == task.id
        ),
        "{ended:?}"
    );
}

async fn take_the_lease(db: &Db, task: &Task) {
    sqlx::query("UPDATE queue.tasks SET lease_owner = 'another' WHERE id = $1")
        .bind(task.id.0)
        .execute(db.pool())
        .await
        .expect("takes the lease");
}

fn rdap(summary: &str, observables: Value) -> Value {
    json!({
        "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
        "summary": summary,
        "analyzed": {"tags": [format!("tag-{summary}")],
                     "relationships": [{"type": "related_to",
                                        "target": {"type": "fqdn", "value": "c.example"}}]},
        "observables": observables,
        "pivot_links": [{"url": "https://pivot.example/", "text": summary}],
    })
}

fn qr(text: &str) -> Value {
    json!({
        "analysis_type": "qr_code_analysis", "schema_version": 1,
        "details": {"extracted_text": text, "inverted": false},
        "summary": text,
        "observables": [{"type": "fqdn", "value": "from-kept.example"}],
    })
}

/// A landing that adds observables, tags and a relationship; one that ends incomplete, its rerun
/// that ends incomplete again and the one that completes it, each replacing the result and adding
/// to the run's time and cost in the pass; a declined end; a kept module's landing that is kept,
/// one that isn't kept, and one whose result isn't kept because the module said it failed; a hit
/// at the lease in a second root; two landings whose lease was lost, which write nothing, read
/// before their rollback; and a third root's incomplete task run again in a new pass, whose time
/// and cost start again.
#[tokio::test(flavor = "current_thread")]
async fn a_tasks_end_writes_what_it_wrote_before() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let mut recording = Recording::new(db, &["ace_rs_tasks", "ace_rs_results"]).await;
    let (root, _) = root_with(
        db,
        "rows",
        &[
            (ObservableKind::Fqdn, "a.example"),
            (ObservableKind::Fqdn, "b.example"),
            (ObservableKind::Fqdn, "c.example"),
            (ObservableKind::Fqdn, "d.example"),
        ],
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, "start").await;
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    committed(&mut recording, db, "start").await;

    let rdap_pool = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await
    .with_cost(RunCost {
        analyze_seconds: Some(0.25),
        cpu_seconds: Some(0.5),
    });
    let none = BTreeMap::new();

    // a result that adds two FQDNs, a tag, a relationship and a pivot link
    let task = claim_on(db, &rdap_pool, root, "a.example").await;
    let added = json!([{"type": "fqdn", "value": "e.example", "tags": ["added"]},
                       {"type": "fqdn", "value": "f.example"}]);
    land(
        &mut recording,
        db,
        &orchestrator,
        &rdap_pool,
        &task,
        rdap("a", added),
        &none,
        Ending::Done,
        "a landing",
    )
    .await;

    // incomplete, run again incomplete, then complete: the result is replaced each time, and each
    // run adds to the task's time and cost in the pass
    for (n, ending) in [Ending::Incomplete, Ending::Incomplete, Ending::Done]
        .into_iter()
        .enumerate()
    {
        let name = format!("b's run {n}, {ending:?}");
        // each run's new tag counts as a change to b, so the landing before queued the task again
        // (migration 0078)
        let task = claim_on(db, &rdap_pool, root, "b.example").await;
        let observables = json!([{"type": "fqdn", "value": format!("b{n}.example")}]);
        land(
            &mut recording,
            db,
            &orchestrator,
            &rdap_pool,
            &task,
            rdap(&format!("b{n}"), observables),
            &none,
            ending,
            &name,
        )
        .await;
    }

    // a declined end, as `Worker::complete` ends one, with its claim moved back
    let task = claim_on(db, &rdap_pool, root, "c.example").await;
    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, "c declined").await;
    claimed_a_run_ago(&mut tx, &task).await;
    let mut locked = queue::lock_task_end(&mut tx, task.root, task.id)
        .await
        .expect("locks");
    let finished = rdap_pool
        .finish_ended(&mut locked, task.id, TaskState::Done, None)
        .await
        .expect("ends");
    rdap_pool
        .ended_without_result(&mut locked, &finished)
        .await
        .expect("follows the end");
    queue::check_completion(&mut locked)
        .await
        .expect("checks completion");
    tx.commit().await.expect("commits");
    committed(&mut recording, db, "c declined").await;

    // a lost lease: the end and the result are refused, and nothing is written, read before the
    // rollback
    let task = claim_on(db, &rdap_pool, root, "d.example").await;
    take_the_lease(db, &task).await;
    let mut tx = db.begin().await.expect("begins");
    let envelope = result(rdap("d", json!([])));
    let prepared = orchestrator
        .prepare_landing(&mut tx, &task, &envelope, &none, false, Ending::Done)
        .await
        .expect("prepares");
    let mut locked = queue::lock_task_end(&mut tx, task.root, task.id)
        .await
        .expect("locks");
    let ended = orchestrator
        .land_ending(&mut locked, &rdap_pool, &task, &envelope, prepared)
        .await;
    drop(locked);
    lost(ended, &task);
    step(&mut recording, tx.conn(), "d's lease lost").await;
    tx.rollback().await.expect("rolls back");

    // the kept module: kept with the versions its pool sent, not kept, and not kept for its error
    let kept_pool = worker(&test_db, "kept", &["test_cached"], Duration::from_secs(60))
        .await
        .with_cost(RunCost {
            analyze_seconds: Some(0.125),
            cpu_seconds: None,
        });
    let probes = BTreeMap::from([("library:stub".to_owned(), "1.0".to_owned())]);
    let task = claim_on(db, &kept_pool, root, "a.example").await;
    land(
        &mut recording,
        db,
        &orchestrator,
        &kept_pool,
        &task,
        qr("kept"),
        &probes,
        Ending::Done,
        "a kept landing",
    )
    .await;
    let task = claim_on(db, &kept_pool, root, "b.example").await;
    land(
        &mut recording,
        db,
        &orchestrator,
        &kept_pool,
        &task,
        qr("not kept"),
        &probes,
        Ending::DoneNotKept,
        "a landing not kept",
    )
    .await;
    let task = claim_on(db, &kept_pool, root, "c.example").await;
    let mut failed = qr("failed");
    failed["error"] = json!("the stub said so");
    land(
        &mut recording,
        db,
        &orchestrator,
        &kept_pool,
        &task,
        failed,
        &probes,
        Ending::DoneKeptFor(Duration::from_secs(60)),
        "a failed landing",
    )
    .await;

    // a second root's task, queued with the cache off, ends at its lease with the kept result
    let (second, _) = root_with(db, "rows", &[(ObservableKind::Fqdn, "a.example")]).await;
    let off = orchestrator.clone().with_cache(CacheSettings::off());
    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, "the second root's start").await;
    off.start(&mut tx, second).await.expect("starts");
    tx.commit().await.expect("commits");
    committed(&mut recording, db, "the second root's start").await;
    let task = claim_on(db, &kept_pool, second, "a.example").await;
    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, "a hit at the lease").await;
    claimed_a_run_ago(&mut tx, &task).await;
    let component = orchestrator
        .catalog()
        .component("test_cached")
        .expect("the component")
        .clone();
    let kept = orchestrator
        .kept_for(&mut tx, &component, ObservableKind::Fqdn, "a.example")
        .await
        .expect("looks up")
        .expect("a kept result");
    let envelope = ace_core::cache::for_path(&component, &kept, None).expect("the envelope");
    orchestrator
        .land_kept(&mut tx, &kept_pool, &task, &envelope, &kept)
        .await
        .expect("lands")
        .expect("files are present");
    tx.commit().await.expect("commits");
    committed(&mut recording, db, "a hit at the lease").await;

    // a hit's lost lease writes nothing either, read before the rollback
    let task = claim_on(db, &kept_pool, root, "d.example").await;
    take_the_lease(db, &task).await;
    let mut tx = db.begin().await.expect("begins");
    let ended = orchestrator
        .land_kept(&mut tx, &kept_pool, &task, &envelope, &kept)
        .await;
    lost(ended, &task);
    step(&mut recording, tx.conn(), "a hit's lease lost").await;
    tx.rollback().await.expect("rolls back");

    // a third root's task, incomplete twice in its first pass (the second run replaces the result
    // and changes nothing, so the pass completes), runs again in a new pass, whose run's time and
    // cost start again from this run's
    let (third, _) = root_with(db, "rows_rdap", &[(ObservableKind::Fqdn, "x.example")]).await;
    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, "the third root's start").await;
    orchestrator.start(&mut tx, third).await.expect("starts");
    tx.commit().await.expect("commits");
    committed(&mut recording, db, "the third root's start").await;
    let incomplete = json!({"analysis_type": "rdap_analysis", "schema_version": 1, "details": {}});
    for n in 0..2 {
        let task = claim_on(db, &rdap_pool, third, "x.example").await;
        land(
            &mut recording,
            db,
            &orchestrator,
            &rdap_pool,
            &task,
            incomplete.clone(),
            &none,
            Ending::Incomplete,
            &format!("x's run {n} in the first pass"),
        )
        .await;
    }
    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, "the third root's new pass").await;
    orchestrator
        .new_pass(&mut tx, third, "rows_rdap")
        .await
        .expect("a new pass");
    tx.commit().await.expect("commits");
    committed(&mut recording, db, "the third root's new pass").await;
    let task = claim_on(db, &rdap_pool, third, "x.example").await;
    land(
        &mut recording,
        db,
        &orchestrator,
        &rdap_pool,
        &task,
        incomplete,
        &none,
        Ending::Done,
        "x's run in the second pass",
    )
    .await;
    // what the step means to show, whatever the fixture says
    let (runs, run_pass, pass): (i32, Option<i32>, i32) = sqlx::query_as(
        "SELECT t.runs, t.run_pass, r.pass FROM queue.tasks t
         JOIN analysis.roots r ON r.id = t.root_id WHERE t.id = $1",
    )
    .bind(task.id.0)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!((runs, run_pass, pass), (1, Some(2), 2));

    recording.check("end_rows", "ends", "ACE_RS_WRITE_END_ROWS", "87327bf7");
}
