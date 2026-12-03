//! The statements a task's end sends while it holds its root's lock (issue #32), and, for each one it
//! no longer sends, that sending it would have changed nothing.
//!
//! The precondition tests run by hand the statements the core sent before (at `7653c709`), copied here,
//! in the state where the change leaves them out, and check that the rows they touch stay as they
//! were.

use std::time::Duration;

use ace_core::db::{Db, Tx};
use ace_core::eligibility::Catalog;
use ace_core::modes::{AnalysisMode, Modes};
use ace_core::orchestrator::{Ending, Orchestrator};
use ace_core::queue::{self, Task};
use ace_core::testing::TestDb;
use ace_core::tree::{self, ObservableId};
use ace_results::ObservableKind;
use ace_sdk::{Component, Manifest};
use serde_json::json;
use uuid::Uuid;

use crate::common::stubs::TypeStep;
use crate::common::{result, root_with, worker};

const EMAIL_SHA256: &str = "5d2569cdbe088294e456effabcfd8362108468f12deaf6464f95bc5400f85874";

/// rdap_analyzer, a lookup on FQDNs and IPs, and the type step, in a mode with a hook that runs at
/// the end of a pass, so a landing marks the hooks due.
fn orchestrator() -> Orchestrator {
    orchestrator_with(Component::of(ace_mod_rdap::MANIFEST))
}

/// `orchestrator()` with `rdap` in place of rdap_analyzer's own component.
fn orchestrator_with(rdap: Component) -> Orchestrator {
    let modes = Modes::ace3().with_mode(AnalysisMode {
        name: "ends".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec![
            "rdap_analyzer".to_owned(),
            "file_type".to_owned(),
            "configuration_defined_tagging".to_owned(),
        ],
        disabled_modules: Vec::new(),
    });
    let overlay = ace_sdk::Overlay::from_yaml(
        "hooks:\n  configuration_defined_tagging:\n    tags: {evil: alert}\n",
    )
    .expect("an overlay");
    let components = vec![rdap, Component::of(Manifest::parser::<TypeStep>())];
    Orchestrator::new(Catalog::of(components), modes)
        .with_hooks(ace_core::hooks::Hooks::from_section(&overlay.hooks))
}

/// The statements sqlx logged in `logs`, in order, each on one line, without sqlx's reads of
/// Postgres's types, which it makes once a connection, and the transaction's own BEGIN and COMMIT.
/// sqlx leaves `db.statement` empty for a statement of four words or fewer, whose `summary` is
/// then the whole of it, so that is read instead.
fn statements(logs: &str) -> Vec<String> {
    logs.split("summary=\"")
        .skip(1)
        .map(|event| {
            // every event is read, so a statement sqlx logs in another shape fails here
            let (summary, rest) = event
                .split_once("\" db.statement=\"")
                .unwrap_or_else(|| panic!("no db.statement in {event}"));
            let (statement, _) = rest
                .split_once("\" rows_affected=")
                .unwrap_or_else(|| panic!("no rows_affected in {event}"));
            if statement.is_empty() {
                summary
            } else {
                statement
            }
        })
        .map(|statement| {
            statement
                .replace("\\n", " ")
                .replace("\\\"", "\"")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|s| !s.starts_with("SELECT pg_type.oid") && s != "BEGIN" && s != "COMMIT")
        .collect()
}

/// The statements after the first that locks a root, the root's lock statement left out.
fn under_the_lock(logs: &str) -> Vec<String> {
    let all = statements(logs);
    let lock = all
        .iter()
        .position(|s| s.contains("FROM analysis.roots") && s.ends_with("FOR UPDATE"))
        .unwrap_or_else(|| panic!("no root's lock in {all:#?}"));
    all[lock + 1..].to_vec()
}

/// Whether `sent` are the statements `expected` begin, in order.
fn sent_as(sent: &[String], expected: &[&str]) -> bool {
    sent.len() == expected.len() && sent.iter().zip(expected).all(|(s, e)| s.starts_with(e))
}

/// `orchestrator()` with the observable modifier's `pre` rules running in the mode, one that reads
/// no tree, and rdap_analyzer declaring on what a landing's eligibility reads of an FQDN: the
/// modules that added it, a directive's sources and ace3's file_type result. It takes what was submitted and what rdap_analyzer added.
fn declaring_and_modified() -> Orchestrator {
    use ace_sdk::directives::DirectiveSource;
    use ace_sdk::takes::{Condition, Takes};
    let modes = Modes::ace3().with_mode(AnalysisMode {
        name: "ends".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec![
            "rdap_analyzer".to_owned(),
            "file_type".to_owned(),
            "configuration_defined_tagging".to_owned(),
            "observable_modifier".to_owned(),
        ],
        disabled_modules: Vec::new(),
    });
    let overlay = ace_sdk::Overlay::from_yaml(
        "hooks:
  configuration_defined_tagging:
    tags: {evil: alert}
  observable_modifier:
    rules:
      - {name: never, uuid: n1, phase: pre, conditions: {observable_types: [fqdn], value_pattern: '^never\\.'}}
",
    )
    .expect("an overlay");
    let rdap = Component {
        takes: Takes::everything().and(
            Condition::Any(vec![
                Condition::AtRoot,
                Condition::added_by("rdap_analyzer"),
                Condition::directive_from("sandbox", &[DirectiveSource::Analyst]),
                Condition::result_true("file_type", "is_pe_file"),
            ]),
            "neither submitted nor added by rdap_analyzer",
        ),
        ..Component::of(ace_mod_rdap::MANIFEST)
    };
    let components = vec![rdap, Component::of(Manifest::parser::<TypeStep>())];
    Orchestrator::new(Catalog::of(components), modes)
        .with_hooks(ace_core::hooks::Hooks::from_section(&overlay.hooks))
}

/// A root in the `ends` mode with an FQDN, a second FQDN and a file, started, and the rdap task on
/// each FQDN claimed by a worker of its own.
async fn started(test_db: &TestDb, orchestrator: &Orchestrator) -> (Uuid, Vec<Task>) {
    let db = test_db.db();
    let (root, _) = root_with(
        db,
        "ends",
        &[
            (ObservableKind::Fqdn, "a.example.com"),
            (ObservableKind::Fqdn, "b.example.com"),
            (ObservableKind::File, EMAIL_SHA256),
        ],
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    let rdap = worker(test_db, "rdap", &["rdap_analyzer"], Duration::from_secs(60)).await;
    let mut tasks = Vec::new();
    while let Some(task) = rdap.claim().await.expect("claims") {
        tasks.push(task);
    }
    assert_eq!(tasks.len(), 2, "an rdap task on each FQDN");
    tasks.sort_by(|a, b| a.observable.value.cmp(&b.observable.value));
    (root, tasks)
}

/// A landing of a result that adds nothing, on an FQDN, in a pass whose hooks are marked due
/// already, and that the analysis cache doesn't keep: under the root's lock it sends the task's end
/// with its result, the root's counts, eligibility's reads and the completion check, and nothing
/// else. `7653c709` sent 16 here: the task's root and scans looked up, the root locked again for its
/// pass, the task's end and the result apart, the two updates of an empty addition, the analyzed
/// observable's depth, the hooks' mark, the two reads of kept types for files, and the completion
/// check's two statements; `87327bf7` sent 7, with the end and the result apart (C1); `daae1907`
/// sent 6, with eligibility's observables, results and tasks read apart (B1).
#[tokio::test(flavor = "current_thread")]
async fn a_landing_that_adds_nothing_sends_only_what_changes_or_decides_something() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let (root, tasks) = started(&test_db, &orchestrator).await;
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;

    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_ending(
            &mut tx,
            &rdap,
            &tasks[0],
            &result(json!({
                "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
            })),
            &std::collections::BTreeMap::new(),
            false,
            Ending::DoneNotKept,
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let sent = under_the_lock(&logs.text());
    drop(logs);
    let expected = [
        "WITH ended AS ( UPDATE queue.tasks SET state = 'done', error ",
        "UPDATE analysis.roots SET observables_added = observables_add",
        "SELECT 1 AS \"part!\", id AS \"observable!: ObservableId\", t",
        "WITH woken AS ( UPDATE queue.tasks SET run_after = now() WHER",
    ];
    assert!(sent_as(&sent, &expected), "{sent:#?}");
    // what it wrote is what HEAD wrote: the task done, its result, nothing queued
    let (state, results): (String, i64) = sqlx::query_as(
        "SELECT (SELECT state::text FROM queue.tasks WHERE id = $2),
                (SELECT count(*) FROM analysis.results WHERE root_id = $1)",
    )
    .bind(root)
    .bind(tasks[0].id.0)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!((state.as_str(), results), ("done", 1));
}

/// A landing that adds three FQDNs, each of which queues an rdap task: the pass is begun once, not
/// once a task as HEAD did.
#[tokio::test(flavor = "current_thread")]
async fn a_landing_that_queues_three_tasks_begins_the_pass_once() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let (root, tasks) = started(&test_db, &orchestrator).await;
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;

    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    let landed = orchestrator
        .land_result(
            &mut tx,
            &rdap,
            &tasks[0],
            &result(json!({
                "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
                "observables": [
                    {"type": "fqdn", "value": "c.example.com"},
                    {"type": "fqdn", "value": "d.example.com"},
                    {"type": "fqdn", "value": "e.example.com"},
                ],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let sent = under_the_lock(&logs.text());
    drop(logs);
    assert_eq!(landed.queued.len(), 3, "an rdap task on each FQDN it adds");
    let count = |head: &str| sent.iter().filter(|s| s.starts_with(head)).count();
    assert_eq!(count("INSERT INTO queue.tasks"), 3, "{sent:#?}");
    assert_eq!(count("UPDATE analysis.roots SET pass ="), 1, "{sent:#?}");
    // the depth of what it adds is read, since it adds something, and they are one deeper
    assert_eq!(
        count("SELECT depth FROM analysis.observables"),
        1,
        "{sent:#?}"
    );
    let depths: Vec<i32> = sqlx::query_scalar(
        "SELECT depth FROM analysis.observables WHERE root_id = $1
           AND value IN ('c.example.com', 'd.example.com', 'e.example.com') ORDER BY value",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(depths, [1, 1, 1]);
}

/// B2 and B3: a landing that adds two FQDNs, whose `pre` rules read the part of the tree they reach
/// and whose eligibility reads the facts rdap_analyzer's declaration reads of them. The `pre` rules'
/// reads of the root's head and of what the landing touched, with each one's paths, are one
/// statement, and the declarations' facts are one; `daae1907` sent 3 and 7 (the observables with
/// their file and size, the types of their bytes, their relationships, the modules that added
/// them, their directives' sources, ace3's file_type results and the other results).
#[tokio::test(flavor = "current_thread")]
async fn a_landing_reads_the_pre_rules_part_and_the_declarations_facts_in_a_statement_each() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = declaring_and_modified();
    let (_, tasks) = started(&test_db, &orchestrator).await;
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    let landed = orchestrator
        .land_result(
            &mut tx,
            &rdap,
            &tasks[0],
            &result(json!({
                "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
                "observables": [
                    {"type": "fqdn", "value": "c.example.com"},
                    {"type": "fqdn", "value": "d.example.com"},
                ],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let sent = under_the_lock(&logs.text());
    drop(logs);
    // the declaration took both: rdap_analyzer added them
    assert_eq!(landed.queued.len(), 2, "{sent:#?}");
    let reading = |tables: &[&str]| -> Vec<&String> {
        sent.iter()
            .filter(|s| tables.iter().any(|t| s.contains(t)))
            .collect()
    };
    // the pre rules' head, the touched observables and their files (`add_files` read them apart)
    let part = reading(&[
        "origin ->> 'alert_type'",
        "no_analysis",
        "SELECT observable_id, path, yara_meta FROM analysis.files",
    ]);
    // the declarations' facts
    let facts = reading(&[
        "analysis.relationships",
        "analysis.directive_sources",
        "store.file_types",
        "FROM analysis.result_additions a JOIN",
        "redirection_type IS NOT NULL",
    ]);
    assert_eq!((part.len(), facts.len()), (1, 1), "{sent:#?}");
    for read in [
        "origin ->> 'alert_type'",
        "AS no_analysis",
        "FROM analysis.files f",
    ] {
        assert!(part[0].contains(read), "{read}: {}", part[0]);
    }
    for read in [
        "analysis.relationships",
        "analysis.directive_sources",
        "store.file_types",
        "FROM analysis.result_additions a JOIN",
        "jsonb_object_agg(r.module, r.details)",
    ] {
        assert!(facts[0].contains(read), "{read}: {}", facts[0]);
    }
}

/// The statements under the lock of a landing on `a.example.com` that adds `added` FQDNs, each of
/// which queues an rdap task, with the analysis cache off, so nothing is looked up for them. With
/// `limit`, rdap has that automation limit.
async fn landing_that_queues(added: usize, limit: Option<u32>) -> Vec<String> {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let rdap = Component {
        automation_limit: limit,
        ..Component::of(ace_mod_rdap::MANIFEST)
    };
    let orchestrator = orchestrator_with(rdap).with_cache(ace_core::cache::CacheSettings {
        enabled: false,
        ..ace_core::cache::CacheSettings::default()
    });
    let (root, tasks) = started(&test_db, &orchestrator).await;
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let observables: Vec<_> = (0..added)
        .map(|n| json!({"type": "fqdn", "value": format!("added-{n}.example.com")}))
        .collect();
    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    let landed = orchestrator
        .land_result(
            &mut tx,
            &rdap,
            &tasks[0],
            &result(json!({
                "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
                "observables": observables,
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let sent = under_the_lock(&logs.text());
    drop(logs);
    assert_eq!(
        landed.queued.len(),
        added,
        "an rdap task on each FQDN it adds"
    );
    let queued: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM queue.tasks WHERE root_id = $1 AND module = 'rdap_analyzer'
           AND state = 'queued'",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("counts");
    // b.example.com's task is running
    assert_eq!(queued, i64::try_from(added).expect("small"));
    sent
}

/// B4: a landing queues its tasks in one statement however many there are. HEAD sent one
/// `INSERT INTO queue.tasks` a task. Only each added observable's own writes grow with the landing.
#[tokio::test(flavor = "current_thread")]
async fn a_landing_queues_its_tasks_in_one_statement() {
    let inserts = |sent: &[String]| {
        sent.iter()
            .filter(|s| s.starts_with("INSERT INTO queue.tasks"))
            .count()
    };
    // what each observable a result adds sends: its upsert and its addition
    let per_observable = |s: &&String| {
        s.starts_with("INSERT INTO analysis.observables")
            || s.starts_with("INSERT INTO analysis.result_additions")
    };
    let few = landing_that_queues(3, None).await;
    let many = landing_that_queues(12, None).await;
    assert_eq!(inserts(&few), 1, "{few:#?}");
    assert_eq!(inserts(&many), 1, "{many:#?}");
    assert_eq!(few.iter().filter(per_observable).count(), 3 * 2, "{few:#?}");
    assert_eq!(
        many.iter().filter(per_observable).count(),
        12 * 2,
        "{many:#?}"
    );
    let rest = |sent: &[String]| sent.iter().filter(|s| !per_observable(s)).count();
    assert_eq!(rest(&few), rest(&many), "{few:#?}\n{many:#?}");
}

/// B4 with a limit: the limit's count is read once, before the first of its tasks, and the tasks
/// the landing queues after it go in one statement too. Flushing before each limited task's count,
/// as a count that read again would need, sent one `INSERT` a task.
#[tokio::test(flavor = "current_thread")]
async fn a_landing_queues_a_limited_components_tasks_in_one_statement() {
    let sent = landing_that_queues(6, Some(100)).await;
    let inserts = sent
        .iter()
        .filter(|s| s.starts_with("INSERT INTO queue.tasks"))
        .count();
    assert_eq!(inserts, 1, "{sent:#?}");
}

/// #44: eligibility decides over its read of the root and then writes, so a landing queues its tasks
/// in one statement even where a limit's count and an audit mark come between them. rdap, audited,
/// declines an FQDN without `render`, and an instance of it on IPs has a limit. The landing adds an
/// FQDN rdap takes, an IP, whose limit is counted, and an FQDN rdap declines. `d8d6a8d2` sent two
/// `INSERT`s: the first task's before the limit's count and the second's before its mark, which
/// needed its id; the IP's went in the second.
#[tokio::test(flavor = "current_thread")]
async fn a_landing_queues_its_tasks_in_one_statement_around_a_limits_count_and_a_mark() {
    use ace_sdk::takes::{Condition, Takes};
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let modes = Modes::ace3().with_mode(AnalysisMode {
        name: "ends".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec![
            "rdap_analyzer".to_owned(),
            "rdap_ip".to_owned(),
            "file_type".to_owned(),
        ],
        disabled_modules: Vec::new(),
    });
    let rdap = Component {
        inputs: vec![ObservableKind::Fqdn],
        takes: Takes::everything().and(Condition::directive("render"), "no render directive"),
        ..Component::of(ace_mod_rdap::MANIFEST)
    };
    let rdap_ip = Component {
        key: "rdap_ip".to_owned(),
        inputs: vec![ObservableKind::Ipv4],
        automation_limit: Some(100),
        ..Component::of(ace_mod_rdap::MANIFEST)
    };
    let components = vec![rdap, rdap_ip, Component::of(Manifest::parser::<TypeStep>())];
    let orchestrator = Orchestrator::new(Catalog::of(components), modes)
        .with_takes(ace_core::takes::TakesMode::Audit)
        .with_cache(ace_core::cache::CacheSettings {
            enabled: false,
            ..ace_core::cache::CacheSettings::default()
        });
    let (_, tasks) = started(&test_db, &orchestrator).await;
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    let landed = orchestrator
        .land_result(
            &mut tx,
            &rdap,
            &tasks[0],
            &result(json!({
                "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
                "observables": [
                    {"type": "fqdn", "value": "x.example.com", "directives": ["render"]},
                    {"type": "ipv4", "value": "192.0.2.1"},
                    {"type": "fqdn", "value": "y.example.com"},
                ],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let sent = under_the_lock(&logs.text());
    drop(logs);
    let inserts = sent
        .iter()
        .filter(|s| s.starts_with("INSERT INTO queue.tasks"))
        .count();
    assert_eq!(inserts, 1, "{sent:#?}");
    let queued: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT o.value, t.module, t.declined IS NOT NULL FROM queue.tasks t
         JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
         WHERE t.id = ANY($1) ORDER BY t.id",
    )
    .bind(landed.queued.iter().map(|id| id.0).collect::<Vec<_>>())
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let row = |value: &str, module: &str, declined| (value.to_owned(), module.to_owned(), declined);
    assert_eq!(
        queued,
        [
            row("x.example.com", "rdap_analyzer", false),
            row("192.0.2.1", "rdap_ip", false),
            row("y.example.com", "rdap_analyzer", true),
        ]
    );
}

/// A declined end sends the task's end and the completion check under the lock. HEAD sent 4: the
/// task's module and observable read again after the end returned them, and the completion check
/// as two statements.
#[tokio::test(flavor = "current_thread")]
async fn a_declined_end_sends_two_statements_under_the_lock() {
    let test_db = TestDb::new().await;
    let orchestrator = orchestrator();
    let (_, tasks) = started(&test_db, &orchestrator).await;
    // the worker that claimed it, whose end goes through the orchestrator's `TaskEnded`
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await
    .with_ended(std::sync::Arc::new(orchestrator));

    let logs = ace_testkit::LogCapture::this_thread();
    rdap.complete(tasks[1].id).await.expect("completes");
    let sent = under_the_lock(&logs.text());
    drop(logs);
    assert!(
        sent_as(
            &sent,
            &[
                "UPDATE queue.tasks SET state = $3, error = $4, lease_owner = NULL",
                "WITH woken AS ( UPDATE queue.tasks SET run_after = now()",
            ],
        ),
        "{sent:#?}"
    );
}

/// C1: an incomplete landing marks its task incomplete in the end's statement, which stores the
/// result too. `87327bf7` sent the end, the mark and the result as three statements.
#[tokio::test(flavor = "current_thread")]
async fn an_incomplete_landing_marks_its_task_in_the_ends_statement() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let (_, tasks) = started(&test_db, &orchestrator).await;
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;

    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_ending(
            &mut tx,
            &rdap,
            &tasks[0],
            &result(json!({
                "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
            })),
            &std::collections::BTreeMap::new(),
            false,
            Ending::Incomplete,
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let sent = under_the_lock(&logs.text());
    drop(logs);
    assert!(
        sent[0].starts_with("WITH ended AS ( UPDATE queue.tasks SET state = 'done'"),
        "{sent:#?}"
    );
    assert!(
        !sent
            .iter()
            .any(|s| s.starts_with("UPDATE queue.tasks SET incomplete")
                || s.starts_with("INSERT INTO analysis.results")),
        "{sent:#?}"
    );
    let incomplete: bool = sqlx::query_scalar("SELECT incomplete FROM queue.tasks WHERE id = $1")
        .bind(tasks[0].id.0)
        .fetch_one(db.pool())
        .await
        .expect("reads");
    assert!(incomplete);
}

/// C1's guard: with the lease lost, the end's statement stores no result. The caller gets
/// `LeaseLost` and rolls back, but the statement itself must write nothing: the result is inserted
/// from the row the end updated, and none was. Read in the transaction, before its rollback.
#[tokio::test(flavor = "current_thread")]
async fn a_lost_lease_stores_no_result() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let (root, tasks) = started(&test_db, &orchestrator).await;
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    sqlx::query("UPDATE queue.tasks SET lease_owner = 'another' WHERE id = $1")
        .bind(tasks[0].id.0)
        .execute(db.pool())
        .await
        .expect("takes the lease");

    let mut tx = db.begin().await.expect("begins");
    let lost = orchestrator
        .land_ending(
            &mut tx,
            &rdap,
            &tasks[0],
            &result(json!({
                "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
                "observables": [{"type": "fqdn", "value": "c.example.com"}],
            })),
            &std::collections::BTreeMap::new(),
            false,
            Ending::Incomplete,
        )
        .await;
    assert!(
        matches!(
            lost,
            Err(ace_core::orchestrator::OrchestratorError::Queue(
                queue::QueueError::LeaseLost(id)
            )) if id == tasks[0].id
        ),
        "{lost:?}"
    );
    let (results, state, incomplete, changes): (i64, String, bool, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM analysis.results WHERE root_id = $1),
                t.state::text, t.incomplete,
                (SELECT changes FROM analysis.observables WHERE id = t.observable_id)
         FROM queue.tasks t WHERE t.id = $2",
    )
    .bind(root)
    .bind(tasks[0].id.0)
    .fetch_one(tx.conn())
    .await
    .expect("reads in the transaction");
    assert_eq!(
        (results, state.as_str(), incomplete, changes),
        (0, "running", false, 0),
        "nothing written in the transaction"
    );
    tx.rollback().await.expect("rolls back");
}

/// A transaction in which `task` runs again, claimed by `worker` a fixed time before its `now()`.
async fn running_again<'a>(db: &'a Db, worker: &queue::Worker, task: &Task) -> Tx<'a> {
    let mut tx = db.begin().await.expect("begins");
    sqlx::query(
        "UPDATE queue.tasks SET state = 'running', lease_owner = $2,
             lease_expires_at = now() + interval '60 seconds',
             claimed_at = now() - interval '150 seconds'
         WHERE id = $1",
    )
    .bind(task.id.0)
    .bind(worker.name())
    .execute(tx.conn())
    .await
    .expect("runs the task again");
    tx
}

/// The task's row and its result's after its end in `tx`, as JSON without what names the task or
/// its observable, with whether the row's `updated_at` is the transaction's `now()`; then commits.
async fn ended_rows(mut tx: Tx<'_>, task: &Task) -> serde_json::Value {
    let rows: serde_json::Value = sqlx::query_scalar(
        "SELECT jsonb_build_object(
             'task', to_jsonb(t) - 'id' - 'observable_id' - 'input_hashes' - 'created_at'
                 - 'claimed_at' - 'updated_at' - 'run_after',
             'updated_now', t.updated_at = now(),
             'result', to_jsonb(r) - 'id' - 'observable_id' - 'created_at')
         FROM queue.tasks t
         JOIN analysis.results r ON r.root_id = t.root_id AND r.observable_id = t.observable_id
             AND r.module = t.module
         WHERE t.id = $1",
    )
    .bind(task.id.0)
    .fetch_one(tx.conn())
    .await
    .expect("reads the rows");
    tx.commit().await.expect("commits");
    rows
}

/// C1's copies, compared live: a task ended by `finish_ended` with its result stored by
/// `tree::store_result`, and its twin ended by `finish_storing`, leave the same task row and the
/// same result row, whatever a later migration adds to either: a first run, a second in the same
/// pass (its time and cost added, its result replaced), and a third in the next pass (started
/// again).
#[tokio::test(flavor = "current_thread")]
async fn the_ends_statement_writes_what_the_end_and_the_result_apart_write() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let (root, tasks) = started(&test_db, &orchestrator).await;
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await
    .with_cost(ace_sdk::wire::RunCost {
        analyze_seconds: Some(0.25),
        cpu_seconds: Some(0.5),
    });
    let (apart, together) = (&tasks[0], &tasks[1]);
    for run in 0..3 {
        if run == 2 {
            sqlx::query("UPDATE analysis.roots SET pass = pass + 1 WHERE id = $1")
                .bind(root)
                .execute(db.pool())
                .await
                .expect("begins a pass");
        }
        let envelope = result(json!({
            "analysis_type": "rdap_analysis", "schema_version": 1,
            "details": {"run": run}, "summary": format!("run {run}"), "tags": ["t"],
            "pivot_links": [{"url": "https://pivot.example/", "text": "p"}],
        }));

        let mut tx = running_again(db, &rdap, apart).await;
        let finished = rdap
            .finish_ended(&mut tx, apart.id, queue::TaskState::Done, None)
            .await
            .expect("ends");
        tree::store_result(
            &mut tx,
            root,
            finished.observable,
            &finished.module,
            &envelope,
            None,
        )
        .await
        .expect("stores");
        let ended_apart = ended_rows(tx, apart).await;

        let mut tx = running_again(db, &rdap, together).await;
        let pass: i32 =
            sqlx::query_scalar("SELECT pass FROM analysis.roots WHERE id = $1 FOR UPDATE")
                .bind(root)
                .fetch_one(tx.conn())
                .await
                .expect("locks the root");
        let locked = queue::LockedRoot {
            root,
            pass: Some(pass),
            scanning: false,
        };
        let columns = tree::ResultColumns::of(&envelope, None).expect("encodes");
        rdap.finish_storing(&mut tx, together.id, &locked, false, &columns)
            .await
            .expect("ends and stores");
        let ended_together = ended_rows(tx, together).await;

        assert_eq!(ended_apart, ended_together, "run {run}");
        assert_eq!(
            ended_together["task"]["runs"],
            json!(if run == 1 { 2 } else { 1 }),
            "run {run}: {ended_together}"
        );
    }
}

/// The analysis cache's bookkeeping around the root's lock: what it reads, the keyed read's answer
/// here, goes before the lock, and what it writes (the versions the pool sent, the kept result, the
/// root's count of it) under it, after the end's statement. `87327bf7` sent the read under the lock
/// too.
#[tokio::test(flavor = "current_thread")]
async fn a_kept_results_reads_go_before_the_lock_and_its_writes_under_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let modes = Modes::ace3().with_mode(AnalysisMode {
        name: "kept".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec!["test_cached_nrd".to_owned()],
        disabled_modules: Vec::new(),
    });
    let component = Component {
        cache_ttl: Some(Duration::from_secs(600)),
        ..Component::of(ace_sdk::Manifest::lookup::<crate::common::stubs::CachedNrd>())
    };
    let orchestrator = Orchestrator::new(Catalog::of([component]), modes);
    let (root, _) = root_with(db, "kept", &[(ObservableKind::Fqdn, "kept.example")]).await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    let pool = worker(
        &test_db,
        "kept",
        &["test_cached_nrd"],
        Duration::from_secs(60),
    )
    .await;
    let task = pool.claim().await.expect("claims").expect("a task");

    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_ending(
            &mut tx,
            &pool,
            &task,
            &result(json!({
                "analysis_type": "qr_code_analysis", "schema_version": 1,
                "details": {"extracted_text": "kept", "inverted": false},
            })),
            &std::collections::BTreeMap::from([("library:stub".to_owned(), "1.0".to_owned())]),
            false,
            Ending::Done,
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let text = logs.text();
    drop(logs);
    let all = statements(&text);
    let under = under_the_lock(&text);
    let before = &all[..all.len() - under.len() - 1];
    assert!(
        sent_as(
            before,
            &["SELECT EXISTS (SELECT 1 FROM nrd.domains WHERE domain = ANY($1))"]
        ),
        "{before:#?}"
    );
    assert!(
        sent_as(
            &under[..4],
            &[
                "WITH ended AS ( UPDATE queue.tasks",
                "INSERT INTO cache.probes",
                "INSERT INTO cache.results",
                "INSERT INTO cache.activity",
            ]
        ),
        "{under:#?}"
    );
    assert!(
        !under.iter().any(|s| s.contains("nrd.domains")),
        "{under:#?}"
    );
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM cache.results")
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(kept, 1);
}

/// A row as JSON, to compare before and after a statement.
async fn row(db: &Db, query: &'static str, root: Uuid, id: Option<i64>) -> serde_json::Value {
    sqlx::query_scalar(query)
        .bind(root)
        .bind(id)
        .fetch_one(db.pool())
        .await
        .expect("reads the row")
}

const OBSERVABLE_ROW: &str =
    "SELECT to_jsonb(o) FROM analysis.observables o WHERE root_id = $1 AND id = $2";
const FILE_ROW: &str =
    "SELECT to_jsonb(f) FROM analysis.files f WHERE root_id = $1 AND observable_id = $2";
const ROOT_ROW: &str =
    "SELECT to_jsonb(r) FROM analysis.roots r WHERE id = $1 AND $2::bigint IS NULL";

/// Runs `statement` with the root and `id` bound, and the rest of its parameters bound by `bind`.
async fn run(tx: &mut Tx<'_>, statement: &'static str, root: Uuid, id: i64, arrays: &[&[&str]]) {
    let mut query = sqlx::query(statement).bind(root).bind(id);
    for array in arrays {
        query = query.bind(array.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
    }
    query.execute(tx.conn()).await.expect("runs");
}

/// HEAD's two updates of `add_to_observable`.
const ADD_TAGS: &str = "UPDATE analysis.observables
     SET tags = analysis.merged(tags, $3), directives = analysis.merged(directives, $4)
     WHERE root_id = $1 AND id = $2";
const ADD_YARA_META: &str = "UPDATE analysis.files SET yara_meta = analysis.merged(yara_meta, $3)
     WHERE root_id = $1 AND observable_id = $2";

/// A3: an addition with no tags, directives or YARA meta leaves the observable and its file as they
/// were, its change count included, which reruns an incomplete task (migration 0078). One with a
/// tag changes both the tags and the count, so the comparison would see it.
#[tokio::test]
async fn an_empty_addition_would_leave_the_observable_and_its_file_as_they_were() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(db, "ends", &[(ObservableKind::File, EMAIL_SHA256)]).await;
    let file = ids[0].0;
    let mut tx = db.begin().await.expect("begins");
    tree::add_file(&mut tx, root, ids[0], "a.eml", &["type=email".to_owned()])
        .await
        .expect("adds the file");
    run(&mut tx, ADD_TAGS, root, file, &[&["kept"], &["dir"]]).await;
    tx.commit().await.expect("commits");
    let observable = row(db, OBSERVABLE_ROW, root, Some(file)).await;
    let file_row = row(db, FILE_ROW, root, Some(file)).await;

    let mut tx = db.begin().await.expect("begins");
    run(&mut tx, ADD_TAGS, root, file, &[&[], &[]]).await;
    run(&mut tx, ADD_YARA_META, root, file, &[&[]]).await;
    tx.commit().await.expect("commits");
    assert_eq!(row(db, OBSERVABLE_ROW, root, Some(file)).await, observable);
    assert_eq!(row(db, FILE_ROW, root, Some(file)).await, file_row);

    let mut tx = db.begin().await.expect("begins");
    run(&mut tx, ADD_TAGS, root, file, &[&["new"], &[]]).await;
    tx.commit().await.expect("commits");
    let changed = row(db, OBSERVABLE_ROW, root, Some(file)).await;
    assert_eq!(
        changed["changes"],
        json!(observable["changes"].as_i64().expect("a count") + 1)
    );
}

/// A5: marking a root's hooks due when they are, or its SVS gate with the seconds it holds, leaves
/// the root's row as it was.
#[tokio::test]
async fn a_mark_the_root_holds_would_leave_it_as_it_was() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, _) = root_with(db, "ends", &[(ObservableKind::Fqdn, "a.example.com")]).await;
    sqlx::query(
        "UPDATE analysis.roots SET hooks_due = true, svs_gate_extra_seconds = 30 WHERE id = $1",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("marks");
    let before = row(db, ROOT_ROW, root, None).await;
    let mut tx = db.begin().await.expect("begins");
    sqlx::query("UPDATE analysis.roots SET hooks_due = true WHERE id = $1")
        .bind(root)
        .execute(tx.conn())
        .await
        .expect("marks the hooks");
    sqlx::query("UPDATE analysis.roots SET svs_gate_extra_seconds = $2 WHERE id = $1")
        .bind(root)
        .bind(30_i64)
        .execute(tx.conn())
        .await
        .expect("marks the gate");
    tx.commit().await.expect("commits");
    assert_eq!(row(db, ROOT_ROW, root, None).await, before);
}

/// A6: the two reads `take_kept_types` makes find nothing among observables none of which is a file,
/// so nothing is settled or shown; among the file they find it.
#[tokio::test]
async fn the_kept_type_reads_would_find_nothing_without_a_file() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(
        db,
        "ends",
        &[
            (ObservableKind::Fqdn, "a.example.com"),
            (ObservableKind::Ipv4, "192.0.2.1"),
            (ObservableKind::File, EMAIL_SHA256),
        ],
    )
    .await;
    // HEAD's two reads (`take_kept_types`, `show_types`), the kept types' condition left out so
    // that the first would find the file with no kept type at all
    let unsettled = "SELECT o.id FROM analysis.observables o
         WHERE o.root_id = $1 AND o.type = 'file' AND NOT o.type_result
           AND ($2::bigint[] IS NULL OR o.id = ANY($2))
           AND NOT EXISTS (SELECT FROM queue.tasks t
                           WHERE t.root_id = o.root_id AND t.observable_id = o.id
                             AND t.module = 'file_type' AND t.state <> 'cancelled')
           AND NOT EXISTS (SELECT FROM analysis.files f
                           WHERE f.root_id = o.root_id AND f.observable_id = o.id AND f.analyzed)";
    let shown = "SELECT o.id FROM analysis.observables o
         LEFT JOIN queue.tasks t ON t.root_id = o.root_id AND t.observable_id = o.id
              AND t.module = 'file_type'
         WHERE o.root_id = $1 AND o.type = 'file' AND NOT o.type_result
           AND ($2::bigint[] IS NULL OR o.id = ANY($2))";
    let found = |query: &'static str, only: Vec<i64>| async move {
        sqlx::query_scalar::<_, i64>(query)
            .bind(root)
            .bind(only)
            .fetch_all(db.pool())
            .await
            .expect("reads")
    };
    let not_files = vec![ids[0].0, ids[1].0];
    assert!(found(unsettled, not_files.clone()).await.is_empty());
    assert!(found(shown, not_files).await.is_empty());
    assert_eq!(found(unsettled, vec![ids[0].0, ids[2].0]).await, [ids[2].0]);
    assert_eq!(found(shown, vec![ids[2].0]).await, [ids[2].0]);
}

/// HEAD's `begin_pass` statement.
const START_PASS: &str = "UPDATE analysis.roots
     SET pass = CASE WHEN completed_pass = pass THEN pass + 1 ELSE pass END,
         pass_started_at = CASE WHEN completed_pass = pass THEN now() ELSE pass_started_at END
     WHERE id = $1";

async fn passes(db: &Db, root: Uuid) -> (i32, i32) {
    sqlx::query_as("SELECT pass, completed_pass FROM analysis.roots WHERE id = $1")
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("reads")
}

/// A root whose first pass has completed, with three FQDNs to queue tasks on.
async fn completed_root(db: &Db) -> (Uuid, Vec<ObservableId>) {
    let (root, ids) = root_with(
        db,
        "ends",
        &[
            (ObservableKind::Fqdn, "a.example.com"),
            (ObservableKind::Fqdn, "b.example.com"),
            (ObservableKind::Fqdn, "c.example.com"),
        ],
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    queue::begin_pass(&mut tx, root)
        .await
        .expect("begins the pass");
    queue::check_completion(&mut tx, root)
        .await
        .expect("completes it");
    tx.commit().await.expect("commits");
    assert_eq!(passes(db, root).await, (1, 1));
    (root, ids)
}

/// A8: after the first task a transaction queues begins the root's pass, `begin_pass`'s statement
/// leaves the root's row as it was; three tasks queued in one transaction send it once.
#[tokio::test(flavor = "current_thread")]
async fn a_second_task_queued_in_a_transaction_would_begin_nothing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = completed_root(db).await;
    let mut tx = db.begin().await.expect("begins");
    queue::enqueue(&mut tx, root, ids[0], "rdap_analyzer")
        .await
        .expect("queues");
    let first: serde_json::Value = sqlx::query_scalar(ROOT_ROW)
        .bind(root)
        .bind(None::<i64>)
        .fetch_one(tx.conn())
        .await
        .expect("reads");
    sqlx::query(START_PASS)
        .bind(root)
        .execute(tx.conn())
        .await
        .expect("begins again");
    let again: serde_json::Value = sqlx::query_scalar(ROOT_ROW)
        .bind(root)
        .bind(None::<i64>)
        .fetch_one(tx.conn())
        .await
        .expect("reads");
    assert_eq!(again, first);
    tx.commit().await.expect("commits");

    let (root, ids) = completed_root(db).await;
    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    for id in &ids {
        queue::enqueue(&mut tx, root, *id, "rdap_analyzer")
            .await
            .expect("queues");
    }
    tx.commit().await.expect("commits");
    let sent = statements(&logs.text());
    drop(logs);
    let begun = sent
        .iter()
        .filter(|s| s.starts_with("UPDATE analysis.roots SET pass ="))
        .count();
    assert_eq!(begun, 1, "{sent:#?}");
    assert_eq!(passes(db, root).await, (2, 1));
}

/// A8's limit: a pass completed in the transaction that began it is begun again by the next task
/// queued, as HEAD's statement would begin it.
#[tokio::test]
async fn a_task_queued_after_its_pass_completed_in_the_same_transaction_begins_the_next() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = completed_root(db).await;
    let mut tx = db.begin().await.expect("begins");
    let task = queue::enqueue(&mut tx, root, ids[0], "rdap_analyzer")
        .await
        .expect("queues")
        .expect("a task");
    sqlx::query("UPDATE queue.tasks SET state = 'cancelled' WHERE id = $1")
        .bind(task.0)
        .execute(tx.conn())
        .await
        .expect("cancels");
    assert_eq!(
        queue::check_completion(&mut tx, root)
            .await
            .expect("completes"),
        Some(2)
    );
    queue::enqueue(&mut tx, root, ids[1], "rdap_analyzer")
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    assert_eq!(passes(db, root).await, (3, 2));
}

/// A8 in a savepoint: a pass begun in a savepoint rolled back is begun again by the transaction's
/// next task.
#[tokio::test]
async fn a_pass_begun_in_a_savepoint_rolled_back_is_begun_again() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = completed_root(db).await;
    let mut tx = db.begin().await.expect("begins");
    {
        let mut savepoint = tx.savepoint().await.expect("a savepoint");
        queue::enqueue(&mut savepoint, root, ids[0], "rdap_analyzer")
            .await
            .expect("queues");
        savepoint.rollback().await.expect("rolls back");
    }
    queue::enqueue(&mut tx, root, ids[1], "rdap_analyzer")
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    assert_eq!(passes(db, root).await, (2, 1));
}

/// A7: with nothing queued, delayed or running, the wake's update finds no task, even one held back
/// for the others whose wait hasn't ended, once it isn't delayed any more.
#[tokio::test]
async fn with_nothing_active_the_wake_would_change_nothing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = completed_root(db).await;
    let mut tx = db.begin().await.expect("begins");
    let task = queue::enqueue(&mut tx, root, ids[0], "rdap_analyzer")
        .await
        .expect("queues")
        .expect("a task");
    tx.commit().await.expect("commits");
    // held back for the others once, then cancelled with its wait still to run
    sqlx::query(
        "UPDATE queue.tasks SET state = 'cancelled', run_after = now() + interval '1 hour',
                held_back_by = 'others' WHERE id = $1",
    )
    .bind(task.0)
    .execute(db.pool())
    .await
    .expect("holds and cancels");
    let wake = "UPDATE queue.tasks SET run_after = now()
         WHERE root_id = $1 AND state = 'delayed' AND run_after > now()
           AND held_back_by = $2
           AND NOT EXISTS (
               SELECT 1 FROM queue.tasks other
               WHERE other.root_id = $1 AND other.state IN ('queued', 'delayed', 'running')
                 AND other.held_back_by IS NULL)";
    let mut tx = db.begin().await.expect("begins");
    let woken = sqlx::query(wake)
        .bind(root)
        .bind("others")
        .execute(tx.conn())
        .await
        .expect("wakes")
        .rows_affected();
    assert_eq!(woken, 0);
    assert_eq!(
        queue::check_completion(&mut tx, root)
            .await
            .expect("checks"),
        Some(2)
    );
    tx.commit().await.expect("commits");
}

/// A6's other side: a landing that adds a file whose bytes have a type kept already reads the kept
/// type for it, so the file needs no type step of its own and shows file_type's result.
#[tokio::test]
async fn a_file_a_landing_adds_takes_the_type_kept_for_its_bytes() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let sha256 = "c1".repeat(32);
    let facts = ace_results::types::file_type::TypeFacts {
        description: "PDF document, version 1.4".to_owned(),
        mime: "application/pdf".to_owned(),
        has_pdf_marker: true,
        ..Default::default()
    };
    let mut tx = db.begin().await.expect("begins");
    ace_core::type_step::store_facts(&mut tx, &sha256, &facts)
        .await
        .expect("keeps the type");
    tx.commit().await.expect("commits");
    let (root, _) = root_with(db, "ends", &[(ObservableKind::Fqdn, "a.example.com")]).await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let task = rdap.claim().await.expect("claims").expect("the rdap task");

    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result(
            &mut tx,
            &rdap,
            &task,
            &result(json!({
                "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
                "files": [{"path": "doc.pdf", "sha256": sha256, "size": 10}],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let modules: Vec<String> =
        sqlx::query_scalar("SELECT module FROM queue.tasks WHERE root_id = $1 ORDER BY module")
            .bind(root)
            .fetch_all(db.pool())
            .await
            .expect("reads");
    assert!(
        !modules.iter().any(|m| m == "file_type"),
        "no type step for the file: {modules:?}"
    );
    let typed: bool = sqlx::query_scalar(
        "SELECT type_result FROM analysis.observables WHERE root_id = $1 AND value = $2",
    )
    .bind(root)
    .bind(&sha256)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert!(
        typed,
        "the file shows file_type's result from the kept type"
    );
}

/// Whether a session in this test's database waits for a lock another holds.
async fn waits_for_a_lock(db: &Db) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
                        WHERE NOT l.granted AND a.datname = current_database())",
    )
    .fetch_one(db.pool())
    .await
    .expect("reads pg_locks")
}

async fn hooks_due(db: &Db, root: Uuid) -> bool {
    sqlx::query_scalar("SELECT hooks_due FROM analysis.roots WHERE id = $1")
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("reads")
}

/// A5's skip with the marks changed while the lock waits: the root's hooks are marked due, a
/// transaction locks the root and clears the marks as the hooks task does (`run_hooks_in`), and
/// `lock`, run meanwhile, waits for it. Once that commits, `lock` must see the marks cleared and
/// mark the hooks due again, or the root's next pass ends without its hooks. It holds because the
/// lock statement reads the marks from the row it locked, which Postgres reads again after the wait.
async fn marks_cleared_while_the_lock_waits<F>(db: &Db, root: Uuid, lock: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    sqlx::query("UPDATE analysis.roots SET hooks_due = true WHERE id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("marks the hooks due");
    let mut holder = db.begin().await.expect("begins");
    sqlx::query("SELECT pass FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .execute(holder.conn())
        .await
        .expect("locks the root");
    sqlx::query(
        "UPDATE analysis.roots SET hooks_due = false, svs_gate_extra_seconds = NULL WHERE id = $1",
    )
    .bind(root)
    .execute(holder.conn())
    .await
    .expect("clears the marks");
    let waiting = tokio::spawn(lock);
    let started = std::time::Instant::now();
    while !waits_for_a_lock(db).await {
        assert!(
            !waiting.is_finished(),
            "it ended without waiting for the lock"
        );
        // hang guard: the lock statement is the first the spawned transaction sends; this only
        // stops one that never reaches it hanging the run
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "it never waited for the root's lock"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    holder.commit().await.expect("commits");
    // hang guard: it goes on once the holder commits; this only stops a lost wake hanging the run
    tokio::time::timeout(Duration::from_secs(60), waiting)
        .await
        .expect("it ends once the lock is let go")
        .expect("it doesn't panic");
    assert!(hooks_due(db, root).await, "the hooks are marked due again");
}

/// A5 for a plain lock (`lock_root`): a mode set while the hooks task clears the marks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mode_set_while_the_hooks_clear_their_marks_marks_them_again() {
    let test_db = TestDb::new().await;
    let db = test_db.db().clone();
    let (root, _) = root_with(&db, "ends", &[(ObservableKind::Fqdn, "a.example.com")]).await;
    let setter = db.clone();
    marks_cleared_while_the_lock_waits(&db, root, async move {
        let mut tx = setter.begin().await.expect("begins");
        orchestrator()
            .set_mode(&mut tx, root, "ends")
            .await
            .expect("sets the mode");
        tx.commit().await.expect("commits");
    })
    .await;
}

/// The same for a task's end (`lock_root_for`): a result that lands on a root with tasks again
/// while the hooks task clears the marks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_landing_while_the_hooks_clear_their_marks_marks_them_again() {
    let test_db = TestDb::new().await;
    let db = test_db.db().clone();
    let orchestrator = orchestrator();
    let (root, tasks) = started(&test_db, &orchestrator).await;
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let lander = db.clone();
    let task = tasks[0].clone();
    marks_cleared_while_the_lock_waits(&db, root, async move {
        let mut tx = lander.begin().await.expect("begins");
        orchestrator
            .land_result(
                &mut tx,
                &rdap,
                &task,
                &result(json!({
                    "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
                })),
            )
            .await
            .expect("lands");
        tx.commit().await.expect("commits");
    })
    .await;
}
