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
use crate::common::{result, root_with, sessions_waiting, worker};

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
        .position(|s| s.contains("FROM analysis.roots") && s.ends_with("FOR NO KEY UPDATE"))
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
    let envelope = result(json!({
        "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
    }));
    let prepared = orchestrator
        .prepare_landing(
            &mut tx,
            &tasks[0],
            &envelope,
            &std::collections::BTreeMap::new(),
            false,
            Ending::DoneNotKept,
        )
        .await
        .expect("prepares");
    let mut locked = queue::lock_task_end(&mut tx, tasks[0].root, tasks[0].id)
        .await
        .expect("locks");
    orchestrator
        .land_ending(&mut locked, &rdap, &tasks[0], &envelope, prepared)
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
    // the reads: the statement that writes what the landing adds names those tables too
    let reading = |tables: &[&str]| -> Vec<&String> {
        sent.iter()
            .filter(|s| !s.contains("INSERT INTO") && tables.iter().any(|t| s.contains(t)))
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
/// `INSERT INTO queue.tasks` a task. With C3, what it adds is one statement too, so nothing under
/// the lock grows with the landing: 3 FQDNs and 12 send the same statements.
#[tokio::test(flavor = "current_thread")]
async fn a_landing_queues_its_tasks_in_one_statement() {
    let inserts = |sent: &[String]| {
        sent.iter()
            .filter(|s| s.starts_with("INSERT INTO queue.tasks"))
            .count()
    };
    let few = landing_that_queues(3, None).await;
    let many = landing_that_queues(12, None).await;
    assert_eq!(inserts(&few), 1, "{few:#?}");
    assert_eq!(inserts(&many), 1, "{many:#?}");
    assert_eq!(few, many);
}

/// C3: a landing writes the observables it adds, their relationships, their directives' sources and
/// its additions in one statement, and an observable it lists again in a statement of its own, so
/// that one adds 4 observables, `c` twice, in 2. `de0c77b6` sent 11 for them: an upsert and an
/// addition each, `c`'s relationship and its directive's source the first time, and its
/// directive's source again the second, which named it too.
#[tokio::test(flavor = "current_thread")]
async fn a_landing_writes_what_it_adds_in_a_statement() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    // the analysis cache off, so nothing is looked up for what it queues
    let orchestrator = orchestrator().with_cache(ace_core::cache::CacheSettings {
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
                    {"type": "fqdn", "value": "c.example.com", "directives": ["render"],
                     "relationships": [{"type": "related_to",
                                        "target": {"type": "fqdn", "value": "d.example.com"}}]},
                    {"type": "fqdn", "value": "d.example.com"},
                    {"type": "ipv4", "value": "192.0.2.7"},
                    {"type": "fqdn", "value": "c.example.com", "tags": ["again"],
                     "directives": ["render"]},
                ],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let sent = under_the_lock(&logs.text());
    drop(logs);
    let expected = [
        "WITH ended AS ( UPDATE queue.tasks",
        "SELECT depth FROM analysis.observables",
        "WITH given AS (",
        "WITH given AS (",
        "UPDATE analysis.roots SET observables_added = observables_add",
        "SELECT 1 AS \"part!\"",
        "INSERT INTO queue.tasks",
        "UPDATE analysis.roots SET pass =",
        "WITH woken AS ( UPDATE queue.tasks SET run_after = now() WHER",
    ];
    assert!(sent_as(&sent, &expected), "{sent:#?}");
    assert_eq!(
        landed.queued.len(),
        2,
        "an rdap task on each FQDN, none on a reserved IP: {sent:#?}"
    );
    // what it wrote: the four observables' rows once each, c merged, and its additions in order
    let rows: Vec<(String, Vec<String>, i64)> = sqlx::query_as(
        "SELECT o.value, o.tags, o.changes FROM analysis.result_additions a
           JOIN analysis.observables o ON o.root_id = a.root_id AND o.id = a.observable_id
         WHERE a.root_id = $1 ORDER BY a.id",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let c = ("c.example.com".to_owned(), vec!["again".to_owned()], 2);
    assert_eq!(
        rows,
        [
            c.clone(),
            ("d.example.com".to_owned(), Vec::new(), 0),
            ("192.0.2.7".to_owned(), Vec::new(), 0),
            c,
        ]
    );
}

/// Each detection an added observable or file carries lands on that observable, beside the result's
/// own on the observable it analyzed. The landing writes the additions in one statement and pairs
/// each with its detections after it, so the order there decides which observable a detection is
/// on: here a file's detection paired with a plain observable, or one dropped off the end, fails.
#[tokio::test(flavor = "current_thread")]
async fn each_detection_an_added_observable_or_file_carries_lands_on_it() {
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
    let first = "e1".repeat(32);
    let second = "e2".repeat(32);

    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result(
            &mut tx,
            &rdap,
            &tasks[0],
            &result(json!({
                "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
                "detections": [{"description": "on the analyzed"}],
                "observables": [
                    {"type": "fqdn", "value": "c.example.com",
                     "detections": [{"description": "on c"}]},
                    {"type": "ipv4", "value": "192.0.2.7"},
                    {"type": "fqdn", "value": "d.example.com",
                     "detections": [{"description": "on d"}, {"description": "on d again"}]},
                ],
                "files": [
                    {"path": "first.bin", "sha256": first, "size": 10,
                     "detections": [{"description": "on the first file"}]},
                    {"path": "second.bin", "sha256": second, "size": 10,
                     "detections": [{"description": "on the second file"}]},
                ],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let landed: Vec<(String, String)> = sqlx::query_as(
        "SELECT d.description, o.value FROM analysis.detections d
           JOIN analysis.observables o ON o.root_id = d.root_id AND o.id = d.observable_id
         WHERE d.root_id = $1 ORDER BY d.description",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let on = |description: &str, value: &str| (description.to_owned(), value.to_owned());
    assert_eq!(
        landed,
        [
            on("on c", "c.example.com"),
            on("on d", "d.example.com"),
            on("on d again", "d.example.com"),
            on("on the analyzed", "a.example.com"),
            on("on the first file", &first),
            on("on the second file", &second),
        ]
    );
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
    let envelope = result(json!({
        "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
    }));
    let prepared = orchestrator
        .prepare_landing(
            &mut tx,
            &tasks[0],
            &envelope,
            &std::collections::BTreeMap::new(),
            false,
            Ending::Incomplete,
        )
        .await
        .expect("prepares");
    let mut locked = queue::lock_task_end(&mut tx, tasks[0].root, tasks[0].id)
        .await
        .expect("locks");
    orchestrator
        .land_ending(&mut locked, &rdap, &tasks[0], &envelope, prepared)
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
    let envelope = result(json!({
        "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
        "observables": [{"type": "fqdn", "value": "c.example.com"}],
    }));
    let prepared = orchestrator
        .prepare_landing(
            &mut tx,
            &tasks[0],
            &envelope,
            &std::collections::BTreeMap::new(),
            false,
            Ending::Incomplete,
        )
        .await
        .expect("prepares");
    let mut locked = queue::lock_task_end(&mut tx, tasks[0].root, tasks[0].id)
        .await
        .expect("locks");
    let lost = orchestrator
        .land_ending(&mut locked, &rdap, &tasks[0], &envelope, prepared)
        .await;
    drop(locked);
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
        let mut locked = queue::lock_task_end(&mut tx, root, apart.id)
            .await
            .expect("locks");
        let finished = rdap
            .finish_ended(&mut locked, apart.id, queue::TaskState::Done, None)
            .await
            .expect("ends");
        tree::store_result(
            locked.tx(),
            root,
            finished.observable,
            &finished.module,
            &envelope,
            None,
        )
        .await
        .expect("stores");
        drop(locked);
        let ended_apart = ended_rows(tx, apart).await;

        let mut tx = running_again(db, &rdap, together).await;
        let mut locked = queue::lock_task_end(&mut tx, root, together.id)
            .await
            .expect("locks the root");
        let columns = tree::ResultColumns::of(&envelope, None).expect("encodes");
        rdap.finish_storing(&mut locked, together.id, false, &columns)
            .await
            .expect("ends and stores");
        drop(locked);
        let ended_together = ended_rows(tx, together).await;

        assert_eq!(ended_apart, ended_together, "run {run}");
        assert_eq!(
            ended_together["task"]["runs"],
            json!(if run == 1 { 2 } else { 1 }),
            "run {run}: {ended_together}"
        );
    }
}

/// `de0c77b6`'s check of an addition a replaced result already has (`tree::has_addition`).
const HAS_ADDITION: &str = "SELECT EXISTS (SELECT 1 FROM analysis.result_additions
     WHERE result_id = $1 AND observable_id = $2 AND path IS NOT DISTINCT FROM $3)";

/// What `de0c77b6`'s landing (`apply_stored`) sent for each observable and file a result adds, one
/// addition at a time: its upsert with its relationships, its directives' sources, a file's path,
/// and its addition unless a replaced result has it.
async fn added_apart(
    tx: &mut Tx<'_>,
    root: Uuid,
    (result, replaced): (tree::ResultId, bool),
    depth: i32,
    from: tree::DirectivesFrom<'_>,
    additions: &[tree::ResultAddition<'_>],
) -> Vec<tree::Upserted> {
    let mut upserted = Vec::new();
    for addition in additions {
        let observable = addition.observable;
        let up = tree::upsert_observable_at(tx, root, observable, depth)
            .await
            .expect("upserts");
        tree::record_directive_sources(tx, root, up.id, &observable.directives, from)
            .await
            .expect("records the sources");
        let path = addition.file.map(|file| file.path);
        if let Some(file) = addition.file {
            tree::add_file_at(tx, root, up.id, file.path, file.yara_meta, file.role, depth)
                .await
                .expect("adds the path");
        }
        let has: bool = sqlx::query_scalar(HAS_ADDITION)
            .bind(result.0)
            .bind(up.id.0)
            .bind(path)
            .fetch_one(tx.conn())
            .await
            .expect("reads");
        if !replaced || !has {
            tree::add_result_addition(tx, root, result, up.id, path)
                .await
                .expect("adds");
        }
        upserted.push(up);
    }
    upserted
}

/// Everything in the root that a result's additions write, as JSON without the ids and times that
/// differ between twin roots: the observables and the additions in id order, each observable named
/// by its value, so the order the ids were taken in is compared too.
async fn additions_rows(db: &Db, root: Uuid) -> serde_json::Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object(
             'observables', (SELECT jsonb_agg(to_jsonb(o) - 'id' - 'root_id' - 'created_at'
                                 ORDER BY o.id)
                             FROM analysis.observables o WHERE o.root_id = $1),
             'relationships', (SELECT jsonb_agg(jsonb_build_object('of', o.value,
                                   'row', to_jsonb(r) - 'root_id' - 'observable_id')
                                   ORDER BY o.value, r.kind, r.target_type, r.target_value)
                               FROM analysis.relationships r
                               JOIN analysis.observables o ON o.id = r.observable_id
                               WHERE r.root_id = $1),
             'directive_sources', (SELECT jsonb_agg(jsonb_build_object('of', o.value,
                                       'row', to_jsonb(d) - 'root_id' - 'observable_id'
                                           - 'created_at')
                                       ORDER BY o.value, d.directive, d.source, d.added_by)
                                   FROM analysis.directive_sources d
                                   JOIN analysis.observables o ON o.id = d.observable_id
                                   WHERE d.root_id = $1),
             'files', (SELECT jsonb_agg(jsonb_build_object('of', o.value,
                           'row', to_jsonb(f) - 'root_id' - 'observable_id' - 'created_at')
                           ORDER BY o.value, f.path)
                       FROM analysis.files f JOIN analysis.observables o ON o.id = f.observable_id
                       WHERE f.root_id = $1),
             'additions', (SELECT jsonb_agg(jsonb_build_object('of', o.value, 'by', r.module,
                               'row', to_jsonb(a) - 'id' - 'root_id' - 'result_id'
                                   - 'observable_id')
                               ORDER BY a.id)
                           FROM analysis.result_additions a
                           JOIN analysis.observables o ON o.id = a.observable_id
                           JOIN analysis.results r ON r.id = a.result_id
                           WHERE a.root_id = $1))",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("reads the rows")
}

/// C3's copies, compared live: a result's additions written by `tree::add_from_result` in one
/// statement leave the rows `de0c77b6` left writing them one at a time (`added_apart`), whatever a
/// later migration adds to the tables: new observables and observables already in the root, every
/// column the upsert merges, relationships new and held, directives' sources new and held, files at
/// new paths, at a path the root has and twice at two paths, an observable listed twice, and the
/// same result replaced with more, among them a new observable listed twice and a file's observable
/// both plain and at a path, whose additions are kept once each. Each upsert's id and
/// whether it inserted are compared too.
#[tokio::test(flavor = "current_thread")]
async fn a_results_additions_in_one_statement_write_what_they_wrote_apart() {
    use ace_results::{FileRole, NewObservable, ObservableRef, Relationship, RelationshipKind};
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let time = |at: &str| {
        Some(
            chrono::DateTime::parse_from_rfc3339(at)
                .expect("a time")
                .to_utc(),
        )
    };
    let other_sha = "aa".repeat(32);

    // what each twin root holds before: an FQDN with a time, tags, a redirection, a relationship and
    // a directive's source, and the email at its path, at depth 0
    let mut held = NewObservable::new(ObservableKind::Fqdn, "held.example.com");
    held.time = time("2026-01-01T00:00:00.5Z");
    held.tags = vec!["held".to_owned()];
    held.directives = vec!["render".to_owned()];
    held.redirection = Some(ObservableRef::new(ObservableKind::File, EMAIL_SHA256));
    held.relationships = vec![Relationship::new(
        RelationshipKind::RelatedTo,
        ObservableRef::new(ObservableKind::Fqdn, "x.example.com"),
    )];
    let email = NewObservable::new(ObservableKind::File, EMAIL_SHA256);
    let mut twins = Vec::new();
    for _ in 0..2 {
        let (root, ids) = root_with(db, "ends", &[(ObservableKind::Fqdn, "a.example.com")]).await;
        let mut tx = db.begin().await.expect("begins");
        let held = tree::upsert_observable(&mut tx, root, &held)
            .await
            .expect("adds");
        tree::record_directive_sources(
            &mut tx,
            root,
            held.id,
            &["render".to_owned()],
            tree::DirectivesFrom::module("rdap_analyzer"),
        )
        .await
        .expect("records");
        let email = tree::upsert_observable(&mut tx, root, &email)
            .await
            .expect("adds");
        tree::add_file(
            &mut tx,
            root,
            email.id,
            "mail.eml",
            &["type=email".to_owned()],
        )
        .await
        .expect("adds the path");
        let envelope = result(json!({
            "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
        }));
        let (result, _) =
            tree::store_result(&mut tx, root, ids[0], "rdap_analyzer", &envelope, None)
                .await
                .expect("stores");
        tx.commit().await.expect("commits");
        twins.push((root, result));
    }

    // what the result adds
    let mut new = NewObservable::new(ObservableKind::Fqdn, "new.example.com");
    new.time = time("2026-02-03T04:05:06.1234567Z");
    new.tags = vec!["b".to_owned(), "a".to_owned(), "b".to_owned()];
    new.directives = vec!["render".to_owned(), "sandbox".to_owned()];
    new.exclude_modules = vec!["yara_scanner_v3_4".to_owned()];
    new.limit_modules = vec!["rdap_analyzer".to_owned()];
    new.display_type = Some("domain".to_owned());
    new.redirection = Some(ObservableRef::new(ObservableKind::Fqdn, "held.example.com"));
    new.relationships = vec![
        Relationship::new(
            RelationshipKind::RelatedTo,
            ObservableRef::new(ObservableKind::Fqdn, "held.example.com"),
        ),
        Relationship::new(
            RelationshipKind::RelatedTo,
            ObservableRef::new(ObservableKind::Fqdn, "held.example.com"),
        ),
    ];
    let mut held_again = held.clone();
    held_again.time = time("2026-03-01T00:00:00Z");
    held_again.tags = vec!["more".to_owned(), "held".to_owned()];
    held_again.directives = vec!["render".to_owned(), "crawl".to_owned()];
    held_again.display_type = Some("held".to_owned());
    held_again.redirection = Some(ObservableRef::new(
        ObservableKind::EmailAddress,
        "a@example.com",
    ));
    held_again.limit_modules = vec!["rdap_analyzer".to_owned()];
    let ip = NewObservable::new(ObservableKind::Ipv4, "192.0.2.9");
    let mut other = NewObservable::new(ObservableKind::File, other_sha.clone());
    other.tags = vec!["extracted".to_owned()];
    other.relationships = vec![Relationship::new(
        RelationshipKind::ExtractedFrom,
        ObservableRef::new(ObservableKind::File, EMAIL_SHA256),
    )];
    let mut email_again = email.clone();
    email_again.tags = vec!["mail".to_owned()];
    let mut new_again = NewObservable::new(ObservableKind::Fqdn, "new.example.com");
    new_again.tags = vec!["c".to_owned()];
    new_again.time = time("2020-01-01T00:00:00Z");
    let later = NewObservable::new(ObservableKind::Fqdn, "later.example.com");
    let mut fresh = NewObservable::new(ObservableKind::Fqdn, "fresh.example.com");
    fresh.directives = vec!["crawl".to_owned()];
    let bytes = NewObservable::new(ObservableKind::File, "bb".repeat(32));
    let meta = ["kind=inner".to_owned()];
    let file = |path, role| {
        Some(tree::AddedFile {
            path,
            yara_meta: &meta,
            role,
        })
    };
    let first: Vec<tree::ResultAddition> = vec![
        tree::ResultAddition {
            observable: &new,
            file: None,
        },
        tree::ResultAddition {
            observable: &held_again,
            file: None,
        },
        tree::ResultAddition {
            observable: &ip,
            file: None,
        },
        tree::ResultAddition {
            observable: &new_again,
            file: None,
        },
        tree::ResultAddition {
            observable: &other,
            file: file("x/one.pdf", Some(FileRole::DOCUMENT_PDF)),
        },
        tree::ResultAddition {
            observable: &email_again,
            file: file("mail.eml", Some(FileRole::EMAIL)),
        },
        tree::ResultAddition {
            observable: &other,
            file: file("x/two.pdf", None),
        },
    ];
    // the rerun adds an observable the first run didn't, and lists it twice, so its second
    // statement must see the addition its first wrote; and a file's observable both plain and at a
    // path, which are two additions
    let mut second = first.clone();
    second.insert(
        3,
        tree::ResultAddition {
            observable: &later,
            file: None,
        },
    );
    second.insert(
        1,
        tree::ResultAddition {
            observable: &fresh,
            file: None,
        },
    );
    second.extend([
        tree::ResultAddition {
            observable: &bytes,
            file: None,
        },
        tree::ResultAddition {
            observable: &fresh,
            file: None,
        },
        tree::ResultAddition {
            observable: &bytes,
            file: file("y/three.bin", None),
        },
    ]);

    let from = tree::DirectivesFrom::module("rdap_analyzer");
    let ((apart_root, apart_result), (together_root, together_result)) = (twins[0], twins[1]);
    for (run, (additions, replaced)) in [(&first, false), (&second, true)].into_iter().enumerate() {
        let mut tx = db.begin().await.expect("begins");
        let apart = added_apart(
            &mut tx,
            apart_root,
            (apart_result, replaced),
            2,
            from,
            additions,
        )
        .await;
        tx.commit().await.expect("commits");
        let mut tx = db.begin().await.expect("begins");
        let together = tree::add_from_result(
            &mut tx,
            together_root,
            together_result,
            replaced,
            2,
            from,
            additions,
        )
        .await
        .expect("adds");
        tx.commit().await.expect("commits");

        // the same observable for each, in the order given, and the same inserts
        let named = async |root: Uuid, upserted: &[tree::Upserted]| -> Vec<(String, bool)> {
            let mut named = Vec::new();
            for up in upserted {
                let value: String = sqlx::query_scalar(
                    "SELECT value FROM analysis.observables WHERE root_id = $1 AND id = $2",
                )
                .bind(root)
                .bind(up.id.0)
                .fetch_one(db.pool())
                .await
                .expect("reads");
                named.push((value, up.inserted));
            }
            named
        };
        assert_eq!(
            named(apart_root, &apart).await,
            named(together_root, &together).await,
            "run {run}"
        );
        let (apart, together) = (
            additions_rows(db, apart_root).await,
            additions_rows(db, together_root).await,
        );
        assert_eq!(apart, together, "run {run}");
        // what the comparison covers: the second run kept each addition once, the first run's
        // and its own, and the listed twice took two statements, each seeing the last
        let additions = together["additions"].as_array().expect("additions").len();
        assert_eq!(
            additions,
            if run == 0 { 7 } else { 11 },
            "run {run}: {together:#}"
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
    let envelope = result(json!({
        "analysis_type": "qr_code_analysis", "schema_version": 1,
        "details": {"extracted_text": "kept", "inverted": false},
    }));
    let prepared = orchestrator
        .prepare_landing(
            &mut tx,
            &task,
            &envelope,
            &std::collections::BTreeMap::from([("library:stub".to_owned(), "1.0".to_owned())]),
            false,
            Ending::Done,
        )
        .await
        .expect("prepares");
    let mut locked = queue::lock_task_end(&mut tx, task.root, task.id)
        .await
        .expect("locks");
    orchestrator
        .land_ending(&mut locked, &pool, &task, &envelope, prepared)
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
            &[
                "SELECT CASE WHEN active.generation_id IS NOT NULL THEN EXISTS ( SELECT 1 FROM nrd.generation_domains"
            ]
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
        !under.iter().any(|s| {
            s.contains("nrd.domains")
                || s.contains("nrd.generation_domains")
                || s.contains("nrd.state")
        }),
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
    let mut locked = queue::lock_root(&mut tx, root).await.expect("locks");
    queue::begin_pass(locked.tx(), root)
        .await
        .expect("begins the pass");
    queue::check_completion(&mut locked)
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
    let mut locked = queue::lock_root(&mut tx, root).await.expect("locks");
    assert_eq!(
        queue::check_completion(&mut locked)
            .await
            .expect("completes"),
        Some(2)
    );
    queue::enqueue(locked.tx(), root, ids[1], "rdap_analyzer")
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
    let mut locked = queue::lock_root(&mut tx, root).await.expect("locks");
    assert_eq!(
        queue::check_completion(&mut locked).await.expect("checks"),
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
    while sessions_waiting(db).await == 0 {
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

/// Issue #59: `queue::lock_root`, `orchestrator::lock_root` (`set_mode`), and
/// `orchestrator::lock_root_for` (`land_result`) lock `analysis.roots` with `FOR NO KEY UPDATE`,
/// which does not conflict with the `FOR KEY SHARE` lock taken by inserts into tables referencing
/// `analysis.roots`. Two transactions that each insert a child row and then take any of those
/// locks commit with zero deadlocks, while `queue::lock_root` still serializes a second
/// `queue::lock_root` and makes `cleanup::delete_batch` (`FOR UPDATE SKIP LOCKED`) skip the root.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn root_locks_do_not_conflict_with_child_foreign_keys_and_still_serialize() {
    use crate::common::until_sessions_wait;

    async fn deadlocks_counted(db: &Db) -> i64 {
        sqlx::query("SELECT pg_stat_force_next_flush()")
            .execute(db.pool())
            .await
            .expect("flushes pg stats");
        sqlx::query_scalar(
            "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
        )
        .fetch_one(db.pool())
        .await
        .expect("reads deadlocks")
    }

    async fn hold_root_for_update(db: &Db, root: Uuid) -> ace_core::db::Tx<'static> {
        let mut holder = db.begin().await.expect("begins holder");
        sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR UPDATE")
            .bind(root)
            .execute(holder.conn())
            .await
            .expect("holds root FOR UPDATE");
        holder
    }

    async fn insert_child_observable(tx: &mut ace_core::db::Tx<'_>, root: Uuid, value: &str) {
        sqlx::query(
            "INSERT INTO analysis.observables (root_id, type, value) VALUES ($1, 'fqdn', $2)",
        )
        .bind(root)
        .bind(value)
        .execute(tx.conn())
        .await
        .expect("inserts child row");
    }

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let deadlocks = deadlocks_counted(db).await;

    // 1. Two transactions insert a child row (taking `FOR KEY SHARE`) then call `queue::lock_root`.
    let (root_q, _) = root_with(db, "analysis", &[]).await;
    let holder = hold_root_for_update(db, root_q).await;
    let t1 = {
        let db = db.clone();
        tokio::spawn(async move {
            let mut tx = db.begin().await.map_err(|e| format!("{e:#}"))?;
            insert_child_observable(&mut tx, root_q, "q1.example.com").await;
            ace_core::queue::lock_root(&mut tx, root_q)
                .await
                .map_err(|e| format!("{e:#}"))?;
            tx.commit().await.map_err(|e| format!("{e:#}"))
        })
    };
    until_sessions_wait(db, 1, "first queue::lock_root tx").await;
    let t2 = {
        let db = db.clone();
        tokio::spawn(async move {
            let mut tx = db.begin().await.map_err(|e| format!("{e:#}"))?;
            insert_child_observable(&mut tx, root_q, "q2.example.com").await;
            ace_core::queue::lock_root(&mut tx, root_q)
                .await
                .map_err(|e| format!("{e:#}"))?;
            tx.commit().await.map_err(|e| format!("{e:#}"))
        })
    };
    until_sessions_wait(db, 2, "second queue::lock_root tx").await;
    holder.rollback().await.expect("releases holder");
    // hang guard: both transactions finish once the holder rolls back, or Postgres aborts one
    let (r1, r2) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(t1, t2) })
        .await
        .expect("both queue::lock_root txs finish");
    assert_eq!(r1.expect("t1 join"), Ok(()));
    assert_eq!(r2.expect("t2 join"), Ok(()));

    // 2. Two transactions insert a child row then call `orchestrator.land_result` (`lock_root_for`).
    //    Run before `set_mode` so `started` claims only this root's two `rdap_analyzer` tasks.
    let orch = orchestrator();
    let (root_l, tasks) = started(&test_db, &orch).await;
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let holder = hold_root_for_update(db, root_l).await;
    let l1 = {
        let db = db.clone();
        let rdap = rdap.clone();
        let task = tasks[0].clone();
        tokio::spawn(async move {
            let mut tx = db.begin().await.map_err(|e| format!("{e:#}"))?;
            insert_child_observable(&mut tx, root_l, "l1.example.com").await;
            orchestrator()
                .land_result(
                    &mut tx,
                    &rdap,
                    &task,
                    &result(json!({
                        "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
                    })),
                )
                .await
                .map_err(|e| format!("{e:#}"))?;
            tx.commit().await.map_err(|e| format!("{e:#}"))
        })
    };
    until_sessions_wait(db, 1, "first land_result tx").await;
    let l2 = {
        let db = db.clone();
        let rdap = rdap.clone();
        let task = tasks[1].clone();
        tokio::spawn(async move {
            let mut tx = db.begin().await.map_err(|e| format!("{e:#}"))?;
            insert_child_observable(&mut tx, root_l, "l2.example.com").await;
            orchestrator()
                .land_result(
                    &mut tx,
                    &rdap,
                    &task,
                    &result(json!({
                        "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
                    })),
                )
                .await
                .map_err(|e| format!("{e:#}"))?;
            tx.commit().await.map_err(|e| format!("{e:#}"))
        })
    };
    until_sessions_wait(db, 2, "second land_result tx").await;
    holder.rollback().await.expect("releases holder");
    // hang guard: both land_result transactions finish once the holder rolls back
    let (r1, r2) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(l1, l2) })
        .await
        .expect("both land_result txs finish");
    assert_eq!(r1.expect("l1 join"), Ok(()));
    assert_eq!(r2.expect("l2 join"), Ok(()));

    // 3. Two transactions insert a child row then call `orchestrator.set_mode` (`lock_root`).
    let (root_m, _) = root_with(db, "ends", &[(ObservableKind::Fqdn, "m0.example.com")]).await;
    let holder = hold_root_for_update(db, root_m).await;
    let m1 = {
        let db = db.clone();
        tokio::spawn(async move {
            let mut tx = db.begin().await.map_err(|e| format!("{e:#}"))?;
            insert_child_observable(&mut tx, root_m, "m1.example.com").await;
            orchestrator()
                .set_mode(&mut tx, root_m, "ends")
                .await
                .map_err(|e| format!("{e:#}"))?;
            tx.commit().await.map_err(|e| format!("{e:#}"))
        })
    };
    until_sessions_wait(db, 1, "first set_mode tx").await;
    let m2 = {
        let db = db.clone();
        tokio::spawn(async move {
            let mut tx = db.begin().await.map_err(|e| format!("{e:#}"))?;
            insert_child_observable(&mut tx, root_m, "m2.example.com").await;
            orchestrator()
                .set_mode(&mut tx, root_m, "ends")
                .await
                .map_err(|e| format!("{e:#}"))?;
            tx.commit().await.map_err(|e| format!("{e:#}"))
        })
    };
    until_sessions_wait(db, 2, "second set_mode tx").await;
    holder.rollback().await.expect("releases holder");
    // hang guard: both set_mode transactions finish once the holder rolls back
    let (r1, r2) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(m1, m2) })
        .await
        .expect("both set_mode txs finish");
    assert_eq!(r1.expect("m1 join"), Ok(()));
    assert_eq!(r2.expect("m2 join"), Ok(()));

    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "none of the root locks should deadlock with a child row's foreign key"
    );

    // 4. Holding `queue::lock_root` still serializes a second `queue::lock_root` and makes
    //    `cleanup::delete_batch` (`FOR UPDATE SKIP LOCKED`) skip the root, while a concurrent
    //    child-row insert does not wait.
    let (root_s, _) = root_with(db, "analysis", &[]).await;
    sqlx::query(
        "UPDATE analysis.roots
         SET created_at = now() - interval '2 hours',
             pass = 1,
             completed_pass = 1,
             hooks_due = false
         WHERE id = $1",
    )
    .bind(root_s)
    .execute(db.pool())
    .await
    .expect("ages root");

    let mut lock_a = db.begin().await.expect("begins lock_a");
    ace_core::queue::lock_root(&mut lock_a, root_s)
        .await
        .expect("locks root_s");

    // Child-row insert completes without waiting on `FOR NO KEY UPDATE`.
    // hang guard: child FK insert does not conflict with FOR NO KEY UPDATE
    tokio::time::timeout(
        Duration::from_secs(15),
        sqlx::query("INSERT INTO analysis.observables (root_id, type, value) VALUES ($1, 'fqdn', 'concurrent.example.com')")
            .bind(root_s)
            .execute(db.pool()),
    )
    .await
    .expect("child insert did not wait")
    .expect("child insert succeeded");

    // Cleanup (`FOR UPDATE OF r SKIP LOCKED`) skips the root while `FOR NO KEY UPDATE` is held.
    let deleted = ace_core::cleanup::delete_batch(
        db,
        &["analysis".to_owned()],
        Duration::from_secs(60),
        10,
        &[],
    )
    .await
    .expect("cleanup runs");
    assert!(
        !deleted.roots.contains(&root_s),
        "cleanup must skip a root held by queue::lock_root: {deleted:?}"
    );

    // A second `queue::lock_root` still blocks until `lock_a` commits.
    let second = {
        let db = db.clone();
        tokio::spawn(async move {
            let mut tx = db.begin().await.expect("begins lock_b");
            ace_core::queue::lock_root(&mut tx, root_s)
                .await
                .expect("locks root_s second");
            tx.commit().await.expect("commits lock_b");
        })
    };
    until_sessions_wait(db, 1, "second queue::lock_root waiting on first").await;
    lock_a.commit().await.expect("commits lock_a");
    // hang guard: second lock completes once lock_a commits
    tokio::time::timeout(Duration::from_secs(30), second)
        .await
        .expect("second lock finished")
        .expect("second lock did not panic");

    // 5. `svs::attribution::judge` locks `analysis.roots` `FOR NO KEY UPDATE` (not `FOR UPDATE`),
    //    so holding `FOR KEY SHARE` on the root does not block it even when it writes a
    //    maintenance alert and updates `analysis.roots.tags`.
    let (root_svs, _) = root_with(
        db,
        "correlation",
        &[(ObservableKind::Hostname, "svs-lock-host")],
    )
    .await;
    let now = chrono::Utc::now();
    sqlx::query(
        "UPDATE analysis.roots
         SET alerted_at = $2, event_time = $2, event_time_source = 'event'
         WHERE id = $1",
    )
    .bind(root_svs)
    .bind(now)
    .execute(db.pool())
    .await
    .expect("marks root alerted");
    sqlx::query(
        "INSERT INTO analysis.detections (root_id, observable_id, description)
         VALUES ($1, NULL, 'lock test detection')",
    )
    .bind(root_svs)
    .execute(db.pool())
    .await
    .expect("inserts detection");
    sqlx::query(
        "INSERT INTO svs.test_hosts (hostname, platform, created_by)
         VALUES ('svs-lock-host', 'windows', '{\"kind\":\"internal\",\"id\":\"test\"}'::jsonb)",
    )
    .execute(db.pool())
    .await
    .expect("inserts test host");
    sqlx::query(
        "INSERT INTO svs.maintenance_windows (uuid, host, reason, opened_by, opened_at, ends_at)
         VALUES ($1, 'svs-lock-host', 'lock test', '{\"kind\":\"internal\",\"id\":\"test\"}'::jsonb, $2, $3)",
    )
    .bind(Uuid::new_v4())
    .bind(now - chrono::TimeDelta::minutes(1))
    .bind(now + chrono::TimeDelta::minutes(5))
    .execute(db.pool())
    .await
    .expect("opens maintenance window so SVS gate is open");

    let mut ks_hold = db.begin().await.expect("begins key-share hold");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR KEY SHARE")
        .bind(root_svs)
        .execute(ks_hold.conn())
        .await
        .expect("locks root FOR KEY SHARE");

    let mut judge_tx = db.begin().await.expect("begins judge tx");
    // hang guard: `judge` locks `analysis.roots` FOR NO KEY UPDATE, which does not wait on FOR KEY SHARE
    let judged = tokio::time::timeout(
        Duration::from_secs(15),
        ace_core::svs::attribution::judge(
            judge_tx.conn(),
            root_svs,
            &ace_core::svs::attribution::HookConfig::default(),
            now,
        ),
    )
    .await
    .expect("svs::attribution::judge must not wait on FOR KEY SHARE")
    .expect("judge succeeds")
    .expect("SVS gate was open and root was alerted");
    assert!(
        judged
            .tags
            .as_deref()
            .is_some_and(|tags| tags.iter().any(|t| t == "svs:maintenance")),
        "expected svs:maintenance tag after judge: {judged:?}"
    );
    judge_tx.commit().await.expect("commits judge tx");
    ks_hold.rollback().await.expect("releases key-share hold");
}

/// Issue #58: a `LockedRoot` guard taken for root A is rejected by every task-end and write
/// function when called for a task belonging to root B, leaving root B's task and rows untouched.
#[tokio::test(flavor = "current_thread")]
async fn a_mismatched_locked_root_guard_is_rejected_without_writing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let (root_a, tasks_a) = started(&test_db, &orchestrator).await;
    let (root_b, tasks_b) = started(&test_db, &orchestrator).await;
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let task_a = &tasks_a[0];
    let task_b = &tasks_b[0];
    let envelope = result(json!({
        "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
    }));
    let columns = tree::ResultColumns::of(&envelope, None).expect("columns");

    // 1. writes::apply rejects a guard for root A when given a task of root B.
    let cache = tempfile::tempdir().expect("cache dir");
    let store = ace_store::Store::new(
        &ace_store::BucketConfig::from_env().expect("bucket config"),
        ace_store::NodeCache::new(cache.path(), 1 << 20).expect("cache"),
    )
    .await;
    let bucket = ace_core::bucket::Bucket::new(
        db.clone(),
        store,
        ace_core::bucket::BucketSettings::default(),
    );
    let catalog = ace_core::actions::ActionCatalog::new(&[]).expect("empty catalog");
    let stores = ace_core::writes::Stores {
        archive: None,
        bucket: &bucket,
        actions: &catalog,
    };
    let mut tx = db.begin().await.expect("begins");
    let mut locked_a = queue::lock_root(&mut tx, root_a).await.expect("locks a");
    let err = ace_core::writes::apply(&mut locked_a, stores, task_b, &[])
        .await
        .expect_err("writes::apply must reject mismatched root guard");
    assert!(
        err.to_string().contains(&root_a.to_string())
            && err.to_string().contains(&root_b.to_string()),
        "{err:#}"
    );
    drop(locked_a);
    tx.rollback().await.expect("rolls back");

    // 2. land_ending rejects a guard for root A when landing task B.
    let mut tx = db.begin().await.expect("begins");
    let prepared_b = orchestrator
        .prepare_landing(
            &mut tx,
            task_b,
            &envelope,
            &std::collections::BTreeMap::new(),
            false,
            Ending::DoneNotKept,
        )
        .await
        .expect("prepares b");
    let mut locked_a = queue::lock_task_end(&mut tx, root_a, task_a.id)
        .await
        .expect("locks a");
    let err = orchestrator
        .land_ending(&mut locked_a, &rdap, task_b, &envelope, prepared_b)
        .await
        .expect_err("land_ending must reject mismatched root guard");
    assert!(
        err.to_string().contains(&root_a.to_string())
            && err.to_string().contains(&root_b.to_string()),
        "{err:#}"
    );
    drop(locked_a);
    tx.rollback().await.expect("rolls back");

    // 3. land_ending rejects a PreparedLanding prepared for task A when landing task B.
    let mut tx = db.begin().await.expect("begins");
    let prepared_a = orchestrator
        .prepare_landing(
            &mut tx,
            task_a,
            &envelope,
            &std::collections::BTreeMap::new(),
            false,
            Ending::DoneNotKept,
        )
        .await
        .expect("prepares a");
    let mut locked_b = queue::lock_task_end(&mut tx, root_b, task_b.id)
        .await
        .expect("locks b");
    let err = orchestrator
        .land_ending(&mut locked_b, &rdap, task_b, &envelope, prepared_a)
        .await
        .expect_err("land_ending must reject mismatched PreparedLanding");
    assert!(
        err.to_string().contains(&task_a.id.to_string())
            && err.to_string().contains(&task_b.id.to_string()),
        "{err:#}"
    );
    drop(locked_b);
    tx.rollback().await.expect("rolls back");

    // 4. Worker::delay_in, finish_ended, and finish_storing reject a guard for root A on task B.
    let mut tx = db.begin().await.expect("begins");
    let mut locked_a = queue::lock_task_end(&mut tx, root_a, task_a.id)
        .await
        .expect("locks a");
    assert!(matches!(
        rdap.delay_in(&mut locked_a, task_b.id, Duration::from_secs(10), &json!({}))
            .await,
        Err(queue::QueueError::LeaseLost(id)) if id == task_b.id
    ));
    assert!(matches!(
        rdap.finish_ended(&mut locked_a, task_b.id, queue::TaskState::Done, None)
            .await,
        Err(queue::QueueError::LeaseLost(id)) if id == task_b.id
    ));
    assert!(matches!(
        rdap.finish_storing(&mut locked_a, task_b.id, false, &columns)
            .await,
        Err(queue::QueueError::LeaseLost(id)) if id == task_b.id
    ));
    let finished_b = queue::Finished {
        root: root_b,
        module: task_b.module.clone(),
        observable: task_b.observable.id,
    };
    let err = rdap
        .ended_without_result(&mut locked_a, &finished_b)
        .await
        .expect_err("ended_without_result must reject mismatched root guard");
    assert!(
        err.to_string().contains(&root_a.to_string())
            && err.to_string().contains(&root_b.to_string()),
        "{err:#}"
    );
    drop(locked_a);
    tx.rollback().await.expect("rolls back");

    // 5. scans::queue rejects a guard for root A when given a task of root B without inserting.
    let mut tx = db.begin().await.expect("begins");
    let mut locked_a = queue::lock_root(&mut tx, root_a).await.expect("locks a");
    let err = ace_core::scans::queue(
        &mut locked_a,
        task_b.id,
        &ace_sdk::scanners::ScanRequest::new("test-scanner", Duration::from_secs(60)),
    )
    .await
    .expect_err("scans::queue must reject mismatched root guard");
    assert!(
        err.to_string().contains(&root_a.to_string())
            && err.to_string().contains(&task_b.id.to_string()),
        "{err:#}"
    );
    drop(locked_a);
    tx.commit().await.expect("commits");

    // Task B is still running, has no result stored, and no scan was queued.
    let (state, results, scans): (String, i64, i64) = sqlx::query_as(
        "SELECT (SELECT state::text FROM queue.tasks WHERE id = $2),
                (SELECT count(*) FROM analysis.results WHERE root_id = $1),
                (SELECT count(*) FROM queue.scans)",
    )
    .bind(root_b)
    .bind(task_b.id.0)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!((state.as_str(), results, scans), ("running", 0, 0));

    // 6. scans::cancel_for_task with a guard for root A leaves task B's queued scan untouched.
    let mut tx = db.begin().await.expect("begins");
    let mut locked_b = queue::lock_root(&mut tx, root_b).await.expect("locks b");
    let scan_id = ace_core::scans::queue(
        &mut locked_b,
        task_b.id,
        &ace_sdk::scanners::ScanRequest::new("test-scanner", Duration::from_secs(60)),
    )
    .await
    .expect("queues scan for task b");
    drop(locked_b);
    tx.commit().await.expect("commits");

    let mut tx = db.begin().await.expect("begins");
    let mut locked_a = queue::lock_root(&mut tx, root_a).await.expect("locks a");
    ace_core::scans::cancel_for_task(&mut locked_a, task_b.id)
        .await
        .expect("cancel_for_task runs without error");
    drop(locked_a);
    tx.commit().await.expect("commits");

    let (scan_state, cancel_requested): (String, bool) =
        sqlx::query_as("SELECT state::text, cancel_requested FROM queue.scans WHERE id = $1")
            .bind(scan_id)
            .fetch_one(db.pool())
            .await
            .expect("reads scan");
    assert_eq!((scan_state.as_str(), cancel_requested), ("queued", false));
}

/// Issue #58: ending a task under a plain `queue::lock_root` (which did not pre-check `scanning`)
/// still cancels any queued scan belonging to that task.
#[tokio::test(flavor = "current_thread")]
async fn finish_ended_with_plain_lock_root_still_cancels_active_scans() {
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
    let task = &tasks[0];

    let mut tx = db.begin().await.expect("begins");
    let mut locked = queue::lock_root(&mut tx, root).await.expect("locks");
    let scan_id = ace_core::scans::queue(
        &mut locked,
        task.id,
        &ace_sdk::scanners::ScanRequest::new("test-scanner", Duration::from_secs(60)),
    )
    .await
    .expect("queues scan");
    tx.commit().await.expect("commits");

    let mut tx = db.begin().await.expect("begins");
    let mut locked = queue::lock_root(&mut tx, root).await.expect("locks");
    rdap.finish_ended(&mut locked, task.id, queue::TaskState::Done, None)
        .await
        .expect("ends task");
    tx.commit().await.expect("commits");

    let state: String = sqlx::query_scalar("SELECT state::text FROM queue.scans WHERE id = $1")
        .bind(scan_id)
        .fetch_one(db.pool())
        .await
        .expect("reads scan state");
    assert_eq!(state, "cancelled");
}

/// Issue #58: a landing carrying an action write locks `analysis.roots` once (`FOR NO KEY UPDATE`)
/// before `writes::apply` takes the action target lock, and reuses that same guard in
/// `land_ending` instead of locking the root a second time.
#[tokio::test(flavor = "current_thread")]
async fn a_landing_with_action_writes_locks_the_root_once_before_applying_writes() {
    static TEST_COLLECTOR: ace_sdk::actions::ActionSpec = ace_sdk::actions::ActionSpec::new(
        ace_sdk::actions::ActionKind::FileCollection,
        "test_edr",
        "Test EDR",
        "Collects files in tests.",
        "fqdn",
    );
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
    let task = &tasks[0];
    let cache = tempfile::tempdir().expect("cache dir");
    let store = ace_store::Store::new(
        &ace_store::BucketConfig::from_env().expect("bucket config"),
        ace_store::NodeCache::new(cache.path(), 1 << 20).expect("cache"),
    )
    .await;
    let bucket = ace_core::bucket::Bucket::new(
        db.clone(),
        store,
        ace_core::bucket::BucketSettings::default(),
    );
    let catalog =
        ace_core::actions::ActionCatalog::new(&[&TEST_COLLECTOR]).expect("builds catalog");
    let stores = ace_core::writes::Stores {
        archive: None,
        bucket: &bucket,
        actions: &catalog,
    };
    let envelope = result(json!({
        "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
    }));

    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    let prepared = orchestrator
        .prepare_landing(
            &mut tx,
            task,
            &envelope,
            &std::collections::BTreeMap::new(),
            true,
            Ending::DoneNotKept,
        )
        .await
        .expect("prepares");
    let mut locked = queue::lock_task_end(&mut tx, root, task.id)
        .await
        .expect("locks");
    ace_core::writes::apply(
        &mut locked,
        stores,
        task,
        &[ace_core::writes::Checked::FileCollection {
            collector: "test_edr",
        }],
    )
    .await
    .expect("applies writes");
    orchestrator
        .land_ending(&mut locked, &rdap, task, &envelope, prepared)
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let all = statements(&logs.text());
    drop(logs);

    let root_locks: Vec<usize> = all
        .iter()
        .enumerate()
        .filter(|(_, s)| s.contains("FROM analysis.roots") && s.ends_with("FOR NO KEY UPDATE"))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        root_locks.len(),
        1,
        "expected exactly one root FOR NO KEY UPDATE lock:\n{all:#?}"
    );
    let target_lock = all
        .iter()
        .position(|s| s.contains("pg_advisory_xact_lock"))
        .expect("action write takes target lock");
    let task_end = all
        .iter()
        .position(|s| s.starts_with("WITH ended AS ( UPDATE queue.tasks"))
        .expect("landing ends task");
    assert!(
        root_locks[0] < target_lock && target_lock < task_end,
        "expected root lock ({}) before target lock ({}) before task end ({}):\n{all:#?}",
        root_locks[0],
        target_lock,
        task_end
    );
}

/// #45: all four run-ending paths (`delay_in`, `retry_later`, `finish_ended`, `finish_storing`)
/// call `queue.ended_run` and agree on same-pass accumulation, future and NULL `claimed_at`
/// clamping, and pass-change resets.
#[tokio::test(flavor = "current_thread")]
async fn all_four_run_ends_share_ended_run_bookkeeping() {
    use ace_sdk::wire::RunCost;

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let (root, _) = root_with(
        db,
        "ends",
        &[
            (ObservableKind::Fqdn, "delay.example.com"),
            (ObservableKind::Fqdn, "retry.example.com"),
            (ObservableKind::Fqdn, "ended.example.com"),
            (ObservableKind::Fqdn, "storing.example.com"),
        ],
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");

    let base_worker = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let mut tasks = Vec::new();
    while let Some(task) = base_worker.claim().await.expect("claims") {
        tasks.push(task);
    }
    tasks.sort_by(|a, b| a.observable.value.cmp(&b.observable.value));
    assert_eq!(tasks.len(), 4);
    let [delay_task, ended_task, retry_task, storing_task] = tasks
        .try_into()
        .expect("four tasks sorted by observable value");

    let read_bookkeeping = |task_id: queue::TaskId| async move {
        sqlx::query_as::<_, (f64, i32, Option<f64>, Option<f64>, Option<i32>)>(
            "SELECT run_seconds, runs, analyze_seconds, cpu_seconds, run_pass
             FROM queue.tasks WHERE id = $1",
        )
        .bind(task_id.0)
        .fetch_one(db.pool())
        .await
        .expect("reads bookkeeping")
    };

    let reset_running = |task_id: queue::TaskId, claimed_offset_secs: Option<f64>| async move {
        sqlx::query(
            "UPDATE queue.tasks
             SET state = 'running', lease_owner = 'rdap', attempts = 1, max_attempts = 5,
                 lease_expires_at = now() + interval '5 minutes',
                 claimed_at = CASE WHEN $2::float8 IS NULL THEN NULL
                                   ELSE now() + make_interval(secs => $2) END
             WHERE id = $1",
        )
        .bind(task_id.0)
        .bind(claimed_offset_secs)
        .execute(db.pool())
        .await
        .expect("resets task to running");
    };

    let envelope = result(json!({
        "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
    }));
    let columns = tree::ResultColumns::of(&envelope, None).expect("encodes");

    // Three rounds exercise: (0) first run in pass 1 with 10s elapsed and both costs,
    // (1) second run in pass 1 with future claimed_at (clamped to 0) and null cpu_seconds,
    // (2) first run in pass 2 with NULL claimed_at (clamped to 0) and null analyze_seconds
    //     clearing pass 1's totals.
    let rounds = [
        (
            Some(-10.0),
            RunCost {
                analyze_seconds: Some(0.5),
                cpu_seconds: Some(0.25),
            },
        ),
        (
            Some(3600.0),
            RunCost {
                analyze_seconds: Some(0.25),
                cpu_seconds: None,
            },
        ),
        (
            None,
            RunCost {
                analyze_seconds: None,
                cpu_seconds: Some(0.125),
            },
        ),
    ];

    let mut retry_pass1_seconds = 0.0;
    for (round, (claimed_offset_secs, cost)) in rounds.into_iter().enumerate() {
        if round == 2 {
            sqlx::query("UPDATE analysis.roots SET pass = 2 WHERE id = $1")
                .bind(root)
                .execute(db.pool())
                .await
                .expect("advances pass");
        }
        let rdap = base_worker.clone().with_cost(cost);

        // 1. delay_in
        reset_running(delay_task.id, claimed_offset_secs).await;
        let logs = ace_testkit::LogCapture::this_thread();
        let mut tx = db.begin().await.expect("begins");
        if round == 0 {
            sqlx::query(
                "UPDATE queue.tasks SET claimed_at = now() - interval '10 seconds' WHERE id = $1",
            )
            .bind(delay_task.id.0)
            .execute(tx.conn())
            .await
            .expect("aligns claim to tx now");
        }
        let mut locked = queue::lock_task_end(&mut tx, root, delay_task.id)
            .await
            .expect("locks");
        rdap.delay_in(
            &mut locked,
            delay_task.id,
            Duration::from_secs(10),
            &json!({}),
        )
        .await
        .expect("delays");
        tx.commit().await.expect("commits");
        let sent = statements(&logs.text());
        drop(logs);
        assert!(
            sent.iter().any(|s| s.contains("queue.ended_run(")),
            "delay_in must call queue.ended_run: {sent:#?}"
        );

        // 2. retry_later (opens its own transaction, so round 0 elapsed is >= 10s)
        reset_running(retry_task.id, claimed_offset_secs).await;
        let logs = ace_testkit::LogCapture::this_thread();
        let requeued = rdap
            .retry_later(retry_task.id, "unavailable")
            .await
            .expect("retries");
        assert!(requeued.is_some());
        let sent = statements(&logs.text());
        drop(logs);
        assert!(
            sent.iter().any(|s| s.contains("queue.ended_run(")),
            "retry_later must call queue.ended_run: {sent:#?}"
        );

        // 3. finish_ended
        reset_running(ended_task.id, claimed_offset_secs).await;
        let logs = ace_testkit::LogCapture::this_thread();
        let mut tx = db.begin().await.expect("begins");
        if round == 0 {
            sqlx::query(
                "UPDATE queue.tasks SET claimed_at = now() - interval '10 seconds' WHERE id = $1",
            )
            .bind(ended_task.id.0)
            .execute(tx.conn())
            .await
            .expect("aligns claim to tx now");
        }
        let mut locked = queue::lock_task_end(&mut tx, root, ended_task.id)
            .await
            .expect("locks");
        rdap.finish_ended(&mut locked, ended_task.id, queue::TaskState::Done, None)
            .await
            .expect("finishes");
        tx.commit().await.expect("commits");
        let sent = statements(&logs.text());
        drop(logs);
        assert!(
            sent.iter().any(|s| s.contains("queue.ended_run(")),
            "finish_ended must call queue.ended_run: {sent:#?}"
        );

        // 4. finish_storing
        reset_running(storing_task.id, claimed_offset_secs).await;
        let logs = ace_testkit::LogCapture::this_thread();
        let mut tx = db.begin().await.expect("begins");
        if round == 0 {
            sqlx::query(
                "UPDATE queue.tasks SET claimed_at = now() - interval '10 seconds' WHERE id = $1",
            )
            .bind(storing_task.id.0)
            .execute(tx.conn())
            .await
            .expect("aligns claim to tx now");
        }
        let mut locked = queue::lock_task_end(&mut tx, root, storing_task.id)
            .await
            .expect("locks");
        rdap.finish_storing(&mut locked, storing_task.id, false, &columns)
            .await
            .expect("finish_storing");
        tx.commit().await.expect("commits");
        let sent = statements(&logs.text());
        drop(logs);
        assert!(
            sent.iter()
                .any(|s| s.contains("queue.ended_run(") && s.contains("analysis.store_result(")),
            "finish_storing must call queue.ended_run and analysis.store_result: {sent:#?}"
        );

        let expected = match round {
            0 => (10.0, 1, Some(0.5), Some(0.25), Some(1)),
            1 => (10.0, 2, Some(0.75), Some(0.25), Some(1)),
            2 => (0.0, 1, None, Some(0.125), Some(2)),
            _ => unreachable!(),
        };
        assert_eq!(
            read_bookkeeping(delay_task.id).await,
            expected,
            "delay_in round {round}"
        );
        assert_eq!(
            read_bookkeeping(ended_task.id).await,
            expected,
            "finish_ended round {round}"
        );
        assert_eq!(
            read_bookkeeping(storing_task.id).await,
            expected,
            "finish_storing round {round}"
        );

        let retry_got = read_bookkeeping(retry_task.id).await;
        if round == 0 {
            assert!(
                retry_got.0 >= 10.0,
                "retry_later round 0 run_seconds: {retry_got:?}"
            );
            retry_pass1_seconds = retry_got.0;
            assert_eq!(
                (retry_got.1, retry_got.2, retry_got.3, retry_got.4),
                (expected.1, expected.2, expected.3, expected.4),
                "retry_later round 0"
            );
        } else if round == 1 {
            // future claimed_at clamps to 0, so run_seconds does not change
            assert_eq!(
                retry_got,
                (
                    retry_pass1_seconds,
                    expected.1,
                    expected.2,
                    expected.3,
                    expected.4
                ),
                "retry_later round 1"
            );
        } else {
            assert_eq!(retry_got, expected, "retry_later round 2");
        }
    }
}

/// #45: `tree::store_result`, the five one-row tree writers, and `tree::add_from_result` all
/// execute through the shared SQL functions in `analysis.*`.
#[tokio::test(flavor = "current_thread")]
async fn one_row_writers_and_add_from_result_call_shared_sql_functions() {
    use ace_results::{FileRole, NewObservable, ObservableRef, Relationship, RelationshipKind};

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(db, "ends", &[(ObservableKind::Fqdn, "root.example.com")]).await;
    let envelope = result(json!({
        "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
    }));

    let mut obs = NewObservable::new(ObservableKind::File, EMAIL_SHA256);
    obs.directives = vec!["render".to_owned()];
    obs.relationships = vec![Relationship::new(
        RelationshipKind::RelatedTo,
        ObservableRef::new(ObservableKind::Fqdn, "root.example.com"),
    )];
    let from = tree::DirectivesFrom::module("rdap_analyzer");

    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    let (result_id, replaced) =
        tree::store_result(&mut tx, root, ids[0], "rdap_analyzer", &envelope, None)
            .await
            .expect("stores result");
    assert!(!replaced);
    let up = tree::upsert_observable_at(&mut tx, root, &obs, 1)
        .await
        .expect("upserts");
    tree::record_directive_sources(&mut tx, root, up.id, &obs.directives, from)
        .await
        .expect("records directive sources");
    tree::add_file_at(&mut tx, root, up.id, "a.eml", &[], Some(FileRole::EMAIL), 1)
        .await
        .expect("adds file");
    tree::add_result_addition(&mut tx, root, result_id, up.id, Some("a.eml"))
        .await
        .expect("adds result addition");
    tx.commit().await.expect("commits");
    let one_row = statements(&logs.text());
    drop(logs);

    for func in [
        "analysis.store_result(",
        "analysis.upsert_observables(",
        "analysis.add_relationships(",
        "analysis.record_directive_sources(",
        "analysis.add_files(",
        "analysis.add_result_additions(",
    ] {
        assert!(
            one_row.iter().any(|s| s.contains(func)),
            "one-row writers must call {func}: {one_row:#?}"
        );
    }

    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    let additions = [tree::ResultAddition {
        observable: &obs,
        file: Some(tree::AddedFile {
            path: "b.eml",
            yara_meta: &[],
            role: Some(FileRole::EMAIL),
        }),
    }];
    tree::add_from_result(&mut tx, root, result_id, true, 1, from, &additions)
        .await
        .expect("adds from result");
    tx.commit().await.expect("commits");
    let batched = statements(&logs.text());
    drop(logs);

    assert_eq!(
        batched.len(),
        1,
        "add_from_result sends one statement: {batched:#?}"
    );
    for func in [
        "analysis.upsert_observables(",
        "analysis.add_relationships(",
        "analysis.record_directive_sources(",
        "analysis.add_files(",
        "analysis.add_result_additions(",
    ] {
        assert!(
            batched[0].contains(func),
            "add_from_result must call {func}: {}",
            batched[0]
        );
    }

    let paths: Vec<String> =
        sqlx::query_scalar("SELECT path FROM analysis.files WHERE root_id = $1 ORDER BY path")
            .bind(root)
            .fetch_all(db.pool())
            .await
            .expect("reads files");
    assert_eq!(paths, ["a.eml", "b.eml"]);

    let addition_paths: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT path FROM analysis.result_additions WHERE root_id = $1 ORDER BY id",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads additions");
    assert_eq!(
        addition_paths,
        [Some("a.eml".to_owned()), Some("b.eml".to_owned())]
    );
}

/// R1-1 (#45): `tree::add_from_result` calls each shared tree-write SQL function at most once per
/// chunk (set-based over batch arrays) rather than once per row, and skips empty optional writes.
#[tokio::test(flavor = "current_thread")]
async fn add_from_result_calls_each_tree_write_function_at_most_once_per_chunk() {
    use ace_results::{FileRole, NewObservable, ObservableRef, Relationship, RelationshipKind};
    use std::collections::BTreeMap;

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(db, "ends", &[(ObservableKind::Fqdn, "root.example.com")]).await;
    let envelope = result(json!({
        "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
    }));
    let mut tx = db.begin().await.expect("begins");
    let (result_id, _) =
        tree::store_result(&mut tx, root, ids[0], "rdap_analyzer", &envelope, None)
            .await
            .expect("stores result");
    tx.commit().await.expect("commits");

    let from = tree::DirectivesFrom::module("rdap_analyzer");
    let rel = Relationship::new(
        RelationshipKind::RelatedTo,
        ObservableRef::new(ObservableKind::Fqdn, "root.example.com"),
    );

    let mut fqdn1 = NewObservable::new(ObservableKind::Fqdn, "one.example.com");
    fqdn1.directives = vec!["render".to_owned()];
    fqdn1.relationships = vec![rel.clone()];

    let mut fqdn2 = NewObservable::new(ObservableKind::Fqdn, "two.example.com");
    fqdn2.directives = vec!["crawl".to_owned(), "sandbox".to_owned()];
    fqdn2.relationships = vec![rel.clone()];

    let fqdn3 = NewObservable::new(ObservableKind::Fqdn, "three.example.com");

    let mut file1 = NewObservable::new(ObservableKind::File, "11".repeat(32));
    file1.directives = vec!["render".to_owned()];
    file1.relationships = vec![rel];

    let file2 = NewObservable::new(ObservableKind::File, "22".repeat(32));

    let meta1 = ["kind=outer".to_owned()];
    let meta2 = ["kind=inner".to_owned(), "extra=yes".to_owned()];
    let full_batch = [
        tree::ResultAddition {
            observable: &fqdn1,
            file: None,
        },
        tree::ResultAddition {
            observable: &fqdn2,
            file: None,
        },
        tree::ResultAddition {
            observable: &fqdn3,
            file: None,
        },
        tree::ResultAddition {
            observable: &file1,
            file: Some(tree::AddedFile {
                path: "one.eml",
                yara_meta: &meta1,
                role: Some(FileRole::EMAIL),
            }),
        },
        tree::ResultAddition {
            observable: &file2,
            file: Some(tree::AddedFile {
                path: "two.pdf",
                yara_meta: &meta2,
                role: None,
            }),
        },
    ];

    let read_tree_fn_calls = || async {
        let mut conn = db.pool().acquire().await.expect("acquires");
        sqlx::query("SELECT pg_stat_clear_snapshot()")
            .execute(&mut *conn)
            .await
            .expect("clears snapshot");
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT funcname, calls FROM pg_stat_user_functions
             WHERE schemaname = 'analysis'
               AND funcname IN (
                   'upsert_observables',
                   'add_relationships',
                   'record_directive_sources',
                   'add_files',
                   'add_result_additions'
               )
             ORDER BY funcname",
        )
        .fetch_all(&mut *conn)
        .await
        .expect("reads pg_stat_user_functions");
        rows.into_iter().collect::<BTreeMap<_, _>>()
    };

    // 1. Chunk of 5 distinct observables with 3 relationships, 3 directive lists, and 2 files:
    //    each tree-write function must be called exactly once, not once per row.
    sqlx::query("SELECT pg_stat_reset()")
        .execute(db.pool())
        .await
        .expect("resets stats");
    let mut tx = db.begin().await.expect("begins");
    sqlx::query("SET LOCAL track_functions = 'all'")
        .execute(tx.conn())
        .await
        .expect("enables track_functions");
    sqlx::query("SELECT pg_stat_force_next_flush()")
        .execute(tx.conn())
        .await
        .expect("schedules stats flush");
    let upserted = tree::add_from_result(&mut tx, root, result_id, false, 1, from, &full_batch)
        .await
        .expect("adds full batch");
    tx.commit().await.expect("commits");
    assert_eq!(upserted.len(), 5);

    let full_calls = read_tree_fn_calls().await;
    let expected_full = BTreeMap::from([
        ("add_files".to_owned(), 1),
        ("add_relationships".to_owned(), 1),
        ("add_result_additions".to_owned(), 1),
        ("record_directive_sources".to_owned(), 1),
        ("upsert_observables".to_owned(), 1),
    ]);
    assert_eq!(
        full_calls, expected_full,
        "chunk of 5 additions must call each tree-write function once, not per row"
    );

    // 2. Plain chunk of 5 observables (3 already recorded + 2 new, replaced=true) with no
    //    relationships, directives, or files: only upsert and result_additions run (once each),
    //    empty optional functions are skipped, and replaced=true keeps only the 2 new additions.
    let plain_new1 = NewObservable::new(ObservableKind::Fqdn, "four.example.com");
    let plain_new2 = NewObservable::new(ObservableKind::Fqdn, "five.example.com");
    let plain_dup1 = NewObservable::new(ObservableKind::Fqdn, "one.example.com");
    let plain_dup2 = NewObservable::new(ObservableKind::Fqdn, "two.example.com");
    let plain_dup3 = NewObservable::new(ObservableKind::Fqdn, "three.example.com");
    let plain_batch = [
        tree::ResultAddition {
            observable: &plain_dup1,
            file: None,
        },
        tree::ResultAddition {
            observable: &plain_new1,
            file: None,
        },
        tree::ResultAddition {
            observable: &plain_dup2,
            file: None,
        },
        tree::ResultAddition {
            observable: &plain_new2,
            file: None,
        },
        tree::ResultAddition {
            observable: &plain_dup3,
            file: None,
        },
    ];

    sqlx::query("SELECT pg_stat_reset()")
        .execute(db.pool())
        .await
        .expect("resets stats");
    let mut tx = db.begin().await.expect("begins");
    sqlx::query("SET LOCAL track_functions = 'all'")
        .execute(tx.conn())
        .await
        .expect("enables track_functions");
    sqlx::query("SELECT pg_stat_force_next_flush()")
        .execute(tx.conn())
        .await
        .expect("schedules stats flush");
    let plain_upserted =
        tree::add_from_result(&mut tx, root, result_id, true, 1, from, &plain_batch)
            .await
            .expect("adds plain batch");
    tx.commit().await.expect("commits");
    assert_eq!(
        plain_upserted
            .iter()
            .map(|u| u.inserted)
            .collect::<Vec<_>>(),
        [false, true, false, true, false]
    );

    let plain_calls = read_tree_fn_calls().await;
    let expected_plain = BTreeMap::from([
        ("add_files".to_owned(), 0),
        ("add_relationships".to_owned(), 0),
        ("add_result_additions".to_owned(), 1),
        ("record_directive_sources".to_owned(), 0),
        ("upsert_observables".to_owned(), 1),
    ]);
    assert_eq!(
        plain_calls, expected_plain,
        "plain chunk must call only upsert_observables and add_result_additions once each"
    );

    let addition_values: Vec<String> = sqlx::query_scalar(
        "SELECT o.value FROM analysis.result_additions a
           JOIN analysis.observables o ON o.root_id = a.root_id AND o.id = a.observable_id
         WHERE a.root_id = $1 ORDER BY a.id",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads result_additions");
    assert_eq!(
        addition_values,
        [
            "one.example.com".to_owned(),
            "two.example.com".to_owned(),
            "three.example.com".to_owned(),
            "11".repeat(32),
            "22".repeat(32),
            "four.example.com".to_owned(),
            "five.example.com".to_owned(),
        ]
    );
}
