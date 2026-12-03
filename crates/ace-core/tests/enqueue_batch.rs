//! Eligibility's tasks queued together (issue #32, B4): what a landing, a start, a mode change and a
//! new pass queue is what the core queued one statement a task before, and each read of tasks in
//! eligibility sees the tasks it decided to queue earlier in the same run.
//!
//! The equivalence tests compare each step's tasks, the ids eligibility returned and the
//! notifications on `ace_rs_tasks` with `tests/enqueue_batch/<name>.txt`, which `9f3eadb0` wrote,
//! when every task was its own `INSERT`. A task is the columns its insert and eligibility's other
//! writes in a run set, so a column a later migration adds doesn't change them.
//!
//! The fixtures are what the code before the change queued, so they are written there, never from
//! the code under test. This file uses nothing `9f3eadb0` lacks, so to write them again, in a target
//! directory of its own (sharing this tree's, the worktree's `ace-core` and build scripts' outputs
//! replace this tree's, and cargo then takes the older sources here as built):
//!
//! ```sh
//! git worktree add local/ace-rs-9f3eadb0 9f3eadb0     # under local/, which the dev container sees
//! cp crates/ace-core/tests/enqueue_batch.rs local/ace-rs-9f3eadb0/crates/ace-core/tests/
//! cp crates/ace-core/tests/common/mod.rs local/ace-rs-9f3eadb0/crates/ace-core/tests/common/
//! echo 'mod enqueue_batch;' >> local/ace-rs-9f3eadb0/crates/ace-core/tests/main.rs
//! docker compose exec -T -w /workspace/local/ace-rs-9f3eadb0 -e CARGO_TARGET_DIR=/workspace/target/9f3eadb0 \
//!     -e ACE_RS_WRITE_ENQUEUE_BATCH=1 dev cargo nextest run --locked -p ace-core --test integration enqueue_batch::
//! cp local/ace-rs-9f3eadb0/crates/ace-core/tests/enqueue_batch/*.txt crates/ace-core/tests/enqueue_batch/
//! git worktree remove --force local/ace-rs-9f3eadb0 && docker compose exec -T dev rm -rf target/9f3eadb0
//! ```
//!
//! The tests of `queue::Pending` itself, which `9f3eadb0` lacks, are in `tests/queue.rs`.

use std::collections::BTreeMap;
use std::time::Duration;

use ace_core::db::{Db, Tx};
use ace_core::eligibility::Catalog;
use ace_core::limits::IGNORE_AUTOMATION_LIMITS;
use ace_core::modes::{AnalysisMode, Modes};
use ace_core::orchestrator::Orchestrator;
use ace_core::queue::{self, TaskId, Worker};
use ace_core::takes::TakesMode;
use ace_core::testing::TestDb;
use ace_results::ObservableKind;
use ace_sdk::Component;
use ace_sdk::takes::{Condition, Takes};
use serde_json::{Value, json};
use sqlx::postgres::PgListener;
use uuid::Uuid;

use crate::common::stubs::TypeStep;
use crate::common::{result, root_with_directives, start, tasks_of, worker};

const EMAIL_SHA256: &str = "5d2569cdbe088294e456effabcfd8362108468f12deaf6464f95bc5400f85874";

mod stubs {
    use std::time::Duration;

    use ace_results::ObservableKind;
    use ace_results::types::sandbox::QrCodeAnalysis;
    use ace_sdk::cache::Cache;
    use ace_sdk::{Lookup, Module, ModuleError, Outcome, TaskContext};

    use crate::common::stubs::StubOutput;

    /// A lookup on FQDNs and IPs whose instances share an analysis type, so a limit counts them
    /// together.
    pub struct Limited;

    impl Module for Limited {
        const NAME: &'static str = "test_limited";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn, ObservableKind::Ipv4];
        type Output = StubOutput;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Limited)
        }
    }

    impl Lookup for Limited {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<StubOutput>, ModuleError> {
            Ok(Outcome::Skipped("a stub".to_owned()))
        }
    }

    /// A cacheable lookup on FQDNs.
    pub struct Cached;

    impl Module for Cached {
        const NAME: &'static str = "test_cached";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn, ObservableKind::Ipv4];
        const CACHE: Option<Cache> = Some(Cache::new(1, Duration::from_secs(86_400)));
        type Output = QrCodeAnalysis;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Cached)
        }
    }

    impl Lookup for Cached {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(
            &self,
            _: &TaskContext<()>,
        ) -> Result<Outcome<QrCodeAnalysis>, ModuleError> {
            Ok(Outcome::Skipped("a stub".to_owned()))
        }
    }
}

/// `test_limited`'s manifest as a component of `key` on `inputs`, with `limit`.
fn limited(key: &str, inputs: ObservableKind, limit: Option<u32>) -> Component {
    Component {
        key: key.to_owned(),
        inputs: vec![inputs],
        automation_limit: limit,
        ..Component::of(ace_sdk::Manifest::lookup::<stubs::Limited>())
    }
}

/// rdap as a component that takes an FQDN only with the `render` directive.
fn picky() -> Component {
    Component {
        key: "test_picky".to_owned(),
        takes: Takes::everything().and(Condition::directive("render"), "no render directive"),
        ..Component::of(ace_mod_rdap::MANIFEST)
    }
}

fn cached() -> Component {
    let manifest = ace_sdk::Manifest::lookup::<stubs::Cached>();
    Component {
        cache_ttl: Some(Duration::from_secs(600)),
        ..Component::of(manifest)
    }
}

/// Two modes that run every component in `catalog`.
fn orchestrator(components: Vec<Component>, takes: TakesMode) -> Orchestrator {
    let mode = |name: &str| AnalysisMode {
        name: name.to_owned(),
        module_groups: Vec::new(),
        enabled_modules: components.iter().map(|c| c.key.clone()).collect(),
        disabled_modules: Vec::new(),
    };
    let modes = Modes::ace3()
        .with_mode(mode("batch"))
        .with_mode(mode("batch_again"));
    Orchestrator::new(Catalog::of(components), modes).with_takes(takes)
}

/// rdap, the type step, a limit's two instances (one on IPs with none, one on FQDNs held to 4, which
/// counts the first's tasks), and a component that declares on a directive.
fn everything(takes: TakesMode) -> Orchestrator {
    orchestrator(
        vec![
            Component::of(ace_mod_rdap::MANIFEST),
            Component::of(ace_sdk::Manifest::parser::<TypeStep>()),
            limited("test_lim_a", ObservableKind::Ipv4, None),
            limited("test_limited", ObservableKind::Fqdn, Some(4)),
            picky(),
        ],
        takes,
    )
}

/// What the test records of each step: its name, the transaction's `now()` (as `to_jsonb` writes
/// it), the ids eligibility returned, and the notifications it sent.
struct Recording {
    db: Db,
    listener: PgListener,
    roots: Vec<Uuid>,
    steps: Vec<(String, String)>,
    text: String,
}

impl Recording {
    async fn new(db: &Db) -> Recording {
        let mut listener = PgListener::connect_with(db.pool())
            .await
            .expect("connects a listener");
        listener.listen("ace_rs_tasks").await.expect("listens");
        Recording {
            db: db.clone(),
            listener,
            roots: Vec::new(),
            steps: Vec::new(),
            text: String::new(),
        }
    }

    /// Records that a step began in `tx`, whose `now()` its rows' times are matched with.
    async fn begin(&mut self, tx: &mut Tx<'_>, name: &str) {
        let now: Value = sqlx::query_scalar("SELECT to_jsonb(now())")
            .fetch_one(tx.conn())
            .await
            .expect("reads now");
        self.steps
            .push((name.to_owned(), now.as_str().expect("a time").to_owned()));
    }

    /// Records the step `name`: the ids it returned, the notifications sent since the last step
    /// (once its transaction has committed) and every task's row.
    async fn step(&mut self, name: &str, returned: &[TaskId]) {
        // a notification of our own marks where the step's end: Postgres delivers them in order
        let mark = format!("--- {name}");
        sqlx::query("SELECT pg_notify('ace_rs_tasks', $1)")
            .bind(&mark)
            .execute(self.db.pool())
            .await
            .expect("notifies");
        let mut notified = Vec::new();
        loop {
            // hang guard: the mark was sent above, so it arrives unless notifications are lost
            let notification = tokio::time::timeout(Duration::from_secs(30), self.listener.recv())
                .await
                .expect("the mark arrives")
                .expect("receives");
            if notification.payload() == mark {
                break;
            }
            notified.push(notification.payload().to_owned());
        }
        // what the insert sets, and eligibility's requeues and audit mark after it
        let rows: Vec<Value> = sqlx::query_scalar(
            "SELECT jsonb_build_object(
                 'id', id, 'root_id', root_id, 'observable_id', observable_id, 'module', module,
                 'max_attempts', max_attempts, 'input_hashes', input_hashes, 'state', state,
                 'attempts', attempts, 'run_after', run_after, 'created_at', created_at,
                 'updated_at', updated_at, 'declined', declined)
             FROM queue.tasks ORDER BY id",
        )
        .fetch_all(self.db.pool())
        .await
        .expect("reads the tasks");
        let returned: Vec<i64> = returned.iter().map(|id| id.0).collect();
        self.text.push_str(&format!(
            "== {name}\nreturned {returned:?}\nnotified {notified:?}\n"
        ));
        for row in rows {
            let line = self.normal(row).await;
            self.text.push_str(&line);
            self.text.push('\n');
        }
    }

    /// A task's row with its root named by the order roots were seen, each time named by the step
    /// whose transaction's `now()` it is, or `set` when it is another time.
    async fn normal(&mut self, row: Value) -> String {
        let Value::Object(fields) = row else {
            panic!("a row is an object");
        };
        let mut out = serde_json::Map::new();
        for (key, value) in fields {
            let value = match (key.as_str(), &value) {
                ("root_id", Value::String(root)) => {
                    let root: Uuid = root.parse().expect("a uuid");
                    let n = match self.roots.iter().position(|r| *r == root) {
                        Some(n) => n,
                        None => {
                            self.roots.push(root);
                            self.roots.len() - 1
                        }
                    };
                    json!(format!("root {n}"))
                }
                ("run_after" | "created_at" | "updated_at", Value::String(time)) => {
                    match self.steps.iter().find(|(_, now)| now == time) {
                        Some((step, _)) => json!(format!("now of {step}")),
                        None => json!("set"),
                    }
                }
                _ => value,
            };
            out.insert(key, value);
        }
        serde_json::to_string(&out).expect("serializes")
    }

    /// Compares what was recorded with `tests/enqueue_batch/<name>.txt`, or writes it there with
    /// `ACE_RS_WRITE_ENQUEUE_BATCH` (at `9f3eadb0` only: the module doc says how).
    fn check(&self, name: &str) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/enqueue_batch")
            .join(format!("{name}.txt"));
        if std::env::var_os("ACE_RS_WRITE_ENQUEUE_BATCH").is_some() {
            std::fs::create_dir_all(path.parent().expect("a directory"))
                .expect("makes the directory");
            std::fs::write(&path, &self.text).expect("writes");
            return;
        }
        let expected =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let first = expected
            .lines()
            .zip(self.text.lines())
            .enumerate()
            .find(|(_, (e, a))| e != a);
        if let Some((line, (expected, actual))) = first {
            panic!(
                "{name}: the tasks differ from what 9f3eadb0 queued, first at line {}:\n\
                 expected {expected}\nactual   {actual}",
                line + 1
            );
        }
        assert_eq!(
            expected.lines().count(),
            self.text.lines().count(),
            "{name}: as many lines as 9f3eadb0's"
        );
    }
}

/// Claims the task of `worker`'s module on the observable `value` in `root`, giving back the others it
/// claims first.
async fn claim_on(db: &Db, worker: &Worker, root: Uuid, value: &str) -> queue::Task {
    let id: i64 = sqlx::query_scalar(
        "SELECT t.id FROM queue.tasks t
         JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
         WHERE t.root_id = $1 AND o.value = $2 AND t.module = ANY($3)",
    )
    .bind(root)
    .bind(value)
    .bind(worker.modules())
    .fetch_one(db.pool())
    .await
    .expect("a task");
    let mut released = Vec::new();
    let task = loop {
        let task = worker.claim().await.expect("claims").expect("a task");
        if task.id.0 == id {
            break task;
        }
        released.push(task.id);
    };
    for other in released {
        worker.release(other).await.expect("releases");
    }
    task
}

/// A start, a landing that adds observables, two skips that free a limit's place, a mode change that
/// queues cancelled tasks again among new ones, and a new pass that reruns an incomplete task. The
/// IPs come first, so the limit's count is read with the unlimited instance's task on one queued in
/// the same run.
async fn everything_steps(orchestrator: Orchestrator, name: &str) {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let mut recording = Recording::new(db).await;
    let root = root_with_directives(
        db,
        "batch",
        &[
            (ObservableKind::Ipv4, "192.0.2.1", &[]),
            (ObservableKind::Fqdn, "a.example", &[]),
            (ObservableKind::Fqdn, "b.example", &["render"]),
            (ObservableKind::File, EMAIL_SHA256, &[]),
        ],
    )
    .await;

    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, "start").await;
    let queued = orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    recording.step("start", &queued).await;

    // rdap's result on a.example adds FQDNs, one with `render`, one lifted from the limit, and an IP
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let task = claim_on(db, &rdap, root, "a.example").await;
    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, "landing").await;
    let landed = orchestrator
        .land_result(
            &mut tx,
            &rdap,
            &task,
            &result(json!({
                "analysis_type": "rdap_analysis", "schema_version": 1, "details": {},
                "observables": [
                    {"type": "ipv4", "value": "192.0.2.2"},
                    {"type": "fqdn", "value": "c.example"},
                    {"type": "fqdn", "value": "d.example", "directives": ["render"]},
                    {"type": "fqdn", "value": "e.example",
                     "directives": [IGNORE_AUTOMATION_LIMITS]},
                    {"type": "fqdn", "value": "f.example"},
                    {"type": "fqdn", "value": "g.example"},
                ],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    recording.step("landing", &landed.queued).await;

    // a limited task that ends with nothing frees a place for the work held back, which the
    // second takes
    let limited = worker(
        &test_db,
        "limited",
        &["test_limited"],
        Duration::from_secs(60),
    )
    .await
    .with_ended(std::sync::Arc::new(orchestrator.clone()));
    for value in ["a.example", "b.example"] {
        let task = claim_on(db, &limited, root, value).await;
        limited.complete(task.id).await.expect("skips");
        recording
            .step(&format!("the limited task's skip on {value}"), &[])
            .await;
    }

    // cancelled, then a new mode: the cancelled tasks are queued again among the new ones
    let mut tx = db.begin().await.expect("begins");
    queue::cancel_root(&mut tx, root).await.expect("cancels");
    tx.commit().await.expect("commits");
    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, "mode change").await;
    let queued = orchestrator
        .set_mode(&mut tx, root, "batch_again")
        .await
        .expect("sets the mode");
    tx.commit().await.expect("commits");
    recording.step("mode change", &queued).await;

    // the landed rdap task marked incomplete runs again on a new pass
    let done: i64 = sqlx::query_scalar(
        "SELECT id FROM queue.tasks
         WHERE root_id = $1 AND state = 'done' AND module = 'rdap_analyzer'",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("a done task");
    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, "new pass").await;
    queue::mark_incomplete(&mut tx, TaskId(done))
        .await
        .expect("marks");
    let queued = orchestrator
        .new_pass(&mut tx, root, "batch_again")
        .await
        .expect("a new pass");
    tx.commit().await.expect("commits");
    recording.step("new pass", &queued).await;

    recording.check(name);
}

#[tokio::test]
async fn what_is_queued_is_what_one_insert_a_task_queued() {
    everything_steps(everything(TakesMode::Applied), "applied").await;
}

#[tokio::test]
async fn what_is_queued_with_the_declarations_audited_is_what_one_insert_a_task_queued() {
    everything_steps(everything(TakesMode::Audit), "audit").await;
}

/// With the analysis cache off, rdap's tasks are queued with the others, not each after its lookup.
#[tokio::test]
async fn what_is_queued_with_the_cache_off_is_what_one_insert_a_task_queued() {
    let orchestrator = everything(TakesMode::Audit).with_cache(ace_core::cache::CacheSettings {
        enabled: false,
        ..ace_core::cache::CacheSettings::default()
    });
    everything_steps(orchestrator, "cache_off").await;
}

/// The rdap result on `x.example` that a cached lookup keeps, which adds `child.example`.
fn found() -> Value {
    json!({
        "analysis_type": "qr_code_analysis", "schema_version": 1,
        "details": {"extracted_text": "http://found.example/", "inverted": false},
        "summary": "found it",
        "observables": [{"type": "fqdn", "value": "child.example"}],
    })
}

/// A root whose start finds a kept result for one FQDN and none for another: the hit lands with
/// eligibility of its own, among the start's other tasks and a limit's.
#[tokio::test]
async fn what_a_cache_hit_queues_is_what_one_insert_a_task_queued() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator(
        vec![
            Component::of(ace_mod_rdap::MANIFEST),
            cached(),
            limited("test_lim_a", ObservableKind::Fqdn, None),
            limited("test_limited", ObservableKind::Fqdn, Some(6)),
        ],
        TakesMode::Applied,
    );
    let mut recording = Recording::new(db).await;
    let first =
        root_with_directives(db, "batch", &[(ObservableKind::Fqdn, "x.example", &[])]).await;
    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, "first start").await;
    let queued = orchestrator.start(&mut tx, first).await.expect("starts");
    tx.commit().await.expect("commits");
    recording.step("first start", &queued).await;
    let pool = worker(
        &test_db,
        "cached",
        &["test_cached"],
        Duration::from_secs(60),
    )
    .await;
    let task = pool.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, "kept").await;
    let landed = orchestrator
        .land_result_with(
            &mut tx,
            &pool,
            &task,
            &result(found()),
            &BTreeMap::new(),
            false,
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    recording.step("kept", &landed.queued).await;

    let second = root_with_directives(
        db,
        "batch",
        &[
            (ObservableKind::Fqdn, "x.example", &[]),
            (ObservableKind::Fqdn, "y.example", &[]),
        ],
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    recording.begin(&mut tx, "second start").await;
    let queued = orchestrator.start(&mut tx, second).await.expect("starts");
    tx.commit().await.expect("commits");
    recording.step("second start", &queued).await;
    let hit: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM analysis.results WHERE root_id = $1 AND module = 'test_cached')",
    )
    .bind(second)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert!(hit, "the kept result landed in the second root");
    recording.check("cache_hit");
}

// Each place eligibility queues its pending tasks before it goes on: a mutant without the flush there
// fails the test.

/// The observable of each of `ids`, in order.
async fn observables_of(db: &Db, ids: &[TaskId]) -> Vec<i64> {
    let ids: Vec<i64> = ids.iter().map(|id| id.0).collect();
    sqlx::query_scalar(
        "SELECT t.observable_id FROM unnest($1::bigint[]) WITH ORDINALITY AS i (id, n)
         JOIN queue.tasks t ON t.id = i.id ORDER BY i.n",
    )
    .bind(&ids)
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

/// The modules with a task on the observable `value` in `root`, in order.
async fn modules_on(db: &Db, root: Uuid, value: &str) -> Vec<String> {
    tasks_of(db, root)
        .await
        .into_iter()
        .filter(|(_, v, _)| v == value)
        .map(|(module, _, _)| module)
        .collect()
}

/// A limit's first count reads the tasks of its type queued earlier in the same run: the IP's task of
/// the unlimited instance takes the only place, so the FQDN's is held back.
#[tokio::test]
async fn a_limits_first_count_counts_the_tasks_queued_before_it_in_the_run() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator(
        vec![
            limited("test_lim_a", ObservableKind::Ipv4, None),
            limited("test_limited", ObservableKind::Fqdn, Some(1)),
        ],
        TakesMode::Applied,
    );
    let root = root_with_directives(
        db,
        "batch",
        &[
            (ObservableKind::Ipv4, "192.0.2.1", &[]),
            (ObservableKind::Fqdn, "a.example", &[]),
        ],
    )
    .await;
    start(db, &orchestrator, root).await;
    assert_eq!(modules_on(db, root, "192.0.2.1").await, ["test_lim_a"]);
    assert!(modules_on(db, root, "a.example").await.is_empty());
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM analysis.automation_limited WHERE root_id = $1 AND module = 'test_limited'",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("counts");
    assert_eq!(held, 1);
}

/// A cacheable component's limit is counted where its lookup is made, after the others are queued,
/// and counts them: the IP's task of the unlimited instance takes the only place.
#[tokio::test]
async fn a_cacheable_limits_count_counts_the_tasks_queued_before_it_in_the_run() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let unlimited = Component {
        key: "test_cached_a".to_owned(),
        inputs: vec![ObservableKind::Ipv4],
        cache_ttl: None,
        ..cached()
    };
    let limit = Component {
        inputs: vec![ObservableKind::Fqdn],
        automation_limit: Some(1),
        ..cached()
    };
    let orchestrator = orchestrator(vec![unlimited, limit], TakesMode::Applied);
    let root = root_with_directives(
        db,
        "batch",
        &[
            (ObservableKind::Ipv4, "192.0.2.1", &[]),
            (ObservableKind::Fqdn, "a.example", &[]),
        ],
    )
    .await;
    start(db, &orchestrator, root).await;
    assert_eq!(modules_on(db, root, "192.0.2.1").await, ["test_cached_a"]);
    assert!(modules_on(db, root, "a.example").await.is_empty());
}

/// A kept result's landing runs eligibility of its own on the observable, which reads the tasks queued
/// on it earlier in the run: it queues none of them again. Each task takes one id: a second insert of
/// one would conflict and use an id up, so the root's ids, in the order eligibility returned them, run
/// without a gap, and nothing is logged at ERROR.
#[tokio::test]
async fn a_hits_eligibility_sees_the_tasks_queued_before_it_in_the_run() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator(
        vec![limited("test_lim_a", ObservableKind::Fqdn, None), cached()],
        TakesMode::Applied,
    );
    let first =
        root_with_directives(db, "batch", &[(ObservableKind::Fqdn, "x.example", &[])]).await;
    start(db, &orchestrator, first).await;
    let pool = worker(
        &test_db,
        "cached",
        &["test_cached"],
        Duration::from_secs(60),
    )
    .await;
    let task = pool.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result_with(
            &mut tx,
            &pool,
            &task,
            &result(found()),
            &BTreeMap::new(),
            false,
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");

    let second =
        root_with_directives(db, "batch", &[(ObservableKind::Fqdn, "x.example", &[])]).await;
    let logs = ace_testkit::LogCapture::this_thread();
    let queued = start(db, &orchestrator, second).await;
    let text = logs.text();
    drop(logs);
    assert!(!text.contains("ERROR"), "{text}");
    // the hit stands in for x's test_cached task
    assert_eq!(modules_on(db, second, "x.example").await, ["test_lim_a"]);
    assert_eq!(
        modules_on(db, second, "child.example").await,
        ["test_cached", "test_lim_a"]
    );
    let ids: Vec<i64> = queued.iter().map(|id| id.0).collect();
    let first_id = ids[0];
    let expected: Vec<i64> = (first_id..first_id + 3).collect();
    // x's lim_a task, then the hit's landing's two on child.example; the hit's own result has no task
    assert_eq!(ids, expected);
}

/// Audited, a task queued that its declaration declines is marked, by the id it takes when queued.
#[tokio::test]
async fn a_task_queued_and_declined_is_marked() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator(
        vec![limited("test_lim_a", ObservableKind::Fqdn, None), picky()],
        TakesMode::Audit,
    );
    let root = root_with_directives(
        db,
        "batch",
        &[
            (ObservableKind::Fqdn, "a.example", &[]),
            (ObservableKind::Fqdn, "b.example", &["render"]),
        ],
    )
    .await;
    start(db, &orchestrator, root).await;
    let marked: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT o.value, t.module, t.declined IS NOT NULL FROM queue.tasks t
         JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
         WHERE t.root_id = $1 ORDER BY t.id",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let row = |value: &str, module: &str, declined| (value.to_owned(), module.to_owned(), declined);
    assert_eq!(
        marked,
        [
            row("a.example", "test_lim_a", false),
            row("a.example", "test_picky", true),
            row("b.example", "test_lim_a", false),
            row("b.example", "test_picky", false),
        ]
    );
}

/// A cancelled task queued again comes after the tasks queued before it in the run, by id in what
/// eligibility returns and in the notifications: each observable's, in order.
#[tokio::test]
async fn a_cancelled_task_queued_again_follows_the_tasks_queued_before_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    // rdap alone first, then with the unlimited instance too
    let components = vec![
        Component::of(ace_mod_rdap::MANIFEST),
        limited("test_lim_a", ObservableKind::Fqdn, None),
    ];
    let modes = Modes::ace3()
        .with_mode(AnalysisMode {
            name: "rdap".to_owned(),
            module_groups: Vec::new(),
            enabled_modules: vec!["rdap_analyzer".to_owned()],
            disabled_modules: Vec::new(),
        })
        .with_mode(AnalysisMode {
            name: "both".to_owned(),
            module_groups: Vec::new(),
            enabled_modules: vec!["rdap_analyzer".to_owned(), "test_lim_a".to_owned()],
            disabled_modules: Vec::new(),
        });
    let orchestrator = Orchestrator::new(Catalog::of(components), modes).with_cache(
        ace_core::cache::CacheSettings {
            enabled: false,
            ..ace_core::cache::CacheSettings::default()
        },
    );
    let root = root_with_directives(
        db,
        "rdap",
        &[
            (ObservableKind::Fqdn, "a.example", &[]),
            (ObservableKind::Fqdn, "b.example", &[]),
        ],
    )
    .await;
    start(db, &orchestrator, root).await;
    let mut tx = db.begin().await.expect("begins");
    queue::cancel_root(&mut tx, root).await.expect("cancels");
    tx.commit().await.expect("commits");
    let mut tx = db.begin().await.expect("begins");
    let queued = orchestrator
        .set_mode(&mut tx, root, "both")
        .await
        .expect("sets the mode");
    tx.commit().await.expect("commits");
    let observables = observables_of(db, &queued).await;
    assert_eq!(queued.len(), 4, "{queued:?}");
    assert!(observables.is_sorted(), "{observables:?}");
}

/// A task that ended incomplete queued again on a new pass comes after the tasks queued before it in
/// the run, as a cancelled one does.
#[tokio::test]
async fn an_incomplete_task_queued_again_follows_the_tasks_queued_before_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator(
        vec![
            Component::of(ace_mod_rdap::MANIFEST),
            limited("test_lim_a", ObservableKind::Fqdn, None),
        ],
        TakesMode::Applied,
    )
    .with_cache(ace_core::cache::CacheSettings {
        enabled: false,
        ..ace_core::cache::CacheSettings::default()
    });
    let root = root_with_directives(
        db,
        "batch",
        &[
            (ObservableKind::Fqdn, "a.example", &[]),
            (ObservableKind::Fqdn, "b.example", &[]),
        ],
    )
    .await;
    start(db, &orchestrator, root).await;
    // both rdap tasks end incomplete, and the other module's tasks are gone, to be queued anew
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    while let Some(task) = rdap.claim().await.expect("claims") {
        rdap.complete(task.id).await.expect("completes");
        let mut tx = db.begin().await.expect("begins");
        queue::mark_incomplete(&mut tx, task.id)
            .await
            .expect("marks");
        tx.commit().await.expect("commits");
    }
    sqlx::query("DELETE FROM queue.tasks WHERE root_id = $1 AND module = 'test_lim_a'")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("deletes");
    let mut tx = db.begin().await.expect("begins");
    let queued = orchestrator
        .new_pass(&mut tx, root, "batch")
        .await
        .expect("a new pass");
    tx.commit().await.expect("commits");
    let observables = observables_of(db, &queued).await;
    assert_eq!(queued.len(), 4, "{queued:?}");
    assert!(observables.is_sorted(), "{observables:?}");
}

/// A cancelled type step queued again comes after the type steps queued before it in the run.
#[tokio::test]
async fn a_cancelled_type_step_queued_again_follows_the_steps_queued_before_it() {
    const OTHER_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator(
        vec![Component::of(ace_sdk::Manifest::parser::<TypeStep>())],
        TakesMode::Applied,
    );
    let root = root_with_directives(
        db,
        "batch",
        &[
            (ObservableKind::File, EMAIL_SHA256, &[]),
            (ObservableKind::File, OTHER_SHA256, &[]),
        ],
    )
    .await;
    start(db, &orchestrator, root).await;
    let mut tx = db.begin().await.expect("begins");
    queue::cancel_root(&mut tx, root).await.expect("cancels");
    tx.commit().await.expect("commits");
    // the first file's step gone, to be queued anew
    sqlx::query(
        "DELETE FROM queue.tasks t USING analysis.observables o
         WHERE t.root_id = $1 AND o.root_id = t.root_id AND o.id = t.observable_id AND o.value = $2",
    )
    .bind(root)
    .bind(EMAIL_SHA256)
    .execute(db.pool())
    .await
    .expect("deletes");
    let mut tx = db.begin().await.expect("begins");
    let queued = orchestrator
        .set_mode(&mut tx, root, "batch_again")
        .await
        .expect("sets the mode");
    tx.commit().await.expect("commits");
    let observables = observables_of(db, &queued).await;
    assert_eq!(queued.len(), 2, "{queued:?}");
    assert!(observables.is_sorted(), "{observables:?}");
}
