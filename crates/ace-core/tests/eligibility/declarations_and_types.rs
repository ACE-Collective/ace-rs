use super::common::*;

/// Modules that declare what they take (`ace_sdk::takes`, PLAN.md decision 23), one fact each, for
/// the tests below, and two that add files and one whose result the last reads.
mod declaring {
    use ace_results::{ObservableKind, RelationshipKind};
    use ace_sdk::takes::{Case, Condition, Takes, Text};
    use ace_sdk::{Lookup, Manifest, Module, ModuleError, Outcome, Parser, TaskContext};

    use crate::common::stubs::StubOutput;

    macro_rules! declaring {
        ($ty:ident, $name:literal, $kind:ident, { $($extra:tt)* }, $takes:expr) => {
            pub struct $ty;

            impl Module for $ty {
                const NAME: &'static str = $name;
                const INPUTS: &'static [ObservableKind] = &[ObservableKind::File];
                $($extra)*
                type Output = StubOutput;
                type Settings = ();

                fn init(_: &()) -> Result<Self, ModuleError> {
                    Ok($ty)
                }

                fn takes(_: &()) -> Takes {
                    $takes
                }
            }

            declaring!(@run $kind $ty);
        };
        (@run parser $ty:ident) => {
            impl Parser for $ty {
                fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<StubOutput>, ModuleError> {
                    Ok(Outcome::Skipped("a stub".to_owned()))
                }
            }
        };
        (@run lookup $ty:ident) => {
            impl Lookup for $ty {
                const TCP_PORTS: &'static [u16] = &[];

                async fn analyze(
                    &self,
                    _: &TaskContext<()>,
                ) -> Result<Outcome<StubOutput>, ModuleError> {
                    Ok(Outcome::Skipped("a stub".to_owned()))
                }
            }
        };
    }

    declaring!(Carrier, "test_carrier", lookup, {}, Takes::everything());
    declaring!(Carrier2, "test_carrier2", lookup, {}, Takes::everything());
    declaring!(Typer, "test_typer", lookup, {}, Takes::everything());
    declaring!(
        ByName,
        "test_takes_name",
        parser,
        {},
        Takes::everything().and(
            Condition::Name(Text::ends_with(".dmg", Case::Lower)),
            "not named .dmg"
        )
    );
    declaring!(
        ByDirective,
        "test_takes_directive",
        parser,
        {},
        Takes::everything().and(Condition::directive("render"), "no render directive")
    );
    declaring!(
        ByAdder,
        "test_takes_added_by",
        parser,
        {},
        Takes::everything().and(Condition::added_by("test_carrier2"), "not test_carrier2's")
    );
    declaring!(
        ByMode,
        "test_takes_mode",
        parser,
        {},
        Takes::everything().and(Condition::Mode("correlation".to_owned()), "not correlation")
    );
    declaring!(
        ByResult,
        "test_takes_result",
        parser,
        {
            const DEPENDS_ON: &'static [&'static str] = &["test_typer"];
        },
        Takes::everything().and(Condition::result_true("test_typer", "flag"), "no flag")
    );
    declaring!(
        ByRelationship,
        "test_takes_relationship",
        parser,
        {},
        Takes::everything().and(
            Condition::Relationship(RelationshipKind::ExtractedFrom),
            "not extracted"
        )
    );
    declaring!(
        ByYaraMeta,
        "test_takes_yara_meta",
        parser,
        {},
        Takes::everything().and(Condition::yara_meta("type", "x"), "not type=x")
    );

    pub const DECLARING: [&str; 7] = [
        "test_takes_name",
        "test_takes_directive",
        "test_takes_added_by",
        "test_takes_mode",
        "test_takes_result",
        "test_takes_relationship",
        "test_takes_yara_meta",
    ];

    pub fn manifests() -> Vec<Manifest> {
        vec![
            Manifest::lookup::<Carrier>(),
            Manifest::lookup::<Carrier2>(),
            Manifest::lookup::<Typer>(),
            Manifest::parser::<ByName>(),
            Manifest::parser::<ByDirective>(),
            Manifest::parser::<ByAdder>(),
            Manifest::parser::<ByMode>(),
            Manifest::parser::<ByResult>(),
            Manifest::parser::<ByRelationship>(),
            Manifest::parser::<ByYaraMeta>(),
        ]
    }
}

/// A mode that runs every module of `declaring`, and a correlation mode that does too.
fn declaring_orchestrator(takes: ace_core::takes::TakesMode) -> Orchestrator {
    let mode = |name: &str| AnalysisMode {
        name: name.to_owned(),
        module_groups: Vec::new(),
        enabled_modules: declaring::manifests()
            .iter()
            .map(|m| m.name.to_owned())
            .collect(),
        disabled_modules: Vec::new(),
    };
    let modes = Modes::ace3()
        .with_mode(mode("takes"))
        .with_mode(mode("correlation"));
    Orchestrator::new(Catalog::new(declaring::manifests()), modes).with_takes(takes)
}

/// The declaring modules with a task on `file`, and whether each is marked declined.
async fn declaring_tasks(
    db: &ace_core::db::Db,
    root: uuid::Uuid,
    file: &str,
) -> Vec<(String, bool)> {
    sqlx::query_as(
        "SELECT t.module, t.declined IS NOT NULL FROM queue.tasks t
         JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
         WHERE t.root_id = $1 AND o.value = $2 AND t.module LIKE 'test_takes_%'
         ORDER BY t.module",
    )
    .bind(root)
    .bind(file)
    .fetch_all(db.pool())
    .await
    .expect("lists tasks")
}

/// The steps both tests take: a root with a file C, a result on C that adds a file F under a name
/// none of the declarations takes, then a second result on C that adds F again with each fact the
/// declarations wait for (a nearer name, a directive, the module that adds it, a relationship, a
/// `yara_meta` tag), then file_type's stand-in's result on F, then the mode's change. Each step's
/// tasks are returned.
async fn late_facts(
    test_db: &TestDb,
    orchestrator: &Orchestrator,
) -> (uuid::Uuid, Vec<Vec<(String, bool)>>) {
    let db = test_db.db();
    let (c, f) = ("c1".repeat(32), "f1".repeat(32));
    let (root, ids) = root_with(db, "takes", &[(ObservableKind::File, c.as_str())]).await;
    let mut tx = db.begin().await.expect("begins");
    tree::add_file(&mut tx, root, ids[0], "c.bin", &[])
        .await
        .expect("adds");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    let mut steps = vec![declaring_tasks(db, root, &c).await];

    let added = |path: &str, extra: serde_json::Value| {
        let mut file = json!({"path": path, "sha256": f, "size": 1});
        if let (Some(file), Some(extra)) = (file.as_object_mut(), extra.as_object()) {
            file.extend(extra.clone());
        }
        json!({"analysis_type": "test_stub", "schema_version": 1, "details": {"note": ""},
               "files": [file]})
    };
    land(
        test_db,
        orchestrator,
        "test_carrier",
        added("z.bin", json!({})),
    )
    .await;
    steps.push(declaring_tasks(db, root, &f).await);
    let reference = json!({"type": "file", "value": c});
    land(
        test_db,
        orchestrator,
        "test_carrier2",
        added(
            "a.dmg",
            json!({
                "directives": ["render"],
                "yara_meta": ["type=x"],
                "relationships": [{"type": "extracted_from", "target": reference}],
            }),
        ),
    )
    .await;
    steps.push(declaring_tasks(db, root, &f).await);
    // the stand-in for file_type: a worker of it takes C's task first, then F's
    for _ in 0..2 {
        land(
            test_db,
            orchestrator,
            "test_typer",
            json!({"analysis_type": "test_stub", "schema_version": 1,
                   "details": {"note": "", "flag": true}}),
        )
        .await;
    }
    steps.push(declaring_tasks(db, root, &f).await);
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .set_mode(&mut tx, root, "correlation")
        .await
        .expect("changes the mode");
    tx.commit().await.expect("commits");
    steps.push(declaring_tasks(db, root, &f).await);
    (root, steps)
}

/// PLAN.md decision 23: the core doesn't queue a task a module's declaration declines, and a fact
/// that arrives later queues it then: a nearer path, a directive, the module that adds the file, a
/// relationship and a `yara_meta` tag when a result adds the file again, a dependency's result when
/// it lands, and the mode when it changes.
#[tokio::test]
async fn a_fact_that_arrives_later_queues_the_task_a_declaration_declined() {
    let test_db = TestDb::new().await;
    let orchestrator = declaring_orchestrator(ace_core::takes::TakesMode::Applied);
    let (_, steps) = late_facts(&test_db, &orchestrator).await;
    let names = |step: &[(String, bool)]| -> Vec<String> {
        step.iter().map(|(module, _)| module.clone()).collect()
    };
    // C, named c.bin, with nothing any declaration waits for
    assert_eq!(names(&steps[0]), Vec::<String>::new());
    // F, added as z.bin by test_carrier
    assert_eq!(names(&steps[1]), Vec::<String>::new());
    // F, added again as a.dmg, which sorts first at the same depth, with the rest
    assert_eq!(
        names(&steps[2]),
        [
            "test_takes_added_by",
            "test_takes_directive",
            "test_takes_name",
            "test_takes_relationship",
            "test_takes_yara_meta",
        ]
    );
    // file_type's stand-in's result, which test_takes_result waits for and reads
    assert!(names(&steps[3]).contains(&"test_takes_result".to_owned()));
    assert!(!names(&steps[3]).contains(&"test_takes_mode".to_owned()));
    // the mode's change
    let mut all: Vec<String> = declaring::DECLARING
        .iter()
        .map(|m| (*m).to_owned())
        .collect();
    all.sort();
    assert_eq!(names(&steps[4]), all);
    assert!(steps.iter().flatten().all(|(_, marked)| !marked));
}

/// The audit setting queues every task as before and marks the ones a declaration declines; a
/// mark goes when the declaration takes the task, which is when the setting's absence would have
/// queued it; and a marked task that stores a result is in the audit's report.
#[tokio::test]
async fn the_audit_queues_every_task_and_reports_a_declined_one_that_stored_a_result() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = declaring_orchestrator(ace_core::takes::TakesMode::Audit);
    let (root, steps) = late_facts(&test_db, &orchestrator).await;
    let marked = |step: &[(String, bool)]| -> Vec<String> {
        step.iter()
            .filter(|(_, marked)| *marked)
            .map(|(module, _)| module.clone())
            .collect()
    };
    // on C every declaring module is queued, all but the result's marked, since that one waits for
    // its dependency
    assert_eq!(steps[0].len(), 6);
    assert_eq!(marked(&steps[0]).len(), 6);
    // on F after the second result: the facts arrived, so only the mode's is still marked
    assert_eq!(marked(&steps[2]), ["test_takes_mode"]);
    assert_eq!(marked(&steps[3]), ["test_takes_mode"]);
    assert_eq!(marked(&steps[4]), Vec::<String>::new());
    assert!(
        ace_core::takes::audit_report(db.pool())
            .await
            .expect("reads")
            .is_empty()
    );

    // C's task of the name's module is still marked: a result from it is what the report lists
    let worker = worker(
        &test_db,
        "namer",
        &["test_takes_name"],
        Duration::from_secs(60),
    )
    .await;
    let mut task = worker.claim().await.expect("claims").expect("a task");
    while task.observable.value != "c1".repeat(32) {
        worker.complete(task.id).await.expect("ends");
        task = worker.claim().await.expect("claims").expect("a task");
    }
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result(
            &mut tx,
            &worker,
            &task,
            &result(json!({"analysis_type": "test_stub", "schema_version": 1,
                           "details": {"note": ""}})),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let report = ace_core::takes::audit_report(db.pool())
        .await
        .expect("reads");
    assert_eq!(report.len(), 1, "{report:?}");
    assert_eq!(report[0].root, root);
    assert_eq!(report[0].module, "test_takes_name");
    assert_eq!(report[0].declined, "not named .dmg");
    assert_eq!(report[0].ended, "result");
}

/// The audit reports a marked task that stores a result as it lands, at ERROR under `ace_takes`,
/// from the mark its end's statement returns: the landing reads the mark no more (issue #32, C1).
#[tokio::test]
async fn the_audit_reports_a_marked_task_that_stores_a_result_from_its_end() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = declaring_orchestrator(ace_core::takes::TakesMode::Audit);
    late_facts(&test_db, &orchestrator).await;
    let worker = worker(
        &test_db,
        "namer",
        &["test_takes_name"],
        Duration::from_secs(60),
    )
    .await;
    let mut task = worker.claim().await.expect("claims").expect("a task");
    while task.observable.value != "c1".repeat(32) {
        worker.complete(task.id).await.expect("ends");
        task = worker.claim().await.expect("claims").expect("a task");
    }
    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result(
            &mut tx,
            &worker,
            &task,
            &result(json!({"analysis_type": "test_stub", "schema_version": 1,
                           "details": {"note": ""}})),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let text = logs.text();
    drop(logs);
    let report = text
        .lines()
        .find(|line| line.contains("the declaration would lose that"))
        .unwrap_or_else(|| panic!("no report in {text}"));
    assert!(report.contains("ERROR"), "{report}");
    assert!(report.contains("ace_takes"), "{report}");
    assert!(report.contains(&format!("task={}", task.id)), "{report}");
    assert!(report.contains("declined=\"not named .dmg\""), "{report}");
    assert!(report.contains("ended=\"stored a result\""), "{report}");
    assert!(
        !text.contains("SELECT declined FROM queue.tasks"),
        "the mark is read again: {text}"
    );
}

/// A file's type step and modules that read its type (PLAN.md decision 25): `file_type`'s
/// stand-in, which writes `TypeFacts`, a module that takes PDFs, one that takes `.dmg` names, one
/// that takes everything, and one that depends on file_type and reads ace3's result.
mod typed {
    use ace_results::ObservableKind;
    use ace_sdk::takes::{Case, Condition, Takes, Text, TypeFact, TypeTest};
    use ace_sdk::{Manifest, Module, ModuleError, Outcome, Parser, TaskContext};

    use crate::common::stubs::StubOutput;
    use crate::common::stubs::TypeStep;

    /// A type test the PDF reader lists, so a kept type must hold it to serve a file.
    pub static STARTS_WITH_X: TypeTest = TypeTest {
        name: "test_starts_with_x",
        test: |data| data.starts_with(b"x"),
    };

    macro_rules! reader {
        ($ty:ident, $name:literal, { $($extra:tt)* }, $takes:expr) => {
            pub struct $ty;

            impl Module for $ty {
                const NAME: &'static str = $name;
                const INPUTS: &'static [ObservableKind] = &[ObservableKind::File];
                $($extra)*
                type Output = StubOutput;
                type Settings = ();
                fn init(_: &()) -> Result<Self, ModuleError> {
                    Ok($ty)
                }
                fn takes(_: &()) -> Takes {
                    $takes
                }
            }

            impl Parser for $ty {
                fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<StubOutput>, ModuleError> {
                    Ok(Outcome::Skipped("a stub".to_owned()))
                }
            }
        };
    }

    reader!(
        Pdfs,
        "test_wants_pdf",
        {
            const TYPE_TESTS: &'static [&'static TypeTest] = &[&STARTS_WITH_X];
        },
        Takes::everything().and(Condition::type_fact(TypeFact::IsPdfFile), "not a PDF")
    );
    reader!(
        Dmgs,
        "test_wants_dmg",
        {},
        Takes::everything().and(
            Condition::Name(Text::ends_with(".dmg", Case::Lower)),
            "not named .dmg"
        )
    );
    reader!(Everything, "test_wants_all", {}, Takes::everything());
    reader!(
        Ace3s,
        "test_reads_file_type",
        {
            const DEPENDS_ON: &'static [&'static str] = &["file_type"];
        },
        Takes::everything().and(Condition::result_true("file_type", "is_pdf_file"), "no PDF")
    );

    reader!(
        Xs,
        "test_wants_x",
        {
            const TYPE_TESTS: &'static [&'static TypeTest] = &[&STARTS_WITH_X];
        },
        Takes::everything().and(Condition::type_fact(TypeFact::test(&STARTS_WITH_X)), "no x")
    );

    /// The type step and a module that declares on its type test.
    pub fn declaring_on_a_test() -> Vec<Manifest> {
        vec![Manifest::parser::<TypeStep>(), Manifest::parser::<Xs>()]
    }

    pub fn manifests() -> Vec<Manifest> {
        vec![
            Manifest::parser::<TypeStep>(),
            Manifest::parser::<Pdfs>(),
            Manifest::parser::<Dmgs>(),
            Manifest::parser::<Everything>(),
            Manifest::parser::<Ace3s>(),
        ]
    }
}

/// A mode that runs the type step and its readers, one that runs the readers alone, and one that
/// runs only modules that read nothing of the type.
fn typed_orchestrator() -> Orchestrator {
    let mode = |name: &str, keep: &dyn Fn(&str) -> bool| AnalysisMode {
        name: name.to_owned(),
        module_groups: Vec::new(),
        enabled_modules: typed::manifests()
            .iter()
            .map(|m| m.name.to_owned())
            .filter(|m| keep(m))
            .collect(),
        disabled_modules: Vec::new(),
    };
    let modes = Modes::ace3()
        .with_mode(mode("typed", &|_| true))
        .with_mode(mode("untyped", &|m| m != "file_type"))
        .with_mode(mode("plain", &|m| {
            m == "test_wants_dmg" || m == "test_wants_all"
        }));
    Orchestrator::new(Catalog::new(typed::manifests()), modes)
}

/// The type a PDF's bytes have.
fn pdf_facts() -> ace_results::types::file_type::TypeFacts {
    ace_results::types::file_type::TypeFacts {
        description: "PDF document, version 1.4".to_owned(),
        mime: "application/pdf".to_owned(),
        has_pdf_marker: true,
        ..Default::default()
    }
}

/// Keeps `facts` for `sha256`, as a type step in another root would have: with the catalog's type
/// test made, where `facts` doesn't say.
async fn keep_type(
    test_db: &TestDb,
    sha256: &str,
    facts: &ace_results::types::file_type::TypeFacts,
) {
    let mut facts = facts.clone();
    facts
        .tests
        .entry(typed::STARTS_WITH_X.name.to_owned())
        .or_insert(false);
    let mut tx = test_db.db().begin().await.expect("begins");
    ace_core::type_step::store_facts(&mut tx, sha256, &facts)
        .await
        .expect("keeps the facts");
    tx.commit().await.expect("commits");
}

/// The file's tags and its `yara_meta`, in a root with one file.
async fn tags_and_types(test_db: &TestDb, root: uuid::Uuid) -> (Vec<String>, Vec<String>) {
    sqlx::query_as(
        "SELECT o.tags, f.yara_meta FROM analysis.observables o
         JOIN analysis.files f ON f.root_id = o.root_id AND f.observable_id = o.id
         WHERE o.root_id = $1 AND o.type = 'file'",
    )
    .bind(root)
    .fetch_one(test_db.db().pool())
    .await
    .expect("reads")
}

/// A root in `mode` with one file at `path`, started: what the core queued.
async fn typed_root(
    test_db: &TestDb,
    orchestrator: &Orchestrator,
    mode: &str,
    sha256: &str,
    path: &str,
) -> (uuid::Uuid, ace_core::tree::ObservableId) {
    let db = test_db.db();
    let (root, ids) = root_with(db, mode, &[(ObservableKind::File, sha256)]).await;
    let mut tx = db.begin().await.expect("begins");
    tree::add_file(&mut tx, root, ids[0], path, &[])
        .await
        .expect("adds");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    (root, ids[0])
}

/// The type step's worker, which ends it as the lease API's does (`queue::TaskEnded`).
async fn type_worker(test_db: &TestDb, orchestrator: &Orchestrator) -> ace_core::queue::Worker {
    worker(test_db, "typer", &["file_type"], Duration::from_secs(60))
        .await
        .with_ended(std::sync::Arc::new(orchestrator.clone()))
}

/// PLAN.md decision 25: a new file's first task is its type step, alone; what it finds is kept by
/// sha256 and the file's other tasks are queued when it ends, the declarations reading the type;
/// where ace3's file_type would have run, the file has its tags, `yara_meta` types and result.
#[tokio::test]
async fn a_file_s_type_step_comes_first_and_its_end_queues_the_rest() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = typed_orchestrator();
    let sha256 = "a1".repeat(32);
    let (root, _) = typed_root(&test_db, &orchestrator, "typed", &sha256, "doc.pdf").await;
    assert_eq!(modules(&tasks_of(db, root).await), ["file_type"]);

    let typer = type_worker(&test_db, &orchestrator).await;
    let task = typer.claim().await.expect("claims").expect("the type step");
    let facts = ace_results::types::file_type::TypeFacts {
        description: "PDF document, version 1.4".to_owned(),
        mime: "application/pdf".to_owned(),
        has_pdf_marker: true,
        ..Default::default()
    };
    let mut tx = db.begin().await.expect("begins");
    ace_core::type_step::store_facts(&mut tx, &sha256, &facts)
        .await
        .expect("keeps the facts");
    let mut locked = ace_core::queue::lock_task_end(&mut tx, task.root, task.id)
        .await
        .expect("locks");
    typer
        .finish_in(&mut locked, task.id, ace_core::queue::TaskState::Done, None)
        .await
        .expect("ends");
    tx.commit().await.expect("commits");

    // every reader but the .dmg one, which the name declines; the PDF one reads the type, and the
    // one that depends on file_type reads ace3's result built from it
    assert_eq!(
        modules(&tasks_of(db, root).await),
        [
            "file_type",
            "test_reads_file_type",
            "test_wants_all",
            "test_wants_pdf"
        ]
    );
    let (tags, yara_meta): (Vec<String>, Vec<String>) = sqlx::query_as(
        "SELECT o.tags, f.yara_meta FROM analysis.observables o
         JOIN analysis.files f ON f.root_id = o.root_id AND f.observable_id = o.id
         WHERE o.root_id = $1",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(tags, ["pdf"]);
    assert_eq!(yara_meta, ["type=document.pdf"]);
    let form = ace_core::normal::normal_form(db.pool(), root)
        .await
        .expect("reads")
        .expect("a root");
    let shown = &form["observables"][format!("file:{sha256}")]["results"]["file_type"];
    assert_eq!(shown["details"]["is_pdf_file"], true);
    assert_eq!(shown["details"]["type"], "PDF document, version 1.4");
    assert_eq!(
        shown["summary"],
        "File Type Analysis: PDF document, version 1.4 (application/pdf) (pdf document)"
    );
    // nothing stored as a result
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM analysis.results WHERE root_id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("counts");
    assert_eq!(stored, 0);
}

/// PLAN.md decision 25: a type step that fails, in the module or by its lease running out on its
/// last attempt, still ends, and the file's other tasks are queued. The file's type is unknown, so
/// every declaration that reads it takes the file, and one that a known fact declines still
/// doesn't: a failure never keeps a module off a file it would have run on. The file shows no
/// file_type result, so the module that depends on it waits, as it did when file_type failed.
#[tokio::test]
async fn a_failed_type_step_keeps_no_module_off_the_file() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = typed_orchestrator();
    let expected = ["file_type", "test_wants_all", "test_wants_pdf"];

    // the module fails
    let (root, _) = typed_root(&test_db, &orchestrator, "typed", &"b1".repeat(32), "x.bin").await;
    let typer = type_worker(&test_db, &orchestrator).await;
    let task = typer.claim().await.expect("claims").expect("the type step");
    typer
        .fail(task.id, "libmagic crashed")
        .await
        .expect("fails");
    assert_eq!(modules(&tasks_of(db, root).await), expected);
    let shown: bool =
        sqlx::query_scalar("SELECT type_result FROM analysis.observables WHERE root_id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert!(!shown);

    // its lease runs out on its last attempt
    let (root, _) = typed_root(&test_db, &orchestrator, "typed", &"b2".repeat(32), "y.bin").await;
    let task = typer.claim().await.expect("claims").expect("the type step");
    sqlx::query(
        "UPDATE queue.tasks SET attempts = max_attempts, lease_expires_at = now() - interval '1 second'
         WHERE id = $1",
    )
    .bind(task.id.0)
    .execute(db.pool())
    .await
    .expect("expires");
    let reaped = ace_core::queue::reap_expired_leases(db, Some(&orchestrator))
        .await
        .expect("reaps");
    assert_eq!(reaped.failed, [task.id]);
    assert_eq!(modules(&tasks_of(db, root).await), expected);
    assert!(
        tasks_of(db, root)
            .await
            .iter()
            .all(|(module, _, state)| module != "file_type" || state == "failed")
    );
}

/// PLAN.md decision 25: where the mode doesn't run file_type but a module it runs declares on the
/// type, the file is still typed first, but shows no file_type result, as ace3's YARA-only mode has
/// none, and the module that depends on it isn't held back; a mode that runs file_type, set later,
/// gives the file its result.
#[tokio::test]
async fn a_file_is_typed_in_a_mode_without_file_type_and_shows_its_result_once_one_has_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = typed_orchestrator();
    let sha256 = "c1".repeat(32);
    let (root, _) = typed_root(&test_db, &orchestrator, "untyped", &sha256, "doc.pdf").await;
    assert_eq!(modules(&tasks_of(db, root).await), ["file_type"]);
    let typer = type_worker(&test_db, &orchestrator).await;
    let task = typer.claim().await.expect("claims").expect("the type step");
    let facts = ace_results::types::file_type::TypeFacts {
        mime: "application/pdf".to_owned(),
        has_pdf_marker: true,
        ..Default::default()
    };
    let mut tx = db.begin().await.expect("begins");
    ace_core::type_step::store_facts(&mut tx, &sha256, &facts)
        .await
        .expect("keeps");
    let mut locked = ace_core::queue::lock_task_end(&mut tx, task.root, task.id)
        .await
        .expect("locks");
    typer
        .finish_in(&mut locked, task.id, ace_core::queue::TaskState::Done, None)
        .await
        .expect("ends");
    tx.commit().await.expect("commits");
    // no file_type result, so the module that reads one has none and declines
    assert_eq!(
        modules(&tasks_of(db, root).await),
        ["file_type", "test_wants_all", "test_wants_pdf"]
    );
    let form = ace_core::normal::normal_form(db.pool(), root)
        .await
        .expect("reads")
        .expect("a root");
    let file = &form["observables"][format!("file:{sha256}")];
    assert!(file["results"].get("file_type").is_none());
    assert_eq!(file["tags"], json!({}));

    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .set_mode(&mut tx, root, "typed")
        .await
        .expect("changes the mode");
    tx.commit().await.expect("commits");
    let form = ace_core::normal::normal_form(db.pool(), root)
        .await
        .expect("reads")
        .expect("a root");
    let file = &form["observables"][format!("file:{sha256}")];
    assert_eq!(file["results"]["file_type"]["details"]["is_pdf_file"], true);
    assert_eq!(file["tags"], json!({"pdf": true}));
    assert!(modules(&tasks_of(db, root).await).contains(&"test_reads_file_type"));
}

/// PLAN.md decision 25: a file is typed only where something reads its type. In a mode whose
/// modules declare nothing on the type and that doesn't run file_type, as ace3's YARA-only mode,
/// the file has no type step and its tasks are queued at once; a mode that reads the type, set
/// later, types it then, and holds back only what is new.
#[tokio::test]
async fn a_file_is_typed_only_where_something_reads_its_type() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = typed_orchestrator();
    let (root, _) = typed_root(&test_db, &orchestrator, "plain", &"c2".repeat(32), "a.dmg").await;
    assert_eq!(
        modules(&tasks_of(db, root).await),
        ["test_wants_all", "test_wants_dmg"]
    );
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .set_mode(&mut tx, root, "typed")
        .await
        .expect("changes the mode");
    tx.commit().await.expect("commits");
    assert_eq!(
        modules(&tasks_of(db, root).await),
        ["file_type", "test_wants_all", "test_wants_dmg"]
    );
}

/// PLAN.md decision 25: a file whose bytes were typed in another root needs no type step. The core
/// reads the type kept for its sha256 when the file is added, settles its path, gives it ace3's
/// file_type result where that module would run, and queues the rest at once.
#[tokio::test]
async fn a_file_whose_bytes_were_typed_before_needs_no_type_step() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = typed_orchestrator();
    let sha256 = "d1".repeat(32);
    keep_type(&test_db, &sha256, &pdf_facts()).await;

    let (root, _) = typed_root(&test_db, &orchestrator, "typed", &sha256, "doc.pdf").await;
    assert_eq!(
        modules(&tasks_of(db, root).await),
        ["test_reads_file_type", "test_wants_all", "test_wants_pdf"]
    );
    let (tags, types) = tags_and_types(&test_db, root).await;
    assert_eq!(
        (tags, types),
        (vec!["pdf".to_owned()], vec!["type=document.pdf".to_owned()])
    );
    let form = ace_core::normal::normal_form(db.pool(), root)
        .await
        .expect("reads")
        .expect("a root");
    let shown = &form["observables"][format!("file:{sha256}")]["results"]["file_type"];
    assert_eq!(shown["details"]["is_pdf_file"], true);
    let settled: bool =
        sqlx::query_scalar("SELECT analyzed FROM analysis.files WHERE root_id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert!(
        settled,
        "the path the type was read under is the analyzed one"
    );

    // a name the kept type reads differently: is_pdf_file and ace3's result follow the name
    let (root, _) = typed_root(&test_db, &orchestrator, "typed", &sha256, "doc.pdfparser").await;
    assert_eq!(modules(&tasks_of(db, root).await), ["test_wants_all"]);
    let (tags, types) = tags_and_types(&test_db, root).await;
    assert!(tags.is_empty() && types.is_empty(), "{tags:?} {types:?}");

    // where file_type doesn't run there is no result to show
    let (root, _) = typed_root(&test_db, &orchestrator, "untyped", &sha256, "doc.pdf").await;
    assert_eq!(
        modules(&tasks_of(db, root).await),
        ["test_wants_all", "test_wants_pdf"]
    );
    let (tags, _) = tags_and_types(&test_db, root).await;
    assert!(tags.is_empty());
}

/// PLAN.md decision 25: the JavaScript check is the one fact that isn't the bytes' alone. The type
/// step makes it only where the mime type or the name says JavaScript, so a type kept from a `.txt`
/// name lacks it, and the same bytes named `.js` get a type step that makes it. Kept with it, the
/// type serves every name, and each name gets what its own name gives: node refuses `.JS`.
#[tokio::test]
async fn a_kept_type_serves_a_javascript_name_only_once_it_has_the_javascript_check() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = typed_orchestrator();
    let sha256 = "e1".repeat(32);
    let mut facts = ace_results::types::file_type::TypeFacts {
        description: "ASCII text".to_owned(),
        mime: "text/plain".to_owned(),
        tests: [(typed::STARTS_WITH_X.name.to_owned(), false)].into(),
        javascript: None,
        ..Default::default()
    };
    keep_type(&test_db, &sha256, &facts).await;

    let (root, _) = typed_root(&test_db, &orchestrator, "typed", &sha256, "x.txt").await;
    assert!(!modules(&tasks_of(db, root).await).contains(&"file_type"));
    let (root, _) = typed_root(&test_db, &orchestrator, "typed", &sha256, "y.js").await;
    assert_eq!(modules(&tasks_of(db, root).await), ["file_type"]);

    // the step under the .js name makes the check, and the file's tasks follow
    let typer = type_worker(&test_db, &orchestrator).await;
    let task = typer.claim().await.expect("claims").expect("the type step");
    facts.javascript = Some(true);
    let mut tx = db.begin().await.expect("begins");
    ace_core::type_step::store_facts(&mut tx, &sha256, &facts)
        .await
        .expect("keeps the facts");
    let mut locked = ace_core::queue::lock_task_end(&mut tx, task.root, task.id)
        .await
        .expect("locks");
    typer
        .finish_in(&mut locked, task.id, ace_core::queue::TaskState::Done, None)
        .await
        .expect("ends");
    tx.commit().await.expect("commits");
    assert!(modules(&tasks_of(db, root).await).contains(&"test_wants_all"));
    let (_, types) = tags_and_types(&test_db, root).await;
    assert_eq!(types, ["type=script.javascript"]);

    // now kept with the check, it serves another .js name, and a name node refuses
    let (root, _) = typed_root(&test_db, &orchestrator, "typed", &sha256, "z.js").await;
    assert!(!modules(&tasks_of(db, root).await).contains(&"file_type"));
    let (_, types) = tags_and_types(&test_db, root).await;
    assert_eq!(types, ["type=script.javascript"]);
    let (root, _) = typed_root(&test_db, &orchestrator, "typed", &sha256, "w.JS").await;
    assert!(!modules(&tasks_of(db, root).await).contains(&"file_type"));
    let (_, types) = tags_and_types(&test_db, root).await;
    assert!(types.is_empty(), "{types:?}");
}

/// PLAN.md decision 25: a type step that fails keeps no type, so the same bytes in the next root
/// are typed again.
#[tokio::test]
async fn a_failed_type_step_keeps_nothing_and_the_next_root_types_the_bytes_again() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = typed_orchestrator();
    let sha256 = "f1".repeat(32);
    let (_, _) = typed_root(&test_db, &orchestrator, "typed", &sha256, "x.bin").await;
    let typer = type_worker(&test_db, &orchestrator).await;
    let task = typer.claim().await.expect("claims").expect("the type step");
    typer
        .fail(task.id, "libmagic crashed")
        .await
        .expect("fails");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM store.file_types WHERE sha256 = $1")
        .bind(&sha256)
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(kept, 0);
    let (root, _) = typed_root(&test_db, &orchestrator, "typed", &sha256, "x.bin").await;
    assert_eq!(modules(&tasks_of(db, root).await), ["file_type"]);
}

/// PLAN.md decisions 15 and 25: the kept type is read under the path the file will be analyzed
/// under, which is settled only once nothing nearer the root could still add a path. While a task
/// nearer the root is pending the file gets a type step, whose lease waits for the path as any
/// file's first task does; and a type kept without a type test the catalog's modules read doesn't
/// serve.
#[tokio::test]
async fn a_kept_type_waits_for_the_file_s_path_to_be_settled() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = typed_orchestrator();
    let sha256 = "a2".repeat(32);
    keep_type(&test_db, &sha256, &pdf_facts()).await;
    let (root, ids) = root_with(db, "typed", &[(ObservableKind::Fqdn, "example.com")]).await;
    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::enqueue(&mut tx, root, ids[0], "test_wants_all")
        .await
        .expect("queues");
    let file = tree::upsert_observable_at(
        &mut tx,
        root,
        &ace_results::NewObservable::new(ObservableKind::File, &sha256),
        1,
    )
    .await
    .expect("adds")
    .id;
    tree::add_file(&mut tx, root, file, "a/doc.pdf", &[])
        .await
        .expect("adds");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    let on_file: Vec<String> = sqlx::query_scalar(
        "SELECT module FROM queue.tasks WHERE root_id = $1 AND observable_id = $2 ORDER BY module",
    )
    .bind(root)
    .bind(file.0)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(on_file, ["file_type"]);

    // a row from before migration 0096, with no tests, or one kept before a module listed the
    // catalog's test, doesn't serve: the file is typed again, which makes the test
    for (sha256, case, clear) in [
        (
            "a3",
            "no tests",
            "UPDATE store.file_types SET tests = NULL WHERE sha256 = $1",
        ),
        (
            "a4",
            "without the catalog's test",
            "UPDATE store.file_types SET tests = tests - 'test_starts_with_x' WHERE sha256 = $1",
        ),
    ] {
        let sha256 = sha256.repeat(32);
        keep_type(&test_db, &sha256, &pdf_facts()).await;
        sqlx::query(clear)
            .bind(&sha256)
            .execute(db.pool())
            .await
            .expect("updates");
        // the rest of the type is still read, with the test unknown
        let kept = ace_core::type_step::facts_for(db.pool(), &sha256)
            .await
            .expect("reads")
            .expect("kept");
        assert_eq!(kept.mime, "application/pdf", "{case}");
        assert!(kept.tests.is_empty(), "{case}");
        let (root, _) = typed_root(&test_db, &orchestrator, "typed", &sha256, "doc.pdf").await;
        assert_eq!(modules(&tasks_of(db, root).await), ["file_type"], "{case}");
    }
    // a test the row holds beyond the catalog's, from a module since removed, doesn't matter
    let sha256 = "a5".repeat(32);
    let mut more = pdf_facts();
    more.tests.insert("test_gone".to_owned(), true);
    keep_type(&test_db, &sha256, &more).await;
    let (root, _) = typed_root(&test_db, &orchestrator, "typed", &sha256, "doc.pdf").await;
    assert!(
        !modules(&tasks_of(db, root).await).contains(&"file_type"),
        "a kept type with more tests serves"
    );
}

/// PLAN.md decision 25: a type test's answer is kept with the type and read back by its name, and a
/// declaration on it decides by that answer: the module is queued where the test held and not
/// where it didn't. A kept type lacking it isn't read as either, and the file is typed again.
#[tokio::test]
async fn a_kept_type_test_s_answer_decides_a_declaration_on_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let mode = AnalysisMode {
        name: "typed".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec!["file_type".to_owned(), "test_wants_x".to_owned()],
        disabled_modules: Vec::new(),
    };
    let orchestrator = Orchestrator::new(
        Catalog::new(typed::declaring_on_a_test()),
        Modes::ace3().with_mode(mode),
    );
    for (sha256, held, queued) in [("b1", true, vec!["test_wants_x"]), ("b2", false, vec![])] {
        let sha256 = sha256.repeat(32);
        let facts = ace_results::types::file_type::TypeFacts {
            tests: [(typed::STARTS_WITH_X.name.to_owned(), held)].into(),
            ..pdf_facts()
        };
        keep_type(&test_db, &sha256, &facts).await;
        let kept = ace_core::type_step::facts_for(db.pool(), &sha256)
            .await
            .expect("reads")
            .expect("kept");
        assert_eq!(kept.tests, facts.tests, "read back as kept");
        let (root, _) = typed_root(&test_db, &orchestrator, "typed", &sha256, "a.bin").await;
        assert_eq!(modules(&tasks_of(db, root).await), queued, "held: {held}");
    }
}
