use super::common::*;

/// Two lookups on an fqdn that do nothing themselves (the tests end their tasks), and one limited to
/// one result of its type in a root, ace3's `automation_limit`.
mod rerun {
    use ace_results::ObservableKind;
    use ace_results::types::sandbox::QrCodeAnalysis;
    use ace_sdk::{Lookup, Manifest, Module, ModuleError, Outcome, TaskContext};

    macro_rules! stub {
        ($ty:ident, $name:literal, $limit:expr) => {
            pub struct $ty;
            impl Module for $ty {
                const NAME: &'static str = $name;
                const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
                const AUTOMATION_LIMIT: Option<u32> = $limit;
                type Output = QrCodeAnalysis;
                type Settings = ();
                fn init(_: &()) -> Result<Self, ModuleError> {
                    Ok($ty)
                }
            }
            impl Lookup for $ty {
                const TCP_PORTS: &'static [u16] = &[];
                async fn analyze(
                    &self,
                    _: &TaskContext<()>,
                ) -> Result<Outcome<QrCodeAnalysis>, ModuleError> {
                    Ok(Outcome::Skipped("a stub".to_owned()))
                }
            }
        };
    }
    stub!(Unfinished, "test_unfinished", None);
    stub!(Other, "test_other", None);
    stub!(Limited, "test_limited", Some(1));

    pub const UNFINISHED: Manifest = Manifest::lookup::<Unfinished>();
    pub const OTHER: Manifest = Manifest::lookup::<Other>();
    pub const LIMITED: Manifest = Manifest::lookup::<Limited>();
}

/// The modes: `rerun_test` runs the three, and `rerun_other_mode` only `test_other`.
fn rerun_orchestrator() -> Orchestrator {
    let modules = ["test_unfinished", "test_other", "test_limited"];
    let mode = |name: &str, enabled: &[&str]| AnalysisMode {
        name: name.to_owned(),
        module_groups: Vec::new(),
        enabled_modules: enabled.iter().map(|m| (*m).to_owned()).collect(),
        disabled_modules: Vec::new(),
    };
    let modes = Modes::ace3()
        .with_mode(mode("rerun_test", &modules))
        .with_mode(mode("rerun_other_mode", &["test_other"]))
        .with_mode(mode("rerun_alone", &["test_unfinished"]));
    Orchestrator::new(
        Catalog::new([rerun::UNFINISHED, rerun::OTHER, rerun::LIMITED]),
        modes,
    )
}

/// Claims `module`'s due task and lands `envelope`, as incomplete or not.
async fn land_as(
    test_db: &TestDb,
    orchestrator: &Orchestrator,
    module: &str,
    envelope: serde_json::Value,
    incomplete: bool,
) {
    let db = test_db.db();
    let pool = worker(test_db, module, &[module], Duration::from_secs(60)).await;
    let task = pool.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    let envelope = result(envelope);
    let ending = if incomplete {
        ace_core::orchestrator::Ending::Incomplete
    } else {
        ace_core::orchestrator::Ending::Done
    };
    let prepared = orchestrator
        .prepare_landing(
            &mut tx,
            &task,
            &envelope,
            &std::collections::BTreeMap::new(),
            false,
            ending,
        )
        .await
        .expect("prepares");
    let mut locked = ace_core::queue::lock_task_end(&mut tx, task.root, task.id)
        .await
        .expect("locks");
    orchestrator
        .land_ending(&mut locked, &pool, &task, &envelope, prepared)
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
}

async fn eligible_again(
    db: &ace_core::db::Db,
    orchestrator: &Orchestrator,
    root: uuid::Uuid,
    on: tree::ObservableId,
) {
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .queue_eligible(&mut tx, root, Scope::Observables(&[on]), false)
        .await
        .expect("eligibility");
    tx.commit().await.expect("commits");
}

/// ace3's engine runs a module again on an analysis it returned INCOMPLETE from whenever the
/// observable gains a tag, a directive, a relationship or an analysis, and in the root's next pass,
/// with no limit; each run's result replaces the last, keeping what earlier runs added once. The
/// first incomplete result is itself an analysis added, so it runs once more at once, as ace3's
/// work stack holds the observable again; a rerun that changes nothing doesn't. A complete run ends
/// it, a failed task stays failed, and the root completes between runs.
#[tokio::test]
async fn an_incomplete_result_runs_again_on_each_change_and_on_the_next_pass() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = rerun_orchestrator();
    let (root, ids) = root_with(db, "rerun_test", &[(ObservableKind::Fqdn, "a.example")]).await;
    let fqdn = ids[0];
    start(db, &orchestrator, root).await;
    let mut first = qr("first");
    // an observable no module of the test takes, so the only task is the one under test
    first["observables"] = json!([{"type": "ipv4", "value": "192.0.2.1"}]);
    land_as(
        &test_db,
        &orchestrator,
        "test_unfinished",
        first.clone(),
        true,
    )
    .await;
    assert_eq!(
        state_of(db, root, "test_unfinished").await,
        ("queued".to_owned(), true),
        "its own first result is an analysis added: it runs once more"
    );
    // the rerun replaces the result, with what it adds and detects once each; the replaced row
    // isn't counted again in the root's `results_added` (migration 0097)
    let results_added = || async {
        sqlx::query_scalar::<_, Option<i64>>(
            "SELECT results_added FROM analysis.roots WHERE id = $1",
        )
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("reads the count")
    };
    let counted = results_added().await;
    assert!(
        counted.is_some_and(|n| n > 0),
        "the first result counted: {counted:?}"
    );
    let mut second = first.clone();
    second["details"]["extracted_text"] = json!("second");
    second["summary"] = json!("second");
    land_as(&test_db, &orchestrator, "test_unfinished", second, true).await;
    assert_eq!(
        results_added().await,
        counted,
        "a replaced result isn't counted"
    );
    assert_eq!(
        state_of(db, root, "test_unfinished").await,
        ("done".to_owned(), true),
        "a rerun that changes nothing doesn't run again"
    );
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT r.summary,
                (SELECT count(*) FROM analysis.result_additions a WHERE a.result_id = r.id)
         FROM analysis.results r WHERE r.root_id = $1 AND r.module = 'test_unfinished'
           AND r.observable_id = $2",
    )
    .bind(root)
    .bind(fqdn.0)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(rows, [("second".to_owned(), 1)]);

    // another module's result on the observable, with a tag: an analysis and a tag added
    let mut tagged = qr("other");
    tagged["analyzed"] = json!({"tags": ["new_tag"]});
    land_as(&test_db, &orchestrator, "test_other", tagged, false).await;
    assert_eq!(state_of(db, root, "test_unfinished").await.0, "queued");
    land_as(
        &test_db,
        &orchestrator,
        "test_unfinished",
        qr("third"),
        true,
    )
    .await;
    assert_eq!(state_of(db, root, "test_unfinished").await.0, "done");

    // a directive, then a relationship, each made outside a result, as a hook makes one
    for change in [
        "UPDATE analysis.observables SET directives = directives || '{crawl}' WHERE id = $1",
        "INSERT INTO analysis.relationships (root_id, observable_id, kind, target_type, target_value)
         SELECT root_id, id, 'related_to', 'ipv4', '192.0.2.1' FROM analysis.observables
         WHERE id = $1",
    ] {
        sqlx::query(change).bind(fqdn.0).execute(db.pool()).await.expect("changes");
        eligible_again(db, &orchestrator, root, fqdn).await;
        assert_eq!(state_of(db, root, "test_unfinished").await.0, "queued", "{change}");
        land_as(&test_db, &orchestrator, "test_unfinished", qr("again"), true).await;
    }
    // the same tag again is no change
    sqlx::query("UPDATE analysis.observables SET tags = tags WHERE id = $1")
        .bind(fqdn.0)
        .execute(db.pool())
        .await
        .expect("updates");
    eligible_again(db, &orchestrator, root, fqdn).await;
    assert_eq!(state_of(db, root, "test_unfinished").await.0, "done");

    // a mode set to the one it has is no new pass; the root's next pass runs it again, changed or not
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .set_mode(&mut tx, root, "rerun_test")
        .await
        .expect("the same mode");
    tx.commit().await.expect("commits");
    assert_eq!(state_of(db, root, "test_unfinished").await.0, "done");
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .new_pass(&mut tx, root, "rerun_test")
        .await
        .expect("a new pass");
    tx.commit().await.expect("commits");
    assert_eq!(state_of(db, root, "test_unfinished").await.0, "queued");
    // a complete run ends it: no change runs it again
    land_as(
        &test_db,
        &orchestrator,
        "test_unfinished",
        qr("done"),
        false,
    )
    .await;
    assert_eq!(
        state_of(db, root, "test_unfinished").await,
        ("done".to_owned(), false)
    );
    sqlx::query("UPDATE analysis.observables SET tags = tags || '{later}' WHERE id = $1")
        .bind(fqdn.0)
        .execute(db.pool())
        .await
        .expect("tags");
    eligible_again(db, &orchestrator, root, fqdn).await;
    assert_eq!(state_of(db, root, "test_unfinished").await.0, "done");
    let summary: String = sqlx::query_scalar(
        "SELECT summary FROM analysis.results WHERE root_id = $1 AND module = 'test_unfinished'
           AND observable_id = $2",
    )
    .bind(root)
    .bind(fqdn.0)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(summary, "done");
}

/// PLAN.md decision 37: a result relates an observable already in the root to others, as ace3's
/// `add_relationship`. A new relationship is a change to the observable, as ace3's
/// EVENT_RELATIONSHIP_ADDED puts it back on the work stack, so an incomplete task on it runs again
/// (decision 34); the same one again is none. A target neither in the root nor added by the result
/// is refused at a task's end (`check_relationship_targets`), and dropped by a landing that didn't
/// check, such as a cache hit in another root.
#[tokio::test]
async fn a_relationship_a_result_adds_to_its_observable_is_a_change() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = rerun_orchestrator();
    let (root, ids) = root_with(
        db,
        "rerun_test",
        &[
            (ObservableKind::Fqdn, "a.example"),
            (ObservableKind::Ipv4, "192.0.2.1"),
        ],
    )
    .await;
    let fqdn = ids[0];
    let changes = || async {
        sqlx::query_scalar::<_, i64>("SELECT changes FROM analysis.observables WHERE id = $1")
            .bind(fqdn.0)
            .fetch_one(db.pool())
            .await
            .expect("reads")
    };
    let related = |value: &str| {
        ace_results::Relationship::new(
            ace_results::RelationshipKind::DeliveredTo,
            ObservableRef::new(ObservableKind::Ipv4, value),
        )
    };
    let additions = ace_results::ObservableAdditions {
        relationships: vec![related("192.0.2.1")],
        ..ace_results::ObservableAdditions::default()
    };
    let before = changes().await;
    for (time, counted) in [("first", 1), ("again, no change", 1)] {
        let mut tx = db.begin().await.expect("begins");
        tree::add_to_observable(&mut tx, root, fqdn, &additions)
            .await
            .expect("adds");
        tx.commit().await.expect("commits");
        assert_eq!(changes().await, before + counted, "{time}");
    }

    // an incomplete task on the fqdn runs again on a relationship it gains
    start(db, &orchestrator, root).await;
    land_as(
        &test_db,
        &orchestrator,
        "test_unfinished",
        qr("first"),
        true,
    )
    .await;
    land_as(
        &test_db,
        &orchestrator,
        "test_unfinished",
        qr("second"),
        true,
    )
    .await;
    assert_eq!(state_of(db, root, "test_unfinished").await.0, "done");
    let mut tx = db.begin().await.expect("begins");
    let mut more = additions.clone();
    more.relationships = vec![ace_results::Relationship::new(
        ace_results::RelationshipKind::RelatedTo,
        ObservableRef::new(ObservableKind::Ipv4, "192.0.2.1"),
    )];
    tree::add_to_observable(&mut tx, root, fqdn, &more)
        .await
        .expect("adds");
    tx.commit().await.expect("commits");
    eligible_again(db, &orchestrator, root, fqdn).await;
    assert_eq!(state_of(db, root, "test_unfinished").await.0, "queued");

    // a target the root holds, one the result adds, and one neither: the check refuses the third,
    // and a landing without the check drops it alone
    let mut relating = qr("relating");
    relating["observables"] = json!([{"type": "ipv4", "value": "192.0.2.2"}]);
    relating["analyzed"] = json!({"relationships": [
        {"type": "delivered_to", "target": {"type": "ipv4", "value": "192.0.2.1"}},
        {"type": "delivered_to", "target": {"type": "ipv4", "value": "192.0.2.2"}},
        {"type": "delivered_to", "target": {"type": "ipv4", "value": "192.0.2.3"}},
    ]});
    let refused = orchestrator
        .check_relationship_targets(db.pool(), root, &result(relating.clone()))
        .await
        .expect("reads")
        .expect_err("refused");
    assert!(
        refused.error.contains("ipv4:192.0.2.3") && !refused.error.contains("192.0.2.2"),
        "{}",
        refused.error
    );
    let mut fine = relating.clone();
    fine["analyzed"]["relationships"]
        .as_array_mut()
        .expect("a list")
        .pop();
    orchestrator
        .check_relationship_targets(db.pool(), root, &result(fine))
        .await
        .expect("reads")
        .expect("takes a target in the root and one the result adds");
    land_as(&test_db, &orchestrator, "test_other", relating, false).await;
    let relationships = tree::relationships(db.pool(), root, fqdn)
        .await
        .expect("reads");
    assert_eq!(
        relationships,
        [
            related("192.0.2.1"),
            related("192.0.2.2"),
            ace_results::Relationship::new(
                ace_results::RelationshipKind::RelatedTo,
                ObservableRef::new(ObservableKind::Ipv4, "192.0.2.1"),
            ),
        ]
    );
}

/// A root whose only task ended incomplete completes, as ace3's analysis ends with an incomplete
/// analysis in it, and completes again after the rerun a change brings.
#[tokio::test]
async fn an_incomplete_task_holds_no_root_open() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = rerun_orchestrator();
    let (root, ids) = root_with(db, "rerun_alone", &[(ObservableKind::Fqdn, "d.example")]).await;
    start(db, &orchestrator, root).await;
    land_as(
        &test_db,
        &orchestrator,
        "test_unfinished",
        qr("first"),
        true,
    )
    .await;
    land_as(
        &test_db,
        &orchestrator,
        "test_unfinished",
        qr("second"),
        true,
    )
    .await;
    let passes = ace_core::queue::completions(db, root).await.expect("reads");
    assert_eq!(passes.len(), 1, "it completed with its task incomplete");
    sqlx::query("UPDATE analysis.observables SET tags = tags || '{later}' WHERE id = $1")
        .bind(ids[0].0)
        .execute(db.pool())
        .await
        .expect("tags");
    eligible_again(db, &orchestrator, root, ids[0]).await;
    assert_eq!(state_of(db, root, "test_unfinished").await.0, "queued");
    land_as(
        &test_db,
        &orchestrator,
        "test_unfinished",
        qr("third"),
        true,
    )
    .await;
    let passes = ace_core::queue::completions(db, root).await.expect("reads");
    assert_eq!(passes.len(), 2, "and again after its rerun");
}

/// A rerun is a task's end like any other: a task that ends failed on a rerun stays failed whatever
/// changes; a root that is cancelled reruns nothing; a mode that doesn't run the module doesn't run
/// it again; and a module at its automation limit isn't run again, its own result counting, as ace3
/// counts the analysis it would rerun.
#[tokio::test]
async fn a_rerun_keeps_failed_tasks_failed_and_the_mode_cancellation_and_limit_rules() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = rerun_orchestrator();
    let (root, ids) = root_with(db, "rerun_test", &[(ObservableKind::Fqdn, "b.example")]).await;
    let fqdn = ids[0];
    start(db, &orchestrator, root).await;
    // the limited module, incomplete, is at its limit with its own result: not run again
    land_as(&test_db, &orchestrator, "test_limited", qr("limited"), true).await;
    assert_eq!(
        state_of(db, root, "test_limited").await,
        ("done".to_owned(), true),
        "its own result holds it at its limit of 1"
    );
    // the first incomplete one runs again at once, then fails
    land_as(
        &test_db,
        &orchestrator,
        "test_unfinished",
        qr("first"),
        true,
    )
    .await;
    let pool = worker(&test_db, "w", &["test_unfinished"], Duration::from_secs(60)).await;
    let task = pool.claim().await.expect("claims").expect("the rerun");
    pool.fail(task.id, "the vendor broke").await.expect("fails");
    sqlx::query("UPDATE analysis.observables SET tags = tags || '{after}' WHERE id = $1")
        .bind(fqdn.0)
        .execute(db.pool())
        .await
        .expect("tags");
    eligible_again(db, &orchestrator, root, fqdn).await;
    assert_eq!(
        state_of(db, root, "test_unfinished").await,
        ("failed".to_owned(), false),
        "a failed task stays failed"
    );
    // another root: the mode that doesn't run it, then a cancellation
    let (other, ids) = root_with(db, "rerun_test", &[(ObservableKind::Fqdn, "c.example")]).await;
    start(db, &orchestrator, other).await;
    land_as(
        &test_db,
        &orchestrator,
        "test_unfinished",
        qr("first"),
        true,
    )
    .await;
    land_as(
        &test_db,
        &orchestrator,
        "test_unfinished",
        qr("second"),
        true,
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .set_mode(&mut tx, other, "rerun_other_mode")
        .await
        .expect("switches");
    tx.commit().await.expect("commits");
    assert_eq!(
        state_of(db, other, "test_unfinished").await.0,
        "done",
        "outside the mode"
    );
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .set_mode(&mut tx, other, "rerun_test")
        .await
        .expect("switches back");
    ace_core::queue::cancel_root(&mut tx, other)
        .await
        .expect("cancels");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE analysis.observables SET tags = tags || '{x}' WHERE id = $1")
        .bind(ids[0].0)
        .execute(db.pool())
        .await
        .expect("tags");
    eligible_again(db, &orchestrator, other, ids[0]).await;
    assert_ne!(
        state_of(db, other, "test_unfinished").await.0,
        "queued",
        "a cancelled root runs nothing again"
    );
}

/// The analysis cache keeps no incomplete result, as ace3's keeps only a COMPLETED one; the same
/// result complete is kept.
#[tokio::test]
async fn an_incomplete_result_isnt_kept() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = cache_orchestrator(None);
    let (root, _) = root_with(db, "cache_test", &[(ObservableKind::Fqdn, "k.example")]).await;
    start(db, &orchestrator, root).await;
    land_as(&test_db, &orchestrator, "test_cached", found(), true).await;
    assert_eq!(kept_rows(db).await, 0, "incomplete isn't kept");
    // its rerun, complete, is
    land_as(&test_db, &orchestrator, "test_cached", found(), false).await;
    assert_eq!(kept_rows(db).await, 1);
}

/// PLAN.md decision 44: what a result adds, to its own observable and with the observables it adds,
/// is recorded as its module's, and a directive whose source no one recorded has none; the
/// observable's directives, which every other rule reads, are as before.
#[tokio::test]
async fn a_result_s_directives_are_its_module_s() {
    use ace_sdk::directives::{DirectiveSource, SourcedDirective};
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let (root, ids) = root_with(db, "email", &[(ObservableKind::File, EMAIL_SHA256)]).await;
    file_type_says_email(db, root, ids[0]).await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .queue_eligible(&mut tx, root, Scope::All, false)
        .await
        .expect("queues");
    // a directive a submission stamped, and one from before sources were recorded
    sqlx::query(
        "UPDATE analysis.observables SET directives = '{sandbox,old}' WHERE root_id = $1 AND id = $2",
    )
    .bind(root)
    .bind(ids[0].0)
    .execute(tx.conn())
    .await
    .expect("stamps them");
    tree::record_directive_sources(
        &mut tx,
        root,
        ids[0],
        &strings(&["sandbox"]),
        tree::DirectivesFrom::submission("api_key:1"),
    )
    .await
    .expect("records");
    sqlx::query(
        "INSERT INTO analysis.directive_sources (root_id, observable_id, directive, source, added_by)
         VALUES ($1, $2, 'old', 'unrecorded', '')",
    )
    .bind(root)
    .bind(ids[0].0)
    .execute(tx.conn())
    .await
    .expect("records an unrecorded one");
    tx.commit().await.expect("commits");
    let scanner = worker(
        &test_db,
        "yara",
        &["yara_scanner_v3_4"],
        Duration::from_secs(60),
    )
    .await;
    let task = scanner.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result(
            &mut tx,
            &scanner,
            &task,
            &result(json!({
                "analysis_type": "yara_scan_results",
                "schema_version": 1,
                "details": {"matches": []},
                "analyzed": {"directives": ["sandbox", "extract_urls"]},
                "observables": [
                    {"type": "fqdn", "value": "c2.example.com", "directives": ["crawl"]}
                ],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT o.value, s.directive, s.source, s.added_by FROM analysis.directive_sources s
         JOIN analysis.observables o ON o.root_id = s.root_id AND o.id = s.observable_id
         WHERE s.root_id = $1 ORDER BY o.value, s.directive, s.source",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let row = |value: &str, directive: &str, source: &str, by: &str| {
        (
            value.to_owned(),
            directive.to_owned(),
            source.to_owned(),
            by.to_owned(),
        )
    };
    assert_eq!(
        rows,
        [
            row(EMAIL_SHA256, "extract_urls", "module", "yara_scanner_v3_4"),
            row(EMAIL_SHA256, "old", "unrecorded", ""),
            row(EMAIL_SHA256, "sandbox", "module", "yara_scanner_v3_4"),
            row(EMAIL_SHA256, "sandbox", "submission", "api_key:1"),
            row("c2.example.com", "crawl", "module", "yara_scanner_v3_4"),
        ]
    );
    // as a lease and the core's declarations read them: no unrecorded one, each pair once
    assert_eq!(
        tree::directive_sources(db.pool(), root, ids[0])
            .await
            .expect("reads"),
        [
            SourcedDirective::new("extract_urls", DirectiveSource::Module),
            SourcedDirective::new("sandbox", DirectiveSource::Submission),
            SourcedDirective::new("sandbox", DirectiveSource::Module),
        ]
    );
    let directives: Vec<String> = sqlx::query_scalar(
        "SELECT directives FROM analysis.observables WHERE root_id = $1 AND id = $2",
    )
    .bind(root)
    .bind(ids[0].0)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(directives, ["sandbox", "old", "extract_urls"]);
}

/// PLAN.md decision 65: a catalog a reload of the settings files makes replaces the components for
/// every clone of the orchestrator, and what a caller took before keeps its own.
#[test]
fn a_replaced_catalog_is_every_clone_s() {
    let orchestrator = Orchestrator::new(Catalog::new(manifests()), Modes::ace3());
    let clone = orchestrator.clone();
    let before = orchestrator.catalog();
    let all = before.keys().len();
    assert!(all > 1);
    clone.replace_catalog(Catalog::new(manifests().into_iter().take(1)));
    assert_eq!(
        orchestrator.catalog().keys().len(),
        1,
        "the original sees it"
    );
    assert_eq!(before.keys().len(), all, "a snapshot keeps its own");
}

/// A crawler, an unpacker, a hasher and a hash lookup that skips hashes of what the crawler
/// fetched, for `Condition::HashesOnlyFilesFrom` (PLAN.md decision 69).
mod crawled {
    use ace_results::ObservableKind;
    use ace_sdk::takes::{Condition, Match, Takes, Text};
    use ace_sdk::{Lookup, Manifest, Module, ModuleError, Outcome, TaskContext};

    use crate::common::stubs::StubOutput;

    macro_rules! stub {
        ($ty:ident, $name:literal, $input:ident, $takes:expr) => {
            pub struct $ty;

            impl Module for $ty {
                const NAME: &'static str = $name;
                const INPUTS: &'static [ObservableKind] = &[ObservableKind::$input];
                type Output = StubOutput;
                type Settings = ();

                fn init(_: &()) -> Result<Self, ModuleError> {
                    Ok($ty)
                }

                fn takes(_: &()) -> Takes {
                    $takes
                }
            }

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

    stub!(Crawler, "test_crawler", Url, Takes::everything());
    stub!(Unpacker, "test_unpacker", File, Takes::everything());
    stub!(Hasher, "test_hasher", File, Takes::everything());
    stub!(
        HashLookup,
        "test_hash_lookup",
        Sha256,
        Takes::everything().and(
            Condition::HashesOnlyFilesFrom {
                module: "test_crawler".to_owned(),
                except: ["crawl/*/downloads/*", "crawl/*/script.js"]
                    .map(|pattern| Text::exact(Match::Glob {
                        pattern: pattern.to_owned(),
                        prefix: String::new(),
                    }))
                    .to_vec(),
            }
            .negated(),
            "a hash of what the crawler fetched"
        )
    );

    pub fn manifests() -> Vec<Manifest> {
        vec![
            Manifest::lookup::<Crawler>(),
            Manifest::lookup::<Unpacker>(),
            Manifest::lookup::<Hasher>(),
            Manifest::lookup::<HashLookup>(),
        ]
    }
}

/// Lands a result of `module` on each of its tasks until none is left, the tasks its results
/// queue among them, each built by `envelope` from the task's observable's value.
async fn land_every(
    test_db: &TestDb,
    orchestrator: &Orchestrator,
    module: &str,
    envelope: impl Fn(&str) -> serde_json::Value,
) {
    let db = test_db.db();
    let worker = worker(test_db, module, &[module], Duration::from_secs(60)).await;
    while let Some(task) = worker.claim().await.expect("claims") {
        let mut tx = db.begin().await.expect("begins");
        orchestrator
            .land_result(
                &mut tx,
                &worker,
                &task,
                &result(envelope(&task.observable.value)),
            )
            .await
            .expect("lands");
        tx.commit().await.expect("commits");
    }
}

/// PLAN.md decision 69: the core declines a hash lookup on a hash whose files all came from the
/// crawler at paths it doesn't except, directly or extracted from such a file, and takes every
/// other: a payload under an except glob, something extracted from one, a file that is also an
/// attachment, one that came with the submission, a hash that also names one of those, a file the
/// walk reaches twice, and a hash that names no file.
#[tokio::test]
async fn a_hash_of_only_what_the_crawler_fetched_is_declined() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let mode = AnalysisMode {
        name: "crawl".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: crawled::manifests()
            .iter()
            .map(|m| m.name.to_owned())
            .collect(),
        disabled_modules: Vec::new(),
    };
    let orchestrator = Orchestrator::new(
        Catalog::new(crawled::manifests()),
        Modes::ace3().with_mode(mode),
    );
    let file = |n: u8| format!("{n:02x}").repeat(32);
    let (page, inner, payload, script, both, email, looped, looped_too, deep, from_payload) = (
        file(0xa1),
        file(0xa2),
        file(0xa3),
        file(0xa4),
        file(0xa5),
        file(0xa6),
        file(0xa7),
        file(0xa8),
        file(0xa9),
        file(0xaa),
    );
    let (two, no_file) = (file(0xc0), file(0xd0));
    let (root, ids) = root_with(
        db,
        "crawl",
        &[
            (ObservableKind::Url, "https://crawled.example/"),
            (ObservableKind::File, email.as_str()),
            (ObservableKind::Sha256, no_file.as_str()),
        ],
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    tree::add_file(&mut tx, root, ids[1], "e.eml", &[])
        .await
        .expect("adds");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");

    let files = |files: &[(&str, &str)]| {
        let files: Vec<_> = files
            .iter()
            .map(|(path, sha256)| json!({"path": path, "sha256": sha256, "size": 1}))
            .collect();
        json!({"analysis_type": "test_stub", "schema_version": 1, "details": {"note": ""},
               "files": files})
    };
    land_every(&test_db, &orchestrator, "test_crawler", |_| {
        files(&[
            ("crawl/j/dom.html", &page),
            ("crawl/j/downloads/x.zip", &payload),
            ("crawl/j/script.js", &script),
            ("crawl/j/b.html", &both),
            ("crawl/j/l.html", &looped),
            ("crawl/j/a/script.js", &deep),
        ])
    })
    .await;
    // every unpacking ends before any hash is added, as each file's own additions come before
    // the result on it that adds its hash
    land_every(&test_db, &orchestrator, "test_unpacker", |on| {
        if on == page {
            files(&[("dom.html.extracted/i", &inner)])
        } else if on == payload {
            files(&[("x.zip.extracted/i", &from_payload)])
        } else if on == email {
            files(&[("e.eml.parts/b.html", &both)])
        } else if on == looped {
            files(&[("l.html.extracted/m", &looped_too)])
        } else if on == looped_too {
            files(&[("m.extracted/l.html", &looped)])
        } else {
            files(&[])
        }
    })
    .await;
    let hash_of = |hash: &str, files: &[&str]| {
        let relationships: Vec<_> = files
            .iter()
            .map(|f| json!({"type": "is_hash_of", "target": {"type": "file", "value": f}}))
            .collect();
        json!({"type": "sha256", "value": hash, "relationships": relationships})
    };
    let hash = |file: &str| file.chars().rev().collect::<String>();
    land_every(&test_db, &orchestrator, "test_hasher", |on| {
        let mut observables = vec![hash_of(&hash(on), &[on])];
        if on == page {
            observables.push(hash_of(&two, &[&page, &email]));
        }
        json!({"analysis_type": "test_stub", "schema_version": 1, "details": {"note": ""},
               "observables": observables})
    })
    .await;

    let looked_up: BTreeSet<String> = tasks_of(db, root)
        .await
        .into_iter()
        .filter(|(module, _, _)| module == "test_hash_lookup")
        .map(|(_, value, _)| value)
        .collect();
    let expected: BTreeSet<String> = [
        hash(&payload),
        hash(&from_payload),
        hash(&script),
        hash(&deep),
        hash(&both),
        hash(&email),
        hash(&looped),
        hash(&looped_too),
        two.clone(),
        no_file.clone(),
    ]
    .into_iter()
    .collect();
    assert_eq!(looked_up, expected);
    // every hash was added, so the two declined are the crawled page and what it held
    let hashes: Vec<String> = sqlx::query_scalar(
        "SELECT value FROM analysis.observables WHERE root_id = $1 AND type = 'sha256'",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let hashes: BTreeSet<String> = hashes.into_iter().collect();
    let declined: BTreeSet<String> = hashes.difference(&looked_up).cloned().collect();
    assert_eq!(declined, [hash(&page), hash(&inner)].into_iter().collect());

    // the facts the core decides on: one query loads the origins of every file the batch's hashes
    // name, and of each file up the tree from them
    let named: Vec<ace_core::tree::ObservableId> = sqlx::query_scalar(
        "SELECT id FROM analysis.observables WHERE root_id = $1 AND type = 'sha256'",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .map(|ids: Vec<i64>| ids.into_iter().map(ace_core::tree::ObservableId).collect())
    .expect("reads");
    let needs = ace_core::takes::Needs {
        file_origins: true,
        ..Default::default()
    };
    let mut tx = db.begin().await.expect("begins");
    let held = ace_core::takes::held(&mut tx, root, &named, &needs)
        .await
        .expect("reads");
    let origins = held
        .values()
        .next()
        .and_then(|h| h.origins.clone())
        .expect("origins");
    assert!(
        held.values().all(|h| h
            .origins
            .as_ref()
            .is_some_and(|o| std::sync::Arc::ptr_eq(o, &origins))),
        "one load, shared by the batch"
    );
    assert_eq!(origins.files[&email], [ace_sdk::takes::Origin::Submission]);
    assert_eq!(
        origins.files[&inner],
        [ace_sdk::takes::Origin::Result {
            module: "test_unpacker".to_owned(),
            path: Some("dom.html.extracted/i".to_owned()),
            on_file: Some(page.clone()),
        }]
    );
    assert_eq!(origins.files[&looped].len(), 2);
    // without the fact, as on a lease, the declaration takes the crawled page's hash
    let lookup = Catalog::new(crawled::manifests());
    let lookup = lookup.component("test_hash_lookup").expect("a component");
    let page_hash = held
        .values()
        .find(|h| {
            h.relationships
                .iter()
                .any(|r| r.target.value == page && h.relationships.len() == 1)
        })
        .expect("the page's hash");
    let facts = page_hash.facts(ObservableKind::Sha256, &[], "crawl");
    assert!(lookup.takes.check(&facts).is_err());
    let unknown = ace_sdk::takes::Facts {
        origins: None,
        ..facts
    };
    assert!(lookup.takes.check(&unknown).is_ok());
    tx.rollback().await.expect("rolls back");
}
