use super::common::*;

/// Modules whose results the analysis cache keeps (PLAN.md decision 26): a lookup on an fqdn, and a
/// parser on a file that adds a file named after the one it read.
pub(super) mod cached {
    use std::time::Duration;

    use ace_results::ObservableKind;
    use ace_results::types::sandbox::QrCodeAnalysis;
    use ace_sdk::cache::{Cache, CachePaths};
    use ace_sdk::{Lookup, Manifest, Module, ModuleError, Outcome, Parser, TaskContext};

    pub struct CachedLookup;

    impl Module for CachedLookup {
        const NAME: &'static str = "test_cached";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
        const CACHE: Option<Cache> = Some(Cache::new(1, Duration::from_secs(86_400)));
        type Output = QrCodeAnalysis;
        type Settings = serde_json::Value;

        fn init(_: &serde_json::Value) -> Result<Self, ModuleError> {
            Ok(CachedLookup)
        }
    }

    impl Lookup for CachedLookup {
        const TCP_PORTS: &'static [u16] = &[];

        async fn analyze(
            &self,
            _: &TaskContext<serde_json::Value>,
        ) -> Result<Outcome<QrCodeAnalysis>, ModuleError> {
            Ok(Outcome::Skipped("a stub".to_owned()))
        }
    }

    pub fn named(input: &str) -> Vec<String> {
        vec![format!("{input}.cached")]
    }

    pub struct CachedFiles;

    impl Module for CachedFiles {
        const NAME: &'static str = "test_cached_files";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::File];
        const CACHE: Option<Cache> = Some(Cache {
            paths: CachePaths::Named(named),
            ..Cache::new(1, Duration::from_secs(86_400))
        });
        type Output = QrCodeAnalysis;
        type Settings = ();

        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(CachedFiles)
        }
    }

    impl Parser for CachedFiles {
        fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<QrCodeAnalysis>, ModuleError> {
            Ok(Outcome::Skipped("a stub".to_owned()))
        }
    }

    pub const LOOKUP: Manifest = Manifest::lookup::<CachedLookup>();
    pub const FILES: Manifest = Manifest::parser::<CachedFiles>();
    pub const NRD: Manifest = Manifest::lookup::<crate::common::stubs::CachedNrd>();
}

/// Claims the one task of `module` and lands `envelope` as its result.
async fn land_one(
    test_db: &TestDb,
    orchestrator: &Orchestrator,
    module: &str,
    envelope: serde_json::Value,
) {
    let db = test_db.db();
    let pool = worker(test_db, module, &[module], Duration::from_secs(60)).await;
    let task = pool.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result_with(
            &mut tx,
            &pool,
            &task,
            &result(envelope),
            &std::collections::BTreeMap::new(),
            false,
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
}

/// The kept result's row in a root: its summary, its details and its `cached_at`.
async fn result_in(
    db: &ace_core::db::Db,
    root: uuid::Uuid,
    module: &str,
) -> Option<(
    Option<String>,
    serde_json::Value,
    Option<chrono::DateTime<chrono::Utc>>,
)> {
    sqlx::query_as(
        "SELECT summary, details, cached_at FROM analysis.results WHERE root_id = $1 AND module = $2",
    )
    .bind(root)
    .bind(module)
    .fetch_optional(db.pool())
    .await
    .expect("reads")
}

/// A cacheable module's result is kept, and the next root with the same observable gets it as the
/// module's result, marked with when the task that made it ended, with what it adds, and no task.
#[tokio::test]
async fn a_kept_result_stands_in_for_the_task_in_a_later_root() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = cache_orchestrator(None);
    let (first, _) = root_with(db, "cache_test", &[(ObservableKind::Fqdn, "kept.example")]).await;
    start(db, &orchestrator, first).await;
    assert_eq!(
        tasks_of(db, first).await,
        [(
            "test_cached".to_owned(),
            "kept.example".to_owned(),
            "queued".to_owned()
        )]
    );
    land_one(&test_db, &orchestrator, "test_cached", found()).await;
    assert_eq!(kept_rows(db).await, 1);
    let (summary, details, cached_at) =
        result_in(db, first, "test_cached").await.expect("a result");
    assert_eq!(cached_at, None, "a task's own result isn't from the cache");

    let (second, _) = root_with(db, "cache_test", &[(ObservableKind::Fqdn, "kept.example")]).await;
    start(db, &orchestrator, second).await;
    // no task for the kept one; the fqdn its result added has one of its own, a miss
    assert_eq!(
        tasks_of(db, second).await,
        [(
            "test_cached".to_owned(),
            "child.example".to_owned(),
            "queued".to_owned()
        )]
    );
    let created: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT created_at FROM cache.results")
            .fetch_one(db.pool())
            .await
            .expect("reads");
    let hit = result_in(db, second, "test_cached")
        .await
        .expect("a result");
    assert_eq!(hit, (summary, details, Some(created)));
    let tags: Vec<String> = sqlx::query_scalar(
        "SELECT tags FROM analysis.observables WHERE root_id = $1 AND value = 'kept.example'",
    )
    .bind(second)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(tags, ["seen"]);
    let added: Vec<String> = sqlx::query_scalar(
        "SELECT o.value FROM analysis.result_additions a
         JOIN analysis.observables o ON o.root_id = a.root_id AND o.id = a.observable_id
         WHERE a.root_id = $1",
    )
    .bind(second)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(added, ["child.example"]);
    // the pass's metrics count the first root's miss and keep and the second's hit and miss
    let activity: Vec<(uuid::Uuid, i32, i32, i32)> = sqlx::query_as(
        "SELECT root_id, hits, misses, writes FROM cache.activity
         WHERE module = 'test_cached' ORDER BY hits, root_id",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let mut expected = vec![(first, 0, 2, 1), (second, 1, 1, 0)];
    expected.sort_by_key(|(root, hits, ..)| (*hits, *root));
    assert_eq!(
        activity, expected,
        "first: kept.example and child.example missed"
    );
    // a hit's root is in a pass, as a task's would be
    let open: bool =
        sqlx::query_scalar("SELECT pass > completed_pass FROM analysis.roots WHERE id = $1")
            .bind(second)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert!(open);
}

/// PLAN.md decision 47: a result its module asked not to be kept (`Outcome::DoneNotKept`, as a
/// lookup answers for a hash its vendor doesn't know) lands in its root as any result does, isn't
/// kept, and the next root's lookup misses and queues a task; a plain `Done` is still kept.
#[tokio::test]
async fn a_result_its_module_asked_not_to_keep_lands_and_isn_t_kept() {
    use ace_core::orchestrator::Ending;
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = cache_orchestrator(None);
    let queued = |value: &str| {
        (
            "test_cached".to_owned(),
            value.to_owned(),
            "queued".to_owned(),
        )
    };
    let land = |ending: Ending| {
        let (test_db, orchestrator) = (&test_db, &orchestrator);
        async move {
            let pool = worker(
                test_db,
                "test_cached",
                &["test_cached"],
                Duration::from_secs(60),
            )
            .await;
            let task = pool.claim().await.expect("claims").expect("a task");
            let mut tx = test_db.db().begin().await.expect("begins");
            let envelope = result(json!({
                "analysis_type": "qr_code_analysis", "schema_version": 1,
                "details": {"extracted_text": "", "inverted": false},
                "summary": "unknown",
            }));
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
    };

    let (first, _) = root_with(
        db,
        "cache_test",
        &[(ObservableKind::Fqdn, "unknown.example")],
    )
    .await;
    start(db, &orchestrator, first).await;
    land(Ending::DoneNotKept).await;
    let (summary, _, cached_at) = result_in(db, first, "test_cached")
        .await
        .expect("it lands in its root");
    assert_eq!((summary.as_deref(), cached_at), (Some("unknown"), None));
    assert_eq!(
        tasks_of(db, first).await,
        [(
            "test_cached".to_owned(),
            "unknown.example".to_owned(),
            "done".to_owned()
        )]
    );
    assert_eq!(kept_rows(db).await, 0, "not kept");
    // the next root misses: no result from the cache, and a task of its own
    let (second, _) = root_with(
        db,
        "cache_test",
        &[(ObservableKind::Fqdn, "unknown.example")],
    )
    .await;
    start(db, &orchestrator, second).await;
    assert_eq!(result_in(db, second, "test_cached").await, None);
    assert_eq!(tasks_of(db, second).await, [queued("unknown.example")]);
    let misses: i32 = sqlx::query_scalar(
        "SELECT misses FROM cache.activity WHERE module = 'test_cached' AND root_id = $1",
    )
    .bind(second)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(misses, 1);
    // that task ends with a plain result, which is kept, and a third root takes it
    land(Ending::Done).await;
    assert_eq!(kept_rows(db).await, 1);
    let (third, _) = root_with(
        db,
        "cache_test",
        &[(ObservableKind::Fqdn, "unknown.example")],
    )
    .await;
    start(db, &orchestrator, third).await;
    assert!(tasks_of(db, third).await.is_empty(), "a hit, no task");
    let (_, _, cached_at) = result_in(db, third, "test_cached")
        .await
        .expect("the kept result");
    assert!(cached_at.is_some());
}

/// What isn't kept (a result with an error) and what misses: other settings, an expired row, and the
/// cache turned off, which neither looks up nor keeps.
#[tokio::test]
async fn an_error_isnt_kept_and_other_settings_an_expired_row_or_the_switch_miss() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = cache_orchestrator(None);
    let root = |value: &'static str| async move {
        root_with(db, "cache_test", &[(ObservableKind::Fqdn, value)])
            .await
            .0
    };

    // a result whose module said it failed is not kept
    let failed = root("failed.example").await;
    start(db, &orchestrator, failed).await;
    let mut errored = found();
    errored["error"] = json!("the lookup failed");
    land_one(&test_db, &orchestrator, "test_cached", errored).await;
    assert_eq!(kept_rows(db).await, 0);

    // kept once; then a root under other settings misses
    let kept = root("kept.example").await;
    start(db, &orchestrator, kept).await;
    land_one(&test_db, &orchestrator, "test_cached", found()).await;
    assert_eq!(kept_rows(db).await, 1);
    let other = cache_orchestrator(Some(json!({"anything": 1})));
    let elsewhere = root("kept.example").await;
    start(db, &other, elsewhere).await;
    assert_eq!(result_in(db, elsewhere, "test_cached").await, None);
    assert!(tasks_of(db, elsewhere).await.contains(&(
        "test_cached".to_owned(),
        "kept.example".to_owned(),
        "queued".to_owned()
    )));

    // with the cache off nothing is looked up or kept
    let off = cache_orchestrator(None).with_cache(ace_core::cache::CacheSettings::off());
    let unseen = root("kept.example").await;
    start(db, &off, unseen).await;
    assert_eq!(result_in(db, unseen, "test_cached").await, None);

    // an expired row is no hit
    sqlx::query("UPDATE cache.results SET expires_at = now()")
        .execute(db.pool())
        .await
        .expect("expires");
    let later = root("kept.example").await;
    start(db, &orchestrator, later).await;
    assert_eq!(result_in(db, later, "test_cached").await, None);
}

/// A kept result's file is held by its row, and a hit names it after the new root's path, puts it in
/// the root and holds it for the root; a result that adds a file at a path its module doesn't name
/// isn't kept.
#[tokio::test]
async fn a_kept_file_is_named_after_the_new_root_s_path_and_held() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = cache_orchestrator(None);
    let (input, output) = ("1".repeat(64), "2".repeat(64));
    for sha256 in [&input, &output] {
        sqlx::query("INSERT INTO store.objects (pool, sha256, size) VALUES ('alert_files', $1, 3)")
            .bind(sha256)
            .execute(db.pool())
            .await
            .expect("an object");
    }
    let root_at = |path: &'static str| {
        let input = input.clone();
        async move {
            let (root, ids) = root_with(db, "cache_test", &[(ObservableKind::File, &input)]).await;
            let mut tx = db.begin().await.expect("begins");
            tree::add_file(&mut tx, root, ids[0], path, &[])
                .await
                .expect("a path");
            tx.commit().await.expect("commits");
            root
        }
    };
    let envelope = |path: &str| {
        json!({
            "analysis_type": "qr_code_analysis", "schema_version": 1,
            "details": {"extracted_text": null, "inverted": false},
            "files": [{"path": path, "sha256": output, "size": 3, "tags": ["qr-code"]}],
        })
    };
    let first = root_at("a/x.png").await;
    start(db, &orchestrator, first).await;
    land_one(
        &test_db,
        &orchestrator,
        "test_cached_files",
        envelope("a/x.png.cached"),
    )
    .await;
    let (places, files): (Vec<i32>, Vec<String>) =
        sqlx::query_as("SELECT file_paths, files FROM cache.results")
            .fetch_one(db.pool())
            .await
            .expect("a row");
    assert_eq!((places, files), (vec![0], vec![output.clone()]));
    let held: (String, bool) = sqlx::query_as(
        "SELECT h.holder_id, h.expires_at = r.expires_at FROM store.holds h
         JOIN cache.results r ON r.id::text = h.holder_id
         WHERE h.holder_kind = 'cache' AND h.sha256 = $1",
    )
    .bind(&output)
    .fetch_one(db.pool())
    .await
    .expect("the row holds its file until it expires");
    assert!(held.1, "{held:?}");

    let second = root_at("b/y.png").await;
    start(db, &orchestrator, second).await;
    // no task for the file it read; the file the hit added gets its own, a miss
    assert_eq!(
        tasks_of(db, second).await,
        [(
            "test_cached_files".to_owned(),
            output.clone(),
            "queued".to_owned()
        )]
    );
    let paths: Vec<String> = sqlx::query_scalar(
        "SELECT f.path FROM analysis.files f JOIN analysis.observables o
           ON o.root_id = f.root_id AND o.id = f.observable_id
         WHERE f.root_id = $1 AND o.value = $2",
    )
    .bind(second)
    .bind(&output)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(paths, ["b/y.png.cached"]);
    let root_hold: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store.holds WHERE holder_kind = 'root' AND holder_id = $1 AND sha256 = $2",
    )
    .bind(second.to_string())
    .bind(&output)
    .fetch_one(db.pool())
    .await
    .expect("counts");
    assert_eq!(root_hold, 1);
    // the hit settled the file's path, as its lease would have
    let analyzed: Vec<String> =
        sqlx::query_scalar("SELECT path FROM analysis.files WHERE root_id = $1 AND analyzed")
            .bind(second)
            .fetch_all(db.pool())
            .await
            .expect("reads");
    assert_eq!(analyzed, ["b/y.png"]);

    // a file the module didn't name after its input isn't kept
    sqlx::query("DELETE FROM cache.results")
        .execute(db.pool())
        .await
        .expect("empties");
    let third = root_at("c/z.png").await;
    start(db, &orchestrator, third).await;
    land_one(
        &test_db,
        &orchestrator,
        "test_cached_files",
        envelope("elsewhere.cached"),
    )
    .await;
    assert_eq!(kept_rows(db).await, 0);
}

/// A module keyed on the `newly-registered` read's answer gets a hit while the name's listing is the
/// same, and misses once it changes, as ace3's key changes with its database's version.
#[tokio::test]
async fn a_keyed_read_s_answer_is_in_the_key() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = cache_orchestrator(None);
    let mut initial = ace_core::nrd::Rebuild::begin(db)
        .await
        .expect("begins initial list");
    initial
        .add(&["new.example".to_owned()])
        .await
        .expect("lists it");
    initial
        .commit("hash-1", Vec::new())
        .await
        .expect("publishes initial list");
    let root = || async {
        root_with(db, "cache_nrd", &[(ObservableKind::Fqdn, "new.example")])
            .await
            .0
    };
    let first = root().await;
    start(db, &orchestrator, first).await;
    let tagged = json!({
        "analysis_type": "qr_code_analysis", "schema_version": 1,
        "details": {"extracted_text": null, "inverted": false},
        "analyzed": {"tags": ["suspect:nrd"]},
    });
    land_one(&test_db, &orchestrator, "test_cached_nrd", tagged.clone()).await;
    let second = root().await;
    start(db, &orchestrator, second).await;
    assert!(
        result_in(db, second, "test_cached_nrd")
            .await
            .expect("a hit")
            .2
            .is_some()
    );
    let empty = ace_core::nrd::Rebuild::begin(db)
        .await
        .expect("begins empty list");
    empty
        .commit("hash-2", Vec::new())
        .await
        .expect("publishes empty list");
    let third = root().await;
    start(db, &orchestrator, third).await;
    assert_eq!(
        result_in(db, third, "test_cached_nrd").await,
        None,
        "the answer changed"
    );
    assert!(tasks_of(db, third).await.contains(&(
        "test_cached_nrd".to_owned(),
        "new.example".to_owned(),
        "queued".to_owned()
    )));
}

/// ace3's automation limit (`ace_core::limits`): a root holds at most the limit of a type's results
/// and tasks, an observable with `ignore_automation_limits` isn't held to it but counts, the work
/// over it is recorded, and a task that ends with no result frees a place, which the work held back
/// takes, oldest first. The same with the module cacheable, whose limit is checked where its lookup
/// is made, and with a second instance, which counts with the first.
#[tokio::test]
async fn the_automation_limit_holds_a_root_to_its_limit_and_a_skip_frees_a_place() {
    use ace_core::limits::IGNORE_AUTOMATION_LIMITS;
    use ace_sdk::Component;
    for (cacheable, instance) in [(false, false), (true, false), (false, true)] {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        let mut manifest = ace_sdk::Manifest::lookup::<limited::Limited>();
        let mut component = Component::of(manifest);
        if cacheable {
            manifest.cache = Some(ace_sdk::cache::Cache::new(1, Duration::from_secs(600)));
            component = Component {
                cache_ttl: Some(Duration::from_secs(600)),
                ..Component::of(manifest)
            };
        }
        let mut components = vec![component.clone()];
        if instance {
            // a second instance of the same type, with no limit of its own, counts with the first
            components.push(Component {
                key: "test_limited_b".to_owned(),
                automation_limit: None,
                ..component.clone()
            });
        }
        let modes = Modes::ace3().with_mode(AnalysisMode {
            name: "limits".to_owned(),
            module_groups: Vec::new(),
            enabled_modules: components.iter().map(|c| c.key.clone()).collect(),
            disabled_modules: Vec::new(),
        });
        let orchestrator = Orchestrator::new(Catalog::of(components), modes);
        let mut tx = db.begin().await.expect("begins");
        let root = tree::NewRoot::new("limits");
        tree::create_root(&mut tx, &root).await.expect("creates");
        for (value, lifted) in [
            ("a.example", false),
            ("b.example", false),
            ("c.example", false),
            ("d.example", true),
        ] {
            let mut observable = ace_results::NewObservable::new(ObservableKind::Fqdn, value);
            if lifted {
                observable.directives = vec![IGNORE_AUTOMATION_LIMITS.to_owned()];
            }
            tree::upsert_observable(&mut tx, root.id, &observable)
                .await
                .expect("adds");
        }
        orchestrator.start(&mut tx, root.id).await.expect("starts");
        tx.commit().await.expect("commits");
        let root = root.id;
        let limited = |module: &'static str| async move {
            sqlx::query_scalar::<_, String>(
                "SELECT o.value FROM analysis.automation_limited l
                 JOIN analysis.observables o ON o.root_id = l.root_id AND o.id = l.observable_id
                 WHERE l.root_id = $1 AND l.module = $2 ORDER BY o.value",
            )
            .bind(root)
            .bind(module)
            .fetch_all(db.pool())
            .await
            .expect("reads")
        };
        let queued = |module: &'static str| async move {
            tasks_of(db, root)
                .await
                .into_iter()
                .filter(|(m, _, state)| m == module && state == "queued")
                .map(|(_, value, _)| value)
                .collect::<BTreeSet<String>>()
        };
        let set = |values: &[&str]| values.iter().map(|v| (*v).to_owned()).collect();
        let what = format!("cacheable {cacheable}, an instance {instance}");
        if instance {
            // each instance's tasks count against the first's limit: two of eight places taken
            // by the first two observables of either, the lifted one queued for both
            let first = queued("test_limited").await;
            let second = queued("test_limited_b").await;
            assert_eq!(first, set(&["a.example", "d.example"]), "{what}");
            assert_eq!(
                second,
                set(&["a.example", "b.example", "c.example", "d.example"]),
                "{what}: the instance with no limit isn't held"
            );
            assert_eq!(
                limited("test_limited").await,
                ["b.example", "c.example"],
                "{what}"
            );
            continue;
        }
        // two places, and the lifted observable queued over them
        assert_eq!(
            queued("test_limited").await,
            set(&["a.example", "b.example", "d.example"]),
            "{what}"
        );
        assert_eq!(limited("test_limited").await, ["c.example"], "{what}");
        let worker = worker(&test_db, "w", &["test_limited"], Duration::from_secs(60))
            .await
            .with_ended(std::sync::Arc::new(orchestrator.clone()));
        let end_one = |value: &'static str| {
            let worker = worker.clone();
            async move {
                let id: i64 = sqlx::query_scalar(
                    "SELECT t.id FROM queue.tasks t
                     JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
                     WHERE t.root_id = $1 AND o.value = $2",
                )
                .bind(root)
                .bind(value)
                .fetch_one(db.pool())
                .await
                .expect("a task");
                loop {
                    let task = worker.claim().await.expect("claims").expect("a task");
                    if task.id.0 == id {
                        worker.complete(task.id).await.expect("skips");
                        return;
                    }
                    worker.release(task.id).await.expect("releases");
                }
            }
        };
        // a's skip frees a place, but d's task still counts: c waits
        end_one("a.example").await;
        assert_eq!(limited("test_limited").await, ["c.example"], "{what}");
        // b's frees another: c takes it, and its record goes
        end_one("b.example").await;
        assert!(queued("test_limited").await.contains("c.example"), "{what}");
        assert!(limited("test_limited").await.is_empty(), "{what}");
    }
}

fn settles_modes() -> Modes {
    Modes::ace3().with_mode(AnalysisMode {
        name: "settles".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: strings(&["test_dep", "test_dependent", "test_chained"]),
        disabled_modules: Vec::new(),
    })
}

/// What settles a dependency, as ace3's `_seed_declared_dependencies` counts one met: a result, a
/// task that ended, or no task because the dependency doesn't take the observable; not a task still
/// to end, and not one that waits on its own dependency.
#[test]
fn a_dependency_settles_when_it_wont_store_a_result() {
    use ace_core::eligibility::{TaskSeen, settle};
    fn settled<'a>(
        catalog: &'a Catalog,
        facts: Facts<'_>,
        results: &[&'a str],
        tasks: &[(&str, TaskSeen)],
    ) -> BTreeSet<&'a str> {
        let modes = settles_modes();
        let mode_modules = modes.modules_in("settles");
        let mut settled: BTreeSet<&str> = results.iter().copied().collect();
        settle(catalog, facts, &mode_modules, &mut settled, |key| {
            tasks
                .iter()
                .find(|(k, _)| *k == key)
                .map_or(TaskSeen::None, |(_, seen)| *seen)
        });
        settled
    }
    let catalog = Catalog::new(settles::manifests());
    let skip = strings(&[settles::SKIP]);
    let facts = |kind, directives| Facts {
        kind,
        directives,
        exclude_modules: &[],
        limit_modules: &[],
    };
    let fqdn = facts(ObservableKind::Fqdn, &[]);
    let kept_off = facts(ObservableKind::Fqdn, &skip);
    let file = facts(ObservableKind::File, &[]);
    let set = |keys: &[&'static str]| keys.iter().copied().collect::<BTreeSet<&str>>();
    // nothing ran yet: the dependency will, and the rest wait on it
    assert_eq!(settled(&catalog, fqdn, &[], &[]), set(&[]));
    assert_eq!(
        settled(&catalog, fqdn, &[], &[("test_dep", TaskSeen::Active)]),
        set(&[]),
        "a task still to end"
    );
    assert_eq!(
        settled(
            &catalog,
            fqdn,
            &["test_dep"],
            &[("test_dep", TaskSeen::Ended)]
        ),
        set(&["test_dep"]),
        "a result"
    );
    assert_eq!(
        settled(&catalog, fqdn, &[], &[("test_dep", TaskSeen::Ended)]),
        set(&["test_dep"]),
        "a task that ended with no result: skipped or failed"
    );
    // a dependency that doesn't take the observable, and what doesn't take it either
    assert_eq!(
        settled(&catalog, file, &[], &[]),
        set(&["test_dep", "test_chained"]),
        "a type it doesn't take"
    );
    assert_eq!(
        settled(&catalog, kept_off, &[], &[]),
        set(&["test_dep"]),
        "a directive that keeps it off"
    );
    assert_eq!(
        settled(
            &catalog,
            kept_off,
            &[],
            &[("test_dependent", TaskSeen::Ended)]
        ),
        set(&["test_dep", "test_dependent"]),
    );
    // the rule over them
    let modes = settles_modes();
    let mode_modules = modes.modules_in("settles");
    let component = catalog.component("test_dependent").expect("known");
    assert_eq!(
        check(component, fqdn, &mode_modules, &set(&[])),
        Err(Ineligible::WaitingFor("test_dep".to_owned()))
    );
    assert_eq!(
        check(
            component,
            kept_off,
            &mode_modules,
            &settled(&catalog, kept_off, &[], &[])
        ),
        Ok(())
    );
}

/// A dependency that ended with no result, or that gets no task, lets what depends on it run, as
/// ace3 counts a dependency that declined, was skipped, failed or doesn't take the observable as met
/// (PLAN.md decision 30); one that was cancelled leaves it waiting (ace3 #846). In both of the
/// declarations' modes: applied, where a declined dependency gets no task, and audited, where its
/// task is queued and ends skipped.
#[tokio::test]
async fn a_dependency_that_stores_no_result_lets_its_dependents_run() {
    use ace_core::takes::TakesMode;
    for takes in [TakesMode::Applied, TakesMode::Audit] {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        let orchestrator = Orchestrator::new(Catalog::new(settles::manifests()), settles_modes())
            .with_takes(takes);
        let mut tx = db.begin().await.expect("begins");
        let new_root = tree::NewRoot::new("settles");
        tree::create_root(&mut tx, &new_root)
            .await
            .expect("creates");
        let root = new_root.id;
        for (kind, value, directives) in [
            (ObservableKind::Fqdn, "result.example", &[][..]),
            (ObservableKind::Fqdn, "skipped.example", &[]),
            (ObservableKind::Fqdn, "failed.example", &[]),
            (ObservableKind::Fqdn, "expired.example", &[]),
            (ObservableKind::Fqdn, "cancelled.example", &[]),
            (
                ObservableKind::Fqdn,
                "declined.example",
                &[settles::DECLINE],
            ),
            (ObservableKind::Fqdn, "kept-off.example", &[settles::SKIP]),
            (ObservableKind::File, EMAIL_SHA256, &[]),
        ] {
            let mut observable = ace_results::NewObservable::new(kind, value);
            observable.directives = strings(directives);
            tree::upsert_observable(&mut tx, root, &observable)
                .await
                .expect("adds");
        }
        orchestrator.start(&mut tx, root).await.expect("starts");
        tx.commit().await.expect("commits");
        let state = |module: &'static str, value: &'static str| async move {
            tasks_of(db, root)
                .await
                .into_iter()
                .find(|(m, v, _)| m == module && v == value)
                .map(|(_, _, state)| state)
        };
        let what = format!("{takes:?}");
        let queued = Some("queued".to_owned());
        // waiting on the dependency's task
        assert_eq!(state("test_dep", "result.example").await, queued, "{what}");
        assert_eq!(
            state("test_dependent", "result.example").await,
            None,
            "{what}"
        );
        // no task for a dependency that doesn't take the observable: met at once
        assert_eq!(state("test_dep", "kept-off.example").await, None, "{what}");
        assert_eq!(
            state("test_dependent", "kept-off.example").await,
            queued,
            "{what}: a directive keeps the dependency off"
        );
        assert_eq!(
            state("test_dependent", EMAIL_SHA256).await,
            queued,
            "{what}: the dependency doesn't take files"
        );
        // its declaration declines it: no task when applied, a marked one when audited
        if takes == TakesMode::Applied {
            assert_eq!(state("test_dep", "declined.example").await, None, "{what}");
            assert_eq!(
                state("test_dependent", "declined.example").await,
                queued,
                "{what}: declined"
            );
        } else {
            assert_eq!(
                state("test_dep", "declined.example").await,
                queued,
                "{what}"
            );
            assert_eq!(
                state("test_dependent", "declined.example").await,
                None,
                "{what}"
            );
        }

        let worker = worker(&test_db, "w", &["test_dep"], Duration::from_secs(60))
            .await
            .with_ended(std::sync::Arc::new(orchestrator.clone()));
        // every task of the dependency, claimed at once and ended one at a time below
        let mut claimed = Vec::new();
        while let Some(task) = worker.claim().await.expect("claims") {
            claimed.push(task);
        }
        let task_on = |value: &'static str| {
            let claimed = &claimed;
            async move {
                let id: i64 = sqlx::query_scalar(
                    "SELECT t.id FROM queue.tasks t
                     JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
                     WHERE t.root_id = $1 AND o.value = $2 AND t.module = 'test_dep'",
                )
                .bind(root)
                .bind(value)
                .fetch_one(db.pool())
                .await
                .expect("a task");
                claimed
                    .iter()
                    .find(|task: &&ace_core::queue::Task| task.id.0 == id)
                    .expect("claimed")
                    .clone()
            }
        };

        // a result
        let task = task_on("result.example").await;
        let mut tx = db.begin().await.expect("begins");
        orchestrator
            .land_result(
                &mut tx,
                &worker,
                &task,
                &result(json!({
                    "analysis_type": "test_stub",
                    "schema_version": 1,
                    "details": {},
                })),
            )
            .await
            .expect("lands");
        tx.commit().await.expect("commits");
        assert_eq!(
            state("test_dependent", "result.example").await,
            queued,
            "{what}"
        );
        assert_eq!(
            state("test_chained", "result.example").await,
            None,
            "{what}: waits on test_dependent, which waited itself"
        );

        // skipped, which is how a declined task ends when audited
        let task = task_on("skipped.example").await;
        worker.complete(task.id).await.expect("skips");
        assert_eq!(
            state("test_dependent", "skipped.example").await,
            queued,
            "{what}"
        );
        if takes == TakesMode::Audit {
            let task = task_on("declined.example").await;
            worker.complete(task.id).await.expect("skips");
            assert_eq!(
                state("test_dependent", "declined.example").await,
                queued,
                "{what}: declined"
            );
        }

        // failed
        let task = task_on("failed.example").await;
        worker.fail(task.id, "it broke").await.expect("fails");
        assert_eq!(
            state("test_dependent", "failed.example").await,
            queued,
            "{what}"
        );

        // its lease ran out on its last attempt, as when it passes its deadline
        let task = task_on("expired.example").await;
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
        assert_eq!(reaped.failed, [task.id], "{what}");
        assert_eq!(
            state("test_dependent", "expired.example").await,
            queued,
            "{what}"
        );

        // cancelled: it may run again, so what depends on it waits
        let task = task_on("cancelled.example").await;
        worker.cancelled(task.id).await.expect("cancels");
        assert_eq!(
            state("test_dep", "cancelled.example").await.as_deref(),
            Some("cancelled"),
            "{what}"
        );
        assert_eq!(
            state("test_dependent", "cancelled.example").await,
            None,
            "{what}: a cancelled dependency"
        );
    }
}

/// A dependency its automation limit holds gets no task, which ace3 counts as met: its `accepts`
/// is false over the limit (PLAN.md decision 30).
#[tokio::test]
async fn a_dependency_its_automation_limit_holds_lets_its_dependents_run() {
    use ace_sdk::Component;
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let components = settles::manifests().into_iter().map(|manifest| {
        let component = Component::of(manifest);
        if component.key == "test_dep" {
            Component {
                automation_limit: Some(1),
                ..component
            }
        } else {
            component
        }
    });
    let orchestrator = Orchestrator::new(Catalog::of(components), settles_modes());
    let (root, _) = root_with(
        db,
        "settles",
        &[
            (ObservableKind::Fqdn, "a.example"),
            (ObservableKind::Fqdn, "b.example"),
        ],
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    let tasks = tasks_of(db, root).await;
    let state = |module: &str, value: &str| {
        tasks
            .iter()
            .find(|(m, v, _)| m == module && v == value)
            .map(|(_, _, state)| state.as_str())
    };
    // the first takes the one place and its dependent waits; the second is held, and its runs
    assert_eq!(state("test_dep", "a.example"), Some("queued"));
    assert_eq!(state("test_dependent", "a.example"), None);
    assert_eq!(state("test_dep", "b.example"), None);
    assert_eq!(state("test_dependent", "b.example"), Some("queued"));
}
