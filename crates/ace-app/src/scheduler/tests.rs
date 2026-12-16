//! PLAN.md 6.7's Done check: each scheduled task runs once through the scheduler, as the component it
//! acts as, and does what ace3's does: `bucket_gc` deletes the unheld objects and expired holds and keeps
//! a held one, `yara_qa_prune` removes the expired QA matches with their holds and an audit row and keeps
//! a live one, `bucket_orphans` deletes bytes no index row names, and `bucket_verify` records an intact
//! object and fails on a corrupt one, which it keeps, `email_archive_partitions` drops the email archive's
//! old weeks and makes those ahead, and `nrd_refresh` rebuilds the newly registered
//! domains list as ace3's refresh did. SVS's tasks each run once too: the catalog's refresh, the run
//! timers, and (7.10 batch 8) the coverage refresh and the daily coverage snapshot. Then the scheduler's own rules: one run across
//! replicas, missed due times run once, a lease no run starts under, an abandoned run, a hung task
//! stopped at its timeout without holding up another, a bounded shutdown, and the overlay's section.
//!
//! The bucket is shared with the other tests, so each test's bucket has a pool of its own and only
//! that one, and the bytes it puts are its own.

use std::sync::atomic::{AtomicUsize, Ordering};

use ace_core::bucket::{Bucket, BucketSettings, Hold, PoolConfig, Retention};
use ace_core::testing::TestDb;
use ace_results::Sha256;
use ace_store::{BucketConfig, NodeCache, Store};
use chrono::Timelike;
use sha2::Digest;

use super::*;

struct Fixture {
    test_db: TestDb,
    _cache: tempfile::TempDir,
    service: Service,
    bucket: Bucket,
    pool: String,
}

impl Fixture {
    async fn new() -> Fixture {
        let test_db = TestDb::new().await;
        let cache = tempfile::tempdir().expect("a cache directory");
        let store = Store::new(
            &BucketConfig::from_env().expect("the ACE_RS_BUCKET_* variables"),
            NodeCache::new(cache.path(), 1 << 30).expect("a cache"),
        )
        .await;
        let pool = format!("test-{}", uuid::Uuid::new_v4().simple());
        let settings = BucketSettings {
            orphan_grace: Duration::ZERO,
            gc_batch_pause: Duration::from_millis(10),
            pools: [(
                pool.clone(),
                PoolConfig {
                    retention: Retention::Held {
                        grace: Duration::ZERO,
                    },
                },
            )]
            .into(),
            ..BucketSettings::default()
        };
        let orchestrator = ace_core::orchestrator::Orchestrator::new(
            ace_core::eligibility::Catalog::new(vec![]),
            ace_core::modes::Modes::ace3(),
        );
        Fixture {
            service: Service::new(test_db.db().clone(), orchestrator),
            bucket: Bucket::new(test_db.db().clone(), store, settings),
            _cache: cache,
            test_db,
            pool,
        }
    }

    fn db(&self) -> &Db {
        self.test_db.db()
    }

    /// A scheduler for these tasks, which come due on their schedules only half an hour from now
    /// (`off_the_turn`).
    fn scheduler(&self, tasks: Vec<Configured>, node: &str) -> Scheduler {
        Scheduler {
            node: node.to_owned(),
            poll: Duration::from_millis(50),
            // hang guard: a stop waits this long for its runs to record their ends, and each record
            // may take as long; 2 s and 5 s dropped a run's "stopped" when the database was slow to
            // take it (issue #49)
            stop_wait: Duration::from_secs(60),
            record_timeout: Duration::from_secs(60),
            ..Scheduler::new(
                self.db().clone(),
                self.service.clone(),
                self.bucket.clone(),
                tasks.into_iter().map(off_the_turn).collect(),
            )
        }
    }

    /// Bytes no other test puts.
    fn unique(&self, what: &str) -> Vec<u8> {
        format!("{what} {} {}", self.pool, uuid::Uuid::new_v4()).into_bytes()
    }

    async fn object_exists(&self, sha256: &Sha256) -> (bool, bool) {
        let indexed = self
            .bucket
            .object(&self.pool, sha256)
            .await
            .expect("reads the index")
            .is_some();
        let stored = self
            .bucket
            .store()
            .exists(&self.pool, sha256)
            .await
            .expect("asks the bucket");
        (indexed, stored)
    }

    async fn clean_up(&self) {
        let store = self.bucket.store();
        for key in store.list(&format!("{}/", self.pool)).await.expect("lists") {
            store.delete_key(&key).await.expect("deletes");
        }
    }
}

/// The core's task called `name`, configured with no overlay section.
fn builtin(name: &str) -> Configured {
    configure(&Task::builtin(), &BTreeMap::new())
        .expect("the defaults configure")
        .into_iter()
        .find(|t| t.task.name == name)
        .expect("a core task")
}

/// `task` due next 29 to 30 minutes after it's made, and hourly after that, at the minute half an
/// hour from now. On its own schedule a task comes due again at the next minute's or hour's turn: a
/// run a test made due, claimed before the turn and ended after it, is followed at once by a second
/// run the test didn't make, and the test's count of runs, or its read of what the last one did,
/// depends on when it ran. Half an hour is far past how long any of these tests runs. The
/// schedule's text stays the task's own, since the tasks' rows and `monitor_scheduler`'s
/// records show it and the scheduler, finding it unchanged, keeps the due time the test set; and it
/// stays hourly, so a task due hours ago has missed due times for a claim to skip.
fn off_the_turn(mut task: Configured) -> Configured {
    let minute = (Utc::now() + chrono::Duration::minutes(30)).minute();
    task.cron = Arc::new(
        croner::parser::CronParser::new()
            .parse(&format!("{minute} * * * *"))
            .expect("an hourly schedule"),
    );
    task
}

/// Makes the task due an hour ago.
async fn make_due(db: &Db, task: &Configured) {
    scheduler::ensure(db, &task.task.name, &task.schedule, &|now| task.next(now))
        .await
        .expect("records the task");
    sqlx::query("UPDATE scheduler.tasks SET due_at = now() - interval '1 hour' WHERE name = $1")
        .bind(&task.task.name)
        .execute(db.pool())
        .await
        .expect("makes it due");
}

/// Waits until `task` has `count` ended runs, and returns its runs, newest first.
async fn ended_runs(db: &Db, task: &str, count: usize) -> Vec<scheduler::Run> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let runs = scheduler::runs(db, task, 100)
            .await
            .expect("reads the runs");
        if runs.iter().filter(|r| r.ended_at.is_some()).count() >= count {
            return runs;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{task} didn't run: {runs:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Runs the scheduler with these tasks until `task` has run once, and returns its run.
async fn run_once(fixture: &Fixture, tasks: Vec<Configured>, task: &str) -> scheduler::Run {
    let stop = CancellationToken::new();
    let running = tokio::spawn(fixture.scheduler(tasks, "test/1").run(stop.clone()));
    let runs = ended_runs(fixture.db(), task, 1).await;
    stop.cancel();
    running.await.expect("the scheduler stops");
    assert_eq!(runs.len(), 1, "{runs:?}");
    runs.into_iter().next().expect("a run")
}

fn sha256_of(bytes: &[u8]) -> Sha256 {
    Sha256(sha2::Sha256::digest(bytes).into())
}

#[tokio::test]
async fn bucket_gc_deletes_what_nothing_holds_and_keeps_what_something_does() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let held = fixture.unique("held");
    let unheld = fixture.unique("unheld");
    let lapsed = fixture.unique("lapsed");
    fixture
        .bucket
        .put_bytes(pool, &held, Some(&Hold::new("test", "keeps")))
        .await
        .expect("puts");
    // a hold that lapsed on an object another hold keeps: GC prunes its row
    fixture
        .bucket
        .hold(
            pool,
            &sha256_of(&held),
            &Hold::new("test", "old").until(Utc::now() - chrono::Duration::hours(1)),
        )
        .await
        .expect("holds");
    fixture
        .bucket
        .put_bytes(pool, &unheld, None)
        .await
        .expect("puts");
    fixture
        .bucket
        .put_bytes(
            pool,
            &lapsed,
            Some(&Hold::new("test", "lapsed").until(Utc::now() - chrono::Duration::hours(1))),
        )
        .await
        .expect("puts");
    let task = builtin("bucket_gc");
    make_due(fixture.db(), &task).await;

    let run = run_once(&fixture, vec![task], "bucket_gc").await;

    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    assert_eq!(
        run.summary,
        Some(json!({pool.as_str(): {"deleted": 2, "holds_pruned": 1}}))
    );
    assert_eq!(fixture.object_exists(&sha256_of(&held)).await, (true, true));
    assert_eq!(
        fixture.object_exists(&sha256_of(&unheld)).await,
        (false, false)
    );
    assert_eq!(
        fixture.object_exists(&sha256_of(&lapsed)).await,
        (false, false)
    );
    let holds: i64 = sqlx::query_scalar("SELECT count(*) FROM store.holds WHERE pool = $1")
        .bind(pool)
        .fetch_one(fixture.db().pool())
        .await
        .expect("counts");
    assert_eq!(holds, 1, "the lapsed holds went, the live one stayed");
    // GC writes no audit row (ace_service's maintenance docs say why)
    let audit: i64 = sqlx::query_scalar("SELECT count(*) FROM service.audit")
        .fetch_one(fixture.db().pool())
        .await
        .expect("counts");
    assert_eq!(audit, 0);
    fixture.clean_up().await;
}

#[tokio::test]
async fn yara_qa_prune_removes_the_expired_matches_with_their_holds_and_an_audit_row() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let expired_sha = sha256_of(&fixture.unique("expired")).to_hex();
    let live_sha = sha256_of(&fixture.unique("live")).to_hex();
    let root = uuid::Uuid::new_v4();
    let mut ids = BTreeMap::new();
    for (sha256, version, expires) in [(&expired_sha, "v1", -1), (&live_sha, "v1", 29)] {
        // the index rows and holds the recorder would have written, without the bytes
        sqlx::query("INSERT INTO store.objects (pool, sha256, size) VALUES ('alert_files', $1, 1)")
            .bind(sha256)
            .execute(db.pool())
            .await
            .expect("an object row");
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO yara.qa_matches (signature_uuid, signature_version, rule, namespace, sha256,
                 file_path, root_id, observable_id, match, expires_at)
             VALUES ('rule-uuid', $1, 'qa_rule', 'ns', $2, 'a.txt', $3, 1, '{}',
                     now() + make_interval(days => $4))
             RETURNING id",
        )
        .bind(version)
        .bind(sha256)
        .bind(root)
        .bind(expires)
        .fetch_one(db.pool())
        .await
        .expect("a QA match");
        sqlx::query(
            "INSERT INTO store.holds (pool, sha256, holder_kind, holder_id, expires_at)
             VALUES ('alert_files', $1, 'yara_qa', $2, now() + make_interval(days => $3))",
        )
        .bind(sha256)
        .bind(id.to_string())
        .bind(expires)
        .execute(db.pool())
        .await
        .expect("its hold");
        ids.insert(sha256.clone(), id);
    }
    let task = builtin("yara_qa_prune");
    make_due(db, &task).await;

    let run = run_once(&fixture, vec![task], "yara_qa_prune").await;

    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    assert_eq!(run.summary, Some(json!({"removed": 1, "batches": 1})));
    let left: Vec<i64> = sqlx::query_scalar("SELECT id FROM yara.qa_matches ORDER BY id")
        .fetch_all(db.pool())
        .await
        .expect("reads");
    assert_eq!(left, [ids[&live_sha]]);
    let holds: Vec<String> =
        sqlx::query_scalar("SELECT holder_id FROM store.holds WHERE holder_kind = 'yara_qa'")
            .fetch_all(db.pool())
            .await
            .expect("reads");
    assert_eq!(holds, [ids[&live_sha].to_string()]);
    let audit: (serde_json::Value, String, String, String, serde_json::Value) = sqlx::query_as(
        "SELECT actor::jsonb, action, target_kind, target_id, before FROM service.audit",
    )
    .fetch_one(db.pool())
    .await
    .expect("one audit row");
    assert_eq!(
        audit,
        (
            json!({"kind": "internal", "id": "scheduler:yara_qa_prune"}),
            "prune_qa_matches".to_owned(),
            "yara_qa_matches".to_owned(),
            "expired".to_owned(),
            json!({"matches": [{"id": ids[&expired_sha], "signature_version": "v1",
                                "sha256": expired_sha, "root": root}]}),
        )
    );
}

/// ace3's `daily/file-collection-prune` (PLAN.md 7.9): a collection that completed past its retention lets
/// go of its file, which the alert that asked for it keeps; a newer one's stays, and the run has its audit
/// row as `scheduler:file_collection_prune`.
#[tokio::test]
async fn file_collection_prune_lets_go_of_old_collections_files() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let root = ace_core::tree::NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");
    let mut ids = Vec::new();
    for (sha256, days) in [("a".repeat(64), 8), ("b".repeat(64), 1)] {
        sqlx::query("INSERT INTO store.objects (pool, sha256, size) VALUES ('alert_files', $1, 1)")
            .bind(&sha256)
            .execute(db.pool())
            .await
            .expect("an object");
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO queue.actions
                 (kind, handler, observable_type, observable_value, status, result, updated_at,
                  file_sha256, file_size, file_name)
             VALUES ('file_collection', 'edr', 'file_location', 'h@c:\\x', 'COMPLETED', 'SUCCESS',
                     now() - make_interval(days => $2), $1, 1, 'x')
             RETURNING id",
        )
        .bind(&sha256)
        .bind(days)
        .fetch_one(db.pool())
        .await
        .expect("a collection");
        for (kind, holder) in [
            ("file_collection", id.to_string()),
            ("root", root.id.to_string()),
        ] {
            sqlx::query(
                "INSERT INTO store.holds (pool, sha256, holder_kind, holder_id) VALUES ('alert_files', $1, $2, $3)",
            )
            .bind(&sha256)
            .bind(kind)
            .bind(holder)
            .execute(db.pool())
            .await
            .expect("a hold");
        }
        ids.push((id, sha256));
    }
    let task = builtin("file_collection_prune");
    make_due(db, &task).await;

    let run = run_once(&fixture, vec![task], "file_collection_prune").await;

    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    assert_eq!(run.summary, Some(json!({"released": 1, "batches": 1})));
    let holds: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds ORDER BY holder_kind, holder_id",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let mut expected = vec![
        ("file_collection".to_owned(), ids[1].0.to_string()),
        ("root".to_owned(), root.id.to_string()),
        ("root".to_owned(), root.id.to_string()),
    ];
    expected.sort();
    assert_eq!(holds, expected);
    let audit: (serde_json::Value, String, String, serde_json::Value) =
        sqlx::query_as("SELECT actor::jsonb, action, target_kind, before FROM service.audit")
            .fetch_one(db.pool())
            .await
            .expect("one audit row");
    assert_eq!(
        (audit.0, audit.1.as_str(), audit.2.as_str()),
        (
            json!({"kind": "internal", "id": "scheduler:file_collection_prune"}),
            "prune_file_collections",
            "file_collections"
        )
    );
    assert_eq!(audit.3["retention_days"], 7);
    assert_eq!(audit.3["collections"][0]["id"], ids[0].0);
}

/// ace3's `daily/svs-validations-prune` (PLAN.md 7.10 batch 3): a validation that finished past
/// `svs.yara.retention_days` goes with its rows; a newer one and one still queued stay, and the run has its
/// audit row as `scheduler:svs_validations_prune`.
#[tokio::test]
async fn svs_validations_prune_removes_old_validations() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let mut uuids = Vec::new();
    for (head, state, days) in [
        ("a", "completed", 91),
        ("b", "failed", 1),
        ("c", "queued", 200),
    ] {
        let uuid = uuid::Uuid::new_v4();
        let finished = state != "queued";
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO svs.validations
                 (uuid, repository, base_sha, head_sha, branch, requested_by, state, active_key,
                  created_at, finished_at)
             VALUES ($1, 'rules', repeat('0', 40), repeat($2, 40), 'main',
                     '{\"kind\": \"internal\", \"id\": \"test\"}', $3::svs.validation_state,
                     CASE WHEN $4 THEN NULL ELSE repeat($2, 64) END,
                     now() - make_interval(days => $5), CASE WHEN $4 THEN now() - make_interval(days => $5) END)
             RETURNING id",
        )
        .bind(uuid)
        .bind(head)
        .bind(state)
        .bind(finished)
        .bind(days)
        .fetch_one(db.pool())
        .await
        .expect("a validation");
        sqlx::query(
            "INSERT INTO svs.validation_results
                 (validation_id, sha256, rule_uuid, rule_name, base, head, raw_base, raw_head, category)
             VALUES ($1, repeat('d', 64), 'r', 'rule', 'match', 'miss', true, false, 'regression')",
        )
        .bind(id)
        .execute(db.pool())
        .await
        .expect("a result");
        uuids.push(uuid);
    }
    let task = builtin("svs_validations_prune");
    make_due(db, &task).await;

    let run = run_once(&fixture, vec![task], "svs_validations_prune").await;

    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    assert_eq!(run.summary, Some(json!({"removed": 1, "batches": 1})));
    let left: Vec<uuid::Uuid> = sqlx::query_scalar("SELECT uuid FROM svs.validations ORDER BY id")
        .fetch_all(db.pool())
        .await
        .expect("reads");
    assert_eq!(left, uuids[1..]);
    let results: i64 = sqlx::query_scalar("SELECT count(*) FROM svs.validation_results")
        .fetch_one(db.pool())
        .await
        .expect("reads");
    assert_eq!(results, 2);
    let audit: (serde_json::Value, String, String, serde_json::Value) =
        sqlx::query_as("SELECT actor::jsonb, action, target_kind, before FROM service.audit")
            .fetch_one(db.pool())
            .await
            .expect("one audit row");
    assert_eq!(
        (audit.0, audit.1.as_str(), audit.2.as_str()),
        (
            json!({"kind": "internal", "id": "scheduler:svs_validations_prune"}),
            "prune_svs_validations",
            "svs_validations"
        )
    );
    assert_eq!(audit.3["retention_days"], 90);
    assert_eq!(audit.3["validations"], json!([uuids[0]]));
}

/// A catalog repository for the refresh's tests: a bare origin with a working clone, and a file of one
/// test in it.
fn art_repository(root: &std::path::Path) -> ace_core::testing::rule_repo::RuleRepo {
    let repo = ace_core::testing::rule_repo::RuleRepo::new(root);
    repo.commit(
        &[(
            "atomics/T1003/T1003.yaml",
            "attack_technique: T1003\ndisplay_name: OS Credential Dumping\natomic_tests:\n\
             - name: Dump\n  auto_generated_guid: aaaaaaaa-1111-4111-8111-111111111111\n  \
             supported_platforms: [windows]\n  executor: {name: powershell, command: whoami}\n",
        )],
        "main",
    );
    repo
}

fn art_catalog(
    mirrors: &std::path::Path,
    repositories: &[(&str, String)],
) -> ace_core::svs::catalog::CatalogConfig {
    let section = ace_sdk::SvsCatalogSection {
        repositories: repositories
            .iter()
            .map(|(name, url)| {
                (
                    (*name).to_owned(),
                    ace_sdk::SvsCatalogRepository {
                        url: url.clone(),
                        branch: "main".to_owned(),
                        ssh_key: None,
                    },
                )
            })
            .collect(),
        mirror_dir: Some(mirrors.to_path_buf()),
        ..ace_sdk::SvsCatalogSection::default()
    };
    ace_core::svs::catalog::CatalogConfig::from_section(&section).expect("valid settings")
}

async fn catalog_guids(db: &Db) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT repository, guid::text FROM svs.catalog_tests WHERE removed_at IS NULL ORDER BY 1, 2",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

/// test_catalog.py's `test_the_service_refreshes_the_catalog` (PLAN.md 7.10 batch 4): ace3's
/// `service_svs` refreshes the catalog every `svs.catalog.refresh_interval_seconds`; here the scheduler's
/// `svs_catalog_refresh` does, every five minutes, and its store has its audit row as the task's
/// component.
#[tokio::test]
async fn svs_catalog_refresh_reads_the_catalog() {
    let mut fixture = Fixture::new().await;
    let tmp = tempfile::tempdir().expect("a directory");
    let repo = art_repository(&tmp.path().join("art"));
    fixture.service = fixture.service.clone().with_catalog(art_catalog(
        &tmp.path().join("mirrors"),
        &[("art", repo.origin.to_string_lossy().into_owned())],
    ));
    let db = fixture.db();
    let task = builtin("svs_catalog_refresh");
    make_due(db, &task).await;

    let run = run_once(&fixture, vec![task], "svs_catalog_refresh").await;

    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    assert_eq!(
        run.summary,
        Some(json!({
            "repositories": 1, "refreshed": 1, "retired": 0, "failed": 0,
            "added": 1, "changed": 0, "removed": 0,
        }))
    );
    assert_eq!(
        catalog_guids(db).await,
        [(
            "art".to_owned(),
            "aaaaaaaa-1111-4111-8111-111111111111".to_owned()
        )]
    );
    let audit: (serde_json::Value, String, String, String) =
        sqlx::query_as("SELECT actor::jsonb, action, target_kind, target_id FROM service.audit")
            .fetch_one(db.pool())
            .await
            .expect("one audit row");
    assert_eq!(
        (
            audit.0,
            audit.1.as_str(),
            audit.2.as_str(),
            audit.3.as_str()
        ),
        (
            json!({"kind": "internal", "id": "scheduler:svs_catalog_refresh"}),
            "store_svs_catalog",
            "svs_catalog_repository",
            "art"
        )
    );
}

/// A run registered an hour ago whose launcher never started it, as the lifecycle leaves one, and its
/// state now.
async fn stale_run(db: &Db) -> uuid::Uuid {
    sqlx::query_scalar(
        "INSERT INTO svs.runs
             (uuid, test_guid, platform, test_content_hash, catalog_commit, state, marker, launcher,
              created_at, observation_seconds, attribution_seconds)
         VALUES (gen_random_uuid(), gen_random_uuid(), 'windows', repeat('0', 64), repeat('a', 40),
                 'created', $1, 'art', now() - interval '1 hour', 3600, 90000)
         RETURNING uuid",
    )
    .bind(ace_core::svs::markers::new_marker())
    .fetch_one(db.pool())
    .await
    .expect("adds a run")
}

async fn run_state(db: &Db, run: uuid::Uuid) -> String {
    sqlx::query_scalar("SELECT state::text FROM svs.runs WHERE uuid = $1")
        .bind(run)
        .fetch_one(db.pool())
        .await
        .expect("the run")
}

/// test_runs.py's `test_the_service_moves_runs` (PLAN.md 7.10 batch 5): ace3's `service_svs` moves runs on
/// by time every 30 seconds, as `svs_run_timers` does every minute, each move with its audit row as the
/// task's component.
#[tokio::test]
async fn svs_run_timers_move_runs() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let run = stale_run(db).await;
    let task = builtin("svs_run_timers");
    make_due(db, &task).await;

    let ran = run_once(&fixture, vec![task], "svs_run_timers").await;

    assert_eq!(ran.outcome.as_deref(), Some("succeeded"), "{ran:?}");
    assert_eq!(
        ran.summary,
        Some(json!({
            "timed_out": 1, "ended": 0, "closed": 0, "expired_windows": 0, "alerts_closed": 0,
            "late_alerts_closed": 0, "maintenance_alerts_closed": 0, "results_computed": 0,
            "pruned_refusals": 0, "failed": 0,
        }))
    );
    assert_eq!(run_state(db, run).await, "closed");
    let audit: (serde_json::Value, String, String, String) =
        sqlx::query_as("SELECT actor::jsonb, action, target_kind, target_id FROM service.audit")
            .fetch_one(db.pool())
            .await
            .expect("one audit row");
    assert_eq!(
        audit,
        (
            json!({"kind": "internal", "id": "scheduler:svs_run_timers"}),
            "run_svs_timers".to_owned(),
            "svs_run".to_owned(),
            run.to_string()
        )
    );
}

/// test_runs.py's `test_the_run_timer_runs_until_stopped_and_survives_a_failure`: a pass in which a run
/// can't be moved fails, saying why, with the other run still moved; the task stays scheduled, and its
/// next pass moves the run once it can be.
#[tokio::test]
async fn svs_run_timers_survive_a_failure() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let stuck = stale_run(db).await;
    let other = stale_run(db).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION svs.broken_run() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'database went away'; END $$;
         CREATE TRIGGER broken BEFORE UPDATE ON svs.runs FOR EACH ROW
             WHEN (OLD.uuid = '{stuck}') EXECUTE FUNCTION svs.broken_run();"
    )))
    .execute(db.pool())
    .await
    .expect("breaks the run");
    let task = builtin("svs_run_timers");
    make_due(db, &task).await;
    let stop = CancellationToken::new();
    let running = tokio::spawn(
        fixture
            .scheduler(vec![task.clone()], "test/1")
            .run(stop.clone()),
    );

    let runs = ended_runs(db, "svs_run_timers", 1).await;
    assert_eq!(runs[0].outcome.as_deref(), Some("failed"), "{runs:?}");
    let error = runs[0].error.clone().expect("an error");
    assert!(
        error.starts_with("1 moves failed, the first: ") && error.contains("database went away"),
        "{error}"
    );
    assert_eq!(runs[0].summary.as_ref().expect("a summary")["timed_out"], 1);
    assert_eq!(
        (run_state(db, stuck).await, run_state(db, other).await),
        ("created".to_owned(), "closed".to_owned())
    );

    // the run can move again; the task's next pass moves it
    sqlx::raw_sql("DROP TRIGGER broken ON svs.runs")
        .execute(db.pool())
        .await
        .expect("mends the run");
    make_due(db, &task).await;
    let runs = ended_runs(db, "svs_run_timers", 2).await;
    stop.cancel();
    running.await.expect("the scheduler stops");
    assert_eq!(runs[0].outcome.as_deref(), Some("succeeded"), "{runs:?}");
    assert_eq!(run_state(db, stuck).await, "closed");
}

/// A service pinned to ace3's test ATT&CK release, v99.0, whose coverage is five rows.
fn pinned(fixture: &mut Fixture) {
    fixture.service = fixture
        .service
        .clone()
        .with_attack_catalog(Arc::new(ace_core::testing::attack_catalog()));
}

async fn coverage_rows(db: &Db) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM svs.coverage")
        .fetch_one(db.pool())
        .await
        .expect("counts")
}

/// test_coverage.py's `test_the_service_refreshes_coverage` (PLAN.md 7.10 batch 8): ace3's `service_svs`
/// recomputes coverage every `svs.coverage.refresh_interval_seconds`; here the scheduler's
/// `svs_coverage_refresh` does, every two minutes, with its audit row as the task's component.
#[tokio::test]
async fn svs_coverage_refresh_refreshes_coverage() {
    let mut fixture = Fixture::new().await;
    pinned(&mut fixture);
    let db = fixture.db();
    let task = builtin("svs_coverage_refresh");
    make_due(db, &task).await;

    let run = run_once(&fixture, vec![task], "svs_coverage_refresh").await;

    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    assert_eq!(
        run.summary,
        Some(json!({
            "attack_release": "v99.0", "rows": 5, "changed": 5, "inserted": 5, "retired": 0,
            "skipped_tests": 0, "worklist_rows": 0, "worklist_changed": 0,
        }))
    );
    assert_eq!(coverage_rows(db).await, 5);
    // as of the run's time, which is the database's, not the host's
    assert_eq!(refreshed_at(db).await, Some(run.started_at));
    let audit: (serde_json::Value, String, String) =
        sqlx::query_as("SELECT actor::jsonb, action, target_kind FROM service.audit")
            .fetch_one(db.pool())
            .await
            .expect("one audit row");
    assert_eq!(
        audit,
        (
            json!({"kind": "internal", "id": "scheduler:svs_coverage_refresh"}),
            "refresh_svs_coverage".to_owned(),
            "svs_coverage".to_owned()
        )
    );
}

/// test_coverage.py's `test_the_refresher_survives_a_failure`: a refresh that fails records why and fails
/// its run; the task stays scheduled, and its next run refreshes once it can. ace3 patches the tags'
/// reader to raise; here the database refuses coverage's rows.
#[tokio::test]
async fn svs_coverage_refresh_survives_a_failure() {
    let mut fixture = Fixture::new().await;
    pinned(&mut fixture);
    let db = fixture.db();
    sqlx::raw_sql(
        "CREATE FUNCTION svs.boom() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'boom'; END $$;
         CREATE TRIGGER boom BEFORE INSERT ON svs.coverage
             FOR EACH ROW EXECUTE FUNCTION svs.boom();",
    )
    .execute(db.pool())
    .await
    .expect("breaks coverage");
    let task = builtin("svs_coverage_refresh");
    make_due(db, &task).await;
    let stop = CancellationToken::new();
    let running = tokio::spawn(
        fixture
            .scheduler(vec![task.clone()], "test/1")
            .run(stop.clone()),
    );

    let runs = ended_runs(db, "svs_coverage_refresh", 1).await;
    assert_eq!(runs[0].outcome.as_deref(), Some("failed"), "{runs:?}");
    assert!(
        runs[0].error.as_deref().is_some_and(|e| e.contains("boom")),
        "{runs:?}"
    );
    assert_eq!(coverage_rows(db).await, 0);
    let recorded: Option<String> =
        sqlx::query_scalar("SELECT error FROM svs.coverage_state WHERE id = 1")
            .fetch_one(db.pool())
            .await
            .expect("the refresh's state");
    assert!(recorded.is_some_and(|e| e.contains("boom")));

    // the database is back; the task's next run refreshes
    sqlx::raw_sql("DROP TRIGGER boom ON svs.coverage")
        .execute(db.pool())
        .await
        .expect("mends coverage");
    make_due(db, &task).await;
    let runs = ended_runs(db, "svs_coverage_refresh", 2).await;
    stop.cancel();
    running.await.expect("the scheduler stops");
    assert_eq!(runs[0].outcome.as_deref(), Some("succeeded"), "{runs:?}");
    assert_eq!(coverage_rows(db).await, 5);
    let recorded: Option<String> =
        sqlx::query_scalar("SELECT error FROM svs.coverage_state WHERE id = 1")
            .fetch_one(db.pool())
            .await
            .expect("the refresh's state");
    assert_eq!(recorded, None);
}

/// ace3's `etc/cron/daily/svs-coverage-snapshot` (PLAN.md 6.7): `svs_coverage_snapshot` refreshes coverage
/// and files the day's copy, UTC, as its own component, which holds both grants.
#[tokio::test]
async fn svs_coverage_snapshot_files_the_day() {
    let mut fixture = Fixture::new().await;
    pinned(&mut fixture);
    let db = fixture.db();
    let task = builtin("svs_coverage_snapshot");
    make_due(db, &task).await;

    let run = run_once(&fixture, vec![task], "svs_coverage_snapshot").await;

    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    let summary = run.summary.expect("a summary");
    assert_eq!(
        (
            &summary["attack_release"],
            &summary["rows"],
            &summary["deleted"]
        ),
        (&json!("v99.0"), &json!(5), &json!(0))
    );
    let days: Vec<(chrono::NaiveDate, i64)> = sqlx::query_as(
        "SELECT snapshot_date, count(*) FROM svs.coverage_snapshots GROUP BY snapshot_date",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads the snapshots");
    assert_eq!(days, [(run.started_at.date_naive(), 5)]);
    assert_eq!(
        summary["snapshot_date"],
        json!(run.started_at.date_naive().to_string())
    );
    assert_eq!(refreshed_at(db).await, Some(run.started_at));
    let actions: Vec<(String, String)> =
        sqlx::query_as("SELECT actor ->> 'id', action FROM service.audit ORDER BY id")
            .fetch_all(db.pool())
            .await
            .expect("the audit rows");
    let as_task = |action: &str| {
        (
            "scheduler:svs_coverage_snapshot".to_owned(),
            action.to_owned(),
        )
    };
    assert_eq!(
        actions,
        [
            as_task("refresh_svs_coverage"),
            as_task("write_svs_coverage_snapshot")
        ]
    );
    // each coverage task holds what it does, and the refresher files no snapshot
    for (task, refresh, snapshot) in [
        ("svs_coverage_refresh", true, false),
        ("svs_coverage_snapshot", true, true),
        ("svs_run_timers", false, false),
    ] {
        let actor = builtin(task).actor;
        let holds = async |name| fixture.service.allowed(&actor, name).await.expect("checks");
        assert_eq!(
            (
                holds(&ace_service::SVS_COVERAGE_REFRESH).await,
                holds(&ace_service::SVS_COVERAGE_SNAPSHOT).await
            ),
            (refresh, snapshot),
            "{task}"
        );
    }
}

/// test_catalog.py's `test_the_refresher_runs_until_stopped_and_survives_a_failure`: a run in which a
/// repository can't be read fails, saying which, with the other repository still read; the task stays
/// scheduled, and its next run reads the repository once it can be.
#[tokio::test]
async fn svs_catalog_refresh_survives_a_failure() {
    let mut fixture = Fixture::new().await;
    let tmp = tempfile::tempdir().expect("a directory");
    let repo = art_repository(&tmp.path().join("art"));
    let late = tmp.path().join("late");
    fixture.service = fixture.service.clone().with_catalog(art_catalog(
        &tmp.path().join("mirrors"),
        &[
            ("art", repo.origin.to_string_lossy().into_owned()),
            ("late", late.join("origin").to_string_lossy().into_owned()),
        ],
    ));
    let db = fixture.db();
    let task = builtin("svs_catalog_refresh");
    make_due(db, &task).await;
    let stop = CancellationToken::new();
    let running = tokio::spawn(
        fixture
            .scheduler(vec![task.clone()], "test/1")
            .run(stop.clone()),
    );

    let runs = ended_runs(db, "svs_catalog_refresh", 1).await;
    assert_eq!(runs[0].outcome.as_deref(), Some("failed"), "{runs:?}");
    let error = runs[0].error.clone().expect("an error");
    assert!(
        error.starts_with("late: unable to fetch main of repository late"),
        "{error}"
    );
    assert_eq!(runs[0].summary.as_ref().expect("a summary")["refreshed"], 1);
    assert_eq!(catalog_guids(db).await.len(), 1, "the other was read");

    // the repository appears; the task's next run reads it
    ace_core::testing::rule_repo::RuleRepo::new(&late).commit(
        &[(
            "atomics/T1105/T1105.yaml",
            "attack_technique: T1105\natomic_tests:\n- name: Copy\n  \
             auto_generated_guid: cccccccc-3333-4333-8333-333333333333\n",
        )],
        "main",
    );
    make_due(db, &task).await;
    let runs = ended_runs(db, "svs_catalog_refresh", 2).await;
    stop.cancel();
    running.await.expect("the scheduler stops");
    assert_eq!(runs[0].outcome.as_deref(), Some("succeeded"), "{runs:?}");
    assert_eq!(
        runs[0].summary,
        Some(json!({
            "repositories": 2, "refreshed": 1, "retired": 0, "failed": 0,
            "added": 1, "changed": 0, "removed": 0,
        }))
    );
    assert_eq!(
        catalog_guids(db).await,
        [
            (
                "art".to_owned(),
                "aaaaaaaa-1111-4111-8111-111111111111".to_owned()
            ),
            (
                "late".to_owned(),
                "cccccccc-3333-4333-8333-333333333333".to_owned()
            ),
        ]
    );
}

/// The partitions of an email archive table, by name, the catchall's left out.
async fn archive_weeks(db: &Db, table: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
         WHERE i.inhparent = to_regclass($1) AND c.relname NOT LIKE '%catchall'
         ORDER BY c.relname",
    )
    .bind(format!("email_archive.{table}"))
    .fetch_all(db.pool())
    .await
    .expect("reads the partitions")
}

/// The analysis cache's day partitions (PLAN.md decision 26), as `psql`'s catalog lists them.
async fn cache_days(db: &ace_core::db::Db) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_inherits i
         JOIN pg_class c ON c.oid = i.inhrelid
         WHERE i.inhparent = to_regclass('cache.results') AND c.relname NOT LIKE '%catchall'
         ORDER BY c.relname",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads the partitions")
}

/// ace3's `daily/partitions`, its analysis cache half (PLAN.md decision 26): a day past retention goes,
/// with its rows, the days from today to three ahead are made, and a day the catchall holds rows of
/// isn't made, and the run fails naming it.
#[tokio::test]
async fn analysis_cache_partitions_drops_the_old_days_and_makes_the_ones_ahead() {
    use ace_core::cache::{DAYS_AHEAD, partition_name};
    let fixture = Fixture::new().await;
    let db = fixture.db();
    // a day forty days back, past the default 35, made by hand, holding a row
    let old = Utc::now().date_naive() - chrono::Duration::days(40);
    let old_name = partition_name(old);
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE cache.{old_name} PARTITION OF cache.results
         FOR VALUES FROM ('{old} 00:00:00+00') TO ('{} 00:00:00+00')",
        old + chrono::Duration::days(1)
    )))
    .execute(db.pool())
    .await
    .expect("makes an old day");
    sqlx::query(
        "INSERT INTO cache.results (key, module, observable_type, observable_value, envelope,
                                    created_at, expires_at)
         VALUES (sha256('old'::bytea), 'qrcode', 'file', 'x', '{}', $1, $1)",
    )
    .bind((old.and_hms_opt(12, 0, 0).expect("noon")).and_utc())
    .execute(db.pool())
    .await
    .expect("an old row");
    let task = builtin("analysis_cache_partitions");
    make_due(db, &task).await;

    let run = run_once(&fixture, vec![task], "analysis_cache_partitions").await;

    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    // the days from the run's own
    let today = run.started_at.date_naive();
    let expected: Vec<String> = (0..=DAYS_AHEAD)
        .map(|ahead| partition_name(today + chrono::Duration::days(ahead)))
        .collect();
    assert_eq!(cache_days(db).await, expected);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM cache.results")
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(rows, 0, "the old day went with its row");
    let summary = run.summary.expect("a summary");
    assert_eq!(summary["dropped"], json!([old_name]));

    // a row in the catchall of a day not yet made keeps that day from being made
    let ahead = today + chrono::Duration::days(DAYS_AHEAD + 1);
    sqlx::query(
        "INSERT INTO cache.results (key, module, observable_type, observable_value, envelope,
                                    created_at, expires_at)
         VALUES (sha256('ahead'::bytea), 'qrcode', 'file', 'y', '{}', $1, $1)",
    )
    .bind((ahead.and_hms_opt(1, 0, 0).expect("one")).and_utc())
    .execute(db.pool())
    .await
    .expect("a row past the days made");
    let done = fixture
        .service
        .maintain_analysis_cache(
            &builtin("analysis_cache_partitions").actor,
            &ace_core::cache::CacheSettings::default(),
            run.started_at + chrono::Duration::days(1),
        )
        .await
        .expect("runs");
    assert_eq!(done.problems.len(), 1, "{done:?}");
    assert!(
        done.problems[0].contains(&partition_name(ahead)),
        "{done:?}"
    );
    assert!(!cache_days(db).await.contains(&partition_name(ahead)));
    fixture.clean_up().await;
}

/// ace3's `daily/partitions`, its email archive half (PLAN.md 7.5 batch 9): the weeks past retention go,
/// with their rows, and the weeks from the oldest kept to four ahead are made in each table; a week the
/// catchall holds rows of isn't made, and the run fails naming it, as ace3's exits 1.
#[tokio::test]
async fn email_archive_partitions_drops_the_old_weeks_and_makes_the_ones_ahead() {
    use ace_core::email_archive::partitions::{WEEKS_AHEAD, partition_name};
    use ace_core::email_archive::week_of;
    let fixture = Fixture::new().await;
    let db = fixture.db();
    // a week ten weeks back, made by hand, holding a row
    let (old, old_end) = week_of(Utc::now().naive_utc() - chrono::Duration::weeks(10));
    let old_name = partition_name("archive", old);
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE email_archive.{old_name} PARTITION OF email_archive.archive
         FOR VALUES FROM ('{old}') TO ('{old_end}')"
    )))
    .execute(db.pool())
    .await
    .expect("makes an old week");
    sqlx::query(
        "INSERT INTO email_archive.archive
             (message_id_hash, hash, object_sha256, insert_date, root_id, observable_id)
         VALUES (sha256('<m>'::bytea), sha256('old'::bytea), 'x', $1, gen_random_uuid(), 1)",
    )
    .bind(old + chrono::Duration::days(1))
    .execute(db.pool())
    .await
    .expect("an old row");
    let task = builtin("email_archive_partitions");
    make_due(db, &task).await;

    let run = run_once(&fixture, vec![task], "email_archive_partitions").await;

    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    // the weeks around the run's own time
    let now = run.started_at.naive_utc();
    for table in ace_core::email_archive::partitions::TABLES {
        assert_eq!(
            archive_weeks(db, table).await,
            weeks_kept(now, table),
            "{table}"
        );
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM email_archive.archive")
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(rows, 0, "the old week went with its row");
    let summary = run.summary.expect("a summary");
    assert_eq!(summary[0]["table"], "email_archive.archive");
    assert_eq!(summary[0]["dropped"], json!([old_name]));

    // a row in the catchall for a week not yet made keeps that week from being made
    let (ahead, _) = week_of(now + chrono::Duration::weeks(WEEKS_AHEAD + 1));
    sqlx::query(
        "INSERT INTO email_archive.archive
             (message_id_hash, hash, object_sha256, insert_date, root_id, observable_id)
         VALUES (sha256('<m>'::bytea), sha256('ahead'::bytea), 'x', $1, gen_random_uuid(), 1)",
    )
    .bind(ahead + chrono::Duration::days(1))
    .execute(db.pool())
    .await
    .expect("a row past the weeks made");
    let later = run.started_at + chrono::Duration::weeks(1);
    let done = fixture
        .service
        .maintain_email_archive(
            &builtin("email_archive_partitions").actor,
            &ace_core::email_archive::ArchiveConfig::default(),
            later,
        )
        .await
        .expect("runs");
    assert_eq!(done.len(), 1, "{done:?}");
    let archive = &done[0];
    assert_eq!(archive.table, "email_archive.archive");
    assert_eq!(archive.problems.len(), 1, "{archive:?}");
    assert!(
        archive.problems[0].contains(&partition_name("archive", ahead)),
        "{archive:?}"
    );
    assert!(
        !archive_weeks(db, "archive")
            .await
            .contains(&partition_name("archive", ahead))
    );
}

/// When coverage was last refreshed as of, as its state records.
async fn refreshed_at(db: &Db) -> Option<DateTime<Utc>> {
    sqlx::query_scalar("SELECT refreshed_at FROM svs.coverage_state WHERE id = 1")
        .fetch_one(db.pool())
        .await
        .expect("the refresh's state")
}

/// The weeks of `table` a run at `now` keeps: from the oldest a row of which can still be kept, to
/// `WEEKS_AHEAD` past this one.
fn weeks_kept(now: chrono::NaiveDateTime, table: &str) -> Vec<String> {
    use ace_core::email_archive::partitions::{WEEKS_AHEAD, partition_name};
    use ace_core::email_archive::week_of;
    let (this_week, _) = week_of(now);
    let (oldest_kept, _) = week_of(now - chrono::Duration::days(30));
    let mut expected = Vec::new();
    let mut week = oldest_kept;
    while week <= this_week + chrono::Duration::weeks(WEEKS_AHEAD) {
        // the oldest week is made only while a row of it can still be kept
        if week + chrono::Duration::days(7) > now - chrono::Duration::days(30) {
            expected.push(partition_name(table, week));
        }
        week += chrono::Duration::weeks(1);
    }
    expected
}

/// Runs `task`'s job once, outside the scheduler, as a run that started at `started_at`: a run's
/// time apart from the host's, as when the two clocks disagree or a day's turn falls between the
/// claim and the job (issue #52).
async fn run_at(
    fixture: &Fixture,
    task: &Configured,
    bucket: &Bucket,
    overlay: ace_sdk::Overlay,
    started_at: DateTime<Utc>,
) -> Result<Done, String> {
    (task.task.job)(TaskContext {
        service: fixture.service.clone(),
        bucket: bucket.clone(),
        actor: task.actor.clone(),
        overlay: Arc::new(overlay),
        archive: ace_core::email_archive::ArchiveConfig::default(),
        node: "test/1".to_owned(),
        started_at,
    })
    .await
}

/// The analysis cache's partitions are the days from the run's day, not the host's.
#[tokio::test]
async fn analysis_cache_partitions_keeps_the_days_of_its_run_s_time() {
    use ace_core::cache::{DAYS_AHEAD, partition_name};
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let started_at = db.now().await.expect("reads the clock") - chrono::Duration::days(10);

    let done = run_at(
        &fixture,
        &builtin("analysis_cache_partitions"),
        &fixture.bucket,
        ace_sdk::Overlay::default(),
        started_at,
    )
    .await
    .expect("runs");

    assert_eq!(done.error, None, "{done:?}");
    let first = started_at.date_naive();
    let expected: Vec<String> = (0..=DAYS_AHEAD)
        .map(|ahead| partition_name(first + chrono::Duration::days(ahead)))
        .collect();
    assert_eq!(cache_days(db).await, expected);
}

/// The email archive's partitions are the weeks around the run's time, not the host's.
#[tokio::test]
async fn email_archive_partitions_keeps_the_weeks_of_its_run_s_time() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let started_at = db.now().await.expect("reads the clock") - chrono::Duration::weeks(5);

    let done = run_at(
        &fixture,
        &builtin("email_archive_partitions"),
        &fixture.bucket,
        ace_sdk::Overlay::default(),
        started_at,
    )
    .await
    .expect("runs");

    assert_eq!(done.error, None, "{done:?}");
    for table in ace_core::email_archive::partitions::TABLES {
        assert_eq!(
            archive_weeks(db, table).await,
            weeks_kept(started_at.naive_utc(), table),
            "{table}"
        );
    }
}

/// The coverage snapshot files the run's day, and the refresh before it is as of the run's time.
#[tokio::test]
async fn svs_coverage_snapshot_files_its_run_s_day() {
    let mut fixture = Fixture::new().await;
    pinned(&mut fixture);
    let db = fixture.db();
    let started_at = db.now().await.expect("reads the clock") - chrono::Duration::days(3);

    let done = run_at(
        &fixture,
        &builtin("svs_coverage_snapshot"),
        &fixture.bucket,
        ace_sdk::Overlay::default(),
        started_at,
    )
    .await
    .expect("runs");

    assert_eq!(
        done.summary["snapshot_date"],
        json!(started_at.date_naive().to_string())
    );
    let days: Vec<chrono::NaiveDate> =
        sqlx::query_scalar("SELECT DISTINCT snapshot_date FROM svs.coverage_snapshots")
            .fetch_all(db.pool())
            .await
            .expect("reads the snapshots");
    assert_eq!(days, [started_at.date_naive()]);
    assert_eq!(refreshed_at(db).await, Some(started_at));
}

/// The run timers time a run out by the run's time: one registered an hour ago isn't past its
/// start timeout, of 30 minutes, at a run's time two hours ago.
#[tokio::test]
async fn svs_run_timers_move_runs_by_their_run_s_time() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let run = stale_run(db).await;
    let started_at = db.now().await.expect("reads the clock") - chrono::Duration::hours(2);

    let done = run_at(
        &fixture,
        &builtin("svs_run_timers"),
        &fixture.bucket,
        ace_sdk::Overlay::default(),
        started_at,
    )
    .await
    .expect("runs");

    assert_eq!(done.summary["timed_out"], 0, "{done:?}");
    assert_eq!(run_state(db, run).await, "created");
}

/// The NRD refresh measures its check interval to the run's time: a list refreshed now is past its
/// 24 hours at a run's time 25 hours ahead, so the run asks upstream.
#[tokio::test]
async fn nrd_refresh_measures_its_interval_to_its_run_s_time() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let (base, feeds, _) = feed_server(false).await;
    serve_feed(&feeds, "/first.txt", "first.txt", Some("\"a\""), None);
    let overlay = ace_sdk::Overlay {
        nrd: nrd_section(&base, &[("/first.txt", &[])]),
        ..ace_sdk::Overlay::default()
    };
    let task = builtin("nrd_refresh");
    let now = db.now().await.expect("reads the clock");
    let built = run_at(&fixture, &task, &fixture.bucket, overlay.clone(), now)
        .await
        .expect("runs");
    assert_eq!(built.summary["rebuilt"], true, "{built:?}");
    feeds.lock().expect("unpoisoned").requests.clear();

    let done = run_at(
        &fixture,
        &task,
        &fixture.bucket,
        overlay,
        now + chrono::Duration::hours(25),
    )
    .await
    .expect("runs");

    assert_eq!(
        done.summary,
        json!({"rebuilt": false, "why": "upstream unchanged"})
    );
    let requests = std::mem::take(&mut feeds.lock().expect("unpoisoned").requests);
    assert_eq!(requests.len(), 1, "one HEAD request: {requests:?}");
}

/// The orphan sweep's grace is measured to the run's time: with an hour's grace, bytes put now are
/// kept by a run started now and deleted by one started two hours ahead.
#[tokio::test]
async fn bucket_orphans_measures_its_grace_to_its_run_s_time() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let pool = &fixture.pool;
    let bucket = Bucket::new(
        db.clone(),
        fixture.bucket.store().clone(),
        BucketSettings {
            orphan_grace: Duration::from_secs(3600),
            pools: [(
                pool.clone(),
                PoolConfig {
                    retention: Retention::Held {
                        grace: Duration::ZERO,
                    },
                },
            )]
            .into(),
            ..BucketSettings::default()
        },
    );
    let orphan = fixture.unique("orphan");
    bucket
        .store()
        .put_raw(
            &Store::key(pool, &sha256_of(&orphan)).expect("a key"),
            orphan.clone(),
        )
        .await
        .expect("writes");
    let task = builtin("bucket_orphans");
    let now = db.now().await.expect("reads the clock");
    let swept = async |started_at| {
        let done = run_at(
            &fixture,
            &task,
            &bucket,
            ace_sdk::Overlay::default(),
            started_at,
        )
        .await
        .expect("runs");
        let stats = &done.summary[pool.as_str()];
        (stats["within_grace"].clone(), stats["deleted"].clone())
    };

    assert_eq!(swept(now).await, (json!(1), json!(0)), "inside the grace");
    assert_eq!(
        swept(now + chrono::Duration::hours(2)).await,
        (json!(0), json!(1)),
        "past the grace at the run's time"
    );
    fixture.clean_up().await;
}

/// Waits until the database's clock is past the second `seconds` (Unix time) ends in.
async fn past_second(db: &Db, seconds: i64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while db.now().await.expect("reads the clock").timestamp() <= seconds {
        // hang guard: the database's clock passes a second within one; a minute is far past that
        assert!(
            tokio::time::Instant::now() < deadline,
            "the database's clock didn't pass {seconds}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn bucket_orphans_deletes_bytes_no_index_row_names() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let store = fixture.bucket.store();
    let indexed = fixture.unique("indexed");
    fixture
        .bucket
        .put_bytes(pool, &indexed, Some(&Hold::new("test", "keeps")))
        .await
        .expect("puts");
    let orphan = fixture.unique("orphan");
    let orphan_key = Store::key(pool, &sha256_of(&orphan)).expect("a key");
    store
        .put_raw(&orphan_key, orphan.clone())
        .await
        .expect("writes");
    let stray = format!("{pool}/not-a-digest");
    store
        .put_raw(&stray, b"stray".to_vec())
        .await
        .expect("writes");
    // the grace is zero, and the bucket keeps a key's time to the second: a key is past it once the
    // run's time, the database's, is in a later second than the key's
    let newest = store
        .list_entries(&format!("{pool}/"))
        .await
        .expect("lists")
        .iter()
        .map(|entry| entry.modified_seconds)
        .max()
        .expect("the keys");
    past_second(fixture.db(), newest).await;
    let task = builtin("bucket_orphans");
    make_due(fixture.db(), &task).await;

    let run = run_once(&fixture, vec![task], "bucket_orphans").await;

    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    let size = orphan.len();
    assert_eq!(
        run.summary,
        Some(
            json!({pool.as_str(): {"scanned": 3, "orphaned": 1, "within_grace": 0, "deleted": 1,
                                    "bytes_reclaimed": size, "unrecognized": 1}})
        )
    );
    let mut keys = store.list(&format!("{pool}/")).await.expect("lists");
    keys.sort();
    let mut expected = vec![
        Store::key(pool, &sha256_of(&indexed)).expect("a key"),
        stray,
    ];
    expected.sort();
    assert_eq!(
        keys, expected,
        "the orphan went; the object and the stray key stayed"
    );
    fixture.clean_up().await;
}

#[tokio::test]
async fn bucket_verify_records_an_intact_object_and_fails_on_a_corrupt_one() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let intact = fixture.unique("intact");
    let corrupt = fixture.unique("corrupt");
    for bytes in [&intact, &corrupt] {
        fixture
            .bucket
            .put_bytes(pool, bytes, Some(&Hold::new("test", "keeps")))
            .await
            .expect("puts");
    }
    let corrupt_sha = sha256_of(&corrupt);
    fixture
        .bucket
        .store()
        .put_raw(
            &Store::key(pool, &corrupt_sha).expect("a key"),
            b"other bytes".to_vec(),
        )
        .await
        .expect("overwrites");
    let task = builtin("bucket_verify");
    make_due(fixture.db(), &task).await;

    let run = run_once(&fixture, vec![task], "bucket_verify").await;

    assert_eq!(run.outcome.as_deref(), Some("failed"), "{run:?}");
    assert_eq!(
        run.error.as_deref(),
        Some(format!("{pool}: 0 missing, 1 corrupt").as_str())
    );
    assert_eq!(
        run.summary,
        Some(
            json!({pool.as_str(): {"checked": 2, "verified": 1, "removed": 0, "missing": [],
                                    "corrupt": [corrupt_sha.to_hex()]}})
        )
    );
    let verified: Vec<(String, bool)> = sqlx::query_as(
        "SELECT sha256, verified_at IS NOT NULL FROM store.objects WHERE pool = $1 ORDER BY sha256",
    )
    .bind(pool)
    .fetch_all(fixture.db().pool())
    .await
    .expect("reads");
    let mut expected = vec![
        (sha256_of(&intact).to_hex(), true),
        (corrupt_sha.to_hex(), false),
    ];
    expected.sort();
    assert_eq!(verified, expected, "the corrupt object is kept, unverified");
    fixture.clean_up().await;
}

/// Each task's component holds its own grant and nothing the others need.
#[tokio::test]
async fn each_task_acts_as_its_own_component_with_only_its_grant() {
    let fixture = Fixture::new().await;
    let names = [
        ace_service::MONITORING_REPORT,
        ace_service::BUCKET_GC,
        ace_service::BUCKET_VERIFY,
        ace_service::SIGNATURE_QA_PURGE,
        ace_service::NRD_REFRESH,
        ace_service::EMAIL_ARCHIVE_MAINTAIN,
        ace_service::ANALYSIS_CACHE_MAINTAIN,
        ace_service::WORKSPACE_METRICS_PRUNE,
        ace_service::FILE_COLLECTION_PRUNE,
        ace_service::ANALYSIS_CLEANUP,
        ace_service::ALERT_AUTOMATION_RUN,
        ace_service::ALERT_READ,
    ];
    for (task, holds) in [
        ("bucket_gc", ace_service::BUCKET_GC),
        ("bucket_orphans", ace_service::BUCKET_GC),
        ("bucket_verify", ace_service::BUCKET_VERIFY),
        ("yara_qa_prune", ace_service::SIGNATURE_QA_PURGE),
        ("nrd_refresh", ace_service::NRD_REFRESH),
        (
            "email_archive_partitions",
            ace_service::EMAIL_ARCHIVE_MAINTAIN,
        ),
        (
            "analysis_cache_partitions",
            ace_service::ANALYSIS_CACHE_MAINTAIN,
        ),
        (
            "workspace_metrics_prune",
            ace_service::WORKSPACE_METRICS_PRUNE,
        ),
        ("file_collection_prune", ace_service::FILE_COLLECTION_PRUNE),
        ("root_cleanup", ace_service::ANALYSIS_CLEANUP),
        ("alert_automation", ace_service::ALERT_AUTOMATION_RUN),
    ] {
        let actor = builtin(task).actor;
        for name in &names {
            let allowed = fixture.service.allowed(&actor, name).await.expect("checks");
            assert_eq!(allowed, *name == holds, "{task} and {name}");
        }
    }
    // each monitoring check holds monitoring:report and nothing else (PLAN.md 7.12)
    for task in Task::monitors() {
        let actor = builtin(&task.name).actor;
        assert_eq!(
            actor.to_string(),
            format!("internal:scheduler:{}", task.name)
        );
        for name in names.iter().chain([&ace_service::MONITORING_READ]) {
            let allowed = fixture.service.allowed(&actor, name).await.expect("checks");
            assert_eq!(
                allowed,
                *name == ace_service::MONITORING_REPORT,
                "{} and {name}",
                task.name
            );
        }
    }
    // a task acting as a component without the grant is refused, and its run fails
    let mut task = builtin("bucket_gc");
    task.actor = Actor::Internal {
        id: Component::new("scheduler:nobody").expect("valid"),
    };
    make_due(fixture.db(), &task).await;
    let run = run_once(&fixture, vec![task], "bucket_gc").await;
    assert_eq!(run.outcome.as_deref(), Some("failed"));
    assert_eq!(
        run.error.as_deref(),
        Some("internal:scheduler:nobody doesn't hold bucket:gc")
    );
}

/// A probe a site's binary could have, for `alert_automation`'s test.
static MADE_UP_PROBE: ace_sdk::actions::ActionSpec = ace_sdk::actions::ActionSpec::new(
    ace_sdk::actions::ActionKind::RemediationCheck,
    "made_up_probe",
    "Made-up probe",
    "Confirms nothing; its checks are written by the test.",
    "email_delivery",
);

/// PLAN.md 7.22, ace3's `test_a_single_threaded_service_sweeps_the_rules_once`: the scheduler's
/// `alert_automation` sweeps the rules the overlay gives `ace serve`, as its own component, and its run
/// says what the sweep did.
#[tokio::test]
async fn alert_automation_sweeps_the_overlay_s_rules() {
    let mut fixture = Fixture::new().await;
    let overlay = ace_sdk::Overlay::from_yaml(
        "alert_automation:
  rules:
    confirmed_removal:
      enabled: true
      mode: enforce
      trigger: {type: external_remediation_confirmed, probe: made_up_probe}
      actions: [{type: disposition, disposition: DELIVERY, comment: '{probe} confirmed {observable}'}]
",
    )
    .expect("reads");
    let actions = ace_core::actions::ActionCatalog::new(&[&MADE_UP_PROBE]).expect("a catalog");
    let automation = ace_service::AlertAutomation::load(
        &overlay.alert_automation,
        &ace_service::Dispositions::ace3(),
        &actions,
    )
    .expect("loads");
    fixture.service = fixture
        .service
        .clone()
        .with_actions(actions)
        .with_alert_automation(automation);
    let db = fixture.db().clone();
    let root = ace_core::tree::NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");
    sqlx::query(
        "WITH a AS (
             INSERT INTO queue.actions (kind, handler, observable_type, observable_value, status, result,
                                        updated_at)
             VALUES ('remediation_check', 'made_up_probe', 'email_delivery', '<m@x>|bob@example.com',
                     'COMPLETED', 'CONFIRMED', now())
             RETURNING id)
         INSERT INTO queue.action_roots (action_id, root_id) SELECT id, $1 FROM a",
    )
    .bind(root.id)
    .execute(db.pool())
    .await
    .expect("a confirmed check");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(db.pool())
        .await
        .expect("an alert");
    let task = builtin("alert_automation");
    make_due(&db, &task).await;

    let run = run_once(&fixture, vec![task], "alert_automation").await;

    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    let summary = run.summary.expect("a summary");
    assert_eq!(
        (
            summary["rules"].clone(),
            summary["runs_started"].clone(),
            summary["actions_finished"].clone()
        ),
        (json!(1), json!(1), json!(1)),
        "{summary}"
    );
    let (disposition, by): (Option<String>, Option<Value>) = sqlx::query_as(
        "SELECT disposition, dispositioned_by::jsonb FROM analysis.roots WHERE id = $1",
    )
    .bind(root.id)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(disposition.as_deref(), Some("DELIVERY"));
    assert_eq!(
        by,
        Some(json!({"kind": "internal", "id": "scheduler:alert_automation"}))
    );
}

/// A task that counts its runs and takes `takes` each.
fn counting(name: &str, takes: Duration, count: Arc<AtomicUsize>) -> Task {
    Task::new(name, "0 * * * *", Duration::from_secs(30), move |_| {
        let count = count.clone();
        Box::pin(async move {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(takes).await;
            Ok(Done::ok(json!({"ran": true})))
        })
    })
}

fn configured(tasks: &[Task], overlay: &str) -> Vec<Configured> {
    let overlay = ace_sdk::Overlay::from_yaml(overlay).expect("an overlay");
    configure(tasks, &overlay.scheduler).expect("configures")
}

/// Two replicas, a task due three hours ago on an hourly schedule: one run between them, and its
/// next due time an hour or less away, so the missed hours aren't run each.
#[tokio::test]
async fn two_replicas_run_a_task_once_for_its_missed_due_times() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    for round in 0..3 {
        let name = format!("counted_{round}");
        let count = Arc::new(AtomicUsize::new(0));
        let tasks = configured(
            &[counting(&name, Duration::from_millis(300), count.clone())],
            "",
        );
        scheduler::ensure(db, &name, &tasks[0].schedule, &|now| tasks[0].next(now))
            .await
            .expect("records");
        sqlx::query(
            "UPDATE scheduler.tasks SET due_at = now() - interval '3 hours' WHERE name = $1",
        )
        .bind(&name)
        .execute(db.pool())
        .await
        .expect("makes it due");
        let stop = CancellationToken::new();
        let a = tokio::spawn(fixture.scheduler(tasks.clone(), "a/1").run(stop.clone()));
        let b = tokio::spawn(fixture.scheduler(tasks.clone(), "b/2").run(stop.clone()));
        let runs = ended_runs(db, &name, 1).await;
        // both keep polling a while after the run ends
        tokio::time::sleep(Duration::from_millis(500)).await;
        stop.cancel();
        a.await.expect("stops");
        b.await.expect("stops");
        let runs_after = scheduler::runs(db, &name, 10).await.expect("reads");
        assert_eq!(runs_after.len(), 1, "{runs_after:?}");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert_eq!(runs[0].outcome.as_deref(), Some("succeeded"));
        let due = scheduler::due_at(db, &name)
            .await
            .expect("reads")
            .expect("a row");
        let now = Utc::now();
        assert!(
            due > now && due <= now + chrono::Duration::hours(1),
            "next due {due}"
        );
    }
}

/// A claim takes the lease, so no run starts while one holds the task, even when it's due again; a
/// run whose lease ran out is abandoned by the next claim.
#[tokio::test]
async fn a_lease_keeps_a_second_run_out_and_an_expired_one_is_abandoned() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let next = |now: DateTime<Utc>| Some(now + chrono::Duration::hours(1));
    let due_now = || async {
        sqlx::query("UPDATE scheduler.tasks SET due_at = now() - interval '1 minute'")
            .execute(db.pool())
            .await
            .expect("makes it due");
    };
    scheduler::ensure(db, "leased", "0 * * * *", &next)
        .await
        .expect("records");
    due_now().await;
    let first = scheduler::claim(db, "leased", "a/1", Duration::from_secs(3600), &next)
        .await
        .expect("claims")
        .expect("due");
    due_now().await;
    assert_eq!(
        scheduler::claim(db, "leased", "b/2", Duration::from_secs(3600), &next)
            .await
            .expect("claims"),
        None,
        "the first run holds the lease"
    );
    // the first run's node goes away: its lease ends with it unrecorded
    sqlx::query("UPDATE scheduler.tasks SET lease_until = now() - interval '1 second'")
        .execute(db.pool())
        .await
        .expect("ends the lease");
    let second = scheduler::claim(db, "leased", "b/2", Duration::from_secs(3600), &next)
        .await
        .expect("claims")
        .expect("due");
    let runs = scheduler::runs(db, "leased", 10).await.expect("reads");
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[1].id, first.run);
    // each claim returns the moment its run's row records it started
    assert_eq!(
        (runs[1].started_at, runs[0].started_at),
        (first.started_at, second.started_at)
    );
    assert_eq!(runs[1].outcome.as_deref(), Some("abandoned"));
    assert!(runs[0].ended_at.is_none());
    // the abandoned run's late end doesn't touch the task the second run holds
    assert!(
        !scheduler::finish(db, "leased", first.run, Outcome::Succeeded, None, None)
            .await
            .expect("records")
    );
    assert!(
        scheduler::finish(db, "leased", second.run, Outcome::Succeeded, None, None)
            .await
            .expect("records")
    );
    let lease: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT lease_until FROM scheduler.tasks WHERE name = 'leased'")
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(lease, None);
}

/// A hung task is stopped at its timeout and recorded `timed_out`; a quick one due beside it runs
/// and ends long before that; a failing one and a panicking one are `failed` with why.
#[tokio::test]
async fn a_hung_task_times_out_without_holding_up_the_others() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let count = Arc::new(AtomicUsize::new(0));
    let tasks = configured(
        &[
            Task::new("hangs", "0 * * * *", Duration::from_secs(3600), |_| {
                Box::pin(std::future::pending())
            }),
            counting("quick", Duration::ZERO, count.clone()),
            Task::new("fails", "0 * * * *", Duration::from_secs(30), |_| {
                Box::pin(async { Err("the bucket said no".to_owned()) })
            }),
            Task::new("panics", "0 * * * *", Duration::from_secs(30), |_| {
                Box::pin(async { panic!("a bug") })
            }),
        ],
        "scheduler:\n  hangs:\n    timeout_seconds: 2\n",
    );
    for task in &tasks {
        make_due(db, task).await;
    }
    let stop = CancellationToken::new();
    let started = tokio::time::Instant::now();
    let running = tokio::spawn(fixture.scheduler(tasks, "test/1").run(stop.clone()));
    let quick = ended_runs(db, "quick", 1).await;
    assert_eq!(quick[0].outcome.as_deref(), Some("succeeded"));
    let hung = ended_runs(db, "hangs", 1).await;
    assert!(started.elapsed() >= Duration::from_secs(2));
    // by the runs' own times, which don't depend on how loaded the machine is
    assert!(
        quick[0].ended_at < hung[0].ended_at,
        "the quick task waited for the hung one: {quick:?} {hung:?}"
    );
    assert_eq!(hung[0].outcome.as_deref(), Some("timed_out"));
    assert_eq!(
        hung[0].error.as_deref(),
        Some("it ran past its timeout of 2 s")
    );
    let failed = ended_runs(db, "fails", 1).await;
    assert_eq!(
        (failed[0].outcome.as_deref(), failed[0].error.as_deref()),
        (Some("failed"), Some("the bucket said no"))
    );
    let panicked = ended_runs(db, "panics", 1).await;
    assert_eq!(panicked[0].outcome.as_deref(), Some("failed"));
    assert!(
        panicked[0]
            .error
            .as_deref()
            .is_some_and(|e| e.starts_with("the task panicked")),
        "{panicked:?}"
    );
    stop.cancel();
    running.await.expect("stops");
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

/// A shutdown stops a running task and records it `stopped` within the stop wait, and lets the task go,
/// so another replica can run it at its next due time.
#[tokio::test]
async fn shutdown_stops_a_running_task_within_its_bound() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let tasks = configured(
        &[Task::new(
            "hangs",
            "0 * * * *",
            Duration::from_secs(3600),
            |_| Box::pin(std::future::pending()),
        )],
        "",
    );
    make_due(db, &tasks[0]).await;
    let stop = CancellationToken::new();
    let running = tokio::spawn(fixture.scheduler(tasks, "test/1").run(stop.clone()));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while scheduler::runs(db, "hangs", 1)
        .await
        .expect("reads")
        .is_empty()
    {
        assert!(tokio::time::Instant::now() < deadline, "it never started");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stopping = tokio::time::Instant::now();
    stop.cancel();
    running.await.expect("stops");
    // hang guard: the run never ends by itself, and its timeout is an hour; a stop that didn't end
    // it would wait out the fixture's 60 s stop_wait, so half that tells them apart
    assert!(
        stopping.elapsed() < Duration::from_secs(30),
        "{:?}",
        stopping.elapsed()
    );
    let runs = scheduler::runs(db, "hangs", 1).await.expect("reads");
    assert_eq!(runs[0].outcome.as_deref(), Some("stopped"));
    let lease: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT lease_until FROM scheduler.tasks WHERE name = 'hangs'")
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(lease, None);
}

/// A task the overlay turns off isn't claimed.
#[tokio::test]
async fn a_task_turned_off_doesnt_run() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let count = Arc::new(AtomicUsize::new(0));
    let on = Arc::new(AtomicUsize::new(0));
    let tasks = configured(
        &[
            counting("off", Duration::ZERO, count.clone()),
            counting("on", Duration::ZERO, on.clone()),
        ],
        "scheduler:\n  off:\n    enabled: false\n",
    );
    for task in &tasks {
        make_due(db, task).await;
    }
    let stop = CancellationToken::new();
    let running = tokio::spawn(fixture.scheduler(tasks, "test/1").run(stop.clone()));
    ended_runs(db, "on", 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    stop.cancel();
    running.await.expect("stops");
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert!(
        scheduler::runs(db, "off", 1)
            .await
            .expect("reads")
            .is_empty()
    );
}

/// The overlay's section: defaults with none, each field over its default, an unknown key refused, a
/// removed task skipped with a warning, and a schedule that doesn't parse or a zero timeout refused.
#[test]
fn the_overlay_s_scheduler_section_sets_each_task_over_its_defaults() {
    let defaults = configured(&Task::builtin(), "");
    let listed: Vec<(&str, &str, u64, bool)> = defaults
        .iter()
        .map(|t| {
            (
                t.task.name.as_str(),
                t.schedule.as_str(),
                t.timeout.as_secs(),
                t.enabled,
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            ("bucket_gc", "0 * * * *", 3000, true),
            ("yara_qa_prune", "0 5 * * *", 3600, true),
            ("bucket_orphans", "0 5 * * 1", 14400, true),
            ("bucket_verify", "0 5 * * 1", 14400, true),
            ("email_archive_partitions", "0 5 * * *", 3600, true),
            ("analysis_cache_partitions", "0 5 * * *", 3600, true),
            ("workspace_metrics_prune", "*/5 * * * *", 60, true),
            ("file_collection_prune", "0 5 * * *", 3600, true),
            ("svs_validations_prune", "0 5 * * *", 3600, true),
            ("svs_catalog_refresh", "*/5 * * * *", 1500, true),
            ("svs_run_timers", "* * * * *", 600, true),
            // ace3's `svs.coverage.refresh_interval_seconds`, 120, and its daily cron
            ("svs_coverage_refresh", "*/2 * * * *", 600, true),
            ("svs_coverage_snapshot", "0 5 * * *", 3600, true),
            ("root_cleanup", "*/10 * * * *", 540, true),
            // ace3's `service_alert_automation.interval_seconds`, 60
            ("alert_automation", "* * * * *", 600, true),
            ("nrd_refresh", "*/30 * * * *", 1500, true),
            // ace3's monitors (PLAN.md 7.12): every 5 or 30 seconds there, every minute here; its
            // pools' every 300 seconds; and its hourly cron for the node's read cache
            ("monitor_workload", "* * * * *", 60, true),
            ("monitor_delayed_analysis", "* * * * *", 60, true),
            ("monitor_leases", "* * * * *", 60, true),
            ("monitor_queue", "* * * * *", 60, true),
            ("monitor_bucket_pools", "*/5 * * * *", 240, true),
            ("monitor_scheduler", "* * * * *", 60, true),
            ("bucket_node_stats", "0 * * * *", 600, true),
        ]
    );
    let actors: Vec<String> = defaults.iter().map(|t| t.actor.to_string()).collect();
    assert_eq!(
        actors,
        [
            "internal:scheduler:bucket_gc",
            "internal:scheduler:yara_qa_prune",
            "internal:scheduler:bucket_orphans",
            "internal:scheduler:bucket_verify",
            "internal:scheduler:email_archive_partitions",
            "internal:scheduler:analysis_cache_partitions",
            "internal:scheduler:workspace_metrics_prune",
            "internal:scheduler:file_collection_prune",
            "internal:scheduler:svs_validations_prune",
            "internal:scheduler:svs_catalog_refresh",
            "internal:scheduler:svs_run_timers",
            "internal:scheduler:svs_coverage_refresh",
            "internal:scheduler:svs_coverage_snapshot",
            "internal:scheduler:root_cleanup",
            "internal:scheduler:alert_automation",
            "internal:scheduler:nrd_refresh",
            "internal:scheduler:monitor_workload",
            "internal:scheduler:monitor_delayed_analysis",
            "internal:scheduler:monitor_leases",
            "internal:scheduler:monitor_queue",
            "internal:scheduler:monitor_bucket_pools",
            "internal:scheduler:monitor_scheduler",
            "internal:scheduler:bucket_node_stats",
        ]
    );
    // ace3's 05:00 UTC on a Monday
    let monday = "2026-11-09T05:00:00Z"
        .parse::<DateTime<Utc>>()
        .expect("a time");
    assert_eq!(
        defaults[3].next(monday - chrono::Duration::days(3)),
        Some(monday)
    );
    assert_eq!(
        defaults[0].next("2026-11-08T12:34:56Z".parse().expect("a time")),
        Some("2026-11-08T13:00:00Z".parse().expect("a time"))
    );

    let set = configured(
        &Task::builtin(),
        "scheduler:\n  bucket_gc:\n    schedule: '*/15 * * * *'\n    timeout_seconds: 600\n  \
         bucket_verify:\n    enabled: false\n  cas_node_stats:\n    enabled: true\n",
    );
    assert_eq!(set.len(), defaults.len(), "the removed task is skipped");
    assert_eq!(
        (
            set[0].schedule.as_str(),
            set[0].timeout.as_secs(),
            set[0].enabled
        ),
        ("*/15 * * * *", 600, true)
    );
    assert_eq!(
        (
            set[3].schedule.as_str(),
            set[3].timeout.as_secs(),
            set[3].enabled
        ),
        ("0 5 * * 1", 14400, false)
    );

    // a monitoring check is a task like any other: on by default, and the overlay turns one off and leaves
    // the rest (ace3's test_enabled_defaults_to_true, test_mixed_enabled_and_disabled and
    // test_overlay_can_disable_a_default_monitor)
    let monitor_tasks = Task::monitors();
    let monitors: Vec<&str> = monitor_tasks.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(
        monitors,
        [
            "monitor_workload",
            "monitor_delayed_analysis",
            "monitor_leases",
            "monitor_queue",
            "monitor_bucket_pools",
            "monitor_scheduler",
            "bucket_node_stats"
        ]
    );
    for name in &monitors {
        let task = defaults
            .iter()
            .find(|t| t.task.name == *name)
            .expect("a core task");
        assert!(task.enabled, "{name}");
    }
    let quieter = configured(
        &Task::builtin(),
        "scheduler:\n  monitor_leases:\n    enabled: false\n  monitor_queue:\n    schedule: '*/5 * * * *'\n",
    );
    let of = |name: &str| {
        quieter
            .iter()
            .find(|t| t.task.name == name)
            .expect("a core task")
    };
    assert!(!of("monitor_leases").enabled);
    assert_eq!(
        (
            of("monitor_queue").schedule.as_str(),
            of("monitor_queue").enabled
        ),
        ("*/5 * * * *", true)
    );
    assert!(of("monitor_workload").enabled);

    let unknown = ace_sdk::Overlay::from_yaml("scheduler:\n  bucket_gc:\n    every: 60\n")
        .expect_err("refused");
    assert!(
        unknown.to_string().contains("unknown field `every`"),
        "{unknown}"
    );
    assert!(
        unknown.to_string().contains("scheduler.bucket_gc"),
        "{unknown}"
    );

    for (yaml, why) in [
        (
            "scheduler:\n  bucket_gc:\n    schedule: 'hourly'\n",
            "scheduler.bucket_gc.schedule \"hourly\"",
        ),
        // croner's default parser takes a leading seconds field and a trailing year (issue #51)
        (
            "scheduler:\n  bucket_gc:\n    schedule: '*/5 * * * * *'\n",
            "scheduler.bucket_gc.schedule \"*/5 * * * * *\"",
        ),
        (
            "scheduler:\n  bucket_gc:\n    schedule: '0 0 * * * * 2026'\n",
            "scheduler.bucket_gc.schedule \"0 0 * * * * 2026\"",
        ),
        (
            "scheduler:\n  bucket_gc:\n    timeout_seconds: 0\n",
            "scheduler.bucket_gc.timeout_seconds: a run needs at least a second",
        ),
    ] {
        let overlay = ace_sdk::Overlay::from_yaml(yaml).expect("parses");
        let Err(error) = configure(&Task::builtin(), &overlay.scheduler) else {
            panic!("{yaml:?} is refused");
        };
        assert!(error.starts_with(why), "{error}");
    }

    // a day of month and a weekday must both match, as in yacron: the first Monday of a month,
    // the next after 2026-11-08 being 2026-12-07
    let first_monday = configured(
        &Task::builtin(),
        "scheduler:\n  bucket_gc:\n    schedule: '0 5 1-7 * 1'\n",
    );
    let after = first_monday[0].next("2026-11-08T12:34:56Z".parse().expect("a time"));
    assert_eq!(after, Some("2026-12-07T05:00:00Z".parse().expect("a time")));
    assert_eq!(
        first_monday[0].next(after.expect("a time")),
        Some("2027-01-04T05:00:00Z".parse().expect("a time"))
    );

    // what yacron's parser takes and croner's alone doesn't, with yacron's firings after
    // 2026-11-08T12:34:56Z, run in ace3's cron container
    let start: DateTime<Utc> = "2026-11-08T12:34:56Z".parse().expect("a time");
    for (schedule, firings) in [
        (
            "0/15 * * * *",
            &["2026-11-08T12:45:00Z", "2026-11-08T13:00:00Z"][..],
        ),
        (
            "5/15 * * * *",
            &["2026-11-08T12:35:00Z", "2026-11-08T12:50:00Z"],
        ),
        (
            "0 0 * * 6-0",
            &[
                "2026-11-14T00:00:00Z",
                "2026-11-15T00:00:00Z",
                "2026-11-21T00:00:00Z",
            ],
        ),
        (
            "0 0 * * 3/2",
            &[
                "2026-11-11T00:00:00Z",
                "2026-11-13T00:00:00Z",
                "2026-11-18T00:00:00Z",
            ],
        ),
        (
            "0 0 * * 6/1",
            &["2026-11-14T00:00:00Z", "2026-11-21T00:00:00Z"],
        ),
        (
            "0 0 * * */2",
            &[
                "2026-11-10T00:00:00Z",
                "2026-11-12T00:00:00Z",
                "2026-11-14T00:00:00Z",
                "2026-11-15T00:00:00Z",
            ],
        ),
        (
            "0 0 * * 6-0,1",
            &[
                "2026-11-09T00:00:00Z",
                "2026-11-14T00:00:00Z",
                "2026-11-15T00:00:00Z",
                "2026-11-16T00:00:00Z",
            ],
        ),
        (
            "0 0 * * 1-0/2",
            &[
                "2026-11-09T00:00:00Z",
                "2026-11-11T00:00:00Z",
                "2026-11-13T00:00:00Z",
                "2026-11-15T00:00:00Z",
                "2026-11-16T00:00:00Z",
            ],
        ),
    ] {
        let task = configured(
            &Task::builtin(),
            &format!("scheduler:\n  bucket_gc:\n    schedule: '{schedule}'\n"),
        );
        let mut at = start;
        let mut seen = Vec::new();
        for _ in firings {
            at = task[0].next(at).expect("a next time");
            seen.push(at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
        }
        assert_eq!(seen, firings, "{schedule}");
    }
    // and what yacron refuses: a step with no start, a range running backwards that doesn't end at
    // Sunday, and a step whose next value is past the field's end (Sunday's 7 for a weekday)
    for schedule in [
        "/15 * * * *",
        "0 0 * * 5-1",
        "0 22-2 * * *",
        "0 23/2 * * *",
        "0 0 * * 6/2",
        "0 0 * * 6-0/2",
        "0 0 1 dec/2 *",
        "*/60 * * * *",
    ] {
        let overlay = ace_sdk::Overlay::from_yaml(&format!(
            "scheduler:\n  bucket_gc:\n    schedule: '{schedule}'\n"
        ))
        .expect("parses");
        let Err(error) = configure(&Task::builtin(), &overlay.scheduler) else {
            panic!("{schedule:?} is refused");
        };
        assert!(
            error.starts_with(&format!("scheduler.bucket_gc.schedule {schedule:?}")),
            "{error}"
        );
    }

    // yacron's names, as the docs say: @hourly is the top of each hour
    let named = configured(
        &Task::builtin(),
        "scheduler:\n  bucket_gc:\n    schedule: '@hourly'\n",
    );
    assert_eq!(
        named[0].next("2026-11-08T12:34:56Z".parse().expect("a time")),
        Some("2026-11-08T13:00:00Z".parse().expect("a time"))
    );
}

// ---- nrd_refresh (PLAN.md 7.4) ----

/// What the fake feed server serves at a path: the file, its ETag and Last-Modified, and how many
/// of the next requests for it answer 503 or break off their body.
#[derive(Clone, Default)]
struct Feed {
    body: Vec<u8>,
    etag: Option<String>,
    last_modified: Option<String>,
    unavailable: usize,
    broken: usize,
}

#[derive(Default)]
struct Feeds {
    files: std::collections::HashMap<String, Feed>,
    requests: Vec<(String, String)>,
}

/// A feed server on 127.0.0.1, over TLS with a self-signed certificate for `localhost` when `tls`.
/// Returns its base URL, its state, and the certificate's PEM.
async fn feed_server(tls: bool) -> (String, Arc<std::sync::Mutex<Feeds>>, Option<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let feeds = Arc::new(std::sync::Mutex::new(Feeds::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let port = listener.local_addr().expect("an address").port();
    let (acceptor, pem) = if tls {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("a certificate");
        let pem = certified.cert.pem();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
        );
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)
        .expect("a server config");
        (
            Some(tokio_rustls::TlsAcceptor::from(Arc::new(config))),
            Some(pem),
        )
    } else {
        (None, None)
    };
    async fn serve<S: AsyncReadExt + AsyncWriteExt + Unpin>(
        mut stream: S,
        feeds: Arc<std::sync::Mutex<Feeds>>,
    ) {
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => request.extend_from_slice(&buf[..n]),
            }
        }
        let text = String::from_utf8_lossy(&request).into_owned();
        let mut words = text.split_whitespace();
        let method = words.next().unwrap_or_default().to_owned();
        let path = words.next().unwrap_or_default().to_owned();
        let feed = {
            let mut feeds = feeds.lock().expect("unpoisoned");
            feeds.requests.push((method.clone(), path.clone()));
            feeds.files.get_mut(&path).map(|feed| {
                let served = feed.clone();
                if feed.unavailable > 0 {
                    feed.unavailable -= 1;
                } else if method == "GET" && feed.broken > 0 {
                    feed.broken -= 1;
                }
                served
            })
        };
        let response = match feed {
            None => b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec(),
            Some(feed) if feed.unavailable > 0 => {
                b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    .to_vec()
            }
            Some(feed) => {
                let mut head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n",
                    feed.body.len()
                );
                if let Some(etag) = &feed.etag {
                    head.push_str(&format!("etag: {etag}\r\n"));
                }
                if let Some(lm) = &feed.last_modified {
                    head.push_str(&format!("last-modified: {lm}\r\n"));
                }
                head.push_str("\r\n");
                let mut response = head.into_bytes();
                if method == "GET" {
                    if feed.broken > 0 {
                        // half the body, then the connection closes: a body that broke off
                        response.extend_from_slice(&feed.body[..feed.body.len() / 2]);
                    } else {
                        response.extend_from_slice(&feed.body);
                    }
                }
                response
            }
        };
        if stream.write_all(&response).await.is_ok() {
            stream.shutdown().await.ok();
        }
    }
    let served = feeds.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let feeds = served.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                match acceptor {
                    Some(acceptor) => {
                        if let Ok(tls) = acceptor.accept(stream).await {
                            serve(tls, feeds).await;
                        }
                    }
                    None => serve(stream, feeds).await,
                }
            });
        }
    });
    let base = if tls {
        format!("https://localhost:{port}")
    } else {
        format!("http://127.0.0.1:{port}")
    };
    (base, feeds, pem)
}

fn nrd_fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        ace_testkit::manifest_dir()
            .join("../../tools/ace3/dumps/fixtures/nrd/lists")
            .join(name),
    )
    .expect("the fixture reads")
}

fn serve_feed(
    feeds: &std::sync::Mutex<Feeds>,
    path: &str,
    file: &str,
    etag: Option<&str>,
    lm: Option<&str>,
) {
    feeds.lock().expect("unpoisoned").files.insert(
        path.to_owned(),
        Feed {
            body: nrd_fixture(file),
            etag: etag.map(str::to_owned),
            last_modified: lm.map(str::to_owned),
            ..Feed::default()
        },
    );
}

fn nrd_actor() -> Actor {
    builtin("nrd_refresh").actor
}

fn nrd_section(base: &str, lists: &[(&str, &[&str])]) -> ace_sdk::NrdSection {
    ace_sdk::NrdSection {
        url_lists: lists
            .iter()
            .map(|(url, backups)| ace_sdk::NrdList {
                url: format!("{base}{url}"),
                backups: backups.iter().map(|b| format!("{base}{b}")).collect(),
            })
            .collect(),
        ..ace_sdk::NrdSection::default()
    }
}

async fn age_nrd_state(db: &Db, hours: i64) {
    sqlx::query("UPDATE nrd.state SET last_refreshed_at = now() - make_interval(hours => $1::int)")
        .bind(hours as i32)
        .execute(db.pool())
        .await
        .expect("ages the state");
}

/// What a step left: its sources with the server's base as ace3's was, and the list's domains.
async fn nrd_left(db: &Db, base: &str) -> Value {
    let state = ace_core::nrd::state(db).await.expect("reads");
    let domains = ace_core::nrd::domains(db).await.expect("reads");
    let Some(state) = state else {
        return Value::Null;
    };
    let rebase = |url: &str| url.replacen(base, "http://127.0.0.1:8091", 1);
    let sources: Vec<Value> = state
        .sources
        .iter()
        .map(|s| {
            json!({
                "content_length": s.content_length,
                "etag": s.etag,
                "fetched_from": rebase(&s.fetched_from),
                "last_modified": s.last_modified,
                "row_count": s.row_count,
                "url": rebase(&s.url),
            })
        })
        .collect();
    json!({"row_count": state.row_count, "sources": sources, "domains": domains})
}

/// The steps ace3's refresh went through in tools/ace3/dumps/nrd_reference.py, against the same
/// feeds served the same way: each makes the same requests and leaves the same list and sources, a
/// failed one leaving the list as it was. The URLs differ only by the server's port.
#[tokio::test]
async fn nrd_refresh_goes_through_ace3_s_steps_as_ace3_did() {
    let fixture = Fixture::new().await;
    let (base, feeds, _) = feed_server(false).await;
    let reference: Value = serde_json::from_str(
        &String::from_utf8(nrd_fixture("../../../reference/nrd/reference.json")).expect("UTF-8"),
    )
    .expect("JSON");
    let refresher = crate::nrd::Refresher::new(&ace_sdk::NrdSection::default())
        .expect("a client")
        .without_backoff();
    serve_feed(
        &feeds,
        "/first.txt",
        "first.txt",
        Some("\"first-1\""),
        Some("Sat, 07 Nov 2026 10:00:00 GMT"),
    );
    serve_feed(
        &feeds,
        "/second.txt",
        "second.txt",
        None,
        Some("Sat, 07 Nov 2026 11:00:00 GMT"),
    );
    serve_feed(
        &feeds,
        "/backup.txt",
        "backup.txt",
        Some("\"backup-1\""),
        None,
    );
    let mut refreshed_at = Vec::new();
    for step in reference["refresh"].as_array().expect("steps").iter() {
        let name = step["step"].as_str().expect("a name");
        match name {
            "after the interval, unchanged upstream" => age_nrd_state(fixture.db(), 25).await,
            "after the interval, changed upstream" => {
                age_nrd_state(fixture.db(), 25).await;
                serve_feed(
                    &feeds,
                    "/first.txt",
                    "changed.txt",
                    Some("\"first-2\""),
                    Some("Sun, 08 Nov 2026 10:00:00 GMT"),
                );
            }
            _ => {}
        }
        let lists: Vec<(String, Vec<String>)> = step["url_lists"]
            .as_array()
            .expect("lists")
            .iter()
            .map(|l| {
                (
                    l["url"].as_str().expect("a url").to_owned(),
                    l["backups"]
                        .as_array()
                        .expect("backups")
                        .iter()
                        .map(|b| b.as_str().expect("a url").to_owned())
                        .collect(),
                )
            })
            .collect();
        let borrowed: Vec<(&str, Vec<&str>)> = lists
            .iter()
            .map(|(u, b)| (u.as_str(), b.iter().map(String::as_str).collect()))
            .collect();
        let as_slices: Vec<(&str, &[&str])> =
            borrowed.iter().map(|(u, b)| (*u, b.as_slice())).collect();
        let section = nrd_section(&base, &as_slices);
        let outcome = refresher
            .refresh(&fixture.service, &nrd_actor(), &section, Utc::now())
            .await;
        assert_eq!(
            i32::from(outcome.is_err()),
            step["exit_code"].as_i64().expect("a code") as i32,
            "{name}: {outcome:?}"
        );
        let requests: Vec<Value> = std::mem::take(&mut feeds.lock().expect("unpoisoned").requests)
            .into_iter()
            .map(|(m, p)| json!([m, p]))
            .collect();
        assert_eq!(Value::Array(requests), step["requests"], "{name}");
        let left = nrd_left(fixture.db(), &base).await;
        let ace3 = &step["database"];
        assert_eq!(left["domains"], ace3["domains"], "{name}");
        assert_eq!(left["row_count"], ace3["meta"]["row_count"], "{name}");
        assert_eq!(left["sources"], ace3["meta"]["sources"], "{name}");
        refreshed_at.push(
            ace_core::nrd::state(fixture.db())
                .await
                .expect("reads")
                .map(|s| s.last_refreshed_at),
        );
    }
    // a run that changed nothing didn't move the clock; the HEAD check keeps asking until upstream changes
    assert_eq!(refreshed_at[1], refreshed_at[0]);
    assert_eq!(
        refreshed_at[5], refreshed_at[4],
        "a failed rebuild leaves the list as it was"
    );
}

/// As ace3's, a 503 and a body that breaks off are each tried once more, and a list with neither
/// left is fetched from its backup.
#[tokio::test]
async fn nrd_refresh_retries_a_server_error_and_a_broken_body_once() {
    let fixture = Fixture::new().await;
    let (base, feeds, _) = feed_server(false).await;
    let refresher = crate::nrd::Refresher::new(&ace_sdk::NrdSection::default())
        .expect("a client")
        .without_backoff();
    serve_feed(&feeds, "/first.txt", "first.txt", Some("\"a\""), None);
    serve_feed(&feeds, "/backup.txt", "backup.txt", None, None);
    {
        let mut feeds = feeds.lock().expect("unpoisoned");
        feeds
            .files
            .get_mut("/first.txt")
            .expect("served")
            .unavailable = 1;
        feeds.files.get_mut("/first.txt").expect("served").broken = 1;
    }
    let section = nrd_section(&base, &[("/first.txt", &["/backup.txt"])]);
    let done = refresher
        .refresh(&fixture.service, &nrd_actor(), &section, Utc::now())
        .await
        .expect("rebuilt");
    let crate::nrd::Refreshed::Rebuilt { state, .. } = done else {
        panic!("a rebuild: {done:?}");
    };
    assert_eq!(state.sources[0].fetched_from, format!("{base}/first.txt"));
    assert_eq!(
        state.row_count, 11,
        "the broken half was undone, then all of it taken"
    );
    let requests = std::mem::take(&mut feeds.lock().expect("unpoisoned").requests);
    // the 503, then the broken body, then the whole one
    assert_eq!(requests.len(), 3, "{requests:?}");

    // two broken bodies move on to the backup
    feeds
        .lock()
        .expect("unpoisoned")
        .files
        .get_mut("/first.txt")
        .expect("served")
        .broken = 2;
    let section = nrd_section(&base, &[("/first.txt", &["/backup.txt"])]);
    sqlx::query("DELETE FROM nrd.state")
        .execute(fixture.db().pool())
        .await
        .expect("deletes");
    let done = refresher
        .refresh(&fixture.service, &nrd_actor(), &section, Utc::now())
        .await
        .expect("rebuilt");
    let crate::nrd::Refreshed::Rebuilt { state, .. } = done else {
        panic!("a rebuild: {done:?}");
    };
    assert_eq!(state.sources[0].fetched_from, format!("{base}/backup.txt"));
    assert_eq!(
        ace_core::nrd::domains(fixture.db()).await.expect("reads"),
        ["ace4-backup.net"]
    );
}

/// The feeds are fetched with verified TLS: a certificate nobody trusts fails the run and leaves
/// the list as it was, and the same server with its CA in `nrd.ca_certificates` is fetched. A run
/// as a component without `nrd:refresh` reads and writes nothing. The task runs once through the
/// scheduler, as `scheduler:nrd_refresh`.
#[tokio::test]
async fn nrd_refresh_verifies_certificates_and_runs_as_its_component() {
    let fixture = Fixture::new().await;
    let (base, feeds, pem) = feed_server(true).await;
    serve_feed(&feeds, "/first.txt", "first.txt", Some("\"a\""), None);
    let section = nrd_section(&base, &[("/first.txt", &[])]);
    let untrusted = crate::nrd::Refresher::new(&section)
        .expect("a client")
        .without_backoff()
        .refresh(&fixture.service, &nrd_actor(), &section, Utc::now())
        .await;
    assert!(untrusted.is_err(), "{untrusted:?}");
    assert_eq!(
        ace_core::nrd::state(fixture.db()).await.expect("reads"),
        None
    );

    let dir = tempfile::tempdir().expect("a directory");
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, pem.expect("a certificate")).expect("writes");
    let section = ace_sdk::NrdSection {
        ca_certificates: Some(ca),
        ..section
    };
    let mut task = builtin("nrd_refresh");
    make_due(fixture.db(), &task).await;
    let overlay = ace_sdk::Overlay {
        nrd: section.clone(),
        ..ace_sdk::Overlay::default()
    };
    let stop = CancellationToken::new();
    let running = tokio::spawn(
        fixture
            .scheduler(vec![task.clone()], "test/1")
            .with_overlay(overlay.clone())
            .run(stop.clone()),
    );
    let runs = ended_runs(fixture.db(), "nrd_refresh", 1).await;
    stop.cancel();
    running.await.expect("the scheduler stops");
    assert_eq!(runs[0].outcome.as_deref(), Some("succeeded"), "{runs:?}");
    assert_eq!(
        runs[0].summary.as_ref().map(|s| s["row_count"].clone()),
        Some(json!(11))
    );
    let before = ace_core::nrd::domains(fixture.db()).await.expect("reads");
    assert_eq!(before.len(), 11);

    task.actor = Actor::Internal {
        id: Component::new("scheduler:nobody").expect("valid"),
    };
    let refused = crate::nrd::Refresher::new(&section)
        .expect("a client")
        .refresh(&fixture.service, &task.actor, &section, Utc::now())
        .await;
    assert_eq!(
        refused.err().as_deref(),
        Some("internal:scheduler:nobody doesn't hold nrd:refresh")
    );
    assert_eq!(
        ace_core::nrd::domains(fixture.db()).await.expect("reads"),
        before
    );
}

/// When a rebuild ingests the first feed and a later feed fails, the unpublished generation is
/// abandoned and reclaimed without touching the active generation, count, or source metadata.
#[tokio::test]
async fn nrd_refresh_failed_feed_after_deletion_keeps_previous_list_intact() {
    let fixture = Fixture::new().await;
    let (base, feeds, _) = feed_server(false).await;
    let refresher = crate::nrd::Refresher::new(&ace_sdk::NrdSection::default())
        .expect("a client")
        .without_backoff();
    serve_feed(
        &feeds,
        "/first.txt",
        "first.txt",
        Some("\"first-1\""),
        Some("Sat, 07 Nov 2026 10:00:00 GMT"),
    );
    serve_feed(
        &feeds,
        "/second.txt",
        "second.txt",
        Some("\"second-1\""),
        Some("Sat, 07 Nov 2026 11:00:00 GMT"),
    );
    let section = nrd_section(&base, &[("/first.txt", &[]), ("/second.txt", &[])]);
    let initial = refresher
        .refresh(&fixture.service, &nrd_actor(), &section, Utc::now())
        .await
        .expect("initial rebuild succeeds");
    assert!(matches!(initial, crate::nrd::Refreshed::Rebuilt { .. }));

    // Age past check_interval_hours, update the first feed so HEAD triggers a rebuild, and remove
    // the second feed so it fails after the first feed ingests into the new generation.
    age_nrd_state(fixture.db(), 25).await;
    let before_domains = ace_core::nrd::domains(fixture.db()).await.expect("reads");
    let before_state = ace_core::nrd::state(fixture.db())
        .await
        .expect("reads")
        .expect("state present");
    let before_gen = ace_core::nrd::active_generation(fixture.db())
        .await
        .expect("reads active generation")
        .expect("active generation present");
    assert!(!before_domains.is_empty());
    assert_eq!(before_state.row_count as usize, before_domains.len());

    serve_feed(
        &feeds,
        "/first.txt",
        "changed.txt",
        Some("\"first-2\""),
        Some("Sun, 08 Nov 2026 10:00:00 GMT"),
    );
    feeds
        .lock()
        .expect("unpoisoned")
        .files
        .remove("/second.txt");

    let failed = refresher
        .refresh(&fixture.service, &nrd_actor(), &section, Utc::now())
        .await;
    assert!(
        failed.is_err(),
        "failing second feed must abort the refresh"
    );

    let after_domains = ace_core::nrd::domains(fixture.db()).await.expect("reads");
    let after_state = ace_core::nrd::state(fixture.db())
        .await
        .expect("reads")
        .expect("state present");
    assert_eq!(after_domains, before_domains);
    assert_eq!(after_state, before_state);
    assert_eq!(
        ace_core::nrd::active_generation(fixture.db())
            .await
            .expect("reads active generation"),
        Some(before_gen)
    );
    let remaining_abandoned_rows: i64 = sqlx::query_scalar(
        "SELECT count(*)
         FROM nrd.generation_domains gd
         JOIN nrd.generations g ON g.id = gd.generation_id
         WHERE g.status = 'abandoned'",
    )
    .fetch_one(fixture.db().pool())
    .await
    .expect("counts abandoned rows");
    assert_eq!(
        remaining_abandoned_rows, 0,
        "abandoned generation rows must be reclaimed after failed refresh"
    );

    let timeout: String = sqlx::query_scalar("SHOW statement_timeout")
        .fetch_one(fixture.db().pool())
        .await
        .expect("reads statement_timeout");
    assert_eq!(timeout, "1min");
}

/// `nrd_refresh` reclaims retired generations outside publication, surfaces cleanup errors to
/// operators without undoing a published generation, and resumes unfinished cleanup on the next
/// unchanged run.
#[tokio::test]
async fn nrd_refresh_reports_cleanup_failure_and_resumes_on_unchanged_run() {
    let fixture = Fixture::new().await;
    let (base, feeds, _) = feed_server(false).await;
    let refresher = crate::nrd::Refresher::new(&ace_sdk::NrdSection::default())
        .expect("a client")
        .without_backoff();
    serve_feed(&feeds, "/first.txt", "first.txt", Some("\"v1\""), None);
    let section = nrd_section(&base, &[("/first.txt", &[])]);

    let first = refresher
        .refresh(&fixture.service, &nrd_actor(), &section, Utc::now())
        .await
        .expect("initial build succeeds");
    let crate::nrd::Refreshed::Rebuilt {
        generation_id: gen1,
        ..
    } = first
    else {
        panic!("expected Rebuilt, got {first:?}");
    };

    // Fail any cleanup DELETE during the second rebuild; publication must still succeed while
    // surfacing cleanup_error and logging ERROR.
    sqlx::raw_sql(
        r#"CREATE FUNCTION public.nrd_block_cleanup() RETURNS trigger
           LANGUAGE plpgsql AS $$
           BEGIN
               RAISE EXCEPTION 'blocked cleanup for test';
           END;
           $$;
           CREATE TRIGGER nrd_block_cleanup
           BEFORE DELETE ON nrd.generation_domains
           FOR EACH STATEMENT
           EXECUTE FUNCTION public.nrd_block_cleanup();"#,
    )
    .execute(fixture.db().pool())
    .await
    .expect("installs cleanup blocker");

    age_nrd_state(fixture.db(), 25).await;
    serve_feed(&feeds, "/first.txt", "changed.txt", Some("\"v2\""), None);

    let logs = ace_testkit::LogCapture::this_thread();
    let second = refresher
        .refresh(&fixture.service, &nrd_actor(), &section, Utc::now())
        .await
        .expect("publication succeeds even when post-publish cleanup fails");
    let logged = logs.text();
    drop(logs);

    let crate::nrd::Refreshed::Rebuilt {
        generation_id: gen2,
        ref cleanup_error,
        ..
    } = second
    else {
        panic!("expected Rebuilt, got {second:?}");
    };
    assert_ne!(gen1, gen2);
    assert!(
        cleanup_error
            .as_deref()
            .is_some_and(|e| e.contains("blocked cleanup for test")),
        "expected cleanup_error, got {cleanup_error:?}"
    );
    assert!(
        logged.lines().any(|line| {
            line.contains("ERROR") && line.contains("reclaiming retired NRD generations failed")
        }),
        "expected ERROR log on cleanup failure, got:\n{logged}"
    );
    assert_eq!(
        ace_core::nrd::active_generation(fixture.db())
            .await
            .expect("reads active"),
        Some(gen2)
    );
    assert_eq!(
        ace_core::nrd::domains(fixture.db()).await.expect("reads"),
        vec!["ace4-changed.com", "ace4-fresh.com"]
    );

    // Unblock cleanup and run again inside check_interval_hours: no rebuild, but retired gen1 is
    // reclaimed cleanly.
    sqlx::raw_sql("DROP TRIGGER nrd_block_cleanup ON nrd.generation_domains")
        .execute(fixture.db().pool())
        .await
        .expect("drops cleanup blocker");

    let third = refresher
        .refresh(&fixture.service, &nrd_actor(), &section, Utc::now())
        .await
        .expect("unchanged run succeeds");
    let crate::nrd::Refreshed::Unchanged {
        why,
        reclaimed,
        cleanup_error,
    } = third
    else {
        panic!("expected Unchanged, got {third:?}");
    };
    assert_eq!(why, "inside check_interval_hours");
    assert_eq!(cleanup_error, None);
    let reclaimed = reclaimed.expect("reclaim report present");
    assert_eq!(reclaimed.rows_deleted, 11);
    assert!(!reclaimed.more);
    let gen1_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM nrd.generation_domains WHERE generation_id = $1")
            .bind(gen1)
            .fetch_one(fixture.db().pool())
            .await
            .expect("counts gen1 rows");
    assert_eq!(gen1_rows, 0);
}

/// Repeated failed or timed-out rebuilds do not accumulate generations: pre-rebuild reclamation
/// cleans stale timed-out generations before `Rebuild::begin` allocates a new one, ingest and
/// commit DB errors mark their unpublished generation abandoned and reclaim its rows immediately,
/// and a successful rebuild merges pre- and post-rebuild reclaim reports.
#[tokio::test]
async fn nrd_refresh_reclaims_stale_and_failed_generations_across_repeated_failures() {
    let fixture = Fixture::new().await;
    let (base, feeds, _) = feed_server(false).await;
    let refresher = crate::nrd::Refresher::new(&ace_sdk::NrdSection::default())
        .expect("a client")
        .without_backoff();
    serve_feed(&feeds, "/first.txt", "first.txt", Some("\"v1\""), None);
    let section = nrd_section(&base, &[("/first.txt", &[])]);

    let initial = refresher
        .refresh(&fixture.service, &nrd_actor(), &section, Utc::now())
        .await
        .expect("initial build succeeds");
    let crate::nrd::Refreshed::Rebuilt {
        generation_id: live_gen,
        ..
    } = initial
    else {
        panic!("expected Rebuilt, got {initial:?}");
    };

    // Simulate a timed-out rebuild left in `building` past STALE_GENERATION_AGE.
    let mut timed_out = ace_core::nrd::Rebuild::begin(fixture.db())
        .await
        .expect("begins timed-out gen");
    let timed_out_gen = timed_out.generation_id();
    timed_out
        .add(&[
            "timed-out-1.example".to_owned(),
            "timed-out-2.example".to_owned(),
        ])
        .await
        .expect("adds timed-out rows");
    drop(timed_out);
    sqlx::query("UPDATE nrd.generations SET updated_at = now() - interval '1 hour' WHERE id = $1")
        .bind(timed_out_gen)
        .execute(fixture.db().pool())
        .await
        .expect("backdates timed-out generation");

    serve_feed(&feeds, "/second.txt", "changed.txt", Some("\"v2\""), None);
    let two_feeds = nrd_section(&base, &[("/first.txt", &[]), ("/second.txt", &[])]);

    // 1. Fail `Rebuild::begin` before any post-error `reclaim_after_run` runs so only pre-rebuild
    // reclamation can abandon and clean `timed_out_gen`.
    sqlx::raw_sql(
        r#"CREATE FUNCTION public.nrd_fail_begin_fn() RETURNS trigger
           LANGUAGE plpgsql AS $$
           BEGIN
               RAISE EXCEPTION 'simulated begin db error';
           END;
           $$;
           CREATE TRIGGER nrd_fail_begin
           BEFORE INSERT ON nrd.generations
           FOR EACH STATEMENT
           EXECUTE FUNCTION public.nrd_fail_begin_fn();"#,
    )
    .execute(fixture.db().pool())
    .await
    .expect("installs begin failure trigger");

    let begin_err = refresher
        .refresh(&fixture.service, &nrd_actor(), &two_feeds, Utc::now())
        .await
        .expect_err("Rebuild::begin DB failure must fail refresh");
    assert!(
        begin_err.contains("simulated begin db error"),
        "{begin_err}"
    );
    let (timed_out_status, timed_out_cleaned): (String, bool) =
        sqlx::query_as("SELECT status, cleaned_at IS NOT NULL FROM nrd.generations WHERE id = $1")
            .bind(timed_out_gen)
            .fetch_one(fixture.db().pool())
            .await
            .expect("reads timed-out generation state");
    assert_eq!(
        timed_out_status, "abandoned",
        "pre-rebuild reclaim must abandon stale generation before Rebuild::begin"
    );
    assert!(
        timed_out_cleaned,
        "pre-rebuild reclaim must clean stale generation before Rebuild::begin"
    );
    let timed_out_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM nrd.generation_domains WHERE generation_id = $1")
            .bind(timed_out_gen)
            .fetch_one(fixture.db().pool())
            .await
            .expect("counts timed-out rows");
    assert_eq!(
        timed_out_rows, 0,
        "pre-rebuild reclaim must delete stale generation rows before Rebuild::begin"
    );

    // 2. Drop begin trigger and trigger a DB error during ingest (after feeding 1st URL, fail 2nd).
    sqlx::raw_sql(
        r#"DROP TRIGGER nrd_fail_begin ON nrd.generations;
           CREATE TABLE public.nrd_fail_second_insert (calls integer NOT NULL DEFAULT 0);
           INSERT INTO public.nrd_fail_second_insert VALUES (0);
           CREATE FUNCTION public.nrd_fail_second_insert_fn() RETURNS trigger
           LANGUAGE plpgsql AS $$
           DECLARE
               n integer;
           BEGIN
               UPDATE public.nrd_fail_second_insert SET calls = calls + 1 RETURNING calls INTO n;
               IF n = 2 THEN
                   RAISE EXCEPTION 'simulated ingest db error';
               END IF;
               RETURN NULL;
           END;
           $$;
           CREATE TRIGGER nrd_fail_second_insert
           BEFORE INSERT ON nrd.generation_domains
           FOR EACH STATEMENT
           EXECUTE FUNCTION public.nrd_fail_second_insert_fn();"#,
    )
    .execute(fixture.db().pool())
    .await
    .expect("installs ingest failure trigger");

    let logs = ace_testkit::LogCapture::this_thread();
    let ingest_err = refresher
        .refresh(&fixture.service, &nrd_actor(), &two_feeds, Utc::now())
        .await
        .expect_err("ingest DB failure must fail refresh");
    let ingest_logs = logs.text();
    drop(logs);
    assert!(
        ingest_err.contains("simulated ingest db error"),
        "{ingest_err}"
    );
    let expected_second_url = format!("{base}/second.txt");
    assert!(
        ingest_logs.lines().any(|line| {
            line.contains("ERROR")
                && line.contains("nrd_rebuild")
                && line.contains("generation_id=")
                && line.contains(&format!("url={expected_second_url}"))
                && line.contains("simulated ingest db error")
        }),
        "expected ERROR log with generation_id and url on ingest DB failure, got:\n{ingest_logs}"
    );

    // The ingest-failed generation must be abandoned and cleaned (zero uncleaned non-live
    // generations and zero rows outside live_gen).
    let uncleaned_non_live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nrd.generations WHERE id <> $1 AND cleaned_at IS NULL",
    )
    .bind(live_gen)
    .fetch_one(fixture.db().pool())
    .await
    .expect("counts uncleaned non-live generations");
    assert_eq!(
        uncleaned_non_live, 0,
        "ingest-failed generation must be reclaimed"
    );
    let non_live_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM nrd.generation_domains WHERE generation_id <> $1")
            .bind(live_gen)
            .fetch_one(fixture.db().pool())
            .await
            .expect("counts non-live rows");
    assert_eq!(non_live_rows, 0);

    // 3. Drop ingest trigger and fail `rebuild.commit` with a DB error on `UPDATE nrd.state`.
    sqlx::raw_sql(
        r#"DROP TRIGGER nrd_fail_second_insert ON nrd.generation_domains;
           CREATE FUNCTION public.nrd_fail_state_update_fn() RETURNS trigger
           LANGUAGE plpgsql AS $$
           BEGIN
               RAISE EXCEPTION 'simulated commit db error';
           END;
           $$;
           CREATE TRIGGER nrd_fail_state_update
           BEFORE UPDATE ON nrd.state
           FOR EACH STATEMENT
           EXECUTE FUNCTION public.nrd_fail_state_update_fn();"#,
    )
    .execute(fixture.db().pool())
    .await
    .expect("installs commit failure trigger");

    let logs = ace_testkit::LogCapture::this_thread();
    let commit_err = refresher
        .refresh(&fixture.service, &nrd_actor(), &two_feeds, Utc::now())
        .await
        .expect_err("commit DB failure must fail refresh");
    let commit_logs = logs.text();
    drop(logs);
    assert!(
        commit_err.contains("simulated commit db error"),
        "{commit_err}"
    );
    assert!(
        commit_logs.lines().any(|line| {
            line.contains("ERROR")
                && line.contains("nrd_rebuild")
                && line.contains("generation_id=")
                && line.contains("simulated commit db error")
        }),
        "expected ERROR log with generation_id on commit DB failure, got:\n{commit_logs}"
    );

    let uncleaned_after_commit_err: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nrd.generations WHERE id <> $1 AND cleaned_at IS NULL",
    )
    .bind(live_gen)
    .fetch_one(fixture.db().pool())
    .await
    .expect("counts uncleaned after commit error");
    assert_eq!(
        uncleaned_after_commit_err, 0,
        "commit-failed generation must be marked abandoned and reclaimed immediately"
    );
    let non_live_rows_after_commit: i64 =
        sqlx::query_scalar("SELECT count(*) FROM nrd.generation_domains WHERE generation_id <> $1")
            .bind(live_gen)
            .fetch_one(fixture.db().pool())
            .await
            .expect("counts non-live rows after commit error");
    assert_eq!(non_live_rows_after_commit, 0);
    assert_eq!(
        ace_core::nrd::active_generation(fixture.db())
            .await
            .expect("active intact"),
        Some(live_gen)
    );

    // 4. Drop commit trigger, leave a stale timed-out generation, and run a successful rebuild:
    // the returned ReclaimReport must merge pre-rebuild and post-publish reclamation.
    sqlx::raw_sql("DROP TRIGGER nrd_fail_state_update ON nrd.state")
        .execute(fixture.db().pool())
        .await
        .expect("drops commit failure trigger");

    let mut stale_before_success = ace_core::nrd::Rebuild::begin(fixture.db())
        .await
        .expect("begins stale gen before success");
    let stale_before_success_id = stale_before_success.generation_id();
    stale_before_success
        .add(&[
            "stale-success-1.example".to_owned(),
            "stale-success-2.example".to_owned(),
        ])
        .await
        .expect("adds stale rows");
    drop(stale_before_success);
    sqlx::query("UPDATE nrd.generations SET updated_at = now() - interval '1 hour' WHERE id = $1")
        .bind(stale_before_success_id)
        .execute(fixture.db().pool())
        .await
        .expect("backdates stale generation");

    let rebuilt = refresher
        .refresh(&fixture.service, &nrd_actor(), &two_feeds, Utc::now())
        .await
        .expect("rebuild succeeds after triggers are removed");
    let crate::nrd::Refreshed::Rebuilt {
        generation_id: published_gen,
        reclaimed,
        cleanup_error,
        ..
    } = rebuilt
    else {
        panic!("expected Rebuilt, got {rebuilt:?}");
    };
    assert_ne!(published_gen, live_gen);
    assert_eq!(cleanup_error, None);
    let report = reclaimed.expect("merged reclaim report present");
    assert_eq!(report.stale_abandoned, vec![stale_before_success_id]);
    let reclaimed_ids: Vec<i64> = report.generations.iter().map(|g| g.generation_id).collect();
    assert_eq!(reclaimed_ids, vec![stale_before_success_id, live_gen]);
    assert_eq!(report.rows_deleted, 13);
    assert_eq!(report.batches, 2);
    assert!(!report.more);
}

/// Running `nrd_refresh` through the scheduler records cleanup failures in `scheduler.runs`
/// (`outcome = "failed"`, `error`, and `summary.cleanup_error`) while keeping the published
/// `generation_id`, and records `summary.reclaimed` once cleanup succeeds on the next unchanged run.
#[tokio::test]
async fn nrd_refresh_scheduler_records_cleanup_failure_and_reclaim_summary() {
    let fixture = Fixture::new().await;
    let (base, feeds, _) = feed_server(false).await;
    serve_feed(&feeds, "/first.txt", "first.txt", Some("\"v1\""), None);
    let section = nrd_section(&base, &[("/first.txt", &[])]);
    let overlay = ace_sdk::Overlay {
        nrd: section,
        ..ace_sdk::Overlay::default()
    };
    let task = builtin("nrd_refresh");

    let run_nrd = |expected_runs: usize| {
        let task = task.clone();
        let overlay = overlay.clone();
        let fixture = &fixture;
        async move {
            make_due(fixture.db(), &task).await;
            let stop = CancellationToken::new();
            let running = tokio::spawn(
                fixture
                    .scheduler(vec![task], "test/1")
                    .with_overlay(overlay)
                    .run(stop.clone()),
            );
            let runs = ended_runs(fixture.db(), "nrd_refresh", expected_runs).await;
            stop.cancel();
            running.await.expect("the scheduler stops");
            runs.into_iter().next().expect("latest run")
        }
    };

    // Run 1: initial rebuild succeeds and records generation_id without cleanup_error or reclaimed.
    let run1 = run_nrd(1).await;
    let gen1 = ace_core::nrd::active_generation(fixture.db())
        .await
        .expect("reads active")
        .expect("gen1 active");
    assert_eq!(run1.outcome.as_deref(), Some("succeeded"), "{run1:?}");
    assert_eq!(run1.error, None);
    let summary1 = run1.summary.expect("run1 summary");
    assert_eq!(summary1["rebuilt"], json!(true));
    assert_eq!(summary1["generation_id"], json!(gen1));
    assert_eq!(summary1["row_count"], json!(11));
    assert_eq!(summary1.get("cleanup_error"), None);
    assert_eq!(summary1.get("reclaimed"), None);

    // Run 2: block cleanup DELETE during the second rebuild; publication succeeds while the
    // scheduler run records outcome="failed", error, generation_id, and summary.cleanup_error.
    sqlx::raw_sql(
        r#"CREATE FUNCTION public.nrd_block_cleanup_sched() RETURNS trigger
           LANGUAGE plpgsql AS $$
           BEGIN
               RAISE EXCEPTION 'blocked cleanup for scheduler test';
           END;
           $$;
           CREATE TRIGGER nrd_block_cleanup_sched
           BEFORE DELETE ON nrd.generation_domains
           FOR EACH STATEMENT
           EXECUTE FUNCTION public.nrd_block_cleanup_sched();"#,
    )
    .execute(fixture.db().pool())
    .await
    .expect("installs cleanup blocker");
    age_nrd_state(fixture.db(), 25).await;
    serve_feed(&feeds, "/first.txt", "changed.txt", Some("\"v2\""), None);

    let run2 = run_nrd(2).await;
    let gen2 = ace_core::nrd::active_generation(fixture.db())
        .await
        .expect("reads active")
        .expect("gen2 active");
    assert_ne!(gen1, gen2);
    assert_eq!(run2.outcome.as_deref(), Some("failed"), "{run2:?}");
    assert!(
        run2.error
            .as_deref()
            .is_some_and(|e| e.contains("blocked cleanup for scheduler test")),
        "expected cleanup failure in scheduler.runs.error, got: {:?}",
        run2.error
    );
    let summary2 = run2.summary.expect("run2 summary");
    assert_eq!(summary2["rebuilt"], json!(true));
    assert_eq!(summary2["generation_id"], json!(gen2));
    assert_eq!(summary2["row_count"], json!(2));
    assert!(
        summary2["cleanup_error"]
            .as_str()
            .is_some_and(|e| e.contains("blocked cleanup for scheduler test")),
        "expected cleanup_error in summary, got: {summary2}"
    );

    // Run 3: unblock cleanup and run inside check_interval_hours; scheduler records succeeded and
    // summary.reclaimed with retired gen1 deleted.
    sqlx::raw_sql("DROP TRIGGER nrd_block_cleanup_sched ON nrd.generation_domains")
        .execute(fixture.db().pool())
        .await
        .expect("drops cleanup blocker");

    let run3 = run_nrd(3).await;
    assert_eq!(run3.outcome.as_deref(), Some("succeeded"), "{run3:?}");
    assert_eq!(run3.error, None);
    let summary3 = run3.summary.expect("run3 summary");
    assert_eq!(summary3["rebuilt"], json!(false));
    assert_eq!(summary3["why"], json!("inside check_interval_hours"));
    assert_eq!(summary3.get("cleanup_error"), None);
    assert_eq!(summary3["reclaimed"]["rows_deleted"], json!(11));
    assert_eq!(summary3["reclaimed"]["more"], json!(false));
    assert_eq!(
        summary3["reclaimed"]["generations"][0]["generation_id"],
        json!(gen1)
    );
    assert_eq!(
        summary3["reclaimed"]["generations"][0]["completed"],
        json!(true)
    );
}

/// A root in `mode`, with a pass in progress or not.
async fn root(db: &Db, mode: &str, in_progress: bool) -> uuid::Uuid {
    let id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO analysis.roots (id, analysis_mode, event_time_source, pass, completed_pass)
         VALUES ($1, $2, 'unset', 1, $3)",
    )
    .bind(id)
    .bind(mode)
    .bind(if in_progress { 0 } else { 1 })
    .execute(db.pool())
    .await
    .expect("a root");
    id
}

/// A task of `module` on a new observable of `root`: `queued` since `since` ago, `delayed` until `since`
/// from now, or `running` under `owner` with a lease that ends `since` from now (negative: expired).
async fn task(
    db: &Db,
    root: uuid::Uuid,
    module: &str,
    state: &str,
    since: &str,
    owner: Option<&str>,
) -> i64 {
    let observable: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value) VALUES ($1, 'fqdn', $2) RETURNING id",
    )
    .bind(root)
    .bind(format!("{}.example", uuid::Uuid::new_v4().simple()))
    .fetch_one(db.pool())
    .await
    .expect("an observable");
    sqlx::query_scalar(
        "INSERT INTO queue.tasks (root_id, observable_id, module, state, run_after, lease_owner, lease_expires_at)
         VALUES ($1, $2, $3, $4::queue.task_state,
                 CASE $4 WHEN 'queued' THEN now() - $5::interval WHEN 'delayed' THEN now() + $5::interval
                         ELSE now() END,
                 $6, CASE WHEN $4 = 'running' THEN now() + $5::interval END)
         RETURNING id",
    )
    .bind(root)
    .bind(observable)
    .bind(module)
    .bind(state)
    .bind(since)
    .bind(owner)
    .fetch_one(db.pool())
    .await
    .expect("a task")
}

/// The records `task` last emitted: each one's path, identifier and value, in the order it emitted them.
async fn records(db: &Db, task: &str) -> Vec<(String, Option<String>, Value)> {
    sqlx::query_as(
        "SELECT path, identifier, value FROM monitoring.records WHERE task = $1 ORDER BY id",
    )
    .bind(task)
    .fetch_all(db.pool())
    .await
    .expect("reads the records")
}

/// Runs one monitoring check through the scheduler, once, and returns its run.
async fn check(fixture: &Fixture, name: &str) -> scheduler::Run {
    sqlx::query("DELETE FROM scheduler.runs WHERE task = $1")
        .bind(name)
        .execute(fixture.db().pool())
        .await
        .expect("forgets its earlier runs");
    let task = builtin(name);
    make_due(fixture.db(), &task).await;
    let run = run_once(fixture, vec![task], name).await;
    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    run
}

/// PLAN.md 7.12's Done check: each of ace3's monitoring checks runs from the scheduler, as its own
/// component, and its records are what ace3's monitor emits of the same state. The cases are ace3's
/// `tests/saq/monitoring/test_monitors.py`, each named where it's checked; `test_monitoring_service.py`'s
/// `test_start_single_threaded_executes_each_monitor_once` is every check here run once.
#[tokio::test]
async fn the_monitoring_checks_run_from_the_scheduler() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let pool = &fixture.pool;

    // with nothing to report: one record with an empty workload, and no record of the others
    // (TestDistributedWorkloadMonitor.test_execute_emits_empty_workload)
    let run = check(&fixture, "monitor_workload").await;
    assert_eq!(run.summary, Some(json!({"records": 1, "left_out": 0})));
    assert_eq!(
        records(db, "monitor_workload").await,
        [(
            "workload.distributed".to_owned(),
            None,
            json!({"workload": []})
        )]
    );
    for name in [
        "monitor_delayed_analysis",
        "monitor_leases",
        "monitor_queue",
    ] {
        let run = check(&fixture, name).await;
        assert_eq!(
            run.summary,
            Some(json!({"records": 0, "left_out": 0})),
            "{name}"
        );
        assert!(records(db, name).await.is_empty(), "{name}");
    }

    // roots being analyzed in two modes, one that's done, and their tasks
    let first = root(db, "analysis", true).await;
    let second = root(db, "analysis", true).await;
    let third = root(db, "correlation", true).await;
    root(db, "email", false).await;
    task(db, first, "splunk", "delayed", "1 hour", None).await;
    task(db, first, "splunk", "delayed", "2 hours", None).await;
    task(db, first, "rdap_analyzer", "delayed", "1 hour", None).await;
    task(db, second, "splunk", "delayed", "1 hour", None).await;
    task(db, second, "file_type", "queued", "10 minutes", None).await;
    task(db, third, "file_type", "queued", "1 second", None).await;
    let held = task(
        db,
        third,
        "yara_scanner_v3_4",
        "running",
        "5 minutes",
        Some("parsers/host-a/7"),
    )
    .await;
    // a lease whose worker went away, and an owner with no shape at all
    let expired = task(
        db,
        third,
        "yara_scanner_v3_4",
        "running",
        "-90 seconds",
        Some("db-readonly"),
    )
    .await;

    // TestDistributedWorkloadMonitor.test_execute_counts_workload_per_analysis_mode: a count for each
    // mode with a root being analyzed, in mode order; the root that's done isn't counted
    check(&fixture, "monitor_workload").await;
    assert_eq!(
        records(db, "monitor_workload").await,
        [(
            "workload.distributed".to_owned(),
            None,
            json!({"workload": [
                {"analysis_mode": "analysis", "count": 2},
                {"analysis_mode": "correlation", "count": 1},
            ]})
        )]
    );

    // TestDistributedDelayedAnalysisMonitor.test_execute_emits_one_record_per_root_module_and_node: one
    // for each root and module, with its count, the most first.
    // test_execute_preserves_bare_module_name: the module is the task's key as it is.
    // test_execute_reports_every_node_not_just_the_local_one: every root's, whoever would run them
    let run = check(&fixture, "monitor_delayed_analysis").await;
    assert_eq!(run.summary, Some(json!({"records": 3, "left_out": 0})));
    let delayed = records(db, "monitor_delayed_analysis").await;
    let seen: Vec<(String, String, i64)> = delayed
        .iter()
        .map(|(path, identifier, value)| {
            assert_eq!(path, "workload.distributed.delayed_analysis");
            assert_eq!(
                identifier.as_deref(),
                Some(
                    format!(
                        "{}:{}",
                        value["uuid"].as_str().unwrap(),
                        value["module"].as_str().unwrap()
                    )
                    .as_str()
                )
            );
            assert!(value["next_run"].is_string(), "{value}");
            (
                value["uuid"].as_str().unwrap().to_owned(),
                value["module"].as_str().unwrap().to_owned(),
                value["count"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(seen[0], (first.to_string(), "splunk".to_owned(), 2));
    let mut rest = seen[1..].to_vec();
    rest.sort();
    let mut expected = vec![
        (first.to_string(), "rdap_analyzer".to_owned(), 1),
        (second.to_string(), "splunk".to_owned(), 1),
    ];
    expected.sort();
    assert_eq!(rest, expected);

    // TestDistributedLocksMonitor.test_execute_emits_correct_data: one record for each lease, with the
    // root, who holds it and since when. test_locks_attributed_to_the_owning_node and
    // test_lock_without_a_node_prefix_is_still_reported: the owner is the lease's, as it is, whatever
    // its shape. test_lock_reported_once_when_node_names_share_a_prefix: one record a lease, by its
    // task. The expired lease, whose worker went away, comes first and says so
    let run = check(&fixture, "monitor_leases").await;
    assert_eq!(run.summary, Some(json!({"records": 2, "left_out": 0})));
    let leases = records(db, "monitor_leases").await;
    let (path, identifier, value) = &leases[0];
    assert_eq!(
        (path.as_str(), identifier.as_deref()),
        (
            "workload.distributed.locks",
            Some(expired.to_string().as_str())
        )
    );
    assert_eq!(
        (
            &value["uuid"],
            &value["task"],
            &value["module"],
            &value["lock_owner"],
            &value["expired"]
        ),
        (
            &json!(third),
            &json!(expired),
            &json!("yara_scanner_v3_4"),
            &json!("db-readonly"),
            &json!(true)
        )
    );
    let (_, identifier, value) = &leases[1];
    assert_eq!(identifier.as_deref(), Some(held.to_string().as_str()));
    assert_eq!(
        (&value["lock_owner"], &value["expired"], &value["attempts"]),
        (&json!("parsers/host-a/7"), &json!(false), &json!(0))
    );
    assert!(
        value["lock_time"].is_string() && value["lease_expires_at"].is_string(),
        "{value}"
    );

    // what stands in for TestNodeStatusMonitorQueries: each module once, with all its counts
    // (test_each_node_reported_exactly_once_with_both_counts), the longest wait first, and an expired
    // lease told from a live one by the database's clock (test_heartbeat_age_comes_from_the_database_clock,
    // test_drained_node_is_distinguishable_from_a_crashed_one)
    let run = check(&fixture, "monitor_queue").await;
    assert_eq!(run.summary, Some(json!({"records": 4, "left_out": 0})));
    let queue = records(db, "monitor_queue").await;
    let modules: Vec<&str> = queue
        .iter()
        .map(|(_, id, _)| id.as_deref().unwrap())
        .collect();
    assert_eq!(
        modules[0], "file_type",
        "the module that has waited longest: {queue:?}"
    );
    let of = |module: &str| {
        let (path, _, value) = queue
            .iter()
            .find(|(_, id, _)| id.as_deref() == Some(module))
            .unwrap_or_else(|| panic!("no record of {module}"));
        assert_eq!(path, "workload.queue");
        value.clone()
    };
    let file_type = of("file_type");
    assert_eq!(
        (
            &file_type["queued"],
            &file_type["delayed"],
            &file_type["running"],
            &file_type["expired_leases"]
        ),
        (&json!(2), &json!(0), &json!(0), &json!(0))
    );
    let waited = file_type["oldest_waiting_seconds"].as_i64().unwrap();
    // hang guard: the task was queued 600 s back; the 60 s past that is for the test's own run
    assert!((600..660).contains(&waited), "{waited}");
    assert_eq!(
        of("yara_scanner_v3_4"),
        json!({"module": "yara_scanner_v3_4", "queued": 0, "delayed": 0, "running": 2,
               "expired_leases": 1, "oldest_waiting_seconds": 0})
    );
    // a delayed task that isn't due yet hasn't waited
    assert_eq!(
        of("splunk"),
        json!({"module": "splunk", "queued": 0, "delayed": 3, "running": 0,
               "expired_leases": 0, "oldest_waiting_seconds": 0})
    );

    // a check's run replaces its records: what it no longer finds has none left
    sqlx::query("DELETE FROM queue.tasks WHERE state = 'running'")
        .execute(db.pool())
        .await
        .expect("the leases end");
    check(&fixture, "monitor_leases").await;
    assert!(records(db, "monitor_leases").await.is_empty());

    // TestCASPoolMonitor.test_emits_one_record_per_pool: a record for each configured pool, and for a
    // pool with rows in the index that isn't configured any more
    let held_bytes = fixture.unique("held");
    let overdue_bytes = fixture.unique("overdue");
    let fresh_bytes = fixture.unique("fresh");
    fixture
        .bucket
        .put_bytes(pool, &held_bytes, Some(&Hold::new("test", "keeps")))
        .await
        .expect("puts");
    fixture
        .bucket
        .hold(
            pool,
            &sha256_of(&held_bytes),
            &Hold::new("test", "old").until(Utc::now() - chrono::Duration::hours(1)),
        )
        .await
        .expect("holds");
    fixture
        .bucket
        .put_bytes(pool, &overdue_bytes, None)
        .await
        .expect("puts");
    fixture
        .bucket
        .put_bytes(pool, &fresh_bytes, None)
        .await
        .expect("puts");
    // unheld for three hours: past the pool's grace, none, and the two hours GC is given
    sqlx::query("UPDATE store.objects SET last_held_at = now() - interval '3 hours', verified_at = now() WHERE pool = $1 AND sha256 = $2")
        .bind(pool)
        .bind(sha256_of(&overdue_bytes).to_hex())
        .execute(db.pool())
        .await
        .expect("ages it");
    sqlx::query(
        "INSERT INTO store.objects (pool, sha256, size, state)
         VALUES ('renamed-away', repeat('a', 64), 7, 'deleting')",
    )
    .execute(db.pool())
    .await
    .expect("a row of a pool that isn't configured");
    let run = check(&fixture, "monitor_bucket_pools").await;
    assert_eq!(run.summary, Some(json!({"records": 2, "left_out": 0})));
    let pools = records(db, "monitor_bucket_pools").await;
    let size = (held_bytes.len() + overdue_bytes.len() + fresh_bytes.len()) as i64;
    assert_eq!(
        pools,
        [
            (
                "cas.pool".to_owned(),
                Some("renamed-away".to_owned()),
                json!({"pool": "renamed-away", "configured": false, "retention": null, "gc_overdue": null,
                       "objects_present": 0, "objects_deleting": 1, "size_bytes": 7, "never_verified": 1,
                       "verified_last_7d": 0, "holds_live": 0, "holds_expired": 0, "objects_held": 0})
            ),
            (
                "cas.pool".to_owned(),
                Some(pool.clone()),
                json!({"pool": pool, "configured": true, "retention": "held", "gc_overdue": 1,
                       "objects_present": 3, "objects_deleting": 0, "size_bytes": size, "never_verified": 2,
                       "verified_last_7d": 1, "holds_live": 1, "holds_expired": 1, "objects_held": 1})
            ),
        ]
    );

    // ace3's hourly `ace cas node-stats`: this node's read cache, against its cap and its filesystem
    let run = check(&fixture, "bucket_node_stats").await;
    assert_eq!(run.summary, Some(json!({"records": 1, "left_out": 0})));
    let node = records(db, "bucket_node_stats").await;
    assert_eq!(
        (node[0].0.as_str(), node[0].1.as_deref()),
        ("cas.node", Some("test/1"))
    );
    let value = &node[0].2;
    assert_eq!(
        (
            &value["node"],
            &value["kind"],
            &value["max_bytes"],
            &value["path"]
        ),
        (
            &json!("test/1"),
            &json!("read_cache"),
            &json!(1u64 << 30),
            &json!(fixture.bucket.store().cache().dir().display().to_string())
        )
    );
    // the three objects put above are in the node's cache
    assert_eq!(
        (&value["entries"], &value["bytes"]),
        (&json!(3), &json!(size))
    );
    let (free, total) = (
        value["fs_free_bytes"].as_u64().unwrap(),
        value["fs_total_bytes"].as_u64().unwrap(),
    );
    assert!(free > 0 && free <= total, "{value}");

    // the scheduler's own runs, which 6.7 left for this step to read: each task that has a row, when
    // it's due, how its last run ended and how many have failed since one succeeded
    let mut failing = builtin("bucket_gc");
    failing.actor = Actor::Internal {
        id: Component::new("scheduler:nobody").expect("valid"),
    };
    make_due(db, &failing).await;
    run_once(&fixture, vec![failing], "bucket_gc").await;
    let run = check(&fixture, "monitor_scheduler").await;
    let tasks = records(db, "monitor_scheduler").await;
    assert_eq!(
        run.summary,
        Some(json!({"records": tasks.len(), "left_out": 0}))
    );
    let names: Vec<&str> = tasks
        .iter()
        .map(|(_, id, _)| id.as_deref().unwrap())
        .collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted, "by name");
    let of = |name: &str| {
        tasks
            .iter()
            .find(|(path, id, _)| path == "scheduler.task" && id.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("no record of {name}"))
            .2
            .clone()
    };
    let gc = of("bucket_gc");
    assert_eq!(
        (
            &gc["last_outcome"],
            &gc["failures_since_success"],
            &gc["running"],
            &gc["last_node"],
            &gc["schedule"]
        ),
        (
            &json!("failed"),
            &json!(1),
            &json!(false),
            &json!("test/1"),
            &json!("0 * * * *")
        )
    );
    assert_eq!(
        gc["last_error"],
        "internal:scheduler:nobody doesn't hold bucket:gc"
    );
    let workload = of("monitor_workload");
    assert_eq!(
        (
            &workload["last_outcome"],
            &workload["failures_since_success"],
            &workload["last_error"]
        ),
        (&json!("succeeded"), &json!(0), &Value::Null)
    );
    // the check that is reporting is the one running
    let itself = of("monitor_scheduler");
    assert_eq!(
        (&itself["running"], &itself["overdue_seconds"]),
        (&json!(true), &json!(0))
    );
    // a task nothing runs falls behind, and says by how much
    sqlx::query("UPDATE scheduler.tasks SET due_at = now() - interval '3 hours', run_id = NULL, lease_until = NULL WHERE name = 'bucket_gc'")
        .execute(db.pool())
        .await
        .expect("leaves it unrun");
    check(&fixture, "monitor_scheduler").await;
    let behind = records(db, "monitor_scheduler")
        .await
        .into_iter()
        .find(|(_, id, _)| id.as_deref() == Some("bucket_gc"))
        .expect("its record")
        .2;
    let overdue = behind["overdue_seconds"].as_i64().unwrap();
    // hang guard: due_at was moved 3 hours back; the 60 s past that is for the test's own run
    assert!((10_800..10_860).contains(&overdue), "{behind}");

    // a check writes no audit row (ace_service's monitoring docs say why)
    let audit: i64 = sqlx::query_scalar("SELECT count(*) FROM service.audit")
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(audit, 0);

    // a check acting as a component without the grant is refused before it reads anything: its run
    // fails, and its records stay as they were (test_threaded_monitor.py's
    // test_main_loop_logs_error_on_exception: a check that fails is recorded and the next still runs)
    let before = records(db, "monitor_workload").await;
    sqlx::query("DELETE FROM scheduler.runs WHERE task = 'monitor_workload'")
        .execute(db.pool())
        .await
        .expect("forgets its earlier runs");
    let mut refused = builtin("monitor_workload");
    refused.actor = Actor::Internal {
        id: Component::new("scheduler:nobody").expect("valid"),
    };
    make_due(db, &refused).await;
    let run = run_once(&fixture, vec![refused], "monitor_workload").await;
    assert_eq!(run.outcome.as_deref(), Some("failed"));
    assert_eq!(
        run.error.as_deref(),
        Some("internal:scheduler:nobody doesn't hold monitoring:report")
    );
    assert_eq!(records(db, "monitor_workload").await, before);
    let run = check(&fixture, "monitor_workload").await;
    assert_eq!(run.summary, Some(json!({"records": 1, "left_out": 0})));
    fixture.clean_up().await;
}

/// A check that finds more than it emits records for emits the first `MAX_RECORDS` and says how many it
/// left out, in its run's summary: ace3 emits a record for every row, however many.
#[tokio::test]
async fn a_monitoring_check_is_bounded() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let over = ace_core::monitoring::MAX_RECORDS + 25;
    let root = root(db, "analysis", true).await;
    sqlx::query(
        "WITH made AS (
             INSERT INTO analysis.observables (root_id, type, value)
             SELECT $1, 'fqdn', 'host-' || n || '.example' FROM generate_series(1, $2) n
             RETURNING id)
         INSERT INTO queue.tasks (root_id, observable_id, module, state, lease_owner, lease_expires_at)
         SELECT $1, id, 'file_type', 'running', 'parsers/host-a/7', now() + interval '5 minutes'
         FROM made",
    )
    .bind(root)
    .bind(over)
    .execute(db.pool())
    .await
    .expect("more leases than a run emits");
    let run = check(&fixture, "monitor_leases").await;
    assert_eq!(
        run.summary,
        Some(json!({"records": ace_core::monitoring::MAX_RECORDS, "left_out": 25}))
    );
    assert_eq!(
        records(db, "monitor_leases").await.len() as i64,
        ace_core::monitoring::MAX_RECORDS
    );
    // and the queue's record still counts them all
    check(&fixture, "monitor_queue").await;
    assert_eq!(records(db, "monitor_queue").await[0].2["running"], over);
    fixture.clean_up().await;
}

// PLAN.md decision 56: `root_cleanup`, ace3's `cleanup` of an analysis mode.

/// A stack whose roots are analyzed as `ace serve`'s are: submitted through the core with their files in
/// `alert_files` (whose grace here is none, so GC frees an object as soon as nothing holds it), their
/// YARA tasks run to the end by a worker, in `modes`.
struct Cleanup {
    fixture: Fixture,
    bucket: Bucket,
    orchestrator: ace_core::orchestrator::Orchestrator,
    _cache: tempfile::TempDir,
}

impl Cleanup {
    async fn new(modes: ace_core::modes::Modes) -> Cleanup {
        let fixture = Fixture::new().await;
        let cache = tempfile::tempdir().expect("a cache directory");
        let store = Store::new(
            &BucketConfig::from_env().expect("the ACE_RS_BUCKET_* variables"),
            NodeCache::new(cache.path(), 1 << 30).expect("a cache"),
        )
        .await;
        let settings = BucketSettings::default().with_pool(
            ace_core::bucket::ALERT_FILES,
            PoolConfig {
                retention: Retention::Held {
                    grace: Duration::ZERO,
                },
            },
        );
        let bucket = Bucket::new(fixture.db().clone(), store, settings);
        let orchestrator = ace_core::orchestrator::Orchestrator::new(
            ace_core::eligibility::Catalog::new([ace_mod_yara::MANIFEST]),
            modes,
        );
        Cleanup {
            fixture: Fixture {
                service: Service::new(fixture.db().clone(), orchestrator.clone()),
                ..fixture
            },
            bucket,
            orchestrator,
            _cache: cache,
        }
    }

    fn db(&self) -> &Db {
        self.fixture.db()
    }

    /// Submits a root in `mode` with one file of bytes no other test has, and returns it and the file.
    async fn submit(&self, mode: &str) -> (uuid::Uuid, Sha256) {
        use ace_core::submit::{self, Submission, SubmittedFile};
        let bytes = self.fixture.unique(mode);
        let submission = Submission {
            description: format!("a {mode} root"),
            analysis_mode: Some(mode.to_owned()),
            event_time: None,
            observables: Vec::new(),
            file_yara_meta: BTreeMap::new(),
        };
        let files = vec![SubmittedFile {
            path: ace_results::AlertPath::new("sample.bin".to_owned()).expect("a path"),
            spooled: self
                .bucket
                .store()
                .spool_bytes(&bytes)
                .await
                .expect("spools"),
        }];
        let root = submit::prepare(
            &self.orchestrator,
            &submission,
            &submit::Origin::default(),
            &files,
        )
        .expect("prepared");
        let (root_ref, submission, files) = (&root, &submission, &files);
        self.db()
            .transaction(ace_core::db::Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    submit::create(
                        tx,
                        &self.bucket,
                        &self.orchestrator,
                        root_ref,
                        submission,
                        &submit::Origin::default(),
                        files,
                        ace_core::tree::DirectivesFrom::submission("api_key:1"),
                    )
                    .await
                })
            })
            .await
            .expect("submits");
        (root.id, sha256_of(&bytes))
    }

    /// Runs every task queued until none is left, as a pool would, each to its end with no result.
    async fn analyze(&self) {
        let modules = vec![
            "yara_scanner_v3_4".to_owned(),
            ace_core::queue::TYPE_STEP.to_owned(),
        ];
        let worker = ace_core::queue::Worker::new(
            self.db().clone(),
            "parsers/test/1",
            modules,
            Duration::from_secs(60),
        );
        while let Some(task) = worker.claim().await.expect("claims") {
            worker.complete(task.id).await.expect("completes");
        }
    }

    /// Makes the root's last pass end, and the root, `ago` back (a Postgres interval).
    async fn ended(&self, root: uuid::Uuid, ago: &str) {
        sqlx::query(
            "UPDATE queue.root_completions SET completed_at = now() - $2::interval
             WHERE root_id = $1",
        )
        .bind(root)
        .bind(ago)
        .execute(self.db().pool())
        .await
        .expect("ages the pass");
        sqlx::query("UPDATE analysis.roots SET created_at = now() - $2::interval WHERE id = $1")
            .bind(root)
            .bind(ago)
            .execute(self.db().pool())
            .await
            .expect("ages the root");
    }

    async fn exists(&self, root: uuid::Uuid) -> bool {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM analysis.roots WHERE id = $1)")
            .bind(root)
            .fetch_one(self.db().pool())
            .await
            .expect("asks")
    }

    async fn stored(&self, sha256: &Sha256) -> (bool, bool) {
        let pool = ace_core::bucket::ALERT_FILES;
        let indexed = self
            .bucket
            .object(pool, sha256)
            .await
            .expect("reads the index")
            .is_some();
        let stored = self
            .bucket
            .store()
            .exists(pool, sha256)
            .await
            .expect("asks the bucket");
        (indexed, stored)
    }

    /// Runs `root_cleanup` once through the scheduler, with `overlay`, as `ace serve` does.
    async fn run(&self, overlay: ace_sdk::Overlay) -> scheduler::Run {
        let task = builtin("root_cleanup");
        make_due(self.db(), &task).await;
        let scheduler = Scheduler {
            bucket: self.bucket.clone(),
            ..self.fixture.scheduler(vec![task], "test/1")
        }
        .with_overlay(overlay);
        let stop = CancellationToken::new();
        let running = tokio::spawn(scheduler.run(stop.clone()));
        let runs = ended_runs(self.db(), "root_cleanup", 1).await;
        stop.cancel();
        running.await.expect("the scheduler stops");
        runs.into_iter().next().expect("a run")
    }

    async fn clean_up(&self) {
        let store = self.bucket.store();
        for key in store
            .list(&format!("{}/", ace_core::bucket::ALERT_FILES))
            .await
            .expect("lists")
        {
            // only this test's objects: the index of its own database names them
            let Some(hex) = key.rsplit('/').next() else {
                continue;
            };
            let named: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM store.objects WHERE pool = $1 AND sha256 = $2)",
            )
            .bind(ace_core::bucket::ALERT_FILES)
            .bind(hex)
            .fetch_one(self.db().pool())
            .await
            .expect("asks");
            if named {
                store.delete_key(&key).await.expect("deletes");
            }
        }
    }
}

/// ace3's `cleanup`, end to end: a YARA-mode root that raised no detection is deleted an hour after its
/// last pass, with its holds, and the bucket's GC then frees its file; an alert, a correlation root, a
/// `cli` root (what `ace compare` and the e2e's samples submit), a root with work left and one still in
/// its grace are kept, with their files.
#[tokio::test]
async fn root_cleanup_deletes_finished_roots_that_never_became_alerts() {
    let cleanup = Cleanup::new(ace_core::modes::Modes::ace3()).await;
    let (yara, yara_file) = cleanup.submit("yara").await;
    let (alert, alert_file) = cleanup.submit("yara").await;
    let (correlation, _) = cleanup.submit("correlation").await;
    let (cli, cli_file) = cleanup.submit("cli").await;
    let (recent, _) = cleanup.submit("file").await;
    cleanup.analyze().await;
    // the file mode root's left with work: a delayed task, as a module that waits leaves one
    let (working, working_file) = cleanup.submit("file").await;
    sqlx::query(
        "UPDATE queue.tasks SET state = 'delayed', run_after = now() + interval '1 hour'
         WHERE root_id = $1",
    )
    .bind(working)
    .execute(cleanup.db().pool())
    .await
    .expect("delays its task");
    // a detection made this one an alert
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(alert)
        .execute(cleanup.db().pool())
        .await
        .expect("alerts");
    for root in [yara, alert, correlation, cli, working] {
        cleanup.ended(root, "2 hours").await;
    }
    cleanup.ended(recent, "10 minutes").await;
    let idle: Vec<bool> = {
        let mut idle = Vec::new();
        for root in [yara, alert, correlation, cli, recent] {
            idle.push(
                ace_core::queue::root_is_idle(cleanup.db(), root)
                    .await
                    .expect("asks"),
            );
        }
        idle
    };
    assert_eq!(idle, [true; 5], "their passes ended");

    let run = cleanup.run(ace_sdk::Overlay::default()).await;
    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    assert_eq!(
        run.summary,
        Some(json!({
            "modes": ["analysis", "binary", "email", "file", "suricata_ids", "yara"],
            "deleted": 1,
            "batches": 1,
            "holds_released": 1,
            "more": false,
        }))
    );
    assert!(
        !cleanup.exists(yara).await,
        "the YARA root without a detection went"
    );
    for kept in [alert, correlation, cli, recent, working] {
        assert!(cleanup.exists(kept).await, "{kept} is kept");
    }
    let tasks: i64 = sqlx::query_scalar("SELECT count(*) FROM queue.tasks WHERE root_id = $1")
        .bind(yara)
        .fetch_one(cleanup.db().pool())
        .await
        .expect("counts");
    assert_eq!(tasks, 0, "its tree and tasks went with it");

    // the bucket's GC frees the file nothing holds now, and keeps the others'
    cleanup
        .bucket
        .gc(ace_core::bucket::ALERT_FILES)
        .await
        .expect("collects");
    assert_eq!(cleanup.stored(&yara_file).await, (false, false), "freed");
    for kept in [&alert_file, &cli_file, &working_file] {
        assert_eq!(cleanup.stored(kept).await, (true, true), "kept");
    }
    cleanup.clean_up().await;
}

/// The overlay's `analysis_modes.<mode>.cleanup` over ace3's: off for `yara` keeps its roots, on for `cli`
/// deletes them. A mode the binary hasn't is refused when the overlay is checked.
#[tokio::test]
async fn root_cleanup_takes_the_overlay_s_cleanup_flags() {
    let overlay = ace_sdk::Overlay::from_yaml(
        "analysis_modes:\n  yara:\n    cleanup: false\n  cli:\n    cleanup: true\n\
         root_cleanup:\n  grace_seconds: 60\n",
    )
    .expect("parses");
    let app = crate::App::new();
    assert_eq!(app.check_overlay(&overlay), Ok(()));
    let modes = app.modes_with(&[], &overlay);
    assert!(!modes.cleans_up("yara"));
    assert!(modes.cleans_up("cli"));
    let cleanup = Cleanup::new(modes).await;
    let (yara, _) = cleanup.submit("yara").await;
    let (cli, cli_file) = cleanup.submit("cli").await;
    let (minutes, _) = cleanup.submit("email").await;
    cleanup.analyze().await;
    cleanup.ended(yara, "2 hours").await;
    cleanup.ended(cli, "2 hours").await;
    // past the overlay's grace of a minute, inside the default hour
    cleanup.ended(minutes, "5 minutes").await;
    let run = cleanup.run(overlay).await;
    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    assert_eq!(
        run.summary.as_ref().map(|s| s["deleted"].clone()),
        Some(json!(2))
    );
    assert!(
        cleanup.exists(yara).await,
        "the overlay turned yara's cleanup off"
    );
    assert!(!cleanup.exists(cli).await, "and cli's on");
    assert!(!cleanup.exists(minutes).await, "the overlay's grace");
    cleanup
        .bucket
        .gc(ace_core::bucket::ALERT_FILES)
        .await
        .expect("collects");
    assert_eq!(cleanup.stored(&cli_file).await, (false, false), "freed");
    cleanup.clean_up().await;

    let unknown =
        ace_sdk::Overlay::from_yaml("analysis_modes:\n  yara_typo:\n    cleanup: false\n")
            .expect("parses");
    let refused = app.check_overlay(&unknown).expect_err("refused");
    assert!(
        refused.starts_with("the overlay's analysis_modes.yara_typo: there's no analysis mode"),
        "{refused}"
    );
}

/// A run is bounded: it deletes at most `MAX_BATCHES` batches of `BATCH` and says it left more.
#[tokio::test]
async fn root_cleanup_is_bounded_and_batched() {
    use ace_core::cleanup::{BATCH, MAX_BATCHES};
    let fixture = Fixture::new().await;
    let db = fixture.db();
    let many = BATCH * i64::from(MAX_BATCHES) + 7;
    sqlx::query(
        "INSERT INTO analysis.roots (id, analysis_mode, event_time_source, created_at)
         SELECT gen_random_uuid(), 'yara', 'unset', now() - interval '2 hours'
         FROM generate_series(1, $1)",
    )
    .bind(many)
    .execute(db.pool())
    .await
    .expect("roots with no pass");
    let done = fixture
        .service
        .clean_up_roots(
            &builtin("root_cleanup").actor,
            &fixture.bucket,
            Duration::from_secs(3600),
        )
        .await
        .expect("cleans up");
    assert_eq!(done.deleted, (BATCH * i64::from(MAX_BATCHES)) as u64);
    assert_eq!(done.batches, u64::from(MAX_BATCHES));
    assert!(done.more);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM analysis.roots")
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(left, 7, "the next run takes the rest");
    // nothing else may
    let other = builtin("bucket_gc").actor;
    assert!(matches!(
        fixture
            .service
            .clean_up_roots(&other, &fixture.bucket, Duration::from_secs(3600))
            .await,
        Err(ace_service::ServiceError::PermissionDenied { .. })
    ));
}

#[tokio::test]
async fn workspace_metrics_expire_in_batches_even_after_collection_stops() {
    let fixture = Fixture::new().await;
    let db = fixture.db();
    sqlx::raw_sql(
        "INSERT INTO workspace_metrics.linkage (token, expires_at)
         SELECT sha256(int4send(i)), now() - interval '1 day' FROM generate_series(1, 5001) i;
         INSERT INTO workspace_metrics.linkage (token, expires_at)
         VALUES ('fresh', now() + interval '1 day');
         INSERT INTO workspace_metrics.events (
             dedupe, version, expires_at, analyst, review_id, workspace, workspace_version,
             is_default, screen, renderer, renderer_version, kind
         ) SELECT token, 1, expires_at, alias, gen_random_uuid(), 'classic', 1,
                  true, 'queue', 'classic', 1, 'exposure'
           FROM workspace_metrics.linkage;",
    )
    .execute(db.pool())
    .await
    .unwrap();
    let counts = || async {
        sqlx::query_as::<_, (i64, i64, i64, i64)>(
            "SELECT (SELECT count(*) FROM workspace_metrics.events),
               (SELECT count(*) FROM workspace_metrics.events WHERE dedupe = 'fresh'),
               count(*), count(*) FILTER (WHERE token = 'fresh') FROM workspace_metrics.linkage",
        )
        .fetch_one(db.pool())
        .await
        .unwrap()
    };
    assert!(matches!(
        fixture
            .service
            .prune_workspace_metrics(&builtin("bucket_gc").actor)
            .await,
        Err(ace_service::ServiceError::PermissionDenied { .. })
    ));
    assert_eq!(counts().await, (5002, 1, 5002, 1));
    let name = "workspace_metrics_prune";
    assert!(Task::builtin().iter().any(|t| t.name == name));
    let task = builtin(name);
    make_due(db, &task).await;
    let run = run_once(&fixture, vec![task], name).await;
    assert_eq!(run.outcome.as_deref(), Some("succeeded"), "{run:?}");
    assert_eq!(run.summary.unwrap(), json!({"events":5000, "links":5000}));
    assert_eq!(counts().await, (2, 1, 2, 1));
    let last = fixture
        .service
        .prune_workspace_metrics(&builtin(name).actor)
        .await
        .unwrap();
    assert_eq!(last, (1, 1));
    assert_eq!(counts().await, (1, 1, 1, 1));
}
