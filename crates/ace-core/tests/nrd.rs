//! Integration tests for `ace_core::nrd` generational publication and reclamation (#253).

use std::time::Duration;

use ace_core::db::Db;
use ace_core::eligibility::Catalog;
use ace_core::modes::{AnalysisMode, Modes};
use ace_core::nrd::{self, Rebuild, RebuildError, STALE_GENERATION_AGE, Source};
use ace_core::orchestrator::Orchestrator;
use ace_core::testing::TestDb;
use ace_results::ObservableKind;
use ace_sdk::Component;
use serde_json::json;

use crate::common::{result, root_with, until_sessions_wait, worker};

fn source(name: &str, etag: &str, row_count: i64) -> Source {
    Source {
        url: format!("https://feeds.example/{name}"),
        fetched_from: format!("https://feeds.example/{name}"),
        etag: Some(etag.to_owned()),
        last_modified: Some("Mon, 14 Dec 2026 00:00:00 GMT".to_owned()),
        content_length: row_count.checked_mul(20),
        row_count,
    }
}

fn nrd_cache_orchestrator() -> Orchestrator {
    let modes = Modes::ace3().with_mode(AnalysisMode {
        name: "cache_nrd".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec!["test_cached_nrd".to_owned()],
        disabled_modules: Vec::new(),
    });
    let component = Component {
        cache_ttl: Some(Duration::from_secs(600)),
        ..Component::of(ace_sdk::Manifest::lookup::<crate::common::stubs::CachedNrd>())
    };
    Orchestrator::new(Catalog::of([component]), modes)
}

async fn start_nrd_root(db: &Db, orchestrator: &Orchestrator, fqdn: &str) -> uuid::Uuid {
    let (root, _) = root_with(db, "cache_nrd", &[(ObservableKind::Fqdn, fqdn)]).await;
    let mut tx = db.begin().await.expect("begins start tx");
    orchestrator
        .start(&mut tx, root)
        .await
        .expect("starts root");
    tx.commit().await.expect("commits start tx");
    root
}

async fn land_cached_nrd(test_db: &TestDb, orchestrator: &Orchestrator, tag: &str) {
    let w = worker(
        test_db,
        "cache_nrd",
        &["test_cached_nrd"],
        Duration::from_secs(60),
    )
    .await;
    let task = w.claim().await.expect("claims").expect("a task");
    let envelope = result(json!({
        "analysis_type": "qr_code_analysis",
        "schema_version": 1,
        "details": {"extracted_text": tag, "inverted": false},
        "analyzed": {"tags": [tag]},
    }));
    let mut tx = test_db.db().begin().await.expect("begins land tx");
    orchestrator
        .land_result(&mut tx, &w, &task, &envelope)
        .await
        .expect("lands result");
    tx.commit().await.expect("commits land tx");
}

async fn cached_hit(db: &Db, root: uuid::Uuid) -> bool {
    let row: Option<Option<chrono::DateTime<chrono::Utc>>> = sqlx::query_scalar(
        "SELECT cached_at FROM analysis.results WHERE root_id = $1 AND module = 'test_cached_nrd'",
    )
    .bind(root)
    .fetch_optional(db.pool())
    .await
    .expect("queries result");
    matches!(row, Some(Some(_)))
}

async fn generation_status(db: &Db, generation_id: i64) -> (String, bool) {
    let row: (String, bool) =
        sqlx::query_as("SELECT status, cleaned_at IS NOT NULL FROM nrd.generations WHERE id = $1")
            .bind(generation_id)
            .fetch_one(db.pool())
            .await
            .expect("reads generation status");
    row
}

async fn generation_row_count(db: &Db, generation_id: i64) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM nrd.generation_domains WHERE generation_id = $1")
        .bind(generation_id)
        .fetch_one(db.pool())
        .await
        .expect("counts generation rows")
}

/// Real PostgreSQL connections prove readers see only complete generations: pausing a rebuild
/// between batches holds no transaction open, never deletes the legacy table or active generation,
/// leaves membership and answer-based analysis cache keys pinned to the old generation until
/// publication, and switches atomically on publication for added, removed, and unchanged domains.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nrd_readers_see_only_complete_generations() {
    let test_db = TestDb::new().await;
    let writer_db = test_db.db();
    let reader_config = test_db.config().clone().max_connections(2);
    let reader_db = Db::connect(&reader_config)
        .await
        .expect("connects separate reader pool");

    // Track whether any DELETE ever runs against nrd.domains during generational publication.
    sqlx::raw_sql(
        r#"CREATE TABLE public.nrd_legacy_delete_probe (
               id serial PRIMARY KEY
           );
           CREATE FUNCTION public.nrd_record_legacy_delete() RETURNS trigger
           LANGUAGE plpgsql AS $$
           BEGIN
               INSERT INTO public.nrd_legacy_delete_probe DEFAULT VALUES;
               RETURN NULL;
           END;
           $$;
           CREATE TRIGGER nrd_record_legacy_delete
           BEFORE DELETE ON nrd.domains
           FOR EACH STATEMENT
           EXECUTE FUNCTION public.nrd_record_legacy_delete();"#,
    )
    .execute(writer_db.pool())
    .await
    .expect("installs legacy delete probe");

    // Seed generation 1.
    let mut gen1 = Rebuild::begin(writer_db).await.expect("begins gen 1");
    let gen1_id = gen1.generation_id();
    gen1.add(&["unchanged.example".to_owned(), "removed.example".to_owned()])
        .await
        .expect("adds gen 1 domains");
    let state1 = gen1
        .commit("hash-1", vec![source("feed1.txt", "\"v1\"", 2)])
        .await
        .expect("commits gen 1");
    assert_eq!(state1.row_count, 2);
    assert_eq!(
        nrd::active_generation(&reader_db).await.expect("reads ptr"),
        Some(gen1_id)
    );

    // Populate analysis cache entries under generation 1 for unchanged (true), removed (true),
    // and added-batch1 (false).
    let orchestrator = nrd_cache_orchestrator();
    for (fqdn, tag) in [
        ("unchanged.example", "gen1-unchanged"),
        ("removed.example", "gen1-removed"),
        ("added-batch1.example", "gen1-not-listed"),
    ] {
        start_nrd_root(&reader_db, &orchestrator, fqdn).await;
        land_cached_nrd(&test_db, &orchestrator, tag).await;
    }

    // Start generation 2, write batch 1, and pause between batches.
    let mut gen2 = Rebuild::begin(writer_db).await.expect("begins gen 2");
    let gen2_id = gen2.generation_id();
    assert_ne!(gen2_id, gen1_id);
    gen2.add(&[
        "unchanged.example".to_owned(),
        "added-batch1.example".to_owned(),
    ])
    .await
    .expect("adds batch 1");

    // No transaction may remain open between batches while waiting on network I/O.
    let idle_in_tx: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity
         WHERE datname = current_database()
           AND pid <> pg_backend_pid()
           AND state LIKE 'idle in transaction%'",
    )
    .fetch_one(reader_db.pool())
    .await
    .expect("checks pg_stat_activity");
    assert_eq!(
        idle_in_tx, 0,
        "rebuild must keep database transactions short between batches"
    );

    // Separate reader still sees only generation 1 while generation 2 is paused between batches.
    assert!(
        nrd::listed(&reader_db, &["unchanged.example".to_owned()])
            .await
            .expect("reads")
    );
    assert!(
        nrd::listed(&reader_db, &["removed.example".to_owned()])
            .await
            .expect("reads")
    );
    assert!(
        !nrd::listed(&reader_db, &["added-batch1.example".to_owned()])
            .await
            .expect("reads")
    );
    assert!(
        !nrd::listed(&reader_db, &["added-batch2.example".to_owned()])
            .await
            .expect("reads")
    );
    assert_eq!(
        nrd::domains(&reader_db).await.expect("reads domains"),
        vec!["removed.example", "unchanged.example"]
    );
    assert_eq!(
        nrd::active_generation(&reader_db).await.expect("reads ptr"),
        Some(gen1_id)
    );

    // Cache entries for all three domains still hit while generation 2 is unpublished.
    for fqdn in [
        "unchanged.example",
        "removed.example",
        "added-batch1.example",
    ] {
        let r = start_nrd_root(&reader_db, &orchestrator, fqdn).await;
        assert!(
            cached_hit(&reader_db, r).await,
            "{fqdn} must still hit gen 1 cache before publication"
        );
    }

    // Write batch 2 and pause again before publication.
    gen2.add(&["added-batch2.example".to_owned()])
        .await
        .expect("adds batch 2");
    assert!(
        !nrd::listed(&reader_db, &["added-batch2.example".to_owned()])
            .await
            .expect("reads")
    );
    assert_eq!(
        nrd::domains(&reader_db).await.expect("reads domains"),
        vec!["removed.example", "unchanged.example"]
    );

    // Publish generation 2 atomically.
    let state2 = gen2
        .commit("hash-2", vec![source("feed1.txt", "\"v2\"", 3)])
        .await
        .expect("commits gen 2");
    assert_eq!(state2.row_count, 3);
    assert_eq!(
        nrd::active_generation(&reader_db).await.expect("reads ptr"),
        Some(gen2_id)
    );
    assert_eq!(
        generation_status(writer_db, gen1_id).await,
        ("retired".to_owned(), false)
    );
    assert_eq!(
        generation_status(writer_db, gen2_id).await,
        ("published".to_owned(), false)
    );

    // Reader immediately sees generation 2 atomically for added, removed, and unchanged domains.
    assert!(
        nrd::listed(&reader_db, &["unchanged.example".to_owned()])
            .await
            .expect("reads")
    );
    assert!(
        !nrd::listed(&reader_db, &["removed.example".to_owned()])
            .await
            .expect("reads")
    );
    assert!(
        nrd::listed(&reader_db, &["added-batch1.example".to_owned()])
            .await
            .expect("reads")
    );
    assert!(
        nrd::listed(&reader_db, &["added-batch2.example".to_owned()])
            .await
            .expect("reads")
    );
    assert_eq!(
        nrd::domains(&reader_db).await.expect("reads domains"),
        vec![
            "added-batch1.example",
            "added-batch2.example",
            "unchanged.example",
        ]
    );

    // Answer-based cache: unchanged still hits; removed and added miss because their answers changed.
    let unchanged_root = start_nrd_root(&reader_db, &orchestrator, "unchanged.example").await;
    assert!(
        cached_hit(&reader_db, unchanged_root).await,
        "unchanged domain must keep its cache hit across publication"
    );
    let removed_root = start_nrd_root(&reader_db, &orchestrator, "removed.example").await;
    assert!(
        !cached_hit(&reader_db, removed_root).await,
        "removed domain must miss cache after publication"
    );
    let added_root = start_nrd_root(&reader_db, &orchestrator, "added-batch1.example").await;
    assert!(
        !cached_hit(&reader_db, added_root).await,
        "newly listed domain must miss cache after publication"
    );

    // Neither build deleted from legacy nrd.domains, and gen 1 rows remain intact until reclaim.
    let legacy_deletes: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.nrd_legacy_delete_probe")
            .fetch_one(reader_db.pool())
            .await
            .expect("counts legacy deletes");
    assert_eq!(
        legacy_deletes, 0,
        "generational publication must never DELETE FROM nrd.domains"
    );
    assert_eq!(
        generation_row_count(writer_db, gen1_id).await,
        2,
        "publication must not delete retired generation rows inline"
    );

    reader_db.close().await;
}

/// Before the first generational publication, readers serve migration 0039's populated legacy
/// `nrd.domains` table without rewriting it. Publishing generation 1 switches readers atomically
/// while leaving `nrd.domains` intact, and clearing `active_generation_id` after repopulating
/// `nrd.domains` demonstrates clean rollback without serving stale legacy data.
#[tokio::test]
async fn nrd_legacy_table_cutover_and_rollback() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    // Populate legacy table and legacy state (active_generation_id IS NULL).
    sqlx::query("INSERT INTO nrd.domains (domain) VALUES ('legacy-a.example'), ('legacy-b.com')")
        .execute(db.pool())
        .await
        .expect("seeds legacy domains");
    let legacy_sources = vec![source("legacy.txt", "\"v0\"", 2)];
    sqlx::query(
        "INSERT INTO nrd.state (id, config_hash, last_refreshed_at, row_count, sources)
         VALUES (true, 'legacy-hash', now() - interval '25 hours', 2, $1)",
    )
    .bind(serde_json::to_value(&legacy_sources).expect("json"))
    .execute(db.pool())
    .await
    .expect("seeds legacy state");

    assert_eq!(nrd::active_generation(db).await.expect("reads ptr"), None);
    assert!(
        nrd::listed(db, &["legacy-a.example".to_owned()])
            .await
            .expect("reads legacy")
    );
    assert!(
        nrd::answer_for(db.pool(), "https://sub.legacy-b.com/path")
            .await
            .expect("answers legacy")
    );
    assert_eq!(
        nrd::domains(db).await.expect("reads legacy domains"),
        vec!["legacy-a.example", "legacy-b.com"]
    );

    // Publish first generational list; legacy table is untouched and readers switch immediately.
    let mut rebuild = Rebuild::begin(db).await.expect("begins gen 1");
    let gen1_id = rebuild.generation_id();
    rebuild
        .add(&["gen1-only.example".to_owned()])
        .await
        .expect("adds gen 1");
    let state = rebuild
        .commit("gen1-hash", vec![source("feed.txt", "\"v1\"", 1)])
        .await
        .expect("commits gen 1");
    assert_eq!(state.row_count, 1);
    assert_eq!(
        nrd::active_generation(db).await.expect("reads ptr"),
        Some(gen1_id)
    );
    assert!(
        !nrd::listed(db, &["legacy-a.example".to_owned()])
            .await
            .expect("reads gen 1")
    );
    assert!(
        nrd::listed(db, &["gen1-only.example".to_owned()])
            .await
            .expect("reads gen 1")
    );
    assert_eq!(
        nrd::domains(db).await.expect("reads gen 1 domains"),
        vec!["gen1-only.example"]
    );
    let legacy_count: i64 = sqlx::query_scalar("SELECT count(*) FROM nrd.domains")
        .fetch_one(db.pool())
        .await
        .expect("counts legacy");
    assert_eq!(
        legacy_count, 2,
        "legacy table must not be rewritten or deleted"
    );

    // Rollback sequence: repopulate nrd.domains while readers stay on gen 1, then clear pointer.
    sqlx::raw_sql(
        "TRUNCATE nrd.domains; INSERT INTO nrd.domains (domain) VALUES ('fresh-legacy.example')",
    )
    .execute(db.pool())
    .await
    .expect("repopulates legacy");
    assert!(
        nrd::listed(db, &["gen1-only.example".to_owned()])
            .await
            .expect("still on gen 1")
    );
    assert!(
        !nrd::listed(db, &["fresh-legacy.example".to_owned()])
            .await
            .expect("still on gen 1")
    );

    sqlx::query("UPDATE nrd.state SET active_generation_id = NULL WHERE id")
        .execute(db.pool())
        .await
        .expect("clears pointer for rollback");
    assert!(
        nrd::listed(db, &["fresh-legacy.example".to_owned()])
            .await
            .expect("reads repopulated legacy")
    );
    assert!(
        !nrd::listed(db, &["gen1-only.example".to_owned()])
            .await
            .expect("reads repopulated legacy")
    );
}

/// Overlapping feeds deduplicate cleanly; discarding a failed stream attempt removes only the
/// domains unique to that failed attempt without losing domains already loaded from earlier feeds.
#[tokio::test]
async fn nrd_overlapping_feeds_partial_attempt_discard_and_backup() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    let mut rebuild = Rebuild::begin(db).await.expect("begins initial load");
    let gen_id = rebuild.generation_id();

    // Feed 1 succeeds with 2 distinct domains.
    rebuild.attempt().await.expect("starts feed 1");
    rebuild
        .add(&["shared.example".to_owned(), "feed1-only.example".to_owned()])
        .await
        .expect("adds feed 1");
    rebuild.keep().await.expect("keeps feed 1");

    // Feed 2 primary partially streams an overlapping domain and a partial-only domain, then fails.
    rebuild.attempt().await.expect("starts feed 2 primary");
    rebuild
        .add(&[
            "shared.example".to_owned(),
            "partial-discarded.example".to_owned(),
        ])
        .await
        .expect("adds partial feed 2");
    rebuild.abandon().await.expect("discards failed attempt");

    assert_eq!(
        generation_row_count(db, gen_id).await,
        2,
        "only feed 1's two rows must remain after abandoning feed 2 primary"
    );

    // Feed 2 backup succeeds with shared.example and backup-only.example.
    rebuild.attempt().await.expect("starts feed 2 backup");
    rebuild
        .add(&[
            "shared.example".to_owned(),
            "backup-only.example".to_owned(),
        ])
        .await
        .expect("adds feed 2 backup");
    rebuild.keep().await.expect("keeps feed 2 backup");

    let sources = vec![
        source("feed1.txt", "\"f1\"", 2),
        Source {
            url: "https://feeds.example/feed2.txt".to_owned(),
            fetched_from: "https://feeds.example/feed2-backup.txt".to_owned(),
            etag: Some("\"b2\"".to_owned()),
            last_modified: None,
            content_length: Some(40),
            row_count: 2,
        },
    ];
    let committed = rebuild
        .commit("hash-overlap", sources.clone())
        .await
        .expect("commits combined feeds");
    assert_eq!(committed.row_count, 3);
    assert_eq!(committed.sources, sources);
    assert_eq!(
        nrd::domains(db).await.expect("reads domains"),
        vec![
            "backup-only.example",
            "feed1-only.example",
            "shared.example"
        ]
    );
}

/// Explicit aborts, dropped/cancelled rebuilds, open attempts, and count mismatches all keep the
/// last published generation and metadata intact.
#[tokio::test]
async fn nrd_failure_cancellation_and_validation_preserve_live_generation() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    let live_sources = vec![source("live.txt", "\"v1\"", 1)];
    let mut seed = Rebuild::begin(db).await.expect("begins seed");
    let live_gen = seed.generation_id();
    seed.add(&["live.example".to_owned()])
        .await
        .expect("adds seed");
    let live_state = seed
        .commit("live-hash", live_sources.clone())
        .await
        .expect("commits seed");

    // 1. Explicit abort marks generation abandoned immediately.
    let mut aborted = Rebuild::begin(db).await.expect("begins abort");
    let aborted_gen = aborted.generation_id();
    aborted
        .add(&["aborted.example".to_owned()])
        .await
        .expect("adds aborted");
    aborted.abort().await.expect("aborts");
    assert_eq!(
        generation_status(db, aborted_gen).await,
        ("abandoned".to_owned(), false)
    );

    // 2. Cancellation (dropped without commit/abort) leaves generation building and live list intact.
    let mut cancelled = Rebuild::begin(db).await.expect("begins cancelled");
    let cancelled_gen = cancelled.generation_id();
    cancelled
        .add(&["cancelled.example".to_owned()])
        .await
        .expect("adds cancelled");
    drop(cancelled);
    assert_eq!(
        generation_status(db, cancelled_gen).await,
        ("building".to_owned(), false)
    );

    // 3. Uncommitted open attempt is rejected and marked abandoned.
    let mut open = Rebuild::begin(db).await.expect("begins open");
    let open_gen = open.generation_id();
    open.attempt().await.expect("starts attempt");
    open.add(&["open.example".to_owned()])
        .await
        .expect("adds open");
    let err = open
        .commit("bad", vec![source("x", "\"1\"", 1)])
        .await
        .expect_err("rejects open attempt");
    assert!(matches!(err, RebuildError::OpenAttempt { .. }), "{err:?}");
    assert_eq!(
        generation_status(db, open_gen).await,
        ("abandoned".to_owned(), false)
    );

    // 4. Count mismatch below largest source is rejected and marked abandoned.
    let mut bad_count = Rebuild::begin(db).await.expect("begins bad count");
    let bad_count_gen = bad_count.generation_id();
    bad_count
        .add(&["one.example".to_owned()])
        .await
        .expect("adds one");
    let err = bad_count
        .commit("bad", vec![source("x", "\"1\"", 5)])
        .await
        .expect_err("rejects count below source max");
    assert!(
        matches!(
            &err,
            RebuildError::CountMismatch { generation_id, detail }
                if *generation_id == bad_count_gen && detail.contains("fewer than largest source")
        ),
        "{err:?}"
    );
    assert_eq!(
        generation_status(db, bad_count_gen).await,
        ("abandoned".to_owned(), false)
    );

    // 5. Staged table row count differing from tracked kept inserts is rejected and marked abandoned.
    let mut drifted = Rebuild::begin(db).await.expect("begins drifted");
    let drifted_gen = drifted.generation_id();
    drifted
        .add(&["keep-a.example".to_owned(), "keep-b.example".to_owned()])
        .await
        .expect("adds two");
    sqlx::query(
        "DELETE FROM nrd.generation_domains
         WHERE generation_id = $1 AND domain = 'keep-b.example'",
    )
    .bind(drifted_gen)
    .execute(db.pool())
    .await
    .expect("removes staged row out-of-band");
    let err = drifted
        .commit("bad-drift", vec![source("x", "\"1\"", 1)])
        .await
        .expect_err("rejects staged vs tracked count drift");
    assert!(
        matches!(
            &err,
            RebuildError::CountMismatch { generation_id, detail }
                if *generation_id == drifted_gen && detail.contains("staged table holds")
        ),
        "{err:?}"
    );
    assert_eq!(
        generation_status(db, drifted_gen).await,
        ("abandoned".to_owned(), false)
    );

    // 6. Staged count exceeding sum of reported source counts is rejected and marked abandoned.
    let mut over_sum = Rebuild::begin(db).await.expect("begins over sum");
    let over_sum_gen = over_sum.generation_id();
    over_sum
        .add(&["over-a.example".to_owned(), "over-b.example".to_owned()])
        .await
        .expect("adds two");
    let err = over_sum
        .commit("bad-sum", vec![source("x", "\"1\"", 1)])
        .await
        .expect_err("rejects count above sum of sources");
    assert!(
        matches!(
            &err,
            RebuildError::CountMismatch { generation_id, detail }
                if *generation_id == over_sum_gen && detail.contains("more than sum of sources")
        ),
        "{err:?}"
    );
    assert_eq!(
        generation_status(db, over_sum_gen).await,
        ("abandoned".to_owned(), false)
    );

    // 7. Negative source row_count in validate_source_counts is rejected and marked abandoned.
    let mut neg_source = Rebuild::begin(db).await.expect("begins neg source");
    let neg_source_gen = neg_source.generation_id();
    neg_source
        .add(&["neg.example".to_owned()])
        .await
        .expect("adds one");
    let err = neg_source
        .commit("bad-neg", vec![source("neg", "\"1\"", -1)])
        .await
        .expect_err("rejects negative source row_count");
    assert!(
        matches!(
            &err,
            RebuildError::CountMismatch { generation_id, detail }
                if *generation_id == neg_source_gen && detail.contains("negative row_count")
        ),
        "{err:?}"
    );
    assert_eq!(
        generation_status(db, neg_source_gen).await,
        ("abandoned".to_owned(), false)
    );

    // 8. Overflowing sum of source row_counts in validate_source_counts is rejected and abandoned.
    let mut overflow_source = Rebuild::begin(db).await.expect("begins overflow source");
    let overflow_source_gen = overflow_source.generation_id();
    overflow_source
        .add(&["overflow.example".to_owned()])
        .await
        .expect("adds one");
    let err = overflow_source
        .commit(
            "bad-overflow",
            vec![source("a", "\"1\"", i64::MAX), source("b", "\"2\"", 1)],
        )
        .await
        .expect_err("rejects overflowing source row_count sum");
    assert!(
        matches!(
            &err,
            RebuildError::CountMismatch { generation_id, detail }
                if *generation_id == overflow_source_gen && detail.contains("overflowed i64")
        ),
        "{err:?}"
    );
    assert_eq!(
        generation_status(db, overflow_source_gen).await,
        ("abandoned".to_owned(), false)
    );

    // Live generation and metadata are completely untouched.
    assert_eq!(
        nrd::active_generation(db).await.expect("reads ptr"),
        Some(live_gen)
    );
    assert_eq!(
        nrd::domains(db).await.expect("reads domains"),
        vec!["live.example"]
    );
    assert_eq!(nrd::state(db).await.expect("reads state"), Some(live_state));
}

/// Competing publishers (both on an empty database and over an existing generation) allow only the
/// first publisher to advance `nrd.state`; the stale publisher is rejected and marked abandoned.
#[tokio::test]
async fn nrd_competing_publishers_reject_stale_commit() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    // Case 1: Two concurrent initial loads from empty DB.
    let mut first = Rebuild::begin(db).await.expect("begins first");
    let first_id = first.generation_id();
    let mut second = Rebuild::begin(db).await.expect("begins second");
    let second_id = second.generation_id();

    first
        .add(&["winner1.example".to_owned()])
        .await
        .expect("adds first");
    second
        .add(&["loser1.example".to_owned()])
        .await
        .expect("adds second");

    let won1 = first
        .commit("hash-w1", vec![source("w1", "\"1\"", 1)])
        .await
        .expect("first wins initial publish");
    let err1 = second
        .commit("hash-l1", vec![source("l1", "\"1\"", 1)])
        .await
        .expect_err("second must be rejected as stale");
    assert!(
        matches!(
            err1,
            RebuildError::StalePublisher {
                generation_id,
                expected: None,
                current: Some(cur),
            } if generation_id == second_id && cur == first_id
        ),
        "{err1:?}"
    );
    assert_eq!(
        generation_status(db, second_id).await,
        ("abandoned".to_owned(), false)
    );
    assert_eq!(
        nrd::domains(db).await.expect("reads domains"),
        vec!["winner1.example"]
    );
    assert_eq!(nrd::state(db).await.expect("reads state"), Some(won1));

    // Case 2: Two concurrent rebuilds over published generation first_id.
    let mut third = Rebuild::begin(db).await.expect("begins third");
    let third_id = third.generation_id();
    let mut fourth = Rebuild::begin(db).await.expect("begins fourth");
    let fourth_id = fourth.generation_id();

    third
        .add(&["winner2.example".to_owned()])
        .await
        .expect("adds third");
    fourth
        .add(&["loser2.example".to_owned()])
        .await
        .expect("adds fourth");

    let won2 = third
        .commit("hash-w2", vec![source("w2", "\"2\"", 1)])
        .await
        .expect("third wins second publish");
    let err2 = fourth
        .commit("hash-l2", vec![source("l2", "\"2\"", 1)])
        .await
        .expect_err("fourth must be rejected as stale");
    assert!(
        matches!(
            err2,
            RebuildError::StalePublisher {
                generation_id,
                expected: Some(exp),
                current: Some(cur),
            } if generation_id == fourth_id && exp == first_id && cur == third_id
        ),
        "{err2:?}"
    );
    assert_eq!(
        generation_status(db, first_id).await,
        ("retired".to_owned(), false)
    );
    assert_eq!(
        generation_status(db, third_id).await,
        ("published".to_owned(), false)
    );
    assert_eq!(
        generation_status(db, fourth_id).await,
        ("abandoned".to_owned(), false)
    );
    assert_eq!(
        nrd::domains(db).await.expect("reads domains"),
        vec!["winner2.example"]
    );
    assert_eq!(nrd::state(db).await.expect("reads state"), Some(won2));
}

/// Bounded, restartable cleanup deletes retired and stale-abandoned generations in batches,
/// protects active generations and live writers, rejects late writes to abandoned generations,
/// logs counts without feed contents, and reports/recovers from mid-cleanup errors.
#[tokio::test]
async fn nrd_reclaim_bounded_restartable_protects_live_and_logs_failures() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    // Gen 1 (5 domains) -> retired by Gen 2 (2 domains).
    let mut g1 = Rebuild::begin(db).await.expect("begins g1");
    let g1_id = g1.generation_id();
    g1.add(&[
        "secret-retired-1.example".to_owned(),
        "secret-retired-2.example".to_owned(),
        "secret-retired-3.example".to_owned(),
        "secret-retired-4.example".to_owned(),
        "secret-retired-5.example".to_owned(),
    ])
    .await
    .expect("adds g1");
    g1.commit("h1", vec![source("f1", "\"1\"", 5)])
        .await
        .expect("commits g1");

    let mut g2 = Rebuild::begin(db).await.expect("begins g2");
    let g2_id = g2.generation_id();
    g2.add(&["active-1.example".to_owned(), "active-2.example".to_owned()])
        .await
        .expect("adds g2");
    g2.commit("h2", vec![source("f2", "\"2\"", 2)])
        .await
        .expect("commits g2");

    // Live writer Gen 3 (fresh heartbeat): must be protected.
    let mut g3 = Rebuild::begin(db).await.expect("begins live g3");
    let g3_id = g3.generation_id();
    g3.add(&[
        "live-writer-1.example".to_owned(),
        "live-writer-2.example".to_owned(),
        "live-writer-3.example".to_owned(),
    ])
    .await
    .expect("adds g3");

    // Crashed writer Gen 4 (backdated past STALE_GENERATION_AGE): must be marked abandoned and cleaned.
    let mut g4 = Rebuild::begin(db).await.expect("begins stale g4");
    let g4_id = g4.generation_id();
    g4.add(&[
        "stale-writer-1.example".to_owned(),
        "stale-writer-2.example".to_owned(),
    ])
    .await
    .expect("adds g4");
    sqlx::query("UPDATE nrd.generations SET updated_at = now() - interval '1 hour' WHERE id = $1")
        .bind(g4_id)
        .execute(db.pool())
        .await
        .expect("backdates stale g4");

    // Pass 1: bounded to 2 batches of 2 rows -> deletes 4 of g1's 5 rows, leaves 1 row + g4 pending.
    let logs = ace_testkit::LogCapture::this_thread();
    let pass1 = nrd::reclaim_with(db, 2, 2, STALE_GENERATION_AGE)
        .await
        .expect("pass 1 succeeds");
    let pass1_logs = logs.text();
    drop(logs);

    assert_eq!(pass1.stale_abandoned, vec![g4_id]);
    assert_eq!(pass1.rows_deleted, 4);
    assert_eq!(pass1.batches, 2);
    assert!(pass1.more, "remaining rows must set more=true");
    assert_eq!(generation_row_count(db, g1_id).await, 1);
    assert_eq!(
        generation_status(db, g1_id).await,
        ("retired".to_owned(), false)
    );
    assert_eq!(
        generation_status(db, g4_id).await,
        ("abandoned".to_owned(), false)
    );

    // Active g2 and live writer g3 are completely untouched.
    assert_eq!(generation_row_count(db, g2_id).await, 2);
    assert_eq!(generation_row_count(db, g3_id).await, 3);
    assert_eq!(
        generation_status(db, g3_id).await,
        ("building".to_owned(), false)
    );

    // Logs carry generation id, counts, and duration, and never log domain names.
    assert!(
        pass1_logs.contains("reclaimed NRD generation")
            && pass1_logs.contains(&format!("generation_id={g1_id}"))
            && pass1_logs.contains("rows_deleted=4")
            && pass1_logs.contains("batches=2")
            && pass1_logs.contains("duration_ms="),
        "expected structured cleanup log, got:\n{pass1_logs}"
    );
    assert!(
        !pass1_logs.contains("secret-retired-") && !pass1_logs.contains("stale-writer-"),
        "cleanup logs must never contain feed domain contents:\n{pass1_logs}"
    );

    // Late writer for stale-abandoned g4 is rejected on both add and commit.
    let late_add = g4
        .add(&["late.example".to_owned()])
        .await
        .expect_err("abandoned generation rejects add");
    assert!(
        matches!(late_add, RebuildError::NotBuilding { generation_id, .. } if generation_id == g4_id),
        "{late_add:?}"
    );
    let late_commit = g4
        .commit("late", vec![source("late", "\"1\"", 2)])
        .await
        .expect_err("abandoned generation rejects commit");
    assert!(
        matches!(late_commit, RebuildError::NotBuilding { generation_id, .. } if generation_id == g4_id),
        "{late_commit:?}"
    );

    // Pass 2: resumes and finishes both g1 and g4 while still protecting g2 and live g3.
    let pass2 = nrd::reclaim_with(db, 2, 10, STALE_GENERATION_AGE)
        .await
        .expect("pass 2 succeeds");
    assert_eq!(pass2.rows_deleted, 3);
    assert!(!pass2.more);
    assert_eq!(generation_row_count(db, g1_id).await, 0);
    assert_eq!(
        generation_status(db, g1_id).await,
        ("retired".to_owned(), true)
    );
    assert_eq!(generation_row_count(db, g4_id).await, 0);
    assert_eq!(
        generation_status(db, g4_id).await,
        ("abandoned".to_owned(), true)
    );
    assert_eq!(generation_row_count(db, g2_id).await, 2);
    assert_eq!(generation_row_count(db, g3_id).await, 3);

    // Live writer g3 can still finish and publish normally; g2 becomes retired.
    g3.commit("h3", vec![source("f3", "\"3\"", 3)])
        .await
        .expect("live g3 commits");
    assert_eq!(
        generation_status(db, g2_id).await,
        ("retired".to_owned(), false)
    );

    // Mid-cleanup failure: fail on the 2nd delete batch of g2, verify ERROR log and restartability.
    sqlx::raw_sql(
        r#"CREATE TABLE public.nrd_cleanup_fail_once (
               calls integer NOT NULL DEFAULT 0
           );
           INSERT INTO public.nrd_cleanup_fail_once VALUES (0);
           CREATE FUNCTION public.nrd_fail_second_delete() RETURNS trigger
           LANGUAGE plpgsql AS $$
           DECLARE
               n integer;
           BEGIN
               UPDATE public.nrd_cleanup_fail_once SET calls = calls + 1 RETURNING calls INTO n;
               IF n = 2 THEN
                   RAISE EXCEPTION 'simulated cleanup interruption';
               END IF;
               RETURN NULL;
           END;
           $$;
           CREATE TRIGGER nrd_fail_second_delete
           BEFORE DELETE ON nrd.generation_domains
           FOR EACH STATEMENT
           EXECUTE FUNCTION public.nrd_fail_second_delete();"#,
    )
    .execute(db.pool())
    .await
    .expect("installs cleanup failure trigger");

    let logs = ace_testkit::LogCapture::this_thread();
    let failed = nrd::reclaim_with(db, 1, 10, STALE_GENERATION_AGE)
        .await
        .expect_err("second batch must fail");
    let fail_logs = logs.text();
    drop(logs);

    assert!(
        failed
            .to_string()
            .contains("simulated cleanup interruption"),
        "{failed:?}"
    );
    assert!(
        fail_logs.lines().any(|line| {
            line.contains("ERROR")
                && line.contains("reclaiming NRD generation batch failed")
                && line.contains(&format!("generation_id={g2_id}"))
        }),
        "expected ERROR log with generation_id, got:\n{fail_logs}"
    );
    // First batch of 1 row committed before the second batch failed.
    assert_eq!(generation_row_count(db, g2_id).await, 1);
    assert_eq!(
        generation_status(db, g2_id).await,
        ("retired".to_owned(), false)
    );

    // Drop failing trigger and resume cleanup: remaining row is deleted and generation marked cleaned.
    sqlx::raw_sql("DROP TRIGGER nrd_fail_second_delete ON nrd.generation_domains")
        .execute(db.pool())
        .await
        .expect("drops failure trigger");
    let resumed = nrd::reclaim_with(db, 1, 10, STALE_GENERATION_AGE)
        .await
        .expect("resumed cleanup succeeds");
    assert_eq!(resumed.rows_deleted, 1);
    assert!(!resumed.more);
    assert_eq!(generation_row_count(db, g2_id).await, 0);
    assert_eq!(
        generation_status(db, g2_id).await,
        ("retired".to_owned(), true)
    );
    assert_eq!(
        nrd::domains(db).await.expect("active g3 intact"),
        vec![
            "live-writer-1.example",
            "live-writer-2.example",
            "live-writer-3.example",
        ]
    );
}

/// Resumed reclamation passes persist and advance `nrd.generations.cleanup_cursor` across
/// separate `reclaim_with` calls, finish both partial and exact-batch-multiple generations with
/// zero leftover rows, clear `cleanup_cursor` on completion, and rely on `cleanup_cursor` without
/// a redundant full-generation `SELECT EXISTS` scan.
#[tokio::test]
async fn nrd_reclaim_persists_cleanup_cursor_across_resumed_passes() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    // Gen 1: 5 domains (non-multiple of batch_size = 2).
    let mut g1 = Rebuild::begin(db).await.expect("begins g1");
    let g1_id = g1.generation_id();
    g1.add(&[
        "a.example".to_owned(),
        "b.example".to_owned(),
        "c.example".to_owned(),
        "d.example".to_owned(),
        "e.example".to_owned(),
    ])
    .await
    .expect("adds g1");
    g1.commit("h1", vec![source("f1", "\"1\"", 5)])
        .await
        .expect("commits g1");

    // Gen 2: 4 domains (exact multiple of batch_size = 2).
    let mut g2 = Rebuild::begin(db).await.expect("begins g2");
    let g2_id = g2.generation_id();
    g2.add(&[
        "m1.example".to_owned(),
        "m2.example".to_owned(),
        "m3.example".to_owned(),
        "m4.example".to_owned(),
    ])
    .await
    .expect("adds g2");
    g2.commit("h2", vec![source("f2", "\"2\"", 4)])
        .await
        .expect("commits g2");

    // Gen 3: active generation so g1 and g2 are both retired.
    let mut g3 = Rebuild::begin(db).await.expect("begins g3");
    let g3_id = g3.generation_id();
    g3.add(&["live.example".to_owned()])
        .await
        .expect("adds g3");
    g3.commit("h3", vec![source("f3", "\"3\"", 1)])
        .await
        .expect("commits g3");

    let read_cursor = |gen_id: i64| async move {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT cleanup_cursor FROM nrd.generations WHERE id = $1",
        )
        .bind(gen_id)
        .fetch_one(db.pool())
        .await
        .expect("reads cleanup_cursor")
    };

    // Resume g1 across 3 separate max_batches = 1 passes.
    let p1 = nrd::reclaim_with(db, 2, 1, STALE_GENERATION_AGE)
        .await
        .expect("g1 pass 1");
    assert_eq!(p1.rows_deleted, 2);
    assert!(p1.more);
    assert_eq!(read_cursor(g1_id).await.as_deref(), Some("b.example"));

    let p2 = nrd::reclaim_with(db, 2, 1, STALE_GENERATION_AGE)
        .await
        .expect("g1 pass 2");
    assert_eq!(p2.rows_deleted, 2);
    assert!(p2.more);
    assert_eq!(read_cursor(g1_id).await.as_deref(), Some("d.example"));

    let p3 = nrd::reclaim_with(db, 2, 1, STALE_GENERATION_AGE)
        .await
        .expect("g1 pass 3");
    assert_eq!(p3.rows_deleted, 1);
    assert!(p3.more, "g2 is still pending");
    assert_eq!(generation_row_count(db, g1_id).await, 0);
    assert_eq!(
        generation_status(db, g1_id).await,
        ("retired".to_owned(), true)
    );
    assert_eq!(read_cursor(g1_id).await, None);

    // Resume g2 (exact multiple of batch_size = 2) across 3 separate max_batches = 1 passes.
    let p4 = nrd::reclaim_with(db, 2, 1, STALE_GENERATION_AGE)
        .await
        .expect("g2 pass 1");
    assert_eq!(p4.rows_deleted, 2);
    assert!(p4.more);
    assert_eq!(read_cursor(g2_id).await.as_deref(), Some("m2.example"));

    let p5 = nrd::reclaim_with(db, 2, 1, STALE_GENERATION_AGE)
        .await
        .expect("g2 pass 2");
    assert_eq!(p5.rows_deleted, 2);
    assert!(p5.more);
    assert_eq!(read_cursor(g2_id).await.as_deref(), Some("m4.example"));

    let p6 = nrd::reclaim_with(db, 2, 1, STALE_GENERATION_AGE)
        .await
        .expect("g2 pass 3");
    assert_eq!(p6.rows_deleted, 0);
    assert!(!p6.more);
    assert_eq!(generation_row_count(db, g2_id).await, 0);
    assert_eq!(
        generation_status(db, g2_id).await,
        ("retired".to_owned(), true)
    );
    assert_eq!(read_cursor(g2_id).await, None);

    // Prove resumed passes seek strictly past `cleanup_cursor` and finish without a full-table
    // `SELECT EXISTS`: abort a 3-row generation, delete 2 rows so cursor='b.example', then plant
    // an out-of-band row 'a0.example' < 'b.example'. Pass 2 must delete only 'c.example' (1 < 2)
    // and mark cleaned_at immediately rather than rescanning before the cursor.
    let mut g4 = Rebuild::begin(db).await.expect("begins g4");
    let g4_id = g4.generation_id();
    g4.add(&[
        "a.example".to_owned(),
        "b.example".to_owned(),
        "c.example".to_owned(),
    ])
    .await
    .expect("adds g4");
    g4.abort().await.expect("aborts g4");

    let g4_p1 = nrd::reclaim_with(db, 2, 1, STALE_GENERATION_AGE)
        .await
        .expect("g4 pass 1");
    assert_eq!(g4_p1.rows_deleted, 2);
    assert_eq!(read_cursor(g4_id).await.as_deref(), Some("b.example"));

    sqlx::query(
        "INSERT INTO nrd.generation_domains (generation_id, domain, attempt_id)
         VALUES ($1, 'a0.example', 0)",
    )
    .bind(g4_id)
    .execute(db.pool())
    .await
    .expect("plants row before persisted cursor");

    let g4_p2 = nrd::reclaim_with(db, 2, 1, STALE_GENERATION_AGE)
        .await
        .expect("g4 pass 2");
    assert_eq!(
        g4_p2.rows_deleted, 1,
        "resumed pass must seek past cleanup_cursor without rescanning earlier keys"
    );
    assert_eq!(
        generation_status(db, g4_id).await,
        ("abandoned".to_owned(), true),
        "short final batch must mark generation cleaned without redundant full-generation EXISTS"
    );
    assert_eq!(read_cursor(g4_id).await, None);
    assert_eq!(
        nrd::active_generation(db).await.expect("active intact"),
        Some(g3_id)
    );
}

/// Discarding a large failed feed attempt past `CLEANUP_BATCH` spans multiple `Tid Range Scan`
/// slices, deletes every row of the failed attempt (including rows on `max_block`), preserves all
/// rows from earlier feeds (including overlapping domains), and leaves the generation cleanly
/// committable.
#[tokio::test]
async fn nrd_abandon_multi_batch_discards_all_attempt_rows_and_preserves_prior_feed() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    let mut rebuild = Rebuild::begin(db).await.expect("begins rebuild");
    let gen_id = rebuild.generation_id();

    // Feed 1 succeeds with 500 distinct domains.
    let feed1: Vec<String> = (0..500)
        .map(|i| format!("feed1-{i:05}.example"))
        .collect();
    rebuild.attempt().await.expect("starts feed 1");
    rebuild.add(&feed1).await.expect("adds feed 1");
    rebuild.keep().await.expect("keeps feed 1");

    // Feed 2 inserts 100 overlapping domains plus 45,000 new domains (> CLEANUP_BATCH = 25,000,
    // leaving ~20,000 rows across > 128 heap pages so abandon runs multiple Tid Range Scan slices),
    // then fails mid-stream and calls abandon().
    let mut feed2: Vec<String> = (0..100)
        .map(|i| format!("feed1-{i:05}.example"))
        .collect();
    feed2.extend((0..45_000).map(|i| format!("failed-stream-domain-{i:06}.example")));
    rebuild.attempt().await.expect("starts feed 2");
    rebuild.add(&feed2).await.expect("adds feed 2");
    rebuild.abandon().await.expect("abandons failed feed 2");

    // Zero rows from attempt 2 may remain, and all 500 Feed 1 rows must remain intact.
    let remaining_attempt2: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nrd.generation_domains
         WHERE generation_id = $1 AND attempt_id = 2",
    )
    .bind(gen_id)
    .fetch_one(db.pool())
    .await
    .expect("counts attempt 2 rows");
    assert_eq!(
        remaining_attempt2, 0,
        "every row of the failed attempt including max_block must be deleted"
    );
    assert_eq!(generation_row_count(db, gen_id).await, 500);

    // Committing verifies validate_generation_count matches kept inserts (500 == 500) and readers
    // see only Feed 1's domains.
    let state = rebuild
        .commit("hash-multi-abandon", vec![source("feed1.txt", "\"v1\"", 500)])
        .await
        .expect("commits cleanly after multi-batch abandon");
    assert_eq!(state.row_count, 500);
    assert_eq!(nrd::domains(db).await.expect("reads domains"), feed1);
}

/// Default reclamation capacity covers a ~14M-row list in one pass and `reclaim_with_budget`
/// stops cleanly when its wall-clock budget is exhausted, setting `more = true`.
#[tokio::test]
async fn nrd_reclaim_respects_wall_clock_budget_and_default_capacity() {
    assert!(
        (nrd::MAX_CLEANUP_BATCHES as u64) * (nrd::CLEANUP_BATCH as u64) >= 14_000_000,
        "one default reclaim pass must cover a ~14M-row generation"
    );

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let mut abandoned = Rebuild::begin(db).await.expect("begins abandoned");
    let gen_id = abandoned.generation_id();
    abandoned
        .add(&["budget-1.example".to_owned(), "budget-2.example".to_owned()])
        .await
        .expect("adds rows");
    abandoned.abort().await.expect("aborts");

    let zero_budget =
        nrd::reclaim_with_budget(db, 1, 10, STALE_GENERATION_AGE, Some(Duration::ZERO))
            .await
            .expect("zero-budget pass succeeds");
    assert_eq!(zero_budget.batches, 0);
    assert_eq!(zero_budget.rows_deleted, 0);
    assert!(zero_budget.more, "remaining rows must set more = true");
    assert_eq!(generation_row_count(db, gen_id).await, 2);
}

/// Real concurrent initial-load commits deterministically exercise `ON CONFLICT (id) DO NOTHING`
/// when both publishers read an empty `nrd.state`, and a generational rebuild started against a
/// legacy (`active_generation_id IS NULL`) state rejects publication if a legacy writer advances
/// `last_refreshed_at` before commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nrd_concurrent_initial_load_conflict_and_legacy_writer_cas() {
    // Part 1: Concurrent first-time publishers both observe empty `nrd.state`.
    let test_db = TestDb::new().await;
    let db = test_db.db();

    let mut first = Rebuild::begin(db).await.expect("begins first");
    let first_id = first.generation_id();
    let mut second = Rebuild::begin(db).await.expect("begins second");
    let second_id = second.generation_id();

    first
        .add(&["first-initial.example".to_owned()])
        .await
        .expect("adds first");
    second
        .add(&["second-initial.example".to_owned()])
        .await
        .expect("adds second");

    // Hold FOR UPDATE on `first`'s generation row so `first.commit()` reads empty `nrd.state`
    // and then blocks before inserting `nrd.state`.
    let mut holder = db.begin().await.expect("begins lock holder tx");
    sqlx::query("SELECT id FROM nrd.generations WHERE id = $1 FOR UPDATE")
        .bind(first_id)
        .fetch_one(holder.conn())
        .await
        .expect("locks first generation");

    let first_handle = tokio::spawn(async move {
        first
            .commit("hash-first", vec![source("first", "\"1\"", 1)])
            .await
    });
    until_sessions_wait(db, 1, "first.commit on nrd.generations").await;

    // `second.commit()` does not lock `first_id` (`status = 'building'`), so it inserts `nrd.state`
    // first and publishes `second_id`.
    let won = second
        .commit("hash-second", vec![source("second", "\"2\"", 1)])
        .await
        .expect("second wins concurrent initial insert");

    // Release `first_id`; `first.commit()` now hits `ON CONFLICT (id) DO NOTHING` returning None,
    // marks itself abandoned, and returns StalePublisher pointing at `second_id`.
    holder.commit().await.expect("releases generation lock");
    let err = tokio::time::timeout(Duration::from_secs(30), first_handle)
        .await
        .expect("first.commit completes promptly")
        .expect("first.commit task did not panic")
        .expect_err("first must fail as stale publisher after ON CONFLICT");
    assert!(
        matches!(
            err,
            RebuildError::StalePublisher {
                generation_id,
                expected: None,
                current: Some(cur),
            } if generation_id == first_id && cur == second_id
        ),
        "{err:?}"
    );
    assert_eq!(
        generation_status(db, first_id).await,
        ("abandoned".to_owned(), false)
    );
    assert_eq!(
        generation_status(db, second_id).await,
        ("published".to_owned(), false)
    );
    assert_eq!(
        nrd::active_generation(db).await.expect("reads ptr"),
        Some(second_id)
    );
    assert_eq!(
        nrd::domains(db).await.expect("reads domains"),
        vec!["second-initial.example"]
    );
    assert_eq!(nrd::state(db).await.expect("reads state"), Some(won));

    // Part 2: Legacy-writer timestamp CAS (`active_generation_id IS NULL`, `last_refreshed_at`
    // advances between `begin()` and `commit()`).
    let legacy_db = TestDb::new().await;
    let ldb = legacy_db.db();
    sqlx::query("INSERT INTO nrd.domains (domain) VALUES ('legacy-v1.example')")
        .execute(ldb.pool())
        .await
        .expect("seeds legacy v1 domain");
    let legacy_v1_sources = vec![source("legacy.txt", "\"v1\"", 1)];
    sqlx::query(
        "INSERT INTO nrd.state (id, config_hash, last_refreshed_at, row_count, sources)
         VALUES (true, 'legacy-v1', now() - interval '1 hour', 1, $1)",
    )
    .bind(serde_json::to_value(&legacy_v1_sources).expect("json"))
    .execute(ldb.pool())
    .await
    .expect("seeds legacy v1 state");

    let mut gen_rebuild = Rebuild::begin(ldb).await.expect("begins over legacy state");
    let gen_id = gen_rebuild.generation_id();
    gen_rebuild
        .add(&["generational.example".to_owned()])
        .await
        .expect("adds generational row");

    // Simulate a legacy writer refreshing `nrd.domains` and advancing `last_refreshed_at` while
    // `active_generation_id` remains NULL.
    sqlx::raw_sql(
        "TRUNCATE nrd.domains;
         INSERT INTO nrd.domains (domain) VALUES ('legacy-v2.example');
         UPDATE nrd.state
         SET config_hash = 'legacy-v2', last_refreshed_at = now(), row_count = 1
         WHERE id;",
    )
    .execute(ldb.pool())
    .await
    .expect("simulates concurrent legacy refresh");

    let legacy_err = gen_rebuild
        .commit("gen-hash", vec![source("feed.txt", "\"g1\"", 1)])
        .await
        .expect_err("must reject commit when legacy last_refreshed_at advanced");
    assert!(
        matches!(
            legacy_err,
            RebuildError::StalePublisher {
                generation_id,
                expected: None,
                current: None,
            } if generation_id == gen_id
        ),
        "{legacy_err:?}"
    );
    assert_eq!(
        generation_status(ldb, gen_id).await,
        ("abandoned".to_owned(), false)
    );
    assert_eq!(nrd::active_generation(ldb).await.expect("reads ptr"), None);
    assert_eq!(
        nrd::domains(ldb).await.expect("reads legacy v2"),
        vec!["legacy-v2.example"]
    );
    assert_eq!(
        nrd::state(ldb)
            .await
            .expect("reads state")
            .expect("state present")
            .config_hash,
        "legacy-v2"
    );
}
