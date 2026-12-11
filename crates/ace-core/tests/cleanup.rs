//! Root cleanup concurrency and deadlock tests (issue #63, PLAN.md 8.5).
//!
//! `cleanup::delete_batch` deletes finished roots and releases their holds on `store.objects`.
//! Every path that locks multiple `store.objects` rows in one transaction (`bucket::release_holders_in`,
//! `submit::create`, `Api::land`, `Api::delay_for_scan`, `Bucket::hold_all_in`,
//! `Bucket::put_all_in`, `cache::hold_files`)
//! must lock them in canonical `(pool, sha256)` order so concurrent cleanups and concurrent first
//! uploads or holds commit in either order without deadlocking.

use std::time::Duration;

use ace_core::bucket::{ALERT_FILES, Bucket, BucketSettings, Hold};
use ace_core::cleanup;
use ace_core::db::Db;
use ace_core::eligibility::Catalog;
use ace_core::modes::Modes;
use ace_core::orchestrator::Orchestrator;
use ace_core::submit::{self, Origin, Submission, SubmittedFile};
use ace_core::svs::samples::SVS_SAMPLES;
use ace_core::testing::TestDb;
use ace_core::tree::DirectivesFrom;
use ace_results::AlertPath;
use ace_store::{BucketConfig, NodeCache, Store};
use uuid::Uuid;

use crate::common::{root_with, until_sessions_wait};

async fn bucket(db: &Db) -> (Bucket, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("cache dir");
    let config = BucketConfig::from_env().expect("ACE_RS_BUCKET_*");
    let store = Store::new(&config, NodeCache::new(dir.path(), 1 << 28).expect("cache")).await;
    (
        Bucket::new(db.clone(), store, BucketSettings::default()),
        dir,
    )
}

/// Creates a finished, unalerted root in `analysis` mode older than the cleanup grace, holding
/// `pools_and_shas` in `store.holds`.
async fn finished_root_holding(db: &Db, pools_and_shas: &[(&str, &str)]) -> Uuid {
    let (root, _) = root_with(db, "analysis", &[]).await;
    let mut tx = db.begin().await.expect("begins");
    sqlx::query(
        "UPDATE analysis.roots
         SET created_at = now() - interval '2 hours',
             pass = 1,
             completed_pass = 1,
             hooks_due = false
         WHERE id = $1",
    )
    .bind(root)
    .execute(tx.conn())
    .await
    .expect("ages root");
    sqlx::query(
        "INSERT INTO queue.root_completions (root_id, pass, completed_at)
         VALUES ($1, 1, now() - interval '2 hours')",
    )
    .bind(root)
    .execute(tx.conn())
    .await
    .expect("records completion");
    for &(pool, sha) in pools_and_shas {
        sqlx::query(
            "INSERT INTO store.objects (pool, sha256, size)
             VALUES ($1, $2, 4)
             ON CONFLICT (pool, sha256) DO NOTHING",
        )
        .bind(pool)
        .bind(sha)
        .execute(tx.conn())
        .await
        .expect("object");
        sqlx::query(
            "INSERT INTO store.holds (pool, sha256, holder_kind, holder_id, expires_at)
             VALUES ($1, $2, 'root', $3, NULL)
             ON CONFLICT DO NOTHING",
        )
        .bind(pool)
        .bind(sha)
        .bind(root.to_string())
        .execute(tx.conn())
        .await
        .expect("hold");
    }
    tx.commit().await.expect("commits");
    root
}

/// Issue #63: root cleanup releasing two shared objects while a concurrent submission puts those
/// same two objects in reverse sha256 order must not deadlock (40P01).
#[tokio::test]
async fn cleanup_and_concurrent_submission_with_reverse_file_order_do_not_deadlock() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (bucket_a, _cache_a) = bucket(db).await;

    // Pick two payloads whose sha256 hashes have a known ordering: low < high.
    let s1 = bucket_a
        .store()
        .spool_bytes(b"cleanup-deadlock-file-one")
        .await
        .expect("spool 1");
    let s2 = bucket_a
        .store()
        .spool_bytes(b"cleanup-deadlock-file-two")
        .await
        .expect("spool 2");
    let (low, high) = if s1.sha256 < s2.sha256 {
        (s1, s2)
    } else {
        (s2, s1)
    };
    let low_hex = low.sha256.to_hex();
    let high_hex = high.sha256.to_hex();

    // Seed both objects in S3 + store.objects so put_in does no upload wait while testing locks.
    {
        let mut tx = db.begin().await.expect("begins");
        bucket_a
            .put_in(&mut tx, ALERT_FILES, &high, None)
            .await
            .expect("put high");
        bucket_a
            .put_in(&mut tx, ALERT_FILES, &low, None)
            .await
            .expect("put low");
        tx.commit().await.expect("commits");
    }

    let root =
        finished_root_holding(db, &[(ALERT_FILES, &low_hex), (ALERT_FILES, &high_hex)]).await;

    // Hold `low` in a third session so cleanup and submit both reach `low` simultaneously:
    // before the fix, submit locks `high` first and waits on `low` while cleanup waits on `low`
    // and then wants `high` -> deterministic 40P01 deadlock once `low` is released.
    let mut holder = db.begin().await.expect("holder tx");
    sqlx::query("SELECT 1 FROM store.objects WHERE pool = $1 AND sha256 = $2 FOR UPDATE")
        .bind(ALERT_FILES)
        .bind(&low_hex)
        .execute(holder.conn())
        .await
        .expect("locks low");

    let db_cleanup = Db::connect(test_db.config()).await.expect("db cleanup");
    let db_submit = Db::connect(test_db.config()).await.expect("db submit");
    let (bucket_submit, _cache_submit) = bucket(&db_submit).await;

    let cleanup_task = tokio::spawn(async move {
        cleanup::delete_batch(
            &db_cleanup,
            &["analysis".to_owned()],
            Duration::from_secs(60),
            10,
            &[ALERT_FILES.to_owned()],
        )
        .await
        .map_err(|e| format!("{e:#}"))
    });

    // Wait until cleanup is blocked on `low`.
    until_sessions_wait(db, 1, "cleanup waiting on low").await;

    let submit_task = tokio::spawn(async move {
        let orchestrator = Orchestrator::new(Catalog::new([]), Modes::ace3());
        let submission: Submission = serde_json::from_value(serde_json::json!({
            "description": "concurrent submit",
            "analysis_mode": "analysis",
        }))
        .expect("submission");
        let origin = Origin::default();
        // Deliberately pass files in descending sha256 order (high before low).
        let files = vec![
            SubmittedFile {
                path: AlertPath::new("high.bin".to_owned()).expect("path"),
                spooled: high,
            },
            SubmittedFile {
                path: AlertPath::new("low.bin".to_owned()).expect("path"),
                spooled: low,
            },
        ];
        let prepared =
            submit::prepare(&orchestrator, &submission, &origin, &files).expect("prepare");
        let mut tx = db_submit.begin().await.map_err(|e| format!("{e:#}"))?;
        submit::create(
            &mut tx,
            &bucket_submit,
            &orchestrator,
            &prepared,
            &submission,
            &origin,
            &files,
            DirectivesFrom::submission("api_key:1"),
        )
        .await
        .map_err(|e| format!("{e:#}"))?;
        tx.commit().await.map_err(|e| format!("{e:#}"))?;
        Ok::<(), String>(())
    });

    // Wait until submit is also blocked on `low` (after taking `high` if unsorted, or before taking
    // `high` if sorted).
    until_sessions_wait(db, 2, "submit waiting on low").await;
    holder.rollback().await.expect("releases low");

    // hang guard: both transactions finish once `low` is released (or Postgres aborts one on
    // deadlock_timeout); 60 s only prevents a lost wake from hanging the suite
    let (cleaned, submitted) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(cleanup_task, submit_task)
    })
    .await
    .expect("both finish");

    let deleted = cleaned
        .expect("cleanup task did not panic")
        .expect("cleanup must not deadlock");
    assert_eq!(deleted.roots, vec![root]);
    submitted
        .expect("submit task did not panic")
        .expect("submit must not deadlock");
    assert_no_deadlocks(db).await;
}

async fn assert_no_deadlocks(db: &Db) {
    let deadlocks: i64 = sqlx::query_scalar(
        "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(db.pool())
    .await
    .expect("pg_stat_database");
    assert_eq!(deadlocks, 0, "Postgres detected a deadlock in this test DB");
}

/// Issue #63 / PLAN.md 8.5: two concurrent cleanup callers deleting disjoint roots that share
/// bucket objects across pools finish without deadlock even when given pools in opposite order.
#[tokio::test]
async fn two_concurrent_cleanup_callers_finish_without_deadlock() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    let low = "0000000000000000000000000000000000000000000000000000000000000001";
    let high = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe";

    let mut expected = Vec::new();
    for _ in 0..4 {
        let r = finished_root_holding(
            db,
            &[
                (ALERT_FILES, low),
                (ALERT_FILES, high),
                (SVS_SAMPLES, low),
                (SVS_SAMPLES, high),
            ],
        )
        .await;
        expected.push(r);
    }

    // Hold `alert_files/low` so both concurrent cleanup callers reach the bucket release phase
    // together while holding their respective roots.
    let mut holder = db.begin().await.expect("holder tx");
    sqlx::query("SELECT 1 FROM store.objects WHERE pool = $1 AND sha256 = $2 FOR UPDATE")
        .bind(ALERT_FILES)
        .bind(low)
        .execute(holder.conn())
        .await
        .expect("locks alert_files/low");

    let db1 = Db::connect(test_db.config()).await.expect("db1");
    let db2 = Db::connect(test_db.config()).await.expect("db2");

    let c1 = tokio::spawn(async move {
        cleanup::delete_batch(
            &db1,
            &["analysis".to_owned()],
            Duration::from_secs(60),
            2,
            &[ALERT_FILES.to_owned(), SVS_SAMPLES.to_owned()],
        )
        .await
        .map_err(|e| format!("{e:#}"))
    });

    until_sessions_wait(db, 1, "first cleanup waiting").await;

    // Pass pools in reverse order to simulate mismatched pool ordering across callers.
    let c2 = tokio::spawn(async move {
        cleanup::delete_batch(
            &db2,
            &["analysis".to_owned()],
            Duration::from_secs(60),
            2,
            &[SVS_SAMPLES.to_owned(), ALERT_FILES.to_owned()],
        )
        .await
        .map_err(|e| format!("{e:#}"))
    });

    until_sessions_wait(db, 2, "second cleanup waiting").await;
    holder.rollback().await.expect("releases lock");

    // hang guard: both cleanup callers finish once the lock is released (or Postgres aborts one
    // within deadlock_timeout); 60 s only prevents a lost wake from hanging the suite
    let (r1, r2) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(c1, c2) })
        .await
        .expect("both cleanups finish");

    let d1 = r1
        .expect("cleanup 1 did not panic")
        .expect("cleanup 1 must not deadlock");
    let d2 = r2
        .expect("cleanup 2 did not panic")
        .expect("cleanup 2 must not deadlock");

    let mut deleted: Vec<Uuid> = d1.roots.into_iter().chain(d2.roots).collect();
    deleted.sort();
    expected.sort();
    assert_eq!(deleted, expected, "every finished root deleted once");
    assert_eq!(d1.holds + d2.holds, 16, "all 16 holds released");

    // Also verify no leftover root holds remain.
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM store.holds WHERE holder_kind = $1")
            .bind(Hold::root(Uuid::nil()).kind)
            .fetch_one(db.pool())
            .await
            .expect("count holds");
    assert_eq!(remaining, 0);
    assert_no_deadlocks(db).await;
}

/// Issue #63: even when Postgres scans `store.objects` sequentially (physical heap order has
/// `high` before `low`), `bucket::release_holders_in` must still lock rows in ascending `sha256`
/// order so it cannot deadlock against another transaction locking `low` then `high`.
#[tokio::test]
async fn release_holders_locks_objects_in_sha256_order_even_under_seq_scan() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    let low = "0000000000000000000000000000000000000000000000000000000000000001";
    let high = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe";

    // Insert `high` BEFORE `low` so physical heap TID order is (high, low), the reverse of sha256.
    let root = finished_root_holding(db, &[(ALERT_FILES, high), (ALERT_FILES, low)]).await;

    // Hold `low` in a third session.
    let mut holder = db.begin().await.expect("holder tx");
    sqlx::query("SELECT 1 FROM store.objects WHERE pool = $1 AND sha256 = $2 FOR UPDATE")
        .bind(ALERT_FILES)
        .bind(low)
        .execute(holder.conn())
        .await
        .expect("locks low");

    let db_release = Db::connect(test_db.config()).await.expect("db release");
    let db_other = Db::connect(test_db.config()).await.expect("db other");

    // Force Seq Scan on the release session: without `ORDER BY sha256 FOR NO KEY UPDATE`,
    // `UPDATE store.objects ... WHERE sha256 = ANY($2)` locks `high` (TID 0) before waiting on
    // `low` (TID 1), deadlocking with `db_other` locking `low` then `high`.
    let release_task = tokio::spawn(async move {
        let mut tx = db_release.begin().await.map_err(|e| format!("{e:#}"))?;
        sqlx::query("SET LOCAL enable_indexscan = off")
            .execute(tx.conn())
            .await
            .map_err(|e| format!("{e:#}"))?;
        sqlx::query("SET LOCAL enable_bitmapscan = off")
            .execute(tx.conn())
            .await
            .map_err(|e| format!("{e:#}"))?;
        ace_core::bucket::release_holders_in(
            &mut tx,
            ALERT_FILES,
            ace_core::bucket::ROOT_HOLD,
            &[root.to_string()],
        )
        .await
        .map_err(|e| format!("{e:#}"))?;
        tx.commit().await.map_err(|e| format!("{e:#}"))?;
        Ok::<(), String>(())
    });

    until_sessions_wait(db, 1, "release waiting on low").await;

    let other_task = tokio::spawn(async move {
        let mut tx = db_other.begin().await.map_err(|e| format!("{e:#}"))?;
        for sha in [low, high] {
            sqlx::query("SELECT 1 FROM store.objects WHERE pool = $1 AND sha256 = $2 FOR UPDATE")
                .bind(ALERT_FILES)
                .bind(sha)
                .execute(tx.conn())
                .await
                .map_err(|e| format!("{e:#}"))?;
        }
        tx.commit().await.map_err(|e| format!("{e:#}"))?;
        Ok::<(), String>(())
    });

    until_sessions_wait(db, 2, "other waiting on low").await;
    holder.rollback().await.expect("releases low");

    // hang guard: both finish once `low` is released (or Postgres aborts one on deadlock_timeout)
    let (r_rel, r_oth) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(release_task, other_task)
    })
    .await
    .expect("both finish");

    r_rel
        .expect("release task did not panic")
        .expect("release must not deadlock under seq scan");
    r_oth
        .expect("other task did not panic")
        .expect("other must not deadlock");
    assert_no_deadlocks(db).await;
}
