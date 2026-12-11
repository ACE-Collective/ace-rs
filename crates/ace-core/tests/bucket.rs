//! PLAN.md 2.5: the bucket with its index. Two puts of the same bytes leave one object, a get on
//! a second node fills that node's cache, and GC keeps exactly what a pool's retention keeps.
//! Needs the stack's postgres and bucket services.

use std::io::Read;
use std::time::Duration;

use ace_core::bucket::{Bucket, BucketSettings, Hold, PoolConfig, Retention};
use ace_core::testing::TestDb;
use ace_store::{BucketConfig, NodeCache, Store};
use chrono::Utc;
use sha2::Digest;

use crate::common::until_sessions_wait;

/// A node: its own cache directory, the shared bucket and the test's database.
struct Node {
    bucket: Bucket,
    _cache: tempfile::TempDir,
}

async fn node(test_db: &TestDb, settings: &BucketSettings) -> Node {
    let cache = tempfile::tempdir().expect("a cache directory");
    let store = Store::new(
        &BucketConfig::from_env().expect("the ACE_RS_BUCKET_* variables"),
        NodeCache::new(cache.path(), 1 << 30).expect("a cache"),
    )
    .await;
    Node {
        bucket: Bucket::new(test_db.db().clone(), store, settings.clone()),
        _cache: cache,
    }
}

/// A pool of the test's own, since tests share the bucket.
fn test_pool(retention: Retention) -> (String, BucketSettings) {
    let name = format!("test-{}", uuid::Uuid::new_v4().simple());
    let settings = BucketSettings::default().with_pool(&name, PoolConfig { retention });
    (name, settings)
}

async fn count(test_db: &TestDb, sql: &'static str, pool: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(pool)
        .fetch_one(test_db.db().pool())
        .await
        .expect("counts")
}

#[tokio::test]
async fn two_puts_leave_one_object_and_a_get_on_another_node_fills_its_cache() {
    let test_db = TestDb::new().await;
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::from_secs(3600),
    });
    let (a, b) = (
        node(&test_db, &settings).await,
        node(&test_db, &settings).await,
    );
    let bytes = b"Received: from mail.example.com\nSubject: invoice\n\nplease see attached\n";

    let first = a
        .bucket
        .put_bytes(&pool, bytes, Some(&Hold::new("test", "first")))
        .await
        .expect("puts");
    let second = a
        .bucket
        .put_bytes(&pool, bytes, Some(&Hold::new("test", "second")))
        .await
        .expect("puts again");
    assert!(first.uploaded);
    assert!(!second.uploaded);
    assert_eq!(first.object.sha256, second.object.sha256);
    let sha256 = first.object.sha256;

    // one object in the bucket and in the index, with both holds
    let keys = a
        .bucket
        .store()
        .list(&format!("{pool}/"))
        .await
        .expect("lists");
    assert_eq!(keys, [Store::key(&pool, &sha256).unwrap()]);
    let objects = count(
        &test_db,
        "SELECT count(*) FROM store.objects WHERE pool = $1",
        &pool,
    )
    .await;
    let holds = count(
        &test_db,
        "SELECT count(*) FROM store.holds WHERE pool = $1",
        &pool,
    )
    .await;
    assert_eq!((objects, holds), (1, 2));

    // node b fills its cache from the bucket on its first get
    let cache_b = b.bucket.store().cache().path_of(&pool, &sha256);
    assert!(!cache_b.exists());
    let mut got = b.bucket.get(&pool, &sha256).await.expect("gets");
    assert!(!got.from_cache);
    let mut read = Vec::new();
    got.file.read_to_end(&mut read).expect("reads");
    assert_eq!(read, bytes);
    assert!(cache_b.exists());
    // and serves the next get from it, even with the bucket's copy gone
    a.bucket
        .store()
        .delete(&pool, &sha256)
        .await
        .expect("deletes the bucket's copy");
    let again = b.bucket.get(&pool, &sha256).await.expect("gets from cache");
    assert!(again.from_cache);
    // tidy the index; the bytes are already gone
    for hold in ["first", "second"] {
        a.bucket
            .release(&pool, &sha256, &Hold::new("test", hold))
            .await
            .expect("releases");
    }
}

#[tokio::test]
async fn gc_deletes_what_retention_no_longer_keeps() {
    let test_db = TestDb::new().await;
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::ZERO,
    });
    let node = node(&test_db, &settings).await;
    let bucket = &node.bucket;
    let held = Hold::new("root", "kept");
    let kept = bucket
        .put_bytes(&pool, b"held until released", Some(&held))
        .await
        .expect("puts")
        .object
        .sha256;
    let unheld = bucket
        .put_bytes(&pool, b"never held", None)
        .await
        .expect("puts")
        .object
        .sha256;
    let expired = bucket
        .put_bytes(
            &pool,
            b"held until yesterday",
            Some(&Hold::new("root", "gone").until(Utc::now() - chrono::TimeDelta::days(1))),
        )
        .await
        .expect("puts")
        .object
        .sha256;

    let stats = bucket.gc(&pool).await.expect("collects");
    assert_eq!(stats.deleted, 2, "{stats:?}");
    assert_eq!(
        stats.holds_pruned, 0,
        "the expired hold went with its object"
    );
    assert!(bucket.object(&pool, &kept).await.unwrap().is_some());
    for gone in [unheld, expired] {
        assert!(bucket.object(&pool, &gone).await.unwrap().is_none());
        assert!(!bucket.store().exists(&pool, &gone).await.unwrap());
    }

    // releasing the last hold lets the next run delete it
    assert!(bucket.release(&pool, &kept, &held).await.expect("releases"));
    assert!(!bucket.release(&pool, &kept, &held).await.expect("releases"));
    assert_eq!(bucket.gc(&pool).await.expect("collects").deleted, 1);
    assert!(!bucket.store().exists(&pool, &kept).await.unwrap());
    assert!(
        bucket
            .store()
            .list(&format!("{pool}/"))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn an_expired_hold_beside_a_live_one_is_pruned_and_a_permanent_pool_keeps_everything() {
    let test_db = TestDb::new().await;
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::ZERO,
    });
    let (permanent, settings) = {
        let name = format!("test-{}", uuid::Uuid::new_v4().simple());
        let settings = settings.with_pool(
            &name,
            PoolConfig {
                retention: Retention::Permanent,
            },
        );
        (name, settings)
    };
    let node = node(&test_db, &settings).await;
    let bucket = &node.bucket;
    let live = Hold::new("root", "live");
    let sha256 = bucket
        .put_bytes(&pool, b"two holds", Some(&live))
        .await
        .expect("puts")
        .object
        .sha256;
    bucket
        .hold(
            &pool,
            &sha256,
            &Hold::new("root", "old").until(Utc::now() - chrono::TimeDelta::hours(1)),
        )
        .await
        .expect("holds");
    let stats = bucket.gc(&pool).await.expect("collects");
    assert_eq!((stats.deleted, stats.holds_pruned), (0, 1));

    let forever = bucket
        .put_bytes(&permanent, b"kept forever", None)
        .await
        .expect("puts")
        .object
        .sha256;
    assert_eq!(bucket.gc(&permanent).await.expect("collects").deleted, 0);
    assert!(bucket.object(&permanent, &forever).await.unwrap().is_some());

    // tidy the shared bucket
    bucket
        .release(&pool, &sha256, &live)
        .await
        .expect("releases");
    bucket.gc(&pool).await.expect("collects");
    bucket
        .store()
        .delete(&permanent, &forever)
        .await
        .expect("deletes");
}

/// Issue #55: a hold on bytes already in the bucket takes a shared lock (`FOR KEY SHARE`) and
/// leaves `last_held_at` untouched, so concurrent holds, duplicate puts, and hold releases on the
/// same bytes do not wait on each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_holders_of_the_same_bytes_do_not_wait_on_each_other() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::ZERO,
    });
    let node = node(&test_db, &settings).await;
    let bucket = &node.bucket;
    let bytes = b"shared bytes held by concurrent transactions";
    let sha256 = bucket
        .put_bytes(&pool, bytes, Some(&Hold::new("test", "seed")))
        .await
        .expect("puts")
        .object
        .sha256;
    sqlx::query(
        "UPDATE store.objects SET last_held_at = now() - interval '2 days'
         WHERE pool = $1 AND sha256 = $2",
    )
    .bind(&pool)
    .bind(sha256.to_hex())
    .execute(db.pool())
    .await
    .expect("ages");

    // Hold tx1 open with a hold on the object; every concurrent hold, duplicate put, and release
    // below commits while tx1 is still uncommitted, so any row-lock wait on store.objects trips
    // lock_timeout deterministically.
    let mut tx1 = db.begin().await.expect("begins tx1");
    bucket
        .hold_in(&mut tx1, &pool, &sha256, &Hold::new("test", "first"))
        .await
        .expect("tx1 holds");

    // Concurrent hold_in must not wait on tx1.
    let mut tx2 = db.begin().await.expect("begins tx2");
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(tx2.conn())
        .await
        .expect("sets lock_timeout");
    bucket
        .hold_in(&mut tx2, &pool, &sha256, &Hold::new("test", "second"))
        .await
        .expect("tx2 holds without waiting on tx1");
    tx2.commit().await.expect("commits tx2");

    // Concurrent put_in on bytes already present must not wait on tx1.
    let spooled = bucket.store().spool_bytes(bytes).await.expect("spools");
    let mut tx3 = db.begin().await.expect("begins tx3");
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(tx3.conn())
        .await
        .expect("sets lock_timeout");
    let uploaded = bucket
        .put_in(&mut tx3, &pool, &spooled, Some(&Hold::new("test", "third")))
        .await
        .expect("tx3 puts without waiting on tx1");
    assert!(!uploaded, "bytes are already in the bucket");
    tx3.commit().await.expect("commits tx3");

    // Holding does not bump last_held_at.
    let still_old: bool = sqlx::query_scalar(
        "SELECT last_held_at < now() - interval '1 day' FROM store.objects
         WHERE pool = $1 AND sha256 = $2",
    )
    .bind(&pool)
    .bind(sha256.to_hex())
    .fetch_one(db.pool())
    .await
    .expect("reads last_held_at");
    assert!(still_old, "taking holds should not update last_held_at");

    // Concurrent release_in (FOR NO KEY UPDATE on store.objects) must not wait on tx1's FOR KEY SHARE.
    let mut tx4 = db.begin().await.expect("begins tx4");
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(tx4.conn())
        .await
        .expect("sets lock_timeout");
    let released =
        ace_core::bucket::release_in(&mut tx4, &pool, &sha256, &Hold::new("test", "second"))
            .await
            .expect("tx4 releases without waiting on tx1");
    assert!(released);
    tx4.commit().await.expect("commits tx4");

    tx1.commit().await.expect("commits tx1");

    // Release bumped last_held_at.
    let refreshed: bool = sqlx::query_scalar(
        "SELECT last_held_at > now() - interval '1 minute' FROM store.objects
         WHERE pool = $1 AND sha256 = $2",
    )
    .bind(&pool)
    .bind(sha256.to_hex())
    .fetch_one(db.pool())
    .await
    .expect("reads last_held_at");
    assert!(refreshed, "releasing a hold updates last_held_at");

    let mut holders: Vec<String> = sqlx::query_scalar(
        "SELECT holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2 ORDER BY holder_id",
    )
    .bind(&pool)
    .bind(sha256.to_hex())
    .fetch_all(db.pool())
    .await
    .expect("reads holds");
    holders.sort();
    assert_eq!(holders, ["first", "seed", "third"]);

    // tidy the shared bucket
    for id in ["first", "seed", "third"] {
        bucket
            .release(&pool, &sha256, &Hold::new("test", id))
            .await
            .expect("releases");
    }
    bucket.gc(&pool).await.expect("collects");
}

/// Issue #55: GC claims an object `FOR UPDATE`, which conflicts with an in-flight hold's
/// `FOR KEY SHARE`, so GC waits for the hold to commit and keeps the object.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_waits_for_an_in_flight_hold_and_keeps_the_object() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::ZERO,
    });
    let node = node(&test_db, &settings).await;
    let bucket = &node.bucket;
    let sha256 = bucket
        .put_bytes(&pool, b"unheld object saved by concurrent hold", None)
        .await
        .expect("puts")
        .object
        .sha256;
    sqlx::query(
        "UPDATE store.objects SET last_held_at = now() - interval '2 days'
         WHERE pool = $1 AND sha256 = $2",
    )
    .bind(&pool)
    .bind(sha256.to_hex())
    .execute(db.pool())
    .await
    .expect("ages");

    let mut tx = db.begin().await.expect("begins");
    bucket
        .hold_in(&mut tx, &pool, &sha256, &Hold::new("test", "saved"))
        .await
        .expect("takes hold");

    let gc_bucket = bucket.clone();
    let gc_pool = pool.clone();
    let gc_task = tokio::spawn(async move { gc_bucket.gc(&gc_pool).await });
    until_sessions_wait(db, 1, "gc waiting on in-flight hold").await;

    tx.commit().await.expect("commits hold");
    // hang guard: GC finishes once the hold commits; 60 s only prevents a lost wake hanging the suite
    let stats = tokio::time::timeout(Duration::from_secs(60), gc_task)
        .await
        .expect("gc finishes")
        .expect("gc task did not panic")
        .expect("gc succeeds");
    assert_eq!(stats.deleted, 0, "in-flight hold must keep the object");
    assert!(
        bucket
            .object(&pool, &sha256)
            .await
            .expect("reads")
            .is_some()
    );
    assert!(
        bucket
            .store()
            .exists(&pool, &sha256)
            .await
            .expect("checks bucket")
    );

    // tidy the shared bucket
    bucket
        .release(&pool, &sha256, &Hold::new("test", "saved"))
        .await
        .expect("releases");
    assert_eq!(bucket.gc(&pool).await.expect("collects").deleted, 1);
}

/// Issue #55: `claim_purge_in` locks `FOR UPDATE`, so it waits for an in-flight `FOR KEY SHARE`
/// hold to commit and removes that hold along with flipping the object to `deleting`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claim_purge_waits_for_an_in_flight_hold_and_clears_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::from_secs(3600),
    });
    let node = node(&test_db, &settings).await;
    let bucket = &node.bucket;
    let sha256 = bucket
        .put_bytes(&pool, b"object purged during concurrent hold", None)
        .await
        .expect("puts")
        .object
        .sha256;

    let mut tx = db.begin().await.expect("begins");
    bucket
        .hold_in(&mut tx, &pool, &sha256, &Hold::new("test", "in-flight"))
        .await
        .expect("takes hold");

    let purge_db = db.clone();
    let purge_pool = pool.clone();
    let purge_task = tokio::spawn(async move {
        let mut ptx = purge_db.begin().await.expect("begins purge");
        let claimed = ace_core::bucket::claim_purge_in(&mut ptx, &purge_pool, &sha256)
            .await
            .expect("claims purge");
        ptx.commit().await.expect("commits purge");
        claimed
    });
    until_sessions_wait(db, 1, "claim_purge waiting on in-flight hold").await;

    tx.commit().await.expect("commits hold");
    // hang guard: purge finishes once the hold commits; 60 s only prevents a lost wake hanging the suite
    let claimed = tokio::time::timeout(Duration::from_secs(60), purge_task)
        .await
        .expect("purge finishes")
        .expect("purge task did not panic");
    assert!(claimed);
    let remaining_holds: i64 =
        sqlx::query_scalar("SELECT count(*) FROM store.holds WHERE pool = $1 AND sha256 = $2")
            .bind(&pool)
            .bind(sha256.to_hex())
            .fetch_one(db.pool())
            .await
            .expect("counts holds");
    assert_eq!(remaining_holds, 0, "purge must clear the in-flight hold");
    assert!(
        bucket
            .object(&pool, &sha256)
            .await
            .expect("reads")
            .is_none()
    );

    // tidy the shared bucket
    bucket
        .finish_purge(&pool, &sha256)
        .await
        .expect("finishes purge");
}

/// `hold_all_in` is all-or-nothing: a missing or `deleting` object returns `NotFound` or
/// `Deleting` without taking holds on the other objects in the batch.
#[tokio::test]
async fn hold_all_in_rejects_missing_or_deleting_without_partial_holds() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::ZERO,
    });
    let node = node(&test_db, &settings).await;
    let bucket = &node.bucket;
    let present = bucket
        .put_bytes(&pool, b"present object in batch", None)
        .await
        .expect("puts present")
        .object
        .sha256;
    let going = bucket
        .put_bytes(&pool, b"deleting object in batch", None)
        .await
        .expect("puts going")
        .object
        .sha256;
    let absent: ace_results::Sha256 =
        "0000000000000000000000000000000000000000000000000000000000000000"
            .parse()
            .expect("sha256");

    let hold = Hold::new("test", "batch");
    let mut tx = db.begin().await.expect("begins");
    let err = bucket
        .hold_all_in(&mut tx, &pool, &[present, absent], &hold)
        .await
        .expect_err("absent object fails");
    assert!(
        matches!(err, ace_core::bucket::BucketError::NotFound { sha256, .. } if sha256 == absent),
        "{err:?}"
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        count(
            &test_db,
            "SELECT count(*) FROM store.holds WHERE pool = $1",
            &pool,
        )
        .await,
        0,
        "no partial hold taken when another object is missing"
    );

    sqlx::query("UPDATE store.objects SET state = 'deleting' WHERE pool = $1 AND sha256 = $2")
        .bind(&pool)
        .bind(going.to_hex())
        .execute(db.pool())
        .await
        .expect("marks deleting");
    let mut tx = db.begin().await.expect("begins");
    let err = bucket
        .hold_all_in(&mut tx, &pool, &[present, going], &hold)
        .await
        .expect_err("deleting object fails");
    assert!(
        matches!(err, ace_core::bucket::BucketError::Deleting { sha256, .. } if sha256 == going),
        "{err:?}"
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        count(
            &test_db,
            "SELECT count(*) FROM store.holds WHERE pool = $1",
            &pool,
        )
        .await,
        0,
        "no partial hold taken when another object is deleting"
    );

    // tidy the shared bucket
    bucket.gc(&pool).await.expect("collects");
}

/// Two concurrent first uploads (`put_in`) of the same brand-new bytes serialize on the insert:
/// the first uploads, and the second waits for it to commit and takes its hold without uploading
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_first_uploads_serialize_and_upload_once() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::ZERO,
    });
    let node = node(&test_db, &settings).await;
    let bucket = &node.bucket;
    let bytes = b"brand new bytes put by two transactions at once";
    let spooled1 = bucket.store().spool_bytes(bytes).await.expect("spools 1");
    let spooled2 = bucket.store().spool_bytes(bytes).await.expect("spools 2");
    let sha256 = spooled1.sha256;

    let mut tx1 = db.begin().await.expect("begins tx1");
    let uploaded1 = bucket
        .put_in(
            &mut tx1,
            &pool,
            &spooled1,
            Some(&Hold::new("test", "first")),
        )
        .await
        .expect("tx1 puts");
    assert!(uploaded1, "first put uploads");

    let db2 = db.clone();
    let bucket2 = bucket.clone();
    let pool2 = pool.clone();
    let second = tokio::spawn(async move {
        let mut tx2 = db2.begin().await.expect("begins tx2");
        let uploaded = bucket2
            .put_in(
                &mut tx2,
                &pool2,
                &spooled2,
                Some(&Hold::new("test", "second")),
            )
            .await
            .expect("tx2 puts");
        tx2.commit().await.expect("commits tx2");
        uploaded
    });
    until_sessions_wait(db, 1, "second first-upload waiting on first insert").await;

    tx1.commit().await.expect("commits tx1");
    // hang guard: second finishes once first commits; 60 s only prevents a lost wake hanging the run
    let uploaded2 = tokio::time::timeout(Duration::from_secs(60), second)
        .await
        .expect("second finishes")
        .expect("second task did not panic");
    assert!(
        !uploaded2,
        "second put sees committed object and skips upload"
    );

    let holders: Vec<String> = sqlx::query_scalar(
        "SELECT holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2 ORDER BY holder_id",
    )
    .bind(&pool)
    .bind(sha256.to_hex())
    .fetch_all(db.pool())
    .await
    .expect("reads holds");
    assert_eq!(holders, ["first", "second"]);

    // tidy the shared bucket
    for id in ["first", "second"] {
        bucket
            .release(&pool, &sha256, &Hold::new("test", id))
            .await
            .expect("releases");
    }
    bucket.gc(&pool).await.expect("collects");
}

/// `put_in` rejects an object whose `store.objects.state` is `'deleting'` with
/// `BucketError::Deleting` without inserting a hold in `store.holds`.
#[tokio::test]
async fn put_in_rejects_deleting_object_without_taking_hold() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::ZERO,
    });
    let node = node(&test_db, &settings).await;
    let bucket = &node.bucket;
    let bytes = b"object marked deleting before put_in";
    let sha256 = bucket
        .put_bytes(&pool, bytes, None)
        .await
        .expect("puts object")
        .object
        .sha256;
    sqlx::query("UPDATE store.objects SET state = 'deleting' WHERE pool = $1 AND sha256 = $2")
        .bind(&pool)
        .bind(sha256.to_hex())
        .execute(db.pool())
        .await
        .expect("marks deleting");

    let spooled = bucket.store().spool_bytes(bytes).await.expect("spools");
    let hold = Hold::new("test", "deleting-put");
    let mut tx = db.begin().await.expect("begins");
    let err = bucket
        .put_in(&mut tx, &pool, &spooled, Some(&hold))
        .await
        .expect_err("deleting object must fail put_in");
    assert!(
        matches!(
            err,
            ace_core::bucket::BucketError::Deleting {
                pool: ref p,
                sha256: s,
            } if p == &pool && s == sha256
        ),
        "{err:?}"
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        count(
            &test_db,
            "SELECT count(*) FROM store.holds WHERE pool = $1",
            &pool,
        )
        .await,
        0,
        "no hold taken on a deleting object"
    );

    // tidy the shared bucket
    bucket.gc(&pool).await.expect("collects");
}

/// `put_all_in` validates the pool even on an empty slice, deduplicates duplicate `sha256`
/// entries, uploads only missing bytes in a mixed batch, and takes holds on every object in one
/// batch (or none when `hold` is `None`).
#[tokio::test]
async fn put_all_in_handles_mixed_batches_duplicates_empty_and_unknown_pool() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::ZERO,
    });
    let node = node(&test_db, &settings).await;
    let bucket = &node.bucket;

    let mut tx = db.begin().await.expect("begins");
    let err = bucket
        .put_all_in(&mut tx, "no-such-pool", &[], None)
        .await
        .expect_err("unknown pool fails even on empty slice");
    assert!(
        matches!(err, ace_core::bucket::BucketError::UnknownPool(ref name) if name == "no-such-pool"),
        "{err:?}"
    );
    assert_eq!(
        bucket
            .put_all_in(&mut tx, &pool, &[], None)
            .await
            .expect("empty slice succeeds"),
        0
    );
    tx.commit().await.expect("commits");

    let present_a_bytes = b"put-all-present-a";
    let present_b_bytes = b"put-all-present-b";
    let new_a_bytes = b"put-all-new-a";
    let new_b_bytes = b"put-all-new-b";
    let unheld_c_bytes = b"put-all-unheld-c";

    let present_a = bucket
        .put_bytes(&pool, present_a_bytes, None)
        .await
        .expect("seeds present_a")
        .object
        .sha256;
    let present_b = bucket
        .put_bytes(&pool, present_b_bytes, Some(&Hold::new("test", "seed")))
        .await
        .expect("seeds present_b")
        .object
        .sha256;

    let s_present_a = bucket
        .store()
        .spool_bytes(present_a_bytes)
        .await
        .expect("spools");
    let s_present_a_dup = bucket
        .store()
        .spool_bytes(present_a_bytes)
        .await
        .expect("spools");
    let s_present_b = bucket
        .store()
        .spool_bytes(present_b_bytes)
        .await
        .expect("spools");
    let s_new_a = bucket
        .store()
        .spool_bytes(new_a_bytes)
        .await
        .expect("spools");
    let s_new_a_dup = bucket
        .store()
        .spool_bytes(new_a_bytes)
        .await
        .expect("spools");
    let s_new_b = bucket
        .store()
        .spool_bytes(new_b_bytes)
        .await
        .expect("spools");
    let new_a = s_new_a.sha256;
    let new_b = s_new_b.sha256;

    // Pass inputs unsorted (descending sha256) with duplicates of both present and brand-new files.
    let mut batch = vec![
        &s_present_a,
        &s_present_a_dup,
        &s_present_b,
        &s_new_a,
        &s_new_a_dup,
        &s_new_b,
    ];
    batch.sort_by_key(|a| std::cmp::Reverse(a.sha256));

    let hold = Hold::new("test", "batch");
    let mut tx = db.begin().await.expect("begins");
    let uploaded = bucket
        .put_all_in(&mut tx, &pool, &batch, Some(&hold))
        .await
        .expect("puts mixed batch");
    tx.commit().await.expect("commits");
    assert_eq!(uploaded, 2, "only the 2 brand-new objects should upload");

    assert_eq!(
        count(
            &test_db,
            "SELECT count(*) FROM store.objects WHERE pool = $1",
            &pool,
        )
        .await,
        4
    );
    let mut expected_shas = vec![
        present_a.to_hex(),
        present_b.to_hex(),
        new_a.to_hex(),
        new_b.to_hex(),
    ];
    expected_shas.sort();
    let batch_holds: Vec<String> = sqlx::query_scalar(
        "SELECT sha256 FROM store.holds
         WHERE pool = $1 AND holder_kind = 'test' AND holder_id = 'batch'
         ORDER BY sha256",
    )
    .bind(&pool)
    .fetch_all(db.pool())
    .await
    .expect("reads batch holds");
    assert_eq!(batch_holds, expected_shas);

    // Every object's bytes are readable through the bucket.
    for (sha, expected_bytes) in [
        (present_a, present_a_bytes.as_slice()),
        (present_b, present_b_bytes.as_slice()),
        (new_a, new_a_bytes.as_slice()),
        (new_b, new_b_bytes.as_slice()),
    ] {
        let mut got = bucket.get(&pool, &sha).await.expect("gets object");
        let mut read = Vec::new();
        got.file.read_to_end(&mut read).expect("reads");
        assert_eq!(read, expected_bytes);
    }

    // Putting with `hold = None` uploads missing objects without adding holds.
    let s_unheld_c = bucket
        .store()
        .spool_bytes(unheld_c_bytes)
        .await
        .expect("spools");
    let unheld_c = s_unheld_c.sha256;
    let mut tx = db.begin().await.expect("begins");
    let uploaded_none = bucket
        .put_all_in(&mut tx, &pool, &[&s_unheld_c, &s_present_a], None)
        .await
        .expect("puts without hold");
    tx.commit().await.expect("commits");
    assert_eq!(uploaded_none, 1);
    let unheld_holds: i64 =
        sqlx::query_scalar("SELECT count(*) FROM store.holds WHERE pool = $1 AND sha256 = $2")
            .bind(&pool)
            .bind(unheld_c.to_hex())
            .fetch_one(db.pool())
            .await
            .expect("counts holds");
    assert_eq!(unheld_holds, 0);

    // Tidy the shared bucket.
    for sha in [present_a, present_b, new_a, new_b] {
        bucket
            .release(&pool, &sha, &hold)
            .await
            .expect("releases batch hold");
    }
    bucket
        .release(&pool, &present_b, &Hold::new("test", "seed"))
        .await
        .expect("releases seed hold");
    assert_eq!(bucket.gc(&pool).await.expect("collects").deleted, 5);
}

/// `put_all_in` checks every locked row before inserting missing rows or taking holds, so a batch
/// containing a `deleting` object returns `BucketError::Deleting` without inserting sibling rows,
/// uploading bytes, or taking any holds.
#[tokio::test]
async fn put_all_in_rejects_deleting_object_without_partial_writes_or_holds() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::ZERO,
    });
    let node = node(&test_db, &settings).await;
    let bucket = &node.bucket;

    let present_bytes = b"put-all-del-present";
    let going_bytes = b"put-all-del-going";
    let brand_new_bytes = b"put-all-del-brand-new";

    let present = bucket
        .put_bytes(&pool, present_bytes, None)
        .await
        .expect("puts present")
        .object
        .sha256;
    let going = bucket
        .put_bytes(&pool, going_bytes, None)
        .await
        .expect("puts going")
        .object
        .sha256;
    sqlx::query("UPDATE store.objects SET state = 'deleting' WHERE pool = $1 AND sha256 = $2")
        .bind(&pool)
        .bind(going.to_hex())
        .execute(db.pool())
        .await
        .expect("marks deleting");

    let s_present = bucket
        .store()
        .spool_bytes(present_bytes)
        .await
        .expect("spools");
    let s_going = bucket
        .store()
        .spool_bytes(going_bytes)
        .await
        .expect("spools");
    let s_new = bucket
        .store()
        .spool_bytes(brand_new_bytes)
        .await
        .expect("spools");
    let brand_new = s_new.sha256;

    let hold = Hold::new("test", "deleting-batch");
    let mut tx = db.begin().await.expect("begins");
    let err = bucket
        .put_all_in(&mut tx, &pool, &[&s_new, &s_present, &s_going], Some(&hold))
        .await
        .expect_err("deleting object must fail put_all_in");
    assert!(
        matches!(
            err,
            ace_core::bucket::BucketError::Deleting {
                pool: ref p,
                sha256: s,
            } if p == &pool && s == going
        ),
        "{err:?}"
    );
    tx.commit().await.expect("commits");

    assert!(
        bucket
            .object(&pool, &brand_new)
            .await
            .expect("reads")
            .is_none(),
        "sibling brand-new object must not be inserted when another object is deleting"
    );
    assert!(
        !bucket
            .store()
            .exists(&pool, &brand_new)
            .await
            .expect("checks S3"),
        "sibling brand-new object must not be uploaded when another object is deleting"
    );
    assert_eq!(
        count(
            &test_db,
            "SELECT count(*) FROM store.holds WHERE pool = $1",
            &pool,
        )
        .await,
        0,
        "no partial holds taken when any object is deleting"
    );
    assert!(
        bucket
            .object(&pool, &present)
            .await
            .expect("reads")
            .is_some(),
        "already-present object stays intact"
    );

    // Tidy the shared bucket.
    bucket.gc(&pool).await.expect("collects");
}

/// `put_all_in` handles rows transitioning through `deleting` during GC:
/// 1. If GC commits `state = 'deleting'` while `put_all_in` waits on `FOR KEY SHARE`, `put_all_in`
///    sees `Deleting` and takes no holds.
/// 2. If GC finishes deleting the row and S3 bytes while `put_all_in` waits, `put_all_in` inserts
///    the row again, re-uploads the bytes, and takes the holds.
/// 3. If a concurrent insert commits a row that immediately becomes `deleting`, the retry turn
///    catches `ObjectState::Deleting` and returns `Deleting`.
/// 4. If `put_all_in` already locked `FOR KEY SHARE`, GC waits for its commit and keeps the object.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_all_in_handles_row_transitioning_through_deleting_during_gc() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::ZERO,
    });
    let node = node(&test_db, &settings).await;
    let bucket = &node.bucket;

    let target_bytes = b"put-all-gc-target";
    let other_bytes = b"put-all-gc-other";
    let fresh_bytes = b"put-all-gc-fresh";

    let target = bucket
        .put_bytes(&pool, target_bytes, None)
        .await
        .expect("puts target")
        .object
        .sha256;
    let other = bucket
        .put_bytes(&pool, other_bytes, Some(&Hold::new("test", "keep-other")))
        .await
        .expect("puts other")
        .object
        .sha256;

    // 1. GC claims `target` FOR UPDATE and flips it to `deleting` while `put_all_in` waits.
    let mut gc_claim_tx = db.begin().await.expect("begins gc claim");
    sqlx::query(
        "SELECT 1 FROM store.objects WHERE pool = $1 AND sha256 = $2 AND state = 'present' FOR UPDATE",
    )
    .bind(&pool)
    .bind(target.to_hex())
    .execute(gc_claim_tx.conn())
    .await
    .expect("locks target");
    sqlx::query("UPDATE store.objects SET state = 'deleting' WHERE pool = $1 AND sha256 = $2")
        .bind(&pool)
        .bind(target.to_hex())
        .execute(gc_claim_tx.conn())
        .await
        .expect("flips deleting");

    let db1 = db.clone();
    let bucket1 = bucket.clone();
    let pool1 = pool.clone();
    let wait_claim = tokio::spawn(async move {
        let s_target = bucket1
            .store()
            .spool_bytes(target_bytes)
            .await
            .expect("spools");
        let s_other = bucket1
            .store()
            .spool_bytes(other_bytes)
            .await
            .expect("spools");
        let s_fresh = bucket1
            .store()
            .spool_bytes(fresh_bytes)
            .await
            .expect("spools");
        let mut tx = db1.begin().await.expect("begins");
        let res = bucket1
            .put_all_in(
                &mut tx,
                &pool1,
                &[&s_target, &s_other, &s_fresh],
                Some(&Hold::new("test", "raced-claim")),
            )
            .await;
        tx.commit().await.expect("commits");
        res
    });
    until_sessions_wait(db, 1, "put_all_in waiting on GC claim").await;
    gc_claim_tx.commit().await.expect("commits gc claim");
    // hang guard: put_all_in unblocks as soon as gc_claim_tx commits; 60 s only prevents a lost wake
    let res1 = tokio::time::timeout(Duration::from_secs(60), wait_claim)
        .await
        .expect("wait_claim finishes")
        .expect("wait_claim did not panic");
    assert!(
        matches!(res1, Err(ace_core::bucket::BucketError::Deleting { sha256, .. }) if sha256 == target),
        "{res1:?}"
    );
    let fresh_sha = ace_results::Sha256(sha2::Sha256::digest(fresh_bytes).into());
    assert!(
        bucket
            .object(&pool, &fresh_sha)
            .await
            .expect("reads")
            .is_none(),
        "fresh sibling must not be inserted when target flipped to deleting"
    );

    // 2. GC finishes deleting `target` (S3 bytes first, then row) while `put_all_in` waits on the
    //    row delete: `put_all_in` re-inserts `target` and `fresh`, re-uploads both, and holds all 3.
    bucket
        .store()
        .delete(&pool, &target)
        .await
        .expect("deletes target S3 bytes");
    let mut gc_finish_tx = db.begin().await.expect("begins gc finish");
    sqlx::query("DELETE FROM store.objects WHERE pool = $1 AND sha256 = $2 AND state = 'deleting'")
        .bind(&pool)
        .bind(target.to_hex())
        .execute(gc_finish_tx.conn())
        .await
        .expect("deletes target row");

    let db2 = db.clone();
    let bucket2 = bucket.clone();
    let pool2 = pool.clone();
    let wait_finish = tokio::spawn(async move {
        let s_target = bucket2
            .store()
            .spool_bytes(target_bytes)
            .await
            .expect("spools");
        let s_other = bucket2
            .store()
            .spool_bytes(other_bytes)
            .await
            .expect("spools");
        let s_fresh = bucket2
            .store()
            .spool_bytes(fresh_bytes)
            .await
            .expect("spools");
        let mut tx = db2.begin().await.expect("begins");
        let uploaded = bucket2
            .put_all_in(
                &mut tx,
                &pool2,
                &[&s_target, &s_other, &s_fresh],
                Some(&Hold::new("test", "after-gc-finish")),
            )
            .await
            .expect("puts after GC finishes delete");
        tx.commit().await.expect("commits");
        uploaded
    });
    until_sessions_wait(db, 1, "put_all_in waiting on GC row delete").await;
    gc_finish_tx.commit().await.expect("commits gc finish");
    // hang guard: put_all_in unblocks as soon as gc_finish_tx commits; 60 s only prevents a lost wake
    let uploaded2 = tokio::time::timeout(Duration::from_secs(60), wait_finish)
        .await
        .expect("wait_finish finishes")
        .expect("wait_finish did not panic");
    assert_eq!(uploaded2, 2, "both deleted target and fresh must upload");
    assert!(
        bucket
            .store()
            .exists(&pool, &target)
            .await
            .expect("checks S3"),
        "target bytes must be re-uploaded after GC deleted them"
    );
    let after_holds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store.holds
         WHERE pool = $1 AND holder_kind = 'test' AND holder_id = 'after-gc-finish'",
    )
    .bind(&pool)
    .fetch_one(db.pool())
    .await
    .expect("counts holds");
    assert_eq!(after_holds, 3);

    // 3. Retry-turn `Deleting`: tx1 inserts a brand-new row and flips it to `deleting` before
    //    committing while `put_all_in` blocks on `ON CONFLICT DO NOTHING`, then retry iteration 2
    //    observes `ObjectState::Deleting` and returns `Deleting`.
    let retry_del_bytes = b"put-all-retry-deleting";
    let retry_sib_bytes = b"put-all-retry-sibling";
    let s_retry_del1 = bucket
        .store()
        .spool_bytes(retry_del_bytes)
        .await
        .expect("spools");
    let retry_del = s_retry_del1.sha256;
    let mut tx_del = db.begin().await.expect("begins tx_del");
    bucket
        .put_in(&mut tx_del, &pool, &s_retry_del1, None)
        .await
        .expect("tx_del puts");
    sqlx::query("UPDATE store.objects SET state = 'deleting' WHERE pool = $1 AND sha256 = $2")
        .bind(&pool)
        .bind(retry_del.to_hex())
        .execute(tx_del.conn())
        .await
        .expect("tx_del marks deleting");

    let db3 = db.clone();
    let bucket3 = bucket.clone();
    let pool3 = pool.clone();
    let wait_retry = tokio::spawn(async move {
        let s_del = bucket3
            .store()
            .spool_bytes(retry_del_bytes)
            .await
            .expect("spools");
        let s_sib = bucket3
            .store()
            .spool_bytes(retry_sib_bytes)
            .await
            .expect("spools");
        let mut tx = db3.begin().await.expect("begins");
        bucket3
            .put_all_in(
                &mut tx,
                &pool3,
                &[&s_del, &s_sib],
                Some(&Hold::new("test", "retry-del")),
            )
            .await
    });
    until_sessions_wait(db, 1, "put_all_in waiting on tx_del insert").await;
    tx_del.commit().await.expect("commits tx_del");
    // hang guard: put_all_in unblocks as soon as tx_del commits; 60 s only prevents a lost wake
    let res3 = tokio::time::timeout(Duration::from_secs(60), wait_retry)
        .await
        .expect("wait_retry finishes")
        .expect("wait_retry did not panic");
    assert!(
        matches!(res3, Err(ace_core::bucket::BucketError::Deleting { sha256, .. }) if sha256 == retry_del),
        "{res3:?}"
    );

    // 4. In-flight `put_all_in` holds `FOR KEY SHARE` on an unheld, expired-grace object, so
    //    concurrent GC waits for its commit and keeps the object.
    let saved_bytes = b"put-all-gc-saved";
    let saved = bucket
        .put_bytes(&pool, saved_bytes, None)
        .await
        .expect("puts saved")
        .object
        .sha256;
    sqlx::query(
        "UPDATE store.objects SET last_held_at = now() - interval '2 days'
         WHERE pool = $1 AND sha256 = $2",
    )
    .bind(&pool)
    .bind(saved.to_hex())
    .execute(db.pool())
    .await
    .expect("ages saved");

    let s_saved = bucket
        .store()
        .spool_bytes(saved_bytes)
        .await
        .expect("spools");
    let s_other = bucket
        .store()
        .spool_bytes(other_bytes)
        .await
        .expect("spools");
    let mut hold_tx = db.begin().await.expect("begins hold_tx");
    let uploaded_saved = bucket
        .put_all_in(
            &mut hold_tx,
            &pool,
            &[&s_saved, &s_other],
            Some(&Hold::new("test", "saved-batch")),
        )
        .await
        .expect("locks saved via put_all_in");
    assert_eq!(uploaded_saved, 0);

    let gc_bucket = bucket.clone();
    let gc_pool = pool.clone();
    let gc_task = tokio::spawn(async move { gc_bucket.gc(&gc_pool).await });
    until_sessions_wait(db, 1, "gc waiting on put_all_in FOR KEY SHARE").await;
    hold_tx.commit().await.expect("commits hold_tx");
    // hang guard: GC finishes once hold_tx commits; 60 s only prevents a lost wake hanging the suite
    let stats = tokio::time::timeout(Duration::from_secs(60), gc_task)
        .await
        .expect("gc finishes")
        .expect("gc task did not panic")
        .expect("gc succeeds");
    // Only `retry_del` (marked deleting in step 3) should be deleted; `saved` must be kept.
    assert_eq!(stats.deleted, 1, "{stats:?}");
    assert!(bucket.object(&pool, &saved).await.expect("reads").is_some());
    assert!(
        bucket
            .store()
            .exists(&pool, &saved)
            .await
            .expect("checks S3")
    );

    let deadlocks: i64 = sqlx::query_scalar(
        "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(db.pool())
    .await
    .expect("reads deadlocks");
    assert_eq!(deadlocks, 0);

    // Tidy the shared bucket.
    for (sha, holder) in [
        (target, "after-gc-finish"),
        (other, "after-gc-finish"),
        (fresh_sha, "after-gc-finish"),
        (other, "keep-other"),
        (saved, "saved-batch"),
        (other, "saved-batch"),
    ] {
        bucket
            .release(&pool, &sha, &Hold::new("test", holder))
            .await
            .expect("releases");
    }
    bucket.gc(&pool).await.expect("collects");
}

/// Two concurrent `put_all_in` batches containing overlapping brand-new objects in reverse order
/// serialize in ascending `sha256` order without deadlocking: the second batch retries the
/// conflicted rows via `FOR KEY SHARE` and uploads only its own unique brand-new object.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_all_in_concurrent_first_uploads_in_reverse_order_serialize_without_deadlock() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::ZERO,
    });
    let node = node(&test_db, &settings).await;
    let bucket = &node.bucket;

    let mut samples = [
        b"concurrent-batch-alpha".as_slice(),
        b"concurrent-batch-beta".as_slice(),
        b"concurrent-batch-gamma".as_slice(),
    ];
    samples.sort_by_key(|b| ace_results::Sha256(sha2::Sha256::digest(b).into()));
    let [low_bytes, mid_bytes, high_bytes] = samples;

    let s_low1 = bucket.store().spool_bytes(low_bytes).await.expect("spools");
    let s_mid1 = bucket.store().spool_bytes(mid_bytes).await.expect("spools");
    let low_sha = s_low1.sha256;
    let mid_sha = s_mid1.sha256;
    let high_sha = ace_results::Sha256(sha2::Sha256::digest(high_bytes).into());
    assert!(low_sha < mid_sha && mid_sha < high_sha);

    // tx1 inserts [low, mid] (passed in reverse order) and stays uncommitted.
    let mut tx1 = db.begin().await.expect("begins tx1");
    let uploaded1 = bucket
        .put_all_in(
            &mut tx1,
            &pool,
            &[&s_mid1, &s_low1],
            Some(&Hold::new("test", "first")),
        )
        .await
        .expect("tx1 puts");
    assert_eq!(uploaded1, 2);

    // tx2 puts [high, mid, low] (reverse order): blocks on `low`, retries [low, mid] via
    // FOR KEY SHARE after tx1 commits, and uploads only `high`.
    let db2 = db.clone();
    let bucket2 = bucket.clone();
    let pool2 = pool.clone();
    let second = tokio::spawn(async move {
        let s_high2 = bucket2
            .store()
            .spool_bytes(high_bytes)
            .await
            .expect("spools");
        let s_mid2 = bucket2
            .store()
            .spool_bytes(mid_bytes)
            .await
            .expect("spools");
        let s_low2 = bucket2
            .store()
            .spool_bytes(low_bytes)
            .await
            .expect("spools");
        let mut tx2 = db2.begin().await.expect("begins tx2");
        let uploaded = bucket2
            .put_all_in(
                &mut tx2,
                &pool2,
                &[&s_high2, &s_mid2, &s_low2],
                Some(&Hold::new("test", "second")),
            )
            .await
            .expect("tx2 puts");
        tx2.commit().await.expect("commits tx2");
        uploaded
    });
    until_sessions_wait(db, 1, "tx2 waiting on tx1 batch insert").await;

    tx1.commit().await.expect("commits tx1");
    // hang guard: second finishes once first commits; 60 s only prevents a lost wake hanging the run
    let uploaded2 = tokio::time::timeout(Duration::from_secs(60), second)
        .await
        .expect("second finishes")
        .expect("second task did not panic");
    assert_eq!(uploaded2, 1, "tx2 should upload only `high`");

    for (sha, expected) in [
        (low_sha, vec!["first", "second"]),
        (mid_sha, vec!["first", "second"]),
        (high_sha, vec!["second"]),
    ] {
        let holders: Vec<String> = sqlx::query_scalar(
            "SELECT holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2 ORDER BY holder_id",
        )
        .bind(&pool)
        .bind(sha.to_hex())
        .fetch_all(db.pool())
        .await
        .expect("reads holds");
        assert_eq!(holders, expected, "holders for {sha}");
    }

    let deadlocks: i64 = sqlx::query_scalar(
        "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(db.pool())
    .await
    .expect("reads deadlocks");
    assert_eq!(deadlocks, 0);

    // Tidy the shared bucket.
    for (sha, holder) in [
        (low_sha, "first"),
        (low_sha, "second"),
        (mid_sha, "first"),
        (mid_sha, "second"),
        (high_sha, "second"),
    ] {
        bucket
            .release(&pool, &sha, &Hold::new("test", holder))
            .await
            .expect("releases");
    }
    assert_eq!(bucket.gc(&pool).await.expect("collects").deleted, 3);
}

/// Two concurrent `put_all_in` batches inserting the same two brand-new objects in opposite input
/// orders (`[low, high]` vs `[high, low]`) do not deadlock (40P01) when a blocker on `low` rolls
/// back: sorting both batches to ascending `sha256` ensures neither holds `high` while waiting on
/// `low`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_all_in_reverse_order_brand_new_batches_do_not_deadlock() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (pool, settings) = test_pool(Retention::Held {
        grace: Duration::ZERO,
    });
    let node = node(&test_db, &settings).await;
    let bucket = &node.bucket;

    let mut samples = [
        b"reverse-brand-new-one".as_slice(),
        b"reverse-brand-new-two".as_slice(),
    ];
    samples.sort_by_key(|b| ace_results::Sha256(sha2::Sha256::digest(b).into()));
    let [low_bytes, high_bytes] = samples;
    let low_sha = ace_results::Sha256(sha2::Sha256::digest(low_bytes).into());
    let high_sha = ace_results::Sha256(sha2::Sha256::digest(high_bytes).into());
    assert!(low_sha < high_sha);

    // Hold an uncommitted insert on `low` so both concurrent batches reach `low` together.
    let mut blocker = db.begin().await.expect("begins blocker");
    sqlx::query("INSERT INTO store.objects (pool, sha256, size) VALUES ($1, $2, $3)")
        .bind(&pool)
        .bind(low_sha.to_hex())
        .bind(i64::try_from(low_bytes.len()).expect("len"))
        .execute(blocker.conn())
        .await
        .expect("blocks low");

    let db1 = db.clone();
    let bucket1 = bucket.clone();
    let pool1 = pool.clone();
    let t1 = tokio::spawn(async move {
        let s_low = bucket1
            .store()
            .spool_bytes(low_bytes)
            .await
            .expect("spools");
        let s_high = bucket1
            .store()
            .spool_bytes(high_bytes)
            .await
            .expect("spools");
        let mut tx = db1.begin().await.expect("begins tx1");
        let uploaded = bucket1
            .put_all_in(
                &mut tx,
                &pool1,
                &[&s_low, &s_high],
                Some(&Hold::new("test", "first")),
            )
            .await
            .map_err(|e| format!("{e:#}"))?;
        tx.commit().await.map_err(|e| format!("{e:#}"))?;
        Ok::<usize, String>(uploaded)
    });
    until_sessions_wait(db, 1, "tx1 waiting on low insert").await;

    let db2 = db.clone();
    let bucket2 = bucket.clone();
    let pool2 = pool.clone();
    let t2 = tokio::spawn(async move {
        let s_high = bucket2
            .store()
            .spool_bytes(high_bytes)
            .await
            .expect("spools");
        let s_low = bucket2
            .store()
            .spool_bytes(low_bytes)
            .await
            .expect("spools");
        let mut tx = db2.begin().await.expect("begins tx2");
        let uploaded = bucket2
            .put_all_in(
                &mut tx,
                &pool2,
                &[&s_high, &s_low],
                Some(&Hold::new("test", "second")),
            )
            .await
            .map_err(|e| format!("{e:#}"))?;
        tx.commit().await.map_err(|e| format!("{e:#}"))?;
        Ok::<usize, String>(uploaded)
    });
    until_sessions_wait(db, 2, "tx2 waiting on low insert").await;

    blocker.rollback().await.expect("releases low");
    // hang guard: both batches finish once `blocker` rolls back (or Postgres aborts one on
    // deadlock_timeout); 60 s only prevents a lost wake from hanging the suite
    let (r1, r2) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(t1, t2) })
        .await
        .expect("both finish");
    let u1 = r1.expect("t1 did not panic").expect("t1 must not deadlock");
    let u2 = r2.expect("t2 did not panic").expect("t2 must not deadlock");
    assert_eq!(u1 + u2, 2, "each brand-new object uploads exactly once");

    let deadlocks: i64 = sqlx::query_scalar(
        "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(db.pool())
    .await
    .expect("reads deadlocks");
    assert_eq!(deadlocks, 0);

    // Tidy the shared bucket.
    for (sha, holder) in [
        (low_sha, "first"),
        (low_sha, "second"),
        (high_sha, "first"),
        (high_sha, "second"),
    ] {
        bucket
            .release(&pool, &sha, &Hold::new("test", holder))
            .await
            .expect("releases");
    }
    assert_eq!(bucket.gc(&pool).await.expect("collects").deleted, 2);
}
