//! PLAN.md 2.5: the bucket with its index. Two puts of the same bytes leave one object, a get on
//! a second node fills that node's cache, and GC keeps exactly what a pool's retention keeps.
//! Needs the stack's postgres and bucket services.

use std::io::Read;
use std::time::Duration;

use ace_core::bucket::{Bucket, BucketSettings, Hold, PoolConfig, Retention};
use ace_core::testing::TestDb;
use ace_store::{BucketConfig, NodeCache, Store};
use chrono::Utc;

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
