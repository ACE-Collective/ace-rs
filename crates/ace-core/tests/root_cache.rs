//! Root-scoped short-lived cache with single-flight in-flight claims (issue #70,
//! `ace_core::root_cache`).
//!
//! Expiry and remaining-time checks move `expires_at` in SQL rather than sleeping. A remaining
//! time is checked against what the test set, less the elapsed time measured around the
//! statements plus `CLOCKS`.

use std::time::{Duration, Instant};

use ace_core::Db;
use ace_core::eligibility::Catalog;
use ace_core::modes::Modes;
use ace_core::orchestrator::Orchestrator;
use ace_core::queue::{self, LockedRoot, QueueError, TaskId, Worker, reap_expired_leases};
use ace_core::root_cache::{
    Caller, RootCacheError, claim, put, reap_expired, reap_expired_batched, release,
};
use ace_core::testing::TestDb;
use ace_core::tree::{self, NewRoot, ResultColumns};
use ace_results::{NewObservable, ObservableKind, ResultEnvelope};
use ace_sdk::Component;
use ace_sdk::root_cache::RootCacheClaim;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::common::until_sessions_wait;

const MODULE: &str = "test_vendor_lookup";
const OTHER_MODULE: &str = "test_other_lookup";
const WORKER: &str = "lookups/w1";
const MINUTE: Duration = Duration::from_secs(60);

/// Allowance for small skew between Postgres's clock and the test's clock on the same host.
const CLOCKS: Duration = Duration::from_millis(50);

fn caller(root: Uuid, module: &'static str, task: TaskId) -> Caller<'static> {
    Caller {
        root,
        module,
        task,
        worker: WORKER,
        lease_owner: None,
    }
}

fn assert_remaining(got: Duration, expected: Duration, elapsed: Duration) {
    assert!(got <= expected, "{got:?} past {expected:?}");
    assert!(
        got + elapsed + CLOCKS >= expected,
        "{got:?} short of {expected:?} by more than elapsed {elapsed:?}"
    );
}

/// Creates a root with `values` as `fqdn` observables and enqueues a task of `module` on each,
/// returning `(root_id, task_ids)`.
async fn root_with_tasks(db: &Db, module: &str, values: &[&str]) -> (Uuid, Vec<TaskId>) {
    let root = NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    let mut tasks = Vec::with_capacity(values.len());
    for value in values {
        let obs = tree::upsert_observable(
            &mut tx,
            root.id,
            &NewObservable::new(ObservableKind::Fqdn, *value),
        )
        .await
        .expect("upserts observable")
        .id;
        let task = queue::enqueue(&mut tx, root.id, obs, module)
            .await
            .expect("enqueues task")
            .expect("new task");
        tasks.push(task);
    }
    tx.commit().await.expect("commits");
    (root.id, tasks)
}

async fn row_xmin(db: &Db, root: Uuid, module: &str, key: &str) -> String {
    sqlx::query_scalar(
        "SELECT xmin::text FROM queue.root_cache
         WHERE root_id = $1 AND module = $2 AND cache_key = $3",
    )
    .bind(root)
    .bind(module)
    .bind(key)
    .fetch_one(db.pool())
    .await
    .expect("reads xmin")
}

async fn set_expires_offset(db: &Db, root: Uuid, module: &str, key: &str, offset_seconds: f64) {
    sqlx::query(
        "UPDATE queue.root_cache
         SET expires_at = now() + make_interval(secs => $4)
         WHERE root_id = $1 AND module = $2 AND cache_key = $3",
    )
    .bind(root)
    .bind(module)
    .bind(key)
    .bind(offset_seconds)
    .execute(db.pool())
    .await
    .expect("updates expires_at");
}

#[tokio::test]
async fn claim_put_hit_and_expiry_lifecycle() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, tasks) = root_with_tasks(db, MODULE, &["a.example.com", "b.example.com"]).await;
    let (c1, c2) = (
        caller(root, MODULE, tasks[0]),
        caller(root, MODULE, tasks[1]),
    );

    // First task claims the key.
    let started = Instant::now();
    assert_eq!(
        claim(db, c1, "msg:1", Duration::from_secs(45))
            .await
            .expect("claims"),
        RootCacheClaim::Claimed
    );

    // Sibling sees InFlight without rewriting the row.
    let before_xmin = row_xmin(db, root, MODULE, "msg:1").await;
    match claim(db, c2, "msg:1", Duration::from_secs(45))
        .await
        .expect("checks")
    {
        RootCacheClaim::InFlight { wait } => {
            assert_remaining(wait, Duration::from_secs(45), started.elapsed());
        }
        other => panic!("expected InFlight, got {other:?}"),
    }
    assert_eq!(row_xmin(db, root, MODULE, "msg:1").await, before_xmin);

    // Same task re-claiming refreshes its own claim and never waits on itself.
    assert_eq!(
        claim(db, c1, "msg:1", Duration::from_secs(30))
            .await
            .expect("re-claims"),
        RootCacheClaim::Claimed
    );

    // Leader stores an empty vendor answer for 25 seconds.
    let started = Instant::now();
    put(db, c1, "msg:1", &json!([]), Duration::from_secs(25))
        .await
        .expect("stores empty answer");

    // Sibling gets Hit with the stored answer and does not rewrite the row.
    let before_xmin = row_xmin(db, root, MODULE, "msg:1").await;
    match claim(db, c2, "msg:1", Duration::from_secs(30))
        .await
        .expect("hits")
    {
        RootCacheClaim::Hit(hit) => {
            assert_eq!(hit.value, json!([]));
            assert_remaining(hit.remaining, Duration::from_secs(25), started.elapsed());
        }
        other => panic!("expected Hit, got {other:?}"),
    }
    assert_eq!(row_xmin(db, root, MODULE, "msg:1").await, before_xmin);

    // Storing JSON null is distinct from SQL NULL (in-flight claim).
    put(db, c1, "msg:null", &Value::Null, Duration::from_secs(25))
        .await
        .expect("stores json null");
    match claim(db, c2, "msg:null", Duration::from_secs(30))
        .await
        .expect("hits json null")
    {
        RootCacheClaim::Hit(hit) => assert_eq!(hit.value, Value::Null),
        other => panic!("expected Hit(null), got {other:?}"),
    }

    // Once the stored answer expires, a sibling atomically takes over as leader.
    set_expires_offset(db, root, MODULE, "msg:1", -1.0).await;
    assert_eq!(
        claim(db, c2, "msg:1", Duration::from_secs(40))
            .await
            .expect("claims expired answer"),
        RootCacheClaim::Claimed
    );

    // Once an in-flight claim expires, another task can take over.
    set_expires_offset(db, root, MODULE, "msg:1", -1.0).await;
    assert_eq!(
        claim(db, c1, "msg:1", Duration::from_secs(40))
            .await
            .expect("claims expired claim"),
        RootCacheClaim::Claimed
    );
}

#[tokio::test]
async fn entries_are_isolated_by_root_and_module() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root1, tasks1) = root_with_tasks(db, MODULE, &["a.example.com"]).await;
    let (root2, tasks2) = root_with_tasks(db, MODULE, &["a.example.com"]).await;

    // Add a task for OTHER_MODULE in root1.
    let mut tx = db.begin().await.expect("begins");
    let obs = tree::upsert_observable(
        &mut tx,
        root1,
        &NewObservable::new(ObservableKind::Fqdn, "other.example.com"),
    )
    .await
    .expect("upserts")
    .id;
    let other_mod_task = queue::enqueue(&mut tx, root1, obs, OTHER_MODULE)
        .await
        .expect("enqueues")
        .expect("task");
    tx.commit().await.expect("commits");

    put(
        db,
        caller(root1, MODULE, tasks1[0]),
        "shared-key",
        &json!({"rows": [1]}),
        MINUTE,
    )
    .await
    .expect("stores in root1/MODULE");

    // Different module in the same root does not see it.
    assert_eq!(
        claim(
            db,
            caller(root1, OTHER_MODULE, other_mod_task),
            "shared-key",
            MINUTE
        )
        .await
        .expect("claims in OTHER_MODULE"),
        RootCacheClaim::Claimed
    );

    // Same module in a different root does not see it.
    assert_eq!(
        claim(db, caller(root2, MODULE, tasks2[0]), "shared-key", MINUTE)
            .await
            .expect("claims in root2"),
        RootCacheClaim::Claimed
    );

    // Nonexistent root returns NoRoot cleanly.
    let missing = Uuid::new_v4();
    assert!(matches!(
        claim(db, caller(missing, MODULE, tasks1[0]), "shared-key", MINUTE).await,
        Err(RootCacheError::NoRoot(id)) if id == missing
    ));
}

/// Six sibling tasks racing for an expired key at once: held behind a transaction until all six
/// wait on the row lock, then released together. Exactly one gets `Claimed` and five get `InFlight`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_claims_elect_exactly_one_leader() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let values = [
        "0.example.com",
        "1.example.com",
        "2.example.com",
        "3.example.com",
        "4.example.com",
        "5.example.com",
    ];
    let (root, tasks) = root_with_tasks(db, MODULE, &values).await;

    // Seed an expired row held uncommitted in a transaction so all 6 racers queue on the row lock.
    let mut hold = db.begin().await.expect("begins");
    sqlx::query(
        "INSERT INTO queue.root_cache
             (root_id, module, cache_key, value, claim_task_id, expires_at)
         VALUES ($1, $2, 'race-key', '[]'::jsonb, NULL, now() - interval '1 second')",
    )
    .bind(root)
    .bind(MODULE)
    .execute(hold.conn())
    .await
    .expect("inserts expired row");

    let racers: Vec<_> = tasks
        .into_iter()
        .map(|task| {
            let db = db.clone();
            tokio::spawn(async move {
                claim(&db, caller(root, MODULE, task), "race-key", MINUTE)
                    .await
                    .expect("claim succeeds")
            })
        })
        .collect();

    until_sessions_wait(db, 6, "a racing claim").await;
    hold.commit().await.expect("commits");

    let mut claimed = 0usize;
    let mut in_flight = 0usize;
    for racer in racers {
        // hang guard: six claims of two statements each; a minute only catches a lost lock
        let result = tokio::time::timeout(MINUTE, racer)
            .await
            .expect("claim finishes")
            .expect("task did not panic");
        match result {
            RootCacheClaim::Claimed => claimed += 1,
            RootCacheClaim::InFlight { .. } => in_flight += 1,
            RootCacheClaim::Hit(hit) => panic!("unexpected hit {hit:?}"),
        }
    }
    assert_eq!(claimed, 1);
    assert_eq!(in_flight, 5);
}

#[tokio::test]
async fn explicit_release_only_clears_calling_tasks_unfulfilled_claim() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, tasks) = root_with_tasks(db, MODULE, &["a.example.com", "b.example.com"]).await;
    let (c1, c2) = (
        caller(root, MODULE, tasks[0]),
        caller(root, MODULE, tasks[1]),
    );

    assert_eq!(
        claim(db, c1, "k", MINUTE).await.expect("claims"),
        RootCacheClaim::Claimed
    );

    // Another task cannot release t1's claim.
    assert!(!release(db, c2, "k").await.expect("release"));
    assert!(matches!(
        claim(db, c2, "k", MINUTE).await.expect("still in flight"),
        RootCacheClaim::InFlight { .. }
    ));

    // t1 releases its own claim; t2 can immediately claim.
    assert!(release(db, c1, "k").await.expect("release"));
    assert!(!release(db, c1, "k").await.expect("idempotent"));
    assert_eq!(
        claim(db, c2, "k", MINUTE).await.expect("t2 claims"),
        RootCacheClaim::Claimed
    );

    // Once t2 stores a value, release does not remove the stored answer.
    put(db, c2, "k", &json!({"ok": true}), MINUTE)
        .await
        .expect("puts");
    assert!(!release(db, c2, "k").await.expect("keeps answer"));
    assert!(matches!(
        claim(db, c1, "k", MINUTE).await.expect("still hit"),
        RootCacheClaim::Hit(_)
    ));
}

#[tokio::test]
async fn ending_or_reaping_a_task_releases_unfulfilled_claims_but_keeps_stored_answers() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, _) = root_with_tasks(
        db,
        MODULE,
        &[
            "delay-empty.example.com",
            "delay-stored.example.com",
            "complete.example.com",
            "fail.example.com",
            "cancel.example.com",
            "retry.example.com",
            "release.example.com",
            "store-result.example.com",
            "reap.example.com",
            "sibling.example.com",
        ],
    )
    .await;

    let worker = Worker::new(
        db.clone(),
        "lookups/w1",
        vec![MODULE.to_owned()],
        Duration::from_secs(30),
    );
    let mut claimed = Vec::new();
    while let Some(task) = worker.claim().await.expect("claims task") {
        claimed.push(task);
    }
    assert_eq!(claimed.len(), 10);
    let sibling = caller(root, MODULE, claimed.pop().expect("sibling task").id);

    // 1. Worker::delay without put releases the unfulfilled claim.
    let t = claimed[0].id;
    assert_eq!(
        claim(db, caller(root, MODULE, t), "k-delay-empty", MINUTE)
            .await
            .expect("claims"),
        RootCacheClaim::Claimed
    );
    worker
        .delay(t, Duration::from_secs(10), &json!({}))
        .await
        .expect("delays");
    assert_eq!(
        claim(db, sibling, "k-delay-empty", MINUTE)
            .await
            .expect("sibling claims after delay"),
        RootCacheClaim::Claimed
    );
    release(db, sibling, "k-delay-empty")
        .await
        .expect("cleanup");

    // 2. Worker::delay AFTER put keeps the stored answer alive.
    let t = claimed[1].id;
    let tc = caller(root, MODULE, t);
    assert_eq!(
        claim(db, tc, "k-delay-stored", MINUTE)
            .await
            .expect("claims"),
        RootCacheClaim::Claimed
    );
    put(
        db,
        tc,
        "k-delay-stored",
        &json!([]),
        Duration::from_secs(25),
    )
    .await
    .expect("puts");
    worker
        .delay(t, Duration::from_secs(10), &json!({}))
        .await
        .expect("delays");
    match claim(db, sibling, "k-delay-stored", MINUTE)
        .await
        .expect("sibling hits stored answer")
    {
        RootCacheClaim::Hit(hit) => assert_eq!(hit.value, json!([])),
        other => panic!("expected Hit after delay-with-put, got {other:?}"),
    }

    // 3. Worker::complete without put releases the claim.
    let t = claimed[2].id;
    assert_eq!(
        claim(db, caller(root, MODULE, t), "k-complete", MINUTE)
            .await
            .expect("claims"),
        RootCacheClaim::Claimed
    );
    worker.complete(t).await.expect("completes");
    assert_eq!(
        claim(db, sibling, "k-complete", MINUTE)
            .await
            .expect("sibling claims after complete"),
        RootCacheClaim::Claimed
    );
    release(db, sibling, "k-complete").await.expect("cleanup");

    // 4. Worker::fail without put releases the claim.
    let t = claimed[3].id;
    assert_eq!(
        claim(db, caller(root, MODULE, t), "k-fail", MINUTE)
            .await
            .expect("claims"),
        RootCacheClaim::Claimed
    );
    worker.fail(t, "boom").await.expect("fails");
    assert_eq!(
        claim(db, sibling, "k-fail", MINUTE)
            .await
            .expect("sibling claims after fail"),
        RootCacheClaim::Claimed
    );
    release(db, sibling, "k-fail").await.expect("cleanup");

    // 5. Worker::cancelled without put releases the claim.
    let t = claimed[4].id;
    assert_eq!(
        claim(db, caller(root, MODULE, t), "k-cancel", MINUTE)
            .await
            .expect("claims"),
        RootCacheClaim::Claimed
    );
    worker.cancelled(t).await.expect("cancels");
    assert_eq!(
        claim(db, sibling, "k-cancel", MINUTE)
            .await
            .expect("sibling claims after cancel"),
        RootCacheClaim::Claimed
    );
    release(db, sibling, "k-cancel").await.expect("cleanup");

    // 6. Worker::retry_later without put releases the claim.
    let t = claimed[5].id;
    assert_eq!(
        claim(db, caller(root, MODULE, t), "k-retry", MINUTE)
            .await
            .expect("claims"),
        RootCacheClaim::Claimed
    );
    worker.retry_later(t, "503").await.expect("retries later");
    assert_eq!(
        claim(db, sibling, "k-retry", MINUTE)
            .await
            .expect("sibling claims after retry_later"),
        RootCacheClaim::Claimed
    );
    release(db, sibling, "k-retry").await.expect("cleanup");

    // 7. Worker::release without put releases the claim.
    let t = claimed[6].id;
    assert_eq!(
        claim(db, caller(root, MODULE, t), "k-release", MINUTE)
            .await
            .expect("claims"),
        RootCacheClaim::Claimed
    );
    worker.release(t).await.expect("releases task");
    assert_eq!(
        claim(db, sibling, "k-release", MINUTE)
            .await
            .expect("sibling claims after release"),
        RootCacheClaim::Claimed
    );
    release(db, sibling, "k-release").await.expect("cleanup");

    // 8. Worker::finish_storing without put releases the claim after taking the root lock.
    let t = claimed[7].id;
    assert_eq!(
        claim(db, caller(root, MODULE, t), "k-finish-storing", MINUTE)
            .await
            .expect("claims"),
        RootCacheClaim::Claimed
    );
    let envelope: ResultEnvelope<Value> = serde_json::from_value(json!({
        "analysis_type": "test_type",
        "schema_version": 1,
        "details": {}
    }))
    .expect("envelope");
    let columns = ResultColumns::of(&envelope, None).expect("columns");
    let mut tx = db.begin().await.expect("begins");
    let pass: i32 = sqlx::query_scalar("SELECT pass FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .fetch_one(tx.conn())
        .await
        .expect("locks root");
    let locked = LockedRoot {
        root,
        pass: Some(pass),
        scanning: false,
    };
    worker
        .finish_storing(&mut tx, t, &locked, false, &columns)
        .await
        .expect("finishes storing");
    tx.commit().await.expect("commits");
    assert_eq!(
        claim(db, sibling, "k-finish-storing", MINUTE)
            .await
            .expect("sibling claims after finish_storing"),
        RootCacheClaim::Claimed
    );
    release(db, sibling, "k-finish-storing")
        .await
        .expect("cleanup");

    // 9. reap_expired_leases releases unfulfilled claims of reaped tasks, and another worker with
    //    no lease cannot release a live claim.
    let t = claimed[8].id;
    assert_eq!(
        claim(db, caller(root, MODULE, t), "k-reap", MINUTE)
            .await
            .expect("claims"),
        RootCacheClaim::Claimed
    );
    let wrong_worker = Worker::new(
        db.clone(),
        "lookups/w2",
        vec![MODULE.to_owned()],
        Duration::from_secs(30),
    );
    assert!(wrong_worker.release(t).await.is_err());
    assert!(matches!(
        claim(db, sibling, "k-reap", MINUTE)
            .await
            .expect("still in flight after wrong worker release"),
        RootCacheClaim::InFlight { .. }
    ));

    sqlx::query(
        "UPDATE queue.tasks SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(t.0)
    .execute(db.pool())
    .await
    .expect("expires lease");
    let reaped = reap_expired_leases(db, None).await.expect("reaps");
    assert_eq!(reaped.requeued, vec![t]);
    assert_eq!(
        claim(db, sibling, "k-reap", MINUTE)
            .await
            .expect("sibling claims after reap"),
        RootCacheClaim::Claimed
    );
}

#[tokio::test]
async fn reap_expired_deletes_in_batches_and_root_delete_cascades() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, tasks) = root_with_tasks(db, MODULE, &["a.example.com"]).await;
    let c1 = caller(root, MODULE, tasks[0]);

    for i in 0..5 {
        let key = format!("expired-{i}");
        put(db, c1, &key, &json!(i), MINUTE).await.expect("puts");
        set_expires_offset(db, root, MODULE, &key, -10.0 - f64::from(i)).await;
    }
    put(db, c1, "live-answer", &json!("keep"), MINUTE)
        .await
        .expect("puts live answer");
    claim(db, c1, "live-claim", MINUTE)
        .await
        .expect("claims live key");

    // One batch of 2 deletes only 2 of the 5 expired rows.
    assert_eq!(
        reap_expired_batched(db, 2, 1).await.expect("reaps batch"),
        2
    );
    // Full reap deletes the remaining 3 expired rows and leaves both live rows.
    assert_eq!(reap_expired(db).await.expect("reaps rest"), 3);
    assert_eq!(reap_expired(db).await.expect("reaps none"), 0);

    let remaining: Vec<String> = sqlx::query_scalar(
        "SELECT cache_key FROM queue.root_cache WHERE root_id = $1 ORDER BY cache_key",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads remaining keys");
    assert_eq!(remaining, ["live-answer", "live-claim"]);

    // Deleting the root cascades to its root_cache rows.
    sqlx::query("DELETE FROM analysis.roots WHERE id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("deletes root");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM queue.root_cache WHERE root_id = $1")
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(count, 0);
}

/// Regression test for R1-1: if a concurrent `root_cache::claim` holds `FOR SHARE` on
/// `analysis.roots` while `Worker::finish_ended` or `orchestrator::lock_root_for` / `finish_storing`
/// waits for `FOR NO KEY UPDATE`, the task ending must still see and release the claim after taking
/// the root lock, while a lost lease must leave an active claim intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_claim_while_ending_waits_for_root_lock_is_still_released() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, _) = root_with_tasks(
        db,
        "rdap_analyzer",
        &[
            "cancel.example.com",
            "done.example.com",
            "sibling.example.com",
        ],
    )
    .await;

    let worker = Worker::new(
        db.clone(),
        "lookups/w1",
        vec!["rdap_analyzer".to_owned()],
        Duration::from_secs(30),
    );
    let mut claimed = Vec::new();
    while let Some(task) = worker.claim().await.expect("claims task") {
        claimed.push(task);
    }
    assert_eq!(claimed.len(), 3);
    let cancel_task = claimed.remove(0);
    let done_task = claimed.remove(0);
    let sibling = caller(root, "rdap_analyzer", claimed.remove(0).id);

    // 1. finish_ended (Cancelled) waiting on FOR NO KEY UPDATE while a claim commits under FOR SHARE.
    let mut hold = db.begin().await.expect("begins hold");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR SHARE")
        .bind(root)
        .fetch_one(hold.conn())
        .await
        .expect("locks root FOR SHARE");

    // Concurrent claims on another key still proceed under `FOR SHARE` without blocking.
    // hang guard: `FOR SHARE` does not conflict with `FOR SHARE`
    let concurrent = tokio::time::timeout(
        Duration::from_secs(15),
        claim(db, sibling, "concurrent-share", MINUTE),
    )
    .await
    .expect("concurrent claim must not block on FOR SHARE")
    .expect("concurrent claim succeeds");
    assert_eq!(concurrent, RootCacheClaim::Claimed);
    release(db, sibling, "concurrent-share")
        .await
        .expect("cleanup concurrent claim");

    let ending = {
        let worker = worker.clone();
        let id = cancel_task.id;
        tokio::spawn(async move { worker.cancelled(id).await })
    };
    until_sessions_wait(db, 1, "finish_ended waiting on root lock").await;

    sqlx::query(
        "INSERT INTO queue.root_cache
             (root_id, module, cache_key, value, claim_task_id, expires_at)
         VALUES ($1, 'rdap_analyzer', 'race-cancel', NULL, $2, now() + interval '1 minute')",
    )
    .bind(root)
    .bind(cancel_task.id.0)
    .execute(hold.conn())
    .await
    .expect("inserts concurrent claim");
    hold.commit().await.expect("commits claim");

    // hang guard: one cancelled task end after releasing the root lock
    tokio::time::timeout(MINUTE, ending)
        .await
        .expect("finish_ended completes")
        .expect("task did not panic")
        .expect("cancels task");

    assert_eq!(
        claim(db, sibling, "race-cancel", MINUTE)
            .await
            .expect("sibling claims after concurrent cancel"),
        RootCacheClaim::Claimed
    );
    release(db, sibling, "race-cancel").await.expect("cleanup");

    // 2. lock_root_for + finish_storing (Done) waiting on FOR NO KEY UPDATE while a claim commits.
    let orchestrator = Orchestrator::new(
        Catalog::of(vec![Component::of(ace_mod_rdap::MANIFEST)]),
        Modes::ace3(),
    );
    let envelope: ResultEnvelope<Value> = serde_json::from_value(json!({
        "analysis_type": "rdap_analysis",
        "schema_version": 1,
        "details": {}
    }))
    .expect("envelope");

    let mut hold = db.begin().await.expect("begins hold for done");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR SHARE")
        .bind(root)
        .fetch_one(hold.conn())
        .await
        .expect("locks root FOR SHARE");

    let landing = {
        let db = db.clone();
        let worker = worker.clone();
        let task = done_task.clone();
        let envelope = envelope.clone();
        tokio::spawn(async move {
            let mut tx = db.begin().await.expect("begins land tx");
            orchestrator
                .land_result(&mut tx, &worker, &task, &envelope)
                .await?;
            tx.commit().await.expect("commits land tx");
            Ok::<_, ace_core::orchestrator::OrchestratorError>(())
        })
    };
    until_sessions_wait(db, 1, "lock_root_for waiting on root lock").await;

    sqlx::query(
        "INSERT INTO queue.root_cache
             (root_id, module, cache_key, value, claim_task_id, expires_at)
         VALUES ($1, 'rdap_analyzer', 'race-done', NULL, $2, now() + interval '1 minute')",
    )
    .bind(root)
    .bind(done_task.id.0)
    .execute(hold.conn())
    .await
    .expect("inserts concurrent claim for done");
    hold.commit().await.expect("commits claim for done");

    // hang guard: one result landing after releasing the root lock
    tokio::time::timeout(MINUTE, landing)
        .await
        .expect("land_result completes")
        .expect("task did not panic")
        .expect("lands result");

    assert_eq!(
        claim(db, sibling, "race-done", MINUTE)
            .await
            .expect("sibling claims after concurrent done"),
        RootCacheClaim::Claimed
    );

    // 3. A lost lease on finish_locked or finish_storing does not delete the active owner's claim.
    let wrong_worker = Worker::new(
        db.clone(),
        "lookups/w2",
        vec!["rdap_analyzer".to_owned()],
        Duration::from_secs(30),
    );
    assert!(matches!(
        wrong_worker.cancelled(sibling.task).await,
        Err(QueueError::LeaseLost(id)) if id == sibling.task
    ));
    let columns = ResultColumns::of(&envelope, None).expect("columns");
    let mut tx = db.begin().await.expect("begins lost-lease finish_storing");
    let pass: i32 = sqlx::query_scalar("SELECT pass FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .fetch_one(tx.conn())
        .await
        .expect("locks root");
    let locked = LockedRoot {
        root,
        pass: Some(pass),
        scanning: false,
    };
    assert!(matches!(
        wrong_worker
            .finish_storing(&mut tx, sibling.task, &locked, false, &columns)
            .await,
        Err(QueueError::LeaseLost(id)) if id == sibling.task
    ));
    tx.commit().await.expect("commits lost-lease tx");
    let still_held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM queue.root_cache
         WHERE root_id = $1 AND module = 'rdap_analyzer' AND cache_key = 'race-done'
           AND claim_task_id = $2 AND value IS NULL",
    )
    .bind(root)
    .bind(sibling.task.0)
    .fetch_one(db.pool())
    .await
    .expect("counts claim");
    assert_eq!(still_held, 1);
}

/// Regression test for R1-2: when `Caller::lease_owner` is set, `claim` verifies inside the root
/// lock that the task is still running, owned by that worker, and unexpired by Postgres's `now()`.
#[tokio::test]
async fn claim_with_lease_owner_rejects_ended_wrong_owner_or_expired_task() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, _) = root_with_tasks(db, MODULE, &["live.example.com"]).await;
    let worker = Worker::new(
        db.clone(),
        WORKER,
        vec![MODULE.to_owned()],
        Duration::from_secs(30),
    );
    let task = worker.claim().await.expect("claims").expect("task");
    let live_caller = Caller {
        root,
        module: MODULE,
        task: task.id,
        worker: WORKER,
        lease_owner: Some(WORKER),
    };

    // Wrong lease_owner is rejected with LeaseLost and writes nothing.
    let wrong_caller = Caller {
        lease_owner: Some("lookups/other"),
        ..live_caller
    };
    assert!(matches!(
        claim(db, wrong_caller, "k-wrong", MINUTE).await,
        Err(RootCacheError::LeaseLost(id)) if id == task.id
    ));

    // Live owner succeeds.
    assert_eq!(
        claim(db, live_caller, "k-live", MINUTE)
            .await
            .expect("live owner claims"),
        RootCacheClaim::Claimed
    );
    release(db, live_caller, "k-live").await.expect("cleanup");

    // Expired lease (by Postgres clock) is rejected with LeaseLost.
    sqlx::query(
        "UPDATE queue.tasks SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(task.id.0)
    .execute(db.pool())
    .await
    .expect("expires lease");
    assert!(matches!(
        claim(db, live_caller, "k-expired", MINUTE).await,
        Err(RootCacheError::LeaseLost(id)) if id == task.id
    ));

    // Non-running task is rejected when lease_owner is Some, allowed when None (replay).
    worker.cancelled(task.id).await.expect("cancels task");
    assert!(matches!(
        claim(db, live_caller, "k-ended", MINUTE).await,
        Err(RootCacheError::LeaseLost(id)) if id == task.id
    ));
    assert_eq!(
        claim(db, caller(root, MODULE, task.id), "k-replay", MINUTE)
            .await
            .expect("replay caller claims"),
        RootCacheClaim::Claimed
    );
}

/// Regression test for R1-3: NUL bytes in a cached JSON value's strings or object keys are
/// replaced with U+FFFD (matching `api::without_nul`) instead of failing with Postgres 22P05.
#[tokio::test]
async fn put_replaces_nul_bytes_in_json_strings_and_object_keys() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, tasks) = root_with_tasks(db, MODULE, &["a.example.com", "b.example.com"]).await;
    let c1 = caller(root, MODULE, tasks[0]);
    let c2 = caller(root, MODULE, tasks[1]);

    let raw = json!({
        "subject": "hello\0world",
        "bad\0key": ["a\0b", 42, null]
    });
    put(db, c1, "msg:nul", &raw, MINUTE)
        .await
        .expect("put sanitizes NUL bytes instead of returning 22P05");

    match claim(db, c2, "msg:nul", MINUTE).await.expect("hits") {
        RootCacheClaim::Hit(hit) => assert_eq!(
            hit.value,
            json!({
                "subject": "hello\u{fffd}world",
                "bad\u{fffd}key": ["a\u{fffd}b", 42, null]
            })
        ),
        other => panic!("expected Hit, got {other:?}"),
    }
}

/// Regression test for R1-4: live `Hit` and `InFlight` answers in `root_cache::claim` take a
/// single non-locking SELECT without acquiring `FOR SHARE` / `FOR KEY SHARE` on `analysis.roots`
/// or `FOR UPDATE` on `queue.root_cache`, while still emitting their `tracing::debug!` records.
#[tokio::test(flavor = "current_thread")]
async fn hit_and_in_flight_claims_do_not_lock_root_or_cache_row() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, tasks) = root_with_tasks(db, MODULE, &["a.example.com", "b.example.com"]).await;
    let (c1, c2) = (
        caller(root, MODULE, tasks[0]),
        caller(root, MODULE, tasks[1]),
    );

    assert_eq!(
        claim(db, c1, "k-inflight", MINUTE).await.expect("claims"),
        RootCacheClaim::Claimed
    );
    put(db, c1, "k-hit", &json!({"ok": true}), MINUTE)
        .await
        .expect("puts");

    // 1. Check SQL statements and debug logs on InFlight fast path.
    let logs = ace_testkit::LogCapture::this_thread();
    assert!(matches!(
        claim(db, c2, "k-inflight", MINUTE)
            .await
            .expect("in-flight"),
        RootCacheClaim::InFlight { .. }
    ));
    let in_flight_logs = logs.text();
    drop(logs);
    assert!(
        in_flight_logs.contains("root cache key is in flight for another task"),
        "missing debug log: {in_flight_logs}"
    );
    assert!(
        !in_flight_logs.contains("FOR SHARE")
            && !in_flight_logs.contains("FOR KEY SHARE")
            && !in_flight_logs.contains("FOR UPDATE"),
        "InFlight fast path must not lock rows: {in_flight_logs}"
    );

    // 2. Check SQL statements and debug logs on Hit fast path.
    let logs = ace_testkit::LogCapture::this_thread();
    match claim(db, c2, "k-hit", MINUTE).await.expect("hit") {
        RootCacheClaim::Hit(hit) => assert_eq!(hit.value, json!({"ok": true})),
        other => panic!("expected Hit, got {other:?}"),
    }
    let hit_logs = logs.text();
    drop(logs);
    assert!(
        hit_logs.contains("root cache hit"),
        "missing debug log: {hit_logs}"
    );
    assert!(
        !hit_logs.contains("FOR SHARE")
            && !hit_logs.contains("FOR KEY SHARE")
            && !hit_logs.contains("FOR UPDATE"),
        "Hit fast path must not lock rows: {hit_logs}"
    );

    // 3. While another transaction holds exclusive FOR UPDATE locks on both analysis.roots and
    //    the queue.root_cache rows, sibling InFlight and Hit checks return without waiting.
    let mut hold = db.begin().await.expect("begins hold");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .fetch_one(hold.conn())
        .await
        .expect("locks root FOR UPDATE");
    sqlx::query(
        "SELECT 1 FROM queue.root_cache
         WHERE root_id = $1 AND module = $2 AND cache_key IN ('k-inflight', 'k-hit')
         FOR UPDATE",
    )
    .bind(root)
    .bind(MODULE)
    .fetch_all(hold.conn())
    .await
    .expect("locks cache rows FOR UPDATE");

    // hang guard: non-locking primary-key SELECT must not wait on FOR UPDATE locks
    let in_flight =
        tokio::time::timeout(Duration::from_secs(15), claim(db, c2, "k-inflight", MINUTE))
            .await
            .expect("InFlight fast path did not block on FOR UPDATE")
            .expect("in-flight succeeds");
    assert!(matches!(in_flight, RootCacheClaim::InFlight { .. }));

    // hang guard: non-locking primary-key SELECT must not wait on FOR UPDATE locks
    let hit = tokio::time::timeout(Duration::from_secs(15), claim(db, c2, "k-hit", MINUTE))
        .await
        .expect("Hit fast path did not block on FOR UPDATE")
        .expect("hit succeeds");
    match hit {
        RootCacheClaim::Hit(hit) => assert_eq!(hit.value, json!({"ok": true})),
        other => panic!("expected Hit, got {other:?}"),
    }

    hold.commit().await.expect("releases hold");
}
