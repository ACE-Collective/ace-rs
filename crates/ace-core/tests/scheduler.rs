//! Integration tests for `ace_core::scheduler::trigger_now` (issue #77).

use std::time::Duration;

use ace_core::scheduler::{self, TriggerOutcome};
use ace_core::testing::TestDb;
use chrono::TimeDelta;

#[tokio::test]
async fn trigger_now_moves_future_task_to_due_so_claim_picks_it_up() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let future = |now: chrono::DateTime<chrono::Utc>| Some(now + TimeDelta::minutes(30));
    scheduler::ensure(db, "nrd_refresh", "*/30 * * * *", &future)
        .await
        .expect("ensures");

    // Not claimable while due in the future.
    assert!(
        scheduler::claim(
            db,
            "nrd_refresh",
            "node/1",
            Duration::from_secs(60),
            &future
        )
        .await
        .expect("claim before trigger")
        .is_none()
    );
    let before = scheduler::due_at(db, "nrd_refresh")
        .await
        .expect("due_at")
        .expect("row");

    let mut tx = db.begin().await.expect("begin");
    let outcome = scheduler::trigger_now(tx.conn(), "nrd_refresh")
        .await
        .expect("trigger_now");
    tx.commit().await.expect("commit");

    let TriggerOutcome::Due {
        due_at,
        previous_due_at,
    } = outcome
    else {
        panic!("expected TriggerOutcome::Due, got {outcome:?}");
    };
    assert_eq!(previous_due_at, before);
    assert!(due_at < previous_due_at);

    // Repeating while already due leaves due_at untouched and reports AlreadyDue.
    let mut tx = db.begin().await.expect("begin");
    let again = scheduler::trigger_now(tx.conn(), "nrd_refresh")
        .await
        .expect("trigger_now again");
    tx.commit().await.expect("commit");
    assert_eq!(again, TriggerOutcome::AlreadyDue { due_at });

    // The next scheduler tick now claims the task immediately.
    let claimed = scheduler::claim(
        db,
        "nrd_refresh",
        "node/1",
        Duration::from_secs(60),
        &future,
    )
    .await
    .expect("claim after trigger")
    .expect("task should now be claimed");
    assert_eq!(claimed.scheduled_for, due_at);
}

#[tokio::test]
async fn trigger_now_refuses_active_lease_and_allows_expired_lease() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let past = |now: chrono::DateTime<chrono::Utc>| Some(now - TimeDelta::seconds(10));
    let future = |now: chrono::DateTime<chrono::Utc>| Some(now + TimeDelta::minutes(30));
    scheduler::ensure(db, "nrd_refresh", "*/30 * * * *", &past)
        .await
        .expect("ensures");

    // Claim the task with an active 10-minute lease and future next due_at.
    let first = scheduler::claim(
        db,
        "nrd_refresh",
        "node/1",
        Duration::from_secs(600),
        &future,
    )
    .await
    .expect("claim")
    .expect("claimed");
    let scheduled_next = scheduler::due_at(db, "nrd_refresh")
        .await
        .expect("due_at")
        .expect("row");

    // While running, trigger_now reports Running and leaves due_at alone.
    let mut tx = db.begin().await.expect("begin");
    let running = scheduler::trigger_now(tx.conn(), "nrd_refresh")
        .await
        .expect("trigger while running");
    tx.commit().await.expect("commit");
    assert_eq!(running, TriggerOutcome::Running);
    assert_eq!(
        scheduler::due_at(db, "nrd_refresh").await.expect("due_at"),
        Some(scheduled_next)
    );

    // Move lease_until into the past to simulate a dead process whose lease expired.
    sqlx::query(
        "UPDATE scheduler.tasks SET lease_until = now() - interval '1 minute' WHERE name = $1",
    )
    .bind("nrd_refresh")
    .execute(db.pool())
    .await
    .expect("expire lease");

    let mut tx = db.begin().await.expect("begin");
    let recovered = scheduler::trigger_now(tx.conn(), "nrd_refresh")
        .await
        .expect("trigger expired");
    tx.commit().await.expect("commit");
    assert!(matches!(recovered, TriggerOutcome::Due { .. }));

    // Next claim abandons the stale run and starts a fresh run.
    let second = scheduler::claim(
        db,
        "nrd_refresh",
        "node/2",
        Duration::from_secs(600),
        &future,
    )
    .await
    .expect("reclaim")
    .expect("reclaimed");
    assert_ne!(second.run, first.run);
    let runs = scheduler::runs(db, "nrd_refresh", 5).await.expect("runs");
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[1].id, first.run);
    assert_eq!(runs[1].outcome.as_deref(), Some("abandoned"));
}

#[tokio::test]
async fn trigger_now_returns_not_found_for_unknown_task() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let mut tx = db.begin().await.expect("begin");
    let outcome = scheduler::trigger_now(tx.conn(), "no_such_task")
        .await
        .expect("trigger unknown");
    tx.commit().await.expect("commit");
    assert_eq!(outcome, TriggerOutcome::NotFound);
}
