//! #41: listeners share one connection outside the pool, and it comes back when it's lost.

use std::time::Duration;

use ace_core::Db;
use ace_core::notify::Notice;
use ace_core::queue::{Completions, Wake, Wakeups};
use ace_core::testing::TestDb;

/// The backends of the test's database whose last statement was a `LISTEN`.
async fn listening(db: &Db) -> Vec<i32> {
    sqlx::query_scalar(
        "SELECT pid FROM pg_stat_activity
         WHERE datname = current_database() AND query LIKE 'LISTEN%' ORDER BY pid",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads the backends")
}

/// A pool of two, with three subscriptions on two channels: both pooled connections are still free
/// at once, and one connection outside the pool listens for all three. Before #41 each listener took
/// a pooled connection, so the third waited out the pool's acquire timeout and failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribing_takes_no_connection_from_the_pool() {
    let test_db = TestDb::new().await;
    let db = Db::connect(&test_db.config().clone().max_connections(2))
        .await
        .expect("connects");
    let _hooks = Wakeups::listen(&db).await.expect("listens");
    let _recorder = Wakeups::listen(&db).await.expect("listens");
    let _routing = Completions::listen(&db).await.expect("listens");

    let mut held = Vec::new();
    for _ in 0..2 {
        let mut connection = db
            .pool()
            .acquire()
            .await
            .expect("a pooled connection is free");
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *connection)
            .await
            .expect("its backend");
        held.push(pid);
    }
    let listening = listening(test_db.db()).await;
    assert_eq!(listening.len(), 1, "one listener connection: {listening:?}");
    assert!(!held.contains(&listening[0]), "it isn't one of the pool's");
}

/// The listener's connection is ended under it: each subscriber hears that notifications may have
/// been missed once it reconnects, then hears notifications again, on a new backend.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_terminated_listener_reconnects_and_its_subscribers_hear_again() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let mut first = db
        .notifications()
        .subscribe("ace_rs_test_a")
        .await
        .expect("subscribes");
    let mut second = db
        .notifications()
        .subscribe("ace_rs_test_a")
        .await
        .expect("subscribes");
    let mut other = db
        .notifications()
        .subscribe("ace_rs_test_b")
        .await
        .expect("subscribes");
    let before = listening(db).await;
    assert_eq!(before.len(), 1, "{before:?}");

    let ended: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
        .bind(before[0])
        .fetch_one(db.pool())
        .await
        .expect("terminates");
    assert!(ended);
    for subscription in [&mut first, &mut second, &mut other] {
        // hang guard: the loss is seen at once and the reconnect is immediate; this only stops a
        // listener that never comes back from hanging the run
        let notice = tokio::time::timeout(Duration::from_secs(60), subscription.recv())
            .await
            .expect("hears of the reconnect");
        assert_eq!(notice, Notice::Missed);
    }

    sqlx::query("SELECT pg_notify('ace_rs_test_a', 'after'), pg_notify('ace_rs_test_b', 'other')")
        .execute(db.pool())
        .await
        .expect("notifies");
    for (subscription, payload) in [
        (&mut first, "after"),
        (&mut second, "after"),
        (&mut other, "other"),
    ] {
        // hang guard: a notification arrives at commit; this only stops a lost one hanging the run
        let notice = tokio::time::timeout(Duration::from_secs(60), subscription.recv())
            .await
            .expect("hears the notification");
        assert_eq!(notice, Notice::Payload(payload.to_owned()));
    }
    let after = listening(db).await;
    assert_eq!(after.len(), 1, "{after:?}");
    assert_ne!(after, before, "a new connection");
}

/// Ends the test database's one listener connection under its subscribers.
async fn terminate_the_listener(db: &Db) {
    let pids = listening(db).await;
    assert_eq!(pids.len(), 1, "{pids:?}");
    let ended: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
        .bind(pids[0])
        .fetch_one(db.pool())
        .await
        .expect("terminates");
    assert!(ended);
}

/// A worker and a completion waiter, each waiting with a 600 s fallback on what nothing notifies,
/// stop waiting once the listener reconnects after its connection was ended: what was sent meanwhile
/// is lost, so each looks again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiters_stop_waiting_when_the_listener_reconnects() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let mut wakeups = Wakeups::listen(db).await.expect("listens");
    let mut completions = Completions::listen(db).await.expect("listens");
    terminate_the_listener(db).await;
    let fallback = Duration::from_secs(600);
    // hang guard: the reconnect is immediate; this only stops a waiter that waits out its 600 s
    // fallback from hanging the run
    let woken = tokio::time::timeout(
        Duration::from_secs(60),
        wakeups.wait(&["test_nothing_notifies".to_owned()], fallback),
    )
    .await
    .expect("the worker stops waiting");
    assert_eq!(woken, Wake::Notified);
    // hang guard: as above
    let completed = tokio::time::timeout(Duration::from_secs(60), completions.next(fallback))
        .await
        .expect("the completion waiter stops waiting");
    assert_eq!(completed, None, "nothing completed: look in the table");
}
