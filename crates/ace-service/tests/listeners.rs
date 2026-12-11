//! #41: listeners take no connection from the pool.

use crate::common::*;
use ace_core::api::{Api, ApiConfig};
use ace_core::queue::{COMPLETIONS_CHANNEL, TASKS_CHANNEL};
use ace_service::RESULTS_CHANNEL;
use tokio_util::sync::CancellationToken;

/// `ace serve`'s listeners, on one `Db` as there: the lease API's, the hooks worker's, the QA
/// recorder's, routing's and search's, and an open alert page's. With all of them listening, a
/// transaction can still have every connection of the pool at once, and Postgres has one listener
/// connection for them all, none of the pool's. Before #41 each held a pooled connection, so the
/// pool's last connections were never free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cores_listeners_and_an_alert_pages_leave_every_pooled_connection_free() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (bucket, _cache) = bucket(db).await;
    let _api = Api::new(
        db.clone(),
        bucket.clone(),
        orchestrator(),
        ApiConfig::new(Vec::new()),
    )
    .await
    .expect("the API starts");
    // long fallbacks, so the workers wait on their listeners rather than poll
    let fallback = Duration::from_secs(600);
    let stop = CancellationToken::new();
    let workers = [
        tokio::spawn(ace_core::hooks::run_worker(
            orchestrator(),
            ace_core::hooks::hooks_worker(db.clone()),
            fallback,
            stop.clone(),
        )),
        tokio::spawn(ace_core::yara_qa::run_recorder(
            ace_core::yara_qa::recorder_worker(db.clone()),
            bucket.clone(),
            fallback,
            stop.clone(),
        )),
        tokio::spawn(ace_service::routing::run_worker(
            service(db),
            fallback,
            stop.clone(),
        )),
        tokio::spawn(ace_service::search::run_worker(
            service(db),
            fallback,
            stop.clone(),
        )),
    ];
    let viewer = admin(db).await;
    let alert = an_alert(db).await;
    // the GUI's service, which lives as long as its server, and its feed with it
    let gui = service(db);
    let watch = gui
        .watch_alert(&viewer, alert)
        .await
        .expect("an open page watches");

    let notifications = db.notifications();
    let deadline = Instant::now() + Duration::from_secs(60);
    while notifications.subscribers(TASKS_CHANNEL) < 3
        || notifications.subscribers(COMPLETIONS_CHANNEL) < 2
        || notifications.subscribers(RESULTS_CHANNEL) < 1
    {
        // hang guard: the workers subscribe as they start, and this only stops one that never does
        // from hanging the run
        assert!(Instant::now() < deadline, "the listeners didn't subscribe");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let size = db.pool().options().get_max_connections();
    let mut held = Vec::new();
    for _ in 0..size {
        let mut connection = db
            .pool()
            .acquire()
            .await
            .expect("a pooled connection is free for a transaction");
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *connection)
            .await
            .expect("its backend");
        held.push((connection, pid));
    }
    // the pool is all held, so one of its connections reads what the others are doing
    let listening: Vec<i32> = sqlx::query_scalar(
        "SELECT pid FROM pg_stat_activity
         WHERE datname = current_database() AND query LIKE 'LISTEN%'",
    )
    .fetch_all(&mut *held[0].0)
    .await
    .expect("reads the backends");
    assert_eq!(listening.len(), 1, "one listener connection: {listening:?}");
    assert!(
        held.iter().all(|(_, pid)| *pid != listening[0]),
        "the listener's connection isn't one of the pool's"
    );

    drop(held);
    drop(watch);
    stop.cancel();
    for worker in workers {
        // hang guard: each worker returns at once on the cancel, between its waits
        tokio::time::timeout(Duration::from_secs(30), worker)
            .await
            .expect("the worker stops")
            .expect("the worker didn't panic");
    }
}
/// An open alert page's watch, which has no poll, is woken when the listener reconnects after its
/// connection was ended, since a result that landed meanwhile went unheard.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_pages_watch_wakes_when_the_listener_reconnects() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let viewer = admin(db).await;
    let alert = an_alert(db).await;
    // the service lives as long as the page's server does, and its feed with it
    let service = service(db);
    let mut watch = service
        .watch_alert(&viewer, alert)
        .await
        .expect("an open page watches");
    let pids: Vec<i32> = sqlx::query_scalar(
        "SELECT pid FROM pg_stat_activity
         WHERE datname = current_database() AND query LIKE 'LISTEN%'",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads the backends");
    assert_eq!(pids.len(), 1, "{pids:?}");
    sqlx::query("SELECT pg_terminate_backend($1)")
        .bind(pids[0])
        .execute(db.pool())
        .await
        .expect("terminates");
    // hang guard: the reconnect is immediate; this only stops a watch that is never woken from
    // hanging the run
    tokio::time::timeout(Duration::from_secs(60), watch.changed())
        .await
        .expect("the watch is woken");
}
