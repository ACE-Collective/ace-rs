//! PLAN.md 2.7: leases. A worker renews its lease while it runs; the reaper takes back a task
//! whose lease expired and fails one at its attempt limit. The Done check kills a real worker
//! process mid-task.

use crate::common;

use std::process::Stdio;
use std::time::{Duration, Instant};

use ace_core::db::{Db, DbConfig};
use ace_core::queue::{self, QueueError, TaskState, Worker, reap_expired_leases, run_reaper};
use ace_core::testing::TestDb;
use ace_results::ObservableKind;
use chrono::{DateTime, Utc};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio_util::sync::CancellationToken;

use common::{root_with, worker};

/// The task's lease's end, `None` once no worker holds it.
async fn lease_end(db: &Db, task: queue::TaskId) -> Option<DateTime<Utc>> {
    sqlx::query_scalar("SELECT lease_expires_at FROM queue.tasks WHERE id = $1")
        .bind(task.0)
        .fetch_one(db.pool())
        .await
        .expect("reads the lease")
}

/// Waits until the task's lease runs to `past` or beyond: renewals have kept it that long. No
/// reaper runs meanwhile, so a renewal the database answers late makes this wait longer, and
/// doesn't lose the task (issue #43).
async fn until_the_lease_is_kept_past(db: &Db, task: queue::TaskId, past: DateTime<Utc>) {
    let started = Instant::now();
    loop {
        let end = lease_end(db, task).await.expect("still leased");
        if end >= past {
            return;
        }
        // hang guard: a renewal every third of a lease gets there in a few leases; this only
        // keeps a lease nobody renews from hanging the run
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the lease ends at {end}, never renewed to {past}"
        );
        // polls the task's row for the renewals, the state this waits for
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Set to a test database's name, it makes `worker_process` the killed worker.
const CHILD: &str = "ACE_RS_LEASE_TEST_CHILD";
const LEASE: Duration = Duration::from_secs(2);

/// Not a test of its own: the worker process the kill test starts and kills. It claims the task,
/// keeps its lease and never finishes. Without `ACE_RS_LEASE_TEST_CHILD` it returns at once.
#[tokio::test]
async fn worker_process() {
    let Ok(database) = std::env::var(CHILD) else {
        return;
    };
    let config = DbConfig::from_env("lease-test-child")
        .expect("ACE_RS_DATABASE_URL")
        .database(&database);
    let db = Db::connect(&config).await.expect("connects");
    let worker = Worker::new(db, "child", vec!["slow_module".to_owned()], LEASE);
    let task = worker.claim().await.expect("claims").expect("a task");
    let _keeper = worker.keep_lease(task.id);
    println!("claimed {}", task.id.0);
    // a module that never finishes
    tokio::time::sleep(Duration::from_secs(600)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn killing_a_worker_mid_task_reruns_the_task_after_its_lease_expires() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(db, "analysis", &[(ObservableKind::Fqdn, "example.com")]).await;
    let mut tx = db.begin().await.expect("begins");
    let task = queue::enqueue(&mut tx, root, ids[0], "slow_module")
        .await
        .expect("queues")
        .expect("new");
    tx.commit().await.expect("commits");

    // libtest names a test by its path in the test program: this module's, less the crate's name
    let (_, module) = module_path!()
        .split_once("::")
        .expect("a module of tests/main.rs");
    let mut child = tokio::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            &format!("{module}::worker_process"),
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, test_db.name())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("starts the worker process");
    let mut lines = BufReader::new(child.stdout.take().expect("its stdout")).lines();
    let claimed = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(line) = lines.next_line().await.expect("reads") {
            // libtest's "test worker_process ... " has no newline, so the marker can follow it
            if let Some((_, id)) = line.split_once("claimed ") {
                return id.trim().parse::<i64>().expect("a task id");
            }
        }
        panic!("the worker process exited without claiming");
    })
    .await
    .expect("the worker process claims within 30 seconds");
    assert_eq!(claimed, task.0);

    // while it lives, its renewals keep the task two lease lengths past its claim's
    let first = lease_end(db, task).await.expect("leased");
    let two = chrono::Duration::from_std(LEASE * 2).expect("in range");
    until_the_lease_is_kept_past(db, task, first + two).await;
    assert_eq!(
        queue::state(db, task).await.expect("reads"),
        Some(TaskState::Running)
    );

    // the lease the kill leaves ends within a lease length, so the task comes back once it runs out;
    // checked here rather than by when the task is claimed again, which adds the reaper's and the
    // claims' own delays on a loaded machine
    let ends_within_a_lease: bool = sqlx::query_scalar(
        "SELECT lease_expires_at <= now() + make_interval(secs => $2) FROM queue.tasks WHERE id = $1",
    )
    .bind(task.0)
    .bind(LEASE.as_secs_f64())
    .fetch_one(db.pool())
    .await
    .expect("reads the lease");
    assert!(ends_within_a_lease, "the lease runs past a lease length");
    child.kill().await.expect("kills the worker process");
    let killed = Instant::now();
    // the end of the last lease it renewed; one renewal still in flight could only move it later
    let last = lease_end(db, task).await.expect("still leased");
    let rescuer = worker(
        &test_db,
        "rescuer",
        &["slow_module"],
        Duration::from_secs(60),
    )
    .await;
    assert!(
        rescuer.claim().await.expect("claims").is_none(),
        "the task is still leased"
    );

    // the reaper runs on its own; the task comes back once the lease runs out
    let stop = CancellationToken::new();
    let reaper = tokio::spawn(run_reaper(
        db.clone(),
        Duration::from_millis(100),
        stop.clone(),
        None,
    ));
    // hang guard: the lease ends within a lease of the kill, and the reaper runs every 100 ms;
    // this only keeps a task that never comes back from hanging the run
    let rerun = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some(task) = rescuer.claim().await.expect("claims") {
                return task;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the task is claimable again");
    let waited = killed.elapsed();
    stop.cancel();
    reaper.await.expect("the reaper stops");
    println!("claimed again {waited:?} after the kill");
    assert_eq!(rerun.id, task);
    assert_eq!(rerun.attempts, 2);
    // the reaper took it back only once its lease had run out, by the database's clock
    let claimed_again: DateTime<Utc> =
        sqlx::query_scalar("SELECT claimed_at FROM queue.tasks WHERE id = $1")
            .bind(task.0)
            .fetch_one(db.pool())
            .await
            .expect("reads the claim");
    assert!(
        claimed_again >= last,
        "claimed again at {claimed_again}, before the lease's end at {last}"
    );
    rescuer.complete(rerun.id).await.expect("completes");
    assert_eq!(
        queue::state(db, task).await.expect("reads"),
        Some(TaskState::Done)
    );
}

#[tokio::test]
async fn a_task_whose_lease_keeps_expiring_fails_at_its_attempt_limit() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(db, "analysis", &[(ObservableKind::Fqdn, "example.com")]).await;
    let mut tx = db.begin().await.expect("begins");
    let task = queue::enqueue(&mut tx, root, ids[0], "crashing_module")
        .await
        .expect("queues")
        .expect("new");
    tx.commit().await.expect("commits");

    let short = Duration::from_millis(300);
    let crasher = worker(&test_db, "crasher", &["crashing_module"], short).await;
    for attempt in 1..=queue::DEFAULT_MAX_ATTEMPTS {
        let claimed = crasher.claim().await.expect("claims").expect("a task");
        assert_eq!(claimed.attempts, attempt);
        // the worker dies without renewing; a renewal after the reaper is too late
        tokio::time::sleep(short + Duration::from_millis(200)).await;
        let reaped = reap_expired_leases(db, None).await.expect("reaps");
        if attempt < queue::DEFAULT_MAX_ATTEMPTS {
            assert_eq!(reaped.requeued, [task]);
        } else {
            assert_eq!(reaped.failed, [task]);
        }
        assert!(matches!(
            crasher.renew(task).await,
            Err(QueueError::LeaseLost(_))
        ));
    }
    assert_eq!(
        queue::state(db, task).await.expect("reads"),
        Some(TaskState::Failed)
    );
    let error: Option<String> = sqlx::query_scalar("SELECT error FROM queue.tasks WHERE id = $1")
        .bind(task.0)
        .fetch_one(db.pool())
        .await
        .expect("reads");
    assert_eq!(
        error.as_deref(),
        Some("the lease expired on all 3 attempts; the last owner was crasher")
    );
    assert!(crasher.claim().await.expect("claims").is_none());
}

#[tokio::test]
async fn renewing_extends_the_lease_and_the_keeper_fires_when_the_task_is_lost() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(db, "analysis", &[(ObservableKind::Fqdn, "example.com")]).await;
    let mut tx = db.begin().await.expect("begins");
    let task = queue::enqueue(&mut tx, root, ids[0], "module")
        .await
        .expect("queues")
        .expect("new");
    tx.commit().await.expect("commits");
    let lease = Duration::from_millis(600);
    let holder = worker(&test_db, "holder", &["module"], lease).await;
    let claimed = holder.claim().await.expect("claims").expect("a task");
    let renewed = holder.renew(task).await.expect("renews");
    assert!(renewed.expires_at >= claimed.lease_expires_at);
    assert!(!renewed.cancel_requested);

    // the keeper renews past several lease lengths. How often it renews isn't checked here, since
    // any bound on it races the database; `cancellation.rs`'s
    // `without_the_notification_the_next_renewal_delivers_the_cancel` pins the rate
    let keeper = holder.keep_lease(task);
    let three = chrono::Duration::from_std(lease * 3).expect("in range");
    until_the_lease_is_kept_past(db, task, renewed.expires_at + three).await;
    assert!(!keeper.token().is_cancelled());

    // once the task is taken away, the keeper's next renewal fails and its token fires
    sqlx::query(
        "UPDATE queue.tasks SET state = 'queued', lease_owner = NULL, lease_expires_at = NULL
         WHERE id = $1",
    )
    .bind(task.0)
    .execute(db.pool())
    .await
    .expect("takes the task away");
    // hang guard: the keeper's next renewal, a third of a lease away, fires it; this only keeps a
    // token that never fires from hanging the run
    tokio::time::timeout(Duration::from_secs(60), keeper.token().cancelled())
        .await
        .expect("the token fires");
}

#[tokio::test]
async fn owned_unexpired_checks_lease_expiry_against_postgres_now() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(db, "analysis", &[(ObservableKind::Fqdn, "example.com")]).await;
    let mut tx = db.begin().await.expect("begins");
    let task = queue::enqueue(&mut tx, root, ids[0], "module")
        .await
        .expect("queues")
        .expect("new");
    tx.commit().await.expect("commits");

    let holder = worker(&test_db, "holder", &["module"], Duration::from_secs(60)).await;
    let other = worker(&test_db, "other", &["module"], Duration::from_secs(60)).await;
    let claimed = holder.claim().await.expect("claims").expect("a task");
    assert_eq!(claimed.id, task);

    // Active lease: owned by holder, not by another worker.
    assert_eq!(
        holder
            .owned_unexpired(task)
            .await
            .expect("queries")
            .map(|t| t.id),
        Some(task)
    );
    assert!(
        other
            .owned_unexpired(task)
            .await
            .expect("queries")
            .is_none()
    );

    // Expired lease: owned_unexpired rejects it while owned still sees the running row.
    sqlx::query(
        "UPDATE queue.tasks SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(task.0)
    .execute(db.pool())
    .await
    .expect("expires the lease");
    assert!(
        holder
            .owned_unexpired(task)
            .await
            .expect("queries")
            .is_none()
    );
    assert_eq!(
        holder.owned(task).await.expect("queries").map(|t| t.id),
        Some(task)
    );

    // Restoring lease_expires_at ahead of Postgres now() makes it readable again.
    sqlx::query(
        "UPDATE queue.tasks SET lease_expires_at = now() + interval '1 minute' WHERE id = $1",
    )
    .bind(task.0)
    .execute(db.pool())
    .await
    .expect("extends the lease");
    assert_eq!(
        holder
            .owned_unexpired(task)
            .await
            .expect("queries")
            .map(|t| t.id),
        Some(task)
    );

    // An ended task is rejected by both.
    holder.complete(task).await.expect("completes");
    assert!(
        holder
            .owned_unexpired(task)
            .await
            .expect("queries")
            .is_none()
    );
    assert!(holder.owned(task).await.expect("queries").is_none());
}
