//! PLAN.md 7.7's scans and the root's lock (issue #34): a scan's end and the scan reaper wake the
//! scan's task, so they lock its root first, as everything that changes a root's tasks does
//! (`queue::lock_root`). `queue::cancel_root` locks the root, then its tasks, then their scans; a
//! scan's end or reaper that took the scan's row and then the task's, without the root's, waited in
//! a cycle with it, and Postgres aborted one of the two (40P01).

use crate::common;

use std::future::Future;
use std::time::{Duration, Instant};

use ace_core::db::Db;
use ace_core::queue::{self, TaskId};
use ace_core::scans::{self, EndedScan, ScanRowState, ScanWorker};
use ace_core::testing::TestDb;
use ace_results::ObservableKind;
use ace_sdk::scanners::ScanRequest;
use uuid::Uuid;

use common::{root_with, sessions_waiting, worker};

const MODULE: &str = "test_scanning";
const SCANNER: &str = "test-scanner";

/// A root with one task of `MODULE`, delayed for an hour while the scan it asked for waits, as a
/// module's delay with a scan leaves it (`Worker::delay_in`, `scans::queue`).
async fn waiting_for_its_scan(test_db: &TestDb) -> (Uuid, TaskId) {
    let db = test_db.db();
    let (root, ids) = root_with(db, "analysis", &[(ObservableKind::Fqdn, "a.example.com")]).await;
    let mut tx = db.begin().await.expect("begins");
    queue::enqueue(&mut tx, root, ids[0], MODULE)
        .await
        .expect("queues")
        .expect("new");
    tx.commit().await.expect("commits");
    let parser = worker(test_db, "parser", &[MODULE], Duration::from_secs(30)).await;
    let task = parser.claim().await.expect("claims").expect("the task").id;
    let mut tx = db.begin().await.expect("begins");
    parser
        .delay_in(
            &mut tx,
            task,
            Duration::from_secs(3600),
            &serde_json::json!({}),
        )
        .await
        .expect("delays")
        .expect("not cancelled");
    scans::queue(
        &mut tx,
        task,
        root,
        &ScanRequest::new(SCANNER, Duration::from_secs(60)),
    )
    .await
    .expect("queues the scan");
    tx.commit().await.expect("commits");
    (root, task)
}

async fn until_sessions_wait(db: &Db, sessions: i64, what: &str) {
    let started = Instant::now();
    while sessions_waiting(db).await < sessions {
        // hang guard: each waiter's first statements reach the lock it waits for; this only stops
        // one that never does hanging the run
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "{what} never waited for a lock"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Cancels the root while `scan_side` runs, with the task's row held so that each reaches the rows
/// it would take in a cycle: the cancel locks the root and waits for the task's row; `scan_side`
/// starts and waits too, for whatever it locks after what it holds; then the task's row is let go.
/// A `scan_side` that takes the scan's row before the root's holds it while the cancel, holding the
/// task's row, wants it, and wants the task's row: a deadlock. Returns how each ended, and what
/// this thread logged meanwhile, which holds `Db::transaction`'s retry of a transaction Postgres
/// aborted.
async fn cancelled_while<F>(
    test_db: &TestDb,
    root: Uuid,
    task: TaskId,
    scan_side: F,
) -> (Result<(), String>, Result<(), String>, String)
where
    F: Future<Output = Result<(), String>>,
{
    let db = test_db.db();
    let mut holder = db.begin().await.expect("begins");
    sqlx::query("SELECT 1 FROM queue.tasks WHERE id = $1 FOR UPDATE")
        .bind(task.0)
        .execute(holder.conn())
        .await
        .expect("holds the task's row");
    let canceller = Db::connect(test_db.config()).await.expect("connects");
    let cancel = tokio::spawn(async move {
        let mut tx = canceller.begin().await.map_err(|e| format!("{e:#}"))?;
        queue::cancel_root(&mut tx, root)
            .await
            .map_err(|e| format!("{e:#}"))?;
        tx.commit().await.map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the cancel").await;
    let logs = ace_testkit::LogCapture::this_thread();
    let release = async {
        until_sessions_wait(db, 2, "the scan's side").await;
        holder.rollback().await.expect("lets the task's row go");
    };
    // hang guard: both go on once the task's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (scanned, ()) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(scan_side, release)
    })
    .await
    .expect("the scan's side ends");
    // hang guard: as above
    let cancelled = tokio::time::timeout(Duration::from_secs(60), cancel)
        .await
        .expect("the cancel ends")
        .expect("it doesn't panic");
    (cancelled, scanned, logs.text())
}

fn no_retry(logs: &str) {
    assert!(
        !logs.contains("running it again"),
        "a transaction was aborted and run again:\n{logs}"
    );
}

/// Moves the task's scan back to an hour ago, past its 60 s timeout and the grace, as a queued scan
/// no pool took. The record's trigger refuses a changed creation time, so it's set aside in this
/// test's own database for the move.
async fn queued_an_hour_ago(db: &Db, task: TaskId) {
    let mut tx = db.begin().await.expect("begins");
    for statement in [
        "ALTER TABLE queue.scans DISABLE TRIGGER scans_keep_their_record",
        "UPDATE queue.scans SET created_at = now() - interval '1 hour' WHERE task_id = $1",
        "ALTER TABLE queue.scans ENABLE TRIGGER scans_keep_their_record",
    ] {
        let query = sqlx::query(statement);
        let query = if statement.contains("$1") {
            query.bind(task.0)
        } else {
            query
        };
        query.execute(tx.conn()).await.expect("moves the scan back");
    }
    tx.commit().await.expect("commits");
}

/// Moves the lease of the task's running scan back to a minute ago, as when its pool stopped
/// renewing it.
async fn scan_lease_ran_out(db: &Db, task: TaskId) {
    sqlx::query(
        "UPDATE queue.scans SET lease_expires_at = now() - interval '1 minute' WHERE task_id = $1",
    )
    .bind(task.0)
    .execute(db.pool())
    .await
    .expect("moves the lease back");
}

/// Makes every update of `table`'s rows of `root` fail, in this test's own database, so a reaper
/// fails on that root alone.
async fn refuse_updates(db: &Db, table: &str, root: Uuid) {
    let trigger = match table {
        "scans" => {
            "CREATE TRIGGER refuse_root BEFORE UPDATE ON queue.scans
             FOR EACH ROW EXECUTE FUNCTION public.refuse_root()"
        }
        "tasks" => {
            "CREATE TRIGGER refuse_root BEFORE UPDATE ON queue.tasks
             FOR EACH ROW EXECUTE FUNCTION public.refuse_root()"
        }
        other => panic!("no trigger for {other}"),
    };
    for statement in [
        "CREATE TABLE public.refused_roots (root uuid NOT NULL)",
        "CREATE FUNCTION public.refuse_root() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN
             IF NEW.root_id IN (SELECT root FROM public.refused_roots) THEN
                 RAISE EXCEPTION 'refused for the test';
             END IF;
             RETURN NEW;
         END $$",
        trigger,
    ] {
        sqlx::query(statement)
            .execute(db.pool())
            .await
            .expect("refuses the root's updates");
    }
    sqlx::query("INSERT INTO public.refused_roots VALUES ($1)")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("names the root");
}

/// Whether the task is due now: queued, or delayed and woken.
async fn due_now(db: &Db, task: TaskId) -> bool {
    sqlx::query_scalar("SELECT run_after <= now() FROM queue.tasks WHERE id = $1")
        .bind(task.0)
        .fetch_one(db.pool())
        .await
        .expect("reads the task")
}

async fn scan_state(db: &Db, root: Uuid) -> (ScanRowState, bool) {
    let scans = scans::for_root(db, root).await.expect("reads");
    (scans[0].state, scans[0].cancel_requested)
}

async fn task_state(db: &Db, task: TaskId) -> String {
    sqlx::query_scalar("SELECT state::text FROM queue.tasks WHERE id = $1")
        .bind(task.0)
        .fetch_one(db.pool())
        .await
        .expect("reads the task")
}

/// A scan that ends while its root is cancelled: both commit, the task is cancelled and the scan
/// ends as its pool said, asked to stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scans_end_and_its_roots_cancel_both_commit() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, task) = waiting_for_its_scan(&test_db).await;
    let scanner = ScanWorker::new(
        Db::connect(test_db.config()).await.expect("connects"),
        "scanner",
        Duration::from_secs(30),
    );
    let scan = scanner
        .claim(&[SCANNER.to_owned()])
        .await
        .expect("claims")
        .expect("the scan");
    let scanner_db = Db::connect(test_db.config()).await.expect("connects");
    let end = async {
        let mut tx = scanner_db.begin().await.map_err(|e| format!("{e:#}"))?;
        let ended = EndedScan {
            state: ScanRowState::Completed,
            exit_code: Some(0),
            error: None,
            output: None,
            image_id: None,
            proxied: None,
        };
        scanner
            .end_in(&mut tx, scan.id, &ended)
            .await
            .map_err(|e| format!("{e:#}"))?;
        tx.commit().await.map_err(|e| format!("{e:#}"))
    };
    let (cancelled, ended, _) = cancelled_while(&test_db, root, task, end).await;
    assert_eq!(cancelled, Ok(()), "the cancel");
    assert_eq!(ended, Ok(()), "the scan's end");
    assert_eq!(task_state(db, task).await, "cancelled");
    let scans = scans::for_root(db, root).await.expect("reads");
    assert_eq!(
        (scans[0].state, scans[0].cancel_requested),
        (ScanRowState::Completed, true)
    );
}

/// A running scan whose pool stopped renewing it, reaped while its root is cancelled: neither
/// transaction is aborted, and the scan ends abandoned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reaper_of_a_running_scan_and_its_roots_cancel_both_commit() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, task) = waiting_for_its_scan(&test_db).await;
    ScanWorker::new(db.clone(), "scanner", Duration::from_secs(30))
        .claim(&[SCANNER.to_owned()])
        .await
        .expect("claims")
        .expect("the scan");
    scan_lease_ran_out(db, task).await;
    let reaper = Db::connect(test_db.config()).await.expect("connects");
    let reap = async {
        let reaped = scans::reap_scans(&reaper)
            .await
            .map_err(|e| format!("{e:#}"))?;
        assert_eq!(reaped.unreported, 1);
        Ok(())
    };
    let (cancelled, reaped, logs) = cancelled_while(&test_db, root, task, reap).await;
    assert_eq!(cancelled, Ok(()), "the cancel");
    assert_eq!(reaped, Ok(()), "the reaper");
    no_retry(&logs);
    assert_eq!(task_state(db, task).await, "cancelled");
    let scans = scans::for_root(db, root).await.expect("reads");
    assert_eq!(scans[0].state, ScanRowState::Abandoned);
}

/// A queued scan no pool took in time, reaped while its root is cancelled: neither transaction is
/// aborted. The cancel, which holds the root first, ends the scan cancelled, so the reaper has
/// nothing left to end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reaper_of_a_queued_scan_and_its_roots_cancel_both_commit() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, task) = waiting_for_its_scan(&test_db).await;
    queued_an_hour_ago(db, task).await;
    let reaper = Db::connect(test_db.config()).await.expect("connects");
    let reap = async {
        scans::reap_scans(&reaper)
            .await
            .map_err(|e| format!("{e:#}"))?;
        Ok(())
    };
    let (cancelled, reaped, logs) = cancelled_while(&test_db, root, task, reap).await;
    assert_eq!(cancelled, Ok(()), "the cancel");
    assert_eq!(reaped, Ok(()), "the reaper");
    no_retry(&logs);
    assert_eq!(task_state(db, task).await, "cancelled");
    let scans = scans::for_root(db, root).await.expect("reads");
    assert_eq!(scans[0].state, ScanRowState::Cancelled);
}

/// A task whose delay ran out before its scan ended, and whose lease then ran out on its last
/// attempt: the lease reaper fails it, and stops its scan as the task's own end would
/// (`Worker::finish_in`), so the scan doesn't run on to its timeout for nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_the_lease_reaper_fails_stops_its_scan() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, task) = waiting_for_its_scan(&test_db).await;
    sqlx::query("UPDATE queue.tasks SET run_after = now() WHERE id = $1")
        .bind(task.0)
        .execute(db.pool())
        .await
        .expect("runs it now");
    let parser = worker(&test_db, "parser", &[MODULE], Duration::from_secs(30)).await;
    assert_eq!(
        parser.claim().await.expect("claims").expect("the task").id,
        task
    );
    // its last attempt, whose lease ran out a minute ago
    sqlx::query(
        "UPDATE queue.tasks SET max_attempts = attempts,
                lease_expires_at = now() - interval '1 minute'
         WHERE id = $1",
    )
    .bind(task.0)
    .execute(db.pool())
    .await
    .expect("moves the lease back");
    let reaped = queue::reap_expired_leases(db, None).await.expect("reaps");
    assert_eq!(reaped.failed, [task]);
    let scans = scans::for_root(db, root).await.expect("reads");
    assert_eq!(
        (
            scans[0].state,
            scans[0].cancel_requested,
            scans[0].error.as_deref()
        ),
        (
            ScanRowState::Cancelled,
            true,
            Some("its task ended before a pool took it")
        )
    );
}

/// A task whose lease ran out with attempts left goes back to the queue, and keeps its scan, which
/// its next run may still read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_the_lease_reaper_queues_again_keeps_its_scan() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, task) = waiting_for_its_scan(&test_db).await;
    sqlx::query("UPDATE queue.tasks SET run_after = now() WHERE id = $1")
        .bind(task.0)
        .execute(db.pool())
        .await
        .expect("runs it now");
    let parser = worker(&test_db, "parser", &[MODULE], Duration::from_secs(30)).await;
    assert_eq!(
        parser.claim().await.expect("claims").expect("the task").id,
        task
    );
    // its first attempt of three, whose lease ran out a minute ago
    sqlx::query(
        "UPDATE queue.tasks SET lease_expires_at = now() - interval '1 minute' WHERE id = $1",
    )
    .bind(task.0)
    .execute(db.pool())
    .await
    .expect("moves the lease back");
    let reaped = queue::reap_expired_leases(db, None).await.expect("reaps");
    assert_eq!(reaped.requeued, [task]);
    assert_eq!(scan_state(db, root).await, (ScanRowState::Queued, false));
}

/// The scan reaper, with no cancel: a running scan whose lease ran out and a queued one no pool took,
/// on two roots, both end abandoned and wake their tasks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scan_reaper_abandons_a_lost_and_an_untaken_scan_and_wakes_their_tasks() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (lost_root, lost) = waiting_for_its_scan(&test_db).await;
    ScanWorker::new(db.clone(), "scanner", Duration::from_secs(30))
        .claim(&[SCANNER.to_owned()])
        .await
        .expect("claims")
        .expect("the scan");
    scan_lease_ran_out(db, lost).await;
    let (untaken_root, untaken) = waiting_for_its_scan(&test_db).await;
    queued_an_hour_ago(db, untaken).await;
    let reaped = scans::reap_scans(db).await.expect("reaps");
    assert_eq!((reaped.unreported, reaped.untaken), (1, 1));
    for (root, task) in [(lost_root, lost), (untaken_root, untaken)] {
        assert_eq!(scan_state(db, root).await.0, ScanRowState::Abandoned);
        assert!(due_now(db, task).await, "{task} is woken");
    }
}

/// The scan reaper fails on one root: it logs the root and its error, and reaps the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scan_reaper_logs_a_root_it_fails_on_and_reaps_the_next() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let mut lost = Vec::new();
    for _ in 0..2 {
        let (root, task) = waiting_for_its_scan(&test_db).await;
        ScanWorker::new(db.clone(), "scanner", Duration::from_secs(30))
            .claim(&[SCANNER.to_owned()])
            .await
            .expect("claims")
            .expect("the scan");
        scan_lease_ran_out(db, task).await;
        lost.push((root, task));
    }
    // the reaper takes the roots in order, so the one that fails comes first
    lost.sort();
    let ((failing, failing_task), (next, _)) = (lost[0], lost[1]);
    // the failing root has an untaken scan too, so a reaper whose updates reach past their root
    // fails on the next root as well, whichever of the two updates it is
    let mut tx = db.begin().await.expect("begins");
    scans::queue(
        &mut tx,
        failing_task,
        failing,
        &ScanRequest::new(SCANNER, Duration::from_secs(60)),
    )
    .await
    .expect("queues a second scan");
    tx.commit().await.expect("commits");
    queued_an_hour_ago(db, failing_task).await;
    refuse_updates(db, "scans", failing).await;
    let logs = ace_testkit::LogCapture::this_thread();
    let reaped = scans::reap_scans(db).await.expect("reaps the others");
    let logs = logs.text();
    assert_eq!((reaped.unreported, reaped.untaken), (1, 0));
    assert!(
        logs.lines().any(|line| line.contains("ERROR")
            && line.contains("the reaper failed on a root's scans")
            && line.contains(&failing.to_string())
            && line.contains("refused for the test")),
        "{logs}"
    );
    assert_eq!(scan_state(db, failing).await.0, ScanRowState::Running);
    assert_eq!(scan_state(db, next).await.0, ScanRowState::Abandoned);
}

/// The lease reaper fails on one root: it logs the root and its error, and reaps the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_lease_reaper_logs_a_root_it_fails_on_and_reaps_the_next() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let parser = worker(&test_db, "parser", &[MODULE], Duration::from_secs(30)).await;
    let mut lost = Vec::new();
    for _ in 0..2 {
        let (root, ids) =
            root_with(db, "analysis", &[(ObservableKind::Fqdn, "a.example.com")]).await;
        let mut tx = db.begin().await.expect("begins");
        queue::enqueue(&mut tx, root, ids[0], MODULE)
            .await
            .expect("queues")
            .expect("new");
        tx.commit().await.expect("commits");
        let task = parser.claim().await.expect("claims").expect("the task").id;
        lost.push((root, task));
    }
    sqlx::query("UPDATE queue.tasks SET lease_expires_at = now() - interval '1 minute'")
        .execute(db.pool())
        .await
        .expect("moves the leases back");
    // the reaper takes the roots in order, so the one that fails comes first
    lost.sort();
    let ((failing, failing_task), (_, next_task)) = (lost[0], lost[1]);
    refuse_updates(db, "tasks", failing).await;
    let logs = ace_testkit::LogCapture::this_thread();
    let reaped = queue::reap_expired_leases(db, None)
        .await
        .expect("reaps the others");
    let logs = logs.text();
    assert_eq!(reaped.requeued, [next_task]);
    assert!(
        logs.lines().any(|line| line.contains("ERROR")
            && line.contains("the reaper failed on a root's expired leases")
            && line.contains(&failing.to_string())
            && line.contains("refused for the test")),
        "{logs}"
    );
    assert_eq!(task_state(db, failing_task).await, "running");
    assert_eq!(task_state(db, next_task).await, "queued");
}
