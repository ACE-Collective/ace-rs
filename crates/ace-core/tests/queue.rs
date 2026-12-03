//! PLAN.md 2.6: tasks and claims. Two workers draining 1,000 tasks run each one exactly once.

use crate::common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ace_core::orchestrator::Writes;
use ace_core::queue::{self, TaskId, TaskState};
use ace_core::testing::TestDb;
use ace_results::ObservableKind;

use common::{root_with, worker};

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_workers_draining_1000_tasks_run_each_once() {
    drain_1000_tasks(1).await;
}

/// The same with each claim taking up to seven tasks, as a pool with seven free slots asks: the
/// claims of two workers never overlap, and no claim takes more than it asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_workers_draining_1000_tasks_seven_at_a_time_run_each_once() {
    drain_1000_tasks(7).await;
}

async fn drain_1000_tasks(most: usize) {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let values: Vec<String> = (0..100).map(|i| format!("host{i}.example.com")).collect();
    let observables: Vec<(ObservableKind, &str)> = values
        .iter()
        .map(|v| (ObservableKind::Fqdn, v.as_str()))
        .collect();
    let (root, ids) = root_with(db, "analysis", &observables).await;
    let modules: Vec<String> = (0..10).map(|m| format!("module_{m}")).collect();
    let module_names: Vec<&str> = modules.iter().map(String::as_str).collect();

    let mut tx = db.begin().await.expect("begins");
    let mut queued = Vec::new();
    for id in &ids {
        for module in &modules {
            let task = queue::enqueue(&mut tx, root, *id, module)
                .await
                .expect("queues");
            queued.push(task.expect("a new task"));
        }
    }
    // queueing one again is a no-op
    assert_eq!(
        queue::enqueue(&mut tx, root, ids[0], &modules[0])
            .await
            .expect("queues"),
        None
    );
    tx.commit().await.expect("commits");
    assert_eq!(queued.len(), 1000);

    // two workers, each with its own pool and four claims in flight at a time
    let runs: Arc<Mutex<Vec<(TaskId, String)>>> = Arc::default();
    let mut slots = tokio::task::JoinSet::new();
    for name in ["worker-a", "worker-b"] {
        let worker = Arc::new(worker(&test_db, name, &module_names, Duration::from_secs(60)).await);
        for _ in 0..4 {
            let (worker, runs) = (worker.clone(), runs.clone());
            slots.spawn(async move {
                loop {
                    let claimed = worker.claim_up_to(most).await.expect("claims");
                    if claimed.is_empty() {
                        break;
                    }
                    assert!(claimed.len() <= most, "{} claimed", claimed.len());
                    for task in claimed {
                        assert_eq!(task.attempts, 1);
                        runs.lock()
                            .expect("the run list")
                            .push((task.id, worker.name().to_owned()));
                        worker.complete(task.id).await.expect("completes");
                    }
                }
            });
        }
    }
    slots.join_all().await;

    let runs = runs.lock().expect("the run list").clone();
    let mut per_task: BTreeMap<TaskId, u32> = BTreeMap::new();
    let mut per_worker: BTreeMap<String, u32> = BTreeMap::new();
    for (task, name) in &runs {
        *per_task.entry(*task).or_default() += 1;
        *per_worker.entry(name.clone()).or_default() += 1;
    }
    println!("runs per worker: {per_worker:?}");
    assert_eq!(runs.len(), 1000);
    assert_eq!(per_task.len(), 1000);
    assert!(per_task.values().all(|&n| n == 1));
    assert_eq!(per_task.keys().copied().collect::<Vec<_>>(), {
        let mut sorted = queued.clone();
        sorted.sort();
        sorted
    });
    assert!(per_worker.values().all(|&n| n > 0), "{per_worker:?}");
    for task in queued {
        assert_eq!(
            queue::state(db, task).await.expect("reads"),
            Some(TaskState::Done)
        );
    }
}

#[tokio::test]
async fn a_worker_claims_only_its_own_modules_and_only_while_it_owns_a_task_can_it_end_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(db, "analysis", &[(ObservableKind::Fqdn, "example.com")]).await;
    let mut tx = db.begin().await.expect("begins");
    let task = queue::enqueue(&mut tx, root, ids[0], "rdap_analyzer")
        .await
        .expect("queues")
        .expect("new");
    tx.commit().await.expect("commits");

    let other = worker(
        &test_db,
        "other",
        &["yara_scanner_v3_4"],
        Duration::from_secs(60),
    )
    .await;
    assert!(other.claim().await.expect("claims").is_none());
    let owner = worker(
        &test_db,
        "owner",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let claimed = owner.claim().await.expect("claims").expect("a task");
    assert_eq!(claimed.id, task);
    assert_eq!(claimed.observable.kind, ObservableKind::Fqdn);
    assert_eq!(claimed.observable.value, "example.com");
    // the running task isn't claimable, and only its owner can end it
    assert!(owner.claim().await.expect("claims").is_none());
    assert!(other.fail(task, "not mine").await.is_err());
    owner.fail(task, "the module failed").await.expect("fails");
    assert_eq!(
        queue::state(db, task).await.expect("reads"),
        Some(TaskState::Failed)
    );
    assert!(owner.complete(task).await.is_err());
}

/// A task whose peer was unavailable runs again later, after a wait that doubles with each attempt,
/// and fails on its last attempt, as `ModuleError::Unavailable` says it can be tried again (the
/// owner's decision of 2026-11-24); until then the root's pass doesn't end.
#[tokio::test]
async fn a_task_whose_peer_was_unavailable_runs_again_until_its_last_attempt() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(db, "analysis", &[(ObservableKind::Fqdn, "example.com")]).await;
    let mut tx = db.begin().await.expect("begins");
    let task = queue::enqueue(&mut tx, root, ids[0], "rdap_analyzer")
        .await
        .expect("queues")
        .expect("new");
    tx.commit().await.expect("commits");
    let owner = worker(
        &test_db,
        "owner",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let due_now = || async {
        sqlx::query("UPDATE queue.tasks SET run_after = now() WHERE id = $1")
            .bind(task.0)
            .execute(db.pool())
            .await
            .expect("updates");
    };
    let mut seen = Vec::new();
    for attempt in 1..queue::DEFAULT_MAX_ATTEMPTS {
        let claimed = owner.claim().await.expect("claims").expect("a task");
        assert_eq!(claimed.id, task);
        let next = owner
            .retry_later(task, "peer unavailable: 429")
            .await
            .expect("ends")
            .expect("runs again");
        let (state, error, wait): (String, Option<String>, f64) = sqlx::query_as(
            "SELECT state::text, error, EXTRACT(EPOCH FROM run_after - updated_at)::float8
             FROM queue.tasks WHERE id = $1",
        )
        .bind(task.0)
        .fetch_one(db.pool())
        .await
        .expect("reads");
        assert_eq!(state, "queued", "attempt {attempt}");
        assert_eq!(error.as_deref(), Some("peer unavailable: 429"));
        seen.push(wait.round() as i64);
        assert!(next > chrono::Utc::now(), "not due yet");
        // not claimable before its wait is over
        assert!(owner.claim().await.expect("claims").is_none());
        due_now().await;
    }
    assert_eq!(seen, [30, 60], "the wait doubles");
    // its last attempt fails it, and the pass can end
    owner.claim().await.expect("claims").expect("a task");
    assert!(
        owner
            .retry_later(task, "peer unavailable: 429")
            .await
            .expect("ends")
            .is_none()
    );
    assert_eq!(
        queue::state(db, task).await.expect("reads"),
        Some(TaskState::Failed)
    );
}

/// A claim of several tasks takes what that many claims of one would: the oldest that are due, by
/// when each became due and then by id, whichever root they belong to, each with its own lease and
/// its attempt counted. So a pool that asks for its free slots at once takes the tasks in the order
/// it took them one request at a time, and a root with many tasks due gets no more of a turn.
#[tokio::test]
async fn a_claim_of_several_takes_the_oldest_due_in_the_order_single_claims_would() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let hosts: Vec<String> = (0..6).map(|i| format!("host{i}.example.com")).collect();
    let observables: Vec<(ObservableKind, &str)> = hosts
        .iter()
        .map(|v| (ObservableKind::Fqdn, v.as_str()))
        .collect();
    // a large root, queued first, and a small one
    let (large, large_ids) = root_with(db, "analysis", &observables).await;
    let (small, small_ids) = root_with(db, "analysis", &observables[..2]).await;
    let mut tx = db.begin().await.expect("begins");
    let mut tasks = Vec::new();
    for id in &large_ids {
        tasks.push(
            queue::enqueue(&mut tx, large, *id, "mine")
                .await
                .expect("queues")
                .expect("new"),
        );
    }
    for id in &small_ids {
        tasks.push(
            queue::enqueue(&mut tx, small, *id, "mine")
                .await
                .expect("queues")
                .expect("new"),
        );
    }
    let theirs = queue::enqueue(&mut tx, small, small_ids[0], "theirs")
        .await
        .expect("queues")
        .expect("new");
    tx.commit().await.expect("commits");
    // when each became due: the small root's two between the large root's, one of the large
    // root's not yet, and two at the same moment, which their ids order
    let due_in = [-50, -40, -40, -10, 3600, -5, -45, -20];
    for (task, seconds) in tasks.iter().zip(due_in) {
        sqlx::query(
            "UPDATE queue.tasks SET run_after = now() + make_interval(secs => $2) WHERE id = $1",
        )
        .bind(task.0)
        .bind(f64::from(seconds))
        .execute(db.pool())
        .await
        .expect("sets when it's due");
    }
    sqlx::query(
        "UPDATE queue.tasks SET run_after = (SELECT run_after FROM queue.tasks WHERE id = $1)
         WHERE id = $2",
    )
    .bind(tasks[1].0)
    .bind(tasks[2].0)
    .execute(db.pool())
    .await
    .expect("makes two due at the same moment");
    let oldest_first = [
        tasks[0], tasks[6], tasks[1], tasks[2], tasks[7], tasks[3], tasks[5],
    ];

    let worker = worker(&test_db, "several", &["mine"], Duration::from_secs(60)).await;
    let claimed = worker.claim_up_to(5).await.expect("claims");
    assert_eq!(
        claimed.iter().map(|task| task.id).collect::<Vec<_>>(),
        oldest_first[..5]
    );
    for task in &claimed {
        assert_eq!(task.attempts, 1);
        assert_eq!(
            queue::state(db, task.id).await.expect("reads"),
            Some(TaskState::Running)
        );
    }
    // what's left that is due, though it asked for more; the task that isn't due and the other
    // module's stay
    let rest = worker.claim_up_to(5).await.expect("claims");
    assert_eq!(
        rest.iter().map(|task| task.id).collect::<Vec<_>>(),
        oldest_first[5..]
    );
    assert!(worker.claim_up_to(5).await.expect("claims").is_empty());
    for task in [tasks[4], theirs] {
        assert_eq!(
            queue::state(db, task).await.expect("reads"),
            Some(TaskState::Queued)
        );
    }

    // given back, they are claimed one at a time in the same order
    for task in claimed.iter().chain(&rest) {
        worker.release(task.id).await.expect("gives it back");
    }
    let mut singly = Vec::new();
    while let Some(task) = worker.claim().await.expect("claims") {
        assert_eq!(task.attempts, 1, "a release doesn't count the claim");
        singly.push(task.id);
    }
    assert_eq!(singly, oldest_first);
}

/// The claim reads each module's oldest due tasks (`Worker::claim_up_to`): across modules it takes
/// the oldest of the pool, a module named twice counts once, and past a task another transaction
/// holds it takes the next, from its spares or, when every spare is held too, from all the pool's
/// due tasks, as the claim always did.
#[tokio::test]
async fn a_claim_takes_the_oldest_across_modules_and_past_what_another_holds() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let hosts: Vec<String> = (0..4).map(|i| format!("host{i}.example.com")).collect();
    let observables: Vec<(ObservableKind, &str)> = hosts
        .iter()
        .map(|v| (ObservableKind::Fqdn, v.as_str()))
        .collect();
    let (root, ids) = root_with(db, "analysis", &observables).await;
    let mut tx = db.begin().await.expect("begins");
    let mut tasks = Vec::new();
    for id in &ids {
        for module in ["one", "two", "three"] {
            tasks.push(
                queue::enqueue(&mut tx, root, *id, module)
                    .await
                    .expect("queues")
                    .expect("new"),
            );
        }
    }
    tx.commit().await.expect("commits");
    // twelve tasks, each due a second after the one before, the modules taking turns
    for (n, task) in tasks.iter().enumerate() {
        sqlx::query(
            "UPDATE queue.tasks SET run_after = now() - make_interval(secs => $2) WHERE id = $1",
        )
        .bind(task.0)
        .bind(100.0 - n as f64)
        .execute(db.pool())
        .await
        .expect("sets when it's due");
    }
    let worker = worker(
        &test_db,
        "across",
        &["one", "two", "three", "two"],
        Duration::from_secs(60),
    )
    .await;
    let ids_of = |claimed: &[queue::Task]| claimed.iter().map(|t| t.id).collect::<Vec<_>>();
    let claimed = worker.claim_up_to(4).await.expect("claims");
    assert_eq!(ids_of(&claimed), tasks[..4]);
    for task in &claimed {
        worker.release(task.id).await.expect("gives it back");
    }

    // another transaction holds the oldest two: the claim of two takes its spares
    let mut other = db.begin().await.expect("begins");
    let held: Vec<i64> = tasks[..2].iter().map(|t| t.0).collect();
    sqlx::query("SELECT id FROM queue.tasks WHERE id = ANY($1) FOR UPDATE")
        .bind(&held)
        .fetch_all(other.conn())
        .await
        .expect("locks");
    let claimed = worker.claim_up_to(2).await.expect("claims");
    assert_eq!(ids_of(&claimed), tasks[2..4]);
    for task in &claimed {
        worker.release(task.id).await.expect("gives it back");
    }
    // it holds every spare too: the claim reads past them
    let held: Vec<i64> = tasks[..4].iter().map(|t| t.0).collect();
    sqlx::query("SELECT id FROM queue.tasks WHERE id = ANY($1) FOR UPDATE")
        .bind(&held)
        .fetch_all(other.conn())
        .await
        .expect("locks");
    let claimed = worker.claim_up_to(2).await.expect("claims");
    assert_eq!(ids_of(&claimed), tasks[4..6]);
    other.rollback().await.expect("rolls back");
    // and a worker whose modules have nothing due claims nothing
    let idle = common::worker(&test_db, "idle", &["four"], Duration::from_secs(60)).await;
    assert!(idle.claim_up_to(4).await.expect("claims").is_empty());
}

/// `Pending` queues what it was given in that order, passes over a pair the root has a task for, as
/// `enqueue` does, and says so for that one, which eligibility logs at ERROR.
#[tokio::test]
async fn pending_tasks_are_queued_in_order_and_one_the_root_has_isnt() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(
        db,
        "batch",
        &[
            (ObservableKind::Fqdn, "a.example"),
            (ObservableKind::Fqdn, "b.example"),
        ],
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    let had = queue::enqueue(&mut tx, root, ids[1], "m1")
        .await
        .expect("queues")
        .expect("a task");
    let mut pending = queue::Pending::default();
    pending.push(ids[1], "m2");
    pending.push(ids[1], "m1");
    pending.push(ids[0], "m1");
    let flushed = pending.flush(&mut tx, root).await.expect("flushes");
    // nothing left to send
    assert!(
        pending
            .flush(&mut tx, root)
            .await
            .expect("flushes")
            .is_empty()
    );
    tx.commit().await.expect("commits");
    let got: Vec<(i64, String, Option<TaskId>)> = flushed
        .into_iter()
        .map(|f| (f.observable.0, f.module, f.id))
        .collect();
    assert_eq!(got.len(), 3);
    assert_eq!(
        (got[1].0, got[1].1.as_str(), got[1].2),
        (ids[1].0, "m1", None)
    );
    let (first, last) = (got[0].2.expect("queued"), got[2].2.expect("queued"));
    assert!(had < first && first < last, "{had:?} {first:?} {last:?}");
}

/// A pair eligibility decided to queue that isn't queued, here on an observable of another root, is
/// logged at ERROR with its root, observable and module, and the others are queued.
#[tokio::test]
async fn a_pending_task_that_isnt_queued_is_logged_at_error() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(db, "batch", &[(ObservableKind::Fqdn, "a.example")]).await;
    let (_, others) = root_with(db, "batch", &[(ObservableKind::Fqdn, "b.example")]).await;
    let mut writes = Writes::default();
    writes.queue(ids[0], "m1");
    writes.queue(others[0], "m2");
    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    let queued = writes.apply(&mut tx, root).await.expect("applies");
    tx.commit().await.expect("commits");
    let text = logs.text();
    drop(logs);
    assert_eq!(queued.len(), 1, "a.example's task is queued");
    let line = text
        .lines()
        .find(|line| line.contains("ERROR"))
        .unwrap_or_else(|| panic!("no ERROR in {text}"));
    for field in [
        format!("root={root}"),
        format!("observable={}", others[0].0),
        "module=m2".to_owned(),
    ] {
        assert!(line.contains(&field), "{field} in {line}");
    }
}

/// A task eligibility decided to queue again that isn't in the state it read, here one still
/// queued, is logged at ERROR with its root and id, isn't returned, and what followed from it isn't
/// written: its mark and its limit's record dropped. The writes around it land, in order.
#[tokio::test]
async fn a_requeue_that_doesnt_land_is_logged_at_error_and_nothing_follows_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(
        db,
        "batch",
        &[
            (ObservableKind::Fqdn, "a.example"),
            (ObservableKind::Fqdn, "b.example"),
        ],
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    let still_queued = queue::enqueue(&mut tx, root, ids[0], "m1")
        .await
        .expect("queues")
        .expect("a task");
    ace_core::limits::hold(&mut tx, root, ids[0], "m1", 1)
        .await
        .expect("holds");
    tx.commit().await.expect("commits");

    let mut writes = Writes::default();
    let first = writes.queue(ids[1], "m1");
    let requeued = writes.requeue_cancelled(still_queued);
    writes.queue(ids[1], "m2");
    writes.mark_written(requeued, Some("declined"));
    writes.mark_written(first, Some("declined"));
    writes.release(ids[0], "m1", Some(requeued));
    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    let queued = writes.apply(&mut tx, root).await.expect("applies");
    tx.commit().await.expect("commits");
    let text = logs.text();
    drop(logs);

    let line = text
        .lines()
        .find(|line| line.contains("ERROR"))
        .unwrap_or_else(|| panic!("no ERROR in {text}"));
    for field in [format!("root={root}"), format!("task={}", still_queued.0)] {
        assert!(line.contains(&field), "{field} in {line}");
    }
    let rows: Vec<(i64, i64, String, bool)> = sqlx::query_as(
        "SELECT id, observable_id, module, declined IS NOT NULL FROM queue.tasks
         WHERE root_id = $1 ORDER BY id",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let returned: Vec<i64> = queued.iter().map(|id| id.0).collect();
    assert_eq!(returned, [rows[1].0, rows[2].0], "{rows:?}");
    let shape: Vec<(i64, &str, bool)> = rows
        .iter()
        .map(|(_, observable, module, declined)| (*observable, module.as_str(), *declined))
        .collect();
    assert_eq!(
        shape,
        [
            (ids[0].0, "m1", false),
            (ids[1].0, "m1", true),
            (ids[1].0, "m2", false),
        ]
    );
    let held: i64 =
        sqlx::query_scalar("SELECT count(*) FROM analysis.automation_limited WHERE root_id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("counts");
    assert_eq!(held, 1, "the record stays");
}

/// A cancelled task queued again drops the record of its work held back by a limit, once its
/// requeue lands.
#[tokio::test]
async fn a_requeue_that_lands_drops_its_limit_record() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(db, "batch", &[(ObservableKind::Fqdn, "a.example")]).await;
    let mut tx = db.begin().await.expect("begins");
    let task = queue::enqueue(&mut tx, root, ids[0], "m1")
        .await
        .expect("queues")
        .expect("a task");
    ace_core::limits::hold(&mut tx, root, ids[0], "m1", 1)
        .await
        .expect("holds");
    queue::cancel_root(&mut tx, root).await.expect("cancels");
    tx.commit().await.expect("commits");

    let mut writes = Writes::default();
    let requeued = writes.requeue_cancelled(task);
    writes.release(ids[0], "m1", Some(requeued));
    let mut tx = db.begin().await.expect("begins");
    let queued = writes.apply(&mut tx, root).await.expect("applies");
    tx.commit().await.expect("commits");

    assert_eq!(queued, [task]);
    let held: i64 =
        sqlx::query_scalar("SELECT count(*) FROM analysis.automation_limited WHERE root_id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("counts");
    assert_eq!(held, 0, "the record is dropped");
}
