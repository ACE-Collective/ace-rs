//! PLAN.md 2.8: workers wait on LISTEN/NOTIFY, with a bounded timeout as the fallback.

use crate::common;

use std::time::{Duration, Instant};

use ace_core::queue::{self, WakeCount, Wakeups};
use ace_core::testing::{TestDb, Wait, Waits};
use ace_results::ObservableKind;

use common::{root_with, worker};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_is_claimed_on_its_notification_without_the_fallback_firing() {
    let test_db = TestDb::new().await;
    let db = test_db.db().clone();
    let (root, ids) = root_with(
        &db,
        "analysis",
        &[
            (ObservableKind::Fqdn, "example.com"),
            (ObservableKind::Fqdn, "example.org"),
        ],
    )
    .await;
    let waiter = worker(
        &test_db,
        "waiter",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let mut wakeups = Wakeups::listen(waiter.db()).await.expect("listens");

    // first a task for a module the worker doesn't run, then one for its own, both once the worker
    // waits, so its first claim can't take the task without a notification
    let waits = Waits::new();
    let queued = tokio::spawn({
        let waits = waits.clone();
        async move {
            waits.until(|_| true, "the worker never waited").await;
            for (id, module) in [(ids[0], "yara_scanner_v3_4"), (ids[1], "rdap_analyzer")] {
                let mut tx = db.begin().await.expect("begins");
                let task = queue::enqueue(&mut tx, root, id, module)
                    .await
                    .expect("queues")
                    .expect("new");
                tx.commit().await.expect("commits");
                if module == "rdap_analyzer" {
                    return (task, Instant::now());
                }
                // not a wait for anything: a gap in which a worker woken by the other module's
                // notification would claim nothing and wait again, which the asserts below catch
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            unreachable!()
        }
    });

    let (task, count) = tokio::time::timeout(
        Duration::from_secs(10),
        // the fallback is a minute, far longer than the test waits
        waits.attach(waiter.next_task(&mut wakeups, Duration::from_secs(60))),
    )
    .await
    .expect("claims within 10 seconds")
    .expect("claims");
    let claimed_at = Instant::now();
    let (expected, queued_at) = queued.await.expect("queues");
    println!(
        "claimed {:?} after the task was queued, waits {count:?}",
        claimed_at.saturating_duration_since(queued_at)
    );
    assert_eq!(task.id, expected);
    assert_eq!(task.module, "rdap_analyzer");
    assert_eq!(count.timed_out, 0, "the fallback fired");
    assert_eq!(count.notified, 1);
    // one wait, for the fallback's minute: the other module's notification didn't end it
    assert_eq!(
        waits.seen(),
        [Wait {
            worker: "waiter".to_owned(),
            modules: r#"["rdap_analyzer"]"#.to_owned(),
            wait: Duration::from_secs(60),
            due: false,
            most: None,
        }]
    );
}

/// A lost notification: the worker's claim finds nothing, it waits, and its fallback finds the task
/// queued meanwhile. The task is queued only once the worker's wait has begun, after its claim and
/// its read of when its next task is due, so neither can find it. How many fallbacks pass before
/// the queuer's commit lands depends on how fast the database answers, so any number from one up
/// shows the fallback found it (issue #43).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_notification_the_fallback_still_finds_the_task() {
    let test_db = TestDb::new().await;
    let db = test_db.db().clone();
    let (root, ids) = root_with(&db, "analysis", &[(ObservableKind::Fqdn, "example.com")]).await;
    let waiter = worker(
        &test_db,
        "waiter",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let mut wakeups = Wakeups::listen(waiter.db()).await.expect("listens");
    // a lost notification, as when the listener's connection drops at the wrong moment
    sqlx::raw_sql("ALTER TABLE queue.tasks DISABLE TRIGGER tasks_notify")
        .execute(db.pool())
        .await
        .expect("disables the trigger");

    let fallback = Duration::from_millis(500);
    let waits = Waits::new();
    let queued = tokio::spawn({
        let waits = waits.clone();
        async move {
            waits.until(|_| true, "the worker never waited").await;
            let mut tx = db.begin().await.expect("begins");
            let task = queue::enqueue(&mut tx, root, ids[0], "rdap_analyzer")
                .await
                .expect("queues")
                .expect("new");
            tx.commit().await.expect("commits");
            task
        }
    });

    let started = Instant::now();
    // hang guard: a fallback or two of half a second finds the task; this only keeps a worker
    // whose fallback never fires, which waits for a notification that never comes, from hanging
    // the run
    let (claimed, count) = tokio::time::timeout(
        Duration::from_secs(60),
        waits.attach(waiter.next_task(&mut wakeups, fallback)),
    )
    .await
    .expect("the fallback finds the task")
    .expect("claims");
    let waited = started.elapsed();
    println!("claimed after {waited:?}, waits {count:?}");
    assert_eq!(claimed.id, queued.await.expect("queues"));
    assert_eq!(count.notified, 0, "a notification woke the worker");
    // `due` isn't asserted: a commit that lands between a fallback's claim and the next
    // `next_due` makes the task due at once, and that wait of `MIN_WAIT` counts as due
    assert!(count.timed_out >= 1, "{count:?}");
    assert!(
        waited >= fallback * count.timed_out,
        "{waited:?}, {count:?}"
    );
    // the wait the task was queued in was for the fallback, with nothing due
    assert_eq!(
        waits.seen()[0],
        Wait {
            worker: "waiter".to_owned(),
            modules: r#"["rdap_analyzer"]"#.to_owned(),
            wait: fallback,
            due: false,
            most: None,
        }
    );
}

/// A task delayed while a worker already waits wakes it, so the worker waits only until the
/// delay ends, not until its own fallback. Before, the delay sent no notification, and a lease
/// request that started waiting before the delay slept out its whole wait: the Splunk task in
/// the Compose stack's end-to-end test took 10 seconds a delay instead of 1 (PLAN.md 2.30).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_delayed_while_a_worker_waits_is_claimed_when_its_delay_ends() {
    let test_db = TestDb::new().await;
    let db = test_db.db().clone();
    let (root, ids) = root_with(&db, "analysis", &[(ObservableKind::Fqdn, "example.com")]).await;
    let module = "clicker_detection_splunk";
    let mut tx = db.begin().await.expect("begins");
    let task = queue::enqueue(&mut tx, root, ids[0], module)
        .await
        .expect("queues")
        .expect("new");
    tx.commit().await.expect("commits");
    let first = worker(&test_db, "first", &[module], Duration::from_secs(60)).await;
    let claimed = first.claim().await.expect("claims").expect("a task");
    assert_eq!(claimed.id, task);

    let waiter = worker(&test_db, "waiter", &[module], Duration::from_secs(60)).await;
    let mut wakeups = Wakeups::listen(waiter.db()).await.expect("listens");
    let waits = Waits::new();
    let delayed = tokio::spawn({
        let waits = waits.clone();
        async move {
            // once the waiter waits, with nothing due, so the delay lands during its wait
            waits.until(|_| true, "the waiter never waited").await;
            // before the call, because the core sets run_after to its own now() plus the delay
            // inside it: an instant taken after the call returns is late by the call's own time,
            // which under load was over 100 ms, and a claim on time then looked early
            let delayed_at = Instant::now();
            first
                .delay(task, Duration::from_secs(1), &serde_json::json!({}))
                .await
                .expect("delays");
            delayed_at
        }
    });
    // half the waiter's fallback of a minute, so a claim inside it came from the delay's wakeup,
    // not the fallback, however loaded the machine
    let (again, count) = tokio::time::timeout(
        Duration::from_secs(30),
        waits.attach(waiter.next_task(&mut wakeups, Duration::from_secs(60))),
    )
    .await
    .expect("claims within 30 seconds")
    .expect("claims");
    let claimed_at = Instant::now();
    let delayed_at = delayed.await.expect("delays");
    let after = claimed_at.saturating_duration_since(delayed_at);
    println!("claimed {after:?} after the delay began, waits {count:?}");
    assert_eq!(again.id, task);
    assert_eq!(count.timed_out, 0, "the fallback fired");
    // the delay ended the first wait, for the fallback. Any wait after it was for the delay's end;
    // there is none when the claim after the wakeup came after the delay had ended
    let seen = waits.seen();
    assert!(!seen[0].due, "{seen:?}");
    assert!(seen[1..].iter().all(|wait| wait.due), "{seen:?}");
    assert!(
        // run_after is no earlier than delayed_at plus the delay; 50 ms covers the two
        // containers' clocks, which aren't one clock. How late the claim may be is left to the
        // timeout above, since a loaded machine makes any tighter bound a guess
        after >= Duration::from_millis(950),
        "claimed {after:?} after a 1-second delay began"
    );
}

/// `Waits` hears a worker's waits even when an earlier wait, with no subscriber to hear it, reached
/// the event's line first. With only one subscriber in the process, `tracing` would have asked the
/// earlier wait's thread, which has none, whether anyone wants the line, and kept that no for good.
/// Each test runs in a process of its own under nextest, so this test has the one subscriber,
/// made before either wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waits_hear_a_wait_after_one_nobody_heard() {
    let test_db = TestDb::new().await;
    let db = test_db.db().clone();
    let module = "clicker_detection_splunk";
    let waits = Waits::new();
    let first = worker(&test_db, "first", &[module], Duration::from_secs(60)).await;
    let waiter = worker(&test_db, "waiter", &[module], Duration::from_secs(60)).await;
    let mut wakeups = Wakeups::listen(waiter.db()).await.expect("listens");

    // a task delayed a moment, for the waiter to wait for: its claim comes before the delay ends,
    // or the next try's delay is twice as long
    let mut tries = 0;
    let mut wait_once = async |attached: bool| {
        let mut delay = Duration::from_millis(200);
        for _ in 0..5 {
            tries += 1;
            let value = format!("try{tries}.example.com");
            let (root, ids) =
                root_with(&db, "analysis", &[(ObservableKind::Fqdn, value.as_str())]).await;
            let mut tx = db.begin().await.expect("begins");
            let task = queue::enqueue(&mut tx, root, ids[0], module)
                .await
                .expect("queues")
                .expect("new");
            tx.commit().await.expect("commits");
            let claimed = first.claim().await.expect("claims").expect("the task");
            assert_eq!(claimed.id, task);
            first
                .delay(task, delay, &serde_json::json!({}))
                .await
                .expect("delays");
            let next = waiter.next_task(&mut wakeups, Duration::from_secs(60));
            // hang guard: the delay ends within seconds; this only keeps a wait that never ends
            // from hanging the run
            let (again, count) = tokio::time::timeout(Duration::from_secs(60), async {
                if attached {
                    waits.attach(next).await
                } else {
                    next.await
                }
            })
            .await
            .expect("claims")
            .expect("claims");
            assert_eq!(again.id, task);
            if count != WakeCount::default() {
                return;
            }
            delay *= 2;
        }
        panic!("in five tries the waiter never waited");
    };
    wait_once(false).await;
    assert_eq!(waits.seen(), [], "the first wait wasn't attached");
    wait_once(true).await;
    assert!(
        waits.seen().iter().all(|wait| wait.worker == "waiter") && !waits.seen().is_empty(),
        "{:?}",
        waits.seen()
    );
}
