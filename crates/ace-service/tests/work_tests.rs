//! The analysis still to run on an alert (PLAN.md 7.19).

use ace_service::{MAX_WORK_ROWS, WorkTask};

use crate::common::*;

/// An alert with one fqdn, whose tasks are only those the test adds.
async fn quiet_alert(db: &Db) -> (Uuid, i64) {
    let root = alert(db).await;
    sqlx::query("DELETE FROM queue.tasks WHERE root_id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("clears");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("alerts");
    let observable = sqlx::query_scalar("SELECT id FROM analysis.observables WHERE root_id = $1")
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("its observable");
    (root, observable)
}

/// A task in `state`, whose times are `ago` seconds in the past, and a delayed one's run 90 s on.
async fn task(db: &Db, root: Uuid, observable: i64, module: &str, state: &str, ago: i64) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO queue.tasks (root_id, observable_id, module, state, attempts, input_hashes,
                                  updated_at, claimed_at, lease_owner, lease_expires_at, run_after)
         VALUES ($1, $2, $3, $4::queue.task_state, 1, '{}',
                 now() - make_interval(secs => $5),
                 CASE WHEN $4 = 'running' THEN now() - make_interval(secs => $5) END,
                 CASE WHEN $4 = 'running' THEN 'parsers/7' END,
                 CASE WHEN $4 = 'running' THEN now() + interval '60 seconds' END,
                 CASE WHEN $4 = 'delayed' THEN now() + interval '90 seconds' ELSE now() END)
         RETURNING id",
    )
    .bind(root)
    .bind(observable)
    .bind(module)
    .bind(state)
    .bind(ago as f64)
    .fetch_one(db.pool())
    .await
    .expect("a task")
}

/// Each state counted, the running task first with its worker, a delayed task's next run, each
/// task's time in its state from the database's clock, the failed one counted and not listed, and
/// an ended task left out.
#[tokio::test]
async fn the_unfinished_tasks_are_counted_and_listed() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, observable) = quiet_alert(db).await;
    let service = service(db);
    let actor = admin(db).await;
    let none = service.alert_work(&actor, root).await.expect("reads");
    assert_eq!(
        (none.unfinished(), none.failed, none.tasks.len()),
        (0, 0, 0),
        "no tasks, no work"
    );
    let written = Instant::now();
    let queued = task(db, root, observable, "file_type", "queued", 600).await;
    let running = task(db, root, observable, "rdap_analyzer", "running", 30).await;
    let delayed = task(db, root, observable, "splunk_api", "delayed", 120).await;
    task(db, root, observable, "crasher", "failed", 5).await;
    task(db, root, observable, "done_module", "done", 5).await;
    let work = service.alert_work(&actor, root).await.expect("reads");
    // from before the rows were written to after they were read: the most the database's clock
    // can have moved on between the two, plus a second for its clock and this process's
    let real = written.elapsed().as_secs_f64() + 1.0;
    assert_eq!(
        (work.queued, work.delayed, work.running, work.failed),
        (1, 1, 1, 1)
    );
    assert_eq!(work.unfinished(), 3);
    let fqdn =
        |id, module: &str, state: &str, for_seconds, runs_in, owner: Option<&str>| WorkTask {
            id,
            module: module.to_owned(),
            kind: "fqdn".to_owned(),
            value: "evil.example.com".to_owned(),
            state: state.to_owned(),
            for_seconds,
            runs_in_seconds: runs_in,
            lease_owner: owner.map(str::to_owned),
            attempts: 1,
        };
    // the times are the database's, read a moment after the rows were written: the time between
    // adds to each time in a state and comes off a delayed task's wait, by no more than `real`
    let mut tasks = work.tasks.clone();
    for (task, ago) in tasks.iter_mut().zip([30, 600, 120]) {
        assert!(
            task.for_seconds >= ago && task.for_seconds as f64 <= ago as f64 + real,
            "{task:?}, {real} s"
        );
        task.for_seconds = ago;
        if let Some(runs_in) = task.runs_in_seconds {
            assert!(
                runs_in <= 90 && runs_in as f64 >= 90.0 - real,
                "{task:?}, {real} s"
            );
            task.runs_in_seconds = Some(90);
        }
    }
    assert_eq!(
        tasks,
        [
            fqdn(
                running,
                "rdap_analyzer",
                "running",
                30,
                None,
                Some("parsers/7")
            ),
            fqdn(queued, "file_type", "queued", 600, None, None),
            fqdn(delayed, "splunk_api", "delayed", 120, Some(90), None),
        ]
    );
}

/// How long the analysis took: while a pass runs, since it began; once it completes, how long it
/// took and how long from submission to the first pass's end; and the modules that ran longest.
#[tokio::test]
async fn the_analysis_times_are_read() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, observable) = quiet_alert(db).await;
    let service = service(db);
    let actor = admin(db).await;
    // the second pass, begun 40 s ago, after the first ended 100 s after the submission
    let written = Instant::now();
    sqlx::query(
        "UPDATE analysis.roots SET created_at = now() - interval '600 seconds', pass = 2,
             completed_pass = 1, pass_started_at = now() - interval '40 seconds'
         WHERE id = $1",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("sets the passes");
    sqlx::query(
        "INSERT INTO queue.root_completions (root_id, pass, completed_at)
         VALUES ($1, 1, now() - interval '500 seconds')",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("completes the first");
    // rdap_analyzer was claimed 25 s into the pass; file_type's claim was in the first pass, so it
    // isn't this pass's first
    for (module, seconds, runs, claimed_after) in [
        ("rdap_analyzer", 12.5, 2, 25.0),
        ("file_type", 0.25, 1, -300.0),
    ] {
        let id = task(db, root, observable, module, "done", 1).await;
        sqlx::query(
            "UPDATE queue.tasks SET run_seconds = $2, runs = $3,
                 claimed_at = (SELECT pass_started_at + make_interval(secs => $5)
                               FROM analysis.roots WHERE id = $4)
             WHERE id = $1",
        )
        .bind(id)
        .bind(seconds)
        .bind(runs)
        .bind(root)
        .bind(claimed_after)
        .execute(db.pool())
        .await
        .expect("times it");
    }
    let work = service.alert_work(&actor, root).await.expect("reads");
    // the pass has gone on for its 40 s and the time since it was written, which `real` bounds
    // with a second for the database's clock and this process's
    let real = written.elapsed().as_secs_f64() + 1.0;
    let running = work.running_for_seconds.expect("running");
    assert!(
        running >= 40 && running as f64 <= 40.0 + real,
        "{running}, {real} s"
    );
    assert_eq!(work.last_pass_seconds, None, "the pass hasn't ended");
    assert_eq!(work.first_pass_seconds, Some(100));
    assert_eq!(
        work.first_claim_seconds,
        Some(25),
        "this pass's first claim"
    );
    assert_eq!(work.completed_passes, 1);
    assert_eq!(
        work.slowest,
        [
            ace_service::ModuleTime {
                module: "rdap_analyzer".to_owned(),
                seconds: 12.5,
                runs: 2
            },
            ace_service::ModuleTime {
                module: "file_type".to_owned(),
                seconds: 0.25,
                runs: 1
            },
        ]
    );
    // the second pass ends 70 s after it began
    sqlx::query(
        "INSERT INTO queue.root_completions (root_id, pass, completed_at)
         SELECT id, 2, pass_started_at + interval '70 seconds' FROM analysis.roots WHERE id = $1",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("completes the second");
    sqlx::query("UPDATE analysis.roots SET completed_pass = 2 WHERE id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("ends it");
    let work = service.alert_work(&actor, root).await.expect("reads");
    assert_eq!(work.running_for_seconds, None);
    assert_eq!(work.last_pass_seconds, Some(70));
    assert_eq!(work.first_pass_seconds, Some(100));
    assert_eq!(work.first_claim_seconds, Some(25));
}

/// At most `MAX_WORK_ROWS` are listed, the oldest, and the counts cover every one; an alert that
/// isn't there is `NotFound`, and an actor without `alert:read` is refused.
#[tokio::test]
async fn the_list_is_bounded_and_read_under_alert_read() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let root = quiet_alert(db).await.0;
    let mut tx = db.begin().await.expect("begins");
    for n in 0..MAX_WORK_ROWS + 5 {
        tree::upsert_observable(
            &mut tx,
            root,
            &NewObservable::new(ObservableKind::Fqdn, format!("host{n}.example.com")),
        )
        .await
        .expect("adds");
    }
    tx.commit().await.expect("commits");
    sqlx::query(
        "INSERT INTO queue.tasks (root_id, observable_id, module, state, input_hashes, updated_at)
         SELECT root_id, id, value, 'queued', '{}', now() - make_interval(secs => id)
         FROM analysis.observables WHERE root_id = $1",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("queues");
    let service = service(db);
    let actor = admin(db).await;
    let work = service.alert_work(&actor, root).await.expect("reads");
    assert_eq!(work.queued, MAX_WORK_ROWS + 6);
    assert_eq!(work.tasks.len(), usize::try_from(MAX_WORK_ROWS).unwrap());
    assert!(
        work.tasks
            .windows(2)
            .all(|pair| pair[0].for_seconds >= pair[1].for_seconds),
        "the oldest first"
    );
    let preview = service.alert_preview(&actor, root).await.expect("preview");
    let rows = preview.work.expect("active tasks");
    assert_eq!(rows.len(), 8);
    for (row, task) in rows.iter().zip(&work.tasks) {
        assert_eq!(row.module, task.module);
    }
    assert!(matches!(
        service.alert_work(&actor, Uuid::new_v4()).await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service
            .alert_work(&user(UserId(Uuid::from_u128(0x5B))), root)
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
}

#[tokio::test]
async fn a_preview_distinguishes_unfinished_tasks_and_both_kinds_of_failure() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (id, observable) = quiet_alert(db).await;
    let service = service(db);
    let actor = admin(db).await;
    task(db, id, observable, "waiting", "delayed", 10).await;
    task(db, id, observable, "crasher", "failed", 10).await;
    detection_on(db, id, observable, "Match").await;
    let result: i64 = sqlx::query_scalar(
        "UPDATE analysis.results SET error = 'incomplete reply' WHERE root_id = $1 RETURNING id",
    )
    .bind(id)
    .fetch_one(db.pool())
    .await
    .expect("module failure");
    let work = service.alert_work(&actor, id).await.expect("Classic work");
    let tree = service.alert_tree(&actor, id).await.expect("Classic tree");
    let preview = service.alert_preview(&actor, id).await.expect("preview");
    assert_eq!(preview.analysis, tree.alert.summary.analysis);
    assert_eq!(preview.observables[0].value, tree.observables[0].value);
    assert_eq!(work.failed, 1);
    let rows = preview.work.expect("task status");
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter()
            .any(|t| t.module == "waiting" && t.state == work.tasks[0].state)
    );
    assert!(
        rows.iter()
            .any(|t| t.module == "crasher" && t.state == "failed" && t.result.is_none())
    );
    assert!(rows.iter().any(|t| t.module == "rdap_analyzer"
        && t.result == Some(result)
        && t.error.as_deref() == Some("incomplete reply")));
    assert!(!preview.truncated);
}

#[tokio::test]
async fn a_large_preview_prioritizes_detections_and_limits_each_section_and_its_text() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (id, _) = quiet_alert(db).await;
    let service = service(db);
    let actor = admin(db).await;
    sqlx::query(
        "WITH o AS (INSERT INTO analysis.observables(root_id,type,value)
             SELECT $1,'fqdn','host-' || i || '.example.com' FROM generate_series(1,100) i ORDER BY i
             RETURNING id),
         d AS (INSERT INTO analysis.detections(root_id,observable_id,description)
             SELECT $1,id,repeat('à',5000) FROM o)
         INSERT INTO queue.tasks(root_id,observable_id,module) SELECT $1,id,'waiting' FROM o"
    ).bind(id).execute(db.pool()).await.expect("large alert");
    let preview = service.alert_preview(&actor, id).await.expect("preview");
    assert_eq!(preview.observables.len(), 8);
    assert_eq!(preview.observables[0].value, "host-1.example.com");
    assert_eq!(preview.detections.len(), 8);
    assert_eq!(preview.work.expect("task status").len(), 8);
    assert_eq!(
        preview.detections[0].description,
        format!("{}…", "à".repeat(320))
    );
    assert!(preview.truncated);
}

#[tokio::test]
async fn a_preview_shows_each_incomplete_result_once_after_the_pass_finishes() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (id, observable) = quiet_alert(db).await;
    let service = service(db);
    let actor = admin(db).await;
    detection_on(db, id, observable, "Match").await;
    sqlx::query("UPDATE analysis.roots SET pass=1, completed_pass=1 WHERE id=$1")
        .bind(id)
        .execute(db.pool())
        .await
        .expect("finish pass");
    sqlx::query(
        "INSERT INTO queue.tasks(root_id,observable_id,module,state,incomplete)
        SELECT root_id,observable_id,module,'done',true FROM analysis.results WHERE root_id=$1",
    )
    .bind(id)
    .execute(db.pool())
    .await
    .expect("partial answer");
    for error in [None, Some("partial response")] {
        let result: i64 = sqlx::query_scalar(
            "UPDATE analysis.results SET error=$2 WHERE root_id=$1 RETURNING id",
        )
        .bind(id)
        .bind(error)
        .fetch_one(db.pool())
        .await
        .expect("result");
        let preview = service.alert_preview(&actor, id).await.expect("preview");
        assert_eq!(preview.analysis, ace_service::AnalysisState::Complete);
        let rows = preview.work.expect("task status");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].result, Some(result));
        assert_eq!(rows[0].state, "incomplete");
        assert_eq!(rows[0].error.as_deref(), error);
    }
}
