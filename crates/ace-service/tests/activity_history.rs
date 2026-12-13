use crate::common::*;
use ace_service::search::indexer_actor;
use chrono::{DateTime, TimeDelta};

fn evidence() -> Value {
    json!({"details":{
        "hunt_metadata":{"uuid":"scheduled-upload"},
        "events":[{"host":"worker.example.org","account":"Uploader","process":"upload --batch",
                   "destination":"store.example.org","event_time":"2026-07-06T13:00:00Z"}]
    }})
}

async fn occurrence(db: &Db, at: DateTime<Utc>, origin: Value) -> Uuid {
    let id = alert(db).await;
    sqlx::query("UPDATE analysis.roots SET alerted_at = $2, origin = $3 WHERE id = $1")
        .bind(id)
        .bind(at)
        .bind(origin)
        .execute(db.pool())
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn delayed_review_keeps_the_window_at_alert_time() {
    let test = TestDb::new().await;
    let db = test.db();
    let service = service(db);
    let reader = admin(db).await;
    let at = db.now().await.unwrap() - TimeDelta::days(20);
    let current = occurrence(db, at, evidence()).await;
    for days in [31, 30, 15, 0, -1] {
        occurrence(db, at - TimeDelta::days(days), evidence()).await;
    }
    service.index_activity(&indexer_actor()).await.unwrap();
    let page = service.activity_history(&reader, &[current]).await.unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].id, current);
    assert_eq!(page[0].exact.total, 2);
}
#[tokio::test]
async fn latest_decisions_count_once_and_changes_have_their_own_denominator() {
    let test = TestDb::new().await;
    let db = test.db();
    let svc = service(db);
    let actor = admin(db).await;
    let at = db.now().await.unwrap() - TimeDelta::days(5);
    let prior_at = at - TimeDelta::days(2);
    let current = occurrence(db, at, evidence()).await;
    let exact = occurrence(db, prior_at, evidence()).await;
    let mut other = evidence();
    other["details"]["events"][0]["destination"] = json!("changed.example.org");
    let changed = occurrence(db, prior_at, other).await;
    let automatic = occurrence(db, prior_at, evidence()).await;
    let unknown = occurrence(db, prior_at, evidence()).await;
    occurrence(db, prior_at, evidence()).await;
    let mut unrelated = evidence();
    unrelated["details"]["events"][0]["host"] = json!("other.example.org");
    occurrence(db, prior_at, unrelated).await;
    svc.disposition(&actor, exact, "DELIVERY", None, Some("replaced"))
        .await
        .unwrap();
    svc.disposition(&actor, unknown, "UNKNOWN", None, None)
        .await
        .unwrap();
    svc.disposition(&actor, changed, "DELIVERY", None, None)
        .await
        .unwrap();
    let worker = Actor::Internal {
        id: Component::new("test").unwrap(),
    };
    grant(
        db,
        &Holder::Component(Component::new("test").unwrap()),
        "alert",
        "write",
        Effect::Allow,
    )
    .await;
    svc.disposition(&worker, automatic, "FALSE_POSITIVE", None, None)
        .await
        .unwrap();
    svc.index_activity(&indexer_actor()).await.unwrap();
    svc.disposition(
        &actor,
        exact,
        "FALSE_POSITIVE",
        None,
        Some("scheduled copy"),
    )
    .await
    .unwrap();
    let page = svc
        .activity_history(&actor, &[current, exact])
        .await
        .unwrap();
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].id, current);
    let history = &page[0];
    assert_eq!(history.exact.total, 4);
    assert_eq!(history.exact.analyst_fp, 1);
    assert_eq!(history.exact.analyst_tp, 0);
    assert_eq!(history.exact.automation_fp, 1);
    assert_eq!(history.exact.open, 1);
    assert_eq!(history.exact.unknown(), 1);
    assert_eq!(history.different.total, 1);
    assert_eq!(history.different.analyst_tp, 1);
    assert_eq!(history.exact.examples[0].id, exact);
    let detail = svc.activity_comparison(&actor, current).await.unwrap();
    let decision = &detail.exact.examples[0];
    let direct = svc.alert(&actor, exact).await.unwrap().summary;
    assert_eq!(decision.reviewer, direct.dispositioned_by);
    assert_eq!(decision.decided_at, direct.dispositioned_at);
    assert_eq!(decision.comment.as_ref().unwrap().comment, "scheduled copy");
    assert_eq!(detail.different.examples[0].id, changed);
    assert_eq!(detail.different.examples[0].changes, ["destination"]);
    assert_eq!(detail.exact.examples.len(), 4);
    assert_eq!(page[1].exact.total, 0);
}

#[tokio::test]
async fn pending_changes_cannot_masquerade_as_complete_history() {
    use ace_service::activity::history::Coverage;
    let test = TestDb::new().await;
    let db = test.db();
    let svc = service(db);
    let actor = admin(db).await;
    let at = db.now().await.unwrap();
    let current = occurrence(db, at, evidence()).await;
    let prior = occurrence(db, at - TimeDelta::days(1), evidence()).await;
    // Model the migration on existing alerts. It starts with an empty index.
    sqlx::query("DELETE FROM analysis.activity")
        .execute(db.pool())
        .await
        .unwrap();
    let read = || svc.activity_comparison(&actor, current);
    assert_eq!(read().await.unwrap().coverage, Coverage::Incomplete);
    svc.index_activity(&indexer_actor()).await.unwrap();
    assert_eq!(read().await.unwrap().exact.total, 1);
    assert_eq!(svc.index_activity(&indexer_actor()).await.unwrap(), 0);
    // Queue a refresh that would still count as exact.
    let mut changed = evidence();
    changed["details"]["events"][0]["host"] = json!("WORKER.example.org");
    sqlx::query("UPDATE analysis.roots SET origin = $2 WHERE id = $1")
        .bind(prior)
        .bind(&changed)
        .execute(db.pool())
        .await
        .unwrap();
    // The worker reads the previous committed generation. Hold the replacement
    // open until the worker tries to publish that obsolete fingerprint.
    let mut update = db.begin().await.unwrap();
    changed["details"]["events"][0]["account"] = json!("different");
    sqlx::query("UPDATE analysis.roots SET origin = $2 WHERE id = $1")
        .bind(prior)
        .bind(changed)
        .execute(update.conn())
        .await
        .unwrap();
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(update.conn())
        .await
        .unwrap();
    let release = async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database()
                AND $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(blocker)
            .fetch_one(db.pool())
            .await
            .unwrap();
            if blocked {
                break;
            }
        }
        update.commit().await.unwrap();
    };
    let indexer = indexer_actor();
    let (indexed, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(svc.index_activity(&indexer), release)
    })
    .await
    .expect("worker reached the blocked write");
    indexed.unwrap();
    let stale = read().await.unwrap();
    assert_eq!(stale.coverage, Coverage::Incomplete);
    assert_eq!(stale.exact.total, 0);
    svc.index_activity(&indexer_actor()).await.unwrap();
    let fresh = read().await.unwrap();
    assert_eq!(fresh.coverage, Coverage::Complete);
    assert_eq!(fresh.different.examples[0].changes, ["account"]);
    sqlx::query("DELETE FROM analysis.roots WHERE id = $1")
        .bind(prior)
        .execute(db.pool())
        .await
        .unwrap();
    let none = read().await.unwrap();
    assert_eq!(none.coverage, Coverage::Complete);
    assert_eq!((none.exact.total, none.different.total), (0, 0));
}

#[tokio::test]
async fn grants_and_comments_are_live_on_every_read() {
    let test = TestDb::new().await;
    let db = test.db();
    let svc = service(db);
    let actor = admin(db).await;
    let id = UserId(Uuid::new_v4());
    let reader = user(id);
    let at = db.now().await.unwrap();
    let current = occurrence(db, at, evidence()).await;
    let prior = occurrence(db, at - TimeDelta::days(1), evidence()).await;
    svc.disposition(&actor, prior, "FALSE_POSITIVE", None, Some("scheduled"))
        .await
        .unwrap();
    assert!(matches!(
        svc.index_activity(&reader).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    svc.index_activity(&indexer_actor()).await.unwrap();
    grant(db, &Holder::User(id), "alert", "read", Effect::Allow).await;
    let read = || svc.activity_comparison(&reader, current);
    svc.add_alert_comment(&actor, &[prior], "later discussion")
        .await
        .unwrap();
    let page = svc.activity_history(&reader, &[current]).await.unwrap();
    assert!(page[0].exact.examples[0].comment.is_none());
    let before = read().await.unwrap();
    let comment = before.exact.examples[0].comment.as_ref().unwrap();
    assert_eq!(comment.comment, "scheduled");
    let ai = service(db).with_ai(ace_service::ai::AiSurface::new(Arc::new(
        ace_service::ai::PgLimiter::new(db.clone()),
    )));
    let restricted = ai.activity_comparison(&reader, current).await.unwrap();
    assert_eq!(restricted.exact.total, 1);
    assert!(restricted.exact.examples[0].comment.is_none());
    svc.delete_alert_comment(&actor, prior, comment.id)
        .await
        .unwrap();
    assert!(read().await.unwrap().exact.examples[0].comment.is_none());
    grant(db, &Holder::User(id), "alert", "read", Effect::Deny).await;
    assert!(matches!(
        read().await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        svc.activity_history(&reader, &[current]).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
}

#[tokio::test]
async fn a_locked_history_does_not_lock_the_queue() {
    let test = TestDb::new().await;
    let db = test.db();
    let actor = admin(db).await;
    let svc = service(db);
    let id = an_alert(db).await;
    let mut lock = db.begin().await.unwrap();
    sqlx::raw_sql("LOCK TABLE analysis.activity IN ACCESS EXCLUSIVE MODE")
        .execute(lock.conn())
        .await
        .unwrap();
    let logs = LogCapture::this_thread();
    let other = Uuid::new_v4();
    assert!(matches!(
        svc.activity_history(&actor, &[id, other]).await,
        Err(ServiceError::Unavailable(_))
    ));
    assert!(
        logs.text()
            .lines()
            .any(|line| line.contains("activity history")
                && line.contains(&id.to_string())
                && line.contains(&other.to_string()))
    );
    logs.clear();
    assert!(matches!(
        svc.activity_comparison(&actor, id).await,
        Err(ServiceError::Unavailable(_))
    ));
    assert!(
        logs.text()
            .lines()
            .any(|line| line.contains("activity history") && line.contains(&id.to_string()))
    );
    let page = svc
        .alerts(&actor, &AlertQuery::default(), Some(1), None)
        .await
        .unwrap();
    assert_eq!(page.alerts[0].id, id);
    lock.rollback().await.unwrap();
}

#[tokio::test]
async fn failed_checks_are_independent_of_an_exact_match() {
    let test = TestDb::new().await;
    let db = test.db();
    let svc = service(db);
    let actor = admin(db).await;
    let at = db.now().await.unwrap();
    let id = occurrence(db, at, evidence()).await;
    let prior = occurrence(db, at - TimeDelta::days(1), evidence()).await;
    svc.index_activity(&indexer_actor()).await.unwrap();
    let observation = observable_id(db, id, "evil.example.com").await;
    sqlx::query("INSERT INTO analysis.results(root_id,observable_id,module,analysis_type,schema_version,details,error)
                  VALUES ($1,$2,'lookup','stub',1,'{}','lookup failed')")
        .bind(id).bind(observation).execute(db.pool()).await.unwrap();
    let history = svc.activity_comparison(&actor, id).await.unwrap();
    assert_eq!(history.exact.examples[0].id, prior);
    assert!(history.warnings.failed_check);
    assert!(history.warnings.analysis_incomplete);
    assert!(!history.exact.examples[0].warnings.failed_check);
}

#[tokio::test]
async fn stopping_a_busy_backfill_keeps_its_checkpoint_and_resumes() {
    use ace_service::activity::history::Coverage;
    let test = TestDb::new().await;
    let db = test.db();
    let svc = service(db);
    let actor = admin(db).await;
    let at = db.now().await.unwrap();
    let current = occurrence(db, at, evidence()).await;
    sqlx::query("INSERT INTO analysis.roots (id,analysis_mode,event_time_source,alerted_at,origin)
        SELECT gen_random_uuid(),'correlation','unset',$1::timestamptz - n * interval '1 hour', $2::jsonb
        FROM generate_series(1,100) n")
        .bind(at).bind(evidence()).execute(db.pool()).await.unwrap();
    sqlx::query("DELETE FROM analysis.activity")
        .execute(db.pool())
        .await
        .unwrap();
    let read = || svc.activity_comparison(&actor, current);
    let first = svc.index_activity(&indexer_actor()).await.unwrap();
    assert!((1..101).contains(&first));
    let partial = read().await.unwrap();
    assert_eq!(partial.coverage, Coverage::Incomplete);
    assert_eq!(partial.exact.total, first as i64 - 1);
    let mut lock = db.begin().await.unwrap();
    sqlx::raw_sql("LOCK TABLE analysis.activity_backfill IN ACCESS EXCLUSIVE MODE")
        .execute(lock.conn())
        .await
        .unwrap();
    let stop = CancellationToken::new();
    let busy = async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database()
                AND wait_event_type = 'Lock' AND query LIKE '%analysis.activity_backfill%')",
            )
            .fetch_one(db.pool())
            .await
            .unwrap();
            if blocked {
                break;
            }
        }
        stop.cancel();
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            ace_service::activity::run_worker(svc.clone(), stop.clone()),
            busy
        );
    })
    .await
    .expect("the worker stops while its batch is blocked");
    lock.rollback().await.unwrap();
    assert_eq!(read().await.unwrap(), partial);
    for _ in 0..101 {
        if svc.index_activity(&indexer_actor()).await.unwrap() == 0 {
            break;
        }
    }
    let done = read().await.unwrap();
    assert_eq!(done.coverage, Coverage::Complete);
    assert_eq!(done.exact.total, 100);
    assert_eq!(done.exact.examples.len(), 10);
}

#[tokio::test]
async fn refreshing_keeps_the_version_that_an_alert_first_used() {
    use ace_service::activity::history::Coverage;
    let test = TestDb::new().await;
    let db = test.db();
    let svc = service(db);
    let actor = admin(db).await;
    let at = db.now().await.unwrap();
    let current = occurrence(db, at, evidence()).await;
    let prior = occurrence(db, at - TimeDelta::days(1), evidence()).await;
    svc.index_activity(&indexer_actor()).await.unwrap();
    let read = || svc.activity_comparison(&actor, current);
    assert_eq!(read().await.unwrap().version, Some(1));
    sqlx::query("UPDATE analysis.activity SET version = 2 WHERE root_id = $1")
        .bind(prior)
        .execute(db.pool())
        .await
        .unwrap();
    assert_eq!(read().await.unwrap().exact.total, 0);
    let mut changed = evidence();
    changed["details"]["events"][0]["host"] = json!("WORKER.example.org");
    sqlx::query("UPDATE analysis.roots SET origin = $2 WHERE id = $1")
        .bind(prior)
        .bind(changed)
        .execute(db.pool())
        .await
        .unwrap();
    svc.index_activity(&indexer_actor()).await.unwrap();
    assert_eq!(read().await.unwrap().exact.total, 0);
    let unknown = svc.activity_comparison(&actor, prior).await.unwrap();
    assert_eq!(unknown.version, Some(2));
    assert!(matches!(unknown.coverage, Coverage::Insufficient(_)));
}

#[tokio::test]
async fn each_queue_page_matches_the_direct_read_and_omits_nonalerts() {
    let test = TestDb::new().await;
    let db = test.db();
    let actor = admin(db).await;
    let svc = service(db);
    let at = db.now().await.unwrap();
    let one = occurrence(db, at, evidence()).await;
    let two = occurrence(db, at - TimeDelta::days(1), evidence()).await;
    let three = occurrence(db, at - TimeDelta::days(2), evidence()).await;
    let nonalert = alert(db).await;
    svc.index_activity(&indexer_actor()).await.unwrap();
    let first = svc
        .alerts(&actor, &AlertQuery::default(), Some(2), None)
        .await
        .unwrap();
    let second = svc
        .alerts(
            &actor,
            &AlertQuery::default(),
            Some(2),
            Some(first.next.as_deref().unwrap()),
        )
        .await
        .unwrap();
    let mut seen = Vec::new();
    for page in [first, second] {
        let ids: Vec<_> = page.alerts.iter().map(|a| a.id).collect();
        for row in svc.activity_history(&actor, &ids).await.unwrap() {
            let direct = svc.activity_comparison(&actor, row.id).await.unwrap();
            assert_eq!(row.exact.total, direct.exact.total);
            assert_eq!(row.exact.examples.first(), direct.exact.examples.first());
            seen.push((row.id, row.exact.total));
        }
    }
    assert_eq!(seen, [(one, 2), (two, 1), (three, 0)]);
    let page = svc
        .activity_history(&actor, &[three, nonalert, three, one])
        .await
        .unwrap();
    assert_eq!(page.iter().map(|r| r.id).collect::<Vec<_>>(), [three, one]);
    assert!(matches!(
        svc.activity_comparison(&actor, nonalert).await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        svc.activity_history(
            &actor,
            &vec![one; ace_service::MAX_ALERTS_PAGE as usize + 1]
        )
        .await,
        Err(ServiceError::InvalidRequest(_))
    ));
}

#[tokio::test]
async fn oversized_inputs_cannot_block_other_alerts_or_become_matches() {
    use ace_service::activity::history::Coverage;
    let test = TestDb::new().await;
    let db = test.db();
    let svc = service(db);
    let actor = admin(db).await;
    let at = db.now().await.unwrap();
    let mut huge = evidence();
    huge["details"]["extra"] = json!("a".repeat(300_000));
    let large_input = occurrence(db, at, huge).await;
    let mut huge = evidence();
    huge["details"]["events"][0]["process"] = json!("x".repeat(10_000));
    let large_fields = occurrence(db, at, huge).await;
    let ordinary = occurrence(db, at, evidence()).await;
    svc.index_activity(&indexer_actor()).await.unwrap();
    let page = svc
        .activity_history(&actor, &[large_input, large_fields, ordinary])
        .await
        .unwrap();
    assert!(matches!(page[0].coverage, Coverage::Insufficient(_)));
    assert!(matches!(page[1].coverage, Coverage::Insufficient(_)));
    assert_eq!(page[2].coverage, Coverage::Complete);
}

#[tokio::test]
async fn unreadable_details_log_the_cause_without_the_input() {
    use ace_service::activity::history::Coverage;
    let test = TestDb::new().await;
    let db = test.db();
    let svc = service(db);
    let actor = admin(db).await;
    let at = db.now().await.unwrap();
    let ordinary = occurrence(db, at, evidence()).await;
    let nested = occurrence(db, at, evidence()).await;
    sqlx::query(
        "UPDATE analysis.roots SET origin = jsonb_build_object('details',
        (repeat('[', 140) || '\"private marker\"' || repeat(']', 140))::jsonb) WHERE id = $1",
    )
    .bind(nested)
    .execute(db.pool())
    .await
    .unwrap();
    let logs = LogCapture::this_thread();
    assert_eq!(svc.index_activity(&indexer_actor()).await.unwrap(), 2);
    let page = svc
        .activity_history(&actor, &[nested, ordinary])
        .await
        .unwrap();
    assert_eq!(
        page[0].coverage,
        Coverage::Insufficient("unreadable activity details".into())
    );
    assert_eq!(page[1].coverage, Coverage::Complete);
    let text = logs.text();
    assert!(text.lines().any(
        |line| line.contains(&nested.to_string()) && line.contains("recursion limit exceeded")
    ));
    assert!(!text.contains("private marker"));
}

#[tokio::test]
async fn registered_hunts_match_on_backfill_and_refresh() {
    use ace_service::activity::{Definition, Definitions, Field, history::Coverage};
    let test = TestDb::new().await;
    let db = test.db();
    let mut definitions = Definitions::default();
    definitions
        .register(Definition {
            rule: "other",
            version: 1,
            anchors: &[Field::Exact("host")],
            attributes: &[Field::AsciiLowercase("account")],
        })
        .unwrap();
    let svc = service(db).with_activity_definitions(Arc::new(definitions));
    let actor = admin(db).await;
    let at = db.now().await.unwrap();
    let mut input = evidence();
    input["details"]["hunt_metadata"]["uuid"] = json!("other");
    let current = occurrence(db, at, input.clone()).await;
    let prior = occurrence(db, at - TimeDelta::days(1), input.clone()).await;
    let mut unknown = input.clone();
    unknown["details"]["hunt_metadata"]["uuid"] = json!("unknown");
    let unregistered = occurrence(db, at, unknown).await;
    sqlx::query("DELETE FROM analysis.activity")
        .execute(db.pool())
        .await
        .unwrap();
    svc.index_activity(&indexer_actor()).await.unwrap();
    let page = svc
        .activity_history(&actor, &[current, unregistered])
        .await
        .unwrap();
    assert_eq!(page[0].exact.total, 1);
    assert_eq!(page[0].exact.examples[0].id, prior);
    assert!(matches!(page[1].coverage, Coverage::Insufficient(_)));
    input["details"]["events"][0]["account"] = json!("new");
    sqlx::query("UPDATE analysis.roots SET origin = $2 WHERE id = $1")
        .bind(prior)
        .bind(input)
        .execute(db.pool())
        .await
        .unwrap();
    svc.index_activity(&indexer_actor()).await.unwrap();
    let detail = svc.activity_comparison(&actor, current).await.unwrap();
    assert_eq!(detail.different.examples[0].changes, ["account"]);
}

#[tokio::test]
async fn worker_reports_each_failure_and_retries_the_pending_alert() {
    use ace_service::activity::history::Coverage;
    let test = TestDb::new().await;
    let db = test.db();
    let actor = admin(db).await;
    let current = occurrence(db, db.now().await.unwrap(), evidence()).await;
    let reader = service(db);
    // Exhaust only the worker's pool. The reader can still check coverage.
    let single = Db::connect(&test.config().clone().max_connections(1))
        .await
        .unwrap();
    let mut lock = db.begin().await.unwrap();
    sqlx::raw_sql("LOCK TABLE analysis.activity_backfill IN ACCESS EXCLUSIVE MODE")
        .execute(lock.conn())
        .await
        .unwrap();
    let stop = CancellationToken::new();
    let logs = LogCapture::this_thread();
    let reported = async |expected: &str| {
        let mut poll = tokio::time::interval(Duration::from_millis(20));
        loop {
            poll.tick().await;
            if let Some(line) = logs.text().lines().find(|line| line.contains(expected)) {
                assert!(line.contains("ERROR"), "{line}");
                break;
            }
        }
    };
    let check = async {
        reported("activity indexing failed").await;
        let held = single.pool().acquire().await.unwrap();
        lock.rollback().await.unwrap();
        reported("activity indexing timed out").await;
        let read = || reader.activity_comparison(&actor, current);
        assert_eq!(read().await.unwrap().coverage, Coverage::Incomplete);
        drop(held);
        let mut poll = tokio::time::interval(Duration::from_millis(50));
        while read().await.unwrap().coverage != Coverage::Complete {
            poll.tick().await;
        }
        stop.cancel();
    };
    // Allow multiple four-second attempts and five-second retry intervals.
    tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(
            ace_service::activity::run_worker(service(&single), stop.clone()),
            check
        );
    })
    .await
    .expect("the same worker reports both failures and finishes indexing");
}

#[tokio::test]
async fn a_failed_task_without_a_result_warns_on_the_prior_alone() {
    let test = TestDb::new().await;
    let db = test.db();
    let svc = service(db);
    let actor = admin(db).await;
    let at = db.now().await.unwrap();
    let current = occurrence(db, at, evidence()).await;
    let prior = occurrence(db, at - TimeDelta::days(1), evidence()).await;
    svc.index_activity(&indexer_actor()).await.unwrap();
    let observation = observable_id(db, prior, "evil.example.com").await;
    sqlx::query(
        "INSERT INTO queue.tasks (root_id,observable_id,module,state,attempts,error)
        VALUES ($1,$2,'crasher','failed',3,'lookup failed')",
    )
    .bind(prior)
    .bind(observation)
    .execute(db.pool())
    .await
    .unwrap();
    let page = svc.activity_history(&actor, &[current]).await.unwrap();
    let detail = svc.activity_comparison(&actor, current).await.unwrap();
    for row in [&page[0], &detail] {
        assert!(!row.warnings.failed_check);
        assert_eq!(row.exact.examples[0].id, prior);
        assert!(row.exact.examples[0].warnings.failed_check);
    }
}

#[tokio::test]
async fn repeated_keys_keep_each_window_and_exclude_simultaneous_alerts() {
    let test = TestDb::new().await;
    let db = test.db();
    let svc = service(db);
    let actor = admin(db).await;
    let at = db.now().await.unwrap();
    // Two accounts fire together every twenty minutes, for longer than a window.
    sqlx::query(
        "INSERT INTO analysis.roots (id,analysis_mode,event_time_source,alerted_at,origin)
        SELECT gen_random_uuid(),'correlation','unset',$1::timestamptz - n * interval '20 minutes',
               jsonb_set($2::jsonb,'{details,events,0,account}',to_jsonb(account::text))
        FROM generate_series(0,2400) n CROSS JOIN generate_series(1,2) account",
    )
    .bind(at)
    .bind(evidence())
    .execute(db.pool())
    .await
    .unwrap();
    for _ in 0..160 {
        if svc.index_activity(&indexer_actor()).await.unwrap() == 0 {
            break;
        }
    }
    sqlx::raw_sql("ANALYZE analysis.activity; ANALYZE analysis.roots")
        .execute(db.pool())
        .await
        .unwrap();
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM analysis.roots WHERE alerted_at IS NOT NULL ORDER BY alerted_at DESC, id LIMIT 200")
        .fetch_all(db.pool()).await.unwrap();
    let page = svc.activity_history(&actor, &ids).await.unwrap();
    assert_eq!(page.len(), 200);
    for row in &page {
        assert_eq!((row.exact.open, row.different.open), (2160, 2160));
        assert_eq!(
            row.exact.examples[0].alerted_at,
            row.end - TimeDelta::minutes(20)
        );
        assert_eq!(row.different.examples[0].changes, ["account"]);
    }
    for n in [0, 1, 199] {
        let mut direct = svc.activity_comparison(&actor, ids[n]).await.unwrap();
        direct.exact.examples.truncate(1);
        direct.different.examples.truncate(1);
        assert_eq!(page[n], direct);
    }
}

#[tokio::test]
async fn the_activity_budget_never_returns_partial_counts() {
    let test = TestDb::new().await;
    let db = test.db();
    let svc = service(db);
    let actor = admin(db).await;
    let at = db.now().await.unwrap();
    let current = occurrence(db, at, evidence()).await;
    for days in [1, 2] {
        occurrence(db, at - TimeDelta::days(days), evidence()).await;
    }
    svc.index_activity(&indexer_actor()).await.unwrap();
    let logs = LogCapture::this_thread();
    assert!(matches!(
        svc.activity_history_with_budget(&actor, &[current], 2)
            .await,
        Err(ServiceError::Unavailable(_))
    ));
    assert!(logs.text().contains("activity timeline exceeds"));
    let page = svc
        .activity_history_with_budget(&actor, &[current], 3)
        .await
        .unwrap();
    assert_eq!(page[0].exact.total, 2);
}
