use crate::common::*;

/// PLAN.md 7.12: a monitoring check needs `monitoring:report`, which only the scheduler's check
/// components hold, and the read of what the checks found and how the scheduled tasks ran needs
/// `monitoring:read`. A refusal reads and writes nothing. ace3's `test_emit_monitor_cache`: what a
/// check emitted is kept, here in a table, and its next run replaces it.
#[tokio::test]
async fn monitoring_needs_its_permissions_and_keeps_what_each_check_last_found() {
    use ace_service::{MONITORING_READ, MONITORING_REPORT, MonitorCheck};
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let (bucket, _cache) = bucket(db).await;
    let denied = |error: ServiceError, wanted: &ace_service::PermissionName| {
        assert!(
            matches!(&error, ServiceError::PermissionDenied { permission, .. } if permission == wanted),
            "{error}"
        );
    };

    // a person, even one who may read the monitoring page, runs no check; nor does a component that isn't one
    let reader = UserId(Uuid::from_u128(0x7A));
    grant(
        db,
        &Holder::User(reader),
        "monitoring",
        "read",
        Effect::Allow,
    )
    .await;
    for actor in [
        user(reader),
        component("scheduler:bucket_gc"),
        component("scheduler:nobody"),
    ] {
        for check in MonitorCheck::ALL {
            let error = service
                .report_monitor(&actor, check, &bucket, "test/1")
                .await
                .expect_err("refused");
            denied(error, &MONITORING_REPORT);
        }
    }
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM monitoring.records")
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(kept, 0, "a refused check writes nothing");

    // each check's own component runs it, and only it holds the grant (migration 0060)
    for check in MonitorCheck::ALL {
        let actor = component(&format!("scheduler:{}", check.task()));
        let report = service
            .report_monitor(&actor, check, &bucket, "test/1")
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", check.task()));
        assert_eq!(report.left_out, 0, "{}", check.task());
        denied(
            service
                .monitoring_state(&actor, None, 50)
                .await
                .expect_err("refused"),
            &MONITORING_READ,
        );
    }
    let holders: Vec<String> = sqlx::query_scalar(
        "SELECT component FROM service.permissions WHERE major = 'monitoring' AND minor = 'report'
         ORDER BY component",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads the grants");
    let mut expected: Vec<String> = MonitorCheck::ALL
        .iter()
        .map(|check| format!("scheduler:{}", check.task()))
        .collect();
    expected.sort();
    assert_eq!(holders, expected);

    // the read: refused without monitoring:read, and with it the records each check last emitted, by check
    denied(
        service
            .monitoring_state(&user(UserId(Uuid::from_u128(0x7B))), None, 50)
            .await
            .expect_err("refused"),
        &MONITORING_READ,
    );
    let state = service
        .monitoring_state(&user(reader), None, 50)
        .await
        .expect("reads");
    // an empty system: the node's cache, each configured pool, and an empty workload
    let checks = |state: &ace_service::MonitoringState| -> Vec<(String, String)> {
        let mut seen: Vec<(String, String)> = state
            .records
            .iter()
            .map(|r| (r.task.clone(), r.path.clone()))
            .collect();
        seen.dedup();
        seen
    };
    assert_eq!(
        checks(&state),
        [
            ("bucket_node_stats".to_owned(), "cas.node".to_owned()),
            ("monitor_bucket_pools".to_owned(), "cas.pool".to_owned()),
            (
                "monitor_workload".to_owned(),
                "workload.distributed".to_owned()
            ),
        ]
    );
    let pools: Vec<&str> = state
        .records
        .iter()
        .filter(|r| r.task == "monitor_bucket_pools")
        .filter_map(|r| r.identifier.as_deref())
        .collect();
    let configured: Vec<&str> = bucket.pools().map(|(name, _)| name).collect();
    assert_eq!(
        pools, configured,
        "a record for each configured pool, by name"
    );
    let workload = |state: &ace_service::MonitoringState| {
        state
            .records
            .iter()
            .find(|r| r.task == "monitor_workload")
            .expect("the workload's record")
            .value
            .clone()
    };
    assert_eq!(workload(&state), json!({"workload": []}));
    assert!(
        state.tasks.is_empty() && state.runs.is_empty(),
        "nothing is scheduled in this test"
    );

    // a check's next run replaces its records, and leaves the other checks' alone
    let before = state.records.len();
    sqlx::query(
        "INSERT INTO analysis.roots (id, analysis_mode, event_time_source, pass, completed_pass)
         VALUES ($1, 'correlation', 'unset', 1, 0)",
    )
    .bind(Uuid::new_v4())
    .execute(db.pool())
    .await
    .expect("a root being analyzed");
    service
        .report_monitor(
            &component("scheduler:monitor_workload"),
            MonitorCheck::Workload,
            &bucket,
            "test/1",
        )
        .await
        .expect("runs");
    let state = service
        .monitoring_state(&user(reader), None, 50)
        .await
        .expect("reads");
    assert_eq!(state.records.len(), before);
    assert_eq!(
        workload(&state),
        json!({"workload": [{"analysis_mode": "correlation", "count": 1}]})
    );

    // the runs: every task's or one's, newest first, as many as asked for
    for (task, outcome, error) in [
        ("bucket_gc", "succeeded", None),
        ("bucket_gc", "failed", Some("the bucket didn't answer")),
        ("nrd_refresh", "succeeded", None),
    ] {
        sqlx::query(
            "INSERT INTO scheduler.runs (task, scheduled_for, node, ended_at, outcome, error, summary)
             VALUES ($1, now(), 'host/1', now(), $2, $3, '{\"deleted\": 2}')",
        )
        .bind(task)
        .bind(outcome)
        .bind(error)
        .execute(db.pool())
        .await
        .expect("a run");
    }
    sqlx::query(
        "INSERT INTO scheduler.tasks (name, schedule, due_at) VALUES ('bucket_gc', '0 * * * *', now() + interval '1 hour')",
    )
    .execute(db.pool())
    .await
    .expect("a task");
    let state = service
        .monitoring_state(&user(reader), None, 50)
        .await
        .expect("reads");
    let runs: Vec<(&str, Option<&str>)> = state
        .runs
        .iter()
        .map(|r| (r.task.as_str(), r.outcome.as_deref()))
        .collect();
    assert_eq!(
        runs,
        [
            ("nrd_refresh", Some("succeeded")),
            ("bucket_gc", Some("failed")),
            ("bucket_gc", Some("succeeded"))
        ]
    );
    assert_eq!(
        state.runs[1].error.as_deref(),
        Some("the bucket didn't answer")
    );
    assert_eq!(state.runs[1].summary, Some(json!({"deleted": 2})));
    let task = &state.tasks[0];
    assert_eq!(
        (
            task.name.as_str(),
            task.last_outcome.as_deref(),
            task.failures_since_success,
            task.running,
            task.overdue_seconds
        ),
        ("bucket_gc", Some("failed"), 1, false, 0)
    );
    let one = service
        .monitoring_state(&user(reader), Some("bucket_gc"), 1)
        .await
        .expect("reads");
    assert_eq!(one.runs.len(), 1);
    assert_eq!(
        (one.runs[0].task.as_str(), one.runs[0].outcome.as_deref()),
        ("bucket_gc", Some("failed"))
    );
    // a count outside what a read takes is brought inside it
    let many = service
        .monitoring_state(&user(reader), None, i64::MAX)
        .await
        .expect("reads");
    assert_eq!(many.runs.len(), 3);
    let none = service
        .monitoring_state(&user(reader), Some("no_such_task"), 0)
        .await
        .expect("reads");
    assert!(none.runs.is_empty());

    // Live-fragment read enforces monitoring:read and omits stored monitor records.
    denied(
        service
            .monitoring_tasks_state(&user(UserId(Uuid::from_u128(0x7B))), None, 50)
            .await
            .expect_err("refuses without monitoring:read"),
        &MONITORING_READ,
    );
    assert!(!one.records.is_empty());
    let tasks_only = service
        .monitoring_tasks_state(&user(reader), Some("bucket_gc"), 1)
        .await
        .expect("reads tasks and runs without records");
    assert_eq!(tasks_only.tasks, one.tasks);
    assert_eq!(tasks_only.runs, one.runs);
    assert!(tasks_only.records.is_empty());
}

/// Issue #77: `trigger_scheduled_task` enforces `monitoring:write`, validates the task name,
/// rejects unknown or running tasks, is idempotent when already due (writing no duplicate audit
/// row), and records an audit row when moving a future task's `due_at` to `now()`.
#[tokio::test]
async fn trigger_scheduled_task_checks_permission_state_and_audit() {
    use ace_service::{MONITORING_READ, MONITORING_WRITE};

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let reader = UserId(Uuid::from_u128(0x7C));
    let operator = UserId(Uuid::from_u128(0x7D));
    grant(
        db,
        &Holder::User(reader),
        "monitoring",
        "read",
        Effect::Allow,
    )
    .await;
    grant(
        db,
        &Holder::User(operator),
        "monitoring",
        "write",
        Effect::Allow,
    )
    .await;

    let future = |now: chrono::DateTime<chrono::Utc>| Some(now + chrono::TimeDelta::minutes(30));
    ace_core::scheduler::ensure(db, "nrd_refresh", "*/30 * * * *", &future)
        .await
        .expect("ensures");
    let before = ace_core::scheduler::due_at(db, "nrd_refresh")
        .await
        .expect("due_at")
        .expect("row");
    let audit_before = audit_rows(db).await.len();

    // monitoring:read alone is refused before inspecting anything and writes no audit row.
    assert_eq!(
        denied(
            service
                .trigger_scheduled_task(&user(reader), "nrd_refresh")
                .await
        ),
        MONITORING_WRITE.to_string(),
    );
    assert_eq!(
        ace_core::scheduler::due_at(db, "nrd_refresh")
            .await
            .expect("due_at"),
        Some(before)
    );
    assert_eq!(audit_rows(db).await.len(), audit_before);
    // Ensure reader can still read monitoring_state with MONITORING_READ.
    assert_eq!(
        service
            .monitoring_state(&user(reader), None, 10)
            .await
            .expect("reads")
            .tasks
            .len(),
        1
    );
    let _ = MONITORING_READ;

    // Invalid names are rejected with InvalidRequest.
    for bad in ["", "Bad_Name", "../etc", &"a".repeat(65)] {
        assert!(
            matches!(
                service.trigger_scheduled_task(&user(operator), bad).await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{bad:?}"
        );
    }

    // Unknown task returns NotFound.
    assert!(matches!(
        service
            .trigger_scheduled_task(&user(operator), "no_such_task")
            .await,
        Err(ServiceError::NotFound(_))
    ));

    // Triggering a future task moves due_at to now() and records one audit row.
    let first = service
        .trigger_scheduled_task(&user(operator), "nrd_refresh")
        .await
        .expect("triggers");
    assert_eq!(first.task, "nrd_refresh");
    assert!(!first.already_due);
    assert!(first.due_at < before);
    assert_eq!(audit_rows(db).await.len(), audit_before + 1);

    // Repeating while already due is idempotent and writes no second audit row.
    let second = service
        .trigger_scheduled_task(&user(operator), "nrd_refresh")
        .await
        .expect("idempotent");
    assert!(second.already_due);
    assert_eq!(second.due_at, first.due_at);
    assert_eq!(audit_rows(db).await.len(), audit_before + 1);

    // Once claimed and actively running, triggering returns Conflict and leaves due_at alone.
    let claimed = ace_core::scheduler::claim(
        db,
        "nrd_refresh",
        "node/1",
        Duration::from_secs(300),
        &future,
    )
    .await
    .expect("claim")
    .expect("claimed");
    assert!(matches!(
        service
            .trigger_scheduled_task(&user(operator), "nrd_refresh")
            .await,
        Err(ServiceError::Conflict(_))
    ));
    assert_eq!(
        ace_core::scheduler::due_at(db, "nrd_refresh")
            .await
            .expect("due_at"),
        Some(claimed.next_due)
    );
    assert_eq!(audit_rows(db).await.len(), audit_before + 1);
}

/// Issue #79: `cache_summary`, `cache_entries`, and `invalidate_cache` enforce `cache:read` and
/// `cache:write`, validate inputs and cursors, audit every non-empty invalidation batch (and no
/// no-op), and batch module invalidations across >1000 rows without unbounded single-transaction
/// updates.
#[tokio::test]
async fn cache_inspection_and_invalidation_checks_permissions_batching_and_audit() {
    use ace_service::{CACHE_READ, CACHE_WRITE, CacheEntriesQuery, CacheInvalidation};

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let nobody = UserId(Uuid::from_u128(0x7E01));
    let reader = UserId(Uuid::from_u128(0x7E02));
    let writer = UserId(Uuid::from_u128(0x7E03));
    let admin_actor = admin(db).await;

    grant(db, &Holder::User(reader), "cache", "read", Effect::Allow).await;
    grant(db, &Holder::User(writer), "cache", "read", Effect::Allow).await;
    grant(db, &Holder::User(writer), "cache", "write", Effect::Allow).await;
    let _ = admin_actor;

    let res = ace_results::ResultEnvelope::new(ace_results::types::rdap::RdapAnalysis::default())
        .with_summary("cached")
        .to_raw()
        .expect("raw");
    let keep_one = |key_byte: u8, module: &'static str, kind: &'static str, val: &'static str| {
        let res = res.clone();
        async move {
            let mut tx = db.begin().await.expect("begin");
            let id = ace_core::cache::keep(
                &mut tx,
                &ace_core::cache::Keep {
                    key: [key_byte; 32],
                    module,
                    observable_type: kind,
                    observable_value: val,
                    result: &res,
                    file_paths: Vec::new(),
                    ttl: Duration::from_secs(3600),
                },
            )
            .await
            .expect("keep");
            tx.commit().await.expect("commit");
            id
        }
    };

    let e1 = keep_one(1, "rdap_analyzer", "fqdn", "one.example").await;
    let _e2 = keep_one(2, "nrd_analyzer", "fqdn", "one.example").await;
    let _e3 = keep_one(3, "rdap_analyzer", "fqdn", "two.example").await;

    // Permission refusals: nobody can't read; reader can read but can't invalidate.
    assert_eq!(
        denied(service.cache_summary(&user(nobody)).await),
        CACHE_READ.to_string(),
    );
    assert_eq!(
        denied(
            service
                .cache_entries(&user(nobody), &CacheEntriesQuery::default())
                .await
        ),
        CACHE_READ.to_string(),
    );
    let audit_before = audit_rows(db).await.len();
    assert_eq!(
        denied(
            service
                .invalidate_cache(&user(reader), &CacheInvalidation::Entry { id: e1 })
                .await
        ),
        CACHE_WRITE.to_string(),
    );
    assert_eq!(audit_rows(db).await.len(), audit_before);

    // Reader can inspect summary and keyset-paged entries.
    let summary = service.cache_summary(&user(reader)).await.expect("summary");
    assert_eq!(summary.total_active_entries, 3);
    assert_eq!(summary.modules.len(), 2);

    let p1 = service
        .cache_entries(
            &user(reader),
            &CacheEntriesQuery {
                limit: 2,
                ..Default::default()
            },
        )
        .await
        .expect("page1");
    assert_eq!(p1.entries.len(), 2);
    let cursor = p1.next_cursor.expect("cursor");
    let p2 = service
        .cache_entries(
            &user(reader),
            &CacheEntriesQuery {
                after: Some(cursor),
                limit: 2,
                ..Default::default()
            },
        )
        .await
        .expect("page2");
    assert_eq!(p2.entries.len(), 1);
    assert_eq!(p2.next_cursor, None);

    // Bad cursor and invalid scope return InvalidRequest.
    assert!(matches!(
        service
            .cache_entries(
                &user(reader),
                &CacheEntriesQuery {
                    after: Some("not-a-cursor".to_owned()),
                    ..Default::default()
                },
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        service
            .invalidate_cache(&user(writer), &CacheInvalidation::Entry { id: 0 })
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        service
            .invalidate_cache(
                &user(writer),
                &CacheInvalidation::Module {
                    module: "bad module!".to_owned()
                }
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));

    // Invalidate by entry -> 1 invalidated, 1 audit row, cache::find misses.
    let r1 = service
        .invalidate_cache(&user(writer), &CacheInvalidation::Entry { id: e1 })
        .await
        .expect("invalidate entry");
    assert_eq!(r1.invalidated, 1);
    assert!(!r1.has_more);
    assert_eq!(audit_rows(db).await.len(), audit_before + 1);
    {
        let mut tx = db.begin().await.expect("begin");
        assert!(
            ace_core::cache::find(&mut tx, &[1; 32])
                .await
                .expect("find")
                .is_none()
        );
    }

    // Repeating is a no-op and writes no audit row.
    let noop = service
        .invalidate_cache(&user(writer), &CacheInvalidation::Entry { id: e1 })
        .await
        .expect("noop");
    assert_eq!(noop.invalidated, 0);
    assert_eq!(audit_rows(db).await.len(), audit_before + 1);

    // Invalidate by observable across modules expires _e2 (nrd_analyzer on one.example).
    let r2 = service
        .invalidate_cache(
            &user(writer),
            &CacheInvalidation::Observable {
                observable_type: "fqdn".to_owned(),
                observable_value: "one.example".to_owned(),
            },
        )
        .await
        .expect("invalidate obs");
    assert_eq!(r2.invalidated, 1);
    assert_eq!(audit_rows(db).await.len(), audit_before + 2);

    // Batched module invalidation across >1000 rows (1005 rows -> 2 batches, 2 audit rows).
    sqlx::query(
        "INSERT INTO cache.results
             (key, module, observable_type, observable_value, envelope, expires_at)
         SELECT
             decode(lpad(to_hex(g), 64, '0'), 'hex'),
             'bulk_module',
             'fqdn',
             'host-' || g || '.example',
             '{\"analysis_type\":\"rdap\",\"schema_version\":1,\"details\":{}}'::jsonb,
             now() + interval '1 hour'
         FROM generate_series(1, 1005) AS g",
    )
    .execute(db.pool())
    .await
    .expect("bulk insert");

    let audits_before_bulk = audit_rows(db).await.len();
    let bulk = service
        .invalidate_cache(
            &user(writer),
            &CacheInvalidation::Module {
                module: "bulk_module".to_owned(),
            },
        )
        .await
        .expect("bulk invalidate");
    assert_eq!(bulk.invalidated, 1005);
    assert!(!bulk.has_more);
    assert_eq!(
        audit_rows(db).await.len(),
        audits_before_bulk + 2,
        "1005 rows expired in 2 bounded batches of <=1000, recording one audit row per batch"
    );
    let remaining_bulk = service
        .cache_entries(
            &user(reader),
            &CacheEntriesQuery {
                module: Some("bulk_module".to_owned()),
                ..Default::default()
            },
        )
        .await
        .expect("remaining");
    assert!(remaining_bulk.entries.is_empty());
}

/// Rework tests for R1-3, R1-5, R1-10, R1-11, R1-19: malformed cursors, >8 KiB URL invalidation,
/// NUL-byte validation, validation refusals across scopes, audit truncation & payloads, INFO log on
/// invalidation, and ERROR log with identifiers on mid-batch failure.
#[tokio::test]
async fn cache_validation_audit_payloads_long_urls_and_failure_logging() {
    use ace_service::{CacheEntriesQuery, CacheInvalidation, MAX_CACHE_VALUE_BYTES};

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let reader = UserId(Uuid::from_u128(0x7E12));
    let writer = UserId(Uuid::from_u128(0x7E13));
    grant(db, &Holder::User(reader), "cache", "read", Effect::Allow).await;
    grant(db, &Holder::User(writer), "cache", "read", Effect::Allow).await;
    grant(db, &Holder::User(writer), "cache", "write", Effect::Allow).await;

    // R1-3: malformed cursor rejections exercised through Service::cache_entries.
    let overflow_cursor = format!("{}.1", i64::MAX);
    for bad in [
        "123.0",
        "123.-5",
        "abc.1",
        "123.abc",
        overflow_cursor.as_str(),
    ] {
        assert!(
            matches!(
                service
                    .cache_entries(
                        &user(reader),
                        &CacheEntriesQuery {
                            after: Some(bad.to_owned()),
                            ..Default::default()
                        },
                    )
                    .await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "expected InvalidRequest for cursor {bad:?}"
        );
    }

    // R1-11 + R1-19: cache_entries rejects bad observable_type, >MAX_CACHE_VALUE_BYTES, and NUL.
    assert!(matches!(
        service
            .cache_entries(
                &user(reader),
                &CacheEntriesQuery {
                    observable_type: Some("bad type!".to_owned()),
                    ..Default::default()
                },
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        service
            .cache_entries(
                &user(reader),
                &CacheEntriesQuery {
                    observable_value: Some("a".repeat(MAX_CACHE_VALUE_BYTES + 1)),
                    ..Default::default()
                },
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        service
            .cache_entries(
                &user(reader),
                &CacheEntriesQuery {
                    observable_value: Some("a\0b".to_owned()),
                    ..Default::default()
                },
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));

    // R1-11 + R1-19: ModuleObservable and Observable reject invalid module/type, empty, and NUL.
    for bad_scope in [
        CacheInvalidation::ModuleObservable {
            module: "bad mod!".to_owned(),
            observable_type: "fqdn".to_owned(),
            observable_value: "a.example".to_owned(),
        },
        CacheInvalidation::ModuleObservable {
            module: "rdap_analyzer".to_owned(),
            observable_type: "bad type!".to_owned(),
            observable_value: "a.example".to_owned(),
        },
        CacheInvalidation::ModuleObservable {
            module: "rdap_analyzer".to_owned(),
            observable_type: "fqdn".to_owned(),
            observable_value: String::new(),
        },
        CacheInvalidation::ModuleObservable {
            module: "rdap_analyzer".to_owned(),
            observable_type: "fqdn".to_owned(),
            observable_value: "a\0b".to_owned(),
        },
        CacheInvalidation::Observable {
            observable_type: "bad type!".to_owned(),
            observable_value: "a.example".to_owned(),
        },
        CacheInvalidation::Observable {
            observable_type: "fqdn".to_owned(),
            observable_value: String::new(),
        },
        CacheInvalidation::Observable {
            observable_type: "fqdn".to_owned(),
            observable_value: "a\0b".to_owned(),
        },
    ] {
        assert!(
            matches!(
                service.invalidate_cache(&user(writer), &bad_scope).await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "expected InvalidRequest for {bad_scope:?}"
        );
    }

    // R1-10 + R1-19: >8 KiB URL invalidates cleanly under both ModuleObservable and Observable,
    // truncates the audited observable_value to 1024 chars, records scope payloads, and logs INFO.
    let long_url = format!(
        "https://long.example/{}",
        "x".repeat(MAX_CACHE_VALUE_BYTES + 200)
    );
    let res = ace_results::ResultEnvelope::new(ace_results::types::rdap::RdapAnalysis::default())
        .with_summary("cached")
        .to_raw()
        .expect("raw");
    for (byte, module) in [(0x81u8, "nrd_analyzer"), (0x82u8, "phishkit_analyzer")] {
        let mut tx = db.begin().await.expect("begin");
        ace_core::cache::keep(
            &mut tx,
            &ace_core::cache::Keep {
                key: [byte; 32],
                module,
                observable_type: "url",
                observable_value: &long_url,
                result: &res,
                file_paths: Vec::new(),
                ttl: Duration::from_secs(3600),
            },
        )
        .await
        .expect("keep");
        tx.commit().await.expect("commit");
    }

    let captured = LogCapture::this_thread();
    let r_mod_obs = service
        .invalidate_cache(
            &user(writer),
            &CacheInvalidation::ModuleObservable {
                module: "nrd_analyzer".to_owned(),
                observable_type: "url".to_owned(),
                observable_value: long_url.clone(),
            },
        )
        .await
        .expect("invalidate >8 KiB url by module_observable");
    assert_eq!(r_mod_obs.invalidated, 1);
    let audit_mod_obs = last_audit(db).await;
    let before = audit_mod_obs.before.expect("before json");
    assert_eq!(before["scope"], "module_observable");
    assert_eq!(before["module"], "nrd_analyzer");
    assert_eq!(before["observable_type"], "url");
    assert_eq!(before["invalidated"], 1);
    let audited_val = before["observable_value"].as_str().expect("audited value");
    assert_eq!(audited_val.chars().count(), 1024);
    assert!(long_url.starts_with(audited_val));

    let r_obs = service
        .invalidate_cache(
            &user(writer),
            &CacheInvalidation::Observable {
                observable_type: "url".to_owned(),
                observable_value: long_url.clone(),
            },
        )
        .await
        .expect("invalidate >8 KiB url by observable");
    assert_eq!(r_obs.invalidated, 1);
    let audit_obs = last_audit(db).await;
    let before_obs = audit_obs.before.expect("before json");
    assert_eq!(before_obs["scope"], "observable");
    assert_eq!(before_obs["observable_type"], "url");
    assert_eq!(
        before_obs["observable_value"]
            .as_str()
            .expect("audited value")
            .chars()
            .count(),
        1024
    );

    let info_logs = captured.text();
    assert!(
        info_logs.lines().any(
            |line| line.contains("INFO") && line.contains("invalidated analysis cache entries")
        ),
        "expected INFO log for invalidation, got: {info_logs}"
    );

    // Verify Module audit payload too.
    {
        let mut tx = db.begin().await.expect("begin");
        ace_core::cache::keep(
            &mut tx,
            &ace_core::cache::Keep {
                key: [0x83; 32],
                module: "audit_mod",
                observable_type: "fqdn",
                observable_value: "audit.example",
                result: &res,
                file_paths: Vec::new(),
                ttl: Duration::from_secs(3600),
            },
        )
        .await
        .expect("keep");
        tx.commit().await.expect("commit");
    }
    let r_mod = service
        .invalidate_cache(
            &user(writer),
            &CacheInvalidation::Module {
                module: "audit_mod".to_owned(),
            },
        )
        .await
        .expect("invalidate module");
    assert_eq!(r_mod.invalidated, 1);
    let audit_mod = last_audit(db).await;
    let before_mod = audit_mod.before.expect("before json");
    assert_eq!(before_mod["scope"], "module");
    assert_eq!(before_mod["module"], "audit_mod");
    assert_eq!(before_mod["invalidated"], 1);

    // R1-5: mid-batch invalidation failure logs ERROR with actor, scope, target, batch, and
    // already-committed invalidated count.
    sqlx::query(
        "INSERT INTO cache.results
             (key, module, observable_type, observable_value, envelope, expires_at)
         SELECT
             decode(lpad(to_hex(g + 10000), 64, '0'), 'hex'),
             'failing_bulk_mod',
             'fqdn',
             'fail-' || g || '.example',
             '{\"analysis_type\":\"rdap\",\"schema_version\":1,\"details\":{}}'::jsonb,
             now() + interval '1 hour'
         FROM generate_series(1, 1005) AS g",
    )
    .execute(db.pool())
    .await
    .expect("seed failing bulk");

    // Fail the second batch's audit write after the first 1,000-row batch commits.
    sqlx::raw_sql(
        "CREATE FUNCTION service.fail_second_cache_audit() RETURNS trigger AS $$
         BEGIN
             IF NEW.action = 'invalidate_cache' AND NEW.target_id = 'module/failing_bulk_mod'
                AND (SELECT count(*) FROM service.audit
                     WHERE action = 'invalidate_cache' AND target_id = 'module/failing_bulk_mod') >= 1
             THEN
                 RAISE EXCEPTION 'simulated mid-batch failure';
             END IF;
             RETURN NEW;
         END;
         $$ LANGUAGE plpgsql;
         CREATE TRIGGER fail_second_cache_audit_trg
             BEFORE INSERT ON service.audit
             FOR EACH ROW EXECUTE FUNCTION service.fail_second_cache_audit();",
    )
    .execute(db.pool())
    .await
    .expect("create trigger");

    // R2-7: prime the in-memory summary cache before the mid-batch failure so we verify the
    // committed first batch invalidates the cached count even when the second batch fails.
    let summary_before_failure = service
        .cache_summary(&user(reader))
        .await
        .expect("summary before failure");
    assert_eq!(summary_before_failure.total_active_entries, 1005);

    let err_capture = LogCapture::this_thread();
    let err = service
        .invalidate_cache(
            &user(writer),
            &CacheInvalidation::Module {
                module: "failing_bulk_mod".to_owned(),
            },
        )
        .await
        .expect_err("second batch must fail");
    assert!(matches!(err, ServiceError::Orchestrator(_)), "{err:?}");
    let err_logs = err_capture.text();
    assert!(
        err_logs.lines().any(|line| {
            line.contains("ERROR")
                && line.contains("analysis cache invalidation failed")
                && line.contains("scope=\"module\"")
                && line.contains("target=module/failing_bulk_mod")
                && line.contains("batch=1")
                && line.contains("invalidated=1000")
        }),
        "expected structured ERROR log on mid-batch failure, got: {err_logs}"
    );
    let summary_after_failure = service
        .cache_summary(&user(reader))
        .await
        .expect("summary after failure");
    assert_eq!(
        summary_after_failure.total_active_entries,
        summary_before_failure.total_active_entries - 1000
    );
}

/// R1-7: `cache_summary` caches in memory within its TTL (still requiring `cache:read`), clears on
/// `invalidate_cache`, and `cache_module_active_stats` reads one module without scanning others.
#[tokio::test]
async fn cache_summary_caches_and_module_active_stats_checks_permission() {
    use ace_service::{CACHE_READ, CacheInvalidation};

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let nobody = UserId(Uuid::from_u128(0x7E21));
    let reader = UserId(Uuid::from_u128(0x7E22));
    let writer = UserId(Uuid::from_u128(0x7E23));
    grant(db, &Holder::User(reader), "cache", "read", Effect::Allow).await;
    grant(db, &Holder::User(writer), "cache", "read", Effect::Allow).await;
    grant(db, &Holder::User(writer), "cache", "write", Effect::Allow).await;

    let res = ace_results::ResultEnvelope::new(ace_results::types::rdap::RdapAnalysis::default())
        .with_summary("cached")
        .to_raw()
        .expect("raw");
    let keep = |byte: u8, module: &'static str, value: &'static str| {
        let res = res.clone();
        async move {
            let mut tx = db.begin().await.expect("begin");
            let id = ace_core::cache::keep(
                &mut tx,
                &ace_core::cache::Keep {
                    key: [byte; 32],
                    module,
                    observable_type: "fqdn",
                    observable_value: value,
                    result: &res,
                    file_paths: Vec::new(),
                    ttl: Duration::from_secs(3600),
                },
            )
            .await
            .expect("keep");
            tx.commit().await.expect("commit");
            id
        }
    };

    let _id1 = keep(0x91, "rdap_analyzer", "one.example").await;
    let first = service.cache_summary(&user(reader)).await.expect("first");
    assert_eq!(first.total_active_entries, 1);

    // Direct insert does not bypass the short-TTL cache, and unauthorized callers are still refused.
    let _id2 = keep(0x92, "rdap_analyzer", "two.example").await;
    assert_eq!(
        denied(service.cache_summary(&user(nobody)).await),
        CACHE_READ.to_string()
    );
    let cached = service.cache_summary(&user(reader)).await.expect("cached");
    assert_eq!(cached.total_active_entries, 1);

    // Single-module active stats always reads Postgres directly via the module index and checks
    // permission and module name syntax.
    assert_eq!(
        denied(
            service
                .cache_module_active_stats(&user(nobody), "rdap_analyzer")
                .await
        ),
        CACHE_READ.to_string()
    );
    assert!(matches!(
        service
            .cache_module_active_stats(&user(reader), "bad mod!")
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let mod_stats = service
        .cache_module_active_stats(&user(reader), "rdap_analyzer")
        .await
        .expect("mod stats");
    assert_eq!(mod_stats.active_entries, 2);
    assert!(mod_stats.active_bytes > 0);

    // Invalidation clears the in-memory summary cache so the next read sees fresh counts (0 left,
    // distinguishing a real refresh from the stale cached 1; R2-7).
    let inv = service
        .invalidate_cache(
            &user(writer),
            &CacheInvalidation::Module {
                module: "rdap_analyzer".to_owned(),
            },
        )
        .await
        .expect("invalidate");
    assert_eq!(inv.invalidated, 2);
    let refreshed = service
        .cache_summary(&user(reader))
        .await
        .expect("refreshed");
    assert_eq!(refreshed.total_active_entries, 0);
}

/// R2-4 & R2-9: Postgres query cancellation (57014) maps `cache_summary` and
/// `cache_module_active_stats` to `ServiceError::Unavailable` with structured `WARN` logs naming
/// `actor` (and `module` for per-module stats), and maps `cache_entries` to
/// `ServiceError::InvalidRequest`.
#[tokio::test]
async fn cache_reads_map_query_cancellation_to_unavailable_or_invalid_request_and_log_warn() {
    use ace_service::CacheEntriesQuery;

    async fn cancel_blocked_cache_query(pool: &sqlx::PgPool, lock_pid: i32) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let pid: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity
                 WHERE datname = current_database()
                   AND pid <> pg_backend_pid()
                   AND pid <> $1
                   AND wait_event_type = 'Lock'
                   AND query LIKE '%cache.results%'
                 LIMIT 1",
            )
            .bind(lock_pid)
            .fetch_optional(pool)
            .await
            .expect("query pg_stat_activity");
            if let Some(pid) = pid {
                let cancelled: bool = sqlx::query_scalar("SELECT pg_cancel_backend($1)")
                    .bind(pid)
                    .fetch_one(pool)
                    .await
                    .expect("pg_cancel_backend");
                assert!(cancelled, "pg_cancel_backend({pid}) returned false");
                return;
            }
            // hang guard: the concurrent query blocks on the table lock immediately; this only
            // stops a missing query from hanging the test
            assert!(
                std::time::Instant::now() < deadline,
                "blocked cache.results query never appeared in pg_stat_activity"
            );
            tokio::task::yield_now().await;
        }
    }

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let reader = UserId(Uuid::from_u128(0x7E29));
    grant(db, &Holder::User(reader), "cache", "read", Effect::Allow).await;
    let actor = user(reader);

    let mut lock_tx = db.begin().await.expect("begin lock tx");
    let lock_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(lock_tx.conn())
        .await
        .expect("lock pid");
    sqlx::query("LOCK TABLE cache.results IN ACCESS EXCLUSIVE MODE")
        .execute(lock_tx.conn())
        .await
        .expect("lock cache.results");

    let summary_logs = LogCapture::this_thread();
    let (summary_res, ()) = tokio::join!(
        service.cache_summary(&actor),
        cancel_blocked_cache_query(db.pool(), lock_pid),
    );
    match summary_res {
        Err(ServiceError::Unavailable(msg)) => {
            assert!(msg.contains("analysis cache summary"), "{msg}");
        }
        other => panic!("expected ServiceError::Unavailable for cache_summary, got {other:?}"),
    }
    let summary_log_text = summary_logs.text();
    assert!(
        summary_log_text.lines().any(|line| {
            line.contains("WARN")
                && line.contains("reading the analysis cache summary timed out after")
                && line.contains(&format!("actor={actor}"))
        }),
        "expected WARN log with actor for cache_summary timeout, got:\n{summary_log_text}"
    );

    let mod_logs = LogCapture::this_thread();
    let (mod_res, ()) = tokio::join!(
        service.cache_module_active_stats(&actor, "rdap_analyzer"),
        cancel_blocked_cache_query(db.pool(), lock_pid),
    );
    match mod_res {
        Err(ServiceError::Unavailable(msg)) => {
            assert!(
                msg.contains("active analysis cache stats") && msg.contains("rdap_analyzer"),
                "{msg}"
            );
        }
        other => {
            panic!(
                "expected ServiceError::Unavailable for cache_module_active_stats, got {other:?}"
            )
        }
    }
    let mod_log_text = mod_logs.text();
    assert!(
        mod_log_text.lines().any(|line| {
            line.contains("WARN")
                && line.contains("reading active analysis cache stats timed out after")
                && line.contains(&format!("actor={actor}"))
                && line.contains("module=\"rdap_analyzer\"")
        }),
        "expected WARN log with actor and module for cache_module_active_stats timeout, got:\n{mod_log_text}"
    );

    let entries_query = CacheEntriesQuery::default();
    let (entries_res, ()) = tokio::join!(
        service.cache_entries(&actor, &entries_query),
        cancel_blocked_cache_query(db.pool(), lock_pid),
    );
    match entries_res {
        Err(ServiceError::InvalidRequest(msg)) => {
            assert!(msg.contains("narrow its filters"), "{msg}");
        }
        other => panic!("expected ServiceError::InvalidRequest for cache_entries, got {other:?}"),
    }

    drop(lock_tx);
}

/// R1-9: `alert_result_cache_target` fetches one result's `(module, observable_type, observable_value)`
/// under `alert:read`, rejecting non-alert roots, missing results, and unpermitted actors.
#[tokio::test]
async fn alert_result_cache_target_checks_alert_read_and_non_alert_roots() {
    use ace_service::ALERT_READ;

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let pool = db.pool();
    let service = service(db);
    let nobody = UserId(Uuid::from_u128(0x7E31));
    let reader = UserId(Uuid::from_u128(0x7E32));
    grant(db, &Holder::User(reader), "alert", "read", Effect::Allow).await;

    let alert_id = Uuid::from_u128(0x7E40);
    let non_alert_id = Uuid::from_u128(0x7E41);
    sqlx::query(
        "INSERT INTO analysis.roots (id, analysis_mode, description, alerted_at, event_time, event_time_source)
         VALUES ($1, 'correlation', 'Alert root', now(), now(), 'now'),
                ($2, 'analysis', 'Non-alert root', NULL, now(), 'now')",
    )
    .bind(alert_id)
    .bind(non_alert_id)
    .execute(pool)
    .await
    .expect("roots");

    let alert_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value)
         VALUES ($1, 'fqdn', 'target.example') RETURNING id",
    )
    .bind(alert_id)
    .fetch_one(pool)
    .await
    .expect("alert obs");
    let alert_res: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, details)
         VALUES ($1, $2, 'rdap_analyzer', 'rdap', 1, 'RDAP', '{}'::jsonb) RETURNING id",
    )
    .bind(alert_id)
    .bind(alert_obs)
    .fetch_one(pool)
    .await
    .expect("alert res");

    let non_alert_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value)
         VALUES ($1, 'fqdn', 'non-alert.example') RETURNING id",
    )
    .bind(non_alert_id)
    .fetch_one(pool)
    .await
    .expect("non-alert obs");
    let non_alert_res: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, details)
         VALUES ($1, $2, 'rdap_analyzer', 'rdap', 1, 'RDAP', '{}'::jsonb) RETURNING id",
    )
    .bind(non_alert_id)
    .bind(non_alert_obs)
    .fetch_one(pool)
    .await
    .expect("non-alert res");

    // Unauthorized actor is refused with alert:read.
    assert_eq!(
        denied(
            service
                .alert_result_cache_target(&user(nobody), alert_id, alert_res)
                .await
        ),
        ALERT_READ.to_string()
    );

    // Authorized actor reads the alert's result target.
    let target = service
        .alert_result_cache_target(&user(reader), alert_id, alert_res)
        .await
        .expect("target");
    assert_eq!(target.module, "rdap_analyzer");
    assert_eq!(target.observable_type, "fqdn");
    assert_eq!(target.observable_value, "target.example");

    // Non-alert root and missing result both return NotFound.
    assert!(matches!(
        service
            .alert_result_cache_target(&user(reader), non_alert_id, non_alert_res)
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service
            .alert_result_cache_target(&user(reader), alert_id, non_alert_res)
            .await,
        Err(ServiceError::NotFound(_))
    ));
}
