//! `Service::require` and the checks that use it: one refusal, logged as the gate logs its own.

use crate::common::*;
use ace_service::{AlertQuery, FilterEntry, FilterValue, SearchRequest, Verdict};

/// The lines logged at WARN that say a permission was denied.
fn denials(text: &str) -> Vec<String> {
    text.lines()
        .filter(|line| line.contains("permission denied"))
        .map(str::to_owned)
        .collect()
}

/// `require` refuses an actor without the permission with `PermissionDenied`, and logs the line
/// `Gate::read` logs for its own refusal: the same level, target, message and fields, but for the
/// action. It allows one with the permission, and logs nothing then.
#[tokio::test(flavor = "current_thread")]
async fn require_refuses_as_the_gate_does_and_allows() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let nobody = holding(&service, db, "nobody", &[]).await;
    let reader = holding(&service, db, "reader", &[("alert", "read")]).await;

    let logs = LogCapture::this_thread();
    let required = service
        .require(&nobody, &ace_service::ALERT_READ, "a_page")
        .await;
    let gates = service
        .alerts(&nobody, &AlertQuery::default(), None, None)
        .await;
    let text = logs.text();
    drop(logs);

    assert!(
        matches!(
            &required,
            Err(ServiceError::PermissionDenied { actor, permission })
                if *actor == nobody.to_string() && permission.to_string() == "alert:read"
        ),
        "{required:?}"
    );
    assert!(gates.is_err(), "{gates:?}");
    let lines = denials(&text);
    assert_eq!(lines.len(), 2, "{text}");
    // from the level on, the lines differ only in the action
    let from_level = |line: &str| line[line.find(" WARN ").expect("at WARN")..].to_owned();
    assert_eq!(
        from_level(&lines[0]),
        from_level(&lines[1]).replace("action=\"alerts\"", "action=\"a_page\""),
        "{text}"
    );
    assert!(
        lines[0].contains(" WARN ace_service::gate: permission denied ")
            && lines[0].contains(&format!("actor={nobody}"))
            && lines[0].contains("permission=alert:read")
            && lines[0].contains("action=\"a_page\""),
        "{}",
        lines[0]
    );

    let logs = LogCapture::this_thread();
    let allowed = service
        .require(&reader, &ace_service::ALERT_READ, "a_page")
        .await;
    let text = logs.text();
    drop(logs);
    assert!(allowed.is_ok(), "{allowed:?}");
    assert!(denials(&text).is_empty(), "{text}");
}

/// An API key is refused a person's own writes, such as a preference, with the gate's WARN: the key,
/// `user:self` and the function's name.
#[tokio::test(flavor = "current_thread")]
async fn an_api_key_refused_a_preference_logs_the_gates_warn() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let api_key = key(ApiKeyId(Uuid::from_u128(0x4B)), None);

    let logs = LogCapture::this_thread();
    let refused = service.set_preference(&api_key, &theme(Theme::Dark)).await;
    let text = logs.text();
    drop(logs);

    assert!(
        matches!(
            &refused,
            Err(ServiceError::PermissionDenied { permission, .. })
                if permission.to_string() == "user:self"
        ),
        "{refused:?}"
    );
    let lines = denials(&text);
    assert_eq!(lines.len(), 1, "{text}");
    assert!(
        lines[0].contains(" WARN ace_service::gate: permission denied ")
            && lines[0].contains(&format!("actor={api_key}"))
            && lines[0].contains("permission=user:self")
            && lines[0].contains("action=\"set_preference\""),
        "{}",
        lines[0]
    );
}

/// Each check that used to be written by hand refuses as the gate does: `PermissionDenied`, and one
/// WARN from the gate's own target, with the actor, the permission and the function's name.
#[tokio::test(flavor = "current_thread")]
async fn every_check_outside_the_gate_logs_the_gates_warn() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let (bucket, _cache) = bucket(db).await;
    let nobody = holding(&service, db, "nobody", &[]).await;
    let alert_reader = holding(&service, db, "reader", &[("alert", "read")]).await;
    let alert_writer = holding(&service, db, "writer", &[("alert", "write")]).await;
    let remediated = vec![FilterEntry::new(
        "Remediation",
        false,
        vec![FilterValue::Pair("Any".to_owned(), "remediated".to_owned())],
    )];
    let filtered = AlertQuery {
        filters: remediated,
        ..AlertQuery::default()
    };
    let sha256 = "a".repeat(64);
    let rule = "00000000-0000-0000-0000-000000000001";

    let logs = LogCapture::this_thread();
    let mut cases: Vec<(&str, &Actor, &str, Result<(), ServiceError>)> = Vec::new();
    cases.push((
        "report_monitor",
        &nobody,
        "monitoring:report",
        service
            .report_monitor(
                &nobody,
                ace_service::MonitorCheck::ALL[0],
                &bucket,
                "test/1",
            )
            .await
            .map(|_| ()),
    ));
    cases.push((
        "nrd_rebuild",
        &nobody,
        "nrd:refresh",
        service.nrd_rebuild(&nobody).await.map(|_| ()),
    ));
    cases.push((
        "nrd_reclaim",
        &nobody,
        "nrd:refresh",
        service.nrd_reclaim(&nobody).await.map(|_| ()),
    ));
    cases.push((
        "collector_state",
        &nobody,
        "alert:create",
        service
            .collector_state(&nobody, "example", "")
            .await
            .map(|_| ()),
    ));
    cases.push((
        "save_collector_state",
        &nobody,
        "alert:create",
        service
            .save_collector_state(&nobody, "example", "", &json!({"cursor": 1}))
            .await,
    ));
    cases.push((
        "delete_collector_state",
        &nobody,
        "alert:create",
        service
            .delete_collector_state(&nobody, "example", "")
            .await
            .map(|_| ()),
    ));
    cases.push((
        "write_svs_coverage_snapshot",
        &nobody,
        "svs:coverage_snapshot",
        service
            .write_svs_coverage_snapshot(&nobody, None, chrono::Utc::now())
            .await
            .map(|_| ()),
    ));
    cases.push((
        "refresh_svs_catalog",
        &nobody,
        "svs:catalog_refresh",
        service
            .refresh_svs_catalog(&nobody, None, false)
            .await
            .map(|_| ()),
    ));
    cases.push((
        "search_alerts",
        &nobody,
        "alert:read",
        service
            .search_alerts(&nobody, &SearchRequest::default())
            .await
            .map(|_| ()),
    ));
    cases.push((
        "index_due",
        &nobody,
        "search:index",
        service.index_due(&nobody).await.map(|_| ()),
    ));
    cases.push((
        "ai_backends",
        &nobody,
        "ai:backends",
        service.ai_backends(&nobody).await.map(|_| ()),
    ));
    cases.push((
        "alerts",
        &alert_reader,
        "remediation:read",
        service
            .alerts(&alert_reader, &filtered, None, None)
            .await
            .map(|_| ()),
    ));
    cases.push((
        "relabel_svs_sample",
        &alert_writer,
        "signature:read",
        service
            .relabel_svs_sample(&alert_writer, &sha256, rule, Verdict::Tp)
            .await
            .map(|_| ()),
    ));
    // an export's component holds `export:record`, and is refused another export's record
    let export = component("export:mine");
    cases.push((
        "export_record",
        &export,
        "export:record",
        service.export_record(&export, "theirs").await.map(|_| ()),
    ));
    let text = logs.text();
    drop(logs);

    let lines = denials(&text);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("action=\"export_record\"")
                && line.contains("export=\"theirs\"")),
        "the record asked for: {text}"
    );
    for (action, actor, permission, result) in &cases {
        assert!(
            matches!(
                result,
                Err(ServiceError::PermissionDenied { permission: refused, .. })
                    if refused.to_string() == *permission
            ),
            "{action}: {result:?}"
        );
        let logged: Vec<&String> = lines
            .iter()
            .filter(|line| line.contains(&format!("action=\"{action}\"")))
            .collect();
        assert_eq!(logged.len(), 1, "{action}: {text}");
        let line = logged[0];
        // a span's fields, if any, come between the level and the target
        assert!(
            line.contains(" WARN ")
                && line.contains(" ace_service::gate: permission denied ")
                && line.contains(&format!("actor={actor}"))
                && line.contains(&format!("permission={permission}")),
            "{action}: {line}"
        );
    }
    assert_eq!(lines.len(), cases.len(), "{text}");
}

/// `Gate::read_if_allowed` returns `Ok(None)` without logging a refusal for an actor without
/// the permission (user, explicit deny over allow, or key whose owner lacks it), returns
/// `Ok(Some(..))` matching the strict read when allowed, and leaves the strict reads refusing
/// with the gate's WARN.
#[tokio::test(flavor = "current_thread")]
async fn read_if_allowed_returns_none_without_logging_and_reads_when_allowed() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let nobody = holding(&service, db, "nobody", &[]).await;
    let all = holding(
        &service,
        db,
        "all",
        &[
            ("alert", "read"),
            ("alert", "write"),
            ("remediation", "read"),
            ("cache", "read"),
        ],
    )
    .await;
    // Explicit deny over wildcard allow must also yield `Ok(None)` quietly.
    let denied_user = holding(&service, db, "denied", &[("*", "*")]).await;
    let Actor::User {
        id: denied_user_id, ..
    } = denied_user
    else {
        panic!("user");
    };
    grant(
        db,
        &Holder::User(denied_user_id),
        "alert",
        "read",
        Effect::Deny,
    )
    .await;
    grant(
        db,
        &Holder::User(denied_user_id),
        "remediation",
        "read",
        Effect::Deny,
    )
    .await;
    grant(
        db,
        &Holder::User(denied_user_id),
        "alert",
        "write",
        Effect::Deny,
    )
    .await;
    grant(
        db,
        &Holder::User(denied_user_id),
        "cache",
        "read",
        Effect::Deny,
    )
    .await;
    // API key with `*:*` whose owner lacks the grants must also yield `Ok(None)` quietly.
    let Actor::User { id: nobody_id, .. } = nobody else {
        panic!("user");
    };
    let key_id = ApiKeyId(Uuid::from_u128(0x6601));
    grant(db, &Holder::ApiKey(key_id), "*", "*", Effect::Allow).await;
    let owner_lacks_key = key(key_id, Some(nobody_id));

    let root = alert(db).await;
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("marks alerted");
    service
        .add_alert_comment(&all, &[root], "analyst note")
        .await
        .expect("adds comment");

    let logs = LogCapture::this_thread();
    for actor in [&nobody, &denied_user, &owner_lacks_key] {
        assert_eq!(
            service
                .alert_comments_if_allowed(actor, &[root])
                .await
                .expect("quiet"),
            None
        );
        assert_eq!(
            service
                .alert_owner_choices_if_allowed(actor)
                .await
                .expect("quiet"),
            None
        );
        assert_eq!(
            service
                .remediation_coverage_if_allowed(actor, &[root])
                .await
                .expect("quiet"),
            None
        );
        assert!(
            service
                .remediation_timeline_if_allowed(actor, root)
                .await
                .expect("quiet")
                .is_none()
        );
        assert_eq!(
            service
                .cache_module_active_stats_if_allowed(actor, "rdap_analyzer")
                .await
                .expect("quiet"),
            None
        );
        // Invalid module syntax is not checked before the permission gate.
        assert_eq!(
            service
                .cache_module_active_stats_if_allowed(actor, "bad mod!")
                .await
                .expect("quiet"),
            None
        );
    }
    let text = logs.text();
    drop(logs);
    assert!(denials(&text).is_empty(), "{text}");

    // Authorized reads match the strict reads and log no denial.
    let logs = LogCapture::this_thread();
    let comments = service
        .alert_comments_if_allowed(&all, &[root])
        .await
        .expect("reads")
        .expect("allowed");
    assert_eq!(comments[&root].len(), 1);
    assert_eq!(comments[&root][0].comment, "analyst note");
    assert_eq!(
        comments,
        service.alert_comments(&all, &[root]).await.expect("strict")
    );
    let choices = service
        .alert_owner_choices_if_allowed(&all)
        .await
        .expect("reads")
        .expect("allowed");
    assert_eq!(
        choices,
        service.alert_owner_choices(&all).await.expect("strict")
    );
    let coverage = service
        .remediation_coverage_if_allowed(&all, &[root])
        .await
        .expect("reads")
        .expect("allowed");
    assert_eq!(
        coverage,
        service
            .remediation_coverage(&all, &[root])
            .await
            .expect("strict")
    );
    let timeline = service
        .remediation_timeline_if_allowed(&all, root)
        .await
        .expect("reads")
        .expect("allowed");
    let strict_timeline = service
        .remediation_timeline(&all, root)
        .await
        .expect("strict");
    assert_eq!(timeline.coverage, strict_timeline.coverage);
    assert_eq!(timeline.events.len(), strict_timeline.events.len());
    let stats = service
        .cache_module_active_stats_if_allowed(&all, "rdap_analyzer")
        .await
        .expect("reads")
        .expect("allowed");
    assert_eq!(
        stats,
        service
            .cache_module_active_stats(&all, "rdap_analyzer")
            .await
            .expect("strict")
    );
    // Validation bounds still hold on the optional paths.
    let too_many_comments: Vec<Uuid> = (0..=ace_service::MAX_COMMENTED_ALERTS)
        .map(|_| Uuid::new_v4())
        .collect();
    assert!(matches!(
        service
            .alert_comments_if_allowed(&nobody, &too_many_comments)
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let too_many: Vec<Uuid> = (0..=ace_service::MAX_TARGET_ALERTS)
        .map(|_| Uuid::new_v4())
        .collect();
    assert!(matches!(
        service
            .remediation_coverage_if_allowed(&nobody, &too_many)
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        service
            .cache_module_active_stats_if_allowed(&all, "bad mod!")
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let text = logs.text();
    drop(logs);
    assert!(denials(&text).is_empty(), "{text}");

    // Strict reads still refuse with `PermissionDenied` and log the gate's WARN.
    let logs = LogCapture::this_thread();
    assert!(matches!(
        service.alert_comments(&nobody, &[root]).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        service.alert_owner_choices(&nobody).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        service.remediation_coverage(&nobody, &[root]).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        service.remediation_timeline(&nobody, root).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        service
            .cache_module_active_stats(&nobody, "rdap_analyzer")
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    let text = logs.text();
    drop(logs);
    assert_eq!(denials(&text).len(), 5, "{text}");
}

/// `Gate::read_if_allowed` never enters `body` when the actor lacks the permission, and
/// propagates database errors from both `body` and `holds()` instead of swallowing them as
/// `Ok(None)`.
#[tokio::test(flavor = "current_thread")]
async fn read_if_allowed_skips_body_when_denied_and_propagates_errors_when_allowed() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let nobody = holding(&service, db, "nobody", &[]).await;
    let allowed = holding(
        &service,
        db,
        "allowed",
        &[
            ("alert", "read"),
            ("alert", "write"),
            ("remediation", "read"),
            ("cache", "read"),
        ],
    )
    .await;
    let root = alert(db).await;

    // Break the tables that each body queries (without touching `service.permissions`).
    sqlx::query("ALTER TABLE analysis.alert_comments RENAME TO alert_comments_gone")
        .execute(db.pool())
        .await
        .expect("renames analysis.alert_comments");
    sqlx::query("ALTER TABLE service.users RENAME TO users_gone")
        .execute(db.pool())
        .await
        .expect("renames service.users");
    sqlx::query("ALTER TABLE queue.action_roots RENAME TO action_roots_gone")
        .execute(db.pool())
        .await
        .expect("renames action_roots");
    sqlx::query("ALTER TABLE queue.remediation_coverage RENAME TO remediation_coverage_gone")
        .execute(db.pool())
        .await
        .expect("renames remediation_coverage");
    sqlx::query("ALTER TABLE queue.action_attempts RENAME TO action_attempts_gone")
        .execute(db.pool())
        .await
        .expect("renames action_attempts");
    sqlx::query("ALTER TABLE cache.results RENAME TO results_gone")
        .execute(db.pool())
        .await
        .expect("renames cache.results");

    let logs = LogCapture::this_thread();
    assert_eq!(
        service
            .alert_comments_if_allowed(&nobody, &[root])
            .await
            .expect("skips body"),
        None
    );
    assert_eq!(
        service
            .alert_owner_choices_if_allowed(&nobody)
            .await
            .expect("skips body"),
        None
    );
    assert_eq!(
        service
            .remediation_coverage_if_allowed(&nobody, &[root])
            .await
            .expect("skips body"),
        None
    );
    assert!(
        service
            .remediation_timeline_if_allowed(&nobody, root)
            .await
            .expect("skips body")
            .is_none()
    );
    assert_eq!(
        service
            .cache_module_active_stats_if_allowed(&nobody, "rdap_analyzer")
            .await
            .expect("skips body"),
        None
    );
    let text = logs.text();
    drop(logs);
    assert!(denials(&text).is_empty(), "{text}");

    assert!(matches!(
        service.alert_comments_if_allowed(&allowed, &[root]).await,
        Err(ServiceError::Orchestrator(OrchestratorError::Db(_)))
    ));
    assert!(matches!(
        service.alert_owner_choices_if_allowed(&allowed).await,
        Err(ServiceError::Orchestrator(OrchestratorError::Db(_)))
    ));
    assert!(matches!(
        service
            .remediation_coverage_if_allowed(&allowed, &[root])
            .await,
        Err(ServiceError::Orchestrator(OrchestratorError::Db(_)))
    ));
    assert!(matches!(
        service
            .remediation_timeline_if_allowed(&allowed, root)
            .await,
        Err(ServiceError::Orchestrator(OrchestratorError::Db(_)))
    ));
    assert!(matches!(
        service
            .cache_module_active_stats_if_allowed(&allowed, "rdap_analyzer")
            .await,
        Err(ServiceError::Orchestrator(OrchestratorError::Db(_)))
    ));

    // Break `service.permissions` so `holds()` itself fails: `Gate::read_if_allowed` must
    // propagate the database error for both authorized and unauthorized actors rather than
    // returning `Ok(None)`.
    sqlx::query("ALTER TABLE service.permissions RENAME TO permissions_gone")
        .execute(db.pool())
        .await
        .expect("renames service.permissions");
    for actor in [&allowed, &nobody] {
        assert!(matches!(
            service.alert_comments_if_allowed(actor, &[root]).await,
            Err(ServiceError::Orchestrator(OrchestratorError::Db(_)))
        ));
        assert!(matches!(
            service.alert_owner_choices_if_allowed(actor).await,
            Err(ServiceError::Orchestrator(OrchestratorError::Db(_)))
        ));
        assert!(matches!(
            service
                .remediation_coverage_if_allowed(actor, &[root])
                .await,
            Err(ServiceError::Orchestrator(OrchestratorError::Db(_)))
        ));
        assert!(matches!(
            service.remediation_timeline_if_allowed(actor, root).await,
            Err(ServiceError::Orchestrator(OrchestratorError::Db(_)))
        ));
        assert!(matches!(
            service
                .cache_module_active_stats_if_allowed(actor, "rdap_analyzer")
                .await,
            Err(ServiceError::Orchestrator(OrchestratorError::Db(_)))
        ));
    }
}
