use crate::common::*;
use crate::workspaces::TRIAL;
use crate::workspaces::stable;
use serde_json::json;
use uuid::Uuid;

const PATH: &str = "/workspace/metrics";

fn batch(alert: Uuid) -> serde_json::Value {
    json!({
        "version": 1, "screen": "investigation", "review_id": Uuid::new_v4(), "alert": alert,
        "events": [
            {"id": Uuid::new_v4(), "kind": "review"},
            {"id": Uuid::new_v4(), "kind": "evidence_expansion"}
        ]
    })
}

fn send(stack: &Stack, session: &str, payload: &serde_json::Value) -> reqwest::RequestBuilder {
    send_in(stack, session, payload, "")
}

async fn post_status(stack: &Stack, session: &str, payload: &serde_json::Value) -> StatusCode {
    send(stack, session, payload).send().await.unwrap().status()
}

async fn event_count(stack: &Stack) -> i64 {
    sqlx_count(
        &stack.test_db,
        "SELECT count(*) FROM workspace_metrics.events",
    )
    .await
}

async fn reader(stack: &Stack, name: &str) -> String {
    let actor = user(stack, name).await;
    grant_alert_read(stack, &actor).await;
    session_of(stack, name).await
}

async fn writer(stack: &Stack) -> String {
    let alice = user(stack, "alice").await;
    grant_alert_read(stack, &alice).await;
    grant_to(stack, &alice, "alert", "write").await;
    session_of(stack, "alice").await
}

fn send_in(
    stack: &Stack,
    session: &str,
    payload: &serde_json::Value,
    query: &str,
) -> reqwest::RequestBuilder {
    stack
        .http
        .post(format!("{}{PATH}{query}", stack.url))
        .header("origin", &stack.url)
        .header("cookie", cookie(session))
        .header("content-type", "application/json")
        .body(payload.to_string())
}

fn metrics(service: Service) -> Gui {
    Gui::new(
        service.with_workspace_metrics(ace_sdk::overlay::WorkspaceMetrics {
            enabled: true,
            ..Default::default()
        }),
        Transport::Plain,
    )
}

async fn trial() -> Stack {
    stack_from(|service| metrics(service).with_workspace(stable("trial", &[TRIAL]))).await
}

#[tokio::test]
async fn workspace_metrics_are_opt_in_and_ignore_retries() {
    let stack = trial().await;
    let alice = user(&stack, "alice").await;
    let session = session_of(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let id = list_alert(&stack, "fixture-secret", "2026-01-12T10:35:00Z", None).await;
    sqlx::query("UPDATE analysis.roots SET origin = $2, queue = 'fixture-private' WHERE id = $1")
        .bind(id)
        .bind(json!({"alert_type":"https://fixture-secret.example"}))
        .execute(stack.test_db.db().pool())
        .await
        .unwrap();
    let Actor::User { id: actor_id, .. } = &alice else {
        panic!("user")
    };
    let payload = batch(id);
    let before = stack.audit_count().await;
    for _ in 0..2 {
        assert_eq!(
            send_in(&stack, &session, &payload, "?workspace=trial")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(before, stack.audit_count().await);
    assert_eq!(event_count(&stack).await, 2);
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM workspace_metrics.linkage"
        )
        .await,
        2
    );
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(DISTINCT review_id) FROM workspace_metrics.events"
        )
        .await,
        1
    );
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT row_to_json(e)::text FROM workspace_metrics.events e
         WHERE workspace = 'trial' AND workspace_version = 2
           AND renderer = 'classic' AND renderer_version = 1 AND is_default
           AND alert IS NOT NULL AND queue_class = 'routed' AND alert_type = 'other'
           AND expires_at - recorded_at = interval '30 days'",
    )
    .fetch_all(stack.test_db.db().pool())
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        for secret in [
            "fixture-secret",
            "alice",
            "fixture-private",
            &actor_id.0.to_string(),
            &id.to_string(),
            &session,
            payload["review_id"].as_str().unwrap(),
            payload["events"][0]["id"].as_str().unwrap(),
        ] {
            assert!(!row.contains(secret));
        }
    }
}

async fn enabled() -> Stack {
    stack_from(metrics).await
}

#[tokio::test]
async fn workspace_metrics_record_only_committed_decisions_and_preferences() {
    let stack = enabled().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(&stack, "fixture-secret", "2026-01-12T10:35:00Z", None).await;
    let other = list_alert(&stack, "other", "2026-01-12T10:35:00Z", Some("DAMAGE")).await;
    let form = || {
        vec![
            ("alert", id.to_string()),
            ("alert", other.to_string()),
            ("disposition", "FALSE_POSITIVE".into()),
            ("comment", "fixture-private-comment".into()),
        ]
    };
    let denied = stack.confirm_disposition(&session, form()).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied: (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*), count(DISTINCT review_id),
           count(*) FILTER (WHERE kind='technical_outcome' AND outcome='denied')
         FROM workspace_metrics.events",
    )
    .fetch_one(stack.test_db.db().pool())
    .await
    .unwrap();
    assert_eq!(denied, (2, 1, 2));
    grant_to(&stack, &alice, "alert", "write").await;
    let audit = stack.audit_count().await;
    let done = stack.confirm_disposition(&session, form()).await;
    assert_eq!(done.status(), StatusCode::OK);
    assert_eq!(stack.audit_count().await, audit + 2);
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind, row_to_json(e)::text FROM workspace_metrics.events e
         WHERE bulk_count = 2 AND has_comment AND outcome = 'false_positive' ORDER BY kind",
    )
    .fetch_all(stack.test_db.db().pool())
    .await
    .unwrap();
    assert_eq!(
        rows.iter()
            .map(|(kind, _)| kind.as_str())
            .collect::<Vec<_>>(),
        ["confirmation", "correction"]
    );
    for (_, row) in rows {
        assert!(!row.contains("fixture-"));
    }
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(DISTINCT review_id) FROM workspace_metrics.events
         WHERE kind IN ('confirmation', 'correction')"
        )
        .await,
        1
    );
    for _ in 0..2 {
        let saved = stack
            .post("/preferences/workspace", &[("id", "classic")])
            .header("cookie", cookie(&session))
            .send()
            .await
            .unwrap();
        assert_eq!(saved.status(), StatusCode::NO_CONTENT);
    }
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM workspace_metrics.events WHERE kind = 'preference_change'"
        )
        .await,
        1
    );
}

#[tokio::test]
async fn workspace_metrics_refuse_forged_or_unbounded_requests() {
    let stack = enabled().await;
    let alice = user(&stack, "alice").await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(&stack, "fixture-secret", "2026-01-12T10:35:00Z", None).await;
    let body = batch(id);
    let logs = ace_testkit::LogCapture::this_thread();
    let request = send(&stack, &session, &body);
    assert_eq!(
        request.send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let text = logs.text();
    let denial = text
        .lines()
        .find(|line| {
            line.contains("WARN")
                && line.contains("permission denied")
                && line.contains("record_workspace_events")
                && line.contains("alert:read")
        })
        .expect("redacted refusal");
    let Actor::User { id: user_id, .. } = &alice else {
        panic!("user")
    };
    for secret in [
        &user_id.0.to_string(),
        &id.to_string(),
        &session,
        "alice",
        body["review_id"].as_str().unwrap(),
        body["events"][0]["id"].as_str().unwrap(),
    ] {
        assert!(!denial.contains(secret));
    }
    let saved = stack
        .post("/preferences/workspace", &[("id", "classic")])
        .header("cookie", cookie(&session))
        .send()
        .await
        .unwrap();
    assert_eq!(saved.status(), StatusCode::NO_CONTENT);
    assert_eq!(logs.text().matches("record_workspace_events").count(), 1);
    drop(logs);
    grant_alert_read(&stack, &alice).await;
    let anonymous = send(&stack, "", &body).header("datastar-request", "true");
    assert_eq!(
        anonymous.send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let cross_origin = send(&stack, &session, &body).header("sec-fetch-site", "cross-site");
    assert_eq!(
        cross_origin.send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let wrong_workspace = send_in(&stack, &session, &body, "?workspace=disabled");
    assert_eq!(
        wrong_workspace.send().await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let logs = ace_testkit::LogCapture::this_thread();
    for kind in [
        "confirmation",
        "preference_change",
        "correction",
        "technical_outcome",
        "fixture-secret",
    ] {
        let mut forged = body.clone();
        forged["events"][1]["kind"] = json!(kind);
        assert!(
            post_status(&stack, &session, &forged)
                .await
                .is_client_error()
        );
    }
    for field in ["outcome", "analyst", "renderer", "comment"] {
        let mut forged = body.clone();
        forged[field] = json!("fixture-secret");
        assert!(
            post_status(&stack, &session, &forged)
                .await
                .is_client_error()
        );
    }
    let mut many = body.clone();
    many["events"] = json!(vec![body["events"][0].clone(); 33]);
    assert_eq!(
        post_status(&stack, &session, &many).await,
        StatusCode::BAD_REQUEST
    );
    let huge = send(&stack, &session, &body).body(" ".repeat(8193));
    assert_eq!(
        huge.send().await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert!(!logs.text().contains("fixture-secret"));
    assert_eq!(event_count(&stack).await, 0);
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM workspace_metrics.linkage"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn workspace_metrics_failure_cannot_undo_disposition() {
    let stack = enabled().await;
    let session = writer(&stack).await;
    let id = list_alert(&stack, "fixture-secret", "2026-01-12T10:35:00Z", None).await;
    let audit = stack.audit_count().await;
    let mut lock = stack.test_db.db().begin().await.unwrap();
    sqlx::query("LOCK TABLE workspace_metrics.events IN ACCESS EXCLUSIVE MODE")
        .execute(lock.conn())
        .await
        .unwrap();
    let logs = ace_testkit::LogCapture::this_thread();
    let action = stack.confirm_disposition(
        &session,
        vec![
            ("alert", id.to_string()),
            ("disposition", "FALSE_POSITIVE".into()),
            ("comment", "fixture-secret".into()),
        ],
    );
    let done = tokio::time::timeout(std::time::Duration::from_secs(30), action)
        .await
        .expect("a blocked sink cannot hang the response");
    assert_eq!(done.status(), StatusCode::OK);
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM analysis.roots WHERE disposition = 'FALSE_POSITIVE'"
        )
        .await,
        1
    );
    let text = logs.text();
    assert!(
        text.contains("workspace metrics storage") && text.contains("dropped=1"),
        "{text}"
    );
    assert!(!text.contains("fixture-secret"));
    drop(lock);
    assert_eq!(event_count(&stack).await, 0);
}

#[tokio::test]
async fn workspace_metrics_default_off() {
    let stack = stack().await;
    let session = reader(&stack, "alice").await;
    let id = list_alert(&stack, "example", "2026-01-12T10:35:00Z", None).await;
    assert_eq!(
        post_status(&stack, &session, &batch(id)).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(event_count(&stack).await, 0);
}

async fn wait_for_blocked_requests(stack: &Stack, count: i64) {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let blocked = sqlx_count(
                &stack.test_db,
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
                    AND wait_event_type = 'Lock'",
            )
            .await;
            if blocked >= count {
                return;
            }
        }
    })
    .await
    .expect("requests reached the locked table");
}

#[tokio::test]
async fn overlapping_retries_do_not_extend_aliases() {
    let stack = enabled().await;
    let session = reader(&stack, "alice").await;
    let id = list_alert(&stack, "retry", "2026-01-12T10:35:00Z", None).await;
    let mut body = batch(id);
    let mut lock = stack.test_db.db().begin().await.unwrap();
    sqlx::query("LOCK TABLE workspace_metrics.linkage IN SHARE MODE")
        .execute(lock.conn())
        .await
        .unwrap();
    let submit = || send(&stack, &session, &body).send();
    let (first, retry, _) = tokio::join!(
        submit(),
        async {
            wait_for_blocked_requests(&stack, 1).await;
            submit().await
        },
        async {
            wait_for_blocked_requests(&stack, 2).await;
            lock.rollback().await.unwrap();
        }
    );
    for result in [first, retry] {
        assert_eq!(result.unwrap().status(), StatusCode::NO_CONTENT);
    }
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM workspace_metrics.linkage
         WHERE expires_at = (SELECT max(expires_at) FROM workspace_metrics.events)"
        )
        .await,
        2
    );
    body["events"][1]["id"] = json!(Uuid::new_v4());
    assert_eq!(
        post_status(&stack, &session, &body).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(event_count(&stack).await, 3);
}

#[tokio::test]
async fn concurrent_first_saves_count_only_distinct_choices() {
    for (choice, changes) in [("classic", 1), ("trial", 2)] {
        let stack = trial().await;
        let session = reader(&stack, "alice").await;
        let save = |id| {
            stack
                .post("/preferences/workspace", &[("id", id)])
                .header("cookie", cookie(&session))
                .send()
        };
        let mut lock = stack.test_db.db().begin().await.unwrap();
        sqlx::query("LOCK TABLE service.user_preferences IN SHARE MODE")
            .execute(lock.conn())
            .await
            .unwrap();
        let (first, second, _) = tokio::join!(save("classic"), save(choice), async {
            wait_for_blocked_requests(&stack, 2).await;
            lock.rollback().await.unwrap();
        });
        for result in [first, second] {
            assert_eq!(result.unwrap().status(), StatusCode::NO_CONTENT);
        }
        assert_eq!(
            sqlx_count(
                &stack.test_db,
                "SELECT count(*) FROM workspace_metrics.events WHERE kind = 'preference_change'"
            )
            .await,
            changes
        );
        assert_eq!(
            sqlx_count(
                &stack.test_db,
                "SELECT count(*) FROM service.audit WHERE action = 'set_preference'"
            )
            .await,
            changes
        );
    }
}

async fn decisions(stack: &Stack) -> Vec<(String, String)> {
    sqlx::query_as("SELECT kind, outcome FROM workspace_metrics.events ORDER BY kind")
        .fetch_all(stack.test_db.db().pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn only_a_closed_alert_can_reopen() {
    let stack = enabled().await;
    let session = writer(&stack).await;
    let mut form = vec![("disposition", "OPEN".to_string())];
    for previous in [None, Some("OPEN"), Some("DAMAGE")] {
        let id = list_alert(&stack, "sample", "2026-01-12T10:35:00Z", previous).await;
        form.push(("alert", id.to_string()));
    }
    assert_eq!(
        stack.confirm_disposition(&session, form).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        decisions(&stack).await,
        [
            ("confirmation".into(), "other_decision".into()),
            ("confirmation".into(), "other_decision".into()),
            ("correction".into(), "reopened".into()),
        ]
    );
}

#[tokio::test]
async fn decisions_use_the_configured_false_positive_class() {
    let stack = stack_from(|service| {
        let overlay = ace_sdk::Overlay::from_yaml(
            "disposition_classification: {REVIEWED: fp, FALSE_POSITIVE: tp}",
        )
        .unwrap();
        metrics(service.with_dispositions(ace_service::Dispositions::configured(&overlay).unwrap()))
    })
    .await;
    let session = writer(&stack).await;
    let id = list_alert(&stack, "sample", "2026-01-12T10:35:00Z", None).await;
    for decision in ["REVIEWED", "FALSE_POSITIVE"] {
        let form = vec![
            ("disposition", decision.to_string()),
            ("alert", id.to_string()),
        ];
        assert_eq!(
            stack.confirm_disposition(&session, form).await.status(),
            StatusCode::OK
        );
    }
    assert_eq!(
        decisions(&stack).await,
        [
            ("confirmation".into(), "false_positive".into()),
            ("correction".into(), "other_decision".into()),
        ]
    );
}

#[tokio::test]
async fn storage_errors_identify_the_operation_without_the_rejected_row() {
    let stack = enabled().await;
    let session = reader(&stack, "alice").await;
    let id = list_alert(&stack, "sample", "2026-01-12T10:35:00Z", None).await;
    sqlx::raw_sql(
        "CREATE FUNCTION reject_metric() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'fixture-secret %', NEW USING ERRCODE = '57014'; END $$;
        CREATE TRIGGER reject_metric BEFORE INSERT ON workspace_metrics.events
        FOR EACH ROW EXECUTE FUNCTION reject_metric()",
    )
    .execute(stack.test_db.db().pool())
    .await
    .unwrap();
    let logs = ace_testkit::LogCapture::this_thread();
    assert_eq!(
        post_status(&stack, &session, &batch(id)).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let text = logs.text();
    assert!(!text.contains("fixture-secret"));
    let error = text
        .lines()
        .find(|line| line.contains("workspace metrics storage failed"))
        .unwrap();
    assert!(
        error.contains("57014")
            && error.contains("insert")
            && error.contains("database")
            && error.contains("dropped=2"),
        "{error}"
    );
}

#[test]
fn storage_errors_distinguish_a_connection_reset() {
    let reset = sqlx::Error::Io(std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        "fixture-secret",
    ));
    let error: ace_service::ServiceError = reset.into();
    let (_, text) = ace_testkit::capture_logs(|| {
        ace_service::workspace_metrics::log_storage_failure("commit", 1, &error)
    });
    assert!(!text.contains("fixture-secret"));
    assert!(
        text.contains("ConnectionReset") && text.contains("commit"),
        "{text}"
    );
}

#[tokio::test]
async fn retries_are_scoped_to_the_user_and_expired_aliases_rotate_before_cleanup() {
    let stack = enabled().await;
    let id = list_alert(&stack, "sample", "2026-01-12T10:35:00Z", None).await;
    let mut payload = batch(id);
    let pool = stack.test_db.db().pool();
    let mut aliases = Vec::new();
    for name in ["alice", "bob"] {
        let session = reader(&stack, name).await;
        assert_eq!(
            post_status(&stack, &session, &payload).await,
            StatusCode::NO_CONTENT
        );
        let rows: Vec<(Uuid, Uuid, Uuid)> = sqlx::query_as(
            "SELECT DISTINCT analyst, alert, review_id FROM workspace_metrics.events",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), aliases.len() + 1);
        aliases.push(*rows.iter().find(|r| !aliases.contains(*r)).unwrap());
    }
    let (alice, alert, review) = aliases[0];
    assert_ne!(alice, aliases[1].0);
    assert_eq!(alert, aliases[1].1);
    assert_ne!(review, aliases[1].2);
    let session = session_of(&stack, "alice").await;
    for expired in [false, true] {
        if expired {
            sqlx::raw_sql(
                "UPDATE workspace_metrics.events SET expires_at=now()-interval '1 day';
                 UPDATE workspace_metrics.linkage SET expires_at=now()-interval '1 day'",
            )
            .execute(pool)
            .await
            .unwrap();
        }
        payload["events"] = json!([{"id":Uuid::new_v4(), "kind":"investigation"}]);
        assert_eq!(
            post_status(&stack, &session, &payload).await,
            StatusCode::NO_CONTENT
        );
        let (analyst_alias, alert_alias): (Uuid, Uuid) = sqlx::query_as(
            "SELECT analyst, alert FROM workspace_metrics.events
             WHERE kind = 'investigation' AND expires_at > now()",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(analyst_alias != alice, expired);
        assert_eq!(alert_alias != alert, expired);
    }
}

#[tokio::test]
async fn failed_decisions_keep_their_reason_and_share_the_review() {
    let stack = enabled().await;
    let session = writer(&stack).await;
    let valid = list_alert(&stack, "valid", "2026-01-12T10:35:00Z", None).await;
    let stale = list_alert(&stack, "stale", "2026-01-12T10:35:00Z", None).await;
    let owned = list_alert(&stack, "owned", "2026-01-12T10:35:00Z", None).await;
    let Actor::User { id: bob, .. } = user(&stack, "bob").await else {
        panic!("user")
    };
    let pool = stack.test_db.db().pool();
    sqlx::query("UPDATE analysis.roots SET owner_id = $2, owned_at = now() WHERE id = $1")
        .bind(owned)
        .bind(bob.0)
        .execute(pool)
        .await
        .unwrap();
    let form = [
        ("alert", stale.to_string()),
        ("alert", valid.to_string()),
        ("alert", owned.to_string()),
        ("disposition", "FALSE_POSITIVE".to_string()),
    ];
    let review = stack
        .disposition_post(&session, &form)
        .await
        .text()
        .await
        .unwrap();
    sqlx::query(
        "UPDATE analysis.roots SET disposition = 'OPEN', dispositioned_at = now(),
        dispositioned_by = '{\"kind\":\"internal\",\"id\":\"test\"}'::jsonb WHERE id = $1",
    )
    .bind(stale)
    .execute(pool)
    .await
    .unwrap();
    let audit = stack.audit_count().await;
    assert_eq!(
        stack
            .disposition_post(&session, &confirmation(&review))
            .await
            .status(),
        StatusCode::OK
    );
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind, outcome FROM workspace_metrics.events WHERE bulk_count = 3 ORDER BY outcome",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        [
            ("technical_outcome".into(), "conflict".into()),
            ("confirmation".into(), "false_positive".into()),
            ("technical_outcome".into(), "owned".into()),
        ]
    );
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(DISTINCT review_id) FROM workspace_metrics.events"
        )
        .await,
        1
    );
    let invalid = vec![
        ("alert", valid.to_string()),
        ("disposition", "OPEN".into()),
        ("comment", "bad\0comment".into()),
    ];
    assert_eq!(
        stack.confirm_disposition(&session, invalid).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM workspace_metrics.events
        WHERE kind = 'technical_outcome' AND outcome = 'failed'"
        )
        .await,
        1
    );
    assert_eq!(stack.audit_count().await, audit + 1);
}

#[tokio::test]
async fn a_blocked_batch_signals_retry_and_keeps_no_rows() {
    let stack = enabled().await;
    let session = reader(&stack, "alice").await;
    let id = list_alert(&stack, "sample", "2026-01-12T10:35:00Z", None).await;
    let body = batch(id);
    let mut lock = stack.test_db.db().begin().await.unwrap();
    sqlx::query("LOCK TABLE workspace_metrics.events IN ACCESS EXCLUSIVE MODE")
        .execute(lock.conn())
        .await
        .unwrap();
    let logs = ace_testkit::LogCapture::this_thread();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        send(&stack, &session, &body).send(),
    )
    .await
    .expect("a blocked write returns")
    .unwrap();
    assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        logs.text()
            .lines()
            .any(|line| line.contains("workspace metrics storage") && line.contains("dropped=2"))
    );
    lock.rollback().await.unwrap();
    assert_eq!(event_count(&stack).await, 0);
    assert_eq!(
        post_status(&stack, &session, &body).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(event_count(&stack).await, 2);
}

#[tokio::test]
async fn busy_batches_observe_both_admission_limits() {
    let stack = enabled().await;
    let mut sessions = Vec::new();
    for name in ["alice", "bob", "carol"] {
        sessions.push(reader(&stack, name).await);
    }
    let id = list_alert(&stack, "sample", "2026-01-12T10:35:00Z", None).await;
    let submit = |i: usize| send(&stack, &sessions[i], &batch(id)).send();
    // Alice fills her two places. Alice and Bob together fill the process,
    // so the server refuses even Carol's first request.
    for (writers, refused) in [(2, 0), (4, 2)] {
        let mut lock = stack.test_db.db().begin().await.unwrap();
        sqlx::query("LOCK TABLE workspace_metrics.events IN ACCESS EXCLUSIVE MODE")
            .execute(lock.conn())
            .await
            .unwrap();
        let busy = async {
            wait_for_blocked_requests(&stack, writers).await;
            let logs = ace_testkit::LogCapture::this_thread();
            assert_eq!(
                submit(refused).await.unwrap().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert!(
                logs.text()
                    .lines()
                    .any(|line| line.contains("workspace metrics busy")
                        && line.contains("dropped=2"))
            );
            lock.rollback().await.unwrap();
        };
        let held = futures_util::future::join_all((0..writers).map(|n| submit((n / 2) as usize)));
        let (requests, _) = tokio::join!(held, busy);
        for response in requests {
            assert_eq!(response.unwrap().status(), StatusCode::NO_CONTENT);
        }
        assert_eq!(
            submit(refused).await.unwrap().status(),
            StatusCode::NO_CONTENT
        );
    }
}

#[tokio::test]
async fn interactions_require_random_ids_and_an_eligible_alert_outside_the_queue() {
    let stack = enabled().await;
    let session = reader(&stack, "alice").await;
    let alert = list_alert(&stack, "sample", "2026-01-12T10:35:00Z", None).await;
    let mut body = batch(alert);
    for (field, invalid) in [
        ("/review_id", Uuid::nil()),
        ("/events/1/id", Uuid::nil()),
        (
            "/events/0/id",
            Uuid::parse_str("45823f46-a56c-4a41-09f3-81877bbc4fdf").unwrap(),
        ),
    ] {
        let mut request = body.clone();
        *request.pointer_mut(field).unwrap() = json!(invalid);
        assert_eq!(
            post_status(&stack, &session, &request).await,
            StatusCode::BAD_REQUEST
        );
    }
    body.as_object_mut().unwrap().remove("alert");
    assert_eq!(
        post_status(&stack, &session, &body).await,
        StatusCode::BAD_REQUEST
    );
    sqlx::query("UPDATE analysis.roots SET alerted_at = NULL WHERE id = $1")
        .bind(alert)
        .execute(stack.test_db.db().pool())
        .await
        .unwrap();
    for id in [Uuid::new_v4(), alert] {
        assert_eq!(
            post_status(&stack, &session, &batch(id)).await,
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(event_count(&stack).await, 0);
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM workspace_metrics.linkage"
        )
        .await,
        0
    );
    body["screen"] = json!("queue");
    body["events"] = json!([{"id":Uuid::new_v4(),"kind":"exposure"}]);
    assert_eq!(
        post_status(&stack, &session, &body).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM workspace_metrics.events
        WHERE screen = 'queue' AND alert IS NULL AND kind = 'exposure'"
        )
        .await,
        1
    );
}

#[tokio::test]
async fn a_forged_trial_id_cannot_select_the_review_or_record_an_interaction() {
    let stack = experiment().await;
    let session = writer(&stack).await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    let review = stack
        .post(
            "/alerts/disposition",
            &[
                ("alert", &id.to_string()),
                ("disposition", "FALSE_POSITIVE"),
                ("workspace", "trial"),
            ],
        )
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("response");
    assert_eq!(review.status(), StatusCode::OK);
    let page = review.text().await.expect("review");
    contains_all(
        &page,
        &[
            "Invoice",
            "workspace is unavailable",
            r#"data-workspace="classic""#,
        ],
    );
    let sent = send_in(&stack, &session, &batch(id), "?workspace=trial")
        .send()
        .await
        .expect("metrics");
    assert_eq!(sent.status(), StatusCode::BAD_REQUEST);
    assert_eq!(event_count(&stack).await, 0);
}

async fn experiment() -> Stack {
    stack_from(|service| {
        metrics(service).with_workspace(crate::workspaces::configured("experimental", &[TRIAL]))
    })
    .await
}

#[tokio::test]
async fn withdrawing_a_trial_after_review_keeps_the_decision_out_of_classic_metrics() {
    let stack = experiment().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let session = session_of(&stack, "alice").await;
    let (group, tester) = crate::workspaces::join_group(&stack, &alice, "Testers").await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    let form = [
        ("alert", id.to_string()),
        ("disposition", "FALSE_POSITIVE".into()),
        ("workspace", "trial".into()),
    ];
    let review = stack
        .disposition_post(&session, &form)
        .await
        .text()
        .await
        .unwrap();
    let posted = confirmation(&review);
    assert!(posted.contains(&("workspace".into(), "trial".into())));
    stack
        .service
        .remove_group_member(&alice, group, tester)
        .await
        .unwrap();
    let audit = stack.audit_count().await;
    let logs = ace_testkit::LogCapture::this_thread();
    let done = stack.disposition_post(&session, &posted).await;
    assert_eq!(done.status(), StatusCode::OK);
    assert_eq!(stack.audit_count().await, audit + 1);
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM analysis.roots WHERE disposition = 'FALSE_POSITIVE'"
        )
        .await,
        1
    );
    assert_eq!(event_count(&stack).await, 0);
    assert!(
        logs.text()
            .lines()
            .any(|line| line.contains("workspace unavailable") && line.contains("dropped=1"))
    );
}

#[tokio::test]
async fn experimental_metrics_retry_when_membership_is_blocked_or_unreadable() {
    let stack = experiment().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    crate::workspaces::join_group(&stack, &alice, "Testers").await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    let body = batch(id);
    let send = || send_in(&stack, &session, &body, "?workspace=trial").send();
    let mut lock = stack.test_db.db().begin().await.unwrap();
    sqlx::query("LOCK TABLE service.groups IN ACCESS EXCLUSIVE MODE")
        .execute(lock.conn())
        .await
        .unwrap();
    let logs = ace_testkit::LogCapture::this_thread();
    let result = tokio::time::timeout(std::time::Duration::from_secs(15), send()).await;
    lock.rollback().await.unwrap();
    assert_eq!(
        result.ok().map(|r| r.unwrap().status()),
        Some(StatusCode::SERVICE_UNAVAILABLE)
    );
    assert!(
        logs.text()
            .lines()
            .any(|line| line.contains("workspace metrics storage") && line.contains("dropped=2"))
    );
    assert_eq!(event_count(&stack).await, 0);
    assert_eq!(send().await.unwrap().status(), StatusCode::NO_CONTENT);
    sqlx::query("ALTER TABLE service.groups RENAME TO unavailable_groups")
        .execute(stack.test_db.db().pool())
        .await
        .unwrap();
    let result = send_in(&stack, &session, &batch(id), "?workspace=trial")
        .send()
        .await
        .unwrap();
    assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        logs.text()
            .lines()
            .any(|line| line.contains("workspace_groups")
                && line.contains("42P01")
                && line.contains("dropped=2"))
    );
    assert_eq!(event_count(&stack).await, 2);
}

#[tokio::test]
async fn classic_updates_saves_and_metrics_do_not_wait_for_unrelated_experiments() {
    let stack = experiment().await;
    let session = reader(&stack, "alice").await;
    let id = list_alert(&stack, "Invoice", "2026-01-12T10:35:00Z", None).await;
    let mut lock = stack.test_db.db().begin().await.unwrap();
    sqlx::query("LOCK TABLE service.groups IN ACCESS EXCLUSIVE MODE")
        .execute(lock.conn())
        .await
        .unwrap();
    let classic = async {
        for path in [
            format!("/alerts/{id}/preview?workspace=classic"),
            "/alerts/list?workspace=classic".into(),
        ] {
            let response = stack
                .get(&path)
                .header("cookie", cookie(&session))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert!(response.text().await.unwrap().contains("Invoice"));
        }
        let mut stream = stack
            .open_stream(&format!("/alerts/{id}/live?workspace=classic"), &session)
            .await;
        read_event(
            &mut stream,
            std::time::Duration::from_secs(10),
            "alert-tree",
        )
        .await;
        let saved = stack
            .post("/preferences/workspace", &[("id", "classic")])
            .header("cookie", cookie(&session))
            .send()
            .await
            .unwrap();
        assert_eq!(saved.status(), StatusCode::NO_CONTENT);
        let sent = send_in(&stack, &session, &batch(id), "?workspace=classic")
            .send()
            .await
            .unwrap();
        assert_eq!(sent.status(), StatusCode::NO_CONTENT);
        assert_eq!(event_count(&stack).await, 3);
    };
    tokio::select! {
        () = classic => {}
        () = wait_for_blocked_requests(&stack, 1) => panic!("a Classic request waited for the group lock"),
    }
    lock.rollback().await.unwrap();
}

#[tokio::test]
async fn classic_records_bounded_review_intervals_once() {
    let stack = enabled().await;
    let session = reader(&stack, "alice").await;
    let alert = list_alert(&stack, "sample", "2026-01-12T10:35:00Z", None).await;
    let mut body = batch(alert);
    let timing = json!({
        "seq": 2, "phase": "submit", "first_ms": 100, "active_ms": 60000,
        "wait_ms": 50, "hidden_ms": 200, "idle_ms": 700
    });
    body["events"][0]["timing"] = timing.clone();
    for _ in 0..2 {
        assert_eq!(
            post_status(&stack, &session, &body).await,
            StatusCode::NO_CONTENT
        );
    }
    let recorded: serde_json::Value =
        sqlx::query_scalar("SELECT timing FROM workspace_metrics.events WHERE kind='review'")
            .fetch_one(stack.test_db.db().pool())
            .await
            .unwrap();
    assert_eq!(recorded, timing);
    for (field, value) in [
        ("phase", json!("confirmation")),
        ("seq", json!(-1)),
        ("active_ms", json!(4_294_967_296_u64)),
        ("note", json!("private")),
    ] {
        let mut forged = body.clone();
        forged["events"][0]["timing"][field] = value;
        assert!(
            post_status(&stack, &session, &forged)
                .await
                .is_client_error()
        );
    }
    assert_eq!(event_count(&stack).await, 2);
}

#[tokio::test]
async fn only_instrumented_review_pages_load_the_clock() {
    for (stack, enabled) in [(stack().await, false), (enabled().await, true)] {
        let session = reader(&stack, "alice").await;
        let alert = list_alert(&stack, "sample", "2026-01-12T10:35:00Z", None).await;
        for (path, page) in [
            ("/".to_string(), true),
            (format!("/alerts/{alert}"), true),
            (format!("/alerts/{alert}/preview"), false),
            ("/alerts/list".to_string(), false),
        ] {
            let response = stack
                .get(&path)
                .header("cookie", cookie(&session))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let html = response.text().await.unwrap();
            assert_eq!(html.contains("/static/review."), enabled && page, "{path}");
        }
        assert_eq!(event_count(&stack).await, 0);
    }
}

pub(super) async fn baseline(stack: &Stack) -> Vec<sqlx::postgres::PgRow> {
    let sql = include_str!("../../../tools/classic-review.sql")
        .replace(":'start'", "'-infinity'")
        .replace(":'stop'", "'infinity'");
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .fetch_all(stack.test_db.db().pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn replay_cannot_count_a_partial_bulk_success_twice() {
    use sqlx::Row;
    let stack = trial().await;
    let session = writer(&stack).await;
    let valid = list_alert(&stack, "sample", "2026-01-12T10:35:00Z", None).await;
    let stale = list_alert(&stack, "other", "2026-01-12T10:35:00Z", None).await;
    let form = [
        ("alert", valid.to_string()),
        ("alert", stale.to_string()),
        ("disposition", "FALSE_POSITIVE".to_string()),
    ];
    let review = stack
        .disposition_post(&session, &form)
        .await
        .text()
        .await
        .unwrap();
    let mut form = confirmation(&review);
    form.push(("review_id".into(), Uuid::new_v4().to_string()));
    // The analyst saves a new default in another tab before confirming.
    let saved = stack
        .post("/preferences/workspace", &[("id", "classic")])
        .header("cookie", cookie(&session))
        .send()
        .await
        .unwrap();
    assert_eq!(saved.status(), StatusCode::NO_CONTENT);
    sqlx::query(
        "UPDATE analysis.roots SET disposition = 'OPEN', dispositioned_at = now(),
        dispositioned_by = '{\"kind\":\"internal\",\"id\":\"test\"}'::jsonb WHERE id = $1",
    )
    .bind(stale)
    .execute(stack.test_db.db().pool())
    .await
    .unwrap();
    let audit = stack.audit_count().await;
    for expected in [StatusCode::OK, StatusCode::CONFLICT] {
        assert_eq!(
            stack.disposition_post(&session, &form).await.status(),
            expected
        );
    }
    assert_eq!(stack.audit_count().await, audit + 1);
    let rows = baseline(&stack).await;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.get::<String, _>("cohort"), "bulk");
    assert_eq!(row.get::<String, _>("committed_in"), "trial");
    assert_eq!(row.get::<i64, _>("reviews"), 1);
    assert_eq!(row.get::<i64, _>("affected"), 1);
    assert_eq!(row.get::<i64, _>("failed"), 1);
}

#[tokio::test]
async fn only_complete_timelines_contribute_to_the_classic_baseline() {
    use sqlx::Row;
    let stack = enabled().await;
    let session = writer(&stack).await;
    for (seq, phase) in [
        (2, "submit"),
        (3, "submit"),
        (2, "abandon"),
        (2, "checkpoint"),
    ] {
        let alert = list_alert(&stack, "sample", "2026-01-12T10:35:00Z", None).await;
        let mut body = batch(alert);
        body["events"][0]["timing"] = json!({
            "seq": 1, "phase": "start", "first_ms": 143, "active_ms": 0,
            "wait_ms": 0, "hidden_ms": 0, "idle_ms": 0
        });
        body["events"][1]["timing"] = json!({
            "seq": seq, "phase": phase, "active_ms": 42000,
            "wait_ms": 55, "hidden_ms": 12345, "idle_ms": 7600
        });
        assert_eq!(
            post_status(&stack, &session, &body).await,
            StatusCode::NO_CONTENT
        );
        if phase == "submit" {
            let form = [
                ("alert", alert.to_string()),
                ("disposition", "FALSE_POSITIVE".to_string()),
            ];
            let review = stack
                .disposition_post(&session, &form)
                .await
                .text()
                .await
                .unwrap();
            let mut form = confirmation(&review);
            form.push((
                "review_id".into(),
                body["review_id"].as_str().unwrap().into(),
            ));
            assert_eq!(
                stack.disposition_post(&session, &form).await.status(),
                StatusCode::OK
            );
        }
    }
    let rows = baseline(&stack).await;
    let cohorts: Vec<_> = rows.iter().map(|r| r.get::<String, _>("cohort")).collect();
    assert_eq!(
        cohorts,
        [
            "abandoned",
            "classic false positive",
            "incomplete",
            "unmeasured"
        ]
    );
    assert_eq!(rows[1].get::<i64, _>("reviews"), 1);
    assert_eq!(rows[1].get::<f64, _>("median_active_ms"), 42000.);
    assert_eq!(rows[1].get::<f64, _>("median_first_ms"), 143.);
    assert_eq!(rows[3].get::<i64, _>("missing_events"), 1);
}

#[tokio::test]
async fn only_clean_classic_false_positives_enter_the_timed_sample() {
    use sqlx::Row;
    let stack = trial().await;
    let session = writer(&stack).await;
    for case in ["clean", "switch", "correction", "retry", "missing submit"] {
        let previous = (case == "correction").then_some("IGNORE");
        let alert = list_alert(&stack, case, "2026-01-12T10:35:00Z", previous).await;
        let form = [
            ("alert", alert.to_string()),
            ("disposition", "FALSE_POSITIVE".to_string()),
            ("workspace", "classic".to_string()),
        ];
        let review = stack
            .disposition_post(&session, &form)
            .await
            .text()
            .await
            .unwrap();
        let id = Uuid::new_v4();
        let mut confirm = confirmation(&review);
        confirm.push(("review_id".into(), id.to_string()));
        let mut phases = vec!["start"];
        match case {
            "switch" => phases.push("switch"),
            "retry" => phases.push("submit"),
            _ => {}
        }
        if case != "missing submit" {
            phases.push("submit");
        }
        for (index, phase) in phases.into_iter().enumerate() {
            let workspace = if case == "switch" && index == 0 {
                "?workspace=trial"
            } else {
                "?workspace=classic"
            };
            let body = json!({
                "version": 1, "screen": "investigation", "review_id": id, "alert": alert,
                "events": [{"id": Uuid::new_v4(), "kind": "review", "timing": {
                    "seq": index + 1, "phase": phase, "first_ms": (index == 0).then_some(100),
                    "active_ms": if index == 0 {0} else {700}, "wait_ms": 0, "hidden_ms": 0, "idle_ms": 0
                }}]
            });
            let sent = send_in(&stack, &session, &body, workspace)
                .send()
                .await
                .unwrap();
            assert_eq!(sent.status(), StatusCode::NO_CONTENT);
            if case == "retry" && index == 1 {
                let mut stale = confirm.clone();
                stale.iter_mut().find(|(k, _)| k == "review").unwrap().1 =
                    format!("{alert}:missing");
                assert_eq!(
                    stack.disposition_post(&session, &stale).await.status(),
                    StatusCode::CONFLICT
                );
            }
        }
        assert_eq!(
            stack.disposition_post(&session, &confirm).await.status(),
            StatusCode::OK
        );
    }
    let rows = baseline(&stack).await;
    let cohorts: Vec<_> = rows.iter().map(|r| r.get::<String, _>("cohort")).collect();
    assert_eq!(
        cohorts,
        [
            "classic false positive",
            "correction",
            "mixed or trial",
            "unmeasured",
            "with errors"
        ]
    );
    for row in &rows {
        assert_eq!(row.get::<i64, _>("reviews"), 1);
        assert_eq!(row.get::<i64, _>("affected"), 1);
        assert_eq!(row.get::<String, _>("committed_in"), "classic");
    }
    assert_eq!(rows[0].get::<f64, _>("median_active_ms"), 700.);
    assert_eq!(rows[3].get::<i64, _>("missing_submit"), 1);
}

const REPORT: &str = "/admin/workspace-analytics";

#[tokio::test]
async fn workspace_analytics_requires_both_grants_even_when_disabled() {
    let stack = detection_stack().await;
    for (name, admin, monitor) in [
        ("admin-only", true, false),
        ("monitor-only", false, true),
        ("both", true, true),
    ] {
        let actor = user(&stack, name).await;
        if admin {
            grant_to(&stack, &actor, "admin", "read").await;
        }
        if monitor {
            grant_to(&stack, &actor, "monitoring", "read").await;
        }
        let session = session_of(&stack, name).await;
        let get = |url: &str| stack.get(url).header("cookie", cookie(&session)).send();
        let response = get(REPORT).await.unwrap();
        if admin && monitor {
            assert_eq!(response.status(), StatusCode::OK);
            assert!(
                response
                    .text()
                    .await
                    .unwrap()
                    .contains("Collection is disabled")
            );
        } else {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        if !admin {
            let logs = ace_testkit::LogCapture::this_thread();
            assert_eq!(
                get(&format!("{REPORT}?week=invalid"))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN
            );
            assert!(
                logs.text()
                    .lines()
                    .any(|line| line.contains("permission denied")
                        && line.contains("admin:read")
                        && line.contains("gui:admin"))
            );
        }
        if admin {
            assert_eq!(
                get("/admin")
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap()
                    .contains(REPORT),
                monitor
            );
        }
    }
}

async fn sample_week(stack: &Stack) {
    sqlx::query(r#"
        INSERT INTO workspace_metrics.events (
            dedupe,version,recorded_at,expires_at,analyst,review_id,alert,alert_type,queue_class,
            workspace,workspace_version,is_default,screen,renderer,renderer_version,kind,outcome,
            bulk_count,has_comment,timing)
        SELECT uuid_send(gen_random_uuid()),1,
               date_trunc('week', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                   - interval '168 hours' + d * interval '24 hours'+seq*interval '1 second',
               now()+interval '30 days', md5(i::text)::uuid, md5(concat_ws(':',w,d,i))::uuid,
               md5(i::text)::uuid,'email','default',w,2,w='classic','preview',w,2,
               CASE seq WHEN 1 THEN 'exposure' WHEN 2 THEN 'investigation' ELSE 'confirmation' END,
               CASE WHEN seq=3 THEN 'false_positive' END, CASE WHEN seq=3 THEN 1 END,i<=5,
               CASE WHEN seq<3 THEN jsonb_build_object('seq',seq,
                   'phase',CASE WHEN seq=1 THEN 'start' ELSE 'submit' END,
                   'first_ms',CASE WHEN seq=1 THEN 250 END,
                   'active_ms',CASE WHEN seq=1 THEN 0 WHEN w='classic' THEN 20000+i*1000 ELSE 14000+i*1200 END,
                   'wait_ms',i*10,'hidden_ms',90000,'idle_ms',120000) END
        FROM (VALUES ('classic',10),('compact',15),('sparse',1)) AS layout(w,n)
        CROSS JOIN generate_series(1,n) i CROSS JOIN generate_series(0,4) d
        CROSS JOIN generate_series(1,3) seq"#)
        .execute(stack.test_db.db().pool()).await.unwrap();
}

#[tokio::test]
async fn workspace_analytics_filters_only_released_rows() {
    let stack = stack_from(metrics).await;
    let session = report_reader(&stack, "alice").await;
    let get = |query: &str| {
        stack
            .get(&format!("{REPORT}{query}"))
            .header("cookie", cookie(&session))
            .send()
    };
    let empty = get("").await.unwrap().text().await.unwrap();
    assert!(empty.contains("Insufficient data"));
    sample_week(&stack).await;
    for query in [
        "",
        "?version=2&default=yes&alert=email&queue=default&work=single",
    ] {
        let page = get(query).await.unwrap().text().await.unwrap();
        assert!(page.contains("50 / 125 (40.0%)"), "{page}");
        assert_eq!(page.contains("75 / 125 (60.0%)"), query.is_empty());
        assert!(page.contains("25.50 s"));
        assert!(!page.contains("sparse"));
    }
    for query in [
        "?version=1",
        "?work=bulk",
        "?alert=manual",
        "?queue=routed",
        "?layout=sparse",
    ] {
        let page = get(query).await.unwrap().text().await.unwrap();
        assert!(page.contains("Insufficient data"), "{query}");
        assert!(!page.contains(" / 125"));
    }
    assert_eq!(
        get("?week=invalid").await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
}

async fn report_reader(stack: &Stack, name: &str) -> String {
    let actor = user(stack, name).await;
    grant_to(stack, &actor, "admin", "read").await;
    grant_to(stack, &actor, "monitoring", "read").await;
    session_of(stack, name).await
}

async fn earlier_week(stack: &Stack) -> String {
    sqlx::query_scalar("SELECT (date_trunc('week', now() AT TIME ZONE 'UTC')::date - 14)::text")
        .fetch_one(stack.test_db.db().pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn an_oversized_week_keeps_other_weeks_reachable_without_partial_results() {
    let stack = stack_from(metrics).await;
    let session = report_reader(&stack, "alice").await;
    let db = stack.test_db.db();
    let get = |url: &str| stack.get(url).header("cookie", cookie(&session)).send();
    sample_week(&stack).await;
    sqlx::query(
        "UPDATE workspace_metrics.events SET recorded_at=recorded_at - interval '168 hours'",
    )
    .execute(db.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workspace_metrics.events (
            dedupe,version,recorded_at,expires_at,analyst,review_id,
            workspace,workspace_version,is_default,screen,renderer,renderer_version,kind)
        SELECT uuid_send(gen_random_uuid()),1,
               date_trunc('week', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '1 hour',
               now()+interval '30 days',gen_random_uuid(),gen_random_uuid(),
               'classic',1,true,'shell','classic',1,'preference_change'
        FROM generate_series(1,50001)",
    )
    .execute(db.pool())
    .await
    .unwrap();
    let response = get(REPORT).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let page = response.text().await.unwrap();
    assert!(page.contains("50,000 event limit"));
    assert!(!page.contains("<table"));
    assert!(!page.contains("Insufficient data"));
    assert!(page.contains("<select name=\"week\""));
    let earlier = earlier_week(&stack).await;
    assert!(page.contains(&format!("<option>{earlier}</option>")));
    let previous = get(&format!("{REPORT}?week={earlier}")).await.unwrap();
    assert_eq!(previous.status(), StatusCode::OK);
    assert!(previous.text().await.unwrap().contains("50 / 125 (40.0%)"));
}

#[tokio::test]
async fn changing_weeks_marks_an_unavailable_filter_without_revealing_hidden_choices() {
    let stack = stack_from(metrics).await;
    let session = report_reader(&stack, "alice").await;
    let get = |query: &str| {
        stack
            .get(&format!("{REPORT}{query}"))
            .header("cookie", cookie(&session))
            .send()
    };
    sample_week(&stack).await;
    let main = get("").await.unwrap().text().await.unwrap();
    assert!(main.contains("<option>compact</option>"));
    sqlx::query(
        "UPDATE workspace_metrics.events SET recorded_at=recorded_at - interval '168 hours'
                 WHERE workspace <> 'compact'",
    )
    .execute(stack.test_db.db().pool())
    .await
    .unwrap();
    let earlier = earlier_week(&stack).await;
    let page = get(&format!("?week={earlier}&layout=compact"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!page.contains("sparse"));
    assert!(!page.contains("compact"));
    assert!(!page.contains("<table"));
    let picker = page
        .split_once("id=\"layout\"")
        .unwrap()
        .1
        .split_once("</select>")
        .unwrap()
        .0;
    assert!(picker.contains("<option disabled selected>Unavailable this week</option>"));
    assert!(picker.contains("<option value=\"\">All</option>"));
    let cleared = get(&format!("?week={earlier}&layout="))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(cleared.contains("50 / 50 (100.0%)"));
    assert!(!cleared.contains("Unavailable this week"));
}

#[tokio::test(flavor = "multi_thread")]
async fn blocked_reports_refuse_excess_readers_and_release_slots_on_timeout() {
    let stack = stack_from(metrics).await;
    let mut sessions = Vec::new();
    for name in ["alice", "bob", "carol"] {
        sessions.push(report_reader(&stack, name).await);
    }
    let read = |i: usize| {
        stack
            .get(REPORT)
            .header("cookie", cookie(&sessions[i]))
            .send()
    };
    let mut lock = stack.test_db.db().begin().await.unwrap();
    sqlx::query("LOCK TABLE workspace_metrics.events IN ACCESS EXCLUSIVE MODE")
        .execute(lock.conn())
        .await
        .unwrap();
    // HTTP runs on another worker. Only this test blocks the report path until timeout.
    let logs = ace_testkit::LogCapture::all_threads();
    let refused =
        async |i| {
            // The HTTP worker logs this warning only when this test fills the report slots.
            let warning = ace_testkit::LogCapture::all_threads();
            assert_eq!(
                read(i).await.unwrap().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert!(warning.text().lines().any(|line| line.contains("WARN")
                && line.contains("too many concurrent workspace reports")));
        };
    let blocked = async {
        let second = async {
            wait_for_blocked_requests(&stack, 1).await;
            refused(0).await;
            read(1).await.unwrap()
        };
        let third = async {
            wait_for_blocked_requests(&stack, 2).await;
            refused(2).await;
        };
        let (alice, bob, ()) = tokio::join!(read(0), second, third);
        for response in [alice.unwrap(), bob] {
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert!(response.text().await.unwrap().contains("internal error"));
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), blocked)
        .await
        .expect("the event query timeout releases both readers");
    assert!(logs.text().lines().any(|line| line.contains("ERROR")
        && line.contains(REPORT)
        && line.contains("statement timeout")));
    lock.rollback().await.unwrap();
    for i in 0..3 {
        assert_eq!(read(i).await.unwrap().status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn workload_shares_keep_alert_types_and_queues_separate_across_filters() {
    let stack = stack_from(metrics).await;
    let session = report_reader(&stack, "alice").await;
    sample_week(&stack).await;
    sqlx::query(
        "INSERT INTO workspace_metrics.events (
            dedupe,version,recorded_at,expires_at,analyst,review_id,alert,alert_type,queue_class,
            workspace,workspace_version,is_default,screen,renderer,renderer_version,kind)
         SELECT uuid_send(gen_random_uuid()),1,
                date_trunc('week', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '1 hour',
                now()+interval '30 days',md5(i::text)::uuid,gen_random_uuid(),gen_random_uuid(),t,q,
                'classic',2,true,'preview','classic',2,'confirmation'
         FROM (VALUES ('manual','default',5),('email','routed',10)) AS work(t,q,n)
         CROSS JOIN LATERAL generate_series(1,n) i",
    )
    .execute(stack.test_db.db().pool())
    .await
    .unwrap();
    for query in ["", "?layout=classic&alert=email&queue=default"] {
        let page = stack
            .get(&format!("{REPORT}{query}"))
            .header("cookie", cookie(&session))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(page.contains("50 / 125 (40.0%)"));
        for share in ["5 / 5 (100.0%)", "10 / 10 (100.0%)", "75 / 125 (60.0%)"] {
            assert_eq!(page.contains(share), query.is_empty(), "{share}");
        }
    }
}

#[tokio::test]
async fn recognition_exposure_records_only_history_status() {
    let stack =
        stack_from(|service| metrics(service).with_workspace(crate::workspaces::recognition()))
            .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    crate::workspaces::join_group(&stack, &alice, "Testers").await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(&stack, "Scheduled upload", "2026-07-01T15:00:00Z", None).await;
    let mut payload = batch(id);
    payload["screen"] = json!("preview");
    payload["events"] = json!([{"id": Uuid::new_v4(), "kind": "exposure", "history":"incomplete"}]);
    let send = |payload: &serde_json::Value| {
        send_in(&stack, &session, payload, "?workspace=recognition").send()
    };
    // The first Recognition trial sent no version.
    assert_eq!(
        send(&payload).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(event_count(&stack).await, 0);
    payload["workspace_version"] = json!(2);
    assert_eq!(
        send(&payload).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    let outcome: String =
        sqlx::query_scalar("SELECT outcome FROM workspace_metrics.events WHERE kind='exposure'")
            .fetch_one(stack.test_db.db().pool())
            .await
            .unwrap();
    assert_eq!(outcome, "history_incomplete");
    payload["events"][0]["history"] = json!("private comment");
    assert_eq!(
        send(&payload).await.unwrap().status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    payload["events"][0]["history"] = json!("complete");
    payload["events"][0]["kind"] = json!("review");
    assert_eq!(
        send(&payload).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn stale_workbench_pages_save_decisions_without_crediting_the_new_renderer() {
    let stack = stack_from(|service| {
        metrics(service).with_workspace(stable("workbench", ace_gui::workspace::REGISTERED))
    })
    .await;
    let session = writer(&stack).await;
    for version in [None, Some(1), Some(2)] {
        let id = list_alert(&stack, "Mail", "2026-01-12T10:35:00Z", None).await;
        let form = [
            ("alert", id.to_string()),
            ("disposition", "FALSE_POSITIVE".into()),
            ("workspace", "workbench".into()),
            ("next", format!("/alerts/{id}")),
        ];
        let page = stack
            .disposition_post(&session, &form)
            .await
            .text()
            .await
            .unwrap();
        let mut posted = confirmation(&page);
        posted.retain(|(name, _)| name != "workspace_version");
        let mut payload = batch(id);
        if let Some(old) = version {
            posted.push(("workspace_version".into(), old.to_string()));
            payload["workspace_version"] = json!(old);
        }
        let logs = ace_testkit::LogCapture::this_thread();
        let done = stack.disposition_post(&session, &posted).await;
        assert_eq!(done.status(), StatusCode::OK);
        let saved: String =
            sqlx::query_scalar("SELECT disposition FROM analysis.roots WHERE id=$1")
                .bind(id)
                .fetch_one(stack.test_db.db().pool())
                .await
                .unwrap();
        assert_eq!(saved, "FALSE_POSITIVE");
        let sent = send_in(&stack, &session, &payload, "?workspace=workbench")
            .send()
            .await
            .unwrap();
        assert_eq!(event_count(&stack).await, 0);
        assert_eq!(sent.status(), StatusCode::BAD_REQUEST);
        for count in [1, 2] {
            assert!(
                logs.text()
                    .lines()
                    .any(|line| line.contains("stale workspace")
                        && line.contains(&format!("dropped={count}")))
            );
        }
    }
}

#[tokio::test]
async fn triage_counts_measured_decisions_by_where_the_analyst_finished() {
    assert_eq!(
        measured_decisions("triage").await,
        [
            ("incomplete".to_string(), 1),
            ("mixed or trial".to_string(), 6),
            ("triage investigation".to_string(), 1),
            ("triage reading pane".to_string(), 1),
            ("unmeasured".to_string(), 2)
        ]
    );
}

#[tokio::test]
async fn casefile_counts_direct_investigations_but_requires_a_preview_for_queue_decisions() {
    assert_eq!(
        measured_decisions("casefile").await,
        [
            ("casefile expansion".to_string(), 1),
            ("casefile investigation".to_string(), 2),
            ("incomplete".to_string(), 1),
            ("mixed or trial".to_string(), 4),
            ("unmeasured".to_string(), 3)
        ]
    );
}

async fn measured_decisions(workspace: &str) -> Vec<(String, i64)> {
    use sqlx::Row;
    let stack = stack_from(|service| {
        metrics(service).with_workspace(stable(workspace, ace_gui::workspace::REGISTERED))
    })
    .await;
    let session = writer(&stack).await;
    for (screen, case) in [
        ("queue", "clean"),
        ("investigation", "clean"),
        ("queue", "lost request"),
        ("investigation", "lost request"),
        ("investigation", "direct"),
        ("queue", "direct"),
        ("queue", "missing submit"),
        ("queue", "missing event"),
        ("queue", "incomplete"),
        ("queue", "correction"),
        ("queue", "server error"),
    ] {
        let previous = (case == "correction").then_some("IGNORE");
        let alert = list_alert(&stack, case, "2026-01-12T10:35:00Z", previous).await;
        let id = Uuid::new_v4();
        let form = [
            ("alert", alert.to_string()),
            ("disposition", "FALSE_POSITIVE".to_string()),
            ("workspace", workspace.to_string()),
            (
                "next",
                if screen == "queue" {
                    "/".into()
                } else {
                    format!("/alerts/{alert}")
                },
            ),
        ];
        let review = stack
            .disposition_post(&session, &form)
            .await
            .text()
            .await
            .unwrap();
        let mut confirm = confirmation(&review);
        confirm.push(("review_id".into(), id.to_string()));
        let first = if case == "direct" { screen } else { "preview" };
        let mut events = vec![(first, "exposure", "start")];
        if case == "lost request" {
            events.push((screen, "review", "submit"));
        }
        // Only the retry's submit reached the metrics endpoint. The server
        // still recorded the first request's failure.
        if case == "server error" {
            let mut stale = confirm.clone();
            stale.iter_mut().find(|(k, _)| k == "review").unwrap().1 = format!("{alert}:missing");
            assert_eq!(
                stack.disposition_post(&session, &stale).await.status(),
                StatusCode::CONFLICT
            );
        }
        if case != "missing submit" {
            events.push((screen, "review", "submit"));
        }
        for (index, (view, kind, phase)) in events.into_iter().enumerate() {
            let seq = index + 1 + usize::from(case == "missing event" && index > 0);
            let body = json!({
                "version": 1, "workspace_version": 1, "screen": view, "review_id": id, "alert": alert,
                "events": [{"id": Uuid::new_v4(), "kind": kind, "timing": {
                    "seq": seq, "phase": phase, "first_ms": (seq == 1).then_some(100),
                    "active_ms": 100, "wait_ms": 0, "hidden_ms": 0, "idle_ms": 0
                }}]
            });
            let sent = send_in(&stack, &session, &body, &format!("?workspace={workspace}"))
                .send()
                .await
                .unwrap();
            assert_eq!(sent.status(), StatusCode::NO_CONTENT);
        }
        if case == "incomplete" {
            continue;
        }
        assert_eq!(
            stack.disposition_post(&session, &confirm).await.status(),
            StatusCode::OK
        );
    }
    let rows = baseline(&stack).await;
    rows.iter()
        .map(|row| (row.get::<String, _>("cohort"), row.get::<i64, _>("reviews")))
        .collect()
}
