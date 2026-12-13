use crate::common::*;
use crate::workspaces::TRIAL;
use ace_gui::workspace::Workspace;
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

#[tokio::test]
async fn workspace_metrics_are_opt_in_and_ignore_retries() {
    let stack = stack_from(|service| {
        Gui::new(
            service.with_workspace_metrics(ace_sdk::overlay::WorkspaceMetrics {
                enabled: true,
                ..Default::default()
            }),
            Transport::Plain,
        )
        .with_workspace(Workspace::select("trial", &["trial".into()], &[TRIAL]))
    })
    .await;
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
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM workspace_metrics.events"
        )
        .await,
        2
    );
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
    stack_from(|service| {
        Gui::new(
            service.with_workspace_metrics(ace_sdk::overlay::WorkspaceMetrics {
                enabled: true,
                ..Default::default()
            }),
            Transport::Plain,
        )
    })
    .await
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
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM workspace_metrics.events
         WHERE kind IN ('confirmation', 'correction')"
        )
        .await,
        0
    );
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
    let request = send(&stack, &session, &body);
    assert_eq!(
        request.send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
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
            send(&stack, &session, &forged)
                .send()
                .await
                .unwrap()
                .status()
                .is_client_error()
        );
    }
    for field in ["outcome", "analyst", "renderer", "comment"] {
        let mut forged = body.clone();
        forged[field] = json!("fixture-secret");
        assert!(
            send(&stack, &session, &forged)
                .send()
                .await
                .unwrap()
                .status()
                .is_client_error()
        );
    }
    let mut many = body.clone();
    many["events"] = json!(vec![body["events"][0].clone(); 33]);
    assert_eq!(
        send(&stack, &session, &many).send().await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let huge = send(&stack, &session, &body).body(" ".repeat(8193));
    assert_eq!(
        huge.send().await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert!(!logs.text().contains("fixture-secret"));
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM workspace_metrics.events"
        )
        .await,
        0
    );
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
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    grant_to(&stack, &alice, "alert", "write").await;
    let session = session_of(&stack, "alice").await;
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
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM workspace_metrics.events"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn workspace_metrics_default_off() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let session = session_of(&stack, "alice").await;
    let id = list_alert(&stack, "example", "2026-01-12T10:35:00Z", None).await;
    assert_eq!(
        send(&stack, &session, &batch(id))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM workspace_metrics.events"
        )
        .await,
        0
    );
}
