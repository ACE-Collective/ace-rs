use super::*;
use uuid::Uuid;

fn trial() -> Workspaces {
    let overlay = ace_sdk::Overlay::from_yaml(
        "gui:
  workspaces:
    enabled: [pulse]
    trials:
      pulse: {stage: experimental, groups: [Testers]}",
    )
    .unwrap();
    Workspace::configured(&overlay.gui.workspaces, ace_gui::workspace::REGISTERED)
}

async fn activity(
    stack: &Stack,
    title: &str,
    queue: &str,
    event: Option<&str>,
    arrival: &str,
) -> Uuid {
    let stamp = |time: &str| format!("2026-11-01T{time}:00Z");
    let id = list_alert(stack, title, &stamp(arrival), None).await;
    sqlx::query(
        "UPDATE analysis.roots SET queue=$2, event_time=$3::timestamptz,
         event_time_source=CASE WHEN $3 IS NULL THEN 'unset' ELSE 'event' END::analysis.event_time_source,
         created_at=alerted_at WHERE id=$1",
    )
    .bind(id).bind(queue).bind(event.map(stamp))
    .execute(stack.test_db.db().pool()).await.unwrap();
    id
}

#[tokio::test]
async fn pulse_orders_only_the_filtered_page_by_event_then_id() {
    let (stack, alice, session) = signed_in(trial()).await;
    let late = activity(&stack, "Test late", "email", Some("05:55"), "06:10").await;
    let equal = activity(&stack, "Test equal", "endpoint", Some("06:05"), "06:06").await;
    let missing = activity(&stack, "Test fallback", "default", None, "06:05").await;
    activity(&stack, "Test earlier", "cloud", Some("05:00"), "05:01").await;
    activity(&stack, "Excluded", "identity", Some("07:00"), "07:01").await;
    let path = "/?workspace=pulse&f=description:Test&size=3";
    let denied = get(&stack, &session, path).await;
    assert!(!denied.contains("/static/pulse."));
    join_group(&stack, &alice, "Testers").await;
    let page = get(&stack, &session, path).await;
    assert_eq!(attribute(&page, "data-renderer").as_deref(), Some("pulse"));
    let fragment = get(
        &stack,
        &session,
        &attribute(&page, "data-refresh")
            .unwrap()
            .replace("&#38;", "&"),
    )
    .await;
    assert!(page.contains(&fragment));
    assert_eq!(
        crate::alert_list::row_ids(&fragment),
        [equal.min(missing), equal.max(missing), late].map(|id| id.to_string())
    );
    contains_all(
        &fragment,
        &["05:55", "Created (fallback)", "3 of 4", "Partial", "UTC"],
    );
    assert!(!fragment.contains("Excluded"));
}

#[tokio::test]
#[ignore = "run by the workspace browser check with Chromium on the dev container's loopback"]
async fn pulse_browser() {
    let stack = stack_from(|service| {
        Gui::new(
            service.with_workspace_metrics(ace_sdk::overlay::WorkspaceMetrics {
                enabled: true,
                ..Default::default()
            }),
            Transport::Plain,
        )
        .with_workspace(trial())
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    join_group(&stack, &alice, "Testers").await;
    grant_to(&stack, &alice, "alert", "write").await;
    activity(&stack, "Backup completed", "cloud", Some("08:00"), "08:01").await;
    activity(&stack, "New sign-in", "identity", Some("07:00"), "07:01").await;
    let upload = activity(
        &stack,
        "Scheduled upload",
        "endpoint",
        Some("06:05"),
        "06:06",
    )
    .await;
    let sender = activity(&stack, "New sender domain", "email", Some("05:55"), "06:10").await;
    activity(
        &stack,
        "Unusual delivery time",
        "default",
        Some("05:00"),
        "05:01",
    )
    .await;
    let mut browser = browser_check(
        &stack,
        "tests/pulse_browser.py",
        &[&sender.to_string(), &upload.to_string()],
    );
    wait_for_review(&stack, &mut browser, 1).await;
    revoke_alert_grant(&stack, &alice, "read").await;
    assert!(browser.await.unwrap().unwrap().success());
    assert_eq!(sqlx_count(&stack.test_db, "SELECT count(*) FROM analysis.roots WHERE disposition IS NOT NULL OR owner_id IS NOT NULL").await, 0);
    assert_eq!(
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM analysis.alert_comments"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn pulse_rechecks_the_selected_evidence() {
    let (stack, alice, session) = signed_in(trial()).await;
    let id = activity(&stack, "Mail", "email", Some("05:55"), "06:10").await;
    let other = activity(&stack, "Other", "default", None, "06:05").await;
    conflicting_check(&stack, id).await;
    let post = |key: &str| {
        stack
            .post(
                "/alerts/pulse",
                &[("session", key), ("alert", &id.to_string())],
            )
            .header("cookie", cookie(&session))
    };
    assert_eq!(
        post("").send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    join_group(&stack, &alice, "Testers").await;
    let page = get(&stack, &session, "/?workspace=pulse").await;
    let key = attribute(&page, "data-pulse-session").unwrap();
    assert_eq!(
        post("stale").send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let response = post(&key).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let events: serde_json::Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
    assert_eq!(events[0]["at"], "2026-11-01T05:55:00Z");
    assert_eq!(events[1]["at"], "2026-11-01T06:10:00Z");
    assert_eq!(events[2]["text"], "Destination on block list");
    assert_eq!(events[2]["href"], format!("/alerts/{id}#d1"));
    assert!(!events.to_string().contains(&other.to_string()));
    sqlx::query("UPDATE analysis.observables SET ignored=true WHERE root_id=$1")
        .bind(id)
        .execute(stack.test_db.db().pool())
        .await
        .unwrap();
    assert!(
        !post(&key)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
            .contains("block list")
    );
    sqlx::query("UPDATE analysis.roots SET alerted_at=NULL WHERE id=$1")
        .bind(id)
        .execute(stack.test_db.db().pool())
        .await
        .unwrap();
    assert_eq!(post(&key).send().await.unwrap().text().await.unwrap(), "[]");
    revoke_alert_grant(&stack, &alice, "read").await;
    assert_eq!(
        post(&key).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn pulse_bounds_selections_and_reports_failed_reads() {
    let (stack, alice, session) = signed_in(trial()).await;
    join_group(&stack, &alice, "Testers").await;
    let key = attribute(
        &get(&stack, &session, "/?workspace=pulse").await,
        "data-pulse-session",
    )
    .unwrap();
    let send = |values: &[(&str, &str)]| {
        stack
            .post("/alerts/pulse", values)
            .header("cookie", cookie(&session))
    };
    let mut fields = vec![("session", key.as_str())];
    assert_eq!(
        send(&fields).send().await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    fields.push(("alert", "invalid"));
    assert_eq!(
        send(&fields).send().await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    fields.pop();
    fields.extend([("alert", "00000000-0000-0000-0000-000000000001"); 33]);
    assert_eq!(
        send(&fields).send().await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    sqlx::query("ALTER TABLE analysis.detections RENAME TO unavailable")
        .execute(stack.test_db.db().pool())
        .await
        .unwrap();
    let log = ace_testkit::LogCapture::this_thread();
    assert_eq!(
        send(&fields[..2]).send().await.unwrap().status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_logged(&log, "a page failed");
}
