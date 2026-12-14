use super::*;
use uuid::Uuid;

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
         created_at=CASE WHEN $3 IS NULL THEN alerted_at - interval '2 minutes' ELSE alerted_at END WHERE id=$1",
    )
    .bind(id).bind(queue).bind(event.map(stamp))
    .execute(stack.test_db.db().pool()).await.unwrap();
    id
}

#[tokio::test]
async fn pulse_orders_only_the_filtered_page_by_event_then_id() {
    let (stack, alice, session) = signed_in(trial("pulse")).await;
    let late = activity(&stack, "Test late", "email", Some("05:55"), "06:10").await;
    let equal = activity(&stack, "Test equal", "endpoint", Some("06:05"), "06:06").await;
    let missing = activity(&stack, "Test fallback", "default", None, "06:07").await;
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
    let fallback = fragment
        .split("</tr>")
        .find(|row| row.contains(&format!("alert-row-{missing}")))
        .unwrap();
    contains_all(fallback, &["06:05", "Created (fallback)"]);
    assert_eq!(
        attribute(fallback, "data-at").as_deref(),
        Some("1793513100000")
    );
    contains_all(&fragment, &["05:55", "3 of 4", "Partial", "UTC"]);
    assert!(!fragment.contains("Excluded"));
}

async fn measured_pulse() -> (Stack, Actor) {
    let stack = stack_from(|service| {
        Gui::new(
            service.with_workspace_metrics(ace_sdk::overlay::WorkspaceMetrics {
                enabled: true,
                ..Default::default()
            }),
            Transport::Plain,
        )
        .with_workspace(trial("pulse"))
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    join_group(&stack, &alice, "Testers").await;
    grant_to(&stack, &alice, "alert", "write").await;
    (stack, alice)
}

#[tokio::test]
#[ignore = "run by the workspace browser check with Chromium on the dev container's loopback"]
async fn pulse_browser_rechecks_pins_before_copy() {
    let (stack, _) = measured_pulse().await;
    let first = activity(&stack, "Scheduled upload", "cloud", Some("05:55"), "06:10").await;
    let second = activity(
        &stack,
        "Scheduled upload",
        "endpoint",
        Some("06:05"),
        "06:06",
    )
    .await;
    let mut browser = browser_check(
        &stack,
        "tests/pulse_copy_browser.py",
        &[&first.to_string(), &second.to_string()],
    );
    wait_for_review(&stack, &mut browser, 1).await;
    sqlx::query("UPDATE analysis.roots SET description='Updated upload' WHERE id=$1")
        .bind(first)
        .execute(stack.test_db.db().pool())
        .await
        .unwrap();
    wait_for_review(&stack, &mut browser, 2).await;
    sqlx::query("UPDATE analysis.roots SET alerted_at=NULL WHERE id=$1")
        .bind(second)
        .execute(stack.test_db.db().pool())
        .await
        .unwrap();
    assert!(browser.await.unwrap().unwrap().success());
}

#[tokio::test]
#[ignore = "run by the workspace browser check with Chromium on the dev container's loopback"]
async fn pulse_browser() {
    let (stack, alice) = measured_pulse().await;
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

async fn pulse_key(stack: &Stack, session: &str) -> String {
    let page = get(stack, session, "/?workspace=pulse").await;
    attribute(&page, "data-pulse-session").unwrap()
}

fn sequence(stack: &Stack, session: &str, key: &str, id: Uuid) -> reqwest::RequestBuilder {
    stack
        .post(
            "/alerts/pulse",
            &[("session", key), ("alert", &id.to_string())],
        )
        .header("cookie", cookie(session))
}

#[tokio::test]
async fn pulse_rechecks_the_selected_evidence() {
    let (stack, alice, session) = signed_in(trial("pulse")).await;
    let id = activity(&stack, "Mail", "email", Some("05:55"), "06:10").await;
    let other = activity(&stack, "Other", "default", None, "06:07").await;
    conflicting_check(&stack, id).await;
    let post = |key: &str, id: Uuid| sequence(&stack, &session, key, id);
    let (group, member) = join_group(&stack, &alice, "Testers").await;
    let key = pulse_key(&stack, &session).await;
    assert_eq!(
        post("stale", id).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let response = post(&key, id).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let events: serde_json::Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
    assert_eq!(events[0]["at"], "2026-11-01T05:55:00Z");
    assert_eq!(events[1]["at"], "2026-11-01T06:10:00Z");
    assert_eq!(events[2]["text"], "Destination on block list");
    assert_eq!(events[2]["href"], format!("/alerts/{id}#d1"));
    assert!(!events.to_string().contains(&other.to_string()));
    let response = post(&key, other).send().await.unwrap();
    let fallback: Vec<serde_json::Value> =
        serde_json::from_str(&response.text().await.unwrap()).unwrap();
    assert_eq!(fallback.len(), 2);
    assert_eq!(fallback[0]["source"], "Created (fallback)");
    assert_eq!(fallback[0]["at"], "2026-11-01T06:05:00Z");
    assert_eq!(fallback[1]["source"], "Alert created");
    assert_eq!(fallback[1]["at"], "2026-11-01T06:07:00Z");
    stack
        .service
        .remove_group_member(&alice, group, member)
        .await
        .unwrap();
    assert_eq!(
        post(&key, id).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    stack
        .service
        .add_group_member(&alice, group, member)
        .await
        .unwrap();
    assert_eq!(
        post(&key, id).send().await.unwrap().status(),
        StatusCode::OK
    );
    sqlx::query("UPDATE analysis.observables SET ignored=true WHERE root_id=$1")
        .bind(id)
        .execute(stack.test_db.db().pool())
        .await
        .unwrap();
    assert!(
        !post(&key, id)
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
    assert_eq!(
        post(&key, id).send().await.unwrap().text().await.unwrap(),
        "[]"
    );
    revoke_alert_grant(&stack, &alice, "read").await;
    assert_eq!(
        post(&key, id).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn pulse_bounds_selections_and_reports_failed_reads() {
    let (stack, alice, session) = signed_in(trial("pulse")).await;
    join_group(&stack, &alice, "Testers").await;
    let key = pulse_key(&stack, &session).await;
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
    let logs = log.text();
    let error = logs
        .lines()
        .find(|line| line.contains("ERROR") && line.contains("analysis.detections"))
        .expect("failed sequence read");
    contains_all(
        error,
        &[
            "a page failed",
            &format!("actor={alice}"),
            "alerts=[00000000-0000-0000-0000-000000000001]",
        ],
    );
    assert!(!logs.contains(&key));
}

#[tokio::test]
async fn pulse_logs_saturated_previews() {
    let stack = stack_from(|service| {
        Gui::new(service, Transport::Plain)
            .with_workspace(trial("pulse"))
            .with_refresh_limits(0, 0)
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    join_group(&stack, &alice, "Testers").await;
    let id = activity(&stack, "Mail", "email", Some("05:55"), "06:10").await;
    let session = session_of(&stack, "alice").await;
    let key = pulse_key(&stack, &session).await;
    let captured = ace_testkit::LogCapture::this_thread();
    let response = sequence(&stack, &session, &key, id).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let logs = captured.text();
    let warning = logs
        .lines()
        .find(|line| line.contains("WARN") && line.contains("too many simultaneous previews"))
        .expect("preview limit warning");
    assert!(warning.contains(&format!("actor={alice}")));
}

#[tokio::test]
async fn pulse_times_out_on_a_locked_table_and_recovers() {
    let (stack, alice, session) = signed_in(trial("pulse")).await;
    join_group(&stack, &alice, "Testers").await;
    let id = activity(&stack, "Mail", "email", Some("05:55"), "06:10").await;
    let key = pulse_key(&stack, &session).await;
    let send = || sequence(&stack, &session, &key, id).send();
    let db = stack.test_db.db();
    let mut lock = db.begin().await.unwrap();
    sqlx::query("LOCK TABLE analysis.detections IN ACCESS EXCLUSIVE MODE")
        .execute(lock.conn())
        .await
        .unwrap();
    let logs = ace_testkit::LogCapture::this_thread();
    // hang guard: allow ten times the sequence query's one-second statement timeout.
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), send()).await;
    lock.commit().await.unwrap();
    assert_eq!(
        result
            .expect("sequence query did not time out")
            .unwrap()
            .status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_logged(&logs, "statement timeout");
    let retry = send().await.unwrap();
    assert_eq!(retry.status(), StatusCode::OK);
    assert!(retry.text().await.unwrap().contains(&id.to_string()));
}
